use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};

use line::event::Events;
use line::event::polling::Pollee;
use line_common_linux::{EV_SYN, InputEvent, SYN_REPORT};
use zerocopy::IntoBytes;

use crate::ShimPlatform;

const MAX_QUEUED_EVENTS: usize = 256;
const INPUT_EVENT_BYTES: usize = size_of::<InputEvent>();

struct SharedEvdevRegion<Platform: ShimPlatform> {
    cross_process: AtomicBool,
    guard: line::sync::Mutex<Platform, ()>,
    head: AtomicU32,
    count: AtomicU32,
    events: [[AtomicU8; INPUT_EVENT_BYTES]; MAX_QUEUED_EVENTS],
}

pub(crate) struct SharedEvdevTable<Platform: ShimPlatform> {
    region: &'static SharedEvdevRegion<Platform>,
}

impl<Platform: ShimPlatform> SharedEvdevTable<Platform> {
    pub(crate) fn new(platform: &Platform) -> Self {
        let layout = core::alloc::Layout::new::<SharedEvdevRegion<Platform>>();
        let arena = platform.shared_kernel_arena_alloc_bytes(layout);
        let (ptr, shared) = if let Some(ptr) = arena {
            (ptr.cast::<SharedEvdevRegion<Platform>>(), true)
        } else {
            line_util_log::error!(
                bytes:% = layout.size();
                "shared evdev table: shared kernel arena exhausted; /dev/input/event0 queue is \
                 this host process's own"
            );
            (
                core::ptr::NonNull::new(unsafe { alloc::alloc::alloc_zeroed(layout) })
                    .expect("shared evdev table: fallback allocation failed")
                    .cast::<SharedEvdevRegion<Platform>>(),
                false,
            )
        };
        unsafe {
            core::ptr::addr_of_mut!((*ptr.as_ptr()).cross_process).write(AtomicBool::new(shared));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).guard).write(line::sync::Mutex::new(()));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).head).write(AtomicU32::new(0));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).count).write(AtomicU32::new(0));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).events).write(core::array::from_fn(|_| {
                core::array::from_fn(|_| AtomicU8::new(0))
            }));
        }
        let table = Self {
            region: unsafe { &*ptr.as_ptr() },
        };
        line_util_log::debug!(
            region_bytes:% = layout.size(), shared:% = table.is_shared();
            "shared evdev table: region initialized"
        );
        table
    }

    pub(crate) fn is_shared(&self) -> bool {
        self.region.cross_process.load(Ordering::Acquire)
    }

    #[allow(
        clippy::cast_possible_truncation,
        reason = "head and count are kept below MAX_QUEUED_EVENTS, a small constant"
    )]
    fn push_locked(&self, event: &InputEvent) {
        let count = self.region.count.load(Ordering::Acquire) as usize;
        let head = self.region.head.load(Ordering::Acquire) as usize;
        let idx = if count == MAX_QUEUED_EVENTS {
            self.region
                .head
                .store(((head + 1) % MAX_QUEUED_EVENTS) as u32, Ordering::Release);
            head
        } else {
            self.region
                .count
                .store((count + 1) as u32, Ordering::Release);
            (head + count) % MAX_QUEUED_EVENTS
        };
        for (i, b) in event.as_bytes().iter().enumerate() {
            self.region.events[idx][i].store(*b, Ordering::Release);
        }
    }
    fn push(&self, event: InputEvent, pollee: &Pollee<Platform>) {
        self.push_batch(&[event], pollee);
    }

    fn push_batch(&self, batch: &[InputEvent], pollee: &Pollee<Platform>) {
        if batch.is_empty() {
            return;
        }
        let guard = self.region.guard.lock();
        for event in batch {
            self.push_locked(event);
        }
        self.push_locked(&InputEvent {
            tv_sec: 0,
            tv_usec: 0,
            r#type: EV_SYN,
            code: SYN_REPORT,
            value: 0,
        });
        drop(guard);
        pollee.notify_observers(Events::IN);
    }

    pub(crate) fn push_key(&self, code: u16, value: i32, pollee: &Pollee<Platform>) {
        self.push(
            InputEvent {
                tv_sec: 0,
                tv_usec: 0,
                r#type: line_common_linux::EV_KEY,
                code,
                value,
            },
            pollee,
        );
    }

    pub(crate) fn push_rel(&self, code: u16, value: i32, pollee: &Pollee<Platform>) {
        self.push(
            InputEvent {
                tv_sec: 0,
                tv_usec: 0,
                r#type: line_common_linux::EV_REL,
                code,
                value,
            },
            pollee,
        );
    }

    pub(crate) fn push_rel_motion(&self, dx: i32, dy: i32, pollee: &Pollee<Platform>) {
        let mut batch: [InputEvent; 2] = [InputEvent {
            tv_sec: 0,
            tv_usec: 0,
            r#type: line_common_linux::EV_REL,
            code: 0,
            value: 0,
        }; 2];
        let mut n = 0;
        if dx != 0 {
            batch[n].code = line_common_linux::REL_X;
            batch[n].value = dx;
            n += 1;
        }
        if dy != 0 {
            batch[n].code = line_common_linux::REL_Y;
            batch[n].value = dy;
            n += 1;
        }
        self.push_batch(&batch[..n], pollee);
    }

    #[allow(
        clippy::cast_possible_truncation,
        reason = "head is kept below MAX_QUEUED_EVENTS, a small constant"
    )]
    pub(crate) fn pop_event_bytes(&self) -> Option<alloc::vec::Vec<u8>> {
        let _guard = self.region.guard.lock();
        let count = self.region.count.load(Ordering::Acquire);
        if count == 0 {
            return None;
        }
        let head = self.region.head.load(Ordering::Acquire) as usize;
        let mut bytes = alloc::vec::Vec::with_capacity(INPUT_EVENT_BYTES);
        for byte in &self.region.events[head] {
            bytes.push(byte.load(Ordering::Acquire));
        }
        self.region
            .head
            .store(((head + 1) % MAX_QUEUED_EVENTS) as u32, Ordering::Release);
        self.region.count.store(count - 1, Ordering::Release);
        Some(bytes)
    }

    pub(crate) fn has_pending(&self) -> bool {
        self.region.count.load(Ordering::Acquire) != 0
    }
}
