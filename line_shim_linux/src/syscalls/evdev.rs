// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! evdev keyboard/mouse input device (`/dev/input/event0`).
//!
//! Implements the minimal surface a real Linux input client (a raw `open`+`read` loop, or a
//! toolkit's evdev backend, e.g. SDL2's `evdev`/`KMSDRM` input path) needs to receive real
//! keyboard/mouse events: a queue of real `struct input_event` records the host side pushes in
//! (see [`SharedEvdevTable::push_key`]/[`SharedEvdevTable::push_rel`]), drained by the guest's own
//! `read()` on the device fd, exactly mirroring `drm.rs`'s `SharedDrmTable` but with the data flow
//! reversed: DRM's page-flip callback pushes pixel bytes OUT to the host; this subsystem's push
//! methods bring host input events IN to the guest.
//!
//! Struct layout and event-type/code constants live in `line_common_linux`'s `InputEvent`/
//! `EV_*`/`BTN_*`/`REL_*` items; see `docs/evdev-input-event-reference.md` for the derivation
//! (fetched verbatim from the real kernel `input.h`/`input-event-codes.h`, not guessed).
//!
//! # What this pass deliberately does NOT implement
//!
//! - **Capability-query ioctls** (`EVIOCGVERSION`/`EVIOCGID`/`EVIOCGNAME`/`EVIOCGBIT`/`EVIOCGABS`):
//!   a real evdev client typically probes these before trusting a device's reported capabilities,
//!   but a client that already knows what to expect (this pass's own live-witness repro) can read
//!   raw events without them. `EVIOCGBIT` in particular is a *variable-length* ioctl (its exact
//!   request number depends on the caller's buffer size, `_IOC(_IOC_READ, 'E', 0x20+ev, len)`),
//!   needing a different dispatch shape than DRM's fixed-number match arms -- a real, separate
//!   follow-up, not attempted here to keep this pass reviewable.
//! - **Absolute positioning / touch** (`EV_ABS`): only `EV_KEY` (keyboard + mouse buttons) and
//!   `EV_REL` (relative mouse motion/wheel) are emitted -- the minimal shape a desktop-style
//!   pointer needs; touch/tablet/joystick devices use `EV_ABS` and are out of scope.
//! - **Multiple event devices**: exactly one combined keyboard+mouse node (`event0`), matching
//!   `line::fs::devices::InputDevice`'s current single-variant enum.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};

use line::event::Events;
use line::event::polling::Pollee;
use line_common_linux::{EV_SYN, InputEvent, SYN_REPORT};
use zerocopy::IntoBytes;

use crate::ShimPlatform;

/// Whether per-`SYN_REPORT` input tracing is enabled (set from `LINE_INPUT_TRACE=1` by
/// the runner, since this `no_std` crate cannot read the environment itself).
///
/// Off by default, same reasoning as `drm::drm_trace_enabled`: mouse motion arrives at
/// pointer-sample rate, so an ungated log floods a real session. Turn it on to answer "how many
/// `SYN_REPORT`s does one physical mouse move actually produce" -- the question
/// `evdev-emits-two-syn-reports-per-mouse-move` needed a live, counted answer to.
pub(crate) fn input_trace_enabled() -> bool {
    INPUT_TRACE.load(core::sync::atomic::Ordering::Relaxed)
}

/// Set once by the runner to turn evdev `SYN_REPORT` tracing on.
pub fn set_input_trace(enabled: bool) {
    INPUT_TRACE.store(enabled, core::sync::atomic::Ordering::Relaxed);
}

static INPUT_TRACE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Bound on how many not-yet-`read()` events this device holds before the oldest is dropped --
/// a real evdev device's kernel-side ring buffer is similarly bounded (`EVDEV_BUFFER_SIZE`,
/// currently 64 in the real kernel); this exists so a guest that never reads input (e.g. a
/// non-interactive program that merely opened the device) can't grow this queue unboundedly from
/// host-side input the guest never asked to receive.
///
/// Kept at 256 for the shared-table rewrite: the ring now lives in the 128MiB shared kernel arena
/// (see [`SharedEvdevTable`]), which hands out power-of-two blocks with an 8KiB floor, so
/// `256 * INPUT_EVENT_BYTES` (6144B) plus the ~1568B guard is ~7.7KiB and takes the SAME single
/// 8KiB block that 128 (~4.6KiB) would have taken -- restoring 256 costs zero extra arena bytes,
/// which is the only budget that matters here because AGENTS.md Open 3 has that arena nearly full
/// from ~6 concurrent `GlobalState`s. The runtime `debug!` in `SharedEvdevTable::new` prints the
/// real `region_bytes` if this arithmetic ever needs re-checking.
const MAX_QUEUED_EVENTS: usize = 256;
/// Width of one entry of [`SharedEvdevRegion::events`]: the exact byte image of one `InputEvent`,
/// so what the guest `read()`s is bit-identical to the `VecDeque<InputEvent>` this replaced.
const INPUT_EVENT_BYTES: usize = size_of::<InputEvent>();

/// The arena-resident, pointer-free half of the one virtual evdev device's state.
///
/// Same defect class and same fix as `syscalls::drm::SharedDrmRegion` (see that type's doc comment
/// for the full argument): this used to be a `line::sync::Mutex<VecDeque<InputEvent>>` on
/// byte-shared `GlobalState`, so a cross-process fork child inherited the creating process's heap
/// pointer -- the `btree/node.rs:1232` panic shape `f5d73ff` fixed for `flock_registry`. And it is
/// NOT moved per-process, because `/dev/input/event0` is a real fs device node
/// (`line::fs::devices::INPUT_EVENT0_NODE_INFO`) a fork child both inherits as a carried
/// `"file"` fd and can reopen by path, so input really is device-global, not process-global.
///
/// What stays per-process is the `Pollee` (a `BTreeMap` of `Weak<dyn Observer>` -- no pointer-free
/// arena form exists), so it moved to `GlobalStateHandle::evdev_pollee_local`. Consequence,
/// disclosed: a cross-process fork child polling `/dev/input/event0` itself still gets correct
/// `read()` results and correct `has_pending()` readiness from this shared ring, but no poll
/// wakeup. Input is pushed by the host process that owns the window, whose guest tasks are the
/// ones that consume it, so that is the narrow case.
struct SharedEvdevRegion<Platform: ShimPlatform> {
    /// Whether these bytes really are in the cross-process shared kernel arena. `false` means the
    /// arena was exhausted at construction and this queue is this host process's own. Carried in
    /// the region rather than on [`SharedEvdevTable`] for the same reason
    /// `SharedFlockRegion::excludes` is: `GlobalState`'s bytes are shared with every fork child,
    /// so a flag on the table would tell an attaching child "shared" even for a private fallback.
    cross_process: AtomicBool,
    /// Serializes the whole ring; see `SharedDrmRegion::guard`.
    guard: line::sync::Mutex<Platform, ()>,
    /// Index of the oldest live entry in [`Self::events`].
    head: AtomicU32,
    /// How many entries of [`Self::events`] are live.
    count: AtomicU32,
    /// The ring proper: `MAX_QUEUED_EVENTS` whole-event byte images, allocated once from the arena
    /// (so this is a compile-time bound, not a growable `VecDeque`).
    events: [[AtomicU8; INPUT_EVENT_BYTES]; MAX_QUEUED_EVENTS],
}

/// The shared half of the one virtual evdev device's state, as a `GlobalState` field. See
/// `syscalls::drm::SharedDrmTable` for the identical shape and why it is pointer-free.
pub(crate) struct SharedEvdevTable<Platform: ShimPlatform> {
    region: &'static SharedEvdevRegion<Platform>,
}

impl<Platform: ShimPlatform> SharedEvdevTable<Platform> {
    /// Allocates the region in the cross-process SHARED kernel arena and initializes it -- once
    /// per fork family, from `LinuxShimBuilder::build`'s create branch.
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
        // SAFETY: `ptr` names one contiguous, uninitialized `SharedEvdevRegion` sized by `layout`;
        // initializing it one field at a time keeps the several-KiB value off the stack.
        unsafe {
            core::ptr::addr_of_mut!((*ptr.as_ptr()).cross_process).write(AtomicBool::new(shared));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).guard).write(line::sync::Mutex::new(()));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).head).write(AtomicU32::new(0));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).count).write(AtomicU32::new(0));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).events).write(core::array::from_fn(|_| {
                core::array::from_fn(|_| AtomicU8::new(0))
            }));
        }
        // SAFETY: `ptr` is non-null, suitably aligned and just initialized above; `'static` is
        // sound because the allocation is arena-backed or deliberately leaked.
        let table = Self {
            region: unsafe { &*ptr.as_ptr() },
        };
        line_util_log::debug!(
            region_bytes:% = layout.size(), shared:% = table.is_shared();
            "shared evdev table: region initialized"
        );
        table
    }

    /// Whether this table's queue is visible to every process of the fork family -- see
    /// [`SharedEvdevRegion::cross_process`].
    pub(crate) fn is_shared(&self) -> bool {
        self.region.cross_process.load(Ordering::Acquire)
    }

    /// Appends one event, dropping the OLDEST if the ring is already full (a real evdev ring
    /// buffer's overflow behavior: newest events win, not silently refused). Callers hold `guard`.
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
    /// Queue one real event, terminated by an `EV_SYN`/`SYN_REPORT` marker (real evdev requires
    /// every logically-grouped batch of events -- here, always a single event -- to be terminated
    /// by an `EV_SYN`/`SYN_REPORT` marker; without it, a client buffering events until it sees a
    /// sync marker would never see this one). Drops the oldest queued event first if already at
    /// [`MAX_QUEUED_EVENTS`], matching a real kernel ring buffer's overflow behavior (newest
    /// events win, not silently refused).
    fn push(&self, event: InputEvent, pollee: &Pollee<Platform>) {
        self.push_batch(&[event], pollee);
    }

    /// Queue N real events terminated by a SINGLE `SYN_REPORT`.
    ///
    /// `SYN_REPORT` is the marker an evdev client uses to decide "this input batch is complete,
    /// act on it now". Real hardware groups everything belonging to one physical action into one
    /// report -- a diagonal mouse movement is `REL_X, REL_Y, SYN_REPORT`, not two separate
    /// reports. Emitting a sync after every individual event makes a compositor run its whole
    /// pointer-motion path twice per movement, and briefly act on an X-only intermediate position
    /// the user never pointed at.
    ///
    /// Drops oldest-first at [`MAX_QUEUED_EVENTS`], matching a real kernel ring buffer (newest
    /// events win rather than being refused).
    fn push_batch(&self, batch: &[InputEvent], pollee: &Pollee<Platform>) {
        if batch.is_empty() {
            return;
        }
        if input_trace_enabled() {
            line_util_log::debug!(
                batch_len:% = batch.len();
                "evdev-input-trace: push_batch emitting one SYN_REPORT"
            );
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

    /// Queue an `EV_KEY` event -- a keyboard key or mouse button transition. `value` is `1`
    /// (pressed), `0` (released), or `2` (auto-repeat, real Linux's own third state for a held
    /// key) matching real evdev semantics exactly; the caller (the host-side window's own
    /// keyboard/mouse-button event handler) is responsible for passing the correct value.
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

    /// Queue an `EV_REL` event -- relative mouse motion (`REL_X`/`REL_Y`) or wheel movement
    /// (`REL_WHEEL`). `value` is the signed delta, matching real evdev semantics.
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

    /// Queue one 2D relative motion as a SINGLE evdev report: `REL_X`, `REL_Y`, `SYN_REPORT`.
    ///
    /// This is what real mouse hardware emits for one physical movement. Sending the axes as two
    /// separately-synced reports (which [`Self::push_rel`] called twice would do) makes a client
    /// process the motion twice and briefly act on an X-only position that was never pointed at.
    ///
    /// A zero delta on an axis is omitted, matching real hardware, which does not report an axis
    /// that did not move. If BOTH are zero nothing is queued at all -- no event, no sync.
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

    /// Pop the oldest pending event, if any, encoded as the exact bytes a real `read()` on an
    /// evdev fd would return (real evdev's `read()` contract: whole `struct input_event` records,
    /// never a partial one). `None` means no event is pending -- the caller (see
    /// `syscalls::file::do_read`'s input-fd branch) is responsible for real Linux's actual
    /// `read()`-with-nothing-pending behavior (blocks, or `EAGAIN` if the fd is non-blocking).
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

    /// Whether at least one event is queued -- consulted by `syscalls::epoll::EpollDescriptor`'s
    /// `poll()` (so a guest's `select()`/`poll()`/`epoll_wait()` loop correctly wakes once real
    /// input arrives) and available for a future `read()` non-blocking-fd branch that wants to
    /// choose the right error without popping speculatively.
    pub(crate) fn has_pending(&self) -> bool {
        self.region.count.load(Ordering::Acquire) != 0
    }
}
