use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use line::event::Events;
use line::event::polling::Pollee;
use line::mm::linux::PAGE_SIZE;
use line::platform::Instant as _;
use line::platform::RawConstPointer;
use line_common_linux::{
    DRM_AUTH_MAGIC_VALUE, DRM_CAP_CRTC_IN_VBLANK_EVENT, DRM_CAP_CURSOR_HEIGHT,
    DRM_CAP_CURSOR_WIDTH, DRM_CAP_DUMB_BUFFER, DRM_CAP_PRIME, DRM_CAP_TIMESTAMP_MONOTONIC,
    DRM_CLIENT_CAP_UNIVERSAL_PLANES, DRM_EVENT_FLIP_COMPLETE, DRM_MODE_CONNECTOR_VIRTUAL,
    DRM_MODE_ENCODER_VIRTUAL, DRM_MODE_OBJECT_CONNECTOR, DRM_MODE_OBJECT_PLANE,
    DRM_MODE_PAGE_FLIP_EVENT, DRM_MODE_PROP_BLOB, DRM_MODE_PROP_ENUM, DRM_PRIME_CAP_EXPORT,
    DRM_PRIME_CAP_IMPORT, DrmAuth, DrmEvent, DrmEventVblank, DrmGetCap, DrmModeCardRes,
    DrmModeConnectorSetProperty, DrmModeCreateDumb, DrmModeCrtc, DrmModeCrtcPageFlip,
    DrmModeDestroyDumb, DrmModeFbCmd, DrmModeFbCmd2, DrmModeFbDirtyCmd, DrmModeGetBlob,
    DrmModeGetConnector, DrmModeGetEncoder, DrmModeGetPlane, DrmModeGetPlaneRes,
    DrmModeGetProperty, DrmModeMapDumb, DrmModeModeinfo, DrmModeObjGetProperties,
    DrmModeObjSetProperty, DrmModePropertyEnum, DrmModeSetPlane, DrmSetClientCap, DrmVersion,
    VIRTUAL_CONNECTOR_DPMS_PROP_ID, VIRTUAL_CONNECTOR_DPMS_VALUE, VIRTUAL_CONNECTOR_EDID_BLOB_ID,
    VIRTUAL_CONNECTOR_EDID_PROP_ID, VIRTUAL_PLANE_TYPE_PROP_ID, VIRTUAL_PLANE_TYPE_VALUE,
    errno::Errno,
};
use zerocopy::IntoBytes;

use crate::{ShimPlatform, UserPtr, UserPtrMut};

const VIRTUAL_WIDTH: u32 = 1920;
const VIRTUAL_HEIGHT: u32 = 1080;
const VIRTUAL_REFRESH_HZ: u32 = 60;

const VIRTUAL_CONNECTOR_ID: u32 = 1;
const VIRTUAL_ENCODER_ID: u32 = 2;
const VIRTUAL_CRTC_ID: u32 = 3;
const VIRTUAL_PLANE_ID: u32 = 4;

const DRM_FORMAT_XRGB8888: u32 = u32::from_le_bytes(*b"XR24");

#[rustfmt::skip]
const VIRTUAL_EDID_BLOB: [u8; 128] = [
    0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x1E, 0x6D, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x1E, 0x01, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x56,
];

#[allow(
    clippy::cast_possible_truncation,
    reason = "the virtual mode dimensions are small compile-time constants that fit u16/u32"
)]
fn virtual_mode() -> DrmModeModeinfo {
    let mut name = [0u8; 32];
    let label = b"virtual-1920x1080\0";
    name[..label.len()].copy_from_slice(label);
    DrmModeModeinfo {
        clock: VIRTUAL_WIDTH * VIRTUAL_HEIGHT * VIRTUAL_REFRESH_HZ / 1000,
        hdisplay: VIRTUAL_WIDTH as u16,
        hsync_start: VIRTUAL_WIDTH as u16,
        hsync_end: VIRTUAL_WIDTH as u16,
        htotal: VIRTUAL_WIDTH as u16,
        hskew: 0,
        vdisplay: VIRTUAL_HEIGHT as u16,
        vsync_start: VIRTUAL_HEIGHT as u16,
        vsync_end: VIRTUAL_HEIGHT as u16,
        vtotal: VIRTUAL_HEIGHT as u16,
        vscan: 0,
        vrefresh: VIRTUAL_REFRESH_HZ,
        flags: 0,
        r#type: 0,
        name,
    }
}

const DRM_SLOT_FREE: u32 = 0;
const DRM_SLOT_USED: u32 = 1;

const SHARED_DRM_BUFFERS: usize = 32;
const SHARED_DRM_FRAMEBUFFERS: usize = 48;
const SHARED_DRM_FLIP_EVENTS: usize = 32;
const FLIP_EVENT_BYTES: usize = size_of::<DrmEventVblank>();

struct SharedDumbBufferSlot<Platform: ShimPlatform> {
    state: AtomicU32,
    gem_handle: AtomicU32,
    #[allow(dead_code)]
    width: AtomicU32,
    #[allow(dead_code)]
    height: AtomicU32,
    #[allow(dead_code)]
    bpp: AtomicU32,
    pitch: AtomicU32,
    size: AtomicUsize,
    handle: UnsafeCell<Option<Platform::SharedMemoryHandle>>,
    map_offset: AtomicU64,
    owner_host: AtomicU32,
}

unsafe impl<Platform: ShimPlatform> Sync for SharedDumbBufferSlot<Platform> {}

impl<Platform: ShimPlatform> SharedDumbBufferSlot<Platform> {
    fn new() -> Self {
        Self {
            state: AtomicU32::new(DRM_SLOT_FREE),
            gem_handle: AtomicU32::new(0),
            width: AtomicU32::new(0),
            height: AtomicU32::new(0),
            bpp: AtomicU32::new(0),
            pitch: AtomicU32::new(0),
            size: AtomicUsize::new(0),
            handle: UnsafeCell::new(None),
            map_offset: AtomicU64::new(0),
            owner_host: AtomicU32::new(0),
        }
    }

    fn get_handle(&self) -> Option<Platform::SharedMemoryHandle> {
        unsafe { *self.handle.get() }
    }

    fn set_handle(&self, handle: Option<Platform::SharedMemoryHandle>) {
        unsafe { *self.handle.get() = handle };
    }
}

pub struct ScanoutSnapshot<Platform: ShimPlatform> {
    pub handle: Platform::SharedMemoryHandle,
    pub size: usize,
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub pixel_format: u32,
    pub offset: u64,
    pub seq: u64,
}

struct SharedFbSlot {
    state: AtomicU32,
    fb_id: AtomicU32,
    #[allow(dead_code)]
    width: AtomicU32,
    height: AtomicU32,
    pixel_format: AtomicU32,
    handle: AtomicU32,
    owner_host: AtomicU32,
}

impl SharedFbSlot {
    fn new() -> Self {
        Self {
            state: AtomicU32::new(DRM_SLOT_FREE),
            fb_id: AtomicU32::new(0),
            width: AtomicU32::new(0),
            height: AtomicU32::new(0),
            pixel_format: AtomicU32::new(0),
            handle: AtomicU32::new(0),
            owner_host: AtomicU32::new(0),
        }
    }
}

struct SharedDrmRegion<Platform: ShimPlatform> {
    cross_process: AtomicBool,
    guard: line::sync::Mutex<Platform, ()>,
    next_buffer_handle: AtomicU32,
    next_fb_id: AtomicU32,
    next_map_offset: AtomicU32,
    buffers: [SharedDumbBufferSlot<Platform>; SHARED_DRM_BUFFERS],
    framebuffers: [SharedFbSlot; SHARED_DRM_FRAMEBUFFERS],
    crtc_fb: AtomicU32,
    crtc_mode_set: AtomicBool,
    plane_fb: AtomicU32,
    flip_events: [[AtomicU8; FLIP_EVENT_BYTES]; SHARED_DRM_FLIP_EVENTS],
    flip_head: AtomicU32,
    flip_count: AtomicU32,
    next_vblank_sequence: AtomicU32,
    is_master: AtomicBool,
    frame_seq: AtomicU64,
}

pub(crate) struct SharedDrmTable<Platform: ShimPlatform> {
    region: &'static SharedDrmRegion<Platform>,
}

pub(crate) struct DrmFlipLocal<Platform: ShimPlatform> {
    callbacks: line::sync::Mutex<Platform, alloc::vec::Vec<DrmFlipCallback>>,
    pollee: Pollee<Platform>,
}

type DrmFlipCallback = alloc::boxed::Box<dyn Fn(&[u8], u32, u32, u32, u32) + Send + Sync>;

impl<Platform: ShimPlatform> SharedDrmTable<Platform> {
    pub(crate) fn new(platform: &Platform) -> Self {
        let layout = core::alloc::Layout::new::<SharedDrmRegion<Platform>>();
        let arena = platform.shared_kernel_arena_alloc_bytes(layout);
        let (ptr, shared) = if let Some(ptr) = arena {
            (ptr.cast::<SharedDrmRegion<Platform>>(), true)
        } else {
            line_util_log::error!(
                bytes:% = layout.size();
                "shared drm table: shared kernel arena exhausted; /dev/dri/card0 objects are \
                 visible to this host process only"
            );
            (
                core::ptr::NonNull::new(unsafe { alloc::alloc::alloc_zeroed(layout) })
                    .expect("shared drm table: fallback allocation failed")
                    .cast::<SharedDrmRegion<Platform>>(),
                false,
            )
        };
        Self::new_in(ptr, shared)
    }

    fn new_in(ptr: core::ptr::NonNull<SharedDrmRegion<Platform>>, shared: bool) -> Self {
        unsafe {
            core::ptr::addr_of_mut!((*ptr.as_ptr()).cross_process).write(AtomicBool::new(shared));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).guard).write(line::sync::Mutex::new(()));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).next_buffer_handle).write(AtomicU32::new(1));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).next_fb_id).write(AtomicU32::new(1));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).next_map_offset).write(AtomicU32::new(1));
            for i in 0..SHARED_DRM_BUFFERS {
                core::ptr::addr_of_mut!((*ptr.as_ptr()).buffers[i])
                    .write(SharedDumbBufferSlot::new());
            }
            for i in 0..SHARED_DRM_FRAMEBUFFERS {
                core::ptr::addr_of_mut!((*ptr.as_ptr()).framebuffers[i]).write(SharedFbSlot::new());
            }
            core::ptr::addr_of_mut!((*ptr.as_ptr()).crtc_fb).write(AtomicU32::new(0));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).crtc_mode_set).write(AtomicBool::new(false));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).plane_fb).write(AtomicU32::new(0));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).flip_events).write(core::array::from_fn(
                |_| core::array::from_fn(|_| AtomicU8::new(0)),
            ));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).flip_head).write(AtomicU32::new(0));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).flip_count).write(AtomicU32::new(0));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).next_vblank_sequence).write(AtomicU32::new(0));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).is_master).write(AtomicBool::new(false));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).frame_seq).write(AtomicU64::new(0));
        }
        line_util_log::debug!(
            region_bytes:% = core::alloc::Layout::new::<SharedDrmRegion<Platform>>().size(),
            shared:% = shared;
            "shared drm table: region initialized"
        );
        Self {
            region: unsafe { &*ptr.as_ptr() },
        }
    }

    pub(crate) fn is_shared(&self) -> bool {
        self.region.cross_process.load(Ordering::Acquire)
    }

    fn buffer_slot(&self, gem_handle: u32) -> Option<usize> {
        (0..SHARED_DRM_BUFFERS).find(|i| {
            let slot = &self.region.buffers[*i];
            slot.state.load(Ordering::Acquire) == DRM_SLOT_USED
                && slot.gem_handle.load(Ordering::Acquire) == gem_handle
        })
    }

    fn buffer_slot_by_map_offset(&self, offset: u64) -> Option<usize> {
        (0..SHARED_DRM_BUFFERS).find(|i| {
            let slot = &self.region.buffers[*i];
            slot.state.load(Ordering::Acquire) == DRM_SLOT_USED
                && slot.map_offset.load(Ordering::Acquire) == offset
        })
    }

    fn fb_slot(&self, fb_id: u32) -> Option<usize> {
        (0..SHARED_DRM_FRAMEBUFFERS).find(|i| {
            let slot = &self.region.framebuffers[*i];
            slot.state.load(Ordering::Acquire) == DRM_SLOT_USED
                && slot.fb_id.load(Ordering::Acquire) == fb_id
        })
    }

    fn fb_count(&self) -> usize {
        self.region
            .framebuffers
            .iter()
            .filter(|s| s.state.load(Ordering::Acquire) == DRM_SLOT_USED)
            .count()
    }

    fn reclaim_dead(&self, platform: &Platform) {
        for i in 0..SHARED_DRM_BUFFERS {
            let slot = &self.region.buffers[i];
            let owner = slot.owner_host.load(Ordering::Acquire);
            if owner != 0 && !platform.is_process_alive(owner) {
                slot.state.store(DRM_SLOT_FREE, Ordering::Release);
                slot.set_handle(None);
                slot.map_offset.store(0, Ordering::Release);
                slot.owner_host.store(0, Ordering::Release);
            }
        }
        for i in 0..SHARED_DRM_FRAMEBUFFERS {
            let slot = &self.region.framebuffers[i];
            let owner = slot.owner_host.load(Ordering::Acquire);
            if owner != 0 && !platform.is_process_alive(owner) {
                slot.state.store(DRM_SLOT_FREE, Ordering::Release);
                slot.fb_id.store(0, Ordering::Release);
                slot.owner_host.store(0, Ordering::Release);
            }
        }
    }

    fn claim_buffer(&self, platform: &Platform) -> Option<usize> {
        if let Some(i) = (0..SHARED_DRM_BUFFERS)
            .find(|i| self.region.buffers[*i].state.load(Ordering::Acquire) == DRM_SLOT_FREE)
        {
            return Some(i);
        }
        self.reclaim_dead(platform);
        let i = (0..SHARED_DRM_BUFFERS)
            .find(|i| self.region.buffers[*i].state.load(Ordering::Acquire) == DRM_SLOT_FREE)?;
        Some(i)
    }

    fn claim_fb(&self, platform: &Platform) -> Option<usize> {
        if let Some(i) = (0..SHARED_DRM_FRAMEBUFFERS)
            .find(|i| self.region.framebuffers[*i].state.load(Ordering::Acquire) == DRM_SLOT_FREE)
        {
            return Some(i);
        }
        self.reclaim_dead(platform);
        let i = (0..SHARED_DRM_FRAMEBUFFERS).find(|i| {
            self.region.framebuffers[*i].state.load(Ordering::Acquire) == DRM_SLOT_FREE
        })?;
        Some(i)
    }

    fn map_offset_for(&self, gem_handle: u32) -> Option<u64> {
        let _guard = self.region.guard.lock();
        let i = self.buffer_slot(gem_handle)?;
        let slot = &self.region.buffers[i];
        let existing = slot.map_offset.load(Ordering::Acquire);
        if existing != 0 {
            return Some(existing);
        }
        let fresh = u64::from(self.region.next_map_offset.fetch_add(1, Ordering::Relaxed)) << 12;
        slot.map_offset.store(fresh, Ordering::Release);
        Some(fresh)
    }

    #[allow(
        clippy::cast_possible_truncation,
        reason = "head and count are kept below SHARED_DRM_FLIP_EVENTS, a small constant"
    )]
    fn flip_push(&self, event: &DrmEventVblank) {
        let count = self.region.flip_count.load(Ordering::Acquire) as usize;
        let head = self.region.flip_head.load(Ordering::Acquire) as usize;
        let idx = if count == SHARED_DRM_FLIP_EVENTS {
            let idx = head;
            self.region.flip_head.store(
                ((head + 1) % SHARED_DRM_FLIP_EVENTS) as u32,
                Ordering::Release,
            );
            idx
        } else {
            let idx = (head + count) % SHARED_DRM_FLIP_EVENTS;
            self.region
                .flip_count
                .store((count + 1) as u32, Ordering::Release);
            idx
        };
        let bytes = event.as_bytes();
        for (i, b) in bytes.iter().enumerate() {
            self.region.flip_events[idx][i].store(*b, Ordering::Release);
        }
    }

    #[allow(
        clippy::cast_possible_truncation,
        reason = "head and count are kept below SHARED_DRM_FLIP_EVENTS, a small constant"
    )]
    fn flip_pop(&self) -> Option<[u8; FLIP_EVENT_BYTES]> {
        let count = self.region.flip_count.load(Ordering::Acquire) as usize;
        if count == 0 {
            return None;
        }
        let head = self.region.flip_head.load(Ordering::Acquire) as usize;
        let mut out = [0u8; FLIP_EVENT_BYTES];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = self.region.flip_events[head][i].load(Ordering::Acquire);
        }
        self.region.flip_head.store(
            ((head + 1) % SHARED_DRM_FLIP_EVENTS) as u32,
            Ordering::Release,
        );
        self.region
            .flip_count
            .store((count - 1) as u32, Ordering::Release);
        Some(out)
    }

    pub(crate) fn scanout_snapshot(&self) -> Option<ScanoutSnapshot<Platform>> {
        let _guard = self.region.guard.lock();
        let fb_id = self.region.crtc_fb.load(Ordering::Acquire);
        if fb_id == 0 {
            return None;
        }
        let fb_slot = self.fb_slot(fb_id)?;
        let fb = &self.region.framebuffers[fb_slot];
        let buffer = &self.region.buffers[self.buffer_slot(fb.handle.load(Ordering::Acquire))?];
        Some(ScanoutSnapshot {
            handle: buffer.get_handle()?,
            size: buffer.size.load(Ordering::Acquire),
            width: fb.width.load(Ordering::Acquire),
            height: fb.height.load(Ordering::Acquire),
            pitch: buffer.pitch.load(Ordering::Acquire),
            pixel_format: fb.pixel_format.load(Ordering::Acquire),
            offset: 0,
            seq: self.region.frame_seq.load(Ordering::Acquire),
        })
    }

    pub(crate) fn pop_flip_event_bytes(&self) -> Option<alloc::vec::Vec<u8>> {
        let _guard = self.region.guard.lock();
        let event = self.flip_pop()?;
        let mut bytes = alloc::vec::Vec::with_capacity(FLIP_EVENT_BYTES);
        bytes.extend_from_slice(&event);
        Some(bytes)
    }

    pub(crate) fn has_pending_flip_events(&self) -> bool {
        let _guard = self.region.guard.lock();
        self.region.flip_count.load(Ordering::Acquire) != 0
    }

    #[allow(
        clippy::cast_possible_truncation,
        reason = "guest pointers are u64 but every host target is 64-bit (x64/arm64), so usize holds them"
    )]
    pub(crate) fn get_resources(&self, ptr: UserPtrMut<DrmModeCardRes>) -> Result<u32, Errno> {
        let mut req = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;

        if req.count_connectors > 0 && req.connector_id_ptr != 0 {
            let out = UserPtrMut::<u32>::from_usize(req.connector_id_ptr as usize);
            out.write_at_offset::<Platform>(0, VIRTUAL_CONNECTOR_ID)
                .ok_or(Errno::EFAULT)?;
        }
        if req.count_encoders > 0 && req.encoder_id_ptr != 0 {
            let out = UserPtrMut::<u32>::from_usize(req.encoder_id_ptr as usize);
            out.write_at_offset::<Platform>(0, VIRTUAL_ENCODER_ID)
                .ok_or(Errno::EFAULT)?;
        }
        if req.count_crtcs > 0 && req.crtc_id_ptr != 0 {
            let out = UserPtrMut::<u32>::from_usize(req.crtc_id_ptr as usize);
            out.write_at_offset::<Platform>(0, VIRTUAL_CRTC_ID)
                .ok_or(Errno::EFAULT)?;
        }
        let guard = self.region.guard.lock();
        let fb_count = u32::try_from(self.fb_count()).unwrap_or(u32::MAX);
        if req.count_fbs > 0 && req.fb_id_ptr != 0 {
            let out = UserPtrMut::<u32>::from_usize(req.fb_id_ptr as usize);
            let mut i: u32 = 0;
            for slot in &self.region.framebuffers {
                if i >= req.count_fbs {
                    break;
                }
                if slot.state.load(Ordering::Acquire) != DRM_SLOT_USED {
                    continue;
                }
                out.write_at_offset::<Platform>(
                    isize::try_from(i).map_err(|_| Errno::EINVAL)?,
                    slot.fb_id.load(Ordering::Acquire),
                )
                .ok_or(Errno::EFAULT)?;
                i += 1;
            }
        }
        drop(guard);

        req.count_connectors = 1;
        req.count_encoders = 1;
        req.count_crtcs = 1;
        req.count_fbs = fb_count;
        req.min_width = VIRTUAL_WIDTH;
        req.max_width = VIRTUAL_WIDTH;
        req.min_height = VIRTUAL_HEIGHT;
        req.max_height = VIRTUAL_HEIGHT;
        ptr.write_at_offset::<Platform>(0, req)
            .ok_or(Errno::EFAULT)?;
        Ok(0)
    }

    #[allow(
        clippy::cast_possible_truncation,
        reason = "guest pointers are u64 but every host target is 64-bit (x64/arm64), so usize holds them"
    )]
    pub(crate) fn get_connector(&self, ptr: UserPtrMut<DrmModeGetConnector>) -> Result<u32, Errno> {
        let mut req = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        if req.connector_id != 0 && req.connector_id != VIRTUAL_CONNECTOR_ID {
            return Err(Errno::ENOENT);
        }
        if req.count_encoders > 0 && req.encoders_ptr != 0 {
            let out = UserPtrMut::<u32>::from_usize(req.encoders_ptr as usize);
            out.write_at_offset::<Platform>(0, VIRTUAL_ENCODER_ID)
                .ok_or(Errno::EFAULT)?;
        }
        if req.count_modes > 0 && req.modes_ptr != 0 {
            let out = UserPtrMut::<DrmModeModeinfo>::from_usize(req.modes_ptr as usize);
            out.write_at_offset::<Platform>(0, virtual_mode())
                .ok_or(Errno::EFAULT)?;
        }
        req.count_encoders = 1;
        req.count_modes = 1;
        req.count_props = 0;
        req.connector_id = VIRTUAL_CONNECTOR_ID;
        req.encoder_id = VIRTUAL_ENCODER_ID;
        req.connector_type = DRM_MODE_CONNECTOR_VIRTUAL;
        req.connector_type_id = 1;
        req.connection = 1;
        req.mm_width = 0;
        req.mm_height = 0;
        ptr.write_at_offset::<Platform>(0, req)
            .ok_or(Errno::EFAULT)?;
        Ok(0)
    }

    pub(crate) fn get_encoder(&self, ptr: UserPtrMut<DrmModeGetEncoder>) -> Result<u32, Errno> {
        let mut req = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        if req.encoder_id != 0 && req.encoder_id != VIRTUAL_ENCODER_ID {
            return Err(Errno::ENOENT);
        }
        req.encoder_id = VIRTUAL_ENCODER_ID;
        req.encoder_type = DRM_MODE_ENCODER_VIRTUAL;
        req.crtc_id = VIRTUAL_CRTC_ID;
        req.possible_crtcs = 0b1;
        req.possible_clones = 0;
        ptr.write_at_offset::<Platform>(0, req)
            .ok_or(Errno::EFAULT)?;
        Ok(0)
    }

    pub(crate) fn get_crtc(&self, ptr: UserPtrMut<DrmModeCrtc>) -> Result<u32, Errno> {
        let mut req = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        if req.crtc_id != 0 && req.crtc_id != VIRTUAL_CRTC_ID {
            return Err(Errno::ENOENT);
        }
        let _guard = self.region.guard.lock();
        req.crtc_id = VIRTUAL_CRTC_ID;
        req.fb_id = self.region.crtc_fb.load(Ordering::Acquire);
        req.x = 0;
        req.y = 0;
        req.gamma_size = 0;
        if self.region.crtc_mode_set.load(Ordering::Acquire) {
            req.mode_valid = 1;
            req.mode = virtual_mode();
        } else {
            req.mode_valid = 0;
        }
        ptr.write_at_offset::<Platform>(0, req)
            .ok_or(Errno::EFAULT)?;
        Ok(0)
    }

    pub(crate) fn set_crtc(
        &self,
        platform: &Platform,
        local: &DrmFlipLocal<Platform>,
        ptr: UserPtr<DrmModeCrtc>,
    ) -> Result<u32, Errno> {
        let req = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        if req.crtc_id != VIRTUAL_CRTC_ID {
            return Err(Errno::ENOENT);
        }
        {
            let _guard = self.region.guard.lock();
            if req.fb_id != 0 && self.fb_slot(req.fb_id).is_none() {
                return Err(Errno::ENOENT);
            }
        }
        if req.mode_valid != 0
            && (u32::from(req.mode.hdisplay) != VIRTUAL_WIDTH
                || u32::from(req.mode.vdisplay) != VIRTUAL_HEIGHT)
        {
            line_util_log::error!(
                requested_hdisplay:? = req.mode.hdisplay,
                requested_vdisplay:? = req.mode.vdisplay,
                advertised_width:% = VIRTUAL_WIDTH,
                advertised_height:% = VIRTUAL_HEIGHT;
                "drm-ioctl: SETCRTC rejected -- requested mode does not match the device's one advertised mode"
            );
            return Err(Errno::EINVAL);
        }
        let attached_fb = {
            let _guard = self.region.guard.lock();
            self.region.crtc_fb.store(
                if req.fb_id == 0 { 0 } else { req.fb_id },
                Ordering::Release,
            );
            if req.mode_valid != 0 {
                self.region.crtc_mode_set.store(true, Ordering::Release);
            } else if req.fb_id == 0 {
                self.region.crtc_mode_set.store(false, Ordering::Release);
            }
            self.region.crtc_fb.load(Ordering::Acquire)
        };
        if attached_fb != 0 {
            self.notify_flip_callback(platform, local, attached_fb);
        }
        Ok(0)
    }

    fn notify_flip_callback(
        &self,
        platform: &Platform,
        local: &DrmFlipLocal<Platform>,
        fb_id: u32,
    ) {
        self.region.frame_seq.fetch_add(1, Ordering::Release);
        let callback_count = local.callbacks.lock().len();
        if callback_count == 0 {
            return;
        }
        let Some((handle, size, width, height, pitch, pixel_format)) = ({
            let _guard = self.region.guard.lock();
            self.fb_slot(fb_id).and_then(|fb_i| {
                let fb = &self.region.framebuffers[fb_i];
                let Some(b_i) = self.buffer_slot(fb.handle.load(Ordering::Acquire)) else {
                    line_util_log::warn!(
                        fb_id:? = fb_id, handle:? = fb.handle.load(Ordering::Acquire);
                        "drm-ioctl: framebuffer references a destroyed dumb buffer, skipping flip"
                    );
                    return None;
                };
                let buffer = &self.region.buffers[b_i];
                buffer.get_handle().map(|handle| {
                    (
                        handle,
                        buffer.size.load(Ordering::Acquire),
                        fb.width.load(Ordering::Acquire),
                        fb.height.load(Ordering::Acquire),
                        buffer.pitch.load(Ordering::Acquire),
                        fb.pixel_format.load(Ordering::Acquire),
                    )
                })
            })
        }) else {
            return;
        };
        if let Ok(mapped_ptr) = platform.map_shared_memory(
            handle,
            0..size,
            line::platform::page_mgmt::MemoryRegionPermissions::READ,
            line::platform::page_mgmt::FixedAddressBehavior::Hint,
        ) {
            let addr = mapped_ptr.as_usize();
            let bytes = unsafe { core::slice::from_raw_parts(addr as *const u8, size) };
            for callback in local.callbacks.lock().iter() {
                callback(bytes, width, height, pitch, pixel_format);
            }
            let _ = unsafe { platform.unmap_shared_memory(addr..addr + size) };
        }
    }

    #[allow(
        clippy::cast_possible_truncation,
        reason = "guest pointers are u64 but every host target is 64-bit (x64/arm64), so usize holds them"
    )]
    pub(crate) fn get_plane_resources(
        &self,
        ptr: UserPtrMut<DrmModeGetPlaneRes>,
    ) -> Result<u32, Errno> {
        let mut req = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        if req.count_planes > 0 && req.plane_id_ptr != 0 {
            let out = UserPtrMut::<u32>::from_usize(req.plane_id_ptr as usize);
            out.write_at_offset::<Platform>(0, VIRTUAL_PLANE_ID)
                .ok_or(Errno::EFAULT)?;
        }
        req.count_planes = 1;
        ptr.write_at_offset::<Platform>(0, req)
            .ok_or(Errno::EFAULT)?;
        Ok(0)
    }

    #[allow(
        clippy::cast_possible_truncation,
        reason = "guest pointers are u64 but every host target is 64-bit (x64/arm64), so usize holds them"
    )]
    pub(crate) fn get_plane(&self, ptr: UserPtrMut<DrmModeGetPlane>) -> Result<u32, Errno> {
        let mut req = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        if req.plane_id != 0 && req.plane_id != VIRTUAL_PLANE_ID {
            return Err(Errno::ENOENT);
        }
        if req.count_format_types > 0 && req.format_type_ptr != 0 {
            let out = UserPtrMut::<u32>::from_usize(req.format_type_ptr as usize);
            out.write_at_offset::<Platform>(0, DRM_FORMAT_XRGB8888)
                .ok_or(Errno::EFAULT)?;
        }
        let _guard = self.region.guard.lock();
        let plane_fb = self.region.plane_fb.load(Ordering::Acquire);
        req.plane_id = VIRTUAL_PLANE_ID;
        req.crtc_id = if plane_fb == 0 { 0 } else { VIRTUAL_CRTC_ID };
        req.fb_id = plane_fb;
        req.possible_crtcs = 0b1;
        req.gamma_size = 0;
        req.count_format_types = 1;
        ptr.write_at_offset::<Platform>(0, req)
            .ok_or(Errno::EFAULT)?;
        Ok(0)
    }

    pub(crate) fn set_plane(&self, ptr: UserPtr<DrmModeSetPlane>) -> Result<u32, Errno> {
        let req = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        if req.plane_id != VIRTUAL_PLANE_ID {
            return Err(Errno::ENOENT);
        }
        let _guard = self.region.guard.lock();
        if req.fb_id == 0 {
            self.region.plane_fb.store(0, Ordering::Release);
            return Ok(0);
        }
        if req.crtc_id != VIRTUAL_CRTC_ID {
            return Err(Errno::ENOENT);
        }
        if self.fb_slot(req.fb_id).is_none() {
            return Err(Errno::ENOENT);
        }
        self.region.plane_fb.store(req.fb_id, Ordering::Release);
        Ok(0)
    }

    pub(crate) fn version(&self, ptr: UserPtrMut<DrmVersion>) -> Result<u32, Errno> {
        const NAME: &[u8] = b"line";
        const DATE: &[u8] = b"20260101";
        const DESC: &[u8] = b"line virtual DRM/KMS device";

        #[allow(
            clippy::cast_possible_truncation,
            reason = "guest pointers and lengths are u64 but every host target is 64-bit (x64/arm64)"
        )]
        fn fill_field<Platform: ShimPlatform>(
            user_ptr: u64,
            user_len: u64,
            value: &[u8],
        ) -> Result<u64, Errno> {
            if user_len > 0 && user_ptr != 0 {
                let n = (user_len as usize).min(value.len());
                let out = UserPtrMut::<u8>::from_usize(user_ptr as usize);
                out.write_slice_at_offset::<Platform>(0, &value[..n])
                    .ok_or(Errno::EFAULT)?;
            }
            Ok(value.len() as u64)
        }

        let mut req = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        req.version_major = 1;
        req.version_minor = 0;
        req.version_patchlevel = 0;
        req.name_len = fill_field::<Platform>(req.name, req.name_len, NAME)?;
        req.date_len = fill_field::<Platform>(req.date, req.date_len, DATE)?;
        req.desc_len = fill_field::<Platform>(req.desc, req.desc_len, DESC)?;
        ptr.write_at_offset::<Platform>(0, req)
            .ok_or(Errno::EFAULT)?;
        Ok(0)
    }

    pub(crate) fn get_cap(&self, ptr: UserPtrMut<DrmGetCap>) -> Result<u32, Errno> {
        let mut req = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        req.value = if req.capability == DRM_CAP_DUMB_BUFFER
            || req.capability == DRM_CAP_TIMESTAMP_MONOTONIC
            || req.capability == DRM_CAP_CRTC_IN_VBLANK_EVENT
        {
            1
        } else if req.capability == DRM_CAP_CURSOR_WIDTH || req.capability == DRM_CAP_CURSOR_HEIGHT
        {
            64
        } else if req.capability == DRM_CAP_PRIME {
            DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT
        } else {
            0
        };
        ptr.write_at_offset::<Platform>(0, req)
            .ok_or(Errno::EFAULT)?;
        Ok(0)
    }

    pub(crate) fn set_client_cap(&self, ptr: UserPtr<DrmSetClientCap>) -> Result<u32, Errno> {
        let req = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        match req.capability {
            DRM_CLIENT_CAP_UNIVERSAL_PLANES => Ok(0),
            _ => Err(Errno::EINVAL),
        }
    }

    #[allow(clippy::unnecessary_wraps)]
    pub(crate) fn set_master(&self) -> Result<u32, Errno> {
        self.region.is_master.store(true, Ordering::Relaxed);
        Ok(0)
    }

    #[allow(clippy::unnecessary_wraps)]
    pub(crate) fn drop_master(&self) -> Result<u32, Errno> {
        self.region.is_master.store(false, Ordering::Relaxed);
        Ok(0)
    }

    #[allow(clippy::unnecessary_wraps)]
    pub(crate) fn get_magic(&self, ptr: UserPtrMut<DrmAuth>) -> Result<u32, Errno> {
        ptr.write_at_offset::<Platform>(
            0,
            DrmAuth {
                magic: DRM_AUTH_MAGIC_VALUE,
            },
        )
        .ok_or(Errno::EFAULT)?;
        Ok(0)
    }

    #[allow(clippy::unnecessary_wraps)]
    pub(crate) fn auth_magic(&self, _ptr: UserPtr<DrmAuth>) -> Result<u32, Errno> {
        Ok(0)
    }

    #[allow(
        clippy::cast_possible_truncation,
        reason = "guest pointers are u64 but every host target is 64-bit (x64/arm64), so usize holds them"
    )]
    pub(crate) fn obj_get_properties(
        &self,
        ptr: UserPtrMut<DrmModeObjGetProperties>,
    ) -> Result<u32, Errno> {
        let mut req = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        if req.obj_type == DRM_MODE_OBJECT_PLANE
            || (req.obj_type == 0 && req.obj_id == VIRTUAL_PLANE_ID)
        {
            if req.obj_id != VIRTUAL_PLANE_ID {
                return Err(Errno::ENOENT);
            }
            if req.count_props > 0 && req.props_ptr != 0 && req.prop_values_ptr != 0 {
                UserPtrMut::<u32>::from_usize(req.props_ptr as usize)
                    .write_at_offset::<Platform>(0, VIRTUAL_PLANE_TYPE_PROP_ID)
                    .ok_or(Errno::EFAULT)?;
                UserPtrMut::<u64>::from_usize(req.prop_values_ptr as usize)
                    .write_at_offset::<Platform>(0, VIRTUAL_PLANE_TYPE_VALUE)
                    .ok_or(Errno::EFAULT)?;
            }
            req.count_props = 1;
            ptr.write_at_offset::<Platform>(0, req)
                .ok_or(Errno::EFAULT)?;
            return Ok(0);
        }
        if req.obj_type == DRM_MODE_OBJECT_CONNECTOR
            || (req.obj_type == 0 && req.obj_id == VIRTUAL_CONNECTOR_ID)
        {
            if req.obj_id != VIRTUAL_CONNECTOR_ID {
                return Err(Errno::ENOENT);
            }
            if req.count_props > 0 && req.props_ptr != 0 && req.prop_values_ptr != 0 {
                let props = UserPtrMut::<u32>::from_usize(req.props_ptr as usize);
                let values = UserPtrMut::<u64>::from_usize(req.prop_values_ptr as usize);
                props
                    .write_at_offset::<Platform>(0, VIRTUAL_CONNECTOR_DPMS_PROP_ID)
                    .ok_or(Errno::EFAULT)?;
                values
                    .write_at_offset::<Platform>(0, VIRTUAL_CONNECTOR_DPMS_VALUE)
                    .ok_or(Errno::EFAULT)?;
                props
                    .write_at_offset::<Platform>(1, VIRTUAL_CONNECTOR_EDID_PROP_ID)
                    .ok_or(Errno::EFAULT)?;
                values
                    .write_at_offset::<Platform>(1, u64::from(VIRTUAL_CONNECTOR_EDID_BLOB_ID))
                    .ok_or(Errno::EFAULT)?;
            }
            req.count_props = 2;
            ptr.write_at_offset::<Platform>(0, req)
                .ok_or(Errno::EFAULT)?;
            return Ok(0);
        }
        req.count_props = 0;
        ptr.write_at_offset::<Platform>(0, req)
            .ok_or(Errno::EFAULT)?;
        Ok(0)
    }

    #[allow(clippy::unnecessary_wraps)]
    pub(crate) fn connector_set_property(
        &self,
        ptr: UserPtr<DrmModeConnectorSetProperty>,
    ) -> Result<u32, Errno> {
        let req = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        if req.connector_id != VIRTUAL_CONNECTOR_ID {
            return Err(Errno::ENOENT);
        }
        if req.prop_id != VIRTUAL_CONNECTOR_DPMS_PROP_ID {
            return Err(Errno::ENOENT);
        }
        Ok(0)
    }

    #[allow(clippy::unnecessary_wraps)]
    pub(crate) fn obj_set_property(
        &self,
        ptr: UserPtr<DrmModeObjSetProperty>,
    ) -> Result<u32, Errno> {
        let req = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        if req.obj_type != DRM_MODE_OBJECT_CONNECTOR || req.obj_id != VIRTUAL_CONNECTOR_ID {
            return Err(Errno::ENOENT);
        }
        if req.prop_id != VIRTUAL_CONNECTOR_DPMS_PROP_ID {
            return Err(Errno::ENOENT);
        }
        Ok(0)
    }

    #[allow(
        clippy::cast_possible_truncation,
        reason = "guest pointers are u64 but every host target is 64-bit (x64/arm64); the EDID blob is a small constant"
    )]
    pub(crate) fn get_prop_blob(&self, ptr: UserPtrMut<DrmModeGetBlob>) -> Result<u32, Errno> {
        let mut req = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        if req.blob_id != VIRTUAL_CONNECTOR_EDID_BLOB_ID {
            return Err(Errno::ENOENT);
        }
        if req.length > 0 && req.data != 0 {
            let len = core::cmp::min(req.length as usize, VIRTUAL_EDID_BLOB.len());
            let dest = UserPtrMut::<u8>::from_usize(req.data as usize);
            for (i, byte) in VIRTUAL_EDID_BLOB[..len].iter().enumerate() {
                let index = isize::try_from(i).map_err(|_| Errno::EINVAL)?;
                dest.write_at_offset::<Platform>(index, *byte)
                    .ok_or(Errno::EFAULT)?;
            }
        }
        req.length = VIRTUAL_EDID_BLOB.len() as u32;
        ptr.write_at_offset::<Platform>(0, req)
            .ok_or(Errno::EFAULT)?;
        Ok(0)
    }

    #[allow(
        clippy::cast_possible_truncation,
        reason = "guest pointers are u64 but every host target is 64-bit (x64/arm64), so usize holds them"
    )]
    pub(crate) fn get_property(&self, ptr: UserPtrMut<DrmModeGetProperty>) -> Result<u32, Errno> {
        const NAME: &[u8] = b"type";
        let mut req = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        if req.prop_id == VIRTUAL_CONNECTOR_DPMS_PROP_ID {
            const NAME: &[u8] = b"DPMS";
            req.name = [0u8; 32];
            req.name[..NAME.len()].copy_from_slice(NAME);
            req.flags = DRM_MODE_PROP_ENUM;
            if req.count_values > 0 && req.values_ptr != 0 {
                UserPtrMut::<u64>::from_usize(req.values_ptr as usize)
                    .write_at_offset::<Platform>(0, VIRTUAL_CONNECTOR_DPMS_VALUE)
                    .ok_or(Errno::EFAULT)?;
            }
            if req.count_enum_blobs > 0 && req.enum_blob_ptr != 0 {
                const ENUM_NAME: &[u8] = b"On";
                let mut name = [0u8; 32];
                name[..ENUM_NAME.len()].copy_from_slice(ENUM_NAME);
                UserPtrMut::<DrmModePropertyEnum>::from_usize(req.enum_blob_ptr as usize)
                    .write_at_offset::<Platform>(
                        0,
                        DrmModePropertyEnum {
                            value: VIRTUAL_CONNECTOR_DPMS_VALUE,
                            name,
                        },
                    )
                    .ok_or(Errno::EFAULT)?;
            }
            req.count_values = 1;
            req.count_enum_blobs = 1;
            ptr.write_at_offset::<Platform>(0, req)
                .ok_or(Errno::EFAULT)?;
            return Ok(0);
        }
        if req.prop_id == VIRTUAL_CONNECTOR_EDID_PROP_ID {
            const NAME: &[u8] = b"EDID";
            req.name = [0u8; 32];
            req.name[..NAME.len()].copy_from_slice(NAME);
            req.flags = DRM_MODE_PROP_BLOB;
            if req.count_values > 0 && req.values_ptr != 0 {
                UserPtrMut::<u64>::from_usize(req.values_ptr as usize)
                    .write_at_offset::<Platform>(0, u64::from(VIRTUAL_CONNECTOR_EDID_BLOB_ID))
                    .ok_or(Errno::EFAULT)?;
            }
            req.count_values = 1;
            req.count_enum_blobs = 0;
            ptr.write_at_offset::<Platform>(0, req)
                .ok_or(Errno::EFAULT)?;
            return Ok(0);
        }
        if req.prop_id != VIRTUAL_PLANE_TYPE_PROP_ID {
            return Err(Errno::ENOENT);
        }
        req.name = [0u8; 32];
        req.name[..NAME.len()].copy_from_slice(NAME);
        req.flags = DRM_MODE_PROP_ENUM;
        if req.count_values > 0 && req.values_ptr != 0 {
            UserPtrMut::<u64>::from_usize(req.values_ptr as usize)
                .write_at_offset::<Platform>(0, VIRTUAL_PLANE_TYPE_VALUE)
                .ok_or(Errno::EFAULT)?;
        }
        if req.count_enum_blobs > 0 && req.enum_blob_ptr != 0 {
            const ENUM_NAME: &[u8] = b"Primary";
            let mut name = [0u8; 32];
            name[..ENUM_NAME.len()].copy_from_slice(ENUM_NAME);
            UserPtrMut::<DrmModePropertyEnum>::from_usize(req.enum_blob_ptr as usize)
                .write_at_offset::<Platform>(
                    0,
                    DrmModePropertyEnum {
                        value: VIRTUAL_PLANE_TYPE_VALUE,
                        name,
                    },
                )
                .ok_or(Errno::EFAULT)?;
        }
        req.count_values = 1;
        req.count_enum_blobs = 1;
        ptr.write_at_offset::<Platform>(0, req)
            .ok_or(Errno::EFAULT)?;
        Ok(0)
    }

    pub(crate) fn create_dumb(
        &self,
        platform: &Platform,
        ptr: UserPtrMut<DrmModeCreateDumb>,
    ) -> Result<u32, Errno> {
        let mut req = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        if req.width == 0 || req.height == 0 || req.bpp == 0 || req.flags != 0 {
            line_util_log::warn!(
                width:? = req.width, height:? = req.height, bpp:? = req.bpp, flags:? = req.flags;
                "drm-ioctl: CREATE_DUMB rejected"
            );
            return Err(Errno::EINVAL);
        }
        let bytes_per_pixel = req.bpp.div_ceil(8);
        let Some(pitch) = req.width.checked_mul(bytes_per_pixel) else {
            return Err(Errno::EINVAL);
        };
        let Some(size) = u64::from(pitch).checked_mul(u64::from(req.height)) else {
            return Err(Errno::EINVAL);
        };
        let Ok(size_usize) = usize::try_from(size) else {
            return Err(Errno::ENOMEM);
        };
        let page_aligned_size = size_usize.next_multiple_of(PAGE_SIZE);
        let shared_handle = platform
            .create_shared_memory(page_aligned_size)
            .map_err(|_| Errno::ENOMEM)?;
        let guard = self.region.guard.lock();
        let handle = self
            .region
            .next_buffer_handle
            .fetch_add(1, Ordering::Relaxed);
        let owner = platform.current_host_pid();
        let Some(i) = self.claim_buffer(platform) else {
            drop(guard);
            let _ = platform.close_shared_memory(shared_handle);
            line_util_log::error!(
                capacity:% = SHARED_DRM_BUFFERS, cross_process:% = self.is_shared();
                "drm-ioctl: CREATE_DUMB refused -- shared drm buffer table full"
            );
            return Err(Errno::ENOMEM);
        };
        let slot = &self.region.buffers[i];
        slot.gem_handle.store(handle, Ordering::Release);
        slot.width.store(req.width, Ordering::Release);
        slot.height.store(req.height, Ordering::Release);
        slot.bpp.store(req.bpp, Ordering::Release);
        slot.pitch.store(pitch, Ordering::Release);
        slot.size.store(size_usize, Ordering::Release);
        slot.set_handle(Some(shared_handle));
        slot.map_offset.store(0, Ordering::Release);
        slot.owner_host.store(owner, Ordering::Release);
        slot.state.store(DRM_SLOT_USED, Ordering::Release);
        drop(guard);
        req.handle = handle;
        req.pitch = pitch;
        req.size = size;
        ptr.write_at_offset::<Platform>(0, req)
            .ok_or(Errno::EFAULT)?;
        Ok(0)
    }

    pub(crate) fn map_dumb(&self, ptr: UserPtrMut<DrmModeMapDumb>) -> Result<u32, Errno> {
        let mut req = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        let offset = self.map_offset_for(req.handle).ok_or(Errno::ENOENT)?;
        req.offset = offset;
        ptr.write_at_offset::<Platform>(0, req)
            .ok_or(Errno::EFAULT)?;
        Ok(0)
    }

    pub(crate) fn prime_export_offset(&self, handle: u32) -> Result<u64, Errno> {
        self.map_offset_for(handle).ok_or(Errno::ENOENT)
    }

    pub(crate) fn destroy_dumb(
        &self,
        platform: &Platform,
        ptr: UserPtr<DrmModeDestroyDumb>,
    ) -> Result<u32, Errno> {
        let req = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        let guard = self.region.guard.lock();
        let Some(i) = self.buffer_slot(req.handle) else {
            return Err(Errno::ENOENT);
        };
        let slot = &self.region.buffers[i];
        let taken = slot.get_handle();
        slot.state.store(DRM_SLOT_FREE, Ordering::Release);
        slot.set_handle(None);
        slot.map_offset.store(0, Ordering::Release);
        slot.owner_host.store(0, Ordering::Release);
        drop(guard);
        let Some(buffer) = taken else {
            return Err(Errno::ENOENT);
        };
        let _ = platform.close_shared_memory(buffer);
        Ok(0)
    }

    pub(crate) fn add_fb(
        &self,
        platform: &Platform,
        ptr: UserPtrMut<DrmModeFbCmd>,
    ) -> Result<u32, Errno> {
        let mut req = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        if req.bpp != 32 || req.depth != 24 {
            return Err(Errno::EINVAL);
        }
        let handle = req.handle;
        {
            let _guard = self.region.guard.lock();
            if self.buffer_slot(handle).is_none() {
                return Err(Errno::ENOENT);
            }
        }
        let guard = self.region.guard.lock();
        let fb_id = self.region.next_fb_id.fetch_add(1, Ordering::Relaxed);
        let owner = platform.current_host_pid();
        let Some(i) = self.claim_fb(platform) else {
            line_util_log::error!(
                capacity:% = SHARED_DRM_FRAMEBUFFERS, cross_process:% = self.is_shared();
                "drm-ioctl: ADDFB (v1) refused -- shared drm framebuffer table full"
            );
            return Err(Errno::ENOMEM);
        };
        let slot = &self.region.framebuffers[i];
        slot.fb_id.store(fb_id, Ordering::Release);
        slot.width.store(req.width, Ordering::Release);
        slot.height.store(req.height, Ordering::Release);
        slot.pixel_format
            .store(DRM_FORMAT_XRGB8888, Ordering::Release);
        slot.handle.store(handle, Ordering::Release);
        slot.owner_host.store(owner, Ordering::Release);
        slot.state.store(DRM_SLOT_USED, Ordering::Release);
        drop(guard);
        req.fb_id = fb_id;
        ptr.write_at_offset::<Platform>(0, req)
            .ok_or(Errno::EFAULT)?;
        Ok(0)
    }

    pub(crate) fn add_fb2(
        &self,
        platform: &Platform,
        ptr: UserPtrMut<DrmModeFbCmd2>,
    ) -> Result<u32, Errno> {
        let mut req = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        if req.handles[1] != 0 || req.handles[2] != 0 || req.handles[3] != 0 {
            return Err(Errno::EINVAL);
        }
        let handle = req.handles[0];
        {
            let _guard = self.region.guard.lock();
            if self.buffer_slot(handle).is_none() {
                return Err(Errno::ENOENT);
            }
        }
        let guard = self.region.guard.lock();
        let fb_id = self.region.next_fb_id.fetch_add(1, Ordering::Relaxed);
        let owner = platform.current_host_pid();
        let Some(i) = self.claim_fb(platform) else {
            line_util_log::error!(
                capacity:% = SHARED_DRM_FRAMEBUFFERS, cross_process:% = self.is_shared();
                "drm-ioctl: ADDFB2 refused -- shared drm framebuffer table full"
            );
            return Err(Errno::ENOMEM);
        };
        let slot = &self.region.framebuffers[i];
        slot.fb_id.store(fb_id, Ordering::Release);
        slot.width.store(req.width, Ordering::Release);
        slot.height.store(req.height, Ordering::Release);
        slot.pixel_format.store(req.pixel_format, Ordering::Release);
        slot.handle.store(handle, Ordering::Release);
        slot.owner_host.store(owner, Ordering::Release);
        slot.state.store(DRM_SLOT_USED, Ordering::Release);
        drop(guard);
        req.fb_id = fb_id;
        ptr.write_at_offset::<Platform>(0, req)
            .ok_or(Errno::EFAULT)?;
        Ok(0)
    }

    pub(crate) fn dirty_fb(
        &self,
        platform: &Platform,
        local: &DrmFlipLocal<Platform>,
        ptr: UserPtr<DrmModeFbDirtyCmd>,
    ) -> Result<u32, Errno> {
        let req = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        {
            let _guard = self.region.guard.lock();
            if self.fb_slot(req.fb_id).is_none() {
                return Err(Errno::ENOENT);
            }
        }
        self.notify_flip_callback(platform, local, req.fb_id);
        Ok(0)
    }

    #[allow(
        clippy::cast_possible_truncation,
        clippy::similar_names,
        reason = "size_of a fixed-size event struct fits u32; tv_sec/tv_usec mirror the kernel's timeval field names"
    )]
    pub(crate) fn page_flip(
        &self,
        platform: &Platform,
        local: &DrmFlipLocal<Platform>,
        boot_time: &<Platform as line::platform::TimeProvider>::Instant,
        ptr: UserPtr<DrmModeCrtcPageFlip>,
    ) -> Result<u32, Errno> {
        let req = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        if req.crtc_id != VIRTUAL_CRTC_ID {
            return Err(Errno::ENOENT);
        }
        {
            let _guard = self.region.guard.lock();
            if self.fb_slot(req.fb_id).is_none() {
                return Err(Errno::ENOENT);
            }
            self.region.crtc_fb.store(req.fb_id, Ordering::Release);
        }
        self.notify_flip_callback(platform, local, req.fb_id);
        if req.flags & DRM_MODE_PAGE_FLIP_EVENT != 0 {
            let sequence = self
                .region
                .next_vblank_sequence
                .fetch_add(1, Ordering::Relaxed);
            let elapsed = platform.now().duration_since(boot_time);
            #[allow(
                clippy::cast_possible_truncation,
                reason = "a guest uptime that overflows u32 seconds (~136 years) is not a real scenario"
            )]
            let tv_sec = elapsed.as_secs() as u32;
            let tv_usec = elapsed.subsec_micros();
            let event = DrmEventVblank {
                base: DrmEvent {
                    r#type: DRM_EVENT_FLIP_COMPLETE,
                    length: size_of::<DrmEventVblank>() as u32,
                },
                user_data: req.user_data,
                tv_sec,
                tv_usec,
                sequence,
                crtc_id: VIRTUAL_CRTC_ID,
            };
            {
                let _guard = self.region.guard.lock();
                self.flip_push(&event);
            }
            local.pollee.notify_observers(Events::IN);
        }
        Ok(0)
    }

    pub(crate) fn lookup_by_map_offset(
        &self,
        offset: u64,
    ) -> Option<(Platform::SharedMemoryHandle, usize)> {
        let _guard = self.region.guard.lock();
        let i = self.buffer_slot_by_map_offset(offset)?;
        let slot = &self.region.buffers[i];
        Some((slot.get_handle()?, slot.size.load(Ordering::Acquire)))
    }

    pub(crate) fn lookup_handle_by_map_offset(&self, offset: u64) -> Option<u32> {
        let _guard = self.region.guard.lock();
        let i = self.buffer_slot_by_map_offset(offset)?;
        Some(self.region.buffers[i].gem_handle.load(Ordering::Acquire))
    }

    pub(crate) fn gem_close(&self, handle: u32) -> Result<u32, Errno> {
        let _guard = self.region.guard.lock();
        if self.buffer_slot(handle).is_some() {
            Ok(0)
        } else {
            Err(Errno::ENOENT)
        }
    }
}

impl<Platform: ShimPlatform> DrmFlipLocal<Platform> {
    pub(crate) fn new() -> Self {
        Self {
            callbacks: line::sync::Mutex::new(alloc::vec::Vec::new()),
            pollee: Pollee::new(),
        }
    }

    pub fn add_flip_callback(
        &self,
        callback: impl Fn(&[u8], u32, u32, u32, u32) + Send + Sync + 'static,
    ) {
        self.callbacks
            .lock()
            .push(alloc::boxed::Box::new(callback) as DrmFlipCallback);
    }

    pub(crate) fn register_flip_observer(
        &self,
        observer: alloc::sync::Weak<dyn line::event::observer::Observer<Events>>,
    ) {
        self.pollee.register_observer(observer, Events::IN);
    }
}
