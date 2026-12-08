use alloc::collections::{BTreeMap, BTreeSet};
use line::{
    mm::linux::{MappingError, PAGE_SIZE, PageRange},
    platform::{
        PageManagementProvider, RawConstPointer, RawMutPointer,
        page_mgmt::{FixedAddressBehavior, MemoryRegionPermissions, SharedMemoryError},
    },
};
use line_common_linux::{MRemapFlags, MapFlags, ProtFlags, errno::Errno};

use crate::ShimFS;
use crate::ShimPlatform;
use crate::Task;
use crate::UserPtrMut;
use line::utils::TruncateExt as _;
#[cfg(target_arch = "x86_64")]
use object::elf::{ET_DYN, FileHeader64, PT_LOAD, ProgramHeader64};
#[cfg(target_arch = "x86_64")]
use object::endian::LittleEndian;

static COW_MMAP_ENABLED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

pub fn set_cow_mmap_enabled(enabled: bool) {
    COW_MMAP_ENABLED.store(enabled, core::sync::atomic::Ordering::Relaxed);
}

fn cow_mmap_enabled() -> bool {
    COW_MMAP_ENABLED.load(core::sync::atomic::Ordering::Relaxed)
}

#[derive(Clone, Copy)]
pub(crate) struct SysvShmSegment {
    size: usize,
    key: i32,
    attaches: usize,
    removed: bool,
    uid: u32,
    gid: u32,
    mode: u32,
}

pub(crate) const MAX_SYSV_SHM_SEGMENTS: usize = 4096;

#[derive(Clone, Copy)]
struct ShmSlot {
    shmid: i32,
    segment: SysvShmSegment,
}

pub(crate) struct SysvShmTable {
    slots: [Option<ShmSlot>; MAX_SYSV_SHM_SEGMENTS],
}

impl SysvShmTable {
    #[allow(
        clippy::large_stack_arrays,
        reason = "the SysV segment table is a fixed inline array of MAX_SYSV_SHM_SEGMENTS slots by design"
    )]
    pub(crate) fn new() -> Self {
        Self {
            slots: [None; MAX_SYSV_SHM_SEGMENTS],
        }
    }

    fn index_of_id(&self, shmid: i32) -> Option<usize> {
        self.slots
            .iter()
            .position(|slot| matches!(slot, Some(s) if s.shmid == shmid))
    }

    fn index_of_key(&self, key: i32) -> Option<usize> {
        self.slots
            .iter()
            .position(|slot| matches!(slot, Some(s) if s.segment.key == key && !s.segment.removed))
    }

    fn get_mut(&mut self, shmid: i32) -> Option<&mut SysvShmSegment> {
        let i = self.index_of_id(shmid)?;
        Some(&mut self.slots[i].as_mut().unwrap().segment)
    }

    pub(crate) fn record_inherited_attachments(&mut self, shmids: impl Iterator<Item = i32>) {
        for shmid in shmids {
            if let Some(seg) = self.get_mut(shmid) {
                seg.attaches = seg.attaches.saturating_add(1);
            }
        }
    }

    fn remove(&mut self, shmid: i32) {
        if let Some(i) = self.index_of_id(shmid) {
            self.slots[i] = None;
        }
    }

    fn insert(&mut self, shmid: i32, segment: SysvShmSegment) -> Result<(), Errno> {
        let free = self
            .slots
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::ENOSPC)?;
        self.slots[free] = Some(ShmSlot { shmid, segment });
        Ok(())
    }
}

fn sysv_shm_object_name(shmid: i32) -> alloc::string::String {
    alloc::format!("line_sysvshm_{shmid}")
}

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    fn ensure_sysv_shm_backing(&self, shmid: i32, size: usize) -> Result<(), Errno> {
        let name = sysv_shm_object_name(shmid);
        match self
            .global
            .platform
            .create_file_backed_named_shared_memory(&name, size)
        {
            Ok(handle) => {
                let _ = self.global.platform.close_shared_memory(handle);
                Ok(())
            }
            Err(SharedMemoryError::UnsupportedByPlatform) => Ok(()),
            Err(_) => {
                line_util_log::error!(
                    shmid:% = shmid, size:% = size;
                    "sysv shm: backing store could not be created"
                );
                Err(Errno::ENOMEM)
            }
        }
    }

    fn release_sysv_shm_backing(&self, shmid: i32) {
        let name = sysv_shm_object_name(shmid);
        let _ = self
            .global
            .platform
            .delete_file_backed_named_shared_memory(&name);
    }

    pub(crate) fn sys_shmget(&self, key: i32, size: usize, shmflg: i32) -> Result<usize, Errno> {
        const IPC_PRIVATE: i32 = 0;
        const IPC_CREAT: i32 = 0o1000;
        const IPC_EXCL: i32 = 0o2000;

        let mut table = self.global.sysv_shm.lock();

        if key != IPC_PRIVATE
            && let Some(existing_idx) = table.index_of_key(key)
        {
            if shmflg & (IPC_CREAT | IPC_EXCL) == (IPC_CREAT | IPC_EXCL) {
                return Err(Errno::EEXIST);
            }
            let existing_slot = table.slots[existing_idx]
                .as_ref()
                .expect("index_of_key only ever returns an occupied slot");
            if size > existing_slot.segment.size {
                return Err(Errno::EINVAL);
            }
            return Ok(usize::try_from(existing_slot.shmid).unwrap());
        }

        if key != IPC_PRIVATE && shmflg & IPC_CREAT == 0 {
            return Err(Errno::ENOENT);
        }
        if size == 0 {
            return Err(Errno::EINVAL);
        }

        let page = line::mm::linux::PAGE_SIZE;
        let rounded = size.checked_next_multiple_of(page).ok_or(Errno::EINVAL)?;

        let shmid = self
            .global
            .next_shmid
            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        table
            .insert(
                shmid,
                SysvShmSegment {
                    size: rounded,
                    key,
                    attaches: 0,
                    removed: false,
                    uid: self.creds().euid,
                    gid: self.creds().egid,
                    mode: u32::try_from(shmflg & 0o777).unwrap_or(0o600),
                },
            )
            .map_err(|_| Errno::ENOMEM)?;
        drop(table);
        if let Err(err) = self.ensure_sysv_shm_backing(shmid, rounded) {
            self.global.sysv_shm.lock().remove(shmid);
            return Err(err);
        }
        line_util_log::debug!(
            key:% = key, shmid:% = shmid, size:% = rounded;
            "sysv shm: created segment"
        );
        Ok(usize::try_from(shmid).unwrap())
    }

    pub(crate) fn sys_shmat(
        &self,
        shmid: i32,
        shmaddr: usize,
        _shmflg: i32,
    ) -> Result<usize, Errno> {
        if shmaddr != 0 {
            log_unsupported!("shmat with a caller-chosen address ({shmaddr:#x})");
            return Err(Errno::EINVAL);
        }
        let size = {
            let mut table = self.global.sysv_shm.lock();
            let Some(seg) = table.get_mut(shmid) else {
                return Err(Errno::EINVAL);
            };
            if seg.removed && seg.attaches == 0 {
                return Err(Errno::EINVAL);
            }
            seg.attaches += 1;
            seg.size
        };
        let rollback_attach = || {
            let mut table = self.global.sysv_shm.lock();
            if let Some(seg) = table.get_mut(shmid) {
                seg.attaches = seg.attaches.saturating_sub(1);
            }
        };
        let name = sysv_shm_object_name(shmid);
        let handle = match self
            .global
            .platform
            .create_file_backed_named_shared_memory(&name, size)
        {
            Ok(handle) => handle,
            Err(SharedMemoryError::UnsupportedByPlatform) => {
                let section = alloc::format!("Local\\{name}");
                if let Ok(handle) = self
                    .global
                    .platform
                    .create_named_shared_memory(&section, size)
                {
                    handle
                } else {
                    rollback_attach();
                    return Err(Errno::ENOMEM);
                }
            }
            Err(_) => {
                line_util_log::error!(
                    shmid:% = shmid, size:% = size;
                    "sysv shm: backing store could not be opened"
                );
                rollback_attach();
                return Err(Errno::ENOMEM);
            }
        };
        let Some(len) = line::mm::linux::NonZeroPageSize::new(size) else {
            rollback_attach();
            return Err(Errno::EINVAL);
        };
        let Ok(ptr) = (unsafe {
            self.process().pm().map_existing_shared_pages(
                None,
                len,
                line::mm::linux::CreatePagesFlags::empty(),
                handle,
            )
        }) else {
            rollback_attach();
            return Err(Errno::ENOMEM);
        };
        let addr = ptr.as_usize();
        self.files.borrow().record_shm_attachment(addr, shmid);
        line_util_log::debug!(
            shmid:% = shmid, addr:% = addr, size:% = size;
            "sysv shm: attached segment"
        );
        Ok(addr)
    }

    pub(crate) fn sys_shmdt(&self, shmaddr: usize) -> Result<usize, Errno> {
        let Some(shmid) = self.files.borrow().take_shm_attachment(shmaddr) else {
            return Err(Errno::EINVAL);
        };
        let mut table = self.global.sysv_shm.lock();
        let (size, drop_now) = if let Some(seg) = table.get_mut(shmid) {
            seg.attaches = seg.attaches.saturating_sub(1);
            (Some(seg.size), seg.removed && seg.attaches == 0)
        } else {
            (None, false)
        };
        if drop_now {
            table.remove(shmid);
        }
        drop(table);
        if let Some(size) = size {
            let _ = self.sys_munmap(UserPtrMut::<u8>::from_usize(shmaddr), size);
        }
        if drop_now {
            self.release_sysv_shm_backing(shmid);
        }
        Ok(0)
    }

    pub(crate) fn detach_sysv_shm_on_process_exit(&self) {
        let attached = self.files.borrow().take_all_shm_attachments();
        if attached.is_empty() {
            return;
        }
        let mut destroyed: BTreeSet<i32> = BTreeSet::new();
        {
            let mut table = self.global.sysv_shm.lock();
            for shmid in &attached {
                let Some(seg) = table.get_mut(*shmid) else {
                    continue;
                };
                seg.attaches = seg.attaches.saturating_sub(1);
                if seg.removed && seg.attaches == 0 {
                    destroyed.insert(*shmid);
                }
            }
            for shmid in &destroyed {
                table.remove(*shmid);
            }
        }
        for shmid in &destroyed {
            self.release_sysv_shm_backing(*shmid);
        }
        line_util_log::debug!(
            n_attached:% = attached.len(), n_destroyed:% = destroyed.len();
            "sysv shm: process exit detached attachments"
        );
    }

    pub(crate) fn sys_shmctl(
        &self,
        shmid: i32,
        cmd: i32,
        buf: Option<UserPtrMut<u8>>,
    ) -> Result<usize, Errno> {
        const IPC_RMID: i32 = 0;
        const IPC_STAT: i32 = 2;

        let mut table = self.global.sysv_shm.lock();
        let Some(seg) = table.get_mut(shmid) else {
            return Err(Errno::EINVAL);
        };

        match cmd {
            IPC_RMID => {
                seg.removed = true;
                let drop_now = seg.attaches == 0;
                if drop_now {
                    table.remove(shmid);
                }
                drop(table);
                if drop_now {
                    self.release_sysv_shm_backing(shmid);
                }
                Ok(0)
            }
            IPC_STAT => {
                let Some(buf) = buf else {
                    return Err(Errno::EFAULT);
                };
                let (key, uid, gid, mode, size, attaches) =
                    (seg.key, seg.uid, seg.gid, seg.mode, seg.size, seg.attaches);
                drop(table);
                for i in 0..48isize {
                    let _ = buf.write_at_offset::<Platform>(i, 0u8);
                }
                for (off, v) in [
                    (0isize, key.cast_unsigned()),
                    (4, uid),
                    (8, gid),
                    (12, uid),
                    (16, gid),
                    (20, mode),
                ] {
                    for (i, b) in v.to_le_bytes().iter().enumerate() {
                        let _ =
                            buf.write_at_offset::<Platform>(off + isize::try_from(i).unwrap(), *b);
                    }
                }
                for (i, b) in size.to_le_bytes().iter().enumerate() {
                    let off = 48isize + isize::try_from(i).unwrap();
                    let _ = buf.write_at_offset::<Platform>(off, *b);
                }
                let nattch = u64::try_from(attaches).unwrap_or(u64::MAX);
                for (i, b) in nattch.to_le_bytes().iter().enumerate() {
                    let off = 88isize + isize::try_from(i).unwrap();
                    let _ = buf.write_at_offset::<Platform>(off, *b);
                }
                Ok(0)
            }
            other => {
                log_unsupported!("shmctl cmd={other}");
                Err(Errno::EINVAL)
            }
        }
    }
}

pub(crate) struct MemfdEntry<Platform: PageManagementProvider<{ line::mm::linux::PAGE_SIZE }>> {
    pub(crate) handle: Platform::SharedMemoryHandle,
    pub(crate) size: usize,
    pub(crate) mapped: bool,
    pub(crate) name: Option<alloc::string::String>,
}
pub(crate) type MemfdRegistry<Platform> = BTreeMap<(usize, usize), MemfdEntry<Platform>>;

#[cfg(not(target_pointer_width = "64"))]
compile_error!("ELF patching code assumes 64-bit pointers (u64 <-> usize is lossless)");

#[cfg(target_arch = "x86_64")]
const ENDIAN: LittleEndian = LittleEndian;

pub(crate) struct ElfPatchState {
    pre_patched: bool,
    trampoline_file_offset: u64,
    trampoline_file_size: usize,
    trampoline_addr: usize,
    trampoline_cursor: usize,
    trampoline_mapped: bool,
    trampoline_mapped_len: usize,
    runtime_patches_committed: bool,
    file_mappings: BTreeSet<(usize, usize)>,
    patched_ranges: BTreeSet<(usize, usize)>,
}

pub(crate) type ElfPatchKey = (i32, i32);

pub(crate) type ElfPatchCache = BTreeMap<ElfPatchKey, ElfPatchState>;

pub(crate) type SegmentScanKey = (u64, u64, usize, usize);

pub(crate) type ExecRangesCache =
    BTreeMap<(u64, u64), alloc::sync::Arc<alloc::vec::Vec<core::ops::Range<u64>>>>;

pub(crate) type SegmentScanCache =
    BTreeMap<SegmentScanKey, alloc::sync::Arc<line_syscall_rewriter::SegmentScanTemplate>>;

#[inline]
fn align_up(addr: usize, align: usize) -> usize {
    debug_assert!(align.is_power_of_two());
    (addr + align - 1) & !(align - 1)
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn align_down(addr: usize, align: usize) -> usize {
    debug_assert!(align.is_power_of_two());
    addr & !(align - 1)
}

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    #[inline]
    fn do_mmap(
        &self,
        suggested_addr: Option<usize>,
        len: usize,
        prot: ProtFlags,
        flags: MapFlags,
        ensure_space_after: bool,
        op: impl FnOnce(UserPtrMut<u8>) -> Result<usize, MappingError>,
    ) -> Result<UserPtrMut<u8>, MappingError> {
        line_common_linux::mm::do_mmap(
            &self.process().pm(),
            suggested_addr,
            len,
            prot,
            flags,
            ensure_space_after,
            op,
        )
    }

    #[inline]
    fn do_mmap_anonymous(
        &self,
        suggested_addr: Option<usize>,
        len: usize,
        prot: ProtFlags,
        flags: MapFlags,
    ) -> Result<UserPtrMut<u8>, MappingError> {
        let op = |_| Ok(0);
        self.do_mmap(suggested_addr, len, prot, flags, false, op)
    }

    fn do_mmap_file(
        &self,
        suggested_addr: Option<usize>,
        len: usize,
        prot: ProtFlags,
        flags: MapFlags,
        fd: i32,
        offset: usize,
    ) -> Result<UserPtrMut<u8>, MappingError> {
        let is_exec = prot.contains(ProtFlags::PROT_EXEC);

        let cow_attempt = cow_mmap_enabled()
            .then(|| self.try_cow_mmap_file(suggested_addr, len, &prot, &flags, fd, offset))
            .flatten();
        let result = if let Some(cow_result) = cow_attempt {
            cow_result?
        } else {
            self.do_mmap_file_memcpy(suggested_addr, len, prot, flags, fd, offset)?
        };

        if is_exec {
            let syscall_entry = self.global.platform.get_syscall_entry_point();
            if syscall_entry != 0
                && !self.maybe_patch_exec_segment(result, len, fd, syscall_entry, Some(offset))
            {
                let _ = self.sys_munmap(result, len);
                return Err(MappingError::OutOfMemory);
            }
        } else {
            self.init_elf_patch_state(fd, result.as_usize(), offset);
            let mut cache = self.global.elf_patch_cache.lock();
            if let Some(state) = cache.get_mut(&self.elf_patch_key(fd)) {
                let mapping_key = (result.as_usize(), len);
                state.file_mappings.insert(mapping_key);
            }
        }

        Ok(result)
    }

    fn try_cow_mmap_file(
        &self,
        suggested_addr: Option<usize>,
        len: usize,
        prot: &ProtFlags,
        flags: &MapFlags,
        fd: i32,
        offset: usize,
    ) -> Option<Result<UserPtrMut<u8>, MappingError>> {
        const MAX_COW_VERIFIED_PADDING: usize = 0x1_0000 - PAGE_SIZE;
        if !len.is_multiple_of(PAGE_SIZE) {
            return None;
        }

        let Ok(fd) = u32::try_from(fd).and_then(usize::try_from) else {
            return None;
        };

        let files = self.files.borrow();
        let raw_fd = fd;

        let static_data = files
            .run_on_raw_fd(
                raw_fd,
                |typed_fd| files.fs.get_static_backing_data(typed_fd),
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
            )
            .ok()??;

        if offset > static_data.len() {
            return None;
        }

        let available_len = static_data.len().saturating_sub(offset);
        if available_len < len {
            return None;
        }

        let fixed_behavior = if flags.contains(MapFlags::MAP_FIXED_NOREPLACE) {
            FixedAddressBehavior::NoReplace
        } else if flags.contains(MapFlags::MAP_FIXED) {
            FixedAddressBehavior::Replace
        } else {
            FixedAddressBehavior::Hint
        };

        let permissions = {
            let mut perms = MemoryRegionPermissions::empty();
            perms.set(
                MemoryRegionPermissions::READ,
                prot.contains(ProtFlags::PROT_READ),
            );
            perms.set(
                MemoryRegionPermissions::WRITE,
                prot.contains(ProtFlags::PROT_WRITE),
            );
            perms.set(
                MemoryRegionPermissions::EXEC,
                prot.contains(ProtFlags::PROT_EXEC),
            );
            perms
        };

        let verified_safe_padding = suggested_addr
            .filter(|&addr| addr >= MAX_COW_VERIFIED_PADDING)
            .and_then(|addr| {
                (1..=MAX_COW_VERIFIED_PADDING / PAGE_SIZE)
                    .rev()
                    .map(|n| n * PAGE_SIZE)
                    .find_map(|candidate| {
                        let start = addr.checked_sub(candidate)?;
                        let ptr = line::mm::linux::NonZeroAddress::<PAGE_SIZE>::new(start)?;
                        let size = line::mm::linux::NonZeroPageSize::<PAGE_SIZE>::new(candidate)?;
                        let perms = self.process().pm().get_memory_permissions(ptr, size)?;
                        perms.is_empty().then_some(candidate)
                    })
            })
            .unwrap_or(0);

        match <_ as PageManagementProvider<{ PAGE_SIZE }>>::try_allocate_cow_pages(
            self.global.platform,
            suggested_addr.unwrap_or(0),
            &static_data[offset..offset + len],
            permissions,
            fixed_behavior,
            verified_safe_padding,
        ) {
            Ok((ptr, padding_range)) => {
                if fixed_behavior == FixedAddressBehavior::Replace
                    && let Some(requested) = suggested_addr
                    && ptr.as_usize() != requested
                {
                    return Some(Err(MappingError::OutOfMemory));
                }
                if let Some((padding_start, padding_len)) = padding_range {
                    let padding_range = PageRange::new(padding_start, padding_start + padding_len)
                        .expect("platform-reported padding range must be page-aligned");
                    unsafe {
                        self.process().pm().register_existing_mapping(
                            padding_range,
                            MemoryRegionPermissions::empty(),
                            true,
                            true,
                            flags.contains(MapFlags::MAP_SHARED),
                        )
                    }
                    .unwrap();
                }
                let range =
                    PageRange::new(ptr.as_usize(), ptr.as_usize().checked_add(len).unwrap())
                        .unwrap();
                unsafe {
                    self.process().pm().register_existing_mapping(
                        range,
                        permissions,
                        true,
                        fixed_behavior == FixedAddressBehavior::Replace,
                        flags.contains(MapFlags::MAP_SHARED),
                    )
                }
                .unwrap();
                Some(Ok(UserPtrMut::from_platform_ptr::<Platform>(ptr)))
            }
            Err(_cow_not_supported) => None,
        }
    }

    fn static_backing_slice(&self, fd: i32, offset: usize, len: usize) -> Option<&'static [u8]> {
        let raw_fd = usize::try_from(u32::try_from(fd).ok()?).ok()?;
        let files = self.files.borrow();
        let data = files
            .run_on_raw_fd(
                raw_fd,
                |typed_fd| files.fs.get_static_backing_data(typed_fd),
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
            )
            .ok()??;
        let start = offset.min(data.len());
        let end = offset.saturating_add(len).min(data.len());
        Some(&data[start..end])
    }

    fn do_mmap_file_memcpy(
        &self,
        suggested_addr: Option<usize>,
        len: usize,
        prot: ProtFlags,
        flags: MapFlags,
        fd: i32,
        offset: usize,
    ) -> Result<UserPtrMut<u8>, MappingError> {
        let mut lazy_permissions = MemoryRegionPermissions::empty();
        lazy_permissions.set(
            MemoryRegionPermissions::READ,
            prot.contains(ProtFlags::PROT_READ),
        );
        lazy_permissions.set(
            MemoryRegionPermissions::WRITE,
            prot.contains(ProtFlags::PROT_WRITE),
        );
        lazy_permissions.set(
            MemoryRegionPermissions::EXEC,
            prot.contains(ProtFlags::PROT_EXEC),
        );
        let lazy_source = self.static_backing_slice(fd, offset, len);
        let op = |ptr: UserPtrMut<u8>| -> Result<usize, MappingError> {
            if let Some(source) = lazy_source {
                let start = ptr.as_usize();
                let mapped_len = len.next_multiple_of(PAGE_SIZE);
                if <_ as PageManagementProvider<{ PAGE_SIZE }>>::try_lazy_file_pages(
                    self.global.platform,
                    start..start + mapped_len,
                    source,
                    lazy_permissions,
                ) {
                    return Ok(len);
                }
            }
            let mut file_offset = offset;
            let mut buffer = [0; PAGE_SIZE];
            let mut copied = 0;
            while copied < len {
                let size = match self.sys_read(fd, &mut buffer, Some(file_offset)) {
                    Ok(size) => size,
                    Err(Errno::EINTR) => continue,
                    Err(Errno::EBADF) => return Err(MappingError::BadFD(fd)),
                    Err(Errno::EISDIR) => return Err(MappingError::NotAFile),
                    Err(Errno::EACCES) => return Err(MappingError::NotForReading),
                    Err(_) => return Err(MappingError::Io),
                };
                if size == 0 {
                    break;
                }
                if ptr
                    .copy_from_slice::<Platform>(copied, &buffer[..size])
                    .is_none()
                {
                    return Err(MappingError::OutOfMemory);
                }
                copied += size;
                file_offset += size;
            }
            Ok(copied)
        };
        let fixed_addr = flags.intersects(MapFlags::MAP_FIXED | MapFlags::MAP_FIXED_NOREPLACE);
        self.do_mmap(
            suggested_addr,
            len,
            prot,
            flags,
            offset == 0 && !fixed_addr,
            op,
        )
    }

    fn try_memfd_mmap(
        &self,
        addr: usize,
        len: usize,
        flags: &MapFlags,
        fd: i32,
        offset: usize,
    ) -> Option<Result<UserPtrMut<u8>, MappingError>> {
        let raw_fd = u32::try_from(fd).ok().map(|v| v as usize)?;
        let files = self.files.borrow();
        let key = files
            .run_on_raw_fd(
                raw_fd,
                |typed_fd| {
                    let status = files.fs.fd_file_status(typed_fd).ok()?;
                    Some((status.node_info.dev, status.node_info.ino))
                },
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
            )
            .ok()
            .flatten()?;
        let mut memfds = self.global.memfds.lock();
        let entry = memfds.get_mut(&key)?;
        let aligned_len = align_up(len, PAGE_SIZE);
        if offset != 0 || aligned_len > entry.size.next_multiple_of(PAGE_SIZE) {
            return Some(Err(MappingError::UnAligned));
        }
        let handle = entry.handle;
        entry.mapped = true;
        drop(memfds);
        drop(files);
        let suggested_addr = if addr == 0 { None } else { Some(addr) };
        let create_flags = {
            let mut f = line::mm::linux::CreatePagesFlags::empty();
            f.set(
                line::mm::linux::CreatePagesFlags::FIXED_ADDR,
                flags.intersects(MapFlags::MAP_FIXED | MapFlags::MAP_FIXED_NOREPLACE),
            );
            f.set(
                line::mm::linux::CreatePagesFlags::NOREPLACE,
                flags.contains(MapFlags::MAP_FIXED_NOREPLACE),
            );
            f
        };
        let suggested_addr = match suggested_addr {
            Some(a) => match line::mm::linux::NonZeroAddress::new(a) {
                Some(n) => Some(n),
                None => return Some(Err(MappingError::UnAligned)),
            },
            None => None,
        };
        let Some(length) = line::mm::linux::NonZeroPageSize::new(aligned_len) else {
            return Some(Err(MappingError::UnAligned));
        };
        Some(
            unsafe {
                self.process().pm().map_existing_shared_pages(
                    suggested_addr,
                    length,
                    create_flags,
                    handle,
                )
            }
            .map(UserPtrMut::from_platform_ptr::<Platform>),
        )
    }

    #[allow(
        clippy::cast_possible_wrap,
        reason = "offset is an index into a mapping of size bytes, far below isize::MAX"
    )]
    pub(crate) fn propagate_write_to_shared_mapping(
        &self,
        raw_fd: usize,
        explicit_offset: Option<usize>,
        written: &[u8],
    ) {
        if written.is_empty() || self.global.shared_files.lock().is_empty() {
            return;
        }
        let files = self.files.borrow();
        let Some(key) = files
            .run_on_raw_fd(
                raw_fd,
                |typed_fd| {
                    let status = files.fs.fd_file_status(typed_fd).ok()?;
                    Some((status.node_info.dev, status.node_info.ino))
                },
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
            )
            .ok()
            .flatten()
        else {
            return;
        };
        drop(files);
        let (handle, size) = {
            let shared = self.global.shared_files.lock();
            match shared.get(&key) {
                Some(e) => (e.handle, e.size),
                None => return,
            }
        };
        let offset = match explicit_offset {
            Some(o) => o,
            None => match self.sys_lseek(
                i32::try_from(raw_fd).unwrap_or(-1),
                0,
                line::fs::SeekWhence::RelativeToCurrentOffset,
            ) {
                Ok(pos) => pos.saturating_sub(written.len()),
                Err(_) => return,
            },
        };
        if offset >= size {
            return;
        }
        let Some(length) = line::mm::linux::NonZeroPageSize::new(size) else {
            return;
        };
        if let Ok(ptr) = unsafe {
            self.process().pm().map_existing_shared_pages(
                None,
                length,
                line::mm::linux::CreatePagesFlags::empty(),
                handle,
            )
        } {
            let n = written.len().min(size - offset);
            let _ = ptr.write_slice_at_offset(offset as isize, &written[..n]);
            let user_ptr = UserPtrMut::from_platform_ptr::<Platform>(ptr);
            let _ = line_common_linux::mm::sys_munmap(&self.process().pm(), user_ptr, size);
        }
    }

    pub(crate) fn has_shared_file_mappings(&self) -> bool {
        !self.global.shared_files.lock().is_empty()
    }

    #[allow(
        clippy::cast_possible_wrap,
        reason = "start is an index into a mapping of length bytes, far below isize::MAX"
    )]
    pub(crate) fn shared_file_write_through(&self, raw_fd: usize, start: usize, bytes: &[u8]) {
        let key = {
            let files = self.files.borrow();
            files
                .run_on_raw_fd(
                    raw_fd,
                    |typed_fd| {
                        let status = files.fs.fd_file_status(typed_fd).ok()?;
                        Some((status.node_info.dev, status.node_info.ino))
                    },
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                )
                .ok()
                .flatten()
        };
        let Some(key) = key else {
            return;
        };
        let (handle, size) = match self.global.shared_files.lock().get(&key) {
            Some(entry) => (entry.handle, entry.size),
            None => return,
        };
        let end = start.saturating_add(bytes.len()).min(size);
        if start >= end {
            return;
        }
        let Some(length) = line::mm::linux::NonZeroPageSize::new(align_up(end, PAGE_SIZE)) else {
            return;
        };
        if let Ok(ptr) = unsafe {
            self.process().pm().map_existing_shared_pages(
                None,
                length,
                line::mm::linux::CreatePagesFlags::empty(),
                handle,
            )
        } {
            let _ = ptr.write_slice_at_offset(start as isize, &bytes[..end - start]);
            let user_ptr = UserPtrMut::from_platform_ptr::<Platform>(ptr);
            let _ = line_common_linux::mm::sys_munmap(
                &self.process().pm(),
                user_ptr,
                align_up(end, PAGE_SIZE),
            );
        }
    }

    fn try_shared_file_mmap(
        &self,
        addr: usize,
        len: usize,
        flags: &MapFlags,
        fd: i32,
        offset: usize,
    ) -> Option<Result<UserPtrMut<u8>, MappingError>> {
        if flags.contains(MapFlags::MAP_ANONYMOUS) || !flags.contains(MapFlags::MAP_SHARED) {
            return None;
        }
        if offset != 0 {
            return None;
        }
        let raw_fd = u32::try_from(fd).ok().map(|v| v as usize)?;
        let files = self.files.borrow();
        let (key, current_bytes) = files
            .run_on_raw_fd(
                raw_fd,
                |typed_fd| {
                    let status = files.fs.fd_file_status(typed_fd).ok()?;
                    let key = (status.node_info.dev, status.node_info.ino);
                    let mut buf = alloc::vec![0u8; status.size];
                    let n = files.fs.read(typed_fd, &mut buf, Some(0)).unwrap_or(0);
                    buf.truncate(n);
                    Some((key, buf))
                },
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
            )
            .ok()
            .flatten()?;
        drop(files);

        let aligned_len = align_up(len, PAGE_SIZE);
        let Some(length) = line::mm::linux::NonZeroPageSize::new(aligned_len) else {
            return Some(Err(MappingError::UnAligned));
        };

        let mut shared = self.global.shared_files.lock();
        let (handle, already_mapped) = match shared.get_mut(&key) {
            Some(entry) if entry.size >= aligned_len => {
                let was = entry.mapped;
                entry.mapped = true;
                (entry.handle, was)
            }
            _ => {
                let handle = self
                    .global
                    .platform
                    .create_shared_memory(aligned_len)
                    .ok()?;
                shared.insert(
                    key,
                    MemfdEntry {
                        handle,
                        size: aligned_len,
                        mapped: true,
                        name: None,
                    },
                );
                (handle, false)
            }
        };

        if !already_mapped && !current_bytes.is_empty() {
            if let Ok(ptr) = unsafe {
                self.process().pm().map_existing_shared_pages(
                    None,
                    length,
                    line::mm::linux::CreatePagesFlags::empty(),
                    handle,
                )
            } {
                let copy_len = current_bytes.len().min(aligned_len);
                let _ = ptr.write_slice_at_offset(0, &current_bytes[..copy_len]);
                let user_ptr = UserPtrMut::from_platform_ptr::<Platform>(ptr);
                let _ =
                    line_common_linux::mm::sys_munmap(&self.process().pm(), user_ptr, aligned_len);
            }
        }

        drop(shared);

        let create_flags = {
            let mut f = line::mm::linux::CreatePagesFlags::empty();
            f.set(
                line::mm::linux::CreatePagesFlags::FIXED_ADDR,
                flags.intersects(MapFlags::MAP_FIXED | MapFlags::MAP_FIXED_NOREPLACE),
            );
            f.set(
                line::mm::linux::CreatePagesFlags::NOREPLACE,
                flags.contains(MapFlags::MAP_FIXED_NOREPLACE),
            );
            f
        };
        let suggested_addr = match if addr == 0 { None } else { Some(addr) } {
            Some(a) => match line::mm::linux::NonZeroAddress::new(a) {
                Some(n) => Some(n),
                None => return Some(Err(MappingError::UnAligned)),
            },
            None => None,
        };
        Some(
            unsafe {
                self.process().pm().map_existing_shared_pages(
                    suggested_addr,
                    length,
                    create_flags,
                    handle,
                )
            }
            .map(UserPtrMut::from_platform_ptr::<Platform>),
        )
    }

    #[allow(
        clippy::cast_possible_wrap,
        reason = "file offsets written into a mapping are far below isize::MAX"
    )]
    fn try_shared_private_file_mmap(
        &self,
        addr: usize,
        len: usize,
        prot: &ProtFlags,
        flags: &MapFlags,
        fd: i32,
        offset: usize,
    ) -> Option<Result<UserPtrMut<u8>, MappingError>> {
        const MIN_SHARED_LEN: usize = 256 * 1024;
        if flags.contains(MapFlags::MAP_ANONYMOUS)
            || flags.contains(MapFlags::MAP_SHARED)
            || prot.intersects(ProtFlags::PROT_WRITE | ProtFlags::PROT_EXEC)
            || prot.is_empty()
            || offset != 0
            || align_up(len, PAGE_SIZE) < MIN_SHARED_LEN
        {
            return None;
        }
        let raw_fd = u32::try_from(fd).ok().map(|v| v as usize)?;
        let aligned_len = align_up(len, PAGE_SIZE);

        let (key, file_size) = {
            let files = self.files.borrow();
            files
                .run_on_raw_fd(
                    raw_fd,
                    |typed_fd| {
                        let status = files.fs.fd_file_status(typed_fd).ok()?;
                        if status.file_type != line::fs::FileType::RegularFile {
                            return None;
                        }
                        let mut magic = [0u8; 4];
                        let n = files.fs.read(typed_fd, &mut magic, Some(0)).unwrap_or(0);
                        if n == 4 && magic == *b"\x7fELF" {
                            return None;
                        }
                        Some(((status.node_info.dev, status.node_info.ino), status.size))
                    },
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                )
                .ok()
                .flatten()?
        };
        let object_len = align_up(file_size, PAGE_SIZE);
        if object_len == 0 || aligned_len > object_len {
            return None;
        }
        let length = line::mm::linux::NonZeroPageSize::new(aligned_len)?;

        let read_chunk = |at: usize, buf: &mut [u8]| -> usize {
            let files = self.files.borrow();
            files
                .run_on_raw_fd(
                    raw_fd,
                    |typed_fd| files.fs.read(typed_fd, buf, Some(at)).unwrap_or(0),
                    |_| 0,
                    |_| 0,
                    |_| 0,
                    |_| 0,
                    |_| 0,
                    |_| 0,
                    |_| 0,
                    |_| 0,
                    |_| 0,
                )
                .unwrap_or(0)
        };

        let mut shared = self.global.shared_files.lock();
        let (handle, needs_seed) = match shared.get_mut(&key) {
            Some(entry) if entry.size == object_len => (entry.handle, !entry.mapped),
            _ => {
                let handle = self.global.platform.create_shared_memory(object_len).ok()?;
                shared.insert(
                    key,
                    MemfdEntry {
                        handle,
                        size: object_len,
                        mapped: false,
                        name: None,
                    },
                );
                (handle, true)
            }
        };
        if needs_seed {
            let full = line::mm::linux::NonZeroPageSize::new(object_len)?;
            let ptr = unsafe {
                self.process().pm().map_existing_shared_pages(
                    None,
                    full,
                    line::mm::linux::CreatePagesFlags::empty(),
                    handle,
                )
            }
            .ok()?;
            let mut chunk = alloc::vec![0u8; 1 << 20];
            let mut at = 0usize;
            let mut ok = true;
            while at < file_size {
                let want = (file_size - at).min(chunk.len());
                let n = read_chunk(at, &mut chunk[..want]);
                if n == 0 {
                    ok = false;
                    break;
                }
                if ptr
                    .write_slice_at_offset(at as isize, &chunk[..n])
                    .is_none()
                {
                    ok = false;
                    break;
                }
                at += n;
            }
            let user_ptr = UserPtrMut::from_platform_ptr::<Platform>(ptr);
            let _ = line_common_linux::mm::sys_munmap(&self.process().pm(), user_ptr, object_len);
            if !ok {
                shared.remove(&key);
                return None;
            }
            if let Some(entry) = shared.get_mut(&key) {
                entry.mapped = true;
            }
        }
        drop(shared);

        let create_flags = {
            let mut f = line::mm::linux::CreatePagesFlags::empty();
            f.set(
                line::mm::linux::CreatePagesFlags::FIXED_ADDR,
                flags.intersects(MapFlags::MAP_FIXED | MapFlags::MAP_FIXED_NOREPLACE),
            );
            f.set(
                line::mm::linux::CreatePagesFlags::NOREPLACE,
                flags.contains(MapFlags::MAP_FIXED_NOREPLACE),
            );
            f
        };
        let suggested_addr = match if addr == 0 { None } else { Some(addr) } {
            Some(a) => match line::mm::linux::NonZeroAddress::new(a) {
                Some(n) => Some(n),
                None => return Some(Err(MappingError::UnAligned)),
            },
            None => None,
        };
        Some(
            unsafe {
                self.process()
                    .pm()
                    .map_existing_shared_pages_file_private_cow(
                        suggested_addr,
                        length,
                        create_flags,
                        handle,
                    )
            }
            .map(UserPtrMut::from_platform_ptr::<Platform>),
        )
    }

    fn try_dri_dumb_buffer_mmap(
        &self,
        addr: usize,
        len: usize,
        prot: &ProtFlags,
        flags: &MapFlags,
        fd: i32,
        offset: usize,
    ) -> Option<Result<UserPtrMut<u8>, MappingError>> {
        let raw_fd = u32::try_from(fd).ok().map(|v| v as usize)?;
        let files = self.files.borrow();
        let is_dri = files
            .run_on_raw_fd(
                raw_fd,
                |typed_fd| self.is_dri_device(&files.fs, typed_fd).unwrap_or(false),
                |_| false,
                |_| false,
                |_| false,
                |_| false,
                |_| false,
                |_| false,
                |_| false,
                |_| false,
                |_| false,
            )
            .unwrap_or(false);
        if !is_dri {
            return None;
        }
        let prime_map_offset = files
            .run_on_raw_fd(
                raw_fd,
                |typed_fd| {
                    self.global
                        .line
                        .descriptor_table()
                        .with_metadata(typed_fd, |m: &crate::syscalls::file::DrmPrimeFdMarker| {
                            m.map_offset
                        })
                        .ok()
                },
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
            )
            .ok()
            .flatten();
        let effective_offset = prime_map_offset.unwrap_or(offset as u64);
        let (shared_handle, buffer_size) =
            self.global.drm.lookup_by_map_offset(effective_offset)?;
        let aligned_len = align_up(len, PAGE_SIZE);
        if aligned_len > buffer_size.next_multiple_of(PAGE_SIZE) {
            return Some(Err(MappingError::UnAligned));
        }
        let suggested_addr = if addr == 0 { None } else { Some(addr) };
        let create_flags = {
            let mut f = line::mm::linux::CreatePagesFlags::empty();
            f.set(
                line::mm::linux::CreatePagesFlags::FIXED_ADDR,
                flags.intersects(MapFlags::MAP_FIXED | MapFlags::MAP_FIXED_NOREPLACE),
            );
            f.set(
                line::mm::linux::CreatePagesFlags::NOREPLACE,
                flags.contains(MapFlags::MAP_FIXED_NOREPLACE),
            );
            f
        };
        let suggested_addr = match suggested_addr {
            Some(a) => match line::mm::linux::NonZeroAddress::new(a) {
                Some(n) => Some(n),
                None => return Some(Err(MappingError::UnAligned)),
            },
            None => None,
        };
        let Some(length) = line::mm::linux::NonZeroPageSize::new(aligned_len) else {
            return Some(Err(MappingError::UnAligned));
        };
        let _ = prot;
        let result = unsafe {
            self.process().pm().map_existing_shared_pages(
                suggested_addr,
                length,
                create_flags,
                shared_handle,
            )
        };
        Some(result.map(UserPtrMut::from_platform_ptr::<Platform>))
    }

    pub(crate) fn sys_mmap(
        &self,
        addr: usize,
        len: usize,
        prot: ProtFlags,
        flags: MapFlags,
        fd: i32,
        offset: usize,
    ) -> Result<UserPtrMut<u8>, Errno> {
        if !offset.is_multiple_of(PAGE_SIZE) || !addr.is_multiple_of(PAGE_SIZE) || len == 0 {
            return Err(Errno::EINVAL);
        }

        if !flags.contains(MapFlags::MAP_ANONYMOUS)
            && flags.contains(MapFlags::MAP_SHARED)
            && prot.contains(ProtFlags::PROT_WRITE)
            && let Ok(raw) = usize::try_from(fd)
        {
            let files = self.files.borrow();
            let readonly = files
                .run_on_raw_fd(
                    raw,
                    |typed| {
                        self.global
                            .line
                            .descriptor_table()
                            .with_metadata(typed, |super::file::ReopenedAccess(a)| {
                                *a == line::fs::OFlags::empty()
                            })
                            .unwrap_or(false)
                    },
                    |_| false,
                    |_| false,
                    |_| false,
                    |_| false,
                    |_| false,
                    |_| false,
                    |_| false,
                    |_| false,
                    |_| false,
                )
                .unwrap_or(false);
            if readonly {
                return Err(Errno::EACCES);
            }
        }

        if !flags.contains(MapFlags::MAP_ANONYMOUS)
            && let Some(result) =
                self.try_dri_dumb_buffer_mmap(addr, len, &prot, &flags, fd, offset)
        {
            return result.map_err(Errno::from);
        }

        if !flags.contains(MapFlags::MAP_ANONYMOUS)
            && let Some(result) = self.try_memfd_mmap(addr, len, &flags, fd, offset)
        {
            return result.map_err(Errno::from);
        }

        if !flags.contains(MapFlags::MAP_ANONYMOUS)
            && let Some(result) = self.try_shared_file_mmap(addr, len, &flags, fd, offset)
        {
            return result.map_err(Errno::from);
        }

        if flags.contains(MapFlags::MAP_SHARED)
            && prot.contains(ProtFlags::PROT_WRITE)
            && !flags.contains(MapFlags::MAP_ANONYMOUS)
        {
            log_unsupported!("mmap MAP_SHARED|PROT_WRITE on a file-backed mapping");
            return Err(Errno::ENODEV);
        }

        if flags.intersects(
            MapFlags::MAP_32BIT
                | MapFlags::MAP_GROWSDOWN
                | MapFlags::MAP_LOCKED
                | MapFlags::MAP_NONBLOCK
                | MapFlags::MAP_SYNC
                | MapFlags::MAP_HUGETLB
                | MapFlags::MAP_HUGE_2MB
                | MapFlags::MAP_HUGE_1GB,
        ) {
            log_unsupported!("mmap with flags {:?}", flags);
            return Err(Errno::EINVAL);
        }

        let aligned_len = align_up(len, PAGE_SIZE);
        if aligned_len == 0 {
            return Err(Errno::ENOMEM);
        }
        if offset.checked_add(aligned_len).is_none() {
            return Err(Errno::EOVERFLOW);
        }

        if let Some(result) =
            self.try_shared_private_file_mmap(addr, aligned_len, &prot, &flags, fd, offset)
        {
            return result.map_err(Errno::from);
        }

        let suggested_addr = if addr == 0 { None } else { Some(addr) };
        let result = if flags.contains(MapFlags::MAP_ANONYMOUS) {
            self.do_mmap_anonymous(suggested_addr, aligned_len, prot, flags)
        } else {
            self.do_mmap_file(suggested_addr, aligned_len, prot, flags, fd, offset)
        };
        result.map_err(Errno::from)
    }

    #[inline]
    pub(crate) fn sys_munmap(&self, addr: UserPtrMut<u8>, len: usize) -> Result<(), Errno> {
        let result = self.sys_munmap_raw(addr, len);
        if result.is_ok() {
            self.clear_file_mappings_for_range(addr.as_usize(), len);
        }
        result
    }

    #[inline]
    fn sys_munmap_raw(&self, addr: UserPtrMut<u8>, len: usize) -> Result<(), Errno> {
        line_common_linux::mm::sys_munmap(&self.process().pm(), addr, len)
    }

    fn clear_file_mappings_for_range(&self, unmap_start: usize, unmap_len: usize) {
        let unmap_end = unmap_start.saturating_add(unmap_len);
        let mut cache = self.global.elf_patch_cache.lock();
        for ((pid, _), state) in cache.iter_mut() {
            if *pid != self.pid.get() {
                continue;
            }
            state.file_mappings.retain(|&(vaddr, seg_len)| {
                let seg_end = vaddr.saturating_add(seg_len);
                seg_end <= unmap_start || vaddr >= unmap_end
            });
            state.patched_ranges.retain(|&(vaddr, seg_len)| {
                let seg_end = vaddr.saturating_add(seg_len);
                seg_end <= unmap_start || vaddr >= unmap_end
            });
        }
    }

    #[inline]
    pub(crate) fn sys_mprotect(
        &self,
        addr: UserPtrMut<u8>,
        len: usize,
        prot: ProtFlags,
    ) -> Result<(), Errno> {
        if prot.contains(ProtFlags::PROT_EXEC) {
            let syscall_entry = self.global.platform.get_syscall_entry_point();
            if syscall_entry != 0 {
                self.maybe_patch_on_mprotect_exec(addr, len, syscall_entry);
            }
        }
        let result = self.sys_mprotect_raw(addr, len, prot);
        result
    }

    #[inline]
    fn sys_mprotect_raw(
        &self,
        addr: UserPtrMut<u8>,
        len: usize,
        prot: ProtFlags,
    ) -> Result<(), Errno> {
        line_common_linux::mm::sys_mprotect(&self.process().pm(), addr, len, prot)
    }

    pub(crate) fn sys_mincore(
        &self,
        addr: UserPtrMut<u8>,
        length: usize,
        vec: UserPtrMut<u8>,
    ) -> Result<(), Errno> {
        let page = line::mm::linux::PAGE_SIZE;
        if !addr.as_usize().is_multiple_of(page) {
            return Err(Errno::EINVAL);
        }
        let pages = length.div_ceil(page);
        let resident = alloc::vec![1u8; pages];
        vec.write_slice_at_offset::<Platform>(0, &resident)
            .ok_or(Errno::EFAULT)
    }

    pub(crate) fn sys_msync(
        &self,
        addr: UserPtrMut<u8>,
        _length: usize,
        flags: u32,
    ) -> Result<(), Errno> {
        const MS_ASYNC: u32 = 1;
        const MS_INVALIDATE: u32 = 2;
        const MS_SYNC: u32 = 4;
        if !addr.as_usize().is_multiple_of(line::mm::linux::PAGE_SIZE)
            || flags & !(MS_ASYNC | MS_INVALIDATE | MS_SYNC) != 0
            || (flags & MS_ASYNC != 0 && flags & MS_SYNC != 0)
        {
            return Err(Errno::EINVAL);
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn sys_mremap(
        &self,
        old_addr: UserPtrMut<u8>,
        old_size: usize,
        new_size: usize,
        flags: MRemapFlags,
        new_addr: usize,
    ) -> Result<UserPtrMut<u8>, Errno> {
        let flags_for_log = alloc::format!("{flags:?}");
        let result = line_common_linux::mm::sys_mremap(
            &self.process().pm(),
            old_addr,
            old_size,
            new_size,
            flags,
            new_addr,
        );
        if let Err(e) = &result {
            line_util_log::debug!(
                tid:% = self.tid.get(), old_addr:% = old_addr.as_usize(), old_size:% = old_size,
                new_size:% = new_size, flags:% = flags_for_log, new_addr:% = new_addr, err:? = e;
                "sys_mremap: failed"
            );
        }
        result
    }

    #[inline]
    pub(crate) fn sys_brk(&self, addr: UserPtrMut<u8>) -> Result<usize, Errno> {
        let result = line_common_linux::mm::sys_brk(&self.process().pm(), addr);
        result
    }

    #[inline]
    pub(crate) fn sys_madvise(
        &self,
        addr: UserPtrMut<u8>,
        len: usize,
        advice: line_common_linux::MadviseBehavior,
    ) -> Result<(), Errno> {
        line_common_linux::mm::sys_madvise(&self.process().pm(), addr, len, advice)
    }

    fn maybe_patch_on_mprotect_exec(&self, addr: UserPtrMut<u8>, len: usize, syscall_entry: usize) {
        let mprotect_start = addr.as_usize();
        let mprotect_end = mprotect_start.saturating_add(len);

        let to_patch: alloc::vec::Vec<(i32, usize, usize)> = {
            let cache = self.global.elf_patch_cache.lock();
            let mut result = alloc::vec::Vec::new();
            for (&(pid, fd), state) in cache.iter() {
                if pid != self.pid.get() || state.pre_patched {
                    continue;
                }
                for &(seg_start, seg_len) in &state.file_mappings {
                    let seg_end = seg_start.saturating_add(seg_len);
                    if seg_start < mprotect_end && seg_end > mprotect_start {
                        result.push((fd, seg_start, seg_len));
                    }
                }
            }
            result
        };

        if to_patch.len() > 1 {
            let fds: BTreeSet<i32> = to_patch.iter().map(|(fd, _, _)| *fd).collect();
            if fds.len() > 1 {
                line_util_log::warn!(
                    addr:? = mprotect_start, len:? = len, fds:? = fds;
                    "mprotect +EXEC range overlaps file mappings from multiple fds"
                );
            }
        }

        for (fd, seg_start, seg_len) in to_patch {
            let seg_end = seg_start.saturating_add(seg_len);
            let patch_start = seg_start.max(mprotect_start);
            let patch_end = seg_end.min(mprotect_end);
            let patch_len = patch_end.saturating_sub(patch_start);
            if patch_len == 0 {
                continue;
            }
            let mapped_addr = UserPtrMut::<u8>::from_usize(patch_start);
            self.maybe_patch_exec_segment(mapped_addr, patch_len, fd, syscall_entry, None);
        }
    }

    #[cfg(not(target_arch = "x86_64"))]
    fn init_elf_patch_state(&self, _fd: i32, _mapped_addr: usize, _file_offset: usize) {}

    #[cfg(target_arch = "x86_64")]
    fn init_elf_patch_state(&self, fd: i32, mapped_addr: usize, file_offset: usize) {
        if self
            .global
            .elf_patch_cache
            .lock()
            .contains_key(&self.elf_patch_key(fd))
        {
            return;
        }

        let mut ehdr_buf = [0u8; core::mem::size_of::<FileHeader64<LittleEndian>>()];
        match self.sys_read(fd, &mut ehdr_buf, Some(0)) {
            Ok(n) if n == ehdr_buf.len() => {}
            _ => return,
        }

        let Ok((ehdr, _)) = object::from_bytes::<FileHeader64<LittleEndian>>(&ehdr_buf) else {
            return;
        };

        if &ehdr.e_ident.magic != b"\x7fELF" {
            return;
        }

        let e_type = ehdr.e_type.get(ENDIAN);
        let e_phoff: usize = ehdr.e_phoff.get(ENDIAN).trunc();
        let e_phentsize = ehdr.e_phentsize.get(ENDIAN) as usize;
        let e_phnum = ehdr.e_phnum.get(ENDIAN) as usize;

        if e_phentsize < core::mem::size_of::<ProgramHeader64<LittleEndian>>() {
            return;
        }

        let Some(phdrs_size) = e_phentsize.checked_mul(e_phnum) else {
            return;
        };
        if phdrs_size == 0 || phdrs_size > 0x10000 {
            return;
        }
        let mut phdrs_buf = alloc::vec![0u8; phdrs_size];
        match self.sys_read(fd, &mut phdrs_buf, Some(e_phoff)) {
            Ok(n) if n == phdrs_buf.len() => {}
            _ => return,
        }

        let mut max_load_end: u64 = 0;
        let mut base_addr: Option<usize> = None;
        for i in 0..e_phnum {
            let ph_bytes = &phdrs_buf[i * e_phentsize..][..e_phentsize];
            let Ok((ph, _)) = object::from_bytes::<ProgramHeader64<LittleEndian>>(ph_bytes) else {
                continue;
            };
            if ph.p_type.get(ENDIAN) != PT_LOAD {
                continue;
            }
            let p_offset: usize = ph.p_offset.get(ENDIAN).trunc();
            let p_vaddr = ph.p_vaddr.get(ENDIAN);
            let p_memsz = ph.p_memsz.get(ENDIAN);
            let Some(end) = p_vaddr.checked_add(p_memsz) else {
                line_util_log::warn!(
                    p_vaddr:? = p_vaddr, p_memsz:? = p_memsz;
                    "PT_LOAD p_vaddr + p_memsz overflow, skipping segment"
                );
                continue;
            };
            if end > max_load_end {
                max_load_end = end;
            }
            if base_addr.is_none()
                && align_down(p_offset, PAGE_SIZE) == align_down(file_offset, PAGE_SIZE)
            {
                base_addr = Some(mapped_addr.wrapping_sub(p_vaddr.trunc()));
            }
        }

        if max_load_end == 0 {
            return;
        }

        let (pre_patched, tramp_file_offset, tramp_vaddr, tramp_file_size) =
            self.check_trampoline_magic(fd);

        let trampoline_vaddr = if pre_patched {
            if e_type == ET_DYN {
                let Some(base) = base_addr else {
                    line_util_log::warn!(
                        fd:? = fd, mapped_addr:? = mapped_addr, file_offset:? = file_offset;
                        "pre-patched ET_DYN binary but cannot determine load base address, skipping"
                    );
                    return;
                };
                let vaddr: usize = tramp_vaddr.trunc();
                base + vaddr
            } else {
                tramp_vaddr.trunc()
            }
        } else {
            let base = if e_type == ET_DYN {
                base_addr.unwrap_or(mapped_addr)
            } else {
                0
            };
            let max_end: usize = max_load_end.trunc();
            base + max_end.next_multiple_of(PAGE_SIZE)
        };

        line_util_log::debug!(
            guest_tid:? = self.sys_gettid(),
            fd:? = fd, mapped_addr:? = mapped_addr, base_addr:? = base_addr,
            pre_patched:? = pre_patched, tramp_file_size:? = tramp_file_size,
            trampoline_vaddr:? = trampoline_vaddr;
            "init_elf_patch_state: computed trampoline"
        );

        let mut cache = self.global.elf_patch_cache.lock();
        cache
            .entry(self.elf_patch_key(fd))
            .or_insert(ElfPatchState {
                pre_patched,
                trampoline_file_offset: tramp_file_offset,
                trampoline_file_size: tramp_file_size.trunc(),
                trampoline_addr: trampoline_vaddr,
                trampoline_cursor: 0,
                trampoline_mapped: false,
                trampoline_mapped_len: 0,
                runtime_patches_committed: false,
                file_mappings: BTreeSet::new(),
                patched_ranges: BTreeSet::new(),
            });
    }

    #[cfg(target_arch = "x86_64")]
    fn check_trampoline_magic(&self, fd: i32) -> (bool, u64, u64, u64) {
        use line_common_linux::loader::TrampolineHeader64;
        use zerocopy::FromBytes as _;

        const HEADER_SIZE: usize = core::mem::size_of::<TrampolineHeader64>();
        let Ok(stat) = self.sys_fstat(fd) else {
            return (false, 0, 0, 0);
        };
        #[cfg(target_arch = "aarch64")]
        let Ok(file_size) = usize::try_from(stat.st_size) else {
            return (false, 0, 0, 0);
        };
        #[cfg(not(target_arch = "aarch64"))]
        let file_size = stat.st_size;
        if file_size < HEADER_SIZE {
            return (false, 0, 0, 0);
        }
        let mut tail = [0u8; HEADER_SIZE];
        let read_offset = file_size - HEADER_SIZE;
        match self.sys_read(fd, &mut tail, Some(read_offset)) {
            Ok(n) if n == HEADER_SIZE => {}
            _ => return (false, 0, 0, 0),
        }
        if &tail[0..8] != line_syscall_rewriter::TRAMPOLINE_MAGIC {
            return (false, 0, 0, 0);
        }
        let Ok(header) = TrampolineHeader64::read_from_bytes(&tail) else {
            return (false, 0, 0, 0);
        };
        (
            true,
            header.file_offset,
            header.vaddr,
            header.trampoline_size,
        )
    }

    fn probe_nearby_trampoline_slot(
        &self,
        preferred_addr: usize,
        code_addr: usize,
        code_end: usize,
        size: usize,
    ) -> Result<UserPtrMut<u8>, MappingError> {
        const JMP_REL32_RANGE: usize = 0x7FFF_0000;
        const PROBE_ROUNDS: u32 = 24;
        let mut step = size.next_power_of_two().max(PAGE_SIZE);
        for _ in 0..PROBE_ROUNDS {
            for candidate in [
                preferred_addr.checked_add(step),
                preferred_addr.checked_sub(step),
            ]
            .into_iter()
            .flatten()
            {
                if candidate.abs_diff(code_addr) > JMP_REL32_RANGE
                    || candidate.abs_diff(code_end) > JMP_REL32_RANGE
                {
                    continue;
                }
                if let Ok(addr) = self.do_mmap_anonymous(
                    Some(candidate),
                    size,
                    ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                    MapFlags::MAP_ANONYMOUS | MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED_NOREPLACE,
                ) {
                    return Ok(addr);
                }
            }
            let Some(next_step) = step.checked_mul(2) else {
                break;
            };
            step = next_step;
        }
        Err(MappingError::OutOfMemory)
    }

    fn apply_trap_fallback(&self, mapped_addr: UserPtrMut<u8>, len: usize, already_rw: bool) {
        let addr = mapped_addr.as_usize();
        let restore_rx = |task: &Self| {
            let _ = task.sys_mprotect_raw(
                mapped_addr,
                len,
                ProtFlags::PROT_READ | ProtFlags::PROT_EXEC,
            );
        };
        let made_rw = already_rw
            || self
                .sys_mprotect_raw(
                    mapped_addr,
                    len,
                    ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                )
                .is_ok();
        if !made_rw {
            line_util_log::warn!(
                addr:? = addr, len:? = len;
                "failed to mprotect code segment RW for trap fallback, leaving it unpatched"
            );
            return;
        }

        let Some(code_owned) = mapped_addr.to_owned_slice::<Platform>(len) else {
            line_util_log::warn!(
                addr:? = addr, len:? = len;
                "failed to read code segment for trap fallback, leaving it unpatched"
            );
            if !already_rw {
                restore_rx(self);
            }
            return;
        };
        let mut code_buf = code_owned.into_vec();
        let code_vaddr = addr as u64;
        match line_syscall_rewriter::trap_all_syscalls_in_code(&mut code_buf, code_vaddr) {
            Ok(count) => {
                if count > 0 {
                    line_util_log::warn!(
                        count:? = count, addr:? = addr, len:? = len;
                        "applied trap fallback to syscall instructions"
                    );
                }
            }
            Err(e) => {
                line_util_log::warn!(
                    err:? = e, addr:? = addr, len:? = len;
                    "failed to disassemble code segment for trap fallback, leaving it unpatched"
                );
                if !already_rw {
                    restore_rx(self);
                }
                return;
            }
        }
        if mapped_addr
            .copy_from_slice::<Platform>(0, &code_buf)
            .is_none()
        {
            line_util_log::warn!(
                addr:? = addr, len:? = len;
                "failed to write trap bytes back to code segment, leaving it unpatched"
            );
        }

        if self
            .sys_mprotect_raw(
                mapped_addr,
                len,
                ProtFlags::PROT_READ | ProtFlags::PROT_EXEC,
            )
            .is_err()
        {
            line_util_log::warn!(
                addr:? = addr, len:? = len;
                "failed to restore code segment to RX after trap fallback"
            );
        }
    }

    #[allow(
        clippy::cast_possible_truncation,
        reason = "span offsets are relative to an ELF file mapping that fits usize"
    )]
    fn maybe_patch_exec_segment(
        &self,
        mapped_addr: UserPtrMut<u8>,
        len: usize,
        fd: i32,
        syscall_entry: usize,
        file_offset: Option<usize>,
    ) -> bool {
        const MAX_STUB_BYTES_PER_SYSCALL: usize = 128;
        const TRAMPOLINE_ENTRY_BYTES: usize = 8;
        const MAX_INITIAL_TRAMPOLINE_SIZE: usize = 4 * 1024 * 1024;
        if !self
            .global
            .elf_patch_cache
            .lock()
            .contains_key(&self.elf_patch_key(fd))
        {
            self.init_elf_patch_state(fd, mapped_addr.as_usize(), file_offset.unwrap_or(0));
        }

        let mut cache = self.global.elf_patch_cache.lock();
        let Some(state) = cache.get_mut(&self.elf_patch_key(fd)) else {
            return true;
        };

        if state.pre_patched {
            if !state.trampoline_mapped && state.trampoline_file_size > 0 {
                let tramp_addr = state.trampoline_addr;
                let tramp_len = align_up(state.trampoline_file_size, PAGE_SIZE);

                let alloc_result = self.do_mmap_anonymous(
                    Some(tramp_addr),
                    tramp_len,
                    ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                    MapFlags::MAP_ANONYMOUS | MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED,
                );
                let Ok(alloc_ptr) = alloc_result else {
                    return false;
                };
                let actual_addr = alloc_ptr.as_usize();
                if actual_addr != tramp_addr {
                    let _ =
                        self.sys_munmap_raw(UserPtrMut::<u8>::from_usize(actual_addr), tramp_len);
                    return false;
                }

                let mut tramp_data = alloc::vec![0u8; state.trampoline_file_size];
                let file_off = state.trampoline_file_offset.trunc();
                let tramp_ptr = UserPtrMut::<u8>::from_usize(tramp_addr);
                match self.sys_read(fd, &mut tramp_data, Some(file_off)) {
                    Ok(n) if n == tramp_data.len() => {}
                    _ => {
                        let _ = self.sys_munmap_raw(tramp_ptr, tramp_len);
                        return false;
                    }
                }

                if tramp_data.len() >= 8 {
                    tramp_data[..8].copy_from_slice(&syscall_entry.to_le_bytes());
                }

                if tramp_ptr
                    .copy_from_slice::<Platform>(0, &tramp_data)
                    .is_none()
                {
                    let _ = self.sys_munmap_raw(tramp_ptr, tramp_len);
                    return false;
                }

                if let Err(err) = self.sys_mprotect_raw(
                    tramp_ptr,
                    tramp_len,
                    ProtFlags::PROT_READ | ProtFlags::PROT_EXEC,
                ) {
                    line_util_log::error!(
                        tramp_addr:% = tramp_ptr.as_usize(),
                        tramp_len:% = tramp_len,
                        errno:? = err;
                        "diag-tramp-mprotect-fail: pre-patched trampoline mprotect(RX) failed, tearing down via munmap -- syscall rewriting for this binary is now BROKEN"
                    );
                    let _ = self.sys_munmap_raw(tramp_ptr, tramp_len);
                    return false;
                }

                state.trampoline_mapped = true;
                state.trampoline_mapped_len = tramp_len;
            }
            return true;
        }

        let addr_usize = mapped_addr.as_usize();
        if !state.trampoline_mapped {
            let tramp_addr = state.trampoline_addr;

            let syscall_upper_bound =
                mapped_addr
                    .to_owned_slice::<Platform>(len)
                    .map_or(0, |owned| {
                        let buf = owned.into_vec();
                        buf.windows(2)
                            .filter(|w| w[0] == 0x0F && w[1] == 0x05)
                            .count()
                    });
            let initial_tramp_size = align_up(
                TRAMPOLINE_ENTRY_BYTES
                    + syscall_upper_bound.saturating_mul(MAX_STUB_BYTES_PER_SYSCALL),
                PAGE_SIZE,
            )
            .clamp(PAGE_SIZE, MAX_INITIAL_TRAMPOLINE_SIZE);

            let far_end_hint = addr_usize.saturating_add(len);
            let actual_addr = self
                .do_mmap_anonymous(
                    Some(tramp_addr),
                    initial_tramp_size,
                    ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                    MapFlags::MAP_ANONYMOUS | MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED_NOREPLACE,
                )
                .or_else(|_| {
                    self.probe_nearby_trampoline_slot(
                        tramp_addr,
                        addr_usize,
                        far_end_hint,
                        initial_tramp_size,
                    )
                })
                .or_else(|_| {
                    self.do_mmap_anonymous(
                        None,
                        initial_tramp_size,
                        ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                        MapFlags::MAP_ANONYMOUS | MapFlags::MAP_PRIVATE,
                    )
                });
            let Ok(actual_addr_ptr) = actual_addr else {
                line_util_log::warn!("failed to allocate trampoline region");
                self.apply_trap_fallback(mapped_addr, len, false);
                return true;
            };
            let actual_addr = actual_addr_ptr.as_usize();

            let far_end = addr_usize.saturating_add(len);
            let distance = actual_addr
                .abs_diff(addr_usize)
                .max(actual_addr.abs_diff(far_end));
            if distance > 0x7FFF_0000 {
                line_util_log::warn!(
                    distance:? = distance;
                    "trampoline too far from code segment, skipping patching"
                );
                let _ = self.sys_munmap_raw(
                    UserPtrMut::<u8>::from_usize(actual_addr),
                    initial_tramp_size,
                );
                self.apply_trap_fallback(mapped_addr, len, false);
                return true;
            }

            state.trampoline_addr = actual_addr;

            let entry_ptr = UserPtrMut::<u8>::from_usize(actual_addr);
            if entry_ptr
                .copy_from_slice::<Platform>(0, &syscall_entry.to_le_bytes())
                .is_none()
            {
                line_util_log::warn!("failed to write syscall entry point to trampoline");
                let _ = self.sys_munmap_raw(
                    UserPtrMut::<u8>::from_usize(actual_addr),
                    initial_tramp_size,
                );
                self.apply_trap_fallback(mapped_addr, len, false);
                return true;
            }
            state.trampoline_cursor = 8;
            state.trampoline_mapped = true;
            state.trampoline_mapped_len = initial_tramp_size;
        }

        let mapping_key = (mapped_addr.as_usize(), len);
        if state.patched_ranges.contains(&mapping_key) {
            return true;
        }
        state.patched_ranges.insert(mapping_key);

        let restore_trampoline_rx = |task: &Self, state: &ElfPatchState| {
            if state.trampoline_mapped_len > 0 {
                let _ = task.sys_mprotect_raw(
                    UserPtrMut::<u8>::from_usize(state.trampoline_addr),
                    state.trampoline_mapped_len,
                    ProtFlags::PROT_READ | ProtFlags::PROT_EXEC,
                );
            }
        };

        if state.trampoline_mapped_len > 0
            && self
                .sys_mprotect_raw(
                    UserPtrMut::<u8>::from_usize(state.trampoline_addr),
                    state.trampoline_mapped_len,
                    ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                )
                .is_err()
        {
            line_util_log::warn!(
                "failed to mprotect trampoline to RW, falling back to trap patching"
            );
            self.apply_trap_fallback(mapped_addr, len, false);
            return true;
        }
        if self
            .sys_mprotect_raw(
                mapped_addr,
                len,
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
            )
            .is_err()
        {
            line_util_log::warn!(
                "failed to mprotect code segment to RW for patching, falling back to trap patching"
            );
            restore_trampoline_rx(self, state);
            self.apply_trap_fallback(mapped_addr, len, false);
            return true;
        }

        let Some(code_owned) = mapped_addr.to_owned_slice::<Platform>(len) else {
            line_util_log::warn!(
                "failed to read code segment for patching, falling back to trap patching"
            );
            let rw_ok = self
                .sys_mprotect_raw(
                    mapped_addr,
                    len,
                    ProtFlags::PROT_READ | ProtFlags::PROT_EXEC,
                )
                .is_ok();
            restore_trampoline_rx(self, state);
            if rw_ok {
                self.apply_trap_fallback(mapped_addr, len, false);
            }
            return true;
        };
        let mut code_buf = code_owned.into_vec();
        let original_code = code_buf.clone();

        let code_vaddr = addr_usize as u64;
        let trampoline_write_vaddr = (state.trampoline_addr + state.trampoline_cursor) as u64;
        let syscall_entry_addr = state.trampoline_addr as u64;

        let map_file_start = file_offset.unwrap_or(0) as u64;
        let map_file_end = map_file_start.saturating_add(len as u64);
        let mut spans: alloc::vec::Vec<(usize, usize)> = alloc::vec::Vec::new();
        match self.executable_file_ranges(fd) {
            Some(ranges) => {
                for range in ranges.iter() {
                    let start = range.start.max(map_file_start);
                    let end = range.end.min(map_file_end);
                    if start < end {
                        spans.push((
                            (start - map_file_start) as usize,
                            (end - map_file_start) as usize,
                        ));
                    }
                }
            }
            None => spans.push((0, len)),
        }

        let mut all_stubs: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
        let mut all_skipped: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
        let mut patch_err = None;
        for (span_start, span_end) in spans {
            let span_len = span_end - span_start;
            let scan_key =
                self.segment_scan_key(fd, (map_file_start as usize) + span_start, span_len);
            let cached = scan_key.and_then(|key| {
                self.global
                    .segment_scan_cache
                    .lock()
                    .get(&key)
                    .map(alloc::sync::Arc::clone)
            });
            let template = match cached {
                Some(template) => Ok(template),
                None => line_syscall_rewriter::scan_code_segment(&code_buf[span_start..span_end])
                    .map(|scanned| {
                        let scanned = alloc::sync::Arc::new(scanned);
                        if let Some(key) = scan_key {
                            self.global
                                .segment_scan_cache
                                .lock()
                                .insert(key, alloc::sync::Arc::clone(&scanned));
                        }
                        scanned
                    }),
            };
            let outcome = template.and_then(|template| {
                line_syscall_rewriter::patch_code_segment_scanned(
                    &template,
                    &mut code_buf[span_start..span_end],
                    code_vaddr + span_start as u64,
                    trampoline_write_vaddr + all_stubs.len() as u64,
                    syscall_entry_addr,
                )
            });
            match outcome {
                Ok((stubs, skipped_addrs)) => {
                    all_stubs.extend_from_slice(&stubs);
                    all_skipped.extend_from_slice(&skipped_addrs);
                }
                Err(e) => {
                    patch_err = Some(e);
                    break;
                }
            }
        }
        let patch_result = if let Some(e) = patch_err {
            Err(e)
        } else {
            if !all_skipped.is_empty() {
                line_util_log::warn!(
                    count:? = all_skipped.len(), addrs:? = all_skipped;
                    "syscall instruction(s) could not be patched"
                );
            }
            Ok(all_stubs)
        };
        match patch_result {
            Ok(stubs) if !stubs.is_empty() => {
                let Some(new_cursor) = state.trampoline_cursor.checked_add(stubs.len()) else {
                    line_util_log::warn!("trampoline cursor overflow");
                    self.apply_trap_fallback(mapped_addr, len, true);
                    restore_trampoline_rx(self, state);
                    return true;
                };
                let tramp_pages_needed = align_up(new_cursor, PAGE_SIZE);
                if tramp_pages_needed > state.trampoline_mapped_len {
                    let extra_start = state.trampoline_addr + state.trampoline_mapped_len;
                    let extra_len = tramp_pages_needed - state.trampoline_mapped_len;
                    let extend_result = self.do_mmap_anonymous(
                        Some(extra_start),
                        extra_len,
                        ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                        MapFlags::MAP_ANONYMOUS
                            | MapFlags::MAP_PRIVATE
                            | MapFlags::MAP_FIXED_NOREPLACE,
                    );
                    if extend_result.is_err() {
                        line_util_log::warn!("failed to expand trampoline region");
                        self.apply_trap_fallback(mapped_addr, len, true);
                        restore_trampoline_rx(self, state);
                        return true;
                    }
                    state.trampoline_mapped_len = tramp_pages_needed;
                }

                let tramp_write_ptr =
                    UserPtrMut::<u8>::from_usize(state.trampoline_addr + state.trampoline_cursor);
                if tramp_write_ptr
                    .copy_from_slice::<Platform>(0, &stubs)
                    .is_none()
                {
                    line_util_log::warn!("failed to write trampoline stubs");
                    let _ = self.sys_mprotect_raw(
                        mapped_addr,
                        len,
                        ProtFlags::PROT_READ | ProtFlags::PROT_EXEC,
                    );
                    restore_trampoline_rx(self, state);
                    self.apply_trap_fallback(mapped_addr, len, false);
                    return true;
                }

                if mapped_addr
                    .copy_from_slice::<Platform>(0, &code_buf)
                    .is_none()
                {
                    line_util_log::warn!("failed to write patched code back to code segment");
                    let _ = mapped_addr.copy_from_slice::<Platform>(0, &original_code);
                    let _ = self.sys_mprotect_raw(
                        mapped_addr,
                        len,
                        ProtFlags::PROT_READ | ProtFlags::PROT_EXEC,
                    );
                    restore_trampoline_rx(self, state);
                    self.apply_trap_fallback(mapped_addr, len, false);
                    return true;
                }
                state.trampoline_cursor = new_cursor;
                state.runtime_patches_committed = true;
            }
            Ok(_) => {
                if code_buf != original_code
                    && mapped_addr
                        .copy_from_slice::<Platform>(0, &code_buf)
                        .is_none()
                {
                    line_util_log::warn!("failed to write trap bytes back to code segment");
                    let _ = mapped_addr.copy_from_slice::<Platform>(0, &original_code);
                    restore_trampoline_rx(self, state);
                    self.apply_trap_fallback(mapped_addr, len, true);
                    return true;
                }
            }
            Err(e) => {
                line_util_log::warn!(err:? = e; "patch_code_segment failed");
                self.apply_trap_fallback(mapped_addr, len, true);
                restore_trampoline_rx(self, state);
                return true;
            }
        }

        let _ = self.sys_mprotect_raw(
            mapped_addr,
            len,
            ProtFlags::PROT_READ | ProtFlags::PROT_EXEC,
        );
        restore_trampoline_rx(self, state);
        true
    }

    fn executable_file_ranges(
        &self,
        fd: i32,
    ) -> Option<alloc::sync::Arc<alloc::vec::Vec<core::ops::Range<u64>>>> {
        let stat = self.sys_fstat(fd).ok()?;
        let key = (stat.st_dev, stat.st_ino);
        if let Some(cached) = self.global.exec_ranges_cache.lock().get(&key) {
            return Some(alloc::sync::Arc::clone(cached));
        }

        let mut header = [0u8; line_syscall_rewriter::ELF_HEADER_LEN];
        self.read_exact_at(fd, &mut header, 0)?;
        let (e_shoff, e_shentsize, e_shnum) =
            line_syscall_rewriter::section_header_table_location(&header)?;
        let total = e_shentsize.checked_mul(e_shnum)?;
        if total > 16 * 1024 * 1024 {
            return None;
        }
        let mut section_headers = alloc::vec![0u8; total];
        self.read_exact_at(fd, &mut section_headers, usize::try_from(e_shoff).ok()?)?;

        let ranges = alloc::sync::Arc::new(line_syscall_rewriter::executable_section_file_ranges(
            &section_headers,
            e_shentsize,
            e_shnum,
        ));
        if ranges.is_empty() {
            return None;
        }
        self.global
            .exec_ranges_cache
            .lock()
            .insert(key, alloc::sync::Arc::clone(&ranges));
        Some(ranges)
    }

    fn read_exact_at(&self, fd: i32, buf: &mut [u8], offset: usize) -> Option<()> {
        let mut done = 0;
        while done < buf.len() {
            match self.sys_read(fd, &mut buf[done..], Some(offset + done)) {
                Ok(0) => return None,
                Ok(n) => done += n,
                Err(Errno::EINTR) => {}
                Err(_) => return None,
            }
        }
        Some(())
    }

    fn segment_scan_key(&self, fd: i32, offset: usize, len: usize) -> Option<SegmentScanKey> {
        let stat = self.sys_fstat(fd).ok()?;
        Some((stat.st_dev, stat.st_ino, offset, len))
    }

    fn elf_patch_key(&self, fd: i32) -> ElfPatchKey {
        (self.pid.get(), fd)
    }

    pub(crate) fn finalize_elf_patch(&self, fd: i32) {
        let state = self
            .global
            .elf_patch_cache
            .lock()
            .remove(&self.elf_patch_key(fd));
        if let Some(state) = state
            && state.trampoline_mapped
            && !state.pre_patched
            && !state.runtime_patches_committed
        {
            let tramp_len = state.trampoline_mapped_len;
            if tramp_len > 0 {
                let _ = self.sys_munmap(
                    UserPtrMut::<u8>::from_usize(state.trampoline_addr),
                    tramp_len,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use line::fs::{Mode, OFlags};
    #[cfg(target_os = "linux")]
    use line::platform::PageManagementProvider;
    #[cfg(target_os = "linux")]
    use line_common_linux::MRemapFlags;
    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    use line_common_linux::errno::Errno;
    use line_common_linux::{MapFlags, ProtFlags};

    use crate::syscalls::tests::TestPlatform as Platform;
    use crate::{UserPtrMut, syscalls::tests::init_platform};
    use line::mm::linux::PAGE_SIZE;

    #[test]
    #[cfg(target_os = "linux")]
    fn test_anonymous_mmap() {
        let task = init_platform(None);

        let addr = task
            .sys_mmap(
                0,
                0x2000,
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_ANON | MapFlags::MAP_PRIVATE,
                -1,
                0,
            )
            .unwrap();
        addr.write_slice_at_offset::<Platform>(0, &[0xff; 0x2000])
            .unwrap();
        assert_eq!(addr.read_at_offset::<Platform>(0x1000).unwrap(), 0xff,);
        task.sys_munmap(addr, 0x2000).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_file_backed_mmap() {
        let task = init_platform(None);

        let content = b"Hello, world!";
        let fd = task
            .sys_open("test.txt", OFlags::RDWR | OFlags::CREAT, Mode::RWXU)
            .unwrap();
        let fd = i32::try_from(fd).unwrap();
        assert_eq!(task.sys_write(fd, content, None).unwrap(), content.len());
        let addr = task
            .sys_mmap(
                0,
                0x1000,
                ProtFlags::PROT_READ,
                MapFlags::MAP_PRIVATE,
                fd,
                0,
            )
            .unwrap();
        assert_eq!(
            addr.to_owned_slice::<Platform>(content.len())
                .unwrap()
                .as_ref(),
            content.as_slice(),
        );
        task.sys_munmap(addr, 0x1000).unwrap();
        task.sys_close(fd).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_mremap() {
        let task = init_platform(None);

        let old_size = PAGE_SIZE;
        let new_size = 2 * PAGE_SIZE;

        let addr = task
            .sys_mmap(
                0,
                new_size,
                ProtFlags::PROT_READ,
                MapFlags::MAP_ANON | MapFlags::MAP_PRIVATE,
                -1,
                0,
            )
            .unwrap();

        assert!(matches!(
            task.sys_mremap(
                addr,
                old_size,
                new_size,
                line_common_linux::MRemapFlags::empty(),
                0
            ),
            Err(line_common_linux::errno::Errno::ENOMEM)
        ),);
        let new_addr = task
            .sys_mremap(
                addr,
                old_size,
                new_size,
                line_common_linux::MRemapFlags::MREMAP_MAYMOVE,
                0,
            )
            .unwrap();
        task.sys_munmap(addr, new_size).unwrap();
        task.sys_munmap(new_addr, new_size).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_mmap_fixed_noreplace() {
        let task = init_platform(None);

        let page = PAGE_SIZE;

        let probe_len = 4 * page;
        let base_addr = task
            .sys_mmap(
                0,
                probe_len,
                ProtFlags::PROT_READ,
                MapFlags::MAP_ANON | MapFlags::MAP_PRIVATE,
                -1,
                0,
            )
            .unwrap();
        task.sys_munmap(base_addr, probe_len).unwrap();
        let base_addr = base_addr.as_usize() + page;

        let addr1 = task
            .sys_mmap(
                base_addr,
                2 * page,
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_ANON | MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
            .unwrap();
        assert_eq!(
            addr1.as_usize(),
            base_addr,
            "First mapping should be at exact address"
        );

        let err = task
            .sys_mmap(
                addr1.as_usize(),
                page,
                ProtFlags::PROT_READ,
                MapFlags::MAP_ANON | MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
            .unwrap_err();
        assert_eq!(err, Errno::EEXIST);

        let err = task
            .sys_mmap(
                addr1.as_usize() + page,
                2 * page,
                ProtFlags::PROT_READ,
                MapFlags::MAP_ANON | MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
            .unwrap_err();
        assert_eq!(err, Errno::EEXIST);

        let err = task
            .sys_mmap(
                addr1.as_usize() - page,
                2 * page,
                ProtFlags::PROT_READ,
                MapFlags::MAP_ANON | MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
            .unwrap_err();
        assert_eq!(err, Errno::EEXIST);

        let addr2 = task
            .sys_mmap(
                addr1.as_usize() + 2 * page,
                page,
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_ANON | MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
            .unwrap();
        assert_eq!(addr2.as_usize(), addr1.as_usize() + 2 * page);

        let addr3 = task
            .sys_mmap(
                addr1.as_usize() - page,
                page,
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_ANON | MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
            .unwrap();
        assert_eq!(addr3.as_usize(), addr1.as_usize() - page);

        let err = task
            .sys_mmap(
                0,
                page,
                ProtFlags::PROT_READ,
                MapFlags::MAP_ANON | MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
            .unwrap_err();
        assert_eq!(err, Errno::EPERM);

        task.sys_munmap(addr3, page).unwrap();
        task.sys_munmap(addr1, 2 * page).unwrap();
        task.sys_munmap(addr2, page).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_collision_with_global_allocator() {
        let task = init_platform(None);
        let platform = task.global.platform;
        let mut data = alloc::vec::Vec::new();
        let addr = loop {
            #[allow(
                unused_variables,
                reason = "the following features are mutually exclusive"
            )]
            #[cfg(target_os = "windows")]
            let addr = {
                let buf = alloc::vec::Vec::<u8>::with_capacity(0x10_0000);
                let addr = buf.as_ptr() as usize;
                data.push(buf);
                addr
            };
            #[cfg(target_os = "linux")]
            let addr = {
                let addr = unsafe {
                    libc::mmap(
                        core::ptr::null_mut(),
                        0x10_000,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                        -1,
                        0,
                    )
                } as usize;
                data.push(alloc::vec::Vec::<u8>::from(unsafe {
                    core::slice::from_raw_parts(addr as *const u8, 0x10_000)
                }));
                addr
            };

            let mut included = false;
            for r in <crate::syscalls::tests::TestPlatform as PageManagementProvider<
                4096,
            >>::reserved_pages(platform)
            {
                if r.contains(&addr) {
                    included = true;
                    break;
                }
            }

            if !included {
                if let Ok(ptr) = task.sys_mmap(
                    addr - 0x1000,
                    0x1000,
                    ProtFlags::PROT_READ,
                    MapFlags::MAP_PRIVATE | MapFlags::MAP_ANON,
                    -1,
                    0,
                ) {
                    if ptr.as_usize() != addr - 0x1000 {
                        task.sys_munmap(ptr, 0x1000).unwrap();
                        continue;
                    }
                    break addr;
                }
            }
        };

        let res = task
            .sys_mmap(
                addr,
                0x1000,
                ProtFlags::PROT_READ,
                MapFlags::MAP_PRIVATE | MapFlags::MAP_ANON,
                -1,
                0,
            )
            .unwrap();
        assert_ne!(res.as_usize(), 0);
        assert_ne!(res.as_usize(), addr);

        let err = task
            .sys_mremap(
                UserPtrMut::from_usize(addr - 0x1000),
                0x1000,
                0x2000,
                MRemapFlags::empty(),
                addr - 0x1000,
            )
            .unwrap_err();
        assert_eq!(err, Errno::ENOMEM);
    }

    #[test]
    fn test_memfd_create_shared_mapping_across_two_independent_mmaps() {
        let task = init_platform(None);

        let fd = task
            .sys_memfd_create(line_common_linux::MfdFlags::empty())
            .unwrap();
        let fd = i32::try_from(fd).unwrap();

        task.sys_ftruncate(fd, 0x1000).unwrap();

        let addr1 = task
            .sys_mmap(
                0,
                0x1000,
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_SHARED,
                fd,
                0,
            )
            .unwrap();
        let addr2 = task
            .sys_mmap(
                0,
                0x1000,
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_SHARED,
                fd,
                0,
            )
            .unwrap();
        assert_ne!(addr1.as_usize(), addr2.as_usize());

        addr1
            .write_slice_at_offset::<Platform>(0, &[0xab; 0x10])
            .unwrap();
        assert_eq!(addr2.read_at_offset::<Platform>(0).unwrap(), 0xab_u8);

        task.sys_munmap(addr1, 0x1000).unwrap();
        task.sys_munmap(addr2, 0x1000).unwrap();
        task.sys_close(fd).unwrap();
    }

    #[test]
    fn test_memfd_create_write_then_mmap_sees_the_written_bytes() {
        let task = init_platform(None);

        let fd = task
            .sys_memfd_create(line_common_linux::MfdFlags::empty())
            .unwrap();
        let fd = i32::try_from(fd).unwrap();

        task.sys_ftruncate(fd, 0x1000).unwrap();
        let content = [0xDD_u8, 0xCC, 0xBB, 0xAA].repeat(4);
        assert_eq!(task.sys_write(fd, &content, None).unwrap(), content.len());

        let addr = task
            .sys_mmap(
                0,
                0x1000,
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_SHARED,
                fd,
                0,
            )
            .unwrap();
        assert_eq!(
            addr.to_owned_slice::<Platform>(content.len())
                .unwrap()
                .as_ref(),
            content.as_slice(),
        );

        task.sys_munmap(addr, 0x1000).unwrap();
        task.sys_close(fd).unwrap();
    }

    #[test]
    fn test_memfd_create_mmap_before_ftruncate_is_usable() {
        let task = init_platform(None);

        let fd = task
            .sys_memfd_create(line_common_linux::MfdFlags::CLOEXEC)
            .unwrap();
        let fd = i32::try_from(fd).unwrap();

        let addr = task
            .sys_mmap(
                0,
                0x1000,
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_SHARED,
                fd,
                0,
            )
            .expect("mmap of a fresh memfd must produce a mapping, not ENODEV");

        assert_eq!(addr.read_at_offset::<Platform>(0).unwrap(), 0_u8);
        addr.write_slice_at_offset::<Platform>(0, &[0x5a; 0x10])
            .unwrap();
        assert_eq!(addr.read_at_offset::<Platform>(0).unwrap(), 0x5a_u8);

        task.sys_munmap(addr, PAGE_SIZE).unwrap();
        task.sys_close(fd).unwrap();
    }

    #[test]
    fn test_map_shared_anonymous() {
        let task = init_platform(None);

        let len = 2 * PAGE_SIZE;

        let addr = task
            .sys_mmap(
                0,
                len,
                ProtFlags::PROT_READ,
                MapFlags::MAP_ANON | MapFlags::MAP_SHARED,
                -1,
                0,
            )
            .unwrap();

        let _val: u8 = addr.read_at_offset::<Platform>(0).unwrap();

        task.sys_mprotect(addr, len, ProtFlags::PROT_READ | ProtFlags::PROT_WRITE)
            .unwrap();
        addr.write_slice_at_offset::<Platform>(0, &[0xab; 0x10])
            .unwrap();
        assert_eq!(addr.read_at_offset::<Platform>(0).unwrap(), 0xab_u8);

        task.sys_mprotect(addr, len, ProtFlags::PROT_READ).unwrap();

        #[cfg(not(target_vendor = "apple"))]
        task.sys_mprotect(addr, len, ProtFlags::PROT_READ_EXEC)
            .unwrap();
        #[cfg(target_vendor = "apple")]
        assert_eq!(
            task.sys_mprotect(addr, len, ProtFlags::PROT_READ_EXEC)
                .unwrap_err(),
            Errno::EACCES,
        );

        task.sys_munmap(addr, len).unwrap();
    }

    #[test]
    fn test_map_shared_anonymous_writable() {
        let task = init_platform(None);

        let addr = task
            .sys_mmap(
                0,
                0x1000,
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_ANON | MapFlags::MAP_SHARED,
                -1,
                0,
            )
            .unwrap();

        addr.write_slice_at_offset::<Platform>(0, &[0xcd; 0x10])
            .unwrap();
        assert_eq!(addr.read_at_offset::<Platform>(0).unwrap(), 0xcd_u8);

        task.sys_munmap(addr, 0x1000).unwrap();
    }

    #[test]
    fn test_map_shared_survives_fork_duplicate() {
        let task = init_platform(None);

        let addr = task
            .sys_mmap(
                0,
                0x1000,
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_ANON | MapFlags::MAP_SHARED,
                -1,
                0,
            )
            .unwrap();
        addr.write_slice_at_offset::<Platform>(0, &[0x11; 0x10])
            .unwrap();

        let (_child_pm, relocations) =
            unsafe { task.process().pm().duplicate(&task.global.line) }.unwrap();
        let child_addr: UserPtrMut<u8> =
            UserPtrMut::from_usize(relocations.translate(addr.as_usize()).unwrap());

        assert_eq!(child_addr.read_at_offset::<Platform>(0).unwrap(), 0x11_u8);

        child_addr
            .write_slice_at_offset::<Platform>(0, &[0x22; 0x10])
            .unwrap();
        assert_eq!(addr.read_at_offset::<Platform>(0).unwrap(), 0x22_u8);

        addr.write_slice_at_offset::<Platform>(0, &[0x33; 0x10])
            .unwrap();
        assert_eq!(child_addr.read_at_offset::<Platform>(0).unwrap(), 0x33_u8);

        task.sys_munmap(addr, 0x1000).unwrap();
    }

    #[test]
    fn test_map_shared_readonly_file() {
        let task = init_platform(None);

        let content = b"Hello, shared!";
        let fd = task
            .sys_open("shared.txt", OFlags::RDWR | OFlags::CREAT, Mode::RWXU)
            .unwrap();
        let fd = i32::try_from(fd).unwrap();
        assert_eq!(task.sys_write(fd, content, None).unwrap(), content.len());

        let len = PAGE_SIZE;

        let addr = task
            .sys_mmap(0, len, ProtFlags::PROT_READ, MapFlags::MAP_SHARED, fd, 0)
            .unwrap();

        assert_eq!(
            addr.to_owned_slice::<Platform>(content.len())
                .unwrap()
                .as_ref(),
            content.as_slice(),
        );

        task.sys_mprotect(addr, len, ProtFlags::PROT_READ | ProtFlags::PROT_WRITE)
            .expect("mprotect may add write to a MAP_SHARED mapping of an O_RDWR fd");
        addr.write_slice_at_offset::<Platform>(0, b"W").unwrap();
        assert_eq!(addr.read_at_offset::<Platform>(0).unwrap(), b'W');

        task.sys_munmap(addr, len).unwrap();
        task.sys_close(fd).unwrap();
    }

    #[test]
    fn test_map_shared_writable_file_is_shared_between_mappers() {
        let task = init_platform(None);
        let fd = task
            .sys_open(
                "shared_writable.txt",
                OFlags::RDWR | OFlags::CREAT,
                Mode::RWXU,
            )
            .unwrap();
        let fd = i32::try_from(fd).unwrap();
        assert_eq!(task.sys_write(fd, b"seed", None).unwrap(), 4);

        let writer = task
            .sys_mmap(
                0,
                PAGE_SIZE,
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_SHARED,
                fd,
                0,
            )
            .expect("MAP_SHARED|PROT_WRITE on a file must map, not fail with ENODEV");

        assert_eq!(writer.read_at_offset::<Platform>(0).unwrap(), b's');

        let reader = task
            .sys_mmap(
                0,
                PAGE_SIZE,
                ProtFlags::PROT_READ,
                MapFlags::MAP_SHARED,
                fd,
                0,
            )
            .expect("a second MAP_SHARED mapping of the same file must succeed");
        writer
            .write_slice_at_offset::<Platform>(0, b"MADE")
            .unwrap();
        assert_eq!(reader.read_at_offset::<Platform>(0).unwrap(), b'M');

        let mut via_read = [0u8; 4];
        assert_eq!(task.sys_read(fd, &mut via_read, Some(0)).unwrap(), 4);
        assert_eq!(&via_read, b"seed");

        task.sys_munmap(reader, PAGE_SIZE).unwrap();
        task.sys_munmap(writer, PAGE_SIZE).unwrap();
        task.sys_close(fd).unwrap();
    }

    #[test]
    fn test_dev_shm_file_supports_map_shared_write() {
        let task = init_platform(None);
        let _ = task.sys_mkdirat(
            line_common_linux::AT_FDCWD,
            "/dev",
            (Mode::RWXU | Mode::RGRP | Mode::ROTH).bits(),
        );
        task.sys_mkdirat(
            line_common_linux::AT_FDCWD,
            "/dev/shm",
            (Mode::RWXU | Mode::RWXG | Mode::RWXO).bits(),
        )
        .unwrap();

        let fd = task
            .sys_open(
                "/dev/shm/probe_name",
                OFlags::RDWR | OFlags::CREAT | OFlags::EXCL,
                Mode::RUSR | Mode::WUSR,
            )
            .unwrap();
        let fd = i32::try_from(fd).unwrap();

        task.sys_ftruncate(fd, 0x1000).unwrap();

        let addr = task
            .sys_mmap(
                0,
                0x1000,
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_SHARED,
                fd,
                0,
            )
            .unwrap();
        addr.write_slice_at_offset::<Platform>(0, &[0xab; 0x10])
            .unwrap();
        assert_eq!(addr.read_at_offset::<Platform>(0).unwrap(), 0xab_u8);

        task.sys_munmap(addr, 0x1000).unwrap();
        task.sys_close(fd).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_madvise() {
        let task = init_platform(None);

        let addr = task
            .sys_mmap(
                0,
                0x2000,
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_ANON | MapFlags::MAP_PRIVATE,
                -1,
                0,
            )
            .unwrap();

        addr.write_slice_at_offset::<Platform>(0, &[0xff; 0x10])
            .unwrap();

        assert!(
            task.sys_madvise(addr, 0x2000, line_common_linux::MadviseBehavior::Normal)
                .is_ok()
        );

        assert!(
            task.sys_madvise(addr, 0x2000, line_common_linux::MadviseBehavior::DontNeed)
                .is_ok()
        );

        addr.to_owned_slice::<Platform>(0x10)
            .unwrap()
            .iter()
            .for_each(|&x| {
                assert_eq!(x, 0);
            });

        task.sys_munmap(addr, 0x2000).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn madvise_covers_every_behavior_without_panicking() {
        use line_common_linux::MadviseBehavior;

        let task = init_platform(None);
        let addr = task
            .sys_mmap(
                0,
                0x1000,
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_ANON | MapFlags::MAP_PRIVATE,
                -1,
                0,
            )
            .unwrap();

        for advice in [
            MadviseBehavior::Random,
            MadviseBehavior::Sequential,
            MadviseBehavior::WillNeed,
            MadviseBehavior::Mergeable,
            MadviseBehavior::Unmergeable,
            MadviseBehavior::HugePage,
            MadviseBehavior::NoHugePage,
            MadviseBehavior::DontDump,
            MadviseBehavior::DoDump,
            MadviseBehavior::WipeOnFork,
            MadviseBehavior::KeepOnFork,
            MadviseBehavior::Cold,
            MadviseBehavior::Pageout,
            MadviseBehavior::PopulateRead,
            MadviseBehavior::PopulateWrite,
            MadviseBehavior::DontNeedLocked,
        ] {
            assert!(
                task.sys_madvise(addr, 0x1000, advice).is_ok(),
                "advisory-only madvise behavior must succeed as a no-op, not panic"
            );
        }

        for advice in [
            MadviseBehavior::Remove,
            MadviseBehavior::HWPoison,
            MadviseBehavior::SoftOffline,
        ] {
            assert_eq!(
                task.sys_madvise(addr, 0x1000, advice).unwrap_err(),
                Errno::EINVAL,
                "unsupported-mapping madvise behavior must fail cleanly, not panic"
            );
        }

        task.sys_munmap(addr, 0x1000).unwrap();
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn test_fallible_read() {
        let _ = init_platform(None);

        let ptr = UserPtrMut::<u8>::from_usize(0xdeadbeef);
        let result = ptr.read_at_offset::<Platform>(0);
        assert!(result.is_none());
    }
}
