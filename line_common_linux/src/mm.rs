use line::{
    mm::linux::{
        CreatePagesFlags, MappingError, NonZeroAddress, NonZeroPageSize, PAGE_SIZE, VmemUnmapError,
    },
    platform::page_mgmt::{DeallocationError, MemoryRegionPermissions},
};

use crate::{MRemapFlags, MapFlags, ProtFlags, UserPtrMut, errno::Errno};

const PAGE_MASK: usize = !(PAGE_SIZE - 1);

pub fn do_mmap<
    Platform: line::platform::RawPointerProvider
        + line::sync::RawSyncPrimitivesProvider
        + line::platform::PageManagementProvider<{ line::mm::linux::PAGE_SIZE }>,
>(
    pm: &line::mm::PageManager<Platform, { line::mm::linux::PAGE_SIZE }>,
    suggested_addr: Option<usize>,
    len: usize,
    prot: ProtFlags,
    flags: MapFlags,
    ensure_space_after: bool,
    op: impl FnOnce(UserPtrMut<u8>) -> Result<usize, line::mm::linux::MappingError>,
) -> Result<UserPtrMut<u8>, line::mm::linux::MappingError> {
    let op = |p: Platform::RawMutPointer<u8>| op(UserPtrMut::from_platform_ptr::<Platform>(p));
    let flags = {
        let mut create_flags = CreatePagesFlags::empty();
        create_flags.set(
            CreatePagesFlags::FIXED_ADDR,
            flags.intersects(MapFlags::MAP_FIXED | MapFlags::MAP_FIXED_NOREPLACE),
        );
        create_flags.set(
            CreatePagesFlags::NOREPLACE,
            flags.contains(MapFlags::MAP_FIXED_NOREPLACE),
        );
        create_flags.set(
            CreatePagesFlags::POPULATE_PAGES_IMMEDIATELY,
            flags.contains(MapFlags::MAP_POPULATE),
        );
        create_flags.set(CreatePagesFlags::ENSURE_SPACE_AFTER, ensure_space_after);
        create_flags.set(
            CreatePagesFlags::MAP_FILE,
            !flags.contains(MapFlags::MAP_ANONYMOUS),
        );
        create_flags.set(
            CreatePagesFlags::SHARED,
            flags.contains(MapFlags::MAP_SHARED),
        );
        create_flags
    };
    let suggested_addr = match suggested_addr {
        Some(addr) => Some(NonZeroAddress::new(addr).ok_or(MappingError::UnAligned)?),
        None => None,
    };
    let length = NonZeroPageSize::new(len).ok_or(MappingError::UnAligned)?;
    let is_fixed_addr = flags.contains(CreatePagesFlags::FIXED_ADDR);
    let mut permissions = MemoryRegionPermissions::empty();
    permissions.set(
        MemoryRegionPermissions::READ,
        prot.contains(ProtFlags::PROT_READ),
    );
    permissions.set(
        MemoryRegionPermissions::WRITE,
        prot.contains(ProtFlags::PROT_WRITE),
    );
    permissions.set(
        MemoryRegionPermissions::EXEC,
        prot.contains(ProtFlags::PROT_EXEC),
    );
    let result =
        unsafe { pm.create_pages_with_permissions(suggested_addr, length, flags, permissions, op) };
    if let (Ok(ptr), Some(requested)) = (&result, suggested_addr)
        && is_fixed_addr
        && line::platform::RawConstPointer::as_usize(ptr) != requested.as_usize()
    {
        return Err(line::platform::page_mgmt::AllocationError::AddressInUse.into());
    }
    result.map(UserPtrMut::from_platform_ptr::<Platform>)
}

pub fn sys_munmap<
    Platform: line::platform::RawPointerProvider
        + line::sync::RawSyncPrimitivesProvider
        + line::platform::PageManagementProvider<{ line::mm::linux::PAGE_SIZE }>,
>(
    pm: &line::mm::PageManager<Platform, { line::mm::linux::PAGE_SIZE }>,
    addr: UserPtrMut<u8>,
    len: usize,
) -> Result<(), Errno> {
    if addr.as_usize() & !PAGE_MASK != 0 {
        return Err(Errno::EINVAL);
    }
    if len == 0 {
        return Err(Errno::EINVAL);
    }
    let aligned_len = len
        .checked_next_multiple_of(PAGE_SIZE)
        .ok_or(Errno::EINVAL)?;
    if addr.as_usize().checked_add(aligned_len).is_none() {
        return Err(Errno::EINVAL);
    }

    match unsafe { pm.remove_pages(addr.to_platform_ptr::<Platform>(), aligned_len) } {
        Err(VmemUnmapError::UnAligned) => Err(Errno::EINVAL),
        Err(VmemUnmapError::UnmapError(e)) => match e {
            DeallocationError::Unaligned => Err(Errno::EINVAL),
            DeallocationError::AlreadyUnallocated => Ok(()),
            _ => unimplemented!(),
        },
        Ok(()) => Ok(()),
    }
}

pub fn sys_mprotect<
    Platform: line::platform::RawPointerProvider
        + line::sync::RawSyncPrimitivesProvider
        + line::platform::PageManagementProvider<{ line::mm::linux::PAGE_SIZE }>,
>(
    pm: &line::mm::PageManager<Platform, { line::mm::linux::PAGE_SIZE }>,
    addr: UserPtrMut<u8>,
    len: usize,
    prot: ProtFlags,
) -> Result<(), Errno> {
    if addr.as_usize() & !PAGE_MASK != 0 {
        return Err(Errno::EINVAL);
    }
    if len == 0 {
        return Ok(());
    }
    let Some(len) = len.checked_next_multiple_of(line::mm::linux::PAGE_SIZE) else {
        return Err(Errno::ENOMEM);
    };

    let addr = addr.to_platform_ptr::<Platform>();
    let permissions = {
        let mut permissions = MemoryRegionPermissions::empty();
        if prot.contains(ProtFlags::PROT_READ) {
            permissions |= MemoryRegionPermissions::READ;
        }
        if prot.contains(ProtFlags::PROT_WRITE) {
            permissions |= MemoryRegionPermissions::WRITE;
        }
        if prot.contains(ProtFlags::PROT_EXEC) {
            permissions |= MemoryRegionPermissions::EXEC;
        }
        permissions
    };
    unsafe { pm.change_page_permissions(addr, len, permissions, "guest_mprotect") }
        .map_err(Errno::from)
}

pub fn sys_mremap<
    Platform: line::platform::RawPointerProvider
        + line::sync::RawSyncPrimitivesProvider
        + line::platform::PageManagementProvider<{ line::mm::linux::PAGE_SIZE }>,
>(
    pm: &line::mm::PageManager<Platform, { line::mm::linux::PAGE_SIZE }>,
    old_addr: UserPtrMut<u8>,
    old_size: usize,
    new_size: usize,
    flags: MRemapFlags,
    _new_addr: usize,
) -> Result<UserPtrMut<u8>, Errno> {
    if flags.intersects(
        (MRemapFlags::MREMAP_FIXED | MRemapFlags::MREMAP_MAYMOVE | MRemapFlags::MREMAP_DONTUNMAP)
            .complement(),
    ) {
        return Err(Errno::EINVAL);
    }
    if flags.contains(MRemapFlags::MREMAP_FIXED) && !flags.contains(MRemapFlags::MREMAP_MAYMOVE) {
        return Err(Errno::EINVAL);
    }
    if flags.contains(MRemapFlags::MREMAP_DONTUNMAP)
        && (!flags.contains(MRemapFlags::MREMAP_MAYMOVE) || old_size != new_size)
    {
        return Err(Errno::EINVAL);
    }
    if old_addr.as_usize() & !PAGE_MASK != 0 {
        return Err(Errno::EINVAL);
    }

    let old_size = old_size
        .checked_next_multiple_of(PAGE_SIZE)
        .ok_or(Errno::EINVAL)?;
    let new_size = new_size
        .checked_next_multiple_of(PAGE_SIZE)
        .ok_or(Errno::EINVAL)?;
    if new_size == 0 {
        return Err(Errno::EINVAL);
    }

    if flags.intersects(MRemapFlags::MREMAP_FIXED | MRemapFlags::MREMAP_DONTUNMAP) {
        #[cfg(debug_assertions)]
        todo!("Unsupported flags {:?}", flags);
        #[cfg(not(debug_assertions))]
        return Err(Errno::EINVAL);
    }

    unsafe {
        pm.remap_pages(
            old_addr.to_platform_ptr::<Platform>(),
            old_size,
            new_size,
            flags.contains(MRemapFlags::MREMAP_MAYMOVE),
        )
    }
    .map(UserPtrMut::from_platform_ptr::<Platform>)
    .map_err(Errno::from)
}

pub fn sys_brk<
    Platform: line::platform::RawPointerProvider
        + line::sync::RawSyncPrimitivesProvider
        + line::platform::PageManagementProvider<{ line::mm::linux::PAGE_SIZE }>,
>(
    pm: &line::mm::PageManager<Platform, { line::mm::linux::PAGE_SIZE }>,
    addr: UserPtrMut<u8>,
) -> Result<usize, Errno> {
    unsafe { pm.brk(addr.as_usize()) }.map_err(Errno::from)
}

pub fn sys_madvise<
    Platform: line::platform::RawPointerProvider
        + line::sync::RawSyncPrimitivesProvider
        + line::platform::PageManagementProvider<{ line::mm::linux::PAGE_SIZE }>,
>(
    pm: &line::mm::PageManager<Platform, { line::mm::linux::PAGE_SIZE }>,
    addr: UserPtrMut<u8>,
    len: usize,
    advice: crate::MadviseBehavior,
) -> Result<(), Errno> {
    if addr.as_usize() & !PAGE_MASK != 0 {
        return Err(Errno::EINVAL);
    }
    if len == 0 {
        return Ok(());
    }
    let Some(aligned_len) = len.checked_next_multiple_of(PAGE_SIZE) else {
        return Err(Errno::EINVAL);
    };
    let Some(_end) = addr.as_usize().checked_add(aligned_len) else {
        return Err(Errno::EINVAL);
    };

    let addr = addr.to_platform_ptr::<Platform>();
    match advice {
        crate::MadviseBehavior::Normal => Ok(()),
        crate::MadviseBehavior::DontFork => {
            unsafe { pm.set_range_dont_fork(addr, aligned_len, true) }.map_err(Errno::from)
        }
        crate::MadviseBehavior::DoFork => {
            unsafe { pm.set_range_dont_fork(addr, aligned_len, false) }.map_err(Errno::from)
        }
        crate::MadviseBehavior::DontNeed => {
            unsafe { pm.reset_pages(addr, aligned_len, false) }.map_err(Errno::from)
        }
        crate::MadviseBehavior::Free => {
            unsafe { pm.reset_pages(addr, aligned_len, true) }.map_err(Errno::from)
        }
        crate::MadviseBehavior::Random
        | crate::MadviseBehavior::Sequential
        | crate::MadviseBehavior::WillNeed
        | crate::MadviseBehavior::Mergeable
        | crate::MadviseBehavior::Unmergeable
        | crate::MadviseBehavior::HugePage
        | crate::MadviseBehavior::NoHugePage
        | crate::MadviseBehavior::DontDump
        | crate::MadviseBehavior::DoDump
        | crate::MadviseBehavior::WipeOnFork
        | crate::MadviseBehavior::KeepOnFork
        | crate::MadviseBehavior::Cold
        | crate::MadviseBehavior::Pageout
        | crate::MadviseBehavior::PopulateRead
        | crate::MadviseBehavior::PopulateWrite
        | crate::MadviseBehavior::DontNeedLocked => Ok(()),
        crate::MadviseBehavior::Remove
        | crate::MadviseBehavior::HWPoison
        | crate::MadviseBehavior::SoftOffline => Err(Errno::EINVAL),
    }
}
