// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Common implementation of memory management related syscalls, eg., `mmap`, `munmap`, etc.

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
    // Every combination of the three protection bits, not the four this used to name. An
    // unmatched combination previously created the pages INACCESSIBLE (and, in a debug build,
    // hit a `todo!`), so `mmap(PROT_READ|PROT_WRITE|PROT_EXEC)` -- what every GTK program asks
    // for to hold its closure trampolines -- returned a successful mapping the guest then took
    // SIGSEGV on at the first byte it wrote. See
    // `PageManager::create_pages_with_permissions`'s own doc comment.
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
    // AGENTS.md pass 212: a `MAP_FIXED`/`MAP_FIXED_NOREPLACE` request must place the mapping at
    // EXACTLY the requested address or fail -- that is real Linux `mmap(2)`'s contract, and
    // every caller (the ELF loader chief among them) computes all subsequent addresses from the
    // REQUESTED address, never from whatever a mapping call actually returns. A platform-layer
    // page allocator can have its own internal reasons to relocate a fixed-address request
    // instead of honoring it (e.g. this crate's Windows backend silently falls back to an
    // OS-picked address when it detects the requested range is claimed by another live process,
    // to avoid corrupting that process's real memory -- see `allocate_pages`'s own doc comment
    // in `line_platform_windows_userland`). Root-caused (pass 212) to a real, deterministic,
    // reproducible crash: silently returning a mapping at the WRONG address for a fixed request
    // left the ELF loader's BSS zero-fill writing to memory that was never actually mapped.
    // Catch any such mismatch here, in the one shared choke point every `mmap()` caller already
    // goes through, and fail the call the way real Linux would (`EEXIST`/`ENOMEM`), rather than
    // letting every individual platform backend need to remember to check this itself.
    // DIAG (AGENTS.md pass 226): unconditional print of every fixed-addr call's own result
    // shape, to determine empirically whether this check's own `if` condition is EVER true for
    // the still-unexplained EEXIST regression (passes 213-225 exhausted every other candidate).
    if is_fixed_addr {
        line_util_log::debug!(
            requested:? = suggested_addr.map(line::mm::linux::NonZeroAddress::as_usize),
            actual:? = result.as_ref().ok().map(line::platform::RawConstPointer::as_usize),
            is_err:% = result.is_err();
            "DIAG do_mmap: fixed-addr call result"
        );
    }
    if let (Ok(ptr), Some(requested)) = (&result, suggested_addr)
        && is_fixed_addr
        && line::platform::RawConstPointer::as_usize(ptr) != requested.as_usize()
    {
        return Err(line::platform::page_mgmt::AllocationError::AddressInUse.into());
    }
    result.map(UserPtrMut::from_platform_ptr::<Platform>)
}

/// Handle syscall `munmap`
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
            // It is not an error if the indicated range does not contain any mapped pages.
            DeallocationError::AlreadyUnallocated => Ok(()),
            _ => unimplemented!(),
        },
        Ok(()) => Ok(()),
    }
}

/// Handle syscall `mprotect`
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
    // Linux rounds the length up to a whole page: libmagic maps a 10353312-byte file and then
    // `mprotect`s exactly that length, which used to fail with ENOMEM (`PageRange` rejects an
    // unaligned end) and made `file` unusable; Chromium protects a `0x101a`-byte region. Rounding
    // is CHECKED because an unchecked `next_multiple_of` panics on overflow, and a guest-reachable
    // call must answer an errno instead.
    let Some(len) = len.checked_next_multiple_of(line::mm::linux::PAGE_SIZE) else {
        return Err(Errno::ENOMEM);
    };

    let addr = addr.to_platform_ptr::<Platform>();
    // Real Linux `mprotect(2)` accepts ANY combination of PROT_READ/PROT_WRITE/PROT_EXEC (8
    // combinations total, since PROT_NONE=0 and the three bits are independent) -- there is
    // nothing special about the 5 combinations previously matched here. The remaining 3
    // (PROT_WRITE alone, PROT_EXEC alone, PROT_WRITE|PROT_EXEC) are real, legal, and used in
    // practice: e.g. musl/glibc's dynamic linker widens a RELRO/relocated segment to PROT_WRITE
    // alone (no PROT_READ bit set explicitly -- real hardware/Windows still allows reading a
    // writable page, so this is a legitimate narrowing request, not a mistake) while patching
    // relocations, then restores the segment's real final protection afterward. Previously,
    // any of these 3 unhandled combinations fell to a `todo!()` panic (debug builds, aborting
    // the whole runner on an ordinary guest syscall) or silently returned `EINVAL` (release
    // builds) -- silently leaving the segment at its OLD protection while the guest's dynamic
    // linker believed the mprotect had succeeded and proceeded to write relocations into
    // memory that was never actually made writable, producing a guest-visible SIGSEGV
    // (confirmed live: weston's own ld.so relocation sequence, `mprotect(PROT_WRITE)` on a
    // freshly-loaded shared library's data segment, silently EINVAL'd, followed by a real write
    // fault at the exact start of that same range).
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

/// Handle syscall `mremap`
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
    /*
     * MREMAP_DONTUNMAP is always a move and it does not allow resizing
     * in the process.
     */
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
            // SAFETY: the advice concerns only whether a later `fork()` copies this range into
            // its child, and the range is guest memory the caller owns (it was validated as
            // mapped-and-owned by the caller of `madvise(2)` itself).
            unsafe { pm.set_range_dont_fork(addr, aligned_len, true) }.map_err(Errno::from)
        }
        crate::MadviseBehavior::DoFork => {
            // SAFETY: same as `DontFork` above; this only withdraws that advice.
            unsafe { pm.set_range_dont_fork(addr, aligned_len, false) }.map_err(Errno::from)
        }
        crate::MadviseBehavior::DontNeed => {
            // After a successful MADV_DONTNEED operation, the semantics of memory access in the specified region are changed:
            // subsequent accesses of pages in the range will succeed, but will result in either repopulating the memory contents
            // from the up-to-date contents of the underlying mapped file (for shared file mappings, shared anonymous mappings,
            // and shmem-based techniques such as System V shared memory segments) or zero-fill-on-demand pages for anonymous private mappings.
            //
            // Note we do not support shared memory yet, so this is just to discard the pages without removing the mapping.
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
        | crate::MadviseBehavior::DontNeedLocked => {
            // Advisory/hint-only on real Linux: a real kernel accepts every one of these as a
            // success even when it has no matching machinery to back the hint with real
            // behavior (e.g. `MADV_HUGEPAGE` succeeds even when transparent hugepages aren't
            // configured; `MADV_DONTDUMP`/`MADV_WIPEONFORK` are core-dump/fork-only hints with
            // no effect on ordinary read/write access). line has no page-eviction,
            // hugepage, KSM, or core-dump machinery to act on any of these, so a no-op success
            // matches what a real guest already observes on a kernel/config that doesn't act
            // on the hint either. Previously this crashed the whole runner instead -- e.g.
            // `mmap.madvise(mmap.MADV_WILLNEED)` in Python, or musl/glibc allocators issuing
            // `MADV_FREE`-adjacent hints like `MADV_HUGEPAGE` on Alpine.
            Ok(())
        }
        crate::MadviseBehavior::Remove
        | crate::MadviseBehavior::HWPoison
        | crate::MadviseBehavior::SoftOffline => {
            // `MADV_REMOVE` requires a shareable (shmem/tmpfs-backed) mapping -- real Linux
            // returns `EINVAL` for a private/anonymous mapping, which is all line ever has.
            // `MADV_HWPOISON`/`MADV_SOFT_OFFLINE` are privileged memory-error-injection
            // operations for testing; line has no error-injection machinery to honor them,
            // and failing loudly is safer than silently pretending to poison memory that stays
            // perfectly readable.
            Err(Errno::EINVAL)
        }
    }
}
