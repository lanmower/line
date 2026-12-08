// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use core::ops::Range;

#[cfg(target_os = "linux")]
use alloc::vec;
#[cfg(target_os = "linux")]
use alloc::vec::Vec;

use crate::platform::{
    RawConstPointer,
    trivial_providers::{TransparentConstPtr, TransparentMutPtr},
};
#[cfg(target_os = "linux")]
use crate::{
    mm::linux::{CreatePagesFlags, NonZeroAddress},
    platform::{PageManagementProvider, page_mgmt::MemoryRegionPermissions},
};
use zerocopy::{FromBytes, IntoBytes};

#[cfg(target_os = "linux")]
use super::linux::{NonZeroPageSize, PageRange, Vmem, VmemProtectError, VmemResizeError};
use super::linux::{PAGE_SIZE, VmArea, VmFlags, is_private_data_range};

/// A dummy implementation of [`VmemBackend`] that does nothing.
struct DummyVmemBackend;

impl crate::platform::RawPointerProvider for DummyVmemBackend {
    type RawConstPointer<T: FromBytes> = TransparentConstPtr<T>;
    type RawMutPointer<T: FromBytes + IntoBytes> = TransparentMutPtr<T>;
}

#[expect(unused_variables, reason = "dummy/mock backend")]
impl crate::platform::PageManagementProvider<PAGE_SIZE> for DummyVmemBackend {
    #[cfg(target_os = "linux")]
    const TASK_ADDR_MIN: usize = 0x1_0000; // default linux config
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    const TASK_ADDR_MAX: usize = 0x7FFF_FFFF_F000; // (1 << 47) - PAGE_SIZE;
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    const TASK_ADDR_MAX: usize = 0xFFFF_FFFF_F000; // 48-bit VA space
    // An arm64 Mach-O process reserves the first 4 GiB as `__PAGEZERO`.
    #[cfg(target_vendor = "apple")]
    const TASK_ADDR_MIN: usize = 0x1_0000_0000;
    // Matches `line_platform_macos_userland`'s deliberately conservative bound.
    #[cfg(target_vendor = "apple")]
    const TASK_ADDR_MAX: usize = 0x0000_4000_0000_0000;
    // Matches `line_platform_windows_userland::WindowsUserland::TASK_ADDR_MIN`'s own value
    // (this dummy backend has no real host allocator region to bound itself below, so it uses a
    // fixed constant rather than that real impl's `HOST_ALLOCATOR_REGION_MIN`-derived one).
    #[cfg(target_os = "windows")]
    const TASK_ADDR_MIN: usize = 0x1_0000;
    #[cfg(target_os = "windows")]
    const TASK_ADDR_MAX: usize = 0x7FFF_FFFF_F000;

    type SharedMemoryHandle = ();

    fn allocate_pages(
        &self,
        suggested_range: Range<usize>,
        initial_permissions: crate::platform::page_mgmt::MemoryRegionPermissions,
        can_grow_down: bool,
        populate_pages_immediately: bool,
        fixed_address_behavior: crate::platform::page_mgmt::FixedAddressBehavior,
    ) -> Result<Self::RawMutPointer<u8>, crate::platform::page_mgmt::AllocationError> {
        Ok(TransparentMutPtr::from_usize(suggested_range.start))
    }

    unsafe fn deallocate_pages(
        &self,
        range: Range<usize>,
    ) -> Result<(), crate::platform::page_mgmt::DeallocationError> {
        Ok(())
    }

    unsafe fn remap_pages(
        &self,
        old_range: Range<usize>,
        new_range: Range<usize>,
        permissions: crate::platform::page_mgmt::MemoryRegionPermissions,
    ) -> Result<Self::RawMutPointer<u8>, crate::platform::page_mgmt::RemapError> {
        Ok(TransparentMutPtr::from_usize(new_range.start))
    }

    unsafe fn update_permissions(
        &self,
        range: Range<usize>,
        new_permissions: crate::platform::page_mgmt::MemoryRegionPermissions,
    ) -> Result<(), crate::platform::page_mgmt::PermissionUpdateError> {
        Ok(())
    }

    fn reserved_pages(&self) -> impl Iterator<Item = &Range<usize>> {
        core::iter::empty()
    }
}

#[cfg(target_os = "linux")]
fn collect_mappings(vmm: &Vmem<DummyVmemBackend, PAGE_SIZE>) -> Vec<Range<usize>> {
    vmm.iter().map(|v| v.0.start..v.0.end).collect()
}

// Runs only on Linux: it places fixed mappings in the address range Linux's layout provides; the
// macOS host refuses that range and the test panics on the first page-range unwrap.
#[test]
#[cfg(target_os = "linux")]
fn test_vmm_mapping() {
    let start_addr: usize = DummyVmemBackend::TASK_ADDR_MIN;
    let range = PageRange::new(start_addr, start_addr + 12 * PAGE_SIZE).unwrap();
    let mut vmm = Vmem::new(&DummyVmemBackend);

    // []
    unsafe {
        vmm.insert_mapping(
            range,
            VmArea::new(
                VmFlags::VM_READ | VmFlags::VM_MAYREAD | VmFlags::VM_MAYWRITE,
                false,
            ),
            false,
            crate::platform::page_mgmt::FixedAddressBehavior::Replace,
        )
    }
    .unwrap();
    // [(0x1_0000, 0x1_c000)]
    assert_eq!(
        collect_mappings(&vmm),
        vec![start_addr..start_addr + 12 * PAGE_SIZE]
    );

    unsafe {
        vmm.remove_mapping(
            PageRange::new(start_addr + 2 * PAGE_SIZE, start_addr + 4 * PAGE_SIZE).unwrap(),
        )
    }
    .unwrap();
    // [(0x1_0000, 0x1_2000), (0x1_4000, 0x1_c000)]
    assert_eq!(
        collect_mappings(&vmm),
        vec![
            start_addr..start_addr + 2 * PAGE_SIZE,
            start_addr + 4 * PAGE_SIZE..start_addr + 12 * PAGE_SIZE
        ]
    );

    assert!(matches!(
        unsafe {
            vmm.resize_mapping(
                PageRange::new(start_addr + 2 * PAGE_SIZE, start_addr + 3 * PAGE_SIZE).unwrap(),
                NonZeroPageSize::new(PAGE_SIZE * 2).unwrap(),
            )
        },
        // Failed to resize, remain [(0x1_0000, 0x1_2000), (0x1_4000, 0x1_c000)]
        Err(VmemResizeError::NotExist(_))
    ));

    assert!(matches!(
        unsafe {
            vmm.resize_mapping(
                PageRange::new(start_addr, start_addr + 3 * PAGE_SIZE).unwrap(),
                NonZeroPageSize::new(PAGE_SIZE * 4).unwrap(),
            )
        },
        // Failed to resize, remain [(0x1_0000, 0x1_2000), (0x1_4000, 0x1_c000)]
        Err(VmemResizeError::InvalidAddr { .. })
    ));

    assert!(matches!(
        unsafe {
            vmm.protect_mapping(
                PageRange::new(start_addr + 2 * PAGE_SIZE, start_addr + 4 * PAGE_SIZE).unwrap(),
                MemoryRegionPermissions::READ | MemoryRegionPermissions::WRITE,
                "test",
            )
        },
        // Failed to protect, remain [(0x1_0000, 0x1_2000), (0x1_4000, 0x1_c000)]
        Err(VmemProtectError::InvalidRange(_))
    ));

    assert!(
        unsafe {
            vmm.resize_mapping(
                PageRange::new(start_addr, start_addr + 2 * PAGE_SIZE).unwrap(),
                NonZeroPageSize::new(PAGE_SIZE * 4).unwrap(),
            )
        }
        .is_ok()
    );
    // Grown, with the growth folded into the ALLOCATION's own entry:
    // [(0x1_0000, 0x1_4000), (0x1_4000, 0x1_c000)]
    //
    // `resize_mapping` maps the delta and then re-inserts `tail_start..new_end` for the same
    // `VmArea` (the `shared_handle.is_none() && !is_file_backed()` arm in `mm/linux.rs`), so the
    // grown mapping is ONE entry again -- it is one allocation, and recording it as two touching
    // fragments would only invite the split/merge bookkeeping to disagree later.
    //
    // It is still NOT merged with the mapping above it: that is the separate rule this test's old
    // three-entry expectation was really about, and it still holds. `VmArea`'s `PartialEq`
    // deliberately makes two PRIVATE areas never equal, so they never coalesce -- see that impl's
    // own comment for the live failure that forced it: a tracked VMA's extent was observed growing
    // from 0.93 MB to 5.44 MB with no corresponding guest operation, and a later
    // `mprotect`/`munmap` walk that should have touched one fragment applied across the whole
    // merged span, reaching into memory the guest never asked about. A private `VmArea` carries no
    // field identifying which real allocation it is, so keeping every one as its own entry is the
    // only safe option.
    //
    // The three-entry expectation below predates the growth-fold above; the assertion after
    // `protect_mapping` (which splits this entry back at 0x1_2000) expects the same three ranges
    // and passes either way, so it never contradicted this one -- this one is simply stale.
    assert_eq!(
        collect_mappings(&vmm),
        vec![
            start_addr..start_addr + 4 * PAGE_SIZE,
            start_addr + 4 * PAGE_SIZE..start_addr + 12 * PAGE_SIZE
        ]
    );

    assert!(matches!(
        unsafe {
            vmm.protect_mapping(
                PageRange::new(start_addr, start_addr + 4 * PAGE_SIZE).unwrap(),
                MemoryRegionPermissions::READ | MemoryRegionPermissions::EXEC,
                "test",
            )
        },
        // Failed to protect, remain [(0x1_0000, 0x1_4000), (0x1_4000, 0x1_c000)]
        Err(VmemProtectError::NoAccess { .. })
    ));

    assert!(
        unsafe {
            vmm.protect_mapping(
                PageRange::new(start_addr + 2 * PAGE_SIZE, start_addr + 4 * PAGE_SIZE).unwrap(),
                MemoryRegionPermissions::READ | MemoryRegionPermissions::WRITE,
                "test",
            )
        }
        .is_ok()
    );
    // Change permission, [(0x1_0000, 0x1_2000), (0x1_2000, 0x1_4000), (0x1_4000, 0x1_c000)]
    assert_eq!(
        collect_mappings(&vmm),
        vec![
            start_addr..start_addr + 2 * PAGE_SIZE,
            start_addr + 2 * PAGE_SIZE..start_addr + 4 * PAGE_SIZE,
            start_addr + 4 * PAGE_SIZE..start_addr + 12 * PAGE_SIZE
        ]
    );

    // try to remap [0x1_2000, 0x1_4000)
    let r = PageRange::new(start_addr + 2 * PAGE_SIZE, start_addr + 4 * PAGE_SIZE).unwrap();
    assert!(matches!(
        unsafe { vmm.resize_mapping(r, NonZeroPageSize::new(PAGE_SIZE * 4).unwrap()) },
        Err(VmemResizeError::RangeOccupied(_))
    ));
    assert!(
        unsafe {
            vmm.move_mappings(
                r,
                Some(NonZeroAddress::new(start_addr + 12 * PAGE_SIZE).unwrap()),
                NonZeroPageSize::new(PAGE_SIZE * 4).unwrap(),
            )
        }
        .is_ok_and(|v| v.as_usize() == start_addr + 12 * PAGE_SIZE)
    );
    assert_eq!(
        collect_mappings(&vmm),
        vec![
            start_addr..start_addr + 2 * PAGE_SIZE,
            start_addr + 4 * PAGE_SIZE..start_addr + 12 * PAGE_SIZE,
            start_addr + 12 * PAGE_SIZE..start_addr + 16 * PAGE_SIZE
        ]
    );

    // create new mapping with no suggested address
    //
    // Placed one `MAPPING_GUARD_GAP` below the top of the usable range, not flush against it.
    // `get_unmmaped_area`'s top-down fast path subtracts that gap deliberately so an
    // independently-placed mapping can never end up adjacent to whatever sits above it -- see
    // `MAPPING_GUARD_GAP`'s own doc comment for the glibc `sysmalloc` chunk-header overrun
    // (`+0x8`/`+0x18` past the end) that it converts from silent corruption of a neighbour into a
    // clean fault on an unmapped hole. This expectation predates that gap.
    let top =
        DummyVmemBackend::TASK_ADDR_MAX - Vmem::<DummyVmemBackend, PAGE_SIZE>::MAPPING_GUARD_GAP;
    assert_eq!(
        unsafe {
            vmm.create_mapping(
                None,
                NonZeroPageSize::new(PAGE_SIZE).unwrap(),
                VmArea::new(VmFlags::VM_READ | VmFlags::VM_MAYREAD, false),
                CreatePagesFlags::empty(),
            )
        }
        .unwrap()
        .as_usize(),
        top - PAGE_SIZE,
    );
    assert_eq!(
        collect_mappings(&vmm),
        vec![
            start_addr..start_addr + 2 * PAGE_SIZE,
            start_addr + 4 * PAGE_SIZE..start_addr + 12 * PAGE_SIZE,
            start_addr + 12 * PAGE_SIZE..start_addr + 16 * PAGE_SIZE,
            top - PAGE_SIZE..top,
        ]
    );

    // create new mapping with fixed address that overlaps with other mapping
    assert_eq!(
        unsafe {
            vmm.create_mapping(
                Some(NonZeroAddress::new(start_addr + PAGE_SIZE).unwrap()),
                NonZeroPageSize::new(PAGE_SIZE).unwrap(),
                VmArea::new(VmFlags::VM_READ | VmFlags::VM_MAYREAD, false),
                CreatePagesFlags::FIXED_ADDR,
            )
        }
        .unwrap()
        .as_usize(),
        start_addr + PAGE_SIZE
    );
    assert_eq!(
        collect_mappings(&vmm),
        vec![
            start_addr..start_addr + PAGE_SIZE,
            start_addr + PAGE_SIZE..start_addr + 2 * PAGE_SIZE,
            start_addr + 4 * PAGE_SIZE..start_addr + 12 * PAGE_SIZE,
            start_addr + 12 * PAGE_SIZE..start_addr + 16 * PAGE_SIZE,
            top - PAGE_SIZE..top,
        ]
    );

    // shrink mapping
    assert!(
        unsafe {
            vmm.resize_mapping(
                PageRange::new(start_addr + 4 * PAGE_SIZE, start_addr + 8 * PAGE_SIZE).unwrap(),
                NonZeroPageSize::new(2 * PAGE_SIZE).unwrap(),
            )
        }
        .is_ok()
    );
    assert_eq!(
        collect_mappings(&vmm),
        vec![
            start_addr..start_addr + PAGE_SIZE,
            start_addr + PAGE_SIZE..start_addr + 2 * PAGE_SIZE,
            start_addr + 4 * PAGE_SIZE..start_addr + 6 * PAGE_SIZE,
            start_addr + 8 * PAGE_SIZE..start_addr + 12 * PAGE_SIZE,
            start_addr + 12 * PAGE_SIZE..start_addr + 16 * PAGE_SIZE,
            top - PAGE_SIZE..top,
        ]
    );
}

/// Regression test for the `STATUS_PRIVILEGED_INSTRUCTION` crash: a private/writable/non-exec/
/// non-stack range that is ALSO the `brk` heap must still be treated as private data by
/// `is_private_data_range`, so fork()'s stale-pointer fixup pass (which consumes
/// `private_data_ranges()`) covers heap-resident pointers (e.g. mallocng bookkeeping) too -- see
/// that function's doc comment ("Why the heap is included here") for the live repro
/// (`sh -c "ls /; ls /usr; ls /tmp; ls /bin | head -3"`, 20/20 crashing) that motivated reverting
/// an earlier, incorrect heap exclusion.
#[test]
fn heap_range_is_still_treated_as_private_data() {
    // A `VmArea` shaped exactly like a private, writable, non-executable, non-stack region -- the
    // same shape as a qualifying ELF `.data`/`.bss` segment, and also the shape a `brk` heap VMA
    // has -- must be accepted as private data either way, since `is_private_data_range` no longer
    // singles out the heap for exclusion.
    let heap_vma =
        VmArea::<DummyVmemBackend, PAGE_SIZE>::new(VmFlags::VM_READ | VmFlags::VM_WRITE, false);
    assert!(is_private_data_range(&heap_vma));
}

/// A genuinely stack-shaped range (`VM_GROWSDOWN`) must still be excluded, confirming the
/// stack-exclusion criterion is independent of the (removed) heap check.
#[test]
fn stack_range_is_still_excluded() {
    let stack_vma = VmArea::<DummyVmemBackend, PAGE_SIZE>::new(
        VmFlags::VM_READ | VmFlags::VM_WRITE | VmFlags::VM_GROWSDOWN,
        false,
    );
    assert!(!is_private_data_range(&stack_vma));
}
