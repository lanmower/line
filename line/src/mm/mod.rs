pub mod allocator;
pub mod exception_table;
pub mod linux;

#[cfg(test)]
mod tests;

use core::ops::Range;

use alloc::vec::Vec;
use linux::{
    CreatePagesFlags, MappingError, PageFaultError, PageRange, VmArea, VmFlags, Vmem,
    VmemDuplicateError, VmemPageFaultHandler, VmemProtectError, VmemUnmapError,
};

use crate::{
    Line,
    mm::linux::{NonZeroAddress, NonZeroPageSize, VmemResetError},
    platform::{
        PageManagementProvider, RawConstPointer,
        page_mgmt::{MemoryRegionPermissions, RemapError, SharedRegionCarry},
    },
    sync::{RawSyncPrimitivesProvider, RwLock},
};

pub struct PageManager<Platform, const ALIGN: usize>
where
    Platform: RawSyncPrimitivesProvider + PageManagementProvider<ALIGN>,
{
    vmem: RwLock<Platform, Vmem<Platform, ALIGN>>,
}

pub struct AddressRelocations {
    ranges: Vec<(Range<usize>, usize)>,
    executable: Vec<bool>,
    private_data: Vec<bool>,
    is_file_backed: Vec<bool>,
    flags: Vec<u32>,
    heap_top: usize,
    group_relocations: Vec<(Range<usize>, usize)>,
}

impl AddressRelocations {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    #[must_use]
    pub fn from_raw_parts_for_diagnostic(
        ranges: Vec<(Range<usize>, usize)>,
        executable: Vec<bool>,
        private_data: Vec<bool>,
        is_file_backed: Vec<bool>,
        heap_top: usize,
        group_relocations: Vec<(Range<usize>, usize)>,
        flags: Vec<u32>,
    ) -> Self {
        Self {
            ranges,
            executable,
            private_data,
            is_file_backed,
            flags,
            heap_top,
            group_relocations,
        }
    }

    #[must_use]
    pub fn vma_layout(&self) -> Vec<(Range<usize>, u32, bool)> {
        self.ranges
            .iter()
            .enumerate()
            .map(|(i, (range, _))| (range.clone(), self.flags[i], self.is_file_backed[i]))
            .collect()
    }

    #[must_use]
    pub fn heap_top(&self) -> usize {
        self.heap_top
    }

    #[must_use]
    pub fn identity_for_cross_process(&self) -> Self {
        Self {
            ranges: self
                .ranges
                .iter()
                .map(|(range, _)| (range.clone(), range.start))
                .collect(),
            executable: self.executable.clone(),
            private_data: self.private_data.clone(),
            is_file_backed: self.is_file_backed.clone(),
            flags: self.flags.clone(),
            heap_top: self.heap_top,
            group_relocations: self
                .group_relocations
                .iter()
                .map(|(range, _)| (range.clone(), range.start))
                .collect(),
        }
    }

    #[must_use]
    pub fn is_identity(&self) -> bool {
        self.ranges
            .iter()
            .all(|(range, dest_base)| *dest_base == range.start)
            && self
                .group_relocations
                .iter()
                .all(|(range, dest_base)| *dest_base == range.start)
    }

    #[must_use]
    pub fn serialize_for_diagnostic(&self) -> alloc::string::String {
        use alloc::string::String;
        use core::fmt::Write as _;

        let mut out = String::new();
        let _ = write!(out, "{};{}", self.heap_top, self.ranges.len());
        for (i, (range, dest_base)) in self.ranges.iter().enumerate() {
            let _ = write!(
                out,
                ";{},{},{},{},{},{},{}",
                range.start,
                range.end,
                dest_base,
                u8::from(self.executable[i]),
                u8::from(self.private_data[i]),
                u8::from(self.is_file_backed[i]),
                self.flags[i],
            );
        }
        let _ = write!(out, ";{}", self.group_relocations.len());
        for (range, dest_base) in &self.group_relocations {
            let _ = write!(out, ";{},{},{}", range.start, range.end, dest_base);
        }
        out
    }

    #[must_use]
    pub fn translate(&self, addr: usize) -> Option<usize> {
        self.ranges
            .iter()
            .find(|(source_range, _)| source_range.contains(&addr))
            .map(|(source_range, dest_base)| dest_base + (addr - source_range.start))
    }

    #[must_use]
    pub fn is_in_source(&self, addr: usize) -> bool {
        self.ranges
            .iter()
            .any(|(source_range, _)| source_range.contains(&addr))
    }

    #[must_use]
    pub fn is_in_destination(&self, addr: usize) -> bool {
        self.ranges.iter().any(|(source_range, dest_base)| {
            (*dest_base..dest_base + source_range.len()).contains(&addr)
        })
    }

    #[must_use]
    pub fn ranges(&self) -> &[(Range<usize>, usize)] {
        &self.ranges
    }

    #[must_use]
    pub fn group_relocations(&self) -> &[(Range<usize>, usize)] {
        &self.group_relocations
    }

    #[must_use]
    pub fn is_executable_range(&self, index: usize) -> bool {
        self.executable[index]
    }

    #[must_use]
    pub fn merge_ancestor_ranges(mut self, ancestor: &Self) -> Self {
        for (i, (ancestor_source_range, ancestor_dest_base)) in ancestor.ranges.iter().enumerate() {
            let dest_base = self
                .translate(*ancestor_dest_base)
                .unwrap_or(*ancestor_dest_base);
            self.ranges.push((ancestor_source_range.clone(), dest_base));
            self.executable.push(ancestor.executable[i]);
            self.private_data.push(ancestor.private_data[i]);
            self.is_file_backed.push(ancestor.is_file_backed[i]);
            self.flags.push(ancestor.flags[i]);
        }
        self
    }

    #[must_use]
    pub fn is_in_destination_executable_range(&self, addr: usize) -> bool {
        self.ranges
            .iter()
            .enumerate()
            .any(|(i, (source_range, dest_base))| {
                self.executable[i] && (*dest_base..dest_base + source_range.len()).contains(&addr)
            })
    }

    #[must_use]
    pub fn heap_range(&self) -> Option<(Range<usize>, usize)> {
        if self.heap_top == 0 {
            return None;
        }
        self.ranges
            .iter()
            .find(|(source_range, _)| source_range.end == self.heap_top)
            .cloned()
    }

    #[must_use]
    pub fn is_in_destination_heap_range(&self, addr: usize) -> bool {
        if self.heap_range().is_some_and(|(source_range, dest_base)| {
            (dest_base..dest_base + source_range.len()).contains(&addr)
        }) {
            return true;
        }
        self.ranges
            .iter()
            .zip(self.private_data.iter().zip(&self.is_file_backed))
            .any(
                |((source_range, dest_base), (is_private_data, is_file_backed))| {
                    *is_private_data
                        && !*is_file_backed
                        && (*dest_base..dest_base + source_range.len()).contains(&addr)
                },
            )
    }

    pub fn private_data_ranges(&self) -> impl Iterator<Item = (Range<usize>, usize)> + '_ {
        self.ranges
            .iter()
            .zip(&self.private_data)
            .filter(|(_, is_private)| **is_private)
            .map(|((source_range, dest_base), _)| (source_range.clone(), *dest_base))
    }

    pub fn private_data_ranges_excluding_anonymous_mmap(
        &self,
    ) -> impl Iterator<Item = (Range<usize>, usize)> + '_ {
        let heap_range = self.heap_range();
        self.ranges
            .iter()
            .zip(self.private_data.iter().zip(&self.is_file_backed))
            .filter(
                move |((source_range, dest_base), (is_private, is_file_backed))| {
                    **is_private
                        && (**is_file_backed
                            || heap_range.as_ref().is_some_and(|(hr, hd)| {
                                hr.start == source_range.start
                                    && hr.end == source_range.end
                                    && hd == dest_base
                            }))
                },
            )
            .map(|((source_range, dest_base), _)| (source_range.clone(), *dest_base))
    }
}

impl<Platform, const ALIGN: usize> PageManager<Platform, ALIGN>
where
    Platform: RawSyncPrimitivesProvider + PageManagementProvider<ALIGN>,
{
    pub fn new(line: &Line<Platform>) -> Self {
        line.x.platform.refresh_reserved_pages();
        let vmem = RwLock::new(linux::Vmem::new(line.x.platform));
        Self { vmem }
    }

    pub fn new_for_vfork_execve_detach(
        line: &Line<Platform>,
        parent_occupied: impl Iterator<Item = Range<usize>>,
    ) -> Self {
        line.x.platform.refresh_reserved_pages();
        let vmem = RwLock::new(linux::Vmem::new_for_vfork_execve_detach(
            line.x.platform,
            parent_occupied,
        ));
        Self { vmem }
    }

    pub fn new_adopting_existing_memory(
        line: &Line<Platform>,
        regions: impl Iterator<Item = (Range<usize>, u32, bool)>,
        brk: usize,
        group_spans: impl Iterator<Item = Range<usize>>,
    ) -> (Self, usize, usize) {
        let (vmem, adopted, shared) =
            linux::Vmem::new_adopting_existing_memory(line.x.platform, regions, brk, group_spans);
        (
            Self {
                vmem: RwLock::new(vmem),
            },
            adopted,
            shared,
        )
    }

    pub fn new_adopting_inherited_memory(
        line: &Line<Platform>,
        regions: impl Iterator<Item = (Range<usize>, u32, bool)>,
        brk: usize,
        group_spans: impl Iterator<Item = Range<usize>>,
    ) -> (Self, usize, usize) {
        let (vmem, adopted, shared) =
            linux::Vmem::new_adopting_inherited_memory(line.x.platform, regions, brk, group_spans);
        (
            Self {
                vmem: RwLock::new(vmem),
            },
            adopted,
            shared,
        )
    }

    #[must_use]
    pub fn tracked_region_summary(&self) -> (usize, usize) {
        let vmem = self.vmem.read();
        (vmem.iter().count(), vmem.brk)
    }

    #[must_use]
    pub fn tracked_regions(&self) -> Vec<(Range<usize>, u32, bool)> {
        self.vmem
            .read()
            .iter()
            .map(|(r, vma)| (r.clone(), vma.flags().bits(), vma.is_file_backed()))
            .collect()
    }

    pub unsafe fn duplicate(
        &self,
        line: &Line<Platform>,
    ) -> Result<(Self, AddressRelocations), VmemDuplicateError> {
        let source_vmem = self.vmem.read();
        let heap_top = source_vmem.brk;
        line.x.platform.refresh_reserved_pages();
        let mut dest_vmem = linux::Vmem::new(line.x.platform);
        let linux::DuplicateOutcome {
            relocations,
            group_relocations,
        } = unsafe { source_vmem.duplicate(&mut dest_vmem) }?;
        let mut ranges = Vec::with_capacity(relocations.len());
        let mut executable = Vec::with_capacity(relocations.len());
        let mut private_data = Vec::with_capacity(relocations.len());
        let mut is_file_backed = Vec::with_capacity(relocations.len());
        let mut flags = Vec::with_capacity(relocations.len());
        for (range, dest_base, is_executable, is_private_data, was_file_backed, flag_bits) in
            relocations
        {
            ranges.push((range, dest_base));
            executable.push(is_executable);
            private_data.push(is_private_data);
            is_file_backed.push(was_file_backed);
            flags.push(flag_bits);
        }
        let group_relocations = group_relocations
            .into_iter()
            .map(|g| (g.source_group, g.dest_base))
            .collect();
        Ok((
            Self {
                vmem: RwLock::new(dest_vmem),
            },
            AddressRelocations {
                ranges,
                executable,
                private_data,
                is_file_backed,
                flags,
                heap_top,
                group_relocations,
            },
        ))
    }

    unsafe fn create_pages<F>(
        &self,
        suggested_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        flags: CreatePagesFlags,
        before_perms: MemoryRegionPermissions,
        after_perms: MemoryRegionPermissions,
        op: F,
    ) -> Result<Platform::RawMutPointer<u8>, MappingError>
    where
        F: FnOnce(Platform::RawMutPointer<u8>) -> Result<usize, MappingError>,
    {
        let addr = {
            let mut vmem = self.vmem.write();
            unsafe { vmem.create_pages(suggested_address, length, flags, before_perms) }?
        };
        if let Err(e) = op(addr) {
            let mut vmem = self.vmem.write();
            unsafe {
                vmem.remove_mapping(
                    PageRange::new(addr.as_usize(), addr.as_usize() + length.as_usize()).unwrap(),
                )
            }
            .unwrap();
            return Err(e);
        }
        if before_perms != after_perms {
            let range =
                PageRange::new(addr.as_usize(), addr.as_usize() + length.as_usize()).unwrap();
            let mut vmem = self.vmem.write();
            unsafe { vmem.protect_mapping(range, after_perms, "create_mapping") }
                .expect("failed to protect mapping");
        }
        Ok(addr)
    }

    pub unsafe fn create_executable_pages<F>(
        &self,
        suggested_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        flags: CreatePagesFlags,
        op: F,
    ) -> Result<Platform::RawMutPointer<u8>, MappingError>
    where
        F: FnOnce(Platform::RawMutPointer<u8>) -> Result<usize, MappingError>,
    {
        unsafe {
            self.create_pages(
                suggested_address,
                length,
                flags,
                MemoryRegionPermissions::READ | MemoryRegionPermissions::WRITE,
                MemoryRegionPermissions::READ | MemoryRegionPermissions::EXEC,
                op,
            )
        }
    }

    pub unsafe fn create_writable_pages<F>(
        &self,
        suggested_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        flags: CreatePagesFlags,
        op: F,
    ) -> Result<Platform::RawMutPointer<u8>, MappingError>
    where
        F: FnOnce(Platform::RawMutPointer<u8>) -> Result<usize, MappingError>,
    {
        let perms = MemoryRegionPermissions::READ | MemoryRegionPermissions::WRITE;
        unsafe { self.create_pages(suggested_address, length, flags, perms, perms, op) }
    }

    #[must_use]
    pub fn shared_region_carry(&self) -> Vec<SharedRegionCarry> {
        self.vmem.read().shared_region_carry()
    }

    pub unsafe fn map_existing_shared_pages(
        &self,
        suggested_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        flags: CreatePagesFlags,
        shared_handle: Platform::SharedMemoryHandle,
    ) -> Result<Platform::RawMutPointer<u8>, MappingError> {
        let perms = MemoryRegionPermissions::READ | MemoryRegionPermissions::WRITE;
        let mut vmem = self.vmem.write();
        unsafe {
            vmem.map_existing_shared_pages(suggested_address, length, flags, perms, shared_handle)
        }
    }

    pub unsafe fn map_existing_shared_pages_file_private_cow(
        &self,
        suggested_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        flags: CreatePagesFlags,
        shared_handle: Platform::SharedMemoryHandle,
    ) -> Result<Platform::RawMutPointer<u8>, MappingError> {
        let mut vmem = self.vmem.write();
        unsafe {
            vmem.map_existing_shared_pages_file_private_cow(
                suggested_address,
                length,
                flags,
                shared_handle,
            )
        }
    }

    pub unsafe fn create_readable_pages<F>(
        &self,
        suggested_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        flags: CreatePagesFlags,
        op: F,
    ) -> Result<Platform::RawMutPointer<u8>, MappingError>
    where
        F: FnOnce(Platform::RawMutPointer<u8>) -> Result<usize, MappingError>,
    {
        unsafe {
            self.create_pages(
                suggested_address,
                length,
                flags,
                MemoryRegionPermissions::READ | MemoryRegionPermissions::WRITE,
                MemoryRegionPermissions::READ,
                op,
            )
        }
    }

    pub unsafe fn create_inaccessible_pages<F>(
        &self,
        suggested_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        flags: CreatePagesFlags,
        op: F,
    ) -> Result<Platform::RawMutPointer<u8>, MappingError>
    where
        F: FnOnce(Platform::RawMutPointer<u8>) -> Result<usize, MappingError>,
    {
        unsafe {
            self.create_pages(
                suggested_address,
                length,
                flags,
                MemoryRegionPermissions::empty(),
                MemoryRegionPermissions::empty(),
                op,
            )
        }
    }

    pub unsafe fn create_pages_with_permissions<F>(
        &self,
        suggested_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        flags: CreatePagesFlags,
        permissions: MemoryRegionPermissions,
        op: F,
    ) -> Result<Platform::RawMutPointer<u8>, MappingError>
    where
        F: FnOnce(Platform::RawMutPointer<u8>) -> Result<usize, MappingError>,
    {
        let before_perms = if permissions.is_empty() && !flags.contains(CreatePagesFlags::MAP_FILE)
        {
            MemoryRegionPermissions::empty()
        } else {
            MemoryRegionPermissions::READ | MemoryRegionPermissions::WRITE
        };
        unsafe {
            self.create_pages(
                suggested_address,
                length,
                flags,
                before_perms,
                permissions,
                op,
            )
        }
    }

    pub unsafe fn create_stack_pages(
        &self,
        suggested_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        flags: CreatePagesFlags,
    ) -> Result<Platform::RawMutPointer<u8>, MappingError> {
        let perms = MemoryRegionPermissions::READ | MemoryRegionPermissions::WRITE;
        let flags = CreatePagesFlags::IS_STACK | flags;
        unsafe { self.create_pages(suggested_address, length, flags, perms, perms, |_| Ok(0)) }
    }

    pub fn set_initial_brk(&self, brk: usize) {
        let mut vmem = self.vmem.write();
        assert_eq!(vmem.brk, 0, "initial brk is already set");
        vmem.brk = brk;
    }

    pub unsafe fn brk(&self, brk: usize) -> Result<usize, MappingError> {
        let mut vmem = self.vmem.write();
        assert_ne!(vmem.brk, 0, "initial brk is not set yet");
        if brk == 0 {
            return Ok(vmem.brk);
        }

        let old_brk = vmem.brk.next_multiple_of(linux::PAGE_SIZE);
        let new_brk = brk.next_multiple_of(linux::PAGE_SIZE);
        if vmem.brk >= brk {
            let brk = match unsafe {
                vmem.remove_mapping(
                    PageRange::new(new_brk, old_brk).ok_or(MappingError::UnAligned)?,
                )
            } {
                Ok(()) => {
                    vmem.brk = brk;
                    brk
                }
                Err(_) => vmem.brk,
            };
            return Ok(brk);
        }

        if vmem.overlapping(old_brk..new_brk).next().is_some() {
            return Ok(vmem.brk);
        }
        if let Some(range) = PageRange::<ALIGN>::new(old_brk, new_brk) {
            let (suggested_address, length) = range.start_and_length();
            let perms = MemoryRegionPermissions::READ | MemoryRegionPermissions::WRITE;
            let Ok(placed) = (unsafe {
                vmem.create_pages(
                    Some(suggested_address),
                    length,
                    CreatePagesFlags::FIXED_ADDR | CreatePagesFlags::POPULATE_PAGES_IMMEDIATELY,
                    perms,
                )
            }) else {
                return Ok(vmem.brk);
            };
            if placed.as_usize() != suggested_address.as_usize() {
                unsafe {
                    vmem.remove_mapping(
                        PageRange::new(placed.as_usize(), placed.as_usize() + length.as_usize())
                            .ok_or(MappingError::UnAligned)?,
                    )
                }
                .ok();
                return Ok(vmem.brk);
            }
        }
        vmem.brk = brk;
        Ok(brk)
    }

    pub unsafe fn release_memory(
        &self,
        releasable: fn(Range<usize>, VmFlags) -> bool,
    ) -> Result<(), VmemUnmapError> {
        for (r, vma) in self.mappings() {
            if !releasable(r.clone(), vma) {
                continue;
            }
            let mut vmem = self.vmem.write();
            let Some(range) = PageRange::new(r.start, r.end) else {
                return Err(VmemUnmapError::UnAligned);
            };
            unsafe { vmem.remove_mapping(range) }?;
        }

        let mut vmem = self.vmem.write();
        vmem.brk = 0;

        Ok(())
    }

    pub unsafe fn remap_pages(
        &self,
        old_addr: Platform::RawMutPointer<u8>,
        old_size: usize,
        new_size: usize,
        may_move: bool,
    ) -> Result<Platform::RawMutPointer<u8>, RemapError> {
        let mut vmem = self.vmem.write();
        let old_range = PageRange::new(old_addr.as_usize(), old_addr.as_usize() + old_size)
            .ok_or(RemapError::Unaligned)?;
        match unsafe {
            vmem.resize_mapping(
                old_range,
                linux::NonZeroPageSize::new(new_size).ok_or(RemapError::Unaligned)?,
            )
        } {
            Ok(()) => Ok(old_addr),
            Err(linux::VmemResizeError::RangeOccupied(_)) => {
                if !may_move {
                    return Err(RemapError::OutOfMemory);
                }
                match unsafe {
                    vmem.move_mappings(
                        old_range,
                        None,
                        NonZeroPageSize::new(new_size).ok_or(RemapError::Unaligned)?,
                    )
                } {
                    Ok(new_addr) => Ok(new_addr),
                    Err(linux::VmemMoveError::OutOfMemory) => Err(RemapError::OutOfMemory),
                    Err(linux::VmemMoveError::UnAligned) => Err(RemapError::Unaligned),
                    Err(linux::VmemMoveError::RemapError(err)) => Err(err),
                }
            }
            Err(linux::VmemResizeError::NotExist(_)) => Err(RemapError::AlreadyUnallocated),
            Err(linux::VmemResizeError::InvalidAddr { .. }) => Err(RemapError::AlreadyAllocated),
            Err(linux::VmemResizeError::OutOfMemory) => Err(RemapError::OutOfMemory),
        }
    }

    pub unsafe fn remove_pages(
        &self,
        ptr: Platform::RawMutPointer<u8>,
        len: usize,
    ) -> Result<(), VmemUnmapError> {
        let mut vmem = self.vmem.write();
        let start = ptr.as_usize();
        let range = PageRange::new(start, start + len).ok_or(VmemUnmapError::UnAligned)?;
        unsafe { vmem.remove_mapping(range) }
    }

    pub unsafe fn reset_pages(
        &self,
        ptr: Platform::RawMutPointer<u8>,
        len: usize,
        anonymous_only: bool,
    ) -> Result<(), VmemResetError> {
        let mut vmem = self.vmem.write();
        let start = ptr.as_usize();
        let range = PageRange::new(start, start + len).ok_or(VmemResetError::UnAligned)?;
        unsafe { vmem.reset_pages(range, anonymous_only) }
    }

    pub unsafe fn change_page_permissions(
        &self,
        ptr: Platform::RawMutPointer<u8>,
        len: usize,
        new_permissions: MemoryRegionPermissions,
        caller: &'static str,
    ) -> Result<(), VmemProtectError> {
        let mut vmem = self.vmem.write();
        let start = ptr.as_usize();
        let range = PageRange::new(start, start + len)
            .ok_or(VmemProtectError::InvalidRange(start..start + len))?;
        unsafe { vmem.protect_mapping(range, new_permissions, caller) }
    }

    pub unsafe fn set_range_dont_fork(
        &self,
        ptr: Platform::RawMutPointer<u8>,
        len: usize,
        dont_fork: bool,
    ) -> Result<(), VmemProtectError> {
        let mut vmem = self.vmem.write();
        let start = ptr.as_usize();
        let range = PageRange::new(start, start + len)
            .ok_or(VmemProtectError::InvalidRange(start..start + len))?;
        let (set, clear) = if dont_fork {
            (linux::VmFlags::VM_DONT_FORK, linux::VmFlags::empty())
        } else {
            (linux::VmFlags::empty(), linux::VmFlags::VM_DONT_FORK)
        };
        vmem.update_range_flags(range, set, clear)
    }

    pub unsafe fn make_pages_writable(
        &self,
        ptr: Platform::RawMutPointer<u8>,
        len: usize,
    ) -> Result<(), VmemProtectError> {
        unsafe {
            self.change_page_permissions(
                ptr,
                len,
                MemoryRegionPermissions::READ | MemoryRegionPermissions::WRITE,
                "make_pages_writable",
            )
        }
    }

    pub unsafe fn make_pages_executable(
        &self,
        ptr: Platform::RawMutPointer<u8>,
        len: usize,
    ) -> Result<(), VmemProtectError> {
        unsafe {
            self.change_page_permissions(
                ptr,
                len,
                MemoryRegionPermissions::READ | MemoryRegionPermissions::EXEC,
                "make_pages_executable",
            )
        }
    }

    pub unsafe fn make_pages_readable(
        &self,
        ptr: Platform::RawMutPointer<u8>,
        len: usize,
    ) -> Result<(), VmemProtectError> {
        unsafe {
            self.change_page_permissions(
                ptr,
                len,
                MemoryRegionPermissions::READ,
                "make_pages_readable",
            )
        }
    }

    pub unsafe fn make_pages_inaccessible(
        &self,
        ptr: Platform::RawMutPointer<u8>,
        len: usize,
    ) -> Result<(), VmemProtectError> {
        unsafe {
            self.change_page_permissions(
                ptr,
                len,
                MemoryRegionPermissions::empty(),
                "make_pages_inaccessible",
            )
        }
    }

    pub unsafe fn make_pages_rwx(
        &self,
        ptr: Platform::RawMutPointer<u8>,
        len: usize,
    ) -> Result<(), VmemProtectError> {
        unsafe {
            self.change_page_permissions(
                ptr,
                len,
                MemoryRegionPermissions::READ
                    | MemoryRegionPermissions::WRITE
                    | MemoryRegionPermissions::EXEC,
                "make_pages_rwx",
            )
        }
    }

    #[must_use]
    pub unsafe fn register_existing_mapping(
        &self,
        range: PageRange<ALIGN>,
        permissions: MemoryRegionPermissions,
        is_file_backed: bool,
        replace: bool,
        shared: bool,
    ) -> Option<()> {
        let vma = VmArea::new(
            VmFlags::from(permissions) | VmFlags::may_flags_for_mapping(shared, is_file_backed),
            is_file_backed,
        );
        let mut vmem = self.vmem.write();
        if !replace && vmem.overlapping(range.into()).next().is_some() {
            return None;
        }
        vmem.register_existing_mapping_overwrite(range, vma);
        Some(())
    }

    pub fn mappings(&self) -> Vec<(Range<usize>, VmFlags)> {
        self.vmem
            .read()
            .iter()
            .map(|(r, vma)| (r.start..r.end, vma.flags()))
            .collect()
    }

    pub fn get_memory_permissions(
        &self,
        ptr: NonZeroAddress<ALIGN>,
        len: NonZeroPageSize<ALIGN>,
    ) -> Option<MemoryRegionPermissions> {
        let vmem = self.vmem.read();
        let start = ptr.as_usize();
        let end = start + len.as_usize();
        let page_range = PageRange::<ALIGN>::new(start, end)?;
        vmem.get_memory_permissions(page_range)
    }
}

impl<Platform, const ALIGN: usize> PageManager<Platform, ALIGN>
where
    Platform: RawSyncPrimitivesProvider + PageManagementProvider<ALIGN>,
    Platform: VmemPageFaultHandler,
{
    pub unsafe fn handle_page_fault(
        &self,
        fault_addr: usize,
        error_code: u64,
    ) -> Result<(), PageFaultError> {
        let fault_addr = fault_addr & !(ALIGN - 1);
        if !(Platform::TASK_ADDR_MIN..Platform::TASK_ADDR_MAX).contains(&fault_addr) {
            return Err(PageFaultError::AccessError("Invalid address"));
        }

        let mut vmem = self.vmem.write();
        let (start, vma) = {
            let (r, vma) = vmem
                .overlapping(fault_addr..Platform::TASK_ADDR_MAX)
                .next()
                .ok_or(PageFaultError::AccessError("no mapping"))?;
            (r.start, *vma)
        };
        if fault_addr < start {
            if !vma.flags().contains(VmFlags::VM_GROWSDOWN) {
                return Err(PageFaultError::AccessError("no mapping"));
            }

            if !vmem
                .overlapping(Platform::TASK_ADDR_MIN..fault_addr)
                .next_back()
                .is_none_or(|(prev_range, prev_vma)| {
                    (prev_vma.flags().contains(VmFlags::VM_GROWSDOWN)
                        && !(prev_vma.flags() & VmFlags::VM_ACCESS_FLAGS).is_empty())
                        || fault_addr - prev_range.end >= Vmem::<Platform, ALIGN>::STACK_GUARD_GAP
                })
            {
                return Err(PageFaultError::AllocationFailed);
            }
            let Some(range) = PageRange::new(fault_addr, start) else {
                unreachable!()
            };
            if let Err(err) = unsafe {
                vmem.insert_mapping(
                    range,
                    vma,
                    false,
                    crate::platform::page_mgmt::FixedAddressBehavior::NoReplace,
                )
            } {
                unimplemented!("failed to grow stack: {:?}", err)
            }
        }

        if <Platform as VmemPageFaultHandler>::access_error(error_code, vma.flags()) {
            return Err(PageFaultError::AccessError("access error"));
        }

        unsafe {
            vmem.platform
                .handle_page_fault(fault_addr, vma.flags(), error_code)
        }
    }
}

#[cfg(test)]
mod address_relocations_tests {
    use super::AddressRelocations;

    #[test]
    fn heap_range_identifies_the_range_ending_at_heap_top() {
        let relocations = AddressRelocations {
            ranges: alloc::vec![
                (0x7000_0000..0x7080_0000, 0x9000_0000),
                (0x1000_0000..0x1010_0000, 0x2000_0000),
                (0x8000_0000..0x8000_2000, 0xa000_0000),
            ],
            executable: alloc::vec![false, false, false],
            private_data: alloc::vec![false, true, false],
            is_file_backed: alloc::vec![false, false, false],
            heap_top: 0x1010_0000,
            flags: alloc::vec![],
            group_relocations: alloc::vec![],
        };

        assert_eq!(
            relocations.heap_range(),
            Some((0x1000_0000..0x1010_0000, 0x2000_0000)),
            "must identify the range whose end matches heap_top, not any other range"
        );
    }

    #[test]
    fn heap_range_is_none_when_no_heap_exists_yet() {
        let relocations = AddressRelocations {
            ranges: alloc::vec![(0x7000_0000..0x7080_0000, 0x9000_0000)],
            executable: alloc::vec![false],
            private_data: alloc::vec![false],
            is_file_backed: alloc::vec![false],
            heap_top: 0,
            flags: alloc::vec![],
            group_relocations: alloc::vec![],
        };

        assert_eq!(relocations.heap_range(), None);
    }

    #[test]
    fn heap_range_is_none_when_no_range_matches_heap_top() {
        let relocations = AddressRelocations {
            ranges: alloc::vec![(0x7000_0000..0x7080_0000, 0x9000_0000)],
            executable: alloc::vec![false],
            private_data: alloc::vec![false],
            is_file_backed: alloc::vec![false],
            heap_top: 0x1234_5678,
            flags: alloc::vec![],
            group_relocations: alloc::vec![],
        };

        assert_eq!(relocations.heap_range(), None);
    }

    #[test]
    fn private_data_ranges_returns_only_flagged_ranges_in_order() {
        let relocations = AddressRelocations {
            ranges: alloc::vec![
                (0x1000_0000..0x1000_1000, 0x2000_0000),
                (0x1000_1000..0x1000_2000, 0x2000_1000),
                (0x7000_0000..0x7080_0000, 0x9000_0000),
                (0x1000_2000..0x1000_3000, 0x2000_2000),
            ],
            executable: alloc::vec![true, false, false, false],
            private_data: alloc::vec![false, true, false, true],
            is_file_backed: alloc::vec![true, true, false, false],
            heap_top: 0x1000_3000,
            flags: alloc::vec![],
            group_relocations: alloc::vec![],
        };

        let got: alloc::vec::Vec<_> = relocations.private_data_ranges().collect();
        assert_eq!(
            got,
            alloc::vec![
                (0x1000_1000..0x1000_2000, 0x2000_1000),
                (0x1000_2000..0x1000_3000, 0x2000_2000),
            ]
        );
    }

    #[test]
    fn is_in_destination_heap_range_covers_anonymous_private_data_even_without_a_brk_heap() {
        let relocations = AddressRelocations {
            ranges: alloc::vec![
                (0x1000_0000..0x1000_1000, 0x2000_0000),
                (0x3000_0000..0x3000_2000, 0x4000_0000),
                (0x7000_0000..0x7080_0000, 0x9000_0000),
            ],
            executable: alloc::vec![false, false, false],
            private_data: alloc::vec![true, true, false],
            is_file_backed: alloc::vec![true, false, false],
            heap_top: 0,
            flags: alloc::vec![],
            group_relocations: alloc::vec![],
        };

        assert!(
            !relocations.is_in_destination_heap_range(0x2000_0500),
            "a file-backed private range (.data/.got/.bss) must stay eligible for healing"
        );
        assert!(
            relocations.is_in_destination_heap_range(0x4000_1000),
            "an anonymous private-writable range must be treated as heap-like even with no brk heap"
        );
        assert!(!relocations.is_in_destination_heap_range(0x9000_0100));
    }

    #[test]
    fn private_data_ranges_excluding_anonymous_mmap_keeps_brk_heap_and_elf_data_only() {
        let relocations = AddressRelocations {
            ranges: alloc::vec![
                (0x1000_0000..0x1000_1000, 0x2000_0000),
                (0x1000_3000..0x1000_5000, 0x2000_3000),
                (0x3000_0000..0x3000_2000, 0x4000_0000),
                (0x7000_0000..0x7080_0000, 0x9000_0000),
            ],
            executable: alloc::vec![false, false, false, false],
            private_data: alloc::vec![true, true, true, false],
            is_file_backed: alloc::vec![true, false, false, false],
            heap_top: 0x1000_5000,
            flags: alloc::vec![],
            group_relocations: alloc::vec![],
        };

        let got: alloc::vec::Vec<_> = relocations
            .private_data_ranges_excluding_anonymous_mmap()
            .collect();
        assert_eq!(
            got,
            alloc::vec![
                (0x1000_0000..0x1000_1000, 0x2000_0000),
                (0x1000_3000..0x1000_5000, 0x2000_3000),
            ],
            "must keep the file-backed ELF-data range and the brk heap range, excluding the \
             anonymous non-brk mmap range"
        );
    }
}
