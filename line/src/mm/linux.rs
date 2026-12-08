use core::ops::Range;

use alloc::vec::Vec;
use rangemap::RangeMap;
use thiserror::Error;

use crate::platform::PageManagementProvider;
use crate::platform::RawConstPointer;
use crate::platform::RawMutPointer;
use crate::platform::page_mgmt::AllocationError;
use crate::platform::page_mgmt::DeallocationError;
use crate::platform::page_mgmt::FixedAddressBehavior;
use crate::platform::page_mgmt::MemoryRegionPermissions;
use crate::platform::page_mgmt::RemapError;
use crate::platform::page_mgmt::SharedMemoryError;
use crate::platform::page_mgmt::SharedObjectKind;
use crate::platform::page_mgmt::SharedRegionCarry;

#[cfg(not(all(target_vendor = "apple", target_arch = "aarch64")))]
pub const PAGE_SIZE: usize = 4096;

#[cfg(all(target_vendor = "apple", target_arch = "aarch64"))]
pub const PAGE_SIZE: usize = 16384;

pub(super) const WINDOWS_ALLOCATION_GRANULARITY: usize = 0x1_0000;

bitflags::bitflags! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct VmFlags: u32 {
        const VM_READ = 1 << 0;
        const VM_WRITE = 1 << 1;
        const VM_EXEC = 1 << 2;
        const VM_SHARED = 1 << 3;

        const VM_MAYREAD = 1 << 4;
        const VM_MAYWRITE = 1 << 5;
        const VM_MAYEXEC = 1 << 6;
        const VM_MAYSHARE = 1 << 7;

        const VM_GROWSDOWN = 1 << 8;

        const VM_OWN_FORK_PADDING = 1 << 9;

        const VM_FOREIGN_LIVE_NEVER_REPLACE = 1 << 10;

        const VM_PRIVATE_FILE_COW = 1 << 11;

        const VM_DONT_FORK = 1 << 12;

        const VM_ACCESS_FLAGS = Self::VM_READ.bits()
            | Self::VM_WRITE.bits()
            | Self::VM_EXEC.bits();
        const VM_MAY_ACCESS_FLAGS = Self::VM_MAYREAD.bits()
            | Self::VM_MAYWRITE.bits()
            | Self::VM_MAYEXEC.bits();
    }
}

impl VmFlags {
    pub(super) fn may_flags_for_mapping(shared: bool, file_backed: bool) -> Self {
        let restrict_write = shared && file_backed;
        let may = if restrict_write {
            Self::VM_MAY_ACCESS_FLAGS & !Self::VM_MAYWRITE
        } else {
            Self::VM_MAY_ACCESS_FLAGS
        };
        let shared_flag = if shared {
            Self::VM_SHARED
        } else {
            Self::empty()
        };
        may | shared_flag
    }

    pub(super) fn write_qualifier(self) -> MemoryRegionPermissions {
        if self.contains(VmFlags::VM_PRIVATE_FILE_COW) {
            MemoryRegionPermissions::COPY_ON_WRITE
        } else {
            MemoryRegionPermissions::empty()
        }
    }
}

impl From<MemoryRegionPermissions> for VmFlags {
    fn from(value: MemoryRegionPermissions) -> Self {
        let mut flags = VmFlags::empty();
        flags.set(
            VmFlags::VM_READ,
            value.contains(MemoryRegionPermissions::READ),
        );
        flags.set(
            VmFlags::VM_WRITE,
            value.contains(MemoryRegionPermissions::WRITE),
        );
        flags.set(
            VmFlags::VM_EXEC,
            value.contains(MemoryRegionPermissions::EXEC),
        );
        if value.contains(MemoryRegionPermissions::SHARED) {
            unimplemented!("SHARED permission is not supported yet");
        }
        flags
    }
}

impl From<VmFlags> for MemoryRegionPermissions {
    fn from(value: VmFlags) -> Self {
        let mut flags = MemoryRegionPermissions::empty();
        flags.set(
            MemoryRegionPermissions::READ,
            value.contains(VmFlags::VM_READ),
        );
        flags.set(
            MemoryRegionPermissions::WRITE,
            value.contains(VmFlags::VM_WRITE),
        );
        flags.set(
            MemoryRegionPermissions::EXEC,
            value.contains(VmFlags::VM_EXEC),
        );
        flags.set(
            MemoryRegionPermissions::SHARED,
            value.contains(VmFlags::VM_SHARED),
        );
        flags
    }
}

pub const DEFAULT_RESERVED_SPACE_SIZE: usize = 0x100_0000;

bitflags::bitflags! {
    pub struct CreatePagesFlags: u8 {
        const FIXED_ADDR     = 1 << 0;
        const IS_STACK       = 1 << 1;
        const POPULATE_PAGES_IMMEDIATELY = 1 << 2;
        const ENSURE_SPACE_AFTER = 1 << 3;
        const MAP_FILE = 1 << 4;
        const NOREPLACE = 1 << 5;
        const SHARED = 1 << 6;
    }
}

#[derive(Clone, Copy)]
pub struct PageRange<const ALIGN: usize> {
    pub start: usize,
    pub end: usize,
}

impl<const ALIGN: usize> From<PageRange<ALIGN>> for Range<usize> {
    fn from(range: PageRange<ALIGN>) -> Self {
        range.start..range.end
    }
}

impl<const ALIGN: usize> IntoIterator for PageRange<ALIGN> {
    type Item = usize;
    type IntoIter = core::iter::StepBy<Range<usize>>;

    fn into_iter(self) -> Self::IntoIter {
        (self.start..self.end).step_by(ALIGN)
    }
}

impl<const ALIGN: usize> PageRange<ALIGN> {
    pub fn new(start: usize, end: usize) -> Option<Self> {
        if !start.is_multiple_of(ALIGN) || !end.is_multiple_of(ALIGN) {
            return None;
        }
        if start >= end {
            return None;
        }
        Some(Self { start, end })
    }

    pub fn len(&self) -> usize {
        self.end - self.start
    }

    pub fn is_empty(&self) -> bool {
        false
    }

    #[allow(
        clippy::missing_panics_doc,
        reason = "This function should not fail as the range is guaranteed to be non-empty and aligned."
    )]
    pub fn start_and_length(&self) -> (NonZeroAddress<ALIGN>, NonZeroPageSize<ALIGN>) {
        (
            NonZeroAddress::new(self.start).unwrap(),
            NonZeroPageSize::new(self.len()).unwrap(),
        )
    }
}

#[derive(Clone, Copy)]
pub struct NonZeroPageSize<const ALIGN: usize> {
    size: usize,
}

impl<const ALIGN: usize> NonZeroPageSize<ALIGN> {
    pub fn new(size: usize) -> Option<Self> {
        if size == 0 || !size.is_multiple_of(ALIGN) {
            return None;
        }
        Some(Self { size })
    }

    #[inline]
    pub fn as_usize(self) -> usize {
        self.size
    }
}

impl<const ALIGN: usize> core::ops::Add<usize> for NonZeroPageSize<ALIGN> {
    type Output = Option<Self>;

    fn add(self, rhs: usize) -> Self::Output {
        NonZeroPageSize::new(self.size + rhs)
    }
}

#[derive(Clone, Copy)]
pub struct NonZeroAddress<const ALIGN: usize>(usize);

impl<const ALIGN: usize> NonZeroAddress<ALIGN> {
    pub fn new(address: usize) -> Option<Self> {
        if address == 0 || !address.is_multiple_of(ALIGN) {
            return None;
        }
        Some(Self(address))
    }

    #[inline]
    pub fn as_usize(self) -> usize {
        self.0
    }
}

#[derive(Debug)]
pub(super) struct VmArea<Platform: PageManagementProvider<ALIGN>, const ALIGN: usize> {
    flags: VmFlags,
    is_file_backed: bool,
    shared_handle: Option<Platform::SharedMemoryHandle>,
    reserved_extra: usize,
    view_base: usize,
    view_len: usize,
}

impl<Platform: PageManagementProvider<ALIGN>, const ALIGN: usize> Clone
    for VmArea<Platform, ALIGN>
{
    fn clone(&self) -> Self {
        *self
    }
}
impl<Platform: PageManagementProvider<ALIGN>, const ALIGN: usize> Copy for VmArea<Platform, ALIGN> {}
impl<Platform: PageManagementProvider<ALIGN>, const ALIGN: usize> PartialEq
    for VmArea<Platform, ALIGN>
{
    fn eq(&self, other: &Self) -> bool {
        if self.shared_handle.is_none() && other.shared_handle.is_none() {
            return false;
        }
        self.flags == other.flags
            && self.is_file_backed == other.is_file_backed
            && self.shared_handle == other.shared_handle
            && self.view_base == other.view_base
            && self.view_len == other.view_len
    }
}
impl<Platform: PageManagementProvider<ALIGN>, const ALIGN: usize> Eq for VmArea<Platform, ALIGN> {}

impl<Platform: PageManagementProvider<ALIGN>, const ALIGN: usize> VmArea<Platform, ALIGN> {
    #[inline]
    pub(super) fn flags(self) -> VmFlags {
        self.flags
    }

    #[inline]
    pub(super) fn is_file_backed(self) -> bool {
        self.is_file_backed
    }

    #[inline]
    pub(super) fn new(flags: VmFlags, is_file_backed: bool) -> Self {
        Self {
            flags,
            is_file_backed,
            shared_handle: None,
            view_base: 0,
            view_len: 0,
            reserved_extra: 0,
        }
    }

    #[inline]
    pub(super) fn new_shared(
        flags: VmFlags,
        is_file_backed: bool,
        shared_handle: Platform::SharedMemoryHandle,
    ) -> Self {
        Self {
            flags,
            is_file_backed,
            shared_handle: Some(shared_handle),
            view_base: 0,
            view_len: 0,
            reserved_extra: 0,
        }
    }

    #[inline]
    pub(super) fn view_extent(self) -> Option<Range<usize>> {
        if self.shared_handle.is_some() && self.view_len != 0 {
            Some(self.view_base..(self.view_base + self.view_len))
        } else {
            None
        }
    }
}

type DuplicatedRangeInfo = (Range<usize>, usize, bool, bool, bool, u32);

#[derive(Debug, Clone)]
pub(super) struct GroupRelocation {
    pub(super) source_group: Range<usize>,
    pub(super) dest_base: usize,
}

pub(super) struct DuplicateOutcome {
    pub(super) relocations: Vec<DuplicatedRangeInfo>,
    pub(super) group_relocations: Vec<GroupRelocation>,
}

pub(super) fn is_private_data_range<Platform: PageManagementProvider<ALIGN>, const ALIGN: usize>(
    vma: &VmArea<Platform, ALIGN>,
) -> bool {
    vma.shared_handle.is_none()
        && !vma.flags().contains(VmFlags::VM_GROWSDOWN)
        && vma.flags().contains(VmFlags::VM_WRITE)
        && !vma.flags().contains(VmFlags::VM_EXEC)
}

pub(super) struct Vmem<Platform: PageManagementProvider<ALIGN> + 'static, const ALIGN: usize> {
    pub(super) platform: &'static Platform,
    pub(super) brk: usize,
    vmas: RangeMap<usize, VmArea<Platform, ALIGN>>,
}

impl<Platform: PageManagementProvider<ALIGN> + 'static, const ALIGN: usize> Vmem<Platform, ALIGN> {
    pub(super) const STACK_GUARD_GAP: usize = 256 << 12;

    pub(super) const MAPPING_GUARD_GAP: usize = 1 << 12;

    pub(super) fn new(platform: &'static Platform) -> Self {
        let mut vmem = Self {
            vmas: RangeMap::new(),
            brk: 0,
            platform,
        };
        for each in platform.reserved_pages() {
            assert!(
                each.start % ALIGN == 0 && each.end % ALIGN == 0,
                "Vmem: reserved range is not aligned to {ALIGN} bytes"
            );
            if each.start >= each.end {
                continue;
            }
            vmem.vmas.insert(
                each.clone(),
                VmArea {
                    flags: VmFlags::empty(),
                    is_file_backed: false,
                    shared_handle: None,
                    view_base: 0,
                    view_len: 0,
                    reserved_extra: 0,
                },
            );
        }
        vmem
    }

    pub(super) fn new_for_vfork_execve_detach(
        platform: &'static Platform,
        parent_occupied: impl Iterator<Item = Range<usize>>,
    ) -> Self {
        let mut vmem = Self::new(platform);
        for each in parent_occupied {
            if each.start >= each.end || each.start % ALIGN != 0 || each.end % ALIGN != 0 {
                continue;
            }
            vmem.vmas.insert(
                each,
                VmArea {
                    flags: VmFlags::VM_FOREIGN_LIVE_NEVER_REPLACE,
                    is_file_backed: false,
                    shared_handle: None,
                    view_base: 0,
                    view_len: 0,
                    reserved_extra: 0,
                },
            );
        }
        vmem
    }

    pub(super) fn new_adopting_existing_memory(
        platform: &'static Platform,
        regions: impl Iterator<Item = (Range<usize>, u32, bool)>,
        brk: usize,
        group_spans: impl Iterator<Item = Range<usize>>,
    ) -> (Self, usize, usize) {
        Self::adopt(platform, regions, brk, group_spans, false)
    }

    pub(super) fn new_adopting_inherited_memory(
        platform: &'static Platform,
        regions: impl Iterator<Item = (Range<usize>, u32, bool)>,
        brk: usize,
        group_spans: impl Iterator<Item = Range<usize>>,
    ) -> (Self, usize, usize) {
        Self::adopt(platform, regions, brk, group_spans, true)
    }

    fn adopt(
        platform: &'static Platform,
        regions: impl Iterator<Item = (Range<usize>, u32, bool)>,
        brk: usize,
        group_spans: impl Iterator<Item = Range<usize>>,
        keep_all: bool,
    ) -> (Self, usize, usize) {
        let mut vmem = Self {
            vmas: RangeMap::new(),
            brk,
            platform,
        };
        for group in group_spans {
            if group.start >= group.end || group.start % ALIGN != 0 || group.end % ALIGN != 0 {
                continue;
            }
            vmem.vmas.insert(
                group,
                VmArea {
                    flags: VmFlags::VM_OWN_FORK_PADDING | VmFlags::VM_MAY_ACCESS_FLAGS,
                    is_file_backed: false,
                    shared_handle: None,
                    view_base: 0,
                    view_len: 0,
                    reserved_extra: 0,
                },
            );
        }
        let mut adopted = 0usize;
        let mut shared = 0usize;
        let carried_shared: Vec<SharedRegionCarry> = if keep_all {
            Vec::new()
        } else {
            platform.carried_fork_shared_regions()
        };
        for (range, flag_bits, is_file_backed) in regions {
            if range.start >= range.end || range.start % ALIGN != 0 || range.end % ALIGN != 0 {
                continue;
            }
            let flags = VmFlags::from_bits_truncate(flag_bits);
            let is_shared = flags.contains(VmFlags::VM_SHARED);
            let is_padding = flags.contains(VmFlags::VM_OWN_FORK_PADDING);
            let is_inaccessible = flags.intersection(VmFlags::VM_ACCESS_FLAGS).is_empty();
            if !keep_all && !is_padding && (is_shared || is_inaccessible) {
                if is_shared {
                    match carried_shared.iter().find(|c| c.range == range) {
                        Some(carry)
                            if vmem.adopt_carried_shared(
                                range.clone(),
                                flags,
                                is_file_backed,
                                carry,
                            ) =>
                        {
                            adopted += 1;
                            continue;
                        }
                        _ => {
                            shared += 1;
                            continue;
                        }
                    }
                }
                let reserved_here = !is_shared
                    && is_inaccessible
                    && platform.reserve_pages_without_commit(range.clone());
                if !reserved_here {
                    shared += 1;
                    continue;
                }
            }
            vmem.vmas.insert(
                range,
                VmArea {
                    flags,
                    is_file_backed,
                    shared_handle: None,
                    view_base: 0,
                    view_len: 0,
                    reserved_extra: 0,
                },
            );
            adopted += 1;
        }
        (vmem, adopted, shared)
    }

    #[allow(
        clippy::cast_possible_truncation,
        reason = "the masked access bits (VM_ACCESS_FLAGS) are the low byte of VmFlags"
    )]
    pub(super) fn shared_region_carry(&self) -> Vec<SharedRegionCarry> {
        let mut out = Vec::new();
        for (range, vma) in self.vmas.iter() {
            let Some(handle) = vma.shared_handle else {
                continue;
            };
            let Some((name, kind)) = self.platform.shared_memory_object_name(handle) else {
                continue;
            };
            let size = if vma.view_len != 0 {
                vma.view_len
            } else {
                range.end - range.start
            };
            out.push(SharedRegionCarry {
                range: range.clone(),
                name,
                kind,
                size,
                perms: MemoryRegionPermissions::from_bits_truncate(
                    vma.flags.intersection(VmFlags::VM_ACCESS_FLAGS).bits() as u8,
                ) | vma.flags.write_qualifier(),
                flags: vma.flags.bits(),
            });
        }
        out
    }

    fn adopt_carried_shared(
        &mut self,
        range: Range<usize>,
        flags: VmFlags,
        is_file_backed: bool,
        carry: &SharedRegionCarry,
    ) -> bool {
        let name = carry.name.as_str();
        if name.is_empty() {
            return false;
        }
        let opened = match carry.kind {
            SharedObjectKind::FileBacked => self
                .platform
                .create_file_backed_named_shared_memory(name, carry.size),
            SharedObjectKind::Named => self.platform.create_named_shared_memory(name, carry.size),
        };
        let Ok(handle) = opened else {
            line_util_log::warn!(
                target:? = range, name:% = name;
                "fork child: the carried shared object could not be re-opened by name"
            );
            return false;
        };
        let Some(page_range) = PageRange::<ALIGN>::new(range.start, range.end) else {
            let _ = self.platform.close_shared_memory(handle);
            return false;
        };
        if !self.platform.memory_is_shared_view(range.clone()) {
            line_util_log::error!(
                target:? = range, name:% = name;
                "fork child: the parent could not map the carried shared object into this process, \
                 so this region is NOT shared -- parent and child will NOT observe each other's writes"
            );
            let _ = self.platform.close_shared_memory(handle);
            return false;
        }
        let mut vma = VmArea::new_shared(flags, is_file_backed, handle);
        vma.view_base = range.start;
        vma.view_len = range.end - range.start;
        self.register_existing_mapping_overwrite(page_range, vma);
        true
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (&Range<usize>, &VmArea<Platform, ALIGN>)> {
        self.vmas.iter()
    }

    pub(super) fn register_existing_mapping_overwrite(
        &mut self,
        range: PageRange<ALIGN>,
        vma: VmArea<Platform, ALIGN>,
    ) {
        self.vmas.insert(range.into(), vma);
    }

    pub(super) fn overlapping(
        &self,
        range: Range<usize>,
    ) -> impl DoubleEndedIterator<Item = (&Range<usize>, &VmArea<Platform, ALIGN>)> {
        self.vmas.overlapping(range)
    }

    pub(super) unsafe fn remove_mapping(
        &mut self,
        range: PageRange<ALIGN>,
    ) -> Result<(), VmemUnmapError> {
        let range: Range<usize> = range.into();
        let shared_overlaps: alloc::vec::Vec<(Range<usize>, Range<usize>)> = self
            .vmas
            .overlapping(range.clone())
            .filter_map(|(r, vma)| vma.view_extent().map(|ve| (r.clone(), ve)))
            .collect();
        unsafe {
            for (vma_range, view_range) in &shared_overlaps {
                let call_empties_this_fragment =
                    range.start <= vma_range.start && range.end >= vma_range.end;
                let other_fragment_survives = call_empties_this_fragment
                    && self.vmas.iter().any(|(r, vma)| {
                        r != vma_range && vma.view_extent().as_ref() == Some(view_range)
                    });
                if call_empties_this_fragment && !other_fragment_survives {
                    self.platform
                        .unmap_shared_memory(view_range.clone())
                        .map_err(|err| {
                            VmemUnmapError::UnmapError(match err {
                                SharedMemoryError::Unaligned => DeallocationError::Unaligned,
                                SharedMemoryError::UnsupportedByPlatform
                                | SharedMemoryError::OutOfMemory
                                | SharedMemoryError::AddressInUse => {
                                    DeallocationError::AlreadyUnallocated
                                }
                            })
                        })?;
                } else {
                    let overlap_start = range.start.max(vma_range.start);
                    let overlap_end = range.end.min(vma_range.end);
                    let _ = self.platform.update_permissions(
                        overlap_start..overlap_end,
                        MemoryRegionPermissions::empty(),
                    );
                }
            }
            if shared_overlaps.is_empty() {
                self.platform
                    .deallocate_pages(range.clone())
                    .map_err(VmemUnmapError::UnmapError)?;
            }
        }
        self.platform.release_mapping_claim(range.clone());
        self.vmas.remove(range);
        Ok(())
    }

    pub(super) unsafe fn reset_pages(
        &mut self,
        range: PageRange<ALIGN>,
        anonymous_only: bool,
    ) -> Result<(), VmemResetError> {
        let range: Range<usize> = range.into();
        let unmapped_error = self.vmas.gaps(&range).next().is_some();
        let overlapping_ranges: Vec<(Range<usize>, VmArea<Platform, ALIGN>)> = self
            .overlapping(range.clone())
            .map(|(r, vma)| (r.clone(), *vma))
            .collect();
        for (r, vma) in overlapping_ranges {
            if vma.is_file_backed() {
                if anonymous_only {
                    return Err(VmemResetError::FileBacked);
                }
                continue;
            }
            let start = r.start.max(range.start);
            let end = r.end.min(range.end);
            let new_range = PageRange::new(start, end).unwrap();
            unsafe { self.insert_mapping(new_range, vma, false, FixedAddressBehavior::Replace) }
                .expect("failed to reset pages");
        }
        if unmapped_error {
            Err(VmemResetError::AlreadyUnallocated)
        } else {
            Ok(())
        }
    }

    pub(super) unsafe fn insert_mapping(
        &mut self,
        suggested_range: PageRange<ALIGN>,
        mut vma: VmArea<Platform, ALIGN>,
        populate_pages_immediately: bool,
        fixed_address_behavior: FixedAddressBehavior,
    ) -> Result<Platform::RawMutPointer<u8>, AllocationError> {
        let suggested_range = if suggested_range.end > Platform::TASK_ADDR_MAX
            && fixed_address_behavior == FixedAddressBehavior::Hint
        {
            let len = suggested_range.len();
            let slid = Platform::TASK_ADDR_MAX
                .checked_sub(len)
                .map(|s| s & !(ALIGN - 1))
                .filter(|s| *s >= Platform::TASK_ADDR_MIN)
                .and_then(|s| PageRange::<ALIGN>::new(s, s + len));
            match slid {
                Some(slid) => {
                    line_util_log::warn!(
                        orig_start:% = suggested_range.start, orig_end:% = suggested_range.end,
                        slid_start:% = slid.start, max:% = Platform::TASK_ADDR_MAX, len:% = len;
                        "insert_mapping: hint ended above TASK_ADDR_MAX, sliding it down rather than failing the allocation"
                    );
                    slid
                }
                None => suggested_range,
            }
        } else {
            suggested_range
        };
        let (start, end) = (suggested_range.start, suggested_range.end);
        if start < Platform::TASK_ADDR_MIN {
            line_util_log::warn!(
                start:% = start, end:% = end, min:% = Platform::TASK_ADDR_MIN,
                behavior:? = fixed_address_behavior;
                "insert_mapping: rejecting range starting below TASK_ADDR_MIN"
            );
            return Err(AllocationError::BelowMinAddress);
        }
        if end > Platform::TASK_ADDR_MAX {
            line_util_log::warn!(
                start:% = start, end:% = end, max:% = Platform::TASK_ADDR_MAX,
                len:% = end.wrapping_sub(start), behavior:? = fixed_address_behavior;
                "insert_mapping: rejecting range ending above TASK_ADDR_MAX"
            );
            return Err(AllocationError::AboveMaxAddress);
        }
        let platform_fixed_address_behavior = match fixed_address_behavior {
            FixedAddressBehavior::Hint => FixedAddressBehavior::Hint,
            FixedAddressBehavior::NoReplace => {
                if self.vmas.overlaps(&(start..end)) {
                    return Err(AllocationError::AddressInUse);
                }
                FixedAddressBehavior::NoReplace
            }
            FixedAddressBehavior::Replace => {
                if self.vmas.overlaps(&(start..end)) {
                    if let Some((r, _)) = self.vmas.iter().find(|(r, vma)| {
                        r.start < end
                            && r.end > start
                            && vma.flags.contains(VmFlags::VM_FOREIGN_LIVE_NEVER_REPLACE)
                    }) {
                        line_util_log::warn!(
                            target_start:% = start, target_end:% = end, overlapping:? = r;
                            "insert_mapping: MAP_FIXED target overlaps memory a different, still-live process owns, rejecting as AddressPartiallyInUse"
                        );
                        return Err(AllocationError::AddressPartiallyInUse);
                    }
                    if self.vmas.gaps(&(start..end)).next().is_some()
                        && self
                            .vmas
                            .iter()
                            .any(|(r, vma)| r.start < end && r.end > start && !vma.flags.is_empty())
                    {
                        let overlapping_range = self
                            .vmas
                            .iter()
                            .find(|(r, vma)| {
                                r.start < end && r.end > start && !vma.flags.is_empty()
                            })
                            .map(|(r, _)| r.clone());
                        line_util_log::warn!(
                            target_start:% = start, target_end:% = end, overlapping:? = overlapping_range;
                            "insert_mapping: MAP_FIXED target partially overlaps a real guest mapping, rejecting as AddressPartiallyInUse"
                        );
                        return Err(AllocationError::AddressPartiallyInUse);
                    }
                    FixedAddressBehavior::Replace
                } else {
                    FixedAddressBehavior::Replace
                }
            }
        };
        let permissions: u8 = vma
            .flags
            .intersection(VmFlags::VM_ACCESS_FLAGS)
            .bits()
            .try_into()
            .unwrap();
        let max_permissions: u8 = (vma.flags.intersection(VmFlags::VM_MAY_ACCESS_FLAGS).bits()
            >> 4)
            .try_into()
            .unwrap();
        let _ = max_permissions;
        let ret = if let Some(shared_handle) = vma.shared_handle {
            let widest_permissions = MemoryRegionPermissions::READ
                | MemoryRegionPermissions::WRITE
                | MemoryRegionPermissions::EXEC
                | vma.flags.write_qualifier();
            let dest_ptr = self
                .platform
                .map_shared_memory(
                    shared_handle,
                    suggested_range.into(),
                    widest_permissions,
                    platform_fixed_address_behavior,
                )
                .map_err(|err| match err {
                    SharedMemoryError::AddressInUse => AllocationError::AddressInUseByPlatform,
                    SharedMemoryError::OutOfMemory => AllocationError::OutOfMemory,
                    SharedMemoryError::Unaligned => AllocationError::Unaligned,
                    SharedMemoryError::UnsupportedByPlatform => AllocationError::OutOfMemory,
                })?;
            let actual_permissions = MemoryRegionPermissions::from_bits(permissions).unwrap()
                | vma.flags.write_qualifier();
            if actual_permissions != widest_permissions {
                let mapped_range =
                    dest_ptr.as_usize()..(dest_ptr.as_usize() + suggested_range.len());
                unsafe {
                    self.platform
                        .update_permissions(mapped_range, actual_permissions)
                }
                .expect("failed to narrow newly-mapped shared memory permissions");
            }
            dest_ptr
        } else {
            self.platform
                .allocate_pages(
                    suggested_range.into(),
                    MemoryRegionPermissions::from_bits(permissions).unwrap(),
                    vma.flags.contains(VmFlags::VM_GROWSDOWN),
                    populate_pages_immediately,
                    platform_fixed_address_behavior,
                )
                .map_err(|err| match err {
                    AllocationError::AddressInUse => AllocationError::AddressInUseByPlatform,
                    other => other,
                })?
        };
        let new_start = ret.as_usize();
        let new_end = new_start + suggested_range.len();
        if vma.shared_handle.is_some() {
            vma.view_base = new_start;
            vma.view_len = new_end - new_start;
        }
        self.vmas.insert(new_start..new_end, vma);
        debug_assert!(new_start >= Platform::TASK_ADDR_MIN);
        debug_assert!(new_end <= Platform::TASK_ADDR_MAX);
        Ok(ret)
    }

    pub(super) unsafe fn duplicate<DestPlatform>(
        &self,
        dest: &mut Vmem<DestPlatform, ALIGN>,
    ) -> Result<DuplicateOutcome, VmemDuplicateError>
    where
        DestPlatform: PageManagementProvider<ALIGN, SharedMemoryHandle = Platform::SharedMemoryHandle>
            + 'static,
    {
        let mut relocations: Vec<DuplicatedRangeInfo> = Vec::new();
        let regions: Vec<(Range<usize>, VmArea<Platform, ALIGN>)> = self
            .vmas
            .iter()
            .filter(|(_, vma)| {
                !vma.flags.is_empty() && !vma.flags.contains(VmFlags::VM_FOREIGN_LIVE_NEVER_REPLACE)
            })
            .map(|(r, vma)| (r.clone(), *vma))
            .collect();

        let max_intra_group_gap: usize = 64 * 1024 * 1024;
        let mut sorted_non_shared: Vec<Range<usize>> = regions
            .iter()
            .filter(|(_, vma)| vma.shared_handle.is_none())
            .map(|(r, vma)| r.start..r.end.saturating_add(vma.reserved_extra))
            .collect();
        sorted_non_shared.sort_by_key(|r| r.start);
        let mut groups: Vec<Range<usize>> = Vec::new();
        for r in sorted_non_shared {
            match groups.last_mut() {
                Some(last) if r.start <= last.end.saturating_add(max_intra_group_gap) => {
                    last.end = last.end.max(r.end);
                }
                _ => groups.push(r),
            }
        }
        let mut group_bases: Vec<(Range<usize>, usize)> = Vec::with_capacity(groups.len());
        for group in &groups {
            let span_page_range = PageRange::<ALIGN>::new(group.start, group.end)
                .ok_or(VmemDuplicateError::UnAligned)?;
            let placeholder_vma = VmArea::<DestPlatform, ALIGN>::new(
                VmFlags::VM_OWN_FORK_PADDING | VmFlags::VM_MAY_ACCESS_FLAGS,
                false,
            );
            let base_ptr = unsafe {
                dest.insert_mapping(
                    span_page_range,
                    placeholder_vma,
                    false,
                    FixedAddressBehavior::Hint,
                )
            }
            .map_err(VmemDuplicateError::Allocation)?;
            group_bases.push((group.clone(), base_ptr.as_usize()));
        }
        let round_down_granu = |x: usize| x & !(WINDOWS_ALLOCATION_GRANULARITY - 1);
        let round_up_granu = |x: usize| {
            (x + WINDOWS_ALLOCATION_GRANULARITY - 1) & !(WINDOWS_ALLOCATION_GRANULARITY - 1)
        };
        let rounded_bounds: Vec<Range<usize>> = group_bases
            .iter()
            .map(|(group, _)| round_down_granu(group.start)..round_up_granu(group.end))
            .collect();
        let group_relocations: Vec<GroupRelocation> = group_bases
            .iter()
            .enumerate()
            .map(|(i, (group, dest_base))| {
                let rounded = &rounded_bounds[i];
                let collides_with_prev = i
                    .checked_sub(1)
                    .is_some_and(|prev_i| rounded.start < rounded_bounds[prev_i].end);
                let collides_with_next = rounded_bounds
                    .get(i + 1)
                    .is_some_and(|next| rounded.end > next.start);
                let source_group = if collides_with_prev || collides_with_next {
                    group.clone()
                } else {
                    rounded.clone()
                };
                GroupRelocation {
                    source_group,
                    dest_base: *dest_base,
                }
            })
            .collect();

        let mut brk_relocation: Option<(Range<usize>, usize)> = None;

        for (range, vma) in regions {
            if vma.flags.contains(VmFlags::VM_DONT_FORK) {
                continue;
            }
            let page_range = PageRange::<ALIGN>::new(range.start, range.end)
                .ok_or(VmemDuplicateError::UnAligned)?;
            let (_, length) = page_range.start_and_length();

            let dest_vma = match vma.shared_handle {
                Some(handle) => VmArea::new_shared(vma.flags, vma.is_file_backed, handle),
                None => VmArea::new(vma.flags, vma.is_file_backed),
            };

            if vma.shared_handle.is_some() {
                let dest_ptr = unsafe {
                    dest.insert_mapping(page_range, dest_vma, false, FixedAddressBehavior::Hint)
                }
                .map_err(VmemDuplicateError::Allocation)?;
                if self.brk != 0 && range.contains(&self.brk) {
                    brk_relocation = Some((range.clone(), dest_ptr.as_usize()));
                }
                relocations.push((
                    range.clone(),
                    dest_ptr.as_usize(),
                    vma.flags.contains(VmFlags::VM_EXEC),
                    is_private_data_range(&vma),
                    vma.is_file_backed(),
                    vma.flags.bits(),
                ));
                continue;
            }

            let (group_source_base, group_dest_base) = group_bases
                .iter()
                .find(|(group, _)| group.start <= range.start && range.end <= group.end)
                .map_or_else(
                    || unreachable!("every non-shared region falls within a group by construction"),
                    |(group, dest_base)| (group.start, *dest_base),
                );
            let forced_addr = group_dest_base + (range.start - group_source_base);
            let forced_page_range =
                PageRange::<ALIGN>::new(forced_addr, forced_addr + length.as_usize())
                    .ok_or(VmemDuplicateError::UnAligned)?;

            if vma.flags.intersection(VmFlags::VM_ACCESS_FLAGS).is_empty() {
                let dest_ptr = unsafe {
                    dest.insert_mapping(
                        forced_page_range,
                        dest_vma,
                        false,
                        FixedAddressBehavior::Replace,
                    )
                }
                .map_err(VmemDuplicateError::Allocation)?;
                if self.brk != 0 && range.contains(&self.brk) {
                    brk_relocation = Some((range.clone(), dest_ptr.as_usize()));
                }
                relocations.push((
                    range.clone(),
                    dest_ptr.as_usize(),
                    vma.flags.contains(VmFlags::VM_EXEC),
                    is_private_data_range(&vma),
                    vma.is_file_backed(),
                    vma.flags.bits(),
                ));
                continue;
            }

            let source_ptr = Platform::RawConstPointer::<u8>::from_usize(range.start);
            let source_bytes = source_ptr
                .to_owned_slice(length.as_usize())
                .ok_or(VmemDuplicateError::SourceUnreadable)?;

            let mut writable_vma = VmArea::new(
                (vma.flags & !VmFlags::VM_ACCESS_FLAGS) | VmFlags::VM_READ | VmFlags::VM_WRITE,
                vma.is_file_backed,
            );
            writable_vma.reserved_extra = vma.reserved_extra;
            let dest_ptr = unsafe {
                dest.insert_mapping(
                    forced_page_range,
                    writable_vma,
                    true,
                    FixedAddressBehavior::Replace,
                )
            }
            .map_err(VmemDuplicateError::Allocation)?;
            dest_ptr
                .write_slice_at_offset(0, &source_bytes)
                .ok_or(VmemDuplicateError::DestUnwritable)?;

            if self.brk != 0 && range.contains(&self.brk) {
                brk_relocation = Some((range.clone(), dest_ptr.as_usize()));
            }
            relocations.push((
                range.clone(),
                dest_ptr.as_usize(),
                vma.flags.contains(VmFlags::VM_EXEC),
                is_private_data_range(&vma),
                vma.is_file_backed(),
                vma.flags.bits(),
            ));

            if vma.flags.intersection(VmFlags::VM_ACCESS_FLAGS)
                != writable_vma.flags().intersection(VmFlags::VM_ACCESS_FLAGS)
            {
                let dest_range = PageRange::<ALIGN>::new(
                    dest_ptr.as_usize(),
                    dest_ptr.as_usize() + length.as_usize(),
                )
                .ok_or(VmemDuplicateError::UnAligned)?;
                unsafe { dest.protect_mapping(dest_range, vma.flags.into(), "fork_duplicate") }
                    .map_err(|_| VmemDuplicateError::DestUnwritable)?;
            }
        }

        dest.brk = match brk_relocation {
            Some((source_range, dest_start)) => dest_start + (self.brk - source_range.start),
            None => self.brk,
        };
        Ok(DuplicateOutcome {
            relocations,
            group_relocations,
        })
    }

    pub(super) unsafe fn create_mapping(
        &mut self,
        suggested_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        mut vma: VmArea<Platform, ALIGN>,
        flags: CreatePagesFlags,
    ) -> Result<Platform::RawMutPointer<u8>, AllocationError> {
        let reserved_extra = if flags.contains(CreatePagesFlags::ENSURE_SPACE_AFTER) {
            DEFAULT_RESERVED_SPACE_SIZE
        } else {
            0
        };
        vma.reserved_extra = reserved_extra;
        let total_length = (length + reserved_extra).unwrap();
        let fixed_addr = flags.contains(CreatePagesFlags::FIXED_ADDR);
        let new_addr = if !fixed_addr && vma.shared_handle.is_some() {
            self.shared_view_base(
                suggested_address,
                total_length,
                vma.flags.contains(VmFlags::VM_GROWSDOWN),
            )
        } else {
            self.get_unmmaped_area(
                suggested_address,
                total_length,
                fixed_addr,
                vma.flags.contains(VmFlags::VM_GROWSDOWN),
            )
        }
        .ok_or(AllocationError::OutOfMemory)?;
        let new_range = PageRange::new(new_addr, new_addr + length.as_usize())
            .ok_or(AllocationError::Unaligned)?;
        let behavior = if fixed_addr {
            if flags.contains(CreatePagesFlags::NOREPLACE) {
                FixedAddressBehavior::NoReplace
            } else {
                FixedAddressBehavior::Replace
            }
        } else {
            FixedAddressBehavior::Hint
        };
        unsafe {
            self.insert_mapping(
                new_range,
                vma,
                flags.contains(CreatePagesFlags::POPULATE_PAGES_IMMEDIATELY),
                behavior,
            )
        }
    }

    pub(super) unsafe fn resize_mapping(
        &mut self,
        range: PageRange<ALIGN>,
        new_size: NonZeroPageSize<ALIGN>,
    ) -> Result<(), VmemResizeError> {
        let range = range.start..range.end;
        let (cur_range, cur_vma) = self
            .vmas
            .get_key_value(&range.start)
            .ok_or(VmemResizeError::NotExist(range.start))?;

        let new_end = range.start + new_size.as_usize();
        match new_end.cmp(&range.end) {
            core::cmp::Ordering::Equal => {
                return Ok(());
            }
            core::cmp::Ordering::Less => {
                let range = PageRange::new(new_end, range.end).unwrap();
                unsafe { self.remove_mapping(range) }.unwrap();
                return Ok(());
            }
            core::cmp::Ordering::Greater => {}
        }

        let (cur_range, cur_vma) = if range.end > cur_range.end {
            let mut position = cur_range.end;
            loop {
                let (next_range, next_vma) =
                    self.vmas
                        .get_key_value(&position)
                        .ok_or(VmemResizeError::InvalidAddr {
                            range: cur_range.clone(),
                            addr: position,
                        })?;
                if next_range.end >= range.end {
                    break (next_range, next_vma);
                }
                position = next_range.end;
            }
        } else {
            (cur_range, cur_vma)
        };

        let (tail_start, tail_vma) = (cur_range.start, *cur_vma);
        if range.end == cur_range.end {
            let r = range.end..new_end;
            if self.vmas.overlaps(&r) {
                return Err(VmemResizeError::RangeOccupied(r));
            }
            if cur_vma.is_file_backed() && cur_vma.shared_handle.is_none() {
                unimplemented!("private file-backed mapping expansion is not supported yet");
            }
            if cur_vma.shared_handle.is_some() {
                return Err(VmemResizeError::RangeOccupied(range.end..new_end));
            }
            let range = PageRange::new(range.end, new_end).unwrap();
            match unsafe {
                self.insert_mapping(range, *cur_vma, false, FixedAddressBehavior::NoReplace)
            } {
                Ok(_) => {
                    if tail_vma.shared_handle.is_none() && !tail_vma.is_file_backed() {
                        self.vmas.insert(tail_start..new_end, tail_vma);
                    }
                }
                Err(AllocationError::OutOfMemory) => return Err(VmemResizeError::OutOfMemory),
                Err(
                    AllocationError::AddressInUse
                    | AllocationError::AddressInUseByPlatform
                    | AllocationError::AddressPartiallyInUse,
                ) => return Err(VmemResizeError::RangeOccupied(range.into())),
                Err(AllocationError::BelowMinAddress | AllocationError::AboveMaxAddress) => {
                    line_util_log::debug!(
                        expand_start:% = range.start, expand_end:% = new_end;
                        "resize_mapping: in-place expand fell outside the usable address space"
                    );
                    return Err(VmemResizeError::OutOfMemory);
                }
                Err(AllocationError::Unaligned) => {
                    unreachable!("resize_mapping builds `range` from page-aligned bounds")
                }
            }
            return Ok(());
        }

        Err(VmemResizeError::RangeOccupied(range.end..cur_range.end))
    }

    fn coalesce_private_span(&mut self, span: &PageRange<ALIGN>) {
        let pieces: alloc::vec::Vec<(core::ops::Range<usize>, VmArea<Platform, ALIGN>)> = self
            .vmas
            .overlapping(span.start..span.end)
            .map(|(range, vma)| (range.clone(), *vma))
            .collect();
        let Some((first_range, first_vma)) = pieces.first().cloned() else {
            return;
        };
        let mergeable = pieces.len() > 1
            && first_range.start <= span.start
            && pieces.iter().all(|(_, vma)| {
                vma.shared_handle.is_none() && !vma.is_file_backed() && vma.flags == first_vma.flags
            })
            && pieces
                .windows(2)
                .all(|pair| pair[0].0.end == pair[1].0.start)
            && pieces
                .last()
                .is_some_and(|(range, _)| range.end >= span.end);
        if mergeable {
            self.vmas.insert(span.start..span.end, first_vma);
        }
    }

    pub(super) unsafe fn move_mappings(
        &mut self,
        old_range: PageRange<ALIGN>,
        suggested_new_address: Option<NonZeroAddress<ALIGN>>,
        new_size: NonZeroPageSize<ALIGN>,
    ) -> Result<Platform::RawMutPointer<u8>, VmemMoveError> {
        const MAX_PLACEMENT_RETRIES: u32 = 8;
        assert!(new_size.as_usize() >= old_range.len());

        self.coalesce_private_span(&old_range);

        let mut vma = {
            let (cur_range, vma) = self
                .vmas
                .get_key_value(&old_range.start)
                .expect("VMEM: range not found");
            assert!(cur_range.contains(&(old_range.end - 1)));
            *vma
        };

        if vma.is_file_backed() && vma.shared_handle.is_none() {
            unimplemented!("private file-backed mapping move is not supported yet");
        }

        if let Some(shared_handle) = vma.shared_handle {
            const MAX_SHARED_MOVE_RETRIES: u32 = 8;
            if new_size.as_usize() > old_range.len() {
                vma.shared_handle = Some(unsafe {
                    self.grow_shared_object(shared_handle, old_range.into(), new_size.as_usize())?
                });
            }
            let mut next_hint = suggested_new_address;
            let mut attempt = 0u32;
            let new_ptr = loop {
                let new_addr = self
                    .shared_view_base(
                        next_hint,
                        new_size,
                        vma.flags.contains(VmFlags::VM_GROWSDOWN),
                    )
                    .ok_or(VmemMoveError::OutOfMemory)?;
                let new_range = PageRange::<ALIGN>::new(new_addr, new_addr + new_size.as_usize())
                    .ok_or(VmemMoveError::UnAligned)?;
                match unsafe {
                    self.insert_mapping(new_range, vma, false, FixedAddressBehavior::Hint)
                } {
                    Ok(ptr) => break ptr,
                    Err(
                        AllocationError::AddressInUse | AllocationError::AddressInUseByPlatform,
                    ) if attempt < MAX_SHARED_MOVE_RETRIES => {
                        attempt += 1;
                        next_hint = None;
                    }
                    Err(
                        AllocationError::OutOfMemory
                        | AllocationError::AddressInUse
                        | AllocationError::AddressInUseByPlatform
                        | AllocationError::AddressPartiallyInUse,
                    ) => {
                        return Err(VmemMoveError::OutOfMemory);
                    }
                    Err(
                        AllocationError::Unaligned
                        | AllocationError::BelowMinAddress
                        | AllocationError::AboveMaxAddress,
                    ) => return Err(VmemMoveError::UnAligned),
                }
            };
            unsafe { self.remove_mapping(old_range) }.map_err(|_| VmemMoveError::OutOfMemory)?;
            return Ok(new_ptr);
        }

        let mut next_hint = suggested_new_address;
        let mut attempt = 0u32;
        let mut rejected: alloc::vec::Vec<core::ops::Range<usize>> = alloc::vec::Vec::new();
        let placeholder = VmArea::<Platform, ALIGN> {
            flags: VmFlags::empty(),
            is_file_backed: false,
            shared_handle: None,
            view_base: 0,
            view_len: 0,
            reserved_extra: 0,
        };
        let result = loop {
            let Some(new_addr) = self.get_unmmaped_area(
                next_hint,
                new_size,
                false,
                vma.flags.contains(VmFlags::VM_GROWSDOWN),
            ) else {
                break Err(VmemMoveError::OutOfMemory);
            };
            let new_range =
                PageRange::<ALIGN>::new(new_addr, new_addr + new_size.as_usize()).unwrap();
            match unsafe {
                self.platform
                    .remap_pages(old_range.into(), new_range.into(), vma.flags.into())
            } {
                Ok(new_addr) => {
                    let new_start = new_addr.as_usize();
                    let new_end = new_start + new_size.as_usize();
                    for range in &rejected {
                        self.vmas.remove(range.clone());
                    }
                    rejected.clear();
                    self.vmas.insert(new_start..new_end, vma);
                    self.vmas.remove(old_range.into());
                    return Ok(new_addr);
                }
                Err(RemapError::AlreadyAllocated) if attempt < MAX_PLACEMENT_RETRIES => {
                    attempt += 1;
                    let parked = new_addr..(new_addr + new_size.as_usize());
                    self.vmas.insert(parked.clone(), placeholder);
                    rejected.push(parked);
                    next_hint = None;
                }
                Err(e) => {
                    break Err(VmemMoveError::RemapError(e));
                }
            }
        };
        for range in &rejected {
            self.vmas.remove(range.clone());
        }
        result
    }

    pub(super) unsafe fn protect_mapping(
        &mut self,
        range: PageRange<ALIGN>,
        permissions: MemoryRegionPermissions,
        caller: &'static str,
    ) -> Result<(), VmemProtectError> {
        let flags =
            VmFlags::from_bits(u32::from(permissions.bits())).unwrap() & VmFlags::VM_ACCESS_FLAGS;
        let range = range.start..range.end;
        let mut mappings_to_change = Vec::new();
        for (r, vma) in self.vmas.overlapping(range.clone()) {
            mappings_to_change.push((r.start, r.end, *vma));
        }
        if mappings_to_change.is_empty() {
            return Err(VmemProtectError::InvalidRange(range));
        }

        for (start, end, vma) in mappings_to_change {
            if vma.flags & VmFlags::VM_ACCESS_FLAGS == flags {
                continue;
            }
            let missing_may =
                (!(vma.flags.bits() >> 4) & flags.bits()) & VmFlags::VM_ACCESS_FLAGS.bits();
            if missing_may != 0 {
                line_util_log::warn!(
                    caller:% = caller,
                    requested_start:% = range.start,
                    requested_end:% = range.end,
                    vma_start:% = start,
                    vma_end:% = end,
                    vma_flags_bits:% = vma.flags.bits(),
                    vma_file_backed:% = vma.is_file_backed,
                    vma_shared:% = vma.shared_handle.is_some(),
                    requested_flags_bits:% = flags.bits();
                    "diag-protect-mapping: refusing mprotect, VMA lacks the matching VM_MAY* permission"
                );
                return Err(VmemProtectError::NoAccess {
                    old: vma.flags,
                    new: flags,
                });
            }

            self.vmas.remove(start..end);
            let intersection = range.start.max(start)..range.end.min(end);
            let before = start..intersection.start;
            let after = intersection.end..end;

            let new_flags = (vma.flags & !VmFlags::VM_ACCESS_FLAGS) | flags;
            unsafe {
                self.platform.update_permissions(
                    intersection.clone(),
                    permissions | vma.flags.write_qualifier(),
                )
            }
            .map_err(|e| {
                self.vmas.insert(start..end, vma);
                VmemProtectError::ProtectError(e)
            })?;

            let with_headroom = |slice_end: usize, mut v: VmArea<Platform, ALIGN>| {
                if slice_end != end {
                    v.reserved_extra = 0;
                }
                v
            };

            let intersection_end = intersection.end;
            self.vmas.insert(
                intersection,
                with_headroom(
                    intersection_end,
                    VmArea {
                        flags: new_flags,
                        is_file_backed: vma.is_file_backed,
                        shared_handle: vma.shared_handle,
                        view_base: vma.view_base,
                        view_len: vma.view_len,
                        reserved_extra: vma.reserved_extra,
                    },
                ),
            );
            if !before.is_empty() {
                let before_end = before.end;
                self.vmas.insert(before, with_headroom(before_end, vma));
            }
            if !after.is_empty() {
                let after_end = after.end;
                self.vmas.insert(after, with_headroom(after_end, vma));
            }
        }

        Ok(())
    }

    pub(super) fn update_range_flags(
        &mut self,
        range: PageRange<ALIGN>,
        set: VmFlags,
        clear: VmFlags,
    ) -> Result<(), VmemProtectError> {
        let range = range.start..range.end;
        let mut mappings_to_change = Vec::new();
        for (r, vma) in self.vmas.overlapping(range.clone()) {
            mappings_to_change.push((r.start, r.end, *vma));
        }
        if mappings_to_change.is_empty() {
            return Err(VmemProtectError::InvalidRange(range));
        }

        for (start, end, vma) in mappings_to_change {
            if start >= range.start && end <= range.end {
                let mut advised = vma;
                advised.flags = (vma.flags | set) & !clear;
                self.vmas.remove(start..end);
                self.vmas.insert(start..end, advised);
                continue;
            }
            self.vmas.remove(start..end);
            let intersection = range.start.max(start)..range.end.min(end);
            let before = start..intersection.start;
            let after = intersection.end..end;
            let with_headroom = |slice_end: usize, mut v: VmArea<Platform, ALIGN>| {
                if slice_end != end {
                    v.reserved_extra = 0;
                }
                v
            };
            let mut advised = vma;
            advised.flags = (vma.flags | set) & !clear;
            let intersection_end = intersection.end;
            self.vmas
                .insert(intersection, with_headroom(intersection_end, advised));
            if !before.is_empty() {
                let before_end = before.end;
                self.vmas.insert(before, with_headroom(before_end, vma));
            }
            if !after.is_empty() {
                let after_end = after.end;
                self.vmas.insert(after, with_headroom(after_end, vma));
            }
        }

        Ok(())
    }

    pub(super) unsafe fn create_pages(
        &mut self,
        suggested_new_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        flags: CreatePagesFlags,
        perms: MemoryRegionPermissions,
    ) -> Result<Platform::RawMutPointer<u8>, MappingError> {
        let shared = flags.contains(CreatePagesFlags::SHARED);
        let file_backed = flags.contains(CreatePagesFlags::MAP_FILE);
        let vm_flags = VmFlags::from(perms)
            | VmFlags::may_flags_for_mapping(shared, file_backed)
            | if flags.contains(CreatePagesFlags::IS_STACK) {
                VmFlags::VM_GROWSDOWN
            } else {
                VmFlags::empty()
            };
        let vma = if shared && !file_backed {
            let shared_handle = self
                .platform
                .create_shared_memory(length.as_usize())
                .map_err(|_| MappingError::MapError(AllocationError::OutOfMemory))?;
            VmArea::new_shared(vm_flags, file_backed, shared_handle)
        } else {
            VmArea::new(vm_flags, file_backed)
        };
        unsafe { self.create_mapping(suggested_new_address, length, vma, flags) }
            .map_err(MappingError::MapError)
    }

    pub(super) unsafe fn map_existing_shared_pages(
        &mut self,
        suggested_new_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        flags: CreatePagesFlags,
        perms: MemoryRegionPermissions,
        shared_handle: Platform::SharedMemoryHandle,
    ) -> Result<Platform::RawMutPointer<u8>, MappingError> {
        let vm_flags = VmFlags::from(perms) | VmFlags::may_flags_for_mapping(true, false);
        let vma = VmArea::new_shared(vm_flags, false, shared_handle);
        unsafe { self.create_mapping(suggested_new_address, length, vma, flags) }
            .map_err(MappingError::MapError)
    }

    pub(super) unsafe fn map_existing_shared_pages_file_private_cow(
        &mut self,
        suggested_new_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        flags: CreatePagesFlags,
        shared_handle: Platform::SharedMemoryHandle,
    ) -> Result<Platform::RawMutPointer<u8>, MappingError> {
        let vm_flags = VmFlags::from(MemoryRegionPermissions::READ)
            | VmFlags::may_flags_for_mapping(false, true)
            | VmFlags::VM_SHARED
            | VmFlags::VM_PRIVATE_FILE_COW;
        let vma = VmArea::new_shared(vm_flags, true, shared_handle);
        unsafe { self.create_mapping(suggested_new_address, length, vma, flags) }
            .map_err(MappingError::MapError)
    }

    pub(super) fn get_memory_permissions(
        &self,
        page_range: PageRange<ALIGN>,
    ) -> Option<MemoryRegionPermissions> {
        let (range_start, range_end) = (page_range.start, page_range.end);
        let range: core::ops::Range<usize> = page_range.into();
        if let Some(iter) = self.overlapping(range).next() {
            if iter.0.start > range_start || iter.0.end < range_end {
                return None;
            }
            let vmflags = iter.1.flags();
            Some(vmflags.into())
        } else {
            None
        }
    }

    fn shared_view_base(
        &self,
        suggested_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        is_growsdown: bool,
    ) -> Option<usize> {
        const GRANULE: usize = WINDOWS_ALLOCATION_GRANULARITY;
        debug_assert!(GRANULE.is_multiple_of(ALIGN));
        let search_len = length
            .as_usize()
            .checked_add(GRANULE)
            .and_then(NonZeroPageSize::new)
            .unwrap_or(length);
        let addr = self.get_unmmaped_area(suggested_address, search_len, false, is_growsdown)?;
        let aligned = addr.next_multiple_of(GRANULE);
        let end = aligned.checked_add(length.as_usize())?;
        (aligned >= Platform::TASK_ADDR_MIN && end <= Platform::TASK_ADDR_MAX).then_some(aligned)
    }

    unsafe fn grow_shared_object(
        &mut self,
        handle: Platform::SharedMemoryHandle,
        current_range: core::ops::Range<usize>,
        new_len: usize,
    ) -> Result<Platform::SharedMemoryHandle, VmemMoveError> {
        let copy_len = current_range.len().min(new_len);
        let temp_permissions = MemoryRegionPermissions::READ | MemoryRegionPermissions::WRITE;
        let new_handle = self
            .platform
            .create_shared_memory(new_len)
            .map_err(|_| VmemMoveError::OutOfMemory)?;
        let (old_view, new_view) = {
            let old_view = self.platform.map_shared_memory(
                handle,
                0..copy_len,
                temp_permissions,
                FixedAddressBehavior::Hint,
            );
            let new_view = self.platform.map_shared_memory(
                new_handle,
                0..new_len,
                temp_permissions,
                FixedAddressBehavior::Hint,
            );
            match (old_view, new_view) {
                (Ok(old_view), Ok(new_view)) => (old_view, new_view),
                (old_view, new_view) => {
                    if let Ok(view) = &old_view {
                        let start = view.as_usize();
                        let _ =
                            unsafe { self.platform.unmap_shared_memory(start..start + copy_len) };
                    }
                    if let Ok(view) = &new_view {
                        let start = view.as_usize();
                        let _ =
                            unsafe { self.platform.unmap_shared_memory(start..start + new_len) };
                    }
                    let _ = self.platform.close_shared_memory(new_handle);
                    return Err(VmemMoveError::OutOfMemory);
                }
            }
        };
        let copy_result: Result<(), VmemMoveError> = (|| {
            const CHUNK: usize = 1024 * 1024;
            let mut offset = 0usize;
            while offset < copy_len {
                let chunk_len = (copy_len - offset).min(CHUNK);
                let source =
                    Platform::RawConstPointer::<u8>::from_usize(old_view.as_usize() + offset);
                let bytes = source
                    .to_owned_slice(chunk_len)
                    .ok_or(VmemMoveError::OutOfMemory)?;
                new_view
                    .write_slice_at_offset(isize::try_from(offset).unwrap(), &bytes)
                    .ok_or(VmemMoveError::OutOfMemory)?;
                offset += chunk_len;
            }
            Ok(())
        })();
        let _ = unsafe {
            self.platform
                .unmap_shared_memory(new_view.as_usize()..new_view.as_usize() + new_len)
        };
        let _ = unsafe {
            self.platform
                .unmap_shared_memory(old_view.as_usize()..old_view.as_usize() + copy_len)
        };
        copy_result?;
        let sole_holder = self
            .vmas
            .iter()
            .filter(|(_, vma)| vma.shared_handle == Some(handle))
            .count()
            <= 1;
        if sole_holder {
            let _ = self.platform.close_shared_memory(handle);
        }
        Ok(new_handle)
    }

    fn get_unmmaped_area(
        &self,
        suggested_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        fixed_addr: bool,
        is_growsdown: bool,
    ) -> Option<usize> {
        let size = length.as_usize();
        if size > Platform::TASK_ADDR_MAX {
            return None;
        }
        if let Some(suggested_address) = suggested_address {
            if (Platform::TASK_ADDR_MAX - size) < suggested_address.0 {
                return None;
            }
            if fixed_addr
                || !self
                    .vmas
                    .overlaps(&(suggested_address.0..(suggested_address.0 + size)))
            {
                return Some(suggested_address.0);
            }
        } else if fixed_addr {
            return Some(0);
        }

        let (low_limit, high_limit) = (
            Platform::TASK_ADDR_MIN,
            Platform::TASK_ADDR_MAX - length.as_usize(),
        );
        debug_assert_eq!(Platform::TASK_ADDR_MIN % ALIGN, 0);
        debug_assert_eq!(Platform::TASK_ADDR_MAX % ALIGN, 0);
        let last_end = self.vmas.last_range_value().map_or(low_limit, |r| r.0.end);
        if last_end <= high_limit {
            if is_growsdown && last_end > low_limit {
                let gapped_high_limit = high_limit.checked_sub(Self::STACK_GUARD_GAP)?;
                if gapped_high_limit >= last_end {
                    return Some(gapped_high_limit);
                }
            } else {
                let gap = Self::MAPPING_GUARD_GAP;
                let gapped = high_limit.saturating_sub(gap);
                if gap == 0 || gapped >= last_end {
                    return Some(gapped);
                }
                return Some(high_limit);
            }
        }

        if last_end > high_limit {
            let mut probe = high_limit;
            for (r, flags) in self.vmas.iter().rev() {
                if r.start >= probe.saturating_add(size) {
                    continue;
                }
                if probe >= low_limit && !self.vmas.overlaps(&(probe..probe + size)) {
                    return Some(probe);
                }
                let gap = if flags.flags.contains(VmFlags::VM_GROWSDOWN) {
                    Self::STACK_GUARD_GAP << 1
                } else if is_growsdown {
                    Self::STACK_GUARD_GAP
                } else {
                    0
                };
                let Some(next) = r.start.checked_sub(size + gap) else {
                    break;
                };
                probe = next;
                if probe < low_limit {
                    break;
                }
            }
        }

        for (r, flags) in self.vmas.iter().rev() {
            let gap_below_r = if flags.flags.contains(VmFlags::VM_GROWSDOWN) {
                Self::STACK_GUARD_GAP << 1
            } else {
                0
            };
            let gap_above_new = if is_growsdown {
                Self::STACK_GUARD_GAP
            } else {
                Self::MAPPING_GUARD_GAP
            };
            let Some(start) = r.start.checked_sub(size + gap_below_r.max(gap_above_new)) else {
                continue;
            };
            if start < low_limit {
                continue;
            }
            if start > high_limit {
                continue;
            }
            if !self.vmas.overlaps(&(start..start + size)) {
                return Some(start);
            }
        }

        line_util_log::warn!(
            size:% = size, low_limit:% = low_limit, high_limit:% = high_limit,
            vmas_count:% = self.vmas.iter().count(),
            last_range:? = self.vmas.last_range_value().map(|r| r.0.clone());
            "get_unmmaped_area: exhausted top-down search, no gap large enough"
        );
        None
    }
}

#[derive(Error, Debug)]
pub enum VmemDuplicateError {
    #[error("arg is not aligned")]
    UnAligned,
    #[error("failed to read source mapping contents")]
    SourceUnreadable,
    #[error("failed to write duplicated contents into the destination mapping")]
    DestUnwritable,
    #[error("failed to allocate destination mapping: {0}")]
    Allocation(#[from] AllocationError),
}

#[derive(Error, Debug)]
pub enum VmemUnmapError {
    #[error("arg is not aligned")]
    UnAligned,
    #[error("failed to unmap pages: {0}")]
    UnmapError(#[from] crate::platform::page_mgmt::DeallocationError),
}

#[derive(Error, Debug)]
pub enum VmemResetError {
    #[error("arg is not aligned")]
    UnAligned,
    #[error("provided range contains unallocated pages")]
    AlreadyUnallocated,
    #[error("reset file-backed mapping")]
    FileBacked,
}

#[derive(Error, Debug)]
pub(super) enum VmemResizeError {
    #[error("no mapping containing the address {0:?}")]
    NotExist(usize),
    #[error("invalid address {addr:?} exceeds range {range:?}")]
    InvalidAddr { range: Range<usize>, addr: usize },
    #[error("range {0:?} is already (partially) occupied")]
    RangeOccupied(Range<usize>),
    #[error("out of memory")]
    OutOfMemory,
}

#[derive(Error, Debug)]
pub enum VmemMoveError {
    #[error("arg is not aligned")]
    UnAligned,
    #[error("out of memory")]
    OutOfMemory,
    #[error("remap failed: {0}")]
    RemapError(#[from] crate::platform::page_mgmt::RemapError),
}

#[derive(Error, Debug)]
pub enum VmemProtectError {
    #[error("the range {0:?} is not aligned")]
    UnAligned(Range<usize>),
    #[error("the range {0:?} has no mapping memory")]
    InvalidRange(Range<usize>),
    #[error("failed to change permissions from {old:?} to {new:?}")]
    NoAccess { old: VmFlags, new: VmFlags },
    #[error("mprotect failed: {0}")]
    ProtectError(#[from] crate::platform::page_mgmt::PermissionUpdateError),
}

#[non_exhaustive]
#[derive(Error, Debug)]
pub enum MappingError {
    #[error("arg is not aligned")]
    UnAligned,
    #[error("not enough memory")]
    OutOfMemory,

    #[error("bad file descriptor: {0}")]
    BadFD(i32),
    #[error("file descriptor does not point to a file")]
    NotAFile,
    #[error("file not open for reading")]
    NotForReading,
    #[error("I/O error while reading file contents into the mapping")]
    Io,

    #[error("mapping failed: {0}")]
    MapError(#[from] crate::platform::page_mgmt::AllocationError),
}

pub trait VmemPageFaultHandler {
    unsafe fn handle_page_fault(
        &self,
        fault_addr: usize,
        flags: VmFlags,
        error_code: u64,
    ) -> Result<(), PageFaultError>;

    fn access_error(error_code: u64, flags: VmFlags) -> bool;
}

#[derive(Error, Debug)]
pub enum PageFaultError {
    #[error("no access: {0}")]
    AccessError(&'static str),
    #[error("allocation failed")]
    AllocationFailed,
    #[error("given page is part of an already mapped huge page")]
    HugePage,
}
