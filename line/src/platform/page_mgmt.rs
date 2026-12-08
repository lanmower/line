use crate::platform::{RawConstPointer as _, RawMutPointer as _};

use super::RawPointerProvider;
use core::ops::Range;
use thiserror::Error;

bitflags::bitflags! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct MemoryRegionPermissions: u8 {
        const READ = 1 << 0;
        const WRITE = 1 << 1;
        const EXEC = 1 << 2;
        const SHARED = 1 << 3;
        const COPY_ON_WRITE = 1 << 4;
    }
}

type CowPagesResult<P> = Result<(P, Option<(usize, usize)>), CowAllocationError>;

pub trait PageManagementProvider<const ALIGN: usize>: RawPointerProvider {
    const TASK_ADDR_MIN: usize;
    const TASK_ADDR_MAX: usize;

    fn allocate_pages(
        &self,
        suggested_range: Range<usize>,
        initial_permissions: MemoryRegionPermissions,
        can_grow_down: bool,
        populate_pages_immediately: bool,
        fixed_address_behavior: FixedAddressBehavior,
    ) -> Result<Self::RawMutPointer<u8>, AllocationError>;

    fn release_mapping_claim(&self, _range: core::ops::Range<usize>) {}

    fn reserve_pages_without_commit(&self, _range: Range<usize>) -> bool {
        false
    }

    unsafe fn deallocate_pages(&self, range: Range<usize>) -> Result<(), DeallocationError>;

    unsafe fn remap_pages(
        &self,
        old_range: Range<usize>,
        new_range: Range<usize>,
        permissions: MemoryRegionPermissions,
    ) -> Result<Self::RawMutPointer<u8>, RemapError> {
        debug_assert!(old_range.start.is_multiple_of(ALIGN));
        debug_assert!(new_range.start.is_multiple_of(ALIGN));
        debug_assert!(old_range.len().is_multiple_of(ALIGN));
        debug_assert!(new_range.len().is_multiple_of(ALIGN));
        debug_assert!(new_range.len() > old_range.len());
        debug_assert!(old_range.start.max(new_range.start) >= old_range.end.min(new_range.end));
        let temp_permissions = permissions | MemoryRegionPermissions::WRITE;
        let new_ptr = self
            .allocate_pages(
                new_range.clone(),
                temp_permissions,
                false,
                true,
                FixedAddressBehavior::NoReplace,
            )
            .map_err(|e| match e {
                AllocationError::OutOfMemory => RemapError::OutOfMemory,
                AllocationError::AddressInUse | AllocationError::AddressInUseByPlatform => {
                    RemapError::AlreadyAllocated
                }
                AllocationError::Unaligned
                | AllocationError::BelowMinAddress
                | AllocationError::AboveMaxAddress
                | AllocationError::AddressPartiallyInUse => unreachable!(),
            })?;

        if !permissions.contains(MemoryRegionPermissions::READ) {
            (unsafe {
                self.update_permissions(
                    old_range.clone(),
                    permissions | MemoryRegionPermissions::READ,
                )
            })
            .expect("failed to update permissions on old range for copying");
        }
        let total_len = old_range.len();
        let mut offset = 0;
        while offset < total_len {
            let chunk_len = (total_len - offset).min(ALIGN);
            let old_ptr =
                <Self as RawPointerProvider>::RawConstPointer::from_usize(old_range.start + offset);
            new_ptr
                .write_slice_at_offset(
                    isize::try_from(offset).unwrap(),
                    &old_ptr.to_owned_slice(chunk_len).unwrap(),
                )
                .unwrap();
            offset += ALIGN;
        }

        if temp_permissions != permissions {
            (unsafe { self.update_permissions(new_range.clone(), permissions) })
                .expect("failed to restore permissions on new range");
        }

        (unsafe { self.deallocate_pages(old_range) }).expect("failed to deallocate old range");

        Ok(new_ptr)
    }

    unsafe fn update_permissions(
        &self,
        range: Range<usize>,
        new_permissions: MemoryRegionPermissions,
    ) -> Result<(), PermissionUpdateError>;

    fn reserved_pages(&self) -> impl Iterator<Item = &Range<usize>>;

    fn refresh_reserved_pages(&self) {}

    #[expect(unused_variables, reason = "default body, non-underscored param names")]
    fn try_allocate_cow_pages(
        &self,
        suggested_start: usize,
        source_data: &'static [u8],
        permissions: MemoryRegionPermissions,
        fixed_address_behavior: FixedAddressBehavior,
        verified_safe_padding: usize,
    ) -> CowPagesResult<Self::RawMutPointer<u8>> {
        Err(CowAllocationError::UnsupportedByPlatform)
    }

    #[expect(unused_variables, reason = "default body, non-underscored param names")]
    fn try_lazy_file_pages(
        &self,
        range: Range<usize>,
        source_data: &'static [u8],
        permissions: MemoryRegionPermissions,
    ) -> bool {
        false
    }

    type SharedMemoryHandle: Copy + Eq + Send + Sync + core::fmt::Debug;

    #[expect(unused_variables, reason = "default body, non-underscored param names")]
    fn create_shared_memory(
        &self,
        size: usize,
    ) -> Result<Self::SharedMemoryHandle, SharedMemoryError> {
        Err(SharedMemoryError::UnsupportedByPlatform)
    }

    #[expect(unused_variables, reason = "default body, non-underscored param names")]
    fn create_named_shared_memory(
        &self,
        name: &str,
        size: usize,
    ) -> Result<Self::SharedMemoryHandle, SharedMemoryError> {
        Err(SharedMemoryError::UnsupportedByPlatform)
    }

    #[expect(unused_variables, reason = "default body, non-underscored param names")]
    fn shared_memory_token_for(
        &self,
        handle: Self::SharedMemoryHandle,
    ) -> Option<alloc::string::String> {
        None
    }

    #[expect(unused_variables, reason = "default body, non-underscored param names")]
    fn shared_memory_from_token(&self, token: &str) -> Option<Self::SharedMemoryHandle> {
        None
    }

    #[expect(unused_variables, reason = "default body, non-underscored param names")]
    fn create_file_backed_named_shared_memory(
        &self,
        name: &str,
        size: usize,
    ) -> Result<Self::SharedMemoryHandle, SharedMemoryError> {
        Err(SharedMemoryError::UnsupportedByPlatform)
    }

    #[expect(unused_variables, reason = "default body, non-underscored param names")]
    fn delete_file_backed_named_shared_memory(&self, name: &str) -> bool {
        false
    }

    #[expect(unused_variables, reason = "default body, non-underscored param names")]
    fn map_shared_memory(
        &self,
        handle: Self::SharedMemoryHandle,
        suggested_range: Range<usize>,
        initial_permissions: MemoryRegionPermissions,
        fixed_address_behavior: FixedAddressBehavior,
    ) -> Result<Self::RawMutPointer<u8>, SharedMemoryError> {
        Err(SharedMemoryError::UnsupportedByPlatform)
    }

    #[expect(unused_variables, reason = "default body, non-underscored param names")]
    unsafe fn unmap_shared_memory(&self, range: Range<usize>) -> Result<(), SharedMemoryError> {
        Err(SharedMemoryError::UnsupportedByPlatform)
    }

    #[expect(unused_variables, reason = "default body, non-underscored param names")]
    fn close_shared_memory(
        &self,
        handle: Self::SharedMemoryHandle,
    ) -> Result<(), SharedMemoryError> {
        Err(SharedMemoryError::UnsupportedByPlatform)
    }

    #[expect(unused_variables, reason = "default body, non-underscored param names")]
    fn shared_memory_object_name(
        &self,
        handle: Self::SharedMemoryHandle,
    ) -> Option<(SharedMemoryName, SharedObjectKind)> {
        None
    }

    #[expect(unused_variables, reason = "default body, non-underscored param names")]
    fn export_fork_shared_regions(&self, regions: &[SharedRegionCarry]) {}

    fn carried_fork_shared_regions(&self) -> alloc::vec::Vec<SharedRegionCarry> {
        alloc::vec::Vec::new()
    }

    #[expect(unused_variables, reason = "default body, non-underscored param names")]
    fn memory_is_shared_view(&self, range: Range<usize>) -> bool {
        true
    }
}

pub const SHARED_MEMORY_NAME_MAX: usize = 128;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SharedMemoryName {
    bytes: [u8; SHARED_MEMORY_NAME_MAX],
    len: u8,
}

impl SharedMemoryName {
    pub fn new(name: &str) -> Option<Self> {
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.len() > SHARED_MEMORY_NAME_MAX {
            return None;
        }
        let mut buf = [0u8; SHARED_MEMORY_NAME_MAX];
        buf[..bytes.len()].copy_from_slice(bytes);
        Some(Self {
            bytes: buf,
            len: u8::try_from(bytes.len()).ok()?,
        })
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len as usize]).unwrap_or("")
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SharedObjectKind {
    Named,
    FileBacked,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SharedRegionCarry {
    pub range: Range<usize>,
    pub name: SharedMemoryName,
    pub kind: SharedObjectKind,
    pub size: usize,
    pub perms: MemoryRegionPermissions,
    pub flags: u32,
}

#[derive(Error, Debug)]
#[non_exhaustive]
pub enum SharedMemoryError {
    #[error("this platform does not support real cross-process shared memory")]
    UnsupportedByPlatform,
    #[error("provided range is not page-aligned")]
    Unaligned,
    #[error("out of memory")]
    OutOfMemory,
    #[error("provided fixed address range is in use")]
    AddressInUse,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FixedAddressBehavior {
    Hint,
    Replace,
    NoReplace,
}

#[derive(Error, Debug)]
#[non_exhaustive]
pub enum AllocationError {
    #[error("provided range is not page-aligned")]
    Unaligned,
    #[error("provided address is below the minimum allowed address")]
    BelowMinAddress,
    #[error("provided address is above the maximum allowed address")]
    AboveMaxAddress,
    #[error("out of memory")]
    OutOfMemory,
    #[error("provided fixed address range is in use")]
    AddressInUse,
    #[error("provided fixed address range is in use by the platform")]
    AddressInUseByPlatform,
    #[error("provided fixed address range partially overlaps existing mappings")]
    AddressPartiallyInUse,
}

#[derive(Error, Debug)]
#[non_exhaustive]
pub enum DeallocationError {
    #[error("provided range is not page-aligned")]
    Unaligned,
    #[error("provided range contains unallocated pages")]
    AlreadyUnallocated,
}

#[derive(Error, Debug)]
#[non_exhaustive]
pub enum RemapError {
    #[error("at least one of the provided ranges was not page-aligned")]
    Unaligned,
    #[error("provided old range contains unallocated pages")]
    AlreadyUnallocated,
    #[error("provided ranges were overlapping")]
    Overlapping,
    #[error("provided new range is already allocated")]
    AlreadyAllocated,
    #[error("out of memory")]
    OutOfMemory,
}

#[derive(Error, Debug)]
#[non_exhaustive]
pub enum PermissionUpdateError {
    #[error("provided range is not page-aligned")]
    Unaligned,
    #[error("provided range contains unallocated pages")]
    Unallocated,
    #[error("platform refused this permission transition")]
    Denied,
    #[error("out of memory while committing pages")]
    OutOfMemory,
}

#[derive(Error, Debug)]
pub enum CowAllocationError {
    #[error("copy-on-write page allocation is not supported for this particular platform")]
    UnsupportedByPlatform,
    #[error("source region is not copy-on-writable")]
    UnsupportedSourceRegion,
    #[error("unaligned request")]
    Unaligned,
    #[error("internal failure in creating CoW pages")]
    InternalFailure,
}
