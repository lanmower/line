use line::platform::page_mgmt::MemoryRegionPermissions;
use thiserror::Error;

pub unsafe trait VmapManager<const ALIGN: usize> {
    type MapInfo: PhysPageMapInfo;

    unsafe fn vmap(
        &self,
        _pages: &PhysPageAddrArray<ALIGN>,
        _perms: PhysPageMapPermissions,
    ) -> Result<Self::MapInfo, PhysPointerError> {
        Err(PhysPointerError::UnsupportedOperation)
    }

    unsafe fn vmap_privileged(
        &self,
        _pages: &PhysPageAddrArray<ALIGN>,
        _perms: PhysPageMapPermissions,
    ) -> Result<Self::MapInfo, PhysPointerError> {
        Err(PhysPointerError::UnsupportedOperation)
    }

    unsafe fn vunmap(
        &self,
        vmap_info: Self::MapInfo,
    ) -> Result<(), (PhysPointerError, Self::MapInfo)> {
        Err((PhysPointerError::UnsupportedOperation, vmap_info))
    }

    fn validate_unowned(&self, pages: &PhysPageAddrArray<ALIGN>) -> Result<(), PhysPointerError>;

    unsafe fn protect(
        &self,
        pages: &PhysPageAddrArray<ALIGN>,
        perms: PhysPageMapPermissions,
    ) -> Result<(), PhysPointerError>;
}

pub trait GlobalVmapManager<const ALIGN: usize>: 'static {
    type Manager: VmapManager<ALIGN> + 'static;

    fn manager() -> &'static Self::Manager;
}

pub type PhysPageAddr<const ALIGN: usize> = line::mm::linux::NonZeroAddress<ALIGN>;

pub type PhysPageAddrArray<const ALIGN: usize> = [PhysPageAddr<ALIGN>];

pub trait PhysPageMapInfo {
    fn base(&self) -> *mut u8;
    fn size(&self) -> usize;
}

#[derive(Debug)]
pub struct NoopPhysPageMapInfo {
    base: *mut u8,
    size: usize,
}

impl NoopPhysPageMapInfo {
    pub fn new(base: *mut u8, size: usize) -> Self {
        Self { base, size }
    }
}

impl PhysPageMapInfo for NoopPhysPageMapInfo {
    fn base(&self) -> *mut u8 {
        self.base
    }

    fn size(&self) -> usize {
        self.size
    }
}

bitflags::bitflags! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct PhysPageMapPermissions: u8 {
        const READ = 1 << 0;
        const WRITE = 1 << 1;
    }
}

impl From<MemoryRegionPermissions> for PhysPageMapPermissions {
    fn from(perms: MemoryRegionPermissions) -> Self {
        let mut phys_perms = PhysPageMapPermissions::empty();
        if perms.contains(MemoryRegionPermissions::READ) {
            phys_perms |= PhysPageMapPermissions::READ;
        }
        if perms.contains(MemoryRegionPermissions::WRITE) {
            phys_perms |= PhysPageMapPermissions::WRITE;
        }
        phys_perms
    }
}

impl From<PhysPageMapPermissions> for MemoryRegionPermissions {
    fn from(perms: PhysPageMapPermissions) -> Self {
        let mut mem_perms = MemoryRegionPermissions::empty();
        if perms.contains(PhysPageMapPermissions::READ) {
            mem_perms |= MemoryRegionPermissions::READ;
        }
        if perms.contains(PhysPageMapPermissions::WRITE) {
            mem_perms |= MemoryRegionPermissions::WRITE;
        }
        mem_perms
    }
}

#[non_exhaustive]
#[derive(Error, Debug)]
pub enum PhysPointerError {
    #[error("Physical address {0:#x} is invalid to access")]
    InvalidPhysicalAddress(usize),
    #[error("Base offset {0:#x} is greater than or equal to alignment ({1} bytes)")]
    InvalidBaseOffset(usize, usize),
    #[error(
        "The total size of the given pages ({0} bytes) is insufficient for the requested type ({1} bytes)"
    )]
    InsufficientPhysicalPages(usize, usize),
    #[error("Index {0} is out of bounds (count: {1})")]
    IndexOutOfBounds(usize, usize),
    #[error("Physical address {0:#x} is already mapped")]
    AlreadyMapped(usize),
    #[error("Physical address {0:#x} is unmapped")]
    Unmapped(usize),
    #[error("Overflow occurred during calculation")]
    Overflow,
    #[error("The operation is unsupported on this platform")]
    UnsupportedOperation,
    #[error("Unsupported permissions: {0:#x}")]
    UnsupportedPermissions(u8),
    #[error("Memory copy failed")]
    CopyFailed,
    #[error("Duplicate physical page address {0:#x} in the input array")]
    DuplicatePhysicalAddress(usize),
    #[error("Virtual address space exhausted in vmap region")]
    VaSpaceExhausted,
    #[error("Page-table frame allocation failed (out of memory)")]
    FrameAllocationFailed,
}
