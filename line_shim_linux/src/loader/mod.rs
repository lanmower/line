pub mod auxv;
pub mod elf;
mod stack;

pub(crate) const DEFAULT_STACK_SIZE: usize = 8 * 1024 * 1024;

#[cfg(not(target_vendor = "apple"))]
pub(crate) const DEFAULT_LOW_ADDR: usize = 0x1000_0000;
#[cfg(target_vendor = "apple")]
pub(crate) const DEFAULT_LOW_ADDR: usize = 0x1_0000_0000;
