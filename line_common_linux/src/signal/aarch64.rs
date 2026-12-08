use crate::AARCH64_GENERAL_REGISTER_COUNT;
use zerocopy::{FromBytes, IntoBytes};

#[repr(C, align(16))]
#[derive(Clone, FromBytes, IntoBytes)]
#[allow(clippy::pub_underscore_fields)]
pub struct Sigcontext {
    pub fault_address: u64,
    pub regs: [u64; AARCH64_GENERAL_REGISTER_COUNT],
    pub sp: u64,
    pub pc: u64,
    pub pstate: u64,
    pub __reserved_pad: [u8; 8],
    pub __reserved: [u8; 4096],
}
