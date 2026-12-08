use thiserror::Error;

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub trait ArchSpecificProvider {
    fn get_arch_specific_register(
        &self,
        reg: &ArchSpecificRegister,
    ) -> Result<usize, ArchSpecificError>;

    fn set_arch_specific_register(
        &self,
        reg: &ArchSpecificRegister,
        val: usize,
    ) -> Result<(), ArchSpecificError>;

    fn get_fp_state(&self, out: &mut [u8]) -> Result<(), ArchSpecificError> {
        let _ = out;
        Err(ArchSpecificError::RegisterUnsupported)
    }

    fn set_fp_state(&self, state: &[u8]) -> Result<(), ArchSpecificError> {
        let _ = state;
        Err(ArchSpecificError::RegisterUnsupported)
    }
}

#[cfg(target_arch = "x86_64")]
#[non_exhaustive]
pub enum ArchSpecificRegister {
    FsBase,
    GsBase,
}

#[cfg(target_arch = "aarch64")]
#[non_exhaustive]
pub enum ArchSpecificRegister {
    TpidrEl0,
}

#[non_exhaustive]
#[derive(Error, Debug)]
pub enum ArchSpecificError {
    #[error("register is (currently) not supported on the platform")]
    RegisterUnsupported,
    #[error("register is reserved by the platform and access is not allowed")]
    RegisterReserved,
    #[error("register value is outside the permitted range")]
    RegisterUnpermittedValue,
}
