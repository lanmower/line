pub trait InitThread: Send {
    type ExecutionContext;

    #[must_use]
    fn init(
        self: alloc::boxed::Box<Self>,
    ) -> alloc::boxed::Box<dyn crate::shim::EnterShim<ExecutionContext = Self::ExecutionContext>>;
}

pub trait EnterShim {
    type ExecutionContext;

    fn init(&self, ctx: &mut Self::ExecutionContext) -> ContinueOperation;

    fn syscall(&self, ctx: &mut Self::ExecutionContext) -> ContinueOperation;

    fn exception(
        &self,
        ctx: &mut Self::ExecutionContext,
        info: &ExceptionInfo,
    ) -> ContinueOperation;

    fn interrupt(&self, ctx: &mut Self::ExecutionContext) -> ContinueOperation;

    fn reenter(&self, _ctx: &mut Self::ExecutionContext) -> ContinueOperation {
        ContinueOperation::Terminate
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ContinueOperation {
    Resume,
    Terminate,
}

#[cfg(target_arch = "x86_64")]
#[derive(Copy, Clone, Debug)]
pub struct ExceptionInfo {
    pub exception: Exception,
    pub error_code: u32,
    pub cr2: usize,
    pub kernel_mode: bool,
}

#[cfg(target_arch = "x86_64")]
impl Default for ExceptionInfo {
    fn default() -> Self {
        Self {
            exception: Exception(0),
            error_code: 0,
            cr2: 0,
            kernel_mode: false,
        }
    }
}

#[cfg(target_arch = "aarch64")]
#[derive(Copy, Clone, Debug)]
pub struct ExceptionInfo {
    pub exception: Exception,
    pub fault_address: usize,
    pub esr: u64,
    pub kernel_mode: bool,
}

#[cfg(target_arch = "aarch64")]
impl Default for ExceptionInfo {
    fn default() -> Self {
        Self {
            exception: Exception(0),
            fault_address: 0,
            esr: 0,
            kernel_mode: false,
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[repr(transparent)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Exception(pub u8);

#[cfg(target_arch = "x86_64")]
impl Exception {
    pub const DIVIDE_ERROR: Self = Self(0);
    pub const BREAKPOINT: Self = Self(3);
    pub const INVALID_OPCODE: Self = Self(6);
    pub const GENERAL_PROTECTION_FAULT: Self = Self(13);
    pub const PAGE_FAULT: Self = Self(14);
}

#[cfg(target_arch = "aarch64")]
#[repr(transparent)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Exception(pub u8);

#[cfg(target_arch = "aarch64")]
impl Exception {
    pub const BREAKPOINT_LOWER_EL: Self = Self(0x30);
    pub const BREAKPOINT_CURRENT_EL: Self = Self(0x31);
    pub const BRK64: Self = Self(0x3c);
    pub const INSTRUCTION_ABORT_CURRENT_EL: Self = Self(0x21);
    pub const INSTRUCTION_ABORT_LOWER_EL: Self = Self(0x20);
    pub const DATA_ABORT_CURRENT_EL: Self = Self(0x25);
    pub const DATA_ABORT_LOWER_EL: Self = Self(0x24);
    pub const UNKNOWN: Self = Self(0x00);
    pub const SYSTEM_REGISTER_TRAP: Self = Self(0x18);
    pub const FP_EXCEPTION_A64: Self = Self(0x2c);
}
