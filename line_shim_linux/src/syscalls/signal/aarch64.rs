use crate::ShimPlatform;
use crate::UserPtrMut;
use crate::syscalls::signal::{DeliverFault, SignalState};
use core::mem::offset_of;
use line::utils::{ReinterpretUnsignedExt as _, TruncateExt as _};
use line_common_linux::{
    PtRegs,
    signal::{SaFlags, SigAction, Siginfo, Ucontext, aarch64::Sigcontext},
};
use zerocopy::{FromBytes, IntoBytes};

#[repr(C)]
#[derive(Clone, FromBytes, IntoBytes)]
struct SignalFrame {
    ucontext: Ucontext,
    siginfo: Siginfo,
}

pub(super) fn uctx_addr(ctx: &PtRegs) -> usize {
    ctx.sp
}

pub(super) fn sp(ctx: &PtRegs) -> usize {
    ctx.sp
}

pub(super) fn get_signal_frame(sp: usize, _action: &SigAction) -> usize {
    let mut frame_addr = sp;

    frame_addr = frame_addr.wrapping_sub(core::mem::size_of::<SignalFrame>());

    frame_addr &= !15;

    frame_addr
}

impl<Platform: ShimPlatform> SignalState<Platform> {
    pub(super) fn write_signal_frame(
        &self,
        _platform: &Platform,
        frame_addr: usize,
        siginfo: &Siginfo,
        action: &SigAction,
        ctx: &mut PtRegs,
        sigreturn_trampoline: usize,
    ) -> Result<(), DeliverFault> {
        let restorer = if action.flags.contains(SaFlags::RESTORER) {
            action.restorer
        } else if sigreturn_trampoline != 0 {
            sigreturn_trampoline
        } else {
            return Err(DeliverFault);
        };

        let last_exception = self.last_exception.get();
        let mut regs = [0u64; line_common_linux::AARCH64_GENERAL_REGISTER_COUNT];
        for (dst, src) in regs.iter_mut().zip(ctx.regs.iter()) {
            *dst = *src as u64;
        }
        let frame = SignalFrame {
            ucontext: Ucontext {
                flags: 0,
                link: 0,
                stack: self.altstack.get(),
                sigmask: self.blocked.get(),
                __unused: [0; 1024 / 8 - core::mem::size_of::<line_common_linux::signal::SigSet>()],
                __align_pad: [0; 8],
                mcontext: Sigcontext {
                    fault_address: last_exception.fault_address as u64,
                    regs,
                    sp: ctx.sp as u64,
                    pc: ctx.pc as u64,
                    pstate: ctx.pstate,
                    __reserved_pad: [0; 8],
                    __reserved: [0; 4096],
                },
            },
            siginfo: siginfo.clone(),
        };

        let frame_ptr = UserPtrMut::from_usize(frame_addr);
        frame_ptr
            .write_at_offset::<Platform>(0, frame)
            .ok_or(DeliverFault)?;

        ctx.regs[30] = restorer;
        ctx.sp = frame_addr;
        ctx.pc = action.sigaction;
        ctx.regs[0] = siginfo.signo.reinterpret_as_unsigned() as usize;
        ctx.regs[1] = frame_addr.wrapping_add(offset_of!(SignalFrame, siginfo));
        ctx.regs[2] = frame_addr.wrapping_add(offset_of!(SignalFrame, ucontext));
        Ok(())
    }
}

pub(super) fn restore_sigcontext(
    ctx: &mut PtRegs,
    sigctx: &line_common_linux::signal::aarch64::Sigcontext,
) -> usize {
    let line_common_linux::signal::aarch64::Sigcontext {
        fault_address: _,
        regs,
        sp,
        pc,
        pstate,
        __reserved_pad: _,
        __reserved: _,
    } = sigctx;

    for (dst, src) in ctx.regs.iter_mut().zip(regs.iter()) {
        *dst = src.trunc();
    }
    ctx.sp = sp.trunc();
    ctx.pc = pc.trunc();
    ctx.pstate = *pstate;

    ctx.regs[0]
}
