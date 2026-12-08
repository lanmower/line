#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "x86_64")]
mod x86_64;
pub(crate) mod xproc;

#[cfg(target_arch = "aarch64")]
use aarch64 as arch;
use line_common_linux::signal::SignalDisposition;
#[cfg(target_arch = "x86_64")]
use x86_64 as arch;
use zerocopy::FromZeros;
#[cfg(target_arch = "x86_64")]
use zerocopy::IntoBytes;

use crate::syscalls::process::ExitStatus;
use crate::{ShimFS, ShimPlatform, Task, UserPtr, UserPtrMut};
use alloc::collections::vec_deque::VecDeque;
use alloc::sync::Arc;
use core::cell::{Cell, RefCell};
use line::platform::{Instant as _, TimerHandle as _};
#[cfg(target_arch = "x86_64")]
use line::utils::TruncateExt as _;
use line::{shim::Exception, sync::Mutex, utils::ReinterpretUnsignedExt as _};
use line_common_linux::signal::{
    MINSIGSTKSZ, NSIG, SI_KERNEL, SI_USER, SIG_DFL, SIG_IGN, SaFlags, SigAction, SigAltStack,
    SigSet, Siginfo, SiginfoData, SigmaskHow, Signal, SsFlags, Ucontext,
};
use line_common_linux::{PtRegs, errno::Errno};

pub(crate) struct SignalState<Platform: ShimPlatform> {
    pending: RefCell<PendingSignals>,
    shared_pending: Arc<Mutex<Platform, PendingSignals>>,
    blocked: Cell<SigSet>,
    handlers: RefCell<Arc<SignalHandlers<Platform>>>,
    altstack: Cell<SigAltStack>,
    last_exception: Cell<line::shim::ExceptionInfo>,
    sigreturn_trampoline: Cell<usize>,
}

impl<Platform: ShimPlatform> SignalState<Platform> {
    pub fn new_process(shared_pending: Arc<Mutex<Platform, PendingSignals>>) -> Self {
        Self {
            pending: RefCell::new(PendingSignals::new()),
            shared_pending,
            blocked: Cell::new(SigSet::empty()),
            handlers: RefCell::new(Arc::new(SignalHandlers::new())),
            altstack: Cell::new(SigAltStack {
                sp: 0,
                flags: SsFlags::DISABLE,
                size: 0,
                __pad: 0,
            }),
            last_exception: Cell::new(line::shim::ExceptionInfo::default()),
            sigreturn_trampoline: Cell::new(0),
        }
    }

    pub(crate) fn set_sigreturn_trampoline_for_fork_adoption(&self, sigreturn_trampoline: usize) {
        self.sigreturn_trampoline.set(sigreturn_trampoline);
    }

    pub fn clone_for_new_task(
        &self,
        new_process_shared_pending: Option<Arc<Mutex<Platform, PendingSignals>>>,
    ) -> Self {
        let new_process = new_process_shared_pending.is_some();
        Self {
            pending: RefCell::new(PendingSignals::new()),
            shared_pending: new_process_shared_pending
                .unwrap_or_else(|| self.shared_pending.clone()),
            blocked: Cell::new(self.blocked.get()),
            handlers: if new_process {
                RefCell::new(Arc::new(SignalHandlers {
                    inner: Mutex::new(self.handlers.borrow().inner.lock().clone()),
                }))
            } else {
                self.handlers.clone()
            },
            altstack: SigAltStack {
                flags: SsFlags::DISABLE,
                sp: 0,
                size: 0,
                __pad: 0,
            }
            .into(),
            last_exception: self.last_exception.clone(),
            sigreturn_trampoline: Cell::new(self.sigreturn_trampoline.get()),
        }
    }

    pub(crate) fn reset_handlers_to_default(&self) {
        let mut handlers = self.handlers.borrow_mut();
        let handlers = Arc::make_mut(&mut handlers);
        for handler in &mut handlers.inner.get_mut().handlers {
            handler.action = SigAction {
                sigaction: if handler.action.sigaction == SIG_IGN {
                    SIG_IGN
                } else {
                    SIG_DFL
                },
                restorer: 0,
                flags: SaFlags::empty(),
                mask: SigSet::empty(),
                __pad: 0,
            };
        }
    }

    pub(crate) fn reset_for_exec(&self) {
        self.sigreturn_trampoline.set(0);
        self.reset_handlers_to_default();
        self.clear_sigaltstack();
    }
}

struct SignalHandlers<Platform: ShimPlatform> {
    inner: Mutex<Platform, SignalHandlersInner>,
}

#[derive(Clone)]
struct SignalHandlersInner {
    handlers: [Handler; NSIG],
}

impl SignalHandlersInner {
    fn sig_index(signal: Signal) -> usize {
        (signal.as_i32().reinterpret_as_unsigned() - 1) as usize
    }
}

impl core::ops::Index<Signal> for SignalHandlersInner {
    type Output = Handler;

    fn index(&self, signal: Signal) -> &Self::Output {
        &self.handlers[Self::sig_index(signal)]
    }
}

impl core::ops::IndexMut<Signal> for SignalHandlersInner {
    fn index_mut(&mut self, signal: Signal) -> &mut Self::Output {
        &mut self.handlers[Self::sig_index(signal)]
    }
}

#[derive(Clone)]
struct Handler {
    action: SigAction,
    immutable: bool,
}

impl<Platform: ShimPlatform> SignalHandlers<Platform> {
    fn new() -> Self {
        Self {
            inner: Mutex::new(SignalHandlersInner {
                handlers: core::array::from_fn(|i| Handler {
                    action: SigAction {
                        sigaction: SIG_DFL,
                        restorer: 0,
                        flags: SaFlags::empty(),
                        mask: SigSet::empty(),
                        __pad: 0,
                    },
                    immutable: i == SignalHandlersInner::sig_index(Signal::SIGKILL)
                        || i == SignalHandlersInner::sig_index(Signal::SIGSTOP),
                }),
            }),
        }
    }
}

impl<Platform: ShimPlatform> Clone for SignalHandlers<Platform> {
    fn clone(&self) -> Self {
        Self {
            inner: Mutex::new(self.inner.lock().clone()),
        }
    }
}

pub(crate) struct PendingSignals {
    pending: SigSet,
    queue: VecDeque<Siginfo>,
}

impl PendingSignals {
    pub(crate) fn new() -> Self {
        Self {
            pending: SigSet::empty(),
            queue: VecDeque::new(),
        }
    }

    pub(crate) fn next(&self, blocked: SigSet) -> Option<Signal> {
        const EXCEPTION_SIGNALS: SigSet = SigSet::empty()
            .with(Signal::SIGSEGV)
            .with(Signal::SIGBUS)
            .with(Signal::SIGFPE)
            .with(Signal::SIGILL)
            .with(Signal::SIGTRAP);

        let pending = self.pending & !blocked;

        let next = (pending & EXCEPTION_SIGNALS)
            .lowest_set()
            .or_else(|| pending.lowest_set())?;

        Some(next)
    }

    pub(crate) fn next_matching(&self, mask: SigSet) -> Option<Signal> {
        (self.pending & mask).lowest_set()
    }

    pub(crate) fn pending_matching(&self, mask: SigSet) -> bool {
        !(self.pending & mask).is_empty()
    }

    pub(crate) fn discard(&mut self, signal: Signal) {
        self.queue.retain(|info| info.signo != signal.as_i32());
        self.pending.remove(signal);
    }

    pub(crate) fn remove(&mut self, signal: Signal) -> Siginfo {
        let pos = self
            .queue
            .iter()
            .position(|info| info.signo == signal.as_i32())
            .expect("removing non-pending signal");

        let more = self
            .queue
            .iter()
            .skip(pos + 1)
            .any(|info| info.signo == signal.as_i32());
        if !more {
            self.pending.remove(signal);
        }

        self.queue.remove(pos).unwrap()
    }

    pub(crate) fn push(
        &mut self,
        rlimits: &super::process::ResourceLimits,
        signal: Signal,
        siginfo: Siginfo,
    ) {
        assert_eq!(signal.as_i32(), siginfo.signo);

        if !signal.is_rt_signal() && self.pending.contains(signal) {
            return;
        }

        if signal.is_rt_signal() || (siginfo.code != SI_USER && siginfo.code != SI_KERNEL) {
            let limit = rlimits.get_rlimit_cur(line_common_linux::RlimitResource::SIGPENDING);
            if self.queue.len() >= limit {
                return;
            }
        }
        self.queue.push_back(siginfo);
        self.pending.add(signal);
    }
}

fn is_on_stack(stack: &SigAltStack, sp: usize) -> bool {
    if stack.flags.contains(SsFlags::DISABLE) {
        return false;
    }
    let stack_start = stack.sp;
    let stack_end = stack.sp + stack.size;
    sp >= stack_start && sp < stack_end
}

fn siginfo_exception(signal: Signal, fault_address: usize) -> Siginfo {
    Siginfo {
        signo: signal.as_i32(),
        errno: 0,
        code: SI_KERNEL,
        __pad: 0,
        data: SiginfoData::new_addr(fault_address),
    }
}

pub(crate) fn siginfo_child(signal: Signal, pid: i32, uid: u32, status: ExitStatus) -> Siginfo {
    const CLD_EXITED: i32 = 1;
    const CLD_KILLED: i32 = 2;
    let (code, value) = match status {
        ExitStatus::Exit(c) => (CLD_EXITED, i32::from(c.cast_unsigned())),
        ExitStatus::Signal(s) => (CLD_KILLED, s.as_i32()),
    };
    Siginfo {
        signo: signal.as_i32(),
        errno: 0,
        code,
        __pad: 0,
        data: SiginfoData::new_child(pid, uid, value),
    }
}

pub(crate) fn siginfo_kill(signal: Signal) -> Siginfo {
    Siginfo {
        signo: signal.as_i32(),
        errno: 0,
        code: SI_USER,
        __pad: 0,
        data: SiginfoData::new_zeroed(),
    }
}

impl<Platform: ShimPlatform> SignalState<Platform> {
    fn set_signal_mask(&self, mask: SigSet) {
        self.blocked.set(mask);
    }

    fn set_sigaltstack(&self, ss: SigAltStack) -> Result<(), Errno> {
        if !ss
            .flags
            .difference(SsFlags::DISABLE | SsFlags::ONSTACK | SsFlags::AUTODISARM)
            .is_empty()
        {
            Err(Errno::EINVAL)
        } else if ss.flags.contains(SsFlags::DISABLE) {
            self.clear_sigaltstack();
            Ok(())
        } else if ss.sp.checked_add(ss.size).is_none() {
            Err(Errno::EINVAL)
        } else if ss.size < MINSIGSTKSZ {
            Err(Errno::ENOMEM)
        } else {
            self.altstack.set(SigAltStack {
                sp: ss.sp,
                flags: ss.flags & SsFlags::AUTODISARM,
                size: ss.size,
                __pad: 0,
            });
            Ok(())
        }
    }

    fn clear_sigaltstack(&self) {
        self.altstack.set(SigAltStack {
            sp: 0,
            flags: SsFlags::DISABLE,
            size: 0,
            __pad: 0,
        });
    }

    fn deliver_signal(
        &self,
        platform: &Platform,
        signal: Signal,
        siginfo: &Siginfo,
        action: &SigAction,
        ctx: &mut PtRegs,
        sigreturn_trampoline: usize,
    ) -> Result<(), DeliverFault> {
        let sp = arch::sp(ctx);
        let on_alt_stack = is_on_stack(&self.altstack.get(), sp);
        let altstack = self.altstack.get();
        let switch_stacks = action.flags.contains(SaFlags::ONSTACK)
            && !on_alt_stack
            && !altstack.flags.contains(SsFlags::DISABLE);
        let sp = if switch_stacks {
            altstack.sp + altstack.size
        } else {
            sp
        };

        let frame_addr = arch::get_signal_frame(sp, action);

        if (switch_stacks || on_alt_stack) && !is_on_stack(&altstack, frame_addr) {
            return Err(DeliverFault);
        }

        if matches!(action.sigaction, 0 | 1 | usize::MAX) {
            line_util_log::error!(
                signal:? = signal, sigaction:? = action.sigaction;
                "signal delivery: rejecting implausible sigaction handler address (SIG_DFL/SIG_IGN/SIG_ERR reaching deliver_signal, which should be unreachable)"
            );
            return Err(DeliverFault);
        }

        self.write_signal_frame(
            platform,
            frame_addr,
            siginfo,
            action,
            ctx,
            sigreturn_trampoline,
        )?;

        let mut mask = self.blocked.get() | action.mask;
        if !action.flags.contains(SaFlags::NODEFER) {
            mask.add(signal);
        }
        self.set_signal_mask(mask);

        if altstack.flags.contains(SsFlags::AUTODISARM) {
            self.clear_sigaltstack();
        }
        Ok(())
    }
}

struct DeliverFault;

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    pub(crate) fn sigreturn_trampoline_addr(&self) -> usize {
        self.signals.borrow().sigreturn_trampoline.get()
    }

    #[cfg(target_arch = "aarch64")]
    pub(crate) fn ensure_sigreturn_trampoline(&self) -> usize {
        const TRAMPOLINE_CODE: [u8; 4] = [0xa0, 0xd5, 0x3b, 0xd4];
        let existing = self.signals.borrow().sigreturn_trampoline.get();
        if existing != 0 {
            return existing;
        }
        let Ok(page) = self.sys_mmap(
            0,
            line::mm::linux::PAGE_SIZE,
            line_common_linux::ProtFlags::PROT_READ_EXEC,
            line_common_linux::MapFlags::MAP_PRIVATE | line_common_linux::MapFlags::MAP_ANONYMOUS,
            -1,
            0,
        ) else {
            line_util_log::warn!(
                pid:% = self.pid.get(), tid:% = self.tid.get();
                "ensure_sigreturn_trampoline: no guest page for the sigreturn trampoline (mmap failed)"
            );
            return 0;
        };
        let addr = page.as_usize();
        if self
            .sys_mprotect(
                page,
                line::mm::linux::PAGE_SIZE,
                line_common_linux::ProtFlags::PROT_READ_WRITE,
            )
            .is_err()
        {
            return 0;
        }
        let write_ok = UserPtrMut::<[u8; 4]>::from_usize(addr)
            .write_at_offset::<Platform>(0, TRAMPOLINE_CODE)
            .is_some();
        let _ = self.sys_mprotect(
            page,
            line::mm::linux::PAGE_SIZE,
            line_common_linux::ProtFlags::PROT_READ_EXEC,
        );
        if !write_ok {
            return 0;
        }
        self.signals.borrow().sigreturn_trampoline.set(addr);
        addr
    }

    #[cfg(target_arch = "x86_64")]
    pub(crate) fn ensure_sigreturn_trampoline(&self) -> usize {
        const TRAMPOLINE_CODE: [u8; 9] = [0x48, 0xc7, 0xc0, 0x0f, 0x00, 0x00, 0x00, 0x0f, 0x05];
        let existing = self.signals.borrow().sigreturn_trampoline.get();
        if existing != 0 {
            return existing;
        }
        let Ok(page) = self.sys_mmap(
            0,
            line::mm::linux::PAGE_SIZE,
            line_common_linux::ProtFlags::PROT_READ_WRITE,
            line_common_linux::MapFlags::MAP_PRIVATE | line_common_linux::MapFlags::MAP_ANONYMOUS,
            -1,
            0,
        ) else {
            line_util_log::warn!(
                pid:% = self.pid.get(), tid:% = self.tid.get();
                "ensure_sigreturn_trampoline: no guest page for the sigreturn trampoline (mmap failed)"
            );
            return 0;
        };
        let addr = page.as_usize();
        let write_ok = UserPtrMut::<[u8; 9]>::from_usize(addr)
            .write_at_offset::<Platform>(0, TRAMPOLINE_CODE)
            .is_some();
        let mprotect_ok = self
            .sys_mprotect(
                page,
                line::mm::linux::PAGE_SIZE,
                line_common_linux::ProtFlags::PROT_READ,
            )
            .is_ok();
        if !write_ok || !mprotect_ok {
            line_util_log::warn!(
                pid:% = self.pid.get(), tid:% = self.tid.get(), addr:? = addr,
                write_ok:? = write_ok, mprotect_ok:? = mprotect_ok;
                "ensure_sigreturn_trampoline: trampoline page unusable, falling back to the guest's restorer"
            );
            return 0;
        }
        self.signals.borrow().sigreturn_trampoline.set(addr);
        addr
    }

    pub(crate) fn with_temporary_signal_mask<R>(&self, mask: SigSet, f: impl FnOnce() -> R) -> R {
        let old = self.signals.borrow().blocked.get();
        self.signals.borrow().set_signal_mask(mask);
        let result = f();
        self.signals.borrow().set_signal_mask(old);
        result
    }

    pub(crate) fn sys_rt_sigprocmask(
        &self,
        how: SigmaskHow,
        set_ptr: Option<UserPtr<SigSet>>,
        oldset_ptr: Option<UserPtrMut<SigSet>>,
        sigsetsize: usize,
    ) -> Result<usize, Errno> {
        if sigsetsize != core::mem::size_of::<SigSet>() {
            return Err(Errno::EINVAL);
        }
        let set = if let Some(set_ptr) = set_ptr {
            Some(set_ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?)
        } else {
            None
        };

        if let Some(oldset_ptr) = oldset_ptr {
            let oldset = self.signals.borrow().blocked.get();
            oldset_ptr
                .write_at_offset::<Platform>(0, oldset)
                .ok_or(Errno::EFAULT)?;
        }

        if let Some(set) = set {
            let mut blocked = self.signals.borrow().blocked.get();
            match how {
                SigmaskHow::SIG_BLOCK => {
                    blocked = blocked | set;
                }
                SigmaskHow::SIG_UNBLOCK => {
                    blocked = blocked & !set;
                }
                SigmaskHow::SIG_SETMASK => {
                    blocked = set;
                }
            }
            self.signals.borrow().set_signal_mask(blocked);
        }

        Ok(0)
    }

    pub(crate) fn sys_rt_sigsuspend(
        &self,
        ctx: &mut PtRegs,
        mask_ptr: Option<UserPtr<SigSet>>,
        sigsetsize: usize,
    ) -> Result<usize, Errno> {
        if sigsetsize != core::mem::size_of::<SigSet>() {
            return Err(Errno::EINVAL);
        }
        let Some(mask_ptr) = mask_ptr else {
            return Err(Errno::EFAULT);
        };
        let mask = mask_ptr
            .read_at_offset::<Platform>(0)
            .ok_or(Errno::EFAULT)?;

        let old_mask = self.signals.borrow().blocked.get();
        self.signals.borrow().set_signal_mask(mask);
        let result = self.wait_cx().sleep();
        self.process_signals(ctx);
        self.signals.borrow().set_signal_mask(old_mask);
        match result {
            line::event::wait::WaitError::Interrupted => Err(Errno::EINTR),
            line::event::wait::WaitError::TimedOut => {
                unreachable!("sigsuspend sleep has no deadline")
            }
        }
    }

    pub(crate) fn sys_rt_sigtimedwait(
        &self,
        set: UserPtr<SigSet>,
        info: Option<UserPtrMut<Siginfo>>,
        timeout: Option<UserPtr<line_common_linux::Timespec>>,
        sigsetsize: usize,
    ) -> Result<usize, Errno> {
        if sigsetsize != core::mem::size_of::<SigSet>() {
            return Err(Errno::EINVAL);
        }
        let set = set.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        let deadline = match timeout {
            None => None,
            Some(t) => {
                let ts = t.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
                Some(core::time::Duration::try_from(ts)?)
            }
        };
        let slice = core::time::Duration::from_millis(2);
        let mut waited = core::time::Duration::ZERO;
        loop {
            let taken = {
                let thread = self.signals.borrow();
                let mut own = thread.pending.borrow_mut();
                if let Some(sig) = own.next_matching(set) {
                    Some((sig, own.remove(sig)))
                } else {
                    let mut shared = thread.shared_pending.lock();
                    shared
                        .next_matching(set)
                        .map(|sig| (sig, shared.remove(sig)))
                }
            };
            if let Some((sig, siginfo)) = taken {
                if let Some(info) = info {
                    info.write_at_offset::<Platform>(0, siginfo)
                        .ok_or(Errno::EFAULT)?;
                }
                return Ok(usize::try_from(sig.as_i32()).unwrap());
            }
            if self.has_pending_signals() {
                return Err(Errno::EINTR);
            }
            let step = match deadline {
                Some(d) if waited >= d => return Err(Errno::EAGAIN),
                Some(d) => slice.min(d.saturating_sub(waited)),
                None => slice,
            };
            let _ = self.wait_cx().with_timeout(step).sleep();
            waited += step;
        }
    }

    pub(crate) fn sys_rt_tgsigqueueinfo(
        &self,
        tgid: i32,
        thread_id: i32,
        sig: i32,
    ) -> Result<usize, Errno> {
        self.do_kill(Some(tgid), Some(thread_id), sig)
    }

    pub(crate) fn sys_rt_sigqueueinfo(&self, pid: i32, sig: i32) -> Result<usize, Errno> {
        self.do_kill(Some(pid), None, sig)
    }

    pub(crate) fn sys_sigaltstack(
        &self,
        ss_ptr: Option<UserPtr<SigAltStack>>,
        old_ss_ptr: Option<UserPtrMut<SigAltStack>>,
        ctx: &PtRegs,
    ) -> Result<usize, Errno> {
        let mut old_ss = self.signals.borrow().altstack.get();
        let is_on_stack = is_on_stack(&old_ss, arch::sp(ctx));
        if let Some(old_ss_ptr) = old_ss_ptr {
            if is_on_stack {
                old_ss.flags |= SsFlags::ONSTACK;
            }
            old_ss_ptr
                .write_at_offset::<Platform>(0, old_ss)
                .ok_or(Errno::EFAULT)?;
        }
        if let Some(ss_ptr) = ss_ptr {
            if is_on_stack {
                return Err(Errno::EPERM);
            }
            let ss = ss_ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
            self.signals.borrow().set_sigaltstack(ss)?;
        }
        Ok(0)
    }

    pub(crate) fn sys_rt_sigreturn(&self, ctx: &mut PtRegs) -> Result<usize, Errno> {
        let uctx_addr = arch::uctx_addr(ctx);
        let uctx_ptr = UserPtr::<Ucontext>::from_usize(uctx_addr);
        let Some(uctx) = uctx_ptr.read_at_offset::<Platform>(0) else {
            self.force_signal(Signal::SIGSEGV, false);
            return Err(Errno::EFAULT);
        };

        self.signals.borrow().set_sigaltstack(uctx.stack).ok();

        #[cfg(target_arch = "x86_64")]
        let (ip, sp) = (uctx.mcontext.rip, uctx.mcontext.rsp);
        #[cfg(target_arch = "aarch64")]
        let (ip, sp) = (uctx.mcontext.pc, uctx.mcontext.sp);
        if ip == 0 || sp == 0 {
            #[cfg(target_arch = "x86_64")]
            line_util_log::warn!(
                pid:% = self.pid.get(), tid:% = self.tid.get(), uctx_addr:? = uctx_addr,
                rip:? = uctx.mcontext.rip, rsp:? = uctx.mcontext.rsp, rax:? = uctx.mcontext.rax,
                err:? = uctx.mcontext.err, trapno:? = uctx.mcontext.trapno,
                fpstate:? = uctx.mcontext.fpstate;
                "rt_sigreturn: guest ucontext carries a zero rip or rsp, refusing the restore"
            );
            #[cfg(target_arch = "aarch64")]
            line_util_log::warn!(
                pid:% = self.pid.get(), tid:% = self.tid.get(), uctx_addr:? = uctx_addr,
                pc:? = ip, sp:? = sp;
                "rt_sigreturn: guest ucontext carries a zero pc or sp, refusing the restore"
            );
            self.force_signal(Signal::SIGSEGV, false);
            return Err(Errno::EFAULT);
        }

        self.signals.borrow().set_signal_mask(uctx.sigmask);

        #[cfg(target_arch = "x86_64")]
        if uctx.mcontext.fpstate != 0 {
            let fpstate_ptr = UserPtr::<line_common_linux::signal::x86_64::FpState>::from_usize(
                uctx.mcontext.fpstate.trunc(),
            );
            if let Some(fpregs) = fpstate_ptr.read_at_offset::<Platform>(0) {
                let _ = self
                    .global
                    .platform
                    .set_fp_state(fpregs.xmm_space.as_bytes());
            }
        }

        Ok(arch::restore_sigcontext(ctx, &uctx.mcontext))
    }

    pub(crate) fn sys_rt_sigaction(
        &self,
        signal: Signal,
        act_ptr: Option<UserPtr<SigAction>>,
        oldact_ptr: Option<UserPtrMut<SigAction>>,
        sigsetsize: usize,
    ) -> Result<usize, Errno> {
        if signal == Signal::SIGKILL || signal == Signal::SIGSTOP {
            return Err(Errno::EINVAL);
        }
        if sigsetsize != core::mem::size_of::<SigSet>() {
            return Err(Errno::EINVAL);
        }
        let act = if let Some(act_ptr) = act_ptr {
            Some(act_ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?)
        } else {
            None
        };

        let signals = self.signals.borrow();
        let handlers = signals.handlers.borrow();
        let old_act = {
            let mut inner = handlers.inner.lock();
            let handler = &mut inner[signal];
            if handler.immutable {
                return Err(Errno::EINVAL);
            }
            let old_act = handler.action;
            if let Some(act) = act {
                handler.action = act;
            }
            old_act
        };

        if let Some(oldact_ptr) = oldact_ptr {
            oldact_ptr
                .write_at_offset::<Platform>(0, old_act)
                .ok_or(Errno::EFAULT)?;
        }

        Ok(0)
    }

    pub(crate) fn sys_kill(&self, pid: i32, signal: i32) -> Result<usize, Errno> {
        self.do_kill(Some(pid), None, signal)
    }

    pub(crate) fn sys_tkill(&self, tid: i32, signal: i32) -> Result<usize, Errno> {
        self.do_kill(None, Some(tid), signal)
    }

    pub(crate) fn sys_tgkill(&self, pid: i32, tid: i32, signal: i32) -> Result<usize, Errno> {
        self.do_kill(Some(pid), Some(tid), signal)
    }

    fn do_kill(&self, pid: Option<i32>, tid: Option<i32>, signal: i32) -> Result<usize, Errno> {
        let signal = (signal != 0)
            .then(|| Signal::try_from(signal))
            .transpose()?;
        let unseen = i32::MAX;
        let pid = pid.map(|p| {
            if p > 0 {
                self.resolve_guest_pid(p).unwrap_or(unseen)
            } else {
                p
            }
        });
        let tid = tid.map(|t| {
            if t > 0 {
                self.resolve_guest_pid(t).unwrap_or(unseen)
            } else {
                t
            }
        });
        if let Some(target_tid) = tid
            && target_tid != self.tid.get()
            && !self.process().has_thread(target_tid)
            && let Some(remote) = self.global.registry_get(target_tid)
        {
            if let Some(signal) = signal {
                remote
                    .shared_pending
                    .lock()
                    .push(&remote.limits, signal, siginfo_kill(signal));
                remote.interrupt_all_threads();
            }
            return Ok(0);
        }
        if let Some(target_tid) = tid
            && target_tid != self.tid.get()
        {
            if let Some(signal) = signal
                && !self.is_signal_ignored(signal)
            {
                self.signals.borrow().shared_pending.lock().push(
                    &self.process().limits,
                    signal,
                    siginfo_kill(signal),
                );
            }
            return if self.process().interrupt_thread(target_tid) {
                Ok(0)
            } else {
                Err(Errno::ESRCH)
            };
        }
        let deliver_to_child = |child: &super::process::Process<Platform>| {
            let Some(signal) = signal else { return };
            child
                .shared_pending
                .lock()
                .push(&child.limits, signal, siginfo_kill(signal));
            child.interrupt_all_threads();
        };

        let self_pgid = self.sys_getpgid(0)?;
        let targets_self = match pid {
            None | Some(0 | -1) => true,
            Some(p) if p == self.pid.get() => true,
            Some(p) => p.checked_neg().is_some_and(|group| group == self_pgid),
        };
        let mut delivered = targets_self;
        if targets_self && let Some(signal) = signal {
            self.send_signal(signal, siginfo_kill(signal));
        }
        let target_group = tid
            .is_none()
            .then_some(pid)
            .flatten()
            .and_then(|p| match p {
                0 | -1 => Some(self_pgid),
                p if p < 0 => p.checked_neg(),
                _ => None,
            });
        if pid == Some(-1) && tid.is_none() {
            let me = self.process();
            let all: alloc::vec::Vec<_> = self
                .global
                .registry_entries()
                .into_iter()
                .filter(|(p, q)| *p > 1 && !Arc::ptr_eq(q, &me))
                .map(|(_, q)| q)
                .collect();
            for p in &all {
                deliver_to_child(p);
                delivered = true;
            }
        }
        if let Some(group) = target_group {
            let reached = if pid == Some(-1) {
                self.xproc_send_many(signal, |v| v.pid != 1)
            } else {
                self.xproc_send_many(signal, |v| v.pgid == group)
            };
            delivered |= !reached.is_empty();
            let local_children = self.process().children_in_group(group);
            for (child_pid, child) in &local_children {
                if !reached.contains(child_pid) {
                    deliver_to_child(child);
                    delivered = true;
                }
            }
            let me = self.process();
            let registered: alloc::vec::Vec<_> = self
                .global
                .registry_entries()
                .into_iter()
                .filter(|(p, q)| {
                    !reached.contains(p)
                        && !Arc::ptr_eq(q, &me)
                        && q.pgid.load(core::sync::atomic::Ordering::Relaxed) == group
                        && !local_children.iter().any(|(_, c)| Arc::ptr_eq(c, q))
                })
                .map(|(_, q)| q)
                .collect();
            for q in &registered {
                deliver_to_child(q);
                delivered = true;
            }
            return if delivered { Ok(0) } else { Err(Errno::ESRCH) };
        }
        if targets_self {
            return Ok(0);
        }
        if let Some(pid) = pid
            && pid > 0
        {
            if self.xproc_send(pid, signal).is_ok() {
                return Ok(0);
            }
            if let Some(child) = self.lookup_process(pid) {
                deliver_to_child(&child);
                return Ok(0);
            }
        }
        log_unsupported!("sys_kill with a pid that is neither registered nor a direct child");
        Err(Errno::ESRCH)
    }

    pub(crate) fn has_pending_signals(&self) -> bool {
        self.xproc_drain_own();
        loop {
            let blocked = self.signals.borrow().blocked.get();
            let thread_pending = self.signals.borrow().pending.borrow().pending & !blocked;
            let shared_pending = self.signals.borrow().shared_pending.lock().pending & !blocked;
            let Some(signal) = (thread_pending | shared_pending).lowest_set() else {
                return false;
            };
            if !self.is_signal_ignored(signal) {
                return true;
            }
            if thread_pending.contains(signal) {
                self.signals.borrow().pending.borrow_mut().discard(signal);
            }
            if shared_pending.contains(signal) {
                self.signals.borrow().shared_pending.lock().discard(signal);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn pending_signal_set(&self) -> SigSet {
        let blocked = self.signals.borrow().blocked.get();
        let thread = self.signals.borrow().pending.borrow().pending & !blocked;
        let shared = self.signals.borrow().shared_pending.lock().pending & !blocked;
        thread | shared
    }

    pub(crate) fn process_signals(&self, ctx: &mut PtRegs) {
        self.xproc_drain_own();
        loop {
            let blocked = self.signals.borrow().blocked.get();
            let (signal, siginfo) = {
                let signals = self.signals.borrow();
                let mut pending = signals.pending.borrow_mut();
                if let Some(signal) = pending.next(blocked) {
                    (signal, pending.remove(signal))
                } else {
                    let signals = self.signals.borrow();
                    let mut shared = signals.shared_pending.lock();
                    if let Some(signal) = shared.next(blocked) {
                        (signal, shared.remove(signal))
                    } else {
                        break;
                    }
                }
            };
            if self.is_exiting() {
                return;
            }

            let action = self.signals.borrow().handlers.borrow().inner.lock()[signal].action;
            #[expect(clippy::match_same_arms)]
            match action.sigaction {
                SIG_DFL => match signal.default_disposition() {
                    SignalDisposition::Terminate
                    | SignalDisposition::Core
                    | SignalDisposition::Stop => {
                        line_util_log::error!(
                            signal:? = signal,
                            pid:% = self.pid.get(),
                            tid:% = self.tid.get(),
                            comm:? = self.comm.get();
                            "fatal signal: terminating task"
                        );
                        self.global.platform.end_fork_child_verification();
                        self.exit_group(ExitStatus::Signal(signal));
                    }
                    SignalDisposition::Ignore => {}
                    SignalDisposition::Continue => {}
                },
                SIG_IGN => {}
                _ => {
                    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
                    let sigreturn_trampoline = self.ensure_sigreturn_trampoline();
                    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
                    let sigreturn_trampoline = 0;
                    if let Err(DeliverFault) = self.signals.borrow().deliver_signal(
                        self.global.platform,
                        signal,
                        &siginfo,
                        &action,
                        ctx,
                        sigreturn_trampoline,
                    ) {
                        self.force_signal(Signal::SIGSEGV, signal == Signal::SIGSEGV);
                    }
                }
            }
        }
    }

    #[cfg(feature = "alarm_fallback")]
    #[inline]
    pub(crate) fn check_alarm_deadline(&self) {
        let process = self.process();
        let mut alarm = process.alarm_timer.lock();
        if alarm.handle.is_some() {
            return;
        }
        if alarm
            .deadline
            .is_some_and(|deadline| self.global.platform.now() >= deadline)
        {
            alarm.deadline = alarm
                .interval
                .and_then(|interval| self.global.platform.now().checked_add(interval));
            self.send_shared_signal(
                line_common_linux::signal::Signal::SIGALRM,
                siginfo_kill(line_common_linux::signal::Signal::SIGALRM),
            );
        }
    }

    pub(crate) fn queue_signals(&self, signal: line_common_linux::signal::Signal) {
        if signal == line_common_linux::signal::Signal::SIGALRM {
            let process = self.process();
            let mut alarm = process.alarm_timer.lock();
            match alarm.interval {
                Some(interval) => {
                    alarm.deadline = self.global.platform.now().checked_add(interval);
                    if let Some(handle) = &alarm.handle {
                        handle.set_timer(interval);
                    }
                }
                None => alarm.deadline = None,
            }
        }
        self.send_shared_signal(signal, siginfo_kill(signal));
    }

    fn is_signal_ignored(&self, signal: Signal) -> bool {
        if signal == Signal::SIGKILL || signal == Signal::SIGSTOP {
            return false;
        }
        if self.signals.borrow().blocked.get().contains(signal) {
            return false;
        }
        let signals = self.signals.borrow();
        let handlers = signals.handlers.borrow();
        let inner = handlers.inner.lock();
        match inner[signal].action.sigaction {
            SIG_IGN => true,
            SIG_DFL => matches!(signal.default_disposition(), SignalDisposition::Ignore),
            _ => false,
        }
    }

    pub(crate) fn send_signal(&self, signal: Signal, siginfo: Siginfo) {
        if self.is_signal_ignored(signal) {
            return;
        }
        self.signals
            .borrow()
            .pending
            .borrow_mut()
            .push(&self.process().limits, signal, siginfo);
    }

    pub(crate) fn send_shared_signal(&self, signal: Signal, siginfo: Siginfo) {
        if self.is_signal_ignored(signal) {
            return;
        }
        self.signals
            .borrow()
            .shared_pending
            .lock()
            .push(&self.process().limits, signal, siginfo);
    }

    fn force_signal(&self, signal: Signal, force_exit: bool) {
        let siginfo = Siginfo {
            signo: signal.as_i32(),
            errno: 0,
            code: SI_KERNEL,
            __pad: 0,
            data: SiginfoData::new_zeroed(),
        };
        self.force_signal_with_info(signal, force_exit, siginfo);
    }

    pub(crate) fn force_signal_with_info(
        &self,
        signal: Signal,
        force_exit: bool,
        siginfo: Siginfo,
    ) {
        assert!(matches!(
            signal,
            Signal::SIGKILL
                | Signal::SIGSEGV
                | Signal::SIGFPE
                | Signal::SIGTRAP
                | Signal::SIGILL
                | Signal::SIGSYS
        ));

        self.signals
            .borrow()
            .pending
            .borrow_mut()
            .push(&self.process().limits, signal, siginfo);

        let signals = self.signals.borrow();
        let handlers = signals.handlers.borrow();
        let mut inner = handlers.inner.lock();
        let handler = &mut inner[signal];
        if force_exit
            || self.signals.borrow().blocked.get().contains(signal)
            || handler.action.sigaction == SIG_IGN
        {
            let mut blocked = self.signals.borrow().blocked.get();
            blocked.remove(signal);
            self.signals.borrow().set_signal_mask(blocked);
            handler.action = SigAction {
                sigaction: SIG_DFL,
                restorer: 0,
                flags: SaFlags::empty(),
                mask: SigSet::empty(),
                __pad: 0,
            };
            handler.immutable = true;
        }
    }

    pub(crate) fn handle_exception_request(&self, info: &line::shim::ExceptionInfo) {
        #[cfg(target_arch = "x86_64")]
        let (signal, fault_address) = {
            let signal = match info.exception {
                Exception::DIVIDE_ERROR => Signal::SIGFPE,
                Exception::BREAKPOINT => Signal::SIGTRAP,
                Exception::INVALID_OPCODE => Signal::SIGILL,
                _ => Signal::SIGSEGV,
            };
            let fault_address = if info.exception == Exception::PAGE_FAULT {
                info.cr2
            } else {
                0
            };
            (signal, fault_address)
        };
        #[cfg(target_arch = "aarch64")]
        let (signal, fault_address) = {
            let signal = match info.exception {
                Exception::BRK64
                | Exception::BREAKPOINT_LOWER_EL
                | Exception::BREAKPOINT_CURRENT_EL => Signal::SIGTRAP,
                Exception::DATA_ABORT_LOWER_EL
                | Exception::DATA_ABORT_CURRENT_EL
                | Exception::INSTRUCTION_ABORT_LOWER_EL
                | Exception::INSTRUCTION_ABORT_CURRENT_EL => Signal::SIGSEGV,
                _ => Signal::SIGILL,
            };
            let fault_address = match info.exception {
                Exception::DATA_ABORT_LOWER_EL
                | Exception::DATA_ABORT_CURRENT_EL
                | Exception::INSTRUCTION_ABORT_LOWER_EL
                | Exception::INSTRUCTION_ABORT_CURRENT_EL => info.fault_address,
                _ => 0,
            };
            (signal, fault_address)
        };
        self.signals.borrow().last_exception.set(*info);
        self.force_signal_with_info(signal, false, siginfo_exception(signal, fault_address));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscalls::tests::TestPlatform;

    #[test]
    fn clone_for_new_task_shares_signal_state_for_a_thread_but_not_a_forked_process() {
        let parent =
            SignalState::<TestPlatform>::new_process(Arc::new(Mutex::new(PendingSignals::new())));

        let thread_clone = parent.clone_for_new_task(None);
        assert!(
            Arc::ptr_eq(&parent.shared_pending, &thread_clone.shared_pending),
            "a new thread of the same process must share the process-wide pending-signal queue"
        );
        assert!(
            Arc::ptr_eq(&*parent.handlers.borrow(), &*thread_clone.handlers.borrow()),
            "a new thread of the same process must share signal handler dispositions"
        );

        let forked_child =
            parent.clone_for_new_task(Some(Arc::new(Mutex::new(PendingSignals::new()))));
        assert!(
            !Arc::ptr_eq(&parent.shared_pending, &forked_child.shared_pending),
            "a forked child must get its own independent pending-signal queue"
        );
        assert!(
            !Arc::ptr_eq(&*parent.handlers.borrow(), &*forked_child.handlers.borrow()),
            "a forked child must get its own independent (snapshotted) handler dispositions"
        );
    }
}
