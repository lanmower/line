use core::sync::atomic::AtomicU32;

use line::{
    event::{
        Events, IOPollable,
        observer::Observer,
        polling::{Pollee, TryOpError},
        wait::WaitContext,
    },
    fd::{FdEnabledSubsystem, FdEnabledSubsystemEntry},
    fs::OFlags,
    platform::TimeProvider,
    sync::{Mutex, RawSyncPrimitivesProvider},
};
use line_common_linux::{
    SfdFlags,
    errno::Errno,
    signal::{SigSet, Siginfo},
};
use zerocopy::{Immutable, IntoBytes};

use crate::ShimPlatform;
use crate::syscalls::signal::PendingSignals;

pub(crate) struct SignalfdSubsystem<Platform: ShimPlatform>(core::marker::PhantomData<Platform>);
impl<Platform: ShimPlatform> FdEnabledSubsystem for SignalfdSubsystem<Platform> {
    type Entry = SignalfdFile<Platform>;
}
impl<Platform: ShimPlatform> FdEnabledSubsystemEntry for SignalfdFile<Platform> {}

#[repr(C)]
#[derive(Clone, Copy, IntoBytes, Immutable)]
struct SignalfdSiginfo {
    ssi_signo: u32,
    ssi_errno: i32,
    ssi_code: i32,
    ssi_pid: u32,
    ssi_uid: u32,
    ssi_fd: i32,
    ssi_tid: u32,
    ssi_band: u32,
    ssi_overrun: u32,
    ssi_trapno: u32,
    ssi_status: i32,
    ssi_int: i32,
    ssi_ptr: u64,
    ssi_utime: u64,
    ssi_stime: u64,
    ssi_addr: u64,
    ssi_addr_lsb: u16,
    __pad2: u16,
    ssi_syscall: i32,
    ssi_call_addr: u64,
    ssi_arch: u32,
    __pad: [u8; 28],
}

const _: () = assert!(core::mem::size_of::<SignalfdSiginfo>() == 128);

impl SignalfdSiginfo {
    #[allow(
        clippy::similar_names,
        reason = "ssi_pid and ssi_uid are the two named fields of one signalfd_siginfo"
    )]
    fn from_siginfo(info: &Siginfo) -> Self {
        let pad = info.data.pad;
        let mut addr_bytes = [0u8; size_of::<usize>()];
        addr_bytes.copy_from_slice(&pad.as_bytes()[..size_of::<usize>()]);
        let is_fault = matches!(
            line_common_linux::signal::Signal::try_from(info.signo),
            Ok(line_common_linux::signal::Signal::SIGSEGV
                | line_common_linux::signal::Signal::SIGBUS
                | line_common_linux::signal::Signal::SIGILL
                | line_common_linux::signal::Signal::SIGFPE
                | line_common_linux::signal::Signal::SIGTRAP)
        );
        let ssi_addr = if is_fault {
            usize::from_ne_bytes(addr_bytes) as u64
        } else {
            0
        };
        #[allow(clippy::similar_names)]
        let (ssi_pid, ssi_uid) = if is_fault {
            (0, 0)
        } else {
            let (pid, uid) = info.data.sender();
            (pid.cast_unsigned(), uid)
        };
        let ssi_status = if info.signo == line_common_linux::signal::Signal::SIGCHLD.as_i32() {
            info.data.child_status()
        } else {
            0
        };

        Self {
            ssi_signo: info.signo.cast_unsigned(),
            ssi_errno: info.errno,
            ssi_code: info.code,
            ssi_pid,
            ssi_uid,
            ssi_fd: 0,
            ssi_tid: 0,
            ssi_band: 0,
            ssi_overrun: 0,
            ssi_trapno: 0,
            ssi_status,
            ssi_int: 0,
            ssi_ptr: 0,
            ssi_utime: 0,
            ssi_stime: 0,
            ssi_addr,
            ssi_addr_lsb: 0,
            __pad2: 0,
            ssi_syscall: 0,
            ssi_call_addr: 0,
            ssi_arch: 0,
            __pad: [0; 28],
        }
    }
}

pub(crate) struct SignalfdFile<Platform: RawSyncPrimitivesProvider + TimeProvider> {
    mask: Mutex<Platform, SigSet>,
    shared_pending: alloc::sync::Arc<Mutex<Platform, PendingSignals>>,
    status: AtomicU32,
    pollee: Pollee<Platform>,
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> SignalfdFile<Platform> {
    pub(crate) fn new(
        mask: SigSet,
        flags: SfdFlags,
        shared_pending: alloc::sync::Arc<Mutex<Platform, PendingSignals>>,
    ) -> Self {
        let mut status = OFlags::RDONLY;
        status.set(OFlags::NONBLOCK, flags.contains(SfdFlags::NONBLOCK));

        Self {
            mask: Mutex::new(mask),
            shared_pending,
            status: AtomicU32::new(status.bits()),
            pollee: Pollee::new(),
        }
    }

    pub(crate) fn set_mask(&self, mask: SigSet) {
        *self.mask.lock() = mask;
    }

    fn mask(&self) -> SigSet {
        *self.mask.lock()
    }

    fn try_read(&self) -> Result<Siginfo, TryOpError<Errno>> {
        let mask = self.mask();
        let mut shared = self.shared_pending.lock();
        let signal = shared.next_matching(mask).ok_or(TryOpError::TryAgain)?;
        Ok(shared.remove(signal))
    }

    pub(crate) fn read(
        &self,
        cx: &WaitContext<'_, Platform>,
        buf: &mut [u8],
    ) -> Result<usize, Errno> {
        if buf.len() < core::mem::size_of::<SignalfdSiginfo>() {
            return Err(Errno::EINVAL);
        }
        let info = self
            .pollee
            .wait(
                cx,
                self.get_status().contains(OFlags::NONBLOCK),
                Events::IN,
                || self.try_read(),
            )
            .map_err(Errno::from)?;
        let siginfo = SignalfdSiginfo::from_siginfo(&info);
        let n = core::mem::size_of::<SignalfdSiginfo>();
        buf[..n].copy_from_slice(siginfo.as_bytes());
        Ok(n)
    }

    super::common_functions_for_file_status!();
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> IOPollable for SignalfdFile<Platform> {
    fn check_io_events(&self) -> Events {
        let mut events = Events::empty();
        if self.shared_pending.lock().pending_matching(self.mask()) {
            events |= Events::IN;
        }
        events
    }

    fn register_observer(&self, observer: alloc::sync::Weak<dyn Observer<Events>>, mask: Events) {
        self.pollee.register_observer(observer, mask);
    }
}
