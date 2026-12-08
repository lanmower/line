mod arch;
pub mod common_providers;
pub mod page_mgmt;
pub mod trivial_providers;

#[cfg(test)]
pub(crate) mod mock;

use thiserror::Error;
use zerocopy::{FromBytes, IntoBytes};

pub use arch::{ArchSpecificError, ArchSpecificProvider, ArchSpecificRegister};
pub use page_mgmt::PageManagementProvider;

pub trait Provider:
    RawMutexProvider + IPInterfaceProvider + TimeProvider + ArchSpecificProvider + RawPointerProvider
{
}

pub trait ThreadProvider: RawPointerProvider {
    type ExecutionContext;
    type ThreadSpawnError: core::error::Error;
    type ThreadHandle: 'static + Send + Sync;

    unsafe fn spawn_thread(
        &self,
        ctx: &Self::ExecutionContext,
        init_thread: alloc::boxed::Box<
            dyn crate::shim::InitThread<ExecutionContext = Self::ExecutionContext>,
        >,
    ) -> Result<(), Self::ThreadSpawnError>;

    fn current_thread(&self) -> Self::ThreadHandle;

    fn interrupt_thread(&self, thread: &Self::ThreadHandle);

    fn run_test_thread<R>(f: impl FnOnce() -> R) -> R {
        f()
    }

    fn host_debug_tid(&self) -> u64 {
        0
    }

    fn set_next_spawned_thread_guest_pid(&self, pid: i32) {
        let _ = pid;
    }

    fn note_spawned_guest_thread_stack(&self, stack_top: usize) {
        let _ = stack_top;
    }

    fn current_guest_pid(&self) -> Option<i32> {
        None
    }

    fn set_process_guest_pid(&self, pid: i32) {
        let _ = pid;
    }

    fn with_fork_duplicate_claim_owner<R>(&self, child_pid: i32, f: impl FnOnce() -> R) -> R {
        let _ = child_pid;
        f()
    }
}

#[non_exhaustive]
#[derive(Error, Debug)]
pub enum TimerCreationError {
    #[error("The platform does not support timers at all.")]
    Unsupported,
}

pub trait TimerProvider {
    type TimerHandle: TimerHandle + Send + Sync;
    type Signal;

    #[expect(unused_variables, reason = "returns an error by default")]
    fn create_timer(&self, signal: Self::Signal) -> Result<Self::TimerHandle, TimerCreationError> {
        Err(TimerCreationError::Unsupported)
    }
}

pub trait TimerHandle: Sized {
    fn set_timer(&self, duration: core::time::Duration);

    fn delete_timer(self) {}
}

pub trait SignalProvider {
    type Signal;

    #[expect(unused_variables, reason = "no-op by default")]
    fn take_pending_signals(&self, f: impl FnMut(Self::Signal)) {}
}

pub trait RawMutexProvider {
    type RawMutex: RawMutex;

    #[expect(unused_variables)]
    fn update_waker(&self, waker: Option<crate::event::wait::Waker<Self>>)
    where
        Self: crate::sync::RawSyncPrimitivesProvider + Sized,
    {
    }
}

pub trait RawMutex: Send + Sync + 'static {
    const INIT: Self;

    fn underlying_atomic(&self) -> &core::sync::atomic::AtomicU32;

    fn wake_many(&self, n: usize) -> usize;

    fn wake_one(&self) -> bool {
        self.wake_many(1) > 0
    }

    fn wake_all(&self) -> usize {
        self.wake_many(i32::MAX as usize)
    }

    fn block(&self, val: u32) -> Result<(), ImmediatelyWokenUp>;

    fn block_or_timeout(
        &self,
        val: u32,
        time: core::time::Duration,
    ) -> Result<UnblockedOrTimedOut, ImmediatelyWokenUp>;

    fn note_locked(&self) {}

    fn note_unlocked(&self) {}

    fn take_poison(&self) -> bool {
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SharedKernelStateSlot {
    LineX,
    ShimGlobalState,
}

pub trait SharedKernelStateProvider {
    type Handle<T: Send + Sync + 'static>: Clone
        + core::ops::Deref<Target = T>
        + Send
        + Sync
        + 'static;

    #[expect(
        unused_variables,
        reason = "slot unused by the correct-but-unshared default"
    )]
    fn is_shared_kernel_state_attach_child(&self, slot: SharedKernelStateSlot) -> bool {
        false
    }

    fn create_shared_kernel_state<T: Send + Sync + 'static>(
        &self,
        slot: SharedKernelStateSlot,
        value: T,
    ) -> Self::Handle<T>;

    #[expect(
        unused_variables,
        reason = "slot unused by the always-None correct-but-unshared default"
    )]
    fn attach_shared_kernel_state<T: Send + Sync + 'static>(
        &self,
        slot: SharedKernelStateSlot,
    ) -> Option<Self::Handle<T>> {
        None
    }

    fn shared_kernel_arena_alloc_bytes(
        &self,
        layout: core::alloc::Layout,
    ) -> Option<core::ptr::NonNull<u8>> {
        let ptr = unsafe { alloc::alloc::alloc(layout) };
        core::ptr::NonNull::new(ptr)
    }
}

#[derive(Debug)]
pub struct ImmediatelyWokenUp;

#[must_use]
#[derive(Debug)]
pub enum UnblockedOrTimedOut {
    Unblocked,
    TimedOut,
}

pub trait IPInterfaceProvider {
    fn send_ip_packet(&self, packet: &[u8]) -> Result<(), SendError>;

    fn receive_ip_packet(&self, packet: &mut [u8]) -> Result<usize, ReceiveError>;

    fn owns_ip_interface(&self) -> bool {
        true
    }
}

#[derive(Error, Debug)]
#[non_exhaustive]
pub enum SendError {}

#[derive(Error, Debug)]
#[non_exhaustive]
pub enum ReceiveError {
    #[error("Receive operation would block")]
    WouldBlock,
}

pub trait TimeProvider {
    type Instant: Instant;
    type SystemTime: SystemTime;
    fn now(&self) -> Self::Instant;
    fn current_time(&self) -> Self::SystemTime;
    fn cpu_time(&self) -> Option<(core::time::Duration, core::time::Duration)> {
        None
    }
}

pub trait Instant: Copy + Clone + PartialEq + Eq + PartialOrd + Ord + Send + Sync {
    fn checked_duration_since(&self, earlier: &Self) -> Option<core::time::Duration>;
    fn duration_since(&self, earlier: &Self) -> core::time::Duration {
        self.checked_duration_since(earlier)
            .unwrap_or(core::time::Duration::from_secs(0))
    }
    fn checked_add(&self, duration: core::time::Duration) -> Option<Self>;
}

pub trait SystemTime: Send + Sync {
    const UNIX_EPOCH: Self;
    fn duration_since(&self, earlier: &Self) -> Result<core::time::Duration, core::time::Duration>;
}

pub trait RawPointerProvider {
    type RawConstPointer<T: FromBytes>: RawConstPointer<T>;
    type RawMutPointer<T: FromBytes + IntoBytes>: RawMutPointer<T>;
}

pub trait RawConstPointer<T>: Copy + core::fmt::Debug + FromBytes + IntoBytes
where
    T: FromBytes,
{
    fn as_usize(&self) -> usize;

    fn from_usize(addr: usize) -> Self;

    fn read_at_offset(self, count: isize) -> Option<T>;

    fn to_owned_slice(self, len: usize) -> Option<alloc::boxed::Box<[T]>>;

    fn to_cstring(self) -> Option<alloc::ffi::CString>
    where
        T: core::cmp::PartialEq<core::ffi::c_char>,
        Self: RawConstPointer<core::ffi::c_char>,
    {
        use alloc::boxed::Box;
        use alloc::vec::Vec;
        use core::ffi::c_char;
        let nul_position = {
            let mut i = 0isize;
            while <Self as RawConstPointer<c_char>>::read_at_offset(self, i)? != 0 {
                i = i.checked_add(1)?;
            }
            i
        };
        let len = nul_position.checked_add(1)?.try_into().ok()?;
        let bytes: Box<[c_char]> = self.to_owned_slice(len)?;
        let bytes: *mut [c_char] = Box::into_raw(bytes);
        #[allow(clippy::unnecessary_cast)]
        let bytes: *mut [u8] = bytes as *mut [u8];
        let bytes: Box<[u8]> = unsafe { Box::from_raw(bytes) };
        let bytes: Vec<u8> = Vec::from(bytes);
        alloc::ffi::CString::from_vec_with_nul(bytes).ok()
    }
}

pub trait RawMutPointer<T>: Copy + RawConstPointer<T>
where
    T: FromBytes + IntoBytes,
{
    #[must_use]
    fn write_at_offset(self, count: isize, value: T) -> Option<()>;

    #[must_use]
    fn compare_exchange_at_offset(self, count: isize, current: T, new: T) -> Option<Result<T, T>>;

    #[must_use]
    fn write_slice_at_offset(self, count: isize, values: &[T]) -> Option<()>
    where
        T: Clone,
    {
        for (offset, v) in (count..).zip(values) {
            self.write_at_offset(offset, v.clone())?;
        }
        Some(())
    }

    #[must_use]
    fn fill_at_offset(self, count: isize, len: usize, value: T) -> Option<()>
    where
        T: Clone,
    {
        for offset in count..count.checked_add_unsigned(len)? {
            self.write_at_offset(offset, value.clone())?;
        }
        Some(())
    }

    #[must_use]
    #[deprecated = "will be removed in the future, do not use this"]
    fn mutate_subslice_with<R>(
        self,
        range: impl core::ops::RangeBounds<isize>,
        f: impl FnOnce(&mut [T]) -> R,
    ) -> Option<R>;

    #[must_use]
    fn copy_from_slice(self, start_offset: usize, buf: &[T]) -> Option<()>
    where
        T: Copy,
    {
        let start: isize = start_offset.try_into().ok()?;
        let end = start.checked_add_unsigned(buf.len())?;
        #[allow(deprecated)]
        self.mutate_subslice_with(start..end, |x| {
            debug_assert_eq!(x.len(), buf.len());
            x.copy_from_slice(buf);
        })
    }
}

#[derive(Error, Debug)]
#[non_exhaustive]
pub enum StdioReadError {
    #[error("input stream has been closed")]
    Closed,
    #[error("the host refused this read")]
    Io,
}

#[derive(Error, Debug)]
#[non_exhaustive]
pub enum StdioWriteError {
    #[error("output stream has been closed")]
    Closed,
    #[error("the host refused this write")]
    Io,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StdioOutStream {
    Stdout,
    Stderr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StdioStream {
    Stdin = 0,
    Stdout = 1,
    Stderr = 2,
}

pub trait StdioProvider {
    fn read_from_stdin(&self, buf: &mut [u8]) -> Result<usize, StdioReadError>;

    fn write_to(&self, stream: StdioOutStream, buf: &[u8]) -> Result<usize, StdioWriteError>;

    fn is_a_tty(&self, stream: StdioStream) -> bool;

    fn stdin_ready(&self) -> bool;

    fn tty_window_size(&self) -> Option<(u16, u16)> {
        None
    }
}

pub trait ForkChildVerificationProvider {
    fn begin_fork_child_verification(
        &self,
        relocations: alloc::sync::Arc<crate::mm::AddressRelocations>,
        sigreturn_trampoline: usize,
    ) {
        let _ = relocations;
        let _ = sigreturn_trampoline;
    }

    fn end_fork_child_verification(&self) {}

    fn lock_fork_verify_heal(&self) -> impl Sized {}

    fn current_thread_fork_relocations(
        &self,
    ) -> Option<alloc::sync::Arc<crate::mm::AddressRelocations>> {
        None
    }

    fn wait_for_cross_process_exit(&self, handle: CrossProcessChildHandle) -> u32 {
        let _ = handle;
        unreachable!(
            "wait_for_cross_process_exit called on a platform with no cross-process fork support"
        )
    }

    fn try_wait_for_cross_process_exit(&self, handle: CrossProcessChildHandle) -> Option<u32> {
        let _ = handle;
        unreachable!(
            "try_wait_for_cross_process_exit called on a platform with no cross-process fork support"
        )
    }

    fn spawn_cross_process_exit_notifier(
        &'static self,
        handle: CrossProcessChildHandle,
        on_exit: alloc::boxed::Box<dyn FnOnce(u32) + Send>,
    ) {
        let _ = handle;
        drop(on_exit);
        unreachable!(
            "spawn_cross_process_exit_notifier called on a platform with no cross-process fork support"
        )
    }

    fn take_cross_process_writable_layer_export(
        &self,
        handle: CrossProcessChildHandle,
    ) -> Option<alloc::vec::Vec<u8>> {
        let _ = handle;
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_cross_process_fork_child(
        &'static self,
        relocations: &crate::mm::AddressRelocations,
        full_gprs: ForkFullGprSnapshot,
        inherited_pipes: alloc::vec::Vec<(i32, ForkPipeBridge)>,
        inherited_files: alloc::vec::Vec<ForkInheritedFile>,
        inherited_eventfds: alloc::vec::Vec<ForkInheritedEventfd>,
        inherited_shim_fds: alloc::vec::Vec<ForkInheritedShimFd>,
        comm: [u8; 16],
        sigreturn_trampoline: usize,
        identity: ForkChildIdentity,
    ) -> Option<CrossProcessChildHandle> {
        let _ = inherited_shim_fds;
        let _ = relocations;
        let _ = full_gprs;
        let _ = inherited_pipes;
        let _ = inherited_files;
        let _ = inherited_eventfds;
        let _ = comm;
        let _ = sigreturn_trampoline;
        let _ = identity;
        None
    }

    fn current_host_pid(&self) -> u32 {
        0
    }

    fn cross_process_child_host_pid(&self, handle: CrossProcessChildHandle) -> Option<u32> {
        let _ = handle;
        None
    }

    fn start_signal_wake_listener(
        &'static self,
        on_wake: alloc::boxed::Box<dyn Fn() + Send + Sync>,
    ) -> bool {
        drop(on_wake);
        false
    }

    fn wake_signal_listener(&self, host_pid: u32) -> bool {
        let _ = host_pid;
        false
    }

    fn exit_host_process_quiesced(&self, exit_code: u32) -> bool {
        let _ = exit_code;
        false
    }

    fn wait_for_host_process_exit(&self, host_pid: u32, timeout_ms: u32) -> bool {
        let _ = (host_pid, timeout_ms);
        false
    }

    fn terminate_host_process(&self, host_pid: u32, exit_code: u32) -> bool {
        let _ = (host_pid, exit_code);
        false
    }

    fn has_native_fork(&self) -> bool {
        false
    }

    unsafe fn native_fork(&self) -> Option<i32> {
        None
    }

    fn cross_process_child_has_exited(&self, handle: CrossProcessChildHandle) -> bool {
        let _ = handle;
        false
    }

    fn native_fork_shares_kernel_state(&self) -> bool {
        false
    }

    fn exit_native_fork_child(&self, status: i32) {
        let _ = status;
    }

    fn spawn_exec_collision_child(
        &self,
        path: &str,
        argv: &[alloc::ffi::CString],
        envp: &[alloc::ffi::CString],
    ) -> Option<ExecCollisionChildResult> {
        let _ = (path, argv, envp);
        None
    }
}

#[derive(Debug)]
pub struct ExecCollisionChildResult {
    pub raw_status: i32,
    pub exported_writable_layer: Option<alloc::vec::Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct ForkInheritedFile {
    pub fd: i32,
    pub path: alloc::string::String,
    pub flags: u32,
    pub offset: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct ForkInheritedEventfd {
    pub fd: i32,
    pub count: u64,
    pub flags: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForkPipeRead {
    Bytes(usize),
    Empty,
    Eof,
}

pub enum ForkPipeBridge {
    Sink(ForkPipeSink),
    Source(ForkPipeSource),
}

pub type ForkPipeSink = ForkPipeEnd<alloc::boxed::Box<dyn FnMut(&[u8]) -> Option<usize> + Send>>;

pub type ForkPipeSource =
    ForkPipeEnd<alloc::boxed::Box<dyn FnMut(&mut [u8]) -> ForkPipeRead + Send>>;

impl ForkPipeBridge {
    #[must_use]
    pub fn at_eof(&self) -> bool {
        match self {
            Self::Sink(_) => false,
            Self::Source(e) => e.at_eof(),
        }
    }

    #[must_use]
    pub fn owners(&self) -> usize {
        match self {
            Self::Sink(e) => e.owners(),
            Self::Source(e) => e.owners(),
        }
    }

    #[must_use]
    pub fn pending_bytes(&self) -> usize {
        match self {
            Self::Sink(_) => 0,
            Self::Source(e) => e.pending_bytes(),
        }
    }

    #[must_use]
    pub fn peek(&self, buf: &mut [u8]) -> usize {
        match self {
            Self::Sink(_) => 0,
            Self::Source(e) => e.peek(buf),
        }
    }

    #[must_use]
    pub fn peer_shutdown(&self) -> bool {
        match self {
            Self::Sink(_) => false,
            Self::Source(e) => e.peer_shutdown(),
        }
    }

    #[must_use]
    pub fn buffered_belongs_to_child(&self) -> bool {
        match self {
            Self::Sink(_) => false,
            Self::Source(e) => e.buffered_belongs_to_child,
        }
    }

    pub fn set_cloexec(&mut self, cloexec: bool) {
        match self {
            Self::Sink(e) => e.cloexec = cloexec,
            Self::Source(e) => e.cloexec = cloexec,
        }
    }

    #[must_use]
    pub fn cloexec(&self) -> bool {
        match self {
            Self::Sink(e) => e.cloexec(),
            Self::Source(e) => e.cloexec(),
        }
    }
}

impl core::fmt::Debug for ForkPipeBridge {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Sink(_) => "ForkPipeBridge::Sink(..)",
            Self::Source(_) => "ForkPipeBridge::Source(..)",
        })
    }
}

pub type ForkPipePeek = alloc::boxed::Box<dyn Fn(&mut [u8]) -> usize + Send>;

pub struct ForkPipeEnd<F> {
    transfer: F,
    owners: alloc::boxed::Box<dyn Fn() -> usize + Send>,
    at_eof: alloc::boxed::Box<dyn Fn() -> bool + Send>,
    pending: alloc::boxed::Box<dyn Fn() -> usize + Send>,
    peek: ForkPipePeek,
    peer_shutdown: alloc::boxed::Box<dyn Fn() -> bool + Send>,
    buffered_belongs_to_child: bool,
    cloexec: bool,
}

impl<F> ForkPipeEnd<F> {
    #[must_use]
    pub fn new(
        transfer: F,
        owners: impl Fn() -> usize + Send + 'static,
        at_eof: impl Fn() -> bool + Send + 'static,
        pending: impl Fn() -> usize + Send + 'static,
        peek: impl Fn(&mut [u8]) -> usize + Send + 'static,
        peer_shutdown: impl Fn() -> bool + Send + 'static,
        buffered_belongs_to_child: bool,
    ) -> Self {
        Self {
            transfer,
            owners: alloc::boxed::Box::new(owners),
            at_eof: alloc::boxed::Box::new(at_eof),
            pending: alloc::boxed::Box::new(pending),
            peek: alloc::boxed::Box::new(peek),
            peer_shutdown: alloc::boxed::Box::new(peer_shutdown),
            buffered_belongs_to_child,
            cloexec: false,
        }
    }

    #[must_use]
    pub fn with_cloexec(mut self, cloexec: bool) -> Self {
        self.cloexec = cloexec;
        self
    }

    #[must_use]
    pub fn cloexec(&self) -> bool {
        self.cloexec
    }

    #[must_use]
    pub fn at_eof(&self) -> bool {
        (self.at_eof)()
    }

    #[must_use]
    pub fn pending_bytes(&self) -> usize {
        (self.pending)()
    }

    #[must_use]
    pub fn peek(&self, buf: &mut [u8]) -> usize {
        (self.peek)(buf)
    }

    #[must_use]
    pub fn peer_shutdown(&self) -> bool {
        (self.peer_shutdown)()
    }

    #[must_use]
    pub fn buffered_belongs_to_child(&self) -> bool {
        self.buffered_belongs_to_child
    }

    #[must_use]
    pub fn owners(&self) -> usize {
        (self.owners)()
    }
}

impl ForkPipeEnd<alloc::boxed::Box<dyn FnMut(&[u8]) -> Option<usize> + Send>> {
    pub fn write(&mut self, buf: &[u8]) -> Option<usize> {
        (self.transfer)(buf)
    }
}

impl ForkPipeEnd<alloc::boxed::Box<dyn FnMut(&mut [u8]) -> ForkPipeRead + Send>> {
    pub fn read(&mut self, buf: &mut [u8]) -> ForkPipeRead {
        (self.transfer)(buf)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrossProcessChildHandle(pub usize);

#[derive(Debug, Clone)]
pub struct ForkInheritedShimFd {
    pub fd: i32,
    pub spec: alloc::string::String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForkChildIdentity {
    pub pid: i32,
    pub ppid: i32,
    pub pgid: i32,
    pub pid_ns: i32,
    pub ns_pid: i32,
    pub ns_tid: i32,
}

#[derive(Debug, Clone, Copy)]
pub struct ForkGprSnapshot {
    pub rip: usize,
    pub rsp: usize,
    pub rax: usize,
}

#[derive(Debug, Clone, Copy)]
pub struct ForkFullGprSnapshot {
    pub r15: usize,
    pub r14: usize,
    pub r13: usize,
    pub r12: usize,
    pub rbp: usize,
    pub rbx: usize,
    pub r11: usize,
    pub r10: usize,
    pub r9: usize,
    pub r8: usize,
    pub rax: usize,
    pub rcx: usize,
    pub rdx: usize,
    pub rsi: usize,
    pub rdi: usize,
    pub orig_rax: usize,
    pub rip: usize,
    pub cs: usize,
    pub eflags: usize,
    pub rsp: usize,
    pub ss: usize,
    pub fs_base: usize,
}

#[derive(Debug, Clone, Copy)]
pub struct ForkFdComplexity {
    pub total_alive: usize,
    pub beyond_stdio: usize,
}

pub trait SystemInfoProvider {
    fn get_syscall_entry_point(&self) -> usize;

    fn get_vdso_address(&self) -> Option<usize>;

    fn env_flag(&self, _name: &str) -> bool {
        false
    }

    fn env_value(&self, _name: &str) -> Option<alloc::string::String> {
        None
    }

    fn spawn_diag_ticker(&self, _interval_ms: u64, _tick: fn(u64)) {}

    fn spill_available(&self) -> bool {
        false
    }

    fn spill_write(&self, _slot: u32, _offset: u64, _bytes: &[u8]) -> bool {
        false
    }

    fn spill_set_len(&self, _slot: u32, _length: u64) -> bool {
        false
    }

    fn spill_read_at(&self, _slot: u32, _offset: u64, _buf: &mut [u8]) -> usize {
        0
    }

    fn cpu_count(&self) -> usize {
        1
    }

    fn is_process_alive(&self, _pid: u32) -> bool {
        true
    }

    fn current_pid(&self) -> u32 {
        0
    }

    fn memory_info_kb(&self) -> (u64, u64) {
        (1024 * 1024, 512 * 1024)
    }
}

pub unsafe trait ThreadLocalStorageProvider {
    fn get_thread_local_storage() -> *mut ();

    unsafe fn replace_thread_local_storage(value: *mut ()) -> *mut ();
}

pub trait CrngProvider {
    fn fill_bytes_crng(&self, buf: &mut [u8]);
}

#[expect(
    clippy::type_complexity,
    reason = "separating the KDF fn into its own type makes it harder to read"
)]
pub trait DerivedKeyProvider {
    fn derive_key<E>(
        &self,
        shim_kdf: Option<fn(&[u8], KDFParams) -> Result<(), E>>,
        params: KDFParams,
    ) -> Result<(), DerivedKeyError<E>>;
}

pub struct KDFParams<'a> {
    pub context: &'a [u8],
    pub output: &'a mut [u8],
}

#[derive(Debug, Error)]
pub enum DerivedKeyError<ShimKDFError> {
    #[error("platform does not support purely-platform KDFs")]
    ShimKDFRequired,
    #[error(transparent)]
    ShimKDFError(#[from] ShimKDFError),
    #[error("this platform does not support reboot-persistent keys")]
    UnsupportedRebootPersistentKey,
}
