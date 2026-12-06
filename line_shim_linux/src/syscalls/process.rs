// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Process/thread related syscalls.

use crate::{ShimFS, ShimPlatform, Task, UserPtr, UserPtrMut};
use alloc::boxed::Box;
use alloc::collections::btree_map::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use core::mem::offset_of;
use core::ops::Range;
use core::sync::atomic::{AtomicBool, Ordering};
use core::time::Duration;
use line::event::wait::WaitError;
use line::mm::linux::VmFlags;
use line::platform::TimerHandle;
use line::platform::{ArchSpecificRegister, RawMutex as _};
use line::platform::{Instant as _, SystemTime as _, TimeProvider};
use line::sync::Mutex;
use line::utils::TruncateExt as _;
use line_common_linux::{
    ArchPrctlArg, CloneFlags, FutexArgs, IntervalTimer, ItimerVal, PrctlArg, TimeParam, TimeVal,
    errno::Errno,
};

/// Process-management-related state on [`Task`].
pub(crate) struct ThreadState<Platform: ShimPlatform> {
    init_state: Cell<ThreadInitState>,
    process: Arc<Process<Platform>>,
    /// Thread state that can be accessed from a remote thread.
    remote: Arc<ThreadRemote<Platform>>,
    attached_tid: Cell<Option<i32>>,
    /// When a thread whose `clear_child_tid` is not `None` terminates, and it shares memory with other threads,
    /// the kernel writes 0 to the address specified by `clear_child_tid` and then executes:
    ///
    /// futex(clear_child_tid, FUTEX_WAKE, 1, NULL, NULL, 0);
    ///
    /// This operation wakes a single thread waiting on the specified memory location via futex.
    /// Any errors from the futex wake operation are ignored.
    clear_child_tid: Cell<Option<UserPtrMut<i32>>>,
    /// The purpose of the robust futex list is to ensure that if a thread accidentally fails to unlock a futex before
    /// terminating or calling execve(2), another thread that is waiting on that futex is notified that the former owner
    /// of the futex has died. This notification consists of two pieces: the FUTEX_OWNER_DIED bit is set in the futex word,
    /// and the kernel performs a futex(2) FUTEX_WAKE operation on one of the threads waiting on the futex.
    robust_list: Cell<Option<UserPtr<line_common_linux::RobustListHead>>>,
    /// `(sched_policy, sched_priority)` as last set via `sched_setscheduler`/`sched_setparam`,
    /// defaulting to `(SCHED_OTHER, 0)`. We don't implement real OS-level scheduling-policy
    /// semantics -- this is accept-and-remember state (matching the `TCGETS`/`TCSETS` termios
    /// pattern) purely so `sched_getscheduler`/`sched_getparam` reflect whatever was last set.
    sched_policy_priority: Cell<(i32, i32)>,
}

// TODO: remove once we figure out how to handle Send/Sync for raw pointers.
unsafe impl<Platform: ShimPlatform> Send for ThreadState<Platform> {}

impl<Platform: ShimPlatform> ThreadState<Platform> {
    pub fn new_process(
        pid: i32,
        pm: Arc<line::mm::PageManager<Platform, { line::mm::linux::PAGE_SIZE }>>,
        vforked: bool,
        parent: Option<Weak<Process<Platform>>>,
        shared_pending: Arc<Mutex<Platform, super::signal::PendingSignals>>,
        exit_signal: Option<i32>,
    ) -> Self {
        let remote = Arc::new(ThreadRemote::new());
        Self {
            init_state: Cell::new(ThreadInitState::None),
            process: Arc::new(Process::new(
                pid,
                remote.clone(),
                pm,
                vforked,
                parent,
                shared_pending,
                exit_signal,
            )),
            remote,
            attached_tid: Cell::new(Some(pid)),
            clear_child_tid: Cell::new(None),
            robust_list: Cell::new(None),
            sched_policy_priority: Cell::new((SCHED_OTHER, 0)),
        }
    }

    pub(crate) fn new_thread(&self, tid: i32) -> Option<Self> {
        let remote = self.process.attach_thread(tid)?;
        Some(Self {
            init_state: Cell::new(ThreadInitState::None),
            process: self.process.clone(),
            remote,
            attached_tid: Cell::new(Some(tid)),
            clear_child_tid: Cell::new(None),
            robust_list: Cell::new(None),
            sched_policy_priority: Cell::new((SCHED_OTHER, 0)),
        })
    }

    /// Detaches this thread from its process and immediately wakes any `wait4`/`wait_for_exit`
    /// waiters, returning `true` if this was the process's last thread (i.e. the process has now
    /// fully exited). Returns `false` if this thread was already detached (double-detach is
    /// possible via `ThreadState`'s own `Drop` running after `Task::prepare_for_exit` already
    /// called `detach_from_process_deferred` explicitly) or was never attached.
    ///
    /// Used only by the `Drop` safety-net path below, where no further teardown needs to happen
    /// before waiters are allowed to observe the exit -- the normal exit path goes through
    /// `detach_from_process_deferred` instead, see that function's doc comment.
    fn detach_from_process(&self) -> bool {
        if let Some(tid) = self.attached_tid.take() {
            let (notify, process_exited) = self.process.detach_thread(tid);
            if notify {
                self.process.notify_detached();
            }
            process_exited
        } else {
            false
        }
    }

    /// Like [`Self::detach_from_process`], but defers waking `wait4`/`wait_for_exit` waiters:
    /// returns `(notify, process_exited)` and leaves the caller responsible for calling
    /// [`Process::notify_detached`] itself once any process-exit teardown that
    /// must be externally observable first (fd release, etc.) has completed. See
    /// `Process::detach_thread`'s doc comment for why this ordering matters.
    fn detach_from_process_deferred(&self) -> (bool, bool) {
        if let Some(tid) = self.attached_tid.take() {
            self.process.detach_thread(tid)
        } else {
            (false, false)
        }
    }

    /// Returns the cell that holds this thread's [`line::event::wait::ThreadHandle`], used by
    /// [`Task::handle_init_request`] (the real per-guest-thread startup path) and, in tests only,
    /// by `Task::set_thread_handle_for_test` to publish a `ThreadHandle` for a thread spawned via
    /// `spawn_clone_for_test`, which does not go through the real guest-thread-startup path.
    #[cfg(test)]
    pub(crate) fn remote_handle_cell(
        &self,
    ) -> &once_cell::race::OnceBox<line::event::wait::ThreadHandle<Platform>> {
        &self.remote.handle
    }
}

impl<Platform: ShimPlatform> Drop for ThreadState<Platform> {
    fn drop(&mut self) {
        // Reparenting (if this is the process's last thread) is handled explicitly by
        // `Task::prepare_for_exit`, which calls `detach_from_process` itself before this `Drop`
        // runs (attached_tid is already `None` by the time we get here in the normal exit path,
        // making this a no-op) -- see that function's doc comment. This `Drop` impl exists purely
        // as a safety net for any path that drops `ThreadState` without going through
        // `Task::prepare_for_exit` first.
        let _ = self.detach_from_process();
    }
}

/// Thread state that can be accessed from a remote thread.
struct ThreadRemote<Platform: ShimPlatform> {
    /// Always set under the process `inner` lock, but can be read without
    /// locking.
    is_exiting: AtomicBool,
    /// Handle to interrupt waits on this thread.
    handle: once_cell::race::OnceBox<line::event::wait::ThreadHandle<Platform>>,
}

impl<Platform: ShimPlatform> ThreadRemote<Platform> {
    fn new() -> Self {
        Self {
            is_exiting: AtomicBool::new(false),
            handle: once_cell::race::OnceBox::new(),
        }
    }

    fn interrupt(&self) {
        if let Some(handle) = self.handle.get() {
            handle.interrupt();
        }
    }

    fn wake_if_waiting(&self) {
        if let Some(handle) = self.handle.get() {
            handle.wake_if_waiting();
        }
    }
}

/// A `(pid, Process)` pair for one of a [`Process`]'s children (see [`Process::children`]).
type ChildEntry<Platform> = (i32, Arc<Process<Platform>>);

/// A Linux process, which may have multiple threads.
pub(crate) struct Process<Platform: ShimPlatform> {
    /// Number of threads in this process. Always updated under the `inner`
    /// mutex lock.
    nr_threads: <Platform as line::platform::RawMutexProvider>::RawMutex,
    inner: Mutex<Platform, ProcessInner<Platform>>,
    /// Resource limits for this process.
    pub(crate) limits: ResourceLimits,
    /// Process-wide alarm timer.
    pub(crate) alarm_timer: Mutex<Platform, Alarm<Platform>>,
    /// This process's virtual address space. Shared by every thread in this process
    /// (`CloneFlags::VM`); a forked child process normally gets its own independent
    /// [`line::mm::PageManager`] (see [`line::mm::PageManager::duplicate`]) rather than
    /// referencing this one.
    ///
    /// `Mutex<Arc<PageManager>>` (rather than owned directly) specifically so a `CLONE_VFORK`
    /// child can, for the narrow window between `clone()` and its own `execve`/`_exit`, hold a
    /// clone of the SAME `Arc` as its parent instead of an eagerly-duplicated copy -- matching
    /// real Linux's own `CLONE_VM` vfork semantics (genuine address-space sharing, not a
    /// lookalike copy) and eliminating the `vfork-parent-wakes-during-nested-child-execve`
    /// collision class at the root (a duplicated child's own execve landing on link-time-fixed
    /// addresses that happen to numerically overlap the parent's still-live, eagerly-relocated
    /// copy -- impossible when there is only one real address space to begin with). See
    /// `do_clone`'s `CLONE_VFORK` branch for where the `Arc` is cloned instead of the
    /// `PageManager` being duplicated, and `sys_execve`'s vfork-detach step for where a
    /// vforked-and-still-sharing child gets a BRAND NEW `PageManager` at `execve` time (swapped
    /// in under this lock), before any of the new image's segments are mapped or the old ones
    /// released -- matching real Linux's own `execve` semantics (always a fresh address space,
    /// with or without a prior `vfork`) and never touching the parent's live memory. The `Mutex`
    /// itself is uncontended in the overwhelmingly common case (no vfork in flight, or the
    /// process's own thread doing its own detach): use [`Self::pm`] to read the current `Arc`
    /// (a lock + cheap `Arc::clone`, exactly as cheap as `self.process()` itself already is).
    pm: Mutex<Platform, Arc<line::mm::PageManager<Platform, { line::mm::linux::PAGE_SIZE }>>>,
    /// This process's parent, set once at creation (`do_clone`'s process-clone branch) and never
    /// changed afterward -- a `Weak` reference since the parent may exit (and be fully dropped,
    /// once reaped) before this process does.
    ///
    /// Used purely for orphan reparenting on this process's own exit (see
    /// `Task::prepare_for_exit`'s doc comment): real Linux reparents an orphaned process to its
    /// nearest living ancestor (traditionally PID 1, or a `PR_SET_CHILD_SUBREAPER`), which this
    /// approximates by walking `parent` chains upward from the exiting process until a still-live
    /// (`Weak::upgrade`-able) one is found, falling back to the shim's bootstrap process if the
    /// whole chain is already gone. `None` only for the bootstrap process itself, which has no
    /// shim-visible parent.
    parent: Option<Weak<Process<Platform>>>,
    /// Child processes created via real `fork()`/`vfork()` (i.e. process-style `clone()`,
    /// distinct from thread-style clone which attaches into THIS `Process` rather than
    /// creating a new one). Consumed by `wait4`/`waitpid`. A `(pid, Process)` pair is removed
    /// once successfully waited-for (Linux does not let you wait for the same child twice).
    children: Mutex<Platform, alloc::vec::Vec<ChildEntry<Platform>>>,
    /// Cross-process `fork()` children (pass 141, `LINE_PROCESS_FORK=1`, `beyond_stdio==0`
    /// scope only) -- a genuinely separate Windows OS process, spawned instead of the normal
    /// same-process `spawn_thread` a thread-based `fork()` uses. Such a child cannot share this
    /// process's `Arc<Process>`/`Arc<GlobalState>` (Rust `Arc`s do not cross OS process
    /// boundaries -- see PASS 140 of `scratchpad/jqrepro/FINDINGS.txt`), so it is tracked
    /// separately here by pid, keyed to an opaque
    /// [`line::platform::CrossProcessChildHandle`] rather than pushed into
    /// [`Self::children`]. `sys_wait4` checks this registry for a targeted `pid > 0` wait before
    /// falling back to `children`; `wait4(pid == -1)` ("any child") also consults this registry
    /// (pass 156) whenever `children` is empty, covering the shell `A && B`/pipeline wait pattern
    /// (busybox ash included) that calls `wait(-1)` rather than `waitpid(known_pid)` after a
    /// cross-process `fork()`. Signal delivery (`do_kill`) does not use this list: it goes through
    /// the cross-process process registry (`syscalls::signal::xproc`), which reaches every
    /// registered process, child or not.
    cross_process_children:
        Mutex<Platform, alloc::vec::Vec<(i32, line::platform::CrossProcessChildHandle)>>,
    /// `1` from process creation until this (vforked) process's initial thread either calls
    /// `execve` successfully or exits, `0` otherwise. Only meaningful for a process created via
    /// `vfork()`; a plain `fork()`ed process's `vfork_done` is set immediately and never blocks
    /// anyone. `vfork()`'s POSIX contract requires the calling (parent) thread to be suspended
    /// for exactly this window -- see `do_clone`'s use of this field.
    vfork_done: <Platform as line::platform::RawMutexProvider>::RawMutex,
    /// This process's process group ID, as last set via `setpgid()`. Starts as the process's own
    /// pid; `do_clone` overwrites it with the parent's group, since a forked child inherits its
    /// parent's process group. When the process is in the cross-process registry
    /// (`syscalls::signal::xproc`), the registry slot is the authoritative copy (another host
    /// process may `setpgid()` it) and this mirrors it.
    pub(crate) pgid: core::sync::atomic::AtomicI32,
    /// Index of this process's slot in `GlobalState::process_table`, or `xproc::NO_SLOT`.
    pub(crate) xproc_slot: core::sync::atomic::AtomicU32,
    /// Session id: own pid until `setsid()`; a forked child inherits its parent's. A process is a
    /// session leader (the one whose exit hangs up its controlling pty) iff `sid == pid`.
    pub(crate) sid: core::sync::atomic::AtomicI32,
    /// This process's process-directed pending-signal queue -- the exact same `Arc` as this
    /// process's own live `Task`'s `SignalState::shared_pending` (see that field's doc comment
    /// on why they must be identical). Reachable from a `Process` handle alone (e.g. via
    /// `children`), unlike the rest of `SignalState`, which lives on `Task` and needs a live
    /// thread context -- this is what lets `do_kill` queue a signal for a live, shim-known
    /// *child* process without needing that child's own `Task` in scope. Actually waking the
    /// child up afterward still goes through this `Process`'s own `inner.threads`/`ThreadRemote`
    /// (see `do_kill`'s remote-child case), which needs no signal-specific plumbing at all --
    /// `ThreadRemote::interrupt` and `has_pending_signals` already existed for exactly this.
    pub(crate) shared_pending: Arc<Mutex<Platform, super::signal::PendingSignals>>,
    /// This thread group's seccomp mode, `no_new_privs` bit and installed filter stack. Lives on
    /// the `Process` (not the `Task`) because every thread of a group shares it, which is what
    /// `SECCOMP_FILTER_FLAG_TSYNC` asks for and what makes the state survive `execve`.
    pub(crate) seccomp: super::seccomp::SeccompState<Platform>,
    /// The signal to deliver to this process's parent when this process's last thread exits --
    /// real Linux's `clone()`'s low byte of `flags` / `clone3`'s `exit_signal` field, already
    /// validated (bounded by `MAX_SIGNAL_NUMBER`) but previously discarded by `do_clone`. Almost
    /// always `SIGCHLD` (17) for a plain `fork()`/`vfork()`; `0` is real Linux's own encoding for
    /// "no signal on exit" (some raw `clone()` callers, e.g. a pthread-style thread-creation
    /// helper, pass this) and is never delivered. `None` only for the bootstrap process, which has
    /// no parent to notify.
    exit_signal: Option<i32>,
}

pub(crate) struct Alarm<Platform: ShimPlatform> {
    /// Handle for the alarm timer.
    pub(crate) handle: Option<<Platform as line::platform::TimerProvider>::TimerHandle>,
    /// The deadline for the alarm.
    pub(crate) deadline: Option<<Platform as line::platform::TimeProvider>::Instant>,
    /// The repeat interval for a periodic `setitimer(ITIMER_REAL, ...)` timer (`it_interval`), or
    /// `None` for a one-shot `alarm()`/single-shot `setitimer()`. [`TimerHandle`] itself only
    /// supports a single-shot `set_timer(duration)` (no platform natively re-arms), so a periodic
    /// timer is emulated by re-arming for another `interval` every time this alarm fires -- see
    /// the two firing points that read this field, `check_alarm_deadline` (the no-real-timer
    /// polling fallback) and `queue_signals` (the real-platform-timer SIGALRM-arrived path).
    /// Real Linux XFCE/GTK apps depend heavily on this: the panel clock, plugin refresh timers,
    /// cursor blink, and animation loops are all typically periodic `setitimer`s via GLib's main
    /// loop, and before this field existed every nonzero-`it_interval` `setitimer()` call was
    /// rejected outright with `ENOSYS`.
    pub(crate) interval: Option<Duration>,
}

impl<Platform: ShimPlatform> Alarm<Platform> {
    /// Returns the time remaining until [`Self::deadline`], or zero if the
    /// alarm is not armed or its deadline has already passed.
    pub(crate) fn remaining(
        &self,
        now: <Platform as line::platform::TimeProvider>::Instant,
    ) -> Duration {
        self.deadline
            .as_ref()
            .and_then(|d| d.checked_duration_since(&now))
            .unwrap_or(Duration::ZERO)
    }
}

/// The locked portion of the process state.
struct ProcessInner<Platform: ShimPlatform> {
    /// If true, the whole process is exiting.
    group_exit: bool,
    /// If true, one thread is waiting for other threads to exit.
    is_killing_other_threads: bool,
    /// The exit code of the last exited thread in the process. Not updated once
    /// `group_exit` is set.
    exit_status: ExitStatus,
    /// The thread list for the process, mapped by thread ID.
    threads: BTreeMap<i32, Arc<ThreadRemote<Platform>>>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum ExitStatus {
    Exit(i8),
    Signal(line_common_linux::signal::Signal),
}

/// Sentinel high byte marking a raw Windows process exit code produced by
/// [`encode_cross_process_exit_status`], distinguishing it from an ordinary, unrelated exit code
/// (e.g. a process that crashed for a reason unrelated to this encoding, or one that was never a
/// `LINE_PROCESS_FORK=1` child at all -- `WaitForSingleObject`/`GetExitCodeProcess` can return
/// any `u32`). Chosen arbitrarily but distinctively; a real guest program's own `exit()` code is
/// always masked to its low 8 bits by Linux itself (see `ExitStatus::Exit(i8)`), so this marker
/// byte can never collide with a genuine encoded guest exit code.
const CROSS_PROCESS_EXIT_MARKER: u32 = 0xC0DE_0000;
const CROSS_PROCESS_EXIT_MARKER_MASK: u32 = 0xFFFF_0000;
const CROSS_PROCESS_EXIT_SIGNAL_FLAG: u32 = 0x0000_8000;

/// Encodes a cross-process `fork()` child's Linux [`ExitStatus`] into a raw Windows process exit
/// code, for that child to pass to `ExitProcess()` on its way down. Pass 141's chosen mechanism
/// for delivering Linux-specific exit detail (`WIFEXITED` vs `WIFSIGNALED`, the exact exit code
/// or signal number) across the OS process boundary WITHOUT needing the child to still be alive
/// enough to send an IPC message -- a bare Windows exit code survives even a hard crash/kill,
/// unlike a message-passing protocol that depends on graceful child-side shutdown code running.
///
/// Layout: high 16 bits are [`CROSS_PROCESS_EXIT_MARKER`] (so the parent can distinguish this
/// from an arbitrary unrelated Windows exit code); bit 15 is set for `Signal`, clear for `Exit`;
/// the low 8 bits hold the exit code (`Exit`) or signal number (`Signal`).
///
/// A child's own exit encodes through `LinuxShimProcess::wait_for_encoded_cross_process_exit_status`
/// (same layout); this function is used when ANOTHER process terminates the child's host process
/// for a guest `SIGKILL` (`syscalls::signal::xproc`), so the parent's `wait4()` still decodes
/// `WIFSIGNALED(SIGKILL)`.
pub(crate) fn encode_cross_process_exit_status(status: ExitStatus) -> u32 {
    match status {
        ExitStatus::Exit(code) => {
            CROSS_PROCESS_EXIT_MARKER | (u32::from(code.cast_unsigned()) & 0xff)
        }
        ExitStatus::Signal(sig) => {
            CROSS_PROCESS_EXIT_MARKER
                | CROSS_PROCESS_EXIT_SIGNAL_FLAG
                | (sig.as_i32().cast_unsigned() & 0xff)
        }
    }
}

/// The [`ExitStatus`] behind a cross-process child's raw exit code, with the same
/// no-marker-means-`SIGKILL` fallback as [`decode_cross_process_wait_status`].
pub(crate) fn decode_cross_process_exit_status(raw_exit_code: u32) -> ExitStatus {
    let low = (raw_exit_code & 0xff).cast_signed();
    if raw_exit_code & CROSS_PROCESS_EXIT_MARKER_MASK != CROSS_PROCESS_EXIT_MARKER {
        return ExitStatus::Signal(line_common_linux::signal::Signal::SIGKILL);
    }
    if raw_exit_code & CROSS_PROCESS_EXIT_SIGNAL_FLAG != 0 {
        line_common_linux::signal::Signal::try_from(low).map_or(
            ExitStatus::Signal(line_common_linux::signal::Signal::SIGKILL),
            ExitStatus::Signal,
        )
    } else {
        ExitStatus::Exit(raw_exit_code.to_le_bytes()[0].cast_signed())
    }
}

/// Set (per host process) once this process has become a native-`fork()` child, so its guest
/// process's exit can end the host process with the right status; see
/// `ForkChildVerificationProvider::exit_native_fork_child`.
static IS_NATIVE_FORK_CHILD: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// The guest pid this host process IS, once it has become a native-`fork()` child (see
/// [`IS_NATIVE_FORK_CHILD`]); `0` before then.
///
/// The flag alone is NOT enough to decide that the host process may now die. This host process
/// can hold several guest processes at once: a native-`fork()` child that goes on to spawn its
/// own children without leaving this host process -- Chromium's sandboxed zygote is exactly that
/// shape, and its `Credentials::ChrootToSafeEmptyDir()` helper is a `CLONE_VM|CLONE_FS|
/// CLONE_VFORK` child that `chroot`s and immediately `_exit`s INSIDE the zygote's own host
/// process. That helper is a guest process of its own, so its last thread exiting reports
/// `process_exited == true` -- and gating only on the flag ended the whole host process right
/// there, killing the zygote that had just returned from `clone()` and was about to send
/// `ZYGOTE_OK`. Measured: the zygote's trace ends mid-`wait4` at the instant that helper
/// finished tearing down, and the browser blocks forever in the `recvmsg` that was waiting for
/// `ZYGOTE_OK`. Only the guest process this host process was forked AS may end it.
static NATIVE_FORK_CHILD_PID: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(0);

/// The stack pointer a native-`fork()` child must resume with, when the guest passed a `stack` to
/// `clone()` (glibc's `posix_spawn` does: the child runs a function on a fresh stack). Set in the
/// child by `reinit_as_native_fork_child`, consumed once by the syscall-return path.
static NATIVE_CHILD_SP: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub(crate) fn take_native_child_sp() -> Option<usize> {
    match NATIVE_CHILD_SP.swap(0, Ordering::Relaxed) {
        0 => None,
        sp => Some(sp),
    }
}

/// Decodes a raw Windows process exit code produced by [`encode_cross_process_exit_status`] back
/// into the Linux [`wait4`](Task::sys_wait4)-style status word the guest expects (the SAME
/// `(exit_code & 0xff) << 8` / `sig & 0x7f` encoding `sys_wait4` already uses for thread-based
/// children -- see that function's body). If `raw_exit_code` does not carry the marker (the
/// child never reached the encoding `ExitProcess` call -- e.g. it was killed by Windows itself,
/// or crashed inside the Windows loader before guest code ever ran), falls back to reporting it
/// as `WIFSIGNALED(SIGKILL)`: the child is definitely gone, and "killed" is a safe, conservative
/// approximation when the real Linux-specific cause cannot be recovered from a bare Windows exit
/// code.
pub(crate) fn decode_cross_process_wait_status(raw_exit_code: u32) -> i32 {
    const SIGKILL: i32 = 9;
    if raw_exit_code & CROSS_PROCESS_EXIT_MARKER_MASK != CROSS_PROCESS_EXIT_MARKER {
        return SIGKILL & 0x7f;
    }
    let low = (raw_exit_code & 0xff).cast_signed();
    if raw_exit_code & CROSS_PROCESS_EXIT_SIGNAL_FLAG != 0 {
        low & 0x7f
    } else {
        (low & 0xff) << 8
    }
}

impl<Platform: ShimPlatform> Process<Platform> {
    /// Creates a new process with the given initial thread and address space.
    ///
    /// `vforked` marks this process as created via `vfork()`: its `vfork_done` starts at `1`
    /// (pending) and the creating parent (see `do_clone`) blocks on it until this process's
    /// initial thread calls `execve` or exits. A plain `fork()`ed process passes `false` and its
    /// `vfork_done` starts already-cleared, so no caller ever blocks on it.
    fn new(
        pid: i32,
        remote: Arc<ThreadRemote<Platform>>,
        pm: Arc<line::mm::PageManager<Platform, { line::mm::linux::PAGE_SIZE }>>,
        vforked: bool,
        parent: Option<Weak<Process<Platform>>>,
        shared_pending: Arc<Mutex<Platform, super::signal::PendingSignals>>,
        exit_signal: Option<i32>,
    ) -> Self {
        let nr_threads = <Platform as line::platform::RawMutexProvider>::RawMutex::INIT;
        nr_threads.underlying_atomic().store(1, Ordering::Relaxed);
        let vfork_done = <Platform as line::platform::RawMutexProvider>::RawMutex::INIT;
        vfork_done
            .underlying_atomic()
            .store(u32::from(vforked), Ordering::Relaxed);
        Self {
            nr_threads,
            inner: Mutex::new(ProcessInner {
                exit_status: ExitStatus::Exit(0),
                group_exit: false,
                is_killing_other_threads: false,
                threads: BTreeMap::from_iter([(pid, remote)]),
            }),
            limits: ResourceLimits::default(),
            alarm_timer: Mutex::new(Alarm {
                handle: None,
                deadline: None,
                interval: None,
            }),
            pm: Mutex::new(pm),
            parent,
            children: Mutex::new(alloc::vec::Vec::new()),
            cross_process_children: Mutex::new(alloc::vec::Vec::new()),
            vfork_done,
            pgid: core::sync::atomic::AtomicI32::new(pid),
            xproc_slot: core::sync::atomic::AtomicU32::new(super::signal::xproc::NO_SLOT),
            sid: core::sync::atomic::AtomicI32::new(pid),
            shared_pending,
            exit_signal,
            seccomp: super::seccomp::SeccompState::new(),
        }
    }

    /// Registers `child` as a child of this process, exactly as `do_clone`'s process-clone
    /// branch does. Test-only: production code goes through `do_clone` itself, which has
    /// several other steps (rlimit inheritance, register/TLS translation) around this single
    /// step that a real fork() needs but a test constructing a minimal process family for
    /// signal-delivery testing doesn't.
    #[cfg(test)]
    pub(crate) fn add_child_for_test(&self, pid: i32, child: Arc<Process<Platform>>) {
        self.children.lock().push((pid, child));
    }

    /// Returns every live child of this process whose *own* current `pgid` equals `group` --
    /// used by `do_kill`'s group-directed case (`kill(0|-1|-pgid, sig)`) to reach children that
    /// have been moved into the caller's process group (e.g. via `setpgid()`, the standard
    /// shell-job-control/process-supervisor pattern of putting a whole spawned pipeline into one
    /// group), not just the caller itself.
    pub(crate) fn children_in_group(
        &self,
        group: i32,
    ) -> alloc::vec::Vec<(i32, Arc<Process<Platform>>)> {
        self.children
            .lock()
            .iter()
            .filter(|(_, child)| child.pgid.load(Ordering::Relaxed) == group)
            .map(|(pid, child)| (*pid, child.clone()))
            .collect()
    }

    /// Registers `handle` as a cross-process `fork()` child of this process (see
    /// `cross_process_children`'s doc comment) -- the cross-process analogue of pushing into
    /// `children`, used by a future `do_clone` cross-process spawn path instead of that push
    /// whenever the new child is a genuinely separate OS process rather than a same-process
    /// thread.
    pub(crate) fn register_cross_process_child(
        &self,
        pid: i32,
        handle: line::platform::CrossProcessChildHandle,
    ) {
        self.cross_process_children.lock().push((pid, handle));
    }

    /// Returns the registered [`line::platform::CrossProcessChildHandle`] for cross-process
    /// child `pid`, if this process has one -- used by `sys_wait4` to route a wait for such a
    /// child through the real-OS-process wait path instead of reading `children` directly.
    pub(crate) fn find_cross_process_child(
        &self,
        pid: i32,
    ) -> Option<line::platform::CrossProcessChildHandle> {
        self.cross_process_children
            .lock()
            .iter()
            .find(|(child_pid, _)| *child_pid == pid)
            .map(|(_, handle)| *handle)
    }

    /// Removes cross-process child `pid` from the registry -- called by `sys_wait4` once that
    /// child has been successfully reaped, mirroring `children`'s own "removed after
    /// successfully waited-for" discipline (Linux does not let you wait for the same child
    /// twice).
    pub(crate) fn reap_cross_process_child(&self, pid: i32) {
        self.cross_process_children
            .lock()
            .retain(|(p, _)| *p != pid);
        // NOTE: does NOT release a `live_cross_process_fork_children` admission-control slot here
        // -- `Process` deliberately has no `GlobalState`/`self.global` access of its own (every
        // other field on this struct follows the same isolation; see e.g. `cross_process_children`
        // field's own doc comment on why a cross-process child cannot share an `Arc<GlobalState>`
        // in the first place). `Task::sys_wait4`, which alone calls this method and already has
        // `self.global`, calls `Task::release_cross_process_fork_slot` itself right alongside each
        // call to this function instead -- see `reserve_cross_process_fork_slot`'s doc comment
        // (on `Task`, not here) for the full mechanism.
    }

    /// Returns the live child `Process` with pid `pid`, if this process has one (see
    /// `children`'s doc comment) -- `do_kill`'s fallback for a local child the cross-process
    /// registry could not hold (registry disabled on this platform, or full).
    pub(crate) fn find_child(&self, pid: i32) -> Option<Arc<Process<Platform>>> {
        self.children
            .lock()
            .iter()
            .find(|(child_pid, _)| *child_pid == pid)
            .map(|(_, child)| child.clone())
    }

    /// Returns this process's parent `Process`, if it is still live (its `Arc` not yet fully
    /// dropped -- i.e. the parent process has not both exited *and* been reaped). `None` for the
    /// bootstrap process (no parent at all) or once the parent is fully gone.
    ///
    /// Used by `Task::prepare_for_exit` to find the reparent target for this process's own
    /// orphaned children; the caller falls back to the shim's bootstrap process when this returns
    /// `None`, approximating real Linux's "reparent to the nearest live ancestor, or PID 1"
    /// behavior. This is a single-hop lookup rather than a full chain walk: once a `Process`'s
    /// `Arc` is fully dropped, its own `parent` field is gone with it, so there is nothing further
    /// to walk through -- the bootstrap fallback covers that case directly instead.
    fn live_parent(&self) -> Option<Arc<Process<Platform>>> {
        self.parent.as_ref()?.upgrade()
    }

    /// Blocks the calling thread until this process's initial thread calls `execve` or exits.
    /// Used by a `vfork()`-ing parent (see `do_clone`) to implement `vfork()`'s POSIX-mandated
    /// parent suspension. Returns immediately (no-op) for a plain `fork()`ed process, whose
    /// `vfork_done` starts already-cleared.
    pub(crate) fn wait_for_vfork_done(&self) {
        loop {
            let v = self.vfork_done.underlying_atomic().load(Ordering::Acquire);
            if v == 0 {
                break;
            }
            let _ = self.vfork_done.block(v);
        }
    }

    /// Marks this (vforked) process's initial thread as having called `execve` or exited,
    /// waking any parent blocked in [`Self::wait_for_vfork_done`]. Idempotent -- safe to call
    /// from both the `execve` and (if `execve` never happens) `exit`/`exit_group` paths.
    fn signal_vfork_done(&self) {
        if self
            .vfork_done
            .underlying_atomic()
            .swap(0, Ordering::Release)
            != 0
        {
            self.vfork_done.wake_all();
        }
    }

    /// Returns a clone of this process's current address-space handle. Cheap (a lock + `Arc`
    /// clone) -- the overwhelmingly common case is an uncontended lock, since only a
    /// `CLONE_VFORK` child transiently shares this `Mutex`'s contents with a live parent, and
    /// only [`Self::detach_pm_for_vfork_execve`] ever writes to it.
    pub(crate) fn pm(
        &self,
    ) -> Arc<line::mm::PageManager<Platform, { line::mm::linux::PAGE_SIZE }>> {
        Arc::clone(&self.pm.lock())
    }

    /// If this process is still a `CLONE_VFORK` child sharing its `Arc<PageManager>` with a live
    /// parent (i.e. [`Self::vfork_done`]'s underlying flag is still set -- see
    /// [`Self::wait_for_vfork_done`]'s doc comment), atomically swaps in a BRAND NEW, empty
    /// `PageManager`, detaching this process from the shared address space before returning the
    /// OLD (still-shared) `Arc`. A no-op returning `None` for a plain `fork()`ed or
    /// already-detached process (the overwhelmingly common case).
    ///
    /// Called at the very start of `sys_execve`'s point-of-no-return section, strictly BEFORE
    /// anything reads or mutates the process's address space (`release_memory`, then the new
    /// ELF's own mapping calls) -- this is what makes `CLONE_VM`-style vfork sharing safe despite
    /// `execve`'s existing code having no fresh-`PageManager`-swap step of its own: by the time
    /// `release_memory`/`ElfLoader::load` run, `self.pm()` already returns a fresh, empty
    /// `PageManager` that shares nothing with the parent, so neither call can ever touch the
    /// parent's live memory -- matching real Linux's own `execve` semantics (always a brand-new
    /// address space, whether or not the calling process arrived via `vfork()`). The parent's own
    /// `Arc<PageManager>` (still held via ITS `Process.pm`, untouched by this swap) remains fully
    /// valid and exclusively its own once this returns, exactly as if the two processes had never
    /// shared anything at all.
    pub(crate) fn detach_pm_for_vfork_execve(
        &self,
        line: &line::Line<Platform>,
    ) -> Option<Arc<line::mm::PageManager<Platform, { line::mm::linux::PAGE_SIZE }>>> {
        if self.vfork_done.underlying_atomic().load(Ordering::Acquire) == 0 {
            return None;
        }
        let mut guard = self.pm.lock();
        // The OLD `PageManager` is still the SAME shared, live address space the parent is
        // blocked in the middle of using -- read what it currently tracks BEFORE swapping it out,
        // so the fresh replacement can be seeded with those ranges as foreign/do-not-touch rather
        // than starting blind. See `PageManager::new_for_vfork_execve_detach`'s doc comment for
        // the full bug this closes.
        //
        // ONLY non-empty-flags entries -- i.e. real guest mappings the parent (or one of ITS OWN
        // ancestors, transitively, since `tracked_regions()` already includes whatever an earlier
        // `detach_pm_for_vfork_execve` seeded) actually owns. An empty-flags entry is the
        // parent's own inherited `Vmem::new`/`reserved_pages()` placeholder -- foreign-but-
        // genuinely-stealable by design (`insert_mapping`'s own `Replace`-mode comment: a real
        // `MAP_FIXED` load, e.g. `cc1`'s classic non-PIE `0x400000` base, is legitimately allowed
        // to land there). Carrying it forward as `VM_FOREIGN_LIVE_NEVER_REPLACE` would wrongly
        // upgrade "stealable" to "never touch" and break exactly that case -- confirmed live: with
        // an early, unfiltered version of this fix, `cc1` (forked transitively under `xrdb`'s own
        // `cpp` invocation) started failing `execve` with `LoadError(Map(Errno(ENOMEM)))` because
        // its `0x400000` load collided with a `VM_FOREIGN_LIVE_NEVER_REPLACE` entry that was really
        // just carrying forward `Vmem::new`'s own placeholder, not real parent memory. The child's
        // own fresh `Vmem::new` (inside `new_for_vfork_execve_detach`) already re-derives its own
        // copy of those placeholders from `reserved_pages()` directly, so nothing is lost by
        // excluding them here.
        let parent_occupied: alloc::vec::Vec<core::ops::Range<usize>> = guard
            .tracked_regions()
            .into_iter()
            .filter(|(_range, flags, _is_file_backed)| *flags != 0)
            .map(|(range, _flags, _is_file_backed)| range)
            .collect();
        let old = core::mem::replace(
            &mut *guard,
            Arc::new(line::mm::PageManager::new_for_vfork_execve_detach(
                line,
                parent_occupied.into_iter(),
            )),
        );
        Some(old)
    }

    /// Returns the current number of threads in this process.
    pub fn nr_threads(&self) -> u32 {
        self.nr_threads.underlying_atomic().load(Ordering::Relaxed)
    }

    /// Waits for all threads in this process to exit, returning the exit code.
    pub fn wait_for_exit(&self) -> ExitStatus {
        line_util_log::debug!("DIAG wait_for_exit: entry");
        loop {
            let n = self.nr_threads.underlying_atomic().load(Ordering::Acquire);
            line_util_log::debug!(n:% = n; "DIAG wait_for_exit: loaded n");
            if n == 0 {
                break;
            }
            let _ = self.nr_threads.block(n);
            line_util_log::debug!("DIAG wait_for_exit: woke from block");
        }
        line_util_log::debug!("DIAG wait_for_exit: loop done");
        self.inner.lock().exit_status
    }

    /// Interrupts every currently-live thread in this process, causing each to re-evaluate its
    /// wait condition (e.g. pick up a newly pushed pending signal, see `has_pending_signals`) at
    /// its next opportunity. Used by `do_kill`'s remote-child case, after pushing a signal into
    /// this process's own `shared_pending`, to actually wake it up -- mirroring the exact
    /// collect-then-interrupt pattern `exit_group`/`kill_other_threads` already use for
    /// same-process delivery. See `exit_group`'s doc comment on why `interrupt()` must never be
    /// called while still holding `inner` (it can OS-suspend the target thread directly).
    ///
    /// A no-op if every thread has already exited (e.g. the target is a zombie awaiting `wait4`)
    /// -- the pushed signal simply sits unconsumed in `shared_pending` until this `Process` is
    /// eventually dropped, matching real Linux's `kill()` on a zombie: it succeeds but delivers
    /// to nothing.
    pub(crate) fn wake_waiting_threads(&self) {
        let remotes: alloc::vec::Vec<_> = self.inner.lock().threads.values().cloned().collect();
        for thread in remotes {
            thread.wake_if_waiting();
        }
    }

    pub(crate) fn interrupt_all_threads(&self) {
        let remotes: alloc::vec::Vec<_> = self.inner.lock().threads.values().cloned().collect();
        for thread in remotes {
            thread.interrupt();
        }
    }

    /// The ids of this process's live threads, ascending.
    pub(crate) fn tids(&self) -> alloc::vec::Vec<i32> {
        self.inner.lock().threads.keys().copied().collect()
    }

    /// Whether `tid` is a live thread of this process.
    pub(crate) fn has_thread(&self, tid: i32) -> bool {
        self.inner.lock().threads.contains_key(&tid)
    }

    /// Interrupts exactly one live thread of this process by `tid` (a no-op if that `tid` isn't a
    /// currently-live thread of this process), causing it to re-evaluate its wait condition at
    /// its next opportunity -- same purpose and same "never call `interrupt()` while still
    /// holding `inner`" contract as [`Self::interrupt_all_threads`], just targeted at one thread
    /// instead of all of them. See `do_kill`'s same-process-remote-`tid` case (lost-wakeup
    /// investigation, sub-session 37) for why this exists: `tkill(tid, sig)`/`tgkill(pid, tid,
    /// sig)` are POSIX's *only* way to signal one specific thread of a multi-threaded process
    /// (unlike `kill(pid, sig)`, which may land on any thread) -- glibc/musl's NPTL uses this
    /// exact primitive internally for cross-thread synchronization handshakes (e.g. dlopen's
    /// TLS-update quiesce signal, `SIGRTMIN`/signal 34), sent fire-and-forget with the return
    /// value never checked. Before this existed, `do_kill` rejected every remote-`tid` call
    /// outright with `ESRCH` (there was no way to deliver to one specific sibling thread's own
    /// pending-signal queue at all -- only `shared_pending`, process-wide), which glibc's internal
    /// call sites don't check for, so the signal was silently and permanently dropped. Confirmed
    /// live as the root cause of a real, reproduced `xfce4-about`/GTK deadlock: the target thread
    /// never received the signal it was fire-and-forget-`tkill`'d, so it never ran whatever
    /// handler/acknowledgment code the sender was then unconditionally `futex`-waiting on, wedging
    /// both threads forever.
    /// Returns whether `tid` was a currently-live thread of this process (i.e. whether there was
    /// anything to interrupt) -- `do_kill`'s same-process-remote-`tid` case uses this to return a
    /// real `ESRCH` for a genuinely nonexistent/already-exited tid, matching real Linux's
    /// `tkill`/`tgkill` behavior, rather than reporting false success.
    pub(crate) fn interrupt_thread(&self, tid: i32) -> bool {
        let remote = self.inner.lock().threads.get(&tid).cloned();
        let found = remote.is_some();
        if let Some(thread) = remote {
            thread.interrupt();
        }
        found
    }

    /// Returns the exit code if all threads in this process have already exited, without
    /// blocking. Used by `wait4(WNOHANG)`.
    pub fn try_wait_for_exit(&self) -> Option<ExitStatus> {
        if self.nr_threads.underlying_atomic().load(Ordering::Acquire) == 0 {
            Some(self.inner.lock().exit_status)
        } else {
            None
        }
    }

    /// Attaches a new thread to this process, returning a new remote state for
    /// the thread.
    fn attach_thread(&self, tid: i32) -> Option<Arc<ThreadRemote<Platform>>> {
        // Allocate outside the lock.
        let remote = Arc::new(ThreadRemote::new());
        let mut inner = self.inner.lock();
        if inner.group_exit || inner.is_killing_other_threads {
            return None;
        }
        let old_thread = inner.threads.insert(tid, remote.clone());
        assert!(old_thread.is_none(), "thread ID {tid} already exists");
        let nr_threads = self.nr_threads.underlying_atomic();
        nr_threads.store(nr_threads.load(Ordering::Relaxed) + 1, Ordering::Release);
        Some(remote)
    }

    /// Detaches a thread from this process, WITHOUT waking any `wait4`/`wait_for_exit` waiters
    /// yet. Returns `(notify, process_exited)`: `process_exited` is `true` if this was the
    /// process's last thread (i.e. the whole process has now exited); `notify` indicates whether
    /// [`Self::notify_detached`] must be called once the caller is ready to publish that fact.
    ///
    /// Split from the actual wake-up (`notify_detached`) so that callers who need to perform
    /// process-exit teardown that other processes can observe -- most importantly, releasing this
    /// process's fds (see `close_all_fds_on_process_exit`'s doc comment) -- can do so BEFORE any
    /// `wait4()`-blocked parent is woken and allowed to proceed as though the child were fully
    /// dead. Real Linux's `do_exit()` releases a process's files (`exit_files`) before it becomes
    /// reapable by `wait4()`/appears as a zombie to `release_task()`, so a parent's `wait4()`
    /// returning is always ordered-after every peer (e.g. a pipe reader on the other end of a
    /// closed fd) observing that release. Calling `detach_thread` and waking waiters as a single
    /// atomic step breaks that ordering: a parent's `wait4()` could return (and the shell proceed
    /// to, e.g., read from a pipe expecting EOF, or simply believe the whole pipeline is now fully
    /// quiescent) before this process's fds have actually been released, exposing a shim-only
    /// observable-timing divergence from real Linux on exactly this path.
    ///
    /// # Panics
    /// Panics if the thread ID does not exist in this process.
    fn detach_thread(&self, tid: i32) -> (bool, bool) {
        let data;
        let (notify, process_exited) = {
            let mut inner = self.inner.lock();
            data = inner.threads.remove(&tid);
            assert!(data.is_some());

            let nr_threads = self.nr_threads.underlying_atomic();
            let n = nr_threads.load(Ordering::Relaxed);
            let new_count = n.checked_sub(1).expect("decrementing from zero threads");
            nr_threads.store(new_count, Ordering::Release);
            line_util_log::debug!(
                tid:% = tid,
                new_count:% = new_count,
                is_killing_other_threads:% = inner.is_killing_other_threads;
                "detach_thread: decremented nr_threads"
            );
            if new_count == 0 {
                assert!(inner.threads.is_empty());
                // The last thread exited. Prevent new threads.
                inner.group_exit = true;
                // Cover the case of a vfork()'d process exiting without ever calling execve --
                // otherwise a parent blocked in `wait_for_vfork_done` would hang forever. A
                // no-op if `signal_vfork_done` already ran from a successful `execve`.
                self.signal_vfork_done();
            }

            // Notify waiters if this is the last thread of the process
            // (`wait_for_exit`) or if this is the last thread being killed
            // during an exec (`kill_other_threads`).
            (
                new_count == 0 || (new_count == 1 && inner.is_killing_other_threads),
                new_count == 0,
            )
        };
        line_util_log::debug!(tid:% = tid, notify:% = notify, process_exited:% = process_exited; "detach_thread: notify decision");
        (notify, process_exited)
    }

    /// Wakes any `wait4`/`wait_for_exit` waiters previously deferred by [`Self::detach_thread`].
    /// Must only be called with the `notify` value that call returned, after any process-exit
    /// teardown (fd release, etc.) that must be externally observable before waiters proceed has
    /// completed -- see `detach_thread`'s doc comment for why the split exists.
    fn notify_detached(&self) {
        self.nr_threads.wake_all();
    }

    /// Takes and returns every remaining (not-yet-waited-for) child of this process, leaving its
    /// own child list empty.
    ///
    /// Used by `Task::prepare_for_exit` to reparent this process's children elsewhere once this
    /// process itself has fully exited -- see that function's doc comment for why this is
    /// necessary.
    fn take_children(&self) -> alloc::vec::Vec<ChildEntry<Platform>> {
        core::mem::take(&mut *self.children.lock())
    }

    /// Appends `orphans` to this process's child list, so a later `wait4(-1, ...)`/`wait4(pid,
    /// ...)` from this process can reap them.
    ///
    /// Used by `Task::prepare_for_exit` to reparent an exiting process's still-running children
    /// onto the shim's bootstrap (PID-1-equivalent) process -- see that function's doc comment.
    fn adopt_children(&self, orphans: alloc::vec::Vec<ChildEntry<Platform>>) {
        if orphans.is_empty() {
            return;
        }
        self.children.lock().extend(orphans);
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    /// Updates the process exit status for a thread exit.
    fn exit_thread(&self, code: i8) {
        line_util_log::debug!(tid:% = self.tid.get(), code:% = code; "sys_exit: exit_thread entry");
        let thread = self.thread.borrow();
        let mut inner = thread.process.inner.lock();
        if self.is_exiting() {
            line_util_log::debug!(tid:% = self.tid.get(); "sys_exit: already exiting, no-op");
            return;
        }
        inner.exit_status = ExitStatus::Exit(code);
        self.thread
            .borrow()
            .remote
            .is_exiting
            .store(true, Ordering::Relaxed);
        line_util_log::debug!(tid:% = self.tid.get(); "sys_exit: is_exiting set, thread will unwind to prepare_for_exit");
    }

    /// Updates the process exit status for a group exit and signals all threads
    /// to exit.
    pub(crate) fn exit_group(&self, status: ExitStatus) {
        line_util_log::debug!(tid:% = self.tid.get(), status:? = status; "sys_exit_group: entry");
        // Mark every thread as exiting, and collect their remotes, while holding `inner` --
        // but do NOT call `interrupt()` (below) while still holding it.
        //
        // `ThreadRemote::interrupt`/`ThreadHandle::interrupt` can call the platform's
        // `SuspendThread` (Windows) directly on another live thread (see
        // `line::event::wait::ThreadHandle::interrupt` and its platform-level
        // `interrupt_thread`/VEH counterpart) -- an OS-level thread-suspend primitive that has
        // no notion of "don't suspend while a Rust-level lock is held" by the *target* thread.
        // If any other thread in this process is concurrently trying to acquire this same
        // `inner` lock (e.g. another thread racing through its own `exit_thread`/`detach_thread`,
        // or `attach_thread` for a just-`clone()`d sibling), holding `inner` across the whole
        // interrupt loop serializes that thread's progress behind this loop for no reason, and
        // -- worse -- widens the window in which a suspended thread can be frozen while it
        // legitimately needs this exact lock to make forward progress once resumed, needlessly
        // extending how long shutdown can appear stalled. This mirrors the exact class of bug
        // fixed in `write_to_raw_handle`'s doc comment (`line_platform_windows_userland`):
        // never hold a Rust-level lock across a call that can suspend another thread. Collecting
        // the remotes first and interrupting after dropping the lock removes that coupling
        // entirely, matching how a real kernel's `do_group_exit` never needs to hold a
        // process-wide lock while signaling sibling threads.
        let remotes: alloc::vec::Vec<_> = {
            let thread = self.thread.borrow();
            let mut inner = thread.process.inner.lock();
            if self.is_exiting() {
                return;
            }
            // A group exit has already been recorded for this process -- by a sibling thread that
            // won the race into this function, or by an earlier `exit_group` from this very thread
            // (e.g. one reached through signal delivery). There is nothing left for this call to
            // do, and real Linux's `do_group_exit` is idempotent the same way. Marking this thread
            // exiting too covers the one case the `is_exiting()` check above does not: a thread
            // that is no longer in `inner.threads` (already detached) was never covered by the
            // `is_exiting` sweep below, so without this it would keep running guest code inside a
            // process whose exit status is already set. Never `assert!` here -- a panic on this
            // path (reachable from the `exit_group` syscall and from signal delivery) kills the
            // host runner, i.e. the entire guest session.
            if inner.group_exit {
                thread.remote.is_exiting.store(true, Ordering::Relaxed);
                return;
            }
            inner.exit_status = status;
            inner.group_exit = true;
            // Widens `detach_thread`'s own `notify` condition to also fire at `new_count == 1`
            // (not just `0`), exactly as `kill_other_threads` already relies on -- see this
            // function's own wait loop below for why `exit_group` now needs that same wake.
            inner.is_killing_other_threads = true;
            // Every thread (including the caller) must be marked exiting so no other syscall
            // path treats this process as still alive, but `remotes` (below) must EXCLUDE the
            // caller -- mirroring `kill_other_threads`'s own `tid != self.tid.get()` filter. Calling
            // `ThreadHandle::interrupt` (an OS-level `SuspendThread`-based primitive) ON THE
            // CALLING THREAD ITSELF is unsafe: a thread cannot cleanly suspend itself this way,
            // and doing so was confirmed live to crash the whole process with an uncaught
            // exception (`KERNELBASE.dll`, `0xE06D7363`) rather than the guest-visible signal
            // (e.g. a genuine `SIGSEGV`) this function was actually trying to report -- reliably
            // reproduced via `npx --version`'s heavier, multi-threaded startup, where the
            // crashing thread's own `exit_group` (called from signal delivery, not a normal
            // `exit_group` syscall) included itself in the interrupt loop.
            for thread in inner.threads.values() {
                thread.is_exiting.store(true, Ordering::Relaxed);
            }
            inner
                .threads
                .iter()
                .filter(|&(&tid, _)| tid != self.tid.get())
                .map(|(_, thread)| thread.clone())
                .collect()
        };
        line_util_log::debug!(
            tid:% = self.tid.get(),
            n_remotes:% = remotes.len();
            "sys_exit_group: interrupting sibling threads"
        );
        for thread in remotes {
            thread.interrupt();
        }
        line_util_log::debug!(tid:% = self.tid.get(); "sys_exit_group: done interrupting siblings");
        // Wait for every interrupted sibling to actually finish exiting (their own
        // `sys_exit`/`Task::drop` unwind all the way through `Task::prepare_for_exit`) before
        // returning -- mirroring `kill_other_threads`'s own identical wait loop below, which
        // exists for exactly the same reason (see its doc comment). Without this, the caller
        // (`sys_exit_group`) unwinds straight into ITS OWN `prepare_for_exit` immediately after
        // this function returns, and if this happens to be the thread whose `detach_thread` call
        // observes `nr_threads` reaching zero first, it proceeds to
        // `close_all_fds_on_process_exit` -- reading and mutating the process's shared
        // `FilesState` -- while an interrupted sibling is STILL concurrently mid-unwind through
        // its own `prepare_for_exit`, racing on the same shared state. Confirmed live via
        // `LINE_LOG=debug` against a trivial `node -e "console.log(...); setImmediate(() =>
        // process.exit(0))"`: `sys_exit_group`'s own trace line ("done interrupting siblings")
        // was immediately followed by TWO DIFFERENT threads' `prepare_for_exit: entry` lines
        // essentially simultaneously, with no ordering between them -- exactly this race, and the
        // process hung forever immediately afterward with no further log output at all.
        loop {
            let n = self
                .thread
                .borrow()
                .process
                .nr_threads
                .underlying_atomic()
                .load(Ordering::Acquire);
            if n <= 1 {
                break;
            }
            let _ = self.thread.borrow().process.nr_threads.block(n);
        }
    }

    /// Kills all other threads in the process, waiting for them to exit.
    ///
    /// Returns false if this thread is already exiting.
    #[must_use]
    fn kill_other_threads(&self) -> bool {
        // See `exit_group`'s doc comment on why `interrupt()` must never be called while
        // holding `inner`: collect the other threads' remotes first, mark
        // `is_killing_other_threads` and release the lock, then interrupt them afterward.
        let remotes: alloc::vec::Vec<_> = {
            let thread = self.thread.borrow();
            let mut inner = thread.process.inner.lock();
            if self.is_exiting() {
                return false;
            }
            let remotes = inner
                .threads
                .iter()
                .filter(|&(&tid, _)| tid != self.tid.get())
                .map(|(_, thread)| thread.clone())
                .collect::<alloc::vec::Vec<_>>();
            for thread in &remotes {
                thread.is_exiting.store(true, Ordering::Relaxed);
            }
            assert!(!inner.is_killing_other_threads);
            inner.is_killing_other_threads = true;
            remotes
        };
        line_util_log::debug!(
            tid:% = self.tid.get(),
            n_remotes:% = remotes.len();
            "kill_other_threads: interrupting siblings"
        );
        for thread in &remotes {
            thread.interrupt();
        }
        // Wait for other threads to exit.
        loop {
            let n = self
                .thread
                .borrow()
                .process
                .nr_threads
                .underlying_atomic()
                .load(Ordering::Acquire);
            line_util_log::debug!(tid:% = self.tid.get(), n:% = n; "kill_other_threads: nr_threads check");
            if n == 1 {
                break;
            }
            let _ = self.thread.borrow().process.nr_threads.block(n);
        }
        self.thread
            .borrow()
            .process
            .inner
            .lock()
            .is_killing_other_threads = false;
        line_util_log::debug!(tid:% = self.tid.get(); "kill_other_threads: done");
        true
    }

    /// Returns true if the task is exiting and should not continue running
    /// guest code.
    pub fn is_exiting(&self) -> bool {
        self.thread
            .borrow()
            .remote
            .is_exiting
            .load(Ordering::Relaxed)
    }
}

#[derive(Default)]
enum ThreadInitState {
    #[default]
    None,
    NewProcess(crate::loader::elf::ElfLoadInfo),
    NewThread {
        stack: Option<usize>,
        tls: Option<ThreadLocalDescriptor>,
        set_child_tid: Option<UserPtrMut<i32>>,
    },
    /// `fork()`/`vfork()`: the child resumes execution as if it were the parent returning from
    /// the same `clone()` syscall, with an identical register state except `rax` (the syscall
    /// return value), which is 0 in the child (vs. the child's pid in the parent).
    ///
    /// Also carries the parent's `FsBase` (the platform's per-host-thread FS-segment-base
    /// register, which backs the guest's TLS pointer): a `fork()`-created child runs on a
    /// brand-new host thread, whose FS base starts unset, but the guest process's TLS block
    /// (set up by libc at process startup, well before this `fork()` call) lives at a fixed
    /// guest address that both parent and child must keep dereferencing identically -- without
    /// explicitly propagating it here, the child's first guest instruction that touches `%fs`
    /// (which libc's own post-`clone()` return path does immediately, e.g. to check TLS-stored
    /// cancellation/errno state) dereferences FS base 0 and faults.
    ///
    /// Also carries the `fork()` address-space relocation map, so the platform can verify the
    /// child's post-`fork()` execution against it (detecting stale, untranslated pointers into
    /// the parent's address space before they silently corrupt the still-running parent). See
    /// [`line::platform::ForkChildVerificationProvider`].
    ForkedChild(
        Box<line_common_linux::PtRegs>,
        usize,
        alloc::sync::Arc<line::mm::AddressRelocations>,
        Option<UserPtrMut<i32>>,
    ),
}

#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub(crate) const TASK_STATE_SHIM_FD: i32 = i32::MAX;

#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
static SOURCE_BRIDGES: spin::Mutex<alloc::vec::Vec<(usize, u64)>> =
    spin::Mutex::new(alloc::vec::Vec::new());
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
static NEXT_SOURCE_BRIDGE_SEQUENCE: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(1);

#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
struct SourceBridgeRegistration {
    end_identity: usize,
    sequence: u64,
}

impl SourceBridgeRegistration {
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    fn new(end_identity: usize) -> Self {
        let sequence = NEXT_SOURCE_BRIDGE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        SOURCE_BRIDGES.lock().push((end_identity, sequence));
        Self {
            end_identity,
            sequence,
        }
    }

    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    fn effective_owners(&self, raw_owners: usize) -> usize {
        let bridges = SOURCE_BRIDGES.lock();
        let siblings = bridges
            .iter()
            .filter(|(identity, _)| *identity == self.end_identity);
        let (count, newest) = siblings.fold((0usize, 0u64), |(count, newest), (_, sequence)| {
            (count + 1, newest.max(*sequence))
        });
        if newest == self.sequence {
            raw_owners.saturating_sub(count.saturating_sub(1)).max(1)
        } else {
            raw_owners.max(2)
        }
    }
}

impl Drop for SourceBridgeRegistration {
    fn drop(&mut self) {
        let mut bridges = SOURCE_BRIDGES.lock();
        if let Some(position) = bridges
            .iter()
            .position(|entry| *entry == (self.end_identity, self.sequence))
        {
            bridges.swap_remove(position);
        }
    }
}
/// One extent of an id map: `count` consecutive ids starting at `inner` inside a user namespace
/// are the ids starting at `outer` as the kernel (and every enclosing namespace) knows them.
#[derive(Clone, Copy)]
pub(crate) struct IdExtent {
    inner: u32,
    outer: u32,
    count: u32,
}

/// What an id with no mapping into the caller's user namespace reads back as
/// (`/proc/sys/kernel/overflowuid`, `overflowgid`).
const OVERFLOW_ID: u32 = 65534;

/// Parses the content of `/proc/self/{uid_map,gid_map}`: whitespace-separated
/// `inner outer count` triples, as the kernel accepts them.
fn parse_id_extents(buf: &[u8]) -> Option<alloc::vec::Vec<IdExtent>> {
    let text = core::str::from_utf8(buf).ok()?;
    let mut extents = alloc::vec::Vec::new();
    let mut numbers = text.split_whitespace();
    while let Some(inner) = numbers.next() {
        let (outer, count) = (numbers.next()?, numbers.next()?);
        let (inner, outer, count) = (
            inner.parse::<u32>().ok()?,
            outer.parse::<u32>().ok()?,
            count.parse::<u32>().ok()?,
        );
        if count == 0 || inner.checked_add(count).is_none() || outer.checked_add(count).is_none() {
            return None;
        }
        extents.push(IdExtent {
            inner,
            outer,
            count,
        });
    }
    Some(extents)
}

/// `None` (the initial namespace) encodes as `-`; a user namespace encodes as `;`-joined
/// `inner.outer.count` extents, empty when nothing is mapped yet.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
fn encode_id_map(map: Option<&alloc::vec::Vec<IdExtent>>) -> alloc::string::String {
    let Some(extents) = map else {
        return alloc::string::String::from("-");
    };
    let encoded: alloc::vec::Vec<alloc::string::String> = extents
        .iter()
        .map(|extent| alloc::format!("{}.{}.{}", extent.inner, extent.outer, extent.count))
        .collect();
    encoded.join(";")
}

// `None` (malformed), `Some(None)` (initial namespace) and `Some(Some(..))` are distinct states.
#[allow(clippy::option_option)]
fn decode_id_map(field: &str) -> Option<Option<alloc::vec::Vec<IdExtent>>> {
    if field == "-" {
        return Some(None);
    }
    if field.is_empty() {
        return Some(Some(alloc::vec::Vec::new()));
    }
    let mut extents = alloc::vec::Vec::new();
    for extent in field.split(';') {
        let mut numbers = extent.split('.');
        let (inner, outer, count) = (numbers.next()?, numbers.next()?, numbers.next()?);
        if numbers.next().is_some() {
            return None;
        }
        extents.push(IdExtent {
            inner: inner.parse().ok()?,
            outer: outer.parse().ok()?,
            count: count.parse().ok()?,
        });
    }
    Some(Some(extents))
}

/// Credentials of a process: real/effective/saved/filesystem user and group ids, supplementary
/// groups, capability sets and the nice value.
///
/// An immutable snapshot held in an `Arc` per task: `setuid(2)`-family calls build a changed copy
/// and install it with `Task::set_creds`, and a `fork()` child inherits the parent's snapshot.
#[derive(Clone)]
pub(crate) struct Credentials {
    pub uid: u32,
    pub euid: u32,
    pub suid: u32,
    pub gid: u32,
    pub egid: u32,
    pub sgid: u32,
    pub fsuid: u32,
    pub fsgid: u32,
    pub groups: alloc::vec::Vec<u32>,
    /// Translation between the ids this task sees and the ids the kernel -- the file system, and
    /// every enclosing namespace -- knows them by. `None` is the initial namespace, where every
    /// id maps to itself; `Some` is a user namespace, and an EMPTY one (a namespace created but
    /// not mapped yet) maps nothing, so every id reads back as [`OVERFLOW_ID`].
    ///
    /// Guest-visible getters translate kernel ids to inner ids; everything that decides access
    /// uses the kernel id, which is what stops `unshare -Ur` from granting real root.
    pub uid_map: Option<alloc::vec::Vec<IdExtent>>,
    pub gid_map: Option<alloc::vec::Vec<IdExtent>>,
    /// `/proc/self/setgroups` was written with `deny`, which is what lets a task with no
    /// `CAP_SETGID` in the parent namespace map its own gid.
    pub setgroups_denied: bool,
    /// Whether the caller holds `CAP_SETUID`/`CAP_SETGID` in the namespace ENCLOSING the one it is
    /// in -- the capability the kernel checks before letting someone map an id that is not their
    /// own. In the initial namespace that means root; the owner of a user namespace always holds
    /// every capability INSIDE it, but that is not what this records, which is what stops
    /// `unshare -Ur` from mapping -- and so owning -- anyone else's id.
    pub setuid_in_parent_ns: bool,
    /// Effective, permitted and inheritable capability sets (bit N = capability N).
    pub cap_eff: u64,
    pub cap_perm: u64,
    pub cap_inh: u64,
    /// `PR_SET_KEEPCAPS`: root dropping its uids keeps the permitted set (as `setpriv` and
    /// `gosu`-style tools rely on).
    pub keep_caps: u32,
    pub secure_bits: u32,
    pub nice: i32,
}

/// Every capability the kernel defines (0..=40).
const CAP_FULL: u64 = (1 << 41) - 1;
const CAP_SETUID_BIT: u64 = 1 << 7;

impl Credentials {
    // `uid`/`euid` and `gid`/`egid` mirror the kernel's real/effective naming on purpose.
    #[allow(clippy::similar_names)]
    pub(crate) fn new(uid: u32, euid: u32, gid: u32, egid: u32) -> Self {
        line::fs::ident::set(euid, egid);
        Self {
            uid,
            euid,
            suid: euid,
            gid,
            egid,
            sgid: egid,
            fsuid: euid,
            fsgid: egid,
            groups: alloc::vec![gid],
            uid_map: None,
            gid_map: None,
            setgroups_denied: false,
            setuid_in_parent_ns: euid == 0,
            cap_eff: if euid == 0 { CAP_FULL } else { 0 },
            cap_perm: if euid == 0 { CAP_FULL } else { 0 },
            cap_inh: 0,
            keep_caps: 0,
            secure_bits: 0,
            nice: 0,
        }
    }

    /// Whether the caller may change ids and groups freely: root, or a task that kept
    /// `CAP_SETUID` in its permitted set across a uid drop (`PR_SET_KEEPCAPS`).
    pub(crate) fn is_privileged(&self) -> bool {
        self.euid == 0 || self.cap_perm & CAP_SETUID_BIT != 0
    }

    /// What a kernel id (`self.uid` and friends, ids as every namespace enclosing this one knows
    /// them) reads back as INSIDE this namespace: [`OVERFLOW_ID`] when there is no mapping for it,
    /// which is exactly why `unshare -Ur` reports `nobody` instead of root.
    fn visible_id(map: Option<&alloc::vec::Vec<IdExtent>>, kernel: u32) -> u32 {
        let Some(extents) = map else {
            return kernel;
        };
        extents
            .iter()
            .find_map(|extent| {
                kernel
                    .checked_sub(extent.outer)
                    .filter(|offset| *offset < extent.count)
                    .map(|offset| extent.inner + offset)
            })
            .unwrap_or(OVERFLOW_ID)
    }

    /// What `inner` (an id as the namespace itself names it) is outside it: `None` when nothing
    /// maps it, which is what makes an unmapped id unsettable and unownable.
    fn kernel_id(map: Option<&alloc::vec::Vec<IdExtent>>, inner: u32) -> Option<u32> {
        let Some(extents) = map else {
            return Some(inner);
        };
        extents.iter().find_map(|extent| {
            inner
                .checked_sub(extent.inner)
                .filter(|offset| *offset < extent.count)
                .map(|offset| extent.outer + offset)
        })
    }

    pub(crate) fn visible_uid(&self) -> u32 {
        Self::visible_id(self.uid_map.as_ref(), self.uid)
    }

    pub(crate) fn visible_euid(&self) -> u32 {
        Self::visible_id(self.uid_map.as_ref(), self.euid)
    }

    pub(crate) fn visible_suid(&self) -> u32 {
        Self::visible_id(self.uid_map.as_ref(), self.suid)
    }

    pub(crate) fn visible_gid(&self) -> u32 {
        Self::visible_id(self.gid_map.as_ref(), self.gid)
    }

    pub(crate) fn visible_egid(&self) -> u32 {
        Self::visible_id(self.gid_map.as_ref(), self.egid)
    }

    pub(crate) fn visible_sgid(&self) -> u32 {
        Self::visible_id(self.gid_map.as_ref(), self.sgid)
    }

    /// These credentials as they look the instant the task creates a new user namespace: the same
    /// kernel ids (nothing about the task changed outside), an EMPTY map, and every capability --
    /// the owner of a new namespace always holds all of them inside it, which is what lets a
    /// sandbox map its own id and then drop them.
    pub(crate) fn in_new_user_namespace(&self) -> Self {
        let mut creds = self.clone();
        creds.uid_map = Some(alloc::vec::Vec::new());
        creds.gid_map = Some(alloc::vec::Vec::new());
        creds.setgroups_denied = false;
        creds.cap_eff = CAP_FULL;
        creds.cap_perm = CAP_FULL;
        creds.setuid_in_parent_ns = self.holds_setuid_here();
        creds
    }

    /// Whether the caller holds `CAP_SETUID` in the namespace it is in right now: root in the
    /// initial namespace, or -- inside a user namespace -- the namespace's owner, which holds every
    /// capability there. This is what the task keeps in the namespace IT goes on to create.
    fn holds_setuid_here(&self) -> bool {
        self.cap_eff & CAP_SETUID_BIT != 0 || (self.uid_map.is_none() && self.euid == 0)
    }

    /// Whether this task is privileged WHERE CAPABILITIES ARE DECIDED: root in the initial
    /// namespace, or the owner of a user namespace -- which `unshare(CLONE_NEWUSER)` and
    /// `clone(CLONE_NEWUSER)` mark by installing a `uid_map`, and which then holds every
    /// capability inside that namespace however the ids end up mapped.
    ///
    /// This is the single rule behind both `capget(2)`'s answer and `prctl(PR_CAPBSET_READ)`'s.
    /// It has to be a rule about the namespace and not just about `cap_eff`: a sandbox that reads
    /// back a capability takes a privileged path this shim cannot honour, so an unprivileged guest
    /// must read back NONE -- which is what stops Chromium's `Credentials::HasCapability`
    /// (`CAP_SYS_ADMIN`) from choosing the path that wedges it without `--no-sandbox`.
    pub(crate) fn holds_full_capabilities(&self) -> bool {
        self.uid_map.is_some() || self.euid == 0
    }

    /// The three sets `capget(2)` reports for this task: the tracked ones when
    /// [`Self::holds_full_capabilities`], none at all otherwise.
    ///
    /// `cap_eff`/`cap_perm`/`cap_inh` already follow every uid transition (`fixup_caps`), every
    /// `capset(2)` and every `CLONE_NEWUSER`, so for a privileged task this hands them straight
    /// back; the point of routing the report through here is that a task with no privilege reads
    /// zero even if some path left a stale bit behind.
    pub(crate) fn reported_capability_sets(&self) -> (u64, u64, u64) {
        if self.holds_full_capabilities() {
            (self.cap_eff, self.cap_perm, self.cap_inh)
        } else {
            (0, 0, 0)
        }
    }

    /// Whether the caller may map ids other than its own; see [`Self::setuid_in_parent_ns`].
    fn can_map_arbitrary_ids(&self) -> bool {
        self.setuid_in_parent_ns
    }

    /// Applies a write to `/proc/self/{uid_map,gid_map,setgroups}`, following the kernel's rules:
    /// a map is writable once only, an unprivileged caller maps only its own id 1:1, and
    /// `gid_map` additionally requires `setgroups` to have been denied.
    pub(crate) fn apply_id_map(
        &mut self,
        file: line::fs::ident::IdMapFile,
        buf: &[u8],
    ) -> Result<(), Errno> {
        match file {
            line::fs::ident::IdMapFile::Setgroups => {
                // No `setgroups` file in the initial namespace: every id is already mapped.
                if self.uid_map.is_none() {
                    return Err(Errno::EPERM);
                }
                let deny = match core::str::from_utf8(buf).map(str::trim) {
                    Ok("deny") => true,
                    Ok("allow") => false,
                    _ => return Err(Errno::EINVAL),
                };
                if !deny && !self.can_map_arbitrary_ids() {
                    return Err(Errno::EPERM);
                }
                self.setgroups_denied = deny;
                Ok(())
            }
            line::fs::ident::IdMapFile::GidMap
                if !self.setgroups_denied && !self.can_map_arbitrary_ids() =>
            {
                Err(Errno::EPERM)
            }
            line::fs::ident::IdMapFile::UidMap => self.write_id_map(buf, true),
            line::fs::ident::IdMapFile::GidMap => self.write_id_map(buf, false),
        }
    }

    fn write_id_map(&mut self, buf: &[u8], uid: bool) -> Result<(), Errno> {
        if self.uid_map.is_none() {
            return Err(Errno::EPERM);
        }
        let mapped = if uid { &self.uid_map } else { &self.gid_map }
            .as_ref()
            .is_some_and(|extents| !extents.is_empty());
        if mapped {
            return Err(Errno::EPERM);
        }
        let extents = parse_id_extents(buf).ok_or(Errno::EINVAL)?;
        if !self.can_map_arbitrary_ids() {
            // Unprivileged: a single one-id extent, and it must be the caller's own id.
            let (own, extent) = if uid {
                (self.euid, extents.first())
            } else {
                (self.egid, extents.first())
            };
            let Some(extent) = extent else {
                return Err(Errno::EINVAL);
            };
            if extents.len() != 1 || extent.count != 1 || extent.outer != own {
                return Err(Errno::EPERM);
            }
        }
        if uid {
            self.uid_map = Some(extents);
        } else {
            self.gid_map = Some(extents);
        }
        Ok(())
    }

    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    fn to_spec(&self) -> alloc::string::String {
        let groups: alloc::vec::Vec<alloc::string::String> =
            self.groups.iter().map(|g| alloc::format!("{g}")).collect();
        alloc::format!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
            self.uid,
            self.euid,
            self.suid,
            self.gid,
            self.egid,
            self.sgid,
            self.fsuid,
            self.fsgid,
            self.nice,
            self.keep_caps,
            self.secure_bits,
            self.cap_eff,
            self.cap_perm,
            self.cap_inh,
            groups.join(":"),
            u8::from(self.setgroups_denied),
            u8::from(self.setuid_in_parent_ns),
            encode_id_map(self.uid_map.as_ref()),
            encode_id_map(self.gid_map.as_ref()),
        )
    }

    fn from_spec(spec: &str) -> Option<Self> {
        let mut fields = spec.split(',');
        let mut next = || fields.next();
        let ids: alloc::vec::Vec<u32> = (0..8)
            .map(|_| next()?.parse().ok())
            .collect::<Option<_>>()?;
        let nice: i32 = next()?.parse().ok()?;
        let keep_caps: u32 = next()?.parse().ok()?;
        let secure_bits: u32 = next()?.parse().ok()?;
        let cap_eff: u64 = next()?.parse().ok()?;
        let cap_perm: u64 = next()?.parse().ok()?;
        let cap_inh: u64 = next()?.parse().ok()?;
        let groups: alloc::vec::Vec<u32> = next()?
            .split(':')
            .filter(|group| !group.is_empty())
            .map(|group| group.parse().ok())
            .collect::<Option<_>>()?;
        let setgroups_denied = next()? == "1";
        let setuid_in_parent_ns = next()? == "1";
        let uid_map = decode_id_map(next()?)?;
        let gid_map = decode_id_map(next()?)?;
        Some(Self {
            uid: ids[0],
            euid: ids[1],
            suid: ids[2],
            gid: ids[3],
            egid: ids[4],
            sgid: ids[5],
            fsuid: ids[6],
            fsgid: ids[7],
            groups,
            uid_map,
            gid_map,
            setgroups_denied,
            setuid_in_parent_ns,
            cap_eff,
            cap_perm,
            cap_inh,
            keep_caps,
            secure_bits,
            nice,
        })
    }

    /// `setresuid(2)`: `u32::MAX` leaves an id unchanged; an unprivileged caller may only pick
    /// values it already holds as real, effective or saved id.
    fn set_res_uid(&mut self, ruid: u32, euid: u32, suid: u32) -> Result<(), Errno> {
        let holds = |v: u32| v == self.uid || v == self.euid || v == self.suid;
        let allowed = |v: u32| v == u32::MAX || holds(v);
        if !self.is_privileged() && (!allowed(ruid) || !allowed(euid) || !allowed(suid)) {
            return Err(Errno::EPERM);
        }
        // Inside a user namespace an id with no mapping into it does not exist at all, so naming
        // one is `EINVAL` rather than `EPERM`.
        for value in [ruid, euid, suid] {
            if value != u32::MAX && Self::kernel_id(self.uid_map.as_ref(), value).is_none() {
                return Err(Errno::EINVAL);
            }
        }
        // An id handed to `setresuid` is an id INSIDE this namespace; what the task keeps is the
        // kernel id it maps to. Storing the inner id instead made `setresuid(0,0,0)` -- the call a
        // sandbox makes right after mapping 0 to its own outer id -- leave `getuid()` reporting
        // `OVERFLOW_ID`: the stored 0 had no mapping from `outer`, so it read back as `nobody`.
        if ruid != u32::MAX {
            self.uid = Self::kernel_id(self.uid_map.as_ref(), ruid).unwrap_or(OVERFLOW_ID);
        }
        if euid != u32::MAX {
            self.euid = Self::kernel_id(self.uid_map.as_ref(), euid).unwrap_or(OVERFLOW_ID);
            self.fsuid = self.euid;
        }
        if suid != u32::MAX {
            self.suid = Self::kernel_id(self.uid_map.as_ref(), suid).unwrap_or(OVERFLOW_ID);
        }
        Ok(())
    }

    /// `setresgid(2)`; see [`Self::set_res_uid`].
    fn set_res_gid(&mut self, rgid: u32, egid: u32, sgid: u32) -> Result<(), Errno> {
        let holds = |v: u32| v == self.gid || v == self.egid || v == self.sgid;
        let allowed = |v: u32| v == u32::MAX || holds(v);
        if !self.is_privileged() && (!allowed(rgid) || !allowed(egid) || !allowed(sgid)) {
            return Err(Errno::EPERM);
        }
        for value in [rgid, egid, sgid] {
            if value != u32::MAX && Self::kernel_id(self.gid_map.as_ref(), value).is_none() {
                return Err(Errno::EINVAL);
            }
        }
        // See `set_res_uid`: the stored id is the kernel one, not the inner one.
        if rgid != u32::MAX {
            self.gid = Self::kernel_id(self.gid_map.as_ref(), rgid).unwrap_or(OVERFLOW_ID);
        }
        if egid != u32::MAX {
            self.egid = Self::kernel_id(self.gid_map.as_ref(), egid).unwrap_or(OVERFLOW_ID);
            self.fsgid = self.egid;
        }
        if sgid != u32::MAX {
            self.sgid = Self::kernel_id(self.gid_map.as_ref(), sgid).unwrap_or(OVERFLOW_ID);
        }
        Ok(())
    }

    /// `setreuid(2)`: `u32::MAX` leaves an id unchanged; the saved id follows the new effective
    /// id when the real id is set or the effective id differs from the old real id.
    fn set_re_uid(&mut self, ruid: u32, euid: u32) -> Result<(), Errno> {
        let old_real = self.uid;
        let old_effective = self.euid;
        let allowed_real = |v: u32| v == u32::MAX || v == old_real || v == old_effective;
        let allowed_effective =
            |v: u32| v == u32::MAX || v == old_real || v == old_effective || v == self.suid;
        if !self.is_privileged() && (!allowed_real(ruid) || !allowed_effective(euid)) {
            return Err(Errno::EPERM);
        }
        let new_suid = if ruid != u32::MAX || (euid != u32::MAX && euid != old_real) {
            if euid == u32::MAX {
                old_effective
            } else {
                euid
            }
        } else {
            self.suid
        };
        self.set_res_uid(ruid, euid, new_suid)
    }

    /// `setregid(2)`; see [`Self::set_re_uid`].
    fn set_re_gid(&mut self, rgid: u32, egid: u32) -> Result<(), Errno> {
        let old_real = self.gid;
        let old_effective = self.egid;
        let allowed_real = |v: u32| v == u32::MAX || v == old_real || v == old_effective;
        let allowed_effective =
            |v: u32| v == u32::MAX || v == old_real || v == old_effective || v == self.sgid;
        if !self.is_privileged() && (!allowed_real(rgid) || !allowed_effective(egid)) {
            return Err(Errno::EPERM);
        }
        let new_sgid = if rgid != u32::MAX || (egid != u32::MAX && egid != old_real) {
            if egid == u32::MAX {
                old_effective
            } else {
                egid
            }
        } else {
            self.sgid
        };
        self.set_res_gid(rgid, egid, new_sgid)
    }

    /// `setuid(2)`: privileged sets all three ids, unprivileged sets only the effective one.
    fn set_uid(&mut self, uid: u32) -> Result<(), Errno> {
        if self.is_privileged() {
            return self.set_res_uid(uid, uid, uid);
        }
        if uid == self.uid || uid == self.suid {
            self.euid = uid;
            self.fsuid = uid;
            Ok(())
        } else {
            Err(Errno::EPERM)
        }
    }

    /// `setgid(2)`; see [`Self::set_uid`].
    fn set_gid(&mut self, gid: u32) -> Result<(), Errno> {
        if self.is_privileged() {
            return self.set_res_gid(gid, gid, gid);
        }
        if gid == self.gid || gid == self.sgid {
            self.egid = gid;
            self.fsgid = gid;
            Ok(())
        } else {
            Err(Errno::EPERM)
        }
    }

    /// Applies the kernel's capability changes that follow a uid transition.
    fn fixup_caps(&mut self, old_euid: u32) {
        if self.uid != 0 && self.euid != 0 && self.suid != 0 {
            if self.keep_caps == 0 {
                self.cap_perm = 0;
            }
            self.cap_eff = 0;
        } else if self.euid != 0 {
            self.cap_eff = 0;
        } else if old_euid != 0 {
            self.cap_eff = self.cap_perm;
        }
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    /// Returns this task's [`Process`], by value (a cheap `Arc` clone) rather than by
    /// reference: the backing `thread: RefCell<ThreadState<Platform>>` (see its own doc comment
    /// on why it must be a `RefCell`) can only ever hand out a `Ref` whose lifetime is tied to
    /// this call, never one a caller could hold past it -- so a clone is the only shape that
    /// still lets every existing caller treat this exactly like the `&Arc` it used to be (every
    /// `Arc<T>` method and `Deref` to `&T` works identically on an owned `Arc` as on a borrowed
    /// one).
    pub(crate) fn process(&self) -> Arc<Process<Platform>> {
        self.thread.borrow().process.clone()
    }

    /// Set the current task's command name.
    pub(crate) fn set_task_comm(&self, comm: &[u8]) {
        let mut new_comm = [0u8; line_common_linux::TASK_COMM_LEN];
        let comm = &comm[..comm.len().min(line_common_linux::TASK_COMM_LEN - 1)];
        new_comm[..comm.len()].copy_from_slice(comm);
        self.comm.set(new_comm);
    }

    /// Handle syscall `prctl`.
    pub(crate) fn sys_prctl(&self, arg: PrctlArg) -> Result<usize, Errno> {
        match arg {
            PrctlArg::GetName(name) => name
                .write_slice_at_offset::<Platform>(0, &self.comm.get())
                .ok_or(Errno::EFAULT)
                .map(|()| 0),
            PrctlArg::SetName(name) => {
                let mut name_buf = [0u8; line_common_linux::TASK_COMM_LEN - 1];
                // strncpy
                for (i, byte) in name_buf.iter_mut().enumerate() {
                    let b = name
                        .read_at_offset::<Platform>(isize::try_from(i).unwrap())
                        .ok_or(Errno::EFAULT)?;
                    if b == 0 {
                        break;
                    }
                    *byte = b;
                }
                self.set_task_comm(&name_buf);
                // A fork child that never `execve`s keeps its PARENT's `cmdline`, so every
                // chromium zygote child reads `--type=zygote` in `/proc` and `ps` - the one place
                // a child says what it became is `prctl(PR_SET_NAME)`, which is what separates a
                // legitimate spawn from a crash loop among the ~1.6/s fork churn.
                let end = name_buf
                    .iter()
                    .position(|b| *b == 0)
                    .unwrap_or(name_buf.len());
                if let Ok(set_name) = core::str::from_utf8(&name_buf[..end]) {
                    line_util_log::warn!(
                        pid:% = self.pid.get(), tid:% = self.tid.get(), name = set_name;
                        "diag-prctl-name: a task renamed itself");
                }
                Ok(0)
            }
            // Ambient capabilities: none are ever raised, so IS_SET reads 0 and the rest succeed.
            PrctlArg::CapAmbient(op) => match op {
                1 | 2 | 4 => Ok(0), // PR_CAP_AMBIENT_IS_SET | LOWER | CLEAR_ALL: nothing raised
                _ => Err(Errno::EPERM),
            },
            PrctlArg::CapBSetRead(cap) => {
                // Return 1 if the capability specified in cap is in the calling
                // thread's capability bounding set, or 0 if it is not.
                if cap > line_common_linux::CapSet::LAST_CAP.bits().trailing_zeros() as usize {
                    return Err(Errno::EINVAL);
                }
                // `LINE_CAPS_FIDELITY_OFF` restores the old answer: 1 for every capability.
                if self.global.platform.env_flag("LINE_CAPS_FIDELITY_OFF") {
                    return Ok(1);
                }
                // The bounding set follows the same rule as `capget(2)` (see
                // `Credentials::holds_full_capabilities`): a guest with no privilege must not read
                // a capability back, or a sandbox takes the privileged path.
                //
                // Measured natively on this host, uid 1000 AND uid 0 both read
                // `PR_CAPBSET_READ(CAP_SYS_ADMIN)` == 0 and `PR_CAPBSET_READ(CAP_CHOWN)` == 1 --
                // the real bounding set is a property of the container, not of the euid, so this
                // is the euid rule the sandbox needs, not a copy of this host's set.
                Ok(usize::from(self.creds().holds_full_capabilities()))
            }
            PrctlArg::SetNoNewPrivs(value) => {
                if value != 1 {
                    return Err(Errno::EINVAL);
                }
                self.set_no_new_privs();
                Ok(0)
            }
            PrctlArg::SetDumpable(value) => {
                // Linux accepts only `SUID_DUMP_DISABLE` (0) and `SUID_DUMP_USER` (1) from
                // userspace; `SUID_DUMP_ROOT` (2) is kernel-internal and `EINVAL` here.
                let Ok(value) = u32::try_from(value) else {
                    return Err(Errno::EINVAL);
                };
                if value > 1 {
                    return Err(Errno::EINVAL);
                }
                self.dumpable.set(value);
                Ok(0)
            }
            PrctlArg::GetDumpable => Ok(self.dumpable.get() as usize),
            PrctlArg::GetNoNewPrivs => Ok(usize::from(self.seccomp_no_new_privs())),
            PrctlArg::GetSeccomp => Ok(self.seccomp_mode() as usize),
            PrctlArg::SetSeccomp { mode, prog } => self.sys_prctl_set_seccomp(mode, prog),
            // Accepted so `g_spawn`'s child does not abort the whole spawn; the signal itself is
            // never delivered (a guest child cannot outlive the runner, so nothing is orphaned).
            // Yama's ptrace permission shares this arm: nothing here restricts ptrace in the
            // first place, so accepting it is the truthful answer, not a workaround.
            PrctlArg::SetPDeathSig(_) | PrctlArg::SetPtracer(_) => Ok(0),
            PrctlArg::SetKeepCaps(value) => {
                if value > 1 {
                    return Err(Errno::EINVAL);
                }
                let mut c = (*self.creds()).clone();
                c.keep_caps = u32::from(value == 1);
                self.set_creds(c);
                Ok(0)
            }
            PrctlArg::GetKeepCaps => Ok(self.creds().keep_caps as usize),
            PrctlArg::GetSecureBits => Ok(self.creds().secure_bits as usize),
            PrctlArg::SetSecureBits(bits) => {
                let mut c = (*self.creds()).clone();
                c.secure_bits = u32::try_from(bits).map_err(|_| Errno::EINVAL)?;
                self.set_creds(c);
                Ok(0)
            }
            _ => Err(Errno::EINVAL),
        }
    }

    /// Handle syscall `arch_prctl`.
    pub(crate) fn sys_arch_prctl(&self, arg: ArchPrctlArg) -> Result<(), Errno> {
        match arg {
            #[cfg(target_arch = "x86_64")]
            ArchPrctlArg::SetFs(addr) => self
                .global
                .platform
                .set_arch_specific_register(&ArchSpecificRegister::FsBase, addr)
                .map_err(Errno::from),
            #[cfg(target_arch = "x86_64")]
            ArchPrctlArg::GetFs(addr) => {
                let fsbase = self
                    .global
                    .platform
                    .get_arch_specific_register(&ArchSpecificRegister::FsBase)?;
                addr.write_at_offset::<Platform>(0, fsbase)
                    .ok_or(Errno::EFAULT)?;
                Ok(())
            }
            ArchPrctlArg::CETStatus | ArchPrctlArg::CETDisable | ArchPrctlArg::CETLock => {
                Err(Errno::EINVAL)
            }
            _ => Err(Errno::EINVAL),
        }
    }
}

const ROBUST_LIST_LIMIT: isize = 2048;

/// Bit set in a robust futex word's low bits by the kernel (here, the shim) when the thread
/// that held the lock dies without releasing it, so the next owner can detect the previous
/// holder died mid-critical-section. Matches Linux's `FUTEX_OWNER_DIED`.
const FUTEX_OWNER_DIED: u32 = 0x4000_0000;
/// Bit set in a robust futex word's low bits when at least one thread is (or might be) sleeping
/// in `FUTEX_WAIT` on it, so the unlocker knows to `FUTEX_WAKE`. Matches Linux's `FUTEX_WAITERS`.
const FUTEX_WAITERS: u32 = 0x8000_0000;
/// Mask isolating the TID stored in a robust futex word's low bits. Matches Linux's
/// `FUTEX_TID_MASK`.
const FUTEX_TID_MASK: u32 = 0x3fff_ffff;

/// Atomically compare-exchange a guest futex word.
///
/// `Ok(Ok(previous))` on success, `Ok(Err(actual))` when the word did not hold `current`, and
/// `Err(EFAULT)` when the address itself is not usable. Separating "the exchange lost" from "the
/// memory is bad" is what lets the PI paths retry on the former and fail on the latter.
fn futex_compare_exchange<Platform: ShimPlatform>(
    addr: UserPtrMut<u32>,
    current: u32,
    new: u32,
) -> Result<Result<u32, u32>, Errno> {
    use line::platform::RawMutPointer as _;
    addr.to_platform_ptr::<Platform>()
        .compare_exchange_at_offset(0, current, new)
        .ok_or(Errno::EFAULT)
}

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    /// Process a single robust-futex-list entry belonging to a dying thread: if the futex word
    /// still records this thread as the owner, mark it as dead (setting [`FUTEX_OWNER_DIED`] and
    /// clearing the TID) and, if any waiters may be present, wake one -- mirroring Linux's
    /// `handle_futex_death` (`kernel/futex/core.c`), which exists so a thread that dies while
    /// holding a robust `pthread_mutex_t` doesn't leave every future waiter blocked forever on a
    /// lock whose owner will never call `FUTEX_WAKE` again.
    ///
    /// Previously this was an unconditional `todo!()`: any thread whose robust list contained
    /// even one entry at exit (e.g. a libuv/V8 worker thread that happened to hold, or was
    /// mid-way through locking/unlocking, a robust mutex when it exited) would panic partway
    /// through `prepare_for_exit`'s teardown -- after `detach_from_process` had already run and
    /// decremented `nr_threads`, but before this dying thread ever issued the `FUTEX_WAKE` a
    /// sibling thread blocked on that same lock (e.g. the main thread, in `FUTEX_WAIT` with the
    /// glibc/musl "locked, has waiters" futex-word value `2`) was relying on -- permanently
    /// stranding that waiter (this is the real, reproduced `node -e "console.log(1)"`
    /// intermittent-hang root cause this fixes, not a hypothetical).
    fn handle_futex_death(&self, futex_addr: UserPtr<u32>, _pending_op: bool) -> Result<(), Errno> {
        if !futex_addr.as_usize().is_multiple_of(4) {
            return Err(Errno::EINVAL);
        }
        let futex_addr = UserPtrMut::from_usize(futex_addr.as_usize());

        let Some(word) = futex_addr.read_at_offset::<Platform>(0) else {
            return Err(Errno::EFAULT);
        };

        // Only touch the word if it's still (nominally) owned by this dying thread -- a lock
        // that was already unlocked and re-acquired by someone else, or never actually locked by
        // us despite being linked into our robust list (see `list_op_pending`'s doc comment),
        // must be left alone.
        if (word & FUTEX_TID_MASK) != self.tid.get().cast_unsigned() {
            return Ok(());
        }

        let had_waiters = word & FUTEX_WAITERS != 0;
        let new_word = (word & FUTEX_WAITERS) | FUTEX_OWNER_DIED;
        if futex_addr
            .write_at_offset::<Platform>(0, new_word)
            .is_none()
        {
            return Err(Errno::EFAULT);
        }

        if had_waiters {
            let _ = self.sys_futex(FutexArgs::Wake {
                addr: futex_addr,
                flags: line_common_linux::FutexFlags::PRIVATE,
                count: 1,
            });
        }
        Ok(())
    }
}

fn fetch_robust_entry(
    head: UserPtr<line_common_linux::RobustList>,
) -> (UserPtr<line_common_linux::RobustList>, bool) {
    let next = head.as_usize();
    (UserPtr::from_usize(next & !1), next & 1 != 0)
}

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    fn wake_robust_list(
        &self,
        head: UserPtr<line_common_linux::RobustListHead>,
    ) -> Result<(), Errno> {
        let mut limit = ROBUST_LIST_LIMIT;
        let head_ptr = head.as_usize();
        let head = head.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        let (mut entry, _pi) = fetch_robust_entry(UserPtr::from_usize(head.list.next));
        let (pending, _ppi) = fetch_robust_entry(UserPtr::from_usize(head.list_op_pending));
        let futex_offset = head.futex_offset;
        let entry_head = head_ptr + offset_of!(line_common_linux::RobustListHead, list);
        while entry.as_usize() != entry_head && limit > 0 {
            let nxt = entry
                .read_at_offset::<Platform>(0)
                .map(|e| fetch_robust_entry(UserPtr::from_usize(e.next)));
            if entry.as_usize() != pending.as_usize() {
                self.handle_futex_death(
                    UserPtr::from_usize(entry.as_usize() + futex_offset),
                    false,
                )?;
            }
            let Some((next_entry, _next_pi)) = nxt else {
                return Err(Errno::EFAULT);
            };

            entry = next_entry;
            limit -= 1;
        }

        if pending.as_usize() != 0 {
            let _ = self
                .handle_futex_death(UserPtr::from_usize(pending.as_usize() + futex_offset), true);
        }
        Ok(())
    }
}

/// Fixes up stale, untranslated pointers copied verbatim onto a `fork()` child's own (already
/// correctly relocated) memory -- specifically, the small, bounded set of return addresses and
/// spilled registers that libc's own post-`fork()`/`clone()` unwind (musl's `_Fork` -> `fork` ->
/// the guest's caller) reads back out of stack slots written by `call` instructions *before* this
/// `fork()` happened.
///
/// Scans 8-byte-aligned slots across ONLY the bounded window near `rsp` of the child's own stack
/// region -- no other tracked region, including a sibling entry that may hold the TCB (see
/// "Excluding everything but the stack" below for why not).
///
/// # Excluding everything but the stack
///
/// A `call`-instruction return address or a spilled callee-saved register can never legitimately
/// live in the heap, the guest's loaded code, `.data`/`.bss`/GOT, a TCB placed in its own separate
/// mapping, or any other region besides the stack itself -- so those were never a source of
/// genuine stale pointers this pass needs to fix, only a false-positive hazard: any 8-byte-aligned
/// value there that numerically happens to fall inside some other mapping's address range gets
/// misidentified as a stale pointer and silently corrupted. This is far more dangerous than it
/// sounds for two of those regions specifically -- a genuine function pointer stored in
/// `.data`/GOT/a TCB field, later called or jumped through, corrupts control flow the moment it
/// resolves to a wrong-but-plausible-looking address; a byte inside loaded code corrupts a decoded
/// instruction directly, which can decode as an undefined or even privileged opcode. Both were
/// directly observed and root-caused via this pass's own diagnostic tracing: with the heap
/// excluded but every other region still scanned in full (this pass's original scope), a
/// 4-`ls`-in-one-shell repro (`sh -c "ls /; ls /usr; ls /tmp; ls /bin | head -3"`) reliably (100%
/// of runs) crashed the child on a `STATUS_PRIVILEGED_INSTRUCTION` (`0xC0000096`) Win32 exception a
/// few instructions into its very first post-`fork()` syscall, well before `execve()`; excluding
/// only executable ranges from the broader scan still reproduced the same crash 100% of the time
/// (leaving `.data`/`.bss`/GOT scanned in full still corrupted a function pointer that later got
/// jumped through, landing execution on unrelated, non-instruction bytes), and a follow-up attempt
/// to keep scanning small, proximate "sibling" regions of the stack (to preserve TCB coverage)
/// still reproduced the crash too, empirically confirmed by the same repro -- so this pass now
/// scans the stack's own region alone. A prior version of this pass additionally scanned every
/// sibling entry to reach `struct pthread`'s TCB fields (its self-referential `%fs:0` word, its
/// cached `stack`/`stack_size`, ...) placed adjacent to the stack by `Vmem::duplicate`'s grouping;
/// the ABI-mandated self-referential `%fs:0` pointer specifically is already independently and
/// exactly corrected by `sys_clone`'s own `fs_base` translation (see this function's caller), so
/// narrowing this pass to the stack alone does not reopen that one case, though any *other* stale
/// TCB field this pass previously happened to also fix up is no longer covered -- no live repro of
/// that narrower gap is known; if one surfaces, prefer fixing the specific TCB field(s) musl's
/// unwind actually reads rather than reopening a broad scan of the whole sibling region.
///
/// # Bounding the stack scan to a window above `rsp`
///
/// A guest's *stack* can easily be hundreds of kilobytes deep by the time it reaches a `fork()`
/// call several frames down a shell's command-parsing/expansion code (confirmed live: a guest
/// shell's `stalloc`-style stack-string arena used to build up a command's `argv`/pathname text
/// one byte at a time lives *on the stack*, not the heap, roughly 150KB below `rsp` at `fork()`
/// time in one observed repro) -- scanning the *entire* stack range hits the same false-positive
/// hazard described above: ordinary in-progress program data (partially-built strings, local
/// variables) that happens to numerically fall within the parent's address range gets
/// misidentified as a stale pointer and silently corrupted. But unlike the rest of the stack, the
/// portion right above `rsp` genuinely does contain the real stale pointers this pass exists to
/// fix -- they are, by construction, always *shallow* (within the handful of frames libc's own
/// `fork()`/`clone()` unwind touches immediately after `fork()` returns, before the child has
/// executed a single guest instruction of its own). So only the bounded window
/// `[child_rsp - STACK_SCAN_MARGIN, region_top)` is scanned, never the whole region.
///
/// # `STACK_SCAN_MARGIN` was too wide: a real false-positive hazard, though NOT the full story
///
/// The original 64KB margin was chosen only to comfortably clear the "a handful of frames" depth
/// this pass actually needs, without any live evidence pinning down how much of that 64KB was
/// truly harmless to sweep. It was not: instrumenting this pass during a live repro (`apk add
/// nodejs` then `node --version`, and independently a plain `busybox echo --version` after
/// heap-churning prior fork/exec commands) showed it performing THOUSANDS of "heals" per single
/// `fork()` -- not the "small, deterministic, always-present set of slots" this pass's top-level
/// doc comment claims -- each one an 8-byte-aligned stack word that happened to hold an ordinary,
/// live, in-progress `stalloc`-arena value which ALSO happened to look like a translatable stale
/// pointer (musl/ash's stack-string arena stores plenty of genuine stack-address-shaped pointers
/// as part of normal operation, e.g. nested argv/offset bookkeeping, not just call-stack return
/// addresses). Narrowing the margin to a size that only covers libc's own unwind depth (a handful
/// of frames, not tens of KB of live shell-arena data) closes MOST of that surface without
/// reopening the crash this pass exists to fix (confirmed via the same 4-`ls` repro, 15/15 clean
/// after this change) -- but a live repro of the argv-corruption bug (`--version`'s NUL terminator
/// corrupted) STILL reproduced (~38/40) even with this narrower margin, meaning this is a real,
/// independently worthwhile hardening but NOT, by itself, the fix for that bug -- its root cause
/// was not fully pinned down in the investigation that produced this comment. If investigating
/// further: the corrupted string's address in every observed case was on a small (~12KB), heavily
/// churned worker-thread-style stack region, always right after "busybox"/"echo"-style argv
/// entries at consistent small offsets, suggesting the true mechanism may not be this proactive
/// scan at all (it reproduces identically whether this scan's margin is 64KB or 4KB) but something
/// else entirely in the `fork()`/`execve()` path -- possibly in how the guest's own allocator
/// (mallocng) or stack-arena bookkeeping interacts with line's `brk`/mmap emulation, rather than
/// a memory-scanning false positive.
///
/// # Root cause found and fixed: an executable-range filter on the healed VALUE, not just the scan window
///
/// The "38/40" residual from the margin-narrowing round above was root-caused in a later round via
/// a deterministic repro: in a fresh interactive shell, whether `ls /`'s `argv` gets corrupted
/// depends ENTIRELY on the exact character length of the immediately preceding command (`echo
/// <payload>`) -- clean for total command length 6-12 and 29+, corrupt 100% of the time for total
/// length 13-28 (payload 8-23 chars), reproduced 16/16 lengths and confirmed 10/10 repeatable at
/// several lengths within the corrupt band. This is exactly the false-positive hazard the sections
/// above already predicted, just pinned to its precise trigger: ash's `stalloc`-arena bookkeeping
/// (nested argv/offset pointers, genuinely stack-address-shaped as ordinary DATA) shifts in a
/// length-dependent way as the shell parses/expands the next command line, so for some lengths a
/// live arena slot that merely *numerically* falls in the parent's stack range -- but is not a
/// pointer at all, let alone a return address -- lands inside the `STACK_SCAN_MARGIN` window and
/// gets misidentified and blindly overwritten by `AddressRelocations::translate`'s exact-range-
/// membership check, which (as this whole investigation has repeatedly rediscovered for the heap
/// and `.data` cases) cannot by itself distinguish a genuine stale pointer from ordinary data that
/// coincidentally shares its address range.
///
/// The fix: in addition to falling in the scan window and range-translating, a slot is only healed
/// if the TRANSLATED value also lands in a DESTINATION range that was executable in the source
/// address space (`AddressRelocations::is_in_destination_executable_range`, already used
/// elsewhere in this module for exactly this kind of structural, not-heuristic-guessing check). A
/// genuine `call`-instruction return address always points into code; ash's arena bookkeeping never
/// does. This is precise for the return-address class this pass exists to fix (per its top-level
/// doc comment, "a handful of frames, well under a dozen call/ret pairs") and, unlike a value-shape
/// heuristic, cannot misfire on data that happens to look pointer-shaped -- only a value that is
/// BOTH an exact address-range match AND lands in code passes. It deliberately narrows coverage
/// versus the pre-fix pass in one respect: a spilled callee-saved register value that points at
/// non-code memory (e.g. a stack slot literally holding a heap or `.data` pointer, not a return
/// address) is no longer healed here -- believed acceptable because every currently-known live
/// register at the fork() boundary is already translated directly from `child_ctx` before this pass
/// ever runs (see this function's caller), and no repro of a stack-RESIDENT non-code stale pointer
/// (as opposed to a return address) has ever been observed across this investigation's many rounds.
///
/// Verified: the full length-sweep repro (payload 1-40, one run each) is 40/40 clean after this
/// fix (was 17 corrupt lengths, spanning payload 8-23 plus an unrelated one-off at 40, before it);
/// 10/10 repeat runs clean at payload lengths 10/15/20/23 (all four squarely inside the former
/// corrupt band); the pre-existing `sh -c "ls /; ls /usr; ls /tmp; ls /bin | head -3"`
/// `STATUS_PRIVILEGED_INSTRUCTION` crash-regression repro remained 20/20 clean (no reopening of the
/// `residual-second-fork-verify-corruption-bug`/`fixup_stale_elf_data_pointers` fix above, which
/// this change does not touch). Do not treat this as license to re-litigate the executable-range
/// filter's soundness for the register class it does not cover without a live repro in hand first.
#[cfg(target_arch = "x86_64")]
fn fixup_stale_stack_pointers<Platform: ShimPlatform>(
    relocations: &line::mm::AddressRelocations,
    child_rsp: usize,
    child_fs_base: Option<usize>,
) {
    // Upper bound on how deep libc's own fork()/clone() unwind reads stale spilled
    // registers/return addresses from -- musl's _Fork -> fork -> caller is a handful of stack
    // frames (observed via disassembly: well under a dozen `call`/`ret` pairs, each frame
    // typically well under 256 bytes on x86-64). 4KB comfortably covers dozens of such frames
    // with wide margin, while excluding the tens-of-KB-deep live shell-arena data a wider margin
    // was found to corrupt (see "STACK_SCAN_MARGIN was too wide" above) -- any stale pointer this
    // narrower window misses is still caught reactively by `fork_verify`'s single-step healing
    // (see that module's doc comment) for the remainder of the fork()-to-execve() window.
    const STACK_SCAN_MARGIN: usize = 4 * 1024;
    // The minimum alignment a genuine heap/allocator-owned pointer is guaranteed to have under
    // musl's mallocng (mirrors `fork_verify`'s own `MIN_POINTER_ALIGN` in
    // `line_platform_windows_userland`, not shared across the crate boundary -- see that
    // constant's doc comment for the full false-positive history this same guard closes here).
    // Required before trusting a slot's raw value as a genuine heap pointer purely because its
    // *translated* form happens to land in `is_in_destination_heap_range`: an ordinary non-pointer
    // integer sitting in a stack slot (confirmed live -- a short C string's own NUL-terminator-
    // plus-padding bytes, read as one `usize`, translated to a heap-range-shaped destination
    // address purely by numeric coincidence) would otherwise get silently "healed" into that
    // address, destroying the real data that was there. A misaligned raw value is never a value
    // this allocator actually handed out, so it is never a real pointer needing repair here.
    const MIN_POINTER_ALIGN: usize = 16;
    for (source_range, dest_base) in relocations.ranges() {
        let dest_base = *dest_base;
        let dest_top = dest_base + source_range.len();
        // Only the single tracked region that contains `child_rsp` -- the child's own stack -- is
        // ever scanned, and only the bounded window near `rsp` within it. See this function's
        // top-level doc comment for why every other region (a sibling TCB/guard-page entry
        // included) is excluded even though `duplicate()` may place the real TCB in a sibling
        // entry of the same relocation group: the self-referential `%fs:0` TCB pointer ITSELF is
        // already independently corrected by `sys_clone`'s own `fs_base` translation (see this
        // function's caller). That correction only ever touches the ONE canonical `%fs:0` slot,
        // though -- it does NOT cover a COPY of that same self-pointer value musl's own calling
        // convention spills onto the STACK (confirmed live: `mov [rsp+8],rcx` saving the result of
        // an earlier `mov rcx,fs:0x0` across a run of `call`s, then `mov rcx,[rsp+8]` restoring it
        // -- a completely ordinary register-spill pattern, not TCB-specific in any way the compiler
        // marks). Such a spilled copy sits well within this scan's own bounded window (a handful
        // of libc unwind frames) but was previously invisible to every one of this pass's three
        // healing-shape guards below: not executable, not itself the exact `dest_base..dest_top`
        // stack range (it translates to a TCB/TLS address, a DIFFERENT tracked region), and only
        // 8-byte (not the required 16-byte) aligned since it is a struct-field/register spill, not
        // a `malloc()`-returned pointer -- so the scan correctly computed a valid translation for
        // it (`relocations.translate` succeeded) yet never healed it, silently leaving the child
        // with a permanently stale self-pointer copy at that one stack slot. Confirmed live as the
        // root cause of a real hang: musl's post-`fork()` thread-list-reset loop (already partially
        // repaired by the `%fs:0`/`prev`/`next` TCB fixup below, see that fixup's own doc comment)
        // reads exactly this spilled copy back as its loop terminator, which -- being permanently
        // wrong -- can never compare equal to the correctly-translated cursor value the loop
        // computes on each iteration, spinning forever. `child_fs_base` (the SAME already-computed,
        // exact, non-heuristic translation the `%fs:0` fixup below uses) closes this precisely: a
        // slot whose translated value is EXACTLY the child's own self-pointer is unambiguously safe
        // to heal regardless of alignment or which tracked region it happens to translate into,
        // since there is no other value a genuine self-pointer copy could ever legitimately hold.
        if !(dest_base..dest_top).contains(&child_rsp) {
            continue;
        }
        let scan_start = child_rsp.saturating_sub(STACK_SCAN_MARGIN).max(dest_base);
        let mut addr = scan_start;
        while addr < dest_top {
            let slot = UserPtrMut::<usize>::from_usize(addr);
            if let Some(value) = slot.read_at_offset::<Platform>(0)
                && let Some(translated) = relocations.translate(value)
                // A genuine `call`-instruction return address always points into executable
                // memory (specifically, just past a `call` site) -- see "Length-dependent
                // false positives" below for why this extra check, not just range membership,
                // is required. Ordinary shell-arena data that merely looks stack-address-shaped
                // never satisfies this, since it does not point into code.
                //
                // A saved STACK pointer (not a return address) is the other narrow, precise class
                // this pass also heals: musl's `_Fork` spills its own live `rsp` into a scratch
                // slot (its `rt_sigprocmask`/signal-mask-restore bookkeeping) before recursing
                // deeper, and reloads it directly into RSP on the way back out -- observed live via
                // `fork_verify`'s single-step diagnostic reloading a raw, untranslated PARENT-stack
                // address straight into RSP with no intervening `call`/`ret`. Unlike the
                // shell-arena false positives the executable-range check above exists to reject,
                // this class is safe to identify by exact-range membership alone: a value that
                // both (a) exactly matches a live parent-stack address (`translate` already
                // requires this) AND (b) falls within the child's OWN translated stack region
                // (`dest_base..dest_top`, the same narrow, single-region bound this whole scan is
                // already limited to) cannot be ordinary non-pointer shell data, because shell
                // stack-arena bookkeeping never stores an absolute pointer into the interpreter's
                // OWN call stack -- only a genuinely saved stack pointer does.
                //
                // A HEAP pointer spilled to the stack by musl's own `_Fork`/`fork` unwind is the
                // third narrow, precise class this pass heals (pass 87, `queue()`'s double-null
                // assert in mallocng's `nontrivial_free`: `ctx.active[sc]`, a `struct meta*`,
                // register-spilled into this exact bounded window and left untranslated,
                // compared against a correctly-translated pointer, spuriously failing to compare
                // equal and re-queuing an already-queued node). This is NOT the sweep-narrowing
                // heuristic three prior attempts reverted (see
                // `AddressRelocations::private_data_ranges_excluding_anonymous_mmap`'s doc
                // comment): that class scanned the HEAP itself -- megabytes of dense,
                // allocator-owned bitmasks/indices/small integers where `translate`'s exact
                // range-membership match can still coincidentally fire on ordinary payload data
                // that numerically falls in some *other* tracked range's wide span. This check
                // scans only the SAME already-bounded `STACK_SCAN_MARGIN` window (a handful of
                // libc unwind frames, not live payload/arena data -- see this function's
                // top-level doc comment for why that window is safe to scan at all), and requires
                // the translated value to land specifically in `is_in_destination_heap_range`
                // (musl's mallocng slab/meta objects), not merely somewhere in the wide private
                // data range. A libc unwind frame's spilled scratch slots hold pointers a
                // fork()-in-progress call chain is actively using (allocator bookkeeping among
                // them) or nothing at all; ordinary integers this shallow in the unwind have no
                // reason to coincide with a live heap object's address any more than a return
                // address coincides with code by chance -- EXCEPT that the *destination* side of
                // a numeric coincidence is exactly as capable of landing in the (typically large)
                // heap range as any other wide range, so this branch alone was not actually as
                // narrow as reasoned above: confirmed live, a short C string's own trailing NUL
                // terminator plus the following bytes of ordinary stack padding, read together as
                // one raw `usize`, both (a) fell within some OTHER tracked source range by pure
                // coincidence and (b) translated to a destination address inside the heap range,
                // getting "healed" and destroying the string's own NUL terminator -- root cause of
                // a long-investigated `execve`/`spawn()` argv corruption. `MIN_POINTER_ALIGN`
                // (mirroring `fork_verify`'s own guard for the identical false-positive class)
                // closes this: a genuine allocator-owned heap pointer is always 16-byte aligned
                // under mallocng, so requiring the RAW (untranslated) slot value to already satisfy
                // that alignment before ever trusting its translated form rejects exactly this
                // shape of coincidental match, without narrowing the genuine spilled-heap-pointer
                // case this branch exists for at all (every pointer mallocng could have spilled
                // here already satisfies it).
                && (relocations.is_in_destination_executable_range(translated)
                    || (dest_base..dest_top).contains(&translated)
                    || (value.is_multiple_of(MIN_POINTER_ALIGN)
                        && relocations.is_in_destination_heap_range(translated))
                    // See this function's doc comment above (the `child_fs_base` parameter):
                    // a slot that translates to EXACTLY the child's own self-pointer is a spilled
                    // copy of `%fs:0`, unconditionally safe to heal -- no alignment or range guard
                    // needed, since no other value could ever legitimately equal it.
                    || child_fs_base == Some(translated))
            {
                let _ = slot.write_at_offset::<Platform>(0, translated);
            }
            addr += core::mem::size_of::<usize>();
        }
        // Exactly one tracked region can contain `child_rsp`.
        break;
    }
}

/// Translate every stale, untranslated SOURCE-space pointer stored in the `fork()` child's copy of
/// each loaded ELF image's *writable data segment* (`.data`/`.got`/`.data.rel.ro`/`.bss`) into its
/// DESTINATION equivalent.
///
/// # The bug this fixes
///
/// Real Linux `fork()` gives the child the parent's exact virtual addresses, so absolute pointers
/// the parent stored in memory stay valid verbatim. Line cannot: parent and child share one
/// host process, so the child's memory must be relocated (see `PageManager::duplicate`'s "Known
/// deviation" section). RIP-relative references survive that relocation -- `duplicate` moves each
/// ELF image's segments as one coherent group, preserving their relative offsets exactly --
/// but every *absolute* pointer stored in guest memory is left pointing at the parent.
///
/// A loaded ELF's writable data segment is where those absolute pointers live: every
/// `R_X86_64_RELATIVE`/`RELR` slot the loader filled in with `load_base + addend`, plus every
/// global pointer variable the program assigns at runtime. Left stale, they do not fault (the
/// parent's mappings are still mapped in the same host process) -- they silently read the
/// *parent's* copy of the object, or get mistaken for something else entirely.
///
/// Confirmed live as the cause of this investigation's long-standing `STATUS_PRIVILEGED_
/// INSTRUCTION` crash (`.gm/prd.yml`'s `residual-second-fork-verify-corruption-bug`): busybox
/// `ash` keeps its file-stack head in `.data`, initialized by a `RELR` relocation to the address
/// of a static sentinel node in `.bss`. Its pop loop reads that head and compares it against
/// `leaq sentinel(%rip)`:
///
/// ```text
///   leaq  0x84431(%rip), %rax   ; -> the CHILD's sentinel address (RIP-relative: correct)
///   movq  0x83e40(%rip), %rbx   ; -> the head slot: still the PARENT's sentinel address (stale)
///   cmpq  %rax, %rbx
///   je    <done>                ; never taken in the child
///   ...
///   movq  %rbx, %rdi
///   callq *free@GOT             ; the static sentinel gets handed to free()
/// ```
///
/// so the loop ran past its terminator and passed a `.bss` object to `free()`. musl's mallocng
/// correctly rejected the misaligned non-heap pointer with its deliberate `hlt` alignment assert,
/// which surfaces on Windows as `0xC0000096`. Translating the head slot here makes the comparison
/// match, exactly as it does on Linux.
///
/// # Why scanning these ranges is precise, not the heuristic scan that was reverted before
///
/// Sweeping memory for "values that fall in a parent range" is only sound where ordinary program
/// data cannot live: `AddressRelocations::translate` cannot tell a genuine stale pointer from a
/// string or integer that coincidentally lands in the parent's address range. An earlier
/// whole-heap sweep did exactly that and corrupted a shell's stack-string arena (see
/// `fixup_stale_stack_pointers`'s doc comment and `AddressRelocations::heap_range`).
///
/// `AddressRelocations::private_data_ranges` avoids that by construction rather than by guess: a
/// range qualifies only if it is simultaneously private (excluding any `MAP_SHARED` mapping,
/// which duplication itself already rejects), writable, non-executable, and not the stack (which
/// is where all bulk program data lives -- covered separately, and only within a bounded window,
/// by `fixup_stale_stack_pointers`). A loaded ELF's `PF_W` `PT_LOAD` segment and the `brk` heap
/// both satisfy this and both are swept: an image's globals are pointers, counters and flags,
/// never buffers, so a whole-word scan cannot collide with live payload data there; the heap is
/// covered too (see the next section for why that is safe despite holding live payload data too).
///
/// # The heap: included here, and why that is NOT the same hazard as a byte-pattern scan
///
/// An earlier revision of this pass excluded the heap, based on a live repro (`apk add nodejs`
/// then `node --version`) that appeared to show a heap-scanning pass corrupting an argv string's
/// NUL terminator. That repro's actual cause was a *different*, since-removed heuristic that
/// existed at the same time: a byte-pattern "does this value look like a pointer" scan, which
/// (unlike this pass) had no way to distinguish a genuine stale source-space address from an
/// ordinary string byte or integer that merely happened to fall in the same numeric range. This
/// pass does not have that ambiguity: `AddressRelocations::translate` only ever rewrites a value
/// that is an *exact* match for a captured source-range address (see its doc comment) -- it cannot
/// misfire on a string byte or small integer the way pattern-matching byte VALUES can, regardless
/// of which range (stack, heap, or ELF data) is being scanned. The heap being included is
/// therefore governed by the same structural, range-membership logic as an ELF's `.data`/`.bss`:
/// private, writable, non-executable, non-stack. Excluding the heap here was tried and found to
/// be a genuine regression, not a fix: it reopens the exact `STATUS_PRIVILEGED_INSTRUCTION` crash
/// this whole investigation started from (a stale post-`fork()` pointer in mallocng's own
/// heap-resident bookkeeping -- e.g. busybox `ash`'s file-stack head -- reaching `free()`
/// untranslated and tripping mallocng's deliberate alignment `hlt`). Live-verified: with the heap
/// excluded, `sh -c "ls /; ls /usr; ls /tmp; ls /bin | head -3"` crashed 20/20 (and a shorter
/// 2-command variant crashed 3/3); with the heap included (this revision), the same repro was
/// 0/20 clean, and the `busybox echo --version`-after-churn argv-corruption repro that originally
/// motivated excluding the heap was independently confirmed clean at 60/60 with the heap
/// INCLUDED, across two different builds -- meaning the heap was never actually the source of that
/// corruption; a different, contemporaneous heuristic-scan bug was, and it is gone now. See
/// `line::mm::linux::is_private_data_range`'s doc comment for the fuller before/after evidence.
/// # Still scans `private_data_ranges`, not `private_data_ranges_excluding_anonymous_mmap`
///
/// See `AddressRelocations::private_data_ranges_excluding_anonymous_mmap`'s doc comment in
/// `line::mm` for the full history of why narrowing this scan away from mallocng's own
/// anonymous-mmap arenas looks appealing (it does eliminate one crash class) and why three
/// attempts have now been reverted: the first traded that crash for a livelock in `fork_verify`'s
/// reactive healer (closed by `fork_verify::LastLoad`'s multi-hop chain tracing); the second
/// surfaced a DIFFERENT soundness gap in case (2c) itself (values healed with no proof they were
/// ever pointer-shaped, closed by requiring `fork_verify::MIN_POINTER_ALIGN`-aligned loaded
/// values); the third -- with BOTH of those fixes in place -- reproduced a genuine, deterministic,
/// unbounded single-step livelock on the pty smoke repro (`python3 -c "import pty;
/// pty.spawn(['/bin/echo','x'])"`), confirmed via `LINE_VEH_TRACE=1`: `rip` cycles through the
/// exact same ~120-instruction sequence indefinitely (e.g. `...0x66be40..0x66be95, 0x4c4c0a,
/// 0x66beb6.., 0x59495c..0x5947f4, 0x594937.., 0x66be40...` repeating byte-for-byte), never
/// terminating even after 2+ minutes, unlike the broad sweep (which lets the same repro finish in
/// well under a second). The multi-hop chain and alignment gate are each independently real,
/// sound, verified improvements to case (2c) -- but neither, together or alone, closes the
/// multi-indirection gap that makes this specific proactive-sweep coverage load-bearing: the
/// broad sweep is proactively fixing up a base pointer this loop reloads from, reached through
/// more indirection (or a different traversal shape) than one memory-load chain can trace, and
/// removing that proactive coverage leaves the reactive healer unable to ever converge on it.
/// Narrowing this scan remains NOT safe to land; left for a future pass with a genuinely deeper
/// multi-indirection reactive trace (or a different, still-narrower proactive strategy that keeps
/// covering whatever this loop's base pointer needs).
#[cfg(target_arch = "x86_64")]
fn fixup_stale_elf_data_pointers<Platform: ShimPlatform>(
    relocations: &line::mm::AddressRelocations,
) {
    // The minimum alignment a genuine relocated pointer (an `R_X86_64_RELATIVE`/`RELR` GOT-style
    // slot, or an ordinary global pointer variable the linker/compiler placed) is guaranteed to
    // have -- the identical guard already applied to `fixup_stale_stack_pointers`'s heap-range
    // branch and `fork_verify`'s case (2c)/(2d)/(3) for the SAME false-positive reason each of
    // those already documents at length: `relocations.translate` succeeding only proves a raw
    // value falls within SOME tracked source range, not that it is actually a pointer -- an
    // ordinary small/packed integer sitting in `.data`/`.bss` can coincidentally satisfy that with
    // no relation to a real relocation at all.
    //
    // Confirmed live as a real, distinct instance of this exact class (not a hypothetical): the
    // same `execve` argv-corruption investigation that motivated the `fixup_stale_stack_pointers`
    // fix found `argv[0]`'s own string buffer -- a completely separate allocation from the
    // `pathname` buffer that fix already covers -- corrupted the identical way (a short C string's
    // NUL terminator plus adjacent padding bytes, read together as one `usize`, translating
    // successfully purely by numeric coincidence) via THIS function specifically: the raw value at
    // the corrupted slot was `0x7feffea60065`, 5 bytes past a 16-byte boundary, definitively not a
    // pointer this platform's allocator or linker could ever have produced.
    //
    // This is deliberately NOT the range-narrowing this function's own doc comment (above) warns
    // is unsafe to attempt again without a genuinely deeper reactive-healing improvement -- it adds
    // no exclusion to WHICH ranges get scanned (every range `private_data_ranges` already covers
    // is still scanned in full), only a value-SHAPE check on what gets healed within them, the
    // exact same kind of change the doc comment's own "second attempt" section already confirms is
    // real, sound, and independently safe (that is precisely how case (2c)'s own soundness gap was
    // closed, with no reopening of the range-narrowing livelock the third attempt hit).
    //
    // 8, not 16: BusyBox `ash`'s script-file-read buffer pointer (`g_parsefile->buf`, allocated via
    // `ckmalloc`/`malloc`, freed by `forkchild()`'s `closescript()` immediately after every real
    // `fork()`, before the child's own `execve()`) is a genuine, real, correctly-translatable
    // pointer that is only 8-byte aligned, not 16 -- confirmed live via a targeted diagnostic: the
    // slot holding it (at the exact address the crashing `free()`'s `rdi` register was loaded from
    // moments later) read a value that `relocations.translate()` resolves to precisely the
    // destination address that ends up in `rdi`, yet a 16-byte guard skipped healing it, leaving
    // the child with the STALE, untranslated (parent-space) pointer, which `free()` then dereferenced
    // as if it were valid child-space memory -- landing on unrelated mallocng metadata and tripping
    // its `assert(!(p&15))` chunk-pointer sanity check. 8 bytes is the true minimum alignment
    // guaranteed to ANY pointer on this platform (the ABI's own minimum for a 64-bit-addressable
    // type); it still correctly rejects the argv[0] false positive documented above (`0x65 & 7 ==
    // 5`, not even 8-aligned) while no longer incorrectly rejecting a genuine pointer that merely
    // isn't a fresh 16-byte-aligned mallocng chunk start (e.g. a pointer stored inside a struct
    // field, as this one is, rather than a malloc() return value used directly).
    const MIN_POINTER_ALIGN: usize = 8;
    for (source_range, dest_base) in relocations.private_data_ranges() {
        let mut addr = dest_base;
        let dest_top = dest_base + source_range.len();
        while addr < dest_top {
            let slot = UserPtrMut::<usize>::from_usize(addr);
            if let Some(value) = slot.read_at_offset::<Platform>(0)
                && value.is_multiple_of(MIN_POINTER_ALIGN)
                && let Some(translated) = relocations.translate(value)
            {
                // Was a DIAGNOSTIC here (temporary, per its own since-removed comment: "do not
                // commit"): an unconditional `line_util_log::error!` on every heal whose
                // translated value lands in an executable destination range, meant to test the
                // over-healing theory directly (`translate` is a RANGE-MEMBERSHIP check, not a
                // value-identity one, so an ordinary integer that happens to fall in some
                // tracked range's numeric span gets rewritten -- the same hazard
                // `AddressRelocations::private_data_ranges_excluding_anonymous_mmap`'s doc
                // comment documents for mmap arenas).
                //
                // Removed as the root cause of a real host crash, not just log noise: this
                // crate is `#![no_std]`, so the diagnostic could not even be gated behind a
                // host env-var check the way sibling diagnostics elsewhere in this codebase
                // are. A `bash -c` fork-without-exec repro under `LINE_PROCESS_FORK=1` hit
                // this branch hundreds of times in one fork (`healed_count=2460` total over the
                // whole pass), each firing a full `tracing`-backed formatted log event
                // (allocation + I/O) from inside the fork-time relocation-healing window -- the
                // same window `line_platform_windows_userland`'s own `!is_in_guest` VEH
                // branch doc comments already document as prone to a transient Windows
                // FS_BASE-clear race for host code. The crash this triggered
                // (`[diag-unrecov-av] ... addr=0xc0000100 ... is_in_guest=false -- no
                // exception-table entry found`) carries `0xc0000100` == `STATUS_VARIABLE_
                // NOT_FOUND`, a leaked-NTSTATUS-in-register signature this codebase's own
                // archived investigation notes (`docs/AGENTS_ARCHIVE_2026-09-03.md`) already
                // tie to Windows API activity reached from host code, not to guest memory
                // content -- consistent with the logging burst, not the pointer-healing
                // arithmetic itself, being the proximate trigger. If this diagnostic is needed
                // again, prefer a `static AtomicBool`/`OnceLock` toggled from the host side
                // (e.g. via a platform hook), not a direct `std::env` read, since this module
                // has no `std`.
                let _ = slot.write_at_offset::<Platform>(0, translated);
            }
            addr += core::mem::size_of::<usize>();
        }
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    /// Called when the task is exiting.
    ///
    /// # Reparenting orphaned children onto this process's own (still-live) parent, or the
    /// # bootstrap process
    ///
    /// If this call detaches this process's *last* thread (i.e. the whole process is exiting, not
    /// just one thread of a multi-threaded process), any of this process's own children that are
    /// still running and have not yet been `wait4()`-ed for are moved onto this process's own
    /// still-live parent's child list -- or, if that parent is itself already fully gone, onto the
    /// shim's bootstrap process's child list -- mirroring real Linux's reparent-to-the-nearest-
    /// live-ancestor (traditionally `init`, or a `PR_SET_CHILD_SUBREAPER`) behavior for orphaned
    /// processes.
    ///
    /// Without this, an orphaned grandchild becomes permanently unreapable: nothing in the shim
    /// ever tracked a process's grandchildren, only its immediate children (`Process::children`),
    /// so once the immediate parent exits, the grandchild's `(pid, Process)` entry existed nowhere
    /// any living task could `wait4()` for -- its eventual `exit_group()` / `detach_thread()`
    /// would still correctly decrement its own `nr_threads` and call `wake_all()`, but into a
    /// void, since no thread was ever going to be blocked in `wait_for_exit()` on it. This is not
    /// a lost-wakeup race (the wake genuinely has no listener, ever) -- it is a missing
    /// notification *path*, one layer up from the actual exit bookkeeping.
    ///
    /// This is a real, independently confirmed gap (reproduced directly, no network involved:
    /// `sh -c "timeout 5 tar -tzf <a 2-gzip-member .tar.gz>"` -- busybox's `timeout` applet forks
    /// an intermediate helper process that execs and exits almost immediately, orphaning the
    /// actual `tar` process it started; before this fix, `tar`'s successful `exit_group` had no
    /// path back to anything still waiting on it), and this fix does make that orphan reapable
    /// where it previously was not (`Process::children`/`live_parent` now correctly track and
    /// surface it). It has the same *shape* as the fork/exit chain in the deterministic
    /// `apk add nodejs` / `icu-data-en` post-install-script hang this investigation was chasing
    /// (`ash` forks a subshell to run the trigger script, the subshell forks and execs the actual
    /// script interpreter and exits before it finishes) -- but reproducing the minimal `timeout`
    /// case above with this fix applied still hangs identically, so this fix alone does *not*
    /// fully resolve that hang; there is at least one more distinct bug in that path not yet
    /// root-caused. Landed as its own correct, independently-verified fix rather than withheld
    /// pending the remainder, per this investigation's standing discipline of not overclaiming
    /// resolution.
    pub(crate) fn prepare_for_exit(&mut self) {
        line_util_log::debug!(tid:% = self.tid.get(); "prepare_for_exit: entry (Task dropping)");
        // Snapshot + detach BEFORE `detach_from_process_deferred()` below: that call's own
        // `detach_thread` unconditionally calls `signal_vfork_done()` when it observes the last
        // thread exiting, clearing the `vfork_done` flag `detach_pm_for_vfork_execve` itself
        // gates on -- calling the detach AFTER that point (as an earlier version of this fix
        // did) always observed an already-cleared flag and silently no-op'd, never actually
        // swapping the `PageManager`. Detaching here, first, is safe and idempotent regardless
        // of whether this turns out to be the last thread: a non-last-thread exit is always a
        // plain `pthread_exit`-style thread exit within an already-`execve`'d (or never-vforked)
        // process, for which this is already a guaranteed no-op (`vfork_done` is only ever
        // nonzero for a `CLONE_VFORK` child's OWN initial thread, between `clone()` and its own
        // first `execve`/`exit`).
        let _ = self.process().detach_pm_for_vfork_execve(&self.global.line);
        // Deferred: do NOT wake `wait4`/`wait_for_exit` waiters yet. See
        // `Process::detach_thread`'s doc comment -- a parent's `wait4()` must never be allowed to
        // return before this process's fds are released below, mirroring real Linux's `do_exit()`
        // ordering (`exit_files` before the task becomes reapable). Waking early was a genuine,
        // shim-only observable-timing divergence from real Linux on this exact path: a pipeline
        // parent's `wait4()` could return while a just-exited child's pipe fd was still open from
        // a peer's point of view.
        let (notify, process_exited) = self.thread.borrow().detach_from_process_deferred();
        line_util_log::debug!(tid:% = self.tid.get(), process_exited:% = process_exited; "prepare_for_exit: detach_from_process done");
        if process_exited {
            // Real Linux implicitly closes every fd a process holds when its last thread exits,
            // releasing each open file description's reference so peers (e.g. a pipe's reader,
            // waiting for EOF once the last writer goes away) are correctly notified. This
            // shim's fd bookkeeping does not do that automatically -- see
            // `close_all_fds_on_process_exit`'s doc comment for the real, reproduced hang this
            // fixes (a pipe reader blocking forever because a writer's fd was never released on
            // the writer's ordinary process exit). Must happen before reparenting orphans below,
            // though the ordering relative to reparenting is not itself load-bearing -- fd
            // closure and child reparenting are independent cleanup steps. It MUST, however,
            // happen before `notify_detached` below -- see this function's comment above.
            self.close_all_fds_on_process_exit();
            line_util_log::debug!(tid:% = self.tid.get(); "DIAG prepare_for_exit: close_all_fds done");
            // Real Linux's `do_exit()` -> `exit_mm()` -> `exit_shm()`: the address space is going
            // away, so every SysV shm attachment this process still holds goes with it. Same
            // reason it belongs next to the fd cleanup -- both are "the last thread is gone, drop
            // what only this process could reference", and both must precede `notify_detached`.
            self.detach_sysv_shm_on_process_exit();
            // Drop this process's `/proc/self` snapshot along with its fds. Not optional
            // housekeeping: the entry holds the whole `cmdline`, `environ` and `auxv`, plus an
            // `Arc` closure that keeps this process's page-manager mapping table alive for as long
            // as the entry lives. A session that starts thousands of short-lived processes -- any
            // desktop, via every shell script in its startup path -- would otherwise accumulate
            // every one of them for the life of the runner. See
            // `line::fs::procfs::ProcSelfTable::remove`.
            self.global.proc_self_info.write().remove(self.pid.get());
            let orphans = self.process().take_children();
            line_util_log::debug!(tid:% = self.tid.get(), n_orphans:% = orphans.len(); "DIAG prepare_for_exit: take_children done");
            if !orphans.is_empty() {
                let target = self
                    .process()
                    .live_parent()
                    .or_else(|| self.global.bootstrap_process.get().cloned());
                if let Some(target) = target
                    && !Arc::ptr_eq(&target, &self.process())
                {
                    target.adopt_children(orphans);
                }
            }

            // Deliver this process's `exit_signal` (almost always `SIGCHLD`) to its still-live
            // parent, exactly as real Linux's `do_exit()` does via `do_notify_parent()`. Real
            // Linux's default disposition for `SIGCHLD` is `SIG_IGN` -- correctly modeled already
            // (`line_common_linux::signal`'s disposition table) -- so merely queuing it is safe
            // even for a parent that never installed a handler; a parent that DOES install one
            // (every real event-loop runtime -- libuv's `child_process`/`uv_signal_t` included)
            // needs exactly this wakeup to know it is time to call `wait4()`/`waitpid()` and reap
            // the child.
            //
            // Confirmed live via LINE_LOG debug tracing: without this, a `fork()`+`execve()`+
            // `exit()` child that completes correctly and quickly at the syscall level (clone,
            // execve, exit_group, full teardown, all observed to finish in well under 100ms) is
            // never observed by a Node.js parent's `child_process.spawn()` `exit` callback at
            // all -- libuv's own `SIGCHLD` handler, which is what actually triggers its reaping
            // loop, has nothing to wake it, so the callback simply never fires no matter how long
            // the parent waits. This is the root cause of `npx`-based tools (which spawn helper
            // processes and wait on their completion) hanging indefinitely even after the
            // fork_verify livelock fixes elsewhere in this investigation.
            //
            // Uses the exact same `shared_pending.push` + `interrupt_all_threads` pattern
            // `do_kill`'s `deliver_to_child` closure already uses for the opposite direction (a
            // live parent signaling a child) -- no new signal-delivery mechanism, just the
            // existing one wired to a new trigger point. A no-op for the bootstrap process (no
            // parent) or a raw `clone()` caller that explicitly passed `exit_signal == 0` (real
            // Linux's own "no signal on exit" encoding -- see `Process::exit_signal`'s doc
            // comment).
            let exit_signal_diag = self.process().exit_signal;
            let live_parent_diag = self.process().live_parent().is_some();
            line_util_log::debug!(
                tid:% = self.tid.get(),
                exit_signal:? = exit_signal_diag,
                has_live_parent:% = live_parent_diag;
                "DIAG prepare_for_exit: parent-notify gate check"
            );
            if let Some(exit_signal) = self.process().exit_signal
                && let Ok(signal) = line_common_linux::signal::Signal::try_from(exit_signal)
                && let Some(parent) = self
                    .process()
                    .live_parent()
                    .or_else(|| self.global.bootstrap_process.get().cloned())
                && !Arc::ptr_eq(&parent, &self.process())
            {
                line_util_log::debug!(
                    tid:% = self.tid.get();
                    "DIAG prepare_for_exit: calling parent.interrupt_all_threads()"
                );
                let status = self.process().inner.lock().exit_status;
                // `si_pid` names this child as the PARENT sees it, not as it sees itself: a
                // `CLONE_NEWPID` namespace's init is pid 1 to itself and something else entirely
                // to the process that cloned it. Every other task of a namespace was created by
                // another task OF that namespace, so its parent is in it -- which leaves the init
                // (pid 1 of a non-initial namespace) as the only case whose parent sits outside.
                let own_ns = self.pid_ns.get();
                let parent_ns =
                    if own_ns != crate::syscalls::pidns::INITIAL_NS && self.guest_pid() == 1 {
                        self.global.pid_namespaces.parent_of(own_ns)
                    } else {
                        own_ns
                    };
                parent.shared_pending.lock().push(
                    &parent.limits,
                    signal,
                    super::signal::siginfo_child(
                        signal,
                        self.global
                            .pid_namespaces
                            .pid_in(self.pid.get(), parent_ns)
                            .unwrap_or(self.guest_pid()),
                        self.creds().uid,
                        status,
                    ),
                );
                parent.interrupt_all_threads();
            }
        }
        if notify {
            self.process().notify_detached();
        }
        line_util_log::debug!(tid:% = self.tid.get(); "DIAG prepare_for_exit: notify_detached done");

        if let Some(clear_child_tid) = self.thread.borrow().clear_child_tid.take() {
            line_util_log::debug!(tid:% = self.tid.get(); "DIAG prepare_for_exit: clear_child_tid futex wake start");
            // Clear the child TID if requested
            // TODO: if we are the last thread, we don't need to clear it
            let _ = clear_child_tid.write_at_offset::<Platform>(0, 0);
            // Cast from *i32 to *u32
            let clear_child_tid = UserPtrMut::from_usize(clear_child_tid.as_usize());
            // The kernel wakes this word with shared (non-private) semantics, whatever the joiner
            // used: a `pthread_join` on a thread in another host process waits without
            // `FUTEX_PRIVATE_FLAG`. A private wake here goes to this process's own table and never
            // reaches that waiter, so the joiner parks forever.
            let _ = self.sys_futex(line_common_linux::FutexArgs::Wake {
                addr: clear_child_tid,
                flags: line_common_linux::FutexFlags::empty(),
                count: 1,
            });
            line_util_log::debug!(tid:% = self.tid.get(); "DIAG prepare_for_exit: clear_child_tid futex wake done");
        }
        line_util_log::debug!(tid:% = self.tid.get(); "DIAG prepare_for_exit: about to check robust_list");
        if let Some(robust_list) = self.thread.borrow().robust_list.take() {
            line_util_log::debug!(tid:% = self.tid.get(); "DIAG prepare_for_exit: wake_robust_list start");
            let _ = self.wake_robust_list(robust_list);
            line_util_log::debug!(tid:% = self.tid.get(); "DIAG prepare_for_exit: wake_robust_list done");
        }
        if !process_exited {
            // A dying THREAD's own tid is free immediately -- every namespace above it had a pid
            // for it. A PROCESS's rows are released when its parent reaps it (`sys_wait4`), not
            // here: the parent still has to be told the pid it knew that child by.
            self.global.pid_namespaces.release(self.tid.get());
        }
        if process_exited {
            // Linux destroys a PID namespace when its INIT (pid 1 in it) exits -- it
            // `zap_pid_ns_processes`es everything else still in it and puts the namespace, whether
            // or not any of those processes has been reaped. Chromium depends on exactly that: it
            // forks every renderer/utility into its own `CLONE_NEWPID` namespace and its zygote
            // reaps a child only when the browser explicitly asks (`Zygote::to_reap_`,
            // `zygote_linux.cc:172`) -- so a child that nobody asked about stays a zombie, and
            // without this the namespace (and the one slot of `MAX_NAMESPACES` it occupies) stayed
            // referenced by that zombie forever. Measured: 256 slots all still `sealed` and all
            // still referenced after ~62 s, so `clone(CLONE_NEWPID)` began answering EAGAIN, the
            // zygote's `fork()` returned -1 and Chromium logged `Zygote could not fork`.
            let ns = self.pid_ns.get();
            // Same A/B switch as `create`'s `reclaim_dead`: with it set, this behaves exactly as it
            // did before -- a namespace stayed referenced by a zombie init until its parent
            // happened to reap it, and the slot was never recycled.
            if ns != crate::syscalls::pidns::INITIAL_NS
                && self.ns_pid.get() == 1
                && !self.global.platform.env_flag("LINE_PIDNS_RECLAIM_OFF")
            {
                self.global.pid_namespaces.init_exited(ns);
            }
            // Real Linux's own `do_exit()` -> `exit_mm()` releases the whole address space once
            // the last thread of a process exits, exactly like `execve()` already does via
            // `release_memory` (`process.rs`'s own `sys_execve`, above). This shim's ordinary
            // `exit`/`exit_group` path never did the same -- a real, confirmed gap: an exited
            // guest process's ENTIRE host-committed memory footprint (line runs guest
            // "processes" as real Windows threads sharing ONE host address space) survived
            // forever, invisible to any later, unrelated guest process's own `mmap()`
            // bookkeeping. Traced live to be the root cause of the long-standing fork()+execve()
            // mallocng `.meta=0` crash: a later allocation's `get_unmmaped_area`-computed
            // "soft-reserved" tail space (see `create_mapping`'s `DEFAULT_RESERVED_SPACE_SIZE`
            // doc comment) walks straight through this leaked, still-committed memory without
            // any real Windows fault to signal it, so stale mallocng group headers from the
            // exited process's own heap survive into what a brand-new allocation's neighbor
            // believes is untouched space.
            //
            // Placed at the very END of this function, after `clear_child_tid`'s futex wake and
            // `wake_robust_list` -- both genuinely read/write guest memory and must run first.
            // Matches `sys_execve`'s own `release_memory` closure exactly: don't release
            // reserved/foreign-host-placeholder mappings (bare `VmFlags::empty()`), but DO
            // release this process's own leaked fork-group padding (`VM_OWN_FORK_PADDING`) --
            // see that flag's own doc comment for why the two must be distinguished, and why
            // conflating them (both previously bare `VmFlags::empty()`) was the actual root
            // cause of the crash this comment already describes above.
            //
            // The `detach_pm_for_vfork_execve` call at this function's own top (before
            // `detach_from_process_deferred` can clear `vfork_done`) already ensured
            // `self.process().pm()` below is a private, freshly-detached `PageManager` for a
            // `CLONE_VFORK` child that never successfully `execve`'d -- see that call's own doc
            // comment for the full history (a real, confirmed, racy SIGSEGV this fixes: a
            // `vfork()`ed child exiting via the ordinary exit path, not `execve`, previously
            // released the STILL-SHARED address space out from under its live, suspended
            // parent).
            // `VM_FOREIGN_LIVE_NEVER_REPLACE` (see its own doc comment) is EXCLUDED here too, for
            // the same reason plain `VmFlags::empty()` is: it marks memory a DIFFERENT, still-live
            // process owns (a `CLONE_VFORK` child's own detached `Vmem`, seeded from the parent's
            // occupied ranges at detach time) -- non-empty so `insert_mapping`'s `Replace` check
            // refuses to place anything over it, but NOT this process's own memory to free. Without
            // this exclusion, `!vm.is_empty()` alone swept these up as "real, mine, releasable" and
            // issued a genuine platform `deallocate_pages`/`VirtualFree` against the PARENT's live
            // memory (confirmed live: a vfork grandchild's own exit hit exactly this path against
            // an entry covering Windows' own `KUSER_SHARED_DATA` page at `0x7ffe0000`, "The handle
            // is invalid", which took down the whole real process -- including an unrelated
            // sibling thread, e.g. `Xvfb`'s own X-server-serving main thread).
            let release = |_r: Range<usize>, vm: VmFlags| {
                (!vm.is_empty() || vm.contains(VmFlags::VM_OWN_FORK_PADDING))
                    && !vm.contains(VmFlags::VM_FOREIGN_LIVE_NEVER_REPLACE)
            };
            if let Err(err) = unsafe { self.process().pm().release_memory(release) } {
                line_util_log::warn!(tid:% = self.tid.get(), err:? = err; "prepare_for_exit: release_memory failed");
            }
        }
        line_util_log::debug!(tid:% = self.tid.get(); "DIAG prepare_for_exit: exiting fn");
        if process_exited {
            self.signal_native_vfork_gate();
        }
        if process_exited {
            self.release_record_locks();
            self.global.registry_remove(self.pid.get());
        }
        // Only the guest process this host process was natively forked AS may end it -- see
        // `NATIVE_FORK_CHILD_PID`'s doc comment: a short-lived in-process child of that process
        // (Chromium's `CLONE_VFORK` chroot helper) reports `process_exited == true` too, and
        // ending the host process there killed the zygote before it could send `ZYGOTE_OK`.
        let native_fork_child_pid = NATIVE_FORK_CHILD_PID.load(Ordering::Relaxed);
        let ends_host_process = process_exited
            && IS_NATIVE_FORK_CHILD.load(Ordering::Relaxed)
            && native_fork_child_pid != 0
            && native_fork_child_pid == self.pid.get();
        line_util_log::debug!(
            tid:% = self.tid.get(), pid:% = self.pid.get(),
            process_exited:% = process_exited,
            native_fork_child_pid:% = native_fork_child_pid,
            ends_host_process:% = ends_host_process;
            "DIAG prepare_for_exit: native-fork host-process exit decision"
        );
        if ends_host_process {
            // Shell convention: a signal death reads back as `128 + signo`; a raw host exit code
            // cannot carry `WIFSIGNALED`, which the parent's `wait4` would otherwise report.
            crate::diag::emit_child_exit_trail(
                self.global.platform,
                self.pid.get(),
                self.tid.get(),
                -1,
                &self.comm.get(),
                "prepare",
            );
            crate::diag::emit_child_exit_last_trail(
                self.global.platform,
                self.pid.get(),
                self.tid.get(),
                -1,
                &self.comm.get(),
                "prepare",
            );
            let code = match self.process().wait_for_exit() {
                ExitStatus::Exit(code) => i32::from(code) & 0xff,
                ExitStatus::Signal(sig) => 128 + sig.as_i32(),
            };
            self.global.platform.exit_native_fork_child(code);
        }
    }

    pub(crate) fn sys_exit(&self, status: i32) {
        // Process-timeline diagnostic (advisor-db spec item 3), on its OWN dedicated
        // `line_diag::process_timeline` tracing target rather than nested under this
        // module's `debug!`/implicit-module-target sites -- see the 74th-pass note by
        // `sys_execve`'s own DIAG_TIMELINE emit below for why (that one call site is the
        // canonical explanation; all five DIAG_TIMELINE sites share the fix).
        line_util_log::__private::tracing::event!(
            target: "line_diag::process_timeline",
            line_util_log::__private::tracing::Level::DEBUG,
            pid = %self.pid.get(),
            comm = ?self.comm.get(),
            status = %status,
            "DIAG_TIMELINE exit"
        );
        self.print_diag_reports_if_bootstrap_process();
        if IS_NATIVE_FORK_CHILD.load(Ordering::Relaxed) {
            crate::diag::emit_child_exit_trail(
                self.global.platform,
                self.pid.get(),
                self.tid.get(),
                status,
                &self.comm.get(),
                "exit",
            );
            crate::diag::emit_child_exit_last_trail(
                self.global.platform,
                self.pid.get(),
                self.tid.get(),
                status,
                &self.comm.get(),
                "exit",
            );
        }
        // The `Task` will be dropped on the way out of the shim, which will
        // call `self.prepare_for_exit()`.
        self.global.platform.end_fork_child_verification();
        self.exit_thread(status.trunc());
    }

    pub(crate) fn sys_exit_group(&self, status: i32) {
        // Process-timeline diagnostic -- see `sys_exit`'s own comment just above.
        line_util_log::__private::tracing::event!(
            target: "line_diag::process_timeline",
            line_util_log::__private::tracing::Level::DEBUG,
            pid = %self.pid.get(),
            comm = ?self.comm.get(),
            status = %status,
            "DIAG_TIMELINE exit_group"
        );
        self.print_diag_reports_if_bootstrap_process();
        if IS_NATIVE_FORK_CHILD.load(Ordering::Relaxed) {
            crate::diag::emit_child_exit_trail(
                self.global.platform,
                self.pid.get(),
                self.tid.get(),
                status,
                &self.comm.get(),
                "exit_group",
            );
            crate::diag::emit_child_exit_last_trail(
                self.global.platform,
                self.pid.get(),
                self.tid.get(),
                status,
                &self.comm.get(),
                "exit_group",
            );
        }
        // Tear down occurs similarly to `sys_exit`.
        self.global.platform.end_fork_child_verification();
        self.exit_group(ExitStatus::Exit(status.trunc()));
    }

    /// Prints the `LINE_STRACE_SUMMARY` table and the process-tree report when the exiting
    /// process is this run's bootstrap (top-level) process.
    ///
    /// DISCREPANCY vs. the advisor-db spec, disclosed here: the spec asks for these reports at
    /// "runner exit". `line_runner_linux_on_windows_userland::run` (which this crate's own
    /// constraints forbid editing) terminates the whole process via `std::process::exit`, which
    /// on Windows calls `ExitProcess` directly and does NOT run registered C-runtime `atexit`
    /// handlers (confirmed live: a `libc::atexit` hook registered from `main.rs`, which IS
    /// editable, never fired against this exact binary/toolchain). The bootstrap (pid 1, the
    /// initial `--initial-files` guest program) exiting is the last point inside code this task
    /// is allowed to touch that reliably runs on every real invocation, and is observationally
    /// equivalent to "runner exit" for the common case (one top-level guest program per runner
    /// invocation) -- but, unlike a true exit hook, it will not fire if the bootstrap process is
    /// killed by an unhandled fatal signal rather than exiting via `exit`/`exit_group` (that path
    /// is `syscalls/signal/mod.rs`'s fatal-signal handler, not covered here to keep this
    /// surgical), and won't fire before an even-earlier host-level crash.
    fn print_diag_reports_if_bootstrap_process(&self) {
        let is_bootstrap = self
            .global
            .bootstrap_process
            .get()
            .is_some_and(|bp| Arc::ptr_eq(bp, &self.process()));
        if !is_bootstrap {
            return;
        }
        crate::diag::print_strace_summary(|s| {
            let _ = self
                .global
                .platform
                .write_to(line::platform::StdioOutStream::Stderr, s.as_bytes());
        });
        crate::diag::print_process_tree(|s| {
            let _ = self
                .global
                .platform
                .write_to(line::platform::StdioOutStream::Stderr, s.as_bytes());
        });
    }

    /// Pass 157: after a cross-process `fork()` child has been observed to exit (but before it is
    /// reaped from the registry), pulls back any writable filesystem-layer changes it made (e.g.
    /// `apk`'s installed packages) and applies them into THIS process's own writable layer --
    /// closing the gap pass 156 (STEP 7/8 of `scratchpad/jqrepro/FINDINGS.txt`) documented: a
    /// cross-process child's independently-reconstructed in-memory filesystem previously
    /// vanished with the child's own process on exit, invisible to a later `&&`/pipeline-chained
    /// command running in the parent shell's own process. Best-effort: `None` (no export was
    /// produced, or this platform has no cross-process fork support) or a malformed archive is
    /// silently ignored rather than failing the wait -- exactly matching this child's own
    /// best-effort export (see `diag_process_fork_task_resume_probe`'s doc comment), so a lost
    /// filesystem propagation degrades to pre-pass-157 behavior instead of breaking `wait4`
    /// itself for callers that don't care about the writable layer at all.
    fn import_cross_process_writable_layer(&self, handle: line::platform::CrossProcessChildHandle) {
        let Some(tar_bytes) = self
            .global
            .platform
            .take_cross_process_writable_layer_export(handle)
        else {
            return;
        };
        let fs = self.files.borrow().fs.clone();
        if let Err(e) = line::fs::import::import_all(&*fs, &tar_bytes) {
            line_util_log::warn!(
                error:? = e;
                "wait4: failed to import cross-process child's exported writable layer"
            );
        }
    }

    /// Handle syscall `wait4`.
    ///
    /// Supports waiting for a specific child (`pid > 0`) or any child (`pid == -1`), either
    /// blocking until the child exits or, with `WNOHANG` set, returning `0` immediately if no
    /// child has exited yet (no `WUNTRACED`/`WCONTINUED` support yet -- only `WNOHANG` is
    /// recognized in `options`). `rusage` is accepted but never populated.
    /// `waitid(idtype, id, infop, options, rusage)`.
    ///
    /// Implemented because CPython's asyncio uses it for every subprocess it reaps
    /// (`asyncio/unix_events.py`'s `_do_waitpid`: `os.waitid(os.P_PID, pid, WEXITED | WNOWAIT)`,
    /// then a separate `waitpid` to actually collect). Without it that thread dies with
    /// `OSError: [Errno 38] Function not implemented`, `proc.communicate()` never completes, and
    /// every asyncio subprocess appears to hang forever -- observed live as selkies' clipboard
    /// monitor respawning `xclip` once a second indefinitely, and as its display reconfiguration
    /// never finishing, which is what kept the webtop from ever starting video capture.
    ///
    /// `WNOWAIT` is the reason this cannot simply forward to `sys_wait4`: it means "report the
    /// child's status but leave it waitable", and reaping early would make the caller's own
    /// follow-up `waitpid` fail with `ECHILD`. The child is therefore only removed from
    /// `children` when `WNOWAIT` is absent.
    pub(crate) fn sys_waitid(
        &self,
        idtype: i32,
        id: u32,
        infop: Option<UserPtrMut<i32>>,
        options: i32,
        _rusage: Option<UserPtrMut<u8>>,
    ) -> Result<usize, Errno> {
        const P_ALL: i32 = 0;
        const P_PID: i32 = 1;
        const P_PIDFD: i32 = 3;

        const WNOHANG: i32 = 0x1;
        const WEXITED: i32 = 0x4;
        const WSTOPPED: i32 = 0x2;
        const WCONTINUED: i32 = 0x8;
        const WNOWAIT: i32 = 0x0100_0000;
        // `siginfo_t` on x86-64: si_signo, si_errno, si_code are the first three 32-bit words,
        // then 4 bytes of padding, then the SIGCHLD arm of `_sifields` at byte offset 16 --
        // si_pid, si_uid, si_status. Indices below are in 32-bit units, so 4/5/6 are bytes
        // 16/20/24. Unlike `wait4`'s packed status word, si_status carries the RAW exit code
        // (or signal number), not an encoded value.
        const SIGCHLD: i32 = 17;
        const CLD_EXITED: i32 = 1;
        const CLD_KILLED: i32 = 2;

        // Linux requires at least one state to wait for; without this a caller that forgot
        // `WEXITED` would block forever instead of being told its arguments are wrong.
        if options & (WEXITED | WSTOPPED | WCONTINUED) == 0 {
            return Err(Errno::EINVAL);
        }

        let no_hang = options & WNOHANG != 0;
        let no_reap = options & WNOWAIT != 0;
        let process = self.process();

        let target_pid: i32 = match idtype {
            P_ALL => -1,
            P_PID => i32::try_from(id).map_err(|_| Errno::EINVAL)?,
            P_PIDFD => self.pidfd_target(i32::try_from(id).map_err(|_| Errno::EBADF)?)?,
            // `P_PGID`/`P_PIDFD`: this shim tracks only its own `pgid` and has no registry to
            // resolve another group with, exactly as `sys_wait4` documents for `pid < -1`.
            // `ECHILD` ("no child matched") is the honest answer; `EINVAL` would blame the
            // caller's arguments, which are fine.
            _ => {
                log_unsupported!("waitid idtype={idtype}");
                return Err(Errno::ECHILD);
            }
        };
        // Same translation `sys_wait4` does: a `P_PID` id is a pid in the CALLER's namespace, and
        // every registry below keys on the internal one. `P_ALL` (`-1`) needs none.
        let target_pid = if target_pid > 0 {
            self.resolve_guest_pid(target_pid).unwrap_or(i32::MAX)
        } else {
            target_pid
        };

        // A child forked as a separate OS process is not in `children`; `wait4` already knows how to
        // wait for one, so borrow it and translate the packed status back into a `waitid` result.
        let cross_process_target = if target_pid == -1 {
            process.children.lock().is_empty() && !process.cross_process_children.lock().is_empty()
        } else {
            process.find_cross_process_child(target_pid).is_some()
        };
        let cross_process_result = if cross_process_target {
            // `sys_wait4` reaps the child and, with it, releases the pids every namespace had for
            // it -- so the internal pid this needs for its own bookkeeping has to be known before
            // the call can be translated back from the guest pid it returns. A targeted wait names
            // it directly; `P_ALL` takes whichever one the call removed from the registry.
            let cross_before: alloc::vec::Vec<i32> = if target_pid == -1 {
                process
                    .cross_process_children
                    .lock()
                    .iter()
                    .map(|(p, _)| *p)
                    .collect()
            } else {
                alloc::vec::Vec::new()
            };
            let mut packed: i32 = 0;
            let packed_ptr = UserPtrMut::from_usize((&raw mut packed).expose_provenance());
            let wait_options = if no_hang { WNOHANG } else { 0 };
            let reaped = self.sys_wait4(target_pid, Some(packed_ptr), wait_options, None)?;
            if reaped == 0 {
                if let Some(infop) = infop {
                    for i in 0..7 {
                        let _ = infop.write_at_offset::<Platform>(i, 0);
                    }
                }
                return Ok(0);
            }
            // The exit code is the wait status's second byte, reinterpreted as the signed `i8`
            // that `ExitStatus::Exit` carries; the wrap is the point.
            #[allow(
                clippy::cast_sign_loss,
                clippy::cast_possible_wrap,
                clippy::cast_possible_truncation
            )]
            let status = if packed.trailing_zeros() >= 7 {
                ExitStatus::Exit(((packed >> 8) & 0xff) as u8 as i8)
            } else {
                match line_common_linux::signal::Signal::try_from(packed & 0x7f) {
                    Ok(sig) => ExitStatus::Signal(sig),
                    Err(_) => ExitStatus::Exit(0),
                }
            };
            // A targeted wait names the child directly; `P_ALL` took whichever one is no longer
            // registered now that `sys_wait4` has reaped it.
            let internal_pid = if target_pid > 0 {
                target_pid
            } else {
                let after: alloc::vec::Vec<i32> = process
                    .cross_process_children
                    .lock()
                    .iter()
                    .map(|(p, _)| *p)
                    .collect();
                cross_before
                    .iter()
                    .copied()
                    .find(|p| !after.contains(p))
                    .unwrap_or(target_pid)
            };
            Some((internal_pid, status))
        } else {
            None
        };

        let (child_pid, exit_status) = if let Some(done) = cross_process_result {
            done
        } else if target_pid == -1 {
            if process.children.lock().is_empty() {
                return Err(Errno::ECHILD);
            }
            let mut found = None;
            let mut poll_once = || {
                let children = process.children.lock();
                for (p, c) in children.iter() {
                    if let Some(status) = c.try_wait_for_exit() {
                        found = Some((*p, status));
                        return true;
                    }
                }
                false
            };
            if no_hang {
                if !poll_once() {
                    // `WNOHANG` with nothing ready: Linux returns success with a zeroed
                    // `si_pid`, which is how the caller distinguishes it from a real result.
                    if let Some(infop) = infop {
                        for i in 0..7 {
                            let _ = infop.write_at_offset::<Platform>(i, 0);
                        }
                    }
                    return Ok(0);
                }
            } else {
                match self.wait_cx().wait_until(&mut poll_once) {
                    Ok(()) => {}
                    Err(line::event::wait::WaitError::Interrupted) => {
                        // Same race `sys_wait4` documents at length: the SIGCHLD that announces
                        // the exit is itself observed as a pending interrupt, so re-poll once
                        // before surfacing EINTR.
                        if !poll_once() {
                            return Err(Errno::EINTR);
                        }
                    }
                    Err(line::event::wait::WaitError::TimedOut) => {
                        unreachable!("wait_until with no deadline never returns TimedOut")
                    }
                }
            }
            found.expect("poll_once only returns true after `found` is set")
        } else {
            let child_process = {
                let children = process.children.lock();
                let Some(idx) = children.iter().position(|(p, _)| *p == target_pid) else {
                    return Err(Errno::ECHILD);
                };
                children[idx].1.clone()
            };
            let exit_status = if no_hang {
                let Some(exit_status) = child_process.try_wait_for_exit() else {
                    if let Some(infop) = infop {
                        for i in 0..7 {
                            let _ = infop.write_at_offset::<Platform>(i, 0);
                        }
                    }
                    return Ok(0);
                };
                exit_status
            } else {
                child_process.wait_for_exit()
            };
            (target_pid, exit_status)
        };

        if !no_reap {
            process.children.lock().retain(|(p, _)| *p != child_pid);
            self.xproc_unregister(child_pid);
            self.global.pid_namespaces.release(child_pid);
        }

        if let Some(infop) = infop {
            let (code, status) = match exit_status {
                ExitStatus::Exit(c) => (CLD_EXITED, i32::from(c)),
                ExitStatus::Signal(sig) => (CLD_KILLED, sig.as_i32()),
            };
            let _ = infop.write_at_offset::<Platform>(0, SIGCHLD);
            let _ = infop.write_at_offset::<Platform>(1, 0);
            let _ = infop.write_at_offset::<Platform>(2, code);
            let _ = infop.write_at_offset::<Platform>(3, 0);
            // `si_pid`: the pid the CALLER knows this child by, exactly like `wait4`'s return
            // value -- not the internal pid.
            let _ = infop
                .write_at_offset::<Platform>(4, self.guest_pid_of(child_pid).unwrap_or(child_pid));
            let _ = infop.write_at_offset::<Platform>(5, 0);
            let _ = infop.write_at_offset::<Platform>(6, status);
        }

        // `waitid` reports the child through `infop` and returns 0, unlike `wait4` which
        // returns the pid.
        Ok(0)
    }

    pub(crate) fn sys_wait4(
        &self,
        pid: i32,
        wstatus: Option<UserPtrMut<i32>>,
        options: i32,
        _rusage: Option<UserPtrMut<u8>>,
    ) -> Result<usize, Errno> {
        // Shared by both the `pid == -1` ("any child") bounded-repoll fallback (below) and the
        // targeted `pid > 0` cross-process branch (twenty-fourth pass: that branch previously
        // called `wait_for_cross_process_exit` directly, an unbounded blocking wait with NO
        // repoll fallback at all -- the exact same lost-cross-process-wake hazard already
        // documented and fixed for `pid == -1` in the twenty-first pass, just never ported to
        // this sibling branch. Live-caught via two `cdb -pv` snapshots 20s apart, byte-identical
        // `sys_wait4 -> RawMutex::block_or_maybe_timeout` frame: a shell's `wait` for one specific
        // cross-process-forked child (e.g. `_nofork_tick`'s own forking `sleep` fallback under
        // dash) parks forever if that child's exit notify is ever lost, exactly like the already-
        // fixed `pid == -1` case, blocking the whole boot script indefinitely at a step the AF_UNIX
        // rendezvous mechanism has nothing to do with.
        const WAIT4_REPOLL_INTERVAL: core::time::Duration = core::time::Duration::from_millis(15);
        const WNOHANG: i32 = 0x1;
        enum AnyChildExit {
            Thread(i32, ExitStatus),
            CrossProcess(i32, u32),
        }
        line_util_log::debug!(tid:% = self.tid.get(), pid:% = pid, options:% = options; "drm-diag: sys_wait4 entry");
        let no_hang = options & WNOHANG != 0;
        let process = self.process();

        // `wait4(0, ...)` means "any child in MY process group". A process's children inherit
        // its pgid at fork, and `setpgid` here can only ever retarget the CALLING process (there
        // is no global pid registry to look another process up in -- see `pgid`'s doc comment),
        // so a child can only be in a different group if it moved ITSELF after forking. For the
        // shells and job-control callers that use this form, that has not happened by the time
        // they wait, making "my process group" and "any of my children" the same set here.
        //
        // This previously fell into the rejection below and returned EINVAL, which is a lie
        // about the CALLER's arguments -- they are perfectly valid -- rather than about our
        // support, and a caller cannot distinguish it from a real usage error. Same
        // errno-as-API problem as namespace clone flags returning EINVAL instead of EPERM.
        let pid = if pid == 0 { -1 } else { pid };

        // A guest names the child it wants by the pid IT sees, in ITS OWN namespace -- the pid a
        // `CLONE_NEWPID` child was given at birth (1, for the namespace's first task), not the
        // internal pid every registry below keys on. `0`/`-1`/`< -1` are the namespace-independent
        // "my group"/"any child"/"group `-pid`" encodings and pass through untouched. A pid this
        // namespace cannot see becomes one no lookup can match, which is Linux's `ECHILD` for
        // waiting on a child you cannot name -- never the internal pid that number spells for
        // somebody else.
        let pid = if pid > 0 {
            self.resolve_guest_pid(pid).unwrap_or(i32::MAX)
        } else {
            pid
        };
        // ...and the pid `wait4` RETURNS is spelled the same way: a parent that just reaped its
        // `CLONE_NEWPID` child must be told the pid it knows that child by.
        let reported_pid = |internal: i32| self.guest_pid_of(internal).unwrap_or(internal);

        if !(pid > 0 || pid == -1) {
            // A wait for a DIFFERENT process group (pid < -1) genuinely cannot be answered: we
            // track only our own `pgid`, never other processes', so we cannot tell which
            // children belong to the requested group. ECHILD ("no child matched") is the honest
            // report and is what real Linux returns for a group with no matching children;
            // EINVAL would instead claim the caller passed something malformed.
            log_unsupported!("wait4 with pid={pid} (wait for another process group)");
            return Err(Errno::ECHILD);
        }

        // Cross-process children (pass 141, `LINE_PROCESS_FORK=1`) are tracked in a separate
        // registry from thread-based children (see `Process::cross_process_children`'s doc
        // comment on why: a genuinely separate OS process cannot share this process's
        // `Arc<Process>`). Check it FIRST for a targeted `pid > 0` wait -- a pid can only ever
        // appear in one of the two registries -- and prefer it over `children` for `pid == -1`
        // only when `children` itself has nothing to offer, so an existing thread-based-only
        // caller's `pid == -1` behavior is completely unaffected by this addition.
        if pid > 0
            && let Some(handle) = process.find_cross_process_child(pid)
        {
            let raw_exit = if no_hang {
                let Some(raw_exit) = self.global.platform.try_wait_for_cross_process_exit(handle)
                else {
                    return Ok(0);
                };
                raw_exit
            } else {
                // Bounded-repoll fallback, same mechanism and same reason as the `pid == -1`
                // branch below (see its own doc comment) -- a raw, unbounded
                // `wait_for_cross_process_exit` here relies entirely on the cross-process exit
                // notifier's wake arriving, which is the exact wake class already known to be
                // lossy. Re-poll `try_wait_for_cross_process_exit` directly on our own bound
                // instead of trusting the notify alone.
                let mut raw_exit = None;
                loop {
                    match self
                        .wait_cx()
                        .with_timeout(WAIT4_REPOLL_INTERVAL)
                        .wait_until(|| {
                            raw_exit = self.global.platform.try_wait_for_cross_process_exit(handle);
                            raw_exit.is_some()
                        }) {
                        Ok(()) => break,
                        Err(line::event::wait::WaitError::TimedOut) => {}
                        Err(line::event::wait::WaitError::Interrupted) => {
                            // Same race as the `pid == -1` branch's own `Interrupted` handling:
                            // the child's own exit-notify SIGCHLD can itself be observed as "an
                            // interrupt is pending" and short-circuit `wait_until` before
                            // `poll_once` ever runs again. Re-check synchronously before
                            // surfacing a spurious `EINTR`.
                            raw_exit = self.global.platform.try_wait_for_cross_process_exit(handle);
                            if raw_exit.is_none() {
                                return Err(Errno::EINTR);
                            }
                            break;
                        }
                    }
                }
                raw_exit.expect("loop only exits Ok/break-with-Interrupted once raw_exit is set")
            };
            self.import_cross_process_writable_layer(handle);
            process.reap_cross_process_child(pid);
            self.xproc_unregister(pid);
            // A no-op unless this child died before releasing its own slot.
            if let Some(child_host) = self.global.platform.cross_process_child_host_pid(handle) {
                self.global
                    .release_cross_process_fork_slot_for_child(child_host);
            }
            // Forget this child's per-namespace pids NOW that it has been reaped -- not before:
            // `reported_pid` above is the last thing that still needs them, and once the parent
            // has been told the pid it knew this child by, no namespace can name it again.
            let reported = reported_pid(pid);
            self.global.pid_namespaces.release(pid);
            let encoded = decode_cross_process_wait_status(raw_exit);
            if let Some(wstatus) = wstatus {
                let _ = wstatus.write_at_offset::<Platform>(0, encoded);
            }
            return Ok(usize::try_from(reported).unwrap_or(0));
        }

        // `wait4(-1, ...)` ("any child") must poll BOTH registries uniformly. An earlier, narrower
        // fix (pass 156) consulted `cross_process_children` only when `children` was ALREADY
        // empty at call time -- backwards for the common real shape: an unrelated thread-based
        // child left registered (e.g. a shell's own earlier foreground `mkdir`/`cp`/`sed` fork
        // that has not been individually reaped by the time it backgrounds a LATER cross-process
        // fork) made `children.is_empty()` false, so execution fell straight into the
        // thread-only blocking-wait loop below, which never looked at `cross_process_children`
        // at all. Confirmed live: this hung a shell's `wait4(-1)` forever waiting for a
        // cross-process `curl` child that had ALREADY exited cleanly (`webtop_stack.sh`'s own
        // nginx-config-setup block forks several plain `mkdir`/`sed`/`ln` commands via the
        // thread-based path before ever backgrounding the cross-process-eligible nginx
        // supervisor and `curl` self-test loop).
        //
        // Unlike the WNOHANG-only narrow fix, `poll_once` below checks `cross_process_children`
        // on EVERY invocation -- including every time the blocking `wait_until` wakes and
        // re-polls -- so a cross-process child that exits AFTER this call starts blocking is
        // caught too, not just one that was already exited before the call began.
        // Unlike the blocking path, a `WNOHANG` poll must NOT remove the child from our children
        // list unless it has actually already exited -- otherwise a later real wait for that
        // same child would incorrectly see `ECHILD`.
        //
        // For `pid == -1` ("any child"), a blocking wait must NOT commit to a single specific
        // child up front (e.g. `children.first()`) and then block on exactly that one via
        // `Process::wait_for_exit()` -- that child may not be the one that exits first. A shell
        // backgrounding a long-running job before a short foreground one (`sleep 30 & sleep 1`)
        // forks the long-running job FIRST, so it lands at `children[0]`; blocking on
        // `children.first()` specifically then hangs the shell's foreground reap until the
        // *background* job exits, not the foreground one -- live-reproduced (the shell's own
        // `echo DONE` after `sleep 1` did not print until the unrelated `sleep 30` finished ~30s
        // later). Real Linux's `wait4(-1, ...)` reaps whichever child changes state first.
        // Instead, poll every child's already-exited status each time this thread wakes (either
        // because a child's exit pushed `SIGCHLD` and interrupted us -- see
        // `Task::prepare_for_exit`'s unconditional `parent.interrupt_all_threads()` -- or because
        // of an unrelated signal, which `ready()` below simply reports not-ready-yet and loops
        // again).
        let (child_pid, exit_status) = if pid == -1 {
            if process.children.lock().is_empty()
                && process.cross_process_children.lock().is_empty()
            {
                return Err(Errno::ECHILD);
            }
            let mut found: Option<AnyChildExit> = None;
            let mut wait4_spins: usize = 0;
            let mut poll_once = || {
                // Cross-process children first: `try_wait_for_cross_process_exit` is a cheap,
                // side-effect-free poll (the real reap happens below, once, after the loop), so
                // calling it speculatively on every `poll_once` invocation -- including ones that
                // find nothing -- costs nothing a real exit wasn't already going to pay for.
                {
                    let cross = process.cross_process_children.lock();
                    for (p, h) in cross.iter() {
                        if let Some(raw_exit) =
                            self.global.platform.try_wait_for_cross_process_exit(*h)
                        {
                            found = Some(AnyChildExit::CrossProcess(*p, raw_exit));
                            return true;
                        }
                    }
                }
                let children = process.children.lock();
                for (p, c) in children.iter() {
                    if let Some(status) = c.try_wait_for_exit() {
                        found = Some(AnyChildExit::Thread(*p, status));
                        return true;
                    }
                }
                false
            };
            if no_hang {
                if !poll_once() {
                    return Ok(0);
                }
            } else {
                // Bounded-repoll fallback, matching `PollSet::wait`'s proven AF_UNIX/stdin/evdev
                // pattern (13th pass, `b86f1f1`, `STDIN_REPOLL_INTERVAL` in `epoll.rs`). Plain
                // `wait_cx().wait_until(poll_once)` (no deadline) relies ENTIRELY on
                // `Task::prepare_for_exit`'s `parent.interrupt_all_threads()` to wake this thread
                // when a child exits. For a cross-process-forked child, that notify comes from
                // `spawn_cross_process_exit_notifier`'s background waiter thread crossing back
                // into this process -- if that notifier's own wake is ever lost or races the
                // condvar wait (the same cross-process-wake gap already fixed for AF_UNIX/stdin/
                // evdev), this thread parks in `commit_wait` forever even though
                // `try_wait_for_cross_process_exit`/`try_wait_for_exit` would answer true right
                // now. Confirmed live, twentieth pass: the root boot script's own top-level
                // `wait4(-1)` stayed parked in `commit_wait` after its cross-process child had
                // ALREADY exited cleanly (`0xc0de0000`, not killed) -- the exit status was
                // correctly recorded, only the wake never arrived. Re-check every
                // `WAIT4_REPOLL_INTERVAL` instead of trusting the notify alone; `wait4` itself
                // takes no timeout argument, so `wait_cx()` never carries a real caller deadline
                // here and every `TimedOut` below is this fallback's own bound, never a genuine
                // timeout to surface to the caller.
                loop {
                    match self
                        .wait_cx()
                        .with_timeout(WAIT4_REPOLL_INTERVAL)
                        .wait_until(&mut poll_once)
                    {
                        Ok(()) => break,
                        Err(line::event::wait::WaitError::TimedOut) => {
                            // Our own repoll bound elapsed with no wake -- loop back and re-scan
                            // both registries directly instead of waiting on the notify again.
                            wait4_spins += 1;
                            if wait4_spins.is_multiple_of(2000)
                                && self.global.platform.env_flag("LINE_DIAG_WAIT4")
                            {
                                let children = process.children.lock();
                                let cross = process.cross_process_children.lock();
                                line_util_log::warn!(
                                    tid:% = self.tid.get(), spins:% = wait4_spins,
                                    children:% = children.len(), cross:% = cross.len();
                                    "[diag-wait4-stuck] parent still blocked in wait4(-1)"
                                );
                                for (p, c) in children.iter() {
                                    line_util_log::warn!(
                                        child:% = *p, done:% = c.try_wait_for_exit().is_some();
                                        "[diag-wait4-stuck] thread child"
                                    );
                                }
                                for (p, h) in cross.iter() {
                                    // On Linux the handle is the native fork's pid (the argument
                                    // `waitpid` takes), so it names the child's host process
                                    // directly; the platform accessor answers None here.
                                    let host = h.0 as u64;
                                    line_util_log::warn!(
                                        child:% = *p,
                                        host:% = host,
                                        done:% = self.global.platform.try_wait_for_cross_process_exit(*h).is_some();
                                        "[diag-wait4-stuck] cross child"
                                    );
                                }
                            }
                        }
                        Err(line::event::wait::WaitError::Interrupted) => {
                            // `wait_until`'s own `commit_wait` checks for a pending interrupt
                            // BEFORE blocking on the condvar (see its own doc comment) -- this
                            // means the EXACT SIGCHLD delivery that `Task::prepare_for_exit`
                            // queues to wake this wait (`process.rs`'s parent-notify block, a few
                            // hundred lines above) is itself observed as "an interrupt is
                            // pending" and short-circuits `wait_until` with `Err(Interrupted)` on
                            // the very next loop iteration, EVEN WHEN that interrupt is precisely
                            // the "your child just exited" signal this call was waiting for. The
                            // old comment here ("no child had exited yet") was an unverified
                            // assumption, not something this call site actually confirmed --
                            // `poll_once` was never re-invoked after the interrupt fired.
                            // Re-check once more, synchronously, before surfacing `EINTR`: if a
                            // child DID exit (the common case for this exact race), take it
                            // immediately instead of returning a spurious `EINTR` that a caller
                            // (e.g. BusyBox ash's own `wait` builtin) may not retry, hanging
                            // forever. Confirmed live: this exact race reproduced 100% of the
                            // time with a minimal `sh -c "sleep 3 & wait"` repro, hanging the
                            // shell's `wait` builtin forever even though the backgrounded child
                            // exited cleanly.
                            line_util_log::debug!(tid:% = self.tid.get(); "drm-diag: sys_wait4 interrupted, re-polling");
                            if !poll_once() {
                                line_util_log::debug!(tid:% = self.tid.get(); "drm-diag: sys_wait4 re-poll found nothing, returning EINTR");
                                return Err(Errno::EINTR);
                            }
                            line_util_log::debug!(tid:% = self.tid.get(); "drm-diag: sys_wait4 re-poll found exited child");
                            break;
                        }
                    }
                }
            }
            match found.expect("poll_once only returns true after `found` is set") {
                AnyChildExit::CrossProcess(cross_pid, raw_exit) => {
                    // `poll_once` records this pid and drops the registry lock before returning,
                    // so another thread of this same process can reap the very same cross-process
                    // child in between -- Linux answers ECHILD for a pid that is no longer our
                    // child, and the alternative (`expect`) panics the host runner, which IS the
                    // whole guest session.
                    let Some(handle) = process.find_cross_process_child(cross_pid) else {
                        return Err(Errno::ECHILD);
                    };
                    self.import_cross_process_writable_layer(handle);
                    process.reap_cross_process_child(cross_pid);
                    self.xproc_unregister(cross_pid);
                    if let Some(child_host) =
                        self.global.platform.cross_process_child_host_pid(handle)
                    {
                        self.global
                            .release_cross_process_fork_slot_for_child(child_host);
                    }
                    let reported = reported_pid(cross_pid);
                    self.global.pid_namespaces.release(cross_pid);
                    let encoded = decode_cross_process_wait_status(raw_exit);
                    if let Some(wstatus) = wstatus {
                        let _ = wstatus.write_at_offset::<Platform>(0, encoded);
                    }
                    return Ok(usize::try_from(reported).unwrap_or(0));
                }
                AnyChildExit::Thread(p, status) => (p, status),
            }
        } else {
            let (child_pid, child_process) = {
                let children = process.children.lock();
                let idx = children.iter().position(|(p, _)| *p == pid);
                let Some(idx) = idx else {
                    return Err(Errno::ECHILD);
                };
                let (child_pid, child_process) = &children[idx];
                (*child_pid, child_process.clone())
            };

            let exit_status = if no_hang {
                let Some(exit_status) = child_process.try_wait_for_exit() else {
                    return Ok(0);
                };
                exit_status
            } else {
                // Bounded-repoll fallback -- the THIRD combination of the same lost-wake hazard
                // already fixed above for `pid == -1` (twenty-first pass) and cross-process
                // `pid > 0` (twenty-fourth pass), never ported to THIS one: a thread-based
                // child, waited on by its SPECIFIC pid. `child_process.wait_for_exit()` used to
                // call straight into `Process::nr_threads`'s own unbounded `block(n)` -- a raw
                // `WaitOnAddress`-based wait with no timeout and no re-check -- relying entirely
                // on `Task::prepare_for_exit`'s wake arriving and the futex word having
                // genuinely changed by the time this thread re-observes it. Live-caught, 58th
                // pass: two `cdb -pv` snapshots on a real `xfce4-session` process, taken 18s
                // apart, showed a BYTE-IDENTICAL `NtWaitForAlertByThreadId -> RtlWaitOnAddress
                // -> KERNELBASE!WaitOnAddress` frame for the thread that had just called
                // `sys_wait4(pid=<ssh-agent-launching child>, options=0)` -- the same signature
                // already used to diagnose the `pid == -1` case's own lost-wake bug (see that
                // branch's doc comment above), parked forever even though `try_wait_for_exit`
                // would answer immediately once the child's `nr_threads` genuinely reaches zero.
                // Poll `try_wait_for_exit` directly on our own bound instead of trusting a single
                // unbounded `block` call.
                let mut exit_status = None;
                loop {
                    match self
                        .wait_cx()
                        .with_timeout(WAIT4_REPOLL_INTERVAL)
                        .wait_until(|| {
                            exit_status = child_process.try_wait_for_exit();
                            exit_status.is_some()
                        }) {
                        Ok(()) => break,
                        Err(line::event::wait::WaitError::TimedOut) => {}
                        Err(line::event::wait::WaitError::Interrupted) => {
                            // Same race as the `pid == -1`/cross-process branches' own
                            // `Interrupted` handling above: re-check synchronously before
                            // surfacing a spurious `EINTR`.
                            exit_status = child_process.try_wait_for_exit();
                            if exit_status.is_none() {
                                return Err(Errno::EINTR);
                            }
                            break;
                        }
                    }
                }
                exit_status
                    .expect("loop only exits Ok/break-with-Interrupted once exit_status is set")
            };
            (child_pid, exit_status)
        };

        // The child has exited (or we were willing to block until it did) -- now it's safe to
        // remove it from our children list. Linux does not let you wait for the same child
        // twice, so this must happen exactly once, after confirming exit.
        process.children.lock().retain(|(p, _)| *p != child_pid);
        self.xproc_unregister(child_pid);

        let reported = reported_pid(child_pid);
        self.global.pid_namespaces.release(child_pid);

        let encoded = match exit_status {
            // Linux wait status encoding: normal exit is (exit_code & 0xff) << 8.
            ExitStatus::Exit(code) => (i32::from(code) & 0xff) << 8,
            // Death by signal: the low 7 bits hold the signal number (bit 7 set = core dumped,
            // never set here).
            ExitStatus::Signal(sig) => sig.as_i32() & 0x7f,
        };
        if let Some(wstatus) = wstatus {
            let _ = wstatus.write_at_offset::<Platform>(0, encoded);
        }

        Ok(usize::try_from(reported).unwrap_or(0))
    }
}

/// A descriptor for thread-local storage (TLS).
///
/// On both `x86_64` and `aarch64`, this is represented as a `*mut u8` (the raw TLS base
/// address written to the guest's FS-base / `TPIDR_EL0`, respectively). The TLS pointer can
/// point to an arbitrary-sized memory region.
type ThreadLocalDescriptor = UserPtrMut<u8>;
/// The files and filesystem state a native-fork child shares with its parent.
type SharedFileStates<Platform, FS> = Option<(
    Arc<super::file::FilesState<Platform, FS>>,
    Arc<super::file::FsState<Platform>>,
)>;

struct NewThreadArgs<Platform: ShimPlatform, FS: ShimFS> {
    /// Task struct that maintains all per-thread data
    task: Task<Platform, FS>,
}

impl<Platform: ShimPlatform, FS: ShimFS> line::shim::InitThread for NewThreadArgs<Platform, FS> {
    type ExecutionContext = line_common_linux::PtRegs;

    fn init(
        self: alloc::boxed::Box<Self>,
    ) -> alloc::boxed::Box<dyn line::shim::EnterShim<ExecutionContext = Self::ExecutionContext>>
    {
        let Self { task } = *self;

        Box::new(crate::LinuxShimEntrypoints {
            task,
            _not_send: core::marker::PhantomData,
        })
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    pub(crate) fn sys_clone(
        &self,
        ctx: &line_common_linux::PtRegs,
        args: &line_common_linux::CloneArgs,
    ) -> Result<usize, Errno> {
        Self::report_fork_failure(args, self.do_clone(ctx, args, false), self)
    }

    pub(crate) fn sys_clone3(
        &self,
        ctx: &line_common_linux::PtRegs,
        args: UserPtr<line_common_linux::CloneArgs>,
    ) -> Result<usize, Errno> {
        let args = args.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        Self::report_fork_failure(&args, self.do_clone(ctx, &args, true), self)
    }

    /// WHY a `fork()` a guest asked for was refused, named once per refusal.
    ///
    /// Chromium's zygote reports `Zygote could not fork: ... child_pid -1` with no errno, and a
    /// fork that is simply refused is invisible everywhere else: the guest sees -1, `do_clone`'s
    /// dozens of `Err` returns each look locally obvious, and nothing ever says which one fired or
    /// whether the reason was a cap, an argument, or an allocation. Only a FORK-shaped clone is
    /// logged (`CLONE_VM` absent): a thread clone's refusals are the ordinary `pthread_create`
    /// path, and chromium alone calls enough of those to bury this line.
    fn report_fork_failure(
        args: &line_common_linux::CloneArgs,
        result: Result<usize, Errno>,
        task: &Self,
    ) -> Result<usize, Errno> {
        // Throttled: a fork storm must not turn into a log storm. The first refusals are the
        // informative ones, then one in 500 so a long storm is still countable.
        static SEEN: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
        let Err(errno) = result else {
            return result;
        };
        if args.flags.contains(CloneFlags::VM) {
            return result;
        }
        let seen = SEEN.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        if seen > 50 && !seen.is_multiple_of(500) {
            return result;
        }
        let (in_use, sealed, members) = task.global.pid_namespaces.occupancy();
        line_util_log::warn!(
            errno = errno.as_str(),
            flags:% = args.flags.bits(),
            newpid = args.flags.contains(CloneFlags::NEWPID),
            newuser = args.flags.contains(CloneFlags::NEWUSER),
            pid_rows = members,
            namespaces = in_use,
            sealed = sealed,
            tid:% = task.tid.get(),
            seen = seen;
            "diag-clone-fail: a fork-shaped clone was refused");
        result
    }

    /// Handle syscall `unshare`. `CLONE_NEWUSER` is the one flag with a real implementation: the
    /// caller keeps its kernel ids and gains every capability, but inside a namespace whose map is
    /// still empty -- every id reads back as `OVERFLOW_ID` until the caller maps it by writing
    /// `/proc/self/{uid_map,gid_map,setgroups}`. Chromium's sandbox (and bwrap, and `unshare -U`)
    /// all start exactly here.
    ///
    /// The other flags stay refused with EPERM rather than silently "succeeding": line models no
    /// mount/pid/net/uts/ipc/cgroup namespace, and claiming one would be a lie a sandbox would
    /// rely on. `/proc/self/ns/` only contains `user`, so namespace-aware callers (Chromium reads
    /// that directory to decide which flags to ask for) never get here for the others.
    pub(crate) fn sys_unshare(&self, flags: u64) -> Result<usize, Errno> {
        const UNSHAREABLE: CloneFlags = CloneFlags::THREAD
            .union(CloneFlags::SIGHAND)
            .union(CloneFlags::VM);
        // Every namespace but user: none of them is implemented, so a caller asking for one gets a
        // refusal rather than a success that isolates nothing.
        const UNIMPLEMENTED_NAMESPACES: CloneFlags = CloneFlags::NEWNS
            .union(CloneFlags::NEWPID)
            .union(CloneFlags::NEWNET)
            .union(CloneFlags::NEWIPC)
            .union(CloneFlags::NEWUTS)
            .union(CloneFlags::NEWCGROUP);
        let flags = CloneFlags::from_bits_retain(flags);
        if flags.is_empty() {
            return Ok(0);
        }
        if flags.intersects(UNSHAREABLE) {
            return Err(Errno::EINVAL);
        }
        if flags.intersects(UNIMPLEMENTED_NAMESPACES) {
            log_unsupported!("unshare with unimplemented namespace flags: {flags:?}");
            return Err(Errno::EPERM);
        }
        if flags.contains(CloneFlags::NEWUSER) {
            // The caller keeps its kernel ids and gains every capability, but inside a namespace
            // whose map is still empty: every id reads back as `OVERFLOW_ID` until it is mapped.
            self.set_creds(self.creds().in_new_user_namespace());
            return Ok(0);
        }
        log_unsupported!("unshare with unsupported flags: {flags:?}");
        Err(Errno::EPERM)
    }

    /// Creates a new thread or process.
    ///
    /// The address-space decision is keyed on `CLONE_VM` alone, not on the historical
    /// all-4-flags-or-nothing split: `CLONE_VM` set shares the caller's address space in place
    /// (the classic `pthread_create` shape, always paired with THREAD/SIGHAND/FILES); `CLONE_VM`
    /// absent gives the child its own address space (an eager duplicate of the caller's, at
    /// possibly-different host addresses -- see [`line::mm::PageManager::duplicate`]'s doc
    /// comment on the resulting address-relocation limitation) and, since that requires building
    /// a brand-new `Process`, also a new pid and its own thread group -- regardless of whether
    /// THREAD/SIGHAND/FILES happen to be set too. `fs`/`files` sharing already keys off the
    /// individual `CLONE_FS`/`CLONE_FILES` flags either way (see below).
    ///
    /// This matters for musl/glibc's `posix_spawn`, which internally calls
    /// `clone(CLONE_VM-less, CLONE_THREAD | CLONE_SIGHAND | CLONE_FILES)`: an independent address
    /// space (safety: the spawn helper must not corrupt the caller's memory before `execve`), but
    /// shared fd table and signal-handler table for `posix_spawn`'s own contract. Real `fork()`/
    /// `vfork()` (no flags at all) falls out of the same `!CLONE_VM` test.
    /// Blocks (bounded, never forever) until one of the `CROSS_PROCESS_FORK_SLOT_COUNT`
    /// `cross_process_fork_slots` is free, claims it, and returns its index; see that field's doc
    /// comment for what a slot bounds. Always returns eventually -- fails OPEN (`None`, proceeding
    /// without a reserved slot) once `ADMISSION_POLL_ITERATIONS` real waits have elapsed, so a
    /// slot that is somehow never released can never permanently wedge every future fork in the
    /// whole fork family -- correctness/liveness always wins over the RAM bound.
    ///
    /// Uses `wait_cx().with_timeout(..).sleep()` (the same real, non-busy blocking-wait primitive
    /// `sys_clock_nanosleep` itself is built on), not a `core::hint::spin_loop` busy-wait -- unlike
    /// `SharedUnixConnectQueue::cancel`'s bounded spin (expected wait: a handful of instructions),
    /// this expects to wait for another OS process's rootfs rebuild-and-exit (hundreds of ms to
    /// low seconds), and a tight spin for that long would burn a full host CPU core on an already
    /// RAM/CPU-pressured boot -- making exactly the problem this fix targets worse.
    fn reserve_cross_process_fork_slot(&self) -> Option<usize> {
        // The cap value is 6 because tightening it was tried and reverted; see AGENTS.md.
        const ADMISSION_POLL_ITERATIONS: u32 = 80; // 80 x 100ms = 8s bound
        for attempt in 0..=ADMISSION_POLL_ITERATIONS {
            if let Some(idx) = self.global.try_take_cross_process_fork_slot() {
                return Some(idx);
            }
            if attempt == ADMISSION_POLL_ITERATIONS {
                line_util_log::warn!(
                    occupied:% = self.global.cross_process_fork_slots_occupied(),
                    host_pid:% = self.global.platform.current_host_pid(),
                    tid:% = self.tid.get();
                    "reserve_cross_process_fork_slot: admission timeout, proceeding unreserved (failing open) rather than blocking a fork forever"
                );
                return None;
            }
            // `Interrupted` (a real signal delivered to this thread) and `TimedOut` are handled
            // identically here: either way, loop back and re-check the slots -- this is an
            // internal admission wait, not a guest-visible syscall, so there is no `EINTR` to
            // propagate and no reason to give up early just because a signal arrived.
            let _ = self
                .wait_cx()
                .with_timeout(core::time::Duration::from_millis(100))
                .sleep();
        }
        None
    }

    /// Everything this needs is available before duplication and none of it comes from one:
    /// the register snapshot is the parent's own `ctx`, the FS base is the parent's own, and the
    /// child's layout is the parent's own `tracked_regions()` -- which is exactly the shape
    /// `PageManager::new_adopting_existing_memory` consumes on the child side. The relocation map
    /// is the identity, because source and destination coordinates are the same here.
    #[cfg(target_arch = "x86_64")]
    #[allow(clippy::too_many_arguments)] // the fork inputs are naturally separate values
    #[allow(
        clippy::similar_names,
        reason = "file_ro_* and file_rw_* name the two halves of one split"
    )]
    fn try_cross_process_fork(
        &self,
        ctx: &line_common_linux::PtRegs,
        child_tid: i32,
        exit_signal: u64,
        vfork: bool,
        child_sp: Option<usize>,
        clone_flags: CloneFlags,
        child_ns: (u32, i32, i32),
    ) -> Option<line::platform::CrossProcessChildHandle> {
        const GRANULE: usize = 0x1_0000;
        // A platform with a REAL `fork()` needs none of what follows below in this function: no
        // fd-eligibility scan, no CLOEXEC accounting, no pipe/file/eventfd bridging -- a real
        // `fork()` inherits every open fd natively (CLOEXEC ones included; the kernel only
        // honours that flag at a later `execve`, not at `fork()` itself), for free. See
        // `ForkChildVerificationProvider::native_fork`'s doc comment: everything below this
        // branch exists solely to reconstruct, by hand and imperfectly, what a real `fork()`
        // syscall already does completely.
        if self.global.platform.has_native_fork() {
            return self.try_native_cross_process_fork(
                ctx,
                child_tid,
                exit_signal,
                vfork,
                child_sp,
                clone_flags.contains(CloneFlags::NEWUSER),
                child_ns,
            );
        }

        // Xvfb/dbus-daemon used to be excluded here by name, unconditionally, before the
        // fd-eligibility scan even ran: both hold a unix-domain LISTENING socket (X11's
        // `/tmp/.X11-unix/X<n>`, the session bus) that every OTHER guest process connects to for
        // the rest of the session, and a cross-process child's fork-time filesystem/fd snapshot
        // could not serve that live, ongoing connectivity. That reasoning was sound AT THE TIME
        // (`4bad287`) but rested on a since-fixed precondition: back then `Network::socket_set`/
        // `interface` were still private-per-process-heap-backed, so even a successfully
        // cross-process-forked Xvfb would have been unreachable from sibling fork children
        // regardless of the exclusion. `Network::socket_set`, `LocalPortAllocator::refcount`,
        // and `closing_in_background` are now genuinely shared-arena-native (`d1ff9d2`,
        // `6fc102c`) with live-verified cross-process TCP behaviour, so the by-name exclusion is
        // removed here and Xvfb/dbus-daemon now fall through to the same fd-eligibility gate
        // (below) as every other comm -- re-tested 2026-09-17, see AGENTS.md's Track B entry for
        // the result. The `unix-socket` fd kind itself is still refused by the ordinary
        // eligibility scan below (unchanged), so this alone does not make listening sockets
        // fork-carriable; it only stops rejecting Xvfb/dbus-daemon before that scan runs.

        // None of this shim's seven fd subsystems is backed by an inheritable Windows HANDLE, so
        // a cross-process child cannot carry anything past a PLAIN, unredirected 0/1/2 stdio slot
        // -- those three `CreateProcessW` hands it automatically, for free. A guest that
        // redirected 0/1/2 onto a pipe or regular file before forking (`cmd 2>&1 | sed`, any
        // shell pipeline) is NOT covered by that free inheritance -- `dup2` replaced the
        // descriptor-table entry, so the child's fresh `CreateProcessW`-inherited stdio handle is
        // the WRONG object entirely. Those three fds are scanned and classified exactly like any
        // other fd below (`raw_fd_is_plain_stdio_device` is the discriminator). Fixed
        // 2026-09-22: this used to hard-cut at `raw >= 3`, which silently dropped every guest
        // process's own redirected stdout/stderr on every cross-process fork -- root-caused as
        // the reason `xprop`/`xdpyinfo`/`xfce4-session`'s own diagnostic output could never be
        // read back through a `$(...)`/pipe capture from the parent shell
        // (`docs/AGENTS_ARCHIVE_2026-09-22.md`, "Guest-diagnostic-must-travel-by-pipe"; that
        // pass's own fix scoped exactly this change but did not implement it).
        // `LINE_PROCESS_FORK_IGNORE_FDS=1` overrides ineligibility from any fd for
        // measurement only, accepting that the child loses those fds.
        line_util_log::debug!(tid:% = self.tid.get(); "clone: try_cross_process_fork entry");
        // `try_borrow`, not `borrow`: a panic here would unwind, and unwinding in this process
        // has been observed to crash inside `ntdll!RtlpUnwindPrologue` WITHOUT the panic message
        // ever reaching stderr -- so a borrow conflict would present as an unexplained fault with
        // no diagnostic at all. Falling back to the thread-based fork is always safe.
        let Ok(files) = self.files.try_borrow() else {
            line_util_log::warn!(
                tid:% = self.tid.get(), pid:% = self.pid.get(), comm:? = self.comm.get();
                "clone: cross-process fork() not eligible -- fd table already borrowed"
            );
            return None;
        };
        let alive_fds: alloc::vec::Vec<usize> = {
            let raw_descriptors = files.raw_descriptor_store.read();
            raw_descriptors.iter_alive().collect()
        };
        drop(files);
        let beyond_stdio_fds: alloc::vec::Vec<usize> = alive_fds
            .into_iter()
            .filter(|&raw| raw >= 3 || !self.raw_fd_is_plain_stdio_device(raw))
            .collect();

        // A pipe fd, either half, can be carried across the process boundary; anything else still
        // cannot.
        //
        // line's pipes are in-memory `ringbuf` objects with no OS handle behind them, so a
        // cross-process child inherits nothing of one automatically. What it CAN be given is a
        // real Windows pipe at the same fd number, with a host thread on the parent's side
        // bridging that OS pipe to the parent's own in-memory pipe. That is
        // `line::platform::ForkPipeBridge`, built here and driven by the platform.
        //
        // A SENDER half becomes a `Sink`: the child writes, and the pump feeds the parent's pipe,
        // so the bytes reappear exactly where the guest's reader is blocked. Shell command
        // substitution. This is what the `beyond_stdio == 0` gate stood in the way of -- `/init`'s
        // `preinit` does `eval` on a command substitution, and that one sender-half fd was enough
        // to refuse the whole path.
        //
        // A RECEIVER half becomes a `Source`: the child reads, and the pump drains the parent's
        // pipe into it. Shell pipelines. This one carries a real caveat, handled platform-side
        // rather than here: on a real fork parent and child draw from the SAME byte stream, and no
        // bridge made of a second OS pipe reproduces that -- draining eagerly would steal bytes
        // from a reader still live in this process. So the pump waits until this bridge is the
        // end's sole owner (see `ForkPipeBridge::owners`), which is precisely when the guest
        // parent has closed its own descriptor. A shell closes its copy immediately after forking,
        // so a pipeline works. Holding a descriptor is not the same as reading it, though: a
        // wrapper (`timeout`, `env`, `nohup`, `setpriv`) keeps its own stdin open purely to hand
        // it to the child it is about to fork, so `owners()` never falls to 1 and the carried fd
        // would never yield. `ForkPipeBridge::pending_bytes` is what lets the platform tell that
        // case apart from a live reader and deliver the bytes anyway.
        let mut inherited_pipes: alloc::vec::Vec<(i32, line::platform::ForkPipeBridge)> =
            alloc::vec::Vec::new();
        let mut inherited_files: alloc::vec::Vec<line::platform::ForkInheritedFile> =
            alloc::vec::Vec::new();
        let mut inherited_eventfds: alloc::vec::Vec<line::platform::ForkInheritedEventfd> =
            alloc::vec::Vec::new();
        // Unix sockets to carry. Carrying one promotes a connection onto a shared slot, so it is
        // done only once the fork is known to be eligible, right before the spawn.
        let mut unix_to_carry: alloc::vec::Vec<usize> = alloc::vec::Vec::new();
        let mut uncarriable = 0usize;
        // WHICH subsystems blocked, deduplicated -- reported once per refused fork at `warn` so the
        // answer to "what do I teach next" is visible without turning on a debug firehose. The
        // per-fd `debug!` below still gives the individual fds when that is what's wanted.
        let mut uncarriable_kinds: alloc::vec::Vec<&'static str> = alloc::vec::Vec::new();
        // How many of the refused fds are close-on-exec. See `raw_fd_is_cloexec`: it is the fact
        // that decides whether these fds need a transport that survives a process boundary at all.
        let mut uncarriable_cloexec = 0usize;
        // Close-on-exec fds deliberately left behind rather than refused. See the arm below.
        let mut dropped_cloexec = 0usize;
        // pty fds deliberately left behind rather than refused. See the arm below.
        let mut dropped_pty = 0usize;
        let mut pty_masters_to_carry: alloc::vec::Vec<(usize, u32, bool)> = alloc::vec::Vec::new();
        let mut shm_to_carry: alloc::vec::Vec<(usize, alloc::string::String, usize, u32, bool)> =
            alloc::vec::Vec::new();
        // Unlinked ("nameless") regular files to carry as byte snapshots -- a `memfd_create` fd
        // that has never been `ftruncate`d, and any other file whose directory entry is already
        // gone. Collected here, snapshotted only once the fork is known eligible, exactly like
        // `unix_to_carry`: the snapshot mints a named host section, which must not be leaked by a
        // fork that ends up refused.
        let mut snap_to_carry: alloc::vec::Vec<usize> = alloc::vec::Vec::new();
        // INET sockets to carry across the process boundary: the `Network` (its socket table,
        // buffers and port refcounts) already lives in the shared arena, so a child can attach to
        // the parent's socket by the endpoints that name it. Collected here like `unix_to_carry`.
        let mut inet_to_carry: alloc::vec::Vec<(usize, alloc::string::String)> =
            alloc::vec::Vec::new();
        // An INET socket whose state cannot be named across a process boundary (Icmp/Raw, a bound
        // but unconnected TCP socket, ...). Dropped in the child (EBADF) rather than poisoning the
        // fork: a lost fd is an error the guest can see and survive, a fork pushed onto the
        // thread-based relocating fallback is not -- that path faults the child before one
        // instruction (`575f0e2`).
        let mut dropped_inet = 0usize;
        // Epoll sets to carry: an epoll instance is process-local state (its interests hold `Arc`s
        // into this process's descriptor table), so what crosses is the INTEREST LIST, which the
        // child re-registers against its own rebuilt descriptors -- see
        // `EpollFile::fork_carry_spec`. Linux shares the instance itself across `fork()`, so a
        // daemon that builds its loop and then forks must get a working loop in the child; dropping
        // the fd instead hands it `EBADF` on its first `epoll_wait`.
        let mut epoll_to_carry: alloc::vec::Vec<(usize, alloc::string::String)> =
            alloc::vec::Vec::new();
        for raw_fd in &beyond_stdio_fds {
            if self.raw_fd_is_inotify(*raw_fd) {
                continue;
            }
            let carried = i32::try_from(*raw_fd)
                .ok()
                .and_then(|fd| Some((fd, self.detached_pipe_end_for_raw_fd(*raw_fd)?)));
            match carried {
                Some((fd, (end, half))) => {
                    // `platform` is `&'static`, so these closures -- which outlive this call on a
                    // platform-side pump thread -- are `'static` without any further plumbing.
                    // `WaitState` is per-thread by design and cheap, so a pump builds one per
                    // transfer rather than smuggling a non-`Sync` one across threads.
                    let platform = self.global.platform;
                    line_util_log::debug!(
                        tid:% = self.tid.get(),
                        fd:% = fd,
                        half:? = half,
                        owners:% = end.strong_count();
                        "clone: carrying a pipe end into the cross-process child"
                    );
                    let end_identity = end.identity();
                    let end = alloc::sync::Arc::new(end);
                    let counted = alloc::sync::Arc::clone(&end);
                    let owners = match half {
                        line::pipes::HalfPipeType::SenderHalf => {
                            alloc::boxed::Box::new(move || counted.strong_count())
                                as alloc::boxed::Box<dyn Fn() -> usize + Send>
                        }
                        line::pipes::HalfPipeType::ReceiverHalf => {
                            let registration = SourceBridgeRegistration::new(end_identity);
                            alloc::boxed::Box::new(move || {
                                registration.effective_owners(counted.strong_count())
                            })
                        }
                    };
                    let eof_probe = alloc::sync::Arc::clone(&end);
                    let pending_probe = alloc::sync::Arc::clone(&end);
                    let peek_probe = alloc::sync::Arc::clone(&end);
                    let shutdown_probe = alloc::sync::Arc::clone(&end);
                    let mut bridge = match half {
                        line::pipes::HalfPipeType::SenderHalf => {
                            line::platform::ForkPipeBridge::Sink(line::platform::ForkPipeEnd::new(
                                alloc::boxed::Box::new(move |buf: &[u8]| {
                                    let wait_state = line::event::wait::WaitState::new(platform);
                                    end.write(&wait_state.context(), buf).ok()
                                }),
                                owners,
                                || false,
                                || 0,
                                |_buf: &mut [u8]| 0,
                                || false,
                                false,
                            ))
                        }
                        line::pipes::HalfPipeType::ReceiverHalf => {
                            // A pump thread reads this end on the child's behalf, and it must
                            // never park in a read for ever: the child it serves can exit while
                            // the pump waits, and a parked thread then leaks one host thread and
                            // one OS handle per child. So the read is BOUNDED, and the deadline
                            // outcome is reported as `Empty` rather than collapsed into EOF --
                            // which is the whole reason `ForkPipeRead` has three variants.
                            const SOURCE_READ_POLL: core::time::Duration =
                                core::time::Duration::from_millis(500);
                            line::platform::ForkPipeBridge::Source(
                                line::platform::ForkPipeEnd::new(
                                    alloc::boxed::Box::new(move |buf: &mut [u8]| {
                                        let wait_state =
                                            line::event::wait::WaitState::new(platform);
                                        match end.read(
                                            &wait_state.context().with_timeout(SOURCE_READ_POLL),
                                            buf,
                                        ) {
                                            Ok(0) => line::platform::ForkPipeRead::Eof,
                                            Ok(n) => line::platform::ForkPipeRead::Bytes(n),
                                            // Deadline reached with nothing to read: the pipe is
                                            // alive and may still yield bytes. Same for a
                                            // non-blocking end, whose caller expects EAGAIN, not
                                            // a closed fd.
                                            Err(
                                                line::pipes::errors::ReadError::WouldBlock
                                                | line::pipes::errors::ReadError::WaitError(_),
                                            ) => line::platform::ForkPipeRead::Empty,
                                            Err(_) => line::platform::ForkPipeRead::Eof,
                                        }
                                    }),
                                    owners,
                                    move || eof_probe.at_eof(),
                                    move || pending_probe.buffered_bytes(),
                                    move |buf: &mut [u8]| peek_probe.peek(buf),
                                    move || shutdown_probe.peer_shutdown(),
                                    // Only the child's stdin has a buffer that is waiting for the
                                    // child; every other inherited read end the parent may still
                                    // read itself, and a pump that drains it silently takes the
                                    // parent's bytes. See
                                    // `ForkPipeBridge::buffered_belongs_to_child`.
                                    fd == 0,
                                ),
                            )
                        }
                    };
                    bridge.set_cloexec(self.raw_fd_is_cloexec(*raw_fd));
                    inherited_pipes.push((fd, bridge));
                }
                // Not a pipe. A regular file needs no bridge at all -- the child's filesystem is
                // this one (the parent's writable layer travels with the spawn), so it can reopen
                // the same path at the same offset. That is what `/init`'s `preinit` needs: a
                // shell saves its own script fd out of the way before forking, and that single
                // `fd=10 subsystem=file` was enough to refuse every one of its forks.
                None => match i32::try_from(*raw_fd)
                    .ok()
                    .zip(self.carriable_file_for_raw_fd(*raw_fd))
                {
                    _ if self.carriable_shm_for_raw_fd(*raw_fd).is_some() => {
                        let (name, size, flags) = self
                            .carriable_shm_for_raw_fd(*raw_fd)
                            .expect("checked just above");
                        line_util_log::debug!(
                            tid:% = self.tid.get(), fd:% = raw_fd, name:% = name, size:% = size;
                            "clone: carrying a shared-memory file into the cross-process child by object name"
                        );
                        shm_to_carry.push((
                            *raw_fd,
                            name,
                            size,
                            flags,
                            self.raw_fd_is_cloexec(*raw_fd),
                        ));
                    }
                    Some((fd, (path, flags, offset))) => {
                        line_util_log::debug!(
                            tid:% = self.tid.get(), fd:% = fd, path:% = path, offset:% = offset;
                            "clone: carrying a regular file into the cross-process child"
                        );
                        inherited_files.push(line::platform::ForkInheritedFile {
                            fd,
                            path,
                            flags,
                            offset,
                        });
                    }
                    // An eventfd carries as pure state: a counter and two bits, no path, no
                    // handle. GLib arms one per main-loop wakeup, so a desktop process always
                    // holds several and any one of them used to force the whole fork onto the
                    // thread-based relocating fallback.
                    None if i32::try_from(*raw_fd).is_ok()
                        && self.carriable_eventfd_for_raw_fd(*raw_fd).is_some() =>
                    {
                        let fd = i32::try_from(*raw_fd).expect("checked just above");
                        let (count, flags) = self
                            .carriable_eventfd_for_raw_fd(*raw_fd)
                            .expect("checked just above");
                        line_util_log::debug!(
                            tid:% = self.tid.get(), fd:% = fd, count:% = count, flags:% = flags;
                            "clone: carrying an eventfd into the cross-process child"
                        );
                        inherited_eventfds.push(line::platform::ForkInheritedEventfd {
                            fd,
                            count,
                            flags,
                        });
                    }
                    // A pty MASTER fd (a slave is carried by the arm above) does not block the
                    // fork, and is not carried -- there is no inheritable Windows HANDLE behind it
                    // (`PtyHalf`'s `crate::channel::Channel`/`Arc<Pollee>` are private-heap
                    // `Arc`s, the same class of pointer `SharedPtyTable` exists to route around,
                    // see `syscalls::pty`'s own "Shared cross-process pty data plane" doc
                    // comment). Unlike an ordinary uncarriable fd, dropping this one does not
                    // strand the child: `SharedPtyTable::publish` already made this pty's
                    // existence, control state and byte rings visible by id to EVERY process the
                    // moment `ptmx_open`/`attach_pty_stdio` created it, so a child that needs the
                    // slave re-opens `/dev/pts/<id>` itself post-fork
                    // (`GlobalStateHandle::pts_open`'s `PtyEnd::SharedSlave` fallback) exactly as
                    // real devpts already requires "any process that knows the id" to do --
                    // matching this exact fork/open-by-id shape (`forkpty()`: parent holds the
                    // master, forks, child opens the slave fresh). Before `SharedPtyTable`
                    // landed (`acb8615`), refusing here was the only sound choice (a plain
                    // uncarriable ptmx fd otherwise silently defeats the ENTIRE cross-process
                    // fork path for its owning process, forcing every fork after
                    // `attach_pty_stdio`-style pty use onto the thread-based fallback and its own
                    // known tcache-corruption class) -- confirmed live: `pty_fork_probe.c`
                    // SIGSEGV'd under exactly this refusal-then-thread-fallback path before this
                    // fix, see `docs/AGENTS_ARCHIVE_2026-09-22.md`.
                    // A pty SLAVE is carried by reopening `/dev/pts/<id>` in the child (see
                    // `carriable_pty_slave_for_raw_fd`): it is the stdio of a `forkpty()` child
                    // and of every command a shell inside a terminal runs.
                    None if i32::try_from(*raw_fd).is_ok()
                        && self.carriable_pty_slave_for_raw_fd(*raw_fd).is_some() =>
                    {
                        let fd = i32::try_from(*raw_fd).expect("checked just above");
                        let (path, flags) = self
                            .carriable_pty_slave_for_raw_fd(*raw_fd)
                            .expect("checked just above");
                        line_util_log::debug!(
                            tid:% = self.tid.get(), fd:% = fd, path:% = path;
                            "clone: carrying a pty slave into the cross-process child"
                        );
                        inherited_files.push(line::platform::ForkInheritedFile {
                            fd,
                            path,
                            flags,
                            offset: 0,
                        });
                    }
                    // A published pty's MASTER is carried too: it is only an id (no process-private
                    // pointer), and a child that never got it cannot run GLib/VTE's child setup,
                    // which uses the inherited master before `exec` (`ioctl(master, TIOCGPTPEER)`).
                    // Dropping it is only right for the `forkpty()` shape, where the child opens the
                    // slave by path and never touches the master.
                    None if self.carriable_pty_master_for_raw_fd(*raw_fd).is_some() => {
                        let id = self
                            .carriable_pty_master_for_raw_fd(*raw_fd)
                            .expect("checked just above");
                        line_util_log::debug!(
                            tid:% = self.tid.get(), fd:% = raw_fd, pty:% = id;
                            "clone: carrying a published pty master into the cross-process child"
                        );
                        pty_masters_to_carry.push((*raw_fd, id, self.raw_fd_is_cloexec(*raw_fd)));
                    }
                    None if self.raw_fd_subsystem_name(*raw_fd) == "pty" => {
                        dropped_pty += 1;
                        line_util_log::debug!(
                            tid:% = self.tid.get(), fd:% = raw_fd;
                            "clone: dropping a pty fd rather than refusing the fork; SharedPtyTable lets the child re-open it by id instead"
                        );
                    }
                    // A unix socket is carried: a connection is promoted onto a shared slot both
                    // processes use (once per connection, never once per fork -- `promote_for_fork`
                    // reuses the slot it already allocated), a listener is rebuilt in the child, an
                    // unbound fresh socket is recreated (`UnixSocket::fork_carry`).
                    //
                    // `FD_CLOEXEC` does not excuse dropping one. It is a statement about `execve()`,
                    // not about `fork()`: real Linux keeps the fd alive in the child between the
                    // two, and a child that never execs at all uses it normally. The carry re-applies
                    // `FD_CLOEXEC` in the child (`install_unix_at_fd`), so the fd still vanishes at
                    // exec exactly as the guest asked. Dropping it here instead loses it for the
                    // whole fork-to-exec window, and silently: Python marks EVERY socket it creates
                    // `SOCK_CLOEXEC` (PEP 446), so before this no unix socket a Python process held
                    // ever reached a forked child -- `xproc6`'s child read
                    // `OSError: [Errno 9] Bad file descriptor` from `getsockname()` on the listener
                    // its parent had just bound and handed it, while the fork itself looked healthy.
                    // The same drop is why `dbus-daemon --fork` never answered on an address
                    // `--nofork` served from the same process (`xproc4`/`xproc5`): `--fork` is
                    // exactly bind-then-fork, so the daemon's listener never reached the daemon.
                    None if self.raw_fd_subsystem_name(*raw_fd) == "unix-socket" => {
                        match self.raw_fd_unix_carry_check(*raw_fd) {
                            Some(Ok(())) => unix_to_carry.push(*raw_fd),
                            refusal => {
                                let kind = match refusal {
                                    Some(Err(kind)) => kind,
                                    _ => "unix-socket",
                                };
                                uncarriable += 1;
                                if self.raw_fd_is_cloexec(*raw_fd) {
                                    uncarriable_cloexec += 1;
                                }
                                if !uncarriable_kinds.contains(&kind) {
                                    uncarriable_kinds.push(kind);
                                }
                                line_util_log::debug!(
                                    tid:% = self.tid.get(), fd:% = raw_fd, kind:% = kind;
                                    "clone: cross-process fork() cannot carry this unix socket"
                                );
                            }
                        }
                    }
                    // An INET socket (AF_INET/AF_INET6 TCP or UDP) now CROSSES the process
                    // boundary. It used to fall into the `None =>` arm below, making the whole
                    // fork "not eligible" -- so ANY process holding a TCP connection that forked
                    // got the thread-based relocating fallback, which faults the child before its
                    // first instruction. That is the worst possible outcome for a guest, and it
                    // was silent. The `Network` already lives in the shared arena, so the child
                    // attaches to the parent's very socket (found by endpoint) instead of
                    // reopening anything: a carried connection is marked borrowed, so the child
                    // closing it does not tear down the parent's. A listener or an unbound UDP
                    // socket is recreated in the child.
                    //
                    // ORDERING: this arm must sit ABOVE the `FD_CLOEXEC` one below -- a
                    // close-on-exec INET socket still crosses. `FD_CLOEXEC` is a statement about
                    // `execve()`, not about `fork()`: real Linux keeps the fd alive in the child
                    // between the two, and a child that never execs at all uses it normally. The
                    // carry does not fight that -- `install_inet_at_fd` re-applies `FD_CLOEXEC` in
                    // the child, so the fd still vanishes at exec exactly as the guest asked.
                    // Dropping it here instead (where the arm below used to catch it first) loses
                    // the fd for the whole fork-to-exec window, and silently: Python marks EVERY
                    // socket it creates `SOCK_CLOEXEC` (PEP 446), so before this reordering no
                    // INET socket a Python process held ever reached a forked child -- it read
                    // `EBADF` while the fork itself looked perfectly healthy.
                    None if self.raw_fd_subsystem_name(*raw_fd) == "socket" => {
                        if let Some(spec) = self.raw_fd_inet_carry(*raw_fd) {
                            inet_to_carry.push((*raw_fd, spec));
                        } else {
                            dropped_inet += 1;
                            line_util_log::debug!(
                                tid:% = self.tid.get(), fd:% = raw_fd;
                                "clone: dropping an inet socket that cannot be named across the process boundary rather than refusing the fork; the child sees EBADF on it"
                            );
                        }
                    }
                    // A close-on-exec fd does not block the fork, and is not carried.
                    //
                    // This is the Win32 rendering of what the guest already declared, not a
                    // shortcut. `FD_CLOEXEC` and `bInheritHandle = FALSE` are the same statement:
                    // "my children must not have this". A cross-process fork IS a `CreateProcess`,
                    // and a handle marked non-inheritable does not cross one -- so refusing to
                    // carry such an fd is the faithful mapping, and refusing the whole FORK over it
                    // was the thing that did not correspond to anything on either side.
                    //
                    // It is also where nearly all the refusals were. Measured over a real
                    // `linuxserver/webtop:debian-xfce` boot: 235 of the 247 fds that refused a
                    // cross-process fork -- 95.1% -- were close-on-exec, overwhelmingly the X11 and
                    // D-Bus connections every desktop process holds and every one of them opens
                    // `SOCK_CLOEXEC` precisely so a spawned child will not inherit it.
                    // THE DEVIATION, stated rather than hidden. Linux keeps a `CLOEXEC` fd alive in
                    // the child between `fork()` and `execve()`; Windows has no such gap, because
                    // it has no fork. A child that USES one of these fds before exec sees `EBADF`
                    // where real Linux would have worked. That window contains, in practice, the
                    // `dup2` of stdio and the exec itself -- and a child that does not exec at all
                    // is already outside what the cross-process path can serve, since it is a
                    // different Windows process with none of the parent's live shim state.
                    None if self.raw_fd_subsystem_name(*raw_fd) == "epoll" => {
                        match self.raw_fd_epoll_carry(*raw_fd) {
                            Some(spec) => epoll_to_carry.push((*raw_fd, spec)),
                            None => {
                                line_util_log::debug!(
                                    tid:% = self.tid.get(), fd:% = raw_fd;
                                    "clone: dropping an epoll fd this process cannot describe rather than refusing the fork; the child sees EBADF on it"
                                );
                            }
                        }
                    }
                    None if self.raw_fd_subsystem_name(*raw_fd) == "netlink" => {
                        line_util_log::debug!(
                            tid:% = self.tid.get(),
                            fd:% = raw_fd,
                            subsystem:% = self.raw_fd_subsystem_name(*raw_fd);
                            "clone: dropping a process-local event/netlink fd rather than refusing the fork; a child that execs never uses it"
                        );
                    }
                    None if self.raw_fd_is_cloexec(*raw_fd) => {
                        dropped_cloexec += 1;
                        line_util_log::debug!(
                            tid:% = self.tid.get(),
                            fd:% = raw_fd,
                            subsystem:% = self.raw_fd_subsystem_name(*raw_fd);
                            "clone: dropping a close-on-exec fd rather than refusing the fork; the child would lose it at exec anyway"
                        );
                    }
                    // An INET socket (AF_INET/AF_INET6 TCP or UDP) now CROSSES the process
                    // boundary. It used to fall into the `None =>` arm below, making the whole
                    // fork "not eligible" -- so ANY process holding a TCP connection that forked
                    // got the thread-based relocating fallback, which faults the child before its
                    // first instruction. That is the worst possible outcome for a guest, and it
                    // was silent. The `Network` already lives in the shared arena, so the child
                    // attaches to the parent's very socket (found by endpoint) instead of
                    // reopening anything: a carried connection is marked borrowed, so the child
                    // closing it does not tear down the parent's. A listener or an unbound UDP
                    // socket is recreated in the child.
                    None if self.raw_fd_subsystem_name(*raw_fd) == "socket" => {
                        match self.raw_fd_inet_carry(*raw_fd) {
                            Some(spec) => inet_to_carry.push((*raw_fd, spec)),
                            None => {
                                dropped_inet += 1;
                                line_util_log::debug!(
                                    tid:% = self.tid.get(), fd:% = raw_fd;
                                    "clone: dropping an inet socket that cannot be named across the process boundary rather than refusing the fork; the child sees EBADF on it"
                                );
                            }
                        }
                    }
                    // A regular file with no reachable path -- a `memfd_create` fd before its
                    // first `ftruncate`, or anything else already unlinked while still open --
                    // cannot be reopened by name and has no shared object to hand over yet, but
                    // its BYTES still travel as a snapshot. This is the fork-side twin of the
                    // `T|` fallback `scm_carry_spec` already gives the same fd over SCM_RIGHTS;
                    // without it, one such fd made every fork "not eligible" and pushed it onto
                    // the thread-based relocating fallback, which is what actually faults the
                    // child (see `Task::snapshot_carriable_file_for_raw_fd`).
                    None if self.snapshot_carriable_file_for_raw_fd(*raw_fd) => {
                        snap_to_carry.push(*raw_fd);
                        line_util_log::debug!(
                            tid:% = self.tid.get(), fd:% = raw_fd;
                            "clone: carrying a nameless regular file into the cross-process child by byte snapshot"
                        );
                    }
                    None => {
                        uncarriable += 1;
                        let subsystem = self.raw_fd_subsystem_name(*raw_fd);
                        if self.raw_fd_is_cloexec(*raw_fd) {
                            uncarriable_cloexec += 1;
                        }
                        if !uncarriable_kinds.contains(&subsystem) {
                            uncarriable_kinds.push(subsystem);
                        }
                        line_util_log::debug!(
                            tid:% = self.tid.get(),
                            fd:% = raw_fd,
                            subsystem:% = subsystem;
                            "clone: cross-process fork() cannot carry this fd"
                        );
                    }
                },
            }
        }
        if uncarriable != 0
            && !self
                .global
                .platform
                .env_flag("LINE_PROCESS_FORK_IGNORE_FDS")
        {
            line_util_log::warn!(
                tid:% = self.tid.get(),
                pid:% = self.pid.get(),
                comm:? = self.comm.get(),
                uncarriable:% = uncarriable,
                uncarriable_cloexec:% = uncarriable_cloexec,
                kinds:? = uncarriable_kinds,
                dropped_cloexec:% = dropped_cloexec,
                dropped_pty:% = dropped_pty,
                carried_pipes:% = inherited_pipes.len(),
                carried_files:% = inherited_files.len(),
                carried_eventfds:% = inherited_eventfds.len(),
                carried_unix:% = unix_to_carry.len(),
                carried_snapshots:% = snap_to_carry.len(),
                carried_inet:% = inet_to_carry.len();
                "clone: cross-process fork() not eligible -- these fd subsystems cannot cross the process boundary yet; each one taught is one more fork that gets a real address space instead of the thread-based relocating fallback"
            );
            return None;
        }
        if uncarriable != 0 {
            line_util_log::warn!(
                tid:% = self.tid.get(),
                uncarriable:% = uncarriable;
                "clone: cross-process fork() forced by LINE_PROCESS_FORK_IGNORE_FDS -- the                  child WILL LOSE the fds that could not be carried; measurement only"
            );
        }

        line_util_log::debug!(
            tid:% = self.tid.get(),
            dropped_cloexec:% = dropped_cloexec,
            dropped_pty:% = dropped_pty,
            dropped_inet:% = dropped_inet,
            carried_pipes:% = inherited_pipes.len(),
            carried_files:% = inherited_files.len(),
            carried_eventfds:% = inherited_eventfds.len(),
            carried_inet:% = inet_to_carry.len();
            "clone: cross-process fork() is eligible -- the child gets a real address space"
        );
        let Ok(parent_fs_base) = self
            .global
            .platform
            .get_arch_specific_register(&ArchSpecificRegister::FsBase)
        else {
            line_util_log::warn!(
                tid:% = self.tid.get(), pid:% = self.pid.get(), comm:? = self.comm.get();
                "clone: cross-process fork() not eligible -- could not read parent fs_base register"
            );
            return None;
        };
        if !line_common_linux::arch::is_valid_user_fs_base(parent_fs_base)
            || parent_fs_base >= Platform::TASK_ADDR_MAX
        {
            line_util_log::warn!(
                tid:% = self.tid.get(), pid:% = self.pid.get(), comm:? = self.comm.get(),
                fs_base:% = parent_fs_base;
                "clone: cross-process fork() not eligible -- unsanitizable/out-of-range fs_base"
            );
            return None;
        }

        let mut source_ctx = ctx.clone();
        if !source_ctx.sanitize_for_user_return() {
            line_util_log::warn!(
                tid:% = self.tid.get(), pid:% = self.pid.get(), comm:? = self.comm.get();
                "clone: cross-process fork() not eligible -- register context failed sanitize_for_user_return"
            );
            return None;
        }
        // A `clone()` that supplies an explicit child stack starts that child with `rsp` = the
        // supplied stack, NOT with a copy of the parent's stack pointer -- real Linux does this in
        // `copy_thread` (`childregs->sp = newsp`), and glibc's own `clone()` wrapper depends on it:
        // its child path pops the entry function and its argument off the TOP of the new stack
        // (`xorl %ebp,%ebp; popq %rax; popq %rdi; call *%rax`) after stashing them at `stack-16`
        // and `stack-8`. Resuming such a child on the parent's `rsp` instead pops the PARENT's own
        // frame and calls whatever value happens to sit there. Confirmed live: Chromium's
        // `base::ForkWithFlags(CLONE_NEWUSER|SIGCHLD)` (its `CanCreateProcessInNewUserNS` probe)
        // died with SIGSEGV at a stack-canary epilogue with `rbp=0` exactly this way, which made
        // the probe report `false` and Chromium abort with "No usable sandbox!".
        if let Some(explicit_sp) = child_sp {
            source_ctx.rsp = explicit_sp;
        }
        let full_gprs = line::platform::ForkFullGprSnapshot {
            r15: source_ctx.r15,
            r14: source_ctx.r14,
            r13: source_ctx.r13,
            r12: source_ctx.r12,
            rbp: source_ctx.rbp,
            rbx: source_ctx.rbx,
            r11: source_ctx.r11,
            r10: source_ctx.r10,
            r9: source_ctx.r9,
            r8: source_ctx.r8,
            // fork()'s child-side return value, NOT `source_ctx.rax` -- at this point `ctx.rax`
            // still holds `syscall_callback`'s pre-dispatch `-ENOSYS` placeholder, and a
            // cross-process child never goes through `init_thread_context` to have it fixed up.
            rax: 0,
            rcx: source_ctx.rcx,
            rdx: source_ctx.rdx,
            rsi: source_ctx.rsi,
            rdi: source_ctx.rdi,
            orig_rax: source_ctx.orig_rax,
            rip: source_ctx.rip,
            cs: source_ctx.cs,
            eflags: source_ctx.eflags,
            rsp: source_ctx.rsp,
            ss: source_ctx.ss,
            fs_base: parent_fs_base,
        };

        // The identity relocation map over the parent's own live layout. `dest_base` is each
        // range's own start: the child reserves at the parent's bases, so `translate()` is the
        // identity and `fork_verify` in the child sees no spurious "stale pre-fork pointer".
        let pm = self.process().pm();
        // `madvise(MADV_DONTFORK)`: a range carrying `VM_DONT_FORK` is withheld from the child, so
        // the child adopts NO VMA for it and has a genuine HOLE there -- a later `mmap` may claim
        // it, and touching it before that faults, exactly as on real Linux. `Vmem::duplicate`
        // already does this for the in-process fork path; without it here the advice was a silent
        // no-op on the production cross-process fork and the child simply got a full copy (madvx1,
        // 2026-10-07: `dontfork` read exactly like `baseline` -- `child_code=0` where `3` was
        // required, with the `invalid` guard correctly returning `rc=-1 errno=12`).
        //
        // The filter is applied to `layout` ITSELF and not to the vectors derived from it:
        // `ranges`, the copy groups, `flags`, `executable` and `is_file_backed` have to stay
        // index-aligned with one another (`vma_layout()` zips them positionally), so filtering one
        // of them alone shifts every later region onto its neighbour's flags -- which is what an
        // earlier version of this fix did, and it mislabels every region after a withheld one.
        let withheld_from_child = |flags: u32| {
            line::mm::linux::VmFlags::from_bits_truncate(flags)
                .contains(line::mm::linux::VmFlags::VM_DONT_FORK)
        };
        let tracked = pm.tracked_regions();
        let withheld: alloc::vec::Vec<core::ops::Range<usize>> = tracked
            .iter()
            .filter(|(_, flags, _)| withheld_from_child(*flags))
            .map(|(range, _, _)| range.clone())
            .collect();
        let layout: alloc::vec::Vec<_> = tracked
            .into_iter()
            .filter(|(_, flags, _)| !withheld_from_child(*flags))
            .collect();
        if layout.is_empty() {
            return None;
        }
        // `.1` is the program break -- the same pair the child's own adoption compares against.
        let heap_top = pm.tracked_region_summary().1;
        let ranges: alloc::vec::Vec<(core::ops::Range<usize>, usize)> = layout
            .iter()
            .filter(|(_, flags, _)| !withheld_from_child(*flags))
            .map(|(range, _, _)| (range.clone(), range.start))
            .collect();

        // The COPY groups are a different thing from the per-region layout above, and must be
        // 64 KiB aligned. `copy_one_group` reserves each group in the child with
        // `MEM_ADDRESS_REQUIREMENTS` pinning it to that exact base, and Windows rejects a
        // reservation whose base is not allocation-granularity aligned with
        // `ERROR_INVALID_PARAMETER` -- observed exactly that, `group copy FAILED
        // group=0x10046000..0x100df000 GetLastError=87`, because `tracked_regions()` reports
        // PAGE-aligned VMA bounds while `PageManager::duplicate`'s own reservation groups (which
        // this path replaces) were always granule-aligned by construction.
        //
        // So: sort, widen each region out to its enclosing granule, and merge anything that then
        // touches or overlaps. Widening can pull in padding that is not mapped, which is why
        // `read_source_bytes` on the platform side reads a group page at a time and tolerates
        // holes instead of assuming the whole span is readable.
        //
        // Only ACCESSIBLE regions contribute a group. A `PROT_NONE` region (no VM_READ/WRITE/EXEC)
        // has no bytes anyone can legitimately read, so it has nothing to copy -- and line
        // never commits one, which is what lets its address escape the host's own layout
        // constraints. Observed exactly that: musl's guard pages landed at `0x7ffe0000` and
        // `0x7ffe3000`, which on every Windows x64 process is `KUSER_SHARED_DATA` -- the parent
        // never noticed, because it never committed them, but they formed a copy group of their
        // own and `VirtualAlloc2` in the child refused it with `ERROR_INVALID_ADDRESS` (487),
        // failing the whole fork. A guard page still reaches the child: the VMA layout travels
        // separately (`ranges` above) and carries every region, accessible or not, so the child's
        // adoption still sees it and a guest touching it still faults, exactly as it should.
        let mut sorted: alloc::vec::Vec<_> = layout
            .iter()
            .filter(|(_, f, _)| {
                let f = line::mm::linux::VmFlags::from_bits_truncate(*f);
                // `VM_OWN_FORK_PADDING` qualifies even though it carries no access bit: such a
                // range is this process's OWN, genuinely committed host memory (see that flag's
                // own doc comment) -- the residue of an earlier fork's group reservation that no
                // guest VMA ever covered. Leaving it out of every group is what made a fork
                // GRANDchild lose those pages while its parent still had them: the range had been
                // committed (and readable) since the group that created it was copied, so the
                // parent's own reads of it silently succeeded, while the child re-created it as a
                // bare reserve-only `PROT_NONE` reservation and faulted. Confirmed live as the
                // Chromium renderer crash of 2026-10-02: every renderer faults at the same `rip`
                // on `cr2=0x2c15064`, inside a `0x1e60000..0x3e50000` padding VMA.
                f.intersects(
                    line::mm::linux::VmFlags::VM_READ
                        | line::mm::linux::VmFlags::VM_WRITE
                        | line::mm::linux::VmFlags::VM_EXEC
                        | line::mm::linux::VmFlags::VM_OWN_FORK_PADDING,
                )
            })
            .cloned()
            .collect();
        sorted.sort_by_key(|(range, _, _)| range.start);
        let mut groups: alloc::vec::Vec<core::ops::Range<usize>> = alloc::vec::Vec::new();
        for (range, _, _) in &sorted {
            let start = range.start & !(GRANULE - 1);
            let end = range.end.next_multiple_of(GRANULE);
            match groups.last_mut() {
                Some(last) if start <= last.end => {
                    if end > last.end {
                        last.end = end;
                    }
                }
                _ => groups.push(start..end),
            }
        }
        // A withheld range seeds no group of its own (it is gone from `layout` above), but a
        // NEIGHBOUR's span is widened out to its enclosing granule and two widened spans merge when
        // they touch, so a withheld range can still land INSIDE a group -- `copy_one_group` would
        // then commit the parent's bytes there and `Vmem::adopt` would cover them with a
        // `VM_OWN_FORK_PADDING` VMA, so the child could `mprotect` it and the advice would still be
        // a no-op. Carve the withheld span back out, shrunk INWARD to granule boundaries: a group's
        // base has to stay granule-aligned (`VirtualAlloc2` + `MEM_ADDRESS_REQUIREMENTS` rejects
        // anything else with `ERROR_INVALID_PARAMETER`), and the <=64 KiB sliver left at each end
        // belongs to the neighbour's own widened span and cannot be reserved on its own.
        if !withheld.is_empty() {
            let mut carved: alloc::vec::Vec<core::ops::Range<usize>> = alloc::vec::Vec::new();
            for group in groups {
                let mut pieces: alloc::vec::Vec<core::ops::Range<usize>> = alloc::vec![group];
                for w in &withheld {
                    let cut_start = w.start.next_multiple_of(GRANULE);
                    let cut_end = w.end & !(GRANULE - 1);
                    if cut_start >= cut_end {
                        continue;
                    }
                    let mut next: alloc::vec::Vec<core::ops::Range<usize>> = alloc::vec::Vec::new();
                    for p in pieces {
                        if cut_end <= p.start || cut_start >= p.end {
                            next.push(p);
                            continue;
                        }
                        if cut_start > p.start {
                            next.push(p.start..cut_start);
                        }
                        if cut_end < p.end {
                            next.push(cut_end..p.end);
                        }
                    }
                    pieces = next;
                }
                carved.extend(pieces);
            }
            groups = carved;
        }
        let total_bytes: usize = groups.iter().map(core::ops::Range::len).sum();
        line_util_log::debug!(
            tid:% = self.tid.get(),
            regions:% = layout.len(),
            groups:% = groups.len(),
            total_bytes:% = total_bytes,
            first:% = groups.first().map_or(0, |g| g.start),
            last_end:% = groups.last().map_or(0, |g| g.end),
            heap_top:% = heap_top;
            "clone: cross-process fork() copy plan"
        );

        // Diagnostic-only (pass 78, `LINE_DIAG_FORK_VMA_BREAKDOWN=1`, off by default,
        // read-only, no behavior change) -- the cross-process-fork twin of the thread-based
        // classification above `do_clone`'s in-process `Vmem::duplicate` call site emits; see
        // that one's own doc comment for the full rationale. Here `total_bytes` above already
        // covers the GROUP span (64KiB-granule-widened, so it can include unmapped padding
        // between regions); this classification instead sums each individual per-VMA `layout`
        // length, so `file_ro_bytes + file_rw_bytes + anon_bytes` undercounts `total_bytes` by
        // exactly that padding, not by double-counting or missing a region.
        if self
            .global
            .platform
            .env_flag("LINE_DIAG_FORK_VMA_BREAKDOWN")
        {
            let mut file_ro_bytes: u64 = 0;
            let mut file_ro_regions: u64 = 0;
            #[allow(clippy::similar_names)]
            // `file_ro_*` / `file_rw_*` name the two halves of one split
            let mut file_rw_bytes: u64 = 0;
            let mut anon_bytes: u64 = 0;
            #[allow(clippy::similar_names)]
            // a guard page is a region kind of its own, not an anon one
            let mut guard_bytes: u64 = 0;
            for (range, flag_bits, is_file_backed) in &layout {
                let len = (range.end - range.start) as u64;
                let f = line::mm::linux::VmFlags::from_bits_truncate(*flag_bits);
                if f.intersection(line::mm::linux::VmFlags::VM_ACCESS_FLAGS)
                    .is_empty()
                {
                    guard_bytes += len;
                } else if *is_file_backed && !f.contains(line::mm::linux::VmFlags::VM_WRITE) {
                    file_ro_bytes += len;
                    file_ro_regions += 1;
                } else if *is_file_backed {
                    file_rw_bytes += len;
                } else {
                    anon_bytes += len;
                }
            }
            let copied_total = file_ro_bytes + file_rw_bytes + anon_bytes;
            let skippable_pct = (file_ro_bytes * 100).checked_div(copied_total).unwrap_or(0);
            line_util_log::warn!(
                tid:% = self.tid.get(),
                file_ro_bytes:% = file_ro_bytes,
                file_ro_regions:% = file_ro_regions,
                file_rw_bytes:% = file_rw_bytes,
                anon_bytes:% = anon_bytes,
                guard_bytes:% = guard_bytes,
                copied_total:% = copied_total,
                skippable_pct:% = skippable_pct;
                "[fork_vma_breakdown] cross-process fork() copy-plan classification"
            );
        }

        let group_relocations: alloc::vec::Vec<(core::ops::Range<usize>, usize)> = groups
            .into_iter()
            .map(|g| {
                let base = g.start;
                (g, base)
            })
            .collect();
        let flags: alloc::vec::Vec<u32> = layout.iter().map(|(_, f, _)| *f).collect();
        let is_file_backed: alloc::vec::Vec<bool> = layout.iter().map(|(_, _, fb)| *fb).collect();
        let executable: alloc::vec::Vec<bool> = layout
            .iter()
            .map(|(_, f, _)| f & line::mm::linux::VmFlags::VM_EXEC.bits() != 0)
            .collect();
        // `private_data` drives a `fork_verify` heuristic about which ranges may hold allocator
        // metadata. Reporting none is the conservative answer: it never claims a range IS
        // private data, it only forgoes the extra scrutiny that flag would request.
        let private_data = alloc::vec![false; layout.len()];
        let relocations = line::mm::AddressRelocations::from_raw_parts_for_diagnostic(
            ranges,
            executable,
            private_data,
            is_file_backed,
            heap_top,
            group_relocations,
            flags,
        );

        // Diagnostic-only (`LINE_DIAG_GLOBALSTATE_SHARE_PROBE=1`), a no-op otherwise: the
        // decisive live cross-process `GlobalState` create-vs-attach proof (2026-09-17
        // create-vs-attach pass), mirroring the earlier isolated `SharedArc<SharedArcProbeData>`
        // proof's shape but against a REAL `GlobalState` field. Bumps `next_thread_id` by a large,
        // unmistakable sentinel delta immediately before spawning the child -- if the child's own
        // `GlobalState` (built moments later, in a genuinely separate process, by
        // `LinuxShimBuilder::build`'s create-vs-attach branch) is truly the SAME live instance
        // (not a frozen pre-fork snapshot nor an independent copy), it observes THIS bumped value,
        // not the pristine `next_thread_id: 2.into()` a fresh `GlobalState` would start from. See
        // `line_runner_linux_on_windows_userland::diag_process_fork_globalstate_probe`'s own
        // matching read for the other half of this proof.
        if self
            .global
            .platform
            .env_flag("LINE_DIAG_GLOBALSTATE_SHARE_PROBE")
        {
            const SENTINEL_DELTA: i32 = 100_000;
            let before = self
                .global
                .next_thread_id
                .load(core::sync::atomic::Ordering::SeqCst);
            let after = self
                .global
                .next_thread_id
                .fetch_add(SENTINEL_DELTA, core::sync::atomic::Ordering::SeqCst)
                + SENTINEL_DELTA;
            line_util_log::warn!(
                before:% = before, after:% = after;
                "[globalstate_share_probe] parent bumped next_thread_id immediately before spawning cross-process fork child"
            );
        }

        // Diagnostic-only (`LINE_DIAG_UNIX_ADDR_PRESENCE_PROBE=1`), a no-op otherwise: the
        // decisive live cross-process `SharedUnixAddrPresenceTable` proof, mirroring the
        // `GLOBALSTATE_SHARE_PROBE` block immediately above at the exact same two call sites (the
        // ordering guarantee that already makes THAT probe decisive -- see its own doc comment --
        // applies equally here, since this insert rides the identical parent-side control flow
        // point). Registers a sentinel key BEFORE spawning the child; see
        // `line_runner_linux_on_windows_userland::diag_process_fork_globalstate_probe`'s
        // matching child-side lookup for the other half.
        if self
            .global
            .platform
            .env_flag("LINE_DIAG_UNIX_ADDR_PRESENCE_PROBE")
        {
            let owner_pid = self.pid.get().cast_unsigned();
            let inserted = self.global.unix_addr_presence.insert(
                crate::syscalls::unix::UNIX_ADDR_KIND_PATH,
                b"PRESENCE_PROBE_BEFORE",
                owner_pid,
            );
            line_util_log::warn!(
                owner_pid:% = owner_pid, inserted:% = inserted;
                "[unix_addr_presence_probe] parent registered PRESENCE_PROBE_BEFORE immediately before spawning cross-process fork child"
            );
        }

        // Admission control (76th pass) -- bounds how many rootfs-rebuilding cross-process
        // children can be simultaneously alive; see `reserve_cross_process_fork_slot`'s own doc
        // comment for the full RAM-crater evidence and mechanism.
        let mut inherited_shim_fds: alloc::vec::Vec<line::platform::ForkInheritedShimFd> =
            alloc::vec::Vec::new();
        let mut unix_holds = alloc::vec::Vec::new();
        inherited_shim_fds.push(line::platform::ForkInheritedShimFd {
            fd: TASK_STATE_SHIM_FD,
            spec: self.task_state_spec(clone_flags.contains(CloneFlags::NEWUSER)),
        });
        for (raw_fd, id, cloexec) in pty_masters_to_carry {
            inherited_shim_fds.push(line::platform::ForkInheritedShimFd {
                fd: i32::try_from(raw_fd).expect("a guest fd fits in i32"),
                spec: alloc::format!("pty-master:{}|{id}", u8::from(cloexec)),
            });
        }
        for (raw_fd, name, size, flags, cloexec) in shm_to_carry {
            inherited_shim_fds.push(line::platform::ForkInheritedShimFd {
                fd: i32::try_from(raw_fd).expect("a guest fd fits in i32"),
                spec: alloc::format!("shm:{}|{flags}|{size}|{name}", u8::from(cloexec)),
            });
        }
        for raw_fd in snap_to_carry {
            if let Some(spec) = self.snapshot_nameless_file_for_carry(raw_fd) {
                inherited_shim_fds.push(line::platform::ForkInheritedShimFd {
                    fd: i32::try_from(raw_fd).expect("a guest fd fits in i32"),
                    spec: alloc::format!(
                        "snap:{}|{}",
                        u8::from(self.raw_fd_is_cloexec(raw_fd)),
                        spec
                    ),
                });
            } else {
                line_util_log::warn!(
                    tid:% = self.tid.get(), pid:% = self.pid.get(), comm:? = self.comm.get(),
                    fd:% = raw_fd;
                    "clone: cross-process fork() not eligible -- a nameless file could not be snapshotted"
                );
                return None;
            }
        }
        for (raw_fd, spec) in inet_to_carry {
            line_util_log::debug!(
                tid:% = self.tid.get(), fd:% = raw_fd, spec:% = spec;
                "clone: carrying an inet socket into the cross-process child"
            );
            inherited_shim_fds.push(line::platform::ForkInheritedShimFd {
                fd: i32::try_from(raw_fd).expect("a guest fd fits in i32"),
                spec: alloc::format!("inet:{spec}"),
            });
        }
        for raw_fd in unix_to_carry {
            match self.raw_fd_unix_carry(raw_fd, child_tid, true) {
                Ok((spec, hold)) => {
                    line_util_log::debug!(
                        tid:% = self.tid.get(), fd:% = raw_fd, spec:% = spec;
                        "clone: carrying a unix socket into the cross-process child"
                    );
                    let carried_at = inherited_shim_fds.len();
                    inherited_shim_fds.push(line::platform::ForkInheritedShimFd {
                        fd: i32::try_from(raw_fd).expect("a guest fd fits in i32"),
                        spec,
                    });
                    if let Some(hold) = hold {
                        unix_holds.push((carried_at, hold));
                    }
                }
                Err(reason) => {
                    line_util_log::warn!(
                        tid:% = self.tid.get(), pid:% = self.pid.get(), comm:? = self.comm.get(),
                        fd:% = raw_fd, reason:% = reason;
                        "clone: cross-process fork() not eligible -- a unix socket could not be carried"
                    );
                    for (_, hold) in unix_holds {
                        crate::syscalls::unix::UnixSocket::<Platform, FS>::fork_carry_abandon(
                            &self.global,
                            hold,
                        );
                    }
                    return None;
                }
            }
        }
        // LAST, after every other carried fd: an epoll interest names a target fd, and the child
        // re-registers it against the descriptor it rebuilt for that number -- so the target has
        // to be in place first. (The runner installs these after the regular-file pass too, for
        // the same reason -- see `line_runner_linux_on_windows_userland`'s install loop.)
        for (raw_fd, spec) in epoll_to_carry {
            line_util_log::debug!(
                tid:% = self.tid.get(), fd:% = raw_fd, spec:% = spec;
                "clone: carrying an epoll set into the cross-process child"
            );
            inherited_shim_fds.push(line::platform::ForkInheritedShimFd {
                fd: i32::try_from(raw_fd).expect("a guest fd fits in i32"),
                spec: alloc::format!("epoll:{spec}"),
            });
        }
        let fork_slot = self.reserve_cross_process_fork_slot();
        // UNCONDITIONAL, and BEFORE the spawn: the platform reads this export while the child is
        // still suspended and maps each region into it. An empty list must be exported too --
        // otherwise a child of a process with no shared mapping inherits its PARENT's carried
        // list from the environment and tries to adopt regions it never had.
        self.global
            .platform
            .export_fork_shared_regions(&self.process().pm().shared_region_carry());
        let handle = self.global.platform.spawn_cross_process_fork_child(
            &relocations,
            full_gprs,
            inherited_pipes,
            inherited_files,
            inherited_eventfds,
            inherited_shim_fds,
            self.comm.get(),
            self.sigreturn_trampoline_addr(),
            self.prepare_fork_child_identity(child_tid, child_ns),
        );
        if handle.is_none() {
            // No child was actually created -- undo the optimistic reservation immediately
            // rather than leaving it held until some future reap that will never come, and the
            // holders counted for the child on carried unix sockets.
            if let Some(idx) = fork_slot {
                self.global.release_unbound_cross_process_fork_slot(idx);
            }
            for (_, hold) in unix_holds.drain(..) {
                crate::syscalls::unix::UnixSocket::<Platform, FS>::fork_carry_abandon(
                    &self.global,
                    hold,
                );
            }
        }
        // The child exists now, so every unix connection holder counted for it moves off this
        // process's pid onto the child's own: the child boots for about a second before it can
        // adopt the fd, and a parent that exits first would otherwise leave that side of the
        // connection with no live holder -- an EOF the peer must not see. See
        // `UnixSocket::fork_carry`'s comment.
        if let Some(idx) = fork_slot {
            match handle.and_then(|h| self.global.platform.cross_process_child_host_pid(h)) {
                Some(child_host) => self.global.bind_cross_process_fork_slot(idx, child_host),
                // No child (or no pid for it) means nothing can ever recognise this slot again, so
                // drop the reservation rather than strand it occupied forever.
                None => self.global.release_unbound_cross_process_fork_slot(idx),
            }
        }
        if let Some(child) = handle
            && let Some(child_host) = self.global.platform.cross_process_child_host_pid(child)
        {
            for (_, hold) in &mut unix_holds {
                crate::syscalls::unix::UnixSocket::<Platform, FS>::fork_carry_move_to_child(
                    &self.global,
                    hold,
                    child_host,
                );
            }
        }

        // Second half of the same probe: a THIRD write, strictly AFTER `spawn_cross_process_fork_
        // child` has returned (i.e. after the child process has already been created) -- matching
        // the exact "parent registers something, fork happens, parent registers ANOTHER thing,
        // forked-before-that child should still observe it" shape, distinguishing genuine live
        // sharing from a frozen fork-time snapshot, not just from an independent copy (the
        // pre-spawn bump above already rules out the latter on its own).
        if self
            .global
            .platform
            .env_flag("LINE_DIAG_GLOBALSTATE_SHARE_PROBE")
        {
            const POST_SPAWN_SENTINEL_DELTA: i32 = 7;
            let after = self.global.next_thread_id.fetch_add(
                POST_SPAWN_SENTINEL_DELTA,
                core::sync::atomic::Ordering::SeqCst,
            ) + POST_SPAWN_SENTINEL_DELTA;
            line_util_log::warn!(
                after:% = after;
                "[globalstate_share_probe] parent bumped next_thread_id AGAIN, strictly after spawn_cross_process_fork_child returned"
            );
        }

        // Second half of the presence-table probe: registers a SECOND sentinel key strictly
        // AFTER the child process already exists -- the actual decisive case the task set out to
        // prove ("parent registers an address AFTER the child has already been forked; the child
        // subsequently looks it up and finds it"), not merely "an independent copy happened to
        // start with the same pre-fork data".
        if self
            .global
            .platform
            .env_flag("LINE_DIAG_UNIX_ADDR_PRESENCE_PROBE")
        {
            let owner_pid = self.pid.get().cast_unsigned();
            let inserted = self.global.unix_addr_presence.insert(
                crate::syscalls::unix::UNIX_ADDR_KIND_PATH,
                b"PRESENCE_PROBE_AFTER",
                owner_pid,
            );
            line_util_log::warn!(
                owner_pid:% = owner_pid, inserted:% = inserted;
                "[unix_addr_presence_probe] parent registered PRESENCE_PROBE_AFTER strictly after spawn_cross_process_fork_child returned"
            );
        }

        handle
    }

    #[cfg(not(target_arch = "x86_64"))]
    #[allow(
        clippy::too_many_arguments,
        reason = "mirrors the clone(2) arguments the x86_64 path takes as one set"
    )]
    fn try_cross_process_fork(
        &self,
        ctx: &line_common_linux::PtRegs,
        child_tid: i32,
        exit_signal: u64,
        vfork: bool,
        child_sp: Option<usize>,
        clone_flags: CloneFlags,
        child_ns: (u32, i32, i32),
    ) -> Option<line::platform::CrossProcessChildHandle> {
        // The Windows-shaped reconstruction path above (GPR injection, VMA relocation) is only
        // wired up for x86_64 -- but native `fork()` needs none of that machinery at all (see
        // `try_native_cross_process_fork`'s doc comment), so it is exactly as available here as
        // it is on x86_64: a real `fork()` doesn't care what architecture the guest is.
        if self.global.platform.has_native_fork() {
            return self.try_native_cross_process_fork(
                ctx,
                child_tid,
                exit_signal,
                vfork,
                child_sp,
                clone_flags.contains(CloneFlags::NEWUSER),
                child_ns,
            );
        }
        None
    }

    /// The native-`fork()` counterpart of the Windows-shaped `try_cross_process_fork` above --
    /// taken instead of it whenever
    /// [`line::platform::ForkChildVerificationProvider::has_native_fork`] is `true`. Shared by
    /// both the x86_64 and non-x86_64 `try_cross_process_fork` variants, since a real `fork()` is
    /// architecture-agnostic: the child continues executing THIS EXACT call stack, on THIS EXACT
    /// thread, with every register already correct, regardless of the guest's own architecture.
    ///
    /// `ctx` is accepted for signature symmetry with the Windows-shaped path and is deliberately
    /// unused: there is no register snapshot to inject. `child_tid` and `exit_signal` are the
    /// SAME values `do_clone`'s thread-based path uses to build the child's `Process` (allocated,
    /// respectively validated, earlier in `do_clone` -- threaded through rather than
    /// recomputed, since `next_thread_id` must be incremented exactly once per `clone()` either
    /// way).
    #[allow(clippy::too_many_arguments, clippy::similar_names)] // mirrors the thread-based path's inputs
    fn try_native_cross_process_fork(
        &self,
        _ctx: &line_common_linux::PtRegs,
        child_tid: i32,
        exit_signal: u64,
        vfork: bool,
        child_sp: Option<usize>,
        new_user_namespace: bool,
        child_ns: (u32, i32, i32),
    ) -> Option<line::platform::CrossProcessChildHandle> {
        line_util_log::debug!(tid:% = self.tid.get(); "clone: try_native_cross_process_fork entry");
        // SAFETY: no `RefCell`/lock guard local to this function is held across the call. Every
        // SHIM-WIDE lock that could otherwise be caught mid-hold by a sibling host thread at the
        // instant `fork()` runs is quiesced by `with_shimwide_locks_held` itself -- see its own
        // doc comment for what that covers and, explicitly, what it does not.
        // With kernel state shared across the `fork()`, the child's fd table and fs state must be
        // duplicated NOW, by the parent: the parent goes on to close the pipe ends the child was
        // meant to inherit (`dup2` then `close`) and a table duplicated later, by the child, would
        // already be missing them.
        let shared = self.global.platform.native_fork_shares_kernel_state();
        let child_state = shared.then(|| {
            (
                Arc::new(
                    self.files
                        .borrow()
                        .fork_duplicate(&self.global.line, &self.global.sysv_shm),
                ),
                Arc::new((**self.fs.borrow()).clone()),
            )
        });
        // `vfork()` suspends the caller until the child execs or exits; a real `fork()` child runs
        // concurrently, so hold the parent on a gate the child opens (see `native_vfork_gates`).
        let vfork_gate = vfork.then(|| {
            let gate = Arc::new(
                <<Platform as line::platform::RawMutexProvider>::RawMutex as line::platform::RawMutex>::INIT,
            );
            gate.underlying_atomic().store(0, Ordering::Release);
            self.global
                .native_vfork_gates
                .lock()
                .insert(child_tid, gate.clone());
            gate
        });
        crate::diag::set_thread_note(core::ptr::addr_of!(*self) as u64, "fork:pre-locks");
        let result = self.global.with_shimwide_locks_held(
            || {
                crate::diag::set_thread_note(core::ptr::addr_of!(*self) as u64, "fork:in-fork");
                let r = unsafe { self.global.platform.native_fork() };
                crate::diag::set_thread_note(core::ptr::addr_of!(*self) as u64, "fork:post-fork");
                r
            },
            |forked| *forked == Some(0),
        );
        match result {
            None => {
                line_util_log::debug!(
                    tid:% = self.tid.get();
                    "clone: native fork() failed (EAGAIN/ENOMEM) -- falling back to the thread-based relocating fork"
                );
                drop(child_state);
                if vfork_gate.is_some() {
                    self.global.native_vfork_gates.lock().remove(&child_tid);
                }
                None
            }
            Some(0) => {
                // Returning in the CHILD's own copy of this exact call stack. `0` is a reserved
                // sentinel (see `CrossProcessChildHandle`'s doc comment on `native_fork`) so
                // `do_clone` can tell the two returns of this one `fork()` apart and report the
                // guest-visible `fork()` return value real Linux gives a child: `0`, never this
                // process's own pid.
                //
                // This exact `Task` -- at this exact address, on this exact (now single-threaded,
                // genuinely separate) host process's one surviving thread -- IS the child from
                // here on. Nothing about it (pid, `Process`, pending signals, `/proc/self`) is
                // correct for that identity yet; `reinit_as_native_fork_child` makes it so, in
                // place, before anything else runs on this thread again.
                // This frame's copy of the gate `Arc` is the parent's reference, not the child's.
                core::mem::forget(vfork_gate);
                self.reinit_as_native_fork_child(
                    child_tid,
                    exit_signal,
                    child_state,
                    child_sp,
                    new_user_namespace,
                    child_ns,
                );
                line_util_log::debug!(
                    tid:% = self.tid.get();
                    "clone: native fork() succeeded -- this thread is now the child, resuming in place"
                );
                Some(line::platform::CrossProcessChildHandle(0))
            }
            Some(child_pid) => {
                // The child owns the duplicated tables now; this frame's copy of the references
                // is not a second owner.
                core::mem::forget(child_state);
                line_util_log::debug!(
                    tid:% = self.tid.get(), child_pid:% = child_pid;
                    "clone: native fork() succeeded -- spawned real child pid"
                );
                if let Some(gate) = vfork_gate {
                    let handle = line::platform::CrossProcessChildHandle(
                        usize::try_from(child_pid)
                            .expect("a real fork() child pid is always positive"),
                    );
                    // Bounded repoll, not a single unbounded wait: a child that dies before it
                    // ever reaches `execve` (host-level crash) never opens the gate.
                    loop {
                        if gate.underlying_atomic().load(Ordering::Acquire) != 0
                            || self.global.platform.cross_process_child_has_exited(handle)
                        {
                            break;
                        }
                        let _ = self
                            .wait_cx()
                            .with_timeout(core::time::Duration::from_millis(15))
                            .wait_until(|| gate.underlying_atomic().load(Ordering::Acquire) != 0);
                    }
                    self.global.native_vfork_gates.lock().remove(&child_tid);
                }
                // A real pid from a real `fork()` is always > 0 here (the `Some(0)` arm above
                // already took the only case that isn't), so this always fits.
                Some(line::platform::CrossProcessChildHandle(
                    usize::try_from(child_pid).expect("a real fork() child pid is always positive"),
                ))
            }
        }
    }

    /// Re-identifies THIS EXACT `Task` -- in place, at its fixed address, continuing the one
    /// host thread a real `fork()` just duplicated -- as the child a guest `fork()` syscall
    /// promised: its own `pid`/`tid` (`new_pid`, real Linux's `pid == tid` for a freshly forked
    /// single-threaded process), its own fresh `Process` (empty children, parent pointing at
    /// the process that forked it, its own adopted [`line::mm::PageManager`]), and its own
    /// cleared pending-signal state -- everything `syscalls::process::ThreadState::new_process`
    /// already builds correctly for the thread-based fork path's BRAND NEW `Task`, reused here
    /// verbatim rather than re-derived, just installed into the SAME `Task` instead of a new one.
    ///
    /// Deliberately does NOT touch `comm`, `dumpable`, `fs`, `files`, or
    /// `wait_state`: a real `fork()` already gives this process's own copy of that memory
    /// correct, independently-mutable content for every one of them (real Linux `fork()`
    /// inherits credentials and `PR_SET_DUMPABLE` unchanged, and gives an independent COPY of
    /// the fd table/cwd that diverges from the parent's from this point on -- exactly what the
    /// kernel's copy-on-write already produced in this process's own memory, with nothing further
    /// for this function to do), and `wait_state` describes this HOST THREAD's own park/wake
    /// primitives, untouched by which guest process it now belongs to.
    fn reinit_as_native_fork_child(
        &self,
        new_pid: i32,
        exit_signal: u64,
        shared_state: SharedFileStates<Platform, FS>,
        child_sp: Option<usize>,
        new_user_namespace: bool,
        child_ns: (u32, i32, i32),
    ) {
        if let Some(sp) = child_sp {
            NATIVE_CHILD_SP.store(sp, Ordering::Relaxed);
        }
        IS_NATIVE_FORK_CHILD.store(true, Ordering::Relaxed);
        NATIVE_FORK_CHILD_PID.store(new_pid, Ordering::Relaxed);
        // The child's copy of `credentials` points at the same `Arc` as the parent's without
        // owning a reference count of its own; take one so that replacing or dropping it here
        // never frees memory the parent still uses.
        core::mem::forget(self.creds());
        // A `CLONE_NEWUSER` `clone()` is the one case where a child's credentials are NOT what
        // `fork()` copied: the kernel puts the child in a brand-new user namespace (empty id map,
        // every capability inside it). Missing this made Chromium's `CanCreateProcessInNewUserNS`
        // probe child refuse its own `setgroups` write with EPERM and abort -- "No usable
        // sandbox!". See `Credentials::in_new_user_namespace`.
        if new_user_namespace {
            self.set_creds(self.creds().in_new_user_namespace());
        }
        // Futex waiters are pinned on their own thread's stack; whatever the parent's threads had
        // queued in this (private, copy-on-write) manager means nothing in this process. Start
        // it empty.
        {
            let _private = line_util_log::PrivateAllocGuard::new();
            let fresh = line::sync::futex::FutexManager::new();
            let manager = Arc::as_ptr(&self.global.futex_manager).cast_mut();
            // SAFETY: the manager lives in this process's private memory, and this process has
            // exactly one thread here (the forked child), so nothing else can be using it.
            core::mem::forget(unsafe { core::ptr::replace(manager, fresh) });
        }
        let old_pid = self.pid.get();
        let old_process = self.process();
        // A native `fork()` child is a separate HOST process: its `ProcSelfTable` row lives in
        // its own copy of memory, so nothing in the parent's view names it and `/proc/<pid>`
        // (hence `/proc/<pid>/task`) answered ENOENT in the parent for a process that was
        // plainly alive. The fork-family registry is in the shared arena, so registering here
        // makes this pid resolvable from every host process of the family.
        self.xproc_preregister_child(
            new_pid,
            old_process.pgid.load(core::sync::atomic::Ordering::Relaxed),
        );

        // The old (pre-`fork()`, now COW-identical in this process's own memory) `PageManager`'s
        // bookkeeping describes memory this process ALREADY has, at these exact addresses --
        // nothing to copy, only bookkeeping to build. See `PageManager::new_adopting_existing_
        // memory`'s doc comment (the same primitive the Windows cross-process path's diagnostic
        // probe chain proved, pass 137) for why this is a correct, allocation-free adoption
        // rather than a `Vmem::duplicate`-style eager copy.
        //
        // Measured against the obvious public prior art for "reconstruct a process's VMA
        // layout from an existing one" -- CRIU. CRIU's restore path parses `/proc/$pid/smaps`
        // and re-`mmap`s every VMA from scratch via injected PIE restorer code, because ITS
        // memory genuinely isn't there yet (a checkpoint dumped to image files, possibly
        // restored later, on a different machine). That machinery solves a strictly HARDER
        // problem than this one: here, the kernel's own `fork()` COW has already put every byte
        // of this memory in this exact process, at these exact addresses, before this line ever
        // runs. Reaching for CRIU-style re-`mmap`-everything here would be the wrong tool for
        // this job, not a more complete one -- it would redundantly recreate mappings the kernel
        // already gave this process for free, and could not even run from the forked child's
        // own PERSPECTIVE (parasite/PIE injection is an OUTSIDE-looking-in tool, not something
        // the process being reconstructed does to itself). `new_adopting_existing_memory` is
        // sized to what this case actually needs.
        crate::diag::set_thread_note(core::ptr::addr_of!(*self) as u64, "child:pre-pm");
        let old_pm = old_process.pm();
        let regions = old_pm.tracked_regions();
        let (_, brk) = old_pm.tracked_region_summary();
        // A real, native `fork()` (COW) adoption has no Windows-only 64KiB reservation-group
        // rounding to account for -- see `PageManager::new_adopting_existing_memory`'s own doc
        // comment on `group_spans` for why the Windows cross-process-fork caller passes a
        // non-empty set here and this one correctly passes none.
        let (new_pm, _adopted, _shared) = line::mm::PageManager::new_adopting_inherited_memory(
            &self.global.line,
            regions.into_iter(),
            brk,
            core::iter::empty(),
        );

        crate::diag::set_thread_note(core::ptr::addr_of!(*self) as u64, "child:pre-signals");
        let shared_pending = Arc::new(Mutex::new(super::signal::PendingSignals::new()));
        let new_signals = self
            .signals
            .borrow()
            .clone_for_new_task(Some(shared_pending.clone()));
        let new_thread = ThreadState::new_process(
            new_pid,
            Arc::new(new_pm),
            false,
            Some(Arc::downgrade(&old_process)),
            shared_pending,
            // Same encoding `do_clone`'s thread-based path uses: `0` is real Linux's own "no
            // signal on exit", already validated (`exit_signal <= MAX_SIGNAL_NUMBER`) by the
            // time `do_clone` reaches either path.
            (exit_signal != 0).then_some(i32::try_from(exit_signal).unwrap_or(0)),
        );
        // The values being replaced are this process's copy of references the PARENT still owns
        // when the kernel heap is shared across the `fork()`: dropping them would release a
        // reference count the parent never gave up. Forget them instead.
        core::mem::forget(self.thread.replace(new_thread));
        core::mem::forget(self.signals.replace(new_signals));
        if let Some((files, fs)) = shared_state {
            if self.files.try_borrow_mut().is_err() || self.fs.try_borrow_mut().is_err() {
                line_util_log::error!(
                    tid:% = self.tid.get(),
                    files_free:% = self.files.try_borrow_mut().is_ok(),
                    fs_free:% = self.fs.try_borrow_mut().is_ok();
                    "DIAG native fork child: files/fs RefCell still borrowed"
                );
            }
            // Adopt the tables the parent duplicated before the `fork()` (see
            // `try_native_cross_process_fork`); without shared kernel memory the kernel's own
            // copy-on-write already gave this process independent ones.
            core::mem::forget(self.files.replace(files));
            core::mem::forget(self.fs.replace(fs));
            // SAFETY: no wait context is live on this thread at this point in `do_clone`.
            unsafe {
                self.wait_state
                    .replace_forgetting_old(crate::wait::WaitState::new(self.global.platform));
            }
        }

        // The child's `ThreadRemote` has no interrupt handle until one is attached (a normal new
        // thread gets it in `handle_init_request`, which a native-fork child never goes through);
        // without it nothing can interrupt this thread's waits, e.g. a `kill()` or `exit_group`.
        self.thread
            .borrow()
            .remote
            .handle
            .set(Box::new(self.wait_state.thread_handle()))
            .ok();

        // Give this child its own `/proc/self` entry, copied from the parent's, exactly as
        // `do_clone`'s thread-based path does for ITS new `Task` -- BEFORE overwriting `pid`
        // below, since `inherit` is keyed by the OLD pid.
        crate::diag::set_thread_note(core::ptr::addr_of!(*self) as u64, "child:pre-procinfo");
        self.global.proc_self_info.write().inherit(old_pid, new_pid);
        crate::diag::set_thread_note(core::ptr::addr_of!(*self) as u64, "child:pre-identity");

        crate::diag::set_thread_note(core::ptr::addr_of!(*self) as u64, "child:pre-pidset");
        self.ppid.set(old_pid);
        self.pid.set(new_pid);
        self.tid.set(new_pid);
        crate::diag::set_thread_note(core::ptr::addr_of!(*self) as u64, "child:post-pidset");
        // The parent allocated this child's chain of per-namespace pids in the shared namespace
        // table BEFORE the `fork()` ran (see `do_clone`), so this process adopts those numbers
        // rather than allocating again -- allocating here would add a second row per level for
        // what is one process, and would give it a different pid than the parent was told.
        self.pid_ns.set(child_ns.0);
        self.ns_pid.set(child_ns.1);
        self.ns_tid.set(child_ns.2);
        // A forked child inherits its parent's process group.
        self.process()
            .pgid
            .store(old_process.pgid.load(Ordering::Relaxed), Ordering::Relaxed);
        self.process()
            .sid
            .store(old_process.sid.load(Ordering::Relaxed), Ordering::Relaxed);
        crate::diag::set_thread_note(core::ptr::addr_of!(*self) as u64, "child:pre-registry");
        crate::diag::set_thread_note(core::ptr::addr_of!(*self) as u64, "child:pre-registry");
        self.global.registry_insert(new_pid, self.process());
        crate::diag::set_thread_note(core::ptr::addr_of!(*self) as u64, "child:post-registry");
        // A forked child starts attached to no pty of its own -- see this field's own doc
        // comment ("`None` for every ordinary (non-`--pty-mode`) process"); the PARENT's
        // session-daemon attachment, if any, is host-side bookkeeping about THAT process, not
        // something a freshly forked child inherits.
        self.attached_pty_id.set(None);
        crate::diag::set_thread_note(core::ptr::addr_of!(*self) as u64, "child:pre-guestpid");
        self.global.platform.set_process_guest_pid(new_pid);
        crate::diag::set_thread_note(core::ptr::addr_of!(*self) as u64, "child:pre-liveviews");
        self.install_proc_live_views();
        crate::diag::set_thread_note(core::ptr::addr_of!(*self) as u64, "child:post-liveviews");
        // A forked child that never `execve`s keeps its parent's `comm`/`cmdline`, so the
        // inherited row above is exactly what other host processes must see it as.
        crate::diag::set_thread_note(core::ptr::addr_of!(*self) as u64, "child:pre-xproc-publish");
        self.xproc_publish_identity(new_pid, old_pid);
        crate::diag::set_thread_note(core::ptr::addr_of!(*self) as u64, "child:done");
    }

    /// Points this process's `/proc/self/{task,fd}` views at ITS OWN thread list and fd table.
    ///
    /// The closures capture the `Process`/`FilesState` current at the call, so a forked child
    /// must re-install them: the entry it inherits still names the parent's tables, which made
    /// `/proc/self/fd` list descriptors the child had closed (and `stat` of them fail).
    pub(crate) fn install_proc_live_views(&self) {
        if !self.global.platform.has_native_fork() {
            return;
        }
        let process = self.process();
        let files = self.files.borrow().clone();
        self.global
            .proc_self_info
            .write()
            .with_mut(self.pid.get(), |info| {
                info.tids = Some(alloc::sync::Arc::new(move || process.tids()));
                info.fds = Some(alloc::sync::Arc::new(move || {
                    let alive: alloc::vec::Vec<usize> =
                        files.raw_descriptor_store.read().iter_alive().collect();
                    alive
                        .into_iter()
                        .filter_map(|fd| {
                            let target = files.lookup_fd_path(fd).map_or_else(
                                || alloc::format!("anon_inode:[{fd}]"),
                                |c| c.to_string_lossy().into_owned(),
                            );
                            Some((i32::try_from(fd).ok()?, target))
                        })
                        .collect()
                }));
            });
    }

    /// Bridges a `LINE_PROCESS_FORK=1` cross-process child's real OS-level exit into this
    /// (parent) process's own in-guest signal-delivery machinery, exactly mirroring what
    /// `Process::prepare_for_exit` already does for an ordinary thread-based child -- push
    /// `signal` into `shared_pending` and call `interrupt_all_threads()` so any thread blocked in
    /// `wait_cx().sleep()` (`sys_pause`, `sys_rt_sigsuspend`, `sys_wait4`/`sys_waitid`'s
    /// `pid == -1` poll loop) wakes up and re-checks. Without this, a parent that blocks the
    /// race-free way (mask `SIGCHLD`, `sigsuspend` to atomically wait for it -- busybox ash's
    /// plain `wait` builtin does exactly this once it has more than one backgrounded job) hangs
    /// forever the moment it has any cross-process-fork child: see
    /// `ForkChildVerificationProvider::spawn_cross_process_exit_notifier`'s doc comment for the
    /// full live-reproduced evidence. A no-op when `signal` is `None` (the raw `clone()`/`clone3`
    /// caller explicitly passed `exit_signal == 0`, real Linux's own "no signal on exit" encoding)
    /// -- nothing to deliver, so no notifier thread to spawn either.
    /// The identity a cross-process fork child comes up with (see
    /// [`line::platform::ForkChildIdentity`]), pre-registering the child in the cross-process
    /// registry so signals sent before it is running wait in its slot.
    fn prepare_fork_child_identity(
        &self,
        child_tid: i32,
        pid_namespace: (u32, i32, i32),
    ) -> line::platform::ForkChildIdentity {
        let pgid = self.sys_getpgid(0).unwrap_or(self.pid.get());
        self.xproc_preregister_child(child_tid, pgid);
        line::platform::ForkChildIdentity {
            pid: child_tid,
            ppid: self.pid.get(),
            pgid,
            pid_ns: pid_namespace.0.cast_signed(),
            ns_pid: pid_namespace.1,
            ns_tid: pid_namespace.2,
        }
    }

    fn arm_cross_process_exit_notifier(
        &self,
        child_pid: i32,
        handle: line::platform::CrossProcessChildHandle,
        signal: Option<line_common_linux::signal::Signal>,
    ) {
        let Some(signal) = signal else { return };
        let process = self.process();
        let uid = self.creds().uid;
        // Spelled in the parent's namespace (the parent is who gets this signal) and computed OUT
        // HERE, not inside the closure: that closure must be `Send` (it runs on a host thread of
        // its own), and all it ever needs is this one number.
        let si_pid = self.guest_pid_of(child_pid).unwrap_or(child_pid);
        self.global.platform.spawn_cross_process_exit_notifier(
            handle,
            alloc::boxed::Box::new(move |raw_exit_code| {
                let status = decode_cross_process_exit_status(raw_exit_code);
                process.shared_pending.lock().push(
                    &process.limits,
                    signal,
                    super::signal::siginfo_child(signal, si_pid, uid, status),
                );
                process.interrupt_all_threads();
            }),
        );
    }

    #[allow(clippy::similar_names)] // the `child_ns_*`, `pid`/`ppid` names mirror the clone state they hold
    fn do_clone(
        &self,
        ctx: &line_common_linux::PtRegs,
        args: &line_common_linux::CloneArgs,
        clone3: bool,
    ) -> Result<usize, Errno> {
        const MAX_SIGNAL_NUMBER: u64 = 64;
        const NAMESPACE_FLAGS: CloneFlags = CloneFlags::NEWNS
            .union(CloneFlags::NEWNET)
            .union(CloneFlags::NEWIPC)
            .union(CloneFlags::NEWUTS)
            .union(CloneFlags::NEWCGROUP);
        crate::diag::set_thread_note(core::ptr::addr_of!(*self) as u64, "clone:start");

        let line_common_linux::CloneArgs {
            mut flags,
            pidfd: _,
            child_tid,
            parent_tid,
            exit_signal,
            stack,
            stack_size,
            tls,
            set_tid,
            set_tid_size,
            cgroup,
        } = *args;

        // `CLONE_DETACHED` is ignored but has been reserved for reuse with
        // `clone3` or in combination with `CLONE_PIDFD`.
        if !clone3 && !flags.contains(CloneFlags::PIDFD) {
            flags.remove(CloneFlags::DETACHED);
        }

        // `CLONE_VM` decides whether the child shares the caller's address space (thread-style:
        // `pm` reused in place, child stays attached to the caller's existing `Process`) or gets
        // its own (process-style: a brand-new `Process`, built by duplicating the caller's
        // address space -- real `fork()` sets no flags at all and falls out of this same test;
        // musl/glibc's `posix_spawn` sets THREAD|SIGHAND|FILES but NOT VM, and must land here too
        // so its child gets a real, independently-addressed, waitable pid rather than being
        // rejected outright). `fs`/`files` sharing below already keys off the individual
        // `CLONE_FS`/`CLONE_FILES` flags regardless of which branch this takes.
        //
        // `CLONE_VFORK` is a deliberate exception to the `CLONE_VM` rule above: real `vfork()`
        // sets `CLONE_VM | CLONE_VFORK` (musl/glibc, confirmed live: gcc's `cc1` invocation issues
        // exactly `CloneFlags(16640)` = `VM | VFORK`), which on real Linux really does share the
        // address space until the child calls `execve`/`_exit`. This shim never shares -- it
        // always builds the child via `pm.duplicate()` (see the `is_process_clone` branch below)
        // and instead emulates `vfork()`'s "parent blocked until child execve/exits" contract via
        // `wait_for_vfork_done` (gated on `is_process_clone && CLONE_VFORK`, further down) --
        // giving equivalent *observable* behavior without ever needing raw VM sharing. So a
        // `CLONE_VFORK` clone must classify as `is_process_clone = true` exactly like plain
        // `fork()`, regardless of `CLONE_VM` being set alongside it.
        let is_process_clone = !flags.contains(CloneFlags::VM) || flags.contains(CloneFlags::VFORK);

        let supported_clone_flags = CloneFlags::VM
            | CloneFlags::FS
            | CloneFlags::FILES
            | CloneFlags::SIGHAND
            | CloneFlags::PARENT
            | CloneFlags::THREAD
            | CloneFlags::SETTLS
            | CloneFlags::PARENT_SETTID
            | CloneFlags::CHILD_CLEARTID
            | CloneFlags::CHILD_SETTID
            | CloneFlags::VFORK
            // `CLONE_NEWUSER` is implemented, not faked: the child gets a real user namespace of
            // its own (see `Credentials::in_new_user_namespace` and `sys_unshare`), which is the
            // one namespace line models and the only one `/proc/self/ns/` advertises.
            | CloneFlags::NEWUSER
            // `CLONE_NEWPID` is implemented, not faked: the child becomes pid 1 of a brand-new PID
            // namespace, and still holds a pid in every namespace above it (see
            // `syscalls::pidns`), which is what its parent's `wait4`/`kill` name it by.
            | CloneFlags::NEWPID
            // Ignored since we don't support sysv semaphores anyway.
            | CloneFlags::SYSVSEM
            // `CLONE_CLEAR_SIGHAND` resets the child's signal handlers to their defaults. This is
            // what glibc's `posix_spawn` passes, so refusing it sends every `posix_spawn` caller
            // down a `fork`+`exec` fallback at best -- and a real XFCE session was observed being
            // refused it. Honoured below, not merely accepted: the child's handlers really are
            // reset, with the same preserve-`SIG_IGN` rule the kernel applies.
            | CloneFlags::CLEAR_SIGHAND;

        // Namespace-creation flags get EPERM, not EINVAL. The distinction is load-bearing:
        // sandboxing tools probe for namespace support and degrade gracefully when REFUSED,
        // but treat EINVAL as "something is broken" and fail hard. glycin -- which modern
        // Alpine's gdk-pixbuf delegates all PNG/JPEG decoding to -- runs bwrap and
        // string-matches its stderr for "No permissions to create a new namespace" /
        // "Permission denied", then proceeds unsandboxed ("Glycin running without sandbox").
        // With EINVAL bwrap instead reports "Creating new namespace failed: Invalid argument",
        // which glycin does not recognise, so image decoding fails outright and GTK aborts on
        // its fallback icon -- observed as xfce4-panel/xfdesktop SIGABRT.
        //
        // EPERM is also what real Linux reports for unprivileged namespace creation when it is
        // administratively disabled, so this moves toward Linux behaviour rather than away.
        // Deliberately NOT a fake namespace implementation: claiming isolation we do not
        // provide would be far worse than an honest refusal.
        if flags.intersects(NAMESPACE_FLAGS) {
            log_unsupported!(
                "clone with namespace flags (refused with EPERM): {:?}",
                flags & NAMESPACE_FLAGS
            );
            return Err(Errno::EPERM);
        }
        // `CLONE_NEWUSER` may not be combined with a flag that SHARES the very thing a new user
        // namespace is supposed to own: the caller's thread group, signal-handler table or address
        // space, or its fs context (which cannot cross a user namespace boundary).
        if flags.contains(CloneFlags::NEWUSER)
            && flags.intersects(CloneFlags::THREAD | CloneFlags::SIGHAND | CloneFlags::VM)
            || flags.contains(CloneFlags::NEWUSER | CloneFlags::FS)
        {
            log_unsupported!("clone with CLONE_NEWUSER and a flag it cannot share: {flags:?}");
            return Err(Errno::EINVAL);
        }
        // Linux rejects this pair outright: one asks to SHARE the handler table, the other to
        // reset it, and there is no coherent meaning for both.
        if flags.contains(CloneFlags::CLEAR_SIGHAND | CloneFlags::SIGHAND) {
            return Err(Errno::EINVAL);
        }
        // A new PID namespace is the CHILD's, so it cannot be combined with anything that would make
        // the child share this thread group's identity: Linux rejects all four (a thread has no pid
        // of its own to be 1, and an address space shared with its parent's is not a new process).
        if flags.contains(CloneFlags::NEWPID)
            && flags.intersects(
                CloneFlags::THREAD | CloneFlags::VM | CloneFlags::SIGHAND | CloneFlags::PARENT,
            )
        {
            log_unsupported!("clone with CLONE_NEWPID and a flag it cannot share: {flags:?}");
            return Err(Errno::EINVAL);
        }
        // A PID namespace used to require `CAP_SYS_ADMIN` in the user namespace that would own it
        // -- root in the initial one, or the owner of a user namespace. That gate is gone, and
        // `CLONE_NEWUSER` in the same clone needs no check at all either (its caller becomes the
        // owner of the namespace that owns the new PID namespace by construction).
        //
        // The removed check is what broke Chromium's zygote: it forks every renderer/utility
        // process with `clone(CLONE_NEWPID | SIGCHLD)` -- observed as arg0 `0x20000011`, with NO
        // `CLONE_NEWUSER`, from an unprivileged guest uid -- so `holds_capability` was false, the
        // clone answered EPERM, `Zygote::Fork` returned -1, and Chromium logged
        // `Zygote could not fork: process_type utility numfds 6 child_pid -1` followed by
        // `NOTREACHED hit. Did not receive ping from zygote child`, then died. Confirmed in
        // isolation by probe20: `clone(SIGCHLD)` and `clone(SIGCHLD|CLONE_NEWUSER)` both succeed
        // and `clone(SIGCHLD|CLONE_NEWPID)` is the only one that answers EPERM.
        //
        // That gate guarded the HOST's PID namespace, which is not what is at stake here: this
        // namespace is line's own object (see `syscalls::pidns`), created inside the sandbox
        // line already gives every guest, so refusing it protected nothing -- it only refused a
        // feature this shim genuinely implements. Real Linux never reaches this shape either,
        // because an unprivileged Chromium there fails its sandbox probe up front and demands
        // `--no-sandbox`; line answers those probes positively, so it must also answer the fork
        // they lead to. `--uid 0` is not an alternative: Chromium refuses it outright ("Running as
        // root without --no-sandbox is not supported", crbug.com/638180).
        if flags.intersects(!supported_clone_flags) {
            log_unsupported!(
                "clone with unsupported flags: {:?}",
                flags & !supported_clone_flags
            );
            return Err(Errno::EINVAL);
        }
        // Sharing the address space without joining the caller's thread group isn't a shape this
        // shim models for the THREAD-attach branch (`new_thread`, below, attaches the child to
        // the caller's existing `Process` unconditionally whenever this check passes) -- require
        // `CLONE_THREAD` alongside `CLONE_VM`, matching every real `CLONE_VM` caller in practice
        // (pthread_create always sets both). SIGHAND/FILES are NOT required here: `fs`/`files`
        // sharing already keys off their own individual flags below, and a
        // `CLONE_VM`-without-`CLONE_SIGHAND` caller (rare, but valid per the Linux ABI) just gets
        // `clone_for_new_task`'s existing thread-shape signal handling, which does not consult
        // `CLONE_SIGHAND` today either. `CLONE_VFORK` is exempted: it is already routed to
        // `is_process_clone`'s address-space-duplicating branch above regardless of `CLONE_VM`,
        // so it never reaches `new_thread` and this constraint does not apply to it.
        if flags.contains(CloneFlags::VM)
            && !flags.contains(CloneFlags::THREAD)
            && !flags.contains(CloneFlags::VFORK)
        {
            log_unsupported!("clone with CLONE_VM but not CLONE_THREAD");
            return Err(Errno::EINVAL);
        }

        if cgroup != 0 {
            log_unsupported!("clone with cgroup");
            return Err(Errno::EINVAL);
        }

        if set_tid != 0 || set_tid_size != 0 {
            log_unsupported!("clone with set_tid");
            return Err(Errno::EINVAL);
        }

        if exit_signal > MAX_SIGNAL_NUMBER {
            return Err(Errno::EINVAL);
        }
        // For a THREAD-based child, delivering `exit_signal` to a live parent is
        // `Process::prepare_for_exit`'s job (it has a direct `Arc` to the parent to push into and
        // interrupt). A `LINE_PROCESS_FORK=1` CROSS-PROCESS child has no such `Arc` -- it is a
        // separate OS process reconstructing its own `Process` from scratch -- so `register_cross_
        // process_child`'s two call sites below each also arm a
        // `ForkChildVerificationProvider::spawn_cross_process_exit_notifier` themselves, computed
        // once here since both need the identical conversion.
        let cross_process_exit_signal = (exit_signal != 0)
            .then(|| i32::try_from(exit_signal).unwrap_or(0))
            .and_then(|raw| line_common_linux::signal::Signal::try_from(raw).ok());

        let tls = if flags.contains(CloneFlags::SETTLS) {
            let addr = tls.trunc();
            // Validate the user-controlled TLS base before spawning the thread. Two checks,
            // deliberately layered: `is_valid_user_fs_base` enforces the generic Linux ABI
            // ceiling (`USER_ADDR_END`, the same on every platform this shim targets), but
            // that ceiling is NOT tight enough on `line_platform_windows_userland`
            // specifically, whose actual guest-addressable ceiling (`TASK_ADDR_MAX`) sits far
            // below `USER_ADDR_END` -- everything from `TASK_ADDR_MAX` up to
            // `HOST_ALLOCATOR_REGION_MIN`'s reserved 64 GiB span belongs to the HOST process
            // (its own stack, modules, and the host global allocator's own reserved region;
            // see `HOST_ALLOCATOR_REGION_MIN`'s doc comment), never to the guest. A guest-
            // supplied (or, more concerningly, a corrupted/mistranslated) TLS base landing up
            // there would pass the generic ABI check yet still let the guest's own TLS/TCB
            // accesses (FS-relative on x86_64, TPIDR_EL0-relative on aarch64) dereference live
            // host heap memory instead of guest memory -- exactly the shape of this
            // investigation's long-standing musl dtv-clear crash (`mov rdx, [rax+0x80]` on a
            // `rax` proven to be a live `HOST_ALLOCATOR_REGION_MIN`-range address). Rejecting it
            // here closes that off at the one syscall that can set a thread's TLS base directly,
            // regardless of how such a value could ever have been computed.
            if !line_common_linux::arch::is_valid_user_fs_base(addr)
                || addr >= Platform::TASK_ADDR_MAX
            {
                line_util_log::warn!(
                    tid:% = self.tid.get(), addr:% = addr;
                    "clone(SETTLS): rejected out-of-range TLS base"
                );
                return Err(Errno::EPERM);
            }
            let desc = UserPtrMut::from_usize(addr);
            Some(desc)
        } else {
            None
        };

        let child_tid = if child_tid == 0 {
            None
        } else {
            Some(UserPtrMut::from_usize(child_tid.trunc()))
        };
        let set_child_tid = if flags.contains(CloneFlags::CHILD_SETTID) {
            child_tid
        } else {
            None
        };
        // `mut` because a `fork()` child's `ctid` names an address in the PARENT's address space
        // and has to be re-pointed at the child's own copy -- see where it is translated, below.
        let mut clear_child_tid = if flags.contains(CloneFlags::CHILD_CLEARTID) {
            child_tid
        } else {
            None
        };
        let set_parent_tid = if flags.contains(CloneFlags::PARENT_SETTID) && parent_tid != 0 {
            Some(UserPtrMut::from_usize(parent_tid.trunc()))
        } else {
            None
        };

        // Deferred like `make_files`: with kernel state shared across a native `fork()`, an `Arc`
        // built here is a local of BOTH the parent's and the child's copy of this frame, and each
        // would drop it on the early-return path -- a double free.
        let make_fs = || {
            if flags.contains(CloneFlags::FS) {
                self.fs.borrow().clone()
            } else {
                alloc::sync::Arc::new((**self.fs.borrow()).clone())
            }
        };
        // DEFERRED, not computed here: `fork_duplicate` has a side effect on shared state, and the
        // cross-process `fork()` path below returns before ever needing the result.
        //
        // `Descriptors::duplicate` (which `fork_duplicate` calls per fd) clones the descriptor
        // table's own `Arc` for each entry, so a duplicate that nothing ever closes pins every one
        // of the parent's descriptors open forever. On a thread-based fork that is exactly right --
        // the child's own exit closes its copies -- but a cross-process child has no in-process fd
        // table to close, so building one here and dropping it on the early return leaked every fd
        // the parent held. Measured precisely that: with the parent's own `close(3)` reporting
        // `unique=false`, the write end of a command-substitution pipe never reached refcount zero,
        // so `WriteEnd::drop` never ran, so the guest's reader never got EOF and `sh` hung after
        // correctly receiving all 17 bytes the cross-process child wrote.
        let make_files = || {
            if flags.contains(CloneFlags::FILES) {
                self.files.borrow().clone()
            } else {
                alloc::sync::Arc::new(
                    self.files
                        .borrow()
                        .fork_duplicate(&self.global.line, &self.global.sysv_shm),
                )
            }
        };

        let child_tid = self.global.next_thread_id.fetch_add(1, Ordering::Relaxed);
        // Where the child lands in the PID-namespace tree, and the pid/tid it is given there.
        // Allocated HERE -- before any of the three ways this clone can actually produce a child
        // (cross-process `CreateProcessW`, native `fork()`, same-process thread) -- because all
        // three must end up with the SAME chain: the shared table is the only thing a parent in
        // one namespace and a child in another, possibly in another host process, agree on.
        //
        // A thread clone stays in this task's namespace and keeps this process's pid; only its TID
        // is fresh. A process clone without `CLONE_NEWPID` also just joins this namespace. Only
        // `CLONE_NEWPID` creates one, whose first task is pid 1 there (and gets a pid in every
        // ancestor too, which is what lets the parent still `wait4` for it).
        let child_ns_id = if flags.contains(CloneFlags::NEWPID) {
            crate::diag::set_thread_note(core::ptr::addr_of!(*self) as u64, "clone:pidns-create");
            // A namespace slot is held as long as a task in it exists, so it has to be recyclable
            // or `MAX_NAMESPACES` `CLONE_NEWPID` clones is a whole session's budget. `alive` is
            // host-pid liveness, the same test every other shared table reclaims a dead holder by.
            let platform = self.global.platform;
            let alive = |internal: i32| {
                self.global
                    .process_table
                    .lookup(internal)
                    .is_some_and(|view| platform.is_process_alive(view.host_pid))
            };
            // `LINE_PIDNS_RECLAIM_OFF=1` restores the pre-fix behaviour (a slot is allocated
            // once and never freed) so one binary proves both sides of this, see
            // `PidNamespaceTable::create`.
            let reclaim = !self.global.platform.env_flag("LINE_PIDNS_RECLAIM_OFF");
            let created = self
                .global
                .pid_namespaces
                .create(self.pid_ns.get(), &alive, reclaim);
            if created.is_none() {
                line_util_log::warn!(
                    tid:% = self.tid.get(), comm:? = self.comm.get(), flags:? = flags;
                    "clone(CLONE_NEWPID): no pid namespace slot -- answering EAGAIN (see the pidns warning above)"
                );
            }
            created.ok_or(Errno::EAGAIN)?
        } else {
            self.pid_ns.get()
        };
        let child_ns_tid = self
            .global
            .pid_namespaces
            .allocate(child_ns_id, child_tid)
            .ok_or(Errno::EAGAIN)?;
        let child_ns: (u32, i32, i32) = if is_process_clone {
            (child_ns_id, child_ns_tid, child_ns_tid)
        } else {
            (child_ns_id, self.ns_pid.get(), child_ns_tid)
        };
        if let Some(parent_tid_ptr) = set_parent_tid {
            let _ = parent_tid_ptr.write_at_offset::<Platform>(0, child_ns_tid);
        }

        if (stack == 0 && stack_size != 0) || (stack != 0 && clone3 && stack_size == 0) {
            return Err(Errno::EINVAL);
        }
        let sp = if stack != 0 {
            let stack: usize = stack.trunc();
            Some(stack.wrapping_add(stack_size.trunc()))
        } else {
            None
        };

        let (thread, init_state, pid, ppid, child_shared_pending) = if is_process_clone {
            // Real `fork()`: build a brand-new `Process` (new thread group) whose address space
            // is an eager duplicate of the parent's -- writes made by either the parent or the
            // child after this point are independent.
            //
            // Real `vfork()` (`CLONE_VFORK`, with or without `CLONE_VM` set alongside it -- see
            // this function's own doc comment on why `CLONE_VFORK` always routes here) instead
            // genuinely SHARES the parent's `Arc<PageManager>` for the narrow window until the
            // child's own `execve`/`_exit`, matching real Linux's `CLONE_VM` vfork semantics --
            // NOT a duplicate, the literal same address space, eliminating the
            // `vfork-parent-wakes-during-nested-child-execve` collision class at the root (a
            // duplicated child's own execve landing on link-time-fixed addresses that happen to
            // numerically overlap the parent's still-live, eagerly-relocated copy is categorically
            // impossible when there is only one real address space to begin with). Safe because:
            // (1) the parent is unconditionally blocked on `wait_for_vfork_done` for this entire
            // window (see below), so there is no concurrent access to race against; (2)
            // `ElfLoader::load`'s vfork-detach step (see its own doc comment) gives a vforked
            // child a BRAND NEW `PageManager` at `execve` time, before any of the new image's
            // segments are mapped, so the child's own execve never touches the parent's live
            // memory -- matching real Linux's own execve semantics (always a fresh address space)
            // rather than the earlier-considered, actively-unsafe "child execve's new ELF directly
            // onto the still-shared `pm`" shape. Register relocation is correspondingly a genuine
            // no-op below (an empty `AddressRelocations`, `translate()` returns `None`
            // everywhere): no addresses moved, because nothing was duplicated.
            let vforked = flags.contains(CloneFlags::VFORK);

            // Cross-process fork(), decided BEFORE any duplication -- see
            // `try_cross_process_fork`'s doc comment for why the ordering is the whole point.
            //
            // A `CLONE_VFORK` child goes cross-process too, even though real `vfork()` shares the
            // caller's address space until the child's `execve`/`_exit`. Sharing is an
            // optimization there, not the contract: the contract is "the child either execs or
            // exits, and the parent stays suspended until it does". Handing the child a full copy
            // instead of a share satisfies that contract for every guest that obeys it, and buys
            // the thing sharing could never give here -- a child in its OWN host process, which
            // therefore survives its parent's exit. That is not a nicety: a same-process vfork
            // child lives in its launcher's host process, so the moment the launcher exited (the
            // ordinary `fork()`+`exec()` shape, and Chromium's namespace-setup child, which
            // `posix_spawn`s the zygote and then `_exit`s) the child was torn down with it, and
            // the unix connection it held went EOF/EPIPE under a holder host pid that had just
            // died -- Chromium's `zygote_linux.cc:138 Check failed: . Sending zygote magic
            // failed: Broken pipe (32)`. It also removes the remaining fixed-address exec
            // collision (a non-PIE ET_EXEC, e.g. gcc's `cc1`, from a same-process vfork child).
            //
            // The one observable difference left: a vfork child that reports a failed `execve` by
            // writing into the parent's stack (glibc's `posix_spawn` error hand-off) now writes
            // into its own copy, so `posix_spawn` reports success for a child that failed to
            // exec. Preferable to a child killed by its parent's exit.
            //
            // `CLONE_FS`/`CLONE_FILES` are the exception: those flags promise the child SHARES this
            // task's `FsState` (root, cwd, umask) or descriptor table rather than copying them, and
            // a separate host process cannot share either -- nothing a child process does there can
            // be observed by the parent. Guests rely on exactly that sharing: Chromium's sandbox
            // setup spawns `CLONE_VM|CLONE_FS|CLONE_VFORK` child that only `chroot`s to
            // `/proc/self/fdinfo/` and `_exit`s, purely so the chroot lands on the PARENT (the zygote
            // it was forked from), then stats `/proc` to confirm it took effect and
            // `IMMEDIATE_CRASH`es (guest `int3` -> SIGTRAP, no message) when it has not. So those
            // clones stay in-process, where `make_fs`/`make_files` hand out the parent's own `Arc`.
            let shares_with_parent =
                flags.contains(CloneFlags::FS) || flags.contains(CloneFlags::FILES);
            if !shares_with_parent {
                crate::diag::set_thread_note(core::ptr::addr_of!(*self) as u64, "clone:pre-xproc");
            }
            if !shares_with_parent
                && let Some(handle) = self.try_cross_process_fork(
                    ctx,
                    child_tid,
                    exit_signal,
                    vforked,
                    sp,
                    flags,
                    child_ns,
                )
            {
                // `handle.0 == 0` is the reserved sentinel `try_native_cross_process_fork`
                // documents: this very call is returning in the CHILD's own copy of this exact
                // stack (a real `fork()`'s dual return), already fully re-identified by
                // `reinit_as_native_fork_child`. The guest's `fork()` return value must be `0`,
                // never `child_tid` -- and there is nothing to register, since this call is not
                // the parent and has no child to wait for.
                if handle.0 == 0 {
                    line_util_log::debug!(
                        tid:% = self.tid.get();
                        "clone: native fork() child resuming -- reporting guest fork() return value 0"
                    );
                    return Ok(0);
                }
                crate::diag::set_thread_note(
                    core::ptr::addr_of!(*self) as u64,
                    "parent:pre-register",
                );
                self.process()
                    .register_cross_process_child(child_tid, handle);
                crate::diag::set_thread_note(core::ptr::addr_of!(*self) as u64, "parent:pre-xproc");
                self.xproc_child_spawned(child_tid, handle);
                crate::diag::set_thread_note(
                    core::ptr::addr_of!(*self) as u64,
                    "parent:pre-notifier",
                );
                self.arm_cross_process_exit_notifier(child_tid, handle, cross_process_exit_signal);
                crate::diag::set_thread_note(
                    core::ptr::addr_of!(*self) as u64,
                    "parent:pre-return",
                );
                line_util_log::debug!(
                    parent_tid:% = self.tid.get(), child_tid:% = child_tid;
                    "clone: spawned cross-process fork() child (no in-process duplicate made)"
                );
                // The pid the CALLER asked about, not the child's own: a `CLONE_NEWPID` child is
                // pid 1 in its new namespace but must come back as the pid it has HERE.
                return Ok(
                    usize::try_from(self.guest_pid_of(child_tid).unwrap_or(child_tid)).unwrap_or(0),
                );
            }

            line_util_log::warn!(
                tid:% = self.tid.get(), pid:% = self.pid.get(), comm:? = self.comm.get(),
                child_tid:% = child_tid, vforked:% = vforked;
                "clone: not cross-process -- falling back to same-process thread-based fork (vforked=shared-pm, else=eager-duplicate/ADVISORY-001-exposed)"
            );
            let (dest_pm, relocations) = if vforked {
                (
                    self.process().pm(),
                    line::mm::AddressRelocations::from_raw_parts_for_diagnostic(
                        alloc::vec::Vec::new(),
                        alloc::vec::Vec::new(),
                        alloc::vec::Vec::new(),
                        alloc::vec::Vec::new(),
                        0,
                        alloc::vec::Vec::new(),
                        alloc::vec::Vec::new(),
                    ),
                )
            } else {
                // Temporary (fork/brk timing-gap investigation): timestamp the exact moment the
                // proactive address-space-duplication sweep runs, so a full trace can be checked
                // for whether a given `sys_brk` growth event (see `sys_brk`'s own "sys_brk:
                // returned" debug log in `mm.rs`) landed BEFORE this point (the sweep should have
                // seen it) or AFTER it (the sweep genuinely could not have seen it).
                line_util_log::debug!(
                    tid:% = self.tid.get();
                    "do_clone: about to duplicate address space for fork()"
                );
                // NOTE (concurrent-fork SIGSEGV/SIGILL investigation): wrapping this call in
                // `lock_fork_verify_heal()` was tried and MEASURED TO REGRESS the regression
                // oracle (30-concurrent-`/bin/true`: fault count rose from the baseline 3-6 to
                // 9-11 across 5 reruns) -- reverted. `PageManager::duplicate` itself already
                // serializes each individual `insert_mapping`/`protect_mapping` call through
                // `line_platform_windows_userland`'s own `ALLOCATE_PAGES_FIXED_ADDR_LOCK`/
                // `VIRTUAL_PROTECT_LOCK` (the same mutex); the live `VirtualQuery`-at-fault-time
                // evidence (`LINE_DIAG_FAULT_VQ=1`: crashing page is `MEM_COMMIT`/`MEM_PRIVATE`
                // but `PAGE_READONLY` where `PAGE_EXECUTE_READ` is expected) is real and still
                // unexplained, but the cause is NOT simply "duplicate() needs the same
                // process-wide lock as the proactive fixup pass" -- do not re-try this exact
                // change without new evidence narrowing WHERE in `duplicate()`'s per-region loop
                // the wrong permissions get applied.
                // Attribute this copy's host-memory claims to the CHILD's own future pid
                // (`child_tid`, already allocated above -- for a process clone this IS the
                // child's real `pid`), not this (parent) thread's own identity: see
                // `ThreadProvider::with_fork_duplicate_claim_owner`'s doc comment for why --
                // this copy runs on the parent's own thread, before the child's real OS thread
                // exists to claim its own memory, so without this a second, concurrently
                // forking sibling child would be invisible to this child's own collision
                // defense for the whole copy (both attributed to the same parent owner).
                //
                // SIGILL/`STATUS_PRIVILEGED_INSTRUCTION` (`hlt`) investigation, this pass: holds
                // `elf_patch_cache` for the duration of the eager copy below, closing a genuine,
                // previously-unsynchronized data race. `duplicate()`'s per-region loop
                // (`Vmem::duplicate` in `line/src/mm/linux.rs`) reads this process's LIVE
                // trampoline-stub region (see `maybe_patch_exec_segment`, this file) as plain
                // bytes via `to_owned_slice` -- with NO lock at all, not even the Windows
                // allocation/protect locks `duplicate()`'s own writes use. `maybe_patch_exec_segment`
                // (this file, same module) WRITES new stubs into that exact region
                // (`tramp_write_ptr.copy_from_slice`) while holding `elf_patch_cache.lock()`, but
                // that lock was never taken here on the read side. Confirmed live this
                // investigation (advisor bisection + this session's own `LINE_DIAG_FAULT_VQ`
                // capture, widened to also catch `STATUS_PRIVILEGED_INSTRUCTION`/`0xc0000096`, not
                // just a plain `#UD`): the fatal `dbus-daemon`/`sh` fork crash is
                // `Exception(6)`/`SIGILL` with `raw_code=0xc0000096` (an unprivileged `hlt` --
                // mallocng's OWN deliberate corruption-detected trap, matching this file's
                // "already-fixed" `is_private_data_range` doc comment's prior instance of the
                // exact same signature) at a fixed `rip` inside the trampoline-stub band
                // (`maybe_patch_exec_segment`'s allocation range, confirmed via `VirtualQuery` at
                // fault time: `MEM_COMMIT`/`MEM_PRIVATE`/`PAGE_EXECUTE_READ`, a real, present, but
                // apparently torn/mid-write code page) -- and reproduces ONLY when a script runs
                // with `set -x` (extra `write()` syscalls -- each one executing through a
                // trampoline stub -- interleaved with a backgrounded fork), never without it. This
                // lock does not change `duplicate()`'s own algorithm at all; it only ensures the
                // eager byte-copy of the trampoline region can never observe a torn write from a
                // concurrent `maybe_patch_exec_segment` call on another thread of this same
                // process.
                let cache_guard = self.global.elf_patch_cache.lock();
                let (dest_pm, relocations) = self.global.platform.with_fork_duplicate_claim_owner(
                    child_tid,
                    || unsafe { self.process().pm().duplicate(&self.global.line) },
                )
                .map_err(|err| {
                    line_util_log::error!(err:% = err; "failed to duplicate address space for fork()");
                    Errno::ENOMEM
                })?;
                // Release as soon as the eager copy is done -- everything after this point
                // (relocation-map merging, fd-table duplication) reads/writes neither the
                // trampoline region nor `elf_patch_cache`, so there is no reason to keep other
                // threads' `maybe_patch_exec_segment` calls blocked any longer than the actual
                // vulnerable window above.
                drop(cache_guard);
                // Nested-fork (fork-of-a-fork) coverage: if the calling thread (this fork's
                // PARENT) is itself a fork descendant still under verification, its own
                // relocation map only covers ranges relative to ITS parent (the new child's
                // grandparent) -- fold those ancestor ranges into this fork's fresh map so the
                // new child transitively inherits full ancestor coverage, not just this one
                // generation. See `ForkChildVerificationProvider::current_thread_fork_relocations`
                // and `AddressRelocations::merge_ancestor_ranges` for the full mechanism.
                let relocations = match self.global.platform.current_thread_fork_relocations() {
                    Some(ancestor) => relocations.merge_ancestor_ranges(&ancestor),
                    None => relocations,
                };
                (Arc::new(dest_pm), relocations)
            };
            // Diagnostic-only (pass 78, `LINE_DIAG_FORK_VMA_BREAKDOWN=1`, off by default,
            // read-only, no behavior change): classifies every byte this fork's `Vmem::duplicate`
            // eager-copy loop (`line/src/mm/linux.rs`) just wrote, to quantify the 77th pass's
            // shared-library-COW theory (AGENTS.md "Where things stand") with a real number
            // instead of a guess -- BEFORE any fix to the copy loop is attempted. `VM_SHARED`
            // ranges are excluded (already re-mapped, not byte-copied, by `duplicate()`); a
            // `PROT_NONE` range is excluded too (no `VM_ACCESS_FLAGS` bit set -- `duplicate()`
            // never reads/writes its bytes, see that function's own `PROT_NONE` branch). Of what
            // remains: `file_backed && !VM_WRITE` is the exact class the proposed fix would skip
            // copying (a read-only file-backed mapping -- ELF `.text`/`.rodata` reached via
            // `MAP_PRIVATE`, whose bytes are already available from the rootfs's own `mmap`);
            // everything else (`file_backed && VM_WRITE` -- ELF `.data`/`.got`/`.bss`; and
            // anonymous -- heap/stack/thread-arena) is memory this fork must keep copying
            // regardless of any such fix.
            if self
                .global
                .platform
                .env_flag("LINE_DIAG_FORK_VMA_BREAKDOWN")
            {
                let mut file_ro_bytes: u64 = 0;
                let mut file_ro_regions: u64 = 0;
                let mut file_rw_bytes: u64 = 0;
                let mut anon_bytes: u64 = 0;
                let mut shared_bytes: u64 = 0;
                let mut guard_bytes: u64 = 0;
                for (range, flag_bits, is_file_backed) in relocations.vma_layout() {
                    let len = (range.end - range.start) as u64;
                    let f = VmFlags::from_bits_truncate(flag_bits);
                    if f.contains(VmFlags::VM_SHARED) {
                        shared_bytes += len;
                    } else if f.intersection(VmFlags::VM_ACCESS_FLAGS).is_empty() {
                        guard_bytes += len;
                    } else if is_file_backed && !f.contains(VmFlags::VM_WRITE) {
                        file_ro_bytes += len;
                        file_ro_regions += 1;
                    } else if is_file_backed {
                        file_rw_bytes += len;
                    } else {
                        anon_bytes += len;
                    }
                }
                let copied_total = file_ro_bytes + file_rw_bytes + anon_bytes;
                let skippable_pct = (file_ro_bytes * 100).checked_div(copied_total).unwrap_or(0);
                line_util_log::warn!(
                    tid:% = self.tid.get(),
                    child_tid:% = child_tid,
                    file_ro_bytes:% = file_ro_bytes,
                    file_ro_regions:% = file_ro_regions,
                    file_rw_bytes:% = file_rw_bytes,
                    anon_bytes:% = anon_bytes,
                    shared_bytes:% = shared_bytes,
                    guard_bytes:% = guard_bytes,
                    copied_total:% = copied_total,
                    skippable_pct:% = skippable_pct;
                    "[fork_vma_breakdown] thread-based fork() eager-copy classification"
                );
            }
            // Diagnostic-only (pass 111, `LINE_DIAG_PROCESS_FORK_SPAWN=1`, off by default): a
            // no-op on every platform except `line_platform_windows_userland`, and a no-op
            // there too unless the env var is set. Runs on the PARENT's own thread, right after
            // the real duplication this actual `fork()` call just performed, and does not affect
            // this `fork()` call's real outcome -- see `ForkChildVerificationProvider::
            // diagnostic_process_fork_probe`'s doc comment for the full mechanism and safety
            // argument.
            //
            // `fd_complexity` (pass 116) is a cheap, read-only scan of the pre-fork fd table --
            // `RawDescriptorStorage::iter_alive` over `self.files`, the SAME table
            // `fork_duplicate` (below) is about to duplicate -- computed unconditionally (it is
            // O(occupied fd count) and touches no subsystem state) so the diagnostic hook can
            // classify this fork() call's fd complexity without a second, gated fd-table walk.
            // See `line::platform::ForkFdComplexity`'s doc comment for why this matters.
            let fd_complexity = {
                let files = self.files.borrow();
                let raw_descriptors = files.raw_descriptor_store.read();
                let total_alive = raw_descriptors.iter_alive().count();
                let beyond_stdio = raw_descriptors.iter_alive().filter(|&raw| raw >= 3).count();
                line::platform::ForkFdComplexity {
                    total_alive,
                    beyond_stdio,
                }
            };
            // Created once here and threaded into both the new `Process` (below) and the new
            // `Task`'s `SignalState` (see `clone_for_new_task`'s call site further down) -- they
            // must end up sharing the exact same `Arc`, not two independently allocated queues.
            let child_shared_pending = Arc::new(Mutex::new(super::signal::PendingSignals::new()));
            let thread = crate::syscalls::process::ThreadState::new_process(
                child_tid,
                dest_pm,
                vforked,
                Some(Arc::downgrade(&self.process())),
                child_shared_pending.clone(),
                // `0` is real Linux's own encoding for "no signal on exit" -- only a genuine
                // nonzero signal number (validated above, `exit_signal <= MAX_SIGNAL_NUMBER`, which
                // is far below `i32::MAX`) is ever delivered to the parent (see
                // `Process::exit_signal`'s doc comment).
                (exit_signal != 0).then_some(i32::try_from(exit_signal).unwrap_or(0)),
            );
            // Real fork() inherits the parent's current rlimits rather than resetting to
            // program-start defaults (see `ResourceLimits::copy_from`'s doc comment).
            thread.process.limits.copy_from(&self.process().limits);
            // A forked child starts in its parent's process group.
            thread.process.pgid.store(
                self.sys_getpgid(0).unwrap_or(self.pid.get()),
                Ordering::Relaxed,
            );

            // The captured ctx's registers may hold addresses into the PARENT's address space --
            // the child's code, stack, and everything else generally live at a different host
            // address after `Vmem::duplicate` (see its doc comment). rip/rsp/rbp obviously need
            // translation or the child crashes immediately; but the x86_64 SysV ABI also
            // guarantees callee-saved registers (rbx, r12-r15) survive a `syscall` unchanged, so
            // guest code routinely keeps a live pointer in one of them across `clone()` too --
            // and the caller-clobbered registers can just as well hold a reloaded pointer value
            // on return. Translate every register uniformly; `AddressRelocations::translate`
            // already safely returns `None` (leaving the value untouched) for anything that
            // isn't a relocated address, so this is a no-op for non-pointer register contents
            // (small integers, flags, the post-fork `rax=0` return value, etc.).
            #[cfg_attr(not(target_arch = "x86_64"), allow(unused_mut))]
            let mut child_ctx = ctx.clone();
            #[cfg(target_arch = "x86_64")]
            {
                macro_rules! translate_reg {
                    ($reg:ident) => {
                        if let Some(new_val) = relocations.translate(child_ctx.$reg) {
                            child_ctx.$reg = new_val;
                        }
                    };
                }
                translate_reg!(rip);
                translate_reg!(rsp);
                translate_reg!(rbp);
                translate_reg!(rbx);
                translate_reg!(r12);
                translate_reg!(r13);
                translate_reg!(r14);
                translate_reg!(r15);
                translate_reg!(rax);
                translate_reg!(rcx);
                translate_reg!(rdx);
                translate_reg!(rsi);
                translate_reg!(rdi);
                translate_reg!(r8);
                translate_reg!(r9);
                translate_reg!(r10);
                translate_reg!(r11);

                // An explicit `stack` argument (real Linux: clone(2)'s 2nd argument) means the
                // caller built a SEPARATE, purpose-built stack for this child rather than
                // intending it to continue on (a duplicate of) the calling thread's own current
                // stack -- musl/glibc's posix_spawn() is the canonical example: it deliberately
                // allocates its own small `char stack[1024+PATH_MAX]` buffer specifically so the
                // vforked child does not have to share posix_spawn's own (potentially large,
                // deeply-nested) frame, and passes `stack+sizeof stack` as clone()'s stack
                // argument. Every register translated above still needs translating (rbp/rbx/
                // r12-r15/etc. may legitimately hold pointers into the PARENT's other memory the
                // child inherits unchanged), but `rsp`/`rbp` specifically must come from this
                // explicit stack, not from `ctx.rsp` (the calling thread's stack pointer at the
                // moment of the `clone()` syscall trap, which for a deeply-nested caller like
                // posix_spawn() is somewhere inside ITS OWN frame -- an address that, once
                // translated, is a perfectly valid, in-range destination-space stack address, but
                // the WRONG one: not where the caller's `mov arg,(%rsi)`-style stack-relative
                // hand-off actually wrote anything). Silently reusing the parent's own `rsp` here
                // resumes the child on a plausible-looking but unrelated stack region, so its
                // first `pop`/stack-relative read returns whatever leftover frame content
                // happens to sit there instead of the value the caller intentionally placed at
                // the explicit stack's top -- confirmed live as the root cause of a real SIGSEGV
                // in musl's posix_spawn() (`gcc-cc1-posix-spawnp-invalid-argument` investigation):
                // its child() helper's very first `pop %rdi` (retrieving `&args`) read garbage
                // from the wrong stack entirely, with every downstream field access built on that
                // one wrong pointer.
                if let Some(explicit_sp) = sp {
                    let translated_sp = relocations.translate(explicit_sp).unwrap_or(explicit_sp);
                    child_ctx.rsp = translated_sp;
                    child_ctx.rbp = translated_sp;
                }

                // Clear privileged/reserved RFLAGS bits and normalize CS/SS to the user ABI
                // values before this context is ever resumed on a brand-new thread -- see
                // PtRegs::sanitize_for_user_return's doc comment.
                let sanitized = child_ctx.sanitize_for_user_return();
                debug_assert!(
                    sanitized,
                    "forked child's rip/rsp left the user address range"
                );

                // Register translation above covers every GPR at the instant `fork()` returns,
                // but the very next thing the child does -- before it ever reaches `execve()` --
                // is unwind back up through libc's own `fork()`/`clone()` call chain (musl's
                // `_Fork` -> `fork` -> the guest's caller, e.g. ash's `forkshell`), which
                // necessarily `ret`s to, and reloads spilled registers from, a handful of stack
                // and TCB slots that were written by `call` instructions (or cached by musl's TLS
                // setup) BEFORE this `fork()` happened. Those slots hold verbatim-copied,
                // untranslated pointers into the PARENT's address space -- the same "stale
                // pointer" class documented on `fork_verify`, just fixed up proactively here
                // instead of only reactively during single-step verification (which still covers
                // whatever this proactive pass does not reach, e.g. a value copied into a
                // register from here and then re-spilled by the child's own early code). Unlike
                // an unbounded scan of arbitrary heap/global memory (tried and reverted earlier in
                // this investigation -- see `fork_verify`'s module docs), this is a small,
                // deterministic, always-present set of slots confined to `duplicate()`'s own
                // duplicated regions: fix them up here, once, before the child ever executes an
                // instruction, exactly the same way the FS-base self-pointer below is fixed up
                // for the same reason.
                // Computed here (rather than only at its other use site below, near the `%fs:0`
                // self-pointer fixup) so `fixup_stale_stack_pointers` can also recognize a spilled
                // COPY of this same self-pointer sitting in the stack scan's own window -- see that
                // function's `child_fs_base` parameter doc comment for the exact gap this closes.
                #[cfg(target_arch = "x86_64")]
                let child_fs_base_for_stack_scan = self
                    .global
                    .platform
                    .get_arch_specific_register(&ArchSpecificRegister::FsBase)
                    .ok()
                    .map(|parent_fs_base| {
                        relocations
                            .translate(parent_fs_base)
                            .unwrap_or(parent_fs_base)
                    });
                #[cfg(not(target_arch = "x86_64"))]
                let child_fs_base_for_stack_scan: Option<usize> = None;
                // Serialize this proactive scan-and-rewrite pass against every other concurrent
                // fork-verify healing writer process-wide -- both another concurrently-forking
                // parent thread's own proactive pass here, and any already-live child's reactive
                // AV-path/single-step healing (`fork_verify::on_single_step` and friends). See
                // `ForkChildVerificationProvider::lock_fork_verify_heal`'s doc comment for the
                // full mechanism: on a platform whose `fork()` shares one real address space
                // across every guest process (Windows userland), this pass was previously
                // completely unserialized against those other writers -- a real gap, closed here.
                //
                // NOT CONFIRMED to be THE dominant cause of the concurrent-fork "child dies
                // pre-execve" bug this investigation is chasing: measured directly (30-concurrent-
                // `/bin/true` oracle, `scratchpad`/session notes), this change alone did not reduce
                // the fault rate, and `LINE_FORKVERIFY_OFF=1` (fork_verify's reactive healing
                // fully disabled, this proactive pass still enabled) reproduces the SAME fault rate
                // as with both enabled -- proving fork_verify's reactive single-step/AV-path
                // healing is not the dominant contributor to the residual faults either. The
                // residual corrupting mechanism remains open; see that investigation's notes for
                // the current state. This lock is kept regardless: it closes a real, independently
                // worth-fixing unlocked-concurrent-write gap on this pass, even though it is not a
                // complete fix for the oracle.
                let fork_verify_heal_guard = self.global.platform.lock_fork_verify_heal();
                fixup_stale_stack_pointers::<Platform>(
                    &relocations,
                    child_ctx.rsp,
                    child_fs_base_for_stack_scan,
                );
                fixup_stale_elf_data_pointers::<Platform>(&relocations);
                drop(fork_verify_heal_guard);
            }

            // Diagnostic-only (pass 111, `LINE_DIAG_PROCESS_FORK_SPAWN=1`, off by default): a
            // no-op on every platform except `line_platform_windows_userland`, and a no-op
            // there too unless the env var is set. Runs on the PARENT's own thread, right after
            // `child_ctx`'s registers have been translated above, and does not affect this
            // `fork()` call's real outcome -- see `ForkChildVerificationProvider::
            // diagnostic_process_fork_probe`'s doc comment for the full mechanism and safety
            // argument. Called here (rather than immediately after `pm.duplicate` as before pass
            // 118) specifically so `translated_gprs` can carry the already-translated rip/rsp/rax
            // pass 118's `SetThreadContext` injection probe needs -- computing it required moving
            // this call site past the register-translation block above.
            #[cfg(target_arch = "x86_64")]
            let translated_gprs = Some(line::platform::ForkGprSnapshot {
                rip: child_ctx.rip,
                rsp: child_ctx.rsp,
                rax: child_ctx.rax,
            });
            #[cfg(not(target_arch = "x86_64"))]
            let translated_gprs: Option<line::platform::ForkGprSnapshot> = None;
            // Pass 120: the SAME already-translated `child_ctx`, carried in full (every GPR plus
            // eflags/cs/ss) alongside the pre-existing 3-field snapshot -- see
            // `ForkFullGprSnapshot`'s doc comment for why this is a second, wider struct rather
            // than widening `ForkGprSnapshot` in place.
            #[cfg(target_arch = "x86_64")]
            let full_translated_gprs = Some(line::platform::ForkFullGprSnapshot {
                r15: child_ctx.r15,
                r14: child_ctx.r14,
                r13: child_ctx.r13,
                r12: child_ctx.r12,
                rbp: child_ctx.rbp,
                rbx: child_ctx.rbx,
                r11: child_ctx.r11,
                r10: child_ctx.r10,
                r9: child_ctx.r9,
                r8: child_ctx.r8,
                rax: child_ctx.rax,
                rcx: child_ctx.rcx,
                rdx: child_ctx.rdx,
                rsi: child_ctx.rsi,
                rdi: child_ctx.rdi,
                orig_rax: child_ctx.orig_rax,
                rip: child_ctx.rip,
                cs: child_ctx.cs,
                eflags: child_ctx.eflags,
                rsp: child_ctx.rsp,
                ss: child_ctx.ss,
                // Overwritten with the real, translated `fs_base` just below (before the
                // cross-process branch uses it) -- 0 here is never observed live.
                fs_base: 0,
            });
            #[cfg(not(target_arch = "x86_64"))]
            let full_translated_gprs = None;

            // PASS 144: a SEPARATE, UNTRANSLATED (source-coordinate) register snapshot for the
            // cross-process branch below, built from the ORIGINAL `ctx` rather than `child_ctx`.
            //
            // `child_ctx`/`full_translated_gprs` above are relocation-TRANSLATED (every pointer-
            // shaped register rewritten from the parent's source address to `dest_pm`'s newly
            // allocated destination address) because the thread-based fork path this translation
            // was designed for really does place the child's memory content at those `dest_base`
            // addresses (see `AddressRelocations`/`Vmem::duplicate`'s own doc comments: the
            // SAME-process child cannot reuse the parent's own live source addresses, since they
            // are already occupied in that same address space, so `pm.duplicate` allocates fresh
            // memory elsewhere and `relocations` records the shift).
            //
            // The cross-process path is fundamentally different: `spawn_process_fork_child`'s own
            // `copy_one_group` (`line_platform_windows_userland/src/process_fork.rs`)
            // deliberately `VirtualAlloc2`s each reservation group at its ORIGINAL SOURCE address
            // in the brand-new, genuinely separate Windows process (this is pass 108/109's whole
            // design point: a fresh process has nothing else occupying those addresses, so the
            // parent's exact layout can be preserved byte-for-byte instead of relocated) -- so the
            // cross-process child's real, `WriteProcessMemory`-copied content lives at SOURCE
            // coordinates, not `dest_base` coordinates. Live-confirmed via an external
            // `DebugActiveProcess` observer (`LINE_DIAG_PROCESS_FORK_EXTERNAL_DEBUGGER=1`,
            // `line_platform_windows_userland::process_fork::observe_real_resume_fault`): every
            // run showed a 100%-reproducible `STATUS_ACCESS_VIOLATION` EXECUTE/DEP fault with the
            // faulting address EXACTLY equal to the resumed `Rip`, and that `Rip` (the dest-
            // translated value) fell inside a *different* reservation group's `dest_base` range
            // than the group containing the guest's real, source-coordinate entry point -- i.e. the
            // resumed register state pointed at content that was never written there at all,
            // because `copy_one_group` wrote it at the SOURCE address instead. Feeding the
            // dest-translated `full_translated_gprs` into `spawn_cross_process_fork_child` was
            // therefore a genuine coordinate-space bug, not a missing-permission bug (the earlier,
            // now-reverted `VirtualProtectEx` executable-permission fixup in `copy_one_group`'s
            // caller made no difference precisely because it was walking `vma_layout()`'s SOURCE
            // ranges while the crash was a dest-coordinate `Rip` pointing outside every one of
            // them).
            //
            // `sanitize_for_user_return`'s CS/SS/RFLAGS normalization is unrelated to address
            // translation (pure ABI hygiene for a freshly resumed context) and is still applied
            // here. The two proactive stale-pointer fixup passes below
            // (`fixup_stale_stack_pointers`/`fixup_stale_elf_data_pointers`) are NOT applied to
            // this snapshot: both write directly into `UserPtrMut::from_usize(dest_addr)`, i.e.
            // into the CALLING (parent) process's own address space at `dest_base` coordinates --
            // for the cross-process child, that is a different, unrelated process, so those writes
            // would not reach the child's memory at all even if retargeted at source coordinates
            // (this snapshot has none of `dest_base`'s stale-in-a-different-sense pointer hazards
            // to begin with, since nothing here was relocated). `fork_verify`'s existing reactive,
            // single-step healing (armed by `run_thread_with_fork_verification`, pass 143) remains
            // the cross-process child's own safety net for any stale-pointer class this proactive
            // pass would otherwise catch, exactly as this function's own comment already documents
            // for the thread-based path's residual cases.
            #[cfg(target_arch = "x86_64")]
            let cross_process_gprs = {
                let mut source_ctx = ctx.clone();
                let sanitized = source_ctx.sanitize_for_user_return();
                debug_assert!(
                    sanitized,
                    "forked child's rip/rsp left the user address range"
                );
                // Same rule as `try_cross_process_fork`'s snapshot above and the thread-based
                // path's `if let Some(explicit_sp) = sp` block: an explicit child stack replaces
                // the child's `rsp` (see that block's comment for the glibc `clone()` wrapper
                // mechanism this is load-bearing for).
                if let Some(explicit_sp) = sp {
                    source_ctx.rsp = explicit_sp;
                }
                Some(line::platform::ForkFullGprSnapshot {
                    r15: source_ctx.r15,
                    r14: source_ctx.r14,
                    r13: source_ctx.r13,
                    r12: source_ctx.r12,
                    rbp: source_ctx.rbp,
                    rbx: source_ctx.rbx,
                    r11: source_ctx.r11,
                    r10: source_ctx.r10,
                    r9: source_ctx.r9,
                    r8: source_ctx.r8,
                    // Fork()'s child-side return value convention (0), NOT `source_ctx.rax` --
                    // at this point in `do_clone`, `ctx.rax` still holds the syscall trampoline's
                    // pre-dispatch placeholder (`push -38` in `syscall_callback`, i.e. `-ENOSYS`),
                    // since `handle_syscall_request` only overwrites `ctx.rax` with the real
                    // return value AFTER `do_syscall` (and thus this whole `do_clone` call)
                    // returns. The thread-based fork path avoids this exact hazard via
                    // `ThreadInitState::ForkedChild`'s own `parent_ctx.rax = 0` in
                    // `init_thread_context` -- this snapshot needs the identical fixup, since
                    // nothing downstream (the cross-process child never goes through
                    // `init_thread_context` at all) would otherwise zero it. Confirmed live: this
                    // was the root cause of every `LINE_PROCESS_FORK=1` guest fork() call
                    // (nested or otherwise) failing with a synthesized `OSError: [Errno 38]
                    // Function not implemented` immediately on return from `fork()`/`clone()` in
                    // the cross-process child, before any further guest code ran.
                    rax: 0,
                    rcx: source_ctx.rcx,
                    rdx: source_ctx.rdx,
                    rsi: source_ctx.rsi,
                    rdi: source_ctx.rdi,
                    orig_rax: source_ctx.orig_rax,
                    rip: source_ctx.rip,
                    cs: source_ctx.cs,
                    eflags: source_ctx.eflags,
                    rsp: source_ctx.rsp,
                    ss: source_ctx.ss,
                    // Overwritten with the untranslated `parent_fs_base` just below.
                    fs_base: 0,
                })
            };
            #[cfg(not(target_arch = "x86_64"))]
            let cross_process_gprs: Option<line::platform::ForkFullGprSnapshot> = None;
            self.global.platform.diagnostic_process_fork_probe(
                &relocations,
                fd_complexity,
                translated_gprs,
                full_translated_gprs,
            );

            // The child runs on a brand-new host thread (or, for the cross-process path below, an
            // entirely new host process), whose platform-level FS base (backing the guest's TLS
            // pointer) starts unset -- explicitly propagate the parent's current value so the
            // child's TLS accesses (which libc issues immediately after `clone()`/`fork()`
            // returns) don't dereference FS base 0. See `ThreadInitState::ForkedChild`'s doc
            // comment. Computed here, BEFORE the cross-process branch below (rather than at its
            // original pass-111 position just before `ThreadInitState::ForkedChild` is
            // constructed), so both the thread-based and cross-process paths can use the exact
            // same already-fixed-up value -- pass 142 found the cross-process child never called
            // `arch_prctl(SetFs(..))` at all because this computation used to happen strictly
            // after the cross-process branch already returned.
            //
            // Like `rip`/`rsp`/`rbp` above, this is a guest address (validated against
            // `USER_ADDR_END` by `is_valid_user_fs_base`), not a host pointer -- and it points at
            // musl's `struct pthread` TCB, which per musl's own `__init_tls.c` layout lives
            // directly adjacent to the thread's stack, i.e. within the same relocation group
            // `Vmem::duplicate` may move for the child. Without translation the child's `%fs`
            // would point at the PARENT's original TCB address instead of its own relocated copy,
            // and the child's first TLS access (which musl issues immediately on return from
            // `clone()`) would dereference the wrong guest address.
            #[cfg(target_arch = "x86_64")]
            let fs_base = {
                let parent_fs_base = self
                    .global
                    .platform
                    .get_arch_specific_register(&ArchSpecificRegister::FsBase)
                    .map_err(Errno::from)?;
                let child_fs_base = relocations
                    .translate(parent_fs_base)
                    .unwrap_or(parent_fs_base);

                // The x86-64 TLS ABI requires the thread pointer to be *self-referential*: the
                // word at `%fs:0` holds the thread pointer's own value, and that is how position-
                // independent code materializes it at all (`mov reg, fs:[0]`, which musl's
                // `__pthread_self()` -- and hence every `errno` access -- compiles to; the CPU
                // cannot read `%fs.base` directly from user mode). That word lives in *memory*,
                // so `Vmem::duplicate` copies it verbatim and it still holds the PARENT's TCB
                // address in the child. Translating the FS base register alone therefore is not
                // enough: the child's very first `errno` write would compute its address from the
                // stale self-pointer and land in the parent's live TCB.
                //
                // Fix up that one ABI-mandated slot so the child's thread pointer is
                // self-consistent, exactly as the register translation above intends. For the
                // cross-process path this is `WriteProcessMemory`-visible immediately: the slot
                // lives inside one of `Vmem::duplicate`'s own relocation groups, already
                // `WriteProcessMemory`-copied into the child process by the time this write
                // happens, since this is still the PARENT's own address space (the child's
                // corresponding page is a separate, but byte-identical-until-this-write, physical
                // mapping) -- so writing it here, on the parent's thread, before the child process
                // is ever resumed, is exactly as correct as it is for the thread-based case.
                // `translate()`'s `dest_base` comes from `insert_mapping(Hint)`, which falls back
                // to an OS-picked address (no relative bias) whenever the group's own suggested
                // address is already committed elsewhere -- that fallback carries no guarantee of
                // avoiding memory the process already uses for something else. A live hardware
                // watchpoint capture caught `child_fs_base` landing exactly on a live mallocng
                // `struct meta`, so these repair writes corrupted its `prev`/`mem`/`avail_mask`
                // fields (bytes 0x00-0x1f; NOT an offset coincidence with `struct pthread` --
                // musl v1.2.6's `mallocng/meta.h` puts `meta.prev`/`meta.next` at 0x00/0x08, not
                // 0x10/0x18). `is_in_destination` re-checks `child_fs_base` against the ranges this
                // duplication call actually produced before trusting it as the child's own TCB.
                let child_fs_base_verified_in_destination =
                    child_fs_base != parent_fs_base && relocations.is_in_destination(child_fs_base);
                if child_fs_base_verified_in_destination {
                    let slot = UserPtrMut::<usize>::from_usize(child_fs_base);
                    let _ = slot.write_at_offset::<Platform>(0, child_fs_base);
                }

                // musl's `struct pthread` embeds `prev`/`next` fields (at TCB offsets 0x10/0x18 on
                // x86_64, confirmed against musl's own `pthread_impl.h`) forming a circular
                // doubly-linked list of every live thread in the process, with the calling thread's
                // own TCB reachable via `self->next`/`self->prev`. musl's `fork()` (`src/process/
                // fork.c`) relies on a very specific post-fork invariant to reset that list for the
                // child: `for (pthread_t td = self->next; td != self; td = td->next) td->tid = -1;`
                // -- i.e. it walks forward from `self->next` invalidating every OTHER thread's `tid`
                // until the walk loops back around to `self` itself. On real Linux this terminates
                // immediately for a process that was single-threaded at `fork()` time (`self->next
                // == self`, so the loop body never runs) and otherwise walks a SHORT, real,
                // correctly-closed list, since the child gets the exact same virtual addresses the
                // parent had -- the list's own topology needs no repair at all.
                //
                // Line cannot preserve that: only the calling thread's own memory group is ever
                // duplicated into the child (matching real Linux's actual semantics -- every other
                // thread ceases to exist in the child, full stop), so `self->prev`/`self->next`,
                // copied verbatim from the parent's memory, still point at OTHER, sibling threads'
                // TCBs -- structures that were never copied into the child's address space at all
                // (a genuinely multi-threaded parent, e.g. any real Node.js process with its libuv
                // thread pool and V8 background threads, is the common case, not an edge case).
                // Musl's list-reset loop above then walks through addresses that belong to memory
                // the child never received a copy of, and has no way to ever loop back around to
                // `self`'s own (relocated) address -- an unbounded walk through stale, foreign
                // memory. Confirmed live via `LINE_VEH_TRACE=1` against a minimal `node -e
                // "require('child_process').spawn('/bin/true')"` repro (a plain, non-`CLONE_VFORK`
                // `fork()`): the child's very first `#DB` single-step trap after `fork()` returns is
                // already inside a loop of exactly this shape (`mov dword ptr [r13+0x30],
                // 0xffffffff; mov r13, [r13+0x18]; cmp r13, rcx; jne ...`, TCB offset 0x30 being
                // `tid`, an `int`, confirmed against musl's own struct layout) -- part of what makes
                // `npx cowsay` spend minutes pegging one thread's CPU.
                //
                // The fix restores the one invariant the child is actually entitled to rely on: a
                // freshly-`fork()`'d process has exactly one thread, so its thread list must be a
                // single-node circular list pointing to itself -- `self->next == self->prev ==
                // self`, unconditionally, regardless of how many siblings the PARENT had. This is
                // not a guess or a heuristic scan; it is restoring an ABI-mandated data-structure
                // invariant for a known, fixed pair of fields, exactly as the `%fs:0` self-pointer
                // fix above restores a different ABI-mandated invariant on the same TCB. Gated on
                // `child_fs_base != parent_fs_base` in the same way the `%fs:0` write above is: a
                // no-op whenever the TCB was not actually relocated (the write would already be a
                // correct no-op even without the guard, since `prev`/`next` already equal `self` in
                // that case, but skipping it avoids two needless writes on the common case).
                //
                // NOTE: confirmed via the same live repro that this alone does not fully resolve the
                // `npx cowsay` hang -- after this fix, the *same-shaped* loop still recurs with `rcx`
                // (musl's `self` argument at this call site) holding a value that is neither this
                // thread's own (now-correctly-self-referential) TCB nor any address in any tracked
                // relocation range, meaning at least one more stale-pointer source feeding into this
                // same musl code path remains unidentified. This fix is real and independently
                // correct (the invariant it restores is unconditionally required regardless of what
                // else is wrong), but is not, by itself, proven sufficient to end the hang.
                if child_fs_base_verified_in_destination {
                    const TCB_PREV_OFFSET: usize = 0x10;
                    const TCB_NEXT_OFFSET: usize = 0x18;
                    let prev_slot =
                        UserPtrMut::<usize>::from_usize(child_fs_base + TCB_PREV_OFFSET);
                    let next_slot =
                        UserPtrMut::<usize>::from_usize(child_fs_base + TCB_NEXT_OFFSET);
                    let _ = prev_slot.write_at_offset::<Platform>(0, child_fs_base);
                    let _ = next_slot.write_at_offset::<Platform>(0, child_fs_base);
                }

                child_fs_base
            };
            #[cfg(not(target_arch = "x86_64"))]
            let fs_base = 0;

            // PASS 144: the cross-process child's FS base must stay UNTRANSLATED (source
            // coordinates), matching `cross_process_gprs` above -- for the same reason `rip`/`rsp`
            // above must not be dest-translated for that path. Also skips the self-referential
            // `%fs:0` slot fixup entirely: that write targets `UserPtrMut::from_usize(dest coord)`
            // in the PARENT's own address space (see `fs_base`'s block above), which cannot reach
            // the cross-process child's memory at all -- for the cross-process case the slot at
            // `%fs:0` in the PARENT's SOURCE-coordinate address space already correctly holds the
            // parent's own (== child's, since source==dest for this path) FS base value verbatim,
            // copied byte-for-byte by `copy_one_group`'s `WriteProcessMemory`, so no fixup is
            // needed there at all.
            #[cfg(target_arch = "x86_64")]
            let cross_process_fs_base = self
                .global
                .platform
                .get_arch_specific_register(&ArchSpecificRegister::FsBase)
                .map_err(Errno::from)?;
            #[cfg(not(target_arch = "x86_64"))]
            let cross_process_fs_base: usize = 0;

            // Defense in depth: `cross_process_fs_base` is read back from THIS thread's own live
            // FS base, which can only ever have been set by a previously-validated
            // `set_arch_specific_register`/`arch_prctl` call, so this check should never actually
            // fire in practice -- but this value is about to be handed, via `full_gprs.fs_base`
            // below, to a genuinely separate Windows process's re-exec'd child (a different crate,
            // `line_platform_windows_userland::process_fork`, with its own re-validation at
            // `deserialize_full_gprs`), so re-checking it here, at the point this crate hands it
            // off, catches a defect in that chain closer to its source rather than relying solely
            // on the far end to catch it.
            if !line_common_linux::arch::is_valid_user_fs_base(cross_process_fs_base)
                || cross_process_fs_base >= Platform::TASK_ADDR_MAX
            {
                line_util_log::warn!(
                    tid:% = self.tid.get(), fs_base:% = cross_process_fs_base;
                    "do_clone: cross-process fork rejected out-of-range live FS base, \
                     falling back to thread-based fork"
                );
                return Err(Errno::EPERM);
            }

            // Pass 142/143: production process-based fork(), opt-in via `LINE_PROCESS_FORK=1`
            // (checked platform-side, inside `spawn_cross_process_fork_child` itself -- this
            // crate is `no_std` and cannot read the environment directly; the default
            // implementation and every platform but Windows return `None` unconditionally, which
            // is exactly the always-safe fallback this `if` already handles).
            // Scoped exactly as pass 116 established (`fd_complexity.beyond_stdio == 0` -- none of
            // this shim's 7 fd subsystems are backed by a real Windows HANDLE, so a cross-process
            // child cannot inherit anything beyond the 0/1/2 stdio slots the OS itself hands a
            // fresh `CreateProcessW` child automatically). On success, the guest child is ALREADY
            // running for real in a genuinely separate Windows process (see
            // `ForkChildVerificationProvider::spawn_cross_process_fork_child`'s doc comment) --
            // this `do_clone` call returns immediately without ever touching the thread-based
            // `spawn_thread` path below, exactly like real fork(): both parent and child continue
            // independently, the child just happens to live in a different OS process here. On
            // any failure (or when the platform has no such mechanism, or fds are too complex),
            // falls through completely unchanged into the existing, always-available thread-based
            // path -- zero risk to anyone not explicitly opting in via the env var.
            //
            // Pass 143: `full_gprs.fs_base` carries the SAME already-translated-and-fixed-up
            // `fs_base` computed just above, so the cross-process child can call
            // `arch_prctl(SetFs(..))` on itself before ever resuming guest code -- see
            // `diag_process_fork_task_resume_probe`'s use of this field.
            // Pass 158: make the gate's decision LOUD rather than silent. A silent fall-through
            // here has already produced one false historical conclusion (the 94th-pass claim that
            // `LINE_PROCESS_FORK=1` "reproduced the crash IDENTICALLY", recorded in
            // `docs/AGENTS_ARCHIVE_2026-09-03.md` -- that repro held a socket, so `beyond_stdio`
            // was nonzero and the cross-process path was never actually entered at all; the run
            // measured the ordinary thread-based relocating fork and attributed the result to a
            // mechanism it never exercised). Anyone setting `LINE_PROCESS_FORK=1` and reading
            // the log can now see, per fork() call, whether the path was taken or why not.
            // See `advisor/ADVISORY-002-d-zero-fork.md` sections 1 and 1.5.
            // `LINE_PROCESS_FORK_IGNORE_FDS=1`: take the cross-process path even though the
            // guest holds fds at or above 3, ACCEPTING THAT THE CHILD LOSES THEM. This is a
            // measurement tool, not a correctness feature, and it is off unless asked for.
            //
            // It exists because the `beyond_stdio == 0` gate is what stands between this project
            // and running any s6-overlay container image. `/init`'s very first steps are
            // `s6-overlay-suexec` creating a synchronisation PIPE, vfork+exec'ing `preinit`, and
            // `preinit` forking `s6-mkdir`; the inherited pipe fd alone makes `beyond_stdio == 1`,
            // so the cross-process path is refused and the thread-based fork runs instead -- which
            // then dies, because `s6-mkdir` is a static ET_EXEC linked at 0x400000 and that range
            // is already claimed by a still-live GuestPid(1) in line's single host address
            // space. Whether giving the child its own real address space actually clears that
            // collision is the question this flag answers, WITHOUT pretending the fd problem is
            // solved: a child that loses its pipe is wrong in general, but `s6-mkdir` never reads
            // or writes that pipe, so the experiment is meaningful for exactly this shape.
            //
            // Do not enable this to "make things work". Real eligibility needs guest pipes (and
            // the other six fd subsystems) backed by inheritable Windows HANDLEs.
            // NOT honoured here, deliberately, even though this site's own gate used to read it.
            //
            // `LINE_PROCESS_FORK_IGNORE_FDS` now means "carry what can be carried and accept
            // losing the rest", and only the PRE-duplication `try_cross_process_fork` above can
            // carry anything -- it is the site that builds the `ForkPipeSink`s. This legacy
            // post-duplication site always passes an empty pipe list, so honouring the flag here
            // would spawn a child that loses fds the other path would have kept, and it would do
            // so precisely when the other path had just declined. Measured exactly that: with the
            // flag set, `sh -c 'V=`echo hi`'` reached this site, spawned a child with no pipe at
            // all, and the child died on `dup2(3,1): Bad file descriptor` -- the same symptom the
            // whole pipe-inheritance path exists to remove.
            let ignore_fds = false;
            if fd_complexity.beyond_stdio != 0 && !ignore_fds {
                // `debug!`, and no longer claiming the fd subsystems carry nothing.
                //
                // This is the SUPERSEDED post-duplication site. Reaching it means the
                // pre-duplication `try_cross_process_fork` has already run, already decided, and
                // already logged its own reason -- and unlike this site it genuinely carries pipes
                // (bridged over real OS pipes), regular files (reopened at path+offset) and
                // eventfds (recreated from their counter), and drops close-on-exec fds rather than
                // refusing over them. This site's `beyond_stdio == 0` rule is strictly cruder than
                // the decision already made, so it can only ever repeat it.
                //
                // The old text asserted that NONE of the fd subsystems are backed by a real
                // Windows HANDLE and that any fd above 2 therefore refuses the fork. Both halves
                // are now false, and it was emitted at `warn` -- 67 times in one desktop boot,
                // against 3 forks that actually took the path. That is exactly the failure this
                // site's own comment records: a misleading line here produced the 94th-pass claim
                // that `LINE_PROCESS_FORK=1` "reproduced the crash IDENTICALLY", from a run
                // that never entered the cross-process path at all.
                line_util_log::debug!(
                    tid:% = self.tid.get(),
                    beyond_stdio:% = fd_complexity.beyond_stdio,
                    total_alive:% = fd_complexity.total_alive;
                    "clone: superseded post-duplication cross-process site declining; the real \
                     decision was made by try_cross_process_fork above, which logged its own reason"
                );
            } else if fd_complexity.beyond_stdio != 0 {
                line_util_log::warn!(
                    tid:% = self.tid.get(),
                    beyond_stdio:% = fd_complexity.beyond_stdio,
                    total_alive:% = fd_complexity.total_alive;
                    "clone: cross-process fork() forced by LINE_PROCESS_FORK_IGNORE_FDS -- the \
                     child WILL LOSE these fds; measurement only"
                );
            }
            // NEVER for a vfork. A `CLONE_VFORK` child deliberately SHARES the parent's
            // `PageManager` and is handed a deliberately EMPTY `AddressRelocations` (see the
            // `let vforked = ...` branch earlier in this function) -- nothing was duplicated,
            // because nothing is supposed to be. Handing that empty map to the cross-process
            // path spawns a real Windows process and then tells it to adopt zero regions, so the
            // child comes up with no address space at all and is resumed at an `rip` belonging to
            // a parent it does not share memory with. Observed exactly that: the child logged
            // `adopting 0 pre-populated region(s), brk=0x0` and then hung.
            //
            // vfork already has its own, correct answer to the fixed-address collision this path
            // exists to solve -- it shares one address space, and `ElfLoader::load`'s
            // vfork-detach step gives the child a brand-new `PageManager` at `execve` time. The
            // cross-process path is for REAL forks, where a genuine duplicate exists to transfer.
            let vfork_child = flags.contains(CloneFlags::VFORK);
            if vfork_child {
                line_util_log::debug!(
                    tid:% = self.tid.get();
                    "clone: cross-process fork() skipped for a vfork child (shares the parent's \
                     address space by design; nothing was duplicated to transfer)"
                );
            }
            // Set (inside the `&&` chain below, right before the actual spawn attempt) so the
            // fallback path just past this `if`'s closing brace knows whether an admission-control
            // slot was reserved and needs releasing -- see `reserve_cross_process_fork_slot`'s doc
            // comment (76th-pass RAM-crater fix). Deliberately reserved only immediately before
            // the real spawn attempt, not any earlier in the chain, so a fork that was never going
            // to attempt the cross-process path at all (vfork, fd complexity, no GPR snapshot)
            // never touches the shared counter.
            let mut fork_slot: Option<usize> = None;
            if !vfork_child
                && (fd_complexity.beyond_stdio == 0 || ignore_fds)
                && let Some(mut full_gprs) = cross_process_gprs
                && {
                    full_gprs.fs_base = cross_process_fs_base;
                    true
                }
                && {
                    fork_slot = self.reserve_cross_process_fork_slot();
                    true
                }
                && {
                    // UNCONDITIONAL, and BEFORE the spawn -- see the other
                    // `export_fork_shared_regions` call site. This chain can short-circuit past
                    // the spawn entirely; the other site always exports before its own spawn, so
                    // nothing stale can survive into a later child.
                    self.global
                        .platform
                        .export_fork_shared_regions(&self.process().pm().shared_region_carry());
                    true
                }
                && let Some(handle) = self.global.platform.spawn_cross_process_fork_child(
                    &relocations,
                    full_gprs,
                    alloc::vec::Vec::new(),
                    alloc::vec::Vec::new(),
                    alloc::vec::Vec::new(),
                    alloc::vec::Vec::new(),
                    self.comm.get(),
                    self.sigreturn_trampoline_addr(),
                    self.prepare_fork_child_identity(child_tid, child_ns),
                )
            {
                self.process()
                    .register_cross_process_child(child_tid, handle);
                self.xproc_child_spawned(child_tid, handle);
                self.arm_cross_process_exit_notifier(child_tid, handle, cross_process_exit_signal);
                line_util_log::debug!(
                    parent_tid:% = self.tid.get(),
                    child_tid:% = child_tid;
                    "clone: spawned cross-process fork() child"
                );
                // Tear the now-unused in-process duplicate down under the SAME claim owner it
                // was built under. `with_fork_duplicate_claim_owner(child_tid, ..)` wrapped the
                // `duplicate()` call, so every range it reserved is registered to the CHILD; but
                // this early return runs on the parent's thread, where `current_claim_owner()` is
                // the PARENT -- so an unwrapped drop frees the child's ranges while claiming to be
                // the parent, and `claim_range`'s same-owner coalescing then merges and releases
                // ranges that are really the parent's own live memory.
                //
                // Measured: dropping it unwrapped corrupts the parent badly enough to produce 67
                // unrecoverable AVs and a SIGSEGV on `sh -c 'echo A; (echo B); echo C'`; simply
                // leaking it instead (`mem::forget`) took that to ZERO, which is what identified
                // the teardown -- not the transfer -- as the culprit. Leaking is not a fix (it
                // strands the whole duplicated address space on every fork), so the drop is kept
                // and given the right identity instead.
                self.global
                    .platform
                    .with_fork_duplicate_claim_owner(child_tid, || drop(thread));
                if let Some(idx) = fork_slot {
                    match self.global.platform.cross_process_child_host_pid(handle) {
                        Some(child_host) => {
                            self.global.bind_cross_process_fork_slot(idx, child_host);
                        }
                        None => self.global.release_unbound_cross_process_fork_slot(idx),
                    }
                }
                return Ok(
                    usize::try_from(self.guest_pid_of(child_tid).unwrap_or(child_tid)).unwrap_or(0),
                );
            }
            if let Some(idx) = fork_slot {
                // No child was created, so nothing can ever release this slot: undo the claim.
                self.global.release_unbound_cross_process_fork_slot(idx);
            }

            // Pass 141 diagnostic-only proof (`LINE_DIAG_PROCESS_FORK_WAIT4=1`, off by
            // default): live-exercises the cross-process wait4() bridge against a real Windows
            // child, registered into THIS process's real `cross_process_children` registry, then
            // immediately reaped via a real `sys_wait4` call for the diagnostic pid -- proving
            // the registry/HANDLE-wait/exit-code-decode path end-to-end without touching this
            // actual fork() call's real (thread-based) outcome. See
            // `ForkChildVerificationProvider::diagnostic_cross_process_wait4_probe`'s doc
            // comment.
            {
                let process = self.process().clone();
                let mut register =
                    |diag_pid: i32, handle: line::platform::CrossProcessChildHandle| {
                        process.register_cross_process_child(diag_pid, handle);
                    };
                self.global
                    .platform
                    .diagnostic_cross_process_wait4_probe(&mut register);
            }

            // Register the new process as a child of the caller's process so a later
            // `wait4`/`waitpid` from the parent can find it.
            self.process()
                .children
                .lock()
                .push((child_tid, thread.process.clone()));
            // `/proc/<pid>` resolves a pid only through the fork-family registry (`pid_is_known`),
            // so every guest process has to be in it. A platform with no cross-process signal
            // delivery reports host pid 0, and the `NonZeroU32` here used to skip registration
            // entirely -- leaving `/proc/<pid>` (and `/proc/<pid>/task`) ENOENT for every process
            // this host process does not itself run. Register with host 0 = "host unknown",
            // which `SharedProcessTable::reclaim_dead_hosts` leaves alone.
            if !self.global.platform.env_flag("LINE_PROC_PID_TABLE_LEGACY") {
                let host = self.global.platform.current_host_pid();
                self.xproc_register_local(child_tid, &thread.process, host, false);
            }

            // `fs_base` was already computed above (before the cross-process branch), fixing up
            // the ABI self-pointer slot at the same time -- reused verbatim here for the
            // thread-based path, exactly as before pass 143 moved the computation earlier.
            //
            // `CLONE_CHILD_CLEARTID`'s `ctid` is `&THREAD_SELF->tid` in the CALLER's address
            // space (glibc's `_Fork` passes the forking thread's own TCB slot), and this shim
            // gives the child a relocated copy rather than the parent's addresses. Stored
            // untranslated, the child's exit would write its zero -- and issue its futex wake --
            // into the PARENT's live TCB, clearing the thread id libc caches there: libc reads
            // that cached id back as an identity, and `pthread_rwlock_rdlock`/`_wrlock` return
            // `EDEADLK` whenever it equals the lock's recorded writer, which an unlocked lock
            // records as 0. An address the duplication did not produce is dropped rather than
            // written through: the child has no copy of that slot, and the parent's is not the
            // child's to clear.
            clear_child_tid = clear_child_tid.and_then(|ctid| {
                relocations
                    .translate(ctid.as_usize())
                    .filter(|addr| relocations.is_in_destination(*addr))
                    .map(UserPtrMut::<i32>::from_usize)
            });
            (
                thread,
                ThreadInitState::ForkedChild(
                    Box::new(child_ctx),
                    fs_base,
                    alloc::sync::Arc::new(relocations),
                    set_child_tid,
                ),
                child_tid,
                self.pid.get(),
                Some(child_shared_pending),
            )
        } else {
            let thread = self
                .thread
                .borrow()
                .new_thread(child_tid)
                .ok_or(Errno::EBUSY)?;
            (
                thread,
                ThreadInitState::NewThread {
                    stack: sp,
                    tls,
                    set_child_tid,
                },
                self.pid.get(),
                self.ppid.get(),
                None,
            )
        };
        // Every clone REQUEST, logged before the new thread runs (or fails to). A hang whose
        // waiter parks correctly on a value nobody ever produces is ambiguous between "the
        // producing thread ran and went wrong" and "the producing thread was never created";
        // pairing this line with the thread's own first-instruction log tells them apart, and a
        // clone that appears here with no corresponding start means the failure is in spawn.
        line_util_log::debug!(
            child_tid:% = child_tid,
            parent_pid:% = self.pid.get();
            "clone: request registered"
        );
        thread.init_state.set(init_state);
        thread.clear_child_tid.set(clear_child_tid);

        // Captured before `thread` moves into the spawned `Task` below -- only actually blocked
        // on when this is a `vfork()`'d process (see `Process::wait_for_vfork_done`'s doc
        // comment); `None` for a thread-clone or a plain `fork()`.
        let vfork_child_process =
            (is_process_clone && flags.contains(CloneFlags::VFORK)).then(|| thread.process.clone());

        // Declare the new thread's own guest-pid BEFORE spawning it, so a platform that tracks
        // host-memory ownership per real OS thread (see `ThreadProvider::
        // set_next_spawned_thread_guest_pid`'s doc comment) can correctly recognize a same-
        // process thread clone's new OS thread as belonging to the SAME guest process as this
        // one (an ordinary pthread, `pid == self.pid.get()`), and a `fork()`'s new OS thread as its
        // own, distinct guest process (`pid` freshly allocated above) from the moment it starts
        // running -- never a false "still the parent's own memory" merge in either direction.
        self.global.platform.set_next_spawned_thread_guest_pid(pid);
        if !is_process_clone && let Some(stack_top) = sp {
            self.global
                .platform
                .note_spawned_guest_thread_stack(stack_top);
        }

        // Give a forked child its own `/proc/self` entry, copied from this process's. A thread
        // clone needs nothing: it shares `self.pid.get()` and therefore already resolves to the same
        // entry. See `line::fs::procfs::ProcSelfTable::inherit` for why a child that has not
        // `execve`d yet must report its parent's `exe`/`cmdline` rather than fall back to whichever
        // unrelated process happened to write the table last.
        if is_process_clone {
            self.global
                .proc_self_info
                .write()
                .inherit(self.pid.get(), pid);
            // Same as `install_task_state`/`load_program`: the child has no row in any OTHER host
            // process, so its inherited identity goes into the shared registry.
            self.xproc_publish_identity(pid, self.pid.get());
            // A child inherits its parent's seccomp filters and `no_new_privs`, as on real Linux.
            // `/proc/self/status`'s `Seccomp:`/`NoNewPrivs:` lines came along with `inherit`.
            thread.process.seccomp.inherit_from(&self.process().seccomp);
        }

        let r = unsafe {
            self.global.platform.spawn_thread(
                ctx,
                Box::new(NewThreadArgs {
                    task: Task {
                        global: self.global.clone(),
                        wait_state: crate::ReplaceableWaitState::new(crate::wait::WaitState::new(
                            self.global.platform,
                        )),
                        thread: RefCell::new(thread),
                        pid: Cell::new(pid),
                        tid: Cell::new(child_tid),
                        ppid: Cell::new(ppid),
                        pid_ns: Cell::new(child_ns.0),
                        ns_pid: Cell::new(child_ns.1),
                        ns_tid: Cell::new(child_ns.2),
                        // A `CLONE_NEWUSER` child starts in its own user namespace: same kernel
                        // ids, empty id map, all capabilities inside it.
                        credentials: RefCell::new(if flags.contains(CloneFlags::NEWUSER) {
                            Arc::new(self.creds().in_new_user_namespace())
                        } else {
                            self.creds()
                        }),
                        comm: self.comm.clone(),
                        // A child inherits `PR_SET_DUMPABLE`, as on real Linux.
                        dumpable: self.dumpable.clone(),
                        fs: make_fs().into(),
                        files: make_files().into(),
                        signals: RefCell::new({
                            let signals = self
                                .signals
                                .borrow()
                                .clone_for_new_task(child_shared_pending);
                            // `CLONE_CLEAR_SIGHAND`: the child starts with default dispositions.
                            // Applied to the CHILD's freshly-cloned state, never the caller's.
                            if flags.contains(CloneFlags::CLEAR_SIGHAND) {
                                signals.reset_handlers_to_default();
                            }
                            signals
                        }),
                        attached_pty_id: core::cell::Cell::new(self.attached_pty_id.get()),
                    },
                }),
            )
        };
        if let Err(err) = r {
            line_util_log::error!(err:% = err; "failed to spawn thread");
            // Treat all spawn errors as `ENOMEM`. `EAGAIN` and other errors are
            // for conditions the user can control (such as "in-shim" rlimit
            // violations).
            return Err(Errno::ENOMEM);
        }
        line_util_log::debug!(
            parent_tid:% = self.tid.get(),
            child_tid:% = child_tid,
            flags:? = flags,
            is_process_clone:% = is_process_clone;
            "clone: spawned new task"
        );
        // DIAG_TIMELINE FIELD SEMANTICS -- the single reference for all four emit sites. Read this
        // before drawing any conclusion from a timeline log; misreading `comm` has already cost one
        // full investigation cycle.
        //
        // The correlation key is NOT uniform across the four lines:
        //   * `clone` (here): `pid` is the PARENT's pid. The child is named by `child_tid`. For a
        //     process clone (`is_process_clone`) the child's tid IS its pid, so `child_tid` is the
        //     key that joins to the other three lines' `pid`. Grepping `pid=` across all four
        //     line kinds therefore matches the PARENT on this one and silently mis-joins.
        //   * `execve`/`exit`/`exit_group`/`exit_signal`: `pid` is that task's OWN pid.
        //
        // `comm` per line, and what each does and does not prove:
        //   * `clone`: the PARENT's name (the child inherits it verbatim -- `comm: self.comm.clone()`
        //     below). Real-Linux behavior: `comm` does NOT change on fork.
        //   * `execve`: the OLD, pre-exec name, because this line is emitted BEFORE `load_program`
        //     runs (deliberately, so a death mid-exec still leaves a trace). `argv0` is the program
        //     being ATTEMPTED. So an `execve` line proves an exec was attempted with a resolved
        //     path -- NOT that it succeeded.
        //   * `exit*`: the CURRENT name at death -- the new name iff exec completed, else the old one.
        //
        // Therefore `comm` alone NEVER establishes where a task died. The two sound discriminators:
        //   1. Pre-execve vs. reached-execve: does an `execve` line exist for that EXACT pid at all?
        //   2. For a pid that did reach execve, mid-exec vs. post-exec: compare its TERMINAL line's
        //      `comm` against that same pid's own `execve` `argv0`. Terminal comm == the new program
        //      => exec completed and it died afterward, running as that program. Terminal comm still
        //      the old name => it died inside `load_program`, never becoming the new program (a
        //      loader/relocation bug, a different class entirely from a post-exec runtime bug).
        //
        // Process-timeline diagnostic, the fork-side counterpart to `DIAG_TIMELINE
        // execve`/`exit`/`exit_signal`. Without it, a child that dies in the window BETWEEN
        // `clone()` and `execve()` -- exactly the window `Vmem::duplicate`'s region-relocation
        // grouping governs -- is invisible except as a pid missing from the execve list, which
        // has to be inferred by hand. Emitting the clone side makes "every forked child reached
        // execve" a direct count comparison instead of an inference.
        //
        // 74th-pass fix: this and all four sibling DIAG_TIMELINE sites used to be plain
        // `line_util_log::debug!` calls, which put them on this module's own implicit
        // target (`line_shim_linux::syscalls::process`) alongside ~70 unrelated debug!/
        // trace! call sites in the same file. A caller who only wanted the five cheap
        // DIAG_TIMELINE lines (e.g. to find one process's guest pid from its own `execve`
        // line, the established 73rd-pass technique) had no way to enable just those --
        // `LINE_LOG=line_shim_linux::syscalls::process=debug` floods every syscall in
        // every one of the 15-22 concurrently-forked desktop-boot processes, which is the
        // exact self-inflicted overhead the 73rd/74th passes root-caused as the thing
        // starving host RAM during the fork storm, not external contention. These five sites
        // now emit on their own dedicated `line_diag::process_timeline` target (mirroring
        // the same fix already applied to `line_diag::socket_read` in `file.rs`), so
        // `LINE_LOG=line_diag::process_timeline=debug,line_diag::socket_read=debug`
        // gets exactly the two diagnostics this investigation needs, system-wide, for the
        // WHOLE boot, without ever paying for the other ~70 call sites per module. (This was
        // itself once `error!`/always-on by design -- see commit `3042980` -- but that was
        // correctly reverted: `error!`+the default `warn` filter made these visible
        // unconditionally, and combined with ~50 OTHER call sites raised the same way, a
        // single desktop boot could emit thousands of unwanted lines, the exact log-volume
        // hazard `MAX_CLAIMS`'s own doc comment records breaking a live session's timing. A
        // dedicated LOW-CARDINALITY target that must still be explicitly opted into is the
        // fix that gets both properties: cheap to target, and never on by accident.)
        if is_process_clone {
            line_util_log::__private::tracing::event!(
                target: "line_diag::process_timeline",
                line_util_log::__private::tracing::Level::DEBUG,
                pid = %self.pid.get(),
                comm = ?self.comm.get(),
                child_tid = %child_tid,
                "DIAG_TIMELINE clone"
            );
        }

        // `vfork()`'s POSIX contract: the calling thread is suspended until the child calls
        // `execve` or exits. Block AFTER the child's host thread has been successfully spawned
        // (so the child is guaranteed to make progress -- there is no deadlock risk here, unlike
        // blocking while still holding any lock the child might need).
        if let Some(vfork_child_process) = vfork_child_process {
            vfork_child_process.wait_for_vfork_done();
        }

        // `clone`/`fork` report the child's pid as the CALLER sees it: pid 1 of a `CLONE_NEWPID`
        // namespace to the child itself, but the pid it holds in THIS task's namespace to the
        // caller that is about to `wait4` for it.
        Ok(usize::try_from(self.guest_pid_of(child_tid).unwrap_or(child_tid)).unwrap_or(0))
    }

    /// Handle syscall `set_tid_address`.
    /// Opens this process's `vfork()` gate, releasing a parent blocked in
    /// `try_native_cross_process_fork`. Idempotent, and a no-op for every process that was not
    /// created by a native `vfork()`.
    fn signal_native_vfork_gate(&self) {
        let gate = self
            .global
            .native_vfork_gates
            .lock()
            .remove(&self.pid.get());
        if let Some(gate) = gate {
            gate.underlying_atomic().store(1, Ordering::Release);
            gate.wake_all();
        }
    }

    pub(crate) fn sys_set_tid_address(&self, tidptr: UserPtrMut<i32>) -> i32 {
        self.thread.borrow().clear_child_tid.set(Some(tidptr));
        self.guest_tid()
    }

    /// Handle syscall `gettid`.
    pub(crate) fn sys_gettid(&self) -> i32 {
        self.guest_tid()
    }
}

// TODO: enforce the following limits:
//
// `RLIMIT_NOFILE_CUR` matches real Linux distros' typical unprivileged-process soft limit
// (`ulimit -n`, commonly 1024) rather than the hard limit -- confirmed live as a real, previously
// undiscovered bug: dbus-daemon's own startup fd-sanitization loop (`fcntl(F_GETFD)` on every fd
// from 3 up to the soft `RLIMIT_NOFILE` to close anything a parent leaked across `exec()`) was
// hanging for well over a million syscalls with the old 1024*1024 soft-limit default, stalling
// the D-Bus session bus's own `bind()` indefinitely and, downstream, every XFCE client that
// depends on it (`xfsettingsd`/`xfce4-panel`: "Could not connect: Connection refused" /
// "Failed to initialize Xfconf"). The hard limit (`RLIMIT_NOFILE_MAX`) stays high so a guest that
// explicitly raises its own soft limit via `setrlimit` still can.
pub(crate) const RLIMIT_NOFILE_CUR: usize = 1024;
const RLIMIT_NOFILE_MAX: usize = 1024 * 1024;

/// Default `RLIMIT_SIGPENDING` cur/max, matching a typical unprivileged Linux
/// process (`ulimit -i`). Unlike most other resources this one is actually
/// enforced (see `SignalQueue::push`), so it must not default to 0 -- a zero
/// limit would silently drop every real-time/queued signal a guest sends.
const RLIMIT_SIGPENDING_DEFAULT: usize = 62719;

struct AtomicRlimit {
    cur: core::sync::atomic::AtomicUsize,
    max: core::sync::atomic::AtomicUsize,
}

impl AtomicRlimit {
    const fn new(cur: usize, max: usize) -> Self {
        Self {
            cur: core::sync::atomic::AtomicUsize::new(cur),
            max: core::sync::atomic::AtomicUsize::new(max),
        }
    }
}

pub(crate) struct ResourceLimits {
    limits: [AtomicRlimit; line_common_linux::RlimitResource::RLIM_NLIMITS],
}

impl ResourceLimits {
    const fn default() -> Self {
        // Every resource defaults to "unlimited" (matching what an unprivileged
        // process typically sees for the resources Line doesn't actually
        // enforce), except the handful below that Line tracks for real.
        seq_macro::seq!(N in 0..16 {
            let mut limits = [
                #(
                    AtomicRlimit::new(
                        line_common_linux::rlim_t::MAX,
                        line_common_linux::rlim_t::MAX,
                    ),
                )*
            ];
        });
        limits[line_common_linux::RlimitResource::NOFILE as usize] = AtomicRlimit {
            cur: core::sync::atomic::AtomicUsize::new(RLIMIT_NOFILE_CUR),
            max: core::sync::atomic::AtomicUsize::new(RLIMIT_NOFILE_MAX),
        };
        limits[line_common_linux::RlimitResource::STACK as usize] = AtomicRlimit {
            cur: core::sync::atomic::AtomicUsize::new(crate::loader::DEFAULT_STACK_SIZE),
            max: core::sync::atomic::AtomicUsize::new(line_common_linux::rlim_t::MAX),
        };
        limits[line_common_linux::RlimitResource::SIGPENDING as usize] = AtomicRlimit {
            cur: core::sync::atomic::AtomicUsize::new(RLIMIT_SIGPENDING_DEFAULT),
            max: core::sync::atomic::AtomicUsize::new(RLIMIT_SIGPENDING_DEFAULT),
        };
        Self { limits }
    }

    /// Overwrite every limit in `self` with the corresponding value from `other`, in place --
    /// used by `fork()`/`clone()` (real process clone) so a freshly constructed child's limits
    /// (which start out as `ResourceLimits::default()`) are replaced with the *parent's current*
    /// limits rather than always resetting to program-start defaults.
    ///
    /// Real Linux inherits `rlimit`s across `fork()` (a parent that lowered e.g.
    /// `RLIMIT_NOFILE` before spawning a child expects that child to actually be bounded by it);
    /// before this, every new `Process` -- including every forked child -- kept its brand-new
    /// `ResourceLimits::default()` forever, silently discarding whatever the parent had
    /// configured.
    pub(crate) fn copy_from(&self, other: &Self) {
        for (mine, theirs) in self.limits.iter().zip(other.limits.iter()) {
            mine.cur
                .store(theirs.cur.load(Ordering::Relaxed), Ordering::Relaxed);
            mine.max
                .store(theirs.max.load(Ordering::Relaxed), Ordering::Relaxed);
        }
    }

    pub(crate) fn get_rlimit(
        &self,
        resource: line_common_linux::RlimitResource,
    ) -> line_common_linux::Rlimit {
        let r = &self.limits[resource as usize];
        line_common_linux::Rlimit {
            rlim_cur: r.cur.load(Ordering::Relaxed),
            rlim_max: r.max.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn get_rlimit_cur(&self, resource: line_common_linux::RlimitResource) -> usize {
        let r = &self.limits[resource as usize];
        r.cur.load(Ordering::Relaxed)
    }

    fn set_rlimit(
        &self,
        resource: line_common_linux::RlimitResource,
        new_limit: line_common_linux::Rlimit,
    ) {
        let r = &self.limits[resource as usize];
        r.cur.store(new_limit.rlim_cur, Ordering::Relaxed);
        r.max.store(new_limit.rlim_max, Ordering::Relaxed);
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    /// Get resource limits, and optionally set new limits.
    pub(crate) fn do_prlimit(
        &self,
        resource: line_common_linux::RlimitResource,
        new_limit: Option<line_common_linux::Rlimit>,
    ) -> Result<line_common_linux::Rlimit, Errno> {
        let old_rlimit = self.thread.borrow().process.limits.get_rlimit(resource);
        if let Some(new_limit) = new_limit {
            if new_limit.rlim_cur > new_limit.rlim_max {
                return Err(Errno::EINVAL);
            }
            if let line_common_linux::RlimitResource::NOFILE = resource
                && new_limit.rlim_max > RLIMIT_NOFILE_MAX
            {
                return Err(Errno::EPERM);
            }
            // Note process with `CAP_SYS_RESOURCE` can increase the hard limit, but we don't
            // support capabilities in Line, so we don't check for that here.
            if new_limit.rlim_max > old_rlimit.rlim_max {
                return Err(Errno::EPERM);
            }
            // Every resource accepts and remembers the new limit (so a later
            // getrlimit sees it and enforced resources like NOFILE/SIGPENDING
            // pick it up), even though most resources beyond NOFILE/STACK/
            // SIGPENDING aren't actually enforced by Line -- matching this
            // build's documented "no host-enforced resource limits" boundary
            // without making ordinary `ulimit -c 0`/`ulimit -s ...` calls
            // panic the whole runner.
            let new_max_fd = new_limit.rlim_cur.saturating_sub(1);
            self.thread
                .borrow()
                .process
                .limits
                .set_rlimit(resource, new_limit);
            if let line_common_linux::RlimitResource::NOFILE = resource {
                self.files.borrow().set_max_fd(new_max_fd);
            }
        }
        Ok(old_rlimit)
    }

    /// Handle syscall `prlimit64`.
    pub(crate) fn sys_prlimit(
        &self,
        pid: i32,
        resource: line_common_linux::RlimitResource,
        new_rlim: Option<UserPtr<line_common_linux::Rlimit64>>,
        old_rlim: Option<UserPtrMut<line_common_linux::Rlimit64>>,
    ) -> Result<(), Errno> {
        // `pid == 0` means "the calling process" per prlimit(2); `pid == self.pid.get()` is exactly
        // equivalent (e.g. the util-linux `prlimit` CLI, unlike getrlimit()/setrlimit() callers,
        // defaults to passing its own real pid rather than 0). Both target self, which this shim
        // can always answer. A genuine *other* pid can't be reached: there's no shim-wide
        // process registry to look one up (see the same limitation `kill()`/`tkill()` document).
        if pid != 0 && pid != self.pid.get() {
            log_unsupported!("prlimit64 for a remote pid");
            return Err(Errno::ESRCH);
        }
        let new_limit = match new_rlim {
            Some(rlim) => {
                let rlim = rlim.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
                Some(line_common_linux::rlimit64_to_rlimit(rlim))
            }
            None => None,
        };
        let old_limit =
            line_common_linux::rlimit_to_rlimit64(self.do_prlimit(resource, new_limit)?);
        if let Some(old_rlim) = old_rlim {
            old_rlim
                .write_at_offset::<Platform>(0, old_limit)
                .ok_or(Errno::EFAULT)?;
        }
        Ok(())
    }

    /// Handle syscall `setrlimit`.
    pub(crate) fn sys_getrlimit(
        &self,
        resource: line_common_linux::RlimitResource,
        rlim: UserPtrMut<line_common_linux::Rlimit>,
    ) -> Result<(), Errno> {
        let old_limit = self.do_prlimit(resource, None)?;
        rlim.write_at_offset::<Platform>(0, old_limit)
            .ok_or(Errno::EFAULT)
    }

    /// Handle syscall `setrlimit`.
    pub(crate) fn sys_setrlimit(
        &self,
        resource: line_common_linux::RlimitResource,
        rlim: UserPtr<line_common_linux::Rlimit>,
    ) -> Result<(), Errno> {
        let new_limit = rlim.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        let _ = self.do_prlimit(resource, Some(new_limit))?;
        Ok(())
    }

    /// Handle syscall `set_robust_list`.
    pub(crate) fn sys_set_robust_list(&self, head: usize) {
        let head = UserPtr::from_usize(head);
        self.thread.borrow().robust_list.set(Some(head));
    }

    /// Handle syscall `get_robust_list`.
    pub(crate) fn sys_get_robust_list(
        &self,
        pid: Option<i32>,
        head_ptr: UserPtrMut<usize>,
    ) -> Result<(), Errno> {
        if pid.is_some() {
            return Err(Errno::EPERM);
        }
        let head = self
            .thread
            .borrow()
            .robust_list
            .get()
            .map_or(0, |ptr| ptr.as_usize());
        head_ptr
            .write_at_offset::<Platform>(0, head)
            .ok_or(Errno::EFAULT)
    }

    /// Current real time as a duration since the Unix epoch, or `EINVAL` if the platform's clock
    /// reads a time before the epoch -- a clock-reading failure is a guest-visible `clock_gettime`
    /// error (Linux answers EINVAL for a time it cannot represent), never a panic: the host process
    /// IS the whole guest session.
    pub(crate) fn real_time_as_duration_since_epoch(&self) -> Result<core::time::Duration, Errno> {
        let now = self.global.platform.current_time();
        let unix_epoch = <Platform as TimeProvider>::SystemTime::UNIX_EPOCH;
        now.duration_since(&unix_epoch).map_err(|_| Errno::EINVAL)
    }

    /// Handle syscall `clock_gettime`.
    pub(crate) fn sys_clock_gettime(
        &self,
        clockid: line_common_linux::ClockId,
        tp: TimeParam,
    ) -> Result<(), Errno> {
        let duration = self.gettime_as_duration(clockid)?;
        tp.write::<Platform>(duration)
    }

    fn gettime_as_duration(
        &self,
        clockid: line_common_linux::ClockId,
    ) -> Result<core::time::Duration, Errno> {
        let duration = match clockid {
            line_common_linux::ClockId::RealTime => {
                // CLOCK_REALTIME
                self.real_time_as_duration_since_epoch()?
            }
            line_common_linux::ClockId::Monotonic => {
                // CLOCK_MONOTONIC
                self.global
                    .platform
                    .now()
                    .duration_since(&self.global.boot_time)
            }
            line_common_linux::ClockId::MonotonicCoarse
            | line_common_linux::ClockId::MonotonicRaw
            | line_common_linux::ClockId::Boottime => {
                // CLOCK_MONOTONIC_COARSE / CLOCK_MONOTONIC_RAW / CLOCK_BOOTTIME - all
                // approximated by reusing CLOCK_MONOTONIC's source. line does not
                // distinguish NTP-adjustment or suspend time from plain monotonic time.
                self.global
                    .platform
                    .now()
                    .duration_since(&self.global.boot_time)
            }
            line_common_linux::ClockId::RealTimeCoarse => {
                // CLOCK_REALTIME_COARSE - approximated by reusing CLOCK_REALTIME's source.
                self.real_time_as_duration_since_epoch()?
            }
            line_common_linux::ClockId::ProcessCputimeId
            | line_common_linux::ClockId::ThreadCputimeId => {
                // CLOCK_PROCESS_CPUTIME_ID / CLOCK_THREAD_CPUTIME_ID -- CPU time CONSUMED, not
                // wall time. These are the only two clocks whose epoch is "when this process /
                // thread started running", so a caller that turns one into a deadline means
                // "wake me after I have burned N of CPU". Answering with monotonic wall time
                // handed back ~1e18 ns, so such a deadline landed in the far future and the
                // caller's wait loop never terminated. `LINE_CPU_TIME_CLOCKS_OFF=1`
                // restores the wall-time approximation.
                let cpu = if self.global.platform.env_flag("LINE_CPU_TIME_CLOCKS_OFF") {
                    None
                } else {
                    self.global.platform.cpu_time()
                };
                match cpu {
                    Some((process_cpu, thread_cpu)) => {
                        if core::matches!(clockid, line_common_linux::ClockId::ThreadCputimeId) {
                            thread_cpu
                        } else {
                            process_cpu
                        }
                    }
                    None => self
                        .global
                        .platform
                        .now()
                        .duration_since(&self.global.boot_time),
                }
            }
            _ => {
                log_unsupported!("gettime for {clockid:?}");
                return Err(Errno::EINVAL);
            }
        };
        Ok(duration)
    }

    /// Convert an absolute time, specified as a duration since the epoch of the
    /// given clock, to a `Platform::Instant` suitable for use as a deadline.
    ///
    /// If the time is so far in the future that it cannot be represented as an
    /// `Instant`, returns `Ok(None)`. If the time occurs in the past, returns
    /// the current time.
    fn duration_since_epoch_to_deadline(
        &self,
        clock_id: line_common_linux::ClockId,
        duration: Duration,
    ) -> Result<Option<<Platform as TimeProvider>::Instant>, Errno> {
        match clock_id {
            line_common_linux::ClockId::Monotonic
            | line_common_linux::ClockId::MonotonicCoarse
            | line_common_linux::ClockId::MonotonicRaw
            | line_common_linux::ClockId::Boottime => {
                // No need to compute the current time since the offset from the
                // request to `Instant` is known.
                Ok(self.global.boot_time.checked_add(duration))
            }
            _ => {
                // Convert between time domains. If the requested time is in the past,
                // return the current time.
                let current_time = self.gettime_as_duration(clock_id)?;
                Ok(self
                    .global
                    .platform
                    .now()
                    .checked_add(duration.checked_sub(current_time).unwrap_or(Duration::ZERO)))
            }
        }
    }

    /// Handle syscall `clock_getres`.
    pub(crate) fn sys_clock_getres(
        &self,
        clockid: line_common_linux::ClockId,
        res: TimeParam,
    ) -> Result<(), Errno> {
        // Return the resolution of the clock
        let resolution = match clockid {
            line_common_linux::ClockId::MonotonicCoarse
            | line_common_linux::ClockId::RealTimeCoarse => {
                // Coarse clocks typically have lower resolution (e.g., 4 millisecond)
                Duration::from_millis(4)
            }
            line_common_linux::ClockId::RealTime
            | line_common_linux::ClockId::Monotonic
            | line_common_linux::ClockId::MonotonicRaw
            | line_common_linux::ClockId::Boottime
            | line_common_linux::ClockId::ProcessCputimeId
            | line_common_linux::ClockId::ThreadCputimeId => {
                // For most modern systems, the resolution is typically 1 nanosecond
                // This is a reasonable default for high-resolution timers
                Duration::from_nanos(1)
            }
            _ => {
                log_unsupported!("getres for {clockid:?}");
                return Err(Errno::EINVAL);
            }
        };

        res.write::<Platform>(resolution)
    }

    /// Handle syscall `clock_nanosleep`.
    pub(crate) fn sys_clock_nanosleep(
        &self,
        clockid: line_common_linux::ClockId,
        flags: line_common_linux::TimerFlags,
        request: TimeParam,
        remain: TimeParam,
    ) -> Result<(), Errno> {
        let request = request.read::<Platform>()?.ok_or(Errno::EFAULT)?;
        if flags.intersects(line_common_linux::TimerFlags::ABSTIME.complement()) {
            return Err(Errno::EINVAL);
        }
        let is_abs = flags.contains(line_common_linux::TimerFlags::ABSTIME);

        // Set up a wait context with the right deadline/timeout.
        let wait_cx = self.wait_cx();
        let wait_cx = if is_abs {
            wait_cx.with_deadline(self.duration_since_epoch_to_deadline(clockid, request)?)
        } else {
            // Relative. Treat all clocks the same. TODO: handle the different clocks differently.
            wait_cx.with_timeout(request)
        };

        match wait_cx.sleep() {
            WaitError::TimedOut => {}
            WaitError::Interrupted => {
                if is_abs {
                    return Err(Errno::EINTR);
                }
                if let Some(remaining_timeout) = wait_cx.remaining_timeout() {
                    remain.write::<Platform>(remaining_timeout)?;
                    return Err(Errno::EINTR);
                }
                // Whoops, time ran out after getting interrupted. Treat this as a timeout.
            }
        }

        Ok(())
    }

    /// Handle syscall `gettimeofday`.
    pub(crate) fn sys_gettimeofday(
        &self,
        tv: Option<UserPtrMut<line_common_linux::TimeVal>>,
        tz: Option<UserPtrMut<line_common_linux::TimeZone>>,
    ) -> Result<(), Errno> {
        if let Some(tz) = tz {
            // `man 2 gettimeofday`: The use of the timezone structure is obsolete; the tz argument
            // should normally be specified as NULL. Linux still accepts a non-NULL tz and fills it
            // in (typically with zeros for UTC systems) rather than returning an error.
            let utc_tz = line_common_linux::TimeZone::new(0, 0);
            tz.write_at_offset::<Platform>(0, utc_tz)
                .ok_or(Errno::EFAULT)?;
        }
        if let Some(tv) = tv {
            tv.write_at_offset::<Platform>(0, self.real_time_as_duration_since_epoch()?.into())
                .ok_or(Errno::EFAULT)?;
        }
        Ok(())
    }

    /// Handle syscall `time`.
    pub(crate) fn sys_time(
        &self,
        tloc: Option<UserPtrMut<line_common_linux::time_t>>,
    ) -> Result<line_common_linux::time_t, Errno> {
        let time = self.real_time_as_duration_since_epoch()?;
        let seconds: u64 = time.as_secs();
        let seconds: line_common_linux::time_t = seconds.try_into().or(Err(Errno::EOVERFLOW))?;
        if let Some(tloc) = tloc {
            tloc.write_at_offset::<Platform>(0, seconds)
                .ok_or(Errno::EFAULT)?;
        }
        Ok(seconds)
    }

    /// Handle syscall `alarm`.
    ///
    /// Sets a process-wide timer to deliver SIGALRM after `seconds` seconds. If
    /// `seconds` is 0, any pending alarm is cancelled. Returns the number of
    /// seconds remaining on a previously set alarm (rounded up), or 0 if none
    /// was set.
    ///
    /// The alarm is per-process: all threads share the same alarm timer.
    pub(crate) fn sys_alarm(&self, seconds: u32) -> Result<u32, Errno> {
        let (prev, _prev_interval) =
            self.arm_real_timer(Duration::from_secs(u64::from(seconds)), None)?;
        // Round remaining time up to whole seconds, saturating to u32::MAX.
        if prev.is_zero() {
            Ok(0)
        } else {
            let extra = u64::from(prev.subsec_nanos() > 0);
            Ok(u32::try_from(prev.as_secs() + extra).unwrap_or(u32::MAX))
        }
    }

    /// Arm or disarm the per-process `ITIMER_REAL` timer. Returns the raw
    /// `Duration` remaining on the previous arming; zero means "was not
    /// armed". `delay = 0` disarms.
    ///
    /// `interval`, if non-`None` and nonzero, makes this a PERIODIC timer (`setitimer`'s
    /// `it_interval`): [`TimerHandle`] itself only supports a single-shot
    /// `set_timer(duration)`, so periodicity is emulated by storing `interval` on `Alarm` and
    /// re-arming for another `interval` every time this alarm actually fires -- see
    /// `check_alarm_deadline` and `queue_signals`, the two firing points that read it. `alarm()`
    /// (via `sys_alarm`) always passes `None` here: real Linux's `alarm()` is unconditionally
    /// one-shot, with no interval concept at all.
    fn arm_real_timer(
        &self,
        delay: Duration,
        interval: Option<Duration>,
    ) -> Result<(Duration, Option<Duration>), Errno> {
        let process = self.process();
        let mut alarm = process.alarm_timer.lock();
        let now = self.global.platform.now();
        let prev = (alarm.remaining(now), alarm.interval);
        let new_deadline = if delay.is_zero() {
            None
        } else {
            Some(now.checked_add(delay).ok_or(Errno::EINVAL)?)
        };
        alarm.interval = new_deadline.and(interval.filter(|d| !d.is_zero()));
        if alarm.handle.is_none()
            && let Ok(handle) = self
                .global
                .platform
                .create_timer(line_common_linux::signal::Signal::SIGALRM)
        {
            alarm.handle = Some(handle);
        }
        if let Some(handle) = &alarm.handle {
            handle.set_timer(delay);
        }
        alarm.deadline = new_deadline;
        Ok(prev)
    }

    /// Handle syscall `setitimer`.
    pub(crate) fn sys_setitimer(
        &self,
        which: IntervalTimer,
        new_value: Option<UserPtr<ItimerVal>>,
        old_value: Option<UserPtrMut<ItimerVal>>,
    ) -> Result<(), Errno> {
        let new = match new_value {
            Some(ptr) => ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?,
            // Linux supports NULL `new_value` but says it would be removed in the future.
            None => ItimerVal::default(),
        };
        // tv_usec range check is performed by `Duration::try_from(TimeVal)`.
        let new_interval = Duration::try_from(new.it_interval())?;
        let new_remaining = Duration::try_from(new.it_value())?;

        let prev = match which {
            IntervalTimer::Real => {
                let (prev_remaining, prev_interval) = if new_remaining.is_zero() {
                    self.arm_real_timer(Duration::ZERO, None)?
                } else {
                    self.arm_real_timer(new_remaining, Some(new_interval))?
                };
                ItimerVal::new(
                    TimeVal::from(prev_interval.unwrap_or(Duration::ZERO)),
                    TimeVal::from(prev_remaining),
                )
            }
            IntervalTimer::Virtual | IntervalTimer::Prof => {
                log_unsupported!("setitimer: ITIMER_VIRTUAL/PROF not supported");
                return Err(Errno::ENOSYS);
            }
        };

        if let Some(out) = old_value {
            out.write_at_offset::<Platform>(0, prev)
                .ok_or(Errno::EFAULT)?;
        }
        Ok(())
    }

    /// Handle syscall `getitimer`.
    pub(crate) fn sys_getitimer(
        &self,
        which: IntervalTimer,
        curr_value: UserPtrMut<ItimerVal>,
    ) -> Result<(), Errno> {
        let (value, interval) = match which {
            IntervalTimer::Real => {
                let process = self.process();
                let alarm = process.alarm_timer.lock();
                let now = self.global.platform.now();
                (
                    alarm.remaining(now),
                    alarm.interval.unwrap_or(Duration::ZERO),
                )
            }
            IntervalTimer::Virtual | IntervalTimer::Prof => {
                log_unsupported!("getitimer: ITIMER_VIRTUAL/PROF not supported");
                (Duration::ZERO, Duration::ZERO)
            }
        };
        curr_value
            .write_at_offset::<Platform>(
                0,
                ItimerVal::new(TimeVal::from(interval), TimeVal::from(value)),
            )
            .ok_or(Errno::EFAULT)
    }

    /// Handle syscall `pause`.
    pub(crate) fn sys_pause(&self) -> Result<(), Errno> {
        match self.wait_cx().sleep() {
            WaitError::Interrupted => Err(Errno::EINTR),
            WaitError::TimedOut => unreachable!("pause sleep has no deadline"),
        }
    }

    /// Handle syscall `getpid`.
    ///
    /// Reports the pid this task holds in its own PID namespace -- `1` for the first task of a
    /// `clone(CLONE_NEWPID)` namespace, not the internal pid every cross-process registry keys on.
    /// Chromium's zygote `CHECK_EQ(1, getpid())`s exactly this.
    pub(crate) fn sys_getpid(&self) -> i32 {
        self.guest_pid()
    }

    /// Handle syscall `getppid`.
    ///
    /// `0` when the parent lives outside this task's namespace, which is what Linux reports: only
    /// a parent visible in the caller's own namespace has a pid there to report.
    pub(crate) fn sys_getppid(&self) -> i32 {
        self.guest_pid_of(self.ppid.get()).unwrap_or(0)
    }

    /// Handle syscall `getpgid`.
    ///
    /// `pid` may name the caller, a direct local child, or any process in the cross-process
    /// registry (`syscalls::signal::xproc`), which also covers `LINE_PROCESS_FORK=1` children.
    pub(crate) fn sys_getpgid(&self, pid: i32) -> Result<i32, Errno> {
        let own = pid == 0 || pid == self.pid.get();
        let pid = if own { self.pid.get() } else { pid };
        if pid <= 0 {
            return Err(Errno::ESRCH);
        }
        if let Some(pgid) = self.xproc_pgid_of(pid) {
            if own {
                self.process().pgid.store(pgid, Ordering::Relaxed);
            }
            return Ok(pgid);
        }
        if own {
            return Ok(self.process().pgid.load(Ordering::Relaxed));
        }
        self.lookup_process(pid)
            .map(|p| p.pgid.load(Ordering::Relaxed))
            .ok_or(Errno::ESRCH)
    }

    /// Finds a live process by pid: the caller itself, a direct child, or any process in the
    /// shim-wide registry (the bootstrap process and native-`fork()` children).
    pub(crate) fn lookup_process(&self, pid: i32) -> Option<Arc<Process<Platform>>> {
        if pid == self.pid.get() {
            return Some(self.process());
        }
        self.process()
            .find_child(pid)
            .or_else(|| self.global.registry_get(pid))
    }

    /// Handle syscall `setpgid`.
    ///
    /// Real Linux additionally restricts `setpgid` to processes within the same session and
    /// forbids changing the pgid of a process that has already called `execve` (`EACCES`); we
    /// don't model sessions or "has this process execve'd yet" at all, so those checks are not
    /// enforced. `pid` may be the caller or one of its children -- local or cross-process -- the
    /// standard shell-job-control pattern of a parent shell moving a freshly forked child into a
    /// (possibly brand new) pipeline process group before letting it run.
    // `target_pid` (the process) and `target_pgid` (its group) are the two halves of one call.
    #[allow(clippy::similar_names)]
    pub(crate) fn sys_setpgid(&self, pid: i32, requested_group: i32) -> Result<(), Errno> {
        if requested_group < 0 {
            return Err(Errno::EINVAL);
        }
        let target_pid = if pid == 0 { self.pid.get() } else { pid };
        if target_pid <= 0 {
            return Err(Errno::ESRCH);
        }
        let target_pgid = if requested_group == 0 {
            target_pid
        } else {
            requested_group
        };
        let local = self.lookup_process(target_pid);
        if local.is_none()
            && self
                .process()
                .find_cross_process_child(target_pid)
                .is_none()
        {
            return Err(Errno::ESRCH);
        }
        if let Some(process) = &local {
            process.pgid.store(target_pgid, Ordering::Relaxed);
        }
        self.xproc_set_pgid(target_pid, target_pgid);
        Ok(())
    }

    /// Handle syscall `setsid`.
    ///
    /// Real Linux fails with `EPERM` if the caller is already a process group leader (a session
    /// leader always is). We don't model sessions at all (see `sys_setpgid`'s doc comment), so
    /// enforcing that check faithfully would risk failing `setsid()` for exactly the caller that
    /// most needs it to succeed: a freshly `fork()`ed child running
    /// glibc's `login_tty()` (the primitive under `forkpty()`/`openpty()`-based tools --
    /// node-pty, Python's `os.forkpty()`, tmux, `script`), which always calls `setsid()`
    /// immediately after `fork()` and before anything else. Matching this build's existing
    /// "accept and remember" idiom for state it doesn't fully model, this always succeeds and
    /// makes the caller its own process-group leader (mirroring `setpgid(0, 0)`), returning its
    /// pid as the new session id (session id == pid is exactly true for a real session leader,
    /// which this is standing in for).
    #[expect(
        clippy::unnecessary_wraps,
        reason = "keeps the real syscall's fallible signature (matching sys_setpgid/sys_getpgid) rather than baking in that this build never rejects it, since that's a simplification of the real ABI, not a guarantee"
    )]
    pub(crate) fn sys_setsid(&self) -> Result<i32, Errno> {
        self.process().pgid.store(self.pid.get(), Ordering::Relaxed);
        self.process().sid.store(self.pid.get(), Ordering::Relaxed);
        self.xproc_set_pgid(self.pid.get(), self.pid.get());
        Ok(self.pid.get())
    }

    /// Whether this process is a session leader (its exit hangs up its controlling terminal).
    pub(crate) fn is_session_leader(&self) -> bool {
        self.process().sid.load(Ordering::Relaxed) == self.pid.get()
    }

    /// Handle syscall `getuid`. Reports the id as this task's user namespace names it, not the
    /// kernel id: inside a namespace that has not mapped the caller, that is `OVERFLOW_ID`.
    pub(crate) fn sys_getuid(&self) -> u32 {
        self.creds().visible_uid()
    }

    /// Handle syscall `getresuid`.
    pub(crate) fn sys_getresuid(
        &self,
        ruid: UserPtrMut<u32>,
        euid: UserPtrMut<u32>,
        suid: UserPtrMut<u32>,
    ) -> Result<usize, Errno> {
        let c = self.creds();
        for (ptr, value) in [
            (ruid, c.visible_uid()),
            (euid, c.visible_euid()),
            (suid, c.visible_suid()),
        ] {
            ptr.write_at_offset::<Platform>(0, value)
                .ok_or(Errno::EFAULT)?;
        }
        Ok(0)
    }

    /// Handle syscall `getresgid`.
    pub(crate) fn sys_getresgid(
        &self,
        rgid: UserPtrMut<u32>,
        egid: UserPtrMut<u32>,
        sgid: UserPtrMut<u32>,
    ) -> Result<usize, Errno> {
        let c = self.creds();
        for (ptr, value) in [
            (rgid, c.visible_gid()),
            (egid, c.visible_egid()),
            (sgid, c.visible_sgid()),
        ] {
            ptr.write_at_offset::<Platform>(0, value)
                .ok_or(Errno::EFAULT)?;
        }
        Ok(0)
    }

    /// Handle syscall `geteuid`.
    pub(crate) fn sys_geteuid(&self) -> u32 {
        self.creds().visible_euid()
    }

    /// Handle syscall `getgid`.
    pub(crate) fn sys_getgid(&self) -> u32 {
        self.creds().visible_gid()
    }

    /// Handle syscall `getegid`.
    pub(crate) fn sys_getegid(&self) -> u32 {
        self.creds().visible_egid()
    }

    /// This task's own credentials, as reported to a peer via `SO_PEERCRED`.
    pub(crate) fn peer_cred(&self) -> line_common_linux::Ucred {
        let c = self.creds();
        line_common_linux::Ucred {
            pid: self.pid.get().cast_unsigned(),
            uid: c.euid,
            gid: c.egid,
        }
    }

    /// This task's own credentials, as `SCM_CREDENTIALS` reports them to a receiver whose socket
    /// has `SO_PASSCRED` enabled. Linux's `scm_set_cred` stamps `current_uid()`/`current_gid()`
    /// -- the REAL ids -- not the EFFECTIVE ones [`Self::peer_cred`] carries, so the two are not
    /// interchangeable for a task that has changed its effective ids (`setuid` binaries, `su`).
    /// The pid is the same value both report.
    pub(crate) fn scm_cred(&self) -> line_common_linux::Ucred {
        let c = self.creds();
        line_common_linux::Ucred {
            pid: self.pid.get().cast_unsigned(),
            uid: c.visible_uid(),
            gid: c.visible_gid(),
        }
    }

    /// The task's current credentials snapshot (immutable `Arc`; a change replaces it).
    pub(crate) fn creds(&self) -> Arc<Credentials> {
        self.credentials.borrow().clone()
    }

    pub(crate) fn set_creds(&self, c: Credentials) {
        line::fs::ident::set(c.euid, c.egid);
        *self.credentials.borrow_mut() = Arc::new(c);
    }

    /// Applies `change` to a copy of the credentials, runs the capability fix-up that follows a
    /// uid transition, and installs the result only when `change` succeeded.
    fn update_creds(
        &self,
        change: impl FnOnce(&mut Credentials) -> Result<(), Errno>,
    ) -> Result<(), Errno> {
        let mut c = (*self.creds()).clone();
        let old_euid = c.euid;
        change(&mut c)?;
        c.fixup_caps(old_euid);
        self.set_creds(c);
        Ok(())
    }

    /// Handle syscall `setuid`.
    pub(crate) fn sys_setuid(&self, uid: u32) -> Result<(), Errno> {
        self.update_creds(|c| c.set_uid(uid))
    }

    /// Handle syscall `setgid`.
    pub(crate) fn sys_setgid(&self, gid: u32) -> Result<(), Errno> {
        self.update_creds(|c| c.set_gid(gid))
    }

    /// Handle syscall `setresuid`.
    pub(crate) fn sys_setresuid(&self, ruid: u32, euid: u32, suid: u32) -> Result<(), Errno> {
        self.update_creds(|c| c.set_res_uid(ruid, euid, suid))
    }

    /// Handle syscall `setresgid`.
    pub(crate) fn sys_setresgid(&self, rgid: u32, egid: u32, sgid: u32) -> Result<(), Errno> {
        self.update_creds(|c| c.set_res_gid(rgid, egid, sgid))
    }

    /// Handle syscall `setreuid`.
    pub(crate) fn sys_setreuid(&self, ruid: u32, euid: u32) -> Result<(), Errno> {
        self.update_creds(|c| c.set_re_uid(ruid, euid))
    }

    /// Handle syscall `setregid`.
    pub(crate) fn sys_setregid(&self, rgid: u32, egid: u32) -> Result<(), Errno> {
        self.update_creds(|c| c.set_re_gid(rgid, egid))
    }

    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    fn task_state_spec(&self, new_user_namespace: bool) -> alloc::string::String {
        let identity = self
            .global
            .proc_self_info
            .read()
            .portable_snapshot(self.pid.get())
            .map(|info| {
                let hex = |bytes: &[u8]| {
                    use core::fmt::Write as _;
                    let mut out = alloc::string::String::with_capacity(bytes.len() * 2);
                    for b in bytes {
                        let _ = write!(out, "{b:02x}");
                    }
                    out
                };
                alloc::format!(
                    "\t{}\t{}\t{}\t{}",
                    hex(info.exe_path.as_bytes()),
                    hex(info.comm.as_bytes()),
                    hex(&info.cmdline),
                    hex(&info.environ),
                )
            })
            .unwrap_or_default();
        // The child's own credentials are the parent's, EXCEPT for `CLONE_NEWUSER`, which puts it
        // in a brand-new user namespace -- without this, the child's id map stays `None` (the
        // initial namespace) and every write to `/proc/self/{uid_map,gid_map,setgroups}` is
        // refused with EPERM, which is how Chromium's sandbox probe concluded it had no usable
        // sandbox. The Windows cross-process path has no COW copy to inherit here: this spec is
        // the ONLY thing the child's credentials come from.
        let creds_spec = if new_user_namespace {
            self.creds().in_new_user_namespace().to_spec()
        } else {
            self.creds().to_spec()
        };
        alloc::format!(
            "task-state:{}\t{}\t{}{identity}",
            self.fs.borrow().cwd.read().clone(),
            creds_spec,
            // The child's seccomp state is the parent's verbatim -- mode, `no_new_privs` and the
            // filter stack all survive `fork()` on real Linux. See
            // `SeccompState::to_spec` for the Chromium renderer this omission killed.
            self.process().seccomp.to_spec(),
        )
    }

    pub(crate) fn install_task_state(&self, spec: &str) -> Option<()> {
        let mut parts = spec.splitn(7, '\t');
        let cwd = parts.next()?;
        let credentials = parts.next()?;
        let parsed = Credentials::from_spec(credentials)?;
        self.set_creds(parsed);
        // Inherited BEFORE the `/proc/self` snapshot below, which publishes the same two values.
        let seccomp = parts.next()?;
        let process = self.process();
        let (inherited_no_new_privs, inherited_seccomp_mode) =
            match process.seccomp.restore_from_spec(seccomp) {
                Some(()) => (process.seccomp.no_new_privs(), process.seccomp.mode()),
                None => (false, 0),
            };
        drop(process);
        *self.fs.borrow().cwd.write() = alloc::string::String::from(cwd);
        let unhex = |text: &str| -> Option<alloc::vec::Vec<u8>> {
            if !text.len().is_multiple_of(2) {
                return None;
            }
            (0..text.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
                .collect()
        };
        // A child whose parent had no row of its own carries no identity at all -- `task_state_spec`
        // emits these four fields only from the parent's row -- and then neither do any of ITS
        // descendants, because the same absence repeats at every level. Publishing nothing left
        // whole fork subtrees with no `/proc/self` and no `/proc/<pid>` (Chromium's
        // `/proc/57/status` ENOENT came from exactly this), so publish a pid-only row instead: the
        // child can name itself even when it cannot name its binary, and the warn says so once --
        // the SILENCE here is what cost the diagnosis.
        let identity = (parts.next(), parts.next(), parts.next(), parts.next());
        let decoded = match identity {
            (Some(exe), Some(comm), Some(cmdline), Some(environ)) => Some((
                unhex(exe).and_then(|b| alloc::string::String::from_utf8(b).ok()),
                unhex(comm).and_then(|b| alloc::string::String::from_utf8(b).ok()),
                unhex(cmdline),
                unhex(environ),
            )),
            _ => None,
        };
        // Both arms build the same struct; the fallback arm also logs, so it stays a `match`.
        #[allow(clippy::single_match_else)]
        let info = match decoded {
            Some((Some(exe_path), Some(comm), Some(cmdline), Some(environ))) => {
                line::fs::procfs::ProcSelfInfo {
                    exe_path,
                    cmdline,
                    environ,
                    pid: self.pid.get(),
                    comm,
                    ppid: self.ppid.get(),
                    auxv: alloc::vec::Vec::new(),
                    maps: None,
                    tids: None,
                    fds: None,
                    statm: None,
                    // A cross-process fork child starts in its own host process, so it cannot
                    // share the parent's filter storage -- but `SeccompState::restore_from_spec`
                    // (called above, from the parent's `task_state_spec`) rebuilds the mode,
                    // `no_new_privs` and every filter program from bytes, so these are the
                    // parent's real values rather than a fresh process's defaults.
                    no_new_privs: inherited_no_new_privs,
                    seccomp_mode: inherited_seccomp_mode,
                }
            }
            _ => {
                line_util_log::warn!(
                    pid:% = self.pid.get(); "install_task_state: no usable inherited identity, publishing a pid-only /proc entry"
                );
                line::fs::procfs::ProcSelfInfo {
                    pid: self.pid.get(),
                    no_new_privs: inherited_no_new_privs,
                    seccomp_mode: inherited_seccomp_mode,
                    ..line::fs::procfs::ProcSelfInfo::default()
                }
            }
        };
        self.global.proc_self_info.write().set(self.pid.get(), info);
        // This process runs in its OWN host process, so the only way any sibling host process can
        // name it in `/proc` is through the shared registry -- publish what the row just restored.
        self.xproc_publish_identity(self.pid.get(), self.ppid.get());
        Some(())
    }

    fn priority_target_is_self(&self, which: i32, who: i32) -> Result<(), Errno> {
        const PRIO_PROCESS: i32 = 0;
        const PRIO_PGRP: i32 = 1;
        const PRIO_USER: i32 = 2;
        let is_self = match which {
            PRIO_PROCESS => who == 0 || who == self.pid.get(),
            PRIO_PGRP => {
                who == 0
                    || self
                        .xproc_pgid_of(self.pid.get())
                        .is_some_and(|group| group == who)
            }
            PRIO_USER => who == 0 || u32::try_from(who).is_ok_and(|user| user == self.creds().uid),
            _ => return Err(Errno::EINVAL),
        };
        if is_self { Ok(()) } else { Err(Errno::ESRCH) }
    }

    pub(crate) fn sys_getpriority(&self, which: i32, who: i32) -> Result<usize, Errno> {
        self.priority_target_is_self(which, who)?;
        let raw_priority = 20 - self.creds().nice;
        Ok(usize::try_from(raw_priority).unwrap_or(0))
    }

    pub(crate) fn sys_setpriority(&self, which: i32, who: i32, prio: i32) -> Result<(), Errno> {
        self.priority_target_is_self(which, who)?;
        let requested = prio.clamp(-20, 19);
        let mut c = (*self.creds()).clone();
        if requested < c.nice && c.euid != 0 {
            return Err(Errno::EACCES);
        }
        c.nice = requested;
        self.set_creds(c);
        Ok(())
    }

    /// Handle syscall `setfsuid`: returns the previous value and never reports failure (the
    /// kernel ignores a refused change too). File permission checks use the effective ids.
    pub(crate) fn sys_setfsuid(&self, uid: u32) -> u32 {
        let mut c = (*self.creds()).clone();
        let previous = c.fsuid;
        if c.is_privileged() || uid == c.uid || uid == c.euid || uid == c.suid || uid == previous {
            c.fsuid = uid;
            self.set_creds(c);
        }
        previous
    }

    /// Handle syscall `setfsgid`; see [`Self::sys_setfsuid`].
    pub(crate) fn sys_setfsgid(&self, gid: u32) -> u32 {
        let mut c = (*self.creds()).clone();
        let previous = c.fsgid;
        if c.is_privileged() || gid == c.gid || gid == c.egid || gid == c.sgid || gid == previous {
            c.fsgid = gid;
            self.set_creds(c);
        }
        previous
    }

    /// Handle syscall `getgroups`. `size == 0` is the standard "just tell me the count" query
    /// and never touches `list`.
    // `groups` is capped at 65536 entries by `sys_setgroups`, so the `u32` count cannot truncate.
    #[allow(clippy::cast_possible_truncation)]
    pub(crate) fn sys_getgroups(&self, size: i32, list: UserPtrMut<u32>) -> Result<u32, Errno> {
        let c = self.creds();
        if size == 0 {
            return Ok(c.groups.len() as u32);
        }
        let Ok(size) = usize::try_from(size) else {
            return Err(Errno::EINVAL);
        };
        if size < c.groups.len() {
            return Err(Errno::EINVAL);
        }
        if !c.groups.is_empty() {
            // Supplementary groups are ids too, so inside a user namespace they are reported as
            // that namespace names them (an unmapped one as `OVERFLOW_ID`).
            let visible: alloc::vec::Vec<u32> = c
                .groups
                .iter()
                .map(|group| Credentials::visible_id(c.gid_map.as_ref(), *group))
                .collect();
            list.copy_from_slice::<Platform>(0, &visible)
                .ok_or(Errno::EFAULT)?;
        }
        Ok(c.groups.len() as u32)
    }

    /// Handle syscall `setgroups`: only a privileged caller may replace the group list.
    // `size` is at most 65536 here, so the index below cannot wrap into `isize`.
    #[allow(clippy::cast_possible_wrap)]
    pub(crate) fn sys_setgroups(&self, size: usize, list: UserPtr<u32>) -> Result<(), Errno> {
        let mut c = (*self.creds()).clone();
        if !c.is_privileged() {
            line_util_log::warn!(pid = self.pid.get(), euid = c.euid; "setgroups denied: not privileged");
            return Err(Errno::EPERM);
        }
        if size > 65536 {
            return Err(Errno::EINVAL);
        }
        let mut groups = alloc::vec::Vec::with_capacity(size);
        for i in 0..size {
            groups.push(
                list.read_at_offset::<Platform>(i as isize)
                    .ok_or(Errno::EFAULT)?,
            );
        }
        c.groups = groups;
        self.set_creds(c);
        Ok(())
    }
}

/// Number of CPUs
const NR_CPUS: usize = 2;

pub(crate) struct CpuSet {
    bits: bitvec::vec::BitVec<u8>,
}

impl CpuSet {
    pub(crate) fn len(&self) -> usize {
        self.bits.len()
    }
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.bits.as_raw_slice()
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    /// Handle syscall `sched_setaffinity`.
    ///
    /// Validated and accepted. line does not place guest threads on CPUs itself -- Windows
    /// schedules the real OS threads that back them -- so the requested mask cannot be honoured as
    /// a restriction, and saying so by returning `ENOSYS` is the wrong answer for two reasons.
    ///
    /// First, it is inconsistent: [`Self::sys_sched_getaffinity`] is implemented and reports every
    /// CPU as available, so the read-narrow-write sequence every affinity-aware caller performs
    /// (GLib's thread-pool sizing, OpenMP runtimes, ffmpeg, numactl-style launchers) succeeded
    /// twice and then failed. Second, a caller that asks to run on a SUBSET of the CPUs it was
    /// already allowed to run on is not asking for a capability -- it is expressing a preference,
    /// and ignoring a preference is a valid implementation where refusing the call is not.
    ///
    /// The validation is real rather than decorative, and matches Linux: an empty mask, or one
    /// naming no CPU this system has, is `EINVAL`. That is what distinguishes "ignored your
    /// preference" from "accepted a request that can never be satisfied".
    pub(crate) fn sys_sched_setaffinity(
        &self,
        _pid: Option<i32>,
        len: usize,
        mask: UserPtr<u8>,
    ) -> Result<usize, Errno> {
        // Linux requires the supplied buffer to be at least as large as `sizeof(long)` and
        // rejects a zero length outright.
        if len == 0 {
            return Err(Errno::EINVAL);
        }
        // Only the bytes that can name a CPU this system has are examined; anything beyond is
        // padding the caller is free to leave as it likes.
        let readable = len.min(NR_CPUS.div_ceil(8));
        let mut any_valid_cpu = false;
        for byte_index in 0..readable {
            let byte = mask
                .read_at_offset::<Platform>(isize::try_from(byte_index).map_err(|_| Errno::EINVAL)?)
                .ok_or(Errno::EFAULT)?;
            if byte != 0 {
                any_valid_cpu = true;
            }
        }
        if !any_valid_cpu {
            // An affinity mask naming no usable CPU can never be satisfied, and Linux says so.
            return Err(Errno::EINVAL);
        }
        Ok(0)
    }

    /// Handle syscall `sched_getaffinity`.
    ///
    /// Note this is a dummy implementation that always returns the same CPU set
    pub(crate) fn sys_sched_getaffinity(&self, _pid: Option<i32>) -> CpuSet {
        let mut cpuset = bitvec::bitvec![u8, bitvec::order::Lsb0; 0; NR_CPUS];
        cpuset.iter_mut().for_each(|mut b| *b = true);
        CpuSet { bits: cpuset }
    }
}

/// `SCHED_OTHER` (aka `SCHED_NORMAL`), Linux's default scheduling policy. Under this policy
/// `sched_priority` is always `0` -- static priority is only meaningful for the real-time
/// policies (`SCHED_FIFO`/`SCHED_RR`), which line does not actually implement.
pub(crate) const SCHED_OTHER: i32 = 0;

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    /// Handle syscall `sched_getparam`.
    ///
    /// We don't implement real OS-level scheduling; this returns whatever `sched_priority` was
    /// last recorded via `sched_setparam`/`sched_setscheduler` for this thread (`0` under the
    /// default `SCHED_OTHER` policy, matching real Linux).
    pub(crate) fn sys_sched_getparam(&self, _pid: Option<i32>) -> i32 {
        self.thread.borrow().sched_policy_priority.get().1
    }

    /// Handle syscall `sched_setparam`. Accept-and-remember: records `sched_priority` without
    /// implementing real scheduling semantics.
    pub(crate) fn sys_sched_setparam(&self, _pid: Option<i32>, sched_priority: i32) {
        let (policy, _) = self.thread.borrow().sched_policy_priority.get();
        self.thread
            .borrow()
            .sched_policy_priority
            .set((policy, sched_priority));
    }

    /// Handle syscall `sched_getscheduler`. See [`Self::sys_sched_getparam`].
    pub(crate) fn sys_sched_getscheduler(&self, _pid: Option<i32>) -> i32 {
        self.thread.borrow().sched_policy_priority.get().0
    }

    /// Handle syscall `sched_setscheduler`. Accept-and-remember: records the policy and priority
    /// without implementing real scheduling semantics. See [`Self::sys_sched_getparam`].
    pub(crate) fn sys_sched_setscheduler(
        &self,
        _pid: Option<i32>,
        policy: i32,
        sched_priority: i32,
    ) {
        self.thread
            .borrow()
            .sched_policy_priority
            .set((policy, sched_priority));
    }
}

/// Wake channel for futexes requested WITHOUT `FUTEX_PRIVATE_FLAG`, i.e. the ones whose waker may
/// be running in a different host process.
///
/// `FutexManager` is per-process by construction (see its own doc comment and
/// `GlobalStateHandle::futex_manager`), so a `FUTEX_WAKE` issued in one host process never reaches a
/// `FUTEX_WAIT` parked in another, and `FutexManager::wait` has neither a timeout nor a repoll. The
/// waiter instead registers a `Pollee` observer here -- arena-allocated, so a waker in another
/// process calls `on_events` on the same object -- and the waker bumps `epoch` before notifying, so
/// a waiter that is woken but whose word has not actually changed goes back to sleep instead of
/// returning early.
pub(crate) struct SharedFutexWake<Platform: ShimPlatform> {
    epoch: core::sync::atomic::AtomicU64,
    pollee: line::event::polling::Pollee<Platform>,
}

impl<Platform: ShimPlatform> SharedFutexWake<Platform> {
    pub(crate) fn new() -> Self {
        Self {
            epoch: core::sync::atomic::AtomicU64::new(0),
            pollee: line::event::polling::Pollee::new(),
        }
    }

    pub(crate) fn bump(&self) {
        self.epoch
            .fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        self.pollee.notify_observers(line::event::Events::IN);
    }
}

static SHARED_FUTEX_WAKE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(true);

pub(crate) fn set_shared_futex_wake(enabled: bool) {
    SHARED_FUTEX_WAKE.store(enabled, core::sync::atomic::Ordering::Relaxed);
}

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    /// Whether a futex op must be served through [`SharedFutexWake`]: a futex requested without
    /// `FUTEX_PRIVATE_FLAG` names a word a thread in ANOTHER host process may wake, and this
    /// process's own `FutexManager` can neither register nor wake such a thread.
    fn futex_is_cross_process(&self, flags: line_common_linux::FutexFlags) -> bool {
        if flags.contains(line_common_linux::FutexFlags::PRIVATE)
            || !self.global.platform.has_native_fork()
        {
            return false;
        }
        let enabled = SHARED_FUTEX_WAKE.load(core::sync::atomic::Ordering::Relaxed);
        line_util_log::debug!(
            tid:% = self.tid.get(),
            shared_wake:% = enabled;
            "futex: non-private futex op"
        );
        enabled
    }

    /// Parks on [`SharedFutexWake`] instead of this process's `FutexManager`. `Ok(true)` means the
    /// wait ended because a wake reached it; `Ok(false)` means the word already differed from `val`
    /// when the wait began, which Linux reports as `EAGAIN`.
    fn shared_futex_wait(
        &self,
        cx: &line::event::wait::WaitContext<'_, Platform>,
        addr: UserPtrMut<u32>,
        val: u32,
    ) -> Result<bool, Errno> {
        use core::sync::atomic::Ordering;
        use line::event::polling::TryOpError;
        let slot = &self.global.shared_futex_wake;
        let mut seen = None;
        slot.pollee
            .wait(cx, false, line::event::Events::IN, || {
                let epoch = slot.epoch.load(Ordering::Acquire);
                let bumped = match seen {
                    None => {
                        seen = Some(epoch);
                        false
                    }
                    Some(s) if s != epoch => {
                        seen = Some(epoch);
                        true
                    }
                    Some(_) => return Err(TryOpError::TryAgain),
                };
                core::sync::atomic::fence(Ordering::SeqCst);
                match addr.read_at_offset::<Platform>(0) {
                    None => Err(TryOpError::Other(Errno::EFAULT)),
                    Some(v) if v != val => Ok(bumped),
                    Some(_) if bumped => Ok(true),
                    Some(_) => Err(TryOpError::TryAgain),
                }
            })
            .map_err(|e| match e {
                TryOpError::TryAgain => Errno::EAGAIN,
                TryOpError::WaitError(line::event::wait::WaitError::TimedOut) => Errno::ETIMEDOUT,
                TryOpError::WaitError(_) => Errno::EINTR,
                TryOpError::Other(e) => e,
            })
    }

    /// Handle syscall `futex`
    pub(crate) fn sys_futex(&self, arg: line_common_linux::FutexArgs) -> Result<usize, Errno> {
        let res = match arg {
            FutexArgs::Wake { addr, flags, count } => {
                let shared = self.futex_is_cross_process(flags);
                let Some(count) = core::num::NonZeroU32::new(count) else {
                    return Ok(0);
                };
                // Lost-wakeup investigation (sub-session 37): read the futex word's CURRENT value
                // at the moment of the wake, before waking anyone. If a wake with woken=0 shows a
                // value that looks like "the lock/condition was genuinely released" (e.g. flipped
                // to the value a waiter's `val` check would no longer match), that's consistent
                // with ordinary "no one happened to be waiting yet" -- normal on real Linux too.
                // If instead the SAME address's WAIT enter later shows the word still matches the
                // waiter's `expected_value`, but no subsequent WAKE for that exact address ever
                // appears, that points at a genuinely dropped/misdirected wake rather than benign
                // wake-on-unlock noise.
                let current_value = addr.read_at_offset::<Platform>(0);
                if shared {
                    self.global.shared_futex_wake.bump();
                }
                let woken = self.global.futex_manager.wake(
                    addr.to_platform_ptr::<Platform>(),
                    count,
                    None,
                )? as usize;
                line_util_log::debug!(
                    tid:% = self.tid.get(),
                    host_tid:% = self.global.platform.host_debug_tid(),
                    addr:% = addr.as_usize(),
                    current_value:? = current_value,
                    requested:% = count.get(),
                    woken:% = woken;
                    "futex: WAKE"
                );
                woken
            }
            FutexArgs::Wait {
                addr,
                flags,
                val,
                timeout,
            } => {
                let shared = self.futex_is_cross_process(flags);
                let timeout = timeout.read::<Platform>()?;
                // Lost-wakeup investigation (sub-session 37): log the word's value right before
                // blocking too (mirrors the WAKE side's own `current_value` log added alongside
                // this) -- lets a later pass directly compare "what a waiter expected" against
                // "what any wake anywhere ever saw", without needing a live memory-poll thread.
                let current_value = addr.read_at_offset::<Platform>(0);
                line_util_log::debug!(
                    tid:% = self.tid.get(),
                    addr:% = addr.as_usize(),
                    val:% = val,
                    current_value:? = current_value,
                    timeout:? = timeout;
                    "futex: WAIT enter"
                );
                // A wait whose expected value has FUTEX_WAITERS (0x8000_0000) set is a
                // *contended lock* handoff, not a plain condition wait: glibc/musl encode the
                // owning thread's TID in the low 30 bits. Decoding it names the thread that must
                // release before this one can run, which is the whole question in a two-waiter
                // stall -- otherwise the address alone says nothing about who is responsible.
                // A named owner that is itself parked is a deadlock; an owner that has already
                // exited is a lost handoff.
                if val & 0x8000_0000 != 0 {
                    line_util_log::debug!(
                        tid:% = self.tid.get(),
                        addr:% = addr.as_usize(),
                        owner_tid:% = val & 0x3fff_ffff,
                        raw_val:% = val;
                        "futex: WAIT on CONTENDED lock"
                    );
                }
                if shared {
                    return if self.shared_futex_wait(
                        &self.wait_cx().with_timeout(timeout),
                        addr,
                        val,
                    )? {
                        Ok(0)
                    } else {
                        Err(Errno::EAGAIN)
                    };
                }
                let res = self.global.futex_manager.wait(
                    &self.wait_cx().with_timeout(timeout),
                    addr.to_platform_ptr::<Platform>(),
                    val,
                    None,
                );
                line_util_log::debug!(
                    tid:% = self.tid.get(),
                    addr:% = addr.as_usize(),
                    res:? = res;
                    "futex: WAIT return"
                );
                res?;
                0
            }
            line_common_linux::FutexArgs::WaitBitset {
                addr,
                flags,
                val,
                timeout,
                bitmask,
            } => {
                let deadline = if let Some(timeout) = timeout.read::<Platform>()? {
                    let clock_id = if flags.contains(line_common_linux::FutexFlags::CLOCK_REALTIME)
                    {
                        line_common_linux::ClockId::RealTime
                    } else {
                        line_common_linux::ClockId::Monotonic
                    };
                    self.duration_since_epoch_to_deadline(clock_id, timeout)?
                } else {
                    None
                };
                let shared = self.futex_is_cross_process(flags);
                if shared {
                    return if self.shared_futex_wait(
                        &self.wait_cx().with_deadline(deadline),
                        addr,
                        val,
                    )? {
                        Ok(0)
                    } else {
                        Err(Errno::EAGAIN)
                    };
                }
                self.global.futex_manager.wait(
                    &self.wait_cx().with_deadline(deadline),
                    addr.to_platform_ptr::<Platform>(),
                    val,
                    core::num::NonZeroU32::new(bitmask),
                )?;
                0
            }
            line_common_linux::FutexArgs::Requeue {
                addr,
                flags,
                wake_count,
                requeue_count,
                addr2,
            } => {
                let shared = self.futex_is_cross_process(flags);
                if shared {
                    self.global.shared_futex_wake.bump();
                }
                let woken = self.global.futex_manager.requeue(
                    addr.to_platform_ptr::<Platform>(),
                    wake_count,
                    requeue_count,
                    addr2.to_platform_ptr::<Platform>(),
                    None,
                )? as usize;
                line_util_log::trace!(
                    tid:% = self.tid.get(),
                    addr:% = addr.as_usize(),
                    addr2:% = addr2.as_usize(),
                    wake_count:% = wake_count,
                    requeue_count:% = requeue_count,
                    woken:% = woken;
                    "futex: REQUEUE"
                );
                woken
            }
            line_common_linux::FutexArgs::CmpRequeue {
                addr,
                flags,
                wake_count,
                requeue_count,
                addr2,
                expected_value,
            } => {
                let shared = self.futex_is_cross_process(flags);
                if shared {
                    self.global.shared_futex_wake.bump();
                }
                let woken = self.global.futex_manager.requeue(
                    addr.to_platform_ptr::<Platform>(),
                    wake_count,
                    requeue_count,
                    addr2.to_platform_ptr::<Platform>(),
                    Some(expected_value),
                )? as usize;
                line_util_log::trace!(
                    tid:% = self.tid.get(),
                    addr:% = addr.as_usize(),
                    addr2:% = addr2.as_usize(),
                    wake_count:% = wake_count,
                    requeue_count:% = requeue_count,
                    woken:% = woken;
                    "futex: CMP_REQUEUE"
                );
                woken
            }
            // Priority-inheritance locking, implemented on the ordinary futex machinery.
            //
            // line has no thread priorities to inherit, so the "PI" part of a PI mutex has
            // nothing to do here -- what remains is an ordinary mutex whose owner is recorded in
            // the futex word, and that part is implemented faithfully. The word protocol is the
            // kernel's own: the low 30 bits hold the owner's TID, `FUTEX_WAITERS` (bit 31) marks
            // that someone is blocked on it, and zero means unlocked.
            //
            // These used to return `EOPNOTSUPP`, chosen from measurements against musl, where the
            // errno reaches `pthread_mutexattr_setprotocol` and a caller can degrade. On glibc it
            // is not negotiable: any unexpected return from a futex operation reaches
            // `futex_fatal_error()`, which prints `The futex facility returned an unexpected error
            // code` and aborts. On the debian webtop that abort killed selkies one log line after a
            // browser client's cursor had already been delivered, taking the video stream with it.
            //
            // Every word update below is a real `compare_exchange_at_offset`, not a load followed
            // by a store. That matters: guest userspace runs its own compare-exchange against this
            // same word for the uncontended fast path, so a read-then-write here would race it and
            // could lose an ownership handoff.
            FutexArgs::LockPi {
                addr,
                flags,
                timeout,
            } => {
                // `FUTEX_LOCK_PI`'s timeout is ABSOLUTE, like every futex op except plain WAIT.
                let deadline = if let Some(timeout) = timeout.read::<Platform>()? {
                    let clock_id = if flags.contains(line_common_linux::FutexFlags::CLOCK_REALTIME)
                    {
                        line_common_linux::ClockId::RealTime
                    } else {
                        line_common_linux::ClockId::Monotonic
                    };
                    self.duration_since_epoch_to_deadline(clock_id, timeout)?
                } else {
                    None
                };
                let shared = self.futex_is_cross_process(flags);
                let me = self.tid.get().cast_unsigned() & FUTEX_TID_MASK;
                loop {
                    let current = addr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
                    if current & FUTEX_TID_MASK == 0 {
                        // Free: claim it, preserving any waiters bit already set. If someone beat
                        // us to it the exchange fails and we simply look again.
                        match futex_compare_exchange::<Platform>(
                            addr,
                            current,
                            me | (current & FUTEX_WAITERS),
                        )? {
                            Ok(_) => break 0,
                            Err(_) => continue,
                        }
                    }
                    if current & FUTEX_TID_MASK == me {
                        // Already ours. A non-recursive mutex should not get here; Linux answers
                        // `EDEADLK` rather than deadlocking the caller against itself.
                        return Err(Errno::EDEADLK);
                    }
                    // Held by someone else: publish that we are waiting, then block until the
                    // owner's `UNLOCK_PI` changes the word. A failed exchange means the word moved
                    // (very likely the owner releasing it), so re-read rather than blocking on a
                    // value that is already stale.
                    let contended = current | FUTEX_WAITERS;
                    if futex_compare_exchange::<Platform>(addr, current, contended)?.is_err() {
                        continue;
                    }
                    if shared {
                        match self.shared_futex_wait(
                            &self.wait_cx().with_deadline(deadline),
                            addr,
                            contended,
                        ) {
                            Ok(_) | Err(Errno::EAGAIN) => continue,
                            Err(e) => return Err(e),
                        }
                    }
                    // A value mismatch means the word already moved on between our store and the
                    // wait; re-read and retry rather than reporting a spurious failure.
                    match self.global.futex_manager.wait(
                        &self.wait_cx().with_deadline(deadline),
                        addr.to_platform_ptr::<Platform>(),
                        contended,
                        None,
                    ) {
                        Ok(())
                        | Err(
                            line::sync::futex::FutexError::ImmediatelyWokenBecauseValueMismatch,
                        ) => {}
                        Err(e) => return Err(e.into()),
                    }
                }
            }
            FutexArgs::TrylockPi { addr, flags } => {
                self.futex_is_cross_process(flags);
                let me = self.tid.get().cast_unsigned() & FUTEX_TID_MASK;
                let current = addr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
                if current & FUTEX_TID_MASK != 0 {
                    // Held. Linux reports a failed acquisition here as `EAGAIN`.
                    return Err(Errno::EAGAIN);
                }
                // A lost exchange means someone else took it between the read and here, which for
                // a TRY is the same answer as finding it held.
                match futex_compare_exchange::<Platform>(
                    addr,
                    current,
                    me | (current & FUTEX_WAITERS),
                )? {
                    Ok(_) => 0,
                    Err(_) => return Err(Errno::EAGAIN),
                }
            }
            FutexArgs::UnlockPi { addr, flags } => {
                let shared = self.futex_is_cross_process(flags);
                let me = self.tid.get().cast_unsigned() & FUTEX_TID_MASK;
                let current = addr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
                if current & FUTEX_TID_MASK != me {
                    // Releasing a lock this thread does not hold is the caller's bug, and Linux
                    // says so rather than corrupting the word.
                    return Err(Errno::EPERM);
                }
                // Drop ownership AND the waiters bit together: a waiter woken below re-reads the
                // word and must see it free, and whichever waiter wins will set the bit again if
                // it finds the lock taken. Exchanged against the value we just read, so a waiter
                // setting `FUTEX_WAITERS` concurrently cannot have its bit erased -- the exchange
                // fails instead, and we retry against what is actually there.
                let mut current = current;
                loop {
                    match futex_compare_exchange::<Platform>(addr, current, 0)? {
                        Ok(_) => break,
                        Err(actual) => {
                            if actual & FUTEX_TID_MASK != me {
                                return Err(Errno::EPERM);
                            }
                            current = actual;
                        }
                    }
                }
                if current & FUTEX_WAITERS != 0 {
                    if shared {
                        self.global.shared_futex_wake.bump();
                    }
                    let one = core::num::NonZeroU32::new(1).unwrap();
                    let _ = self.global.futex_manager.wake(
                        addr.to_platform_ptr::<Platform>(),
                        one,
                        None,
                    );
                }
                0
            }
            _ => return Err(Errno::ENOSYS),
        };
        Ok(res)
    }
}

const MAX_VEC: usize = 4096; // limit count
const MAX_TOTAL_BYTES: usize = 256 * 1024; // size cap

/// Maximum shebang (#!) recursion depth (from Linux's `exec_binprm`)
const SHEBANG_MAX_RECURSION: u32 = 6;

/// Maximum length of a shebang line that we inspect. Matches Linux `BINPRM_BUF_SIZE`.
const SHEBANG_MAX_LINE: usize = 256;

/// Parse a `#!interpreter [optional-arg]` line from a file header buffer.
///
/// Returns `Some((interpreter, optional_arg))` when `buf` starts with `#!` and
/// contains a non-empty interpreter path. The optional argument, if present, is everything
/// between the first whitespace after the interpreter and the end of the line
/// (trimmed), treated as a single token — matching Linux kernel semantics.
/// Render this process's address space in `/proc/[pid]/maps` format.
///
/// One line per mapping:
/// `start-end perms offset dev inode path`, addresses and offset in lowercase hex, exactly as
/// `fs/proc/task_mmu.c` emits them.
///
/// # Why the trailing fields are zeros
///
/// line's `Vmem` tracks a range and its `VmFlags`; it does not track which file a range was
/// mapped from, so `offset`, `dev` and `inode` are reported as zero and no path is printed --
/// i.e. every mapping looks anonymous. That is a truthful rendering of what is known rather than
/// an invented one, and it is sufficient for the readers that made this file necessary: Rust's
/// std parses only the address ranges, to find the mapping containing the stack pointer when it
/// installs its stack-overflow SIGSEGV handler. A consumer wanting to attribute an address to a
/// shared library still cannot, and would need the loader to record file provenance per range --
/// deliberately not invented here.
///
/// The `p` in the permission field is private-vs-shared; `VM_SHARED` is reported honestly.
fn render_proc_maps<Platform: ShimPlatform>(
    pm: &line::mm::PageManager<Platform, { line::mm::linux::PAGE_SIZE }>,
) -> alloc::vec::Vec<u8> {
    use line::mm::linux::VmFlags;

    let mut out = alloc::string::String::new();
    for (range, flags) in pm.mappings() {
        let _ = core::fmt::Write::write_fmt(
            &mut out,
            format_args!(
                "{:x}-{:x} {}{}{}{} 00000000 00:00 0
",
                range.start,
                range.end,
                if flags.contains(VmFlags::VM_READ) {
                    "r"
                } else {
                    "-"
                },
                if flags.contains(VmFlags::VM_WRITE) {
                    "w"
                } else {
                    "-"
                },
                if flags.contains(VmFlags::VM_EXEC) {
                    "x"
                } else {
                    "-"
                },
                if flags.contains(VmFlags::VM_SHARED) {
                    "s"
                } else {
                    "p"
                },
            ),
        );
    }
    out.into_bytes()
}

/// Real `/proc/[pid]/statm`: the seven page counts over THIS process's page manager -- the same
/// source [`render_proc_maps`] reads, so the two can never disagree.
///
/// `resident` counts only mappings with an access bit, which is what excludes `PROT_NONE`
/// reservations (address space held, no pages behind them); `shared` is `VM_SHARED` mappings,
/// `text` the executable ones and `data` the writable non-executable ones. `lib` and `dt` stay 0
/// as they do on every modern kernel.
fn render_proc_statm<Platform: ShimPlatform>(
    pm: &line::mm::PageManager<Platform, { line::mm::linux::PAGE_SIZE }>,
) -> alloc::vec::Vec<u8> {
    use line::mm::linux::VmFlags;

    let mut size = 0usize;
    let mut resident = 0usize;
    let mut shared = 0usize;
    let mut text = 0usize;
    let mut data = 0usize;
    for (range, flags) in pm.mappings() {
        let pages = range.end.saturating_sub(range.start) / line::mm::linux::PAGE_SIZE;
        size += pages;
        if flags.contains(VmFlags::VM_READ)
            || flags.contains(VmFlags::VM_WRITE)
            || flags.contains(VmFlags::VM_EXEC)
        {
            resident += pages;
        }
        if flags.contains(VmFlags::VM_SHARED) {
            shared += pages;
        }
        if flags.contains(VmFlags::VM_EXEC) {
            text += pages;
        } else if flags.contains(VmFlags::VM_WRITE) {
            data += pages;
        }
    }
    alloc::format!("{size} {resident} {shared} {text} 0 {data} 0\n").into_bytes()
}

fn parse_shebang(buf: &[u8]) -> Option<(&str, Option<&str>)> {
    if buf.len() < 2 || buf[0] != b'#' || buf[1] != b'!' {
        return None;
    }
    let line_end = buf[2..]
        .iter()
        .position(|&b| b == b'\n')
        .map_or(buf.len(), |p| p + 2);
    let line = core::str::from_utf8(&buf[2..line_end]).ok()?;
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    match line.find([' ', '\t']) {
        Some(i) => {
            let arg = line[i..].trim();
            Some((&line[..i], if arg.is_empty() { None } else { Some(arg) }))
        }
        None => Some((line, None)),
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    /// Resolve shebang (`#!`) chains for the given path and argv if the file starts with a shebang line.
    /// Otherwise, returns the original path and argv.
    pub(crate) fn resolve_shebang(
        &self,
        mut path: alloc::string::String,
        mut argv: alloc::vec::Vec<alloc::ffi::CString>,
    ) -> Result<(alloc::string::String, alloc::vec::Vec<alloc::ffi::CString>), Errno> {
        for _ in 0..SHEBANG_MAX_RECURSION {
            let full_path = self.resolve_path(&path)?;
            line_util_log::debug!(
                path:% = full_path.to_string_lossy();
                "DIAG resolve_shebang: about to open"
            );
            let open_result =
                self.do_open(full_path, line::fs::OFlags::RDONLY, line::fs::Mode::empty());
            line_util_log::debug!(
                result:? = open_result.as_ref().map(|_| ());
                "DIAG resolve_shebang: open result"
            );
            let file = open_result?;
            let mut header = [0u8; SHEBANG_MAX_LINE];
            let files = self.files.borrow();
            let n = match files.fs.read(&file, &mut header, Some(0)) {
                Ok(n) => n,
                Err(e) => {
                    let _ = files.fs.close(&file);
                    return Err(Errno::from(e));
                }
            };
            let _ = files.fs.close(&file);

            match parse_shebang(&header[..n]) {
                Some((interp, opt_arg)) => {
                    let mut new_argv = alloc::vec::Vec::new();
                    new_argv.push(alloc::ffi::CString::new(interp).map_err(|_| Errno::EINVAL)?);
                    if let Some(arg) = opt_arg {
                        new_argv.push(alloc::ffi::CString::new(arg).map_err(|_| Errno::EINVAL)?);
                    }
                    new_argv
                        .push(alloc::ffi::CString::new(path.as_str()).map_err(|_| Errno::EINVAL)?);
                    if argv.len() > 1 {
                        new_argv.extend_from_slice(&argv[1..]);
                    }
                    path = alloc::string::String::from(interp);
                    argv = new_argv;
                }
                None => return Ok((path, argv)),
            }
        }
        Err(Errno::ELOOP)
    }

    /// Handle syscall `execve`.
    pub(crate) fn sys_execve(
        &self,
        pathname: UserPtr<core::ffi::c_char>,
        argv: UserPtr<UserPtr<core::ffi::c_char>>,
        envp: UserPtr<UserPtr<core::ffi::c_char>>,
        ctx: &mut line_common_linux::PtRegs,
    ) -> Result<usize, Errno> {
        // Translates `ptr`'s address into the destination address space if it is still a
        // stale, pre-`fork()` (source-range) value -- the array-of-pointers shape of `argv`/
        // `envp` is exactly the case `fork_verify`'s single-step healing (in
        // `line_platform_windows_userland::fork_verify`) cannot reach: that mechanism only
        // ever observes GUEST CPU instructions as they execute (decoded via `iced-x86` while
        // `EFLAGS.TF` is armed), and heals a memory slot only once some guest instruction
        // actually reads through it. Nothing in `dash`/`bash`'s own compiled code walks
        // `environ`'s INDIVIDUAL entries before calling `execve` -- the libc wrapper just loads
        // `environ`'s own address into a syscall argument register and traps straight to the
        // kernel (here: this shim). This function's own `copy_vector` is therefore the FIRST and
        // ONLY code that ever dereferences each entry, and it runs as ordinary host Rust code
        // with `TF` cleared (`fork_verify`'s own doc comment: the syscall trampoline clears `TF`
        // before any host instruction runs) -- so a `putenv`/`setenv`-rebuilt `environ` array
        // (e.g. a shell's `export FOO=bar` right before this `fork()`+`execve()`, which glibc
        // implements by `malloc`ing a brand-new array+string that no guest instruction has read
        // back since) reaches here holding entries that were copied byte-for-byte by
        // `PageManager::duplicate` but never address-translated, and a raw, untranslated read
        // through them silently lands in the STILL-LIVE, STILL-MAPPED parent's own memory
        // (thread-based `fork()` shares one Windows process address space, so a stale source
        // address never faults -- see `AddressRelocations::is_in_source`'s doc comment) instead
        // of erroring: the exact live-confirmed root cause of `DISPLAY=:1`, `export`ed
        // immediately before the fork that execs `xfce4-session`, reading back empty.
        //
        // This mirrors `fork_verify`'s own case (3) (heal a slot's stale stored pointer on read)
        // but applied explicitly to the one well-understood, fully-bounded pointer shape this
        // syscall's ABI guarantees (`argv`/`envp`/`pathname` are pointers, and array entries are
        // themselves pointers, nothing else) -- not the blind, unbounded "guess whether an
        // arbitrary syscall argument might be a pointer" attempt this module's own history
        // (`fork_verify.rs`'s doc comment) already tried and reverted for making things worse.
        fn heal<T>(
            ptr: UserPtr<T>,
            relocations: Option<&line::mm::AddressRelocations>,
        ) -> UserPtr<T> {
            let addr = ptr.as_usize();
            if addr == 0 {
                return ptr;
            }
            match relocations {
                Some(r) if r.is_in_source(addr) => match r.translate(addr) {
                    Some(translated) => UserPtr::from_usize(translated),
                    None => ptr,
                },
                _ => ptr,
            }
        }

        fn copy_vector<Platform: ShimPlatform>(
            mut base: UserPtr<UserPtr<core::ffi::c_char>>,
            which: &str,
            relocations: Option<&line::mm::AddressRelocations>,
        ) -> Result<alloc::vec::Vec<alloc::ffi::CString>, Errno> {
            let mut out = alloc::vec::Vec::new();
            let mut total = 0usize;
            for _ in 0..MAX_VEC {
                base = heal(base, relocations);
                let p: UserPtr<core::ffi::c_char> = {
                    // read pointer-sized entries
                    match base.read_at_offset::<Platform>(0) {
                        Some(ptr) => ptr,
                        None => return Err(Errno::EFAULT),
                    }
                };
                if p.as_usize() == 0 {
                    break;
                }
                let p = heal(p, relocations);
                let Some(cs) = p.to_cstring::<Platform>() else {
                    return Err(Errno::EFAULT);
                };
                total += cs.as_bytes().len() + 1;
                if total > MAX_TOTAL_BYTES {
                    return Err(Errno::E2BIG);
                }
                line_util_log::trace!(
                    which = which,
                    idx:% = out.len(),
                    ptr:% = p.as_usize(),
                    len:% = cs.as_bytes().len(),
                    bytes:? = cs.as_bytes();
                    "execve: copied argv/envp entry"
                );
                out.push(cs);
                // advance to next pointer
                base = UserPtr::from_usize(base.as_usize() + core::mem::size_of::<usize>());
            }
            Ok(out)
        }

        // Captured BEFORE `end_fork_child_verification()` below -- that call clears
        // `tls.fork_verify` (`fork_verify::end()`), which is the SAME map
        // `current_thread_fork_relocations()` reads; calling it first would silently throw away
        // the one piece of information `heal()` above needs, for a thread that is (by far) the
        // most likely to actually be carrying stale `argv`/`envp` pointers -- one that just
        // forked. `None` here (the overwhelmingly common case: an ordinary `execve` with no
        // fork() in this thread's very recent past) makes `heal()` above a pure no-op, so this
        // costs nothing on the normal path.
        let fork_relocations = self.global.platform.current_thread_fork_relocations();

        // Copy pathname
        let pathname = heal(pathname, fork_relocations.as_deref());
        let Some(path_cstr) = pathname.to_cstring::<Platform>() else {
            return Err(Errno::EFAULT);
        };
        let path = path_cstr.to_str().map_err(|_| Errno::ENOENT)?;

        line_util_log::debug!(
            tid:% = self.tid.get(), host_tid:% = self.global.platform.host_debug_tid(), path:% = path;
            "sys_execve: entry"
        );

        // Process-timeline diagnostic (advisor-db spec item 3): one line per guest `execve`.
        // Deliberately logged here (path resolved, before the point-of-no-return teardown
        // below) rather than after `load_program` succeeds, so a process that dies mid-exec
        // still leaves a timeline entry showing what it was trying to become.
        //
        // 74th pass: moved off plain `debug!` (this module's own implicit target,
        // `line_shim_linux::syscalls::process`, shared with ~70 unrelated debug!/trace!
        // sites in this file) onto its own dedicated `line_diag::process_timeline`
        // target -- see `sys_exit`'s sibling comment near the top of this file (clone site)
        // for the full 73rd/74th-pass rationale and the commit-`3042980` history of why this
        // was demoted from `error!` in the first place and must not simply go back to it.
        line_util_log::__private::tracing::event!(
            target: "line_diag::process_timeline",
            line_util_log::__private::tracing::Level::DEBUG,
            pid = %self.pid.get(),
            ppid = %self.ppid.get(),
            comm = ?self.comm.get(),
            argv0 = %path,
            host_pid = %self.global.platform.current_host_pid(),
            "DIAG_TIMELINE execve"
        );
        crate::diag::record_process(
            self.pid.get(),
            self.ppid.get(),
            &alloc::string::String::from_utf8_lossy(path.as_bytes()),
        );

        // Copy argv and envp vectors
        let argv_vec = if argv.as_usize() == 0 {
            alloc::vec::Vec::new()
        } else {
            copy_vector::<Platform>(argv, "argv", fork_relocations.as_deref())?
        };
        let envp_vec = if envp.as_usize() == 0 {
            alloc::vec::Vec::new()
        } else {
            copy_vector::<Platform>(envp, "envp", fork_relocations.as_deref())?
        };

        line_util_log::__private::tracing::event!(
            target: "line_diag::process_timeline",
            line_util_log::__private::tracing::Level::DEBUG,
            pid = %self.pid.get(),
            args = %argv_vec
                .iter()
                .skip(1)
                .map(|arg| {
                    let text = arg.to_string_lossy();
                    text.chars().take(60).collect::<alloc::string::String>()
                })
                .collect::<alloc::vec::Vec<_>>()
                .join(" "),
            "DIAG_TIMELINE execve args"
        );

        // One-off diagnostic (113th pass, line-main): xfce4-session prints "Cannot open
        // display: ." and exits(1) immediately after execve on the cross-process-fork path, and
        // this crate's own copy_vector doc comment already records a live-confirmed prior
        // instance of exactly this symptom (a stale, untranslated envp entry on the OLD
        // thread-based eager-duplicate path). This checks whether the SAME symptom -- envp
        // reaching here already wrong -- recurs for the CURRENT cross-process/vfork paths, or
        // whether the corruption (if any) happens later, closer to the observed exit. Fires only
        // for this one path name, straight to stderr, zero cost for every other execve.
        if path.ends_with("xfce4-session") {
            let comm_bytes = self.comm.get();
            crate::diag::emit_timeline_line(
                self.global.platform,
                &alloc::format!(
                    "[diag-xfce4session-envp] pid={} fork_relocations={} envp_count={} \
                     display_entry={:?}",
                    self.pid.get(),
                    fork_relocations.is_some(),
                    envp_vec.len(),
                    envp_vec
                        .iter()
                        .find(|e| e.as_bytes().starts_with(b"DISPLAY="))
                        .map(|e| alloc::string::String::from_utf8_lossy(e.as_bytes()).into_owned()),
                ),
            );
            let _ = comm_bytes;
        }

        let (path, argv_vec) = self.resolve_shebang(alloc::string::String::from(path), argv_vec)?;
        let path = {
            let own_exe = alloc::format!("/proc/{}/exe", self.pid.get());
            if path == "/proc/self/exe" || path == own_exe {
                self.global
                    .proc_self_info
                    .read()
                    .portable_snapshot(self.pid.get())
                    .map(|info| info.exe_path)
                    .filter(|exe| !exe.is_empty())
                    .unwrap_or(path)
            } else {
                path
            }
        };
        let path = self
            .resolve_path(path.as_str())
            .ok()
            .and_then(|c| c.into_string().ok())
            .map(|p| {
                let mut parts: alloc::vec::Vec<&str> = alloc::vec::Vec::new();
                for comp in p.split('/') {
                    match comp {
                        "" | "." => {}
                        ".." => {
                            parts.pop();
                        }
                        c => parts.push(c),
                    }
                }
                alloc::format!("/{}", parts.join("/"))
            })
            .unwrap_or(path);

        let loader = crate::loader::elf::ElfLoader::new(self, &path)?;

        // After this point, the old program is torn down and failures must terminate the process.

        // Kill all the other threads in this process and wait for them to exit.
        if !self.kill_other_threads() {
            // Another thread is already in the process of execve. This thread
            // will exit; return any error code.
            return Err(Errno::EBUSY);
        }

        // Only now, past the point of no return, may post-fork verification and lazy-fork-commit
        // servicing be disarmed: every earlier `return Err` above resumes the OLD program, which
        // still needs both (an early disarm made a failed `execve` -- e.g. `EFAULT` from
        // `copy_vector` reading a not-yet-serviced lazy page -- SIGSEGV on its next heap access).
        self.global.platform.end_fork_child_verification();

        // If this process is still a `CLONE_VFORK` child sharing its address space with a live,
        // suspended parent (see `Process::detach_pm_for_vfork_execve`'s doc comment), detach it
        // onto a brand-new, empty `PageManager` FIRST -- strictly before `release_memory` below
        // or any of the new ELF's own mapping calls, both of which must never be allowed to touch
        // the parent's live memory. The old, still-shared `Arc` is simply dropped here: the
        // parent holds its own independent clone via its own `Process.pm`, unaffected by this
        // swap, and nothing else in this now-execve'ing child needs the old address space's
        // contents (real vfork's own POSIX contract already requires the child not to rely on
        // anything it wrote there surviving past this point).
        let _ = self.process().detach_pm_for_vfork_execve(&self.global.line);

        // Close CLOEXEC descriptors
        self.close_on_exec();

        // unmmap all memory mappings and reset brk
        if let Some(robust_list) = self.thread.borrow().robust_list.take() {
            let _ = self.wake_robust_list(robust_list);
        }
        self.thread.borrow().clear_child_tid.set(None);

        self.signals.borrow().reset_for_exec();

        // Don't release reserved/foreign-host-placeholder mappings (bare `VmFlags::empty()`,
        // from `Vmem::new_excluding`) -- but DO release this process's own leaked fork-group
        // padding (`VM_OWN_FORK_PADDING`, from `Vmem::duplicate`): real, committed memory that
        // belongs to no live guest mapping, previously indistinguishable from foreign host state
        // by `VmFlags::empty()` alone. See `VM_OWN_FORK_PADDING`'s own doc comment for the full
        // history -- this was the confirmed root cause of the long-standing fork()+execve()
        // mallocng `.meta=0` crash.
        // See `prepare_for_exit`'s identical `release` closure (this function's sibling caller of
        // `release_memory`) for why `VM_FOREIGN_LIVE_NEVER_REPLACE` must ALSO be excluded here --
        // this call site is in fact the one that reaches it first: `detach_pm_for_vfork_execve`
        // just above already swapped `self.process().pm()` to the fresh, placeholder-seeded
        // `PageManager` this closure now runs against.
        let release = |_r: Range<usize>, vm: VmFlags| {
            (!vm.is_empty() || vm.contains(VmFlags::VM_OWN_FORK_PADDING))
                && !vm.contains(VmFlags::VM_FOREIGN_LIVE_NEVER_REPLACE)
        };
        if let Err(e) = unsafe { self.process().pm().release_memory(release) } {
            // Real Linux `munmap()` failing is a recoverable per-call error, never a process
            // abort -- and by this point in `execve` teardown (CLOEXEC fds already closed, robust
            // list already woken) we are already past the point of no return for the OLD program
            // image, matching the identical `load_program` failure case just below: terminate the
            // guest process with `SIGSEGV` via `exit_group` instead of panicking the whole host
            // runner thread over what is fundamentally a guest-side resource/bookkeeping failure.
            line_util_log::warn!(
                tid:% = self.tid.get(), error:? = e;
                "sys_execve: failed to release old memory mappings after point of no return, killing process with SIGSEGV"
            );
            self.exit_group(ExitStatus::Signal(
                line_common_linux::signal::Signal::SIGSEGV,
            ));
            {
                self.process().signal_vfork_done();
                self.signal_native_vfork_gate();
            }
            return Ok(0);
        }

        // The guest's TLS register is cleared as part of `execve` teardown. The value written is
        // the fixed `0` (nothing the guest asked for can make the platform refuse it), so a failure
        // here is host-side -- and by this point we are past the point of no return for the OLD
        // program image, so it degrades exactly like this function's other late failures (warn +
        // SIGSEGV) rather than panicking the host runner.
        #[cfg(target_arch = "x86_64")]
        let clear_tls = self
            .global
            .platform
            .set_arch_specific_register(&ArchSpecificRegister::FsBase, 0);
        #[cfg(target_arch = "aarch64")]
        let clear_tls = self
            .global
            .platform
            .set_arch_specific_register(&ArchSpecificRegister::TpidrEl0, 0);
        if let Err(e) = clear_tls {
            line_util_log::warn!(
                tid:% = self.tid.get(), error:? = e;
                "sys_execve: failed to clear guest TLS after point of no return, killing process with SIGSEGV"
            );
            self.exit_group(ExitStatus::Signal(
                line_common_linux::signal::Signal::SIGSEGV,
            ));
            {
                self.process().signal_vfork_done();
                self.signal_native_vfork_gate();
            }
            return Ok(0);
        }

        // Cloned BEFORE the call (cheap -- small `Vec<CString>`s), solely for the collision
        // hand-off below: `load_program` takes both by value, and they are needed again, intact,
        // only on the rare failure path that follows.
        let argv_for_collision_retry = argv_vec.clone();
        let envp_for_collision_retry = envp_vec.clone();

        if let Err(e) = self.load_program(loader, argv_vec, envp_vec) {
            // `EEXIST` at this specific point is, in practice, exactly one thing: a fixed-address
            // (`ET_EXEC`) ELF whose linked load address collides with a still-live guest
            // process's own memory, unsolvable within this one shared host address space (see
            // `ForkChildVerificationProvider::spawn_exec_collision_child`'s doc comment for the
            // full reasoning). Real Linux's own `execve()` guarantees a fresh address space every
            // time; give the platform one chance to actually honour that guarantee -- on a real
            // `fork()` host this situation cannot occur at all, and the default (`None`) makes
            // this branch a no-op there.
            if matches!(
                e,
                crate::loader::elf::ElfLoaderError::LoadError(
                    line_common_linux::loader::ElfLoadError::Map(Errno::EEXIST)
                )
            ) && let Some(result) = self.global.platform.spawn_exec_collision_child(
                &path,
                &argv_for_collision_retry,
                &envp_for_collision_retry,
            ) {
                line_util_log::warn!(
                    tid:% = self.tid.get(), path:% = path, raw_status:% = result.raw_status;
                    "sys_execve: load_program hit a fixed-address collision, but a fresh process \
                     loaded the image instead -- adopting its exit status"
                );
                // The other half of writable-layer continuity -- see `ExecCollisionChildResult`'s
                // own doc comment. This IS the continuing guest process (unlike a cross-process
                // FORK child, there is no separate identity to `wait4` later), so the import
                // happens right here, before `exit_group`, exactly where a real `execve()`'s own
                // filesystem effects would already be visible.
                if let Some(tar_bytes) = &result.exported_writable_layer {
                    let fs = self.files.borrow().fs.clone();
                    if let Err(e) = line::fs::import::import_all(&*fs, tar_bytes) {
                        line_util_log::warn!(
                            tid:% = self.tid.get(), error:? = e;
                            "sys_execve: failed to import the collision child's exported writable layer"
                        );
                    }
                }
                self.exit_group(ExitStatus::Exit(
                    result.raw_status.clamp(0, 255).to_le_bytes()[0].cast_signed(),
                ));
                {
                    self.process().signal_vfork_done();
                    self.signal_native_vfork_gate();
                }
                return Ok(0);
            }
            // The old program image is already torn down (memory released, other threads killed,
            // TLS cleared above) -- there is no program left to return an errno to, matching real
            // Linux's own `execve`: once the kernel has committed to replacing the address space,
            // a late failure (e.g. this specific case, confirmed live: `ENOMEM` mapping a large
            // ELF's segments, as seen loading Alpine's ~42MB `cc1`) delivers `SIGSEGV` to the
            // process rather than returning an error to a caller that no longer has code mapped to
            // return to. Terminate the guest process the same way `sys_exit_group` does, rather
            // than panicking the host runner thread (the prior `.expect()` here) -- a guest-side
            // resource failure must stay a guest-side event, never take down the whole runner.
            line_util_log::warn!(
                tid:% = self.tid.get(), path:% = path, error:? = e;
                "sys_execve: load_program failed after point of no return, killing process with SIGSEGV"
            );
            self.exit_group(ExitStatus::Signal(
                line_common_linux::signal::Signal::SIGSEGV,
            ));
            // If this was a vfork child, the parent is still suspended waiting for this signal
            // (see `signal_vfork_done`'s call below on the success path, and its own doc comment)
            // -- a real vfork parent resumes once the child execs OR exits, not only on success, so
            // it must still be woken here or it would hang forever behind a child that can never
            // finish setting up a new program to eventually reach the success-path wake. This
            // thread itself is already marked exiting (via `exit_group` above) and will unwind to
            // `prepare_for_exit` the next time the syscall dispatch loop observes `is_exiting()`,
            // matching every other in-guest process-termination path in this module (see
            // `exit_thread`'s doc comment) -- no register/stack setup for a new program is needed
            // or possible, since there is no new program.
            {
                self.process().signal_vfork_done();
                self.signal_native_vfork_gate();
            }
            return Ok(0);
        }

        self.init_thread_context(ctx);

        // If this process was created via `vfork()`, this is the point its POSIX-mandated
        // parent suspension ends (see `Process::wait_for_vfork_done`'s doc comment). A no-op for
        // a plain `fork()`ed or never-vforked process. Deliberately AFTER `init_thread_context`:
        // this wakes the suspended vfork parent, whose thread resumes concurrently on its own
        // real OS thread from that point on, so everything this thread still needs to set up for
        // ITSELF (finishing the new program's initial register/stack state) must be done first.
        // Confirmed live (`LINE_LOG=warn` progress markers): with the old ordering, a SECOND
        // (nested) vfork's exec -- e.g. `gcc` (itself a vfork child of a shell/`posix_spawn`
        // caller) vforking `cc1` -- silently died between `signal_vfork_done()` and
        // `init_thread_context()`, never reaching the final "returning from sys_execve" point,
        // because waking the suspended grandparent let it resume concurrently on its own real OS
        // thread while this thread's own new-program register/stack state was still mid-setup.
        {
            self.process().signal_vfork_done();
            self.signal_native_vfork_gate();
        }
        Ok(0)
    }

    /// Loads the specified program into the process's address space and prepares the thread
    /// to start executing it.
    ///
    /// See also [`render_proc_maps`], installed here as this process's `/proc/self/maps` source.
    pub(crate) fn load_program(
        &self,
        mut loader: crate::loader::elf::ElfLoader<'_, Platform, FS>,
        argv: Vec<alloc::ffi::CString>,
        envp: Vec<alloc::ffi::CString>,
    ) -> Result<(), crate::loader::elf::ElfLoaderError> {
        // Snapshot for `/proc/self/*` synthesis (see `line::fs::procfs::ProcSelf`'s doc
        // comment) BEFORE `loader.load` consumes `argv`/`envp` below -- real Linux updates
        // `/proc/[pid]/{cmdline,environ,exe}` at exactly this point in `execve`, so this mirrors
        // that ordering (a crash during `load` below leaves the OLD process's `/proc/self`
        // state, matching how a real kernel's `execve` never partially commits these either).
        {
            let mut cmdline = alloc::vec::Vec::new();
            for arg in &argv {
                cmdline.extend_from_slice(arg.as_bytes_with_nul());
            }
            let mut environ = alloc::vec::Vec::new();
            for var in &envp {
                environ.extend_from_slice(var.as_bytes_with_nul());
            }
            let comm = alloc::string::String::from_utf8_lossy(loader.comm()).into_owned();
            // Keyed by THIS process's pid, not written over a single global cell. See
            // `line::fs::procfs::ProcSelfTable`'s doc comment: the cell meant every other
            // live process read this one's `exe`/`cmdline`/`auxv`/`maps` as its own.
            self.global.platform.set_process_guest_pid(self.pid.get());
            self.global.proc_self_info.write().set(
                self.pid.get(),
                line::fs::procfs::ProcSelfInfo {
                    exe_path: alloc::string::String::from(loader.path()),
                    cmdline,
                    environ,
                    pid: self.pid.get(),
                    comm,
                    // Both filled in below: the complete auxiliary vector does not exist until
                    // `load` has placed the image and written the stack, and the maps renderer is
                    // installed against this process's page manager once it exists.
                    auxv: alloc::vec::Vec::new(),
                    maps: None,
                    tids: None,
                    fds: None,
                    statm: None,
                    ppid: self.ppid.get(),
                    no_new_privs: false,
                    seccomp_mode: 0,
                },
            );
            // `execve` keeps the thread group's seccomp mode and `no_new_privs` (both survive on
            // real Linux), so the fresh `/proc/self` entry is re-stamped from the live state
            // rather than left at the defaults just written.
            self.publish_proc_seccomp();
        }

        // A live `/proc/self/maps` renderer over THIS process's page manager. Installed here
        // rather than at mount time because the memory manager is per-process and only exists
        // once the process does; `pm()` hands back an `Arc`, so the closure keeps the mapping
        // table alive and always reports the CURRENT layout rather than a snapshot.
        {
            let pm = self.process().pm();
            let statm_pm = pm.clone();
            self.global
                .proc_self_info
                .write()
                .with_mut(self.pid.get(), |info| {
                    info.maps = Some(alloc::sync::Arc::new(move || render_proc_maps(&pm)));
                    info.statm = Some(alloc::sync::Arc::new(move || render_proc_statm(&statm_pm)));
                });
            self.install_proc_live_views();
        }

        let load_info = loader.load(argv, envp, self.init_auxv())?;
        if self.global.platform.env_flag("LINE_DIAG_FAULT") {
            // Where this image landed (`AT_ENTRY`), so a fault's absolute `rip` can be turned
            // into a file offset: offset = rip - AT_ENTRY + e_entry.
            let (auxv_entries, _) = load_info.auxv.as_chunks::<16>();
            let at_entry = auxv_entries
                .iter()
                .find(|c| usize::from_ne_bytes(c[..8].try_into().unwrap_or([0; 8])) == 9)
                .map(|c| usize::from_ne_bytes(c[8..16].try_into().unwrap_or([0; 8])));
            crate::diag::emit_timeline_line(
                self.global.platform,
                &alloc::format!(
                    "[diag-exec] pid={} at_entry={:#x} path={}",
                    self.pid.get(),
                    at_entry.unwrap_or(0),
                    loader.path()
                ),
            );
        }
        // Completes the snapshot above. Deliberately after `load`, because the full auxiliary
        // vector does not exist until the image has been placed (`AT_PHDR`/`AT_ENTRY`/`AT_BASE`)
        // and the stack written (`AT_RANDOM`), and deliberately not reconstructed here -- these
        // are the very bytes `load` wrote to the initial stack.
        self.global
            .proc_self_info
            .write()
            .with_mut(self.pid.get(), |info| info.auxv.clone_from(&load_info.auxv));

        // `comm`/`cmdline` are final now, so publish them for every OTHER host process: under
        // `LINE_PROCESS_FORK=1` this pid's `/proc` entry is read from processes that have no
        // `ProcSelfTable` row for it at all.
        self.xproc_publish_identity(self.pid.get(), self.ppid.get());

        self.set_task_comm(loader.comm());

        self.thread
            .borrow()
            .init_state
            .set(ThreadInitState::NewProcess(load_info));
        Ok(())
    }

    pub(crate) fn handle_init_request(&self, ctx: &mut line_common_linux::PtRegs) {
        self.init_thread_context(ctx);
        // Attach the thread handle so that the thread can be interrupted.
        self.thread
            .borrow()
            .remote
            .handle
            .set(Box::new(self.wait_state.thread_handle()))
            .ok();
    }

    /// Initialize the thread context for a new process or thread, and perform any
    /// other initial setup required.
    fn init_thread_context(&self, ctx: &mut line_common_linux::PtRegs) {
        match self.thread.borrow().init_state.take() {
            ThreadInitState::None => {}
            ThreadInitState::NewProcess(load_info) => {
                #[cfg(target_arch = "x86_64")]
                {
                    *ctx = line_common_linux::PtRegs {
                        r15: 0,
                        r14: 0,
                        r13: 0,
                        r12: 0,
                        rbp: 0,
                        rbx: 0,
                        r11: 0,
                        r10: 0,
                        r9: 0,
                        r8: 0,
                        rax: 0,
                        rcx: 0,
                        rdx: 0,
                        rsi: 0,
                        rdi: 0,
                        orig_rax: 0,
                        rip: load_info.entry_point,
                        cs: 0x33, // __USER_CS
                        eflags: 0,
                        rsp: load_info.user_stack_top,
                        ss: 0x2b, // __USER_DS
                    };
                }
                #[cfg(target_arch = "aarch64")]
                {
                    *ctx = line_common_linux::PtRegs {
                        regs: [0; line_common_linux::AARCH64_GENERAL_REGISTER_COUNT],
                        sp: load_info.user_stack_top,
                        pc: load_info.entry_point,
                        pstate: 0,
                        orig_x0: 0,
                        // No syscall is in flight on entry -- real Linux's own
                        // `pt_regs.syscallno` sentinel for this, matched here so
                        // a value of `0` is never misread as a trapped syscall
                        // #0.
                        syscallno: -1,
                        unused2: 0,
                    };
                }
            }
            ThreadInitState::NewThread {
                tls,
                stack,
                set_child_tid,
            } => {
                // Set the stack and the return value from clone().
                #[cfg(target_arch = "x86_64")]
                {
                    if let Some(stack) = stack {
                        ctx.rsp = stack;
                    }
                    ctx.rax = 0;
                }
                #[cfg(target_arch = "aarch64")]
                {
                    if let Some(stack) = stack {
                        ctx.sp = stack;
                    }
                    ctx.regs[0] = 0;
                }

                // Set the TLS for the new thread.
                if let Some(tls) = tls {
                    // A guest-supplied TLS base this platform refuses is already rejected back
                    // in `sys_clone` (which answers EPERM, exactly as Linux does) BEFORE this
                    // thread is ever spawned, so a rejection here is a host-side failure, not a
                    // guest-reachable one -- and it must never panic the host runner (the host
                    // process IS the whole guest session). This thread has not executed a single
                    // guest instruction yet, so marking it exiting is enough: `prepare_to_run_guest`
                    // (see `enter_shim`) then answers `ContinueOperation::Terminate`, and only
                    // THIS thread dies instead of the whole session.
                    #[cfg(target_arch = "x86_64")]
                    let set_tls = self.sys_arch_prctl(ArchPrctlArg::SetFs(tls.as_usize()));
                    #[cfg(target_arch = "aarch64")]
                    let set_tls = self
                        .global
                        .platform
                        .set_arch_specific_register(&ArchSpecificRegister::TpidrEl0, tls.as_usize())
                        .map_err(|_| Errno::EINVAL);
                    if let Err(e) = set_tls {
                        line_util_log::warn!(
                            tid:% = self.tid.get(), error:? = e;
                            "init_thread_context: could not set the new thread's TLS, terminating it"
                        );
                        self.exit_thread(0);
                        return;
                    }
                }

                if let Some(child_tid_ptr) = set_child_tid {
                    // Set the child TID if requested -- as THIS task's `gettid()` reports it, which
                    // is the value a caller compares against (`CLONE_CHILD_SETTID` is how
                    // `pthread_create` learns its own new thread's id).
                    let _ = child_tid_ptr.write_at_offset::<Platform>(0, self.guest_tid());
                }

                // Diagnostic logging (pthread_create/clone stall investigation, sub-session 36),
                // kept landed: narrow, targeted logging on the new thread's own execution path --
                // runs ON the newly
                // spawned OS thread itself, right before its very first guest instruction ever
                // executes (this is the tail of `init_thread_context`'s `NewThread` arm, called
                // from `init_handler` -> `handle_init_request`). Confirms (a) whether the new
                // thread's `init_thread_context` is even reached at all for a given clone(), (b)
                // whether `ctx.rip`/`ctx.rsp` look like sane guest addresses at that moment, and
                // (c) whether the guest's own newly-set-up stack memory (mmap'd by musl's
                // `pthread_create` BEFORE calling `clone()`, so it must already be fully committed
                // and readable here) is genuinely readable from the host side right now -- a
                // read-only probe, never a write, so it cannot itself corrupt anything. Cheap
                // (single log line + single guest-memory read per clone()), unlike
                // `LINE_DIAG_FATALDUMP`/`LINE_VEH_TRACE`'s full step-trace/fork_verify
                // overhead, so safe to leave on for a full end-to-end XFCE repro.
                #[cfg(target_arch = "x86_64")]
                {
                    let stack_probe = stack.map(|sp| {
                        UserPtr::<u64>::from_usize(sp)
                            .read_at_offset::<Platform>(0)
                            .is_some()
                    });
                    line_util_log::debug!(
                        tid:% = self.tid.get(),
                        host_tid:% = self.global.platform.host_debug_tid(),
                        rip:% = alloc::format!("{:#x}", ctx.rip),
                        rsp:% = alloc::format!("{:#x}", ctx.rsp),
                        tls:? = tls.map(|t| t.as_usize()),
                        stack_readable:? = stack_probe;
                        "clone/NewThread: init_thread_context reached"
                    );
                }
            }
            ThreadInitState::ForkedChild(mut parent_ctx, fs_base, relocations, set_child_tid) => {
                #[cfg(target_arch = "x86_64")]
                {
                    parent_ctx.rax = 0;
                    self.sys_arch_prctl(ArchPrctlArg::SetFs(fs_base)).unwrap();
                    // 94th pass (FS_BASE-clear-under-vfork investigation, `LINE_DIAG_FS_BASE_
                    // REPAIR`'s sibling coverage for the shim side): records, once per forked/
                    // vforked child, on the CHILD's own brand-new host thread, immediately after
                    // this thread's FS_BASE has just been established -- the value set and this
                    // thread's real host tid, so a later `[diag-fs-base-repair] ... saved==0`
                    // line from the platform crate can be correlated back to "was this thread's
                    // FS_BASE ever actually initialized, and to what". Cheap (once per clone, not
                    // a hot path), always logged at debug level (no new gate needed -- ordinary
                    // `LINE_LOG=line_shim_linux=debug` already covers it).
                    line_util_log::debug!(
                        tid:% = self.tid.get(),
                        host_tid:% = self.global.platform.host_debug_tid(),
                        fs_base:% = alloc::format!("{fs_base:#x}"),
                        readback:% = alloc::format!(
                            "{:#x}",
                            self.global
                                .platform
                                .get_arch_specific_register(&ArchSpecificRegister::FsBase)
                                .unwrap_or(usize::MAX)
                        );
                        "clone/ForkedChild: child FS_BASE established"
                    );
                }
                #[cfg(target_arch = "aarch64")]
                {
                    parent_ctx.regs[0] = 0;
                    self.global
                        .platform
                        .set_arch_specific_register(&ArchSpecificRegister::TpidrEl0, fs_base)
                        .unwrap();
                }
                *ctx = *parent_ctx;
                // `fork()` reaches this shim as `clone(CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID
                // | SIGCHLD)` whose `ctid` argument points at libc's own cached copy of the
                // thread id, inside the calling thread's TCB (glibc's `_Fork` passes
                // `&THREAD_SELF->tid`); the kernel writes the CHILD's tid there. Honouring
                // `CLONE_CHILD_SETTID` only on the thread-clone path left every `fork()` child
                // believing it was still its parent, and libc reads that cached id back as an
                // identity (e.g. `pthread_rwlock_rdlock`/`_wrlock` return `EDEADLK` when the
                // lock's recorded writer equals it).
                //
                // Written here, on the child's own host thread, against the child's
                // *translated* address: the slot lives in the TLS block `Vmem::duplicate`
                // relocates, and `is_in_destination` re-checks that the translated address
                // really belongs to a range this duplication produced before anything is
                // written through it.
                if let Some(ctid) = set_child_tid {
                    let child_ctid = relocations
                        .translate(ctid.as_usize())
                        .filter(|addr| relocations.is_in_destination(*addr));
                    match child_ctid {
                        Some(addr) => {
                            let slot = UserPtrMut::<i32>::from_usize(addr);
                            let _ = slot.write_at_offset::<Platform>(0, self.guest_tid());
                        }
                        None => line_util_log::debug!(
                            ctid:% = ctid.as_usize(), child_tid:% = self.tid.get();
                            "fork: CLONE_CHILD_SETTID slot did not relocate, child keeps the parent's cached thread id"
                        ),
                    }
                }
                // This runs on the child's own (brand-new) host thread, immediately before it
                // first resumes into guest code -- ask the platform to verify that the child
                // never executes at, nor writes through, a stale pointer into the parent's
                // pre-`fork()` address space. See `ForkChildVerificationProvider`. Also hands over
                // this (parent, pre-fork) thread's own sigreturn trampoline address so an
                // implementor can exclude it from stale-pointer healing -- see that parameter's
                // own doc comment.
                if !relocations.is_empty() {
                    self.global.platform.begin_fork_child_verification(
                        relocations,
                        self.sigreturn_trampoline_addr(),
                    );
                }
            }
        }
    }
}

/// Credentials cell of the task whose syscall this host process is dispatching. Process-wide
/// rather than per-task (this crate is `#![no_std]`, so there are no thread locals): it is
/// published only for the duration of one syscall dispatch, and the only thing that ever reads it
/// is a read or write of `/proc/self/{uid_map,gid_map,setgroups}` -- which a real caller does from
/// the single-threaded child that just created its namespace, before it does anything else.
static CURRENT_CREDENTIALS: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// Restores the credentials cell that was published before this dispatch.
pub(crate) struct CurrentCredentialsGuard {
    previous: usize,
}

impl Drop for CurrentCredentialsGuard {
    fn drop(&mut self) {
        CURRENT_CREDENTIALS.store(self.previous, core::sync::atomic::Ordering::Relaxed);
    }
}

pub(crate) fn publish_current_credentials(
    cell: &RefCell<Arc<Credentials>>,
) -> CurrentCredentialsGuard {
    let previous = CURRENT_CREDENTIALS.swap(
        core::ptr::from_ref(cell).addr(),
        core::sync::atomic::Ordering::Relaxed,
    );
    CurrentCredentialsGuard { previous }
}

/// Runs `f` against a copy of the current task's credentials and installs the copy back, which is
/// how a write to one of the id-map files changes them. `None` when no dispatch is running.
fn with_current_credentials<R>(f: impl FnOnce(&mut Credentials) -> R) -> Option<R> {
    let raw = CURRENT_CREDENTIALS.load(core::sync::atomic::Ordering::Relaxed);
    if raw == 0 {
        return None;
    }
    // SAFETY: the published pointer is the `credentials` field of the task whose syscall this host
    // process is dispatching, cleared again when that dispatch ends, so the task -- and this field
    // of it -- is alive for exactly as long as the pointer is published.
    let cell = unsafe { &*(raw as *const RefCell<Arc<Credentials>>) };
    let mut borrowed = cell.try_borrow_mut().ok()?;
    let mut creds = (**borrowed).clone();
    let result = f(&mut creds);
    *borrowed = Arc::new(creds);
    Some(result)
}

/// Answers a guest write to `/proc/self/{uid_map,gid_map,setgroups}`; registered with
/// [`line::fs::ident::set_id_map_write_fn`]. Those files live in the fs layer, but what they
/// change is the calling task's credentials, which only the shim knows about.
pub(crate) fn apply_id_map_write(file: line::fs::ident::IdMapFile, buf: &[u8]) -> Result<(), u32> {
    match with_current_credentials(|creds| creds.apply_id_map(file, buf)) {
        Some(Ok(())) => Ok(()),
        Some(Err(errno)) => Err(i32::from(errno).cast_unsigned()),
        None => Err(i32::from(Errno::EPERM).cast_unsigned()),
    }
}

/// Answers a guest read of the same three files; registered with
/// [`line::fs::ident::set_id_map_read_fn`].
pub(crate) fn read_id_map_file(file: line::fs::ident::IdMapFile) -> alloc::vec::Vec<u8> {
    let rendered = with_current_credentials(|creds| match file {
        line::fs::ident::IdMapFile::Setgroups => alloc::format!(
            "{}\n",
            if creds.setgroups_denied {
                "deny"
            } else {
                "allow"
            }
        ),
        line::fs::ident::IdMapFile::UidMap => render_id_map(creds.uid_map.as_ref()),
        line::fs::ident::IdMapFile::GidMap => render_id_map(creds.gid_map.as_ref()),
    });
    rendered.unwrap_or_else(|| render_id_map(None)).into_bytes()
}

/// Renders an id map the way the kernel does: right-aligned columns, one extent per line. `None`
/// is the initial namespace, where every id maps to itself.
fn render_id_map(map: Option<&alloc::vec::Vec<IdExtent>>) -> alloc::string::String {
    use core::fmt::Write as _;
    let Some(extents) = map else {
        return alloc::format!("{:>10} {:>10} {:>10}\n", 0, 0, u32::MAX);
    };
    let mut rendered = alloc::string::String::new();
    for extent in extents {
        let _ = writeln!(
            rendered,
            "{:>10} {:>10} {:>10}",
            extent.inner, extent.outer, extent.count
        );
    }
    rendered
}

#[cfg(test)]
mod tests {
    /// `sched_setaffinity` must accept a narrowing of the mask `sched_getaffinity` just reported.
    ///
    /// The two were inconsistent: the read side was implemented and reported every CPU available,
    /// the write side returned `ENOSYS`, so the read-narrow-write sequence every affinity-aware
    /// caller performs succeeded twice and then failed.
    #[test]
    fn sched_setaffinity_accepts_a_narrowed_mask_and_rejects_an_impossible_one() {
        let task = crate::syscalls::tests::init_platform(None);

        // Whatever the read side reports must be settable -- that round-trip is the contract.
        let available = task.sys_sched_getaffinity(None);
        assert!(
            available.bits.any(),
            "the read side must report at least one usable CPU"
        );

        // Narrow to CPU 0 only, which is what a caller pinning itself does.
        let mask = [1u8, 0, 0, 0, 0, 0, 0, 0];
        task.sys_sched_setaffinity(None, mask.len(), UserPtr::from_ptr(mask.as_ptr()))
            .expect("pinning to CPU 0 must be accepted");

        // An empty mask names no CPU and can never be satisfied; Linux says `EINVAL`, and that is
        // what distinguishes "your preference was ignored" from "your request was impossible".
        let empty = [0u8; 8];
        assert_eq!(
            task.sys_sched_setaffinity(None, empty.len(), UserPtr::from_ptr(empty.as_ptr()))
                .unwrap_err(),
            Errno::EINVAL
        );
        // A zero-length buffer is rejected outright, as on Linux.
        assert_eq!(
            task.sys_sched_setaffinity(None, 0, UserPtr::from_ptr(mask.as_ptr()))
                .unwrap_err(),
            Errno::EINVAL
        );
    }

    /// `getresuid`/`getresgid` report three ids, and a caller that reads them is usually deciding
    /// whether it is privileged -- so reporting `ENOSYS` makes it refuse to continue rather than
    /// degrade. These were unimplemented and observed being called by a real session.
    #[test]
    #[allow(clippy::similar_names)] // uid/euid and gid/egid are the real/effective pairs under test
    fn getresuid_and_getresgid_report_the_process_identity() {
        let task = crate::syscalls::tests::init_platform(None);

        let uid = task.sys_getuid();
        let euid = task.sys_geteuid();
        let gid = task.sys_getgid();
        let egid = task.sys_getegid();

        let mut r = 0u32;
        let mut e = 0u32;
        let mut sv = 0u32;
        task.sys_getresuid(
            UserPtrMut::from_ptr(&raw mut r),
            UserPtrMut::from_ptr(&raw mut e),
            UserPtrMut::from_ptr(&raw mut sv),
        )
        .unwrap();
        let slots = [r, e, sv];
        assert_eq!(slots[0], uid, "real uid");
        assert_eq!(slots[1], euid, "effective uid");
        // No saved id is modelled, so it mirrors the effective one -- what a real kernel reports
        // for a process that never performed a set-user-ID transition.
        assert_eq!(slots[2], euid, "saved uid");

        let mut r = 0u32;
        let mut e = 0u32;
        let mut sv = 0u32;
        task.sys_getresgid(
            UserPtrMut::from_ptr(&raw mut r),
            UserPtrMut::from_ptr(&raw mut e),
            UserPtrMut::from_ptr(&raw mut sv),
        )
        .unwrap();
        let slots = [r, e, sv];
        assert_eq!(slots[0], gid, "real gid");
        assert_eq!(slots[1], egid, "effective gid");
        assert_eq!(slots[2], egid, "saved gid");
    }

    /// `PR_SET_DUMPABLE` must round-trip through `PR_GET_DUMPABLE`: callers set it and check it.
    #[test]
    fn prctl_dumpable_round_trips_and_rejects_out_of_range() {
        use line_common_linux::PrctlArg;
        let task = crate::syscalls::tests::init_platform(None);

        // Linux's own default for a process that has not changed it.
        assert_eq!(task.sys_prctl(PrctlArg::GetDumpable).unwrap(), 1);

        task.sys_prctl(PrctlArg::SetDumpable(0)).unwrap();
        assert_eq!(task.sys_prctl(PrctlArg::GetDumpable).unwrap(), 0);
        task.sys_prctl(PrctlArg::SetDumpable(1)).unwrap();
        assert_eq!(task.sys_prctl(PrctlArg::GetDumpable).unwrap(), 1);

        // `SUID_DUMP_ROOT` (2) is kernel-internal; userspace may not set it.
        assert_eq!(
            task.sys_prctl(PrctlArg::SetDumpable(2)).unwrap_err(),
            Errno::EINVAL
        );
        // ...and the value it already had must survive the rejected call.
        assert_eq!(task.sys_prctl(PrctlArg::GetDumpable).unwrap(), 1);
    }

    use crate::{UserPtr, UserPtrMut};
    use line_common_linux::errno::Errno;

    extern crate std;

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_arch_prctl() {
        use crate::syscalls::tests::init_platform;
        use line_common_linux::ArchPrctlArg;

        let task = init_platform(None);

        // Save old FS base
        let mut old_fs_base: usize = 0;
        let ptr = UserPtrMut::from_ptr(&raw mut old_fs_base);
        task.sys_arch_prctl(ArchPrctlArg::GetFs(ptr))
            .expect("Failed to get FS base");

        // Set new FS base
        let mut new_fs_base: [u8; 16] = [0; 16];
        let ptr = UserPtrMut::from_ptr(new_fs_base.as_mut_ptr());
        task.sys_arch_prctl(ArchPrctlArg::SetFs(ptr.as_usize()))
            .expect("Failed to set FS base");

        // Verify new FS base
        let mut current_fs_base: usize = 0;
        let ptr = UserPtrMut::from_ptr(&raw mut current_fs_base);
        task.sys_arch_prctl(ArchPrctlArg::GetFs(ptr))
            .expect("Failed to get FS base");
        assert_eq!(current_fs_base, new_fs_base.as_ptr() as usize);

        // Restore old FS base
        let ptr: UserPtrMut<u8> = UserPtrMut::from_usize(old_fs_base);
        task.sys_arch_prctl(ArchPrctlArg::SetFs(ptr.as_usize()))
            .expect("Failed to restore FS base");
    }

    #[test]
    fn test_gettime_process_cputime_id_succeeds() {
        let task = crate::syscalls::tests::init_platform(None);
        let duration = task
            .gettime_as_duration(line_common_linux::ClockId::ProcessCputimeId)
            .expect("CLOCK_PROCESS_CPUTIME_ID must be supported");
        assert!(duration.as_nanos() < u128::MAX);
    }

    #[test]
    fn test_gettime_thread_cputime_id_succeeds() {
        let task = crate::syscalls::tests::init_platform(None);
        let duration = task
            .gettime_as_duration(line_common_linux::ClockId::ThreadCputimeId)
            .expect("CLOCK_THREAD_CPUTIME_ID must be supported");
        assert!(duration.as_nanos() < u128::MAX);
    }

    #[test]
    fn test_gettime_monotonic_raw_succeeds() {
        let task = crate::syscalls::tests::init_platform(None);
        task.gettime_as_duration(line_common_linux::ClockId::MonotonicRaw)
            .expect("CLOCK_MONOTONIC_RAW must be supported");
    }

    #[test]
    fn test_gettime_realtime_coarse_succeeds() {
        let task = crate::syscalls::tests::init_platform(None);
        task.gettime_as_duration(line_common_linux::ClockId::RealTimeCoarse)
            .expect("CLOCK_REALTIME_COARSE must be supported");
    }

    #[test]
    fn test_gettime_boottime_succeeds() {
        let task = crate::syscalls::tests::init_platform(None);
        task.gettime_as_duration(line_common_linux::ClockId::Boottime)
            .expect("CLOCK_BOOTTIME must be supported");
    }

    #[test]
    fn test_clock_id_invalid_value_rejected() {
        use line_common_linux::ClockId;
        use std::convert::TryFrom;

        assert!(ClockId::try_from(99i32).is_err());
    }

    #[test]
    fn test_clock_getres_process_cputime_id_succeeds() {
        use line_common_linux::Timespec;

        let task = crate::syscalls::tests::init_platform(None);
        let mut res = Timespec::default();
        task.sys_clock_getres(
            line_common_linux::ClockId::ProcessCputimeId,
            line_common_linux::TimeParam::Timespec64(UserPtrMut::from_ptr(&raw mut res)),
        )
        .expect("clock_getres on CLOCK_PROCESS_CPUTIME_ID must be supported");
    }

    #[test]
    fn test_sched_getaffinity() {
        let task = crate::syscalls::tests::init_platform(None);

        let cpuset = task.sys_sched_getaffinity(None);
        assert_eq!(cpuset.bits.len(), super::NR_CPUS);
        cpuset.bits.iter().for_each(|b| assert!(*b));
        let ones: usize = cpuset
            .as_bytes()
            .iter()
            .map(|b| b.count_ones() as usize)
            .sum();
        assert_eq!(ones, super::NR_CPUS);
    }

    #[test]
    fn test_sched_getparam_default_is_zero() {
        let task = crate::syscalls::tests::init_platform(None);

        assert_eq!(task.sys_sched_getparam(None), 0);
        assert_eq!(task.sys_sched_getparam(Some(0)), 0);
    }

    #[test]
    fn test_sched_getscheduler_default_is_sched_other() {
        let task = crate::syscalls::tests::init_platform(None);

        assert_eq!(task.sys_sched_getscheduler(None), super::SCHED_OTHER);
    }

    #[test]
    fn test_sched_setparam_then_getparam_roundtrip() {
        let task = crate::syscalls::tests::init_platform(None);

        task.sys_sched_setparam(None, 5);
        assert_eq!(task.sys_sched_getparam(None), 5);
    }

    #[test]
    fn test_sched_setscheduler_then_getscheduler_roundtrip() {
        const SCHED_FIFO: i32 = 1;
        let task = crate::syscalls::tests::init_platform(None);

        task.sys_sched_setscheduler(None, SCHED_FIFO, 10);
        assert_eq!(task.sys_sched_getscheduler(None), SCHED_FIFO);
        assert_eq!(task.sys_sched_getparam(None), 10);
    }

    #[test]
    fn test_getpgid_default_is_own_pid() {
        let task = crate::syscalls::tests::init_platform(None);

        let pid = task.sys_getpid();
        assert_eq!(task.sys_getpgid(0), Ok(pid));
        assert_eq!(task.sys_getpgid(pid), Ok(pid));
    }

    #[test]
    fn test_setpgid_then_getpgid_roundtrip() {
        let task = crate::syscalls::tests::init_platform(None);
        let pid = task.sys_getpid();

        assert_eq!(task.sys_setpgid(0, 4242), Ok(()));
        assert_eq!(task.sys_getpgid(0), Ok(4242));
        assert_eq!(task.sys_getpgid(pid), Ok(4242));
    }

    #[test]
    fn test_setpgid_zero_pgid_defaults_to_own_pid() {
        let task = crate::syscalls::tests::init_platform(None);
        let pid = task.sys_getpid();

        assert_eq!(task.sys_setpgid(0, 4242), Ok(()));
        assert_eq!(task.sys_setpgid(0, 0), Ok(()));
        assert_eq!(task.sys_getpgid(0), Ok(pid));
    }

    #[test]
    fn test_resource_limits_copy_from_inherits_parent_values() {
        // Regression test for fork() not inheriting rlimits: before this, every freshly
        // constructed `Process` (including every forked child) got `ResourceLimits::default()`
        // and nothing ever copied the parent's actual current limits into it, silently
        // discarding a `setrlimit()` the parent made before forking.
        use line_common_linux::RlimitResource;

        let parent = super::ResourceLimits::default();
        parent.set_rlimit(
            RlimitResource::NOFILE,
            line_common_linux::Rlimit {
                rlim_cur: 42,
                rlim_max: 100,
            },
        );

        let child = super::ResourceLimits::default();
        // Sanity: the child's own default differs from what we're about to inherit.
        assert_ne!(child.get_rlimit(RlimitResource::NOFILE).rlim_cur, 42);

        child.copy_from(&parent);
        let inherited = child.get_rlimit(RlimitResource::NOFILE);
        assert_eq!(inherited.rlim_cur, 42);
        assert_eq!(inherited.rlim_max, 100);
    }

    #[test]
    fn test_kill_own_pgid_zero_and_negative_deliver_to_self() {
        // `kill(0, sig)` (own process group), `kill(-pgid, sig)`, and `kill(-1, sig)`
        // (broadcast) used to unconditionally fail with ESRCH -- this shim has no registry of
        // other live processes, but self is always a genuine member of all three of those target
        // sets, so failing outright was needlessly wrong for what is likely the single most
        // common real caller: a script signaling its own process group during cleanup.
        use line_common_linux::PtRegs;
        use line_common_linux::signal::Signal;

        let task = crate::syscalls::tests::init_platform(None);
        let pgid = task.sys_getpgid(0).unwrap();

        assert_eq!(task.sys_kill(0, Signal::SIGUSR1.as_i32()), Ok(0));
        assert!(task.pending_signal_set().contains(Signal::SIGUSR1));

        // Drain it and try again via -pgid.
        let mut regs = PtRegs::default();
        task.process_signals(&mut regs);
        assert!(!task.has_pending_signals());

        assert_eq!(task.sys_kill(-pgid, Signal::SIGUSR2.as_i32()), Ok(0));
        assert!(task.pending_signal_set().contains(Signal::SIGUSR2));
    }

    #[test]
    fn test_kill_genuine_remote_pid_still_fails() {
        // A pid that is neither self, self's own process group, nor a direct child (the one
        // remote-process case `do_kill` can reach without the cross-process registry, which this
        // test platform does not enable) is a target this shim cannot find -- reporting
        // that honestly (ESRCH) is correct, not a regression to "fix" by pretending to deliver it.
        use line_common_linux::signal::Signal;

        let task = crate::syscalls::tests::init_platform(None);
        let other_pid = task.sys_getpid().wrapping_add(1000);
        assert_eq!(
            task.sys_kill(other_pid, Signal::SIGUSR1.as_i32()),
            Err(Errno::ESRCH)
        );
    }

    #[test]
    fn test_kill_queues_signal_for_a_live_direct_child_without_touching_the_parent() {
        // The synchronous half of cross-process signal delivery: kill(child_pid, sig) from the
        // parent must land in the CHILD's own process-directed pending set, not the parent's, and
        // must not require the child to be actively running to be queued.
        use line_common_linux::signal::Signal;

        let task = crate::syscalls::tests::init_platform(None);
        let child = task.clone_as_forked_child_for_test();
        assert_ne!(
            child.pid, task.pid,
            "a forked child must be a genuinely different process"
        );

        assert_eq!(
            task.sys_kill(child.pid.get(), Signal::SIGTERM.as_i32()),
            Ok(0)
        );

        assert!(
            child.pending_signal_set().contains(Signal::SIGTERM),
            "the signal must be queued for the child"
        );
        assert!(
            task.pending_signal_set().is_empty(),
            "the parent's own pending set must be untouched by kill()ing its child"
        );
    }

    /// Regression test for the cross-process signal delivery slice added this round:
    /// `kill(child_pid, sig)` targeting a *live, currently-blocked* direct child must actually
    /// wake it (via `Process::interrupt_all_threads`, mirroring `exit_group`/`kill_other_threads`'s
    /// existing collect-then-interrupt pattern for same-process delivery), surfacing `EINTR` from
    /// whatever blocking syscall it was in -- not just silently sit in the child's queue until it
    /// happens to check again on its own. See `test_exit_group_wakes_thread_blocked_in_futex_wait`
    /// for the same interrupt mechanism exercised same-process; this is its cross-process sibling.
    #[test]
    fn test_kill_wakes_a_live_direct_child_blocked_in_futex_wait() {
        use line_common_linux::signal::Signal;

        let task = crate::syscalls::tests::init_platform(None);
        <crate::syscalls::tests::TestPlatform as line::platform::ThreadProvider>::run_test_thread(
            || {
                let mut futex_word: u32 = 0;
                let futex_addr = (&raw mut futex_word) as usize;

                let child_task = task.clone_as_forked_child_for_test();
                let child_pid = child_task.pid.get();
                assert_ne!(child_pid, task.pid.get());

                let bg = std::thread::spawn(move || {
                    <crate::syscalls::tests::TestPlatform as line::platform::ThreadProvider>::run_test_thread(|| {
                    // See `test_exit_group_wakes_thread_blocked_in_futex_wait`'s identical setup
                    // step for why this is required for `interrupt()` to reach this thread at all.
                    child_task.set_thread_handle_for_test();

                    let futex_ptr = UserPtrMut::from_usize(futex_addr);
                    let result = child_task.sys_futex(line_common_linux::FutexArgs::Wait {
                        addr: futex_ptr,
                        flags: line_common_linux::FutexFlags::PRIVATE,
                        val: 0,
                        timeout: line_common_linux::TimeParam::None,
                    });
                    assert_eq!(
                        result,
                        Err(line_common_linux::errno::Errno::EINTR),
                        "the child's blocking futex wait must be interrupted by the parent's kill()"
                    );
                });
                });

                // Give the child a real chance to enter the blocking wait before signaling it --
                // otherwise this would trivially pass even without cross-process wakeup, since the
                // signal would already be pending before the child's wait ever started blocking.
                std::thread::sleep(core::time::Duration::from_millis(50));

                assert_eq!(task.sys_kill(child_pid, Signal::SIGTERM.as_i32()), Ok(0));

                bg.join().expect("child thread panicked");
            },
        );
    }

    #[test]
    fn test_kill_own_pgid_zero_also_reaches_a_child_moved_into_the_same_group() {
        // Regression test: a group-directed kill(0/-1/-pgid, sig) used to only ever reach self
        // (approximated, since this shim has no registry of arbitrary other processes) -- but a
        // live child that's been moved into the caller's own group via setpgid() (the standard
        // shell-job-control/process-supervisor pattern of putting a whole spawned pipeline into
        // one group) is reachable via `children`, and must now be signaled too, not just self.
        use line_common_linux::signal::Signal;

        let task = crate::syscalls::tests::init_platform(None);
        let child = task.clone_as_forked_child_for_test();

        // Move the child into the parent's own process group.
        child.sys_setpgid(0, task.pid.get()).unwrap();
        assert_eq!(child.sys_getpgid(0).unwrap(), task.pid.get());

        assert_eq!(task.sys_kill(0, Signal::SIGTERM.as_i32()), Ok(0));

        assert!(
            task.pending_signal_set().contains(Signal::SIGTERM),
            "self must still be signaled"
        );
        assert!(
            child.pending_signal_set().contains(Signal::SIGTERM),
            "a child in the same group must be signaled too"
        );
    }

    #[test]
    fn test_kill_negative_pgid_with_no_reachable_members_returns_esrch() {
        // A group-directed kill() targeting a pgid that is neither the caller's own group nor
        // any reachable child's group has literally nothing this shim can deliver to -- must be
        // ESRCH (matching real Linux's behavior for a pgid with zero members), not a silently
        // reported success.
        use line_common_linux::signal::Signal;

        let task = crate::syscalls::tests::init_platform(None);
        let unrelated_group = task.sys_getpid().wrapping_add(999_999).max(1);
        assert_eq!(
            task.sys_kill(-unrelated_group, Signal::SIGTERM.as_i32()),
            Err(Errno::ESRCH)
        );
    }

    #[test]
    fn test_setsid_returns_own_pid_and_becomes_own_group_leader() {
        // Mirrors what glibc's login_tty() does immediately after fork(): setsid() must succeed
        // (not EPERM) and leave the caller as its own process-group leader, exactly the
        // precondition TIOCSCTTY needs to then succeed too.
        let task = crate::syscalls::tests::init_platform(None);
        let pid = task.sys_getpid();

        task.sys_setpgid(0, 4242).unwrap();
        assert_eq!(task.sys_getpgid(0), Ok(4242));

        assert_eq!(task.sys_setsid(), Ok(pid));
        assert_eq!(task.sys_getpgid(0), Ok(pid));
    }

    #[test]
    fn test_setpgid_rejects_negative_pgid() {
        let task = crate::syscalls::tests::init_platform(None);

        assert_eq!(task.sys_setpgid(0, -1), Err(Errno::EINVAL));
    }

    #[test]
    fn test_getpgid_setpgid_reject_remote_pid() {
        let task = crate::syscalls::tests::init_platform(None);
        let pid = task.sys_getpid();
        let other_pid = pid.wrapping_add(1000);

        assert_eq!(task.sys_getpgid(other_pid), Err(Errno::ESRCH));
        assert_eq!(task.sys_setpgid(other_pid, 4242), Err(Errno::ESRCH));
    }

    #[test]
    fn test_setpgid_and_getpgid_can_target_a_live_direct_child() {
        // Regression test: setpgid()/getpgid() used to reject any pid other than self
        // unconditionally, even a live direct child -- but a parent moving a freshly forked
        // child into a (possibly brand new) pipeline process group before it runs is the
        // standard shell-job-control pattern (e.g. bash setting up `cmd1 | cmd2 | cmd3`), and the
        // child *is* reachable via `children`, the same reachability `do_kill`'s remote-child
        // case already relies on.
        let task = crate::syscalls::tests::init_platform(None);
        let child = task.clone_as_forked_child_for_test();

        // A freshly forked child defaults to being its own group leader.
        assert_eq!(task.sys_getpgid(child.pid.get()).unwrap(), child.pid.get());

        // Move the child into an explicit new group (as a shell would for a pipeline).
        assert_eq!(task.sys_setpgid(child.pid.get(), 4242), Ok(()));
        assert_eq!(task.sys_getpgid(child.pid.get()).unwrap(), 4242);
        // The child's own view of its pgid must agree.
        assert_eq!(child.sys_getpgid(0).unwrap(), 4242);
        // Self must be untouched.
        assert_eq!(task.sys_getpgid(0).unwrap(), task.pid.get());

        // pgid == 0 means "use the target pid's own pid", not the caller's.
        assert_eq!(task.sys_setpgid(child.pid.get(), 0), Ok(()));
        assert_eq!(task.sys_getpgid(child.pid.get()).unwrap(), child.pid.get());
    }

    #[test]
    fn test_prctl_set_get_name() {
        let task = crate::syscalls::tests::init_platform(None);

        // Prepare a null-terminated name to set
        let name: &[u8] = b"line-test\0";

        // Call prctl(PR_SET_NAME, set_buf)
        let set_ptr = UserPtr::from_ptr(name.as_ptr());
        task.sys_prctl(line_common_linux::PrctlArg::SetName(set_ptr))
            .expect("sys_prctl SetName failed");

        // Prepare buffer for prctl(PR_GET_NAME, get_buf)
        let mut get_buf = [0u8; line_common_linux::TASK_COMM_LEN];
        let get_ptr = UserPtrMut::from_ptr(get_buf.as_mut_ptr());

        task.sys_prctl(line_common_linux::PrctlArg::GetName(get_ptr))
            .expect("sys_prctl GetName failed");
        assert_eq!(
            &get_buf[..name.len()],
            name,
            "prctl get_name returned unexpected comm"
        );

        // Test too long name
        let long_name = [b'a'; line_common_linux::TASK_COMM_LEN + 10];
        let long_name_ptr = UserPtr::from_ptr(long_name.as_ptr());
        task.sys_prctl(line_common_linux::PrctlArg::SetName(long_name_ptr))
            .expect("sys_prctl SetName failed");

        // Get the name again
        let mut get_buf = [0u8; line_common_linux::TASK_COMM_LEN];
        let get_ptr = UserPtrMut::from_ptr(get_buf.as_mut_ptr());
        task.sys_prctl(line_common_linux::PrctlArg::GetName(get_ptr))
            .expect("sys_prctl GetName failed");
        assert_eq!(
            get_buf[line_common_linux::TASK_COMM_LEN - 1],
            0,
            "prctl get_name did not null-terminate the comm"
        );
        assert_eq!(
            &get_buf[..line_common_linux::TASK_COMM_LEN - 1],
            &long_name[..line_common_linux::TASK_COMM_LEN - 1],
            "prctl get_name returned unexpected comm for too long name"
        );
    }

    /// Installing a custom handler for SIGINT: a background OS thread sends
    /// a real SIGINT via `libc::kill`, which should interrupt a blocking sleep
    /// with `EINTR`.
    /// Target Linux only because it use tgkill syscall to send signal to specific thread.
    #[cfg(all(target_os = "linux", debug_assertions))]
    #[test]
    fn test_sigint_with_custom_handler() {
        use line_common_linux::signal::{SaFlags, SigAction, SigSet, Signal};
        use line_common_linux::{ClockId, TimerFlags, Timespec};

        let callback_addr = 0x1000usize; // dummy non-null address for the callback
        let task = crate::syscalls::tests::init_platform(None);
        <crate::syscalls::tests::TestPlatform as line::platform::ThreadProvider>::run_test_thread(
            || {
                let act = SigAction {
                    sigaction: callback_addr,
                    flags: SaFlags::RESTORER,
                    #[cfg(target_pointer_width = "64")]
                    __pad: 0,
                    restorer: 0,
                    mask: SigSet::empty(),
                };
                let act_ptr = UserPtr::from_ptr(&raw const act);
                task.sys_rt_sigaction(
                    Signal::SIGINT,
                    Some(act_ptr),
                    None,
                    core::mem::size_of::<SigSet>(),
                )
                .expect("rt_sigaction failed");

                // Spawn a plain OS thread that sends a real SIGINT to this
                // specific thread after a short delay, giving it time to enter nanosleep.
                let pid = unsafe { libc::getpid() };
                let tid = unsafe { libc::syscall(libc::SYS_gettid) };
                let handle = std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    // Safety: sending a signal to a thread in our own process is always valid.
                    let ret = unsafe { libc::syscall(libc::SYS_tgkill, pid, tid, libc::SIGINT) };
                    assert_eq!(ret, 0, "tgkill failed");
                });

                let mut request = Timespec {
                    tv_sec: 10,
                    tv_nsec: 0,
                };
                let result = task.sys_clock_nanosleep(
                    ClockId::Monotonic,
                    TimerFlags::empty(),
                    line_common_linux::TimeParam::Timespec64(UserPtrMut::from_ptr(
                        &raw mut request,
                    )),
                    line_common_linux::TimeParam::None,
                );
                assert_eq!(
                    result,
                    Err(line_common_linux::errno::Errno::EINTR),
                    "nanosleep should be interrupted by SIGINT from background thread"
                );

                // `process_signals` is called when about to switch back to userspace, so simulate that here.
                //
                // aarch64's on-stack signal frame is much larger than x86_64's: Sigcontext alone
                // reserves 4096 bytes for the FPSIMD/SVE context record (matching the real kernel
                // ABI), so the whole SignalFrame (Ucontext{..,mcontext: Sigcontext} + Siginfo)
                // does not fit in a 4096-byte buffer the way it does on x86_64 -- a too-small
                // buffer here underflows `get_signal_frame`'s `sp - size_of::<SignalFrame>()`
                // below the buffer entirely.
                #[cfg(target_arch = "x86_64")]
                let mut stack = [0u8; 4096];
                #[cfg(target_arch = "aarch64")]
                let mut stack = [0u8; 8192];
                #[cfg(target_arch = "x86_64")]
                let mut regs = line_common_linux::PtRegs {
                    rsp: stack.as_mut_ptr() as usize + stack.len(),
                    ..Default::default()
                };
                #[cfg(target_arch = "aarch64")]
                let mut regs = line_common_linux::PtRegs {
                    sp: stack.as_mut_ptr() as usize + stack.len(),
                    ..Default::default()
                };
                task.process_signals(&mut regs);
                assert_eq!(
                    regs.get_ip(),
                    callback_addr,
                    "after processing signals, execution should be redirected to the custom handler"
                );

                handle.join().expect("background thread panicked");
            },
        );
    }

    /// After the alarm deadline passes, a blocking operation should be
    /// interrupted and SIGALRM should be pending.
    #[test]
    fn test_alarm_fires_after_deadline() {
        use line::platform::{Instant as _, TimeProvider};
        use line_common_linux::{ClockId, TimerFlags, Timespec};

        let task = crate::syscalls::tests::init_platform(None);
        <crate::syscalls::tests::TestPlatform as line::platform::ThreadProvider>::run_test_thread(
            || {
                let platform = task.global.platform;

                // Set a 1-second alarm.
                assert_eq!(task.sys_alarm(1).unwrap(), 0);

                let start = platform.now();

                // Block in a nanosleep longer than the alarm
                let mut remain = Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                };
                let mut request = Timespec {
                    tv_sec: 3,
                    tv_nsec: 0,
                };
                let result = task.sys_clock_nanosleep(
                    ClockId::Monotonic,
                    TimerFlags::empty(),
                    line_common_linux::TimeParam::Timespec64(UserPtrMut::from_ptr(
                        &raw mut request,
                    )),
                    line_common_linux::TimeParam::Timespec64(UserPtrMut::from_ptr(&raw mut remain)),
                );

                let elapsed = platform.now().duration_since(&start);

                // The nanosleep should have been interrupted by SIGALRM.
                assert_eq!(
                    result,
                    Err(line_common_linux::errno::Errno::EINTR),
                    "nanosleep should have been interrupted"
                );
                let millis = remain.tv_sec.cast_unsigned() * 1000 + remain.tv_nsec / 1_000_000;
                // Allow tolerance for timer imprecision (especially on Windows and macOS, whose
                // timers have fired up to ~150 ms early in CI).
                let low = if cfg!(target_os = "linux") {
                    1900
                } else {
                    1700
                };
                assert!(
                    (low..=2100).contains(&millis),
                    "expected ~2s remaining, got {millis:?}"
                );

                let elapsed_ms = elapsed.as_millis();
                std::println!("Alarm fired after {elapsed_ms} ms");
                // macOS and Windows timers have fired ~130 ms late in CI, see the tolerance above.
                let high = if cfg!(target_os = "linux") {
                    1100
                } else {
                    1250
                };
                assert!(
                    (900..=high).contains(&elapsed_ms),
                    "expected alarm after ~1000 ms, got {elapsed_ms} ms"
                );

                // The alarm should be consumed (deadline cleared).
                let remaining = task.sys_alarm(0).unwrap();
                assert_eq!(remaining, 0, "alarm should have been cleared by check");
            },
        );
    }

    /// Cancelling an alarm before it fires should prevent signal delivery
    /// even if a blocking operation runs past the original deadline.
    #[test]
    fn test_alarm_cancel_prevents_signal() {
        use line_common_linux::{ClockId, TimerFlags, Timespec};

        let task = crate::syscalls::tests::init_platform(None);
        <crate::syscalls::tests::TestPlatform as line::platform::ThreadProvider>::run_test_thread(
            || {
                assert_eq!(task.sys_alarm(1).unwrap(), 0);
                // Cancel before it fires.
                let remaining = task.sys_alarm(0).unwrap();
                assert!(remaining >= 1, "alarm should still have had time remaining");

                // A short nanosleep past the original deadline should complete
                // normally — no signal should interrupt it.
                let mut request = Timespec {
                    tv_sec: 2,
                    tv_nsec: 0,
                };
                let result = task.sys_clock_nanosleep(
                    ClockId::Monotonic,
                    TimerFlags::empty(),
                    line_common_linux::TimeParam::Timespec64(UserPtrMut::from_ptr(
                        &raw mut request,
                    )),
                    line_common_linux::TimeParam::None,
                );
                assert_eq!(result, Ok(()), "nanosleep should not have been interrupted");

                assert!(
                    !task.has_pending_signals(),
                    "cancelled alarm should not produce SIGALRM"
                );
            },
        );
    }

    #[test]
    fn test_pause_wakes_on_pending_signal() {
        use line_common_linux::{
            PtRegs,
            errno::Errno,
            signal::{SigSet, SigmaskHow, Signal},
        };

        let task = crate::syscalls::tests::init_platform(None);
        <crate::syscalls::tests::TestPlatform as line::platform::ThreadProvider>::run_test_thread(
            || {
                let block_set = SigSet::empty().with(Signal::SIGUSR1);
                task.sys_rt_sigprocmask(
                    SigmaskHow::SIG_BLOCK,
                    Some(UserPtr::from_ptr(&raw const block_set)),
                    None,
                    core::mem::size_of::<SigSet>(),
                )
                .expect("block SIGUSR1 failed");

                assert_eq!(task.sys_alarm(1).unwrap(), 0);
                task.sys_tkill(task.tid.get(), Signal::SIGUSR1.as_i32())
                    .expect("tkill failed");
                assert!(
                    !task.has_pending_signals(),
                    "blocked SIGUSR1 should not be deliverable"
                );

                let mut regs = PtRegs::default();
                task.process_signals(&mut regs);
                assert!(
                    !task.has_pending_signals(),
                    "blocked SIGUSR1 should remain undeliverable"
                );

                task.sys_rt_sigprocmask(
                    SigmaskHow::SIG_UNBLOCK,
                    Some(UserPtr::from_ptr(&raw const block_set)),
                    None,
                    core::mem::size_of::<SigSet>(),
                )
                .expect("unblock SIGUSR1 failed");

                assert_eq!(task.sys_pause(), Err(Errno::EINTR));
                task.sys_alarm(0).unwrap();

                let pending = task.pending_signal_set();
                assert!(
                    pending.contains(Signal::SIGUSR1),
                    "expected SIGUSR1 pending"
                );
                assert!(
                    !pending.contains(Signal::SIGALRM),
                    "SIGALRM must not be what woke pause()"
                );
            },
        );
    }

    /// Setting alarm with SIG_IGN for SIGALRM: a blocking operation is still
    /// interrupted, but `process_signals` discards the signal.
    #[test]
    fn test_alarm_with_sigign() {
        use line_common_linux::signal::{SIG_IGN, SaFlags, SigAction, SigSet, Signal};
        use line_common_linux::{ClockId, TimerFlags, Timespec};

        let task = crate::syscalls::tests::init_platform(None);
        <crate::syscalls::tests::TestPlatform as line::platform::ThreadProvider>::run_test_thread(
            || {
                // Install SIG_IGN for SIGALRM.
                let act = SigAction {
                    sigaction: SIG_IGN,
                    flags: SaFlags::empty(),
                    #[cfg(target_pointer_width = "64")]
                    __pad: 0,
                    restorer: 0,
                    mask: SigSet::empty(),
                };
                let act_ptr = UserPtr::from_ptr(&raw const act);
                task.sys_rt_sigaction(
                    Signal::SIGALRM,
                    Some(act_ptr),
                    None,
                    core::mem::size_of::<SigSet>(),
                )
                .expect("rt_sigaction failed");

                // Set a 1-second alarm and block in a short nanosleep.
                assert_eq!(task.sys_alarm(1).unwrap(), 0);
                let mut request = Timespec {
                    tv_sec: 3,
                    tv_nsec: 0,
                };
                let result = task.sys_clock_nanosleep(
                    ClockId::Monotonic,
                    TimerFlags::empty(),
                    line_common_linux::TimeParam::Timespec64(UserPtrMut::from_ptr(
                        &raw mut request,
                    )),
                    line_common_linux::TimeParam::None,
                );

                // With SIG_IGN, nanosleep should NOT be interrupted — matching real
                // Linux behaviour where ignored signals are silently dropped at
                // send time and never make blocking syscalls return EINTR.
                assert_eq!(
                    result,
                    Ok(()),
                    "nanosleep should complete normally when SIGALRM is ignored"
                );

                // No pending signals because the ignored SIGALRM was silently dropped.
                assert!(
                    !task.has_pending_signals(),
                    "SIG_IGN should cause SIGALRM to be silently dropped"
                );
            },
        );
    }

    #[test]
    fn test_timer_delivers_correct_signal() {
        use line::platform::{TimerHandle as _, TimerProvider as _};
        use line_common_linux::signal::Signal;
        use line_common_linux::{ClockId, TimerFlags, Timespec};

        let task = crate::syscalls::tests::init_platform(None);
        <crate::syscalls::tests::TestPlatform as line::platform::ThreadProvider>::run_test_thread(
            || {
                let platform = task.global.platform;

                // Create a timer that requests SIGUSR1
                let handle = platform
                    .create_timer(Signal::SIGUSR1)
                    .expect("create_timer failed");
                handle.set_timer(core::time::Duration::from_secs(1));

                // Block in a nanosleep longer than the timer.
                let mut request = Timespec {
                    tv_sec: 5,
                    tv_nsec: 0,
                };
                let result = task.sys_clock_nanosleep(
                    ClockId::Monotonic,
                    TimerFlags::empty(),
                    line_common_linux::TimeParam::Timespec64(UserPtrMut::from_ptr(
                        &raw mut request,
                    )),
                    line_common_linux::TimeParam::None,
                );
                // The nanosleep should have been interrupted.
                assert_eq!(
                    result,
                    Err(line_common_linux::errno::Errno::EINTR),
                    "nanosleep should be interrupted by the timer"
                );

                // Verify that SIGUSR1 (not SIGALRM) is the pending signal.
                let pending = task.pending_signal_set();
                assert!(
                    pending.contains(Signal::SIGUSR1),
                    "expected SIGUSR1 pending"
                );
                assert!(
                    !pending.contains(Signal::SIGALRM),
                    "SIGALRM should NOT be pending — the timer should have delivered SIGUSR1 instead"
                );

                // Clean up the timer.
                handle.delete_timer();
            },
        );
    }

    /// Regression test for a multi-threaded `exit_group` deadlock: a background thread genuinely
    /// blocked in `FUTEX_WAIT` must actually be woken and get a chance to detach from the process
    /// once another thread calls `exit_group` -- mirroring the real hang this test was written to
    /// catch (`node -e "console.log(1)"` never terminating: several `CLONE_THREAD` background
    /// threads block in real waits, and the whole process only terminates once every one of them
    /// has detached, tracked by `Process::wait_for_exit`'s `nr_threads` count reaching zero).
    ///
    /// Also exercises the specific fix in `exit_group`/`kill_other_threads`: `ThreadRemote::interrupt`
    /// (`line::event::wait::ThreadHandle::interrupt`) can suspend another live OS thread
    /// directly (`SuspendThread` on Windows) -- an operation with no notion of "don't suspend while
    /// a Rust-level lock is held" by the *caller*. Before the fix, `exit_group` called `interrupt()`
    /// on every other thread while still holding `Process::inner`'s lock, needlessly widening the
    /// window during which any other thread contending for that same lock (e.g. another thread
    /// racing through its own exit, or a concurrent `clone()`) is blocked behind the whole
    /// interrupt loop. The fix collects the thread list and releases the lock before calling
    /// `interrupt()` on each. This test does not by itself reproduce that specific contention (it
    /// would require a precise race), but it does exercise the exact interrupt-and-wait-for-exit
    /// path end-to-end, with a bounded watchdog so a real regression fails the test instead of
    /// hanging CI forever.
    #[test]
    fn test_exit_group_wakes_thread_blocked_in_futex_wait() {
        let task = crate::syscalls::tests::init_platform(None);
        let process = task.process().clone();
        <crate::syscalls::tests::TestPlatform as line::platform::ThreadProvider>::run_test_thread(
            || {
                // A futex word that will never reach any value other than 0 -- the background
                // thread's `FUTEX_WAIT` only returns if genuinely woken (by an explicit `FUTEX_WAKE`,
                // which nothing here issues, or by `exit_group`'s interrupt).
                let mut futex_word: u32 = 0;
                let futex_addr = (&raw mut futex_word) as usize;

                let bg = task.spawn_clone_for_test(move |bg_task| {
                // Register this OS thread's `ThreadHandle` with the background `Task`, exactly as
                // the platform does via `EnterShim::init`/`Task::handle_init_request` before a
                // real guest thread ever runs guest code -- without this, `ThreadRemote::interrupt`
                // (which reads `ThreadRemote::handle`, only ever populated by
                // `handle_init_request`) is a guaranteed no-op for this thread, since nothing else
                // ever populates it. `run_test_thread` sets up this OS thread's TLS/`ThreadHandle`
                // machinery at the platform level; `bg_task.set_thread_handle_for_test()` then
                // publishes it into `ThreadRemote::handle` the same way `handle_init_request` does.
                <crate::syscalls::tests::TestPlatform as line::platform::ThreadProvider>::run_test_thread(|| {
                    bg_task.set_thread_handle_for_test();

                    let futex_ptr = UserPtrMut::from_usize(futex_addr);
                    let result = bg_task.sys_futex(line_common_linux::FutexArgs::Wait {
                        addr: futex_ptr,
                        flags: line_common_linux::FutexFlags::PRIVATE,
                        val: 0,
                        timeout: line_common_linux::TimeParam::None,
                    });
                    // Interrupted by `exit_group`'s `is_exiting`-driven wake, not a real
                    // wake/timeout.
                    assert_eq!(
                        result,
                        Err(line_common_linux::errno::Errno::EINTR),
                        "background thread's FUTEX_WAIT should be interrupted by exit_group"
                    );
                    // Dropping `bg_task` here (falling off the end of this closure) runs
                    // `Task::prepare_for_exit` via `Drop for Task`, exactly as a real guest
                    // thread's `Task` drops once its syscall loop observes `is_exiting()` and
                    // returns `ContinueOperation::Terminate` -- decrementing `nr_threads`.
                });
            });

                // Give the background thread a real chance to enter the blocking wait before this
                // thread calls `exit_group` -- otherwise the test would trivially pass even with the
                // pre-fix code, since `is_exiting()`'s pre-block check in `commit_wait` would already
                // catch it before it ever blocks.
                std::thread::sleep(core::time::Duration::from_millis(50));

                task.exit_group(super::ExitStatus::Exit(0));

                bg.join().expect("background thread panicked");

                // Drop this (the calling) thread's own `Task`, matching a real `exit_group` caller,
                // which unwinds back out of the shim and drops its own `Task` immediately afterward
                // (see `Task::sys_exit_group`'s doc comment) -- `Process::wait_for_exit` waits for
                // EVERY thread, including this one, to detach, not just the background thread.
                drop(task);
            },
        );

        // `Process::wait_for_exit` blocks until every thread in the process (both the background
        // thread above and the caller of `exit_group` itself) has detached. If `exit_group`'s
        // interrupt delivery regresses -- e.g. the background thread's `FUTEX_WAIT` is never
        // actually woken -- this hangs forever, so it must run on a watchdog-timed thread rather
        // than the test thread itself, to fail cleanly instead of hanging the whole test binary.
        let waiter = std::thread::spawn(move || {
            process.wait_for_exit();
        });

        let start = std::time::Instant::now();
        let timeout = core::time::Duration::from_secs(10);
        while !waiter.is_finished() {
            assert!(
                start.elapsed() < timeout,
                "Process::wait_for_exit did not return within {timeout:?} -- \
                 exit_group failed to wake the background thread blocked in FUTEX_WAIT"
            );
            std::thread::sleep(core::time::Duration::from_millis(10));
        }
        waiter.join().expect("wait_for_exit thread panicked");
    }

    /// Regression test for the real, reproduced `node -e "console.log(1)"` intermittent hang:
    /// a thread that dies while still recorded as the owner of a robust futex must have that
    /// futex's word updated (`FUTEX_OWNER_DIED`) and any waiter woken -- mirroring Linux's
    /// `exit_robust_list`/`handle_futex_death` (`kernel/futex/core.c`). Before this fix,
    /// `handle_futex_death` was `todo!()`, so processing any non-empty robust list at thread exit
    /// panicked instead of notifying waiters, permanently stranding a sibling thread blocked in
    /// `FUTEX_WAIT` on that lock (observed live via `LINE_LOG=line_shim_linux=trace`: the
    /// main thread's `FUTEX_WAIT` on a glibc/musl "locked, has waiters" futex word (value `2`)
    /// with no matching `FUTEX_WAKE` ever logged again).
    ///
    /// This drives `Task::handle_futex_death` directly (rather than round-tripping through a
    /// hand-built `RobustListHead`/`RobustList` guest-memory layout, which is real guest-ABI
    /// plumbing already covered by `wake_robust_list`'s straightforward list-walking logic) to
    /// isolate exactly the piece that was unimplemented: does processing one owned, waited-on
    /// futex entry correctly mark it dead and wake the waiter, without panicking.
    #[test]
    fn test_handle_futex_death_wakes_waiter_and_sets_owner_died() {
        use core::sync::atomic::{AtomicU32, Ordering};

        let task = crate::syscalls::tests::init_platform(None);
        <crate::syscalls::tests::TestPlatform as line::platform::ThreadProvider>::run_test_thread(
            || {
                let futex_word = alloc::boxed::Box::new(AtomicU32::new(0));
                let futex_addr = alloc::boxed::Box::into_raw(futex_word) as usize;

                let bg = task.spawn_clone_for_test(move |bg_task| {
                <crate::syscalls::tests::TestPlatform as line::platform::ThreadProvider>::run_test_thread(|| {
                    bg_task.set_thread_handle_for_test();

                    // Simulate this thread having locked a robust mutex: the futex word records
                    // this thread as owner, with the waiters bit set since the main thread is
                    // about to block on it.
                    #[expect(clippy::cast_sign_loss, reason = "tid is always non-negative")]
                    let owner_word = (bg_task.tid.get() as u32) | super::FUTEX_WAITERS;
                    let futex_atomic = unsafe { &*(futex_addr as *const AtomicU32) };
                    futex_atomic.store(owner_word, Ordering::SeqCst);

                    // Wait for the main thread to actually be parked in FUTEX_WAIT before
                    // "dying" -- otherwise this would trivially pass even with the pre-fix
                    // `todo!()` never running (there'd be nothing parked to prove got woken).
                    std::thread::sleep(core::time::Duration::from_millis(50));

                    // The background thread now processes its (simulated) robust-list death
                    // notification directly, exactly as `prepare_for_exit`/`wake_robust_list`
                    // would for a real dying thread with this futex linked into its robust list
                    // -- without ever unlocking the futex itself.
                    bg_task
                        .handle_futex_death(UserPtr::from_usize(futex_addr), false)
                        .expect("handle_futex_death should not error for a well-formed entry");
                });
            });

                let futex_ptr = UserPtrMut::from_usize(futex_addr);
                let owner_word = {
                    let futex_atomic = unsafe { &*(futex_addr as *const AtomicU32) };
                    futex_atomic.load(Ordering::SeqCst)
                };
                let result = task.sys_futex(line_common_linux::FutexArgs::Wait {
                    addr: futex_ptr,
                    flags: line_common_linux::FutexFlags::PRIVATE,
                    val: owner_word,
                    timeout: line_common_linux::TimeParam::None,
                });
                assert_eq!(
                    result,
                    Ok(0),
                    "main thread's FUTEX_WAIT on the robust futex should be woken once \
                 handle_futex_death runs for its dying owner, not hang forever"
                );

                let final_word = {
                    let futex_atomic = unsafe { &*(futex_addr as *const AtomicU32) };
                    futex_atomic.load(Ordering::SeqCst)
                };
                assert_eq!(
                    final_word & super::FUTEX_OWNER_DIED,
                    super::FUTEX_OWNER_DIED,
                    "the futex word should have FUTEX_OWNER_DIED set once its owner dies without \
                 unlocking"
                );

                bg.join().expect("background thread panicked");
            },
        );
    }

    #[test]
    fn test_parse_shebang_basic() {
        use super::parse_shebang;

        // Basic interpreter only
        assert_eq!(
            parse_shebang(b"#!/bin/bash\necho hello\n"),
            Some(("/bin/bash", None))
        );

        // Interpreter with single argument
        assert_eq!(
            parse_shebang(b"#!/usr/bin/env python3\nimport sys\n"),
            Some(("/usr/bin/env", Some("python3")))
        );

        // Leading spaces after #!
        assert_eq!(parse_shebang(b"#!  /bin/sh\n"), Some(("/bin/sh", None)));

        // Trailing spaces
        assert_eq!(parse_shebang(b"#!/bin/sh  \n"), Some(("/bin/sh", None)));

        // Argument with extra whitespace
        assert_eq!(
            parse_shebang(b"#!/usr/bin/env  -S python3\n"),
            Some(("/usr/bin/env", Some("-S python3")))
        );

        // No newline (truncated line — still valid)
        assert_eq!(parse_shebang(b"#!/bin/bash"), Some(("/bin/bash", None)));

        // Not a shebang
        assert_eq!(parse_shebang(b"\x7fELF"), None);

        // Empty after #!
        assert_eq!(parse_shebang(b"#!\n"), None);

        // Too short
        assert_eq!(parse_shebang(b"#"), None);
        assert_eq!(parse_shebang(b""), None);

        // Tab separator
        assert_eq!(
            parse_shebang(b"#!/usr/bin/env\tpython3\n"),
            Some(("/usr/bin/env", Some("python3")))
        );
    }

    #[test]
    fn prlimit_for_own_pid_succeeds_but_remote_pid_returns_esrch() {
        // Regression test: prlimit64(pid, ...) used to unconditionally panic (unimplemented!())
        // whenever pid != 0, even though pid == the caller's own real pid means exactly the same
        // thing per prlimit(2) -- and is what the util-linux `prlimit` CLI actually passes by
        // default (unlike getrlimit()/setrlimit(), which always use pid 0).
        use crate::syscalls::tests::init_platform;
        use line_common_linux::RlimitResource;

        let task = init_platform(None);
        let own_pid = task.sys_getpid();

        task.sys_prlimit(0, RlimitResource::NOFILE, None, None)
            .expect("pid=0 must mean self");
        task.sys_prlimit(own_pid, RlimitResource::NOFILE, None, None)
            .expect("pid == own real pid must mean self, not panic");

        let remote_pid = own_pid.wrapping_add(1234);
        let err = task
            .sys_prlimit(remote_pid, RlimitResource::NOFILE, None, None)
            .unwrap_err();
        assert_eq!(err, Errno::ESRCH);
    }
}
