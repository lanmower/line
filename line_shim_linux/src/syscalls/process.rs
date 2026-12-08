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

pub(crate) struct ThreadState<Platform: ShimPlatform> {
    init_state: Cell<ThreadInitState>,
    process: Arc<Process<Platform>>,
    remote: Arc<ThreadRemote<Platform>>,
    attached_tid: Cell<Option<i32>>,
    clear_child_tid: Cell<Option<UserPtrMut<i32>>>,
    robust_list: Cell<Option<UserPtr<line_common_linux::RobustListHead>>>,
    sched_policy_priority: Cell<(i32, i32)>,
}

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

    fn detach_from_process_deferred(&self) -> (bool, bool) {
        if let Some(tid) = self.attached_tid.take() {
            self.process.detach_thread(tid)
        } else {
            (false, false)
        }
    }

    #[cfg(test)]
    pub(crate) fn remote_handle_cell(
        &self,
    ) -> &once_cell::race::OnceBox<line::event::wait::ThreadHandle<Platform>> {
        &self.remote.handle
    }
}

impl<Platform: ShimPlatform> Drop for ThreadState<Platform> {
    fn drop(&mut self) {
        let _ = self.detach_from_process();
    }
}

struct ThreadRemote<Platform: ShimPlatform> {
    is_exiting: AtomicBool,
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

type ChildEntry<Platform> = (i32, Arc<Process<Platform>>);

pub(crate) struct Process<Platform: ShimPlatform> {
    nr_threads: <Platform as line::platform::RawMutexProvider>::RawMutex,
    inner: Mutex<Platform, ProcessInner<Platform>>,
    pub(crate) limits: ResourceLimits,
    pub(crate) alarm_timer: Mutex<Platform, Alarm<Platform>>,
    pm: Mutex<Platform, Arc<line::mm::PageManager<Platform, { line::mm::linux::PAGE_SIZE }>>>,
    parent: Option<Weak<Process<Platform>>>,
    children: Mutex<Platform, alloc::vec::Vec<ChildEntry<Platform>>>,
    cross_process_children:
        Mutex<Platform, alloc::vec::Vec<(i32, line::platform::CrossProcessChildHandle)>>,
    vfork_done: <Platform as line::platform::RawMutexProvider>::RawMutex,
    pub(crate) pgid: core::sync::atomic::AtomicI32,
    pub(crate) xproc_slot: core::sync::atomic::AtomicU32,
    pub(crate) sid: core::sync::atomic::AtomicI32,
    pub(crate) shared_pending: Arc<Mutex<Platform, super::signal::PendingSignals>>,
    pub(crate) seccomp: super::seccomp::SeccompState<Platform>,
    exit_signal: Option<i32>,
}

pub(crate) struct Alarm<Platform: ShimPlatform> {
    pub(crate) handle: Option<<Platform as line::platform::TimerProvider>::TimerHandle>,
    pub(crate) deadline: Option<<Platform as line::platform::TimeProvider>::Instant>,
    pub(crate) interval: Option<Duration>,
}

impl<Platform: ShimPlatform> Alarm<Platform> {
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

struct ProcessInner<Platform: ShimPlatform> {
    group_exit: bool,
    is_killing_other_threads: bool,
    exit_status: ExitStatus,
    threads: BTreeMap<i32, Arc<ThreadRemote<Platform>>>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum ExitStatus {
    Exit(i8),
    Signal(line_common_linux::signal::Signal),
}

const CROSS_PROCESS_EXIT_MARKER: u32 = 0xC0DE_0000;
const CROSS_PROCESS_EXIT_MARKER_MASK: u32 = 0xFFFF_0000;
const CROSS_PROCESS_EXIT_SIGNAL_FLAG: u32 = 0x0000_8000;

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

static IS_NATIVE_FORK_CHILD: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

static NATIVE_FORK_CHILD_PID: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(0);

static NATIVE_CHILD_SP: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub(crate) fn take_native_child_sp() -> Option<usize> {
    match NATIVE_CHILD_SP.swap(0, Ordering::Relaxed) {
        0 => None,
        sp => Some(sp),
    }
}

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

    #[cfg(test)]
    pub(crate) fn add_child_for_test(&self, pid: i32, child: Arc<Process<Platform>>) {
        self.children.lock().push((pid, child));
    }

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

    pub(crate) fn register_cross_process_child(
        &self,
        pid: i32,
        handle: line::platform::CrossProcessChildHandle,
    ) {
        self.cross_process_children.lock().push((pid, handle));
    }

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

    pub(crate) fn reap_cross_process_child(&self, pid: i32) {
        self.cross_process_children
            .lock()
            .retain(|(p, _)| *p != pid);
    }

    pub(crate) fn find_child(&self, pid: i32) -> Option<Arc<Process<Platform>>> {
        self.children
            .lock()
            .iter()
            .find(|(child_pid, _)| *child_pid == pid)
            .map(|(_, child)| child.clone())
    }

    fn live_parent(&self) -> Option<Arc<Process<Platform>>> {
        self.parent.as_ref()?.upgrade()
    }

    pub(crate) fn wait_for_vfork_done(&self) {
        loop {
            let v = self.vfork_done.underlying_atomic().load(Ordering::Acquire);
            if v == 0 {
                break;
            }
            let _ = self.vfork_done.block(v);
        }
    }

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

    pub(crate) fn pm(
        &self,
    ) -> Arc<line::mm::PageManager<Platform, { line::mm::linux::PAGE_SIZE }>> {
        Arc::clone(&self.pm.lock())
    }

    pub(crate) fn detach_pm_for_vfork_execve(
        &self,
        line: &line::Line<Platform>,
    ) -> Option<Arc<line::mm::PageManager<Platform, { line::mm::linux::PAGE_SIZE }>>> {
        if self.vfork_done.underlying_atomic().load(Ordering::Acquire) == 0 {
            return None;
        }
        let mut guard = self.pm.lock();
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

    pub fn nr_threads(&self) -> u32 {
        self.nr_threads.underlying_atomic().load(Ordering::Relaxed)
    }

    pub fn wait_for_exit(&self) -> ExitStatus {
        loop {
            let n = self.nr_threads.underlying_atomic().load(Ordering::Acquire);
            if n == 0 {
                break;
            }
            let _ = self.nr_threads.block(n);
        }
        self.inner.lock().exit_status
    }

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

    pub(crate) fn tids(&self) -> alloc::vec::Vec<i32> {
        self.inner.lock().threads.keys().copied().collect()
    }

    pub(crate) fn has_thread(&self, tid: i32) -> bool {
        self.inner.lock().threads.contains_key(&tid)
    }

    pub(crate) fn interrupt_thread(&self, tid: i32) -> bool {
        let remote = self.inner.lock().threads.get(&tid).cloned();
        let found = remote.is_some();
        if let Some(thread) = remote {
            thread.interrupt();
        }
        found
    }

    pub fn try_wait_for_exit(&self) -> Option<ExitStatus> {
        if self.nr_threads.underlying_atomic().load(Ordering::Acquire) == 0 {
            Some(self.inner.lock().exit_status)
        } else {
            None
        }
    }

    fn attach_thread(&self, tid: i32) -> Option<Arc<ThreadRemote<Platform>>> {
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
                inner.group_exit = true;
                self.signal_vfork_done();
            }

            (
                new_count == 0 || (new_count == 1 && inner.is_killing_other_threads),
                new_count == 0,
            )
        };
        line_util_log::debug!(tid:% = tid, notify:% = notify, process_exited:% = process_exited; "detach_thread: notify decision");
        (notify, process_exited)
    }

    fn notify_detached(&self) {
        self.nr_threads.wake_all();
    }

    fn take_children(&self) -> alloc::vec::Vec<ChildEntry<Platform>> {
        core::mem::take(&mut *self.children.lock())
    }

    fn adopt_children(&self, orphans: alloc::vec::Vec<ChildEntry<Platform>>) {
        if orphans.is_empty() {
            return;
        }
        self.children.lock().extend(orphans);
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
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

    pub(crate) fn exit_group(&self, status: ExitStatus) {
        line_util_log::debug!(tid:% = self.tid.get(), status:? = status; "sys_exit_group: entry");
        let remotes: alloc::vec::Vec<_> = {
            let thread = self.thread.borrow();
            let mut inner = thread.process.inner.lock();
            if self.is_exiting() {
                return;
            }
            if inner.group_exit {
                thread.remote.is_exiting.store(true, Ordering::Relaxed);
                return;
            }
            inner.exit_status = status;
            inner.group_exit = true;
            inner.is_killing_other_threads = true;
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

    #[must_use]
    fn kill_other_threads(&self) -> bool {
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
#[derive(Clone, Copy)]
pub(crate) struct IdExtent {
    inner: u32,
    outer: u32,
    count: u32,
}

const OVERFLOW_ID: u32 = 65534;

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
    pub uid_map: Option<alloc::vec::Vec<IdExtent>>,
    pub gid_map: Option<alloc::vec::Vec<IdExtent>>,
    pub setgroups_denied: bool,
    pub setuid_in_parent_ns: bool,
    pub cap_eff: u64,
    pub cap_perm: u64,
    pub cap_inh: u64,
    pub keep_caps: u32,
    pub secure_bits: u32,
    pub nice: i32,
}

const CAP_FULL: u64 = (1 << 41) - 1;
const CAP_SETUID_BIT: u64 = 1 << 7;

impl Credentials {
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

    pub(crate) fn is_privileged(&self) -> bool {
        self.euid == 0 || self.cap_perm & CAP_SETUID_BIT != 0
    }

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

    fn holds_setuid_here(&self) -> bool {
        self.cap_eff & CAP_SETUID_BIT != 0 || (self.uid_map.is_none() && self.euid == 0)
    }

    pub(crate) fn holds_full_capabilities(&self) -> bool {
        self.uid_map.is_some() || self.euid == 0
    }

    pub(crate) fn reported_capability_sets(&self) -> (u64, u64, u64) {
        if self.holds_full_capabilities() {
            (self.cap_eff, self.cap_perm, self.cap_inh)
        } else {
            (0, 0, 0)
        }
    }

    fn can_map_arbitrary_ids(&self) -> bool {
        self.setuid_in_parent_ns
    }

    pub(crate) fn apply_id_map(
        &mut self,
        file: line::fs::ident::IdMapFile,
        buf: &[u8],
    ) -> Result<(), Errno> {
        match file {
            line::fs::ident::IdMapFile::Setgroups => {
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

    fn set_res_uid(&mut self, ruid: u32, euid: u32, suid: u32) -> Result<(), Errno> {
        let holds = |v: u32| v == self.uid || v == self.euid || v == self.suid;
        let allowed = |v: u32| v == u32::MAX || holds(v);
        if !self.is_privileged() && (!allowed(ruid) || !allowed(euid) || !allowed(suid)) {
            return Err(Errno::EPERM);
        }
        for value in [ruid, euid, suid] {
            if value != u32::MAX && Self::kernel_id(self.uid_map.as_ref(), value).is_none() {
                return Err(Errno::EINVAL);
            }
        }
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
    pub(crate) fn process(&self) -> Arc<Process<Platform>> {
        self.thread.borrow().process.clone()
    }

    pub(crate) fn set_task_comm(&self, comm: &[u8]) {
        let mut new_comm = [0u8; line_common_linux::TASK_COMM_LEN];
        let comm = &comm[..comm.len().min(line_common_linux::TASK_COMM_LEN - 1)];
        new_comm[..comm.len()].copy_from_slice(comm);
        self.comm.set(new_comm);
    }

    pub(crate) fn sys_prctl(&self, arg: PrctlArg) -> Result<usize, Errno> {
        match arg {
            PrctlArg::GetName(name) => name
                .write_slice_at_offset::<Platform>(0, &self.comm.get())
                .ok_or(Errno::EFAULT)
                .map(|()| 0),
            PrctlArg::SetName(name) => {
                let mut name_buf = [0u8; line_common_linux::TASK_COMM_LEN - 1];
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
                Ok(0)
            }
            PrctlArg::CapAmbient(op) => match op {
                1 | 2 | 4 => Ok(0),
                _ => Err(Errno::EPERM),
            },
            PrctlArg::CapBSetRead(cap) => {
                if cap > line_common_linux::CapSet::LAST_CAP.bits().trailing_zeros() as usize {
                    return Err(Errno::EINVAL);
                }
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

const FUTEX_OWNER_DIED: u32 = 0x4000_0000;
const FUTEX_WAITERS: u32 = 0x8000_0000;
const FUTEX_TID_MASK: u32 = 0x3fff_ffff;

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
    fn handle_futex_death(&self, futex_addr: UserPtr<u32>, _pending_op: bool) -> Result<(), Errno> {
        if !futex_addr.as_usize().is_multiple_of(4) {
            return Err(Errno::EINVAL);
        }
        let futex_addr = UserPtrMut::from_usize(futex_addr.as_usize());

        let Some(word) = futex_addr.read_at_offset::<Platform>(0) else {
            return Err(Errno::EFAULT);
        };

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

#[cfg(target_arch = "x86_64")]
fn fixup_stale_stack_pointers<Platform: ShimPlatform>(
    relocations: &line::mm::AddressRelocations,
    child_rsp: usize,
    child_fs_base: Option<usize>,
) {
    const STACK_SCAN_MARGIN: usize = 4 * 1024;
    const MIN_POINTER_ALIGN: usize = 16;
    for (source_range, dest_base) in relocations.ranges() {
        let dest_base = *dest_base;
        let dest_top = dest_base + source_range.len();
        if !(dest_base..dest_top).contains(&child_rsp) {
            continue;
        }
        let scan_start = child_rsp.saturating_sub(STACK_SCAN_MARGIN).max(dest_base);
        let mut addr = scan_start;
        while addr < dest_top {
            let slot = UserPtrMut::<usize>::from_usize(addr);
            if let Some(value) = slot.read_at_offset::<Platform>(0)
                && let Some(translated) = relocations.translate(value)
                && (relocations.is_in_destination_executable_range(translated)
                    || (dest_base..dest_top).contains(&translated)
                    || (value.is_multiple_of(MIN_POINTER_ALIGN)
                        && relocations.is_in_destination_heap_range(translated))
                    || child_fs_base == Some(translated))
            {
                let _ = slot.write_at_offset::<Platform>(0, translated);
            }
            addr += core::mem::size_of::<usize>();
        }
        break;
    }
}

#[cfg(target_arch = "x86_64")]
fn fixup_stale_elf_data_pointers<Platform: ShimPlatform>(
    relocations: &line::mm::AddressRelocations,
) {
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
                let _ = slot.write_at_offset::<Platform>(0, translated);
            }
            addr += core::mem::size_of::<usize>();
        }
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    pub(crate) fn prepare_for_exit(&mut self) {
        line_util_log::debug!(tid:% = self.tid.get(); "prepare_for_exit: entry (Task dropping)");
        let _ = self.process().detach_pm_for_vfork_execve(&self.global.line);
        let (notify, process_exited) = self.thread.borrow().detach_from_process_deferred();
        line_util_log::debug!(tid:% = self.tid.get(), process_exited:% = process_exited; "prepare_for_exit: detach_from_process done");
        if process_exited {
            self.close_all_fds_on_process_exit();
            self.detach_sysv_shm_on_process_exit();
            self.global.proc_self_info.write().remove(self.pid.get());
            let orphans = self.process().take_children();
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

            if let Some(exit_signal) = self.process().exit_signal
                && let Ok(signal) = line_common_linux::signal::Signal::try_from(exit_signal)
                && let Some(parent) = self
                    .process()
                    .live_parent()
                    .or_else(|| self.global.bootstrap_process.get().cloned())
                && !Arc::ptr_eq(&parent, &self.process())
            {
                let status = self.process().inner.lock().exit_status;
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

        if let Some(clear_child_tid) = self.thread.borrow().clear_child_tid.take() {
            let _ = clear_child_tid.write_at_offset::<Platform>(0, 0);
            let clear_child_tid = UserPtrMut::from_usize(clear_child_tid.as_usize());
            let _ = self.sys_futex(line_common_linux::FutexArgs::Wake {
                addr: clear_child_tid,
                flags: line_common_linux::FutexFlags::empty(),
                count: 1,
            });
        }
        if let Some(robust_list) = self.thread.borrow().robust_list.take() {
            let _ = self.wake_robust_list(robust_list);
        }
        if !process_exited {
            self.global.pid_namespaces.release(self.tid.get());
        }
        if process_exited {
            let ns = self.pid_ns.get();
            if ns != crate::syscalls::pidns::INITIAL_NS && self.ns_pid.get() == 1 {
                self.global.pid_namespaces.init_exited(ns);
            }
            let release = |_r: Range<usize>, vm: VmFlags| {
                (!vm.is_empty() || vm.contains(VmFlags::VM_OWN_FORK_PADDING))
                    && !vm.contains(VmFlags::VM_FOREIGN_LIVE_NEVER_REPLACE)
            };
            if let Err(err) = unsafe { self.process().pm().release_memory(release) } {
                line_util_log::warn!(tid:% = self.tid.get(), err:? = err; "prepare_for_exit: release_memory failed");
            }
        }
        if process_exited {
            self.signal_native_vfork_gate();
        }
        if process_exited {
            self.release_record_locks();
            self.global.registry_remove(self.pid.get());
        }
        let native_fork_child_pid = NATIVE_FORK_CHILD_PID.load(Ordering::Relaxed);
        let ends_host_process = process_exited
            && IS_NATIVE_FORK_CHILD.load(Ordering::Relaxed)
            && native_fork_child_pid != 0
            && native_fork_child_pid == self.pid.get();
        if ends_host_process {
            let code = match self.process().wait_for_exit() {
                ExitStatus::Exit(code) => i32::from(code) & 0xff,
                ExitStatus::Signal(sig) => 128 + sig.as_i32(),
            };
            self.global.platform.exit_native_fork_child(code);
        }
    }

    pub(crate) fn sys_exit(&self, status: i32) {
        self.global.platform.end_fork_child_verification();
        self.exit_thread(status.trunc());
    }

    pub(crate) fn sys_exit_group(&self, status: i32) {
        self.global.platform.end_fork_child_verification();
        self.exit_group(ExitStatus::Exit(status.trunc()));
    }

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
        const SIGCHLD: i32 = 17;
        const CLD_EXITED: i32 = 1;
        const CLD_KILLED: i32 = 2;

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
            _ => {
                log_unsupported!("waitid idtype={idtype}");
                return Err(Errno::ECHILD);
            }
        };
        let target_pid = if target_pid > 0 {
            self.resolve_guest_pid(target_pid).unwrap_or(i32::MAX)
        } else {
            target_pid
        };

        let cross_process_target = if target_pid == -1 {
            process.children.lock().is_empty() && !process.cross_process_children.lock().is_empty()
        } else {
            process.find_cross_process_child(target_pid).is_some()
        };
        let cross_process_result = if cross_process_target {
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
            let _ = infop
                .write_at_offset::<Platform>(4, self.guest_pid_of(child_pid).unwrap_or(child_pid));
            let _ = infop.write_at_offset::<Platform>(5, 0);
            let _ = infop.write_at_offset::<Platform>(6, status);
        }

        Ok(0)
    }

    pub(crate) fn sys_wait4(
        &self,
        pid: i32,
        wstatus: Option<UserPtrMut<i32>>,
        options: i32,
        _rusage: Option<UserPtrMut<u8>>,
    ) -> Result<usize, Errno> {
        const WAIT4_REPOLL_INTERVAL: core::time::Duration = core::time::Duration::from_millis(15);
        const WNOHANG: i32 = 0x1;
        enum AnyChildExit {
            Thread(i32, ExitStatus),
            CrossProcess(i32, u32),
        }
        let no_hang = options & WNOHANG != 0;
        let process = self.process();

        let pid = if pid == 0 { -1 } else { pid };

        let pid = if pid > 0 {
            self.resolve_guest_pid(pid).unwrap_or(i32::MAX)
        } else {
            pid
        };
        let reported_pid = |internal: i32| self.guest_pid_of(internal).unwrap_or(internal);

        if !(pid > 0 || pid == -1) {
            log_unsupported!("wait4 with pid={pid} (wait for another process group)");
            return Err(Errno::ECHILD);
        }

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
            if let Some(child_host) = self.global.platform.cross_process_child_host_pid(handle) {
                self.global
                    .release_cross_process_fork_slot_for_child(child_host);
            }
            let reported = reported_pid(pid);
            self.global.pid_namespaces.release(pid);
            let encoded = decode_cross_process_wait_status(raw_exit);
            if let Some(wstatus) = wstatus {
                let _ = wstatus.write_at_offset::<Platform>(0, encoded);
            }
            return Ok(usize::try_from(reported).unwrap_or(0));
        }

        let (child_pid, exit_status) = if pid == -1 {
            if process.children.lock().is_empty()
                && process.cross_process_children.lock().is_empty()
            {
                return Err(Errno::ECHILD);
            }
            let mut found: Option<AnyChildExit> = None;
            let mut poll_once = || {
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
                loop {
                    match self
                        .wait_cx()
                        .with_timeout(WAIT4_REPOLL_INTERVAL)
                        .wait_until(&mut poll_once)
                    {
                        Ok(()) => break,
                        Err(line::event::wait::WaitError::TimedOut) => {}
                        Err(line::event::wait::WaitError::Interrupted) => {
                            if !poll_once() {
                                return Err(Errno::EINTR);
                            }
                            break;
                        }
                    }
                }
            }
            match found.expect("poll_once only returns true after `found` is set") {
                AnyChildExit::CrossProcess(cross_pid, raw_exit) => {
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

        process.children.lock().retain(|(p, _)| *p != child_pid);
        self.xproc_unregister(child_pid);

        let reported = reported_pid(child_pid);
        self.global.pid_namespaces.release(child_pid);

        let encoded = match exit_status {
            ExitStatus::Exit(code) => (i32::from(code) & 0xff) << 8,
            ExitStatus::Signal(sig) => sig.as_i32() & 0x7f,
        };
        if let Some(wstatus) = wstatus {
            let _ = wstatus.write_at_offset::<Platform>(0, encoded);
        }

        Ok(usize::try_from(reported).unwrap_or(0))
    }
}

type ThreadLocalDescriptor = UserPtrMut<u8>;
type SharedFileStates<Platform, FS> = Option<(
    Arc<super::file::FilesState<Platform, FS>>,
    Arc<super::file::FsState<Platform>>,
)>;

struct NewThreadArgs<Platform: ShimPlatform, FS: ShimFS> {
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
        self.do_clone(ctx, args, false)
    }

    pub(crate) fn sys_clone3(
        &self,
        ctx: &line_common_linux::PtRegs,
        args: UserPtr<line_common_linux::CloneArgs>,
    ) -> Result<usize, Errno> {
        let args = args.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        self.do_clone(ctx, &args, true)
    }

    pub(crate) fn sys_unshare(&self, flags: u64) -> Result<usize, Errno> {
        const UNSHAREABLE: CloneFlags = CloneFlags::THREAD
            .union(CloneFlags::SIGHAND)
            .union(CloneFlags::VM);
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
            self.set_creds(self.creds().in_new_user_namespace());
            return Ok(0);
        }
        log_unsupported!("unshare with unsupported flags: {flags:?}");
        Err(Errno::EPERM)
    }

    fn reserve_cross_process_fork_slot(&self) -> Option<usize> {
        const ADMISSION_POLL_ITERATIONS: u32 = 80;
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
            let _ = self
                .wait_cx()
                .with_timeout(core::time::Duration::from_millis(100))
                .sleep();
        }
        None
    }

    #[cfg(target_arch = "x86_64")]
    #[allow(clippy::too_many_arguments)]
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

        line_util_log::debug!(tid:% = self.tid.get(); "clone: try_cross_process_fork entry");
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

        let mut inherited_pipes: alloc::vec::Vec<(i32, line::platform::ForkPipeBridge)> =
            alloc::vec::Vec::new();
        let mut inherited_files: alloc::vec::Vec<line::platform::ForkInheritedFile> =
            alloc::vec::Vec::new();
        let mut inherited_eventfds: alloc::vec::Vec<line::platform::ForkInheritedEventfd> =
            alloc::vec::Vec::new();
        let mut unix_to_carry: alloc::vec::Vec<usize> = alloc::vec::Vec::new();
        let mut uncarriable = 0usize;
        let mut uncarriable_kinds: alloc::vec::Vec<&'static str> = alloc::vec::Vec::new();
        let mut uncarriable_cloexec = 0usize;
        let mut dropped_cloexec = 0usize;
        let mut dropped_pty = 0usize;
        let mut pty_masters_to_carry: alloc::vec::Vec<(usize, u32, bool)> = alloc::vec::Vec::new();
        let mut shm_to_carry: alloc::vec::Vec<(usize, alloc::string::String, usize, u32, bool)> =
            alloc::vec::Vec::new();
        let mut snap_to_carry: alloc::vec::Vec<usize> = alloc::vec::Vec::new();
        let mut inet_to_carry: alloc::vec::Vec<(usize, alloc::string::String)> =
            alloc::vec::Vec::new();
        let mut dropped_inet = 0usize;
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
                                    fd == 0,
                                ),
                            )
                        }
                    };
                    bridge.set_cloexec(self.raw_fd_is_cloexec(*raw_fd));
                    inherited_pipes.push((fd, bridge));
                }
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
        if uncarriable != 0 {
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

        let pm = self.process().pm();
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
        let heap_top = pm.tracked_region_summary().1;
        let ranges: alloc::vec::Vec<(core::ops::Range<usize>, usize)> = layout
            .iter()
            .filter(|(_, flags, _)| !withheld_from_child(*flags))
            .map(|(range, _, _)| (range.clone(), range.start))
            .collect();

        let mut sorted: alloc::vec::Vec<_> = layout
            .iter()
            .filter(|(_, f, _)| {
                let f = line::mm::linux::VmFlags::from_bits_truncate(*f);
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
        if let Some(idx) = fork_slot {
            match handle.and_then(|h| self.global.platform.cross_process_child_host_pid(h)) {
                Some(child_host) => self.global.bind_cross_process_fork_slot(idx, child_host),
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

    #[allow(clippy::too_many_arguments, clippy::similar_names)]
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
        let result = self.global.with_shimwide_locks_held(
            || {
                let r = unsafe { self.global.platform.native_fork() };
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
                Some(line::platform::CrossProcessChildHandle(
                    usize::try_from(child_pid).expect("a real fork() child pid is always positive"),
                ))
            }
        }
    }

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
        core::mem::forget(self.creds());
        if new_user_namespace {
            self.set_creds(self.creds().in_new_user_namespace());
        }
        {
            let _private = line_util_log::PrivateAllocGuard::new();
            let fresh = line::sync::futex::FutexManager::new();
            let manager = Arc::as_ptr(&self.global.futex_manager).cast_mut();
            core::mem::forget(unsafe { core::ptr::replace(manager, fresh) });
        }
        let old_pid = self.pid.get();
        let old_process = self.process();
        self.xproc_preregister_child(
            new_pid,
            old_process.pgid.load(core::sync::atomic::Ordering::Relaxed),
        );

        let old_pm = old_process.pm();
        let regions = old_pm.tracked_regions();
        let (_, brk) = old_pm.tracked_region_summary();
        let (new_pm, _adopted, _shared) = line::mm::PageManager::new_adopting_inherited_memory(
            &self.global.line,
            regions.into_iter(),
            brk,
            core::iter::empty(),
        );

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
            (exit_signal != 0).then_some(i32::try_from(exit_signal).unwrap_or(0)),
        );
        core::mem::forget(self.thread.replace(new_thread));
        core::mem::forget(self.signals.replace(new_signals));
        if let Some((files, fs)) = shared_state {
            if self.files.try_borrow_mut().is_err() || self.fs.try_borrow_mut().is_err() {}
            core::mem::forget(self.files.replace(files));
            core::mem::forget(self.fs.replace(fs));
            unsafe {
                self.wait_state
                    .replace_forgetting_old(crate::wait::WaitState::new(self.global.platform));
            }
        }

        self.thread
            .borrow()
            .remote
            .handle
            .set(Box::new(self.wait_state.thread_handle()))
            .ok();

        self.global.proc_self_info.write().inherit(old_pid, new_pid);

        self.ppid.set(old_pid);
        self.pid.set(new_pid);
        self.tid.set(new_pid);
        self.pid_ns.set(child_ns.0);
        self.ns_pid.set(child_ns.1);
        self.ns_tid.set(child_ns.2);
        self.process()
            .pgid
            .store(old_process.pgid.load(Ordering::Relaxed), Ordering::Relaxed);
        self.process()
            .sid
            .store(old_process.sid.load(Ordering::Relaxed), Ordering::Relaxed);
        self.global.registry_insert(new_pid, self.process());
        self.attached_pty_id.set(None);
        self.global.platform.set_process_guest_pid(new_pid);
        self.install_proc_live_views();
        self.xproc_publish_identity(new_pid, old_pid);
    }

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

    #[allow(clippy::similar_names)]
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

        if !clone3 && !flags.contains(CloneFlags::PIDFD) {
            flags.remove(CloneFlags::DETACHED);
        }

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
            | CloneFlags::NEWUSER
            | CloneFlags::NEWPID
            | CloneFlags::SYSVSEM
            | CloneFlags::CLEAR_SIGHAND;

        if flags.intersects(NAMESPACE_FLAGS) {
            log_unsupported!(
                "clone with namespace flags (refused with EPERM): {:?}",
                flags & NAMESPACE_FLAGS
            );
            return Err(Errno::EPERM);
        }
        if flags.contains(CloneFlags::NEWUSER)
            && flags.intersects(CloneFlags::THREAD | CloneFlags::SIGHAND | CloneFlags::VM)
            || flags.contains(CloneFlags::NEWUSER | CloneFlags::FS)
        {
            log_unsupported!("clone with CLONE_NEWUSER and a flag it cannot share: {flags:?}");
            return Err(Errno::EINVAL);
        }
        if flags.contains(CloneFlags::CLEAR_SIGHAND | CloneFlags::SIGHAND) {
            return Err(Errno::EINVAL);
        }
        if flags.contains(CloneFlags::NEWPID)
            && flags.intersects(
                CloneFlags::THREAD | CloneFlags::VM | CloneFlags::SIGHAND | CloneFlags::PARENT,
            )
        {
            log_unsupported!("clone with CLONE_NEWPID and a flag it cannot share: {flags:?}");
            return Err(Errno::EINVAL);
        }
        if flags.intersects(!supported_clone_flags) {
            log_unsupported!(
                "clone with unsupported flags: {:?}",
                flags & !supported_clone_flags
            );
            return Err(Errno::EINVAL);
        }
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
        let cross_process_exit_signal = (exit_signal != 0)
            .then(|| i32::try_from(exit_signal).unwrap_or(0))
            .and_then(|raw| line_common_linux::signal::Signal::try_from(raw).ok());

        let tls = if flags.contains(CloneFlags::SETTLS) {
            let addr = tls.trunc();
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

        let make_fs = || {
            if flags.contains(CloneFlags::FS) {
                self.fs.borrow().clone()
            } else {
                alloc::sync::Arc::new((**self.fs.borrow()).clone())
            }
        };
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
        let child_ns_id = if flags.contains(CloneFlags::NEWPID) {
            let platform = self.global.platform;
            let alive = |internal: i32| {
                self.global
                    .process_table
                    .lookup(internal)
                    .is_some_and(|view| platform.is_process_alive(view.host_pid))
            };
            let created = self.global.pid_namespaces.create(self.pid_ns.get(), &alive);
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
            let vforked = flags.contains(CloneFlags::VFORK);

            let shares_with_parent =
                flags.contains(CloneFlags::FS) || flags.contains(CloneFlags::FILES);
            if !shares_with_parent {}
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
                if handle.0 == 0 {
                    line_util_log::debug!(
                        tid:% = self.tid.get();
                        "clone: native fork() child resuming -- reporting guest fork() return value 0"
                    );
                    return Ok(0);
                }
                self.process()
                    .register_cross_process_child(child_tid, handle);
                self.xproc_child_spawned(child_tid, handle);
                self.arm_cross_process_exit_notifier(child_tid, handle, cross_process_exit_signal);
                line_util_log::debug!(
                    parent_tid:% = self.tid.get(), child_tid:% = child_tid;
                    "clone: spawned cross-process fork() child (no in-process duplicate made)"
                );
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
                let cache_guard = self.global.elf_patch_cache.lock();
                let (dest_pm, relocations) = self.global.platform.with_fork_duplicate_claim_owner(
                    child_tid,
                    || unsafe { self.process().pm().duplicate(&self.global.line) },
                )
                .map_err(|err| {
                    line_util_log::error!(err:% = err; "failed to duplicate address space for fork()");
                    Errno::ENOMEM
                })?;
                drop(cache_guard);
                let relocations = match self.global.platform.current_thread_fork_relocations() {
                    Some(ancestor) => relocations.merge_ancestor_ranges(&ancestor),
                    None => relocations,
                };
                (Arc::new(dest_pm), relocations)
            };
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
            let child_shared_pending = Arc::new(Mutex::new(super::signal::PendingSignals::new()));
            let thread = crate::syscalls::process::ThreadState::new_process(
                child_tid,
                dest_pm,
                vforked,
                Some(Arc::downgrade(&self.process())),
                child_shared_pending.clone(),
                (exit_signal != 0).then_some(i32::try_from(exit_signal).unwrap_or(0)),
            );
            thread.process.limits.copy_from(&self.process().limits);
            thread.process.pgid.store(
                self.sys_getpgid(0).unwrap_or(self.pid.get()),
                Ordering::Relaxed,
            );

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

                if let Some(explicit_sp) = sp {
                    let translated_sp = relocations.translate(explicit_sp).unwrap_or(explicit_sp);
                    child_ctx.rsp = translated_sp;
                    child_ctx.rbp = translated_sp;
                }

                let sanitized = child_ctx.sanitize_for_user_return();
                debug_assert!(
                    sanitized,
                    "forked child's rip/rsp left the user address range"
                );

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
                let fork_verify_heal_guard = self.global.platform.lock_fork_verify_heal();
                fixup_stale_stack_pointers::<Platform>(
                    &relocations,
                    child_ctx.rsp,
                    child_fs_base_for_stack_scan,
                );
                fixup_stale_elf_data_pointers::<Platform>(&relocations);
                drop(fork_verify_heal_guard);
            }

            #[cfg(target_arch = "x86_64")]
            let cross_process_gprs = {
                let mut source_ctx = ctx.clone();
                let sanitized = source_ctx.sanitize_for_user_return();
                debug_assert!(
                    sanitized,
                    "forked child's rip/rsp left the user address range"
                );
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
                    fs_base: 0,
                })
            };
            #[cfg(not(target_arch = "x86_64"))]
            let cross_process_gprs: Option<line::platform::ForkFullGprSnapshot> = None;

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

                let child_fs_base_verified_in_destination =
                    child_fs_base != parent_fs_base && relocations.is_in_destination(child_fs_base);
                if child_fs_base_verified_in_destination {
                    let slot = UserPtrMut::<usize>::from_usize(child_fs_base);
                    let _ = slot.write_at_offset::<Platform>(0, child_fs_base);
                }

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

            #[cfg(target_arch = "x86_64")]
            let cross_process_fs_base = self
                .global
                .platform
                .get_arch_specific_register(&ArchSpecificRegister::FsBase)
                .map_err(Errno::from)?;
            #[cfg(not(target_arch = "x86_64"))]
            let cross_process_fs_base: usize = 0;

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

            let vfork_child = flags.contains(CloneFlags::VFORK);
            if vfork_child {
                line_util_log::debug!(
                    tid:% = self.tid.get();
                    "clone: cross-process fork() skipped for a vfork child (shares the parent's \
                     address space by design; nothing was duplicated to transfer)"
                );
            }
            let mut fork_slot: Option<usize> = None;
            if !vfork_child
                && fd_complexity.beyond_stdio == 0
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
                self.global.release_unbound_cross_process_fork_slot(idx);
            }

            self.process()
                .children
                .lock()
                .push((child_tid, thread.process.clone()));
            let host = self.global.platform.current_host_pid();
            self.xproc_register_local(child_tid, &thread.process, host, false);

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
        line_util_log::debug!(
            child_tid:% = child_tid,
            parent_pid:% = self.pid.get();
            "clone: request registered"
        );
        thread.init_state.set(init_state);
        thread.clear_child_tid.set(clear_child_tid);

        let vfork_child_process =
            (is_process_clone && flags.contains(CloneFlags::VFORK)).then(|| thread.process.clone());

        self.global.platform.set_next_spawned_thread_guest_pid(pid);
        if !is_process_clone && let Some(stack_top) = sp {
            self.global
                .platform
                .note_spawned_guest_thread_stack(stack_top);
        }

        if is_process_clone {
            self.global
                .proc_self_info
                .write()
                .inherit(self.pid.get(), pid);
            self.xproc_publish_identity(pid, self.pid.get());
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
                        credentials: RefCell::new(if flags.contains(CloneFlags::NEWUSER) {
                            Arc::new(self.creds().in_new_user_namespace())
                        } else {
                            self.creds()
                        }),
                        comm: self.comm.clone(),
                        dumpable: self.dumpable.clone(),
                        fs: make_fs().into(),
                        files: make_files().into(),
                        signals: RefCell::new({
                            let signals = self
                                .signals
                                .borrow()
                                .clone_for_new_task(child_shared_pending);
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
            return Err(Errno::ENOMEM);
        }
        line_util_log::debug!(
            parent_tid:% = self.tid.get(),
            child_tid:% = child_tid,
            flags:? = flags,
            is_process_clone:% = is_process_clone;
            "clone: spawned new task"
        );
        if is_process_clone {}

        if let Some(vfork_child_process) = vfork_child_process {
            vfork_child_process.wait_for_vfork_done();
        }

        Ok(usize::try_from(self.guest_pid_of(child_tid).unwrap_or(child_tid)).unwrap_or(0))
    }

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

    pub(crate) fn sys_gettid(&self) -> i32 {
        self.guest_tid()
    }
}

pub(crate) const RLIMIT_NOFILE_CUR: usize = 1024;
const RLIMIT_NOFILE_MAX: usize = 1024 * 1024;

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
            if new_limit.rlim_max > old_rlimit.rlim_max {
                return Err(Errno::EPERM);
            }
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

    pub(crate) fn sys_prlimit(
        &self,
        pid: i32,
        resource: line_common_linux::RlimitResource,
        new_rlim: Option<UserPtr<line_common_linux::Rlimit64>>,
        old_rlim: Option<UserPtrMut<line_common_linux::Rlimit64>>,
    ) -> Result<(), Errno> {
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

    pub(crate) fn sys_getrlimit(
        &self,
        resource: line_common_linux::RlimitResource,
        rlim: UserPtrMut<line_common_linux::Rlimit>,
    ) -> Result<(), Errno> {
        let old_limit = self.do_prlimit(resource, None)?;
        rlim.write_at_offset::<Platform>(0, old_limit)
            .ok_or(Errno::EFAULT)
    }

    pub(crate) fn sys_setrlimit(
        &self,
        resource: line_common_linux::RlimitResource,
        rlim: UserPtr<line_common_linux::Rlimit>,
    ) -> Result<(), Errno> {
        let new_limit = rlim.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        let _ = self.do_prlimit(resource, Some(new_limit))?;
        Ok(())
    }

    pub(crate) fn sys_set_robust_list(&self, head: usize) {
        let head = UserPtr::from_usize(head);
        self.thread.borrow().robust_list.set(Some(head));
    }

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

    pub(crate) fn real_time_as_duration_since_epoch(&self) -> Result<core::time::Duration, Errno> {
        let now = self.global.platform.current_time();
        let unix_epoch = <Platform as TimeProvider>::SystemTime::UNIX_EPOCH;
        now.duration_since(&unix_epoch).map_err(|_| Errno::EINVAL)
    }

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
            line_common_linux::ClockId::RealTime => self.real_time_as_duration_since_epoch()?,
            line_common_linux::ClockId::Monotonic => self
                .global
                .platform
                .now()
                .duration_since(&self.global.boot_time),
            line_common_linux::ClockId::MonotonicCoarse
            | line_common_linux::ClockId::MonotonicRaw
            | line_common_linux::ClockId::Boottime => self
                .global
                .platform
                .now()
                .duration_since(&self.global.boot_time),
            line_common_linux::ClockId::RealTimeCoarse => {
                self.real_time_as_duration_since_epoch()?
            }
            line_common_linux::ClockId::ProcessCputimeId
            | line_common_linux::ClockId::ThreadCputimeId => {
                let cpu = self.global.platform.cpu_time();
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
                Ok(self.global.boot_time.checked_add(duration))
            }
            _ => {
                let current_time = self.gettime_as_duration(clock_id)?;
                Ok(self
                    .global
                    .platform
                    .now()
                    .checked_add(duration.checked_sub(current_time).unwrap_or(Duration::ZERO)))
            }
        }
    }

    pub(crate) fn sys_clock_getres(
        &self,
        clockid: line_common_linux::ClockId,
        res: TimeParam,
    ) -> Result<(), Errno> {
        let resolution = match clockid {
            line_common_linux::ClockId::MonotonicCoarse
            | line_common_linux::ClockId::RealTimeCoarse => Duration::from_millis(4),
            line_common_linux::ClockId::RealTime
            | line_common_linux::ClockId::Monotonic
            | line_common_linux::ClockId::MonotonicRaw
            | line_common_linux::ClockId::Boottime
            | line_common_linux::ClockId::ProcessCputimeId
            | line_common_linux::ClockId::ThreadCputimeId => Duration::from_nanos(1),
            _ => {
                log_unsupported!("getres for {clockid:?}");
                return Err(Errno::EINVAL);
            }
        };

        res.write::<Platform>(resolution)
    }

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

        let wait_cx = self.wait_cx();
        let wait_cx = if is_abs {
            wait_cx.with_deadline(self.duration_since_epoch_to_deadline(clockid, request)?)
        } else {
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
            }
        }

        Ok(())
    }

    pub(crate) fn sys_gettimeofday(
        &self,
        tv: Option<UserPtrMut<line_common_linux::TimeVal>>,
        tz: Option<UserPtrMut<line_common_linux::TimeZone>>,
    ) -> Result<(), Errno> {
        if let Some(tz) = tz {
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

    pub(crate) fn sys_alarm(&self, seconds: u32) -> Result<u32, Errno> {
        let (prev, _prev_interval) =
            self.arm_real_timer(Duration::from_secs(u64::from(seconds)), None)?;
        if prev.is_zero() {
            Ok(0)
        } else {
            let extra = u64::from(prev.subsec_nanos() > 0);
            Ok(u32::try_from(prev.as_secs() + extra).unwrap_or(u32::MAX))
        }
    }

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

    pub(crate) fn sys_setitimer(
        &self,
        which: IntervalTimer,
        new_value: Option<UserPtr<ItimerVal>>,
        old_value: Option<UserPtrMut<ItimerVal>>,
    ) -> Result<(), Errno> {
        let new = match new_value {
            Some(ptr) => ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?,
            None => ItimerVal::default(),
        };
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

    pub(crate) fn sys_pause(&self) -> Result<(), Errno> {
        match self.wait_cx().sleep() {
            WaitError::Interrupted => Err(Errno::EINTR),
            WaitError::TimedOut => unreachable!("pause sleep has no deadline"),
        }
    }

    pub(crate) fn sys_getpid(&self) -> i32 {
        self.guest_pid()
    }

    pub(crate) fn sys_getppid(&self) -> i32 {
        self.guest_pid_of(self.ppid.get()).unwrap_or(0)
    }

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

    pub(crate) fn lookup_process(&self, pid: i32) -> Option<Arc<Process<Platform>>> {
        if pid == self.pid.get() {
            return Some(self.process());
        }
        self.process()
            .find_child(pid)
            .or_else(|| self.global.registry_get(pid))
    }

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

    pub(crate) fn is_session_leader(&self) -> bool {
        self.process().sid.load(Ordering::Relaxed) == self.pid.get()
    }

    pub(crate) fn sys_getuid(&self) -> u32 {
        self.creds().visible_uid()
    }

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

    pub(crate) fn sys_geteuid(&self) -> u32 {
        self.creds().visible_euid()
    }

    pub(crate) fn sys_getgid(&self) -> u32 {
        self.creds().visible_gid()
    }

    pub(crate) fn sys_getegid(&self) -> u32 {
        self.creds().visible_egid()
    }

    pub(crate) fn peer_cred(&self) -> line_common_linux::Ucred {
        let c = self.creds();
        line_common_linux::Ucred {
            pid: self.pid.get().cast_unsigned(),
            uid: c.euid,
            gid: c.egid,
        }
    }

    pub(crate) fn scm_cred(&self) -> line_common_linux::Ucred {
        let c = self.creds();
        line_common_linux::Ucred {
            pid: self.pid.get().cast_unsigned(),
            uid: c.visible_uid(),
            gid: c.visible_gid(),
        }
    }

    pub(crate) fn creds(&self) -> Arc<Credentials> {
        self.credentials.borrow().clone()
    }

    pub(crate) fn set_creds(&self, c: Credentials) {
        line::fs::ident::set(c.euid, c.egid);
        *self.credentials.borrow_mut() = Arc::new(c);
    }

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

    pub(crate) fn sys_setuid(&self, uid: u32) -> Result<(), Errno> {
        self.update_creds(|c| c.set_uid(uid))
    }

    pub(crate) fn sys_setgid(&self, gid: u32) -> Result<(), Errno> {
        self.update_creds(|c| c.set_gid(gid))
    }

    pub(crate) fn sys_setresuid(&self, ruid: u32, euid: u32, suid: u32) -> Result<(), Errno> {
        self.update_creds(|c| c.set_res_uid(ruid, euid, suid))
    }

    pub(crate) fn sys_setresgid(&self, rgid: u32, egid: u32, sgid: u32) -> Result<(), Errno> {
        self.update_creds(|c| c.set_res_gid(rgid, egid, sgid))
    }

    pub(crate) fn sys_setreuid(&self, ruid: u32, euid: u32) -> Result<(), Errno> {
        self.update_creds(|c| c.set_re_uid(ruid, euid))
    }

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
        let creds_spec = if new_user_namespace {
            self.creds().in_new_user_namespace().to_spec()
        } else {
            self.creds().to_spec()
        };
        alloc::format!(
            "task-state:{}\t{}\t{}{identity}",
            self.fs.borrow().cwd.read().clone(),
            creds_spec,
            self.process().seccomp.to_spec(),
        )
    }

    pub(crate) fn install_task_state(&self, spec: &str) -> Option<()> {
        let mut parts = spec.splitn(7, '\t');
        let cwd = parts.next()?;
        let credentials = parts.next()?;
        let parsed = Credentials::from_spec(credentials)?;
        self.set_creds(parsed);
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

    pub(crate) fn sys_setfsuid(&self, uid: u32) -> u32 {
        let mut c = (*self.creds()).clone();
        let previous = c.fsuid;
        if c.is_privileged() || uid == c.uid || uid == c.euid || uid == c.suid || uid == previous {
            c.fsuid = uid;
            self.set_creds(c);
        }
        previous
    }

    pub(crate) fn sys_setfsgid(&self, gid: u32) -> u32 {
        let mut c = (*self.creds()).clone();
        let previous = c.fsgid;
        if c.is_privileged() || gid == c.gid || gid == c.egid || gid == c.sgid || gid == previous {
            c.fsgid = gid;
            self.set_creds(c);
        }
        previous
    }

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
    pub(crate) fn sys_sched_setaffinity(
        &self,
        _pid: Option<i32>,
        len: usize,
        mask: UserPtr<u8>,
    ) -> Result<usize, Errno> {
        if len == 0 {
            return Err(Errno::EINVAL);
        }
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
            return Err(Errno::EINVAL);
        }
        Ok(0)
    }

    pub(crate) fn sys_sched_getaffinity(&self, _pid: Option<i32>) -> CpuSet {
        let mut cpuset = bitvec::bitvec![u8, bitvec::order::Lsb0; 0; NR_CPUS];
        cpuset.iter_mut().for_each(|mut b| *b = true);
        CpuSet { bits: cpuset }
    }
}

pub(crate) const SCHED_OTHER: i32 = 0;

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    pub(crate) fn sys_sched_getparam(&self, _pid: Option<i32>) -> i32 {
        self.thread.borrow().sched_policy_priority.get().1
    }

    pub(crate) fn sys_sched_setparam(&self, _pid: Option<i32>, sched_priority: i32) {
        let (policy, _) = self.thread.borrow().sched_policy_priority.get();
        self.thread
            .borrow()
            .sched_policy_priority
            .set((policy, sched_priority));
    }

    pub(crate) fn sys_sched_getscheduler(&self, _pid: Option<i32>) -> i32 {
        self.thread.borrow().sched_policy_priority.get().0
    }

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

    pub(crate) fn sys_futex(&self, arg: line_common_linux::FutexArgs) -> Result<usize, Errno> {
        let res = match arg {
            FutexArgs::Wake { addr, flags, count } => {
                let shared = self.futex_is_cross_process(flags);
                let Some(count) = core::num::NonZeroU32::new(count) else {
                    return Ok(0);
                };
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
                let current_value = addr.read_at_offset::<Platform>(0);
                line_util_log::debug!(
                    tid:% = self.tid.get(),
                    addr:% = addr.as_usize(),
                    val:% = val,
                    current_value:? = current_value,
                    timeout:? = timeout;
                    "futex: WAIT enter"
                );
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
            FutexArgs::LockPi {
                addr,
                flags,
                timeout,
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
                let me = self.tid.get().cast_unsigned() & FUTEX_TID_MASK;
                loop {
                    let current = addr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
                    if current & FUTEX_TID_MASK == 0 {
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
                        return Err(Errno::EDEADLK);
                    }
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
                    return Err(Errno::EAGAIN);
                }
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
                    return Err(Errno::EPERM);
                }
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

const MAX_VEC: usize = 4096;
const MAX_TOTAL_BYTES: usize = 256 * 1024;

const SHEBANG_MAX_RECURSION: u32 = 6;

const SHEBANG_MAX_LINE: usize = 256;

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
    pub(crate) fn resolve_shebang(
        &self,
        mut path: alloc::string::String,
        mut argv: alloc::vec::Vec<alloc::ffi::CString>,
    ) -> Result<(alloc::string::String, alloc::vec::Vec<alloc::ffi::CString>), Errno> {
        for _ in 0..SHEBANG_MAX_RECURSION {
            let full_path = self.resolve_path(&path)?;
            let open_result =
                self.do_open(full_path, line::fs::OFlags::RDONLY, line::fs::Mode::empty());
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

    pub(crate) fn sys_execve(
        &self,
        pathname: UserPtr<core::ffi::c_char>,
        argv: UserPtr<UserPtr<core::ffi::c_char>>,
        envp: UserPtr<UserPtr<core::ffi::c_char>>,
        ctx: &mut line_common_linux::PtRegs,
    ) -> Result<usize, Errno> {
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
                base = UserPtr::from_usize(base.as_usize() + core::mem::size_of::<usize>());
            }
            Ok(out)
        }

        let fork_relocations = self.global.platform.current_thread_fork_relocations();

        let pathname = heal(pathname, fork_relocations.as_deref());
        let Some(path_cstr) = pathname.to_cstring::<Platform>() else {
            return Err(Errno::EFAULT);
        };
        let path = path_cstr.to_str().map_err(|_| Errno::ENOENT)?;

        line_util_log::debug!(
            tid:% = self.tid.get(), host_tid:% = self.global.platform.host_debug_tid(), path:% = path;
            "sys_execve: entry"
        );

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

        if path.ends_with("xfce4-session") {
            let comm_bytes = self.comm.get();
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

        if !self.kill_other_threads() {
            return Err(Errno::EBUSY);
        }

        self.global.platform.end_fork_child_verification();

        let _ = self.process().detach_pm_for_vfork_execve(&self.global.line);

        self.close_on_exec();

        if let Some(robust_list) = self.thread.borrow().robust_list.take() {
            let _ = self.wake_robust_list(robust_list);
        }
        self.thread.borrow().clear_child_tid.set(None);

        self.signals.borrow().reset_for_exec();

        let release = |_r: Range<usize>, vm: VmFlags| {
            (!vm.is_empty() || vm.contains(VmFlags::VM_OWN_FORK_PADDING))
                && !vm.contains(VmFlags::VM_FOREIGN_LIVE_NEVER_REPLACE)
        };
        if let Err(e) = unsafe { self.process().pm().release_memory(release) } {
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

        let argv_for_collision_retry = argv_vec.clone();
        let envp_for_collision_retry = envp_vec.clone();

        if let Err(e) = self.load_program(loader, argv_vec, envp_vec) {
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
            line_util_log::warn!(
                tid:% = self.tid.get(), path:% = path, error:? = e;
                "sys_execve: load_program failed after point of no return, killing process with SIGSEGV"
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

        self.init_thread_context(ctx);

        {
            self.process().signal_vfork_done();
            self.signal_native_vfork_gate();
        }
        Ok(0)
    }

    pub(crate) fn load_program(
        &self,
        mut loader: crate::loader::elf::ElfLoader<'_, Platform, FS>,
        argv: Vec<alloc::ffi::CString>,
        envp: Vec<alloc::ffi::CString>,
    ) -> Result<(), crate::loader::elf::ElfLoaderError> {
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
            self.global.platform.set_process_guest_pid(self.pid.get());
            self.global.proc_self_info.write().set(
                self.pid.get(),
                line::fs::procfs::ProcSelfInfo {
                    exe_path: alloc::string::String::from(loader.path()),
                    cmdline,
                    environ,
                    pid: self.pid.get(),
                    comm,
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
            self.publish_proc_seccomp();
        }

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
        self.global
            .proc_self_info
            .write()
            .with_mut(self.pid.get(), |info| info.auxv.clone_from(&load_info.auxv));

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
        self.thread
            .borrow()
            .remote
            .handle
            .set(Box::new(self.wait_state.thread_handle()))
            .ok();
    }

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
                        cs: 0x33,
                        eflags: 0,
                        rsp: load_info.user_stack_top,
                        ss: 0x2b,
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

                if let Some(tls) = tls {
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
                    let _ = child_tid_ptr.write_at_offset::<Platform>(0, self.guest_tid());
                }
            }
            ThreadInitState::ForkedChild(mut parent_ctx, fs_base, relocations, set_child_tid) => {
                #[cfg(target_arch = "x86_64")]
                {
                    parent_ctx.rax = 0;
                    self.sys_arch_prctl(ArchPrctlArg::SetFs(fs_base)).unwrap();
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

static CURRENT_CREDENTIALS: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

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

fn with_current_credentials<R>(f: impl FnOnce(&mut Credentials) -> R) -> Option<R> {
    let raw = CURRENT_CREDENTIALS.load(core::sync::atomic::Ordering::Relaxed);
    if raw == 0 {
        return None;
    }
    let cell = unsafe { &*(raw as *const RefCell<Arc<Credentials>>) };
    let mut borrowed = cell.try_borrow_mut().ok()?;
    let mut creds = (**borrowed).clone();
    let result = f(&mut creds);
    *borrowed = Arc::new(creds);
    Some(result)
}

pub(crate) fn apply_id_map_write(file: line::fs::ident::IdMapFile, buf: &[u8]) -> Result<(), u32> {
    match with_current_credentials(|creds| creds.apply_id_map(file, buf)) {
        Some(Ok(())) => Ok(()),
        Some(Err(errno)) => Err(i32::from(errno).cast_unsigned()),
        None => Err(i32::from(Errno::EPERM).cast_unsigned()),
    }
}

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
    #[test]
    fn sched_setaffinity_accepts_a_narrowed_mask_and_rejects_an_impossible_one() {
        let task = crate::syscalls::tests::init_platform(None);

        let available = task.sys_sched_getaffinity(None);
        assert!(
            available.bits.any(),
            "the read side must report at least one usable CPU"
        );

        let mask = [1u8, 0, 0, 0, 0, 0, 0, 0];
        task.sys_sched_setaffinity(None, mask.len(), UserPtr::from_ptr(mask.as_ptr()))
            .expect("pinning to CPU 0 must be accepted");

        let empty = [0u8; 8];
        assert_eq!(
            task.sys_sched_setaffinity(None, empty.len(), UserPtr::from_ptr(empty.as_ptr()))
                .unwrap_err(),
            Errno::EINVAL
        );
        assert_eq!(
            task.sys_sched_setaffinity(None, 0, UserPtr::from_ptr(mask.as_ptr()))
                .unwrap_err(),
            Errno::EINVAL
        );
    }

    #[test]
    #[allow(clippy::similar_names)]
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

    #[test]
    fn prctl_dumpable_round_trips_and_rejects_out_of_range() {
        use line_common_linux::PrctlArg;
        let task = crate::syscalls::tests::init_platform(None);

        assert_eq!(task.sys_prctl(PrctlArg::GetDumpable).unwrap(), 1);

        task.sys_prctl(PrctlArg::SetDumpable(0)).unwrap();
        assert_eq!(task.sys_prctl(PrctlArg::GetDumpable).unwrap(), 0);
        task.sys_prctl(PrctlArg::SetDumpable(1)).unwrap();
        assert_eq!(task.sys_prctl(PrctlArg::GetDumpable).unwrap(), 1);

        assert_eq!(
            task.sys_prctl(PrctlArg::SetDumpable(2)).unwrap_err(),
            Errno::EINVAL
        );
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

        let mut old_fs_base: usize = 0;
        let ptr = UserPtrMut::from_ptr(&raw mut old_fs_base);
        task.sys_arch_prctl(ArchPrctlArg::GetFs(ptr))
            .expect("Failed to get FS base");

        let mut new_fs_base: [u8; 16] = [0; 16];
        let ptr = UserPtrMut::from_ptr(new_fs_base.as_mut_ptr());
        task.sys_arch_prctl(ArchPrctlArg::SetFs(ptr.as_usize()))
            .expect("Failed to set FS base");

        let mut current_fs_base: usize = 0;
        let ptr = UserPtrMut::from_ptr(&raw mut current_fs_base);
        task.sys_arch_prctl(ArchPrctlArg::GetFs(ptr))
            .expect("Failed to get FS base");
        assert_eq!(current_fs_base, new_fs_base.as_ptr() as usize);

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
        assert_ne!(child.get_rlimit(RlimitResource::NOFILE).rlim_cur, 42);

        child.copy_from(&parent);
        let inherited = child.get_rlimit(RlimitResource::NOFILE);
        assert_eq!(inherited.rlim_cur, 42);
        assert_eq!(inherited.rlim_max, 100);
    }

    #[test]
    fn test_kill_own_pgid_zero_and_negative_deliver_to_self() {
        use line_common_linux::PtRegs;
        use line_common_linux::signal::Signal;

        let task = crate::syscalls::tests::init_platform(None);
        let pgid = task.sys_getpgid(0).unwrap();

        assert_eq!(task.sys_kill(0, Signal::SIGUSR1.as_i32()), Ok(0));
        assert!(task.pending_signal_set().contains(Signal::SIGUSR1));

        let mut regs = PtRegs::default();
        task.process_signals(&mut regs);
        assert!(!task.has_pending_signals());

        assert_eq!(task.sys_kill(-pgid, Signal::SIGUSR2.as_i32()), Ok(0));
        assert!(task.pending_signal_set().contains(Signal::SIGUSR2));
    }

    #[test]
    fn test_kill_genuine_remote_pid_still_fails() {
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

                std::thread::sleep(core::time::Duration::from_millis(50));

                assert_eq!(task.sys_kill(child_pid, Signal::SIGTERM.as_i32()), Ok(0));

                bg.join().expect("child thread panicked");
            },
        );
    }

    #[test]
    fn test_kill_own_pgid_zero_also_reaches_a_child_moved_into_the_same_group() {
        use line_common_linux::signal::Signal;

        let task = crate::syscalls::tests::init_platform(None);
        let child = task.clone_as_forked_child_for_test();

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
        let task = crate::syscalls::tests::init_platform(None);
        let child = task.clone_as_forked_child_for_test();

        assert_eq!(task.sys_getpgid(child.pid.get()).unwrap(), child.pid.get());

        assert_eq!(task.sys_setpgid(child.pid.get(), 4242), Ok(()));
        assert_eq!(task.sys_getpgid(child.pid.get()).unwrap(), 4242);
        assert_eq!(child.sys_getpgid(0).unwrap(), 4242);
        assert_eq!(task.sys_getpgid(0).unwrap(), task.pid.get());

        assert_eq!(task.sys_setpgid(child.pid.get(), 0), Ok(()));
        assert_eq!(task.sys_getpgid(child.pid.get()).unwrap(), child.pid.get());
    }

    #[test]
    fn test_prctl_set_get_name() {
        let task = crate::syscalls::tests::init_platform(None);

        let name: &[u8] = b"line-test\0";

        let set_ptr = UserPtr::from_ptr(name.as_ptr());
        task.sys_prctl(line_common_linux::PrctlArg::SetName(set_ptr))
            .expect("sys_prctl SetName failed");

        let mut get_buf = [0u8; line_common_linux::TASK_COMM_LEN];
        let get_ptr = UserPtrMut::from_ptr(get_buf.as_mut_ptr());

        task.sys_prctl(line_common_linux::PrctlArg::GetName(get_ptr))
            .expect("sys_prctl GetName failed");
        assert_eq!(
            &get_buf[..name.len()],
            name,
            "prctl get_name returned unexpected comm"
        );

        let long_name = [b'a'; line_common_linux::TASK_COMM_LEN + 10];
        let long_name_ptr = UserPtr::from_ptr(long_name.as_ptr());
        task.sys_prctl(line_common_linux::PrctlArg::SetName(long_name_ptr))
            .expect("sys_prctl SetName failed");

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

    #[cfg(all(target_os = "linux", debug_assertions))]
    #[test]
    fn test_sigint_with_custom_handler() {
        use line_common_linux::signal::{SaFlags, SigAction, SigSet, Signal};
        use line_common_linux::{ClockId, TimerFlags, Timespec};

        let callback_addr = 0x1000usize;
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

                let pid = unsafe { libc::getpid() };
                let tid = unsafe { libc::syscall(libc::SYS_gettid) };
                let handle = std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_millis(200));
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

    #[test]
    fn test_alarm_fires_after_deadline() {
        use line::platform::{Instant as _, TimeProvider};
        use line_common_linux::{ClockId, TimerFlags, Timespec};

        let task = crate::syscalls::tests::init_platform(None);
        <crate::syscalls::tests::TestPlatform as line::platform::ThreadProvider>::run_test_thread(
            || {
                let platform = task.global.platform;

                assert_eq!(task.sys_alarm(1).unwrap(), 0);

                let start = platform.now();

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

                assert_eq!(
                    result,
                    Err(line_common_linux::errno::Errno::EINTR),
                    "nanosleep should have been interrupted"
                );
                let millis = remain.tv_sec.cast_unsigned() * 1000 + remain.tv_nsec / 1_000_000;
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
                let high = if cfg!(target_os = "linux") {
                    1100
                } else {
                    1250
                };
                assert!(
                    (900..=high).contains(&elapsed_ms),
                    "expected alarm after ~1000 ms, got {elapsed_ms} ms"
                );

                let remaining = task.sys_alarm(0).unwrap();
                assert_eq!(remaining, 0, "alarm should have been cleared by check");
            },
        );
    }

    #[test]
    fn test_alarm_cancel_prevents_signal() {
        use line_common_linux::{ClockId, TimerFlags, Timespec};

        let task = crate::syscalls::tests::init_platform(None);
        <crate::syscalls::tests::TestPlatform as line::platform::ThreadProvider>::run_test_thread(
            || {
                assert_eq!(task.sys_alarm(1).unwrap(), 0);
                let remaining = task.sys_alarm(0).unwrap();
                assert!(remaining >= 1, "alarm should still have had time remaining");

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

    #[test]
    fn test_alarm_with_sigign() {
        use line_common_linux::signal::{SIG_IGN, SaFlags, SigAction, SigSet, Signal};
        use line_common_linux::{ClockId, TimerFlags, Timespec};

        let task = crate::syscalls::tests::init_platform(None);
        <crate::syscalls::tests::TestPlatform as line::platform::ThreadProvider>::run_test_thread(
            || {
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

                assert_eq!(
                    result,
                    Ok(()),
                    "nanosleep should complete normally when SIGALRM is ignored"
                );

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

                let handle = platform
                    .create_timer(Signal::SIGUSR1)
                    .expect("create_timer failed");
                handle.set_timer(core::time::Duration::from_secs(1));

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
                assert_eq!(
                    result,
                    Err(line_common_linux::errno::Errno::EINTR),
                    "nanosleep should be interrupted by the timer"
                );

                let pending = task.pending_signal_set();
                assert!(
                    pending.contains(Signal::SIGUSR1),
                    "expected SIGUSR1 pending"
                );
                assert!(
                    !pending.contains(Signal::SIGALRM),
                    "SIGALRM should NOT be pending — the timer should have delivered SIGUSR1 instead"
                );

                handle.delete_timer();
            },
        );
    }

    #[test]
    fn test_exit_group_wakes_thread_blocked_in_futex_wait() {
        let task = crate::syscalls::tests::init_platform(None);
        let process = task.process().clone();
        <crate::syscalls::tests::TestPlatform as line::platform::ThreadProvider>::run_test_thread(
            || {
                let mut futex_word: u32 = 0;
                let futex_addr = (&raw mut futex_word) as usize;

                let bg = task.spawn_clone_for_test(move |bg_task| {
                <crate::syscalls::tests::TestPlatform as line::platform::ThreadProvider>::run_test_thread(|| {
                    bg_task.set_thread_handle_for_test();

                    let futex_ptr = UserPtrMut::from_usize(futex_addr);
                    let result = bg_task.sys_futex(line_common_linux::FutexArgs::Wait {
                        addr: futex_ptr,
                        flags: line_common_linux::FutexFlags::PRIVATE,
                        val: 0,
                        timeout: line_common_linux::TimeParam::None,
                    });
                    assert_eq!(
                        result,
                        Err(line_common_linux::errno::Errno::EINTR),
                        "background thread's FUTEX_WAIT should be interrupted by exit_group"
                    );
                });
            });

                std::thread::sleep(core::time::Duration::from_millis(50));

                task.exit_group(super::ExitStatus::Exit(0));

                bg.join().expect("background thread panicked");

                drop(task);
            },
        );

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

                    #[expect(clippy::cast_sign_loss, reason = "tid is always non-negative")]
                    let owner_word = (bg_task.tid.get() as u32) | super::FUTEX_WAITERS;
                    let futex_atomic = unsafe { &*(futex_addr as *const AtomicU32) };
                    futex_atomic.store(owner_word, Ordering::SeqCst);

                    std::thread::sleep(core::time::Duration::from_millis(50));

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

        assert_eq!(
            parse_shebang(b"#!/bin/bash\necho hello\n"),
            Some(("/bin/bash", None))
        );

        assert_eq!(
            parse_shebang(b"#!/usr/bin/env python3\nimport sys\n"),
            Some(("/usr/bin/env", Some("python3")))
        );

        assert_eq!(parse_shebang(b"#!  /bin/sh\n"), Some(("/bin/sh", None)));

        assert_eq!(parse_shebang(b"#!/bin/sh  \n"), Some(("/bin/sh", None)));

        assert_eq!(
            parse_shebang(b"#!/usr/bin/env  -S python3\n"),
            Some(("/usr/bin/env", Some("-S python3")))
        );

        assert_eq!(parse_shebang(b"#!/bin/bash"), Some(("/bin/bash", None)));

        assert_eq!(parse_shebang(b"\x7fELF"), None);

        assert_eq!(parse_shebang(b"#!\n"), None);

        assert_eq!(parse_shebang(b"#"), None);
        assert_eq!(parse_shebang(b""), None);

        assert_eq!(
            parse_shebang(b"#!/usr/bin/env\tpython3\n"),
            Some(("/usr/bin/env", Some("python3")))
        );
    }

    #[test]
    fn prlimit_for_own_pid_succeeds_but_remote_pid_returns_esrch() {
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
