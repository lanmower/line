use core::sync::atomic::{
    AtomicBool, AtomicI32, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};

use alloc::string::String;
use alloc::sync::{Arc, Weak};
use line_common_linux::errno::Errno;
use line_common_linux::signal::Signal;

use crate::syscalls::process::{ExitStatus, Process, encode_cross_process_exit_status};
use crate::{GlobalStateHandle, ShimFS, ShimPlatform, Task};

pub(crate) const SHARED_PROCESS_CAPACITY: usize = 512;
pub(crate) const NO_SLOT: u32 = u32::MAX;

const COMM_MAX: usize = 16;
const CMDLINE_MAX: usize = 512;

const SLOT_FREE: i32 = 0;
const SLOT_CLAIMING: i32 = -1;

const SWEEP_EVERY_REGISTRATIONS: u32 = 32;

struct ProcessSlot {
    pid: AtomicI32,
    host_pid: AtomicU32,
    pgid: AtomicI32,
    pending: AtomicU64,
    owns_host: AtomicBool,
}

impl ProcessSlot {
    const fn new() -> Self {
        Self {
            pid: AtomicI32::new(SLOT_FREE),
            host_pid: AtomicU32::new(0),
            pgid: AtomicI32::new(0),
            pending: AtomicU64::new(0),
            owns_host: AtomicBool::new(false),
        }
    }
}

struct ProcIdentitySlot {
    pid: AtomicI32,
    ppid: AtomicI32,
    comm_len: AtomicUsize,
    cmdline_len: AtomicUsize,
    comm: [AtomicU8; COMM_MAX],
    cmdline: [AtomicU8; CMDLINE_MAX],
}

impl ProcIdentitySlot {
    const fn new() -> Self {
        Self {
            pid: AtomicI32::new(0),
            ppid: AtomicI32::new(0),
            comm_len: AtomicUsize::new(0),
            cmdline_len: AtomicUsize::new(0),
            comm: [const { AtomicU8::new(0) }; COMM_MAX],
            cmdline: [const { AtomicU8::new(0) }; CMDLINE_MAX],
        }
    }

    fn store_bytes(field: &[AtomicU8], len: &AtomicUsize, src: &[u8]) {
        let n = src.len().min(field.len());
        for (i, b) in src[..n].iter().enumerate() {
            field[i].store(*b, Ordering::Relaxed);
        }
        len.store(n, Ordering::Relaxed);
    }

    fn load_bytes(field: &[AtomicU8], len: &AtomicUsize) -> alloc::vec::Vec<u8> {
        let n = len.load(Ordering::Acquire).min(field.len());
        let mut out = alloc::vec::Vec::with_capacity(n);
        for cell in &field[..n] {
            out.push(cell.load(Ordering::Relaxed));
        }
        out
    }
}

#[derive(Clone, Copy)]
pub(crate) struct SlotView {
    pub(crate) index: u32,
    pub(crate) pid: i32,
    pub(crate) host_pid: u32,
    pub(crate) pgid: i32,
    pub(crate) owns_host: bool,
}

pub(crate) struct SharedProcessTable {
    slots: [ProcessSlot; SHARED_PROCESS_CAPACITY],
    identity: &'static mut [ProcIdentitySlot],
    identity_shared: bool,
}

impl SharedProcessTable {
    pub(crate) fn new(platform: &impl line::platform::SharedKernelStateProvider) -> Self {
        let layout = core::alloc::Layout::array::<ProcIdentitySlot>(SHARED_PROCESS_CAPACITY)
            .expect("SHARED_PROCESS_CAPACITY identity-slot-array layout cannot overflow");
        let (ptr, identity_shared) =
            if let Some(p) = platform.shared_kernel_arena_alloc_bytes(layout) {
                (p.cast::<ProcIdentitySlot>(), true)
            } else {
                line_util_log::error!(
                    bytes:% = layout.size();
                    "shared process table: shared kernel arena exhausted; /proc/<pid> identity is \
                     not visible across host processes"
                );
                (core::ptr::NonNull::<ProcIdentitySlot>::dangling(), false)
            };
        let count = if identity_shared {
            SHARED_PROCESS_CAPACITY
        } else {
            0
        };
        for i in 0..count {
            unsafe {
                ptr.as_ptr().add(i).write(ProcIdentitySlot::new());
            }
        }
        Self {
            slots: [const { ProcessSlot::new() }; SHARED_PROCESS_CAPACITY],
            identity: unsafe { core::slice::from_raw_parts_mut(ptr.as_ptr(), count) },
            identity_shared,
        }
    }

    fn identity_slot(&self, index: u32, pid: i32) -> Option<&ProcIdentitySlot> {
        if !self.identity_shared || pid <= 0 {
            return None;
        }
        let slot = self.identity.get(index as usize)?;
        (slot.pid.load(Ordering::Acquire) == pid).then_some(slot)
    }

    pub(crate) fn publish_identity(&self, pid: i32, parent: i32, comm: &str, cmdline: &[u8]) {
        let Some(index) = self.find(pid) else {
            return;
        };
        let Some(slot) = self.identity_slot(index, pid).or_else(|| {
            let slot = self.identity.get(index as usize)?;
            slot.pid.store(pid, Ordering::Relaxed);
            Some(slot)
        }) else {
            return;
        };

        slot.comm_len.store(0, Ordering::Relaxed);
        slot.cmdline_len.store(0, Ordering::Relaxed);
        slot.ppid.store(parent, Ordering::Relaxed);
        ProcIdentitySlot::store_bytes(&slot.comm, &slot.comm_len, comm.as_bytes());
        ProcIdentitySlot::store_bytes(&slot.cmdline, &slot.cmdline_len, cmdline);
        slot.pid.store(pid, Ordering::Release);
    }

    pub(crate) fn identity_of(
        &self,
        pid: i32,
    ) -> Option<(i32, alloc::vec::Vec<u8>, alloc::vec::Vec<u8>)> {
        let index = self.find(pid)?;
        let slot = self.identity_slot(index, pid)?;
        let parent = slot.ppid.load(Ordering::Relaxed);
        Some((
            parent,
            ProcIdentitySlot::load_bytes(&slot.comm, &slot.comm_len),
            ProcIdentitySlot::load_bytes(&slot.cmdline, &slot.cmdline_len),
        ))
    }

    fn clear_identity(&self, index: u32) {
        let Some(slot) = self.identity.get(index as usize) else {
            return;
        };
        slot.comm_len.store(0, Ordering::Relaxed);
        slot.cmdline_len.store(0, Ordering::Relaxed);
        slot.pid.store(0, Ordering::Release);
    }

    fn slot(&self, index: u32, pid: i32) -> Option<&ProcessSlot> {
        let slot = self.slots.get(index as usize)?;
        (pid > 0 && slot.pid.load(Ordering::Acquire) == pid).then_some(slot)
    }

    #[allow(
        clippy::cast_possible_truncation,
        reason = "slot indexes are below SHARED_PROCESS_CAPACITY, a small constant"
    )]
    pub(crate) fn find(&self, pid: i32) -> Option<u32> {
        if pid <= 0 {
            return None;
        }
        self.slots
            .iter()
            .position(|s| s.pid.load(Ordering::Acquire) == pid)
            .map(|i| i as u32)
    }

    fn view(&self, index: u32) -> Option<SlotView> {
        let slot = self.slots.get(index as usize)?;
        let pid = slot.pid.load(Ordering::Acquire);
        (pid > 0).then(|| SlotView {
            index,
            pid,
            host_pid: slot.host_pid.load(Ordering::Acquire),
            pgid: slot.pgid.load(Ordering::Acquire),
            owns_host: slot.owns_host.load(Ordering::Acquire),
        })
    }

    pub(crate) fn lookup(&self, pid: i32) -> Option<SlotView> {
        self.find(pid).and_then(|i| self.view(i))
    }

    #[allow(
        clippy::cast_possible_truncation,
        reason = "SHARED_PROCESS_CAPACITY is a small constant that fits u32"
    )]
    pub(crate) fn members(&self) -> impl Iterator<Item = SlotView> + '_ {
        (0..SHARED_PROCESS_CAPACITY as u32).filter_map(|i| self.view(i))
    }

    #[allow(
        clippy::cast_possible_truncation,
        clippy::similar_names,
        reason = "slot indexes are below SHARED_PROCESS_CAPACITY; pid/pgid are the POSIX names"
    )]
    pub(crate) fn register(
        &self,
        pid: i32,
        host_pid: u32,
        pgid: i32,
        owns_host: bool,
        host_alive: impl Fn(u32) -> bool,
    ) -> Option<u32> {
        if pid <= 0 {
            return None;
        }
        if let Some(index) = self.find(pid) {
            let slot = &self.slots[index as usize];
            slot.host_pid.store(host_pid, Ordering::Release);
            slot.owns_host.store(owns_host, Ordering::Release);
            return Some(index);
        }
        for attempt in 0..2 {
            for (i, slot) in self.slots.iter().enumerate() {
                if slot
                    .pid
                    .compare_exchange(
                        SLOT_FREE,
                        SLOT_CLAIMING,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    self.clear_identity(i as u32);
                    slot.host_pid.store(host_pid, Ordering::Relaxed);
                    slot.pgid.store(pgid, Ordering::Relaxed);
                    slot.pending.store(0, Ordering::Relaxed);
                    slot.owns_host.store(owns_host, Ordering::Relaxed);
                    slot.pid.store(pid, Ordering::Release);
                    return Some(i as u32);
                }
            }
            if attempt == 0 {
                self.reclaim_dead_hosts(&host_alive);
            }
        }
        None
    }

    #[allow(
        clippy::cast_possible_truncation,
        reason = "slot indexes are below SHARED_PROCESS_CAPACITY, a small constant"
    )]
    pub(crate) fn reclaim_where(&self, is_ghost: impl Fn(u32, i32) -> bool) -> usize {
        let mut reclaimed = 0;
        for (i, slot) in self.slots.iter().enumerate() {
            let pid = slot.pid.load(Ordering::Acquire);
            if pid <= 0 || !is_ghost(slot.host_pid.load(Ordering::Acquire), pid) {
                continue;
            }
            if slot
                .pid
                .compare_exchange(pid, SLOT_FREE, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                slot.pending.store(0, Ordering::Relaxed);
                self.clear_identity(i as u32);
                reclaimed += 1;
            }
        }
        reclaimed
    }

    fn reclaim_dead_hosts(&self, host_alive: &impl Fn(u32) -> bool) {
        self.reclaim_where(|host_pid, _| host_pid != 0 && !host_alive(host_pid));
    }

    pub(crate) fn set_host(&self, index: u32, pid: i32, host_pid: u32, owns_host: bool) {
        if let Some(slot) = self.slot(index, pid) {
            slot.host_pid.store(host_pid, Ordering::Release);
            slot.owns_host.store(owns_host, Ordering::Release);
        }
    }

    pub(crate) fn pgid(&self, index: u32, pid: i32) -> Option<i32> {
        self.slot(index, pid)
            .map(|s| s.pgid.load(Ordering::Acquire))
    }

    #[allow(clippy::similar_names, reason = "pid/pgid are the POSIX names")]
    pub(crate) fn set_pgid(&self, index: u32, pid: i32, pgid: i32) {
        if let Some(slot) = self.slot(index, pid) {
            slot.pgid.store(pgid, Ordering::Release);
        }
    }

    pub(crate) fn unregister(&self, pid: i32) {
        if let Some(index) = self.find(pid) {
            let slot = &self.slots[index as usize];
            slot.pending.store(0, Ordering::Relaxed);
            self.clear_identity(index);
            let _ = slot
                .pid
                .compare_exchange(pid, SLOT_FREE, Ordering::AcqRel, Ordering::Acquire);
        }
    }

    fn post(&self, index: u32, pid: i32, signal: Signal) -> bool {
        let Some(slot) = self.slot(index, pid) else {
            return false;
        };
        slot.pending.fetch_or(signal_bit(signal), Ordering::AcqRel);
        true
    }

    fn has_pending(&self, index: u32) -> bool {
        self.slots
            .get(index as usize)
            .is_some_and(|s| s.pending.load(Ordering::Relaxed) != 0)
    }

    fn take_pending(&self, index: u32, pid: i32) -> u64 {
        self.slot(index, pid)
            .map_or(0, |s| s.pending.swap(0, Ordering::AcqRel))
    }
}

static PUBLISHED_PROCESS_TABLE: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn publish_process_table(table: &SharedProcessTable) {
    PUBLISHED_PROCESS_TABLE.store(core::ptr::from_ref(table) as usize, Ordering::Release);
}

pub(crate) fn pid_is_known(pid: i32) -> bool {
    let raw = PUBLISHED_PROCESS_TABLE.load(Ordering::Acquire);
    if raw == 0 {
        return false;
    }
    let table = unsafe { &*(raw as *const SharedProcessTable) };
    table.find(pid).is_some()
}

pub(crate) fn live_pids() -> alloc::vec::Vec<i32> {
    let raw = PUBLISHED_PROCESS_TABLE.load(Ordering::Acquire);
    if raw == 0 {
        return alloc::vec::Vec::new();
    }
    let table = unsafe { &*(raw as *const SharedProcessTable) };
    table.members().map(|view| view.pid).collect()
}

#[allow(clippy::similar_names, reason = "pid/ppid are the POSIX names")]
pub(crate) fn pid_identity(pid: i32) -> Option<line::fs::procfs::PidIdentity> {
    let raw = PUBLISHED_PROCESS_TABLE.load(Ordering::Acquire);
    if raw == 0 {
        return None;
    }
    let table = unsafe { &*(raw as *const SharedProcessTable) };
    let (ppid, comm, cmdline) = table.identity_of(pid)?;
    Some(line::fs::procfs::PidIdentity {
        ppid,
        comm: String::from_utf8_lossy(&comm).into_owned(),
        cmdline,
    })
}

const GRACEFUL_SIGKILL_EXIT_LIMIT_MS: u32 = 1000;

fn signal_bit(signal: Signal) -> u64 {
    1u64 << (signal.as_i32() - 1)
}

fn signals_in(bits: u64) -> impl Iterator<Item = Signal> {
    (1..=64i32)
        .filter(move |n| bits & (1u64 << (n - 1)) != 0)
        .filter_map(|n| Signal::try_from(n).ok())
}

fn deliver_bits<Platform: ShimPlatform>(process: &Process<Platform>, bits: u64) {
    if bits == 0 {
        return;
    }
    {
        let mut pending = process.shared_pending.lock();
        for signal in signals_in(bits) {
            pending.push(&process.limits, signal, super::siginfo_kill(signal));
        }
    }
    process.interrupt_all_threads();
}

pub(crate) type LocalProcessMap<Platform> =
    line::sync::Mutex<Platform, alloc::collections::BTreeMap<i32, Weak<Process<Platform>>>>;

fn drain_host<Platform: ShimPlatform, FS: ShimFS>(global: &GlobalStateHandle<Platform, FS>) {
    let host = global.platform.current_host_pid();
    let table = &global.process_table;
    for view in table.members() {
        if view.host_pid != host {
            continue;
        }
        let process = global
            .xproc_local
            .lock()
            .get(&view.pid)
            .and_then(Weak::upgrade);
        if let Some(process) = process {
            if table.has_pending(view.index) {
                let bits = table.take_pending(view.index, view.pid);
                if view.owns_host && bits & signal_bit(Signal::SIGKILL) != 0 {
                    global
                        .platform
                        .exit_host_process_quiesced(encode_cross_process_exit_status(
                            ExitStatus::Signal(Signal::SIGKILL),
                        ));
                }
                deliver_bits(&process, bits);
            }
            line::event::polling::bump_external_wake_epoch();
            process.wake_waiting_threads();
        }
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    fn xproc_host(&self) -> Option<u32> {
        let host = self.global.platform.current_host_pid();
        (host != 0).then_some(host)
    }

    pub(crate) fn xproc_register_self(&self, owns_host: bool) {
        let Some(host) = self.xproc_host() else {
            return;
        };
        let process = self.process();
        self.xproc_register_local(self.pid.get(), &process, host, owns_host);
        let global = self.global.clone();
        self.global
            .platform
            .start_signal_wake_listener(alloc::boxed::Box::new(move || drain_host(&global)));
    }

    fn xproc_sweep_if_due(&self, host: u32) {
        static REGISTRATIONS: AtomicU32 = AtomicU32::new(0);
        if REGISTRATIONS
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_rem(SWEEP_EVERY_REGISTRATIONS)
            != 0
        {
            return;
        }
        let dead_here: alloc::vec::Vec<i32> = {
            let mut local = self.global.xproc_local.lock();
            let dead = local
                .iter()
                .filter(|(_, process)| process.strong_count() == 0)
                .map(|(pid, _)| *pid)
                .collect();
            local.retain(|_, process| process.strong_count() > 0);
            dead
        };
        self.global.process_table.reclaim_where(|host_pid, pid| {
            !self.global.platform.is_process_alive(host_pid)
                || (host_pid == host && dead_here.contains(&pid))
        });
    }

    pub(crate) fn xproc_register_local(
        &self,
        pid: i32,
        process: &Arc<Process<Platform>>,
        host: u32,
        owns_host: bool,
    ) {
        self.xproc_sweep_if_due(host);
        let platform = self.global.platform;
        let Some(index) = self.global.process_table.register(
            pid,
            host,
            process.pgid.load(Ordering::Relaxed),
            owns_host,
            |h| platform.is_process_alive(h),
        ) else {
            return;
        };
        if let Some(pgid) = self.global.process_table.pgid(index, pid) {
            process.pgid.store(pgid, Ordering::Relaxed);
        }
        if host != 0 {
            process.xproc_slot.store(index, Ordering::Release);
            let mut local = self.global.xproc_local.lock();
            local.retain(|_, p| p.strong_count() > 0);
            local.insert(pid, Arc::downgrade(process));
        }
    }

    pub(crate) fn xproc_preregister_child(&self, child_pid: i32, pgid: i32) {
        let platform = self.global.platform;
        let host = match self.xproc_host() {
            Some(h) => h,
            None => 0,
        };
        let _ = self
            .global
            .process_table
            .register(child_pid, host, pgid, false, |h| {
                platform.is_process_alive(h)
            });
    }

    #[allow(clippy::similar_names, reason = "pid/ppid are the POSIX names")]
    pub(crate) fn xproc_publish_identity(&self, pid: i32, ppid: i32) {
        let Some(info) = self.global.proc_self_info.read().portable_snapshot(pid) else {
            return;
        };
        self.global
            .process_table
            .publish_identity(pid, ppid, info.comm.as_str(), &info.cmdline);
    }

    pub(crate) fn xproc_child_spawned(
        &self,
        child_pid: i32,
        handle: line::platform::CrossProcessChildHandle,
    ) {
        let table = &self.global.process_table;
        if let (Some(index), Some(host)) = (
            table.find(child_pid),
            self.global.platform.cross_process_child_host_pid(handle),
        ) {
            table.set_host(index, child_pid, host, true);
        }
    }

    pub(crate) fn xproc_unregister(&self, pid: i32) {
        self.global.process_table.unregister(pid);
        self.global.xproc_local.lock().remove(&pid);
    }

    pub(crate) fn xproc_drain_own(&self) {
        let process = self.process();
        let index = process.xproc_slot.load(Ordering::Acquire);
        if index == NO_SLOT || !self.global.process_table.has_pending(index) {
            return;
        }
        let bits = self
            .global
            .process_table
            .take_pending(index, self.pid.get());
        if bits == 0 {
            return;
        }
        let mut pending = process.shared_pending.lock();
        for signal in signals_in(bits) {
            pending.push(&process.limits, signal, super::siginfo_kill(signal));
        }
    }

    pub(crate) fn xproc_pgid_of(&self, pid: i32) -> Option<i32> {
        self.xproc_host()?;
        self.global.process_table.lookup(pid).map(|v| v.pgid)
    }

    #[allow(clippy::similar_names, reason = "pid/pgid are the POSIX names")]
    pub(crate) fn xproc_set_pgid(&self, pid: i32, pgid: i32) -> bool {
        if self.xproc_host().is_none() {
            return false;
        }
        let table = &self.global.process_table;
        let Some(index) = table.find(pid) else {
            return false;
        };
        table.set_pgid(index, pid, pgid);
        if let Some(process) = self
            .global
            .xproc_local
            .lock()
            .get(&pid)
            .and_then(Weak::upgrade)
        {
            process.pgid.store(pgid, Ordering::Relaxed);
        }
        true
    }

    pub(crate) fn xproc_send(&self, pid: i32, signal: Option<Signal>) -> Result<(), Errno> {
        let my_host = self.xproc_host().ok_or(Errno::ESRCH)?;
        let view = self.global.process_table.lookup(pid).ok_or(Errno::ESRCH)?;
        if !self.global.xproc_alive_or_release(view, my_host) {
            return Err(Errno::ESRCH);
        }
        self.global.xproc_send_to(view, my_host, signal);
        Ok(())
    }

    pub(crate) fn xproc_send_many(
        &self,
        signal: Option<Signal>,
        select: impl Fn(&SlotView) -> bool,
    ) -> alloc::vec::Vec<i32> {
        let me = self.pid.get();
        self.global
            .xproc_send_many(signal, |v| v.pid != me && select(v))
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> GlobalStateHandle<Platform, FS> {
    pub(crate) fn xproc_signal_group(&self, pgid: i32, signal: Signal) -> bool {
        !self
            .xproc_send_many(Some(signal), |v| v.pgid == pgid)
            .is_empty()
    }

    fn xproc_send_many(
        &self,
        signal: Option<Signal>,
        select: impl Fn(&SlotView) -> bool,
    ) -> alloc::vec::Vec<i32> {
        let my_host = self.platform.current_host_pid();
        if my_host == 0 {
            return alloc::vec::Vec::new();
        }
        let targets: alloc::vec::Vec<SlotView> = self
            .process_table
            .members()
            .filter(|v| select(v))
            .filter(|v| self.xproc_alive_or_release(*v, my_host))
            .collect();
        for view in &targets {
            self.xproc_send_to(*view, my_host, signal);
        }
        targets.iter().map(|v| v.pid).collect()
    }

    pub(crate) fn xproc_poke_other_hosts(&self) {
        let me = self.platform.current_host_pid();
        if me == 0 {
            return;
        }
        let mut poked: alloc::vec::Vec<u32> = alloc::vec::Vec::new();
        for view in self.process_table.members() {
            if view.host_pid != me && !poked.contains(&view.host_pid) {
                poked.push(view.host_pid);
                self.platform.wake_signal_listener(view.host_pid);
            }
        }
    }

    fn xproc_alive_or_release(&self, view: SlotView, my_host: u32) -> bool {
        if view.owns_host
            && view.host_pid != my_host
            && !self.platform.is_process_alive(view.host_pid)
        {
            self.process_table.unregister(view.pid);
            return false;
        }
        true
    }

    fn xproc_send_to(&self, view: SlotView, my_host: u32, signal: Option<Signal>) {
        let Some(signal) = signal else { return };
        if view.host_pid == my_host {
            let local = self
                .xproc_local
                .lock()
                .get(&view.pid)
                .and_then(Weak::upgrade);
            if let Some(process) = local {
                deliver_bits(&process, signal_bit(signal));
                return;
            }
            self.process_table.post(view.index, view.pid, signal);
            return;
        }
        if signal == Signal::SIGKILL
            && view.owns_host
            && self.process_table.post(view.index, view.pid, signal)
            && self.platform.wake_signal_listener(view.host_pid)
            && self
                .platform
                .wait_for_host_process_exit(view.host_pid, GRACEFUL_SIGKILL_EXIT_LIMIT_MS)
        {
            return;
        }
        if signal == Signal::SIGKILL && view.owns_host {
            line_util_log::warn!(
                target_pid:% = view.pid, target_host:% = view.host_pid, sender_host:% = my_host;
                "xproc SIGKILL: target did not exit gracefully, terminating its host process"
            );
        }
        if signal == Signal::SIGKILL
            && view.owns_host
            && self.platform.terminate_host_process(
                view.host_pid,
                encode_cross_process_exit_status(ExitStatus::Signal(Signal::SIGKILL)),
            )
        {
            return;
        }
        if self.process_table.post(view.index, view.pid, signal) {
            self.platform.wake_signal_listener(view.host_pid);
        }
    }
}
