#![no_std]
#![allow(
    deprecated,
    reason = "fetch_update: try_update is nightly-only on the toolchains that build the no_std and LVBS jobs, and fetch_update is what the rest accept"
)]
#![expect(
    clippy::unused_self,
    reason = "by convention, syscalls and related methods take &self even if unused"
)]

extern crate alloc;

use alloc::borrow::Cow;
use alloc::vec;
use alloc::vec::Vec;

use alloc::sync::Arc;
use core::cell::{Cell, RefCell};
use line::{
    Line,
    fd::TypedFd,
    mm::{PageManager, linux::PAGE_SIZE},
    net::Network,
    pipes::Pipes,
    platform::TimeProvider,
    shim::ContinueOperation,
    sync::futex::FutexManager,
    utils::{ReinterpretSignedExt as _, ReinterpretUnsignedExt as _},
};
use line_common_linux::{
    SyscallRequest,
    errno::Errno,
    user_pointers::{UserPtr, UserPtrMut},
};

macro_rules! log_unsupported {
    ($($arg:tt)*) => {
        $crate::log_unsupported_fmt(core::format_args!($($arg)*));
    };
}

pub(crate) mod channel;
pub mod loader;
pub(crate) mod stdio;
pub mod syscalls;
pub mod transport;
mod wait;

pub use syscalls::drm::ScanoutSnapshot;

use crate::syscalls::file::get_file_descriptor_flags;

pub type DefaultFS<Platform> = LinuxFS<Platform>;

pub(crate) type LinuxFS<Platform> = line::fs::layered::FileSystem<
    Platform,
    line::fs::in_mem::FileSystem<Platform>,
    line::fs::layered::FileSystem<
        Platform,
        line::fs::resolver::Resolver<Platform, line::fs::composer::Composer>,
        line::fs::resolver::Resolver<Platform, line::fs::composer::Composer>,
    >,
>;

pub(crate) type FileFd<FS> = line::fd::TypedFd<FS>;

pub trait ShimFS: line::fs::FileSystem + Send + Sync + 'static {}
impl<T: line::fs::FileSystem + Send + Sync + 'static> ShimFS for T {}

pub trait ShimPlatform:
    line::platform::RawPointerProvider
    + line::platform::TimeProvider
    + line::platform::PageManagementProvider<{ PAGE_SIZE }>
    + line::mm::linux::VmemPageFaultHandler
    + line::platform::RawMutexProvider
    + line::sync::RawSyncPrimitivesProvider
    + line::platform::CrngProvider
    + line::platform::SystemInfoProvider
    + line::platform::ForkChildVerificationProvider
    + line::platform::SharedKernelStateProvider
    + line::platform::StdioProvider
    + line::platform::ArchSpecificProvider
    + line::platform::ThreadProvider<ExecutionContext = line_common_linux::PtRegs>
    + line::platform::TimerProvider<Signal = line_common_linux::signal::Signal>
    + line::platform::SignalProvider<Signal = line_common_linux::signal::Signal>
    + line::platform::IPInterfaceProvider
    + 'static
{
}

impl<T> ShimPlatform for T where
    T: line::platform::RawPointerProvider
        + line::platform::TimeProvider
        + line::platform::PageManagementProvider<{ PAGE_SIZE }>
        + line::mm::linux::VmemPageFaultHandler
        + line::platform::RawMutexProvider
        + line::sync::RawSyncPrimitivesProvider
        + line::platform::CrngProvider
        + line::platform::SystemInfoProvider
        + line::platform::ForkChildVerificationProvider
        + line::platform::SharedKernelStateProvider
        + line::platform::StdioProvider
        + line::platform::ArchSpecificProvider
        + line::platform::ThreadProvider<ExecutionContext = line_common_linux::PtRegs>
        + line::platform::TimerProvider<Signal = line_common_linux::signal::Signal>
        + line::platform::SignalProvider<Signal = line_common_linux::signal::Signal>
        + line::platform::IPInterfaceProvider
        + 'static
{
}

fn log_unsupported_fmt(args: core::fmt::Arguments<'_>) {
    line_util_log::warn!(feature:% = args; "unsupported");
}

#[cfg(target_pointer_width = "64")]
fn preadv_pwritev_offset(pos_l: usize, _pos_h: usize) -> i64 {
    pos_l.reinterpret_as_signed() as i64
}

#[cfg(target_pointer_width = "32")]
fn preadv_pwritev_offset(pos_l: usize, pos_h: usize) -> i64 {
    ((pos_h as u64) << 32 | pos_l as u64).reinterpret_as_signed()
}

pub struct LinuxShimEntrypoints<Platform: ShimPlatform, FS: ShimFS> {
    task: Task<Platform, FS>,
    _not_send: core::marker::PhantomData<*const ()>,
}

impl<Platform: ShimPlatform, FS: ShimFS> line::shim::EnterShim
    for LinuxShimEntrypoints<Platform, FS>
{
    type ExecutionContext = line_common_linux::PtRegs;

    fn init(&self, ctx: &mut Self::ExecutionContext) -> ContinueOperation {
        self.enter_shim(true, ctx, Task::handle_init_request)
    }

    fn syscall(&self, ctx: &mut Self::ExecutionContext) -> ContinueOperation {
        self.enter_shim(false, ctx, Task::handle_syscall_request)
    }

    fn exception(
        &self,
        ctx: &mut Self::ExecutionContext,
        info: &line::shim::ExceptionInfo,
    ) -> ContinueOperation {
        #[cfg(target_arch = "aarch64")]
        if info.exception == line::shim::Exception::BREAKPOINT_CURRENT_EL
            && ctx.pc == self.task.sigreturn_trampoline_addr()
            && ctx.pc != 0
        {
            return match self.task.sys_rt_sigreturn(ctx) {
                Ok(_) => ContinueOperation::Resume,
                Err(_) => ContinueOperation::Terminate,
            };
        }
        #[cfg(target_arch = "x86_64")]
        if info.exception == line::shim::Exception::PAGE_FAULT
            && ctx.rip == self.task.sigreturn_trampoline_addr()
            && ctx.rip != 0
        {
            return match self.task.sys_rt_sigreturn(ctx) {
                Ok(_) => ContinueOperation::Resume,
                Err(_) => ContinueOperation::Terminate,
            };
        }
        #[cfg(target_arch = "x86_64")]
        let is_kernel_page_fault =
            info.kernel_mode && info.exception == line::shim::Exception::PAGE_FAULT;
        #[cfg(target_arch = "aarch64")]
        let is_kernel_page_fault = info.kernel_mode
            && matches!(
                info.exception,
                line::shim::Exception::DATA_ABORT_CURRENT_EL
                    | line::shim::Exception::DATA_ABORT_LOWER_EL
                    | line::shim::Exception::INSTRUCTION_ABORT_CURRENT_EL
                    | line::shim::Exception::INSTRUCTION_ABORT_LOWER_EL
            );
        if is_kernel_page_fault {
            #[cfg(target_arch = "x86_64")]
            let (fault_addr, error_code) = (info.cr2, u64::from(info.error_code));
            #[cfg(target_arch = "aarch64")]
            let (fault_addr, error_code) = (info.fault_address, info.esr);
            if unsafe {
                self.task
                    .process()
                    .pm()
                    .handle_page_fault(fault_addr, error_code)
            }
            .is_ok()
            {
                return ContinueOperation::Resume;
            } else {
                return ContinueOperation::Terminate;
            }
        }
        self.enter_shim(false, ctx, |task, _ctx| task.handle_exception_request(info))
    }

    fn interrupt(&self, ctx: &mut Self::ExecutionContext) -> ContinueOperation {
        self.enter_shim(false, ctx, |_, _| {})
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> LinuxShimEntrypoints<Platform, FS> {
    pub fn install_pipe_write_end_at_fd(
        &self,
        target_fd: i32,
    ) -> Option<line::pipes::DetachedPipeEnd<Platform>> {
        self.task.install_pipe_write_end_at_fd(target_fd)
    }

    pub fn install_pipe_read_end_at_fd(
        &self,
        target_fd: i32,
    ) -> Option<line::pipes::DetachedPipeEnd<Platform>> {
        self.task.install_pipe_read_end_at_fd(target_fd)
    }

    pub fn mark_fd_cloexec(&self, target_fd: i32) {
        self.task.mark_raw_fd_cloexec(target_fd);
    }

    pub fn install_file_at_fd(
        &self,
        target_fd: i32,
        path: &str,
        flags: u32,
        offset: u64,
    ) -> Option<()> {
        self.task.install_file_at_fd(target_fd, path, flags, offset)
    }

    pub fn install_eventfd_at_fd(&self, target_fd: i32, count: u64, flags: u32) -> Option<()> {
        self.task.install_eventfd_at_fd(target_fd, count, flags)
    }

    pub fn install_shim_fd_at_fd(&self, target_fd: i32, spec: &str) -> Option<()> {
        if let Some(state) = spec.strip_prefix("task-state:") {
            return self.task.install_task_state(state);
        }
        if let Some(pty) = spec.strip_prefix("pty-master:") {
            return self.task.install_pty_master_at_fd(target_fd, pty);
        }
        if let Some(shm) = spec.strip_prefix("shm:") {
            return self.task.install_shm_at_fd(target_fd, shm);
        }
        if let Some(snap) = spec.strip_prefix("snap:") {
            return self.task.install_snapshot_at_fd(target_fd, snap);
        }
        if let Some(inet) = spec.strip_prefix("inet:") {
            return self.task.install_inet_at_fd(target_fd, inet);
        }
        if let Some(epoll) = spec.strip_prefix("epoll:") {
            return self.task.install_epoll_at_fd(target_fd, epoll);
        }
        self.task.install_unix_at_fd(target_fd, spec)
    }

    pub fn process(&self) -> LinuxShimProcess<Platform> {
        LinuxShimProcess(self.task.process().clone())
    }

    fn enter_shim(
        &self,
        is_init: bool,
        ctx: &mut line_common_linux::PtRegs,
        f: impl FnOnce(&Task<Platform, FS>, &mut line_common_linux::PtRegs),
    ) -> ContinueOperation {
        if !is_init {
            self.task.enter_from_guest();
        }
        f(&self.task, ctx);
        if self.task.prepare_to_run_guest(ctx) {
            ContinueOperation::Resume
        } else {
            ContinueOperation::Terminate
        }
    }
}

pub struct LinuxShimBuilder<Platform: ShimPlatform> {
    platform: &'static Platform,
    line: Line<Platform>,
    proc_self_info: Arc<line::sync::RwLock<Platform, line::fs::procfs::ProcSelfTable>>,
    pts_registry: Arc<line::sync::RwLock<Platform, line::fs::devices::PtsRegistry>>,
}

impl<Platform: ShimPlatform> LinuxShimBuilder<Platform> {
    pub fn new(platform: &'static Platform) -> Self {
        Self {
            platform,
            line: Line::new(platform),
            proc_self_info: Arc::new(line::sync::RwLock::new(
                line::fs::procfs::ProcSelfTable::default(),
            )),
            pts_registry: Arc::new(line::sync::RwLock::new(
                line::fs::devices::PtsRegistry::new(),
            )),
        }
    }

    pub fn line(&self) -> &Line<Platform> {
        &self.line
    }

    pub fn default_fs(
        &self,
        in_mem_fs: line::fs::in_mem::FileSystem<Platform>,
        tar_data: Cow<'static, [u8]>,
    ) -> DefaultFS<Platform> {
        default_fs(
            &self.line,
            self.platform,
            in_mem_fs,
            vec![tar_data],
            MergeInput::BuildFresh {
                capture_for_caller: false,
            },
            self.proc_self_info.clone(),
            self.pts_registry.clone(),
        )
        .0
    }

    pub fn default_fs_multi_layer(
        &self,
        in_mem_fs: line::fs::in_mem::FileSystem<Platform>,
        tar_layers: Vec<Cow<'static, [u8]>>,
    ) -> (DefaultFS<Platform>, Option<Cow<'static, [u8]>>) {
        default_fs(
            &self.line,
            self.platform,
            in_mem_fs,
            tar_layers,
            MergeInput::BuildFresh {
                capture_for_caller: true,
            },
            self.proc_self_info.clone(),
            self.pts_registry.clone(),
        )
    }

    pub fn default_fs_multi_layer_with_cached_merge(
        &self,
        in_mem_fs: line::fs::in_mem::FileSystem<Platform>,
        tar_layers: Vec<Cow<'static, [u8]>>,
        flat_index: Cow<'static, [u8]>,
    ) -> DefaultFS<Platform> {
        default_fs(
            &self.line,
            self.platform,
            in_mem_fs,
            tar_layers,
            MergeInput::UseCached(flat_index),
            self.proc_self_info.clone(),
            self.pts_registry.clone(),
        )
        .0
    }

    #[allow(clippy::similar_names)]
    pub fn build<FS: ShimFS>(self) -> LinuxShim<Platform, FS> {
        let platform = self.platform;
        let slot = line::platform::SharedKernelStateSlot::ShimGlobalState;
        let my_line = self.line.clone();
        let my_proc_self_info = self.proc_self_info.clone();
        let my_pts_registry = self.pts_registry.clone();
        let my_elf_patch_cache =
            Arc::new(line::sync::Mutex::new(alloc::collections::BTreeMap::new()));
        let my_exec_ranges_cache =
            Arc::new(line::sync::Mutex::new(alloc::collections::BTreeMap::new()));
        let my_segment_scan_cache =
            Arc::new(line::sync::Mutex::new(alloc::collections::BTreeMap::new()));
        let my_futex_manager = {
            let _private = line_util_log::PrivateAllocGuard::new();
            Arc::new(FutexManager::new())
        };
        let my_memfds = Arc::new(line::sync::Mutex::new(alloc::collections::BTreeMap::new()));
        let my_shared_files = Arc::new(line::sync::Mutex::new(alloc::collections::BTreeMap::new()));
        let my_inotify = Arc::new(line::sync::Mutex::new(alloc::collections::BTreeMap::new()));
        let my_inotify_watching = Arc::new(core::sync::atomic::AtomicUsize::new(0));
        let my_unix_addr_table =
            Arc::new(line::sync::RwLock::new(syscalls::unix::UnixAddrTable::new()));
        let my_fifo_registry =
            Arc::new(line::sync::RwLock::new(alloc::collections::BTreeMap::new()));
        let my_pty_registry =
            Arc::new(line::sync::RwLock::new(alloc::collections::BTreeMap::new()));
        let my_daemon_pty_masters =
            Arc::new(line::sync::RwLock::new(alloc::collections::BTreeMap::new()));
        let my_xproc_local = Arc::new(line::sync::Mutex::new(alloc::collections::BTreeMap::new()));
        let my_flock_registry =
            Arc::new(line::sync::Mutex::new(alloc::collections::BTreeMap::new()));
        let attached = platform
            .is_shared_kernel_state_attach_child(slot)
            .then(|| platform.attach_shared_kernel_state(slot))
            .flatten();
        line_util_log::warn!(
            branch:% = if attached.is_some() { "attach" } else { "create" },
            host_pid:% = platform.current_host_pid(),
            slot:? = slot;
            "shared kernel state: branch taken"
        );
        let inner = attached.unwrap_or_else(|| {
            let mut net = Network::new(&self.line);
            net.set_platform_interaction(line::net::PlatformInteraction::Manual);
            platform.create_shared_kernel_state(
                slot,
                GlobalState {
                    platform: self.platform,
                    _fs: core::marker::PhantomData,
                    pipes: Pipes::new(),
                    net: line::sync::Mutex::new(net),
                    boot_time: self.platform.now(),
                    next_thread_id: 2.into(),
                    cross_process_fork_slots: core::array::from_fn(|_| {
                        core::sync::atomic::AtomicU32::new(CROSS_PROCESS_FORK_SLOT_FREE)
                    }),
                    native_vfork_gates: line::sync::Mutex::new(alloc::collections::BTreeMap::new()),
                    process_registry: line::sync::Mutex::new(alloc::collections::BTreeMap::new()),
                    unix_addr_presence: syscalls::unix::SharedUnixAddrPresenceTable::new(),
                    unix_shared_conn_table: syscalls::unix::SharedUnixConnTable::new(platform),
                    unix_shared_connect_queue: syscalls::unix::SharedUnixConnectQueue::new(),
                    shared_file_publish: syscalls::file::SharedFilePublishTable::new(),
                    shared_file_spill: syscalls::file_spill::SharedFileSpill::new(),
                    sysv_shm: line::sync::Mutex::new(syscalls::mm::SysvShmTable::new()),
                    next_shmid: core::sync::atomic::AtomicI32::new(1),
                    next_flock_holder_id: core::sync::atomic::AtomicU64::new(1),
                    shared_flock: syscalls::file::SharedFlockTable::new(platform),
                    record_locks: line::sync::Mutex::new(alloc::vec::Vec::new()),
                    record_lock_pollee: line::event::polling::Pollee::new(),
                    shared_record_locks: syscalls::file::SharedRecordLockTable::new(platform),
                    shared_pty: syscalls::pty::SharedPtyTable::new(),
                    process_table: syscalls::signal::xproc::SharedProcessTable::new(self.platform),
                    pid_namespaces: syscalls::pidns::PidNamespaceTable::new(),
                    next_pty_id: core::sync::atomic::AtomicU32::new(0),
                    next_unix_autobind_id: core::sync::atomic::AtomicU32::new(0),
                    next_memfd_id: core::sync::atomic::AtomicU64::new(0),
                    drm: syscalls::drm::SharedDrmTable::new(platform),
                    evdev: syscalls::evdev::SharedEvdevTable::new(platform),
                    shared_futex_wake: syscalls::process::SharedFutexWake::new(),
                },
            )
        });
        line::fs::ident::set_id_map_write_fn(syscalls::process::apply_id_map_write);
        line::fs::ident::set_id_map_read_fn(syscalls::process::read_id_map_file);
        line::fs::ident::set_id_map_linux_semantics(true);
        syscalls::process::set_shared_futex_wake(true);
        syscalls::signal::xproc::publish_process_table(&inner.process_table);
        line::fs::procfs::set_pid_known_fn(syscalls::signal::xproc::pid_is_known);
        line::fs::procfs::set_pid_list_fn(syscalls::signal::xproc::live_pids);
        line::fs::procfs::set_pid_identity_fn(syscalls::signal::xproc::pid_identity);
        line::fs::procfs::set_pid_lenient(true);
        LinuxShim(GlobalStateHandle {
            inner,
            line: my_line,
            proc_self_info: my_proc_self_info,
            pts_registry: my_pts_registry,
            elf_patch_cache: my_elf_patch_cache,
            exec_ranges_cache: my_exec_ranges_cache,
            segment_scan_cache: my_segment_scan_cache,
            futex_manager: my_futex_manager,
            memfds: my_memfds,
            inotify: my_inotify,
            inotify_watching: my_inotify_watching,
            shared_files: my_shared_files,
            unix_addr_table: my_unix_addr_table,
            fifo_registry: my_fifo_registry,
            pty_registry: my_pty_registry,
            daemon_pty_masters: my_daemon_pty_masters,
            xproc_local: my_xproc_local,
            record_locks_local: Arc::new(line::sync::Mutex::new(alloc::vec::Vec::new())),
            record_lock_pollee_local: Arc::new(line::event::polling::Pollee::new()),
            flock_registry: my_flock_registry,
            drm_flip_local: Arc::new(syscalls::drm::DrmFlipLocal::new()),
            evdev_pollee_local: Arc::new(line::event::polling::Pollee::new()),
            bootstrap_process: Arc::new(once_cell::race::OnceBox::new()),
        })
    }
}

pub struct LinuxShim<Platform: ShimPlatform, FS: ShimFS>(GlobalStateHandle<Platform, FS>);

impl<Platform: ShimPlatform, FS: ShimFS> LinuxShim<Platform, FS> {
    fn host_wait_state(&self) -> line::event::wait::WaitState<Platform> {
        line::event::wait::WaitState::new(self.0.platform)
    }

    pub fn detached_pipe_read(
        &self,
        end: &line::pipes::DetachedPipeEnd<Platform>,
        buf: &mut [u8],
    ) -> Option<usize> {
        let wait_state = self.host_wait_state();
        end.read(&wait_state.context(), buf).ok()
    }

    pub fn detached_pipe_write(
        &self,
        end: &line::pipes::DetachedPipeEnd<Platform>,
        buf: &[u8],
    ) -> Option<usize> {
        let wait_state = self.host_wait_state();
        end.write(&wait_state.context(), buf).ok()
    }
}
impl<Platform: ShimPlatform, FS: ShimFS> Clone for LinuxShim<Platform, FS> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> LinuxShim<Platform, FS> {
    pub fn add_drm_flip_callback(
        &self,
        callback: impl Fn(&[u8], u32, u32, u32, u32) + Send + Sync + 'static,
    ) {
        self.0.drm_flip_local.add_flip_callback(callback);
    }

    pub fn drm_scanout_snapshot(&self) -> Option<syscalls::drm::ScanoutSnapshot<Platform>> {
        self.0.drm.scanout_snapshot()
    }

    pub fn push_input_key(&self, code: u16, value: i32) {
        self.0
            .evdev
            .push_key(code, value, &self.0.evdev_pollee_local);
    }

    pub fn push_input_rel(&self, code: u16, value: i32) {
        self.0
            .evdev
            .push_rel(code, value, &self.0.evdev_pollee_local);
    }

    pub fn push_input_rel_motion(&self, dx: i32, dy: i32) {
        self.0
            .evdev
            .push_rel_motion(dx, dy, &self.0.evdev_pollee_local);
    }

    pub fn load_program(
        &self,
        fs: alloc::sync::Arc<FS>,
        task: line_common_linux::TaskParams,
        path: &str,
        argv: Vec<alloc::ffi::CString>,
        envp: Vec<alloc::ffi::CString>,
    ) -> Result<LoadedProgram<Platform, FS>, loader::elf::ElfLoaderError> {
        self.load_program_with_pty(fs, task, path, argv, envp, false)
    }

    pub fn load_program_attach_pty(
        &self,
        fs: alloc::sync::Arc<FS>,
        task: line_common_linux::TaskParams,
        path: &str,
        argv: Vec<alloc::ffi::CString>,
        envp: Vec<alloc::ffi::CString>,
    ) -> Result<(LoadedProgram<Platform, FS>, u32), loader::elf::ElfLoaderError> {
        let loaded = self.load_program_with_pty(fs, task, path, argv, envp, true)?;
        let pty_id = loaded.entrypoints.task.attached_pty_id.get().expect(
            "load_program_with_pty(attach_pty=true) always sets attached_pty_id on success",
        );
        Ok((loaded, pty_id))
    }

    fn load_program_with_pty(
        &self,
        fs: alloc::sync::Arc<FS>,
        task: line_common_linux::TaskParams,
        path: &str,
        argv: Vec<alloc::ffi::CString>,
        envp: Vec<alloc::ffi::CString>,
        attach_pty: bool,
    ) -> Result<LoadedProgram<Platform, FS>, loader::elf::ElfLoaderError> {
        let line_common_linux::TaskParams {
            pid,
            ppid,
            uid,
            euid,
            gid,
            egid,
        } = task;

        let files = syscalls::file::FilesState::new(fs);
        files.set_max_fd(syscalls::process::RLIMIT_NOFILE_CUR - 1);
        let files = Arc::new(files);
        files.initialize_stdio_in_shared_descriptors_table(&self.0);

        let bootstrap_shared_pending = Arc::new(line::sync::Mutex::new(
            syscalls::signal::PendingSignals::new(),
        ));
        let entrypoints = crate::LinuxShimEntrypoints {
            _not_send: core::marker::PhantomData,
            task: Task {
                global: self.0.clone(),
                thread: RefCell::new(syscalls::process::ThreadState::new_process(
                    pid,
                    Arc::new(PageManager::new(&self.0.line)),
                    false,
                    None,
                    bootstrap_shared_pending.clone(),
                    None,
                )),
                wait_state: ReplaceableWaitState::new(wait::WaitState::new(self.0.platform)),
                pid: Cell::new(pid),
                ppid: Cell::new(ppid),
                tid: Cell::new(pid),
                pid_ns: Cell::new(syscalls::pidns::INITIAL_NS),
                ns_pid: Cell::new(pid),
                ns_tid: Cell::new(pid),
                credentials: RefCell::new(Arc::new(syscalls::process::Credentials::new(
                    uid, euid, gid, egid,
                ))),
                comm: [0; line_common_linux::TASK_COMM_LEN].into(),
                dumpable: Cell::new(1),
                fs: Arc::new(syscalls::file::FsState::new()).into(),
                files: files.into(),
                signals: RefCell::new(syscalls::signal::SignalState::new_process(
                    bootstrap_shared_pending,
                )),
                attached_pty_id: Cell::new(None),
            },
        };

        let _ = self
            .0
            .bootstrap_process
            .set(alloc::boxed::Box::new(entrypoints.task.process().clone()));
        entrypoints.task.xproc_register_self(false);
        self.0
            .registry_insert(entrypoints.task.pid.get(), entrypoints.task.process());

        let (path, argv) = entrypoints
            .task
            .resolve_shebang(alloc::string::String::from(path), argv)
            .map_err(loader::elf::ElfLoaderError::OpenError)?;

        entrypoints.task.load_program(
            loader::elf::ElfLoader::new(&entrypoints.task, &path)?,
            argv,
            envp,
        )?;

        if attach_pty {
            let pty_id = entrypoints
                .task
                .attach_pty_stdio(&self.0)
                .map_err(loader::elf::ElfLoaderError::OpenError)?;
            entrypoints.task.attached_pty_id.set(Some(pty_id));
        }

        let process = LinuxShimProcess(entrypoints.task.process().clone());
        Ok(LoadedProgram {
            entrypoints,
            process,
        })
    }

    pub fn pty_master_read(&self, pty_id: u32, buf: &mut [u8]) -> Result<usize, Errno> {
        let handle = {
            let masters = self.0.daemon_pty_masters.read();
            masters
                .get(&pty_id)
                .and_then(|master| self.0.line.descriptor_table().entry_handle(master))
        };
        let wait_state = line::event::wait::WaitState::new(self.0.platform);
        let cx = wait_state.context();
        match handle {
            Some(handle) => handle.with_entry(|end: &syscalls::pty::PtyEnd<Platform>| {
                end.read(&cx, buf, &self.0.pty_io())
            }),
            None => syscalls::pty::poll_shared(&cx, false, || {
                self.0
                    .shared_pty
                    .try_read_side(pty_id, true, buf, &self.0.pty_io())
            }),
        }
    }

    pub fn pty_master_write(&self, pty_id: u32, buf: &[u8]) -> Result<usize, Errno> {
        let handle = {
            let masters = self.0.daemon_pty_masters.read();
            masters
                .get(&pty_id)
                .and_then(|master| self.0.line.descriptor_table().entry_handle(master))
        };
        let wait_state = line::event::wait::WaitState::new(self.0.platform);
        let cx = wait_state.context();
        match handle {
            Some(handle) => handle.with_entry(|end: &syscalls::pty::PtyEnd<Platform>| {
                end.write(&cx, buf, &self.0.pty_io(), &|pgid, sig| {
                    self.0.xproc_signal_group(pgid, sig)
                })
            }),
            None => syscalls::pty::poll_shared(&cx, false, || {
                self.0
                    .shared_pty
                    .try_write_side(pty_id, true, buf, false, &self.0.pty_io())
            }),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn adopt_forked_process(
        &self,
        fs: alloc::sync::Arc<FS>,
        task: line_common_linux::TaskParams,
        pm: PageManager<Platform, PAGE_SIZE>,
        comm: [u8; line_common_linux::TASK_COMM_LEN],
        sigreturn_trampoline: usize,
        pgid: Option<i32>,
        pid_namespace: Option<(u32, i32, i32)>,
    ) -> LinuxShimEntrypoints<Platform, FS> {
        let line_common_linux::TaskParams {
            pid,
            ppid,
            uid,
            euid,
            gid,
            egid,
        } = task;
        let files = syscalls::file::FilesState::new(fs);
        files.set_max_fd(syscalls::process::RLIMIT_NOFILE_CUR - 1);
        let files = Arc::new(files);
        files.initialize_stdio_in_shared_descriptors_table(&self.0);

        let shared_pending = Arc::new(line::sync::Mutex::new(
            syscalls::signal::PendingSignals::new(),
        ));
        let thread_state = syscalls::process::ThreadState::new_process(
            pid,
            Arc::new(pm),
            false,
            None,
            shared_pending.clone(),
            None,
        );
        let signals = syscalls::signal::SignalState::new_process(shared_pending);
        signals.set_sigreturn_trampoline_for_fork_adoption(sigreturn_trampoline);

        let entrypoints = LinuxShimEntrypoints {
            _not_send: core::marker::PhantomData,
            task: Task {
                global: self.0.clone(),
                thread: RefCell::new(thread_state),
                wait_state: ReplaceableWaitState::new(wait::WaitState::new(self.0.platform)),
                pid: Cell::new(pid),
                ppid: Cell::new(ppid),
                tid: Cell::new(pid),
                pid_ns: Cell::new(pid_namespace.map_or(syscalls::pidns::INITIAL_NS, |ns| ns.0)),
                ns_pid: Cell::new(pid_namespace.map_or(pid, |ns| ns.1)),
                ns_tid: Cell::new(pid_namespace.map_or(pid, |ns| ns.2)),
                credentials: RefCell::new(Arc::new(syscalls::process::Credentials::new(
                    uid, euid, gid, egid,
                ))),
                comm: comm.into(),
                dumpable: Cell::new(1),
                fs: Arc::new(syscalls::file::FsState::new()).into(),
                files: files.into(),
                signals: RefCell::new(signals),
                attached_pty_id: Cell::new(None),
            },
        };
        if let Some(pgid) = pgid {
            entrypoints
                .task
                .process()
                .pgid
                .store(pgid, core::sync::atomic::Ordering::Relaxed);
        }
        entrypoints.task.xproc_register_self(true);
        self.0
            .release_cross_process_fork_slot_for_child(self.0.platform.current_host_pid());
        entrypoints
    }

    pub fn page_manager(&self) -> Arc<PageManager<Platform, PAGE_SIZE>> {
        self.0
            .bootstrap_process
            .get()
            .expect("load_program has not been called yet")
            .pm()
    }

    pub fn perform_network_interaction(&self) -> line::net::PlatformInteractionReinvocationAdvice {
        let advice = self.0.net_lock().perform_platform_interaction();
        if matches!(
            advice,
            line::net::PlatformInteractionReinvocationAdvice::CallAgainImmediately
        ) {
            self.0.xproc_poke_other_hosts();
        }
        advice
    }

    pub fn force_reset_network_after_panic(&self) {
        self.0.net_lock().reset_after_poisoning();
    }

    pub fn tcp_connection(
        &self,
        addr: core::net::SocketAddr,
    ) -> Result<transport::ShimTransport<Platform>, Errno> {
        transport::ShimTransport::connect(self.0.clone(), addr)
    }

    pub fn line(&self) -> &Line<Platform> {
        &self.0.line
    }

    pub fn platform(&self) -> &'static Platform {
        self.0.platform
    }
}

pub struct LoadedProgram<Platform: ShimPlatform, FS: ShimFS> {
    pub entrypoints: LinuxShimEntrypoints<Platform, FS>,
    pub process: LinuxShimProcess<Platform>,
}

pub struct LinuxShimProcess<Platform: ShimPlatform>(Arc<syscalls::process::Process<Platform>>);

impl<Platform: ShimPlatform> LinuxShimProcess<Platform> {
    pub fn wait(&self) -> i32 {
        match self.0.wait_for_exit() {
            syscalls::process::ExitStatus::Exit(v) => v.into(),
            syscalls::process::ExitStatus::Signal(signal) => signal.as_i32() + 256,
        }
    }

    pub fn wait_for_encoded_cross_process_exit_status(&self) -> u32 {
        const CROSS_PROCESS_EXIT_MARKER: u32 = 0xC0DE_0000;
        const CROSS_PROCESS_EXIT_SIGNAL_FLAG: u32 = 0x0000_8000;
        match self.0.wait_for_exit() {
            syscalls::process::ExitStatus::Exit(code) => {
                CROSS_PROCESS_EXIT_MARKER | (u32::from(code.cast_unsigned()) & 0xff)
            }
            syscalls::process::ExitStatus::Signal(sig) => {
                CROSS_PROCESS_EXIT_MARKER
                    | CROSS_PROCESS_EXIT_SIGNAL_FLAG
                    | (sig.as_i32().cast_unsigned() & 0xff)
            }
        }
    }
}

enum MergeInput {
    BuildFresh { capture_for_caller: bool },
    UseCached(Cow<'static, [u8]>),
}

fn default_fs<Platform: ShimPlatform>(
    line: &Line<Platform>,
    platform: &'static Platform,
    in_mem_fs: line::fs::in_mem::FileSystem<Platform>,
    tar_layers: Vec<Cow<'static, [u8]>>,
    merge_input: MergeInput,
    proc_self_info: Arc<line::sync::RwLock<Platform, line::fs::procfs::ProcSelfTable>>,
    pts_registry: Arc<line::sync::RwLock<Platform, line::fs::devices::PtsRegistry>>,
) -> (LinuxFS<Platform>, Option<Cow<'static, [u8]>>) {
    const BOOT_UPTIME_SECS: u64 = line::fs::procfs::FAKE_BOOT_UPTIME_SECS;
    let freshly_built_entries: core::cell::RefCell<Option<Cow<'static, [u8]>>> =
        core::cell::RefCell::new(None);
    let cpu_count = platform.cpu_count();
    let (mem_total_kb, mem_avail_kb) = platform.memory_info_kb();
    let boot_unix_secs = {
        use line::platform::SystemTime as _;
        <Platform as line::platform::TimeProvider>::current_time(platform)
            .duration_since(&<Platform as line::platform::TimeProvider>::SystemTime::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs())
            .saturating_sub(BOOT_UPTIME_SECS)
    };
    let dev_stdio = line::fs::resolver::Resolver::new(
        line,
        line::fs::composer::Composer::builder()
            .mount("/dev", |allocator| {
                line::fs::devices::Devices::new(line, allocator)
            })
            .mount("/dev/dri", |allocator| {
                line::fs::devices::DriDevices::new(line, allocator)
            })
            .mount("/dev/input", |allocator| {
                line::fs::devices::InputDevices::new(line, allocator)
            })
            .mount("/dev/pts", |allocator| {
                line::fs::devices::PtsDevices::new(line, allocator, pts_registry.clone())
            })
            .mount("/sys/class/drm", |allocator| {
                line::fs::devices::SysClassDrm::new(line, allocator)
            })
            .mount("/sys/class/input", |allocator| {
                line::fs::devices::SysClassInput::new(line, allocator)
            })
            .mount("/run/udev/data", |allocator| {
                line::fs::devices::UdevDb::new(line, allocator)
            })
            .mount("/sys/dev/char", |allocator| {
                line::fs::devices::SysDevChar::new(line, allocator)
            })
            .mount("/proc/sys", |allocator| {
                line::fs::static_files::StaticFiles::new(
                    line,
                    allocator,
                    alloc::vec![
                        line::fs::static_files::file(
                            "kernel/overflowuid",
                            b"65534
"
                        ),
                        line::fs::static_files::file(
                            "kernel/overflowgid",
                            b"65534
"
                        ),
                        line::fs::static_files::file(
                            "kernel/cap_last_cap",
                            b"40
"
                        ),
                        line::fs::static_files::file(
                            "crypto/fips_enabled",
                            b"0
"
                        ),
                        line::fs::static_files::file(
                            "vm/overcommit_memory",
                            b"0
"
                        ),
                        line::fs::static_files::file(
                            "vm/max_map_count",
                            b"1048576
"
                        ),
                        line::fs::static_files::file(
                            "fs/inotify/max_user_watches",
                            b"524288
"
                        ),
                        line::fs::static_files::file(
                            "fs/inotify/max_user_instances",
                            b"128
"
                        ),
                        line::fs::static_files::file(
                            "fs/inotify/max_queued_events",
                            b"16384
"
                        ),
                        line::fs::static_files::file(
                            "fs/nr_open",
                            b"1048576
"
                        ),
                        line::fs::static_files::file(
                            "kernel/ngroups_max",
                            b"65536
"
                        ),
                        line::fs::static_files::file(
                            "kernel/pid_max",
                            b"4194304
"
                        ),
                        line::fs::static_files::file(
                            "kernel/threads-max",
                            b"1048576
"
                        ),
                        line::fs::static_files::file(
                            "kernel/yama/ptrace_scope",
                            b"0
"
                        ),
                    ],
                )
            })
            .mount("/sys/module/apparmor/parameters", |allocator| {
                line::fs::static_files::StaticFiles::new(
                    line,
                    allocator,
                    alloc::vec![
                        line::fs::static_files::file(
                            "enabled", b"N
"
                        ),
                        line::fs::static_files::file(
                            "available",
                            b"N
"
                        ),
                    ],
                )
            })
            .mount("/sys/devices/system/cpu", |allocator| {
                let range = if cpu_count > 1 {
                    alloc::format!(
                        "0-{}
",
                        cpu_count - 1
                    )
                } else {
                    alloc::string::String::from(
                        "0
",
                    )
                };
                let mut entries = alloc::vec![
                    line::fs::static_files::file("online", range.as_bytes()),
                    line::fs::static_files::file("possible", range.as_bytes()),
                    line::fs::static_files::file("present", range.as_bytes()),
                    line::fs::static_files::file("kernel_max", b"8191\n"),
                ];
                for cpu in 0..cpu_count {
                    entries.push(line::fs::static_files::file(
                        &alloc::format!("cpu{cpu}/cpu_capacity"),
                        b"1024
",
                    ));
                }
                line::fs::static_files::StaticFiles::new(line, allocator, entries)
            })
            .mount("/proc", |allocator| {
                line::fs::procfs::Procfs::new(
                    line,
                    allocator,
                    cpu_count,
                    mem_total_kb,
                    mem_avail_kb,
                    BOOT_UPTIME_SECS,
                    boot_unix_secs,
                    proc_self_info.clone(),
                )
            })
            .mount("/proc/self", |allocator| {
                line::fs::procfs::ProcSelf::new(line, allocator, proc_self_info)
            })
            .build()
            .unwrap(),
    );
    let tar_ro = line::fs::resolver::Resolver::new(
        line,
        line::fs::composer::Composer::builder()
            .mount("/", |allocator| match merge_input {
                MergeInput::UseCached(flat) => {
                    line::fs::tar_ro::TarRo::from_flat_index(tar_layers, flat, allocator)
                        .expect("the caller checked the flat index")
                }
                MergeInput::BuildFresh { capture_for_caller } => {
                    let built = line::fs::tar_ro::TarRo::from_layers(tar_layers, allocator);
                    if capture_for_caller {
                        *freshly_built_entries.borrow_mut() =
                            Some(Cow::Owned(built.flat_index().to_vec()));
                    }
                    built
                }
            })
            .build()
            .unwrap(),
    );
    let fs = line::fs::layered::FileSystem::new(
        line,
        in_mem_fs,
        line::fs::layered::FileSystem::new(
            line,
            dev_stdio,
            tar_ro,
            line::fs::layered::LayeringSemantics::LowerLayerReadOnly,
        ),
        line::fs::layered::LayeringSemantics::LowerLayerWritableFiles,
    );
    (fs, freshly_built_entries.into_inner())
}

fn sched_priority_range(policy: i32) -> Result<(i32, i32), Errno> {
    match policy {
        1 | 2 => Ok((1, 99)),
        0 | 3 | 5 | 6 => Ok((0, 0)),
        _ => Err(Errno::EINVAL),
    }
}

#[derive(Clone)]
pub(crate) struct StdioStatusFlags(line::fs::OFlags);

#[derive(Clone)]
pub(crate) struct TermiosState(pub(crate) line_common_linux::Termios);

impl Default for TermiosState {
    fn default() -> Self {
        Self(line_common_linux::Termios {
            c_iflag: 0,
            c_oflag: 0,
            c_cflag: 0,
            c_lflag: 0,
            c_line: 0,
            c_cc: [0; 19],
        })
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ForegroundPgid(pub(crate) i32);

impl<Platform: ShimPlatform, FS: ShimFS> syscalls::file::FilesState<Platform, FS> {
    fn initialize_stdio_in_shared_descriptors_table(
        &self,
        global: &GlobalStateHandle<Platform, FS>,
    ) {
        use line::fs::{Mode, OFlags};
        let stdin = self
            .fs
            .open("/dev/stdin", OFlags::RDONLY, Mode::empty())
            .unwrap();
        let stdout = self
            .fs
            .open("/dev/stdout", OFlags::WRONLY, Mode::empty())
            .unwrap();
        let stderr = self
            .fs
            .open("/dev/stderr", OFlags::WRONLY, Mode::empty())
            .unwrap();
        let mut dt = global.line.descriptor_table_mut();
        let mut rds = self.raw_descriptor_store.write();
        for (raw_fd, fd, stream) in [
            (0, stdin, line::platform::StdioStream::Stdin),
            (1, stdout, line::platform::StdioStream::Stdout),
            (2, stderr, line::platform::StdioStream::Stderr),
        ] {
            let status_flags = OFlags::APPEND | OFlags::RDWR;
            debug_assert_eq!(OFlags::STATUS_FLAGS_MASK & status_flags, status_flags);
            let old = dt.set_entry_metadata(&fd, StdioStatusFlags(status_flags));
            assert!(old.is_none());
            let old = dt.set_entry_metadata(&fd, stream);
            assert!(old.is_none());
            let success = rds.fd_into_specific_raw_integer(fd, raw_fd);
            assert!(success);
        }
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    fn close_on_exec(&self) {
        let files = self.files.borrow();
        let alive_fds: Vec<usize> = files.raw_descriptor_store.read().iter_alive().collect();
        for raw_fd in alive_fds {
            if let Ok(flags) = get_file_descriptor_flags(raw_fd, &self.global, &files)
                && flags.contains(line_common_linux::FileDescriptorFlags::FD_CLOEXEC)
            {
                let _ = self.do_close(raw_fd);
            }
        }
    }

    fn close_all_fds_on_process_exit(&self) {
        let files = self.files.borrow();
        let alive_fds: Vec<usize> = files.raw_descriptor_store.read().iter_alive().collect();
        for raw_fd in alive_fds {
            let slave_pair = files.run_on_raw_fd(
                raw_fd,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |fd: &line::fd::TypedFd<syscalls::pty::PtySubsystem<Platform>>| {
                    self.global
                        .line
                        .descriptor_table()
                        .entry_handle(fd)
                        .and_then(|h| {
                            h.with_entry(|end: &syscalls::pty::PtyEnd<Platform>| {
                                end.is_slave().then(|| end.local_pair().cloned()).flatten()
                            })
                        })
                },
                |_| None,
                |_| None,
                |_| None,
            );
            let is_network_fd = files
                .run_on_raw_fd(
                    raw_fd,
                    |_| false,
                    |_| true,
                    |_| false,
                    |_| false,
                    |_| false,
                    |_| false,
                    |_| false,
                    |_| false,
                    |_| false,
                    |_| false,
                )
                .unwrap_or(false);
            if is_network_fd {
                let mut rds = files.raw_descriptor_store.write();
                if let Ok(fd) = rds.fd_consume_raw_integer::<line::net::Network<Platform>>(raw_fd) {
                    drop(rds);
                    let _ = self
                        .global
                        .net_lock()
                        .close(&fd, line::net::CloseBehavior::Graceful);
                }
            } else {
                let _ = self.do_close(raw_fd);
            }
            if let Ok(Some(pair)) = slave_pair
                && self.is_session_leader()
            {
                self.global.hangup_slave(&pair);
            }
        }
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> syscalls::file::FilesState<Platform, FS> {
    #[expect(clippy::too_many_arguments)]
    pub(crate) fn run_on_raw_fd<R>(
        &self,
        fd: usize,
        fs: impl FnOnce(&TypedFd<FS>) -> R,
        net: impl FnOnce(&TypedFd<Network<Platform>>) -> R,
        pipes: impl FnOnce(&TypedFd<Pipes<Platform>>) -> R,
        eventfd: impl FnOnce(&TypedFd<syscalls::eventfd::EventfdSubsystem<Platform>>) -> R,
        epoll: impl FnOnce(&TypedFd<syscalls::epoll::EpollSubsystem<Platform, FS>>) -> R,
        unix: impl FnOnce(&TypedFd<syscalls::unix::UnixSocketSubsystem<Platform, FS>>) -> R,
        pty: impl FnOnce(&TypedFd<syscalls::pty::PtySubsystem<Platform>>) -> R,
        signalfd: impl FnOnce(&TypedFd<syscalls::signalfd::SignalfdSubsystem<Platform>>) -> R,
        timerfd: impl FnOnce(&TypedFd<syscalls::timerfd::TimerfdSubsystem<Platform>>) -> R,
        netlink: impl FnOnce(&TypedFd<syscalls::netlink::NetlinkSocketSubsystem>) -> R,
    ) -> Result<R, Errno> {
        let rds = self.raw_descriptor_store.read();
        if let Ok(fd) = rds.fd_from_raw_integer(fd) {
            drop(rds);
            return Ok(fs(&fd));
        }
        if let Ok(fd) = rds.fd_from_raw_integer(fd) {
            drop(rds);
            return Ok(net(&fd));
        }
        if let Ok(fd) = rds.fd_from_raw_integer(fd) {
            drop(rds);
            return Ok(pipes(&fd));
        }
        if let Ok(fd) = rds.fd_from_raw_integer(fd) {
            drop(rds);
            return Ok(eventfd(&fd));
        }
        if let Ok(fd) = rds.fd_from_raw_integer(fd) {
            drop(rds);
            return Ok(epoll(&fd));
        }
        if let Ok(fd) = rds.fd_from_raw_integer(fd) {
            drop(rds);
            return Ok(unix(&fd));
        }
        if let Ok(fd) = rds.fd_from_raw_integer(fd) {
            drop(rds);
            return Ok(pty(&fd));
        }
        if let Ok(fd) = rds.fd_from_raw_integer(fd) {
            drop(rds);
            return Ok(signalfd(&fd));
        }
        if let Ok(fd) = rds.fd_from_raw_integer(fd) {
            drop(rds);
            return Ok(timerfd(&fd));
        }
        if let Ok(fd) = rds.fd_from_raw_integer(fd) {
            drop(rds);
            return Ok(netlink(&fd));
        }
        Err(Errno::EBADF)
    }
}

const MAX_KERNEL_BUF_SIZE: usize = 0x80_000;

trait ToSyscallResult {
    fn to_syscall_result(self) -> Result<usize, Errno>;
}
impl ToSyscallResult for Result<(), Errno> {
    fn to_syscall_result(self) -> Result<usize, Errno> {
        self.map(|()| 0)
    }
}
impl ToSyscallResult for Result<usize, Errno> {
    fn to_syscall_result(self) -> Result<usize, Errno> {
        self
    }
}
impl ToSyscallResult for Result<u32, Errno> {
    fn to_syscall_result(self) -> Result<usize, Errno> {
        self.map(|v| v as usize)
    }
}

fn write_tmpfs_statfs<Platform: ShimPlatform>(
    buf: UserPtrMut<line_common_linux::Statfs>,
) -> Result<usize, Errno> {
    const TMPFS_MAGIC: i64 = 0x0102_1994;
    const BSIZE: i64 = 4096;
    const BLOCKS: u64 = (16 * 1024 * 1024 * 1024) / 4096;
    let statfs = line_common_linux::Statfs {
        f_type: TMPFS_MAGIC,
        f_bsize: BSIZE,
        f_blocks: BLOCKS,
        f_bfree: BLOCKS,
        f_bavail: BLOCKS,
        f_files: 1 << 20,
        f_ffree: 1 << 20,
        f_fsid: [0, 0],
        f_namelen: 255,
        f_frsize: BSIZE,
        f_flags: 0,
        f_spare: [0; 4],
    };
    buf.write_at_offset::<Platform>(0, statfs)
        .ok_or(Errno::EFAULT)
        .map(|()| 0)
}

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    fn pread_with_user_buf(
        &self,
        fd: i32,
        buf: UserPtrMut<u8>,
        count: usize,
        offset: i64,
    ) -> Result<usize, Errno> {
        let mut kernel_buf = vec![0u8; count.min(MAX_KERNEL_BUF_SIZE)];
        let mut read_total = 0;
        while read_total < count {
            let to_read = (count - read_total).min(kernel_buf.len());
            match self.sys_pread64(
                fd,
                &mut kernel_buf[..to_read],
                offset + (read_total.reinterpret_as_signed() as i64),
            ) {
                Ok(0) => break,
                Ok(size) => {
                    buf.copy_from_slice::<Platform>(read_total, &kernel_buf[..size])
                        .ok_or(Errno::EFAULT)?;
                    read_total += size;
                }
                Err(e) => return Err(e),
            }
        }
        assert!(read_total <= count);
        Ok(read_total)
    }

    fn read_with_user_buf_no_offset(
        &self,
        fd: i32,
        buf: UserPtrMut<u8>,
        count: usize,
    ) -> Result<usize, Errno> {
        let mut kernel_buf = vec![0u8; count.min(MAX_KERNEL_BUF_SIZE)];
        let size = self.sys_read(fd, &mut kernel_buf, None)?;
        buf.copy_from_slice::<Platform>(0, &kernel_buf[..size])
            .ok_or(Errno::EFAULT)?;
        Ok(size)
    }

    fn handle_syscall_request(&self, ctx: &mut line_common_linux::PtRegs) {
        line::fs::set_effective_identity(self.creds().fsuid, self.creds().fsgid);
        let _current_credentials =
            crate::syscalls::process::publish_current_credentials(&self.credentials);

        let result = self.do_syscall(ctx);

        let return_value = match result {
            Ok(v) => v,
            Err(err) => (err.as_neg() as isize).reinterpret_as_unsigned(),
        };
        #[cfg(target_arch = "x86_64")]
        {
            ctx.rax = return_value;
            if let Some(sp) = syscalls::process::take_native_child_sp() {
                ctx.rsp = sp;
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            ctx.regs[0] = return_value;
        }
    }

    #[allow(clippy::cast_possible_truncation)]
    fn do_syscall(&self, ctx: &mut line_common_linux::PtRegs) -> Result<usize, Errno> {
        macro_rules! syscall {
            ($func:ident($($args:expr),*)) => {
                self.$func($($args),*).to_syscall_result()
            };
        }

        #[cfg(target_arch = "x86_64")]
        let syscall_number = ctx.orig_rax;
        #[cfg(target_arch = "aarch64")]
        let syscall_number = ctx.syscallno.reinterpret_as_unsigned() as usize;
        let verdict = self.seccomp_verdict(ctx, i32::try_from(syscall_number).unwrap_or(-1));
        if let Some(verdict) = verdict {
            match verdict {
                crate::syscalls::seccomp::Verdict::Allow => {}
                crate::syscalls::seccomp::Verdict::Log => line_util_log::debug!(
                    nr:% = syscall_number, pid:% = self.pid.get();
                    "seccomp: SECCOMP_RET_LOG"
                ),
                other => {
                    return self.apply_seccomp_verdict(
                        other,
                        i32::try_from(syscall_number).unwrap_or(-1),
                        ctx.get_ip(),
                    );
                }
            }
        }
        let request = SyscallRequest::try_from_raw(syscall_number, ctx, log_unsupported_fmt)?;
        if matches!(
            request,
            SyscallRequest::Clone { .. }
                | SyscallRequest::Clone3 { .. }
                | SyscallRequest::Execve { .. }
                | SyscallRequest::Wait4 { .. }
                | SyscallRequest::Waitid { .. }
                | SyscallRequest::Exit { .. }
                | SyscallRequest::ExitGroup { .. }
                | SyscallRequest::Openat { .. }
                | SyscallRequest::Close { .. }
                | SyscallRequest::CloseRange { .. }
                | SyscallRequest::Mkdirat { .. }
                | SyscallRequest::Renameat { .. }
                | SyscallRequest::Symlinkat { .. }
                | SyscallRequest::Ftruncate { .. }
                | SyscallRequest::Unlinkat { .. }
                | SyscallRequest::Linkat { .. }
                | SyscallRequest::Write { .. }
                | SyscallRequest::Writev { .. }
                | SyscallRequest::Read { .. }
                | SyscallRequest::Readv { .. }
                | SyscallRequest::Ioctl { .. }
                | SyscallRequest::Ppoll { .. }
                | SyscallRequest::Socket { .. }
                | SyscallRequest::Socketpair { .. }
                | SyscallRequest::Dup { .. }
                | SyscallRequest::Fcntl { .. }
        ) {
            line_util_log::trace!(request:? = request; "syscall");
        }

        match request {
            SyscallRequest::Exit { status } => {
                self.sys_exit(status);
                Ok(0)
            }
            SyscallRequest::ExitGroup { status } => {
                self.sys_exit_group(status);
                Ok(0)
            }
            SyscallRequest::Execve {
                pathname,
                argv,
                envp,
            } => self.sys_execve(pathname, argv, envp, ctx),
            SyscallRequest::Read { fd, buf, count } => {
                if count <= MAX_KERNEL_BUF_SIZE {
                    let mut kernel_buf = vec![0u8; count.min(MAX_KERNEL_BUF_SIZE)];
                    self.sys_read(fd, &mut kernel_buf, None).and_then(|size| {
                        buf.copy_from_slice::<Platform>(0, &kernel_buf[..size])
                            .map(|()| size)
                            .ok_or(Errno::EFAULT)
                    })
                } else {
                    match self.sys_lseek(fd, 0, line::fs::SeekWhence::RelativeToCurrentOffset) {
                        Ok(cur_loc) => self
                            .pread_with_user_buf(
                                fd,
                                buf,
                                count,
                                i64::try_from(cur_loc).map_err(|_| Errno::EINVAL)?,
                            )
                            .inspect(|read_total| {
                                let _ = self.sys_lseek(
                                    fd,
                                    (cur_loc + read_total).reinterpret_as_signed(),
                                    line::fs::SeekWhence::RelativeToBeginning,
                                );
                            }),
                        Err(Errno::EBADF) => Err(Errno::EBADF),
                        Err(Errno::ESPIPE) => self.read_with_user_buf_no_offset(fd, buf, count),
                        Err(e) => Err(e),
                    }
                }
            }
            SyscallRequest::Write { fd, buf, count } => match buf.to_owned_slice::<Platform>(count)
            {
                Some(buf) => self.sys_write(fd, &buf, None),
                None => Err(Errno::EFAULT),
            },
            SyscallRequest::Close { fd } => syscall!(sys_close(fd)),
            SyscallRequest::CloseRange { first, last, flags } => {
                syscall!(sys_close_range(first, last, flags))
            }
            SyscallRequest::Fsync { fd } => syscall!(sys_fsync(fd)),
            SyscallRequest::Fdatasync { fd } => syscall!(sys_fdatasync(fd)),
            SyscallRequest::Lseek { fd, offset, whence } => {
                use line::utils::TruncateExt as _;
                syscalls::file::try_into_whence(whence.trunc())
                    .map_err(|_| Errno::EINVAL)
                    .and_then(|seekwhence| self.sys_lseek(fd, offset, seekwhence))
            }
            SyscallRequest::Mkdirat {
                dirfd,
                pathname,
                mode,
            } => pathname
                .to_cstring::<Platform>()
                .map_or(Err(Errno::EFAULT), |path| {
                    syscall!(sys_mkdirat(dirfd, path, mode))
                }),
            SyscallRequest::Fchmodat {
                dirfd,
                pathname,
                mode,
            } => pathname
                .to_cstring::<Platform>()
                .map_or(Err(Errno::EFAULT), |path| {
                    syscall!(sys_fchmodat(dirfd, path, mode))
                }),
            SyscallRequest::Fchmod { fd, mode } => syscall!(sys_fchmod(fd, mode)),
            SyscallRequest::Fchownat {
                dirfd,
                pathname,
                owner,
                group,
            } => pathname
                .to_cstring::<Platform>()
                .map_or(Err(Errno::EFAULT), |path| {
                    syscall!(sys_fchownat(dirfd, path, owner, group))
                }),
            SyscallRequest::Fchown { fd, owner, group } => syscall!(sys_fchown(fd, owner, group)),
            SyscallRequest::Chdir { pathname } => pathname
                .to_cstring::<Platform>()
                .map_or(Err(Errno::EINVAL), |path| syscall!(sys_chdir(path))),
            SyscallRequest::Chroot { pathname } => pathname
                .to_cstring::<Platform>()
                .map_or(Err(Errno::EINVAL), |path| syscall!(sys_chroot(path))),
            SyscallRequest::Fchdir { fd } => syscall!(sys_fchdir(fd)),
            SyscallRequest::RtSigprocmask {
                how,
                set,
                oldset,
                sigsetsize,
            } => self.sys_rt_sigprocmask(how, set, oldset, sigsetsize),
            SyscallRequest::RtSigtimedwait {
                set,
                info,
                timeout,
                sigsetsize,
            } => self.sys_rt_sigtimedwait(set, info, timeout, sigsetsize),
            SyscallRequest::RtTgsigqueueinfo { tgid, tid, sig } => {
                self.sys_rt_tgsigqueueinfo(tgid, tid, sig)
            }
            SyscallRequest::RtSigqueueinfo { pid, sig } => self.sys_rt_sigqueueinfo(pid, sig),
            SyscallRequest::RtSigsuspend { mask, sigsetsize } => {
                self.sys_rt_sigsuspend(ctx, mask, sigsetsize)
            }
            SyscallRequest::RtSigaction {
                signum,
                act,
                oldact,
                sigsetsize,
            } => self.sys_rt_sigaction(signum, act, oldact, sigsetsize),
            SyscallRequest::RtSigreturn => self.sys_rt_sigreturn(ctx),
            SyscallRequest::Ioctl { fd, arg } => syscall!(sys_ioctl(fd, arg)),
            SyscallRequest::Pread64 {
                fd,
                buf,
                count,
                offset,
            } => self.pread_with_user_buf(fd, buf, count, offset),
            SyscallRequest::Pwrite64 {
                fd,
                buf,
                count,
                offset,
            } => match buf.to_owned_slice::<Platform>(count) {
                Some(buf) => self.sys_pwrite64(fd, &buf, offset),
                None => Err(Errno::EFAULT),
            },
            SyscallRequest::CopyFileRange {
                fd_in,
                off_in,
                fd_out,
                off_out,
                len,
                flags,
            } => syscall!(sys_copy_file_range(
                fd_in, off_in, fd_out, off_out, len, flags
            )),
            SyscallRequest::Splice {
                fd_in,
                off_in,
                fd_out,
                off_out,
                len,
                flags,
            } => syscall!(sys_splice(fd_in, off_in, fd_out, off_out, len, flags)),
            SyscallRequest::Sendfile {
                out_fd,
                in_fd,
                offset,
                count,
            } => syscall!(sys_sendfile(out_fd, in_fd, offset, count)),
            SyscallRequest::Mmap {
                addr,
                length,
                prot,
                flags,
                fd,
                offset,
            } => self
                .sys_mmap(addr, length, prot, flags, fd, offset)
                .map(|ptr| ptr.as_usize()),
            SyscallRequest::Mprotect { addr, length, prot } => {
                syscall!(sys_mprotect(addr, length, prot))
            }
            SyscallRequest::Mremap {
                old_addr,
                old_size,
                new_size,
                flags,
                new_addr,
            } => self
                .sys_mremap(old_addr, old_size, new_size, flags, new_addr)
                .map(|ptr| ptr.as_usize()),
            SyscallRequest::Munmap { addr, length } => syscall!(sys_munmap(addr, length)),
            SyscallRequest::Brk { addr } => self.sys_brk(addr),
            SyscallRequest::Readv { fd, iovec, iovcnt } => self.sys_readv(fd, iovec, iovcnt),
            SyscallRequest::Writev { fd, iovec, iovcnt } => self.sys_writev(fd, iovec, iovcnt),
            SyscallRequest::Preadv {
                fd,
                iovec,
                iovcnt,
                pos_l,
                pos_h,
            } => self.sys_preadv(fd, iovec, iovcnt, preadv_pwritev_offset(pos_l, pos_h)),
            SyscallRequest::Pwritev {
                fd,
                iovec,
                iovcnt,
                pos_l,
                pos_h,
            } => self.sys_pwritev(fd, iovec, iovcnt, preadv_pwritev_offset(pos_l, pos_h)),
            SyscallRequest::Faccessat {
                dirfd,
                pathname,
                mode,
                flags,
            } => pathname
                .to_cstring::<Platform>()
                .map_or(Err(Errno::EFAULT), |path| {
                    syscall!(sys_faccessat(dirfd, path, mode, flags))
                }),
            SyscallRequest::Madvise {
                addr,
                length,
                behavior,
            } => syscall!(sys_madvise(addr, length, behavior)),
            SyscallRequest::InotifyInit { flags } => syscall!(sys_inotify_init1(flags)),
            SyscallRequest::InotifyAddWatch { fd, pathname, mask } => {
                syscall!(sys_inotify_add_watch(fd, pathname, mask))
            }
            SyscallRequest::InotifyRmWatch { fd, wd } => syscall!(sys_inotify_rm_watch(fd, wd)),
            SyscallRequest::Mincore { addr, length, vec } => {
                syscall!(sys_mincore(addr, length, vec))
            }
            SyscallRequest::Msync {
                addr,
                length,
                flags,
            } => syscall!(sys_msync(addr, length, flags)),
            SyscallRequest::Dup {
                oldfd,
                newfd,
                flags,
            } => syscall!(sys_dup(oldfd, newfd, flags)),
            SyscallRequest::Socket {
                domain,
                type_and_flags,
                protocol,
            } => syscall!(sys_socket(domain, type_and_flags, protocol)),
            SyscallRequest::Socketpair {
                domain,
                type_and_flags,
                protocol,
                sockvec,
            } => syscall!(sys_socketpair(domain, type_and_flags, protocol, sockvec)),
            SyscallRequest::Connect {
                sockfd,
                sockaddr,
                addrlen,
            } => syscall!(sys_connect(sockfd, sockaddr, addrlen)),
            SyscallRequest::Accept {
                sockfd,
                addr,
                addrlen,
                flags,
            } => syscall!(sys_accept(sockfd, addr, addrlen, flags)),
            SyscallRequest::Sendto {
                sockfd,
                buf,
                len,
                flags,
                addr,
                addrlen,
            } => self.sys_sendto(sockfd, buf, len, flags, addr, addrlen),
            SyscallRequest::Sendmsg { sockfd, msg, flags } => self.sys_sendmsg(sockfd, msg, flags),
            SyscallRequest::Sendmmsg {
                sockfd,
                msgvec,
                vlen,
                flags,
            } => self.sys_sendmmsg(sockfd, msgvec, vlen, flags),
            SyscallRequest::Recvfrom {
                sockfd,
                buf,
                len,
                flags,
                addr,
                addrlen,
            } => self.sys_recvfrom(sockfd, buf, len, flags, addr, addrlen),
            SyscallRequest::Recvmsg { sockfd, msg, flags } => self.sys_recvmsg(sockfd, msg, flags),
            SyscallRequest::Recvmmsg {
                sockfd,
                msgvec,
                vlen,
                flags,
                timeout,
            } => self.sys_recvmmsg(sockfd, msgvec, vlen, flags, timeout),
            SyscallRequest::Shutdown { sockfd, how } => syscall!(sys_shutdown(sockfd, how)),
            SyscallRequest::Bind {
                sockfd,
                sockaddr,
                addrlen,
            } => syscall!(sys_bind(sockfd, sockaddr, addrlen)),
            SyscallRequest::Listen { sockfd, backlog } => {
                syscall!(sys_listen(sockfd, backlog))
            }
            SyscallRequest::Setsockopt {
                sockfd,
                level,
                optname,
                optval,
                optlen,
            } => syscall!(sys_setsockopt(sockfd, level, optname, optval, optlen)),
            SyscallRequest::Getsockopt {
                sockfd,
                level,
                optname,
                optval,
                optlen,
            } => syscall!(sys_getsockopt(sockfd, level, optname, optval, optlen)),
            SyscallRequest::Getsockname {
                sockfd,
                addr,
                addrlen,
            } => syscall!(sys_getsockname(sockfd, addr, addrlen)),
            SyscallRequest::Getpeername {
                sockfd,
                addr,
                addrlen,
            } => syscall!(sys_getpeername(sockfd, addr, addrlen)),
            SyscallRequest::Uname { buf } => syscall!(sys_uname(buf)),
            SyscallRequest::Fcntl { fd, arg } => syscall!(sys_fcntl(fd, arg)),
            SyscallRequest::Flock { fd, operation } => syscall!(sys_flock(fd, operation)),
            SyscallRequest::Getcwd { buf, size: count } => {
                let mut kernel_buf = vec![0u8; count.min(MAX_KERNEL_BUF_SIZE)];
                self.sys_getcwd(&mut kernel_buf).and_then(|size| {
                    buf.copy_from_slice::<Platform>(0, &kernel_buf[..size])
                        .map(|()| size)
                        .ok_or(Errno::EFAULT)
                })
            }
            SyscallRequest::EpollCtl {
                epfd,
                op,
                fd,
                event,
            } => syscall!(sys_epoll_ctl(epfd, op, fd, event)),
            SyscallRequest::EpollCreate { size, flags } => {
                if size > 0 {
                    syscall!(sys_epoll_create(flags))
                } else {
                    Err(Errno::EINVAL)
                }
            }
            SyscallRequest::EpollPwait {
                epfd,
                events,
                maxevents,
                timeout,
                sigmask,
                sigsetsize,
            } => self.sys_epoll_pwait(epfd, events, maxevents, timeout, sigmask, sigsetsize),
            SyscallRequest::Prctl { args } => self.sys_prctl(args),
            SyscallRequest::Unshare { flags } => syscall!(sys_unshare(flags)),
            SyscallRequest::Seccomp {
                operation,
                flags,
                args,
            } => self.sys_seccomp(operation, flags, args),
            SyscallRequest::ArchPrctl { arg } => syscall!(sys_arch_prctl(arg)),
            SyscallRequest::Readlink {
                pathname,
                buf,
                bufsiz,
            } => pathname
                .to_cstring::<Platform>()
                .map_or(Err(Errno::EFAULT), |path| {
                    let mut kernel_buf = vec![0u8; bufsiz.min(MAX_KERNEL_BUF_SIZE)];
                    self.sys_readlink(path, &mut kernel_buf).and_then(|size| {
                        buf.copy_from_slice::<Platform>(0, &kernel_buf[..size])
                            .map(|()| size)
                            .ok_or(Errno::EFAULT)
                    })
                }),
            SyscallRequest::Ppoll {
                fds,
                nfds,
                timeout,
                sigmask,
                sigsetsize,
            } => self.sys_ppoll(fds, nfds, timeout, sigmask, sigsetsize),
            SyscallRequest::Pselect {
                nfds,
                readfds,
                writefds,
                exceptfds,
                timeout,
                sigsetpack,
            } => self.sys_pselect(nfds, readfds, writefds, exceptfds, timeout, sigsetpack),
            SyscallRequest::Readlinkat {
                dirfd,
                pathname,
                buf,
                bufsiz,
            } => pathname
                .to_cstring::<Platform>()
                .map_or(Err(Errno::EFAULT), |path| {
                    let mut kernel_buf = vec![0u8; bufsiz.min(MAX_KERNEL_BUF_SIZE)];
                    self.sys_readlinkat(dirfd, path, &mut kernel_buf)
                        .and_then(|size| {
                            buf.copy_from_slice::<Platform>(0, &kernel_buf[..size])
                                .map(|()| size)
                                .ok_or(Errno::EFAULT)
                        })
                }),
            SyscallRequest::Gettimeofday { tv, tz } => syscall!(sys_gettimeofday(tv, tz)),
            SyscallRequest::ClockGettime { clockid, tp } => {
                line_common_linux::ClockId::try_from(clockid)
                    .map_err(|_| {
                        log_unsupported!("clock_gettime(clockid = {clockid})");
                        Errno::EINVAL
                    })
                    .and_then(|clock_id| syscall!(sys_clock_gettime(clock_id, tp)))
            }
            SyscallRequest::ClockGetres { clockid, res } => {
                line_common_linux::ClockId::try_from(clockid)
                    .map_err(|_| {
                        log_unsupported!("clock_getres(clockid = {clockid})");
                        Errno::EINVAL
                    })
                    .and_then(|clock_id| syscall!(sys_clock_getres(clock_id, res)))
            }
            SyscallRequest::ClockNanosleep {
                clockid,
                flags,
                request,
                remain,
            } => line_common_linux::ClockId::try_from(clockid)
                .map_err(|_| {
                    log_unsupported!("clock_nanosleep(clockid = {clockid})");
                    Errno::EINVAL
                })
                .and_then(|clock_id| {
                    syscall!(sys_clock_nanosleep(clock_id, flags, request, remain))
                }),
            SyscallRequest::Time { tloc } => self
                .sys_time(tloc)
                .and_then(|second| usize::try_from(second).or(Err(Errno::EOVERFLOW))),
            SyscallRequest::Openat {
                dirfd,
                pathname,
                flags,
                mode,
            } => pathname
                .to_cstring::<Platform>()
                .map_or(Err(Errno::EFAULT), |path| {
                    syscall!(sys_openat(dirfd, path, flags, mode))
                }),
            SyscallRequest::Ftruncate { fd, length } => syscall!(sys_ftruncate(fd, length)),
            SyscallRequest::Fallocate {
                fd,
                mode,
                offset,
                len,
            } => syscall!(sys_fallocate(fd, mode, offset, len)),
            SyscallRequest::Mknodat {
                dirfd,
                pathname,
                mode_and_type,
                dev,
            } => pathname
                .to_cstring::<Platform>()
                .map_or(Err(Errno::EFAULT), |path| {
                    syscall!(sys_mknodat(dirfd, path, mode_and_type, dev))
                }),
            SyscallRequest::Unlinkat {
                dirfd,
                pathname,
                flags,
            } => pathname
                .to_cstring::<Platform>()
                .map_or(Err(Errno::EFAULT), |path| {
                    syscall!(sys_unlinkat(dirfd, path, flags))
                }),
            SyscallRequest::Linkat {
                olddirfd,
                oldpath,
                newdirfd,
                newpath,
                flags,
            } => oldpath
                .to_cstring::<Platform>()
                .map_or(Err(Errno::EFAULT), |oldpath| {
                    newpath
                        .to_cstring::<Platform>()
                        .map_or(Err(Errno::EFAULT), |newpath| {
                            syscall!(sys_linkat(olddirfd, oldpath, newdirfd, newpath, flags))
                        })
                }),
            SyscallRequest::Renameat {
                olddirfd,
                oldpath,
                newdirfd,
                newpath,
                flags,
            } => oldpath
                .to_cstring::<Platform>()
                .map_or(Err(Errno::EFAULT), |oldpath| {
                    newpath
                        .to_cstring::<Platform>()
                        .map_or(Err(Errno::EFAULT), |newpath| {
                            syscall!(sys_renameat(olddirfd, oldpath, newdirfd, newpath, flags))
                        })
                }),
            SyscallRequest::Symlinkat {
                target,
                newdirfd,
                linkpath,
            } => target
                .to_cstring::<Platform>()
                .map_or(Err(Errno::EFAULT), |target| {
                    linkpath
                        .to_cstring::<Platform>()
                        .map_or(Err(Errno::EFAULT), |linkpath| {
                            syscall!(sys_symlinkat(target, newdirfd, linkpath))
                        })
                }),
            SyscallRequest::Stat { pathname, buf } => {
                pathname
                    .to_cstring::<Platform>()
                    .map_or(Err(Errno::EFAULT), |path| {
                        self.sys_stat(path).and_then(|stat| {
                            buf.write_at_offset::<Platform>(0, stat)
                                .ok_or(Errno::EFAULT)
                                .map(|()| 0)
                        })
                    })
            }
            SyscallRequest::Lstat { pathname, buf } => {
                pathname
                    .to_cstring::<Platform>()
                    .map_or(Err(Errno::EFAULT), |path| {
                        self.sys_lstat(path).and_then(|stat| {
                            buf.write_at_offset::<Platform>(0, stat)
                                .ok_or(Errno::EFAULT)
                                .map(|()| 0)
                        })
                    })
            }
            SyscallRequest::Statfs { pathname, buf } => {
                pathname
                    .to_cstring::<Platform>()
                    .map_or(Err(Errno::EFAULT), |path| {
                        self.sys_stat(path)?;
                        write_tmpfs_statfs::<Platform>(buf)
                    })
            }
            SyscallRequest::Fstatfs { fd, buf } => {
                self.sys_fstat(fd)?;
                write_tmpfs_statfs::<Platform>(buf)
            }
            SyscallRequest::Fadvise64 => Ok(0),
            SyscallRequest::Fstat { fd, buf } => self.sys_fstat(fd).and_then(|stat| {
                buf.write_at_offset::<Platform>(0, stat)
                    .ok_or(Errno::EFAULT)
                    .map(|()| 0)
            }),
            SyscallRequest::Newfstatat {
                dirfd,
                pathname,
                buf,
                flags,
            } => pathname
                .to_cstring::<Platform>()
                .map_or(Err(Errno::EFAULT), |path| {
                    self.sys_newfstatat(dirfd, path, flags).and_then(|stat| {
                        buf.write_at_offset::<Platform>(0, stat)
                            .ok_or(Errno::EFAULT)
                            .map(|()| 0)
                    })
                }),
            SyscallRequest::Utimensat {
                dirfd,
                pathname,
                times,
                flags,
            } => {
                if pathname.is_null() {
                    Some(alloc::ffi::CString::default())
                } else {
                    pathname.to_cstring::<Platform>()
                }
            }
            .map_or(Err(Errno::EFAULT), |path| {
                let times = if times.is_null() {
                    None
                } else {
                    let Some(atime) = times.read_at_offset::<Platform>(0) else {
                        return Err(Errno::EFAULT);
                    };
                    let Some(mtime) = times.read_at_offset::<Platform>(1) else {
                        return Err(Errno::EFAULT);
                    };
                    Some((atime, mtime))
                };
                syscall!(sys_utimensat(dirfd, path, times, flags))
            }),
            SyscallRequest::Statx {
                dirfd,
                pathname,
                flags,
                mask,
                statxbuf,
            } => {
                let (path, flags) = match pathname {
                    None => (
                        Ok(c"".into()),
                        flags | line_common_linux::AtFlags::AT_EMPTY_PATH,
                    ),
                    Some(p) => (p.to_cstring::<Platform>().ok_or(Errno::EFAULT), flags),
                };
                path.and_then(|path| {
                    self.sys_statx(dirfd, path, flags, mask).and_then(|sx| {
                        statxbuf
                            .write_at_offset::<Platform>(0, sx)
                            .ok_or(Errno::EFAULT)
                            .map(|()| 0)
                    })
                })
            }
            SyscallRequest::Eventfd2 { initval, flags } => {
                syscall!(sys_eventfd2(initval, flags))
            }
            SyscallRequest::Signalfd4 {
                fd,
                mask,
                sizemask,
                flags,
            } => {
                syscall!(sys_signalfd4(fd, mask, sizemask, flags))
            }
            SyscallRequest::TimerfdCreate { clockid, flags } => {
                syscall!(sys_timerfd_create(clockid, flags))
            }
            SyscallRequest::TimerfdSettime {
                fd,
                flags,
                new_value,
                old_value,
            } => syscall!(sys_timerfd_settime(fd, flags, new_value, old_value)),
            SyscallRequest::TimerfdGettime { fd, curr_value } => {
                syscall!(sys_timerfd_gettime(fd, curr_value))
            }
            SyscallRequest::MemfdCreate { name, flags } => name
                .to_cstring::<Platform>()
                .map_or(Err(Errno::EFAULT), |_name| {
                    syscall!(sys_memfd_create(flags))
                }),
            SyscallRequest::Pipe2 { pipefd, flags } => {
                self.sys_pipe2(flags).and_then(|(read_fd, write_fd)| {
                    pipefd
                        .write_at_offset::<Platform>(0, read_fd)
                        .ok_or(Errno::EFAULT)?;
                    pipefd
                        .write_at_offset::<Platform>(1, write_fd)
                        .ok_or(Errno::EFAULT)?;
                    Ok(0)
                })
            }
            SyscallRequest::Clone { args } => self.sys_clone(ctx, &args),
            SyscallRequest::Clone3 { args } => self.sys_clone3(ctx, args),
            SyscallRequest::SetThreadArea { user_desc } => {
                let _ = user_desc;
                Err(Errno::ENOSYS)
            }
            SyscallRequest::SetTidAddress { tidptr } => {
                Ok(self.sys_set_tid_address(tidptr).reinterpret_as_unsigned() as usize)
            }
            SyscallRequest::Gettid => Ok(self.sys_gettid().reinterpret_as_unsigned() as usize),
            SyscallRequest::Getrlimit { resource, rlim } => {
                syscall!(sys_getrlimit(resource, rlim))
            }
            SyscallRequest::Setrlimit { resource, rlim } => {
                syscall!(sys_setrlimit(resource, rlim))
            }
            SyscallRequest::Prlimit {
                pid,
                resource,
                new_limit,
                old_limit,
            } => syscall!(sys_prlimit(pid, resource, new_limit, old_limit)),
            SyscallRequest::SetRobustList { head } => {
                self.sys_set_robust_list(head);
                Ok(0)
            }
            SyscallRequest::GetRobustList { pid, head, len } => self
                .sys_get_robust_list(pid, head)
                .and_then(|()| {
                    len.write_at_offset::<Platform>(
                        0,
                        size_of::<line_common_linux::RobustListHead>(),
                    )
                    .ok_or(Errno::EFAULT)
                })
                .map(|()| 0),
            SyscallRequest::GetRandom { buf, count, flags } => {
                self.sys_getrandom(buf, count, flags)
            }
            SyscallRequest::Getpid => Ok(self.sys_getpid().reinterpret_as_unsigned() as usize),
            SyscallRequest::Getppid => Ok(self.sys_getppid().reinterpret_as_unsigned() as usize),
            SyscallRequest::Getpgid { pid } => {
                Ok(self.sys_getpgid(pid)?.reinterpret_as_unsigned() as usize)
            }
            SyscallRequest::Setpgid { pid, pgid } => {
                self.sys_setpgid(pid, pgid)?;
                Ok(0)
            }
            SyscallRequest::Setsid => Ok(self.sys_setsid()?.reinterpret_as_unsigned() as usize),
            SyscallRequest::Getresuid { ruid, euid, suid } => {
                syscall!(sys_getresuid(ruid, euid, suid))
            }
            SyscallRequest::Getresgid { rgid, egid, sgid } => {
                syscall!(sys_getresgid(rgid, egid, sgid))
            }
            SyscallRequest::Getuid => Ok(self.sys_getuid() as usize),
            SyscallRequest::Getgid => Ok(self.sys_getgid() as usize),
            SyscallRequest::Geteuid => Ok(self.sys_geteuid() as usize),
            SyscallRequest::Getegid => Ok(self.sys_getegid() as usize),
            SyscallRequest::Setuid { uid } => syscall!(sys_setuid(uid)),
            SyscallRequest::Setgid { gid } => syscall!(sys_setgid(gid)),
            SyscallRequest::Setresuid { ruid, euid, suid } => {
                syscall!(sys_setresuid(ruid, euid, suid))
            }
            SyscallRequest::Setresgid { rgid, egid, sgid } => {
                syscall!(sys_setresgid(rgid, egid, sgid))
            }
            SyscallRequest::Setreuid { ruid, euid } => syscall!(sys_setreuid(ruid, euid)),
            SyscallRequest::Setregid { rgid, egid } => syscall!(sys_setregid(rgid, egid)),
            SyscallRequest::Getpriority { which, who } => syscall!(sys_getpriority(which, who)),
            SyscallRequest::Setpriority { which, who, prio } => {
                syscall!(sys_setpriority(which, who, prio))
            }
            SyscallRequest::Setfsuid { uid } => Ok(self.sys_setfsuid(uid) as usize),
            SyscallRequest::Setfsgid { gid } => Ok(self.sys_setfsgid(gid) as usize),
            SyscallRequest::Getgroups { size, list } => syscall!(sys_getgroups(size, list)),
            SyscallRequest::Setgroups { size, list } => syscall!(sys_setgroups(size, list)),
            SyscallRequest::Sysinfo { buf } => {
                let sysinfo = self.sys_sysinfo();
                buf.write_at_offset::<Platform>(0, sysinfo)
                    .ok_or(Errno::EFAULT)
                    .map(|()| 0)
            }
            SyscallRequest::CapGet { header, data } => syscall!(sys_capget(header, data)),
            SyscallRequest::CapSet { header, data } => syscall!(sys_capset(header, data)),
            SyscallRequest::Personality { persona } => Ok(self.sys_personality(persona) as usize),
            SyscallRequest::GetDirent64 { fd, dirp, count } => {
                self.sys_getdirent64(fd, dirp, count)
            }
            SyscallRequest::SchedSetAffinity { pid, len, mask } => {
                syscall!(sys_sched_setaffinity(pid, len, mask))
            }
            SyscallRequest::SchedGetAffinity { pid, len, mask } => {
                const BITS_PER_BYTE: usize = 8;
                let cpuset = self.sys_sched_getaffinity(pid);
                if len * BITS_PER_BYTE < cpuset.len()
                    || len & (core::mem::size_of::<usize>() - 1) != 0
                {
                    Err(Errno::EINVAL)
                } else {
                    let raw_bytes = cpuset.as_bytes();
                    mask.copy_from_slice::<Platform>(0, raw_bytes)
                        .map(|()| raw_bytes.len())
                        .ok_or(Errno::EFAULT)
                }
            }
            SyscallRequest::Getrusage { who, usage } => {
                if !(-1..=1).contains(&who) {
                    return Err(Errno::EINVAL);
                }
                usage
                    .write_slice_at_offset::<Platform>(0, &[0u8; 144])
                    .ok_or(Errno::EFAULT)
                    .map(|()| 0)
            }
            SyscallRequest::PidfdOpen { pid, flags } => syscall!(sys_pidfd_open(pid, flags)),
            SyscallRequest::SchedYield => Ok(0),
            SyscallRequest::SchedGetParam { pid, param } => {
                let sched_priority = self.sys_sched_getparam(pid);
                param
                    .write_at_offset::<Platform>(0, sched_priority)
                    .ok_or(Errno::EFAULT)
                    .map(|()| 0)
            }
            SyscallRequest::SchedSetParam { pid, param } => {
                let sched_priority = param.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
                self.sys_sched_setparam(pid, sched_priority);
                Ok(0)
            }
            SyscallRequest::SchedGetScheduler { pid } => {
                Ok(self.sys_sched_getscheduler(pid).reinterpret_as_unsigned() as usize)
            }
            #[allow(clippy::cast_sign_loss)]
            SyscallRequest::SchedGetPriorityMax { policy } => {
                Ok(sched_priority_range(policy)?.1 as usize)
            }
            #[allow(clippy::cast_sign_loss)]
            SyscallRequest::SchedGetPriorityMin { policy } => {
                Ok(sched_priority_range(policy)?.0 as usize)
            }
            SyscallRequest::SchedSetScheduler { pid, policy, param } => {
                let sched_priority = param.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
                self.sys_sched_setscheduler(pid, policy, sched_priority);
                Ok(0)
            }
            SyscallRequest::Futex { args } => self.sys_futex(args),
            SyscallRequest::Umask { mask } => {
                let old_mask = self.sys_umask(mask);
                Ok(old_mask.bits() as usize)
            }
            SyscallRequest::Wait4 {
                pid,
                wstatus,
                options,
                rusage,
            } => self.sys_wait4(pid, wstatus, options, rusage),
            SyscallRequest::Shmget { key, size, shmflg } => self.sys_shmget(key, size, shmflg),
            SyscallRequest::Shmat {
                shmid,
                shmaddr,
                shmflg,
            } => self.sys_shmat(shmid, shmaddr, shmflg),
            SyscallRequest::Shmdt { shmaddr } => self.sys_shmdt(shmaddr),
            SyscallRequest::Shmctl { shmid, cmd, buf } => self.sys_shmctl(shmid, cmd, buf),
            SyscallRequest::Waitid {
                idtype,
                id,
                infop,
                options,
                rusage,
            } => self.sys_waitid(idtype, id, infop, options, rusage),
            SyscallRequest::Kill { pid, sig } => self.sys_kill(pid, sig),
            SyscallRequest::Tkill { tid, sig } => self.sys_tkill(tid, sig),
            SyscallRequest::Tgkill { tgid, tid, sig } => self.sys_tgkill(tgid, tid, sig),
            SyscallRequest::Sigaltstack { ss, old_ss } => self.sys_sigaltstack(ss, old_ss, ctx),
            SyscallRequest::Alarm { seconds } => syscall!(sys_alarm(seconds)),
            SyscallRequest::Pause => syscall!(sys_pause()),
            SyscallRequest::GetITimer { which, curr_value } => {
                syscall!(sys_getitimer(which, curr_value))
            }
            SyscallRequest::SetITimer {
                which,
                new_value,
                old_value,
            } => syscall!(sys_setitimer(which, new_value, old_value)),
            _ => {
                log_unsupported!("{request:?}");
                Err(Errno::ENOSYS)
            }
        }
    }
}

struct FifoPipe<Platform: ShimPlatform> {
    reader: line::pipes::PipeFd<Platform>,
    writer: line::pipes::PipeFd<Platform>,
}

pub(crate) struct GlobalStateHandle<Platform: ShimPlatform, FS: ShimFS> {
    inner: Platform::Handle<GlobalState<Platform, FS>>,
    line: line::Line<Platform>,
    proc_self_info: Arc<line::sync::RwLock<Platform, line::fs::procfs::ProcSelfTable>>,
    pts_registry: Arc<line::sync::RwLock<Platform, line::fs::devices::PtsRegistry>>,
    elf_patch_cache: Arc<line::sync::Mutex<Platform, syscalls::mm::ElfPatchCache>>,
    exec_ranges_cache: Arc<line::sync::Mutex<Platform, syscalls::mm::ExecRangesCache>>,
    segment_scan_cache: Arc<line::sync::Mutex<Platform, syscalls::mm::SegmentScanCache>>,
    futex_manager: Arc<FutexManager<Platform>>,
    memfds: Arc<line::sync::Mutex<Platform, syscalls::mm::MemfdRegistry<Platform>>>,
    inotify: Arc<line::sync::Mutex<Platform, syscalls::inotify::InotifyRegistry<Platform>>>,
    inotify_watching: Arc<core::sync::atomic::AtomicUsize>,
    shared_files: Arc<line::sync::Mutex<Platform, syscalls::mm::MemfdRegistry<Platform>>>,
    unix_addr_table: Arc<line::sync::RwLock<Platform, syscalls::unix::UnixAddrTable<Platform, FS>>>,
    fifo_registry: FifoRegistry<Platform>,
    pty_registry: Arc<
        line::sync::RwLock<
            Platform,
            alloc::collections::BTreeMap<u32, syscalls::pty::PtyFd<Platform>>,
        >,
    >,
    daemon_pty_masters: Arc<
        line::sync::RwLock<
            Platform,
            alloc::collections::BTreeMap<u32, syscalls::pty::PtyFd<Platform>>,
        >,
    >,
    pub(crate) xproc_local: Arc<syscalls::signal::xproc::LocalProcessMap<Platform>>,
    record_locks_local:
        Arc<line::sync::Mutex<Platform, alloc::vec::Vec<syscalls::file::RecordLock>>>,
    record_lock_pollee_local: Arc<line::event::polling::Pollee<Platform>>,
    flock_registry: Arc<line::sync::Mutex<Platform, syscalls::file::FlockRegistry<Platform>>>,
    drm_flip_local: Arc<syscalls::drm::DrmFlipLocal<Platform>>,
    evdev_pollee_local: Arc<line::event::polling::Pollee<Platform>>,
    bootstrap_process: Arc<once_cell::race::OnceBox<Arc<syscalls::process::Process<Platform>>>>,
}

type FifoRegistry<Platform> = Arc<
    line::sync::RwLock<Platform, alloc::collections::BTreeMap<(usize, usize), FifoPipe<Platform>>>,
>;

impl<Platform: ShimPlatform, FS: ShimFS> Clone for GlobalStateHandle<Platform, FS> {
    fn clone(&self) -> Self {
        GlobalStateHandle {
            inner: self.inner.clone(),
            line: self.line.clone(),
            proc_self_info: self.proc_self_info.clone(),
            pts_registry: self.pts_registry.clone(),
            elf_patch_cache: self.elf_patch_cache.clone(),
            exec_ranges_cache: self.exec_ranges_cache.clone(),
            segment_scan_cache: self.segment_scan_cache.clone(),
            futex_manager: self.futex_manager.clone(),
            memfds: self.memfds.clone(),
            inotify: self.inotify.clone(),
            inotify_watching: self.inotify_watching.clone(),
            shared_files: self.shared_files.clone(),
            unix_addr_table: self.unix_addr_table.clone(),
            fifo_registry: self.fifo_registry.clone(),
            pty_registry: self.pty_registry.clone(),
            daemon_pty_masters: self.daemon_pty_masters.clone(),
            xproc_local: self.xproc_local.clone(),
            record_locks_local: self.record_locks_local.clone(),
            record_lock_pollee_local: self.record_lock_pollee_local.clone(),
            flock_registry: self.flock_registry.clone(),
            drm_flip_local: self.drm_flip_local.clone(),
            evdev_pollee_local: self.evdev_pollee_local.clone(),
            bootstrap_process: self.bootstrap_process.clone(),
        }
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> core::ops::Deref for GlobalStateHandle<Platform, FS> {
    type Target = GlobalState<Platform, FS>;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> GlobalStateHandle<Platform, FS> {
    pub(crate) fn record_locks(
        &self,
    ) -> &line::sync::Mutex<Platform, alloc::vec::Vec<syscalls::file::RecordLock>> {
        if self.platform.has_native_fork() {
            &self.inner.record_locks
        } else {
            &self.record_locks_local
        }
    }

    pub(crate) fn record_lock_pollee(&self) -> &line::event::polling::Pollee<Platform> {
        if self.platform.has_native_fork() {
            &self.inner.record_lock_pollee
        } else {
            &self.record_lock_pollee_local
        }
    }

    pub(crate) fn net_lock(
        &self,
    ) -> line::sync::MutexGuard<'_, Platform, line::net::Network<Platform>> {
        let (mut guard, recovered_from_dead_holder) = self.net.lock_recovering_poison();
        if recovered_from_dead_holder {
            line_util_log::warn!(
                "GlobalStateHandle::net_lock: acquired a Network lock recovered from a dead holder -- resetting Network to a safe empty state to avoid reading torn socket_set/closing_in_background/local_port_allocator state"
            );
            guard.reset_after_poisoning();
        }
        guard.rebind_per_process_fields(&self.line);
        guard
    }

    pub(crate) fn registry_insert(
        &self,
        pid: i32,
        process: Arc<syscalls::process::Process<Platform>>,
    ) {
        if self.platform.has_native_fork() {
            self.process_registry.lock().insert(pid, process);
        }
    }

    pub(crate) fn registry_remove(&self, pid: i32) {
        if self.platform.has_native_fork() {
            self.process_registry.lock().remove(&pid);
        }
    }

    pub(crate) fn registry_get(
        &self,
        pid: i32,
    ) -> Option<Arc<syscalls::process::Process<Platform>>> {
        if !self.platform.has_native_fork() {
            return None;
        }
        self.process_registry.lock().get(&pid).cloned()
    }

    pub(crate) fn registry_entries(
        &self,
    ) -> alloc::vec::Vec<(i32, Arc<syscalls::process::Process<Platform>>)> {
        if !self.platform.has_native_fork() {
            return alloc::vec::Vec::new();
        }
        self.process_registry
            .lock()
            .iter()
            .map(|(p, q)| (*p, q.clone()))
            .collect()
    }

    pub(crate) fn pipes(&self) -> PipesHandle<'_, Platform> {
        PipesHandle {
            pipes: &self.pipes,
            line: &self.line,
        }
    }

    pub(crate) fn try_take_cross_process_fork_slot(&self) -> Option<usize> {
        use core::sync::atomic::Ordering;
        for (idx, slot) in self.cross_process_fork_slots.iter().enumerate() {
            if slot
                .compare_exchange(
                    CROSS_PROCESS_FORK_SLOT_FREE,
                    CROSS_PROCESS_FORK_SLOT_RESERVED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                return Some(idx);
            }
        }
        None
    }

    pub(crate) fn bind_cross_process_fork_slot(&self, idx: usize, child_host_pid: u32) {
        use core::sync::atomic::Ordering;
        if child_host_pid == CROSS_PROCESS_FORK_SLOT_FREE
            || child_host_pid == CROSS_PROCESS_FORK_SLOT_RESERVED
        {
            return;
        }
        if let Some(slot) = self.cross_process_fork_slots.get(idx) {
            let _ = slot.compare_exchange(
                CROSS_PROCESS_FORK_SLOT_RESERVED,
                child_host_pid,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        }
    }

    pub(crate) fn release_unbound_cross_process_fork_slot(&self, idx: usize) {
        if let Some(slot) = self.cross_process_fork_slots.get(idx) {
            slot.store(
                CROSS_PROCESS_FORK_SLOT_FREE,
                core::sync::atomic::Ordering::Release,
            );
        }
    }

    pub(crate) fn release_cross_process_fork_slot_for_child(&self, child_host_pid: u32) {
        use core::sync::atomic::Ordering;
        if child_host_pid == CROSS_PROCESS_FORK_SLOT_FREE
            || child_host_pid == CROSS_PROCESS_FORK_SLOT_RESERVED
        {
            return;
        }
        for slot in &self.cross_process_fork_slots {
            if slot
                .compare_exchange(
                    child_host_pid,
                    CROSS_PROCESS_FORK_SLOT_FREE,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                return;
            }
        }
    }

    pub(crate) fn cross_process_fork_slots_occupied(&self) -> usize {
        self.cross_process_fork_slots
            .iter()
            .filter(|slot| {
                slot.load(core::sync::atomic::Ordering::Acquire) != CROSS_PROCESS_FORK_SLOT_FREE
            })
            .count()
    }
}

pub(crate) struct PipesHandle<'a, Platform: ShimPlatform> {
    pipes: &'a line::pipes::Pipes<Platform>,
    line: &'a Line<Platform>,
}

impl<Platform: ShimPlatform> PipesHandle<'_, Platform> {
    pub(crate) fn create_pipe(
        &self,
        capacity: usize,
        flags: line::pipes::Flags,
        atomic_slice_guarantee_size: Option<core::num::NonZeroUsize>,
    ) -> (line::pipes::PipeFd<Platform>, line::pipes::PipeFd<Platform>) {
        self.pipes
            .create_pipe(self.line, capacity, flags, atomic_slice_guarantee_size)
    }

    pub(crate) fn close(
        &self,
        fd: &line::pipes::PipeFd<Platform>,
    ) -> Result<(), line::pipes::errors::CloseError> {
        self.pipes.close(self.line, fd)
    }

    pub(crate) fn read(
        &self,
        cx: &line::event::wait::WaitContext<'_, Platform>,
        fd: &line::pipes::PipeFd<Platform>,
        buf: &mut [u8],
    ) -> Result<usize, line::pipes::errors::ReadError> {
        self.pipes.read(self.line, cx, fd, buf)
    }

    pub(crate) fn write(
        &self,
        cx: &line::event::wait::WaitContext<'_, Platform>,
        fd: &line::pipes::PipeFd<Platform>,
        buf: &[u8],
    ) -> Result<usize, line::pipes::errors::WriteError> {
        self.pipes.write(self.line, cx, fd, buf)
    }

    pub(crate) fn detach_end(
        &self,
        fd: &line::pipes::PipeFd<Platform>,
    ) -> Result<line::pipes::DetachedPipeEnd<Platform>, line::pipes::errors::ClosedError> {
        self.pipes.detach_end(self.line, fd)
    }

    pub(crate) fn readable_bytes(
        &self,
        fd: &line::pipes::PipeFd<Platform>,
    ) -> Result<usize, line::pipes::errors::ClosedError> {
        self.pipes.readable_bytes(self.line, fd)
    }

    pub(crate) fn half_pipe_type(
        &self,
        fd: &line::pipes::PipeFd<Platform>,
    ) -> Result<line::pipes::HalfPipeType, line::pipes::errors::ClosedError> {
        self.pipes.half_pipe_type(self.line, fd)
    }

    pub(crate) fn update_flags(
        &self,
        fd: &line::pipes::PipeFd<Platform>,
        mask: line::pipes::Flags,
        on: bool,
    ) -> Result<(), line::pipes::errors::ClosedError> {
        self.pipes.update_flags(self.line, fd, mask, on)
    }

    pub(crate) fn with_iopollable<R>(
        &self,
        fd: &line::pipes::PipeFd<Platform>,
        f: impl FnOnce(&dyn line::event::IOPollable) -> R,
    ) -> Result<R, line::pipes::errors::ClosedError> {
        self.pipes.with_iopollable(self.line, fd, f)
    }
}
pub(crate) const CROSS_PROCESS_FORK_SLOT_COUNT: usize = 6;
const CROSS_PROCESS_FORK_SLOT_FREE: u32 = 0;
const CROSS_PROCESS_FORK_SLOT_RESERVED: u32 = u32::MAX;

struct GlobalState<Platform: ShimPlatform, FS: ShimFS> {
    platform: &'static Platform,
    _fs: core::marker::PhantomData<FS>,
    pipes: Pipes<Platform>,
    net: line::sync::Mutex<Platform, Network<Platform>>,
    boot_time: <Platform as TimeProvider>::Instant,
    next_thread_id: core::sync::atomic::AtomicI32,
    cross_process_fork_slots: [core::sync::atomic::AtomicU32; CROSS_PROCESS_FORK_SLOT_COUNT],
    native_vfork_gates: line::sync::Mutex<
        Platform,
        alloc::collections::BTreeMap<
            i32,
            Arc<<Platform as line::platform::RawMutexProvider>::RawMutex>,
        >,
    >,
    process_registry: line::sync::Mutex<
        Platform,
        alloc::collections::BTreeMap<i32, Arc<syscalls::process::Process<Platform>>>,
    >,
    unix_addr_presence: syscalls::unix::SharedUnixAddrPresenceTable,
    unix_shared_conn_table: syscalls::unix::SharedUnixConnTable<Platform>,
    unix_shared_connect_queue: syscalls::unix::SharedUnixConnectQueue,
    shared_file_publish: syscalls::file::SharedFilePublishTable,
    shared_file_spill: syscalls::file_spill::SharedFileSpill,
    sysv_shm: line::sync::Mutex<Platform, syscalls::mm::SysvShmTable>,
    next_shmid: core::sync::atomic::AtomicI32,
    next_flock_holder_id: core::sync::atomic::AtomicU64,
    shared_flock: syscalls::file::SharedFlockTable<Platform>,
    record_locks: line::sync::Mutex<Platform, alloc::vec::Vec<syscalls::file::RecordLock>>,
    record_lock_pollee: line::event::polling::Pollee<Platform>,
    shared_record_locks: syscalls::file::SharedRecordLockTable<Platform>,
    shared_pty: syscalls::pty::SharedPtyTable<Platform>,
    pub(crate) process_table: syscalls::signal::xproc::SharedProcessTable,
    pub(crate) pid_namespaces: syscalls::pidns::PidNamespaceTable,
    next_pty_id: core::sync::atomic::AtomicU32,
    next_unix_autobind_id: core::sync::atomic::AtomicU32,
    next_memfd_id: core::sync::atomic::AtomicU64,
    shared_futex_wake: syscalls::process::SharedFutexWake<Platform>,
    drm: syscalls::drm::SharedDrmTable<Platform>,
    evdev: syscalls::evdev::SharedEvdevTable<Platform>,
}

impl<Platform: ShimPlatform, FS: ShimFS> GlobalStateHandle<Platform, FS> {
    fn with_shimwide_locks_held<R>(
        &self,
        f: impl FnOnce() -> R,
        is_forked_child: impl FnOnce(&R) -> bool,
    ) -> R {
        let guards = (
            self.net_lock(),
            self.unix_addr_table.write(),
            self.elf_patch_cache.lock(),
            self.segment_scan_cache.lock(),
            self.exec_ranges_cache.lock(),
            self.sysv_shm.lock(),
            self.flock_registry.lock(),
            self.pty_registry.write(),
            self.daemon_pty_masters.write(),
            self.memfds.lock(),
            self.shared_files.lock(),
            self.proc_self_info.write(),
        );
        let result = f();
        if is_forked_child(&result) && self.platform.native_fork_shares_kernel_state() {
            core::mem::forget(guards);
        }
        result
    }
}

struct ReplaceableWaitState<Platform: ShimPlatform>(
    core::cell::UnsafeCell<wait::WaitState<Platform>>,
);

impl<Platform: ShimPlatform> ReplaceableWaitState<Platform> {
    fn new(inner: wait::WaitState<Platform>) -> Self {
        Self(core::cell::UnsafeCell::new(inner))
    }

    unsafe fn replace_forgetting_old(&self, new: wait::WaitState<Platform>) {
        core::mem::forget(unsafe { core::ptr::replace(self.0.get(), new) });
    }
}

impl<Platform: ShimPlatform> core::ops::Deref for ReplaceableWaitState<Platform> {
    type Target = wait::WaitState<Platform>;
    fn deref(&self) -> &Self::Target {
        unsafe { &*self.0.get() }
    }
}

struct Task<Platform: ShimPlatform, FS: ShimFS> {
    global: GlobalStateHandle<Platform, FS>,
    wait_state: ReplaceableWaitState<Platform>,
    thread: RefCell<syscalls::process::ThreadState<Platform>>,
    pid: Cell<i32>,
    ppid: Cell<i32>,
    tid: Cell<i32>,
    pid_ns: Cell<u32>,
    ns_pid: Cell<i32>,
    ns_tid: Cell<i32>,
    credentials: RefCell<Arc<syscalls::process::Credentials>>,
    comm: Cell<[u8; line_common_linux::TASK_COMM_LEN]>,
    dumpable: Cell<u32>,
    fs: RefCell<Arc<syscalls::file::FsState<Platform>>>,
    files: RefCell<Arc<syscalls::file::FilesState<Platform, FS>>>,
    signals: RefCell<syscalls::signal::SignalState<Platform>>,
    attached_pty_id: Cell<Option<u32>>,
}

impl<Platform: ShimPlatform, FS: ShimFS> Drop for Task<Platform, FS> {
    fn drop(&mut self) {
        self.prepare_for_exit();
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    pub(crate) fn guest_pid(&self) -> i32 {
        self.ns_pid.get()
    }

    pub(crate) fn guest_tid(&self) -> i32 {
        self.ns_tid.get()
    }

    pub(crate) fn resolve_guest_pid(&self, guest: i32) -> Option<i32> {
        self.global
            .pid_namespaces
            .translate(guest, self.pid_ns.get())
    }

    pub(crate) fn guest_pid_of(&self, internal: i32) -> Option<i32> {
        self.global
            .pid_namespaces
            .pid_in(internal, self.pid_ns.get())
    }
}

#[cfg(test)]
mod test_utils {
    extern crate std;
    use super::*;

    impl<Platform: ShimPlatform, FS: ShimFS> GlobalStateHandle<Platform, FS> {
        pub(crate) fn new_test_task(self, fs: alloc::sync::Arc<FS>) -> Task<Platform, FS> {
            let pid = self
                .next_thread_id
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            let files = Arc::new(syscalls::file::FilesState::new(fs));
            files.initialize_stdio_in_shared_descriptors_table(&self);
            let shared_pending = Arc::new(line::sync::Mutex::new(
                syscalls::signal::PendingSignals::new(),
            ));
            Task {
                wait_state: ReplaceableWaitState::new(wait::WaitState::new(self.platform)),
                thread: RefCell::new(syscalls::process::ThreadState::new_process(
                    pid,
                    Arc::new(PageManager::new(&self.line)),
                    false,
                    None,
                    shared_pending.clone(),
                    None,
                )),
                pid: Cell::new(pid),
                ppid: Cell::new(0),
                tid: Cell::new(pid),
                pid_ns: Cell::new(syscalls::pidns::INITIAL_NS),
                ns_pid: Cell::new(pid),
                ns_tid: Cell::new(pid),
                credentials: RefCell::new(Arc::new(syscalls::process::Credentials::new(
                    0, 0, 0, 0,
                ))),
                comm: Cell::new(*b"test\0\0\0\0\0\0\0\0\0\0\0\0"),
                dumpable: Cell::new(1),
                fs: Arc::new(syscalls::file::FsState::new()).into(),
                files: files.into(),
                signals: RefCell::new(syscalls::signal::SignalState::new_process(shared_pending)),
                attached_pty_id: Cell::new(None),
                global: self,
            }
        }
    }

    impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
        pub(crate) fn clone_for_test(&self) -> Option<Self> {
            let tid = self
                .global
                .next_thread_id
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            let task = Task {
                wait_state: ReplaceableWaitState::new(wait::WaitState::new(self.global.platform)),
                global: self.global.clone(),
                thread: RefCell::new(self.thread.borrow().new_thread(tid)?),
                pid: Cell::new(self.pid.get()),
                ppid: Cell::new(self.ppid.get()),
                tid: Cell::new(tid),
                pid_ns: self.pid_ns.clone(),
                ns_pid: self.ns_pid.clone(),
                ns_tid: Cell::new(tid),
                credentials: RefCell::new(self.creds()),
                comm: self.comm.clone(),
                dumpable: self.dumpable.clone(),
                fs: self.fs.clone(),
                files: self.files.clone(),
                signals: RefCell::new(self.signals.borrow().clone_for_new_task(None)),
                attached_pty_id: Cell::new(self.attached_pty_id.get()),
            };
            Some(task)
        }

        pub(crate) fn clone_as_forked_child_for_test(&self) -> Self {
            let pid = self
                .global
                .next_thread_id
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            let shared_pending = Arc::new(line::sync::Mutex::new(
                syscalls::signal::PendingSignals::new(),
            ));
            let thread = syscalls::process::ThreadState::new_process(
                pid,
                Arc::new(PageManager::new(&self.global.line)),
                false,
                Some(Arc::downgrade(&self.process())),
                shared_pending.clone(),
                Some(line_common_linux::signal::Signal::SIGCHLD.as_i32()),
            );
            let child = Task {
                wait_state: ReplaceableWaitState::new(wait::WaitState::new(self.global.platform)),
                global: self.global.clone(),
                thread: RefCell::new(thread),
                pid: Cell::new(pid),
                ppid: Cell::new(self.pid.get()),
                tid: Cell::new(pid),
                pid_ns: self.pid_ns.clone(),
                ns_pid: Cell::new(pid),
                ns_tid: Cell::new(pid),
                credentials: RefCell::new(self.creds()),
                comm: self.comm.clone(),
                dumpable: self.dumpable.clone(),
                fs: self.fs.clone(),
                files: self.files.clone(),
                signals: RefCell::new(
                    self.signals
                        .borrow()
                        .clone_for_new_task(Some(shared_pending)),
                ),
                attached_pty_id: Cell::new(self.attached_pty_id.get()),
            };
            self.process().add_child_for_test(pid, child.process());
            child
        }

        pub(crate) fn spawn_clone_for_test<R>(
            &self,
            f: impl 'static + Send + FnOnce(Task<Platform, FS>) -> R,
        ) -> std::thread::JoinHandle<R>
        where
            R: 'static + Send,
        {
            let task = self.clone_for_test().unwrap();
            std::thread::spawn(move || f(task))
        }

        pub(crate) fn set_thread_handle_for_test(&self) {
            self.thread
                .borrow()
                .remote_handle_cell()
                .set(alloc::boxed::Box::new(self.wait_state.thread_handle()))
                .ok();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_read_on_pipe_does_not_panic() {
        let task = crate::syscalls::tests::init_platform(None);
        let (reader, writer) = task.sys_pipe2(line::fs::OFlags::empty()).unwrap();
        task.sys_write(writer.try_into().unwrap(), b"hello", None)
            .unwrap();

        let mut buf = [0u8; 16];
        let buf_ptr = UserPtrMut::from_usize(buf.as_mut_ptr().expose_provenance());
        let n = task
            .read_with_user_buf_no_offset(reader.try_into().unwrap(), buf_ptr, 600_000)
            .expect("large read on a non-seekable fd must not panic or error");
        assert_eq!(&buf[..n], b"hello");
    }
}

pub use syscalls::mm::set_cow_mmap_enabled;
