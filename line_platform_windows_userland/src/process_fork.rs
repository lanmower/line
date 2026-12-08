use core::ffi::c_void;
use std::ops::Range;

use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows_sys::Win32::System::Memory::{
    MEM_ADDRESS_REQUIREMENTS, MEM_COMMIT, MEM_EXTENDED_PARAMETER, MEM_EXTENDED_PARAMETER_0,
    MEM_EXTENDED_PARAMETER_1, MEM_RELEASE, MEM_RESERVE, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile3,
    MemExtendedParameterAddressRequirements, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
    PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY, UnmapViewOfFile2, VirtualFreeEx,
    VirtualProtectEx,
};
const PLACEHOLDER_RESERVE: u32 = 0x0004_0000;
const PLACEHOLDER_REPLACE: u32 = 0x0000_4000;
const PLACEHOLDER_PRESERVE: u32 = 0x0000_0002;

use crate::{
    FORK_CHILD_SHARED_REGIONS_ENV_VAR, encode_fork_shared_regions, shm_section_handle,
    take_fork_shared_regions,
};
use line::platform::page_mgmt::{MemoryRegionPermissions, SharedRegionCarry};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, GetExitCodeThread, GetProcessId,
    GetProcessIdOfThread, GetProcessTimes, GetThreadTimes, INFINITE,
    InitializeProcThreadAttributeList, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION,
    ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};

fn filetime_to_u64(ft: FILETIME) -> u64 {
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

fn diag_log_wait_evidence(tag: &str, handle: HANDLE, wait_result: u32, get_last_error: u32) {
    unsafe {
        const WAIT_OBJECT_0: u32 = 0;
        const WAIT_TIMEOUT_V: u32 = 258;
        const WAIT_FAILED_V: u32 = u32::MAX;
        let pid = GetProcessId(handle);
        let mut creation = core::mem::zeroed::<FILETIME>();
        let mut exit = core::mem::zeroed::<FILETIME>();
        let mut kernel = core::mem::zeroed::<FILETIME>();
        let mut user = core::mem::zeroed::<FILETIME>();
        let got_times = GetProcessTimes(
            handle,
            &raw mut creation,
            &raw mut exit,
            &raw mut kernel,
            &raw mut user,
        ) != 0;
        let mut now = core::mem::zeroed::<FILETIME>();
        GetSystemTimeAsFileTime(&raw mut now);
        let now_ticks = filetime_to_u64(now);
        let creation_ticks = filetime_to_u64(creation);
        let elapsed_ms_since_creation = if got_times && now_ticks >= creation_ticks {
            (now_ticks - creation_ticks) / 10_000
        } else {
            u64::MAX
        };
        let mut exit_code: u32 = 0;
        let got_exit_code = GetExitCodeProcess(handle, &raw mut exit_code) != 0;
        let wait_str = match wait_result {
            WAIT_OBJECT_0 => "WAIT_OBJECT_0(signaled/exited)",
            WAIT_TIMEOUT_V => "WAIT_TIMEOUT(still running)",
            WAIT_FAILED_V => "WAIT_FAILED",
            _ => "WAIT_OTHER",
        };
        eprintln!(
            "[wait4_diag] {tag} pid={pid} handle={handle:p} wait_result={wait_result:#x}({wait_str}) \
             GetLastError={get_last_error} got_process_times={got_times} \
             elapsed_ms_since_CreateProcessW={elapsed_ms_since_creation} got_exit_code={got_exit_code} \
             exit_code={exit_code}({}) exit_code_is_STILL_ACTIVE={}",
            if exit_code == STILL_ACTIVE {
                "STILL_ACTIVE"
            } else {
                "real_exit_code"
            },
            exit_code == STILL_ACTIVE
        );
    }
}

fn diag_log_thread_wait_evidence(tag: &str, handle: HANDLE, wait_result: u32, get_last_error: u32) {
    unsafe {
        const WAIT_OBJECT_0: u32 = 0;
        const WAIT_TIMEOUT_V: u32 = 258;
        const WAIT_FAILED_V: u32 = u32::MAX;
        let pid = GetProcessIdOfThread(handle);
        let mut creation = core::mem::zeroed::<FILETIME>();
        let mut exit = core::mem::zeroed::<FILETIME>();
        let mut kernel = core::mem::zeroed::<FILETIME>();
        let mut user = core::mem::zeroed::<FILETIME>();
        let got_times = GetThreadTimes(
            handle,
            &raw mut creation,
            &raw mut exit,
            &raw mut kernel,
            &raw mut user,
        ) != 0;
        let mut now = core::mem::zeroed::<FILETIME>();
        GetSystemTimeAsFileTime(&raw mut now);
        let now_ticks = filetime_to_u64(now);
        let creation_ticks = filetime_to_u64(creation);
        let elapsed_ms_since_creation = if got_times && now_ticks >= creation_ticks {
            (now_ticks - creation_ticks) / 10_000
        } else {
            u64::MAX
        };
        let mut exit_code: u32 = 0;
        let got_exit_code = GetExitCodeThread(handle, &raw mut exit_code) != 0;
        let wait_str = match wait_result {
            WAIT_OBJECT_0 => "WAIT_OBJECT_0(signaled/exited)",
            WAIT_TIMEOUT_V => "WAIT_TIMEOUT(still running)",
            WAIT_FAILED_V => "WAIT_FAILED",
            _ => "WAIT_OTHER",
        };
        eprintln!(
            "[wait4_diag] {tag} owning_pid={pid} thread_handle={handle:p} wait_result={wait_result:#x}({wait_str}) \
             GetLastError={get_last_error} got_thread_times={got_times} \
             elapsed_ms_since_thread_start={elapsed_ms_since_creation} got_exit_code={got_exit_code} \
             exit_code={exit_code}({}) exit_code_is_STILL_ACTIVE={}",
            if exit_code == STILL_ACTIVE {
                "STILL_ACTIVE"
            } else {
                "real_exit_code"
            },
            exit_code == STILL_ACTIVE
        );
    }
}

const STILL_ACTIVE: u32 = 259;

const REEXEC_CHILD_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD";

const REAL_RESUME_CHILD_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_REAL_RESUME";

pub const RESUME_CHILD_READY_MARKER: &str = "LINE_DIAG_RESUME_CHILD_READY";

#[must_use]
pub fn diag_process_fork_spawn_enabled() -> bool {
    std::env::var_os("LINE_DIAG_PROCESS_FORK_SPAWN").is_some()
}

#[must_use]
pub fn diag_process_fork_resume_enabled() -> bool {
    std::env::var_os("LINE_DIAG_PROCESS_FORK_RESUME").is_some()
}

#[must_use]
pub fn diag_process_fork_fds_enabled() -> bool {
    std::env::var_os("LINE_DIAG_PROCESS_FORK_FDS").is_some()
}

#[must_use]
pub fn diag_process_fork_registers_enabled() -> bool {
    std::env::var_os("LINE_DIAG_PROCESS_FORK_REGISTERS").is_some()
}

#[must_use]
pub fn diag_process_fork_real_resume_enabled() -> bool {
    std::env::var_os("LINE_DIAG_PROCESS_FORK_REAL_RESUME").is_some()
}

#[must_use]
pub fn diag_process_fork_relocations_enabled() -> bool {
    std::env::var_os("LINE_DIAG_PROCESS_FORK_RELOCATIONS").is_some()
}

#[must_use]
pub fn diag_process_fork_fd_complexity_enabled() -> bool {
    std::env::var_os("LINE_DIAG_PROCESS_FORK_FD_COMPLEXITY").is_some()
}

#[must_use]
pub fn diag_process_fork_globalstate_enabled() -> bool {
    std::env::var_os("LINE_DIAG_PROCESS_FORK_GLOBALSTATE").is_some()
}

pub const FORK_CHILD_TAR_PATH_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_TAR_PATH";

#[must_use]
pub fn cross_process_writable_export_path(
    tar_path: &std::path::Path,
    pid: u32,
) -> std::path::PathBuf {
    let stem = tar_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("line");
    std::env::temp_dir().join(format!("line-forkwrite-{stem}-{pid}.tar"))
}

#[must_use]
pub fn diag_process_fork_vmem_adopt_enabled() -> bool {
    std::env::var_os("LINE_DIAG_PROCESS_FORK_VMEM_ADOPT").is_some()
}

pub const FORK_CHILD_VMA_LAYOUT_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_VMA_LAYOUT";

#[must_use]
pub fn diag_process_fork_task_resume_enabled() -> bool {
    std::env::var_os("LINE_DIAG_PROCESS_FORK_TASK_RESUME").is_some()
}

pub const FORK_CHILD_GPRS_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_GPRS";

pub const FORK_CHILD_SIGRETURN_TRAMPOLINE_ENV_VAR: &str =
    "LINE_INTERNAL_FORK_CHILD_SIGRETURN_TRAMPOLINE";

pub const FORK_CHILD_COMM_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_COMM";

pub const FORK_CHILD_LAZY_FILE_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_LAZY_FILE";

pub const FORK_CHILD_GUEST_IDENTITY_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_GUEST_IDENTITY";

pub const FORK_CHILD_SHIM_FDS_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_SHIM_FDS";

pub fn fork_child_guest_identity() -> Option<line::platform::ForkChildIdentity> {
    let raw = std::env::var(FORK_CHILD_GUEST_IDENTITY_ENV_VAR).ok()?;
    let mut parts = raw.split(':').map(str::parse::<i32>);
    let pid = parts.next()?.ok()?;
    let parent_pid = parts.next()?.ok()?;
    let process_group = parts.next()?.ok()?;
    let pid_ns = parts.next().and_then(Result::ok).unwrap_or(0);
    let ns_pid = parts.next().and_then(Result::ok).unwrap_or(pid);
    let namespace_tid = parts.next().and_then(Result::ok).unwrap_or(ns_pid);
    (pid > 0).then_some(line::platform::ForkChildIdentity {
        pid,
        ppid: parent_pid,
        pgid: process_group,
        pid_ns,
        ns_pid,
        ns_tid: namespace_tid,
    })
}

pub const FORK_CHILD_PIPE_FDS_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_PIPE_FDS";

pub const FORK_CHILD_PARENT_LAYER_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_PARENT_LAYER";

pub const FORK_CHILD_FILE_FDS_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_FILE_FDS";

pub const FORK_CHILD_EVENTFDS_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_EVENTFDS";

pub const EXEC_COLLISION_CHILD_ENV_VAR: &str = "LINE_INTERNAL_EXEC_COLLISION_CHILD";

pub const CONTAINER_FS_SNAPSHOT_ENV_VAR: &str = "LINE_INTERNAL_CONTAINER_FS_SNAPSHOT";

static WRITABLE_LAYER_IMPORT_OK: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(true);

pub fn mark_writable_layer_import_degraded() {
    WRITABLE_LAYER_IMPORT_OK.store(false, core::sync::atomic::Ordering::Relaxed);
}

pub fn publish_as_container_fs_snapshot(written_to: std::path::PathBuf) -> std::path::PathBuf {
    let Some(shared) = std::env::var_os(CONTAINER_FS_SNAPSHOT_ENV_VAR) else {
        return written_to;
    };
    let shared = std::path::PathBuf::from(shared);

    let this_process_degraded =
        !WRITABLE_LAYER_IMPORT_OK.load(core::sync::atomic::Ordering::Relaxed);
    if this_process_degraded
        && let Ok(existing) = std::fs::metadata(&shared)
        && let Ok(new) = std::fs::metadata(&written_to)
        && existing.len() > new.len()
    {
        let _ = std::fs::remove_file(&written_to);
        return shared;
    }

    match std::fs::rename(&written_to, &shared) {
        Ok(()) => shared,
        Err(e) => {
            eprintln!(
                "[process_fork] could not publish {} as the container's shared filesystem \
                 snapshot {} ({e}); handing over the unpublished export instead",
                written_to.display(),
                shared.display()
            );
            written_to
        }
    }
}

pub const FORK_CHILD_OCI_IMAGE_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_OCI_IMAGE";

pub const FORK_CHILD_OCI_LAYER_DIGESTS_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_OCI_DIGESTS";

#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[must_use]
pub fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let s = core::str::from_utf8(pair).ok()?;
        out.push(u8::from_str_radix(s, 16).ok()?);
    }
    Some(out)
}

type ParentWritableLayerExporter =
    Box<dyn Fn(&std::path::Path) -> Result<(), String> + Send + Sync + 'static>;

static PARENT_WRITABLE_LAYER_EXPORTER: std::sync::OnceLock<ParentWritableLayerExporter> =
    std::sync::OnceLock::new();

pub fn register_parent_writable_layer_exporter(exporter: ParentWritableLayerExporter) {
    let _ = PARENT_WRITABLE_LAYER_EXPORTER.set(exporter);
}

pub(crate) fn export_parent_writable_layer_for_child() -> Option<std::path::PathBuf> {
    use core::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);

    let exporter = PARENT_WRITABLE_LAYER_EXPORTER.get()?;
    let path = std::env::temp_dir().join(format!(
        "line-forkparent-{}-{}.tar",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let export_result = exporter(&path);
    match export_result {
        Ok(()) => {
            let published = publish_as_container_fs_snapshot(path);
            Some(published)
        }
        Err(e) => {
            eprintln!(
                "[process_fork] could not export the parent's writable layer for the fork child                  ({e}); it will start from the base rootfs only"
            );
            let _ = std::fs::remove_file(&path);
            None
        }
    }
}

#[must_use]
pub fn write_all_to_inherited_handle(handle: usize, buf: &[u8]) -> bool {
    use windows_sys::Win32::Storage::FileSystem::WriteFile;

    let handle = handle as HANDLE;
    let mut off = 0usize;
    while off < buf.len() {
        let mut written: u32 = 0;
        let ok = unsafe {
            WriteFile(
                handle,
                buf[off..].as_ptr().cast(),
                u32::try_from(buf.len() - off).unwrap_or(u32::MAX),
                &raw mut written,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 || written == 0 {
            return false;
        }
        off += written as usize;
    }
    true
}

pub unsafe fn close_inherited_handle(handle: usize) {
    unsafe { CloseHandle(handle as HANDLE) };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildPipeEnd {
    ChildWrites,
    ChildReads,
    ChildWritesCloexec,
    ChildReadsCloexec,
}

impl ChildPipeEnd {
    #[must_use]
    pub fn tag(self) -> char {
        match self {
            Self::ChildWrites => 'w',
            Self::ChildReads => 'r',
            Self::ChildWritesCloexec => 'W',
            Self::ChildReadsCloexec => 'R',
        }
    }

    #[must_use]
    pub fn child_writes(self) -> bool {
        matches!(self, Self::ChildWrites | Self::ChildWritesCloexec)
    }

    #[must_use]
    pub fn cloexec(self) -> bool {
        matches!(self, Self::ChildWritesCloexec | Self::ChildReadsCloexec)
    }

    #[must_use]
    pub fn with_cloexec(self, cloexec: bool) -> Self {
        match (self.child_writes(), cloexec) {
            (true, false) => Self::ChildWrites,
            (true, true) => Self::ChildWritesCloexec,
            (false, false) => Self::ChildReads,
            (false, true) => Self::ChildReadsCloexec,
        }
    }

    #[must_use]
    pub fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "w" => Some(Self::ChildWrites),
            "r" => Some(Self::ChildReads),
            "W" => Some(Self::ChildWritesCloexec),
            "R" => Some(Self::ChildReadsCloexec),
            _ => None,
        }
    }
}

pub fn create_inheritable_child_pipe(which: ChildPipeEnd) -> Result<(HANDLE, HANDLE), String> {
    use windows_sys::Win32::Foundation::SetHandleInformation;
    const HANDLE_FLAG_INHERIT: u32 = 1;

    let mut sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(core::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: core::ptr::null_mut(),
        bInheritHandle: 1,
    };
    let mut read_handle: HANDLE = core::ptr::null_mut();
    let mut write_handle: HANDLE = core::ptr::null_mut();
    let ok = unsafe { CreatePipe(&raw mut read_handle, &raw mut write_handle, &raw mut sa, 0) };
    if ok == 0 {
        return Err(format!(
            "CreatePipe for an inherited fork-child pipe failed, GetLastError={}",
            unsafe { GetLastError() }
        ));
    }
    let (local, child) = if which.child_writes() {
        (read_handle, write_handle)
    } else {
        (write_handle, read_handle)
    };
    if unsafe { SetHandleInformation(local, HANDLE_FLAG_INHERIT, 0) } == 0 {
        let err = unsafe { GetLastError() };
        unsafe {
            CloseHandle(read_handle);
            CloseHandle(write_handle);
        }
        return Err(format!(
            "SetHandleInformation(parent-side end, INHERIT=0) failed, GetLastError={err}"
        ));
    }
    Ok((local, child))
}

#[must_use]
pub fn read_from_inherited_handle(handle: usize, buf: &mut [u8]) -> usize {
    use windows_sys::Win32::Storage::FileSystem::ReadFile;

    let mut read: u32 = 0;
    let ok = unsafe {
        ReadFile(
            handle as HANDLE,
            buf.as_mut_ptr().cast(),
            u32::try_from(buf.len()).unwrap_or(u32::MAX),
            &raw mut read,
            core::ptr::null_mut(),
        )
    };
    if ok == 0 { 0 } else { read as usize }
}

#[must_use]
pub fn process_has_exited(process: usize) -> bool {
    use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
    use windows_sys::Win32::System::Threading::WaitForSingleObject;

    unsafe { WaitForSingleObject(process as HANDLE, 0) == WAIT_OBJECT_0 }
}

#[must_use]
pub fn serialize_full_gprs(g: &line::platform::ForkFullGprSnapshot) -> String {
    format!(
        "{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x}",
        g.r15,
        g.r14,
        g.r13,
        g.r12,
        g.rbp,
        g.rbx,
        g.r11,
        g.r10,
        g.r9,
        g.r8,
        g.rax,
        g.rcx,
        g.rdx,
        g.rsi,
        g.rdi,
        g.orig_rax,
        g.rip,
        g.cs,
        g.eflags,
        g.rsp,
        g.ss,
        g.fs_base,
    )
}

#[must_use]
pub fn deserialize_full_gprs(line: &str) -> Option<line::platform::ForkFullGprSnapshot> {
    let mut it = line.split(',');
    let mut next = || usize::from_str_radix(it.next()?, 16).ok();
    let g = line::platform::ForkFullGprSnapshot {
        r15: next()?,
        r14: next()?,
        r13: next()?,
        r12: next()?,
        rbp: next()?,
        rbx: next()?,
        r11: next()?,
        r10: next()?,
        r9: next()?,
        r8: next()?,
        rax: next()?,
        rcx: next()?,
        rdx: next()?,
        rsi: next()?,
        rdi: next()?,
        orig_rax: next()?,
        rip: next()?,
        cs: next()?,
        eflags: next()?,
        rsp: next()?,
        ss: next()?,
        fs_base: next()?,
    };
    if it.next().is_some() {
        return None;
    }
    let task_addr_max = <crate::WindowsUserland as line::platform::PageManagementProvider<
        { line::mm::linux::PAGE_SIZE },
    >>::TASK_ADDR_MAX;
    if !line_common_linux::arch::is_valid_user_fs_base(g.fs_base) || g.fs_base >= task_addr_max {
        return None;
    }
    Some(g)
}

pub struct GroupCopyResult {
    pub source_group: Range<usize>,
    pub succeeded: bool,
    pub last_error: u32,
}

struct SuspendedChildGuard {
    process: HANDLE,
    thread: HANDLE,
    stdout_read: Option<HANDLE>,
    stdin_write: Option<HANDLE>,
}

impl Drop for SuspendedChildGuard {
    fn drop(&mut self) {
        unsafe {
            TerminateProcess(self.process, 0);
            if let Some(read) = self.stdout_read {
                CloseHandle(read);
            }
            if let Some(write) = self.stdin_write {
                CloseHandle(write);
            }
            CloseHandle(self.thread);
            CloseHandle(self.process);
        }
    }
}

pub fn diagnostic_spawn_and_copy(
    group_relocations: &[(Range<usize>, usize)],
    mut read_source_bytes: impl FnMut(Range<usize>) -> Option<Vec<u8>>,
    inject_gprs: Option<line::platform::ForkGprSnapshot>,
    inject_full_gprs: Option<line::platform::ForkFullGprSnapshot>,
    relocations_line: Option<String>,
) -> Result<Vec<GroupCopyResult>, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe() failed: {e}"))?;
    let mut exe_wide: Vec<u16> = exe
        .as_os_str()
        .encode_wide_for_windows()
        .chain(std::iter::once(0))
        .collect();

    let want_resume = diag_process_fork_resume_enabled();
    let want_fds = want_resume && diag_process_fork_fds_enabled();
    let want_real_resume =
        want_resume && diag_process_fork_real_resume_enabled() && inject_full_gprs.is_some();
    let want_relocations =
        want_real_resume && diag_process_fork_relocations_enabled() && relocations_line.is_some();
    let want_vmem_adopt = diag_process_fork_vmem_adopt_enabled()
        && diag_process_fork_globalstate_enabled()
        && relocations_line.is_some();
    let want_task_resume =
        diag_process_fork_task_resume_enabled() && want_vmem_adopt && inject_full_gprs.is_some();
    unsafe {
        std::env::set_var(REEXEC_CHILD_ENV_VAR, "1");
        if want_real_resume && !want_task_resume {
            std::env::set_var(REAL_RESUME_CHILD_ENV_VAR, "1");
        }
        if want_vmem_adopt && let Some(line) = relocations_line.as_deref() {
            std::env::set_var(FORK_CHILD_VMA_LAYOUT_ENV_VAR, line);
        }
        if want_task_resume && let Some(g) = inject_full_gprs.as_ref() {
            std::env::set_var(FORK_CHILD_GPRS_ENV_VAR, serialize_full_gprs(g));
        }
    }
    let want_stdin_pipe = want_fds || want_relocations;
    let spawn_result = spawn_suspended(&mut exe_wide, want_resume, want_stdin_pipe, false, &[]);
    unsafe {
        std::env::remove_var(REEXEC_CHILD_ENV_VAR);
        std::env::remove_var(REAL_RESUME_CHILD_ENV_VAR);
        std::env::remove_var(FORK_CHILD_VMA_LAYOUT_ENV_VAR);
        std::env::remove_var(FORK_CHILD_GPRS_ENV_VAR);
    }
    let (process, thread, _pid, stdout_read, stdin_write) = spawn_result?;
    let guard = SuspendedChildGuard {
        process,
        thread,
        stdout_read,
        stdin_write,
    };

    let mut results = Vec::with_capacity(group_relocations.len());
    for (source_group, dest_base) in group_relocations {
        results.push(copy_one_group(
            guard.process,
            source_group,
            *dest_base,
            &mut read_source_bytes,
            &[],
        ));
    }

    if want_fds {
        duplicate_stdio_into_child(&guard);
    }

    if want_relocations && let Some(line) = relocations_line.as_deref() {
        write_relocations_line_into_child(&guard, line);
    }

    if want_resume {
        if want_task_resume {
            task_resume_and_observe(&guard);
        } else if want_real_resume {
            if let Some(full_gprs) = inject_full_gprs {
                real_resume_and_observe(&guard, full_gprs);
            }
        } else {
            match inject_gprs {
                Some(gprs) => inject_and_observe(&guard, gprs),
                None => resume_and_observe(&guard),
            }
        }
    }

    Ok(results)
}

#[allow(
    clippy::too_many_arguments,
    reason = "public entry point called from other modules of this crate; its parameters are the fork inputs, and reshaping the signature is out of scope for a lint pass"
)]
pub fn spawn_process_fork_child(
    group_relocations: &[(Range<usize>, usize)],
    vma_layout: &[(Range<usize>, u32, bool)],
    mut read_source_bytes: impl FnMut(Range<usize>) -> Option<Vec<u8>>,
    full_gprs: line::platform::ForkFullGprSnapshot,
    relocations_line: String,
    child_pipe_handles: &[(i32, HANDLE, ChildPipeEnd)],
    inherited_files: &[line::platform::ForkInheritedFile],
    inherited_eventfds: &[line::platform::ForkInheritedEventfd],
    inherited_shim_fds: &[line::platform::ForkInheritedShimFd],
    comm: [u8; 16],
    sigreturn_trampoline: usize,
    identity: line::platform::ForkChildIdentity,
    lazy_file_map_path: Option<&str>,
) -> Result<Option<(u32, HANDLE, HANDLE)>, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe() failed: {e}"))?;
    let mut exe_wide: Vec<u16> = exe
        .as_os_str()
        .encode_wide_for_windows()
        .chain(std::iter::once(0))
        .collect();

    let mut child_env: Vec<(&str, String)> = vec![
        (REEXEC_CHILD_ENV_VAR, "1".to_string()),
        ("LINE_DIAG_PROCESS_FORK_GLOBALSTATE", "1".to_string()),
        ("LINE_DIAG_PROCESS_FORK_VMEM_ADOPT", "1".to_string()),
        ("LINE_DIAG_PROCESS_FORK_TASK_RESUME", "1".to_string()),
        (FORK_CHILD_VMA_LAYOUT_ENV_VAR, relocations_line.clone()),
        (FORK_CHILD_GPRS_ENV_VAR, serialize_full_gprs(&full_gprs)),
        (
            FORK_CHILD_SIGRETURN_TRAMPOLINE_ENV_VAR,
            format!("{sigreturn_trampoline:x}"),
        ),
        (FORK_CHILD_COMM_ENV_VAR, hex_encode(&comm)),
        (
            FORK_CHILD_GUEST_IDENTITY_ENV_VAR,
            format!(
                "{}:{}:{}:{}:{}:{}",
                identity.pid,
                identity.ppid,
                identity.pgid,
                identity.pid_ns,
                identity.ns_pid,
                identity.ns_tid
            ),
        ),
        (
            FORK_CHILD_SHIM_FDS_ENV_VAR,
            inherited_shim_fds
                .iter()
                .map(|f| format!("{:x}:{}", f.fd, hex_encode(f.spec.as_bytes())))
                .collect::<Vec<_>>()
                .join(","),
        ),
        ("LINE_PUBLISH", String::new()),
    ];
    if let Some(path) = lazy_file_map_path {
        child_env.push((FORK_CHILD_LAZY_FILE_ENV_VAR, path.to_string()));
    }
    let active_rsps: Vec<usize> = {
        let mut v = crate::ALL_THREAD_STACK_RSPS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        v.push(full_gprs.rsp);
        v
    };
    let carried_shared: Vec<SharedRegionCarry> = take_fork_shared_regions();
    let mut lazy_eligible = crate::lazy_fork_commit::classify_lazy_eligible_groups(
        group_relocations,
        vma_layout,
        &active_rsps,
        sigreturn_trampoline,
    );
    for (i, eligible) in lazy_eligible.iter_mut().enumerate() {
        if !*eligible {
            continue;
        }
        let group = &group_relocations[i].0;
        if carried_shared
            .iter()
            .any(|c| c.range.start < group.end && group.start < c.range.end)
        {
            *eligible = false;
        }
    }
    let mut lazy_group_ranges: Vec<Range<usize>> = group_relocations
        .iter()
        .zip(lazy_eligible.iter())
        .filter(|(_, eligible)| **eligible)
        .map(|((group, _dest_base), _)| group.clone())
        .collect();
    let mut guard_cow_claim: Option<crate::lazy_fork_commit::GuardCowClaim> = None;
    if crate::lazy_fork_commit::guard_cow_enabled() && !lazy_group_ranges.is_empty() {
        let total_pages: usize = lazy_group_ranges
            .iter()
            .map(|r| r.len().div_ceil(4096))
            .sum();
        if let Some(claim) = crate::lazy_fork_commit::try_claim_guard_cow_table(total_pages) {
            child_env.push((
                crate::lazy_fork_commit::FORK_CHILD_GUARD_COW_TABLE_ENV_VAR,
                crate::lazy_fork_commit::guard_cow_claim_table_base(&claim).to_string(),
            ));
            guard_cow_claim = Some(claim);
        } else {
            lazy_eligible = vec![false; lazy_eligible.len()];
            lazy_group_ranges.clear();
        }
    }
    if !lazy_group_ranges.is_empty() {
        child_env.push((
            crate::lazy_fork_commit::FORK_CHILD_LAZY_RANGES_ENV_VAR,
            crate::lazy_fork_commit::serialize_lazy_ranges(&lazy_group_ranges),
        ));
        child_env.push((
            crate::lazy_fork_commit::FORK_CHILD_PARENT_PID_ENV_VAR,
            std::process::id().to_string(),
        ));
    }
    let parent_layer = export_parent_writable_layer_for_child();
    child_env.push((
        FORK_CHILD_PARENT_LAYER_ENV_VAR,
        parent_layer
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default(),
    ));
    if !inherited_files.is_empty() {
        let spec = inherited_files
            .iter()
            .map(|f| {
                format!(
                    "{:x}:{:x}:{:x}:{}",
                    f.fd,
                    f.offset,
                    f.flags,
                    hex_encode(f.path.as_bytes())
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        child_env.push((FORK_CHILD_FILE_FDS_ENV_VAR, spec));
    }
    if !inherited_eventfds.is_empty() {
        let spec = inherited_eventfds
            .iter()
            .map(|e| format!("{:x}:{:x}:{:x}", e.fd, e.count, e.flags))
            .collect::<Vec<_>>()
            .join(",");
        child_env.push((FORK_CHILD_EVENTFDS_ENV_VAR, spec));
    }
    if !child_pipe_handles.is_empty() {
        let spec = child_pipe_handles
            .iter()
            .map(|(fd, h, dir)| format!("{fd}:{:x}:{}", *h as usize, dir.tag()))
            .collect::<Vec<_>>()
            .join(",");
        child_env.push((FORK_CHILD_PIPE_FDS_ENV_VAR, spec));
    }
    child_env.push((
        FORK_CHILD_SHARED_REGIONS_ENV_VAR,
        encode_fork_shared_regions(&carried_shared),
    ));
    let shared_heap_export = crate::shared_kernel_heap_export_for_fork_child();
    if let Some((section_handle, base)) = shared_heap_export {
        child_env.push((
            crate::FORK_CHILD_SHARED_HEAP_SECTION_ENV_VAR,
            section_handle.to_string(),
        ));
        child_env.push((crate::FORK_CHILD_SHARED_HEAP_BASE_ENV_VAR, base.to_string()));
        for slot in [
            line::platform::SharedKernelStateSlot::LineX,
            line::platform::SharedKernelStateSlot::ShimGlobalState,
        ] {
            if let Some(offset) = crate::shared_kernel_state_offset(slot) {
                child_env.push((
                    crate::shared_kernel_state_slot_env_var(slot),
                    offset.to_string(),
                ));
            }
        }
    }
    let mut extra_inheritable_handles: std::vec::Vec<HANDLE> =
        child_pipe_handles.iter().map(|(_, h, _)| *h).collect();
    if let Some((section_handle, _base)) = shared_heap_export {
        extra_inheritable_handles.push(section_handle as HANDLE);
    }
    let spawn_result = if shared_heap_export.is_some() {
        spawn_suspended_forcing_handle_inheritance(
            &mut exe_wide,
            &child_env,
            &extra_inheritable_handles,
        )
    } else {
        spawn_suspended_with_extra_handles(
            &mut exe_wide,
            false,
            false,
            true,
            &child_env,
            &extra_inheritable_handles,
        )
    };
    let close_child_side = || {
        for (_, h, _) in child_pipe_handles {
            if !h.is_null() {
                unsafe { CloseHandle(*h) };
            }
        }
    };
    let spawn_result = spawn_result.inspect_err(|_| {
        close_child_side();
        if let Some(path) = &parent_layer {
            let _ = std::fs::remove_file(path);
        }
        if let Some(claim) = guard_cow_claim.take() {
            crate::lazy_fork_commit::abort_guard_cow_claim(claim);
        }
    });
    let (process, thread, pid, _stdout_read, _stdin_write) = spawn_result?;
    close_child_side();

    macro_rules! fail_teardown {
        ($($arg:tt)*) => {{
            unsafe {
                TerminateProcess(process, 1);
                CloseHandle(thread);
                CloseHandle(process);
            }
            if let Some(path) = &parent_layer {
                let _ = std::fs::remove_file(path);
            }
            eprintln!($($arg)*);
            return Ok(None);
        }};
    }

    let mut next_guard_slot: usize = 0;
    for ((source_group, dest_base), lazy) in group_relocations.iter().zip(lazy_eligible.iter()) {
        let process = core::hint::black_box(process);
        let has_shared = carried_shared
            .iter()
            .any(|c| c.range.start < source_group.end && source_group.start < c.range.end);
        let result = if *lazy && !has_shared {
            if let Some(claim) = guard_cow_claim.as_mut() {
                let group_slot_base = next_guard_slot;
                next_guard_slot += source_group.len().div_ceil(4096);
                crate::lazy_fork_commit::guard_cow_reserve_group(
                    claim,
                    pid,
                    process,
                    source_group,
                    group_slot_base,
                )
            } else {
                unsafe { crate::lazy_fork_commit::reserve_group_lazy(process, source_group) }
            }
        } else {
            copy_one_group(
                process,
                source_group,
                *dest_base,
                &mut read_source_bytes,
                &carried_shared,
            )
        };
        if !result.succeeded {
            if let Some(claim) = guard_cow_claim.take() {
                crate::lazy_fork_commit::abort_guard_cow_claim(claim);
            }
            fail_teardown!(
                "[process_fork] spawn_process_fork_child: group {} FAILED group={:#x}..{:#x} GetLastError={}",
                if *lazy { "reserve" } else { "copy" },
                result.source_group.start,
                result.source_group.end,
                result.last_error
            );
        }
    }
    if let Some(claim) = guard_cow_claim.take() {
        crate::lazy_fork_commit::finalize_guard_cow_table(claim, pid);
    }

    for (range, flags, _is_file_backed) in vma_layout {
        const VM_READ: u32 = 1 << 0;
        const VM_WRITE: u32 = 1 << 1;
        const VM_EXEC: u32 = 1 << 2;
        if flags & VM_EXEC == 0 {
            continue;
        }
        let readable = flags & VM_READ != 0;
        let writable = flags & VM_WRITE != 0;
        let protect = match (readable, writable) {
            (_, true) => windows_sys::Win32::System::Memory::PAGE_EXECUTE_READWRITE,
            _ => windows_sys::Win32::System::Memory::PAGE_EXECUTE_READ,
        };
        let mut old_protect = 0u32;
        let ok = unsafe {
            windows_sys::Win32::System::Memory::VirtualProtectEx(
                process,
                range.start as *mut c_void,
                range.len(),
                protect,
                &raw mut old_protect,
            )
        };
        if ok == 0 {
            fail_teardown!(
                "[process_fork] spawn_process_fork_child: VirtualProtectEx (exec fixup) FAILED \
                 range={:#x}..{:#x} protect={protect:#x} GetLastError={}",
                range.start,
                range.end,
                unsafe { GetLastError() }
            );
        }
    }
    let resumed = unsafe { ResumeThread(thread) };
    if resumed == u32::MAX {
        fail_teardown!(
            "[process_fork] spawn_process_fork_child: ResumeThread failed, GetLastError={}",
            unsafe { GetLastError() }
        );
    }

    Ok(Some((pid, process, thread)))
}

fn duplicate_stdio_into_child(guard: &SuspendedChildGuard) {
    use windows_sys::Win32::Foundation::DUPLICATE_SAME_ACCESS;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    let Some(stdin_write) = guard.stdin_write else {
        eprintln!(
            "[process_fork_diag] fd-probe: no stdin pipe available, cannot hand child a duplicated handle"
        );
        return;
    };

    let source_stdout = unsafe {
        windows_sys::Win32::System::Console::GetStdHandle(
            windows_sys::Win32::System::Console::STD_OUTPUT_HANDLE,
        )
    };
    if source_stdout.is_null()
        || source_stdout == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE
    {
        eprintln!(
            "[process_fork_diag] fd-probe: GetStdHandle(STD_OUTPUT_HANDLE) returned no real handle \
             (GetLastError={}) -- skipping (e.g. no console/redirected-to-nothing environment)",
            unsafe { GetLastError() }
        );
        return;
    }

    let mut dest_handle: HANDLE = core::ptr::null_mut();
    let ok = unsafe {
        windows_sys::Win32::Foundation::DuplicateHandle(
            GetCurrentProcess(),
            source_stdout,
            guard.process,
            &raw mut dest_handle,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 {
        eprintln!(
            "[process_fork_diag] fd-probe: DuplicateHandle(STD_OUTPUT_HANDLE -> child) FAILED, GetLastError={}",
            unsafe { GetLastError() }
        );
        return;
    }
    eprintln!(
        "[process_fork_diag] fd-probe: DuplicateHandle(STD_OUTPUT_HANDLE -> child) succeeded, \
         child-relative handle value={dest_handle:#x?}"
    );

    let line = format!("{}\n", dest_handle as isize);
    let mut written = 0u32;
    let ok = unsafe {
        windows_sys::Win32::Storage::FileSystem::WriteFile(
            stdin_write,
            line.as_ptr(),
            u32::try_from(line.len()).expect("small line fits in u32"),
            &raw mut written,
            core::ptr::null_mut(),
        )
    };
    if ok == 0 {
        eprintln!(
            "[process_fork_diag] fd-probe: WriteFile(child stdin, handle value) FAILED, GetLastError={}",
            unsafe { GetLastError() }
        );
    }
}

fn write_relocations_line_into_child(guard: &SuspendedChildGuard, line: &str) {
    let Some(stdin_write) = guard.stdin_write else {
        eprintln!(
            "[process_fork_diag] relocations-probe: no stdin pipe available, cannot hand child the relocations line"
        );
        return;
    };
    let payload = format!("{line}\n");
    let mut written = 0u32;
    let ok = unsafe {
        windows_sys::Win32::Storage::FileSystem::WriteFile(
            stdin_write,
            payload.as_ptr(),
            u32::try_from(payload.len()).unwrap_or(u32::MAX),
            &raw mut written,
            core::ptr::null_mut(),
        )
    };
    if ok == 0 {
        eprintln!(
            "[process_fork_diag] relocations-probe: WriteFile(child stdin, relocations line) FAILED, GetLastError={}",
            unsafe { GetLastError() }
        );
    } else if written as usize != payload.len() {
        eprintln!(
            "[process_fork_diag] relocations-probe: WriteFile(child stdin, relocations line) short write ({written}/{})",
            payload.len()
        );
    } else {
        eprintln!(
            "[process_fork_diag] relocations-probe: wrote {} byte relocations line into child stdin",
            payload.len()
        );
    }
}

fn task_resume_and_observe(guard: &SuspendedChildGuard) {
    const TASK_RESUME_TIMEOUT_MS: u64 = 15_000;
    const RUN_THREAD_RETURNED: &str = "run_thread returned";

    let resumed = unsafe { ResumeThread(guard.thread) };
    if resumed == u32::MAX {
        eprintln!(
            "[process_fork_diag] task-resume: ResumeThread failed, GetLastError={}",
            unsafe { GetLastError() }
        );
        return;
    }

    let Some(stdout_read) = guard.stdout_read else {
        eprintln!(
            "[process_fork_diag] task-resume: no stdout pipe available, cannot observe outcome"
        );
        return;
    };

    let deadline =
        std::time::Instant::now() + std::time::Duration::from_millis(TASK_RESUME_TIMEOUT_MS);
    let mut collected = Vec::new();
    let mut buf = [0u8; 256];
    let mut child_exited = false;
    loop {
        if std::time::Instant::now() >= deadline {
            break;
        }
        let mut read = 0u32;
        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::ReadFile(
                stdout_read,
                buf.as_mut_ptr(),
                u32::try_from(buf.len()).expect("small fixed-size buffer fits in u32"),
                &raw mut read,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == 109 {
                child_exited = true;
            } else {
                eprintln!(
                    "[process_fork_diag] task-resume: ReadFile on child stdout failed, GetLastError={err}"
                );
            }
            break;
        }
        if read == 0 {
            child_exited = true;
            break;
        }
        collected.extend_from_slice(&buf[..read as usize]);
        if collected
            .windows(RUN_THREAD_RETURNED.len())
            .any(|w| w == RUN_THREAD_RETURNED.as_bytes())
        {
            break;
        }
    }

    let saw_return = collected
        .windows(RUN_THREAD_RETURNED.len())
        .any(|w| w == RUN_THREAD_RETURNED.as_bytes());

    eprintln!(
        "[process_fork_diag] task-resume: observation window ended (child_stdout_closed={child_exited}, \
         saw_run_thread_returned={saw_return})\n[process_fork_diag] task-resume: child's full output:\n{}",
        String::from_utf8_lossy(&collected)
    );
}

fn resume_and_observe(guard: &SuspendedChildGuard) {
    const TIMEOUT_MS: u32 = 2000;

    let resumed = unsafe { ResumeThread(guard.thread) };
    if resumed == u32::MAX {
        eprintln!(
            "[process_fork_diag] resume: ResumeThread failed, GetLastError={}",
            unsafe { GetLastError() }
        );
        return;
    }

    let Some(stdout_read) = guard.stdout_read else {
        eprintln!("[process_fork_diag] resume: no stdout pipe available, cannot observe marker");
        return;
    };

    let deadline =
        std::time::Instant::now() + std::time::Duration::from_millis(u64::from(TIMEOUT_MS));
    let mut collected = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        if std::time::Instant::now() >= deadline {
            eprintln!(
                "[process_fork_diag] resume: TIMED OUT waiting for child readiness marker after {TIMEOUT_MS}ms \
                 (collected so far: {:?})",
                String::from_utf8_lossy(&collected)
            );
            return;
        }
        let mut read = 0u32;
        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::ReadFile(
                stdout_read,
                buf.as_mut_ptr(),
                u32::try_from(buf.len()).expect("small fixed-size buffer fits in u32"),
                &raw mut read,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == 109 {
                break;
            }
            eprintln!(
                "[process_fork_diag] resume: ReadFile on child stdout failed, GetLastError={err}"
            );
            return;
        }
        if read == 0 {
            break;
        }
        collected.extend_from_slice(&buf[..read as usize]);
        if collected
            .windows(RESUME_CHILD_READY_MARKER.len())
            .any(|w| w == RESUME_CHILD_READY_MARKER.as_bytes())
        {
            break;
        }
    }

    let saw_marker = collected
        .windows(RESUME_CHILD_READY_MARKER.len())
        .any(|w| w == RESUME_CHILD_READY_MARKER.as_bytes());

    if saw_marker {
        eprintln!(
            "[process_fork_diag] resume: child reached its own startup successfully (marker observed) \
             -- pre-populated foreign memory did NOT interfere with child process init"
        );
        let pre_marker: &[u8] = collected
            .windows(RESUME_CHILD_READY_MARKER.len())
            .position(|w| w == RESUME_CHILD_READY_MARKER.as_bytes())
            .map_or(&collected[..], |pos| &collected[..pos]);
        if !pre_marker.is_empty() {
            eprintln!(
                "[process_fork_diag] resume: child's own pre-marker output:\n{}",
                String::from_utf8_lossy(pre_marker)
            );
        }
    } else {
        let wait_result = unsafe { WaitForSingleObject(guard.process, 500) };
        eprintln!(
            "[process_fork_diag] resume: child did NOT print its readiness marker \
             (collected stdout: {:?}, WaitForSingleObject={wait_result})",
            String::from_utf8_lossy(&collected)
        );
    }
}

fn real_resume_and_observe(guard: &SuspendedChildGuard, gprs: line::platform::ForkFullGprSnapshot) {
    use windows_sys::Win32::System::Threading::SuspendThread;

    const READY_TIMEOUT_MS: u32 = 2000;

    let resumed = unsafe { ResumeThread(guard.thread) };
    if resumed == u32::MAX {
        eprintln!(
            "[process_fork_diag] real-resume: initial ResumeThread failed, GetLastError={}",
            unsafe { GetLastError() }
        );
        return;
    }

    let Some(stdout_read) = guard.stdout_read else {
        eprintln!(
            "[process_fork_diag] real-resume: no stdout pipe available, cannot observe marker"
        );
        return;
    };
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_millis(u64::from(READY_TIMEOUT_MS));
    let mut collected = Vec::new();
    let mut buf = [0u8; 256];
    let mut saw_ready = false;
    loop {
        if std::time::Instant::now() >= deadline {
            break;
        }
        let mut read = 0u32;
        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::ReadFile(
                stdout_read,
                buf.as_mut_ptr(),
                u32::try_from(buf.len()).expect("small fixed-size buffer fits in u32"),
                &raw mut read,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 || read == 0 {
            break;
        }
        collected.extend_from_slice(&buf[..read as usize]);
        if collected
            .windows(RESUME_CHILD_READY_MARKER.len())
            .any(|w| w == RESUME_CHILD_READY_MARKER.as_bytes())
        {
            saw_ready = true;
            break;
        }
    }
    if !saw_ready {
        eprintln!(
            "[process_fork_diag] real-resume: child never reached its own readiness marker \
             (collected stdout: {:?}) -- cannot proceed to injection",
            String::from_utf8_lossy(&collected)
        );
        return;
    }
    eprintln!(
        "[process_fork_diag] real-resume: child reached its own readiness marker (VEH registered); \
         giving it a brief moment to reach its park point before suspending"
    );
    let pre_marker: &[u8] = collected
        .windows(RESUME_CHILD_READY_MARKER.len())
        .position(|w| w == RESUME_CHILD_READY_MARKER.as_bytes())
        .map_or(&collected[..], |pos| &collected[..pos]);
    if !pre_marker.is_empty() {
        eprintln!(
            "[process_fork_diag] real-resume: child's own pre-marker output:\n{}",
            String::from_utf8_lossy(pre_marker)
        );
    }
    std::thread::sleep(std::time::Duration::from_millis(200));

    let suspend_count = unsafe { SuspendThread(guard.thread) };
    if suspend_count == u32::MAX {
        eprintln!(
            "[process_fork_diag] real-resume: SuspendThread failed, GetLastError={}",
            unsafe { GetLastError() }
        );
        return;
    }

    if !set_child_full_context(guard.thread, &gprs) {
        eprintln!(
            "[process_fork_diag] real-resume: SetThreadContext (full guest context) failed, GetLastError={}",
            unsafe { GetLastError() }
        );
        return;
    }

    eprintln!(
        "[process_fork_diag] real-resume: injected REAL translated guest context Rip={:#x} Rsp={:#x} \
         Rax={:#x} -- resuming into real guest execution on a blank-slate child (no Task reconstruction)",
        gprs.rip, gprs.rsp, gprs.rax
    );

    let child_pid = unsafe { windows_sys::Win32::System::Threading::GetProcessId(guard.process) };
    let debug_attached =
        unsafe { windows_sys::Win32::System::Diagnostics::Debug::DebugActiveProcess(child_pid) }
            != 0;

    let resumed = unsafe { ResumeThread(guard.thread) };
    if resumed == u32::MAX {
        eprintln!(
            "[process_fork_diag] real-resume: post-injection ResumeThread failed, GetLastError={}",
            unsafe { GetLastError() }
        );
        if debug_attached {
            unsafe {
                windows_sys::Win32::System::Diagnostics::Debug::DebugActiveProcessStop(child_pid);
            }
        }
        return;
    }

    if debug_attached {
        observe_real_resume_fault(child_pid);
        unsafe {
            windows_sys::Win32::System::Diagnostics::Debug::DebugActiveProcessStop(child_pid);
        }
    }

    let wait_result = unsafe { WaitForSingleObject(guard.process, 5000) };
    let mut exit_code = 0u32;
    let got_exit_code = unsafe {
        windows_sys::Win32::System::Threading::GetExitCodeProcess(guard.process, &raw mut exit_code)
    };
    eprintln!(
        "[process_fork_diag] real-resume: post-resume WaitForSingleObject={wait_result} exit_code={} ({:#x})",
        if got_exit_code != 0 {
            exit_code.to_string()
        } else {
            "?".to_string()
        },
        exit_code
    );

    let mut post_injection_output = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let mut avail = 0u32;
        let peek_ok = unsafe {
            windows_sys::Win32::System::Pipes::PeekNamedPipe(
                stdout_read,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                &raw mut avail,
                core::ptr::null_mut(),
            )
        };
        if peek_ok == 0 || avail == 0 {
            break;
        }
        let mut read = 0u32;
        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::ReadFile(
                stdout_read,
                buf.as_mut_ptr(),
                u32::try_from(buf.len().min(avail as usize)).unwrap_or(0),
                &raw mut read,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 || read == 0 {
            break;
        }
        post_injection_output.extend_from_slice(&buf[..read as usize]);
    }
    if !post_injection_output.is_empty() {
        eprintln!(
            "[process_fork_diag] real-resume: child's own post-injection output:\n{}",
            String::from_utf8_lossy(&post_injection_output)
        );
    }
}

fn set_child_full_context(thread: HANDLE, gprs: &line::platform::ForkFullGprSnapshot) -> bool {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        CONTEXT, CONTEXT_CONTROL_AMD64, CONTEXT_INTEGER_AMD64, SetThreadContext,
    };
    #[allow(
        clippy::cast_possible_truncation,
        reason = "segment selectors are always 16-bit values (USER_CS/USER_DS)"
    )]
    let context = CONTEXT {
        ContextFlags: CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64,
        R15: gprs.r15 as u64,
        R14: gprs.r14 as u64,
        R13: gprs.r13 as u64,
        R12: gprs.r12 as u64,
        Rbp: gprs.rbp as u64,
        Rbx: gprs.rbx as u64,
        R11: gprs.r11 as u64,
        R10: gprs.r10 as u64,
        R9: gprs.r9 as u64,
        R8: gprs.r8 as u64,
        Rax: gprs.rax as u64,
        Rcx: gprs.rcx as u64,
        Rdx: gprs.rdx as u64,
        Rsi: gprs.rsi as u64,
        Rdi: gprs.rdi as u64,
        Rip: gprs.rip as u64,
        Rsp: gprs.rsp as u64,
        EFlags: gprs.eflags as u32,
        SegCs: gprs.cs as u16,
        SegSs: gprs.ss as u16,
        ..unsafe { core::mem::zeroed() }
    };
    unsafe { SetThreadContext(thread, &raw const context) != 0 }
}

fn observe_real_resume_fault(child_pid: u32) {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        CONTEXT, CONTEXT_CONTROL_AMD64, CONTEXT_INTEGER_AMD64, ContinueDebugEvent, DEBUG_EVENT,
        EXCEPTION_DEBUG_EVENT, GetThreadContext, WaitForDebugEvent,
    };
    use windows_sys::Win32::System::Threading::{OpenThread, THREAD_ALL_ACCESS};

    let mut skipped_attach_breakpoint = false;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            eprintln!(
                "[process_fork_diag] real-resume: debug-attach observation timed out with no exception event \
                 (may mean the child is still running, or exited cleanly without a fault)"
            );
            return;
        }
        let mut event: DEBUG_EVENT = unsafe { core::mem::zeroed() };
        let got = unsafe {
            WaitForDebugEvent(
                &raw mut event,
                u32::try_from(remaining.as_millis().min(u128::from(u32::MAX))).unwrap_or(u32::MAX),
            )
        };
        if got == 0 {
            eprintln!(
                "[process_fork_diag] real-resume: WaitForDebugEvent failed/timed out, GetLastError={}",
                unsafe { GetLastError() }
            );
            return;
        }
        if event.dwProcessId != child_pid {
            unsafe {
                ContinueDebugEvent(
                    event.dwProcessId,
                    event.dwThreadId,
                    windows_sys::Win32::Foundation::DBG_CONTINUE,
                );
            }
            continue;
        }
        if event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT {
            let record = unsafe { &event.u.Exception.ExceptionRecord };
            if !skipped_attach_breakpoint
                && record.ExceptionCode == EXCEPTION_BREAKPOINT
                && unsafe { event.u.Exception.dwFirstChance } != 0
            {
                skipped_attach_breakpoint = true;
                eprintln!(
                    "[process_fork_diag] real-resume: skipping DebugActiveProcess's own synthetic \
                     attach breakpoint (addr={:#x}, ntdll!DbgBreakPoint) -- not this probe's own fault",
                    record.ExceptionAddress as usize
                );
                unsafe {
                    ContinueDebugEvent(
                        event.dwProcessId,
                        event.dwThreadId,
                        windows_sys::Win32::Foundation::DBG_CONTINUE,
                    );
                }
                continue;
            }
            eprintln!(
                "[process_fork_diag] real-resume: EXCEPTION_DEBUG_EVENT code={:#x} addr={:#x} \
                 tid={} first_chance={}",
                record.ExceptionCode,
                record.ExceptionAddress as usize,
                event.dwThreadId,
                unsafe { event.u.Exception.dwFirstChance }
            );
            if record.ExceptionCode == 0xc0000005_u32.cast_signed() && record.NumberParameters >= 2
            {
                let access_type = record.ExceptionInformation[0];
                let fault_addr = record.ExceptionInformation[1];
                let kind = match access_type {
                    0 => "READ",
                    1 => "WRITE",
                    8 => "EXECUTE/DEP",
                    other => {
                        eprintln!(
                            "[process_fork_diag] real-resume: unrecognized access-violation type {other}"
                        );
                        "UNKNOWN"
                    }
                };
                eprintln!(
                    "[process_fork_diag] real-resume: STATUS_ACCESS_VIOLATION detail: {kind} at \
                     address={fault_addr:#x} (instruction Rip={:#x}) -- {}",
                    record.ExceptionAddress as usize,
                    if fault_addr == record.ExceptionAddress as usize {
                        "fault address EQUALS the faulting instruction's own address (an \
                         instruction-FETCH fault: the code page at Rip is unmapped, not committed, \
                         or not executable in this process)"
                    } else {
                        "fault address DIFFERS from the faulting instruction's address (a data \
                         access fault: the instruction at Rip dereferenced a bad pointer)"
                    }
                );
            }
            let thread_handle = unsafe { OpenThread(THREAD_ALL_ACCESS, 0, event.dwThreadId) };
            if !thread_handle.is_null() {
                let mut ctx = CONTEXT {
                    ContextFlags: CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64,
                    ..unsafe { core::mem::zeroed() }
                };
                let ok = unsafe { GetThreadContext(thread_handle, &raw mut ctx) };
                eprintln!(
                    "[process_fork_diag] real-resume: faulting-thread CONTEXT ok={} Rip={:#x} Rsp={:#x} \
                     Rax={:#x} Rcx={:#x} Rdx={:#x} Rbx={:#x} Rsi={:#x} Rdi={:#x}",
                    ok != 0,
                    ctx.Rip,
                    ctx.Rsp,
                    ctx.Rax,
                    ctx.Rcx,
                    ctx.Rdx,
                    ctx.Rbx,
                    ctx.Rsi,
                    ctx.Rdi,
                );
                unsafe {
                    CloseHandle(thread_handle);
                }
            }
            unsafe {
                ContinueDebugEvent(
                    event.dwProcessId,
                    event.dwThreadId,
                    windows_sys::Win32::Foundation::DBG_EXCEPTION_NOT_HANDLED,
                );
            }
            continue;
        }
        unsafe {
            ContinueDebugEvent(
                event.dwProcessId,
                event.dwThreadId,
                windows_sys::Win32::Foundation::DBG_CONTINUE,
            );
        }
    }
}

fn inject_and_observe(guard: &SuspendedChildGuard, gprs: line::platform::ForkGprSnapshot) {
    let Some((stub_addr, marker_addr)) = write_injected_stub(guard.process) else {
        eprintln!(
            "[process_fork_diag] register-inject: failed to write diagnostic stub into child"
        );
        return;
    };

    if !set_child_context(guard.thread, stub_addr, &gprs) {
        eprintln!(
            "[process_fork_diag] register-inject: SetThreadContext failed, GetLastError={}",
            unsafe { GetLastError() }
        );
        return;
    }

    eprintln!(
        "[process_fork_diag] register-inject: injected context Rip={stub_addr:#x} (stub) \
         Rsp left at the child's own loader-established value (pass 119: substituting it crashes \
         the loader's activation-context init thunk before the stub ever runs) Rax={:#x} -- \
         resuming (guest rsp would have been {:#x})",
        gprs.rax, gprs.rsp
    );

    let child_pid = unsafe { windows_sys::Win32::System::Threading::GetProcessId(guard.process) };
    let debug_attached =
        unsafe { windows_sys::Win32::System::Diagnostics::Debug::DebugActiveProcess(child_pid) }
            != 0;

    let resumed = unsafe { ResumeThread(guard.thread) };
    if resumed == u32::MAX {
        eprintln!(
            "[process_fork_diag] register-inject: ResumeThread failed, GetLastError={}",
            unsafe { GetLastError() }
        );
        if debug_attached {
            unsafe {
                windows_sys::Win32::System::Diagnostics::Debug::DebugActiveProcessStop(child_pid);
            }
        }
        return;
    }

    let mut saw_marker_in_memory = false;
    if debug_attached {
        saw_marker_in_memory =
            capture_first_exception_context(child_pid, guard.process, marker_addr);
        unsafe {
            windows_sys::Win32::System::Diagnostics::Debug::DebugActiveProcessStop(child_pid);
        }
    }

    let wait_result = unsafe { WaitForSingleObject(guard.process, 2000) };

    let mut exit_code = 0u32;
    let got_exit_code = unsafe {
        windows_sys::Win32::System::Threading::GetExitCodeProcess(guard.process, &raw mut exit_code)
    };
    let saw_expected_exit_code = got_exit_code != 0 && exit_code == INJECTED_STUB_EXIT_CODE;

    if !saw_marker_in_memory || !saw_expected_exit_code {
        use windows_sys::Win32::System::Diagnostics::Debug::{
            CONTEXT, CONTEXT_CONTROL_AMD64, CONTEXT_INTEGER_AMD64, GetThreadContext,
        };
        let mut post_context = CONTEXT {
            ContextFlags: CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64,
            ..unsafe { core::mem::zeroed() }
        };
        let ok = unsafe { GetThreadContext(guard.thread, &raw mut post_context) };
        eprintln!(
            "[process_fork_diag] register-inject: post-mortem GetThreadContext ok={} Rip={:#x} Rsp={:#x}",
            ok != 0,
            post_context.Rip,
            post_context.Rsp
        );
    }

    if saw_marker_in_memory && saw_expected_exit_code {
        eprintln!(
            "[process_fork_diag] register-inject: SUCCESS -- child executed the INJECTED stub \
             (marker word {INJECTED_STUB_MARKER_WORD:#x} observed in child memory at {marker_addr:#x}, \
             exit_code={exit_code:#x} matches expected {INJECTED_STUB_EXIT_CODE:#x}), \
             not its own normal entry point (WaitForSingleObject={wait_result})"
        );
    } else {
        eprintln!(
            "[process_fork_diag] register-inject: FAILURE or INCONCLUSIVE -- \
             saw_marker_in_memory={saw_marker_in_memory} (expected={INJECTED_STUB_MARKER_WORD:#x}) \
             saw_expected_exit_code={saw_expected_exit_code} (exit_code={} ({exit_code:#x}), expected={INJECTED_STUB_EXIT_CODE:#x}) \
             WaitForSingleObject={wait_result}",
            if got_exit_code != 0 {
                exit_code.to_string()
            } else {
                "?".to_string()
            }
        );
    }
}

fn capture_first_exception_context(
    _child_pid: u32,
    child_process: HANDLE,
    marker_addr: usize,
) -> bool {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        CONTEXT, CONTEXT_CONTROL_AMD64, CONTEXT_INTEGER_AMD64, ContinueDebugEvent, DEBUG_EVENT,
        EXCEPTION_DEBUG_EVENT, GetThreadContext, ReadProcessMemory, WaitForDebugEvent,
    };
    use windows_sys::Win32::System::Threading::{OpenThread, THREAD_ALL_ACCESS};

    let mut saw_marker = false;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            eprintln!(
                "[process_fork_diag] register-inject: debug-attach observation timed out with no exception event"
            );
            return saw_marker;
        }
        let mut event: DEBUG_EVENT = unsafe { core::mem::zeroed() };
        let got = unsafe {
            WaitForDebugEvent(
                &raw mut event,
                u32::try_from(remaining.as_millis().min(u128::from(u32::MAX))).unwrap_or(u32::MAX),
            )
        };
        if got == 0 {
            eprintln!(
                "[process_fork_diag] register-inject: WaitForDebugEvent failed/timed out, GetLastError={}",
                unsafe { GetLastError() }
            );
            return saw_marker;
        }

        if event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT {
            let record = unsafe { &event.u.Exception.ExceptionRecord };
            let is_breakpoint = record.ExceptionCode == EXCEPTION_BREAKPOINT;
            eprintln!(
                "[process_fork_diag] register-inject: EXCEPTION_DEBUG_EVENT code={:#x} addr={:#x} tid={} is_breakpoint={is_breakpoint}",
                record.ExceptionCode, record.ExceptionAddress as usize, event.dwThreadId
            );
            let thread_handle = unsafe { OpenThread(THREAD_ALL_ACCESS, 0, event.dwThreadId) };
            if !thread_handle.is_null() {
                let mut ctx = CONTEXT {
                    ContextFlags: CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64,
                    ..unsafe { core::mem::zeroed() }
                };
                let ok = unsafe { GetThreadContext(thread_handle, &raw mut ctx) };
                eprintln!(
                    "[process_fork_diag] register-inject: faulting-thread CONTEXT ok={} Rip={:#x} Rsp={:#x} Rax={:#x} Rcx={:#x} Rdx={:#x}",
                    ok != 0,
                    ctx.Rip,
                    ctx.Rsp,
                    ctx.Rax,
                    ctx.Rcx,
                    ctx.Rdx
                );
                unsafe {
                    CloseHandle(thread_handle);
                }
            }
            if is_breakpoint {
                let mut marker_readback = 0u32;
                let mut bytes_read = 0usize;
                let read_ok = unsafe {
                    ReadProcessMemory(
                        child_process,
                        marker_addr as *const c_void,
                        (&raw mut marker_readback).cast::<c_void>(),
                        core::mem::size_of::<u32>(),
                        &raw mut bytes_read,
                    )
                };
                if read_ok != 0
                    && bytes_read == core::mem::size_of::<u32>()
                    && marker_readback == INJECTED_STUB_MARKER_WORD
                {
                    saw_marker = true;
                }
                eprintln!(
                    "[process_fork_diag] register-inject: marker readback at int3 checkpoint: read_ok={} value={marker_readback:#x} (expected {INJECTED_STUB_MARKER_WORD:#x})",
                    read_ok != 0
                );
                unsafe {
                    ContinueDebugEvent(
                        event.dwProcessId,
                        event.dwThreadId,
                        windows_sys::Win32::Foundation::DBG_CONTINUE,
                    );
                }
                continue;
            }
            unsafe {
                ContinueDebugEvent(
                    event.dwProcessId,
                    event.dwThreadId,
                    windows_sys::Win32::Foundation::DBG_EXCEPTION_NOT_HANDLED,
                );
            }
            return saw_marker;
        }

        unsafe {
            ContinueDebugEvent(
                event.dwProcessId,
                event.dwThreadId,
                windows_sys::Win32::Foundation::DBG_CONTINUE,
            );
        }
    }
}

const INJECTED_STUB_MARKER_WORD: u32 = 0x1187_1187;

const INJECTED_STUB_EXIT_CODE: u32 = 0x1187_2118;

const STUB_CODE_OFF: usize = 0x000;
const STUB_MARKER_OFF: usize = 0x100;
const STUB_PAGE_LEN: usize = 0x1000;

const EXCEPTION_BREAKPOINT: i32 = 0x8000_0003_u32.cast_signed();

fn write_injected_stub(child: HANDLE) -> Option<(usize, usize)> {
    let nt_terminate_process_addr = resolve_ntdll_proc(child, c"NtTerminateProcess")?;

    let reserved = unsafe {
        windows_sys::Win32::System::Memory::VirtualAlloc2(
            child,
            core::ptr::null_mut(),
            STUB_PAGE_LEN,
            MEM_RESERVE | MEM_COMMIT,
            windows_sys::Win32::System::Memory::PAGE_EXECUTE_READWRITE,
            core::ptr::null_mut(),
            0,
        )
    };
    if reserved.is_null() {
        eprintln!(
            "[process_fork_diag] register-inject: VirtualAlloc2 (stub page) failed, GetLastError={}",
            unsafe { GetLastError() }
        );
        return None;
    }
    let base = reserved as usize;
    let marker_addr = base + STUB_MARKER_OFF;

    let mut code = Vec::<u8>::new();
    code.extend_from_slice(&[0x48, 0xB8]);
    code.extend_from_slice(&(marker_addr as u64).to_le_bytes());
    code.extend_from_slice(&[0xC7, 0x00]);
    code.extend_from_slice(&INJECTED_STUB_MARKER_WORD.to_le_bytes());
    code.extend_from_slice(&[0xCC]);
    code.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28]);
    code.extend_from_slice(&[0x48, 0x83, 0xC9, 0xFF]);
    code.extend_from_slice(&[0xBA]);
    code.extend_from_slice(&INJECTED_STUB_EXIT_CODE.to_le_bytes());
    code.extend_from_slice(&[0x48, 0xB8]);
    code.extend_from_slice(&(nt_terminate_process_addr as u64).to_le_bytes());
    code.extend_from_slice(&[0xFF, 0xD0]);
    code.extend_from_slice(&[0x0F, 0x0B]);
    debug_assert!(STUB_CODE_OFF + code.len() <= STUB_MARKER_OFF);

    let mut written = 0usize;
    let ok = unsafe {
        WriteProcessMemory(
            child,
            (base + STUB_CODE_OFF) as *mut c_void,
            code.as_ptr().cast::<c_void>(),
            code.len(),
            &raw mut written,
        )
    };
    if ok == 0 || written != code.len() {
        eprintln!(
            "[process_fork_diag] register-inject: WriteProcessMemory (stub code) failed, GetLastError={}",
            unsafe { GetLastError() }
        );
        return None;
    }
    {
        let mut readback = vec![0u8; code.len()];
        let mut n_bytes_read = 0usize;
        let rok = unsafe {
            windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory(
                child,
                (base + STUB_CODE_OFF) as *const c_void,
                readback.as_mut_ptr().cast::<c_void>(),
                readback.len(),
                &raw mut n_bytes_read,
            )
        };
        let matches = rok != 0 && n_bytes_read == code.len() && readback == code;
        eprintln!(
            "[process_fork_diag] register-inject: stub code readback matches written bytes: {matches} ({} bytes)",
            code.len()
        );
        let mut mbi: windows_sys::Win32::System::Memory::MEMORY_BASIC_INFORMATION =
            unsafe { core::mem::zeroed() };
        let n = unsafe {
            windows_sys::Win32::System::Memory::VirtualQueryEx(
                child,
                (base + STUB_CODE_OFF) as *const c_void,
                &raw mut mbi,
                core::mem::size_of::<windows_sys::Win32::System::Memory::MEMORY_BASIC_INFORMATION>(
                ),
            )
        };
        eprintln!(
            "[process_fork_diag] register-inject: stub page VirtualQueryEx -> n={n} State={:#x} Protect={:#x} Type={:#x}",
            mbi.State, mbi.Protect, mbi.Type
        );
    }

    Some((base + STUB_CODE_OFF, marker_addr))
}

fn find_child_module_base(child: HANDLE, module_file_name: &str) -> Option<usize> {
    use windows_sys::Win32::System::Memory::{MEMORY_BASIC_INFORMATION, VirtualQueryEx};
    use windows_sys::Win32::System::ProcessStatus::K32GetMappedFileNameW;

    let mut addr: usize = 0;
    let mbi_size = core::mem::size_of::<MEMORY_BASIC_INFORMATION>();
    let mut image_regions_seen = Vec::new();
    for _ in 0..4096 {
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { core::mem::zeroed() };
        let n = unsafe { VirtualQueryEx(child, addr as *const c_void, &raw mut mbi, mbi_size) };
        if n == 0 {
            break;
        }
        if mbi.Type == windows_sys::Win32::System::Memory::MEM_IMAGE {
            let mut name_buf = [0u16; 260];
            let len = unsafe {
                K32GetMappedFileNameW(child, mbi.BaseAddress, name_buf.as_mut_ptr(), 260)
            };
            let name = if len > 0 {
                String::from_utf16_lossy(&name_buf[..len as usize])
            } else {
                format!("<K32GetMappedFileNameW failed, GetLastError={}>", unsafe {
                    GetLastError()
                })
            };
            image_regions_seen.push(format!("{:#x}:{name}", mbi.BaseAddress as usize));
            let file_component = name.rsplit(['\\', '/']).next().unwrap_or(&name);
            if file_component.eq_ignore_ascii_case(module_file_name) {
                return Some(mbi.AllocationBase as usize);
            }
        }
        let region_end = (mbi.BaseAddress as usize).wrapping_add(mbi.RegionSize);
        if region_end <= addr {
            break;
        }
        addr = region_end;
    }
    eprintln!(
        "[process_fork_diag] register-inject: {module_file_name} MEM_IMAGE region not found while scanning child's address space; MEM_IMAGE regions seen: {image_regions_seen:?}"
    );
    None
}

fn resolve_ntdll_proc(child: HANDLE, proc_name: &core::ffi::CStr) -> Option<usize> {
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
    let parent_ntdll = unsafe { GetModuleHandleA(c"ntdll.dll".as_ptr().cast()) };
    if parent_ntdll.is_null() {
        eprintln!(
            "[process_fork_diag] register-inject: GetModuleHandleA(ntdll.dll) in parent failed, GetLastError={}",
            unsafe { GetLastError() }
        );
        return None;
    }
    let parent_addr = unsafe { GetProcAddress(parent_ntdll, proc_name.as_ptr().cast()) };
    let Some(parent_addr) = parent_addr else {
        eprintln!(
            "[process_fork_diag] register-inject: GetProcAddress({proc_name:?}) in parent failed, GetLastError={}",
            unsafe { GetLastError() }
        );
        return None;
    };
    let parent_ntdll_base = parent_ntdll as usize;
    let child_ntdll_base = find_child_module_base(child, "ntdll.dll")?;
    let rva = (parent_addr as usize) - parent_ntdll_base;
    let child_addr = child_ntdll_base + rva;
    eprintln!(
        "[process_fork_diag] register-inject: parent ntdll={parent_ntdll_base:#x} child ntdll={child_ntdll_base:#x} \
         {proc_name:?} rva={rva:#x} -> child_addr={child_addr:#x}"
    );
    Some(child_addr)
}

fn set_child_context(
    thread: HANDLE,
    stub_rip: usize,
    gprs: &line::platform::ForkGprSnapshot,
) -> bool {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        CONTEXT, CONTEXT_CONTROL_AMD64, CONTEXT_INTEGER_AMD64, GetThreadContext, SetThreadContext,
    };
    let mut context = CONTEXT {
        ContextFlags: CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64,
        ..unsafe { core::mem::zeroed() }
    };
    let ok = unsafe { GetThreadContext(thread, &raw mut context) };
    if ok == 0 {
        eprintln!(
            "[process_fork_diag] register-inject: GetThreadContext failed, GetLastError={}",
            unsafe { GetLastError() }
        );
        return false;
    }
    eprintln!(
        "[process_fork_diag] register-inject: pre-injection (loader-established) context: Rip={:#x} Rsp={:#x}",
        context.Rip, context.Rsp
    );

    context.Rip = stub_rip as u64;
    context.Rax = gprs.rax as u64;
    context.ContextFlags = CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64;

    let ok = unsafe { SetThreadContext(thread, &raw const context) };
    if ok == 0 {
        return false;
    }

    let mut readback = CONTEXT {
        ContextFlags: CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64,
        ..unsafe { core::mem::zeroed() }
    };
    let ok = unsafe { GetThreadContext(thread, &raw mut readback) };
    if ok != 0 {
        eprintln!(
            "[process_fork_diag] register-inject: readback after SetThreadContext: Rip={:#x} (expected {stub_rip:#x}) Rsp={:#x} (unmodified, loader-established) SegCs={:#x} SegSs={:#x} EFlags={:#x}",
            readback.Rip, readback.Rsp, readback.SegCs, readback.SegSs, readback.EFlags
        );
    }

    true
}

trait EncodeWideExt {
    fn encode_wide_for_windows(&self) -> std::os::windows::ffi::EncodeWide<'_>;
}
impl EncodeWideExt for std::ffi::OsStr {
    fn encode_wide_for_windows(&self) -> std::os::windows::ffi::EncodeWide<'_> {
        use std::os::windows::ffi::OsStrExt as _;
        self.encode_wide()
    }
}

type SpawnSuspendedResult = (HANDLE, HANDLE, u32, Option<HANDLE>, Option<HANDLE>);

fn build_child_environment_block(extra: &[(&str, String)]) -> Vec<u16> {
    let mut block: Vec<u16> = Vec::new();
    let mut push_entry = |name: &std::ffi::OsStr, value: &std::ffi::OsStr| {
        let name_lossy = name.to_string_lossy();
        if extra
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(&name_lossy))
        {
            return;
        }
        block.extend(name.encode_wide_for_windows());
        block.push(u16::from(b'='));
        block.extend(value.encode_wide_for_windows());
        block.push(0);
    };
    for (name, value) in std::env::vars_os() {
        push_entry(&name, &value);
    }
    for (name, value) in extra {
        block.extend(std::ffi::OsStr::new(name).encode_wide_for_windows());
        block.push(u16::from(b'='));
        block.extend(std::ffi::OsStr::new(value.as_str()).encode_wide_for_windows());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

fn spawn_suspended(
    exe_wide: &mut [u16],
    want_stdout_pipe: bool,
    want_stdin_pipe: bool,
    inherit_stdio: bool,
    extra_env: &[(&str, String)],
) -> Result<SpawnSuspendedResult, String> {
    spawn_suspended_with_extra_handles(
        exe_wide,
        want_stdout_pipe,
        want_stdin_pipe,
        inherit_stdio,
        extra_env,
        &[],
    )
}

fn spawn_suspended_with_extra_handles(
    exe_wide: &mut [u16],
    want_stdout_pipe: bool,
    want_stdin_pipe: bool,
    inherit_stdio: bool,
    extra_env: &[(&str, String)],
    extra_inheritable_handles: &[HANDLE],
) -> Result<SpawnSuspendedResult, String> {
    spawn_suspended_impl(
        exe_wide,
        want_stdout_pipe,
        want_stdin_pipe,
        inherit_stdio,
        extra_env,
        false,
        extra_inheritable_handles,
    )
}

fn spawn_suspended_forcing_handle_inheritance(
    exe_wide: &mut [u16],
    extra_env: &[(&str, String)],
    extra_inheritable_handles: &[HANDLE],
) -> Result<SpawnSuspendedResult, String> {
    spawn_suspended_impl(
        exe_wide,
        false,
        false,
        true,
        extra_env,
        true,
        extra_inheritable_handles,
    )
}

#[allow(
    clippy::fn_params_excessive_bools,
    reason = "four independent spawn switches (stdout pipe, stdin pipe, stdio inheritance, handle inheritance) read at this private helper's call sites; a parameter type would only rename them"
)]
fn spawn_suspended_impl(
    exe_wide: &mut [u16],
    want_stdout_pipe: bool,
    want_stdin_pipe: bool,
    inherit_stdio: bool,
    extra_env: &[(&str, String)],
    force_inherit_handles: bool,
    extra_inheritable_handles: &[HANDLE],
) -> Result<SpawnSuspendedResult, String> {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut env_block = build_child_environment_block(extra_env);
    let mut startup_info: STARTUPINFOW = unsafe { core::mem::zeroed() };
    startup_info.cb =
        u32::try_from(core::mem::size_of::<STARTUPINFOW>()).expect("STARTUPINFOW fits in u32");
    let mut process_info: PROCESS_INFORMATION = unsafe { core::mem::zeroed() };

    let mut stdout_read: HANDLE = core::ptr::null_mut();
    let mut stdin_write: HANDLE = core::ptr::null_mut();
    let mut inherit_handles = 0i32;
    if want_stdout_pipe {
        let mut sec_attrs: SECURITY_ATTRIBUTES = unsafe { core::mem::zeroed() };
        sec_attrs.nLength =
            u32::try_from(core::mem::size_of::<SECURITY_ATTRIBUTES>()).expect("fits in u32");
        sec_attrs.bInheritHandle = 1;
        let mut stdout_write: HANDLE = core::ptr::null_mut();
        let pipe_ok = unsafe {
            CreatePipe(
                &raw mut stdout_read,
                &raw mut stdout_write,
                &raw const sec_attrs,
                0,
            )
        };
        if pipe_ok == 0 {
            return Err(format!("CreatePipe failed: GetLastError={}", unsafe {
                GetLastError()
            }));
        }
        unsafe {
            windows_sys::Win32::Foundation::SetHandleInformation(stdout_read, 1, 0);
        }
        startup_info.dwFlags |= STARTF_USESTDHANDLES;
        startup_info.hStdOutput = stdout_write;
        startup_info.hStdError = stdout_write;
        inherit_handles = 1;

        if want_stdin_pipe {
            let mut stdin_read: HANDLE = core::ptr::null_mut();
            let pipe_ok = unsafe {
                CreatePipe(
                    &raw mut stdin_read,
                    &raw mut stdin_write,
                    &raw const sec_attrs,
                    0,
                )
            };
            if pipe_ok == 0 {
                let err = unsafe { GetLastError() };
                unsafe {
                    CloseHandle(stdout_read);
                    CloseHandle(stdout_write);
                }
                return Err(format!("CreatePipe (stdin) failed: GetLastError={err}"));
            }
            unsafe {
                windows_sys::Win32::Foundation::SetHandleInformation(stdin_write, 1, 0);
            }
            startup_info.hStdInput = stdin_read;
        }
    } else if inherit_stdio {
        unsafe {
            const HANDLE_FLAG_INHERIT: u32 = 1;
            let stdout_h = windows_sys::Win32::System::Console::GetStdHandle(
                windows_sys::Win32::System::Console::STD_OUTPUT_HANDLE,
            );
            let stderr_h = windows_sys::Win32::System::Console::GetStdHandle(
                windows_sys::Win32::System::Console::STD_ERROR_HANDLE,
            );
            let stdin_h = windows_sys::Win32::System::Console::GetStdHandle(
                windows_sys::Win32::System::Console::STD_INPUT_HANDLE,
            );
            if !stdout_h.is_null()
                && stdout_h != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE
            {
                windows_sys::Win32::Foundation::SetHandleInformation(
                    stdout_h,
                    HANDLE_FLAG_INHERIT,
                    HANDLE_FLAG_INHERIT,
                );
                startup_info.hStdOutput = stdout_h;
                startup_info.dwFlags |= STARTF_USESTDHANDLES;
            }
            if !stderr_h.is_null()
                && stderr_h != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE
            {
                windows_sys::Win32::Foundation::SetHandleInformation(
                    stderr_h,
                    HANDLE_FLAG_INHERIT,
                    HANDLE_FLAG_INHERIT,
                );
                startup_info.hStdError = stderr_h;
                startup_info.dwFlags |= STARTF_USESTDHANDLES;
            }
            if !stdin_h.is_null() && stdin_h != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE
            {
                windows_sys::Win32::Foundation::SetHandleInformation(
                    stdin_h,
                    HANDLE_FLAG_INHERIT,
                    HANDLE_FLAG_INHERIT,
                );
                startup_info.hStdInput = stdin_h;
                startup_info.dwFlags |= STARTF_USESTDHANDLES;
            }
        }
        if startup_info.dwFlags & STARTF_USESTDHANDLES != 0 {
            inherit_handles = 1;
        }
    }

    if force_inherit_handles {
        inherit_handles = 1;
    }

    let mut allow_list: std::vec::Vec<HANDLE> = std::vec::Vec::new();
    for h in [
        startup_info.hStdOutput,
        startup_info.hStdError,
        startup_info.hStdInput,
    ] {
        if !h.is_null() && !allow_list.contains(&h) {
            allow_list.push(h);
        }
    }
    for h in extra_inheritable_handles {
        if !h.is_null() && !allow_list.contains(h) {
            allow_list.push(*h);
        }
    }

    let mut attr_list_buf: std::vec::Vec<u8> = std::vec::Vec::new();
    let mut startup_info_ex: STARTUPINFOEXW = unsafe { core::mem::zeroed() };
    let mut creation_flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW;
    let mut attr_list_initialized = false;
    let use_explicit_list = inherit_handles == 1 && !allow_list.is_empty();
    if use_explicit_list {
        let mut size: usize = 0;
        unsafe {
            InitializeProcThreadAttributeList(core::ptr::null_mut(), 1, 0, &raw mut size);
        }
        if size > 0 {
            attr_list_buf.resize(size, 0);
            let list_ptr = attr_list_buf.as_mut_ptr().cast::<c_void>();
            let init_ok =
                unsafe { InitializeProcThreadAttributeList(list_ptr, 1, 0, &raw mut size) };
            if init_ok != 0 {
                attr_list_initialized = true;
                let update_ok = unsafe {
                    UpdateProcThreadAttribute(
                        list_ptr,
                        0,
                        PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                        allow_list.as_ptr().cast::<c_void>(),
                        allow_list.len() * core::mem::size_of::<HANDLE>(),
                        core::ptr::null_mut(),
                        core::ptr::null(),
                    )
                };
                if update_ok != 0 {
                    startup_info_ex.StartupInfo = startup_info;
                    startup_info_ex.StartupInfo.cb =
                        u32::try_from(core::mem::size_of::<STARTUPINFOEXW>())
                            .expect("STARTUPINFOEXW fits in u32");
                    startup_info_ex.lpAttributeList = list_ptr;
                    creation_flags |= EXTENDED_STARTUPINFO_PRESENT;
                } else {
                    eprintln!(
                        "spawn_suspended_impl: UpdateProcThreadAttribute(HANDLE_LIST) failed, GetLastError={} -- falling back to bInheritHandles=TRUE with no explicit list",
                        unsafe { GetLastError() }
                    );
                }
            } else {
                eprintln!(
                    "spawn_suspended_impl: InitializeProcThreadAttributeList failed, GetLastError={} -- falling back to bInheritHandles=TRUE with no explicit list",
                    unsafe { GetLastError() }
                );
            }
        }
    }
    let startup_info_ptr: *const STARTUPINFOW =
        if creation_flags & EXTENDED_STARTUPINFO_PRESENT != 0 {
            (&raw const startup_info_ex).cast::<STARTUPINFOW>()
        } else {
            &raw const startup_info
        };
    let ok = unsafe {
        CreateProcessW(
            core::ptr::null(),
            exe_wide.as_mut_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            inherit_handles,
            creation_flags,
            env_block.as_mut_ptr().cast(),
            core::ptr::null(),
            startup_info_ptr,
            &raw mut process_info,
        )
    };
    if attr_list_initialized {
        unsafe {
            DeleteProcThreadAttributeList(attr_list_buf.as_mut_ptr().cast::<c_void>());
        }
    }
    if want_stdout_pipe && !startup_info.hStdOutput.is_null() {
        unsafe {
            CloseHandle(startup_info.hStdOutput);
        }
    }
    if want_stdin_pipe && !startup_info.hStdInput.is_null() {
        unsafe {
            CloseHandle(startup_info.hStdInput);
        }
    }
    if ok == 0 {
        if !stdout_read.is_null() {
            unsafe {
                CloseHandle(stdout_read);
            }
        }
        if !stdin_write.is_null() {
            unsafe {
                CloseHandle(stdin_write);
            }
        }
        return Err(format!(
            "CreateProcessW(CREATE_SUSPENDED) failed: GetLastError={}",
            unsafe { GetLastError() }
        ));
    }
    Ok((
        process_info.hProcess,
        process_info.hThread,
        process_info.dwProcessId,
        if want_stdout_pipe {
            Some(stdout_read)
        } else {
            None
        },
        if want_stdin_pipe {
            Some(stdin_write)
        } else {
            None
        },
    ))
}

fn copy_one_group_with_shared(
    child: HANDLE,
    source_group: &Range<usize>,
    shared: &[SharedRegionCarry],
    read_source_bytes: &mut impl FnMut(Range<usize>) -> Option<Vec<u8>>,
) -> Result<(), u32> {
    const PAGE_SIZE: usize = 4096;
    const GRAN: usize = 64 * 1024;
    const NO_SECTION_HANDLE: u32 = 6;
    let len = source_group.len();
    if !source_group.start.is_multiple_of(GRAN) || !len.is_multiple_of(GRAN) {
        return Err(0);
    }

    let mut segments: std::vec::Vec<(Range<usize>, Option<&SharedRegionCarry>)> =
        std::vec::Vec::new();
    let mut cursor = source_group.start;
    for carry in shared {
        let start = carry.range.start.max(source_group.start);
        let end = carry.range.end.min(source_group.end);
        if start >= end {
            continue;
        }
        if start > cursor {
            segments.push((cursor..start, None));
        }
        segments.push((start..end, Some(carry)));
        cursor = end;
    }
    if cursor < source_group.end {
        segments.push((cursor..source_group.end, None));
    }
    if segments
        .iter()
        .any(|(segment, _)| segment.start % PAGE_SIZE != 0)
    {
        return Err(0);
    }

    let mut addr_req = MEM_ADDRESS_REQUIREMENTS {
        LowestStartingAddress: source_group.start as *mut c_void,
        HighestEndingAddress: (source_group.end - 1) as *mut c_void,
        Alignment: 0,
    };
    let mut ext_param = MEM_EXTENDED_PARAMETER {
        Anonymous1: MEM_EXTENDED_PARAMETER_0 {
            _bitfield: MemExtendedParameterAddressRequirements as u64,
        },
        Anonymous2: MEM_EXTENDED_PARAMETER_1 {
            Pointer: (&raw mut addr_req).cast::<c_void>(),
        },
    };
    let reserved = unsafe {
        windows_sys::Win32::System::Memory::VirtualAlloc2(
            child,
            core::ptr::null_mut(),
            len,
            MEM_RESERVE | PLACEHOLDER_RESERVE,
            PAGE_NOACCESS,
            &raw mut ext_param,
            1,
        )
    };
    if reserved.is_null() {
        return Err(unsafe { GetLastError() });
    }
    if reserved as usize != source_group.start {
        unsafe {
            VirtualFreeEx(child, reserved, 0, MEM_RELEASE);
        }
        return Err(0);
    }

    let cleanup = || {
        for (segment, _) in &segments {
            unsafe {
                let _ = UnmapViewOfFile2(
                    child,
                    MEMORY_MAPPED_VIEW_ADDRESS {
                        Value: segment.start as *mut c_void,
                    },
                    0,
                );
                let _ = VirtualFreeEx(child, segment.start as *mut c_void, 0, MEM_RELEASE);
            }
        }
    };
    for (index, (segment, _)) in segments.iter().enumerate() {
        if index + 1 == segments.len() {
            break;
        }
        let ok = unsafe {
            VirtualFreeEx(
                child,
                segment.start as *mut c_void,
                segment.len(),
                MEM_RELEASE | PLACEHOLDER_PRESERVE,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            cleanup();
            return Err(err);
        }
    }

    for (segment, carry) in &segments {
        if let Some(carry) = carry {
            let Some(section) = shm_section_handle(carry.name.as_str()) else {
                cleanup();
                return Err(NO_SECTION_HANDLE);
            };
            let protections: &[u32] =
                if carry.perms.contains(MemoryRegionPermissions::COPY_ON_WRITE) {
                    &[PAGE_EXECUTE_WRITECOPY, PAGE_WRITECOPY, PAGE_READONLY]
                } else {
                    &[PAGE_EXECUTE_READWRITE, PAGE_READWRITE, PAGE_READONLY]
                };
            let mut view = 0usize;
            let mut granted = 0u32;
            for protection in protections {
                let mapped = unsafe {
                    MapViewOfFile3(
                        section as *mut c_void,
                        child,
                        segment.start as *mut c_void,
                        0,
                        segment.len(),
                        PLACEHOLDER_REPLACE,
                        *protection,
                        core::ptr::null_mut(),
                        0,
                    )
                };
                if !mapped.Value.is_null() {
                    view = mapped.Value as usize;
                    granted = *protection;
                    break;
                }
            }
            if view == 0 {
                let err = unsafe { GetLastError() };
                cleanup();
                return Err(err);
            }
            if view != segment.start {
                cleanup();
                return Err(0);
            }
            let narrowed = crate::prot_flags(carry.perms);
            if narrowed != granted {
                let mut previous = 0u32;
                unsafe {
                    VirtualProtectEx(
                        child,
                        view as *mut c_void,
                        segment.len(),
                        narrowed,
                        &raw mut previous,
                    )
                };
            }
        } else {
            let placed = unsafe {
                windows_sys::Win32::System::Memory::VirtualAlloc2(
                    child,
                    segment.start as *mut c_void,
                    segment.len(),
                    MEM_RESERVE | MEM_COMMIT | PLACEHOLDER_REPLACE,
                    PAGE_READWRITE,
                    core::ptr::null_mut(),
                    0,
                )
            };
            if placed.is_null() {
                let err = unsafe { GetLastError() };
                cleanup();
                return Err(err);
            }
            if let Some(err) = copy_pages_into(child, segment, read_source_bytes) {
                cleanup();
                return Err(err);
            }
        }
    }
    Ok(())
}

fn copy_pages_into(
    child: HANDLE,
    range: &Range<usize>,
    read_source_bytes: &mut impl FnMut(Range<usize>) -> Option<Vec<u8>>,
) -> Option<u32> {
    const PAGE_SIZE: usize = 4096;
    let mut cursor = range.start;
    while cursor < range.end {
        let page_end = (cursor + PAGE_SIZE).min(range.end);
        if let Some(bytes) = read_source_bytes(cursor..page_end)
            && !bytes.iter().all(|b| *b == 0)
        {
            let mut written = 0usize;
            let ok = unsafe {
                WriteProcessMemory(
                    child,
                    cursor as *mut c_void,
                    bytes.as_ptr().cast::<c_void>(),
                    bytes.len(),
                    &raw mut written,
                )
            };
            if ok == 0 || written != bytes.len() {
                return Some(unsafe { GetLastError() });
            }
        }
        cursor = page_end;
    }
    None
}

fn copy_one_group(
    child: HANDLE,
    source_group: &Range<usize>,
    _dest_base: usize,
    read_source_bytes: &mut impl FnMut(Range<usize>) -> Option<Vec<u8>>,
    carried_shared: &[SharedRegionCarry],
) -> GroupCopyResult {
    const PAGE_SIZE: usize = 4096;
    let len = source_group.len();
    let fail = |err: u32| GroupCopyResult {
        source_group: source_group.clone(),
        succeeded: false,
        last_error: err,
    };

    let mut shared: std::vec::Vec<SharedRegionCarry> = carried_shared
        .iter()
        .filter(|c| c.range.start < source_group.end && source_group.start < c.range.end)
        .cloned()
        .collect();
    shared.sort_by_key(|c| c.range.start);
    if !shared.is_empty() {
        match copy_one_group_with_shared(child, source_group, &shared, read_source_bytes) {
            Ok(()) => {
                return GroupCopyResult {
                    source_group: source_group.clone(),
                    succeeded: true,
                    last_error: 0,
                };
            }
            Err(err) => {
                line_util_log::error!(
                    group:? = source_group, regions:? = shared.iter().map(|c| (c.range.start, c.range.end, c.name.as_str())).collect::<std::vec::Vec<_>>(), win32_err:% = err;
                    "fork: a shared region could not be mapped into the child, so this fork loses \
                     real sharing for it -- parent and child will NOT observe each other's writes"
                );
            }
        }
    }

    let mut addr_req = MEM_ADDRESS_REQUIREMENTS {
        LowestStartingAddress: source_group.start as *mut c_void,
        HighestEndingAddress: (source_group.end - 1) as *mut c_void,
        Alignment: 0,
    };
    let mut ext_param = MEM_EXTENDED_PARAMETER {
        Anonymous1: MEM_EXTENDED_PARAMETER_0 {
            _bitfield: MemExtendedParameterAddressRequirements as u64,
        },
        Anonymous2: MEM_EXTENDED_PARAMETER_1 {
            Pointer: (&raw mut addr_req).cast::<c_void>(),
        },
    };
    let reserved = unsafe {
        windows_sys::Win32::System::Memory::VirtualAlloc2(
            child,
            core::ptr::null_mut(),
            len,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE,
            &raw mut ext_param,
            1,
        )
    };
    if reserved.is_null() {
        let err = unsafe { GetLastError() };
        return fail(err);
    }
    if reserved as usize != source_group.start {
        unsafe {
            VirtualFreeEx(child, reserved, 0, MEM_RELEASE);
        }
        return fail(0);
    }

    let mut cursor = source_group.start;
    while cursor < source_group.end {
        let page_end = (cursor + PAGE_SIZE).min(source_group.end);
        let page_range = cursor..page_end;
        let Some(bytes) = read_source_bytes(page_range.clone()) else {
            cursor = page_end;
            continue;
        };
        debug_assert_eq!(
            bytes.len(),
            page_range.len(),
            "read_source_bytes returned wrong length"
        );
        if bytes.iter().all(|b| *b == 0) {
            cursor = page_end;
            continue;
        }
        let mut written = 0usize;
        let dest = (reserved as usize + (cursor - source_group.start)) as *mut c_void;
        let ok = unsafe {
            WriteProcessMemory(
                child,
                dest,
                bytes.as_ptr().cast::<c_void>(),
                bytes.len(),
                &raw mut written,
            )
        };
        if ok == 0 || written != bytes.len() {
            let err = unsafe { GetLastError() };
            return fail(err);
        }
        cursor = page_end;
    }

    GroupCopyResult {
        source_group: source_group.clone(),
        succeeded: true,
        last_error: 0,
    }
}

pub unsafe fn wait_for_process_exit(handle: HANDLE) -> u32 {
    unsafe {
        let wait_result = WaitForSingleObject(handle, INFINITE);
        let last_error = GetLastError();
        diag_log_wait_evidence(
            "wait_for_process_exit(blocking/INFINITE)",
            handle,
            wait_result,
            last_error,
        );
        let mut exit_code: u32 = 0;
        if GetExitCodeProcess(handle, &raw mut exit_code) == 0 {
            eprintln!(
                "[process_fork] wait_for_process_exit: GetExitCodeProcess failed, GetLastError={}",
                GetLastError()
            );
        }
        exit_code
    }
}

pub unsafe fn try_wait_for_process_exit(handle: HANDLE) -> Option<u32> {
    unsafe {
        const WAIT_OBJECT_0: u32 = 0;
        let wait_result = WaitForSingleObject(handle, 0);
        if wait_result == WAIT_OBJECT_0 {
            let last_error = GetLastError();
            diag_log_wait_evidence(
                "try_wait_for_process_exit(WNOHANG poll)->WAIT_OBJECT_0",
                handle,
                wait_result,
                last_error,
            );
        }
        if wait_result != WAIT_OBJECT_0 {
            return None;
        }
        let mut exit_code: u32 = 0;
        if GetExitCodeProcess(handle, &raw mut exit_code) == 0 {
            eprintln!(
                "[process_fork] try_wait_for_process_exit: GetExitCodeProcess failed, GetLastError={}",
                GetLastError()
            );
            return Some(0);
        }
        if exit_code == STILL_ACTIVE {
            return None;
        }
        Some(exit_code)
    }
}

pub unsafe fn wait_for_thread_exit(handle: HANDLE) -> u32 {
    unsafe {
        let wait_result = WaitForSingleObject(handle, INFINITE);
        let last_error = GetLastError();
        diag_log_thread_wait_evidence(
            "wait_for_thread_exit(blocking/INFINITE)",
            handle,
            wait_result,
            last_error,
        );
        let mut exit_code: u32 = 0;
        if GetExitCodeThread(handle, &raw mut exit_code) == 0 {
            eprintln!(
                "[process_fork] wait_for_thread_exit: GetExitCodeThread failed, GetLastError={}",
                GetLastError()
            );
        }
        exit_code
    }
}

pub unsafe fn try_wait_for_thread_exit(handle: HANDLE) -> Option<u32> {
    unsafe {
        const WAIT_OBJECT_0: u32 = 0;
        let wait_result = WaitForSingleObject(handle, 0);
        if wait_result == WAIT_OBJECT_0 {
            let last_error = GetLastError();
            diag_log_thread_wait_evidence(
                "try_wait_for_thread_exit(WNOHANG poll)->WAIT_OBJECT_0",
                handle,
                wait_result,
                last_error,
            );
        }
        if wait_result != WAIT_OBJECT_0 {
            return None;
        }
        let mut exit_code: u32 = 0;
        if GetExitCodeThread(handle, &raw mut exit_code) == 0 {
            eprintln!(
                "[process_fork] try_wait_for_thread_exit: GetExitCodeThread failed, GetLastError={}",
                GetLastError()
            );
            return Some(0);
        }
        if exit_code == STILL_ACTIVE {
            return None;
        }
        Some(exit_code)
    }
}

pub const WAIT4_PROBE_CHILD_ENV_VAR: &str = "LINE_INTERNAL_WAIT4_PROBE_CHILD";

pub const WAIT4_PROBE_EXIT_CODE_ENV_VAR: &str = "LINE_INTERNAL_WAIT4_PROBE_EXIT_CODE";

const FAULT_WATCHDOG_CHILD_ENV_VAR: &str = "LINE_INTERNAL_FAULT_WATCHDOG_CHILD";

const WATCHDOG_TARGET_PID_ENV_VAR: &str = "LINE_INTERNAL_FAULT_WATCHDOG_TARGET_PID";

#[must_use]
pub fn is_fault_watchdog_child() -> bool {
    std::env::var_os(FAULT_WATCHDOG_CHILD_ENV_VAR).is_some()
}

static GUEST_STARTED_EVENT: core::sync::atomic::AtomicIsize =
    core::sync::atomic::AtomicIsize::new(0);

fn guest_started_event_name(target_pid: u32) -> Vec<u16> {
    let mut name: Vec<u16> = format!(r"Local\line-guest-started-{target_pid}")
        .encode_utf16()
        .collect();
    name.push(0);
    name
}

static FAULT_ARMED_EVENT: core::sync::atomic::AtomicIsize = core::sync::atomic::AtomicIsize::new(0);

fn fault_armed_event_name(target_pid: u32) -> Vec<u16> {
    let mut name: Vec<u16> = format!(r"Local\line-fault-armed-{target_pid}")
        .encode_utf16()
        .collect();
    name.push(0);
    name
}

pub fn mark_fault_terminate_armed() {
    let handle = FAULT_ARMED_EVENT.load(core::sync::atomic::Ordering::Acquire);
    if handle != 0 {
        unsafe { windows_sys::Win32::System::Threading::SetEvent(handle as HANDLE) };
    }
}

pub fn mark_guest_started() {
    let handle = GUEST_STARTED_EVENT.load(core::sync::atomic::Ordering::Acquire);
    if handle != 0 {
        unsafe { windows_sys::Win32::System::Threading::SetEvent(handle as HANDLE) };
    }
}

pub fn spawn_external_fault_watchdog() {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let mut exe_wide: Vec<u16> = exe
        .as_os_str()
        .encode_wide_for_windows()
        .chain(std::iter::once(0))
        .collect();

    let parent_pid = std::process::id();
    let started_name = guest_started_event_name(parent_pid);
    let started_event = unsafe {
        windows_sys::Win32::System::Threading::CreateEventW(
            core::ptr::null(),
            1,
            0,
            started_name.as_ptr(),
        )
    };
    if !started_event.is_null() {
        GUEST_STARTED_EVENT.store(
            started_event as isize,
            core::sync::atomic::Ordering::Release,
        );
    }
    let armed_name = fault_armed_event_name(parent_pid);
    let armed_event = unsafe {
        windows_sys::Win32::System::Threading::CreateEventW(
            core::ptr::null(),
            1,
            0,
            armed_name.as_ptr(),
        )
    };
    if !armed_event.is_null() {
        FAULT_ARMED_EVENT.store(armed_event as isize, core::sync::atomic::Ordering::Release);
    }
    unsafe {
        std::env::set_var(FAULT_WATCHDOG_CHILD_ENV_VAR, "1");
        std::env::set_var(WATCHDOG_TARGET_PID_ENV_VAR, parent_pid.to_string());
    }
    let mut startup_info: STARTUPINFOW = unsafe { core::mem::zeroed() };
    startup_info.cb =
        u32::try_from(core::mem::size_of::<STARTUPINFOW>()).expect("STARTUPINFOW fits in u32");
    let mut process_info: PROCESS_INFORMATION = unsafe { core::mem::zeroed() };
    let ok = unsafe {
        CreateProcessW(
            core::ptr::null(),
            exe_wide.as_mut_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            0,
            CREATE_NO_WINDOW,
            core::ptr::null(),
            core::ptr::null(),
            &raw const startup_info,
            &raw mut process_info,
        )
    };
    unsafe {
        std::env::remove_var(FAULT_WATCHDOG_CHILD_ENV_VAR);
        std::env::remove_var(WATCHDOG_TARGET_PID_ENV_VAR);
    }
    if ok == 0 {
        return;
    }
    unsafe {
        CloseHandle(process_info.hProcess);
        CloseHandle(process_info.hThread);
    }
}

pub fn run_external_fault_watchdog_child() -> ! {
    const PROCESS_TERMINATE: u32 = 0x0001;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    fn process_cpu_time_100ns(handle: HANDLE) -> Option<u64> {
        let mut creation = windows_sys::Win32::Foundation::FILETIME::default();
        let mut exit = windows_sys::Win32::Foundation::FILETIME::default();
        let mut kernel = windows_sys::Win32::Foundation::FILETIME::default();
        let mut user = windows_sys::Win32::Foundation::FILETIME::default();
        let ok = unsafe {
            windows_sys::Win32::System::Threading::GetProcessTimes(
                handle,
                &raw mut creation,
                &raw mut exit,
                &raw mut kernel,
                &raw mut user,
            )
        };
        if ok == 0 {
            return None;
        }
        let as_u64 = |ft: windows_sys::Win32::Foundation::FILETIME| -> u64 {
            (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
        };
        Some(as_u64(kernel) + as_u64(user))
    }
    const POLL_INTERVAL: core::time::Duration = core::time::Duration::from_millis(500);
    const EXTERNAL_GRACE_PERIOD: core::time::Duration = core::time::Duration::from_secs(15);
    let target_pid: u32 = std::env::var(WATCHDOG_TARGET_PID_ENV_VAR)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if target_pid == 0 {
        std::process::exit(0);
    }
    let access = PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION;
    let handle =
        unsafe { windows_sys::Win32::System::Threading::OpenProcess(access, 0, target_pid) };
    if handle.is_null() {
        std::process::exit(0);
    }

    let grace_ticks = u32::try_from(EXTERNAL_GRACE_PERIOD.as_millis() / POLL_INTERVAL.as_millis())
        .expect("grace period fits in a u32 tick count");
    let mut stalled_ticks: u32 = 0;
    let mut cpu_time_at_stall_start: Option<u64> = None;
    let started_name = guest_started_event_name(target_pid);
    let started_event = unsafe {
        windows_sys::Win32::System::Threading::OpenEventW(0x0010_0000, 0, started_name.as_ptr())
    };
    let armed_name = fault_armed_event_name(target_pid);
    let armed_event = unsafe {
        windows_sys::Win32::System::Threading::OpenEventW(0x0010_0000, 0, armed_name.as_ptr())
    };
    if armed_event.is_null() {
        eprintln!(
            "[diag-external-watchdog-disarmed] target_pid={target_pid} arm={} -- not supervising",
            "unobservable(open_failed)"
        );
        unsafe { CloseHandle(handle) };
        std::process::exit(0);
    }
    loop {
        const MEANINGFUL_CPU_DELTA_100NS: u64 = 100_000;
        std::thread::sleep(POLL_INTERVAL);
        let arm_signalled =
            unsafe { windows_sys::Win32::System::Threading::WaitForSingleObject(armed_event, 0) }
                == 0;
        if !arm_signalled {
            let mut code: u32 = STILL_ACTIVE;
            if unsafe { GetExitCodeProcess(handle, &raw mut code) } == 0 || code != STILL_ACTIVE {
                unsafe { CloseHandle(handle) };
                std::process::exit(0);
            }
            stalled_ticks = 0;
            cpu_time_at_stall_start = None;
            continue;
        }
        if !started_event.is_null()
            && unsafe {
                windows_sys::Win32::System::Threading::WaitForSingleObject(started_event, 0)
            } != 0
        {
            let mut code: u32 = STILL_ACTIVE;
            if unsafe { GetExitCodeProcess(handle, &raw mut code) } == 0 || code != STILL_ACTIVE {
                unsafe { CloseHandle(handle) };
                std::process::exit(0);
            }
            stalled_ticks = 0;
            cpu_time_at_stall_start = None;
            continue;
        }
        let mut exit_code: u32 = STILL_ACTIVE;
        let alive = unsafe { GetExitCodeProcess(handle, &raw mut exit_code) } != 0
            && exit_code == STILL_ACTIVE;
        if !alive {
            unsafe { CloseHandle(handle) };
            std::process::exit(0);
        }
        let cpu_now = process_cpu_time_100ns(handle);
        if stalled_ticks == 0 {
            cpu_time_at_stall_start = cpu_now;
        }
        let made_progress = match (cpu_time_at_stall_start, cpu_now) {
            (Some(before), Some(after)) => {
                after.saturating_sub(before) > MEANINGFUL_CPU_DELTA_100NS
            }
            _ => false,
        };
        if made_progress {
            stalled_ticks = 0;
            cpu_time_at_stall_start = cpu_now;
            continue;
        }
        stalled_ticks += 1;
        if stalled_ticks < grace_ticks {
            continue;
        }
        eprintln!(
            "[diag-external-watchdog-terminate] target_pid={target_pid} stalled_ticks={stalled_ticks}"
        );
        unsafe {
            TerminateProcess(handle, 1);
            CloseHandle(handle);
        }
        std::process::exit(0);
    }
}
