use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::Line;
use crate::sync::{RawSyncPrimitivesProvider, RwLock};

use super::backend::{
    Backend, BackendHandles, DirHandle, FileHandle, PermissionCheck, Permissioned, SeekBehavior,
    WalkOutcome, WalkStopReason, WalkingDirHandle,
};
use super::errors::{
    ChmodError, ChownError, FileStatusError, MkdirError, OpenError, PathError, ReadDirError,
    ReadError, RmdirError, SetTimesError, TruncateError, UnlinkError, WalkError, WriteError,
};
use super::inode_allocator::InodeAllocator;
use super::{DirEntry, FileStatus, FileType, Mode, NodeInfo, OFlags, Timestamp, UserInfo};

type FdLister = alloc::sync::Arc<dyn Fn() -> Vec<(i32, String)> + Send + Sync>;

#[derive(Clone, Default)]
pub struct ProcSelfInfo {
    pub exe_path: String,
    pub cmdline: Vec<u8>,
    pub environ: Vec<u8>,
    pub pid: i32,
    pub comm: String,
    pub ppid: i32,
    pub auxv: Vec<u8>,
    pub maps: Option<alloc::sync::Arc<dyn Fn() -> Vec<u8> + Send + Sync>>,
    pub tids: Option<alloc::sync::Arc<dyn Fn() -> Vec<i32> + Send + Sync>>,
    pub fds: Option<FdLister>,
    pub statm: Option<alloc::sync::Arc<dyn Fn() -> Vec<u8> + Send + Sync>>,
    pub no_new_privs: bool,
    pub seccomp_mode: u8,
}

pub const FAKE_BOOT_UPTIME_SECS: u64 = 3600;

fn stat_ppid(info: &ProcSelfInfo) -> i32 {
    if info.pid == 1 {
        0
    } else if info.ppid > 0 {
        info.ppid
    } else {
        1
    }
}

fn format_stat(info: &ProcSelfInfo) -> Vec<u8> {
    let ppid = stat_ppid(info);
    let start_ticks = FAKE_BOOT_UPTIME_SECS.saturating_sub(5) * 100;
    format!(
        "{pid} ({comm}) R {ppid} {pid} {pid} 0 -1 4194560 100 0 0 0 50 20 0 0 20 0 1 0 {start_ticks}          1073741824 20000 18446744073709551615 4194304 4194305 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0          4194304 4194305 4194305 0 0 0 0 0
",
        pid = info.pid,
        comm = info.comm,
    )
    .into_bytes()
}

fn format_status(info: &ProcSelfInfo) -> Vec<u8> {
    format!(
        "Name:\t{}\nState:\tR (running)\nTgid:\t{}\nPid:\t{}\nPPid:\t{}\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nThreads:\t1\nNoNewPrivs:\t{}\nSeccomp:\t{}\n",
        info.comm,
        info.pid,
        info.pid,
        stat_ppid(info),
        u8::from(info.no_new_privs),
        info.seccomp_mode
    )
    .into_bytes()
}

fn format_statm(info: &ProcSelfInfo) -> Vec<u8> {
    info.statm
        .as_ref()
        .map_or_else(|| b"0 0 0 0 0 0 0\n".to_vec(), |f| f())
}

#[cfg(target_arch = "x86_64")]
fn cpu_flags() -> String {
    use core::arch::x86_64::{__cpuid, __cpuid_count};
    let mut out: Vec<&str> = Vec::new();
    let mut add = |reg: u32, table: &[(u32, &'static str)]| {
        for &(bit, name) in table {
            if reg & (1 << bit) != 0 {
                out.push(name);
            }
        }
    };
    let (l1, l7, e1) = (__cpuid(1), __cpuid_count(7, 0), __cpuid(0x8000_0001));
    add(
        l1.edx,
        &[
            (0, "fpu"),
            (1, "vme"),
            (2, "de"),
            (3, "pse"),
            (4, "tsc"),
            (5, "msr"),
            (6, "pae"),
            (7, "mce"),
            (8, "cx8"),
            (9, "apic"),
            (11, "sep"),
            (12, "mtrr"),
            (13, "pge"),
            (14, "mca"),
            (15, "cmov"),
            (16, "pat"),
            (17, "pse36"),
            (19, "clflush"),
            (23, "mmx"),
            (24, "fxsr"),
            (25, "sse"),
            (26, "sse2"),
            (28, "ht"),
        ],
    );
    add(
        e1.edx,
        &[
            (11, "syscall"),
            (20, "nx"),
            (26, "pdpe1gb"),
            (27, "rdtscp"),
            (29, "lm"),
        ],
    );
    add(
        l1.ecx,
        &[
            (0, "pni"),
            (1, "pclmulqdq"),
            (9, "ssse3"),
            (12, "fma"),
            (13, "cx16"),
            (17, "pcid"),
            (19, "sse4_1"),
            (20, "sse4_2"),
            (21, "x2apic"),
            (22, "movbe"),
            (23, "popcnt"),
            (25, "aes"),
            (26, "xsave"),
            (28, "avx"),
            (29, "f16c"),
            (30, "rdrand"),
        ],
    );
    add(e1.ecx, &[(0, "lahf_lm"), (5, "abm")]);
    add(
        l7.ebx,
        &[
            (3, "bmi1"),
            (5, "avx2"),
            (8, "bmi2"),
            (9, "erms"),
            (16, "avx512f"),
            (18, "rdseed"),
            (19, "adx"),
            (29, "sha_ni"),
        ],
    );
    out.extend(["constant_tsc", "nopl", "cpuid", "hypervisor"]);
    out.join(" ")
}

#[cfg(not(target_arch = "x86_64"))]
fn cpu_flags() -> String {
    String::new()
}

fn format_cpuinfo(cpu_count: usize) -> Vec<u8> {
    use core::fmt::Write as _;
    let flags = cpu_flags();
    let mut s = String::new();
    for i in 0..cpu_count.max(1) {
        let _ = write!(
            s,
            "processor\t: {i}\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t: 158\nmodel name\t: Line Virtual CPU\nstepping\t: 0\ncpu MHz\t: 2000.000\ncache size\t: 8192 KB\nphysical id\t: 0\nsiblings\t: {cpu_count}\ncore id\t: {i}\ncpu cores\t: {cpu_count}\nfpu\t: yes\nflags\t: {flags}\nbogomips\t: 4000.00\nclflush size\t: 64\ncache_alignment\t: 64\naddress sizes\t: 46 bits physical, 48 bits virtual\n\n"
        );
    }
    s.into_bytes()
}

fn format_meminfo(mem_total_kb: u64, mem_avail_kb: u64) -> Vec<u8> {
    let free = mem_avail_kb.min(mem_total_kb);
    format!(
        "MemTotal:\t{mem_total_kb} kB\nMemFree:\t{free} kB\nMemAvailable:\t{free} kB\nBuffers:\t0 kB\nCached:\t0 kB\nSwapCached:\t0 kB\nSwapTotal:\t0 kB\nSwapFree:\t0 kB\n"
    )
    .into_bytes()
}

fn format_mounts() -> Vec<u8> {
    b"rootfs / rootfs rw 0 0\n".to_vec()
}

fn format_filesystems() -> Vec<u8> {
    b"nodev	rootfs
nodev	proc
nodev	sysfs
nodev	devtmpfs
nodev	tmpfs
nodev	devpts
"
    .to_vec()
}

fn format_stat_global(cpu_count: usize, boot_unix_secs: u64) -> Vec<u8> {
    use core::fmt::Write as _;
    let mut out = String::from(
        "cpu  0 0 0 0 0 0 0 0 0 0
",
    );
    for cpu in 0..cpu_count {
        let _ = writeln!(out, "cpu{cpu} 0 0 0 0 0 0 0 0 0 0");
    }
    let _ = write!(
        out,
        "intr 0
ctxt 0
btime {boot_unix_secs}
processes 0
procs_running 1
procs_blocked 0
"
    );
    out.into_bytes()
}

fn format_kernel_cmdline() -> Vec<u8> {
    b"BOOT_IMAGE=/line root=/dev/root rw
"
    .to_vec()
}

fn format_mountinfo() -> Vec<u8> {
    b"1 0 0:1 / / rw - rootfs rootfs rw\n".to_vec()
}

fn format_oom_score_adj() -> Vec<u8> {
    Vec::from(
        &b"0
"[..],
    )
}

fn format_cgroup() -> Vec<u8> {
    Vec::from(
        &b"0::/
"[..],
    )
}

fn format_uptime(uptime_secs: u64) -> Vec<u8> {
    format!("{uptime_secs}.00 {uptime_secs}.00\n").into_bytes()
}

static PID_KNOWN_FN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

pub fn set_pid_known_fn(f: fn(i32) -> bool) {
    PID_KNOWN_FN.store(f as usize, core::sync::atomic::Ordering::Relaxed);
}

fn pid_known(pid: i32) -> bool {
    let raw = PID_KNOWN_FN.load(core::sync::atomic::Ordering::Relaxed);
    if raw == 0 {
        return false;
    }
    let f: fn(i32) -> bool = unsafe { core::mem::transmute(raw) };
    f(pid)
}

static PID_LENIENT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn set_pid_lenient(on: bool) {
    PID_LENIENT.store(on, core::sync::atomic::Ordering::Relaxed);
}

fn pid_lenient(pid: i32) -> bool {
    pid > 0 && PID_LENIENT.load(core::sync::atomic::Ordering::Relaxed)
}

static PID_LIST_FN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

pub struct PidIdentity {
    pub ppid: i32,
    pub comm: String,
    pub cmdline: Vec<u8>,
}

static PID_IDENTITY_FN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

pub fn set_pid_list_fn(f: fn() -> Vec<i32>) {
    PID_LIST_FN.store(f as usize, core::sync::atomic::Ordering::Relaxed);
}

pub fn set_pid_identity_fn(f: fn(i32) -> Option<PidIdentity>) {
    PID_IDENTITY_FN.store(f as usize, core::sync::atomic::Ordering::Relaxed);
}

fn pid_list() -> Vec<i32> {
    let raw = PID_LIST_FN.load(core::sync::atomic::Ordering::Relaxed);
    if raw == 0 {
        return Vec::new();
    }
    let f: fn() -> Vec<i32> = unsafe { core::mem::transmute(raw) };
    let mut pids = f();
    pids.truncate(MAX_SHARED_PIDS);
    pids
}

fn pid_identity(pid: i32) -> Option<PidIdentity> {
    let raw = PID_IDENTITY_FN.load(core::sync::atomic::Ordering::Relaxed);
    if raw == 0 {
        return None;
    }
    let f: fn(i32) -> Option<PidIdentity> = unsafe { core::mem::transmute(raw) };
    f(pid)
}

const MAX_SHARED_PIDS: usize = 4096;

pub struct Procfs<Platform>
where
    Platform: RawSyncPrimitivesProvider + crate::platform::ThreadProvider + 'static,
{
    #[allow(clippy::used_underscore_binding)]
    _line: Line<Platform>,
    root_inode: NodeInfo,
    _alloc: InodeAllocator,
    cpu_count: usize,
    mem_total_kb: u64,
    mem_avail_kb: u64,
    boot_uptime_secs: u64,
    boot_unix_secs: u64,
    proc_self_info: alloc::sync::Arc<RwLock<Platform, ProcSelfTable>>,
}

impl<Platform> Procfs<Platform>
where
    Platform: RawSyncPrimitivesProvider + crate::platform::ThreadProvider + 'static,
{
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        line: &Line<Platform>,
        allocator: InodeAllocator,
        cpu_count: usize,
        mem_total_kb: u64,
        mem_avail_kb: u64,
        boot_uptime_secs: u64,
        boot_unix_secs: u64,
        proc_self_info: alloc::sync::Arc<RwLock<Platform, ProcSelfTable>>,
    ) -> Self {
        let root_inode = allocator.next();
        Self {
            _line: line.clone(),
            root_inode,
            _alloc: allocator,
            cpu_count,
            mem_total_kb,
            mem_avail_kb,
            boot_uptime_secs,
            boot_unix_secs,
            proc_self_info,
        }
    }

    #[allow(clippy::used_underscore_binding)]
    fn caller_pid(&self) -> Option<i32> {
        crate::platform::ThreadProvider::current_guest_pid(self._line.x.platform)
    }

    fn pid_resolvable(&self, pid: i32) -> bool {
        if self.proc_self_info.read().get(pid).is_some() {
            return true;
        }
        self.caller_pid() == Some(pid) || pid_known(pid) || pid_lenient(pid)
    }

    fn pid_info(&self, pid: i32) -> Option<ProcSelfInfo> {
        if let Some(info) = self.proc_self_info.read().get(pid).cloned() {
            return Some(info);
        }
        if self.caller_pid() != Some(pid) && !pid_known(pid) && !pid_lenient(pid) {
            return None;
        }
        let mut info = ProcSelfInfo {
            pid,
            ..ProcSelfInfo::default()
        };
        if let Some(identity) = pid_identity(pid) {
            info.ppid = identity.ppid;
            info.comm = identity.comm;
            info.cmdline = identity.cmdline;
        }
        Some(info)
    }

    fn task_ids(&self, pid: i32) -> Vec<i32> {
        let tids = self
            .proc_self_info
            .read()
            .thread_ids(pid)
            .unwrap_or_default();
        if tids.is_empty() {
            alloc::vec![pid]
        } else {
            tids
        }
    }
    #[allow(clippy::unused_self)]
    fn write_id_map_file(
        &self,
        id_map: crate::fs::ident::IdMapFile,
        buf: &[u8],
    ) -> Result<usize, WriteError> {
        crate::fs::ident::write_id_map_file(id_map, buf)
            .map(|()| buf.len())
            .map_err(|errno| match errno {
                1 | 13 if crate::fs::ident::id_map_linux_semantics() => {
                    WriteError::PermissionDenied
                }
                1 | 13 => WriteError::NotForWriting,
                _ => WriteError::Io,
            })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcfsDirHandle {
    Root,
    Pid(i32),
    PidTask(i32),
    PidFd(i32),
}

fn parse_pid_component(s: &str) -> Option<i32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<i32>().ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcfsEntry {
    CpuInfo,
    MemInfo,
    Mounts,
    Uptime,
    Filesystems,
    Stat,
    Cmdline,
}

impl ProcfsEntry {
    const ALL: &'static [(&'static str, ProcfsEntry)] = &[
        ("cpuinfo", ProcfsEntry::CpuInfo),
        ("meminfo", ProcfsEntry::MemInfo),
        ("mounts", ProcfsEntry::Mounts),
        ("uptime", ProcfsEntry::Uptime),
        ("filesystems", ProcfsEntry::Filesystems),
        ("stat", ProcfsEntry::Stat),
        ("cmdline", ProcfsEntry::Cmdline),
    ];

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().find(|(n, _)| *n == name).map(|(_, e)| *e)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcPidEntry {
    Stat,
    Status,
    Cmdline,
    Comm,
    OomScoreAdj,
    OomAdj,
    Environ,
    Statm,
    UidMap,
    GidMap,
    Setgroups,
}

impl ProcPidEntry {
    const ALL: &'static [(&'static str, ProcPidEntry)] = &[
        ("stat", ProcPidEntry::Stat),
        ("status", ProcPidEntry::Status),
        ("cmdline", ProcPidEntry::Cmdline),
        ("comm", ProcPidEntry::Comm),
        ("oom_score_adj", ProcPidEntry::OomScoreAdj),
        ("oom_adj", ProcPidEntry::OomAdj),
        ("environ", ProcPidEntry::Environ),
        ("statm", ProcPidEntry::Statm),
        ("uid_map", ProcPidEntry::UidMap),
        ("gid_map", ProcPidEntry::GidMap),
        ("setgroups", ProcPidEntry::Setgroups),
    ];

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().find(|(n, _)| *n == name).map(|(_, e)| *e)
    }

    fn as_id_map_file(self) -> Option<crate::fs::ident::IdMapFile> {
        match self {
            Self::UidMap => Some(crate::fs::ident::IdMapFile::UidMap),
            Self::GidMap => Some(crate::fs::ident::IdMapFile::GidMap),
            Self::Setgroups => Some(crate::fs::ident::IdMapFile::Setgroups),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcfsFileKind {
    Global(ProcfsEntry),
    Pid(i32, ProcPidEntry),
}

const PROCFS_CPUINFO_NODE_INFO: NodeInfo = NodeInfo {
    dev: 6,
    ino: 1,
    rdev: None,
};
const PROCFS_MEMINFO_NODE_INFO: NodeInfo = NodeInfo {
    dev: 6,
    ino: 2,
    rdev: None,
};
const PROCFS_MOUNTS_NODE_INFO: NodeInfo = NodeInfo {
    dev: 6,
    ino: 3,
    rdev: None,
};
const PROCFS_UPTIME_NODE_INFO: NodeInfo = NodeInfo {
    dev: 6,
    ino: 4,
    rdev: None,
};
const PROCFS_FILESYSTEMS_NODE_INFO: NodeInfo = NodeInfo {
    dev: 6,
    ino: 5,
    rdev: None,
};
const PROCFS_STAT_NODE_INFO: NodeInfo = NodeInfo {
    dev: 6,
    ino: 6,
    rdev: None,
};
const PROCFS_CMDLINE_NODE_INFO: NodeInfo = NodeInfo {
    dev: 6,
    ino: 7,
    rdev: None,
};

#[derive(Debug, Clone)]
pub struct ProcfsFileHandle {
    kind: ProcfsFileKind,
    content: Vec<u8>,
}

impl<Platform> super::backend::private::Sealed for Procfs<Platform> where
    Platform: RawSyncPrimitivesProvider + crate::platform::ThreadProvider + 'static
{
}

impl<Platform> BackendHandles for Procfs<Platform>
where
    Platform: RawSyncPrimitivesProvider + crate::platform::ThreadProvider + 'static,
{
    type WalkingDirHandle<'a> = ProcfsDirHandle;
    type FileHandle = ProcfsFileHandle;
    type DirHandle = ProcfsDirHandle;
}

impl<Platform> Backend for Procfs<Platform>
where
    Platform: RawSyncPrimitivesProvider + crate::platform::ThreadProvider + 'static,
{
    fn root(&self) -> WalkingDirHandle<'_> {
        WalkingDirHandle::from_typed::<Self>(ProcfsDirHandle::Root)
    }

    fn walk_directories<'a>(
        &'a self,
        from: WalkingDirHandle<'a>,
        components: &[&str],
    ) -> Result<WalkOutcome<WalkingDirHandle<'a>>, WalkError> {
        let mut current = from.into_typed::<Self>();
        let mut walked = Vec::with_capacity(components.len());
        for &component in components {
            match current {
                ProcfsDirHandle::Pid(pid) if component == "fd" => {
                    walked.push(super::backend::WalkedComponent {
                        permissions: PermissionCheck::ByBackend,
                    });
                    current = ProcfsDirHandle::PidFd(pid);
                    continue;
                }
                ProcfsDirHandle::Pid(pid) if component == "task" => {
                    walked.push(super::backend::WalkedComponent {
                        permissions: PermissionCheck::ByBackend,
                    });
                    current = ProcfsDirHandle::PidTask(pid);
                    continue;
                }
                ProcfsDirHandle::PidTask(pid) => {
                    let known = parse_pid_component(component)
                        .is_some_and(|tid| self.task_ids(pid).contains(&tid))
                        || parse_pid_component(component)
                            .is_some_and(|tid| tid > 0 && pid_lenient(pid));
                    if !known {
                        return Err(WalkError::PathError(PathError::NoSuchFileOrDirectory));
                    }
                    walked.push(super::backend::WalkedComponent {
                        permissions: PermissionCheck::ByBackend,
                    });
                    current = ProcfsDirHandle::Pid(pid);
                    continue;
                }
                _ => {}
            }
            if current != ProcfsDirHandle::Root {
                return Ok(WalkOutcome {
                    components: walked,
                    last: WalkingDirHandle::from_typed::<Self>(current),
                    stop_reason: WalkStopReason::StoppedAtNonDirectory,
                });
            }
            if let Some(pid) = parse_pid_component(component)
                && self.pid_resolvable(pid)
            {
                walked.push(super::backend::WalkedComponent {
                    permissions: PermissionCheck::ByBackend,
                });
                current = ProcfsDirHandle::Pid(pid);
                continue;
            }
            if ProcfsEntry::from_name(component).is_none() {
                return Err(WalkError::PathError(PathError::NoSuchFileOrDirectory));
            }
            return Ok(WalkOutcome {
                components: walked,
                last: WalkingDirHandle::from_typed::<Self>(current),
                stop_reason: WalkStopReason::StoppedAtNonDirectory,
            });
        }
        Ok(WalkOutcome {
            components: walked,
            last: WalkingDirHandle::from_typed::<Self>(current),
            stop_reason: WalkStopReason::CompleteDirectory,
        })
    }

    fn owned_dir_at(
        &self,
        dir: WalkingDirHandle<'_>,
        _flags: OFlags,
    ) -> Result<DirHandle, OpenError> {
        Ok(DirHandle::from_typed::<Self>(dir.into_typed::<Self>()))
    }

    fn walking_dir_at<'a>(&'a self, dir: &DirHandle) -> Option<WalkingDirHandle<'a>> {
        Some(WalkingDirHandle::from_typed::<Self>(
            *dir.get_typed::<Self>(),
        ))
    }

    fn open_file_at(
        &self,
        dir: WalkingDirHandle<'_>,
        name: &str,
        flags: OFlags,
    ) -> Result<Permissioned<FileHandle>, OpenError> {
        let dir = dir.into_typed::<Self>();
        if flags.contains(OFlags::DIRECTORY) {
            return Err(OpenError::PathError(PathError::ComponentNotADirectory));
        }
        let (kind, content) = match dir {
            ProcfsDirHandle::PidFd(_) | ProcfsDirHandle::PidTask(_) => {
                return Err(OpenError::PathError(PathError::NoSuchFileOrDirectory));
            }
            ProcfsDirHandle::Root => {
                let entry = ProcfsEntry::from_name(name)
                    .ok_or(OpenError::PathError(PathError::NoSuchFileOrDirectory))?;
                let content = match entry {
                    ProcfsEntry::CpuInfo => format_cpuinfo(self.cpu_count),
                    ProcfsEntry::MemInfo => format_meminfo(self.mem_total_kb, self.mem_avail_kb),
                    ProcfsEntry::Mounts => format_mounts(),
                    ProcfsEntry::Uptime => format_uptime(self.boot_uptime_secs),
                    ProcfsEntry::Filesystems => format_filesystems(),
                    ProcfsEntry::Stat => format_stat_global(self.cpu_count, self.boot_unix_secs),
                    ProcfsEntry::Cmdline => format_kernel_cmdline(),
                };
                (ProcfsFileKind::Global(entry), content)
            }
            ProcfsDirHandle::Pid(pid) => {
                let entry = ProcPidEntry::from_name(name)
                    .ok_or(OpenError::PathError(PathError::NoSuchFileOrDirectory))?;
                if let Some(id_map) = entry.as_id_map_file() {
                    if !crate::fs::ident::id_map_linux_semantics() || self.caller_pid() != Some(pid)
                    {
                        return Err(OpenError::PathError(PathError::NoSuchFileOrDirectory));
                    }
                    return Ok(Permissioned {
                        item: FileHandle::from_typed::<Self>(ProcfsFileHandle {
                            kind: ProcfsFileKind::Pid(pid, entry),
                            content: crate::fs::ident::read_id_map_file(id_map),
                        }),
                        permissions: PermissionCheck::ByBackend,
                    });
                }
                let info = self
                    .pid_info(pid)
                    .ok_or(OpenError::PathError(PathError::NoSuchFileOrDirectory))?;
                let content = match entry {
                    ProcPidEntry::Stat => format_stat(&info),
                    ProcPidEntry::Status => format_status(&info),
                    ProcPidEntry::Cmdline => info.cmdline.clone(),
                    ProcPidEntry::Comm => format!("{}\n", info.comm).into_bytes(),
                    ProcPidEntry::OomScoreAdj | ProcPidEntry::OomAdj => b"0\n".to_vec(),
                    ProcPidEntry::Environ => info.environ.clone(),
                    ProcPidEntry::Statm => format_statm(&info),
                    ProcPidEntry::UidMap | ProcPidEntry::GidMap | ProcPidEntry::Setgroups => {
                        return Err(OpenError::PathError(PathError::NoSuchFileOrDirectory));
                    }
                };
                (ProcfsFileKind::Pid(pid, entry), content)
            }
        };
        Ok(Permissioned {
            item: FileHandle::from_typed::<Self>(ProcfsFileHandle { kind, content }),
            permissions: PermissionCheck::ByBackend,
        })
    }

    fn read_link_at(
        &self,
        dir: WalkingDirHandle<'_>,
        name: &str,
    ) -> Result<Option<String>, OpenError> {
        let ProcfsDirHandle::PidFd(pid) = dir.into_typed::<Self>() else {
            return Ok(None);
        };
        let fd: i32 = name
            .parse()
            .map_err(|_| OpenError::PathError(PathError::NoSuchFileOrDirectory))?;
        self.proc_self_info
            .read()
            .get(pid)
            .and_then(|info| info.fds.clone())
            .map(|f| f())
            .and_then(|l| l.into_iter().find(|(n, _)| *n == fd))
            .map(|(_, target)| Some(target))
            .ok_or(OpenError::PathError(PathError::NoSuchFileOrDirectory))
    }

    fn list_dir_at(&self, handle: DirHandle) -> Result<Vec<DirEntry>, ReadDirError> {
        let handle = handle.into_typed::<Self>();
        match handle {
            ProcfsDirHandle::Root => {
                let mut pids = pid_list();
                pids.extend(self.proc_self_info.read().pids());
                pids.sort_unstable();
                pids.dedup();
                let mut entries: Vec<DirEntry> = ProcfsEntry::ALL
                    .iter()
                    .map(|(n, _)| DirEntry {
                        name: String::from(*n),
                        file_type: FileType::RegularFile,
                        ino_info: None,
                    })
                    .collect();
                entries.extend(pids.into_iter().map(|pid| DirEntry {
                    name: format!("{pid}"),
                    file_type: FileType::Directory,
                    ino_info: None,
                }));
                Ok(entries)
            }
            ProcfsDirHandle::Pid(pid) => {
                let mut entries: Vec<DirEntry> = ProcPidEntry::ALL
                    .iter()
                    .filter(|(_, e)| {
                        e.as_id_map_file().is_none()
                            || (crate::fs::ident::id_map_linux_semantics()
                                && self.caller_pid() == Some(pid))
                    })
                    .map(|(n, _)| DirEntry {
                        name: String::from(*n),
                        file_type: FileType::RegularFile,
                        ino_info: None,
                    })
                    .collect();
                for dir in ["task", "fd"] {
                    entries.push(DirEntry {
                        name: String::from(dir),
                        file_type: FileType::Directory,
                        ino_info: None,
                    });
                }
                Ok(entries)
            }
            ProcfsDirHandle::PidFd(pid) => Ok(self
                .proc_self_info
                .read()
                .get(pid)
                .and_then(|info| info.fds.clone())
                .map(|f| f())
                .unwrap_or_default()
                .into_iter()
                .map(|(fd, _)| DirEntry {
                    name: format!("{fd}"),
                    file_type: FileType::Symlink,
                    ino_info: None,
                })
                .collect()),
            ProcfsDirHandle::PidTask(pid) => Ok(self
                .task_ids(pid)
                .into_iter()
                .map(|tid| DirEntry {
                    name: format!("{tid}"),
                    file_type: FileType::Directory,
                    ino_info: None,
                })
                .collect()),
        }
    }

    fn read(&self, h: &FileHandle, buf: &mut [u8], offset: usize) -> Result<usize, ReadError> {
        let h = h.get_typed::<Self>();
        let content = &h.content;
        if offset >= content.len() {
            return Ok(0);
        }
        let remaining = &content[offset..];
        let n = remaining.len().min(buf.len());
        buf[..n].copy_from_slice(&remaining[..n]);
        Ok(n)
    }

    fn write(&self, h: &FileHandle, buf: &[u8], _offset: usize) -> Result<usize, WriteError> {
        let handle = h.get_typed::<Self>();
        match handle.kind {
            ProcfsFileKind::Pid(_, ProcPidEntry::OomScoreAdj | ProcPidEntry::OomAdj) => {
                Ok(buf.len())
            }
            ProcfsFileKind::Pid(pid, entry) if entry.as_id_map_file().is_some() => {
                let Some(id_map) = entry.as_id_map_file() else {
                    return Err(WriteError::NotForWriting);
                };
                if self.caller_pid() != Some(pid) {
                    return Err(WriteError::PermissionDenied);
                }
                self.write_id_map_file(id_map, buf)
            }
            _ => Err(WriteError::NotForWriting),
        }
    }
    fn services_own_writes(&self, path: &str) -> bool {
        path.ends_with("/oom_score_adj")
            || path.ends_with("/oom_adj")
            || path.ends_with("/uid_map")
            || path.ends_with("/gid_map")
            || path.ends_with("/setgroups")
    }

    fn truncate(&self, _h: &FileHandle, _len: usize) -> Result<(), TruncateError> {
        Err(TruncateError::NotForWriting)
    }

    fn chmod(&self, _h: &FileHandle, _mode: Mode) -> Result<(), ChmodError> {
        Err(ChmodError::ReadOnlyFileSystem)
    }

    fn seek_behavior(&self, _h: &FileHandle) -> SeekBehavior {
        SeekBehavior::PositionBased
    }

    fn file_status(&self, h: &FileHandle) -> Result<FileStatus, FileStatusError> {
        let h = h.get_typed::<Self>();
        let node_info = match h.kind {
            ProcfsFileKind::Global(entry) => match entry {
                ProcfsEntry::CpuInfo => PROCFS_CPUINFO_NODE_INFO,
                ProcfsEntry::MemInfo => PROCFS_MEMINFO_NODE_INFO,
                ProcfsEntry::Mounts => PROCFS_MOUNTS_NODE_INFO,
                ProcfsEntry::Uptime => PROCFS_UPTIME_NODE_INFO,
                ProcfsEntry::Filesystems => PROCFS_FILESYSTEMS_NODE_INFO,
                ProcfsEntry::Stat => PROCFS_STAT_NODE_INFO,
                ProcfsEntry::Cmdline => PROCFS_CMDLINE_NODE_INFO,
            },
            ProcfsFileKind::Pid(pid, entry) => NodeInfo {
                dev: 8,
                ino: pid.unsigned_abs() as usize * 8 + entry as usize,
                rdev: None,
            },
        };
        Ok(FileStatus {
            nlink: 1,
            file_type: FileType::RegularFile,
            mode: if matches!(
                h.kind,
                ProcfsFileKind::Pid(_, ProcPidEntry::OomScoreAdj | ProcPidEntry::OomAdj)
            ) || matches!(h.kind, ProcfsFileKind::Pid(_, entry) if entry.as_id_map_file().is_some())
            {
                Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::ROTH
            } else {
                Mode::RUSR | Mode::RGRP | Mode::ROTH
            },
            size: h.content.len(),
            owner: UserInfo::ROOT,
            node_info,
            blksize: 0x1000,
            atime: Timestamp::default(),
            mtime: Timestamp::default(),
        })
    }

    fn dir_status(&self, h: &DirHandle) -> Result<FileStatus, FileStatusError> {
        let node_info = match *h.get_typed::<Self>() {
            ProcfsDirHandle::Root => self.root_inode.clone(),
            ProcfsDirHandle::Pid(pid) => NodeInfo {
                dev: 8,
                ino: pid.unsigned_abs() as usize * 8 + 100,
                rdev: None,
            },
            ProcfsDirHandle::PidTask(pid) => NodeInfo {
                dev: 8,
                ino: pid.unsigned_abs() as usize * 8 + 101,
                rdev: None,
            },
            ProcfsDirHandle::PidFd(pid) => NodeInfo {
                dev: 8,
                ino: pid.unsigned_abs() as usize * 8 + 102,
                rdev: None,
            },
        };
        Ok(FileStatus {
            nlink: 1,
            file_type: FileType::Directory,
            mode: Mode::RWXU | Mode::RGRP | Mode::XGRP | Mode::ROTH | Mode::XOTH,
            size: super::DEFAULT_DIRECTORY_SIZE,
            owner: UserInfo::ROOT,
            node_info,
            blksize: super::DEFAULT_DIRECTORY_SIZE,
            atime: Timestamp::default(),
            mtime: Timestamp::default(),
        })
    }

    fn create_file_at(
        &self,
        _dir: DirHandle,
        _name: &str,
        _mode: Mode,
    ) -> Result<FileHandle, OpenError> {
        Err(OpenError::ReadOnlyFileSystem)
    }

    fn mkdir_at(&self, _dir: DirHandle, _name: &str, _mode: Mode) -> Result<DirHandle, MkdirError> {
        Err(MkdirError::ReadOnlyFileSystem)
    }

    fn unlink_at(&self, _dir: DirHandle, _name: &str) -> Result<(), UnlinkError> {
        Err(UnlinkError::ReadOnlyFileSystem)
    }

    fn rmdir_at(&self, _dir: DirHandle, _name: &str) -> Result<(), RmdirError> {
        Err(RmdirError::ReadOnlyFileSystem)
    }

    fn chmod_at(&self, _dir: DirHandle, _name: &str, _mode: Mode) -> Result<(), ChmodError> {
        Err(ChmodError::ReadOnlyFileSystem)
    }

    fn chown_at(
        &self,
        _dir: DirHandle,
        _name: &str,
        _user: Option<u16>,
        _group: Option<u16>,
    ) -> Result<(), ChownError> {
        Err(ChownError::ReadOnlyFileSystem)
    }

    fn set_times_at(
        &self,
        _dir: DirHandle,
        _name: &str,
        _atime: Option<Timestamp>,
        _mtime: Option<Timestamp>,
    ) -> Result<(), SetTimesError> {
        Err(SetTimesError::ReadOnlyFileSystem)
    }
}

#[derive(Default)]
pub struct ProcSelfTable {
    by_pid: alloc::collections::BTreeMap<i32, ProcSelfInfo>,
    most_recent: Option<i32>,
}

impl ProcSelfTable {
    pub fn set(&mut self, pid: i32, info: ProcSelfInfo) {
        self.by_pid.insert(pid, info);
        self.most_recent = Some(pid);
    }

    pub fn with_mut(&mut self, pid: i32, f: impl FnOnce(&mut ProcSelfInfo)) {
        if let Some(info) = self.by_pid.get_mut(&pid) {
            f(info);
        }
    }

    pub fn inherit(&mut self, parent: i32, child: i32) {
        let Some(mut info) = self.by_pid.get(&parent).cloned() else {
            return;
        };
        info.pid = child;
        info.ppid = parent;
        info.maps = None;
        info.tids = None;
        info.fds = None;
        info.statm = None;
        self.by_pid.insert(child, info);
    }

    pub fn thread_ids(&self, pid: i32) -> Option<Vec<i32>> {
        let info = self.by_pid.get(&pid)?;
        Some(info.tids.as_ref().map_or_else(|| alloc::vec![pid], |f| f()))
    }

    pub fn remove(&mut self, pid: i32) {
        self.by_pid.remove(&pid);
        if self.most_recent == Some(pid) {
            self.most_recent = None;
        }
    }

    fn resolve(&self, caller: Option<i32>) -> Option<&ProcSelfInfo> {
        caller
            .and_then(|pid| self.by_pid.get(&pid))
            .or_else(|| self.most_recent.and_then(|pid| self.by_pid.get(&pid)))
    }

    pub fn get_exe_path(&self, pid: i32) -> Option<String> {
        self.get(pid)
            .map(|i| i.exe_path.clone())
            .filter(|p| !p.is_empty())
    }

    fn get(&self, pid: i32) -> Option<&ProcSelfInfo> {
        self.by_pid.get(&pid)
    }

    #[must_use]
    pub fn portable_snapshot(&self, pid: i32) -> Option<ProcSelfInfo> {
        let mut info = self.by_pid.get(&pid)?.clone();
        info.maps = None;
        info.tids = None;
        info.fds = None;
        info.statm = None;
        Some(info)
    }

    fn pids(&self) -> Vec<i32> {
        self.by_pid.keys().copied().collect()
    }
}

pub struct ProcSelf<Platform>
where
    Platform: RawSyncPrimitivesProvider + crate::platform::ThreadProvider + 'static,
{
    line: Line<Platform>,
    root_inode: NodeInfo,
    _alloc: InodeAllocator,
    info: alloc::sync::Arc<RwLock<Platform, ProcSelfTable>>,
}

impl<Platform> ProcSelf<Platform>
where
    Platform: RawSyncPrimitivesProvider + crate::platform::ThreadProvider + 'static,
{
    #[must_use]
    pub fn new(
        line: &Line<Platform>,
        allocator: InodeAllocator,
        info: alloc::sync::Arc<RwLock<Platform, ProcSelfTable>>,
    ) -> Self {
        let root_inode = allocator.next();
        Self {
            line: line.clone(),
            root_inode,
            _alloc: allocator,
            info,
        }
    }

    fn current(&self) -> Option<ProcSelfInfo> {
        let caller = crate::platform::ThreadProvider::current_guest_pid(self.line.x.platform);
        self.info.read().resolve(caller).cloned()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcSelfDirHandle {
    Root,
    Task,
    Fd,
    FdInfo,
    Ns,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcSelfEntry {
    Exe,
    Cmdline,
    Stat,
    Status,
    Environ,
    MountInfo,
    Cgroup,
    OomScoreAdj,
    Auxv,
    Maps,
    UidMap,
    GidMap,
    Setgroups,
    Statm,
    NsUser,
    NsPid,
    FdInfoFile,
}

impl ProcSelfEntry {
    const ALL: &'static [(&'static str, ProcSelfEntry)] = &[
        ("exe", ProcSelfEntry::Exe),
        ("cmdline", ProcSelfEntry::Cmdline),
        ("stat", ProcSelfEntry::Stat),
        ("status", ProcSelfEntry::Status),
        ("environ", ProcSelfEntry::Environ),
        ("mountinfo", ProcSelfEntry::MountInfo),
        ("cgroup", ProcSelfEntry::Cgroup),
        ("oom_score_adj", ProcSelfEntry::OomScoreAdj),
        ("auxv", ProcSelfEntry::Auxv),
        ("maps", ProcSelfEntry::Maps),
        ("uid_map", ProcSelfEntry::UidMap),
        ("gid_map", ProcSelfEntry::GidMap),
        ("setgroups", ProcSelfEntry::Setgroups),
        ("statm", ProcSelfEntry::Statm),
    ];

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().find(|(n, _)| *n == name).map(|(_, e)| *e)
    }

    fn as_id_map_file(self) -> Option<crate::fs::ident::IdMapFile> {
        match self {
            Self::UidMap => Some(crate::fs::ident::IdMapFile::UidMap),
            Self::GidMap => Some(crate::fs::ident::IdMapFile::GidMap),
            Self::Setgroups => Some(crate::fs::ident::IdMapFile::Setgroups),
            _ => None,
        }
    }
}

const PROC_SELF_EXE_NODE_INFO: NodeInfo = NodeInfo {
    dev: 7,
    ino: 1,
    rdev: None,
};
const PROC_SELF_CMDLINE_NODE_INFO: NodeInfo = NodeInfo {
    dev: 7,
    ino: 2,
    rdev: None,
};
const PROC_SELF_STAT_NODE_INFO: NodeInfo = NodeInfo {
    dev: 7,
    ino: 3,
    rdev: None,
};
const PROC_SELF_STATUS_NODE_INFO: NodeInfo = NodeInfo {
    dev: 7,
    ino: 4,
    rdev: None,
};
const PROC_SELF_ENVIRON_NODE_INFO: NodeInfo = NodeInfo {
    dev: 7,
    ino: 5,
    rdev: None,
};
const PROC_SELF_MOUNTINFO_NODE_INFO: NodeInfo = NodeInfo {
    dev: 7,
    ino: 6,
    rdev: None,
};
const PROC_SELF_CGROUP_NODE_INFO: NodeInfo = NodeInfo {
    dev: 7,
    ino: 7,
    rdev: None,
};
const PROC_SELF_OOM_SCORE_ADJ_NODE_INFO: NodeInfo = NodeInfo {
    dev: 7,
    ino: 8,
    rdev: None,
};
const PROC_SELF_AUXV_NODE_INFO: NodeInfo = NodeInfo {
    dev: 7,
    ino: 9,
    rdev: None,
};
const PROC_SELF_MAPS_NODE_INFO: NodeInfo = NodeInfo {
    dev: 7,
    ino: 10,
    rdev: None,
};
const PROC_SELF_UID_MAP_NODE_INFO: NodeInfo = NodeInfo {
    dev: 7,
    ino: 11,
    rdev: None,
};
const PROC_SELF_GID_MAP_NODE_INFO: NodeInfo = NodeInfo {
    dev: 7,
    ino: 12,
    rdev: None,
};
const PROC_SELF_SETGROUPS_NODE_INFO: NodeInfo = NodeInfo {
    dev: 7,
    ino: 13,
    rdev: None,
};
const PROC_SELF_STATM_NODE_INFO: NodeInfo = NodeInfo {
    dev: 7,
    ino: 17,
    rdev: None,
};
const PROC_SELF_NS_USER_NODE_INFO: NodeInfo = NodeInfo {
    dev: 7,
    ino: 14,
    rdev: None,
};
const PROC_SELF_NS_PID_NODE_INFO: NodeInfo = NodeInfo {
    dev: 7,
    ino: 15,
    rdev: None,
};
const PROC_SELF_FDINFO_NODE_INFO: NodeInfo = NodeInfo {
    dev: 7,
    ino: 16,
    rdev: None,
};

const PROC_SELF_NS_USER_CONTENT: &[u8] = b"user:[4026531837]\n";
const PROC_SELF_NS_PID_CONTENT: &[u8] = b"pid:[4026531836]\n";

#[derive(Debug, Clone)]
pub struct ProcSelfFileHandle {
    entry: ProcSelfEntry,
    content: Vec<u8>,
}

impl<Platform> super::backend::private::Sealed for ProcSelf<Platform> where
    Platform: RawSyncPrimitivesProvider + crate::platform::ThreadProvider + 'static
{
}

impl<Platform> BackendHandles for ProcSelf<Platform>
where
    Platform: RawSyncPrimitivesProvider + crate::platform::ThreadProvider + 'static,
{
    type WalkingDirHandle<'a> = ProcSelfDirHandle;
    type FileHandle = ProcSelfFileHandle;
    type DirHandle = ProcSelfDirHandle;
}

impl<Platform> Backend for ProcSelf<Platform>
where
    Platform: RawSyncPrimitivesProvider + crate::platform::ThreadProvider + 'static,
{
    fn root(&self) -> WalkingDirHandle<'_> {
        WalkingDirHandle::from_typed::<Self>(ProcSelfDirHandle::Root)
    }

    fn walk_directories<'a>(
        &'a self,
        from: WalkingDirHandle<'a>,
        components: &[&str],
    ) -> Result<WalkOutcome<WalkingDirHandle<'a>>, WalkError> {
        let mut current = from.into_typed::<Self>();
        let mut walked = Vec::with_capacity(components.len());
        for &component in components {
            let next = match current {
                ProcSelfDirHandle::Root => match component {
                    "task" => Some(ProcSelfDirHandle::Task),
                    "fd" => Some(ProcSelfDirHandle::Fd),
                    "fdinfo" => Some(ProcSelfDirHandle::FdInfo),
                    "ns" => Some(ProcSelfDirHandle::Ns),
                    _ => None,
                },
                ProcSelfDirHandle::Task => {
                    let tid: i32 = component
                        .parse()
                        .map_err(|_| WalkError::PathError(PathError::NoSuchFileOrDirectory))?;
                    let live = self
                        .current()
                        .and_then(|i| i.tids.map(|f| f()))
                        .is_some_and(|t| t.contains(&tid));
                    if !live {
                        return Err(WalkError::PathError(PathError::NoSuchFileOrDirectory));
                    }
                    Some(ProcSelfDirHandle::Root)
                }
                ProcSelfDirHandle::Fd | ProcSelfDirHandle::Ns | ProcSelfDirHandle::FdInfo => None,
            };
            if let Some(next) = next {
                walked.push(super::backend::WalkedComponent {
                    permissions: PermissionCheck::ByBackend,
                });
                current = next;
                continue;
            }
            let exists = match current {
                ProcSelfDirHandle::Root => ProcSelfEntry::from_name(component).is_some(),
                ProcSelfDirHandle::Ns => matches!(component, "user" | "pid"),
                ProcSelfDirHandle::Fd | ProcSelfDirHandle::FdInfo => {
                    component.parse::<i32>().is_ok()
                }
                ProcSelfDirHandle::Task => false,
            };
            if !exists {
                return Err(WalkError::PathError(PathError::NoSuchFileOrDirectory));
            }
            return Ok(WalkOutcome {
                components: walked,
                last: WalkingDirHandle::from_typed::<Self>(current),
                stop_reason: WalkStopReason::StoppedAtNonDirectory,
            });
        }
        Ok(WalkOutcome {
            components: walked,
            last: WalkingDirHandle::from_typed::<Self>(current),
            stop_reason: WalkStopReason::CompleteDirectory,
        })
    }

    fn owned_dir_at(
        &self,
        dir: WalkingDirHandle<'_>,
        _flags: OFlags,
    ) -> Result<DirHandle, OpenError> {
        Ok(DirHandle::from_typed::<Self>(dir.into_typed::<Self>()))
    }

    fn walking_dir_at<'a>(&'a self, dir: &DirHandle) -> Option<WalkingDirHandle<'a>> {
        Some(WalkingDirHandle::from_typed::<Self>(
            *dir.get_typed::<Self>(),
        ))
    }

    fn open_file_at(
        &self,
        dir: WalkingDirHandle<'_>,
        name: &str,
        flags: OFlags,
    ) -> Result<Permissioned<FileHandle>, OpenError> {
        let dir = dir.into_typed::<Self>();
        let entry = match dir {
            ProcSelfDirHandle::Root => ProcSelfEntry::from_name(name)
                .ok_or(OpenError::PathError(PathError::NoSuchFileOrDirectory))?,
            ProcSelfDirHandle::Ns => match name {
                "user" => ProcSelfEntry::NsUser,
                "pid" => ProcSelfEntry::NsPid,
                _ => return Err(OpenError::PathError(PathError::NoSuchFileOrDirectory)),
            },
            ProcSelfDirHandle::FdInfo => {
                let fd: i32 = name
                    .parse()
                    .map_err(|_| OpenError::PathError(PathError::NoSuchFileOrDirectory))?;
                let live = self
                    .current()
                    .and_then(|i| i.fds.map(|f| f()))
                    .is_some_and(|l| l.iter().any(|(n, _)| *n == fd));
                if !live {
                    return Err(OpenError::PathError(PathError::NoSuchFileOrDirectory));
                }
                ProcSelfEntry::FdInfoFile
            }
            ProcSelfDirHandle::Task | ProcSelfDirHandle::Fd => {
                return Err(OpenError::PathError(PathError::NoSuchFileOrDirectory));
            }
        };
        if flags.contains(OFlags::DIRECTORY) {
            return Err(OpenError::PathError(PathError::ComponentNotADirectory));
        }
        let snapshot = self.current().unwrap_or_default();
        let content = match entry {
            ProcSelfEntry::Exe => snapshot.exe_path.clone().into_bytes(),
            ProcSelfEntry::Cmdline => snapshot.cmdline.clone(),
            ProcSelfEntry::Stat => format_stat(&snapshot),
            ProcSelfEntry::Status => format_status(&snapshot),
            ProcSelfEntry::Environ => snapshot.environ.clone(),
            ProcSelfEntry::MountInfo => format_mountinfo(),
            ProcSelfEntry::Cgroup => format_cgroup(),
            ProcSelfEntry::OomScoreAdj => format_oom_score_adj(),
            ProcSelfEntry::Auxv => snapshot.auxv.clone(),
            ProcSelfEntry::Maps => snapshot.maps.as_ref().map_or_else(Vec::new, |f| f()),
            ProcSelfEntry::Statm => format_statm(&snapshot),
            ProcSelfEntry::UidMap => {
                crate::fs::ident::read_id_map_file(crate::fs::ident::IdMapFile::UidMap)
            }
            ProcSelfEntry::GidMap => {
                crate::fs::ident::read_id_map_file(crate::fs::ident::IdMapFile::GidMap)
            }
            ProcSelfEntry::Setgroups => {
                crate::fs::ident::read_id_map_file(crate::fs::ident::IdMapFile::Setgroups)
            }
            ProcSelfEntry::NsUser => PROC_SELF_NS_USER_CONTENT.to_vec(),
            ProcSelfEntry::NsPid => PROC_SELF_NS_PID_CONTENT.to_vec(),
            ProcSelfEntry::FdInfoFile => b"pos:\t0\nflags:\t0\n".to_vec(),
        };
        Ok(Permissioned {
            item: FileHandle::from_typed::<Self>(ProcSelfFileHandle { entry, content }),
            permissions: PermissionCheck::ByBackend,
        })
    }

    fn read_link_at(
        &self,
        dir: WalkingDirHandle<'_>,
        name: &str,
    ) -> Result<Option<String>, OpenError> {
        let dir_handle = dir.into_typed::<Self>();
        if dir_handle == ProcSelfDirHandle::Fd {
            let fd: i32 = name
                .parse()
                .map_err(|_| OpenError::PathError(PathError::NoSuchFileOrDirectory))?;
            return self
                .current()
                .and_then(|i| i.fds.map(|f| f()))
                .and_then(|l| l.into_iter().find(|(n, _)| *n == fd))
                .map(|(_, target)| Some(target))
                .ok_or(OpenError::PathError(PathError::NoSuchFileOrDirectory));
        }
        if dir_handle == ProcSelfDirHandle::Ns && matches!(name, "user" | "pid") {
            return Ok(None);
        }
        if matches!(name, "task" | "fd" | "fdinfo" | "ns") {
            return Ok(None);
        }
        match ProcSelfEntry::from_name(name) {
            Some(ProcSelfEntry::Exe) => Ok(self.current().map(|info| info.exe_path)),
            Some(_) => Ok(None),
            None => Err(OpenError::PathError(PathError::NoSuchFileOrDirectory)),
        }
    }

    fn list_dir_at(&self, handle: DirHandle) -> Result<Vec<DirEntry>, ReadDirError> {
        let info = self.current().unwrap_or_default();
        match handle.into_typed::<Self>() {
            ProcSelfDirHandle::Root => {
                let mut entries: Vec<DirEntry> = ProcSelfEntry::ALL
                    .iter()
                    .map(|(n, e)| DirEntry {
                        name: String::from(*n),
                        file_type: match e {
                            ProcSelfEntry::Exe => FileType::Symlink,
                            _ => FileType::RegularFile,
                        },
                        ino_info: None,
                    })
                    .collect();
                for dir in ["task", "fd", "fdinfo", "ns"] {
                    entries.push(DirEntry {
                        name: String::from(dir),
                        file_type: FileType::Directory,
                        ino_info: None,
                    });
                }
                Ok(entries)
            }
            ProcSelfDirHandle::Ns => Ok(alloc::vec![
                DirEntry {
                    name: String::from("user"),
                    file_type: FileType::RegularFile,
                    ino_info: None,
                },
                DirEntry {
                    name: String::from("pid"),
                    file_type: FileType::RegularFile,
                    ino_info: None,
                },
            ]),
            ProcSelfDirHandle::Task => Ok(info
                .tids
                .map(|f| f())
                .unwrap_or_default()
                .into_iter()
                .map(|t| DirEntry {
                    name: alloc::format!("{t}"),
                    file_type: FileType::Directory,
                    ino_info: None,
                })
                .collect()),
            ProcSelfDirHandle::Fd => Ok(info
                .fds
                .map(|f| f())
                .unwrap_or_default()
                .into_iter()
                .map(|(fd, _)| DirEntry {
                    name: alloc::format!("{fd}"),
                    file_type: FileType::Symlink,
                    ino_info: None,
                })
                .collect()),
            ProcSelfDirHandle::FdInfo => Ok(info
                .fds
                .map(|f| f())
                .unwrap_or_default()
                .into_iter()
                .map(|(fd, _)| DirEntry {
                    name: alloc::format!("{fd}"),
                    file_type: FileType::RegularFile,
                    ino_info: None,
                })
                .collect()),
        }
    }

    fn read(&self, h: &FileHandle, buf: &mut [u8], offset: usize) -> Result<usize, ReadError> {
        let h = h.get_typed::<Self>();
        let content = &h.content;
        if offset >= content.len() {
            return Ok(0);
        }
        let remaining = &content[offset..];
        let n = remaining.len().min(buf.len());
        buf[..n].copy_from_slice(&remaining[..n]);
        Ok(n)
    }

    fn write(&self, h: &FileHandle, buf: &[u8], _offset: usize) -> Result<usize, WriteError> {
        let Some(id_map) = h.get_typed::<Self>().entry.as_id_map_file() else {
            return Err(WriteError::NotForWriting);
        };
        crate::fs::ident::write_id_map_file(id_map, buf)
            .map(|()| buf.len())
            .map_err(|errno| match errno {
                1 | 13 if crate::fs::ident::id_map_linux_semantics() => {
                    WriteError::PermissionDenied
                }
                1 | 13 => WriteError::NotForWriting,
                _ => WriteError::Io,
            })
    }

    fn truncate(&self, _h: &FileHandle, _len: usize) -> Result<(), TruncateError> {
        Err(TruncateError::NotForWriting)
    }

    fn services_own_writes(&self, path: &str) -> bool {
        path.ends_with("/uid_map") || path.ends_with("/gid_map") || path.ends_with("/setgroups")
    }

    fn chmod(&self, _h: &FileHandle, _mode: Mode) -> Result<(), ChmodError> {
        Err(ChmodError::ReadOnlyFileSystem)
    }

    fn seek_behavior(&self, _h: &FileHandle) -> SeekBehavior {
        SeekBehavior::PositionBased
    }

    fn file_status(&self, h: &FileHandle) -> Result<FileStatus, FileStatusError> {
        let h = h.get_typed::<Self>();
        Ok(FileStatus {
            nlink: 1,
            file_type: FileType::RegularFile,
            mode: if h.entry.as_id_map_file().is_some() {
                Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::ROTH
            } else {
                Mode::RUSR | Mode::RGRP | Mode::ROTH
            },
            size: h.content.len(),
            owner: UserInfo::ROOT,
            node_info: match h.entry {
                ProcSelfEntry::Exe => PROC_SELF_EXE_NODE_INFO,
                ProcSelfEntry::Cmdline => PROC_SELF_CMDLINE_NODE_INFO,
                ProcSelfEntry::Stat => PROC_SELF_STAT_NODE_INFO,
                ProcSelfEntry::Status => PROC_SELF_STATUS_NODE_INFO,
                ProcSelfEntry::Environ => PROC_SELF_ENVIRON_NODE_INFO,
                ProcSelfEntry::MountInfo => PROC_SELF_MOUNTINFO_NODE_INFO,
                ProcSelfEntry::Cgroup => PROC_SELF_CGROUP_NODE_INFO,
                ProcSelfEntry::OomScoreAdj => PROC_SELF_OOM_SCORE_ADJ_NODE_INFO,
                ProcSelfEntry::Auxv => PROC_SELF_AUXV_NODE_INFO,
                ProcSelfEntry::Maps => PROC_SELF_MAPS_NODE_INFO,
                ProcSelfEntry::UidMap => PROC_SELF_UID_MAP_NODE_INFO,
                ProcSelfEntry::GidMap => PROC_SELF_GID_MAP_NODE_INFO,
                ProcSelfEntry::Setgroups => PROC_SELF_SETGROUPS_NODE_INFO,
                ProcSelfEntry::Statm => PROC_SELF_STATM_NODE_INFO,
                ProcSelfEntry::NsUser => PROC_SELF_NS_USER_NODE_INFO,
                ProcSelfEntry::NsPid => PROC_SELF_NS_PID_NODE_INFO,
                ProcSelfEntry::FdInfoFile => PROC_SELF_FDINFO_NODE_INFO,
            },
            blksize: 0x1000,
            atime: Timestamp::default(),
            mtime: Timestamp::default(),
        })
    }

    fn dir_status(&self, h: &DirHandle) -> Result<FileStatus, FileStatusError> {
        let h = *h.get_typed::<Self>();
        let nlink = match h {
            ProcSelfDirHandle::Task => {
                2 + self
                    .current()
                    .and_then(|i| i.tids.map(|f| f().len()))
                    .unwrap_or(1)
            }
            ProcSelfDirHandle::Root => 5,
            ProcSelfDirHandle::Fd | ProcSelfDirHandle::FdInfo | ProcSelfDirHandle::Ns => 2,
        };
        Ok(FileStatus {
            nlink: nlink as _,
            file_type: FileType::Directory,
            mode: Mode::RWXU | Mode::RGRP | Mode::XGRP | Mode::ROTH | Mode::XOTH,
            size: super::DEFAULT_DIRECTORY_SIZE,
            owner: UserInfo::ROOT,
            node_info: self.root_inode.clone(),
            blksize: super::DEFAULT_DIRECTORY_SIZE,
            atime: Timestamp::default(),
            mtime: Timestamp::default(),
        })
    }

    fn create_file_at(
        &self,
        _dir: DirHandle,
        _name: &str,
        _mode: Mode,
    ) -> Result<FileHandle, OpenError> {
        Err(OpenError::ReadOnlyFileSystem)
    }

    fn mkdir_at(&self, _dir: DirHandle, _name: &str, _mode: Mode) -> Result<DirHandle, MkdirError> {
        Err(MkdirError::ReadOnlyFileSystem)
    }

    fn unlink_at(&self, _dir: DirHandle, _name: &str) -> Result<(), UnlinkError> {
        Err(UnlinkError::ReadOnlyFileSystem)
    }

    fn rmdir_at(&self, _dir: DirHandle, _name: &str) -> Result<(), RmdirError> {
        Err(RmdirError::ReadOnlyFileSystem)
    }

    fn chmod_at(&self, _dir: DirHandle, _name: &str, _mode: Mode) -> Result<(), ChmodError> {
        Err(ChmodError::ReadOnlyFileSystem)
    }

    fn chown_at(
        &self,
        _dir: DirHandle,
        _name: &str,
        _user: Option<u16>,
        _group: Option<u16>,
    ) -> Result<(), ChownError> {
        Err(ChownError::ReadOnlyFileSystem)
    }

    fn set_times_at(
        &self,
        _dir: DirHandle,
        _name: &str,
        _atime: Option<Timestamp>,
        _mtime: Option<Timestamp>,
    ) -> Result<(), SetTimesError> {
        Err(SetTimesError::ReadOnlyFileSystem)
    }
}
