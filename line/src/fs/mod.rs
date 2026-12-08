use crate::fd::{FdEnabledSubsystem, TypedFd};
use crate::path;

use alloc::vec::Vec;
use bitflags::bitflags;

use core::ffi::c_uint;
use core::num::NonZeroUsize;

pub mod backend;
pub mod composer;
pub mod devices;
pub mod errors;
pub mod export;
pub mod import;
pub mod in_mem;
pub(crate) mod inode_allocator;
pub mod layered;
pub mod nine_p;
pub mod procfs;
pub mod resolver;
pub mod static_files;
pub mod tar_ro;

use errors::{
    ChmodError, ChownError, CloseError, FileStatusError, LinkError, MkdirError, OpenError,
    ReadDirError, ReadError, ReadLinkError, RenameError, RmdirError, SeekError, SetTimesError,
    SymlinkError, TruncateError, UnlinkError, WriteError,
};

mod private {
    pub trait Sealed {}
}

pub trait FileSystem: private::Sealed + FdEnabledSubsystem {
    fn open(
        &self,
        path: impl path::Arg,
        flags: OFlags,
        mode: Mode,
    ) -> Result<TypedFd<Self>, OpenError>;

    fn close(&self, fd: &TypedFd<Self>) -> Result<(), CloseError>;

    fn read(
        &self,
        fd: &TypedFd<Self>,
        buf: &mut [u8],
        offset: Option<usize>,
    ) -> Result<usize, ReadError>;

    fn write(
        &self,
        fd: &TypedFd<Self>,
        buf: &[u8],
        offset: Option<usize>,
    ) -> Result<usize, WriteError>;

    fn seek(
        &self,
        fd: &TypedFd<Self>,
        offset: isize,
        whence: SeekWhence,
    ) -> Result<usize, SeekError>;

    fn truncate(
        &self,
        fd: &TypedFd<Self>,
        length: usize,
        reset_offset: bool,
    ) -> Result<(), TruncateError>;

    fn services_own_writes(&self, _path: &str) -> bool {
        false
    }

    fn only_in_own_writable_layer(&self, _path: &str) -> bool {
        false
    }

    fn chmod(&self, path: impl path::Arg, mode: Mode) -> Result<(), ChmodError>;

    fn chmod_fd(&self, fd: &TypedFd<Self>, mode: Mode) -> Result<(), ChmodError>;

    fn open_flags(&self, _fd: &TypedFd<Self>) -> Option<OFlags> {
        None
    }

    fn chown(
        &self,
        path: impl path::Arg,
        user: Option<u16>,
        group: Option<u16>,
    ) -> Result<(), ChownError>;

    fn set_times(
        &self,
        path: impl path::Arg,
        atime: Option<Timestamp>,
        mtime: Option<Timestamp>,
    ) -> Result<(), SetTimesError>;

    fn unlink(&self, path: impl path::Arg) -> Result<(), UnlinkError>;

    fn rename(&self, from: impl path::Arg, to: impl path::Arg) -> Result<(), RenameError>;

    fn link(&self, oldpath: impl path::Arg, newpath: impl path::Arg) -> Result<(), LinkError>;

    fn symlink(&self, target: impl path::Arg, linkpath: impl path::Arg)
    -> Result<(), SymlinkError>;

    fn make_fifo(&self, path: impl path::Arg, mode: Mode) -> Result<(), MkdirError> {
        let _ = (path, mode);
        Err(MkdirError::ReadOnlyFileSystem)
    }

    fn read_link(&self, path: impl path::Arg) -> Result<alloc::string::String, ReadLinkError>;

    fn mkdir(&self, path: impl path::Arg, mode: Mode) -> Result<(), MkdirError>;

    fn rmdir(&self, path: impl path::Arg) -> Result<(), RmdirError>;

    fn read_dir(&self, fd: &TypedFd<Self>) -> Result<Vec<DirEntry>, ReadDirError>;

    fn file_status(&self, path: impl path::Arg) -> Result<FileStatus, FileStatusError>;

    fn symlink_metadata(&self, path: impl path::Arg) -> Result<FileStatus, FileStatusError> {
        self.file_status(path)
    }

    fn fd_file_status(&self, fd: &TypedFd<Self>) -> Result<FileStatus, FileStatusError>;

    #[expect(unused_variables, reason = "default body, non-underscored param names")]
    fn get_static_backing_data(&self, fd: &TypedFd<Self>) -> Option<&'static [u8]> {
        None
    }
}

bitflags! {
    #[repr(transparent)]
    #[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
    pub struct Mode: c_uint {
        const RWXU = 0o00700;
        const RUSR = 0o00400;
        const WUSR = 0o00200;
        const XUSR = 0o00100;
        const RWXG = 0o00070;
        const RGRP = 0o00040;
        const WGRP = 0o00020;
        const XGRP = 0o00010;
        const RWXO = 0o00007;
        const ROTH = 0o00004;
        const WOTH = 0o00002;
        const XOTH = 0o00001;
        const SUID = 0o0004000;
        const SGID = 0o0002000;
        const SVTX = 0o0001000;
        const _ = !0;
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum FileType {
    RegularFile,
    Directory,
    CharacterDevice,
    Symlink,
    Fifo,
}

bitflags! {
    #[repr(transparent)]
    #[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
    pub struct OFlags: c_uint {
        const RDONLY = 0x0;
        const WRONLY = 0x1;
        const RDWR = 0x2;
        const APPEND = 0x400;
        const ASYNC = 0x2000;
        const CLOEXEC = 0x80000;
        const CREAT = 0x40;
        #[cfg(target_arch = "x86_64")]
        const DIRECT = 0x4000;
        #[cfg(target_arch = "aarch64")]
        const DIRECT = 0x10000;
        #[cfg(target_arch = "x86_64")]
        const DIRECTORY = 0x10000;
        #[cfg(target_arch = "aarch64")]
        const DIRECTORY = 0x4000;
        const DSYNC = 0x1000;
        const EXCL = 0x80;
        #[cfg(target_arch = "x86_64")]
        const LARGEFILE = 0x8000;
        #[cfg(target_arch = "aarch64")]
        const LARGEFILE = 0x20000;
        const NOATIME = 0x40000;
        const NOCTTY = 0x100;
        #[cfg(target_arch = "x86_64")]
        const NOFOLLOW = 0x20000;
        #[cfg(target_arch = "aarch64")]
        const NOFOLLOW = 0x8000;
        const NDELAY = 0x800;
        const NONBLOCK = 0x800;
        const PATH = 0x200000;
        const SYNC = 0x101000;
        #[cfg(target_arch = "x86_64")]
        const TMPFILE = 0x410000;
        #[cfg(target_arch = "aarch64")]
        const TMPFILE = 0x404000;
        const TRUNC = 0x200;
        const _ = !0;

        const STATUS_FLAGS_MASK = Self::APPEND.bits()
            | Self::NONBLOCK.bits()
            | Self::DSYNC.bits()
            | Self::ASYNC.bits()
            | Self::DIRECT.bits()
            | Self::LARGEFILE.bits()
            | Self::NOATIME.bits()
            | Self::SYNC.bits()
            | Self::PATH.bits()
            | Self::RDONLY.bits()
            | Self::WRONLY.bits()
            | Self::RDWR.bits();
    }
}

#[derive(Copy, Clone)]
pub enum SeekWhence {
    RelativeToBeginning,
    RelativeToCurrentOffset,
    RelativeToEnd,
}

#[non_exhaustive]
pub struct FileStatus {
    pub file_type: FileType,
    pub mode: Mode,
    pub size: usize,
    pub owner: UserInfo,
    pub node_info: NodeInfo,
    pub blksize: usize,
    pub atime: Timestamp,
    pub mtime: Timestamp,
    pub nlink: usize,
}

impl FileStatus {
    #[must_use]
    pub fn symlink(
        target_len: usize,
        owner: UserInfo,
        node_info: NodeInfo,
        blksize: usize,
        atime: Timestamp,
        mtime: Timestamp,
    ) -> Self {
        Self {
            file_type: FileType::Symlink,
            mode: Mode::RWXU | Mode::RWXG | Mode::RWXO,
            size: target_len,
            owner,
            node_info,
            blksize,
            atime,
            mtime,
            nlink: 1,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timestamp {
    pub sec: i64,
    pub nsec: u32,
}

pub mod clock {
    use super::Timestamp;
    use core::sync::atomic::{AtomicUsize, Ordering};

    static NOW_FN: AtomicUsize = AtomicUsize::new(0);

    pub fn set_now_fn(f: fn() -> Timestamp) {
        NOW_FN.store(f as usize, Ordering::Relaxed);
    }

    #[must_use]
    pub fn now() -> Timestamp {
        let raw = NOW_FN.load(Ordering::Relaxed);
        if raw == 0 {
            return Timestamp::default();
        }
        let f: fn() -> Timestamp = unsafe { core::mem::transmute(raw) };
        f()
    }
}

pub mod ident {
    use super::UserInfo;
    use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

    static USER: AtomicU32 = AtomicU32::new(u32::MAX);
    static GROUP: AtomicU32 = AtomicU32::new(u32::MAX);

    pub fn set(user: u32, group: u32) {
        USER.store(user.min(u32::from(u16::MAX)), Ordering::Relaxed);
        GROUP.store(group.min(u32::from(u16::MAX)), Ordering::Relaxed);
    }

    static THREAD_ID_FN: AtomicUsize = AtomicUsize::new(0);

    pub fn set_thread_id_fn(f: fn() -> usize) {
        THREAD_ID_FN.store(f as usize, Ordering::Relaxed);
    }

    static THREAD_ALIVE_FN: AtomicUsize = AtomicUsize::new(0);

    pub fn set_thread_alive_fn(f: fn(usize) -> bool) {
        THREAD_ALIVE_FN.store(f as usize, Ordering::Relaxed);
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum IdMapFile {
        UidMap,
        GidMap,
        Setgroups,
    }

    static ID_MAP_LINUX_SEMANTICS: AtomicBool = AtomicBool::new(false);

    pub fn set_id_map_linux_semantics(enabled: bool) {
        ID_MAP_LINUX_SEMANTICS.store(enabled, Ordering::Relaxed);
    }

    #[must_use]
    pub fn id_map_linux_semantics() -> bool {
        ID_MAP_LINUX_SEMANTICS.load(Ordering::Relaxed)
    }

    static ID_MAP_WRITE_FN: AtomicUsize = AtomicUsize::new(0);
    static ID_MAP_READ_FN: AtomicUsize = AtomicUsize::new(0);

    pub fn set_id_map_write_fn(f: fn(IdMapFile, &[u8]) -> Result<(), u32>) {
        ID_MAP_WRITE_FN.store(f as usize, Ordering::Relaxed);
    }

    pub fn set_id_map_read_fn(f: fn(IdMapFile) -> alloc::vec::Vec<u8>) {
        ID_MAP_READ_FN.store(f as usize, Ordering::Relaxed);
    }

    pub fn write_id_map_file(file: IdMapFile, buf: &[u8]) -> Result<(), u32> {
        let raw = ID_MAP_WRITE_FN.load(Ordering::Relaxed);
        if raw == 0 {
            return Err(1);
        }
        let f: fn(IdMapFile, &[u8]) -> Result<(), u32> = unsafe { core::mem::transmute(raw) };
        f(file, buf)
    }

    #[must_use]
    pub fn read_id_map_file(file: IdMapFile) -> alloc::vec::Vec<u8> {
        let raw = ID_MAP_READ_FN.load(Ordering::Relaxed);
        if raw == 0 {
            return alloc::vec::Vec::new();
        }
        let f: fn(IdMapFile) -> alloc::vec::Vec<u8> = unsafe { core::mem::transmute(raw) };
        f(file)
    }

    #[must_use]
    pub fn thread_token() -> u32 {
        current_thread().map_or(0, |t| u32::try_from(t).unwrap_or(0))
    }

    #[must_use]
    pub fn thread_token_alive(token: u32) -> bool {
        let raw = THREAD_ALIVE_FN.load(Ordering::Relaxed);
        if raw == 0 || token == 0 {
            return true;
        }
        let f: fn(usize) -> bool = unsafe { core::mem::transmute(raw) };
        f((token as usize).wrapping_sub(1))
    }

    fn current_thread() -> Option<usize> {
        let raw = THREAD_ID_FN.load(Ordering::Relaxed);
        if raw == 0 {
            return None;
        }
        let f: fn() -> usize = unsafe { core::mem::transmute(raw) };
        Some(f().wrapping_add(1))
    }

    const ROOT_SLOTS: usize = 64;
    static ROOT_TIDS: [AtomicUsize; ROOT_SLOTS] = [const { AtomicUsize::new(0) }; ROOT_SLOTS];
    static ROOT_DEPTH: AtomicU32 = AtomicU32::new(0);

    pub struct RootGuard {
        slot: Option<usize>,
    }

    impl Drop for RootGuard {
        fn drop(&mut self) {
            match self.slot {
                Some(slot) => ROOT_TIDS[slot].store(0, Ordering::Release),
                None => {
                    ROOT_DEPTH.fetch_sub(1, Ordering::Relaxed);
                }
            }
        }
    }

    #[must_use]
    pub fn root_guard() -> RootGuard {
        if let Some(tid) = current_thread() {
            for (slot, cell) in ROOT_TIDS.iter().enumerate() {
                if cell
                    .compare_exchange(0, tid, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
                {
                    return RootGuard { slot: Some(slot) };
                }
            }
        }
        ROOT_DEPTH.fetch_add(1, Ordering::Relaxed);
        RootGuard { slot: None }
    }

    fn thread_is_root() -> bool {
        if ROOT_DEPTH.load(Ordering::Relaxed) > 0 {
            return true;
        }
        match current_thread() {
            Some(tid) => ROOT_TIDS.iter().any(|c| c.load(Ordering::Acquire) == tid),
            None => false,
        }
    }

    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub fn get() -> Option<UserInfo> {
        if thread_is_root() {
            return Some(UserInfo::ROOT);
        }
        let user = USER.load(Ordering::Relaxed);
        let group = GROUP.load(Ordering::Relaxed);
        (user != u32::MAX && group != u32::MAX).then_some(UserInfo {
            user: user as u16,
            group: group as u16,
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub struct UserInfo {
    pub user: u16,
    pub group: u16,
}

#[derive(PartialEq, Eq, Hash, Clone, Debug)]
pub struct NodeInfo {
    pub dev: usize,
    pub ino: usize,
    pub rdev: Option<NonZeroUsize>,
}

#[derive(Debug)]
#[non_exhaustive]
pub struct DirEntry {
    pub name: alloc::string::String,
    pub file_type: FileType,
    pub ino_info: Option<NodeInfo>,
}

impl UserInfo {
    pub const ROOT: Self = Self { user: 0, group: 0 };
}

static EFFECTIVE_IDENTITY_ASSIGNED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
static EFFECTIVE_IDENTITY_USER: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);
static EFFECTIVE_IDENTITY_GROUP: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

fn narrowed_id(id: u32) -> u16 {
    u16::try_from(id).unwrap_or(u16::MAX - 1)
}

pub fn set_effective_identity(user: u32, group: u32) {
    EFFECTIVE_IDENTITY_USER.store(user, core::sync::atomic::Ordering::Relaxed);
    EFFECTIVE_IDENTITY_GROUP.store(group, core::sync::atomic::Ordering::Relaxed);
    EFFECTIVE_IDENTITY_ASSIGNED.store(true, core::sync::atomic::Ordering::Release);
}

pub(crate) fn effective_identity() -> Option<UserInfo> {
    EFFECTIVE_IDENTITY_ASSIGNED
        .load(core::sync::atomic::Ordering::Acquire)
        .then(|| UserInfo {
            user: narrowed_id(EFFECTIVE_IDENTITY_USER.load(core::sync::atomic::Ordering::Relaxed)),
            group: narrowed_id(
                EFFECTIVE_IDENTITY_GROUP.load(core::sync::atomic::Ordering::Relaxed),
            ),
        })
}

pub fn with_root_identity<R>(body: impl FnOnce() -> R) -> R {
    let previous = (
        EFFECTIVE_IDENTITY_ASSIGNED.load(core::sync::atomic::Ordering::Acquire),
        EFFECTIVE_IDENTITY_USER.load(core::sync::atomic::Ordering::Relaxed),
        EFFECTIVE_IDENTITY_GROUP.load(core::sync::atomic::Ordering::Relaxed),
    );
    set_effective_identity(0, 0);
    let _root = ident::root_guard();
    let result = body();
    EFFECTIVE_IDENTITY_USER.store(previous.1, core::sync::atomic::Ordering::Relaxed);
    EFFECTIVE_IDENTITY_GROUP.store(previous.2, core::sync::atomic::Ordering::Relaxed);
    EFFECTIVE_IDENTITY_ASSIGNED.store(previous.0, core::sync::atomic::Ordering::Release);
    result
}

const DEFAULT_DIRECTORY_SIZE: usize = 4096;
