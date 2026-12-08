#![no_std]
#![allow(non_camel_case_types)]

use core::ffi::c_char;
use core::time::Duration;
use int_enum::IntEnum;
use line::{
    fs::OFlags,
    utils::{ReinterpretSignedExt as _, ReinterpretUnsignedExt as _, TruncateExt as _},
};
use syscalls::Sysno;
use zerocopy::{FromBytes, Immutable, IntoBytes};

use crate::signal::SigSet;

pub mod errno;
pub mod loader;
pub mod mm;
pub mod physical_pointers;
pub mod signal;
pub mod user_pointers;
pub mod vmap;

extern crate alloc;

use user_pointers::{UserPtr, UserPtrMut};

#[cfg(target_arch = "aarch64")]
pub const AARCH64_GENERAL_REGISTER_COUNT: usize = 31;

pub const STDIN_FILENO: i32 = 0;
pub const STDOUT_FILENO: i32 = 1;
pub const STDERR_FILENO: i32 = 2;

pub const FUTEX_WAIT: i32 = 0;
pub const FUTEX_WAKE: i32 = 1;
pub const FUTEX_REQUEUE: i32 = 3;
pub const FUTEX_CMP_REQUEUE: i32 = 4;

pub const CLOCK_REALTIME: i32 = 0;
pub const CLOCK_MONOTONIC: i32 = 1;
pub const CLOCK_REALTIME_COARSE: i32 = 5;
pub const CLOCK_MONOTONIC_COARSE: i32 = 6;

pub const AT_FDCWD: i32 = -100;

pub const UTIME_NOW: i64 = 0x3fff_ffff;
pub const UTIME_OMIT: i64 = 0x3fff_fffe;

pub mod ioctl {
    pub const NRBITS: u32 = 8;
    pub const TYPEBITS: u32 = 8;
    pub const SIZEBITS: u32 = 14;
    pub const NRSHIFT: u32 = 0;
    pub const TYPESHIFT: u32 = NRSHIFT + NRBITS;
    pub const SIZESHIFT: u32 = TYPESHIFT + TYPEBITS;
    pub const DIRSHIFT: u32 = SIZESHIFT + SIZEBITS;
    pub const NONE: u32 = 0;
    pub const WRITE: u32 = 1;
    pub const READ: u32 = 2;

    #[macro_export]
    macro_rules! ioc {
        ($direction:expr, $type:expr, $number:expr, $size:expr) => {
            (($direction as u32) << $crate::ioctl::DIRSHIFT)
                | (($type as u32) << $crate::ioctl::TYPESHIFT)
                | (($number as u32) << $crate::ioctl::NRSHIFT)
                | (($size as u32) << $crate::ioctl::SIZESHIFT)
        };
    }

    #[macro_export]
    macro_rules! iow {
        ($ty:expr, $nr:expr, $sz:expr) => {
            $crate::ioc!($crate::ioctl::WRITE, $ty, $nr, $sz)
        };
    }
}

bitflags::bitflags! {
    #[derive(PartialEq, Debug)]
    pub struct ProtFlags: core::ffi::c_int {
        const PROT_NONE = 0;
        const PROT_READ = 1 << 0;
        const PROT_WRITE = 1 << 1;
        const PROT_EXEC = 1 << 2;
        const PROT_GROWSDOWN = 1 << 24;
        const PROT_GROWSUP = 1 << 25;
        const _ = !0;

        const PROT_READ_EXEC = Self::PROT_READ.bits() | Self::PROT_EXEC.bits();
        const PROT_READ_WRITE = Self::PROT_READ.bits() | Self::PROT_WRITE.bits();
        const PROT_READ_WRITE_EXEC = Self::PROT_READ.bits() | Self::PROT_WRITE.bits() | Self::PROT_EXEC.bits();
    }
}

bitflags::bitflags! {
    #[derive(Debug)]
    pub struct MapFlags: core::ffi::c_int {
        const MAP_SHARED = 0x1;
        const MAP_SHARED_VALIDATE = 0x3;
        const MAP_PRIVATE = 0x2;
        const MAP_FIXED = 0x10;
        const MAP_ANONYMOUS = 0x20;
        const MAP_ANON = 0x20;
        const MAP_32BIT = 0x40;
        const MAP_GROWSDOWN = 0x100;
        const MAP_LOCKED = 0x2000;
        const MAP_NORESERVE = 0x4000;
        const MAP_POPULATE = 0x8000;
        const MAP_NONBLOCK = 0x10000;
        const MAP_SYNC = 0x80000;
        const MAP_HUGETLB = 0x40000;
        const MAP_HUGE_2MB = 0x54000000;
        const MAP_HUGE_1GB = 0x78000000;
        const MAP_FIXED_NOREPLACE = 0x100000;
        const _ = !0;
    }
}

bitflags::bitflags! {
    #[derive(Debug, PartialEq)]
    pub struct AccessFlags: core::ffi::c_int {
        const F_OK = 0;
        const R_OK = 4;
        const W_OK = 2;
        const X_OK = 1;
        const _ = !0;
    }
}

bitflags::bitflags! {
    #[derive(Debug)]
    pub struct AtFlags: core::ffi::c_int {
        const AT_EMPTY_PATH = 0x1000;
        const AT_NO_AUTOMOUNT = 0x800;
        const AT_SYMLINK_FOLLOW = 0x400;
        const AT_EACCESS = 0x200;
        const AT_SYMLINK_NOFOLLOW = 0x100;

        const AT_STATX_SYNC_TYPE = 0x6000;
        const AT_STATX_SYNC_AS_STAT = 0x0;
        const AT_STATX_FORCE_SYNC = 0x2000;
        const AT_STATX_DONT_SYNC = 0x4000;

        const AT_REMOVEDIR = 0x200;

        const _ = !0;
    }
}

#[repr(u32)]
#[derive(IntEnum)]
pub enum InodeType {
    NamedPipe = 0o010000,
    CharDevice = 0o020000,
    Dir = 0o040000,
    BlockDevice = 0o060000,
    File = 0o100000,
    SymLink = 0o120000,
    Socket = 0o140000,
}

impl From<line::fs::FileType> for InodeType {
    fn from(value: line::fs::FileType) -> Self {
        match value {
            line::fs::FileType::RegularFile => InodeType::File,
            line::fs::FileType::Directory => InodeType::Dir,
            line::fs::FileType::CharacterDevice => InodeType::CharDevice,
            line::fs::FileType::Symlink => InodeType::SymLink,
            line::fs::FileType::Fifo => InodeType::NamedPipe,
            other => unimplemented!("no InodeType mapping for FileType::{other:?}"),
        }
    }
}

#[repr(u8)]
pub enum DirentType {
    Unknown = 0,
    NamedPipe = 1,
    CharDevice = 2,
    Directory = 4,
    BlockDevice = 6,
    Regular = 8,
    SymLink = 10,
    Socket = 12,
}

impl From<line::fs::FileType> for DirentType {
    fn from(value: line::fs::FileType) -> Self {
        match value {
            line::fs::FileType::RegularFile => DirentType::Regular,
            line::fs::FileType::Directory => DirentType::Directory,
            line::fs::FileType::CharacterDevice => DirentType::CharDevice,
            line::fs::FileType::Symlink => DirentType::SymLink,
            line::fs::FileType::Fifo => DirentType::NamedPipe,
            _ => DirentType::Unknown,
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[repr(C, packed)]
#[derive(Clone, Default, PartialEq, Debug, FromBytes, IntoBytes)]
pub struct FileStat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_nlink: u64,
    pub st_mode: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    #[expect(clippy::pub_underscore_fields)]
    pub __pad0: core::ffi::c_int,
    pub st_rdev: u64,
    pub st_size: usize,
    pub st_blksize: usize,
    pub st_blocks: i64,
    pub st_atime: i64,
    pub st_atime_nsec: i64,
    pub st_mtime: i64,
    pub st_mtime_nsec: i64,
    pub st_ctime: i64,
    pub st_ctime_nsec: i64,
    #[expect(clippy::pub_underscore_fields)]
    pub __unused: [i64; 3],
}

#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Default, PartialEq, Debug, FromBytes, IntoBytes)]
pub struct FileStat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_mode: u32,
    pub st_nlink: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub st_rdev: u64,
    #[expect(clippy::pub_underscore_fields)]
    pub __pad1: u64,
    pub st_size: i64,
    pub st_blksize: i32,
    #[expect(clippy::pub_underscore_fields)]
    pub __pad2: i32,
    pub st_blocks: i64,
    pub st_atime: i64,
    pub st_atime_nsec: i64,
    pub st_mtime: i64,
    pub st_mtime_nsec: i64,
    pub st_ctime: i64,
    pub st_ctime_nsec: i64,
    #[expect(clippy::pub_underscore_fields)]
    pub __unused: [u32; 2],
}

#[derive(Clone, Copy, FromBytes, IntoBytes)]
#[repr(C, packed)]
pub struct IoWriteVec {
    pub iov_base: UserPtr<u8>,
    pub iov_len: usize,
}

#[derive(Clone, Copy, FromBytes, IntoBytes)]
#[repr(C, packed)]
pub struct IoReadVec {
    pub iov_base: UserPtrMut<u8>,
    pub iov_len: usize,
}

pub type IoVec = IoReadVec;

impl From<line::fs::FileStatus> for FileStat {
    fn from(value: line::fs::FileStatus) -> Self {
        let line::fs::FileStatus {
            file_type,
            mode,
            size,
            owner: line::fs::UserInfo { user, group },
            node_info: line::fs::NodeInfo { dev, ino, rdev },
            blksize,
            atime,
            mtime,
            nlink,
            ..
        } = value;
        let atime_nsec = i64::from(atime.nsec);
        let mtime_nsec = i64::from(mtime.nsec);
        Self {
            st_dev: <_>::try_from(dev).unwrap(),
            st_ino: <_>::try_from(ino).unwrap(),
            st_nlink: if file_type == line::fs::FileType::Directory {
                <_>::try_from(nlink.max(3)).unwrap_or(3)
            } else {
                <_>::try_from(nlink).unwrap_or(1)
            },
            st_mode: (mode.bits() | InodeType::from(file_type) as u32).trunc(),
            st_uid: <_>::from(user),
            st_gid: <_>::from(group),
            st_rdev: rdev
                .map(|r| <_>::try_from(r.get()).unwrap())
                .unwrap_or_default(),
            #[cfg(target_arch = "x86_64")]
            #[allow(clippy::cast_possible_wrap)]
            st_size: size,
            #[cfg(target_arch = "aarch64")]
            #[allow(clippy::cast_possible_wrap)]
            st_size: size as i64,
            #[cfg(target_arch = "x86_64")]
            st_blksize: blksize,
            #[cfg(target_arch = "aarch64")]
            #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
            st_blksize: blksize as i32,
            st_blocks: 0,
            st_atime: atime.sec,
            st_atime_nsec: atime_nsec,
            st_ctime: mtime.sec,
            st_ctime_nsec: mtime_nsec,
            st_mtime: mtime.sec,
            st_mtime_nsec: mtime_nsec,
            ..Default::default()
        }
    }
}

bitflags::bitflags! {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct StatxMask: u32 {
        const STATX_TYPE = 0x0000_0001;
        const STATX_MODE = 0x0000_0002;
        const STATX_NLINK = 0x0000_0004;
        const STATX_UID = 0x0000_0008;
        const STATX_GID = 0x0000_0010;
        const STATX_ATIME = 0x0000_0020;
        const STATX_MTIME = 0x0000_0040;
        const STATX_CTIME = 0x0000_0080;
        const STATX_INO = 0x0000_0100;
        const STATX_SIZE = 0x0000_0200;
        const STATX_BLOCKS = 0x0000_0400;
        const STATX_BASIC_STATS = Self::STATX_TYPE.bits()
            | Self::STATX_MODE.bits()
            | Self::STATX_NLINK.bits()
            | Self::STATX_UID.bits()
            | Self::STATX_GID.bits()
            | Self::STATX_ATIME.bits()
            | Self::STATX_MTIME.bits()
            | Self::STATX_CTIME.bits()
            | Self::STATX_INO.bits()
            | Self::STATX_SIZE.bits()
            | Self::STATX_BLOCKS.bits();
        const STATX_BASIC_FILLED = Self::STATX_BASIC_STATS.bits()
            & !(Self::STATX_ATIME.bits() | Self::STATX_MTIME.bits() | Self::STATX_CTIME.bits());
        const STATX_BTIME = 0x0000_0800;
        const STATX_MNT_ID = 0x0000_1000;
        const STATX_DIOALIGN = 0x0000_2000;
        const STATX_MNT_ID_UNIQUE = 0x0000_4000;
        const STATX_SUBVOL = 0x0000_8000;
        const STATX_WRITE_ATOMIC = 0x0001_0000;
        const STATX_DIO_READ_ALIGN = 0x0002_0000;

        const STATX__RESERVED = 0x8000_0000;

        const _ = !0;
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, FromBytes, IntoBytes, Immutable)]
pub struct StatxTimestamp {
    pub tv_sec: i64,
    pub tv_nsec: u32,
    #[expect(clippy::pub_underscore_fields)]
    pub __reserved: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, FromBytes, IntoBytes, Immutable)]
pub struct Statfs {
    pub f_type: i64,
    pub f_bsize: i64,
    pub f_blocks: u64,
    pub f_bfree: u64,
    pub f_bavail: u64,
    pub f_files: u64,
    pub f_ffree: u64,
    pub f_fsid: [i32; 2],
    pub f_namelen: i64,
    pub f_frsize: i64,
    pub f_flags: i64,
    pub f_spare: [i64; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, FromBytes, IntoBytes, Immutable)]
pub struct Statx {
    pub stx_mask: u32,
    pub stx_blksize: u32,
    pub stx_attributes: u64,
    pub stx_nlink: u32,
    pub stx_uid: u32,
    pub stx_gid: u32,
    pub stx_mode: u16,
    #[expect(clippy::pub_underscore_fields)]
    pub __spare0: [u16; 1],
    pub stx_ino: u64,
    pub stx_size: u64,
    pub stx_blocks: u64,
    pub stx_attributes_mask: u64,
    pub stx_atime: StatxTimestamp,
    pub stx_btime: StatxTimestamp,
    pub stx_ctime: StatxTimestamp,
    pub stx_mtime: StatxTimestamp,
    pub stx_rdev_major: u32,
    pub stx_rdev_minor: u32,
    pub stx_dev_major: u32,
    pub stx_dev_minor: u32,
    pub stx_mnt_id: u64,
    pub stx_dio_mem_align: u32,
    pub stx_dio_offset_align: u32,
    #[expect(clippy::pub_underscore_fields)]
    pub __spare3: [u64; 12],
}

fn dev_major(dev: u64) -> u32 {
    (((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff)).trunc()
}
fn dev_minor(dev: u64) -> u32 {
    ((dev & 0xff) | ((dev >> 12) & !0xff)).trunc()
}

impl From<line::fs::FileStatus> for Statx {
    fn from(value: line::fs::FileStatus) -> Self {
        let line::fs::FileStatus {
            file_type,
            mode,
            size,
            owner: line::fs::UserInfo { user, group },
            node_info: line::fs::NodeInfo { dev, ino, rdev },
            blksize,
            atime,
            mtime,
            nlink,
            ..
        } = value;
        let dev = dev as u64;
        let rdev = rdev.map_or(0u64, |r| r.get() as u64);
        Self {
            stx_mask: StatxMask::STATX_BASIC_STATS.bits(),
            stx_blksize: blksize.trunc(),
            stx_nlink: u32::try_from(nlink).unwrap_or(1),
            stx_uid: u32::from(user),
            stx_gid: u32::from(group),
            stx_mode: (mode.bits() | InodeType::from(file_type) as u32).trunc(),
            stx_ino: ino as u64,
            stx_size: size as u64,
            stx_blocks: 0,
            stx_atime: statx_timestamp(atime.sec, i64::from(atime.nsec)),
            stx_ctime: statx_timestamp(mtime.sec, i64::from(mtime.nsec)),
            stx_mtime: statx_timestamp(mtime.sec, i64::from(mtime.nsec)),
            stx_rdev_major: dev_major(rdev),
            stx_rdev_minor: dev_minor(rdev),
            stx_dev_major: dev_major(dev),
            stx_dev_minor: dev_minor(dev),
            ..Default::default()
        }
    }
}

fn statx_timestamp(seconds: i64, nanoseconds: i64) -> StatxTimestamp {
    StatxTimestamp {
        tv_sec: seconds,
        tv_nsec: u32::try_from(nanoseconds).unwrap_or(u32::MAX),
        ..Default::default()
    }
}

impl From<FileStat> for Statx {
    fn from(value: FileStat) -> Self {
        Self {
            stx_mask: StatxMask::STATX_BASIC_STATS.bits(),
            #[cfg(target_arch = "x86_64")]
            stx_blksize: value.st_blksize.trunc(),
            #[cfg(target_arch = "aarch64")]
            stx_blksize: value.st_blksize.reinterpret_as_unsigned(),
            stx_nlink: value.st_nlink.trunc(),
            stx_uid: value.st_uid,
            stx_gid: value.st_gid,
            stx_mode: value.st_mode.trunc(),
            stx_ino: value.st_ino,
            #[cfg(target_arch = "x86_64")]
            stx_size: value.st_size as u64,
            #[cfg(target_arch = "aarch64")]
            stx_size: value.st_size.reinterpret_as_unsigned(),
            stx_blocks: value.st_blocks.reinterpret_as_unsigned(),
            stx_atime: statx_timestamp(value.st_atime, value.st_atime_nsec),
            stx_ctime: statx_timestamp(value.st_ctime, value.st_ctime_nsec),
            stx_mtime: statx_timestamp(value.st_mtime, value.st_mtime_nsec),
            stx_rdev_major: dev_major(value.st_rdev),
            stx_rdev_minor: dev_minor(value.st_rdev),
            stx_dev_major: dev_major(value.st_dev),
            stx_dev_minor: dev_minor(value.st_dev),
            ..Default::default()
        }
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum FcntlArg {
    GETFD,
    SETFD(FileDescriptorFlags),
    GETFL,
    SETFL(OFlags),
    GETLK(UserPtrMut<Flock>),
    SETLK(UserPtr<Flock>),
    SETLKW(UserPtr<Flock>),
    ADD_SEALS(u32),
    GET_SEALS,
    DUPFD { cloexec: bool, min_fd: u32 },
    SETOWN(i32),
    GETOWN,
    PIPE_SZ,
}

#[repr(i16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, IntEnum)]
pub enum FlockType {
    ReadLock = 0,
    WriteLock = 1,
    Unlock = 2,
}

#[repr(C)]
#[derive(Clone, Debug, FromBytes, IntoBytes)]
pub struct Flock {
    pub type_: i16,
    pub whence: i16,
    #[cfg(target_pointer_width = "64")]
    #[doc(hidden)]
    pub __pad0: u32,
    pub start: usize,
    pub len: isize,
    pub pid: i32,
    #[cfg(target_pointer_width = "64")]
    #[doc(hidden)]
    pub __pad1: u32,
}

const F_DUPFD: i32 = 0;
const F_DUPFD_CLOEXEC: i32 = 1030;
const F_ADD_SEALS: i32 = 1033;
const F_GET_SEALS: i32 = 1034;
const F_GETFD: i32 = 1;
const F_SETFD: i32 = 2;
const F_GETFL: i32 = 3;
const F_SETFL: i32 = 4;
const F_GETLK: i32 = 5;
const F_SETLK: i32 = 6;
const F_SETLKW: i32 = 7;
const F_SETOWN: i32 = 8;
const F_GETOWN: i32 = 9;
const F_SETPIPE_SZ: i32 = 1031;
const F_GETPIPE_SZ: i32 = 1032;

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy)]
    pub struct FileDescriptorFlags: u32 {
        const FD_CLOEXEC = 0x1;
        const _ = !0;
    }
}

impl FcntlArg {
    #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
    pub fn try_from(cmd: i32, arg: usize) -> Option<Self> {
        Some(match cmd {
            F_GETFD => Self::GETFD,
            F_SETFD => Self::SETFD(FileDescriptorFlags::from_bits_truncate(arg.trunc())),
            F_GETFL => Self::GETFL,
            F_SETFL => Self::SETFL(OFlags::from_bits_truncate(arg.trunc())),
            F_GETLK => Self::GETLK(UserPtrMut::from_usize(arg)),
            F_SETLK => Self::SETLK(UserPtr::from_usize(arg)),
            F_SETLKW => Self::SETLKW(UserPtr::from_usize(arg)),
            F_DUPFD => Self::DUPFD {
                cloexec: false,
                min_fd: arg.trunc(),
            },
            F_DUPFD_CLOEXEC => Self::DUPFD {
                cloexec: true,
                min_fd: arg.trunc(),
            },
            F_ADD_SEALS => Self::ADD_SEALS(arg.trunc()),
            F_GET_SEALS => Self::GET_SEALS,
            F_SETOWN => Self::SETOWN(arg as i32),
            F_GETOWN => Self::GETOWN,
            F_SETPIPE_SZ | F_GETPIPE_SZ => Self::PIPE_SZ,
            _ => return None,
        })
    }
}

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy)]
    pub struct EfdFlags: core::ffi::c_uint {
        const SEMAPHORE = 1;
        const CLOEXEC = line::fs::OFlags::CLOEXEC.bits();
        const NONBLOCK = line::fs::OFlags::NONBLOCK.bits();
        const _ = !0;
    }
}

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy)]
    pub struct SfdFlags: core::ffi::c_uint {
        const CLOEXEC = line::fs::OFlags::CLOEXEC.bits();
        const NONBLOCK = line::fs::OFlags::NONBLOCK.bits();
        const _ = !0;
    }
}

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy)]
    pub struct TfdFlags: core::ffi::c_uint {
        const CLOEXEC = line::fs::OFlags::CLOEXEC.bits();
        const NONBLOCK = line::fs::OFlags::NONBLOCK.bits();
        const _ = !0;
    }
}

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy)]
    pub struct TfdSettimeFlags: core::ffi::c_uint {
        const TIMER_ABSTIME = 1 << 0;
        const TIMER_CANCEL_ON_SET = 1 << 1;
        const _ = !0;
    }
}

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy)]
    pub struct MfdFlags: core::ffi::c_uint {
        const CLOEXEC = 0x0001;
        const ALLOW_SEALING = 0x0002;
        const HUGETLB = 0x0004;
        const NOEXEC_SEAL = 0x0008;
        const EXEC = 0x0010;
        const _ = !0;
    }
}

type cc_t = ::core::ffi::c_uchar;
type tcflag_t = ::core::ffi::c_uint;
#[repr(C)]
#[derive(Debug, Clone, Default, FromBytes, IntoBytes)]
pub struct Termios {
    pub c_iflag: tcflag_t,
    pub c_oflag: tcflag_t,
    pub c_cflag: tcflag_t,
    pub c_lflag: tcflag_t,
    pub c_line: cc_t,
    pub c_cc: [cc_t; 19usize],
}

#[repr(C)]
#[derive(Debug, Clone, Default, FromBytes, IntoBytes)]
pub struct Termios2 {
    pub c_iflag: tcflag_t,
    pub c_oflag: tcflag_t,
    pub c_cflag: tcflag_t,
    pub c_lflag: tcflag_t,
    pub c_line: cc_t,
    pub c_cc: [cc_t; 19usize],
    pub c_ispeed: tcflag_t,
    pub c_ospeed: tcflag_t,
}

pub const CBAUD: tcflag_t = 0o000017;
pub const CBAUDEX: tcflag_t = 0o010000;

const BAUD_TABLE: [u32; 31] = [
    0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400, 57600,
    115200, 230400, 460800, 500000, 576000, 921600, 1000000, 1152000, 1500000, 2000000, 2500000,
    3000000, 3500000, 4000000,
];

pub fn baud_from_cflag(c_cflag: tcflag_t) -> u32 {
    let index = (c_cflag & CBAUD) as usize + if c_cflag & CBAUDEX != 0 { 15 } else { 0 };
    BAUD_TABLE.get(index).copied().unwrap_or(0)
}

impl From<Termios> for Termios2 {
    fn from(t: Termios) -> Self {
        let baud = baud_from_cflag(t.c_cflag);
        Self {
            c_iflag: t.c_iflag,
            c_oflag: t.c_oflag,
            c_cflag: t.c_cflag,
            c_lflag: t.c_lflag,
            c_line: t.c_line,
            c_cc: t.c_cc,
            c_ispeed: baud,
            c_ospeed: baud,
        }
    }
}

impl From<Termios2> for Termios {
    fn from(t: Termios2) -> Self {
        Self {
            c_iflag: t.c_iflag,
            c_oflag: t.c_oflag,
            c_cflag: t.c_cflag,
            c_lflag: t.c_lflag,
            c_line: t.c_line,
            c_cc: t.c_cc,
        }
    }
}

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy)]
    pub struct OFlagBits: tcflag_t {
        const OPOST = 0o0000001;
        const ONLCR = 0o0000004;
        const _ = !0;
    }
}

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy)]
    pub struct LFlagBits: tcflag_t {
        const ISIG = 0o0000001;
        const ECHO = 0o0000010;
        const _ = !0;
    }
}

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy)]
    pub struct IFlagBits: tcflag_t {
        const ICRNL = 0o0000400;
        const _ = !0;
    }
}

pub const DEFAULT_C_CFLAG: tcflag_t = 0o17 | 0o60 | 0o200;

pub const VINTR: usize = 0;
pub const VQUIT: usize = 1;
pub const VSUSP: usize = 10;
pub const DEFAULT_C_CC: [u8; 19] = [
    0x03, 0x1c, 0x7f, 0x15, 0x04, 0, 1, 0, 0x11, 0x13, 0x1a, 0, 0x12, 0x0f, 0x17, 0x16, 0, 0, 0,
];

pub const OPOST: tcflag_t = OFlagBits::OPOST.bits();
pub const ONLCR: tcflag_t = OFlagBits::ONLCR.bits();
pub const ECHO: tcflag_t = LFlagBits::ECHO.bits();

#[derive(Debug, Clone, Default, FromBytes, IntoBytes)]
#[repr(C)]
pub struct Winsize {
    pub row: u16,
    pub col: u16,
    pub xpixel: u16,
    pub ypixel: u16,
}

#[derive(Debug, Clone, Default, FromBytes, IntoBytes)]
#[repr(C)]
pub struct InputId {
    pub bustype: u16,
    pub vendor: u16,
    pub product: u16,
    pub version: u16,
}

pub const BUS_VIRTUAL: u16 = 0x06;
pub const EV_VERSION: i32 = 0x01_0001;

pub const DRM_IOCTL_MODE_GETRESOURCES: u32 = 0xC040_64A0;
pub const DRM_IOCTL_MODE_GETCRTC: u32 = 0xC068_64A1;
pub const DRM_IOCTL_MODE_SETCRTC: u32 = 0xC068_64A2;
pub const DRM_IOCTL_MODE_GETENCODER: u32 = 0xC014_64A6;
pub const DRM_IOCTL_MODE_GETCONNECTOR: u32 = 0xC050_64A7;
pub const DRM_IOCTL_MODE_CREATE_DUMB: u32 = 0xC020_64B2;
pub const DRM_IOCTL_MODE_MAP_DUMB: u32 = 0xC010_64B3;
pub const DRM_IOCTL_MODE_DESTROY_DUMB: u32 = 0xC004_64B4;
pub const DRM_IOCTL_MODE_GETPLANERESOURCES: u32 = 0xC010_64B5;
pub const DRM_IOCTL_MODE_GETPLANE: u32 = 0xC020_64B6;
pub const DRM_IOCTL_MODE_SETPLANE: u32 = 0xC030_64B7;
pub const DRM_IOCTL_MODE_ADDFB: u32 = 0xC01C_64AE;
pub const DRM_IOCTL_MODE_ADDFB2: u32 = 0xC068_64B8;
pub const DRM_IOCTL_MODE_PAGE_FLIP: u32 = 0xC018_64B0;

pub const DRM_IOCTL_MODE_DIRTYFB: u32 = 0xC018_64B1;
pub const DRM_IOCTL_VERSION: u32 = 0xC040_6400;
pub const DRM_IOCTL_GET_CAP: u32 = 0xC010_640C;
pub const DRM_IOCTL_SET_CLIENT_CAP: u32 = 0x4010_640D;
pub const DRM_IOCTL_SET_MASTER: u32 = 0x0000_641E;
pub const DRM_IOCTL_DROP_MASTER: u32 = 0x0000_641F;
pub const DRM_IOCTL_GET_MAGIC: u32 = 0x8004_6402;
pub const DRM_IOCTL_AUTH_MAGIC: u32 = 0x4004_6411;
pub const DRM_AUTH_MAGIC_VALUE: u32 = 0xd12d_0001;
pub const DRM_IOCTL_MODE_GETPROPERTY: u32 = 0xC040_64AA;
pub const DRM_IOCTL_MODE_OBJ_GETPROPERTIES: u32 = 0xC020_64B9;
pub const DRM_IOCTL_MODE_CONNECTOR_SETPROPERTY: u32 = 0xC010_64AB;
pub const DRM_IOCTL_MODE_OBJ_SETPROPERTY: u32 = 0xC018_64BA;
pub const DRM_IOCTL_MODE_GETPROPBLOB: u32 = 0xC010_64AC;
pub const DRM_MODE_OBJECT_CONNECTOR: u32 = 0xc0c0_c0c0;
pub const DRM_MODE_OBJECT_PLANE: u32 = 0xeeee_eeee;
pub const DRM_MODE_PROP_ENUM: u32 = 1 << 3;
pub const VIRTUAL_PLANE_TYPE_PROP_ID: u32 = 100;
pub const VIRTUAL_PLANE_TYPE_VALUE: u64 = 1;
pub const DRM_MODE_PROP_BLOB: u32 = 1 << 4;
pub const VIRTUAL_CONNECTOR_DPMS_PROP_ID: u32 = 101;
pub const VIRTUAL_CONNECTOR_DPMS_VALUE: u64 = 0;
pub const VIRTUAL_CONNECTOR_EDID_PROP_ID: u32 = 102;
pub const VIRTUAL_CONNECTOR_EDID_BLOB_ID: u32 = 200;
pub const DRM_CAP_DUMB_BUFFER: u64 = 0x1;
pub const DRM_CLIENT_CAP_UNIVERSAL_PLANES: u64 = 0x2;
pub const DRM_CAP_TIMESTAMP_MONOTONIC: u64 = 0x6;
pub const DRM_CAP_PRIME: u64 = 0x5;
pub const DRM_PRIME_CAP_IMPORT: u64 = 0x1;
pub const DRM_PRIME_CAP_EXPORT: u64 = 0x2;
pub const DRM_IOCTL_PRIME_HANDLE_TO_FD: u32 = 0xC00C_642D;
pub const DRM_IOCTL_PRIME_FD_TO_HANDLE: u32 = 0xC00C_642E;
pub const DRM_IOCTL_GEM_CLOSE: u32 = 0x4008_6409;
#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmGemClose {
    pub handle: u32,
    pub pad: u32,
}
#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmPrimeHandle {
    pub handle: u32,
    pub flags: u32,
    pub fd: i32,
}
pub const DRM_CAP_CRTC_IN_VBLANK_EVENT: u64 = 0x12;

pub const DRM_CAP_CURSOR_WIDTH: u64 = 0x8;
pub const DRM_CAP_CURSOR_HEIGHT: u64 = 0x9;

pub const VT_OPENQRY: u32 = 0x5600;
pub const VT_GETMODE: u32 = 0x5601;
pub const VT_SETMODE: u32 = 0x5602;
pub const VT_GETSTATE: u32 = 0x5603;
pub const VT_ACTIVATE: u32 = 0x5606;
pub const VT_WAITACTIVE: u32 = 0x5607;
pub const VT_AUTO: u8 = 0x00;
pub const KDSETMODE: u32 = 0x4B3A;
pub const KDSKBMODE: u32 = 0x4B45;
pub const KD_GRAPHICS: i32 = 0x01;
pub const EVIOCREVOKE: u32 = 0x4004_4591;
pub const EVIOCGVERSION: u32 = 0x8004_4501;
pub const EVIOCGID: u32 = 0x8008_4502;
pub const KD_TEXT: i32 = 0x00;

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct VtStat {
    pub v_active: u16,
    pub v_signal: u16,
    pub v_state: u16,
}

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct VtMode {
    pub mode: u8,
    pub waitv: u8,
    pub relsig: i16,
    pub acqsig: i16,
    pub frsig: i16,
}

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmModeCreateDumb {
    pub height: u32,
    pub width: u32,
    pub bpp: u32,
    pub flags: u32,
    pub handle: u32,
    pub pitch: u32,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmModeMapDumb {
    pub handle: u32,
    pub pad: u32,
    pub offset: u64,
}

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmModeDestroyDumb {
    pub handle: u32,
}

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmModeFbCmd {
    pub fb_id: u32,
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub bpp: u32,
    pub depth: u32,
    pub handle: u32,
}

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmModeFbCmd2 {
    pub fb_id: u32,
    pub width: u32,
    pub height: u32,
    pub pixel_format: u32,
    pub flags: u32,
    pub handles: [u32; 4],
    pub pitches: [u32; 4],
    pub offsets: [u32; 4],
    _pad: u32,
    pub modifier: [u64; 4],
}

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmModeModeinfo {
    pub clock: u32,
    pub hdisplay: u16,
    pub hsync_start: u16,
    pub hsync_end: u16,
    pub htotal: u16,
    pub hskew: u16,
    pub vdisplay: u16,
    pub vsync_start: u16,
    pub vsync_end: u16,
    pub vtotal: u16,
    pub vscan: u16,
    pub vrefresh: u32,
    pub flags: u32,
    pub r#type: u32,
    pub name: [u8; 32],
}

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmModeCardRes {
    pub fb_id_ptr: u64,
    pub crtc_id_ptr: u64,
    pub connector_id_ptr: u64,
    pub encoder_id_ptr: u64,
    pub count_fbs: u32,
    pub count_crtcs: u32,
    pub count_connectors: u32,
    pub count_encoders: u32,
    pub min_width: u32,
    pub max_width: u32,
    pub min_height: u32,
    pub max_height: u32,
}

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmModeGetConnector {
    pub encoders_ptr: u64,
    pub modes_ptr: u64,
    pub props_ptr: u64,
    pub prop_values_ptr: u64,
    pub count_modes: u32,
    pub count_props: u32,
    pub count_encoders: u32,
    pub encoder_id: u32,
    pub connector_id: u32,
    pub connector_type: u32,
    pub connector_type_id: u32,
    pub connection: u32,
    pub mm_width: u32,
    pub mm_height: u32,
    pub subpixel: u32,
    pub pad: u32,
}

pub const DRM_MODE_CONNECTOR_VIRTUAL: u32 = 15;
pub const DRM_MODE_ENCODER_VIRTUAL: u32 = 5;

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmModeGetEncoder {
    pub encoder_id: u32,
    pub encoder_type: u32,
    pub crtc_id: u32,
    pub possible_crtcs: u32,
    pub possible_clones: u32,
}

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmModeCrtc {
    pub set_connectors_ptr: u64,
    pub count_connectors: u32,
    pub crtc_id: u32,
    pub fb_id: u32,
    pub x: u32,
    pub y: u32,
    pub gamma_size: u32,
    pub mode_valid: u32,
    pub mode: DrmModeModeinfo,
}

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmModeGetPlaneRes {
    pub plane_id_ptr: u64,
    pub count_planes: u32,
    _pad: u32,
}

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmModeGetPlane {
    pub plane_id: u32,
    pub crtc_id: u32,
    pub fb_id: u32,
    pub possible_crtcs: u32,
    pub gamma_size: u32,
    pub count_format_types: u32,
    pub format_type_ptr: u64,
}

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmModeSetPlane {
    pub plane_id: u32,
    pub crtc_id: u32,
    pub fb_id: u32,
    pub flags: u32,
    pub crtc_x: i32,
    pub crtc_y: i32,
    pub crtc_w: u32,
    pub crtc_h: u32,
    pub src_x: u32,
    pub src_y: u32,
    pub src_h: u32,
    pub src_w: u32,
}

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmModeObjGetProperties {
    pub props_ptr: u64,
    pub prop_values_ptr: u64,
    pub count_props: u32,
    pub obj_id: u32,
    pub obj_type: u32,
    _pad: u32,
}

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmModeGetProperty {
    pub values_ptr: u64,
    pub enum_blob_ptr: u64,
    pub prop_id: u32,
    pub flags: u32,
    pub name: [u8; 32],
    pub count_values: u32,
    pub count_enum_blobs: u32,
}

#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmModePropertyEnum {
    pub value: u64,
    pub name: [u8; 32],
}

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmModeConnectorSetProperty {
    pub value: u64,
    pub prop_id: u32,
    pub connector_id: u32,
}

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmModeObjSetProperty {
    pub value: u64,
    pub prop_id: u32,
    pub obj_id: u32,
    pub obj_type: u32,
    _pad: u32,
}

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmModeGetBlob {
    pub blob_id: u32,
    pub length: u32,
    pub data: u64,
}

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmVersion {
    pub version_major: i32,
    pub version_minor: i32,
    pub version_patchlevel: i32,
    _pad: u32,
    pub name_len: u64,
    pub name: u64,
    pub date_len: u64,
    pub date: u64,
    pub desc_len: u64,
    pub desc: u64,
}

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmGetCap {
    pub capability: u64,
    pub value: u64,
}

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmAuth {
    pub magic: u32,
}

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmSetClientCap {
    pub capability: u64,
    pub value: u64,
}

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmModeCrtcPageFlip {
    pub crtc_id: u32,
    pub fb_id: u32,
    pub flags: u32,
    pub reserved: u32,
    pub user_data: u64,
}

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmModeFbDirtyCmd {
    pub fb_id: u32,
    pub flags: u32,
    pub color: u32,
    pub num_clips: u32,
    pub clips_ptr: u64,
}

pub const DRM_MODE_PAGE_FLIP_EVENT: u32 = 0x01;

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmEvent {
    pub r#type: u32,
    pub length: u32,
}

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct DrmEventVblank {
    pub base: DrmEvent,
    pub user_data: u64,
    pub tv_sec: u32,
    pub tv_usec: u32,
    pub sequence: u32,
    pub crtc_id: u32,
}

pub const DRM_EVENT_FLIP_COMPLETE: u32 = 0x02;

#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct InputEvent {
    pub tv_sec: u64,
    pub tv_usec: u64,
    pub r#type: u16,
    pub code: u16,
    pub value: i32,
}

pub const EV_SYN: u16 = 0x00;
pub const EV_KEY: u16 = 0x01;
pub const EV_REL: u16 = 0x02;

pub const SYN_REPORT: u16 = 0;

pub const REL_X: u16 = 0x00;
pub const REL_Y: u16 = 0x01;
pub const REL_WHEEL: u16 = 0x08;

pub const BTN_LEFT: u16 = 0x110;
pub const BTN_RIGHT: u16 = 0x111;
pub const BTN_MIDDLE: u16 = 0x112;

pub const KEY_ESC: u16 = 1;
pub const KEY_1: u16 = 2;
pub const KEY_2: u16 = 3;
pub const KEY_3: u16 = 4;
pub const KEY_4: u16 = 5;
pub const KEY_5: u16 = 6;
pub const KEY_6: u16 = 7;
pub const KEY_7: u16 = 8;
pub const KEY_8: u16 = 9;
pub const KEY_9: u16 = 10;
pub const KEY_0: u16 = 11;
pub const KEY_MINUS: u16 = 12;
pub const KEY_EQUAL: u16 = 13;
pub const KEY_BACKSPACE: u16 = 14;
pub const KEY_TAB: u16 = 15;
pub const KEY_Q: u16 = 16;
pub const KEY_W: u16 = 17;
pub const KEY_E: u16 = 18;
pub const KEY_R: u16 = 19;
pub const KEY_T: u16 = 20;
pub const KEY_Y: u16 = 21;
pub const KEY_U: u16 = 22;
pub const KEY_I: u16 = 23;
pub const KEY_O: u16 = 24;
pub const KEY_P: u16 = 25;
pub const KEY_LEFTBRACE: u16 = 26;
pub const KEY_RIGHTBRACE: u16 = 27;
pub const KEY_ENTER: u16 = 28;
pub const KEY_LEFTCTRL: u16 = 29;
pub const KEY_A: u16 = 30;
pub const KEY_S: u16 = 31;
pub const KEY_D: u16 = 32;
pub const KEY_F: u16 = 33;
pub const KEY_G: u16 = 34;
pub const KEY_H: u16 = 35;
pub const KEY_J: u16 = 36;
pub const KEY_K: u16 = 37;
pub const KEY_L: u16 = 38;
pub const KEY_SEMICOLON: u16 = 39;
pub const KEY_APOSTROPHE: u16 = 40;
pub const KEY_GRAVE: u16 = 41;
pub const KEY_LEFTSHIFT: u16 = 42;
pub const KEY_BACKSLASH: u16 = 43;
pub const KEY_Z: u16 = 44;
pub const KEY_X: u16 = 45;
pub const KEY_C: u16 = 46;
pub const KEY_V: u16 = 47;
pub const KEY_B: u16 = 48;
pub const KEY_N: u16 = 49;
pub const KEY_M: u16 = 50;
pub const KEY_COMMA: u16 = 51;
pub const KEY_DOT: u16 = 52;
pub const KEY_SLASH: u16 = 53;
pub const KEY_RIGHTSHIFT: u16 = 54;
pub const KEY_LEFTALT: u16 = 56;
pub const KEY_SPACE: u16 = 57;
pub const KEY_CAPSLOCK: u16 = 58;
pub const KEY_F1: u16 = 59;
pub const KEY_F2: u16 = 60;
pub const KEY_F3: u16 = 61;
pub const KEY_F4: u16 = 62;
pub const KEY_F5: u16 = 63;
pub const KEY_F6: u16 = 64;
pub const KEY_F7: u16 = 65;
pub const KEY_F8: u16 = 66;
pub const KEY_F9: u16 = 67;
pub const KEY_F10: u16 = 68;
pub const KEY_F11: u16 = 87;
pub const KEY_F12: u16 = 88;
pub const KEY_RIGHTCTRL: u16 = 97;
pub const KEY_RIGHTALT: u16 = 100;
pub const KEY_HOME: u16 = 102;
pub const KEY_UP: u16 = 103;
pub const KEY_PAGEUP: u16 = 104;
pub const KEY_LEFT: u16 = 105;
pub const KEY_RIGHT: u16 = 106;
pub const KEY_END: u16 = 107;
pub const KEY_DOWN: u16 = 108;
pub const KEY_PAGEDOWN: u16 = 109;
pub const KEY_INSERT: u16 = 110;
pub const KEY_DELETE: u16 = 111;

pub const TCGETS: u32 = 0x5401;
pub const TCSETS: u32 = 0x5402;
pub const TCSETSW: u32 = 0x5403;
pub const TCSETSF: u32 = 0x5404;
pub const TCGETS2: u32 = 0x802c_542a;
pub const TCSETS2: u32 = 0x402c_542b;
pub const TCSETSW2: u32 = 0x402c_542c;
pub const TCSETSF2: u32 = 0x402c_542d;
pub const TIOCGWINSZ: u32 = 0x5413;
pub const TIOCSWINSZ: u32 = 0x5414;
pub const FIONBIO: u32 = 0x5421;
pub const FIOCLEX: u32 = 0x5451;
pub const FIONCLEX: u32 = 0x5450;
pub const FIONREAD: u32 = 0x541B;
pub const FIOASYNC: u32 = 0x5452;
pub const TIOCSCTTY: u32 = 0x540E;
pub const TIOCGPGRP: u32 = 0x540F;
pub const TIOCSPGRP: u32 = 0x5410;
pub const TIOCGPTN: u32 = 0x8004_5430;
pub const TIOCSPTLCK: u32 = 0x4004_5431;
pub const TIOCGPTPEER: u32 = 0x5441;
pub const TIOCPKT: u32 = 0x5420;

#[non_exhaustive]
#[derive(Debug)]
pub enum IoctlArg {
    TCGETS(UserPtrMut<Termios>),
    TCSETS(UserPtr<Termios>),
    TCSETSW(UserPtr<Termios>),
    TCSETSF(UserPtr<Termios>),
    TCGETS2(UserPtrMut<Termios2>),
    TCSETS2(UserPtr<Termios2>),
    TCSETSW2(UserPtr<Termios2>),
    TCSETSF2(UserPtr<Termios2>),
    TIOCGWINSZ(UserPtrMut<Winsize>),
    TIOCSWINSZ(UserPtr<Winsize>),
    TIOCGPTN(UserPtrMut<u32>),
    TIOCSPTLCK(UserPtr<i32>),
    TIOCSCTTY(i32),
    TIOCGPTPEER(i32),
    TIOCPKT(UserPtr<i32>),
    TIOCGPGRP(UserPtrMut<i32>),
    TIOCSPGRP(UserPtr<i32>),
    FIONBIO(UserPtr<i32>),
    FIOCLEX,
    FIONCLEX,
    FIONREAD(UserPtrMut<i32>),
    FIOASYNC(UserPtr<i32>),
    DrmModeGetResources(UserPtrMut<DrmModeCardRes>),
    DrmModeGetCrtc(UserPtrMut<DrmModeCrtc>),
    DrmModeSetCrtc(UserPtr<DrmModeCrtc>),
    DrmModeGetEncoder(UserPtrMut<DrmModeGetEncoder>),
    DrmModeGetConnector(UserPtrMut<DrmModeGetConnector>),
    DrmModeCreateDumb(UserPtrMut<DrmModeCreateDumb>),
    DrmModeMapDumb(UserPtrMut<DrmModeMapDumb>),
    DrmModeDestroyDumb(UserPtr<DrmModeDestroyDumb>),
    DrmModeAddFb(UserPtrMut<DrmModeFbCmd>),
    DrmModeAddFb2(UserPtrMut<DrmModeFbCmd2>),
    DrmModePageFlip(UserPtr<DrmModeCrtcPageFlip>),
    DrmModeDirtyFb(UserPtr<DrmModeFbDirtyCmd>),
    DrmModeGetPlaneResources(UserPtrMut<DrmModeGetPlaneRes>),
    DrmModeGetPlane(UserPtrMut<DrmModeGetPlane>),
    DrmModeSetPlane(UserPtr<DrmModeSetPlane>),
    DrmVersion(UserPtrMut<DrmVersion>),
    DrmGetCap(UserPtrMut<DrmGetCap>),
    DrmSetClientCap(UserPtr<DrmSetClientCap>),
    DrmSetMaster,
    DrmDropMaster,
    DrmGetMagic(UserPtrMut<DrmAuth>),
    DrmAuthMagic(UserPtr<DrmAuth>),
    DrmModeObjGetProperties(UserPtrMut<DrmModeObjGetProperties>),
    DrmModeGetProperty(UserPtrMut<DrmModeGetProperty>),
    DrmModeConnectorSetProperty(UserPtr<DrmModeConnectorSetProperty>),
    DrmModeObjSetProperty(UserPtr<DrmModeObjSetProperty>),
    DrmModeGetPropBlob(UserPtrMut<DrmModeGetBlob>),
    DrmPrimeHandleToFd(UserPtrMut<DrmPrimeHandle>),
    DrmPrimeFdToHandle(UserPtrMut<DrmPrimeHandle>),
    DrmGemClose(UserPtr<DrmGemClose>),
    VtOpenQry(UserPtrMut<i32>),
    VtGetState(UserPtrMut<VtStat>),
    VtSetMode(UserPtr<VtMode>),
    VtGetMode(UserPtrMut<VtMode>),
    VtActivate(i32),
    VtWaitActive(i32),
    KdSetMode(i32),
    KdSkbMode(i32),
    EvdevRevoke,
    EvdevGetVersion(UserPtrMut<i32>),
    EvdevGetId(UserPtrMut<InputId>),
    EvdevGetBits {
        ev: u32,
        len: u32,
        arg: UserPtrMut<u8>,
    },
    EvdevGetName {
        len: u32,
        arg: UserPtrMut<u8>,
    },
    EvdevGetPhysOrUniq,
    EvdevGetProp {
        len: u32,
        arg: UserPtrMut<u8>,
    },
    EvdevGetKey {
        len: u32,
        arg: UserPtrMut<u8>,
    },
    EvdevGetLed {
        len: u32,
        arg: UserPtrMut<u8>,
    },
    EvdevGetSwitch {
        len: u32,
        arg: UserPtrMut<u8>,
    },
    Raw {
        cmd: u32,
        arg: UserPtrMut<u8>,
    },
}

bitflags::bitflags! {
    #[derive(Debug)]
    pub struct MRemapFlags: u32 {
        const MREMAP_MAYMOVE = 1;
        const MREMAP_FIXED = 2;
        const MREMAP_DONTUNMAP = 4;
        const _ = !0;
    }
}

#[repr(u32)]
#[non_exhaustive]
#[derive(Debug, IntEnum)]
pub enum AddressFamily {
    UNIX = 1,
    INET = 2,
    INET6 = 10,
    NETLINK = 16,
}

#[repr(u32)]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, IntEnum)]
pub enum SockType {
    Stream = 1,
    Datagram = 2,
    Raw = 3,
    SeqPacket = 5,
}

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy)]
    pub struct SockFlags: core::ffi::c_uint {
        const NONBLOCK = OFlags::NONBLOCK.bits();
        const CLOEXEC = OFlags::CLOEXEC.bits();
        const _ = !0;
    }
}

#[repr(C)]
#[derive(Clone, FromBytes, IntoBytes)]
pub struct Linger {
    pub onoff: u32,
    pub linger: u32,
}

#[repr(u8)]
#[non_exhaustive]
#[derive(IntEnum, Debug)]
pub enum IPProtocol {
    Default = 0,
    ICMP = 1,
    TCP = 6,
    UDP = 17,
    RAW = 255,
}

#[repr(u8)]
#[derive(Debug, IntEnum)]
pub enum UnixProtocol {
    Default = 0,
    UNIX = 1,
}

#[repr(u32)]
#[derive(Debug, IntEnum, Clone, Copy)]
pub enum IpOption {
    TOS = 1,
    TTL = 2,
    PKTINFO = 8,
    MTU_DISCOVER = 10,
    RECVERR = 11,
}

#[repr(u32)]
#[derive(Debug, IntEnum, Clone, Copy)]
pub enum Ipv6Option {
    UNICAST_HOPS = 16,
    MULTICAST_HOPS = 18,
    RECVERR = 25,
    V6ONLY = 26,
    RECVPKTINFO = 49,
}

#[repr(u32)]
#[derive(Debug, IntEnum, Clone, Copy)]
pub enum SocketOption {
    REUSEADDR = 2,
    TYPE = 3,
    ERROR = 4,
    BROADCAST = 6,
    SNDBUF = 7,
    RCVBUF = 8,
    KEEPALIVE = 9,
    PRIORITY = 12,
    REUSEPORT = 15,
    PASSCRED = 16,
    LINGER = 13,
    PEERCRED = 17,
    RCVTIMEO = 20,
    SNDTIMEO = 21,
    RCVLOWAT = 18,
    PROTOCOL = 38,
    DOMAIN = 39,
}

#[repr(u32)]
#[derive(Debug, IntEnum, Clone, Copy)]
pub enum TcpOption {
    NODELAY = 1,
    CORK = 3,
    KEEPIDLE = 4,
    KEEPINTVL = 5,
    KEEPCNT = 6,
    INFO = 11,
    CONGESTION = 13,
}

#[derive(Debug, Clone, Copy)]
pub enum SocketOptionName {
    IP(IpOption),
    IPV6(Ipv6Option),
    Socket(SocketOption),
    TCP(TcpOption),
}

#[repr(u32)]
#[derive(Debug, IntEnum)]
pub enum SocketOptionLevel {
    IP = 0,
    SOCKET = 1,
    TCP = 6,
    UDP = 17,
    IPV6 = 41,
    RAW = 255,
}

impl SocketOptionName {
    pub fn try_from(level: u32, optname: u32) -> Option<Self> {
        let level = SocketOptionLevel::try_from(level).ok()?;
        match level {
            SocketOptionLevel::IP => Some(Self::IP(IpOption::try_from(optname).ok()?)),
            SocketOptionLevel::IPV6 => Some(Self::IPV6(Ipv6Option::try_from(optname).ok()?)),
            SocketOptionLevel::SOCKET => Some(Self::Socket(SocketOption::try_from(optname).ok()?)),
            SocketOptionLevel::TCP => Some(Self::TCP(TcpOption::try_from(optname).ok()?)),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct Ucred {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

cfg_if::cfg_if! {
    if #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))] {
        pub type time_t = i64;
        pub type suseconds_t = u64;
    } else {
        compile_error!("Unsupported architecture");
    }
}

#[derive(
    Debug, Clone, Copy, PartialOrd, PartialEq, Eq, FromBytes, IntoBytes, Default, Immutable,
)]
#[repr(C)]
pub struct Timespec {
    pub tv_sec: i64,

    pub tv_nsec: u64,
}

impl TryFrom<Timespec> for Duration {
    type Error = errno::Errno;

    fn try_from(value: Timespec) -> Result<Self, Self::Error> {
        let nsec: usize = value.tv_nsec.trunc();
        if nsec >= 1_000_000_000 {
            return Err(errno::Errno::EINVAL);
        }
        Ok(Duration::new(
            u64::try_from(value.tv_sec).map_err(|_| errno::Errno::EINVAL)?,
            nsec.trunc(),
        ))
    }
}

impl From<Duration> for Timespec {
    fn from(value: Duration) -> Self {
        Timespec {
            tv_sec: value.as_secs().reinterpret_as_signed(),
            tv_nsec: value.subsec_nanos().into(),
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes)]
pub struct Timespec32 {
    pub tv_sec: i32,
    pub tv_nsec: u32,
}

impl From<Timespec32> for Timespec {
    fn from(value: Timespec32) -> Self {
        Timespec {
            tv_sec: value.tv_sec.into(),
            tv_nsec: value.tv_nsec.into(),
        }
    }
}

impl TryFrom<Timespec32> for Duration {
    type Error = errno::Errno;

    fn try_from(value: Timespec32) -> Result<Self, Self::Error> {
        Timespec::from(value).try_into()
    }
}

impl From<Duration> for Timespec32 {
    fn from(value: Duration) -> Self {
        Timespec32 {
            tv_sec: value.as_secs().reinterpret_as_signed().trunc(),
            tv_nsec: value.subsec_nanos(),
        }
    }
}

#[repr(C)]
#[derive(Default, Clone, Copy, FromBytes, IntoBytes, Immutable)]
pub struct TimeVal {
    tv_sec: time_t,
    tv_usec: suseconds_t,
}
#[repr(C)]
#[derive(Clone, Default, FromBytes, IntoBytes, Immutable)]
pub struct ItimerVal {
    interval: TimeVal,
    value: TimeVal,
}

impl ItimerVal {
    pub fn new(interval: TimeVal, value: TimeVal) -> Self {
        Self { interval, value }
    }

    pub fn single_shot(duration: Duration) -> Self {
        Self::new(TimeVal::from(Duration::ZERO), TimeVal::from(duration))
    }

    pub fn it_interval(&self) -> TimeVal {
        self.interval
    }

    pub fn it_value(&self) -> TimeVal {
        self.value
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
pub struct ItimerSpec {
    pub it_interval: Timespec,
    pub it_value: Timespec,
}

impl TryFrom<TimeVal> for Duration {
    type Error = errno::Errno;

    fn try_from(value: TimeVal) -> Result<Self, Self::Error> {
        let usec: u32 = value.tv_usec.trunc();
        if usec >= 1_000_000 {
            return Err(errno::Errno::EINVAL);
        }
        Ok(Duration::new(
            u64::try_from(value.tv_sec).map_err(|_| errno::Errno::EINVAL)?,
            usec * 1000,
        ))
    }
}

impl From<Duration> for TimeVal {
    fn from(value: Duration) -> Self {
        TimeVal {
            tv_sec: value.as_secs().reinterpret_as_signed().trunc(),
            #[cfg_attr(target_pointer_width = "32", expect(clippy::useless_conversion))]
            tv_usec: value.subsec_micros().into(),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes)]
pub struct TimeZone {
    tz_minuteswest: i32,
    tz_dsttime: i32,
}

impl TimeZone {
    pub fn new(tz_minuteswest: i32, tz_dsttime: i32) -> Self {
        Self {
            tz_minuteswest,
            tz_dsttime,
        }
    }
}

#[repr(u32)]
#[non_exhaustive]
#[derive(Debug, IntEnum)]
pub enum ArchPrctlCode {
    #[cfg(target_arch = "x86_64")]
    SetFs = 0x1002,
    #[cfg(target_arch = "x86_64")]
    GetFs = 0x1003,

    CETStatus = 0x3001,
    CETDisable = 0x3002,
    CETLock = 0x3003,
}

#[non_exhaustive]
#[derive(Debug)]
pub enum ArchPrctlArg {
    #[cfg(target_arch = "x86_64")]
    SetFs(usize),
    #[cfg(target_arch = "x86_64")]
    GetFs(UserPtrMut<usize>),

    CETStatus,
    CETDisable,
    CETLock,
}

#[cfg(target_arch = "x86_64")]
pub unsafe fn rdfsbase() -> usize {
    let ret: usize;
    unsafe {
        core::arch::asm!(
            "rdfsbase {}",
            out(reg) ret,
            options(nostack, nomem, preserves_flags)
        );
    }
    ret
}

#[cfg(target_arch = "x86_64")]
pub unsafe fn wrfsbase(fs_base: usize) {
    unsafe {
        core::arch::asm!(
            "wrfsbase {}",
            in(reg) fs_base,
            options(nostack, nomem, preserves_flags)
        );
    }
}

#[cfg(target_arch = "x86_64")]
pub unsafe fn rdgsbase() -> usize {
    let ret: usize;
    unsafe {
        core::arch::asm!(
            "rdgsbase {}",
            out(reg) ret,
            options(nostack, nomem, preserves_flags)
        );
    }
    ret
}

#[cfg(target_arch = "x86_64")]
pub unsafe fn wrgsbase(gs_base: usize) {
    unsafe {
        core::arch::asm!(
            "wrgsbase {}",
            in(reg) gs_base,
            options(nostack, nomem, preserves_flags)
        );
    }
}

#[derive(Clone, Copy, Debug, FromBytes, IntoBytes)]
#[repr(transparent)]
pub struct CloneFlags(u64);

bitflags::bitflags! {
    impl CloneFlags: u64 {
        const VM      = 0x00000100;
        const FS      = 0x00000200;
        const FILES   = 0x00000400;
        const SIGHAND = 0x00000800;
        const PIDFD   = 0x00001000;
        const PTRACE  = 0x00002000;
        const VFORK   = 0x00004000;
        const PARENT  = 0x00008000;
        const THREAD  = 0x00010000;
        const NEWNS   = 0x00020000;
        const SYSVSEM = 0x00040000;
        const SETTLS  = 0x00080000;

        const PARENT_SETTID  = 0x00100000;
        const CHILD_CLEARTID = 0x00200000;
        const DETACHED      = 0x00400000;
        const UNTRACED       = 0x00800000;
        const CHILD_SETTID   = 0x01000000;
        const NEWCGROUP      = 0x02000000;
        const NEWUTS         = 0x04000000;
        const NEWIPC         = 0x08000000;
        const NEWUSER        = 0x10000000;
        const NEWPID         = 0x20000000;
        const NEWNET         = 0x40000000;
        const IO             = 0x80000000;

        const CLEAR_SIGHAND = 0x100000000;
        const INTO_CGROUP   = 0x200000000;

        const NEWTIME = 0x00000080;

        const _ = !0;
    }
}

#[repr(C, align(8))]
#[derive(Clone, Debug, FromBytes, IntoBytes)]
pub struct CloneArgs {
    pub flags: CloneFlags,
    pub pidfd: u64,
    pub child_tid: u64,
    pub parent_tid: u64,
    pub exit_signal: u64,
    pub stack: u64,
    pub stack_size: u64,
    pub tls: u64,
    pub set_tid: u64,
    pub set_tid_size: u64,
    pub cgroup: u64,
}

pub const TASK_COMM_LEN: usize = 16;

pub struct TaskParams {
    pub pid: i32,
    pub ppid: i32,
    pub uid: u32,
    pub euid: u32,
    pub gid: u32,
    pub egid: u32,
}

#[repr(C)]
#[derive(Clone, FromBytes, IntoBytes)]
pub struct Utsname {
    pub sysname: [u8; 65],
    pub nodename: [u8; 65],
    pub release: [u8; 65],
    pub version: [u8; 65],
    pub machine: [u8; 65],
    pub domainname: [u8; 65],
}

bitflags::bitflags! {
    #[derive(Debug)]
    pub struct RngFlags: i32 {
        const NONBLOCK = 1;
        const RANDOM = 2;
        const _ = !0;
    }
}

#[cfg(not(target_arch = "riscv32"))]
pub type rlim_t = usize;

#[repr(C)]
#[derive(Clone, Debug, FromBytes, IntoBytes)]
pub struct Rlimit {
    pub rlim_cur: rlim_t,
    pub rlim_max: rlim_t,
}

#[repr(C)]
#[derive(Clone, FromBytes, IntoBytes)]
pub struct Rlimit64 {
    pub rlim_cur: u64,
    pub rlim_max: u64,
}

pub fn rlimit_to_rlimit64(rlim: Rlimit) -> Rlimit64 {
    Rlimit64 {
        rlim_cur: if rlim.rlim_cur == rlim_t::MAX {
            u64::MAX
        } else {
            rlim.rlim_cur as u64
        },
        rlim_max: if rlim.rlim_max == rlim_t::MAX {
            u64::MAX
        } else {
            rlim.rlim_max as u64
        },
    }
}

pub fn rlimit64_to_rlimit(rlim: Rlimit64) -> Rlimit {
    Rlimit {
        rlim_cur: if rlim.rlim_cur >= rlim_t::MAX as u64 {
            rlim_t::MAX
        } else {
            rlim.rlim_cur.trunc()
        },
        rlim_max: if rlim.rlim_max >= rlim_t::MAX as u64 {
            rlim_t::MAX
        } else {
            rlim.rlim_max.trunc()
        },
    }
}

#[repr(i32)]
#[derive(Clone, Copy, Debug, IntEnum)]
pub enum RlimitResource {
    CPU = 0,
    FSIZE = 1,
    DATA = 2,
    STACK = 3,
    CORE = 4,
    RSS = 5,
    NPROC = 6,
    NOFILE = 7,
    MEMLOCK = 8,
    AS = 9,
    LOCKS = 10,
    SIGPENDING = 11,
    MSGQUEUE = 12,
    NICE = 13,
    RTPRIO = 14,
    RTTIME = 15,
}
impl RlimitResource {
    pub const RLIM_NLIMITS: usize = RlimitResource::RTTIME as usize + 1;
}

#[repr(C)]
#[derive(Clone, FromBytes, IntoBytes)]
pub struct RobustList {
    pub next: usize,
}

#[repr(C)]
#[derive(Clone, FromBytes, IntoBytes)]
pub struct RobustListHead {
    pub list: RobustList,
    pub futex_offset: usize,
    pub list_op_pending: usize,
}

bitflags::bitflags! {
    #[derive(Debug)]
    pub struct EpollCreateFlags: core::ffi::c_uint {
        const EPOLL_CLOEXEC = line::fs::OFlags::CLOEXEC.bits();
        const _ = !0;
    }
}

#[repr(i32)]
#[derive(Debug, IntEnum, PartialEq, Eq)]
pub enum EpollOp {
    EpollCtlAdd = 1,
    EpollCtlDel = 2,
    EpollCtlMod = 3,
}

#[derive(Clone, Copy, Debug, FromBytes, IntoBytes)]
#[repr(C, packed)]
pub struct EpollEvent {
    pub events: u32,
    pub data: u64,
}

#[derive(Clone, Copy, Debug, FromBytes, IntoBytes)]
#[repr(C)]
pub struct Pollfd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}

#[repr(i32)]
#[derive(Debug, IntEnum)]
pub enum MadviseBehavior {
    Normal = 0,
    Random = 1,
    Sequential = 2,
    WillNeed = 3,
    DontNeed = 4,

    Free = 8,
    Remove = 9,
    DontFork = 10,
    DoFork = 11,
    HWPoison = 100,
    SoftOffline = 101,

    Mergeable = 12,
    Unmergeable = 13,
    HugePage = 14,
    NoHugePage = 15,

    DontDump = 16,
    DoDump = 17,

    WipeOnFork = 18,
    KeepOnFork = 19,

    Cold = 20,
    Pageout = 21,

    PopulateRead = 22,
    PopulateWrite = 23,

    DontNeedLocked = 24,
}

#[derive(Clone, Debug, Default, FromBytes, IntoBytes)]
#[repr(C)]
pub struct Sysinfo {
    pub uptime: usize,
    pub loads: [usize; 3],
    pub totalram: usize,
    pub freeram: usize,
    pub sharedram: usize,
    pub bufferram: usize,
    pub totalswap: usize,
    pub freeswap: usize,
    pub procs: u16,
    pub pad: u16,
    #[allow(clippy::pub_underscore_fields)]
    pub _align: u32,
    pub totalhigh: usize,
    pub freehigh: usize,
    pub mem_unit: u32,
    #[allow(clippy::pub_underscore_fields)]
    pub _f: [u8; 20 - 2 * core::mem::size_of::<usize>() - core::mem::size_of::<u32>()],
    #[allow(clippy::pub_underscore_fields)]
    pub _tail: u32,
}

bitflags::bitflags! {
    pub struct CapSet: u64 {
        const CHOWN = 1 << 0;
        const DAC_OVERRIDE = 1 << 1;
        const DAC_READ_SEARCH = 1 << 2;
        const FOWNER = 1 << 3;
        const FSETID = 1 << 4;
        const KILL = 1 << 5;
        const SETGID = 1 << 6;
        const SETUID = 1 << 7;
        const SETPCAP = 1 << 8;
        const LINUX_IMMUTABLE = 1 << 9;
        const NET_BIND_SERVICE = 1 << 10;
        const NET_BROADCAST = 1 << 11;
        const NET_ADMIN = 1 << 12;
        const NET_RAW = 1 << 13;
        const IPC_LOCK = 1 << 14;
        const IPC_OWNER = 1 << 15;
        const SYS_MODULE = 1 << 16;
        const SYS_RAWIO = 1 << 17;
        const SYS_CHROOT = 1 << 18;
        const SYS_PTRACE = 1 << 19;
        const SYS_PACCT = 1 << 20;
        const SYS_ADMIN = 1 << 21;
        const SYS_BOOT = 1 << 22;
        const SYS_NICE = 1 << 23;
        const SYS_RESOURCE = 1 << 24;
        const SYS_TIME = 1 << 25;
        const SYS_TTY_CONFIG = 1 << 26;
        const MKNOD = 1 << 27;
        const LEASE = 1 << 28;
        const AUDIT_WRITE = 1 << 29;
        const AUDIT_CONTROL = 1 << 30;
        const SETFCAP = 1 << 31;
        const MAC_OVERRIDE = 1 << 32;
        const MAC_ADMIN = 1 << 33;
        const SYSLOG = 1 << 34;
        const WAKE_ALARM = 1 << 35;
        const BLOCK_SUSPEND = 1 << 36;
        const AUDIT_READ = 1 << 37;
        const PERFMON = 1 << 38;
        const BPF = 1 << 39;
        const CHECKPOINT_RESTORE = 1u64 << 40;

        const LAST_CAP = Self::CHECKPOINT_RESTORE.bits();
        const _ = !0;
    }
}

#[repr(C)]
#[derive(Clone, Debug, FromBytes, IntoBytes)]
pub struct CapHeader {
    pub version: u32,
    pub pid: u32,
}

#[repr(C)]
#[derive(Clone, Debug, FromBytes, IntoBytes)]
pub struct CapData {
    pub effective: u32,
    pub permitted: u32,
    pub inheritable: u32,
}

#[repr(C, packed)]
#[derive(Clone, FromBytes, IntoBytes)]
pub struct LinuxDirent64 {
    pub ino: u64,
    pub off: u64,
    pub len: u16,
    pub typ: u8,
    #[allow(clippy::pub_underscore_fields)]
    pub __name: [u8; 0],
}

#[non_exhaustive]
#[repr(i32)]
#[derive(Debug, IntEnum)]
pub enum ClockId {
    RealTime = 0,
    Monotonic = 1,
    ProcessCputimeId = 2,
    ThreadCputimeId = 3,
    MonotonicRaw = 4,
    RealTimeCoarse = 5,
    MonotonicCoarse = 6,
    Boottime = 7,
}

bitflags::bitflags! {
    #[derive(Debug)]
    pub struct TimerFlags: i32 {
        const ABSTIME = 0x1;
        const _ = !0;
    }
}

#[non_exhaustive]
#[repr(i32)]
#[derive(Debug, IntEnum, PartialEq)]
pub enum FutexOperation {
    Wait = 0,
    Wake = 1,
    Requeue = 3,
    CmpRequeue = 4,
    LockPi = 6,
    UnlockPi = 7,
    TrylockPi = 8,
    WaitBitset = 9,
}

bitflags::bitflags! {
    #[derive(Debug)]
    pub struct FutexFlags: i32 {
        const PRIVATE = 0x80;
        const CLOCK_REALTIME = 0x100;
        const _ = !0;

        const FUTEX_CMD_MASK = !(FutexFlags::PRIVATE.bits() | FutexFlags::CLOCK_REALTIME.bits());
    }
}

#[non_exhaustive]
#[derive(Debug)]
pub enum FutexArgs {
    Wait {
        addr: UserPtrMut<u32>,
        flags: FutexFlags,
        val: u32,
        timeout: TimeParam,
    },
    WaitBitset {
        addr: UserPtrMut<u32>,
        flags: FutexFlags,
        val: u32,
        timeout: TimeParam,
        bitmask: u32,
    },
    Wake {
        addr: UserPtrMut<u32>,
        flags: FutexFlags,
        count: u32,
    },
    Requeue {
        addr: UserPtrMut<u32>,
        flags: FutexFlags,
        wake_count: u32,
        requeue_count: u32,
        addr2: UserPtrMut<u32>,
    },
    LockPi {
        addr: UserPtrMut<u32>,
        flags: FutexFlags,
        timeout: TimeParam,
    },
    UnlockPi {
        addr: UserPtrMut<u32>,
        flags: FutexFlags,
    },
    TrylockPi {
        addr: UserPtrMut<u32>,
        flags: FutexFlags,
    },
    CmpRequeue {
        addr: UserPtrMut<u32>,
        flags: FutexFlags,
        wake_count: u32,
        requeue_count: u32,
        addr2: UserPtrMut<u32>,
        expected_value: u32,
    },
}

#[repr(u32)]
#[derive(Debug, IntEnum)]
pub enum PrctlOption {
    SetPDeathSig = 1,
    GetPDeathSig = 2,
    GetDumpable = 3,
    SetDumpable = 4,
    GetUnalign = 5,
    SetUnalign = 6,
    GetKeepCaps = 7,
    SetKeepCaps = 8,
    GetFpEmu = 9,
    SetFpEmu = 10,
    GetFpExc = 11,
    SetFpExc = 12,
    GetTiming = 13,
    SetTiming = 14,
    SetName = 15,
    GetName = 16,
    GetEndian = 19,
    SetEndian = 20,
    GetSeccomp = 21,
    SetSeccomp = 22,
    CapBSetRead = 23,
    CapBSetDrop = 24,
    GetTSC = 25,
    SetTSC = 26,
    GetSecureBits = 27,
    SetSecureBits = 28,
    SetTimerSlack = 29,
    GetTimerSlack = 30,
    TaskPerfEventsDisable = 31,
    TaskPerfEventsEnable = 32,
    MCEKill = 33,
    MCEKillGet = 34,
    SetMM = 35,
    SetChildSubreaper = 36,
    GetChildSubreaper = 37,
    SetNoNewPrivs = 38,
    GetNoNewPrivs = 39,
    GetTidAddress = 40,
    SetTHPDisable = 41,
    GetTHPDisable = 42,
    SetFpMode = 45,
    GetFpMode = 46,
    CapAmbient = 47,
    SetPtracer = 0x59616d61,
}

#[non_exhaustive]
#[derive(Debug)]
pub enum PrctlArg {
    SetName(UserPtr<u8>),
    GetName(UserPtrMut<u8>),
    CapBSetRead(usize),
    SetNoNewPrivs(usize),
    GetNoNewPrivs,
    SetSeccomp { mode: u32, prog: usize },
    GetSeccomp,
    SetPDeathSig(i32),
    SetDumpable(usize),
    GetDumpable,
    SetKeepCaps(usize),
    GetKeepCaps,
    GetSecureBits,
    SetSecureBits(usize),
    SetPtracer(usize),
    CapAmbient(usize),
}

#[repr(i32)]
#[derive(Debug, IntEnum)]
pub enum IntervalTimer {
    Real = 0,
    Virtual = 1,
    Prof = 2,
}

#[derive(Clone, Copy, Debug, FromBytes, IntoBytes)]
#[repr(transparent)]
pub struct ReceiveFlags(u32);

bitflags::bitflags! {
    impl ReceiveFlags: u32 {
        const CMSG_CLOEXEC = 0x40000000;
        const CTRUNC = 0x8;
        const DONTWAIT = 0x40;
        const ERRQUEUE = 0x2000;
        const OOB = 0x1;
        const PEEK = 0x2;
        const TRUNC = 0x20;
        const WAITALL = 0x100;
        const WAITFORONE = 0x10000;
        const _ = !0;
    }
}

#[derive(Clone, Copy, Debug, FromBytes, IntoBytes)]
#[repr(C)]
pub struct SendFlags(u32);

bitflags::bitflags! {
    impl SendFlags: u32 {
        const CONFIRM = 0x800;
        const DONTROUTE = 0x4;
        const DONTWAIT = 0x40;
        const EOR = 0x80;
        const MORE = 0x8000;
        const NOSIGNAL = 0x4000;
        const OOB = 0x1;
        const _ = !0;
    }
}

#[derive(Clone, Copy, FromBytes)]
#[repr(C)]
pub struct SigSetPack {
    pub sigset: UserPtr<SigSet>,
    pub size: usize,
}

#[derive(Debug, Clone, Copy, FromBytes, IntoBytes)]
#[repr(C, packed)]
pub struct UserMsgHdr {
    pub msg_name: UserPtrMut<u8>,
    pub msg_namelen: u32,
    #[cfg(target_pointer_width = "64")]
    _pad: u32,
    pub msg_iov: UserPtr<IoVec>,
    pub msg_iovlen: usize,
    pub msg_control: UserPtr<u8>,
    pub msg_controllen: usize,
    pub msg_flags: ReceiveFlags,
    #[cfg(target_pointer_width = "64")]
    _pad2: u32,
}

#[derive(Debug, Clone, Copy, FromBytes, IntoBytes)]
#[repr(C, packed)]
pub struct UserMmsgHdr {
    pub msg_hdr: UserMsgHdr,
    pub msg_len: u32,
    #[cfg(target_pointer_width = "64")]
    _pad: u32,
}

#[repr(i32)]
#[derive(Debug, IntEnum)]
pub enum SocketcallType {
    Socket = 1,
    Bind = 2,
    Connect = 3,
    Listen = 4,
    Accept = 5,
    GetSockname = 6,
    GetPeername = 7,
    Socketpair = 8,
    Send = 9,
    Recv = 10,
    Sendto = 11,
    Recvfrom = 12,
    Shutdown = 13,
    Setsockopt = 14,
    Getsockopt = 15,
    Sendmsg = 16,
    Recvmsg = 17,
    Accept4 = 18,
    Recvmmsg = 19,
    Sendmmsg = 20,
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, IntEnum)]
pub enum ShutdownHow {
    Read = 0,
    Write = 1,
    Both = 2,
}

impl ShutdownHow {
    #[must_use]
    pub fn is_shutdown_read(self) -> bool {
        matches!(self, Self::Read | Self::Both)
    }
    #[must_use]
    pub fn is_shutdown_write(self) -> bool {
        matches!(self, Self::Write | Self::Both)
    }
}

#[non_exhaustive]
#[derive(Debug)]
pub enum SyscallRequest {
    Exit {
        status: i32,
    },
    ExitGroup {
        status: i32,
    },
    Read {
        fd: i32,
        buf: UserPtrMut<u8>,
        count: usize,
    },
    Write {
        fd: i32,
        buf: UserPtr<u8>,
        count: usize,
    },
    Lseek {
        fd: i32,
        offset: isize,
        whence: i32,
    },
    Close {
        fd: i32,
    },
    CloseRange {
        first: u32,
        last: u32,
        flags: u32,
    },
    Getresuid {
        ruid: UserPtrMut<u32>,
        euid: UserPtrMut<u32>,
        suid: UserPtrMut<u32>,
    },
    Getresgid {
        rgid: UserPtrMut<u32>,
        egid: UserPtrMut<u32>,
        sgid: UserPtrMut<u32>,
    },
    SchedSetAffinity {
        pid: Option<i32>,
        len: usize,
        mask: UserPtr<u8>,
    },
    Fadvise64,
    Fsync {
        fd: i32,
    },
    Fdatasync {
        fd: i32,
    },
    Stat {
        pathname: UserPtr<c_char>,
        buf: UserPtrMut<FileStat>,
    },
    Statfs {
        pathname: UserPtr<c_char>,
        buf: UserPtrMut<Statfs>,
    },
    Fstatfs {
        fd: i32,
        buf: UserPtrMut<Statfs>,
    },
    Fstat {
        fd: i32,
        buf: UserPtrMut<FileStat>,
    },
    Lstat {
        pathname: UserPtr<c_char>,
        buf: UserPtrMut<FileStat>,
    },
    Mkdirat {
        dirfd: i32,
        pathname: UserPtr<c_char>,
        mode: u32,
    },
    Fchmodat {
        dirfd: i32,
        pathname: UserPtr<c_char>,
        mode: u32,
    },
    Fchmod {
        fd: u32,
        mode: u32,
    },
    Fchownat {
        dirfd: i32,
        pathname: UserPtr<c_char>,
        owner: u32,
        group: u32,
    },
    Fchown {
        fd: u32,
        owner: u32,
        group: u32,
    },
    Chdir {
        pathname: UserPtr<c_char>,
    },
    Chroot {
        pathname: UserPtr<c_char>,
    },
    Fchdir {
        fd: u32,
    },
    Mmap {
        addr: usize,
        length: usize,
        prot: ProtFlags,
        flags: MapFlags,
        fd: i32,
        offset: usize,
    },
    Mprotect {
        addr: UserPtrMut<u8>,
        length: usize,
        prot: ProtFlags,
    },
    Munmap {
        addr: UserPtrMut<u8>,
        length: usize,
    },
    Mremap {
        old_addr: UserPtrMut<u8>,
        old_size: usize,
        new_size: usize,
        flags: MRemapFlags,
        new_addr: usize,
    },
    Brk {
        addr: UserPtrMut<u8>,
    },
    RtSigprocmask {
        how: signal::SigmaskHow,
        set: Option<UserPtr<SigSet>>,
        oldset: Option<UserPtrMut<SigSet>>,
        sigsetsize: usize,
    },
    RtSigtimedwait {
        set: UserPtr<SigSet>,
        info: Option<UserPtrMut<signal::Siginfo>>,
        timeout: Option<UserPtr<Timespec>>,
        sigsetsize: usize,
    },
    RtTgsigqueueinfo {
        tgid: i32,
        tid: i32,
        sig: i32,
    },
    RtSigqueueinfo {
        pid: i32,
        sig: i32,
    },
    RtSigsuspend {
        mask: Option<UserPtr<SigSet>>,
        sigsetsize: usize,
    },
    RtSigaction {
        signum: signal::Signal,
        act: Option<UserPtr<signal::SigAction>>,
        oldact: Option<UserPtrMut<signal::SigAction>>,
        sigsetsize: usize,
    },
    RtSigreturn,
    Wait4 {
        pid: i32,
        wstatus: Option<UserPtrMut<i32>>,
        options: i32,
        rusage: Option<UserPtrMut<u8>>,
    },
    Shmget {
        key: i32,
        size: usize,
        shmflg: i32,
    },
    Shmat {
        shmid: i32,
        shmaddr: usize,
        shmflg: i32,
    },
    Shmdt {
        shmaddr: usize,
    },
    Shmctl {
        shmid: i32,
        cmd: i32,
        buf: Option<UserPtrMut<u8>>,
    },
    Waitid {
        idtype: i32,
        id: u32,
        infop: Option<UserPtrMut<i32>>,
        options: i32,
        rusage: Option<UserPtrMut<u8>>,
    },
    Kill {
        pid: i32,
        sig: i32,
    },
    Tkill {
        tid: i32,
        sig: i32,
    },
    Tgkill {
        tgid: i32,
        tid: i32,
        sig: i32,
    },
    Sigaltstack {
        ss: Option<UserPtr<signal::SigAltStack>>,
        old_ss: Option<UserPtrMut<signal::SigAltStack>>,
    },
    Ioctl {
        fd: i32,
        arg: IoctlArg,
    },
    Pread64 {
        fd: i32,
        buf: UserPtrMut<u8>,
        count: usize,
        offset: i64,
    },
    Pwrite64 {
        fd: i32,
        buf: UserPtr<u8>,
        count: usize,
        offset: i64,
    },
    CopyFileRange {
        fd_in: i32,
        off_in: Option<UserPtrMut<i64>>,
        fd_out: i32,
        off_out: Option<UserPtrMut<i64>>,
        len: usize,
        flags: u32,
    },
    Splice {
        fd_in: i32,
        off_in: Option<UserPtrMut<i64>>,
        fd_out: i32,
        off_out: Option<UserPtrMut<i64>>,
        len: usize,
        flags: u32,
    },
    Sendfile {
        out_fd: i32,
        in_fd: i32,
        offset: Option<UserPtrMut<i64>>,
        count: usize,
    },
    Readv {
        fd: i32,
        iovec: UserPtr<IoReadVec>,
        iovcnt: usize,
    },
    Writev {
        fd: i32,
        iovec: UserPtr<IoWriteVec>,
        iovcnt: usize,
    },
    Preadv {
        fd: i32,
        iovec: UserPtr<IoReadVec>,
        iovcnt: usize,
        pos_l: usize,
        pos_h: usize,
    },
    Pwritev {
        fd: i32,
        iovec: UserPtr<IoWriteVec>,
        iovcnt: usize,
        pos_l: usize,
        pos_h: usize,
    },
    Faccessat {
        dirfd: i32,
        pathname: UserPtr<c_char>,
        mode: AccessFlags,
        flags: AtFlags,
    },
    Madvise {
        addr: UserPtrMut<u8>,
        length: usize,
        behavior: MadviseBehavior,
    },
    InotifyInit {
        flags: u32,
    },
    InotifyAddWatch {
        fd: i32,
        pathname: UserPtr<c_char>,
        mask: u32,
    },
    InotifyRmWatch {
        fd: i32,
        wd: i32,
    },
    Mincore {
        addr: UserPtrMut<u8>,
        length: usize,
        vec: UserPtrMut<u8>,
    },
    Msync {
        addr: UserPtrMut<u8>,
        length: usize,
        flags: u32,
    },
    Dup {
        oldfd: i32,
        newfd: Option<i32>,
        flags: Option<line::fs::OFlags>,
    },
    Socket {
        domain: u32,
        type_and_flags: u32,
        protocol: u8,
    },
    Socketpair {
        domain: u32,
        type_and_flags: u32,
        protocol: u8,
        sockvec: UserPtrMut<u32>,
    },
    Connect {
        sockfd: i32,
        sockaddr: UserPtr<u8>,
        addrlen: usize,
    },
    Accept {
        sockfd: i32,
        addr: Option<UserPtrMut<u8>>,
        addrlen: Option<UserPtrMut<u32>>,
        flags: SockFlags,
    },
    Sendto {
        sockfd: i32,
        buf: UserPtr<u8>,
        len: usize,
        flags: SendFlags,
        addr: Option<UserPtr<u8>>,
        addrlen: u32,
    },
    Sendmsg {
        sockfd: i32,
        msg: UserPtr<UserMsgHdr>,
        flags: SendFlags,
    },
    Sendmmsg {
        sockfd: i32,
        msgvec: UserPtrMut<UserMmsgHdr>,
        vlen: u32,
        flags: SendFlags,
    },
    Recvfrom {
        sockfd: i32,
        buf: UserPtrMut<u8>,
        len: usize,
        flags: ReceiveFlags,
        addr: Option<UserPtrMut<u8>>,
        addrlen: UserPtrMut<u32>,
    },
    Recvmsg {
        sockfd: i32,
        msg: UserPtrMut<UserMsgHdr>,
        flags: ReceiveFlags,
    },
    Recvmmsg {
        sockfd: i32,
        msgvec: UserPtrMut<UserMmsgHdr>,
        vlen: u32,
        flags: ReceiveFlags,
        timeout: TimeParam,
    },
    Shutdown {
        sockfd: i32,
        how: i32,
    },
    Bind {
        sockfd: i32,
        sockaddr: UserPtr<u8>,
        addrlen: usize,
    },
    Listen {
        sockfd: i32,
        backlog: u16,
    },
    Setsockopt {
        sockfd: i32,
        level: u32,
        optname: u32,
        optval: UserPtr<u8>,
        optlen: usize,
    },
    Getsockopt {
        sockfd: i32,
        level: u32,
        optname: u32,
        optval: UserPtrMut<u8>,
        optlen: UserPtrMut<u32>,
    },
    Getsockname {
        sockfd: i32,
        addr: UserPtrMut<u8>,
        addrlen: UserPtrMut<u32>,
    },
    Getpeername {
        sockfd: i32,
        addr: UserPtrMut<u8>,
        addrlen: UserPtrMut<u32>,
    },
    Uname {
        buf: UserPtrMut<Utsname>,
    },
    Fcntl {
        fd: i32,
        arg: FcntlArg,
    },
    Flock {
        fd: i32,
        operation: i32,
    },
    Getcwd {
        buf: UserPtrMut<u8>,
        size: usize,
    },
    EpollCtl {
        epfd: i32,
        op: EpollOp,
        fd: i32,
        event: UserPtr<EpollEvent>,
    },
    EpollPwait {
        epfd: i32,
        events: UserPtrMut<EpollEvent>,
        maxevents: u32,
        timeout: i32,
        sigmask: Option<UserPtr<SigSet>>,
        sigsetsize: usize,
    },
    EpollCreate {
        size: i32,
        flags: EpollCreateFlags,
    },
    Ppoll {
        fds: UserPtrMut<Pollfd>,
        nfds: usize,
        timeout: TimeParam,
        sigmask: Option<UserPtr<SigSet>>,
        sigsetsize: usize,
    },
    Pselect {
        nfds: u32,
        readfds: Option<UserPtrMut<usize>>,
        writefds: Option<UserPtrMut<usize>>,
        exceptfds: Option<UserPtrMut<usize>>,
        timeout: TimeParam,
        sigsetpack: Option<UserPtr<SigSetPack>>,
    },
    ArchPrctl {
        arg: ArchPrctlArg,
    },
    Readlink {
        pathname: UserPtr<c_char>,
        buf: UserPtrMut<u8>,
        bufsiz: usize,
    },
    Readlinkat {
        dirfd: i32,
        pathname: UserPtr<c_char>,
        buf: UserPtrMut<u8>,
        bufsiz: usize,
    },
    Openat {
        dirfd: i32,
        pathname: UserPtr<c_char>,
        flags: line::fs::OFlags,
        mode: line::fs::Mode,
    },
    Ftruncate {
        fd: i32,
        length: usize,
    },
    Fallocate {
        fd: i32,
        mode: i32,
        offset: i64,
        len: i64,
    },
    Mknodat {
        dirfd: i32,
        pathname: UserPtr<c_char>,
        mode_and_type: u32,
        dev: u32,
    },
    Unlinkat {
        dirfd: i32,
        pathname: UserPtr<c_char>,
        flags: AtFlags,
    },
    Linkat {
        olddirfd: i32,
        oldpath: UserPtr<c_char>,
        newdirfd: i32,
        newpath: UserPtr<c_char>,
        flags: AtFlags,
    },
    Renameat {
        olddirfd: i32,
        oldpath: UserPtr<c_char>,
        newdirfd: i32,
        newpath: UserPtr<c_char>,
        flags: u32,
    },
    Symlinkat {
        target: UserPtr<c_char>,
        newdirfd: i32,
        linkpath: UserPtr<c_char>,
    },
    Newfstatat {
        dirfd: i32,
        pathname: UserPtr<c_char>,
        buf: UserPtrMut<FileStat>,
        flags: AtFlags,
    },
    Utimensat {
        dirfd: i32,
        pathname: UserPtr<c_char>,
        times: UserPtr<Timespec>,
        flags: AtFlags,
    },
    Eventfd2 {
        initval: u32,
        flags: EfdFlags,
    },
    Signalfd4 {
        fd: i32,
        mask: UserPtr<SigSet>,
        sizemask: usize,
        flags: SfdFlags,
    },
    TimerfdCreate {
        clockid: i32,
        flags: TfdFlags,
    },
    TimerfdSettime {
        fd: i32,
        flags: TfdSettimeFlags,
        new_value: UserPtr<ItimerSpec>,
        old_value: Option<UserPtrMut<ItimerSpec>>,
    },
    TimerfdGettime {
        fd: i32,
        curr_value: UserPtrMut<ItimerSpec>,
    },
    MemfdCreate {
        name: UserPtr<c_char>,
        flags: MfdFlags,
    },
    Pipe2 {
        pipefd: UserPtrMut<u32>,
        flags: line::fs::OFlags,
    },
    Clone {
        args: CloneArgs,
    },
    Clone3 {
        args: UserPtr<CloneArgs>,
    },
    SetThreadArea {
        user_desc: UserPtrMut<u8>,
    },
    ClockGettime {
        clockid: i32,
        tp: TimeParam,
    },
    ClockGetres {
        clockid: i32,
        res: TimeParam,
    },
    ClockNanosleep {
        clockid: i32,
        flags: TimerFlags,
        request: TimeParam,
        remain: TimeParam,
    },
    Gettimeofday {
        tv: Option<UserPtrMut<TimeVal>>,
        tz: Option<UserPtrMut<TimeZone>>,
    },
    Time {
        tloc: Option<UserPtrMut<time_t>>,
    },
    Getrlimit {
        resource: RlimitResource,
        rlim: UserPtrMut<Rlimit>,
    },
    Setrlimit {
        resource: RlimitResource,
        rlim: UserPtr<Rlimit>,
    },
    Prlimit {
        pid: i32,
        resource: RlimitResource,
        new_limit: Option<UserPtr<Rlimit64>>,
        old_limit: Option<UserPtrMut<Rlimit64>>,
    },
    SetTidAddress {
        tidptr: UserPtrMut<i32>,
    },
    Gettid,
    SetRobustList {
        head: usize,
    },
    GetRobustList {
        pid: Option<i32>,
        head: UserPtrMut<usize>,
        len: UserPtrMut<usize>,
    },
    GetRandom {
        buf: UserPtrMut<u8>,
        count: usize,
        flags: RngFlags,
    },
    Getpid,
    Getppid,
    Getpgid {
        pid: i32,
    },
    Setpgid {
        pid: i32,
        pgid: i32,
    },
    Setsid,
    Getuid,
    Geteuid,
    Getgid,
    Getegid,
    Setuid {
        uid: u32,
    },
    Setgid {
        gid: u32,
    },
    Setresuid {
        ruid: u32,
        euid: u32,
        suid: u32,
    },
    Setresgid {
        rgid: u32,
        egid: u32,
        sgid: u32,
    },
    Setreuid {
        ruid: u32,
        euid: u32,
    },
    Setregid {
        rgid: u32,
        egid: u32,
    },
    Getpriority {
        which: i32,
        who: i32,
    },
    Setpriority {
        which: i32,
        who: i32,
        prio: i32,
    },
    Setfsuid {
        uid: u32,
    },
    Setfsgid {
        gid: u32,
    },
    Getgroups {
        size: i32,
        list: UserPtrMut<u32>,
    },
    Setgroups {
        size: usize,
        list: UserPtr<u32>,
    },
    Sysinfo {
        buf: UserPtrMut<Sysinfo>,
    },
    CapGet {
        header: UserPtrMut<CapHeader>,
        data: Option<UserPtrMut<CapData>>,
    },
    CapSet {
        header: UserPtrMut<CapHeader>,
        data: Option<UserPtr<CapData>>,
    },
    Personality {
        persona: u32,
    },
    GetDirent64 {
        fd: i32,
        dirp: UserPtrMut<u8>,
        count: usize,
    },
    SchedGetAffinity {
        pid: Option<i32>,
        len: usize,
        mask: UserPtrMut<u8>,
    },
    SchedYield,
    PidfdOpen {
        pid: i32,
        flags: u32,
    },
    Getrusage {
        who: i32,
        usage: UserPtrMut<u8>,
    },
    SchedGetParam {
        pid: Option<i32>,
        param: UserPtrMut<i32>,
    },
    SchedSetParam {
        pid: Option<i32>,
        param: UserPtr<i32>,
    },
    SchedGetPriorityMax {
        policy: i32,
    },
    SchedGetPriorityMin {
        policy: i32,
    },
    SchedGetScheduler {
        pid: Option<i32>,
    },
    SchedSetScheduler {
        pid: Option<i32>,
        policy: i32,
        param: UserPtr<i32>,
    },
    Futex {
        args: FutexArgs,
    },
    Execve {
        pathname: UserPtr<c_char>,
        argv: UserPtr<UserPtr<c_char>>,
        envp: UserPtr<UserPtr<c_char>>,
    },
    Umask {
        mask: u32,
    },
    Prctl {
        args: PrctlArg,
    },
    Seccomp {
        operation: u32,
        flags: u32,
        args: usize,
    },
    Unshare {
        flags: u64,
    },
    Alarm {
        seconds: u32,
    },
    Pause,
    SetITimer {
        which: IntervalTimer,
        new_value: Option<UserPtr<ItimerVal>>,
        old_value: Option<UserPtrMut<ItimerVal>>,
    },
    GetITimer {
        which: IntervalTimer,
        curr_value: UserPtrMut<ItimerVal>,
    },
    Statx {
        dirfd: i32,
        pathname: Option<UserPtr<c_char>>,
        flags: AtFlags,
        mask: StatxMask,
        statxbuf: UserPtrMut<Statx>,
    },
}

pub fn seccomp_strict_allows(syscall_number: usize) -> bool {
    matches!(
        Sysno::new(syscall_number),
        Some(Sysno::read | Sysno::write | Sysno::exit | Sysno::exit_group | Sysno::rt_sigreturn)
    )
}

impl SyscallRequest {
    pub fn try_from_raw(
        syscall_number: usize,
        ctx: &PtRegs,
        log_unsupported: impl Fn(core::fmt::Arguments<'_>),
    ) -> Result<Self, errno::Errno> {
        let unsupported_einval = |args: core::fmt::Arguments<'_>| {
            log_unsupported(args);
            errno::Errno::EINVAL
        };
        macro_rules! sys_req {
            ($id:ident { $( $field:ident $(:$star:tt)?),* $(,)? }) => {
                sys_req!(
                    @[$id] [ $( $field $(:$star)? ),* ] [ 0, 1, 2, 3, 4, 5 ] [ ]
                )
            };
            (@[$id:ident] [ $f:ident $(,)? $($field:ident $(:$star:tt)?),* ] [ $n:literal $(,)? $($ns:literal),* ] [ $($tail:tt)* ]) => {
                sys_req!(
                    @[$id] [ $( $field $(:$star)? ),* ] [ $($ns),* ] [ $($tail)* $f: ctx.sys_req_arg($n), ]
                )
            };
            (@[$id:ident] [ $f:ident : * $(,)? $($field:ident $(:$star:tt)?),* ] [ $n:literal $(,)? $($ns:literal),* ] [ $($tail:tt)* ]) => {
                sys_req!(
                    @[$id] [ $( $field $(:$star)? ),* ] [ $($ns),* ] [ $($tail)* $f: ctx.sys_req_ptr($n), ]
                )
            };
            (@[$id:ident] [ $f:ident : ? $(,)? $($field:ident $(:$star:tt)?),* ] [ $n:literal $(,)? $($ns:literal),* ] [ $($tail:tt)* ]) => {
                sys_req!(
                    @[$id] [ $( $field $(:$star)? ),* ] [ $($ns),* ] [ $($tail)* $f: ctx.sys_req_arg::<i32>($n).try_into().or(Err(errno::Errno::EINVAL))?, ]
                )
            };
            (@[$id:ident] [ $f:ident : { =*> $e:expr } $(,)? $($field:ident $(:$star:tt)?),* ] [ $n:literal $(,)? $($ns:literal),* ] [ $($tail:tt)* ]) => {
                sys_req!(
                    @[$id] [ $( $field $(:$star)? ),* ] [ $($ns),* ] [ $($tail)* $f: { $e ( ctx.sys_req_ptr($n) ) }, ]
                )
            };
            (@[$id:ident] [ $f:ident : { => $e:expr } $(,)? $($field:ident $(:$star:tt)?),* ] [ $n:literal $(,)? $($ns:literal),* ] [ $($tail:tt)* ]) => {
                sys_req!(
                    @[$id] [ $( $field $(:$star)? ),* ] [ $($ns),* ] [ $($tail)* $f: { $e ( ctx.sys_req_arg($n) ) }, ]
                )
            };
            (@[$id:ident] [ $f:ident : { $e:expr } $(,)? $($field:ident $(:$star:tt)?),* ] [ $n:literal $(,)? $($ns:literal),* ] [ $($tail:tt)* ]) => {
                sys_req!(
                    @[$id] [ $( $field $(:$star)? ),* ] [ $($ns),* ] [ $($tail)* $f: $e, ]
                )
            };
            (@[$id:ident] [ ] [ $($ns:literal),* ] [ $($tail:tt)* ]) => {
                SyscallRequest::$id { $($tail)* }
            };
        }

        let sysno = Sysno::new(syscall_number).ok_or_else(|| {
            log_unsupported(format_args!("unknown syscall {syscall_number}"));
            errno::Errno::ENOSYS
        })?;
        let dispatcher = match sysno {
            Sysno::read => sys_req!(Read { fd, buf:*, count }),
            Sysno::write => sys_req!(Write { fd, buf:*, count }),
            Sysno::close => sys_req!(Close { fd }),
            Sysno::close_range => SyscallRequest::CloseRange {
                first: ctx.sys_req_arg::<u32>(0),
                last: ctx.sys_req_arg::<u32>(1),
                flags: ctx.sys_req_arg::<u32>(2),
            },
            Sysno::lseek => sys_req!(Lseek { fd, offset, whence }),
            #[cfg(target_arch = "x86_64")]
            Sysno::stat => sys_req!(Stat { pathname:*, buf:* }),
            Sysno::statfs => sys_req!(Statfs { pathname:*, buf:* }),
            Sysno::fstatfs => sys_req!(Fstatfs { fd, buf:* }),
            Sysno::fstat => sys_req!(Fstat { fd, buf:* }),
            #[cfg(target_arch = "x86_64")]
            Sysno::lstat => sys_req!(Lstat { pathname:*, buf:* }),
            #[cfg(target_arch = "x86_64")]
            Sysno::mkdir => SyscallRequest::Mkdirat {
                dirfd: AT_FDCWD,
                pathname: ctx.sys_req_ptr(0),
                mode: ctx.sys_req_arg(1),
            },
            Sysno::mkdirat => sys_req!(Mkdirat { dirfd, pathname:*, mode }),
            #[cfg(target_arch = "x86_64")]
            Sysno::chmod => SyscallRequest::Fchmodat {
                dirfd: AT_FDCWD,
                pathname: ctx.sys_req_ptr(0),
                mode: ctx.sys_req_arg(1),
            },
            Sysno::fchmodat => sys_req!(Fchmodat { dirfd, pathname:*, mode }),
            Sysno::fchmodat2 => SyscallRequest::Fchmodat {
                dirfd: ctx.sys_req_arg(0),
                pathname: ctx.sys_req_ptr(1),
                mode: ctx.sys_req_arg(2),
            },
            Sysno::fchmod => sys_req!(Fchmod { fd, mode }),
            #[cfg(target_arch = "x86_64")]
            Sysno::chown => SyscallRequest::Fchownat {
                dirfd: AT_FDCWD,
                pathname: ctx.sys_req_ptr(0),
                owner: ctx.sys_req_arg(1),
                group: ctx.sys_req_arg(2),
            },
            #[cfg(target_arch = "x86_64")]
            Sysno::lchown => SyscallRequest::Fchownat {
                dirfd: AT_FDCWD,
                pathname: ctx.sys_req_ptr(0),
                owner: ctx.sys_req_arg(1),
                group: ctx.sys_req_arg(2),
            },
            Sysno::fchownat => sys_req!(Fchownat { dirfd, pathname:*, owner, group }),
            Sysno::fchown => sys_req!(Fchown { fd, owner, group }),
            Sysno::chdir => sys_req!(Chdir { pathname:* }),
            Sysno::chroot => sys_req!(Chroot { pathname:* }),
            Sysno::fchdir => sys_req!(Fchdir { fd }),
            Sysno::mmap => sys_req!(Mmap {
                addr,
                length,
                prot,
                flags,
                fd,
                offset,
            }),
            Sysno::mprotect => sys_req!(Mprotect { addr:*, length, prot }),
            Sysno::munmap => sys_req!(Munmap { addr:*, length }),
            Sysno::brk => sys_req!(Brk { addr:* }),
            Sysno::mremap => sys_req!(Mremap { old_addr:*, old_size, new_size, flags, new_addr }),
            Sysno::rt_sigprocmask => sys_req!(RtSigprocmask {
                how:?,
                set:*,
                oldset:*,
                sigsetsize,
            }),
            Sysno::rt_sigtimedwait => {
                sys_req!(RtSigtimedwait { set:*, info:*, timeout:*, sigsetsize })
            }
            Sysno::rt_tgsigqueueinfo => sys_req!(RtTgsigqueueinfo { tgid, tid, sig }),
            Sysno::rt_sigqueueinfo => sys_req!(RtSigqueueinfo { pid, sig }),
            Sysno::rt_sigsuspend => sys_req!(RtSigsuspend { mask:*, sigsetsize }),
            Sysno::rt_sigaction => sys_req!(RtSigaction {
                signum:?,
                act:*,
                oldact:*,
                sigsetsize,
            }),
            Sysno::rt_sigreturn => SyscallRequest::RtSigreturn,
            Sysno::wait4 => sys_req!(Wait4 {
                pid,
                wstatus:*,
                options,
                rusage:*
            }),
            Sysno::shmget => sys_req!(Shmget { key, size, shmflg }),
            Sysno::shmat => sys_req!(Shmat {
                shmid,
                shmaddr,
                shmflg
            }),
            Sysno::shmdt => sys_req!(Shmdt { shmaddr }),
            Sysno::shmctl => sys_req!(Shmctl { shmid, cmd, buf:* }),
            Sysno::waitid => sys_req!(Waitid {
                idtype,
                id,
                infop:*,
                options,
                rusage:*
            }),
            Sysno::kill => sys_req!(Kill { pid, sig }),
            Sysno::tkill => sys_req!(Tkill { tid, sig }),
            Sysno::tgkill => sys_req!(Tgkill { tgid, tid, sig }),
            Sysno::sigaltstack => sys_req!(Sigaltstack { ss:*, old_ss:* }),
            Sysno::ioctl => SyscallRequest::Ioctl {
                fd: ctx.sys_req_arg(0),
                arg: {
                    let cmd = ctx.sys_req_arg(1);
                    match cmd {
                        TCGETS => IoctlArg::TCGETS(ctx.sys_req_ptr(2)),
                        TCSETS => IoctlArg::TCSETS(ctx.sys_req_ptr(2)),
                        TCSETSW => IoctlArg::TCSETSW(ctx.sys_req_ptr(2)),
                        TCSETSF => IoctlArg::TCSETSF(ctx.sys_req_ptr(2)),
                        TCGETS2 => IoctlArg::TCGETS2(ctx.sys_req_ptr(2)),
                        TCSETS2 => IoctlArg::TCSETS2(ctx.sys_req_ptr(2)),
                        TCSETSW2 => IoctlArg::TCSETSW2(ctx.sys_req_ptr(2)),
                        TCSETSF2 => IoctlArg::TCSETSF2(ctx.sys_req_ptr(2)),
                        TIOCGWINSZ => IoctlArg::TIOCGWINSZ(ctx.sys_req_ptr(2)),
                        TIOCSWINSZ => IoctlArg::TIOCSWINSZ(ctx.sys_req_ptr(2)),
                        TIOCGPTN => IoctlArg::TIOCGPTN(ctx.sys_req_ptr(2)),
                        TIOCSPTLCK => IoctlArg::TIOCSPTLCK(ctx.sys_req_ptr(2)),
                        TIOCSCTTY => IoctlArg::TIOCSCTTY(ctx.sys_req_arg(2)),
                        TIOCGPTPEER => IoctlArg::TIOCGPTPEER(ctx.sys_req_arg(2)),
                        TIOCPKT => IoctlArg::TIOCPKT(ctx.sys_req_ptr(2)),
                        TIOCGPGRP => IoctlArg::TIOCGPGRP(ctx.sys_req_ptr(2)),
                        TIOCSPGRP => IoctlArg::TIOCSPGRP(ctx.sys_req_ptr(2)),
                        FIONBIO => IoctlArg::FIONBIO(ctx.sys_req_ptr(2)),
                        FIOCLEX => IoctlArg::FIOCLEX,
                        FIONCLEX => IoctlArg::FIONCLEX,
                        FIONREAD => IoctlArg::FIONREAD(ctx.sys_req_ptr(2)),
                        FIOASYNC => IoctlArg::FIOASYNC(ctx.sys_req_ptr(2)),
                        DRM_IOCTL_MODE_GETRESOURCES => {
                            IoctlArg::DrmModeGetResources(ctx.sys_req_ptr(2))
                        }
                        DRM_IOCTL_MODE_GETCRTC => IoctlArg::DrmModeGetCrtc(ctx.sys_req_ptr(2)),
                        DRM_IOCTL_MODE_SETCRTC => IoctlArg::DrmModeSetCrtc(ctx.sys_req_ptr(2)),
                        DRM_IOCTL_MODE_GETENCODER => {
                            IoctlArg::DrmModeGetEncoder(ctx.sys_req_ptr(2))
                        }
                        DRM_IOCTL_MODE_GETCONNECTOR => {
                            IoctlArg::DrmModeGetConnector(ctx.sys_req_ptr(2))
                        }
                        DRM_IOCTL_MODE_CREATE_DUMB => {
                            IoctlArg::DrmModeCreateDumb(ctx.sys_req_ptr(2))
                        }
                        DRM_IOCTL_MODE_MAP_DUMB => IoctlArg::DrmModeMapDumb(ctx.sys_req_ptr(2)),
                        DRM_IOCTL_MODE_DESTROY_DUMB => {
                            IoctlArg::DrmModeDestroyDumb(ctx.sys_req_ptr(2))
                        }
                        DRM_IOCTL_MODE_ADDFB => IoctlArg::DrmModeAddFb(ctx.sys_req_ptr(2)),
                        DRM_IOCTL_MODE_ADDFB2 => IoctlArg::DrmModeAddFb2(ctx.sys_req_ptr(2)),
                        DRM_IOCTL_MODE_PAGE_FLIP => IoctlArg::DrmModePageFlip(ctx.sys_req_ptr(2)),
                        DRM_IOCTL_MODE_DIRTYFB => IoctlArg::DrmModeDirtyFb(ctx.sys_req_ptr(2)),
                        DRM_IOCTL_MODE_GETPLANERESOURCES => {
                            IoctlArg::DrmModeGetPlaneResources(ctx.sys_req_ptr(2))
                        }
                        DRM_IOCTL_MODE_GETPLANE => IoctlArg::DrmModeGetPlane(ctx.sys_req_ptr(2)),
                        DRM_IOCTL_MODE_SETPLANE => IoctlArg::DrmModeSetPlane(ctx.sys_req_ptr(2)),
                        DRM_IOCTL_VERSION => IoctlArg::DrmVersion(ctx.sys_req_ptr(2)),
                        DRM_IOCTL_GET_CAP => IoctlArg::DrmGetCap(ctx.sys_req_ptr(2)),
                        DRM_IOCTL_SET_CLIENT_CAP => IoctlArg::DrmSetClientCap(ctx.sys_req_ptr(2)),
                        DRM_IOCTL_SET_MASTER => IoctlArg::DrmSetMaster,
                        DRM_IOCTL_DROP_MASTER => IoctlArg::DrmDropMaster,
                        DRM_IOCTL_GET_MAGIC => IoctlArg::DrmGetMagic(ctx.sys_req_ptr(2)),
                        DRM_IOCTL_AUTH_MAGIC => IoctlArg::DrmAuthMagic(ctx.sys_req_ptr(2)),
                        DRM_IOCTL_MODE_OBJ_GETPROPERTIES => {
                            IoctlArg::DrmModeObjGetProperties(ctx.sys_req_ptr(2))
                        }
                        DRM_IOCTL_MODE_GETPROPERTY => {
                            IoctlArg::DrmModeGetProperty(ctx.sys_req_ptr(2))
                        }
                        DRM_IOCTL_MODE_CONNECTOR_SETPROPERTY => {
                            IoctlArg::DrmModeConnectorSetProperty(ctx.sys_req_ptr(2))
                        }
                        DRM_IOCTL_MODE_OBJ_SETPROPERTY => {
                            IoctlArg::DrmModeObjSetProperty(ctx.sys_req_ptr(2))
                        }
                        DRM_IOCTL_MODE_GETPROPBLOB => {
                            IoctlArg::DrmModeGetPropBlob(ctx.sys_req_ptr(2))
                        }
                        DRM_IOCTL_PRIME_HANDLE_TO_FD => {
                            IoctlArg::DrmPrimeHandleToFd(ctx.sys_req_ptr(2))
                        }
                        DRM_IOCTL_PRIME_FD_TO_HANDLE => {
                            IoctlArg::DrmPrimeFdToHandle(ctx.sys_req_ptr(2))
                        }
                        DRM_IOCTL_GEM_CLOSE => IoctlArg::DrmGemClose(ctx.sys_req_ptr(2)),
                        VT_OPENQRY => IoctlArg::VtOpenQry(ctx.sys_req_ptr(2)),
                        VT_GETMODE => IoctlArg::VtGetMode(ctx.sys_req_ptr(2)),
                        VT_SETMODE => IoctlArg::VtSetMode(ctx.sys_req_ptr(2)),
                        VT_GETSTATE => IoctlArg::VtGetState(ctx.sys_req_ptr(2)),
                        VT_ACTIVATE => IoctlArg::VtActivate(ctx.sys_req_arg(2)),
                        VT_WAITACTIVE => IoctlArg::VtWaitActive(ctx.sys_req_arg(2)),
                        KDSETMODE => IoctlArg::KdSetMode(ctx.sys_req_arg(2)),
                        KDSKBMODE => IoctlArg::KdSkbMode(ctx.sys_req_arg(2)),
                        EVIOCREVOKE => IoctlArg::EvdevRevoke,
                        EVIOCGVERSION => IoctlArg::EvdevGetVersion(ctx.sys_req_ptr(2)),
                        EVIOCGID => IoctlArg::EvdevGetId(ctx.sys_req_ptr(2)),
                        _ if (cmd >> 8) & 0xff == u32::from(b'E')
                            && (cmd & 0xff) >= 0x20
                            && (cmd & 0xff) < 0x40
                            && (cmd >> 30) & 0x3 == 0x2 =>
                        {
                            IoctlArg::EvdevGetBits {
                                ev: (cmd & 0xff) - 0x20,
                                len: (cmd >> 16) & 0x3fff,
                                arg: ctx.sys_req_ptr(2),
                            }
                        }
                        _ if (cmd >> 8) & 0xff == u32::from(b'E')
                            && (cmd & 0xff) == 0x06
                            && (cmd >> 30) & 0x3 == 0x2 =>
                        {
                            IoctlArg::EvdevGetName {
                                len: (cmd >> 16) & 0x3fff,
                                arg: ctx.sys_req_ptr(2),
                            }
                        }
                        _ if (cmd >> 8) & 0xff == u32::from(b'E')
                            && ((cmd & 0xff) == 0x07 || (cmd & 0xff) == 0x08)
                            && (cmd >> 30) & 0x3 == 0x2 =>
                        {
                            IoctlArg::EvdevGetPhysOrUniq
                        }
                        _ if (cmd >> 8) & 0xff == u32::from(b'E')
                            && (cmd & 0xff) == 0x09
                            && (cmd >> 30) & 0x3 == 0x2 =>
                        {
                            IoctlArg::EvdevGetProp {
                                len: (cmd >> 16) & 0x3fff,
                                arg: ctx.sys_req_ptr(2),
                            }
                        }
                        _ if (cmd >> 8) & 0xff == u32::from(b'E')
                            && (cmd & 0xff) == 0x18
                            && (cmd >> 30) & 0x3 == 0x2 =>
                        {
                            IoctlArg::EvdevGetKey {
                                len: (cmd >> 16) & 0x3fff,
                                arg: ctx.sys_req_ptr(2),
                            }
                        }
                        _ if (cmd >> 8) & 0xff == u32::from(b'E')
                            && (cmd & 0xff) == 0x19
                            && (cmd >> 30) & 0x3 == 0x2 =>
                        {
                            IoctlArg::EvdevGetLed {
                                len: (cmd >> 16) & 0x3fff,
                                arg: ctx.sys_req_ptr(2),
                            }
                        }
                        _ if (cmd >> 8) & 0xff == u32::from(b'E')
                            && (cmd & 0xff) == 0x1b
                            && (cmd >> 30) & 0x3 == 0x2 =>
                        {
                            IoctlArg::EvdevGetSwitch {
                                len: (cmd >> 16) & 0x3fff,
                                arg: ctx.sys_req_ptr(2),
                            }
                        }
                        _ => IoctlArg::Raw {
                            cmd,
                            arg: ctx.sys_req_ptr(2),
                        },
                    }
                },
            },
            Sysno::pread64 => sys_req!(Pread64 {
                fd,
                buf:*,
                count,
                offset
            }),
            Sysno::pwrite64 => sys_req!(Pwrite64 {
                fd,
                buf:*,
                count,
                offset
            }),
            Sysno::copy_file_range => {
                sys_req!(CopyFileRange { fd_in, off_in:*, fd_out, off_out:*, len, flags })
            }
            Sysno::splice => sys_req!(Splice { fd_in, off_in:*, fd_out, off_out:*, len, flags }),
            Sysno::sendfile => sys_req!(Sendfile { out_fd, in_fd, offset:*, count }),
            Sysno::readv => sys_req!(Readv { fd, iovec:*, iovcnt }),
            Sysno::writev => sys_req!(Writev { fd, iovec:*, iovcnt }),
            Sysno::preadv => sys_req!(Preadv { fd, iovec:*, iovcnt, pos_l, pos_h }),
            Sysno::pwritev => sys_req!(Pwritev { fd, iovec:*, iovcnt, pos_l, pos_h }),
            #[cfg(target_arch = "x86_64")]
            Sysno::access => SyscallRequest::Faccessat {
                dirfd: AT_FDCWD,
                pathname: ctx.sys_req_ptr(0),
                mode: ctx.sys_req_arg(1),
                flags: AtFlags::empty(),
            },
            Sysno::faccessat => SyscallRequest::Faccessat {
                dirfd: ctx.sys_req_arg(0),
                pathname: ctx.sys_req_ptr(1),
                mode: ctx.sys_req_arg(2),
                flags: AtFlags::empty(),
            },
            Sysno::faccessat2 => sys_req!(Faccessat { dirfd, pathname:*, mode, flags }),
            #[cfg(target_arch = "x86_64")]
            Sysno::pipe => sys_req!(Pipe2 { pipefd:*, flags: { line::fs::OFlags::empty() } }),
            Sysno::pipe2 => sys_req!(Pipe2 { pipefd:* ,flags }),
            Sysno::madvise => sys_req!(Madvise { addr:*, length, behavior:? }),
            #[cfg(target_arch = "x86_64")]
            Sysno::inotify_init => SyscallRequest::InotifyInit { flags: 0 },
            Sysno::inotify_init1 => sys_req!(InotifyInit { flags }),
            Sysno::inotify_add_watch => sys_req!(InotifyAddWatch { fd, pathname:*, mask }),
            Sysno::inotify_rm_watch => sys_req!(InotifyRmWatch { fd, wd }),
            Sysno::mincore => sys_req!(Mincore { addr:*, length, vec:* }),
            Sysno::msync => sys_req!(Msync { addr:*, length, flags }),
            Sysno::dup => SyscallRequest::Dup {
                oldfd: ctx.sys_req_arg(0),
                newfd: None,
                flags: None,
            },
            #[cfg(target_arch = "x86_64")]
            Sysno::dup2 => SyscallRequest::Dup {
                oldfd: ctx.sys_req_arg(0),
                newfd: Some(ctx.sys_req_arg(1)),
                flags: None,
            },
            Sysno::dup3 => SyscallRequest::Dup {
                oldfd: ctx.sys_req_arg(0),
                newfd: Some(ctx.sys_req_arg(1)),
                flags: Some(ctx.sys_req_arg(2)),
            },
            Sysno::socket => sys_req!(Socket {
                domain,
                type_and_flags,
                protocol,
            }),
            Sysno::socketpair => sys_req!(Socketpair {
                domain,
                type_and_flags,
                protocol,
                sockvec: *,
            }),
            Sysno::connect => sys_req!(Connect { sockfd, sockaddr:*, addrlen }),
            Sysno::accept => sys_req!(Accept {
                sockfd,
                addr:*,
                addrlen:*,
                flags: { SockFlags::empty() }
            }),
            Sysno::accept4 => sys_req!(Accept { sockfd, addr:*, addrlen:*, flags }),
            Sysno::sendto => sys_req!(Sendto { sockfd, buf:*, len, flags, addr:*, addrlen }),
            Sysno::sendmsg => sys_req!(Sendmsg { sockfd, msg:*, flags }),
            Sysno::sendmmsg => sys_req!(Sendmmsg { sockfd, msgvec:*, vlen, flags }),
            Sysno::recvfrom => sys_req!(Recvfrom { sockfd, buf:*, len, flags, addr:*, addrlen:*, }),
            Sysno::recvmsg => sys_req!(Recvmsg { sockfd, msg:*, flags }),
            Sysno::recvmmsg => sys_req!(Recvmmsg {
                sockfd,
                msgvec:*,
                vlen,
                flags,
                timeout: { =*> TimeParam::timespec_old }
            }),
            Sysno::shutdown => sys_req!(Shutdown { sockfd, how }),
            Sysno::bind => sys_req!(Bind { sockfd, sockaddr:*, addrlen }),
            Sysno::listen => sys_req!(Listen { sockfd, backlog }),
            Sysno::setsockopt => sys_req!(Setsockopt {
                sockfd,
                level,
                optname,
                optval:*,
                optlen,
            }),
            Sysno::getsockopt => sys_req!(Getsockopt {
                sockfd,
                level,
                optname,
                optval:*,
                optlen:*,
            }),
            Sysno::getsockname => sys_req!(Getsockname { sockfd, addr:*, addrlen:* }),
            Sysno::getpeername => sys_req!(Getpeername { sockfd, addr:*, addrlen:* }),
            Sysno::exit => sys_req!(Exit { status }),
            Sysno::exit_group => sys_req!(ExitGroup { status }),
            Sysno::uname => sys_req!(Uname { buf:* }),
            Sysno::fcntl => {
                let cmd: i32 = ctx.sys_req_arg(1);
                let arg = ctx.sys_req_arg(2);
                SyscallRequest::Fcntl {
                    fd: ctx.sys_req_arg(0),
                    arg: FcntlArg::try_from(cmd, arg).ok_or_else(|| {
                        unsupported_einval(format_args!("fcntl(cmd = {cmd}, arg = {arg})"))
                    })?,
                }
            }
            Sysno::flock => sys_req!(Flock { fd, operation }),
            Sysno::fsync => sys_req!(Fsync { fd }),
            Sysno::fdatasync => sys_req!(Fdatasync { fd }),
            Sysno::gettimeofday => sys_req!(Gettimeofday { tv:*, tz:* }),
            Sysno::clock_gettime => {
                sys_req!(ClockGettime { clockid, tp: { =*> TimeParam::timespec_old } })
            }
            Sysno::clock_getres => {
                sys_req!(ClockGetres { clockid, res: { =*> TimeParam::timespec_old } })
            }
            Sysno::clock_nanosleep => {
                sys_req!(ClockNanosleep {
                    clockid,
                    flags,
                    request: { =*> TimeParam::timespec_old },
                    remain: { =*> TimeParam::timespec_old },
                })
            }
            Sysno::nanosleep => sys_req!(ClockNanosleep {
                request: { =*> TimeParam::timespec_old },
                remain: { =*> TimeParam::timespec_old },
                clockid: { ClockId::Monotonic.into() },
                flags: { TimerFlags::empty() },
            }),
            #[cfg(target_arch = "x86_64")]
            Sysno::time => sys_req!(Time { tloc:* }),
            Sysno::getcwd => sys_req!(Getcwd { buf:*, size }),
            #[cfg(target_arch = "x86_64")]
            Sysno::readlink => sys_req!(Readlink { pathname:*, buf:* ,bufsiz }),
            Sysno::readlinkat => sys_req!(Readlinkat { dirfd, pathname:*, buf:*, bufsiz }),
            Sysno::getrlimit => sys_req!(Getrlimit { resource:?, rlim:* }),
            Sysno::setrlimit => sys_req!(Setrlimit { resource:?, rlim:* }),
            Sysno::prlimit64 => sys_req!(Prlimit { pid, resource:?, new_limit:*, old_limit:* }),
            Sysno::getpid => SyscallRequest::Getpid,
            Sysno::getppid => SyscallRequest::Getppid,
            Sysno::getpgid => sys_req!(Getpgid { pid }),
            #[cfg(target_arch = "x86_64")]
            Sysno::getpgrp => SyscallRequest::Getpgid { pid: 0 },
            Sysno::setpgid => sys_req!(Setpgid { pid, pgid }),
            Sysno::setsid => SyscallRequest::Setsid,
            Sysno::getresuid => SyscallRequest::Getresuid {
                ruid: ctx.sys_req_ptr(0),
                euid: ctx.sys_req_ptr(1),
                suid: ctx.sys_req_ptr(2),
            },
            Sysno::getresgid => SyscallRequest::Getresgid {
                rgid: ctx.sys_req_ptr(0),
                egid: ctx.sys_req_ptr(1),
                sgid: ctx.sys_req_ptr(2),
            },
            Sysno::getuid => SyscallRequest::Getuid,
            Sysno::getgid => SyscallRequest::Getgid,
            Sysno::geteuid => SyscallRequest::Geteuid,
            Sysno::getegid => SyscallRequest::Getegid,
            Sysno::setuid => sys_req!(Setuid { uid }),
            Sysno::setgid => sys_req!(Setgid { gid }),
            Sysno::setresuid => sys_req!(Setresuid { ruid, euid, suid }),
            Sysno::setresgid => sys_req!(Setresgid { rgid, egid, sgid }),
            Sysno::setreuid => sys_req!(Setreuid { ruid, euid }),
            Sysno::setregid => sys_req!(Setregid { rgid, egid }),
            Sysno::getpriority => sys_req!(Getpriority { which, who }),
            Sysno::setpriority => sys_req!(Setpriority { which, who, prio }),
            Sysno::setfsuid => sys_req!(Setfsuid { uid }),
            Sysno::setfsgid => sys_req!(Setfsgid { gid }),
            Sysno::getgroups => sys_req!(Getgroups { size, list:* }),
            Sysno::setgroups => sys_req!(Setgroups { size, list:* }),
            Sysno::epoll_ctl => sys_req!(EpollCtl { epfd, op:?, fd, event:* }),
            #[cfg(target_arch = "x86_64")]
            Sysno::epoll_wait => {
                sys_req!(EpollPwait { epfd, events:*, maxevents, timeout, sigmask: { None }, sigsetsize: { 0 }, })
            }
            Sysno::epoll_pwait => {
                sys_req!(EpollPwait { epfd, events:*, maxevents, timeout, sigmask:*, sigsetsize })
            }
            #[cfg(target_arch = "x86_64")]
            Sysno::epoll_create => sys_req!(EpollCreate {
                size,
                flags: { EpollCreateFlags::empty() }
            }),
            Sysno::epoll_create1 => sys_req!(EpollCreate { flags, size: { 1 } }),
            Sysno::ppoll => {
                sys_req!(Ppoll { fds:*, nfds, timeout: { =*> TimeParam::timespec_old }, sigmask:*, sigsetsize })
            }
            #[cfg(target_arch = "x86_64")]
            Sysno::poll => {
                sys_req!(Ppoll { fds:*, nfds, timeout: { => TimeParam::Milliseconds }, sigmask: { None }, sigsetsize: { 0 } })
            }
            #[cfg(target_arch = "x86_64")]
            Sysno::select => {
                sys_req!(Pselect {
                    nfds,
                    readfds:*,
                    writefds:*,
                    exceptfds:*,
                    timeout: { =*> TimeParam::timeval },
                    sigsetpack: { None },
                })
            }
            Sysno::pselect6 => {
                sys_req!(Pselect {
                    nfds,
                    readfds:*,
                    writefds:*,
                    exceptfds:*,
                    timeout: { =*> TimeParam::timespec_old },
                    sigsetpack:*,
                })
            }
            Sysno::seccomp => SyscallRequest::Seccomp {
                operation: ctx.sys_req_arg(0),
                flags: ctx.sys_req_arg(1),
                args: ctx.sys_req_arg(2),
            },
            Sysno::prctl => {
                let op: u32 = ctx.sys_req_arg(0);
                if let Ok(op) = PrctlOption::try_from(op) {
                    match op {
                        PrctlOption::SetName => SyscallRequest::Prctl {
                            args: PrctlArg::SetName(ctx.sys_req_ptr(1)),
                        },
                        PrctlOption::GetName => SyscallRequest::Prctl {
                            args: PrctlArg::GetName(ctx.sys_req_ptr(1)),
                        },
                        PrctlOption::CapBSetRead => SyscallRequest::Prctl {
                            args: PrctlArg::CapBSetRead(ctx.sys_req_arg(1)),
                        },
                        PrctlOption::SetNoNewPrivs => SyscallRequest::Prctl {
                            args: PrctlArg::SetNoNewPrivs(ctx.sys_req_arg(1)),
                        },
                        PrctlOption::GetNoNewPrivs => SyscallRequest::Prctl {
                            args: PrctlArg::GetNoNewPrivs,
                        },
                        PrctlOption::SetSeccomp => SyscallRequest::Prctl {
                            args: PrctlArg::SetSeccomp {
                                mode: ctx.sys_req_arg(1),
                                prog: ctx.sys_req_arg(2),
                            },
                        },
                        PrctlOption::GetSeccomp => SyscallRequest::Prctl {
                            args: PrctlArg::GetSeccomp,
                        },
                        PrctlOption::SetDumpable => SyscallRequest::Prctl {
                            args: PrctlArg::SetDumpable(ctx.sys_req_arg(1)),
                        },
                        PrctlOption::GetDumpable => SyscallRequest::Prctl {
                            args: PrctlArg::GetDumpable,
                        },
                        PrctlOption::SetKeepCaps => SyscallRequest::Prctl {
                            args: PrctlArg::SetKeepCaps(ctx.sys_req_arg(1)),
                        },
                        PrctlOption::GetKeepCaps => SyscallRequest::Prctl {
                            args: PrctlArg::GetKeepCaps,
                        },
                        PrctlOption::GetSecureBits => SyscallRequest::Prctl {
                            args: PrctlArg::GetSecureBits,
                        },
                        PrctlOption::SetSecureBits => SyscallRequest::Prctl {
                            args: PrctlArg::SetSecureBits(ctx.sys_req_arg(1)),
                        },
                        PrctlOption::CapAmbient => SyscallRequest::Prctl {
                            args: PrctlArg::CapAmbient(ctx.sys_req_arg(1)),
                        },
                        PrctlOption::SetPDeathSig => SyscallRequest::Prctl {
                            args: PrctlArg::SetPDeathSig(ctx.sys_req_arg(1)),
                        },
                        PrctlOption::SetPtracer => SyscallRequest::Prctl {
                            args: PrctlArg::SetPtracer(ctx.sys_req_arg(1)),
                        },
                        _ => {
                            return Err(unsupported_einval(format_args!("prctl({op:?})")));
                        }
                    }
                } else {
                    return Err(errno::Errno::EINVAL);
                }
            }
            #[cfg(target_arch = "x86_64")]
            Sysno::arch_prctl => {
                let code: u32 = ctx.sys_req_arg(0);
                let code = ArchPrctlCode::try_from(code)
                    .map_err(|_| unsupported_einval(format_args!("arch_prctl(code = {code})")))?;
                let arg = match code {
                    #[cfg(target_arch = "x86_64")]
                    ArchPrctlCode::SetFs => ArchPrctlArg::SetFs(ctx.sys_req_arg(1)),
                    #[cfg(target_arch = "x86_64")]
                    ArchPrctlCode::GetFs => ArchPrctlArg::GetFs(ctx.sys_req_ptr(1)),
                    ArchPrctlCode::CETStatus => ArchPrctlArg::CETStatus,
                    ArchPrctlCode::CETDisable => ArchPrctlArg::CETDisable,
                    ArchPrctlCode::CETLock => ArchPrctlArg::CETLock,
                };
                SyscallRequest::ArchPrctl { arg }
            }
            Sysno::gettid => SyscallRequest::Gettid,
            #[cfg(target_arch = "x86_64")]
            Sysno::set_thread_area => sys_req!(SetThreadArea { user_desc:* }),
            Sysno::set_tid_address => sys_req!(SetTidAddress { tidptr:* }),
            Sysno::openat => sys_req!(Openat { dirfd,pathname:*,flags,mode }),
            #[cfg(target_arch = "x86_64")]
            Sysno::open => SyscallRequest::Openat {
                dirfd: AT_FDCWD,
                pathname: ctx.sys_req_ptr(0),
                flags: ctx.sys_req_arg(1),
                mode: ctx.sys_req_arg(2),
            },
            Sysno::mknodat => sys_req!(Mknodat { dirfd,pathname:*,mode_and_type,dev }),
            #[cfg(target_arch = "x86_64")]
            Sysno::mknod => SyscallRequest::Mknodat {
                dirfd: AT_FDCWD,
                pathname: ctx.sys_req_ptr(0),
                mode_and_type: ctx.sys_req_arg(1),
                dev: ctx.sys_req_arg(2),
            },
            Sysno::unlinkat => sys_req!(Unlinkat { dirfd,pathname:*,flags }),
            #[cfg(target_arch = "x86_64")]
            Sysno::unlink => SyscallRequest::Unlinkat {
                dirfd: AT_FDCWD,
                pathname: ctx.sys_req_ptr(0),
                flags: AtFlags::empty(),
            },
            #[cfg(target_arch = "x86_64")]
            Sysno::rmdir => SyscallRequest::Unlinkat {
                dirfd: AT_FDCWD,
                pathname: ctx.sys_req_ptr(0),
                flags: AtFlags::AT_REMOVEDIR,
            },
            Sysno::linkat => sys_req!(Linkat {
                olddirfd,
                oldpath:*,
                newdirfd,
                newpath:*,
                flags
            }),
            #[cfg(target_arch = "x86_64")]
            Sysno::link => SyscallRequest::Linkat {
                olddirfd: AT_FDCWD,
                oldpath: ctx.sys_req_ptr(0),
                newdirfd: AT_FDCWD,
                newpath: ctx.sys_req_ptr(1),
                flags: AtFlags::empty(),
            },
            Sysno::renameat => SyscallRequest::Renameat {
                olddirfd: ctx.sys_req_arg(0),
                oldpath: ctx.sys_req_ptr(1),
                newdirfd: ctx.sys_req_arg(2),
                newpath: ctx.sys_req_ptr(3),
                flags: 0,
            },
            Sysno::renameat2 => sys_req!(Renameat {
                olddirfd,
                oldpath:*,
                newdirfd,
                newpath:*,
                flags
            }),
            #[cfg(target_arch = "x86_64")]
            Sysno::rename => SyscallRequest::Renameat {
                olddirfd: AT_FDCWD,
                oldpath: ctx.sys_req_ptr(0),
                newdirfd: AT_FDCWD,
                newpath: ctx.sys_req_ptr(1),
                flags: 0,
            },
            Sysno::symlinkat => sys_req!(Symlinkat { target:*, newdirfd, linkpath:* }),
            #[cfg(target_arch = "x86_64")]
            Sysno::symlink => SyscallRequest::Symlinkat {
                target: ctx.sys_req_ptr(0),
                newdirfd: AT_FDCWD,
                linkpath: ctx.sys_req_ptr(1),
            },
            #[cfg(target_arch = "x86_64")]
            Sysno::creat => SyscallRequest::Openat {
                dirfd: AT_FDCWD,
                pathname: ctx.sys_req_ptr(0),
                flags: line::fs::OFlags::CREAT | line::fs::OFlags::WRONLY | line::fs::OFlags::TRUNC,
                mode: ctx.sys_req_arg(1),
            },
            Sysno::ftruncate => sys_req!(Ftruncate { fd, length }),
            Sysno::fallocate => sys_req!(Fallocate {
                fd,
                mode,
                offset,
                len
            }),
            #[cfg(target_arch = "x86_64")]
            Sysno::newfstatat => sys_req!(Newfstatat { dirfd,pathname:*,buf:*,flags }),
            #[cfg(target_arch = "aarch64")]
            Sysno::fstatat => sys_req!(Newfstatat { dirfd,pathname:*,buf:*,flags }),
            Sysno::utimensat => sys_req!(Utimensat { dirfd,pathname:*,times:*,flags }),
            #[cfg(target_arch = "x86_64")]
            Sysno::eventfd => SyscallRequest::Eventfd2 {
                initval: ctx.sys_req_arg(0),
                flags: EfdFlags::empty(),
            },
            Sysno::eventfd2 => sys_req!(Eventfd2 { initval, flags }),
            #[cfg(target_arch = "x86_64")]
            Sysno::signalfd => SyscallRequest::Signalfd4 {
                fd: ctx.sys_req_arg(0),
                mask: ctx.sys_req_ptr(1),
                sizemask: ctx.sys_req_arg(2),
                flags: SfdFlags::empty(),
            },
            Sysno::signalfd4 => sys_req!(Signalfd4 { fd, mask:*, sizemask, flags }),
            Sysno::timerfd_create => SyscallRequest::TimerfdCreate {
                clockid: ctx.sys_req_arg(0),
                flags: ctx.sys_req_arg(1),
            },
            Sysno::timerfd_settime => sys_req!(TimerfdSettime {
                fd,
                flags,
                new_value:*,
                old_value:*,
            }),
            Sysno::timerfd_gettime => sys_req!(TimerfdGettime { fd, curr_value:* }),
            Sysno::memfd_create => sys_req!(MemfdCreate { name:*, flags }),
            Sysno::getrandom => sys_req!(GetRandom { buf:*,count,flags }),
            Sysno::clone => {
                let args = CloneArgs {
                    flags: CloneFlags::from_bits_retain(ctx.syscall_arg(0) as u64 & 0xffffff00),
                    stack: ctx.sys_req_arg(1),
                    parent_tid: ctx.sys_req_arg(2),
                    child_tid: ctx.sys_req_arg(if cfg!(target_arch = "x86_64") { 3 } else { 4 }),
                    tls: ctx.sys_req_arg(if cfg!(target_arch = "x86_64") { 4 } else { 3 }),
                    pidfd: ctx.sys_req_arg(2),
                    exit_signal: ctx.syscall_arg(0) as u64 & 0xff,
                    stack_size: 0,
                    set_tid: 0,
                    set_tid_size: 0,
                    cgroup: 0,
                };
                SyscallRequest::Clone { args }
            }
            #[cfg(target_arch = "x86_64")]
            Sysno::fork => {
                const SIGCHLD: u64 = 17;
                let args = CloneArgs {
                    flags: CloneFlags::empty(),
                    stack: 0,
                    parent_tid: 0,
                    child_tid: 0,
                    tls: 0,
                    pidfd: 0,
                    exit_signal: SIGCHLD,
                    stack_size: 0,
                    set_tid: 0,
                    set_tid_size: 0,
                    cgroup: 0,
                };
                SyscallRequest::Clone { args }
            }
            #[cfg(target_arch = "x86_64")]
            Sysno::vfork => {
                const SIGCHLD: u64 = 17;
                let args = CloneArgs {
                    flags: CloneFlags::VFORK,
                    stack: 0,
                    parent_tid: 0,
                    child_tid: 0,
                    tls: 0,
                    pidfd: 0,
                    exit_signal: SIGCHLD,
                    stack_size: 0,
                    set_tid: 0,
                    set_tid_size: 0,
                    cgroup: 0,
                };
                SyscallRequest::Clone { args }
            }
            Sysno::clone3 => {
                debug_assert_eq!(
                    ctx.sys_req_arg::<usize>(1),
                    size_of::<CloneArgs>(),
                    "legacy clone3 struct"
                );
                SyscallRequest::Clone3 {
                    args: ctx.sys_req_ptr(0),
                }
            }
            Sysno::set_robust_list => {
                if ctx.sys_req_arg::<usize>(1) == size_of::<RobustListHead>() {
                    sys_req!(SetRobustList { head })
                } else {
                    return Err(errno::Errno::EINVAL);
                }
            }
            Sysno::get_robust_list => {
                let pid = ctx.sys_req_arg(0);
                SyscallRequest::GetRobustList {
                    pid: if pid == 0 { None } else { Some(pid) },
                    head: ctx.sys_req_ptr(1),
                    len: ctx.sys_req_ptr(2),
                }
            }
            Sysno::sysinfo => sys_req!(Sysinfo { buf:* }),
            Sysno::capget => sys_req!(CapGet { header:*,data:* }),
            Sysno::capset => sys_req!(CapSet { header:*,data:* }),
            Sysno::personality => sys_req!(Personality { persona }),
            Sysno::getdents64 => sys_req!(GetDirent64 { fd,dirp:*,count }),
            Sysno::sched_getaffinity => {
                let pid = ctx.sys_req_arg(0);
                SyscallRequest::SchedGetAffinity {
                    pid: if pid == 0 { None } else { Some(pid) },
                    len: ctx.sys_req_arg(1),
                    mask: ctx.sys_req_ptr(2),
                }
            }
            Sysno::sched_setaffinity => {
                let pid = ctx.sys_req_arg(0);
                SyscallRequest::SchedSetAffinity {
                    pid: if pid == 0 { None } else { Some(pid) },
                    len: ctx.sys_req_arg(1),
                    mask: ctx.sys_req_ptr(2),
                }
            }
            Sysno::sched_yield => SyscallRequest::SchedYield,
            Sysno::sched_getparam => {
                let pid = ctx.sys_req_arg(0);
                SyscallRequest::SchedGetParam {
                    pid: if pid == 0 { None } else { Some(pid) },
                    param: ctx.sys_req_ptr(1),
                }
            }
            Sysno::sched_setparam => {
                let pid = ctx.sys_req_arg(0);
                SyscallRequest::SchedSetParam {
                    pid: if pid == 0 { None } else { Some(pid) },
                    param: ctx.sys_req_ptr(1),
                }
            }
            Sysno::sched_getscheduler => {
                let pid = ctx.sys_req_arg(0);
                SyscallRequest::SchedGetScheduler {
                    pid: if pid == 0 { None } else { Some(pid) },
                }
            }
            Sysno::sched_get_priority_max => SyscallRequest::SchedGetPriorityMax {
                policy: ctx.sys_req_arg::<i32>(0),
            },
            Sysno::sched_get_priority_min => SyscallRequest::SchedGetPriorityMin {
                policy: ctx.sys_req_arg::<i32>(0),
            },
            Sysno::sched_setscheduler => {
                let pid = ctx.sys_req_arg(0);
                SyscallRequest::SchedSetScheduler {
                    pid: if pid == 0 { None } else { Some(pid) },
                    policy: ctx.sys_req_arg::<i32>(1),
                    param: ctx.sys_req_ptr(2),
                }
            }
            Sysno::futex => Self::parse_futex(ctx, TimeParam::timespec_old, unsupported_einval)?,
            Sysno::execve => sys_req!(Execve { pathname:*, argv:*, envp:* }),
            Sysno::umask => sys_req!(Umask { mask }),
            #[cfg(target_arch = "x86_64")]
            Sysno::alarm => sys_req!(Alarm { seconds }),
            #[cfg(target_arch = "x86_64")]
            Sysno::pause => SyscallRequest::Pause,
            Sysno::setitimer => sys_req!(SetITimer { which:?, new_value:*, old_value:* }),
            Sysno::getitimer => sys_req!(GetITimer { which:?, curr_value:* }),
            Sysno::statx => sys_req!(Statx {
                dirfd,
                pathname:*,
                flags,
                mask,
                statxbuf:*,
            }),
            Sysno::unshare => sys_req!(Unshare { flags }),
            Sysno::setns => {
                return Err(errno::Errno::EPERM);
            }
            Sysno::membarrier if ctx.sys_req_arg::<usize>(0) != 0 => SyscallRequest::SchedYield,
            Sysno::fadvise64 => SyscallRequest::Fadvise64,
            Sysno::ptrace => return Err(errno::Errno::EPERM),
            Sysno::mlock | Sysno::mlock2 | Sysno::munlock | Sysno::mlockall | Sysno::munlockall => {
                SyscallRequest::SchedYield
            }
            Sysno::pidfd_open => sys_req!(PidfdOpen { pid, flags }),
            Sysno::getrusage => sys_req!(Getrusage { who, usage:* }),
            Sysno::listxattr | Sysno::llistxattr | Sysno::flistxattr => SyscallRequest::SchedYield,
            Sysno::getxattr
            | Sysno::lgetxattr
            | Sysno::fgetxattr
            | Sysno::removexattr
            | Sysno::lremovexattr
            | Sysno::fremovexattr => {
                return Err(errno::Errno::ENODATA);
            }
            Sysno::setxattr | Sysno::lsetxattr | Sysno::fsetxattr => {
                return Err(errno::Errno::EOPNOTSUPP);
            }
            Sysno::io_uring_setup | Sysno::rseq => {
                return Err(errno::Errno::ENOSYS);
            }
            sysno => {
                log_unsupported(format_args!("unsupported syscall {sysno:?}"));
                return Err(errno::Errno::ENOSYS);
            }
        };
        Ok(dispatcher)
    }

    fn parse_futex<T: FromBytes + IntoBytes>(
        ctx: &PtRegs,
        time_param: impl FnOnce(Option<UserPtrMut<T>>) -> TimeParam,
        unsupported_einval: impl Fn(core::fmt::Arguments<'_>) -> errno::Errno,
    ) -> Result<SyscallRequest, errno::Errno> {
        const FUTEX_PI_OPS: [i32; 3] = [11, 12, 13];
        let addr = ctx.sys_req_ptr(0);
        let op_and_flags: i32 = ctx.sys_req_arg(1);
        let op = op_and_flags & FutexFlags::FUTEX_CMD_MASK.bits();
        let flags = op_and_flags & !FutexFlags::FUTEX_CMD_MASK.bits();
        if FUTEX_PI_OPS.contains(&op) {
            let _ = unsupported_einval(format_args!("futex(priority-inheritance op = {op})"));
            return Err(errno::Errno::EOPNOTSUPP);
        }
        let cmd = FutexOperation::try_from(op)
            .map_err(|_| unsupported_einval(format_args!("futex(op = {op})")))?;
        let flags = FutexFlags::from_bits(flags)
            .ok_or_else(|| unsupported_einval(format_args!("futex(flags = {flags})")))?;
        let val = ctx.sys_req_arg(2);
        let args = match cmd {
            FutexOperation::Wait => {
                let timeout = time_param(ctx.sys_req_ptr(3));
                FutexArgs::Wait {
                    addr,
                    flags,
                    val,
                    timeout,
                }
            }
            FutexOperation::WaitBitset => {
                let timeout = time_param(ctx.sys_req_ptr(3));
                FutexArgs::WaitBitset {
                    addr,
                    flags,
                    val,
                    timeout,
                    bitmask: ctx.sys_req_arg(5),
                }
            }
            FutexOperation::Wake => FutexArgs::Wake {
                addr,
                flags,
                count: val,
            },
            FutexOperation::LockPi => FutexArgs::LockPi {
                addr,
                flags,
                timeout: time_param(ctx.sys_req_ptr(3)),
            },
            FutexOperation::UnlockPi => FutexArgs::UnlockPi { addr, flags },
            FutexOperation::TrylockPi => FutexArgs::TrylockPi { addr, flags },
            FutexOperation::Requeue => FutexArgs::Requeue {
                addr,
                flags,
                wake_count: val,
                requeue_count: ctx.sys_req_arg(3),
                addr2: ctx.sys_req_ptr(4),
            },
            FutexOperation::CmpRequeue => FutexArgs::CmpRequeue {
                addr,
                flags,
                wake_count: val,
                requeue_count: ctx.sys_req_arg(3),
                addr2: ctx.sys_req_ptr(4),
                expected_value: ctx.sys_req_arg(5),
            },
        };
        Ok(SyscallRequest::Futex { args })
    }
}

#[derive(Debug)]
pub enum TimeParam {
    None,
    Milliseconds(i32),
    TimeVal(UserPtrMut<TimeVal>),
    Timespec32(UserPtrMut<Timespec32>),
    Timespec64(UserPtrMut<Timespec>),
}

impl TimeParam {
    pub fn timespec64(tp: Option<UserPtrMut<Timespec>>) -> Self {
        tp.map_or(TimeParam::None, TimeParam::Timespec64)
    }

    pub fn timespec32(tp: Option<UserPtrMut<Timespec32>>) -> Self {
        tp.map_or(TimeParam::None, TimeParam::Timespec32)
    }

    pub fn timespec_old(tp: Option<UserPtrMut<Timespec>>) -> Self {
        Self::timespec64(tp)
    }

    pub fn timeval(tp: Option<UserPtrMut<TimeVal>>) -> Self {
        tp.map_or(TimeParam::None, TimeParam::TimeVal)
    }

    pub fn read<P: line::platform::RawPointerProvider>(
        &self,
    ) -> Result<Option<Duration>, errno::Errno> {
        let v = match *self {
            TimeParam::None => return Ok(None),
            TimeParam::Milliseconds(s) => {
                let Ok(s) = s.try_into() else {
                    return Ok(None);
                };
                Duration::from_millis(s)
            }
            TimeParam::TimeVal(tv) => {
                let tv = tv.read_at_offset::<P>(0).ok_or(errno::Errno::EFAULT)?;
                Duration::try_from(tv).map_err(|_| errno::Errno::EINVAL)?
            }
            TimeParam::Timespec32(ts) => {
                let ts = ts.read_at_offset::<P>(0).ok_or(errno::Errno::EFAULT)?;
                Duration::try_from(ts).map_err(|_| errno::Errno::EINVAL)?
            }
            TimeParam::Timespec64(ts) => {
                let ts = ts.read_at_offset::<P>(0).ok_or(errno::Errno::EFAULT)?;
                Duration::try_from(ts).map_err(|_| errno::Errno::EINVAL)?
            }
        };
        Ok(Some(v))
    }

    pub fn write<P: line::platform::RawPointerProvider>(
        &self,
        duration: Duration,
    ) -> Result<(), errno::Errno> {
        match *self {
            TimeParam::None | TimeParam::Milliseconds(_) => Ok(()),
            TimeParam::TimeVal(tv_ptr) => {
                tv_ptr
                    .write_at_offset::<P>(0, duration.into())
                    .ok_or(errno::Errno::EFAULT)?;
                Ok(())
            }
            TimeParam::Timespec32(ts_ptr) => {
                ts_ptr
                    .write_at_offset::<P>(0, duration.into())
                    .ok_or(errno::Errno::EFAULT)?;
                Ok(())
            }
            TimeParam::Timespec64(ts_ptr) => {
                ts_ptr
                    .write_at_offset::<P>(0, duration.into())
                    .ok_or(errno::Errno::EFAULT)?;
                Ok(())
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Debug, Default)]
pub struct PtRegs {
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
}

#[cfg(target_arch = "aarch64")]
#[repr(C, align(16))]
#[derive(Clone, Debug, Default)]
pub struct PtRegs {
    pub regs: [usize; AARCH64_GENERAL_REGISTER_COUNT],
    pub sp: usize,
    pub pc: usize,
    pub pstate: u64,

    pub orig_x0: usize,

    pub syscallno: i32,
    pub unused2: u32,
}

#[cfg(target_arch = "x86_64")]
pub mod arch {
    pub const USER_ADDR_MIN: usize = 0x0000_0000_0001_0000;
    pub const USER_ADDR_END: usize = 0x0000_7fff_ffff_f000;
    pub const USER_CS: usize = 0x33;
    pub const USER_DS: usize = 0x2b;
    pub const EFLAGS_CF: usize = 1 << 0;
    pub const EFLAGS_FIXED: usize = 1 << 1;
    pub const EFLAGS_PF: usize = 1 << 2;
    pub const EFLAGS_AF: usize = 1 << 4;
    pub const EFLAGS_ZF: usize = 1 << 6;
    pub const EFLAGS_SF: usize = 1 << 7;
    pub const EFLAGS_IF: usize = 1 << 9;
    pub const EFLAGS_DF: usize = 1 << 10;
    pub const EFLAGS_OF: usize = 1 << 11;
    pub const EFLAGS_RF: usize = 1 << 16;
    pub const EFLAGS_ID: usize = 1 << 21;
    pub const SAFE_USER_EFLAGS: usize = EFLAGS_CF
        | EFLAGS_FIXED
        | EFLAGS_PF
        | EFLAGS_AF
        | EFLAGS_ZF
        | EFLAGS_SF
        | EFLAGS_IF
        | EFLAGS_DF
        | EFLAGS_OF
        | EFLAGS_RF
        | EFLAGS_ID;

    #[must_use]
    pub fn is_valid_user_fs_base(base: usize) -> bool {
        base < USER_ADDR_END
    }
}

#[cfg(target_arch = "aarch64")]
pub mod arch {
    pub const USER_ADDR_MIN: usize = 0x0000_0000_0001_0000;
    pub const USER_ADDR_END: usize = 0x0000_ffff_ffff_f000;
    pub const PSR_NZCV_MASK: u64 = 0b1111 << 28;
    pub const PSR_SSBS_BIT: u64 = 1 << 12;
    pub const PSR_DIT_BIT: u64 = 1 << 24;
    pub const SAFE_USER_PSTATE: u64 = PSR_NZCV_MASK | PSR_SSBS_BIT | PSR_DIT_BIT;

    #[must_use]
    pub fn is_valid_user_fs_base(base: usize) -> bool {
        base < USER_ADDR_END
    }
}

impl PtRegs {
    #[cfg(target_arch = "x86_64")]
    #[must_use]
    pub fn has_user_return_addresses(&self) -> bool {
        (arch::USER_ADDR_MIN..arch::USER_ADDR_END).contains(&self.rip)
            && (arch::USER_ADDR_MIN..arch::USER_ADDR_END).contains(&self.rsp)
    }

    #[cfg(target_arch = "x86_64")]
    #[must_use]
    pub fn sanitize_for_user_return(&mut self) -> bool {
        if !self.has_user_return_addresses() {
            return false;
        }
        self.eflags = (self.eflags & arch::SAFE_USER_EFLAGS) | arch::EFLAGS_FIXED | arch::EFLAGS_IF;
        self.cs = arch::USER_CS;
        self.ss = arch::USER_DS;
        true
    }

    #[cfg(target_arch = "aarch64")]
    #[must_use]
    pub fn has_user_return_addresses(&self) -> bool {
        (arch::USER_ADDR_MIN..arch::USER_ADDR_END).contains(&self.pc)
            && (arch::USER_ADDR_MIN..arch::USER_ADDR_END).contains(&self.sp)
    }

    #[cfg(target_arch = "aarch64")]
    #[must_use]
    pub fn sanitize_for_user_return(&mut self) -> bool {
        if !self.has_user_return_addresses() {
            return false;
        }
        self.pstate &= arch::SAFE_USER_PSTATE;
        true
    }

    #[cfg(target_arch = "x86_64")]
    pub fn syscall_arg(&self, idx: usize) -> usize {
        match idx {
            0 => self.rdi,
            1 => self.rsi,
            2 => self.rdx,
            3 => self.r10,
            4 => self.r8,
            5 => self.r9,
            _ => panic!("Invalid syscall argument index: {idx}"),
        }
    }

    #[cfg(target_arch = "aarch64")]
    pub fn syscall_arg(&self, idx: usize) -> usize {
        if idx < 6 {
            self.regs[idx]
        } else {
            panic!("Invalid syscall argument index: {idx}")
        }
    }

    fn sys_req_arg<T: ReinterpretTruncatedFromUsize>(&self, idx: usize) -> T {
        T::reinterpret_truncated_from_usize(self.syscall_arg(idx))
    }
    fn sys_req_ptr<T: Clone, P: ReinterpretUsizeAsPtr<T>>(&self, idx: usize) -> P {
        P::reinterpret_usize_as_ptr(self.syscall_arg(idx))
    }

    #[cfg(target_arch = "x86_64")]
    pub fn get_ip(&self) -> usize {
        self.rip
    }

    #[cfg(target_arch = "aarch64")]
    pub fn get_ip(&self) -> usize {
        self.pc
    }

    #[cfg(target_arch = "x86_64")]
    pub fn return_value(&self) -> usize {
        self.rax
    }

    #[cfg(target_arch = "aarch64")]
    pub fn return_value(&self) -> usize {
        self.regs[0]
    }

    #[cfg(target_arch = "x86_64")]
    pub fn set_return_value(&mut self, val: usize) {
        self.rax = val;
    }

    #[cfg(target_arch = "aarch64")]
    pub fn set_return_value(&mut self, val: usize) {
        self.regs[0] = val;
    }

    #[cfg(target_arch = "x86_64")]
    pub fn syscall_number(&self) -> usize {
        self.orig_rax
    }

    #[cfg(target_arch = "aarch64")]
    pub fn syscall_number(&self) -> usize {
        self.syscallno.reinterpret_as_unsigned() as usize
    }
}

#[diagnostic::on_unimplemented(
    message = "If you are trying to use a pointer for the sys_req macro, you might want to `:*` it. Alternatively, you might be looking for `sys_req_ptr` rather than `sys_req_arg`."
)]
pub trait ReinterpretTruncatedFromUsize: Sized {
    fn reinterpret_truncated_from_usize(v: usize) -> Self;
}
impl ReinterpretTruncatedFromUsize for u64 {
    fn reinterpret_truncated_from_usize(v: usize) -> Self {
        v as u64
    }
}
impl ReinterpretTruncatedFromUsize for i64 {
    fn reinterpret_truncated_from_usize(v: usize) -> Self {
        v.reinterpret_as_signed() as i64
    }
}
impl ReinterpretTruncatedFromUsize for isize {
    fn reinterpret_truncated_from_usize(v: usize) -> Self {
        v.reinterpret_as_signed()
    }
}
macro_rules! reinterpret_truncated_from_usize_for {
    (
        unsigned [$($uty:ty),* $(,)?],
        signed [$($sty:ty),* $(,)?],
        flags [$($fty:ty),* $(,)?],
    ) => {
        $(
            impl ReinterpretTruncatedFromUsize for $uty {
                fn reinterpret_truncated_from_usize(v: usize) -> Self {
                    v.trunc()
                }
            }
        )*
        $(
            impl ReinterpretTruncatedFromUsize for $sty {
                fn reinterpret_truncated_from_usize(v: usize) -> Self {
                    v.reinterpret_as_signed().trunc()
                }
            }
        )*
        $(
            impl ReinterpretTruncatedFromUsize for $fty {
                fn reinterpret_truncated_from_usize(v: usize) -> Self {
                    <$fty>::from_bits_truncate(
                        <_ as ReinterpretTruncatedFromUsize>::reinterpret_truncated_from_usize(v),
                    )
                }
            }
        )*
    };
}
reinterpret_truncated_from_usize_for! {
    unsigned [usize, u8, u16, u32],
    signed [i8, i16, i32],
    flags [
        ProtFlags,
        MapFlags,
        MRemapFlags,
        AccessFlags,
        line::fs::Mode,
        line::fs::OFlags,
        AtFlags,
        SockFlags,
        SendFlags,
        ReceiveFlags,
        EpollCreateFlags,
        EfdFlags,
        SfdFlags,
        MfdFlags,
        TfdFlags,
        TfdSettimeFlags,
        RngFlags,
        TimerFlags,
        StatxMask,
    ],
}

#[diagnostic::on_unimplemented(
    message = "If you are trying to use a non-pointer for the sys_req macro, you might want remove the `:*` for it. Alternatively, you might be looking for `sys_req_arg` rather than `sys_req_ptr`."
)]
pub trait ReinterpretUsizeAsPtr<T>: Sized {
    fn reinterpret_usize_as_ptr(v: usize) -> Self;
}
impl<T> ReinterpretUsizeAsPtr<core::marker::PhantomData<((), T)>> for UserPtr<T> {
    fn reinterpret_usize_as_ptr(v: usize) -> Self {
        UserPtr::from_usize(v)
    }
}
impl<T> ReinterpretUsizeAsPtr<core::marker::PhantomData<((), T)>> for UserPtrMut<T> {
    fn reinterpret_usize_as_ptr(v: usize) -> Self {
        UserPtrMut::from_usize(v)
    }
}
impl<T> ReinterpretUsizeAsPtr<core::marker::PhantomData<(bool, T)>> for Option<UserPtr<T>> {
    fn reinterpret_usize_as_ptr(v: usize) -> Self {
        if v == 0 {
            None
        } else {
            Some(UserPtr::from_usize(v))
        }
    }
}
impl<T> ReinterpretUsizeAsPtr<core::marker::PhantomData<(bool, T)>> for Option<UserPtrMut<T>> {
    fn reinterpret_usize_as_ptr(v: usize) -> Self {
        if v == 0 {
            None
        } else {
            Some(UserPtrMut::from_usize(v))
        }
    }
}
