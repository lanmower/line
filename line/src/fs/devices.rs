use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::Line;
use crate::sync::RawSyncPrimitivesProvider;

use super::backend::{
    Backend, BackendHandles, DirHandle, FileHandle, PermissionCheck, Permissioned, SeekBehavior,
    WalkOutcome, WalkStopReason, WalkedComponent, WalkingDirHandle,
};
use super::errors::{
    ChmodError, ChownError, FileStatusError, MkdirError, OpenError, PathError, ReadDirError,
    ReadError, RmdirError, SetTimesError, TruncateError, UnlinkError, WalkError, WriteError,
};
use super::inode_allocator::InodeAllocator;
use super::{DirEntry, FileStatus, FileType, Mode, NodeInfo, OFlags, Timestamp, UserInfo};

const STDIO_BLOCK_SIZE: usize = 1024;
const NULL_BLOCK_SIZE: usize = 0x1000;
const URANDOM_BLOCK_SIZE: usize = 0x1000;
const ZERO_BLOCK_SIZE: usize = 0x1000;
const RANDOM_BLOCK_SIZE: usize = 0x1000;
const FULL_BLOCK_SIZE: usize = 0x1000;

const STDIO_NODE_INFO: NodeInfo = NodeInfo {
    dev: 64,
    ino: 9,
    rdev: core::num::NonZeroUsize::new(34822),
};
const NULL_NODE_INFO: NodeInfo = NodeInfo {
    dev: 5,
    ino: 4,
    rdev: core::num::NonZeroUsize::new(0x103),
};
const URANDOM_NODE_INFO: NodeInfo = NodeInfo {
    dev: 5,
    ino: 8,
    rdev: core::num::NonZeroUsize::new(0x109),
};
const TTY0_NODE_INFO: NodeInfo = NodeInfo {
    dev: 5,
    ino: 21,
    rdev: core::num::NonZeroUsize::new(0x0400),
};
const TTY1_NODE_INFO: NodeInfo = NodeInfo {
    dev: 5,
    ino: 22,
    rdev: core::num::NonZeroUsize::new(0x0401),
};
const ZERO_NODE_INFO: NodeInfo = NodeInfo {
    dev: 5,
    ino: 23,
    rdev: core::num::NonZeroUsize::new(0x105),
};
const RANDOM_NODE_INFO: NodeInfo = NodeInfo {
    dev: 5,
    ino: 24,
    rdev: core::num::NonZeroUsize::new(0x108),
};
const FULL_NODE_INFO: NodeInfo = NodeInfo {
    dev: 5,
    ino: 25,
    rdev: core::num::NonZeroUsize::new(0x107),
};
const CONSOLE_NODE_INFO: NodeInfo = NodeInfo {
    dev: 5,
    ino: 26,
    rdev: core::num::NonZeroUsize::new(0x501),
};
const TTY_NODE_INFO: NodeInfo = NodeInfo {
    dev: 5,
    ino: 27,
    rdev: core::num::NonZeroUsize::new(0x500),
};

#[must_use]
pub fn devpts_dir_status() -> FileStatus {
    FileStatus {
        nlink: 1,
        file_type: FileType::Directory,
        mode: Mode::RWXU
            .union(Mode::RGRP)
            .union(Mode::XGRP)
            .union(Mode::ROTH)
            .union(Mode::XOTH),
        size: super::DEFAULT_DIRECTORY_SIZE,
        owner: UserInfo::ROOT,
        node_info: NodeInfo {
            dev: 5,
            ino: 1,
            rdev: None,
        },
        blksize: super::DEFAULT_DIRECTORY_SIZE,
        atime: Timestamp::default(),
        mtime: Timestamp::default(),
    }
}

#[must_use]
pub fn devpts_slave_status(id: u32) -> FileStatus {
    FileStatus {
        nlink: 1,
        file_type: FileType::CharacterDevice,
        mode: Mode::RUSR
            .union(Mode::WUSR)
            .union(Mode::RGRP)
            .union(Mode::WGRP)
            .union(Mode::ROTH)
            .union(Mode::WOTH),
        size: 0,
        owner: UserInfo::ROOT,
        node_info: NodeInfo {
            dev: 5,
            ino: 0x1000 + id as usize,
            rdev: core::num::NonZeroUsize::new(0x8800 + id as usize),
        },
        blksize: 0x1000,
        atime: Timestamp::default(),
        mtime: Timestamp::default(),
    }
}

#[must_use]
#[allow(
    clippy::cast_possible_truncation,
    reason = "the FNV-1a value is an opaque identity; narrowing it to usize on 32-bit targets is intended"
)]
pub fn cross_process_bound_unix_socket_status(path: &str) -> FileStatus {
    let mut ino: u64 = 0xcbf2_9ce4_8422_2325;
    for b in path.as_bytes() {
        ino ^= u64::from(*b);
        ino = ino.wrapping_mul(0x0000_0100_0000_01B3);
    }
    FileStatus {
        nlink: 1,
        file_type: FileType::RegularFile,
        mode: Mode::RWXU
            .union(Mode::RGRP)
            .union(Mode::XGRP)
            .union(Mode::ROTH)
            .union(Mode::XOTH),
        size: 0,
        owner: UserInfo::ROOT,
        node_info: NodeInfo {
            dev: 0,
            ino: ino as usize,
            rdev: None,
        },
        blksize: 4096,
        atime: Timestamp::default(),
        mtime: Timestamp::default(),
    }
}

const PTMX_NODE_INFO: NodeInfo = NodeInfo {
    dev: 5,
    ino: 28,
    rdev: core::num::NonZeroUsize::new(0x502),
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Device {
    Stdin,
    Stdout,
    Stderr,
    Null,
    URandom,
    Tty0,
    Tty1,
    Zero,
    Random,
    Full,
    Ptmx,
    Console,
    Tty,
}

impl Device {
    const ALL: &'static [(&'static str, Device)] = &[
        ("stdin", Device::Stdin),
        ("stdout", Device::Stdout),
        ("stderr", Device::Stderr),
        ("null", Device::Null),
        ("urandom", Device::URandom),
        ("tty0", Device::Tty0),
        ("tty1", Device::Tty1),
        ("zero", Device::Zero),
        ("random", Device::Random),
        ("full", Device::Full),
        ("console", Device::Console),
        ("tty", Device::Tty),
        ("ptmx", Device::Ptmx),
    ];

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().find(|(n, _)| *n == name).map(|(_, d)| *d)
    }

    fn file_status(self) -> FileStatus {
        match self {
            Device::Stdin | Device::Stdout | Device::Stderr => FileStatus {
                nlink: 1,
                file_type: FileType::CharacterDevice,
                mode: Mode::RUSR | Mode::WUSR | Mode::WGRP,
                size: 0,
                owner: UserInfo::ROOT,
                node_info: STDIO_NODE_INFO,
                blksize: STDIO_BLOCK_SIZE,
                atime: Timestamp::default(),
                mtime: Timestamp::default(),
            },
            Device::Null => FileStatus {
                nlink: 1,
                file_type: FileType::CharacterDevice,
                mode: Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::WGRP | Mode::ROTH | Mode::WOTH,
                size: 0,
                owner: UserInfo::ROOT,
                node_info: NULL_NODE_INFO,
                blksize: NULL_BLOCK_SIZE,
                atime: Timestamp::default(),
                mtime: Timestamp::default(),
            },
            Device::URandom => FileStatus {
                nlink: 1,
                file_type: FileType::CharacterDevice,
                mode: Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::WGRP | Mode::ROTH | Mode::WOTH,
                size: 0,
                owner: UserInfo::ROOT,
                node_info: URANDOM_NODE_INFO,
                blksize: URANDOM_BLOCK_SIZE,
                atime: Timestamp::default(),
                mtime: Timestamp::default(),
            },
            Device::Tty0 | Device::Tty1 => FileStatus {
                nlink: 1,
                file_type: FileType::CharacterDevice,
                mode: Mode::RUSR | Mode::WUSR | Mode::WGRP,
                size: 0,
                owner: UserInfo::ROOT,
                node_info: if self == Device::Tty0 {
                    TTY0_NODE_INFO
                } else {
                    TTY1_NODE_INFO
                },
                blksize: STDIO_BLOCK_SIZE,
                atime: Timestamp::default(),
                mtime: Timestamp::default(),
            },
            Device::Zero | Device::Full => FileStatus {
                nlink: 1,
                file_type: FileType::CharacterDevice,
                mode: Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::WGRP | Mode::ROTH | Mode::WOTH,
                size: 0,
                owner: UserInfo::ROOT,
                node_info: if self == Device::Zero {
                    ZERO_NODE_INFO
                } else {
                    FULL_NODE_INFO
                },
                blksize: if self == Device::Zero {
                    ZERO_BLOCK_SIZE
                } else {
                    FULL_BLOCK_SIZE
                },
                atime: Timestamp::default(),
                mtime: Timestamp::default(),
            },
            Device::Random => FileStatus {
                nlink: 1,
                file_type: FileType::CharacterDevice,
                mode: Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::WGRP | Mode::ROTH | Mode::WOTH,
                size: 0,
                owner: UserInfo::ROOT,
                node_info: RANDOM_NODE_INFO,
                blksize: RANDOM_BLOCK_SIZE,
                atime: Timestamp::default(),
                mtime: Timestamp::default(),
            },
            Device::Console => FileStatus {
                nlink: 1,
                file_type: FileType::CharacterDevice,
                mode: Mode::RUSR | Mode::WUSR,
                size: 0,
                owner: UserInfo::ROOT,
                node_info: CONSOLE_NODE_INFO,
                blksize: STDIO_BLOCK_SIZE,
                atime: Timestamp::default(),
                mtime: Timestamp::default(),
            },
            Device::Ptmx => FileStatus {
                nlink: 1,
                file_type: FileType::CharacterDevice,
                mode: Mode::RUSR
                    .union(Mode::WUSR)
                    .union(Mode::RGRP)
                    .union(Mode::WGRP)
                    .union(Mode::ROTH)
                    .union(Mode::WOTH),
                size: 0,
                owner: UserInfo::ROOT,
                node_info: PTMX_NODE_INFO,
                blksize: 0x1000,
                atime: Timestamp::default(),
                mtime: Timestamp::default(),
            },
            Device::Tty => FileStatus {
                nlink: 1,
                file_type: FileType::CharacterDevice,
                mode: Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::WGRP | Mode::ROTH | Mode::WOTH,
                size: 0,
                owner: UserInfo::ROOT,
                node_info: TTY_NODE_INFO,
                blksize: STDIO_BLOCK_SIZE,
                atime: Timestamp::default(),
                mtime: Timestamp::default(),
            },
        }
    }
}

pub struct Devices<Platform>
where
    Platform: RawSyncPrimitivesProvider
        + crate::platform::StdioProvider
        + crate::platform::CrngProvider
        + 'static,
{
    line: Line<Platform>,
    root_inode: NodeInfo,
    _alloc: InodeAllocator,
}

impl<Platform> Devices<Platform>
where
    Platform: RawSyncPrimitivesProvider
        + crate::platform::StdioProvider
        + crate::platform::CrngProvider
        + 'static,
{
    #[must_use]
    pub fn new(line: &Line<Platform>, allocator: InodeAllocator) -> Self {
        let root_inode = allocator.next();
        Self {
            line: line.clone(),
            root_inode,
            _alloc: allocator,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct DeviceFileHandle {
    device: Device,
}

#[derive(Debug, Clone, Copy)]
pub struct DeviceDirHandle;

impl<Platform> super::backend::private::Sealed for Devices<Platform> where
    Platform: RawSyncPrimitivesProvider
        + crate::platform::StdioProvider
        + crate::platform::CrngProvider
        + 'static
{
}

impl<Platform> BackendHandles for Devices<Platform>
where
    Platform: RawSyncPrimitivesProvider
        + crate::platform::StdioProvider
        + crate::platform::CrngProvider
        + 'static,
{
    type WalkingDirHandle<'a> = DeviceDirHandle;
    type FileHandle = DeviceFileHandle;
    type DirHandle = DeviceDirHandle;
}

impl<Platform> Backend for Devices<Platform>
where
    Platform: RawSyncPrimitivesProvider
        + crate::platform::StdioProvider
        + crate::platform::CrngProvider
        + 'static,
{
    fn root(&self) -> WalkingDirHandle<'_> {
        WalkingDirHandle::from_typed::<Self>(DeviceDirHandle)
    }

    fn walk_directories<'a>(
        &'a self,
        from: WalkingDirHandle<'a>,
        components: &[&str],
    ) -> Result<WalkOutcome<WalkingDirHandle<'a>>, WalkError> {
        let from = from.into_typed::<Self>();
        if let Some(&component) = components.first() {
            if Device::from_name(component).is_some() {
                return Ok(WalkOutcome {
                    components: vec![],
                    last: WalkingDirHandle::from_typed::<Self>(from),
                    stop_reason: WalkStopReason::StoppedAtNonDirectory,
                });
            }
            return Err(WalkError::PathError(PathError::NoSuchFileOrDirectory));
        }
        Ok(WalkOutcome {
            components: vec![],
            last: WalkingDirHandle::from_typed::<Self>(from),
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
        let _dir = dir.into_typed::<Self>();
        let Some(device) = Device::from_name(name) else {
            return Err(OpenError::PathError(PathError::NoSuchFileOrDirectory));
        };

        if flags.contains(OFlags::DIRECTORY) {
            return Err(OpenError::PathError(PathError::ComponentNotADirectory));
        }

        if flags.contains(OFlags::TRUNC) {
            debug_assert!(matches!(
                self.truncate(
                    &FileHandle::from_typed::<Self>(DeviceFileHandle { device }),
                    0
                ),
                Err(TruncateError::IsTerminalDevice)
            ));
        }

        Ok(Permissioned {
            item: FileHandle::from_typed::<Self>(DeviceFileHandle { device }),
            permissions: PermissionCheck::ByBackend,
        })
    }

    fn list_dir_at(&self, handle: DirHandle) -> Result<Vec<DirEntry>, ReadDirError> {
        let _handle = handle.into_typed::<Self>();
        Ok(Device::ALL
            .iter()
            .map(|(n, d)| DirEntry {
                name: String::from(*n),
                file_type: FileType::CharacterDevice,
                ino_info: Some(d.file_status().node_info),
            })
            .collect())
    }

    fn read(&self, h: &FileHandle, buf: &mut [u8], _offset: usize) -> Result<usize, ReadError> {
        let h = h.get_typed::<Self>();
        match h.device {
            Device::Stdin => self
                .line
                .x
                .platform
                .read_from_stdin(buf)
                .map_err(|e| match e {
                    crate::platform::StdioReadError::Closed
                    | crate::platform::StdioReadError::Io => ReadError::Io,
                }),
            Device::Stdout | Device::Stderr => Err(ReadError::NotForReading),
            Device::Null => Ok(0),
            Device::URandom | Device::Random => {
                self.line.x.platform.fill_bytes_crng(buf);
                Ok(buf.len())
            }
            Device::Zero | Device::Full => {
                buf.fill(0);
                Ok(buf.len())
            }
            Device::Tty0 | Device::Tty1 | Device::Console | Device::Tty | Device::Ptmx => {
                Err(ReadError::NotForReading)
            }
        }
    }

    fn write(&self, h: &FileHandle, buf: &[u8], _offset: usize) -> Result<usize, WriteError> {
        let h = h.get_typed::<Self>();
        let stream = match h.device {
            Device::Stdin => return Err(WriteError::NotForWriting),
            Device::Stdout => crate::platform::StdioOutStream::Stdout,
            Device::Stderr => crate::platform::StdioOutStream::Stderr,
            Device::Null | Device::Zero | Device::URandom | Device::Random => {
                return Ok(buf.len());
            }
            Device::Full => {
                return Err(WriteError::Io);
            }
            Device::Tty0 | Device::Tty1 | Device::Console | Device::Tty | Device::Ptmx => {
                return Err(WriteError::NotForWriting);
            }
        };
        self.line
            .x
            .platform
            .write_to(stream, buf)
            .map_err(|e| match e {
                crate::platform::StdioWriteError::Closed | crate::platform::StdioWriteError::Io => {
                    WriteError::Io
                }
            })
    }

    fn truncate(&self, _h: &FileHandle, _len: usize) -> Result<(), TruncateError> {
        Err(TruncateError::IsTerminalDevice)
    }

    fn chmod(&self, _h: &FileHandle, _mode: Mode) -> Result<(), ChmodError> {
        Err(ChmodError::ReadOnlyFileSystem)
    }

    fn seek_behavior(&self, h: &FileHandle) -> SeekBehavior {
        let h = h.get_typed::<Self>();
        match h.device {
            Device::Stdin
            | Device::Stdout
            | Device::Stderr
            | Device::Tty0
            | Device::Tty1
            | Device::Console
            | Device::Tty
            | Device::Ptmx => SeekBehavior::NonSeekable,
            Device::Null | Device::URandom | Device::Zero | Device::Random | Device::Full => {
                SeekBehavior::ZeroPosition
            }
        }
    }

    fn file_status(&self, h: &FileHandle) -> Result<FileStatus, FileStatusError> {
        Ok(h.get_typed::<Self>().device.file_status())
    }

    fn dir_status(&self, h: &DirHandle) -> Result<FileStatus, FileStatusError> {
        let _h = h.get_typed::<Self>();
        Ok(FileStatus {
            nlink: 1,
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

const DRI_CARD0_NODE_INFO: NodeInfo = NodeInfo {
    dev: 5,
    ino: 10,
    rdev: core::num::NonZeroUsize::new(0xE200),
};
const DRI_RENDERD128_NODE_INFO: NodeInfo = NodeInfo {
    dev: 5,
    ino: 11,
    rdev: core::num::NonZeroUsize::new(0xE280),
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriDevice {
    Card0,
    RenderD128,
}

impl DriDevice {
    const ALL: &'static [(&'static str, DriDevice)] = &[
        ("card0", DriDevice::Card0),
        ("renderD128", DriDevice::RenderD128),
    ];

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().find(|(n, _)| *n == name).map(|(_, d)| *d)
    }

    fn file_status(self) -> FileStatus {
        let node_info = match self {
            DriDevice::Card0 => DRI_CARD0_NODE_INFO,
            DriDevice::RenderD128 => DRI_RENDERD128_NODE_INFO,
        };
        FileStatus {
            nlink: 1,
            file_type: FileType::CharacterDevice,
            mode: Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::WGRP,
            size: 0,
            owner: UserInfo::ROOT,
            node_info,
            blksize: NULL_BLOCK_SIZE,
            atime: Timestamp::default(),
            mtime: Timestamp::default(),
        }
    }
}

pub struct DriDevices<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    _line: Line<Platform>,
    root_inode: NodeInfo,
    _alloc: InodeAllocator,
}

impl<Platform> DriDevices<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    #[must_use]
    pub fn new(line: &Line<Platform>, allocator: InodeAllocator) -> Self {
        let root_inode = allocator.next();
        Self {
            _line: line.clone(),
            root_inode,
            _alloc: allocator,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct DriDeviceFileHandle {
    device: DriDevice,
}

#[derive(Debug, Clone, Copy)]
pub struct DriDeviceDirHandle;

impl<Platform> super::backend::private::Sealed for DriDevices<Platform> where
    Platform: RawSyncPrimitivesProvider + 'static
{
}

impl<Platform> BackendHandles for DriDevices<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    type WalkingDirHandle<'a> = DriDeviceDirHandle;
    type FileHandle = DriDeviceFileHandle;
    type DirHandle = DriDeviceDirHandle;
}

impl<Platform> Backend for DriDevices<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    fn root(&self) -> WalkingDirHandle<'_> {
        WalkingDirHandle::from_typed::<Self>(DriDeviceDirHandle)
    }

    fn walk_directories<'a>(
        &'a self,
        from: WalkingDirHandle<'a>,
        components: &[&str],
    ) -> Result<WalkOutcome<WalkingDirHandle<'a>>, WalkError> {
        let from = from.into_typed::<Self>();
        if let Some(&component) = components.first() {
            if DriDevice::from_name(component).is_some() {
                return Ok(WalkOutcome {
                    components: vec![],
                    last: WalkingDirHandle::from_typed::<Self>(from),
                    stop_reason: WalkStopReason::StoppedAtNonDirectory,
                });
            }
            return Err(WalkError::PathError(PathError::NoSuchFileOrDirectory));
        }
        Ok(WalkOutcome {
            components: vec![],
            last: WalkingDirHandle::from_typed::<Self>(from),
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
        let _dir = dir.into_typed::<Self>();
        let device = DriDevice::from_name(name)
            .ok_or(OpenError::PathError(PathError::NoSuchFileOrDirectory))?;

        if flags.contains(OFlags::DIRECTORY) {
            return Err(OpenError::PathError(PathError::ComponentNotADirectory));
        }

        Ok(Permissioned {
            item: FileHandle::from_typed::<Self>(DriDeviceFileHandle { device }),
            permissions: PermissionCheck::ByBackend,
        })
    }

    fn list_dir_at(&self, handle: DirHandle) -> Result<Vec<DirEntry>, ReadDirError> {
        let _handle = handle.into_typed::<Self>();
        Ok(DriDevice::ALL
            .iter()
            .map(|(n, d)| DirEntry {
                name: String::from(*n),
                file_type: FileType::CharacterDevice,
                ino_info: Some(d.file_status().node_info),
            })
            .collect())
    }

    fn read(&self, _h: &FileHandle, _buf: &mut [u8], _offset: usize) -> Result<usize, ReadError> {
        Err(ReadError::NotForReading)
    }

    fn write(&self, _h: &FileHandle, _buf: &[u8], _offset: usize) -> Result<usize, WriteError> {
        Err(WriteError::NotForWriting)
    }

    fn truncate(&self, _h: &FileHandle, _len: usize) -> Result<(), TruncateError> {
        Err(TruncateError::IsTerminalDevice)
    }

    fn chmod(&self, _h: &FileHandle, _mode: Mode) -> Result<(), ChmodError> {
        Err(ChmodError::ReadOnlyFileSystem)
    }

    fn seek_behavior(&self, _h: &FileHandle) -> SeekBehavior {
        SeekBehavior::NonSeekable
    }

    fn file_status(&self, h: &FileHandle) -> Result<FileStatus, FileStatusError> {
        Ok(h.get_typed::<Self>().device.file_status())
    }

    fn dir_status(&self, h: &DirHandle) -> Result<FileStatus, FileStatusError> {
        let _h = h.get_typed::<Self>();
        Ok(FileStatus {
            nlink: 1,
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

const INPUT_EVENT0_NODE_INFO: NodeInfo = NodeInfo {
    dev: 5,
    ino: 12,
    rdev: core::num::NonZeroUsize::new(0x0D40),
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputDevice {
    Event0,
}

impl InputDevice {
    const ALL: &'static [(&'static str, InputDevice)] = &[("event0", InputDevice::Event0)];

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().find(|(n, _)| *n == name).map(|(_, d)| *d)
    }

    fn file_status(self) -> FileStatus {
        let InputDevice::Event0 = self;
        FileStatus {
            nlink: 1,
            file_type: FileType::CharacterDevice,
            mode: Mode::RUSR | Mode::WUSR | Mode::RGRP,
            size: 0,
            owner: UserInfo::ROOT,
            node_info: INPUT_EVENT0_NODE_INFO,
            blksize: NULL_BLOCK_SIZE,
            atime: Timestamp::default(),
            mtime: Timestamp::default(),
        }
    }
}

pub type PtsRegistry = alloc::collections::BTreeSet<u32>;

pub struct PtsDevices<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    registry: alloc::sync::Arc<crate::sync::RwLock<Platform, PtsRegistry>>,
}

impl<Platform> PtsDevices<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    #[must_use]
    pub fn new(
        _line: &Line<Platform>,
        _allocator: InodeAllocator,
        registry: alloc::sync::Arc<crate::sync::RwLock<Platform, PtsRegistry>>,
    ) -> Self {
        Self { registry }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct PtsDeviceFileHandle {
    id: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct PtsDeviceDirHandle;

impl<Platform> super::backend::private::Sealed for PtsDevices<Platform> where
    Platform: RawSyncPrimitivesProvider + 'static
{
}

impl<Platform> BackendHandles for PtsDevices<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    type WalkingDirHandle<'a> = PtsDeviceDirHandle;
    type FileHandle = PtsDeviceFileHandle;
    type DirHandle = PtsDeviceDirHandle;
}

impl<Platform> Backend for PtsDevices<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    fn root(&self) -> WalkingDirHandle<'_> {
        WalkingDirHandle::from_typed::<Self>(PtsDeviceDirHandle)
    }

    fn walk_directories<'a>(
        &'a self,
        from: WalkingDirHandle<'a>,
        components: &[&str],
    ) -> Result<WalkOutcome<WalkingDirHandle<'a>>, WalkError> {
        let from = from.into_typed::<Self>();
        if let Some(&component) = components.first() {
            let exists = component
                .parse::<u32>()
                .is_ok_and(|id| self.registry.read().contains(&id));
            if exists {
                return Ok(WalkOutcome {
                    components: vec![],
                    last: WalkingDirHandle::from_typed::<Self>(from),
                    stop_reason: WalkStopReason::StoppedAtNonDirectory,
                });
            }
            return Err(WalkError::PathError(PathError::NoSuchFileOrDirectory));
        }
        Ok(WalkOutcome {
            components: vec![],
            last: WalkingDirHandle::from_typed::<Self>(from),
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
        let _dir = dir.into_typed::<Self>();
        let id = name
            .parse::<u32>()
            .ok()
            .filter(|id| self.registry.read().contains(id))
            .ok_or(OpenError::PathError(PathError::NoSuchFileOrDirectory))?;

        if flags.contains(OFlags::DIRECTORY) {
            return Err(OpenError::PathError(PathError::ComponentNotADirectory));
        }

        Ok(Permissioned {
            item: FileHandle::from_typed::<Self>(PtsDeviceFileHandle { id }),
            permissions: PermissionCheck::ByBackend,
        })
    }

    fn list_dir_at(&self, handle: DirHandle) -> Result<Vec<DirEntry>, ReadDirError> {
        let _handle = handle.into_typed::<Self>();
        Ok(self
            .registry
            .read()
            .iter()
            .map(|id| DirEntry {
                name: format!("{id}"),
                file_type: FileType::CharacterDevice,
                ino_info: Some(devpts_slave_status(*id).node_info),
            })
            .collect())
    }

    fn read(&self, _h: &FileHandle, _buf: &mut [u8], _offset: usize) -> Result<usize, ReadError> {
        Err(ReadError::NotForReading)
    }

    fn write(&self, _h: &FileHandle, _buf: &[u8], _offset: usize) -> Result<usize, WriteError> {
        Err(WriteError::NotForWriting)
    }

    fn truncate(&self, _h: &FileHandle, _len: usize) -> Result<(), TruncateError> {
        Err(TruncateError::IsTerminalDevice)
    }

    fn chmod(&self, _h: &FileHandle, _mode: Mode) -> Result<(), ChmodError> {
        Err(ChmodError::ReadOnlyFileSystem)
    }

    fn seek_behavior(&self, _h: &FileHandle) -> SeekBehavior {
        SeekBehavior::NonSeekable
    }

    fn file_status(&self, h: &FileHandle) -> Result<FileStatus, FileStatusError> {
        Ok(devpts_slave_status(h.get_typed::<Self>().id))
    }

    fn dir_status(&self, h: &DirHandle) -> Result<FileStatus, FileStatusError> {
        let _h = h.get_typed::<Self>();
        Ok(devpts_dir_status())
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

pub struct InputDevices<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    _line: Line<Platform>,
    root_inode: NodeInfo,
    _alloc: InodeAllocator,
}

impl<Platform> InputDevices<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    #[must_use]
    pub fn new(line: &Line<Platform>, allocator: InodeAllocator) -> Self {
        let root_inode = allocator.next();
        Self {
            _line: line.clone(),
            root_inode,
            _alloc: allocator,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct InputDeviceFileHandle {
    device: InputDevice,
}

#[derive(Debug, Clone, Copy)]
pub struct InputDeviceDirHandle;

impl<Platform> super::backend::private::Sealed for InputDevices<Platform> where
    Platform: RawSyncPrimitivesProvider + 'static
{
}

impl<Platform> BackendHandles for InputDevices<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    type WalkingDirHandle<'a> = InputDeviceDirHandle;
    type FileHandle = InputDeviceFileHandle;
    type DirHandle = InputDeviceDirHandle;
}

impl<Platform> Backend for InputDevices<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    fn root(&self) -> WalkingDirHandle<'_> {
        WalkingDirHandle::from_typed::<Self>(InputDeviceDirHandle)
    }

    fn walk_directories<'a>(
        &'a self,
        from: WalkingDirHandle<'a>,
        components: &[&str],
    ) -> Result<WalkOutcome<WalkingDirHandle<'a>>, WalkError> {
        let from = from.into_typed::<Self>();
        if let Some(&component) = components.first() {
            if InputDevice::from_name(component).is_some() {
                return Ok(WalkOutcome {
                    components: vec![],
                    last: WalkingDirHandle::from_typed::<Self>(from),
                    stop_reason: WalkStopReason::StoppedAtNonDirectory,
                });
            }
            return Err(WalkError::PathError(PathError::NoSuchFileOrDirectory));
        }
        Ok(WalkOutcome {
            components: vec![],
            last: WalkingDirHandle::from_typed::<Self>(from),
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
        let _dir = dir.into_typed::<Self>();
        let device = InputDevice::from_name(name)
            .ok_or(OpenError::PathError(PathError::NoSuchFileOrDirectory))?;

        if flags.contains(OFlags::DIRECTORY) {
            return Err(OpenError::PathError(PathError::ComponentNotADirectory));
        }

        Ok(Permissioned {
            item: FileHandle::from_typed::<Self>(InputDeviceFileHandle { device }),
            permissions: PermissionCheck::ByBackend,
        })
    }

    fn list_dir_at(&self, handle: DirHandle) -> Result<Vec<DirEntry>, ReadDirError> {
        let _handle = handle.into_typed::<Self>();
        Ok(InputDevice::ALL
            .iter()
            .map(|(n, d)| DirEntry {
                name: String::from(*n),
                file_type: FileType::CharacterDevice,
                ino_info: Some(d.file_status().node_info),
            })
            .collect())
    }

    fn read(&self, _h: &FileHandle, _buf: &mut [u8], _offset: usize) -> Result<usize, ReadError> {
        Err(ReadError::NotForReading)
    }

    fn write(&self, _h: &FileHandle, _buf: &[u8], _offset: usize) -> Result<usize, WriteError> {
        Err(WriteError::NotForWriting)
    }

    fn truncate(&self, _h: &FileHandle, _len: usize) -> Result<(), TruncateError> {
        Err(TruncateError::IsTerminalDevice)
    }

    fn chmod(&self, _h: &FileHandle, _mode: Mode) -> Result<(), ChmodError> {
        Err(ChmodError::ReadOnlyFileSystem)
    }

    fn seek_behavior(&self, _h: &FileHandle) -> SeekBehavior {
        SeekBehavior::NonSeekable
    }

    fn file_status(&self, h: &FileHandle) -> Result<FileStatus, FileStatusError> {
        Ok(h.get_typed::<Self>().device.file_status())
    }

    fn dir_status(&self, h: &DirHandle) -> Result<FileStatus, FileStatusError> {
        let _h = h.get_typed::<Self>();
        Ok(FileStatus {
            nlink: 1,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SysDrmFile {
    Uevent,
    Dev,
    Subsystem,
    DeviceUevent,
}

impl SysDrmFile {
    const ALL: &'static [(&'static str, SysDrmFile)] = &[
        ("uevent", SysDrmFile::Uevent),
        ("dev", SysDrmFile::Dev),
        ("subsystem", SysDrmFile::Subsystem),
    ];

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().find(|(n, _)| *n == name).map(|(_, f)| *f)
    }
}

const SYS_DRM_CARD0_DIR_NODE_INFO: NodeInfo = NodeInfo {
    dev: 5,
    ino: 13,
    rdev: None,
};
const SYS_DRM_RENDERD128_DIR_NODE_INFO: NodeInfo = NodeInfo {
    dev: 5,
    ino: 14,
    rdev: None,
};

const SYS_DRM_CARD0_DEVICE_DIR_NODE_INFO: NodeInfo = NodeInfo {
    dev: 5,
    ino: 28,
    rdev: None,
};
const SYS_DRM_RENDERD128_DEVICE_DIR_NODE_INFO: NodeInfo = NodeInfo {
    dev: 5,
    ino: 29,
    rdev: None,
};
const SYS_DRM_CARD0_DEVICE_DRM_DIR_NODE_INFO: NodeInfo = NodeInfo {
    dev: 5,
    ino: 30,
    rdev: None,
};
const SYS_DRM_RENDERD128_DEVICE_DRM_DIR_NODE_INFO: NodeInfo = NodeInfo {
    dev: 5,
    ino: 31,
    rdev: None,
};

impl DriDevice {
    fn major_minor_devname(self) -> (u32, u32, &'static str) {
        match self {
            DriDevice::Card0 => (226, 0, "dri/card0"),
            DriDevice::RenderD128 => (226, 128, "dri/renderD128"),
        }
    }

    fn sys_dir_node_info(self) -> NodeInfo {
        match self {
            DriDevice::Card0 => SYS_DRM_CARD0_DIR_NODE_INFO,
            DriDevice::RenderD128 => SYS_DRM_RENDERD128_DIR_NODE_INFO,
        }
    }

    fn sys_device_dir_node_info(self) -> NodeInfo {
        match self {
            DriDevice::Card0 => SYS_DRM_CARD0_DEVICE_DIR_NODE_INFO,
            DriDevice::RenderD128 => SYS_DRM_RENDERD128_DEVICE_DIR_NODE_INFO,
        }
    }

    fn sys_device_drm_dir_node_info(self) -> NodeInfo {
        match self {
            DriDevice::Card0 => SYS_DRM_CARD0_DEVICE_DRM_DIR_NODE_INFO,
            DriDevice::RenderD128 => SYS_DRM_RENDERD128_DEVICE_DRM_DIR_NODE_INFO,
        }
    }
}

pub struct SysClassDrm<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    _line: Line<Platform>,
    root_inode: NodeInfo,
    _alloc: InodeAllocator,
}

impl<Platform> SysClassDrm<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    #[must_use]
    pub fn new(line: &Line<Platform>, allocator: InodeAllocator) -> Self {
        let root_inode = allocator.next();
        Self {
            _line: line.clone(),
            root_inode,
            _alloc: allocator,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum SysDrmDirHandle {
    Root,
    Device(DriDevice),
    DeviceOf(DriDevice),
    DeviceDrmOf(DriDevice),
}

#[derive(Debug, Clone, Copy)]
pub struct SysDrmFileHandle {
    device: DriDevice,
    file: SysDrmFile,
}

impl<Platform> super::backend::private::Sealed for SysClassDrm<Platform> where
    Platform: RawSyncPrimitivesProvider + 'static
{
}

impl<Platform> BackendHandles for SysClassDrm<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    type WalkingDirHandle<'a> = SysDrmDirHandle;
    type FileHandle = SysDrmFileHandle;
    type DirHandle = SysDrmDirHandle;
}

impl<Platform> Backend for SysClassDrm<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    fn root(&self) -> WalkingDirHandle<'_> {
        WalkingDirHandle::from_typed::<Self>(SysDrmDirHandle::Root)
    }

    fn walk_directories<'a>(
        &'a self,
        from: WalkingDirHandle<'a>,
        components: &[&str],
    ) -> Result<WalkOutcome<WalkingDirHandle<'a>>, WalkError> {
        let from = from.into_typed::<Self>();
        match from {
            SysDrmDirHandle::Root => {
                let Some(&component) = components.first() else {
                    return Ok(WalkOutcome {
                        components: vec![],
                        last: WalkingDirHandle::from_typed::<Self>(SysDrmDirHandle::Root),
                        stop_reason: WalkStopReason::CompleteDirectory,
                    });
                };
                let Some(device) = DriDevice::from_name(component) else {
                    return Err(WalkError::PathError(PathError::NoSuchFileOrDirectory));
                };
                let walked = vec![WalkedComponent {
                    permissions: PermissionCheck::ByBackend,
                }];
                if components.len() == 1 {
                    return Ok(WalkOutcome {
                        components: walked,
                        last: WalkingDirHandle::from_typed::<Self>(SysDrmDirHandle::Device(device)),
                        stop_reason: WalkStopReason::CompleteDirectory,
                    });
                }
                if components.len() == 2 && SysDrmFile::from_name(components[1]).is_some() {
                    return Ok(WalkOutcome {
                        components: walked,
                        last: WalkingDirHandle::from_typed::<Self>(SysDrmDirHandle::Device(device)),
                        stop_reason: WalkStopReason::StoppedAtNonDirectory,
                    });
                }
                if components[1] == "device" {
                    let mut outcome = self.walk_directories(
                        WalkingDirHandle::from_typed::<Self>(SysDrmDirHandle::DeviceOf(device)),
                        &components[2..],
                    )?;
                    let mut components_out = walked;
                    components_out.push(WalkedComponent {
                        permissions: PermissionCheck::ByBackend,
                    });
                    components_out.append(&mut outcome.components);
                    return Ok(WalkOutcome {
                        components: components_out,
                        last: outcome.last,
                        stop_reason: outcome.stop_reason,
                    });
                }
                Err(WalkError::PathError(PathError::NoSuchFileOrDirectory))
            }
            SysDrmDirHandle::Device(device) => {
                let Some(&component) = components.first() else {
                    return Ok(WalkOutcome {
                        components: vec![],
                        last: WalkingDirHandle::from_typed::<Self>(SysDrmDirHandle::Device(device)),
                        stop_reason: WalkStopReason::CompleteDirectory,
                    });
                };
                if SysDrmFile::from_name(component).is_some() {
                    return Ok(WalkOutcome {
                        components: vec![],
                        last: WalkingDirHandle::from_typed::<Self>(SysDrmDirHandle::Device(device)),
                        stop_reason: WalkStopReason::StoppedAtNonDirectory,
                    });
                }
                if component == "device" {
                    let mut outcome = self.walk_directories(
                        WalkingDirHandle::from_typed::<Self>(SysDrmDirHandle::DeviceOf(device)),
                        &components[1..],
                    )?;
                    let mut components_out = vec![WalkedComponent {
                        permissions: PermissionCheck::ByBackend,
                    }];
                    components_out.append(&mut outcome.components);
                    return Ok(WalkOutcome {
                        components: components_out,
                        last: outcome.last,
                        stop_reason: outcome.stop_reason,
                    });
                }
                Err(WalkError::PathError(PathError::NoSuchFileOrDirectory))
            }
            SysDrmDirHandle::DeviceOf(device) => {
                let Some(&component) = components.first() else {
                    return Ok(WalkOutcome {
                        components: vec![],
                        last: WalkingDirHandle::from_typed::<Self>(SysDrmDirHandle::DeviceOf(
                            device,
                        )),
                        stop_reason: WalkStopReason::CompleteDirectory,
                    });
                };
                if component == "drm" {
                    let walked = vec![WalkedComponent {
                        permissions: PermissionCheck::ByBackend,
                    }];
                    if components.len() == 1 {
                        return Ok(WalkOutcome {
                            components: walked,
                            last: WalkingDirHandle::from_typed::<Self>(
                                SysDrmDirHandle::DeviceDrmOf(device),
                            ),
                            stop_reason: WalkStopReason::CompleteDirectory,
                        });
                    }
                    let mut outcome = self.walk_directories(
                        WalkingDirHandle::from_typed::<Self>(SysDrmDirHandle::DeviceDrmOf(device)),
                        &components[1..],
                    )?;
                    let mut components_out = walked;
                    components_out.append(&mut outcome.components);
                    return Ok(WalkOutcome {
                        components: components_out,
                        last: outcome.last,
                        stop_reason: outcome.stop_reason,
                    });
                }
                if component == "subsystem" || component == "uevent" {
                    return Ok(WalkOutcome {
                        components: vec![],
                        last: WalkingDirHandle::from_typed::<Self>(SysDrmDirHandle::DeviceOf(
                            device,
                        )),
                        stop_reason: WalkStopReason::StoppedAtNonDirectory,
                    });
                }
                Err(WalkError::PathError(PathError::NoSuchFileOrDirectory))
            }
            SysDrmDirHandle::DeviceDrmOf(device) => {
                let Some(&component) = components.first() else {
                    return Ok(WalkOutcome {
                        components: vec![],
                        last: WalkingDirHandle::from_typed::<Self>(SysDrmDirHandle::DeviceDrmOf(
                            device,
                        )),
                        stop_reason: WalkStopReason::CompleteDirectory,
                    });
                };
                let Some(target) = DriDevice::from_name(component) else {
                    return Err(WalkError::PathError(PathError::NoSuchFileOrDirectory));
                };
                let walked = vec![WalkedComponent {
                    permissions: PermissionCheck::ByBackend,
                }];
                if components.len() == 1 {
                    return Ok(WalkOutcome {
                        components: walked,
                        last: WalkingDirHandle::from_typed::<Self>(SysDrmDirHandle::Device(target)),
                        stop_reason: WalkStopReason::CompleteDirectory,
                    });
                }
                let mut outcome = self.walk_directories(
                    WalkingDirHandle::from_typed::<Self>(SysDrmDirHandle::Device(target)),
                    &components[1..],
                )?;
                let mut components_out = walked;
                components_out.append(&mut outcome.components);
                Ok(WalkOutcome {
                    components: components_out,
                    last: outcome.last,
                    stop_reason: outcome.stop_reason,
                })
            }
        }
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
        let (device, file) = match dir {
            SysDrmDirHandle::Device(device) => {
                let file = SysDrmFile::from_name(name)
                    .ok_or(OpenError::PathError(PathError::NoSuchFileOrDirectory))?;
                (device, file)
            }
            SysDrmDirHandle::DeviceOf(device) if name == "uevent" => {
                (device, SysDrmFile::DeviceUevent)
            }
            _ => return Err(OpenError::PathError(PathError::NoSuchFileOrDirectory)),
        };

        if flags.contains(OFlags::DIRECTORY) {
            return Err(OpenError::PathError(PathError::ComponentNotADirectory));
        }

        Ok(Permissioned {
            item: FileHandle::from_typed::<Self>(SysDrmFileHandle { device, file }),
            permissions: PermissionCheck::ByBackend,
        })
    }

    fn list_dir_at(&self, handle: DirHandle) -> Result<Vec<DirEntry>, ReadDirError> {
        let handle = handle.into_typed::<Self>();
        match handle {
            SysDrmDirHandle::Root => Ok(DriDevice::ALL
                .iter()
                .map(|(n, d)| DirEntry {
                    name: String::from(*n),
                    file_type: FileType::Directory,
                    ino_info: Some(d.sys_dir_node_info()),
                })
                .collect()),
            SysDrmDirHandle::Device(_) => Ok(SysDrmFile::ALL
                .iter()
                .map(|(n, f)| DirEntry {
                    name: String::from(*n),
                    file_type: if matches!(f, SysDrmFile::Subsystem) {
                        FileType::Symlink
                    } else {
                        FileType::RegularFile
                    },
                    ino_info: None,
                })
                .collect()),
            SysDrmDirHandle::DeviceOf(device) => Ok(vec![
                DirEntry {
                    name: String::from("drm"),
                    file_type: FileType::Directory,
                    ino_info: Some(device.sys_device_drm_dir_node_info()),
                },
                DirEntry {
                    name: String::from("subsystem"),
                    file_type: FileType::Symlink,
                    ino_info: None,
                },
                DirEntry {
                    name: String::from("uevent"),
                    file_type: FileType::RegularFile,
                    ino_info: None,
                },
            ]),
            SysDrmDirHandle::DeviceDrmOf(_) => Ok(DriDevice::ALL
                .iter()
                .map(|(n, d)| DirEntry {
                    name: String::from(*n),
                    file_type: FileType::Directory,
                    ino_info: Some(d.sys_dir_node_info()),
                })
                .collect()),
        }
    }

    fn read_link_at(
        &self,
        dir: WalkingDirHandle<'_>,
        name: &str,
    ) -> Result<Option<String>, OpenError> {
        let dir = dir.into_typed::<Self>();
        match dir {
            SysDrmDirHandle::Device(_) => {
                let Some(SysDrmFile::Subsystem) = SysDrmFile::from_name(name) else {
                    return Ok(None);
                };
                Ok(Some(String::from("../../../class/drm")))
            }
            SysDrmDirHandle::DeviceOf(_) => {
                if name != "subsystem" {
                    return Ok(None);
                }
                Ok(Some(String::from("../../../bus/platform")))
            }
            SysDrmDirHandle::Root | SysDrmDirHandle::DeviceDrmOf(_) => Ok(None),
        }
    }

    fn read(&self, h: &FileHandle, buf: &mut [u8], offset: usize) -> Result<usize, ReadError> {
        let h = h.get_typed::<Self>();
        let (major, minor, devname) = h.device.major_minor_devname();
        let content = match h.file {
            SysDrmFile::Uevent => {
                format!("MAJOR={major}\nMINOR={minor}\nDEVNAME={devname}\nSUBSYSTEM=drm\n")
            }
            SysDrmFile::Dev => format!("{major}:{minor}\n"),
            SysDrmFile::Subsystem => return Err(ReadError::NotForReading),
            SysDrmFile::DeviceUevent => String::from("DRIVER=line\n"),
        };
        let bytes = content.as_bytes();
        let start = offset.min(bytes.len());
        let end = bytes.len();
        let len = (end - start).min(buf.len());
        buf[..len].copy_from_slice(&bytes[start..start + len]);
        Ok(len)
    }

    fn write(&self, _h: &FileHandle, _buf: &[u8], _offset: usize) -> Result<usize, WriteError> {
        Err(WriteError::NotForWriting)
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
        let (major, minor, _devname) = h.device.major_minor_devname();
        let size = match h.file {
            SysDrmFile::Uevent => {
                format!("MAJOR={major}\nMINOR={minor}\nDEVNAME=...\nSUBSYSTEM=drm\n").len()
            }
            SysDrmFile::Dev => format!("{major}:{minor}\n").len(),
            SysDrmFile::Subsystem => 0,
            SysDrmFile::DeviceUevent => "DRIVER=line\n".len(),
        };
        Ok(FileStatus {
            nlink: 1,
            file_type: FileType::RegularFile,
            mode: Mode::RUSR | Mode::RGRP | Mode::ROTH,
            size,
            owner: UserInfo::ROOT,
            node_info: NodeInfo {
                dev: 5,
                ino: match (h.device, h.file) {
                    (DriDevice::Card0, SysDrmFile::Uevent) => 15,
                    (DriDevice::Card0, SysDrmFile::Dev) => 16,
                    (DriDevice::Card0, SysDrmFile::Subsystem) => 17,
                    (DriDevice::RenderD128, SysDrmFile::Uevent) => 18,
                    (DriDevice::RenderD128, SysDrmFile::Dev) => 19,
                    (DriDevice::RenderD128, SysDrmFile::Subsystem) => 20,
                    (DriDevice::Card0, SysDrmFile::DeviceUevent) => 33,
                    (DriDevice::RenderD128, SysDrmFile::DeviceUevent) => 34,
                },
                rdev: None,
            },
            blksize: 0x1000,
            atime: Timestamp::default(),
            mtime: Timestamp::default(),
        })
    }

    fn dir_status(&self, h: &DirHandle) -> Result<FileStatus, FileStatusError> {
        let h = h.get_typed::<Self>();
        let node_info = match h {
            SysDrmDirHandle::Root => self.root_inode.clone(),
            SysDrmDirHandle::Device(device) => device.sys_dir_node_info(),
            SysDrmDirHandle::DeviceOf(device) => device.sys_device_dir_node_info(),
            SysDrmDirHandle::DeviceDrmOf(device) => device.sys_device_drm_dir_node_info(),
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

const UDEV_DB_EVENT0_NODE_INFO: NodeInfo = NodeInfo {
    dev: 5,
    ino: 25,
    rdev: None,
};

const UDEV_DB_EVENT0_CONTENT: &[u8] = b"E:ID_INPUT=1\nE:ID_INPUT_MOUSE=1\nE:ID_INPUT_KEYBOARD=1\n";

pub struct UdevDb<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    _line: Line<Platform>,
    root_inode: NodeInfo,
    _alloc: InodeAllocator,
}

impl<Platform> UdevDb<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    #[must_use]
    pub fn new(line: &Line<Platform>, allocator: InodeAllocator) -> Self {
        let root_inode = allocator.next();
        Self {
            _line: line.clone(),
            root_inode,
            _alloc: allocator,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct UdevDbFileHandle;

#[derive(Debug, Clone, Copy)]
pub struct UdevDbDirHandle;

impl<Platform> super::backend::private::Sealed for UdevDb<Platform> where
    Platform: RawSyncPrimitivesProvider + 'static
{
}

impl<Platform> BackendHandles for UdevDb<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    type WalkingDirHandle<'a> = UdevDbDirHandle;
    type FileHandle = UdevDbFileHandle;
    type DirHandle = UdevDbDirHandle;
}

impl<Platform> Backend for UdevDb<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    fn root(&self) -> WalkingDirHandle<'_> {
        WalkingDirHandle::from_typed::<Self>(UdevDbDirHandle)
    }

    fn walk_directories<'a>(
        &'a self,
        from: WalkingDirHandle<'a>,
        components: &[&str],
    ) -> Result<WalkOutcome<WalkingDirHandle<'a>>, WalkError> {
        let from = from.into_typed::<Self>();
        if let Some(&component) = components.first() {
            if component == "c13:64" {
                return Ok(WalkOutcome {
                    components: vec![],
                    last: WalkingDirHandle::from_typed::<Self>(from),
                    stop_reason: WalkStopReason::StoppedAtNonDirectory,
                });
            }
            return Err(WalkError::PathError(PathError::NoSuchFileOrDirectory));
        }
        Ok(WalkOutcome {
            components: vec![],
            last: WalkingDirHandle::from_typed::<Self>(from),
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
        let _dir = dir.into_typed::<Self>();
        if name != "c13:64" {
            return Err(OpenError::PathError(PathError::NoSuchFileOrDirectory));
        }
        if flags.contains(OFlags::DIRECTORY) {
            return Err(OpenError::PathError(PathError::ComponentNotADirectory));
        }
        Ok(Permissioned {
            item: FileHandle::from_typed::<Self>(UdevDbFileHandle),
            permissions: PermissionCheck::ByBackend,
        })
    }

    fn list_dir_at(&self, handle: DirHandle) -> Result<Vec<DirEntry>, ReadDirError> {
        let _handle = handle.into_typed::<Self>();
        Ok(vec![DirEntry {
            name: String::from("c13:64"),
            file_type: FileType::RegularFile,
            ino_info: Some(UDEV_DB_EVENT0_NODE_INFO),
        }])
    }

    fn read(&self, _h: &FileHandle, buf: &mut [u8], offset: usize) -> Result<usize, ReadError> {
        let content = UDEV_DB_EVENT0_CONTENT;
        if offset >= content.len() {
            return Ok(0);
        }
        let remaining = &content[offset..];
        let n = remaining.len().min(buf.len());
        buf[..n].copy_from_slice(&remaining[..n]);
        Ok(n)
    }

    fn write(&self, _h: &FileHandle, _buf: &[u8], _offset: usize) -> Result<usize, WriteError> {
        Err(WriteError::NotForWriting)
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

    fn file_status(&self, _h: &FileHandle) -> Result<FileStatus, FileStatusError> {
        Ok(FileStatus {
            nlink: 1,
            file_type: FileType::RegularFile,
            mode: Mode::RUSR | Mode::RGRP | Mode::ROTH,
            size: UDEV_DB_EVENT0_CONTENT.len(),
            owner: UserInfo::ROOT,
            node_info: UDEV_DB_EVENT0_NODE_INFO,
            blksize: 0x1000,
            atime: Timestamp::default(),
            mtime: Timestamp::default(),
        })
    }

    fn dir_status(&self, _h: &DirHandle) -> Result<FileStatus, FileStatusError> {
        Ok(FileStatus {
            nlink: 1,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SysInputFile {
    Uevent,
    Dev,
    Subsystem,
}

impl SysInputFile {
    const ALL: &'static [(&'static str, SysInputFile)] = &[
        ("uevent", SysInputFile::Uevent),
        ("dev", SysInputFile::Dev),
        ("subsystem", SysInputFile::Subsystem),
    ];

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().find(|(n, _)| *n == name).map(|(_, f)| *f)
    }
}

const SYS_INPUT_EVENT0_DIR_NODE_INFO: NodeInfo = NodeInfo {
    dev: 5,
    ino: 21,
    rdev: None,
};

pub struct SysClassInput<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    _line: Line<Platform>,
    root_inode: NodeInfo,
    _alloc: InodeAllocator,
}

impl<Platform> SysClassInput<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    #[must_use]
    pub fn new(line: &Line<Platform>, allocator: InodeAllocator) -> Self {
        let root_inode = allocator.next();
        Self {
            _line: line.clone(),
            root_inode,
            _alloc: allocator,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum SysInputDirHandle {
    Root,
    Device,
}

#[derive(Debug, Clone, Copy)]
pub struct SysInputFileHandle {
    file: SysInputFile,
}

impl<Platform> super::backend::private::Sealed for SysClassInput<Platform> where
    Platform: RawSyncPrimitivesProvider + 'static
{
}

impl<Platform> BackendHandles for SysClassInput<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    type WalkingDirHandle<'a> = SysInputDirHandle;
    type FileHandle = SysInputFileHandle;
    type DirHandle = SysInputDirHandle;
}

impl<Platform> Backend for SysClassInput<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    fn root(&self) -> WalkingDirHandle<'_> {
        WalkingDirHandle::from_typed::<Self>(SysInputDirHandle::Root)
    }

    fn walk_directories<'a>(
        &'a self,
        from: WalkingDirHandle<'a>,
        components: &[&str],
    ) -> Result<WalkOutcome<WalkingDirHandle<'a>>, WalkError> {
        let from = from.into_typed::<Self>();
        match from {
            SysInputDirHandle::Root => {
                let Some(&component) = components.first() else {
                    return Ok(WalkOutcome {
                        components: vec![],
                        last: WalkingDirHandle::from_typed::<Self>(SysInputDirHandle::Root),
                        stop_reason: WalkStopReason::CompleteDirectory,
                    });
                };
                if component != "event0" {
                    return Err(WalkError::PathError(PathError::NoSuchFileOrDirectory));
                }
                let walked = vec![WalkedComponent {
                    permissions: PermissionCheck::ByBackend,
                }];
                if components.len() == 1 {
                    return Ok(WalkOutcome {
                        components: walked,
                        last: WalkingDirHandle::from_typed::<Self>(SysInputDirHandle::Device),
                        stop_reason: WalkStopReason::CompleteDirectory,
                    });
                }
                if components.len() == 2 && SysInputFile::from_name(components[1]).is_some() {
                    return Ok(WalkOutcome {
                        components: walked,
                        last: WalkingDirHandle::from_typed::<Self>(SysInputDirHandle::Device),
                        stop_reason: WalkStopReason::StoppedAtNonDirectory,
                    });
                }
                Err(WalkError::PathError(PathError::NoSuchFileOrDirectory))
            }
            SysInputDirHandle::Device => {
                let Some(&component) = components.first() else {
                    return Ok(WalkOutcome {
                        components: vec![],
                        last: WalkingDirHandle::from_typed::<Self>(SysInputDirHandle::Device),
                        stop_reason: WalkStopReason::CompleteDirectory,
                    });
                };
                if SysInputFile::from_name(component).is_some() {
                    return Ok(WalkOutcome {
                        components: vec![],
                        last: WalkingDirHandle::from_typed::<Self>(SysInputDirHandle::Device),
                        stop_reason: WalkStopReason::StoppedAtNonDirectory,
                    });
                }
                Err(WalkError::PathError(PathError::NoSuchFileOrDirectory))
            }
        }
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
        let SysInputDirHandle::Device = dir else {
            return Err(OpenError::PathError(PathError::NoSuchFileOrDirectory));
        };
        let file = SysInputFile::from_name(name)
            .ok_or(OpenError::PathError(PathError::NoSuchFileOrDirectory))?;

        if flags.contains(OFlags::DIRECTORY) {
            return Err(OpenError::PathError(PathError::ComponentNotADirectory));
        }

        Ok(Permissioned {
            item: FileHandle::from_typed::<Self>(SysInputFileHandle { file }),
            permissions: PermissionCheck::ByBackend,
        })
    }

    fn list_dir_at(&self, handle: DirHandle) -> Result<Vec<DirEntry>, ReadDirError> {
        let handle = handle.into_typed::<Self>();
        match handle {
            SysInputDirHandle::Root => Ok(vec![DirEntry {
                name: String::from("event0"),
                file_type: FileType::Directory,
                ino_info: Some(SYS_INPUT_EVENT0_DIR_NODE_INFO),
            }]),
            SysInputDirHandle::Device => Ok(SysInputFile::ALL
                .iter()
                .map(|(n, f)| DirEntry {
                    name: String::from(*n),
                    file_type: if matches!(f, SysInputFile::Subsystem) {
                        FileType::Symlink
                    } else {
                        FileType::RegularFile
                    },
                    ino_info: None,
                })
                .collect()),
        }
    }

    fn read_link_at(
        &self,
        dir: WalkingDirHandle<'_>,
        name: &str,
    ) -> Result<Option<String>, OpenError> {
        let dir = dir.into_typed::<Self>();
        let SysInputDirHandle::Device = dir else {
            return Ok(None);
        };
        let Some(SysInputFile::Subsystem) = SysInputFile::from_name(name) else {
            return Ok(None);
        };
        Ok(Some(String::from("../../../class/input")))
    }

    fn read(&self, h: &FileHandle, buf: &mut [u8], offset: usize) -> Result<usize, ReadError> {
        let h = h.get_typed::<Self>();
        let content = match h.file {
            SysInputFile::Uevent => {
                String::from("MAJOR=13\nMINOR=64\nDEVNAME=input/event0\nSUBSYSTEM=input\n")
            }
            SysInputFile::Dev => String::from("13:64\n"),
            SysInputFile::Subsystem => return Err(ReadError::NotForReading),
        };
        let bytes = content.as_bytes();
        let start = offset.min(bytes.len());
        let end = bytes.len();
        let len = (end - start).min(buf.len());
        buf[..len].copy_from_slice(&bytes[start..start + len]);
        Ok(len)
    }

    fn write(&self, _h: &FileHandle, _buf: &[u8], _offset: usize) -> Result<usize, WriteError> {
        Err(WriteError::NotForWriting)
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
        let size = match h.file {
            SysInputFile::Uevent => {
                "MAJOR=13\nMINOR=64\nDEVNAME=input/event0\nSUBSYSTEM=input\n".len()
            }
            SysInputFile::Dev => "13:64\n".len(),
            SysInputFile::Subsystem => 0,
        };
        Ok(FileStatus {
            nlink: 1,
            file_type: FileType::RegularFile,
            mode: Mode::RUSR | Mode::RGRP | Mode::ROTH,
            size,
            owner: UserInfo::ROOT,
            node_info: NodeInfo {
                dev: 5,
                ino: match h.file {
                    SysInputFile::Uevent => 22,
                    SysInputFile::Dev => 23,
                    SysInputFile::Subsystem => 24,
                },
                rdev: None,
            },
            blksize: 0x1000,
            atime: Timestamp::default(),
            mtime: Timestamp::default(),
        })
    }

    fn dir_status(&self, h: &DirHandle) -> Result<FileStatus, FileStatusError> {
        let h = h.get_typed::<Self>();
        let node_info = match h {
            SysInputDirHandle::Root => self.root_inode.clone(),
            SysInputDirHandle::Device => SYS_INPUT_EVENT0_DIR_NODE_INFO,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SysDevCharEntry {
    Input,
    Drm,
    DrmRender,
}

impl SysDevCharEntry {
    const ALL: &'static [(&'static str, SysDevCharEntry)] = &[
        ("13:64", SysDevCharEntry::Input),
        ("226:0", SysDevCharEntry::Drm),
        ("226:128", SysDevCharEntry::DrmRender),
    ];

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().find(|(n, _)| *n == name).map(|(_, e)| *e)
    }

    fn target(self) -> &'static str {
        match self {
            SysDevCharEntry::Input => "../../class/input/event0",
            SysDevCharEntry::Drm => "../../class/drm/card0",
            SysDevCharEntry::DrmRender => "../../class/drm/renderD128",
        }
    }
}

const SYS_DEV_CHAR_INPUT_NODE_INFO: NodeInfo = NodeInfo {
    dev: 5,
    ino: 26,
    rdev: None,
};

const SYS_DEV_CHAR_DRM_NODE_INFO: NodeInfo = NodeInfo {
    dev: 5,
    ino: 27,
    rdev: None,
};

const SYS_DEV_CHAR_DRM_RENDER_NODE_INFO: NodeInfo = NodeInfo {
    dev: 5,
    ino: 32,
    rdev: None,
};

pub struct SysDevChar<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    _line: Line<Platform>,
    root_inode: NodeInfo,
    _alloc: InodeAllocator,
}

impl<Platform> SysDevChar<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    #[must_use]
    pub fn new(line: &Line<Platform>, allocator: InodeAllocator) -> Self {
        let root_inode = allocator.next();
        Self {
            _line: line.clone(),
            root_inode,
            _alloc: allocator,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SysDevCharDirHandle;

#[derive(Debug, Clone, Copy)]
pub struct SysDevCharFileHandle {
    entry: SysDevCharEntry,
}

impl<Platform> super::backend::private::Sealed for SysDevChar<Platform> where
    Platform: RawSyncPrimitivesProvider + 'static
{
}

impl<Platform> BackendHandles for SysDevChar<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    type WalkingDirHandle<'a> = SysDevCharDirHandle;
    type FileHandle = SysDevCharFileHandle;
    type DirHandle = SysDevCharDirHandle;
}

impl<Platform> Backend for SysDevChar<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    fn root(&self) -> WalkingDirHandle<'_> {
        WalkingDirHandle::from_typed::<Self>(SysDevCharDirHandle)
    }

    fn walk_directories<'a>(
        &'a self,
        from: WalkingDirHandle<'a>,
        components: &[&str],
    ) -> Result<WalkOutcome<WalkingDirHandle<'a>>, WalkError> {
        let from = from.into_typed::<Self>();
        let Some(&component) = components.first() else {
            return Ok(WalkOutcome {
                components: vec![],
                last: WalkingDirHandle::from_typed::<Self>(from),
                stop_reason: WalkStopReason::CompleteDirectory,
            });
        };
        if SysDevCharEntry::from_name(component).is_none() {
            return Err(WalkError::PathError(PathError::NoSuchFileOrDirectory));
        }
        Ok(WalkOutcome {
            components: vec![],
            last: WalkingDirHandle::from_typed::<Self>(from),
            stop_reason: WalkStopReason::StoppedAtNonDirectory,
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
        let _dir = dir.into_typed::<Self>();
        let entry = SysDevCharEntry::from_name(name)
            .ok_or(OpenError::PathError(PathError::NoSuchFileOrDirectory))?;
        if flags.contains(OFlags::DIRECTORY) {
            return Err(OpenError::PathError(PathError::ComponentNotADirectory));
        }
        Ok(Permissioned {
            item: FileHandle::from_typed::<Self>(SysDevCharFileHandle { entry }),
            permissions: PermissionCheck::ByBackend,
        })
    }

    fn list_dir_at(&self, handle: DirHandle) -> Result<Vec<DirEntry>, ReadDirError> {
        let _handle = handle.into_typed::<Self>();
        Ok(SysDevCharEntry::ALL
            .iter()
            .map(|(n, _)| DirEntry {
                name: String::from(*n),
                file_type: FileType::Symlink,
                ino_info: None,
            })
            .collect())
    }

    fn read_link_at(
        &self,
        dir: WalkingDirHandle<'_>,
        name: &str,
    ) -> Result<Option<String>, OpenError> {
        let _dir = dir.into_typed::<Self>();
        let Some(entry) = SysDevCharEntry::from_name(name) else {
            return Ok(None);
        };
        Ok(Some(String::from(entry.target())))
    }

    fn read(&self, _h: &FileHandle, _buf: &mut [u8], _offset: usize) -> Result<usize, ReadError> {
        Err(ReadError::NotForReading)
    }

    fn write(&self, _h: &FileHandle, _buf: &[u8], _offset: usize) -> Result<usize, WriteError> {
        Err(WriteError::NotForWriting)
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
        Ok(FileStatus {
            nlink: 1,
            file_type: FileType::RegularFile,
            mode: Mode::RUSR | Mode::RGRP | Mode::ROTH,
            size: 0,
            owner: UserInfo::ROOT,
            node_info: match h.entry {
                SysDevCharEntry::Input => SYS_DEV_CHAR_INPUT_NODE_INFO,
                SysDevCharEntry::Drm => SYS_DEV_CHAR_DRM_NODE_INFO,
                SysDevCharEntry::DrmRender => SYS_DEV_CHAR_DRM_RENDER_NODE_INFO,
            },
            blksize: 0x1000,
            atime: Timestamp::default(),
            mtime: Timestamp::default(),
        })
    }

    fn dir_status(&self, _h: &DirHandle) -> Result<FileStatus, FileStatusError> {
        Ok(FileStatus {
            nlink: 1,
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
