use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::num::NonZeroUsize;
use core::sync::atomic::{AtomicBool, Ordering};

use thiserror::Error;

use crate::fs::OFlags;
use crate::fs::Timestamp;
use crate::fs::errors::{
    ChmodError, ChownError, FileStatusError, LinkError, MkdirError, OpenError, PathError,
    ReadDirError, ReadError, ReadLinkError, RenameError, RmdirError, SeekError, SetTimesError,
    SymlinkError, TruncateError, UnlinkError, WriteError,
};
use crate::fs::nine_p::fcall::Rlerror;
use crate::path::Arg;
use crate::{Line, sync};

mod client;
mod fcall;

pub mod transport;

const DEVICE_ID: usize = u32::from_le_bytes(*b"NINE") as usize;

const EPERM: u32 = 1;
const ENOENT: u32 = 2;
const EACCES: u32 = 13;
const EEXIST: u32 = 17;
const ENOTDIR: u32 = 20;
const EISDIR: u32 = 21;
const EINVAL: u32 = 22;
const ESPIPE: u32 = 29;
const EXDEV: u32 = 18;
const ENAMETOOLONG: u32 = 36;
const ENOSYS: u32 = 38;
const ENOTEMPTY: u32 = 39;
const EOPNOTSUPP: u32 = 95;

#[derive(Debug, Error)]
pub enum Error {
    #[error("I/O error")]
    Io,

    #[error("Invalid response from server")]
    InvalidResponse,

    #[error("Invalid pathname")]
    InvalidPathname,

    #[error("Remote error (errno={0})")]
    Remote(u32),
}

impl From<Error> for OpenError {
    fn from(e: Error) -> Self {
        match e {
            Error::InvalidPathname => OpenError::PathError(PathError::InvalidPathname),
            Error::Remote(errno) => match errno {
                ENOENT => OpenError::PathError(PathError::NoSuchFileOrDirectory),
                EEXIST => OpenError::AlreadyExists,
                EPERM | EACCES => OpenError::AccessNotAllowed,
                ENOTDIR => OpenError::PathError(PathError::ComponentNotADirectory),
                ENAMETOOLONG => OpenError::PathError(PathError::InvalidPathname),
                _ => OpenError::Io,
            },
            Error::Io | Error::InvalidResponse => OpenError::Io,
        }
    }
}

impl From<Error> for ReadError {
    fn from(e: Error) -> Self {
        match e {
            Error::Remote(errno) => match errno {
                ENOENT | EISDIR => ReadError::NotAFile,
                EPERM | EACCES => ReadError::NotForReading,
                _ => ReadError::Io,
            },
            Error::Io | Error::InvalidResponse | Error::InvalidPathname => ReadError::Io,
        }
    }
}

impl From<Error> for WriteError {
    fn from(e: Error) -> Self {
        match e {
            Error::Remote(errno) => match errno {
                ENOENT | EISDIR => WriteError::NotAFile,
                EPERM | EACCES => WriteError::NotForWriting,
                _ => WriteError::Io,
            },
            Error::Io | Error::InvalidResponse | Error::InvalidPathname => WriteError::Io,
        }
    }
}

impl From<Error> for MkdirError {
    fn from(e: Error) -> Self {
        match e {
            Error::InvalidPathname => MkdirError::PathError(PathError::InvalidPathname),
            Error::Remote(errno) => match errno {
                ENOENT => MkdirError::PathError(PathError::NoSuchFileOrDirectory),
                EEXIST => MkdirError::AlreadyExists,
                EPERM | EACCES => MkdirError::NoWritePerms,
                ENOTDIR => MkdirError::PathError(PathError::ComponentNotADirectory),
                ENAMETOOLONG => MkdirError::PathError(PathError::InvalidPathname),
                _ => MkdirError::Io,
            },
            Error::Io | Error::InvalidResponse => MkdirError::Io,
        }
    }
}

impl From<Error> for ReadDirError {
    fn from(e: Error) -> Self {
        match e {
            Error::Remote(errno) => match errno {
                ENOENT | ENOTDIR => ReadDirError::NotADirectory,
                _ => ReadDirError::Io,
            },
            Error::Io | Error::InvalidResponse | Error::InvalidPathname => ReadDirError::Io,
        }
    }
}

impl From<Error> for UnlinkError {
    fn from(e: Error) -> Self {
        match e {
            Error::InvalidPathname => UnlinkError::PathError(PathError::InvalidPathname),
            Error::Remote(errno) => match errno {
                ENOENT => UnlinkError::PathError(PathError::NoSuchFileOrDirectory),
                EISDIR => UnlinkError::IsADirectory,
                EPERM | EACCES => UnlinkError::NoWritePerms,
                ENOTDIR => UnlinkError::PathError(PathError::ComponentNotADirectory),
                ENAMETOOLONG => UnlinkError::PathError(PathError::InvalidPathname),
                _ => UnlinkError::Io,
            },
            Error::Io | Error::InvalidResponse => UnlinkError::Io,
        }
    }
}

impl From<Error> for RenameError {
    fn from(e: Error) -> Self {
        match e {
            Error::InvalidPathname => RenameError::PathError(PathError::InvalidPathname),
            Error::Remote(errno) => match errno {
                ENOENT => RenameError::PathError(PathError::NoSuchFileOrDirectory),
                EISDIR => RenameError::IsADirectory,
                EPERM | EACCES => RenameError::NoWritePerms,
                ENOTDIR => RenameError::PathError(PathError::ComponentNotADirectory),
                ENAMETOOLONG => RenameError::PathError(PathError::InvalidPathname),
                EXDEV => RenameError::CrossDevice,
                _ => RenameError::Io,
            },
            Error::Io | Error::InvalidResponse => RenameError::Io,
        }
    }
}

impl From<Error> for RmdirError {
    fn from(e: Error) -> Self {
        match e {
            Error::InvalidPathname => RmdirError::PathError(PathError::InvalidPathname),
            Error::Remote(errno) => match errno {
                ENOENT => RmdirError::PathError(PathError::NoSuchFileOrDirectory),
                ENOTDIR => RmdirError::NotADirectory,
                EPERM | EACCES => RmdirError::NoWritePerms,
                ENAMETOOLONG => RmdirError::PathError(PathError::InvalidPathname),
                ENOTEMPTY => RmdirError::NotEmpty,
                _ => RmdirError::Io,
            },
            Error::Io | Error::InvalidResponse => RmdirError::Io,
        }
    }
}

impl From<Error> for FileStatusError {
    fn from(e: Error) -> Self {
        match e {
            Error::InvalidPathname => FileStatusError::PathError(PathError::InvalidPathname),
            Error::Remote(errno) => match errno {
                ENOENT => FileStatusError::PathError(PathError::NoSuchFileOrDirectory),
                ENAMETOOLONG => FileStatusError::PathError(PathError::InvalidPathname),
                ENOTDIR => FileStatusError::PathError(PathError::ComponentNotADirectory),
                EPERM | EACCES => FileStatusError::PathError(PathError::NoSearchPerms {
                    #[cfg(debug_assertions)]
                    dir: String::new(),
                    #[cfg(debug_assertions)]
                    perms: super::Mode::empty(),
                }),
                _ => FileStatusError::Io,
            },
            Error::Io | Error::InvalidResponse => FileStatusError::Io,
        }
    }
}

impl From<Error> for SeekError {
    fn from(e: Error) -> Self {
        match e {
            Error::Remote(e) => match e {
                ENOENT => SeekError::ClosedFd,
                EINVAL => SeekError::InvalidOffset,
                ESPIPE => SeekError::NonSeekable,
                _ => SeekError::Io,
            },
            _ => SeekError::Io,
        }
    }
}

impl From<Error> for TruncateError {
    fn from(e: Error) -> Self {
        match e {
            Error::Remote(errno) => match errno {
                ENOENT => TruncateError::ClosedFd,
                EISDIR => TruncateError::IsDirectory,
                EPERM | EACCES => TruncateError::NotForWriting,
                _ => TruncateError::Io,
            },
            Error::Io | Error::InvalidResponse | Error::InvalidPathname => TruncateError::Io,
        }
    }
}

impl From<Error> for ChmodError {
    fn from(e: Error) -> Self {
        match e {
            Error::InvalidPathname => ChmodError::PathError(PathError::InvalidPathname),
            Error::Remote(errno) => match errno {
                ENOENT => ChmodError::PathError(PathError::NoSuchFileOrDirectory),
                ENOTDIR => ChmodError::PathError(PathError::ComponentNotADirectory),
                EPERM | EACCES => ChmodError::NotTheOwner,
                _ => ChmodError::Io,
            },
            Error::Io | Error::InvalidResponse => ChmodError::Io,
        }
    }
}

impl From<Error> for ChownError {
    fn from(e: Error) -> Self {
        match e {
            Error::InvalidPathname => ChownError::PathError(PathError::InvalidPathname),
            Error::Remote(errno) => match errno {
                ENOENT => ChownError::PathError(PathError::NoSuchFileOrDirectory),
                ENOTDIR => ChownError::PathError(PathError::ComponentNotADirectory),
                EPERM | EACCES => ChownError::NotTheOwner,
                _ => ChownError::Io,
            },
            Error::Io | Error::InvalidResponse => ChownError::Io,
        }
    }
}

impl From<Error> for SetTimesError {
    fn from(e: Error) -> Self {
        match e {
            Error::InvalidPathname => SetTimesError::PathError(PathError::InvalidPathname),
            Error::Remote(errno) => match errno {
                ENOENT => SetTimesError::PathError(PathError::NoSuchFileOrDirectory),
                ENOTDIR => SetTimesError::PathError(PathError::ComponentNotADirectory),
                EPERM | EACCES => SetTimesError::NotPermitted,
                _ => SetTimesError::Io,
            },
            Error::Io | Error::InvalidResponse => SetTimesError::Io,
        }
    }
}

impl From<Rlerror> for Error {
    fn from(err: Rlerror) -> Self {
        Error::Remote(err.ecode)
    }
}

pub struct FileSystem<
    Platform: sync::RawSyncPrimitivesProvider,
    T: transport::Read + transport::Write,
> {
    line: Line<Platform>,
    client: client::Client<Platform, T>,
    root: (fcall::Qid, client::Fid<Platform>, String),
    current_working_dir: String,
    unlinkat_supported: AtomicBool,
}

impl<Platform: sync::RawSyncPrimitivesProvider, T: transport::Read + transport::Write>
    FileSystem<Platform, T>
{
    pub fn new(
        line: &Line<Platform>,
        transport: T,
        msize: u32,
        username: &str,
        path: &str,
    ) -> Result<Self, Error> {
        let client = client::Client::new(transport, msize)?;
        let (qid, fid) = client.attach(username, path)?;

        Ok(Self {
            line: line.clone(),
            client,
            root: (qid, fid, String::from(path)),
            current_working_dir: String::from("/"),
            unlinkat_supported: AtomicBool::new(true),
        })
    }

    fn absolute_path(&self, path: impl crate::path::Arg) -> Result<String, PathError> {
        assert!(self.current_working_dir.ends_with('/'));
        let path = path.as_rust_str()?;
        if path.starts_with('/') {
            Ok(path.normalized()?)
        } else {
            Ok((self.current_working_dir.clone() + path.as_rust_str()?).normalized()?)
        }
    }

    fn walk_to(&self, path: &str) -> Result<client::Fid<Platform>, Error> {
        let components: Vec<&str> = path
            .normalized_components()
            .map_err(|_| Error::InvalidPathname)?
            .collect();
        if components.is_empty() {
            self.client.clone_fid(&self.root.1)
        } else {
            let (_, fid) = self.client.walk(&self.root.1, &components)?;
            Ok(fid)
        }
    }

    fn walk_to_parent<'a>(&self, path: &'a str) -> Result<(client::Fid<Platform>, &'a str), Error> {
        let components: Vec<&str> = path
            .normalized_components()
            .map_err(|_| Error::InvalidPathname)?
            .collect();
        if components.is_empty() {
            return Err(Error::InvalidPathname);
        }

        let name = components.last().unwrap();
        let parent_components = &components[..components.len() - 1];

        if parent_components.is_empty() {
            let parent_fid = self.client.clone_fid(&self.root.1)?;
            Ok((parent_fid, name))
        } else {
            let (_, parent_fid) = self.client.walk(&self.root.1, parent_components)?;
            Ok((parent_fid, name))
        }
    }

    fn oflags_to_lopen(flags: super::OFlags) -> fcall::LOpenFlags {
        let mut lflags = fcall::LOpenFlags::empty();

        if flags.contains(super::OFlags::RDWR) {
            lflags |= fcall::LOpenFlags::O_RDWR;
        } else if flags.contains(super::OFlags::WRONLY) {
            lflags |= fcall::LOpenFlags::O_WRONLY;
        }

        if flags.contains(super::OFlags::CREAT) {
            lflags |= fcall::LOpenFlags::O_CREAT;
        }
        if flags.contains(super::OFlags::EXCL) {
            lflags |= fcall::LOpenFlags::O_EXCL;
        }
        if flags.contains(super::OFlags::TRUNC) {
            lflags |= fcall::LOpenFlags::O_TRUNC;
        }
        if flags.contains(super::OFlags::APPEND) {
            lflags |= fcall::LOpenFlags::O_APPEND;
        }
        if flags.contains(super::OFlags::DIRECTORY) {
            lflags |= fcall::LOpenFlags::O_DIRECTORY;
        }
        if flags.contains(super::OFlags::NOFOLLOW) {
            lflags |= fcall::LOpenFlags::O_NOFOLLOW;
        }
        if flags.contains(super::OFlags::NONBLOCK) {
            lflags |= fcall::LOpenFlags::O_NONBLOCK;
        }
        if flags.contains(super::OFlags::SYNC) {
            lflags |= fcall::LOpenFlags::O_SYNC;
        }
        if flags.contains(super::OFlags::DSYNC) {
            lflags |= fcall::LOpenFlags::O_DSYNC;
        }
        if flags.contains(super::OFlags::DIRECT) {
            lflags |= fcall::LOpenFlags::O_DIRECT;
        }
        if flags.contains(super::OFlags::NOATIME) {
            lflags |= fcall::LOpenFlags::O_NOATIME;
        }

        lflags
    }

    fn time_to_timestamp(time: fcall::Time) -> Timestamp {
        Timestamp {
            sec: i64::try_from(time.sec).unwrap_or(i64::MAX),
            nsec: u32::try_from(time.nsec).unwrap_or(u32::MAX),
        }
    }

    fn qid_type_to_file_type(qid_type: fcall::QidType) -> super::FileType {
        if qid_type.contains(fcall::QidType::DIR) {
            super::FileType::Directory
        } else {
            super::FileType::RegularFile
        }
    }

    fn rgetattr_to_file_status(attr: &fcall::Rgetattr) -> Result<super::FileStatus, Error> {
        let file_type = Self::qid_type_to_file_type(attr.qid.typ);

        if attr.valid.contains(fcall::GetattrMask::BASIC) {
            Ok(super::FileStatus {
                nlink: 1,
                file_type,
                mode: super::Mode::from_bits_truncate(attr.stat.mode),
                size: usize::try_from(attr.stat.size).map_err(|_| Error::InvalidResponse)?,
                owner: super::UserInfo {
                    user: u16::try_from(attr.stat.uid).map_err(|_| Error::InvalidResponse)?,
                    group: u16::try_from(attr.stat.gid).map_err(|_| Error::InvalidResponse)?,
                },
                node_info: super::NodeInfo {
                    dev: DEVICE_ID,
                    ino: usize::try_from(attr.qid.path).map_err(|_| Error::InvalidResponse)?,
                    rdev: NonZeroUsize::new(
                        usize::try_from(attr.stat.rdev).map_err(|_| Error::InvalidResponse)?,
                    ),
                },
                blksize: usize::try_from(attr.stat.blksize).map_err(|_| Error::InvalidResponse)?,
                atime: Self::time_to_timestamp(attr.stat.atime),
                mtime: Self::time_to_timestamp(attr.stat.mtime),
            })
        } else {
            Ok(super::FileStatus {
                nlink: 1,
                file_type,
                mode: if attr.valid.contains(fcall::GetattrMask::MODE) {
                    super::Mode::from_bits_truncate(attr.stat.mode)
                } else {
                    super::Mode::empty()
                },
                size: if attr.valid.contains(fcall::GetattrMask::SIZE) {
                    usize::try_from(attr.stat.size).map_err(|_| Error::InvalidResponse)?
                } else {
                    0
                },
                owner: super::UserInfo {
                    user: if attr.valid.contains(fcall::GetattrMask::UID) {
                        u16::try_from(attr.stat.uid).map_err(|_| Error::InvalidResponse)?
                    } else {
                        0
                    },
                    group: if attr.valid.contains(fcall::GetattrMask::GID) {
                        u16::try_from(attr.stat.gid).map_err(|_| Error::InvalidResponse)?
                    } else {
                        0
                    },
                },
                node_info: super::NodeInfo {
                    dev: DEVICE_ID,
                    ino: usize::try_from(attr.qid.path).map_err(|_| Error::InvalidResponse)?,
                    rdev: if attr.valid.contains(fcall::GetattrMask::RDEV) {
                        NonZeroUsize::new(
                            usize::try_from(attr.stat.rdev).map_err(|_| Error::InvalidResponse)?,
                        )
                    } else {
                        None
                    },
                },
                blksize: if attr.valid.contains(fcall::GetattrMask::BLOCKS) {
                    usize::try_from(attr.stat.blksize).map_err(|_| Error::InvalidResponse)?
                } else {
                    0
                },
                atime: if attr.valid.contains(fcall::GetattrMask::ATIME) {
                    Self::time_to_timestamp(attr.stat.atime)
                } else {
                    Timestamp::default()
                },
                mtime: if attr.valid.contains(fcall::GetattrMask::MTIME) {
                    Self::time_to_timestamp(attr.stat.mtime)
                } else {
                    Timestamp::default()
                },
            })
        }
    }

    fn remove_file_or_dir(&self, path: impl crate::path::Arg, is_file: bool) -> Result<(), Error> {
        const AT_REMOVEDIR: u32 = 0x200;

        let path = self
            .absolute_path(path)
            .map_err(|_| Error::InvalidPathname)?;
        if self.unlinkat_supported.load(Ordering::SeqCst) {
            let (parent_fid, name) = self.walk_to_parent(&path)?;

            let result =
                self.client
                    .unlinkat(&parent_fid, name, if is_file { 0 } else { AT_REMOVEDIR });
            self.client.clunk(parent_fid);
            if let Err(Error::Remote(ENOSYS | EOPNOTSUPP)) = &result {
                self.unlinkat_supported.store(false, Ordering::SeqCst);
            } else {
                return result;
            }
        }

        let fid = self.walk_to(&path)?;
        self.client.remove(fid)
    }
}

impl<Platform: sync::RawSyncPrimitivesProvider, T: transport::Read + transport::Write> Drop
    for FileSystem<Platform, T>
{
    fn drop(&mut self) {
        self.client.clunk(self.root.1.clone());
    }
}

impl<Platform: sync::RawSyncPrimitivesProvider, T: transport::Read + transport::Write>
    super::private::Sealed for FileSystem<Platform, T>
{
}

impl<Platform: sync::RawSyncPrimitivesProvider, T: transport::Read + transport::Write>
    super::FileSystem for FileSystem<Platform, T>
{
    #[allow(clippy::similar_names)]
    fn open(
        &self,
        path: impl crate::path::Arg,
        flags: super::OFlags,
        mode: super::Mode,
    ) -> Result<FileFd<Platform, T>, super::errors::OpenError> {
        let flags = flags - OFlags::NONBLOCK;
        let currently_supported_oflags: OFlags = OFlags::RDONLY
            | OFlags::WRONLY
            | OFlags::RDWR
            | OFlags::CREAT
            | OFlags::NOCTTY
            | OFlags::EXCL
            | OFlags::DIRECTORY
            | OFlags::LARGEFILE
            | OFlags::TRUNC
            | OFlags::APPEND
            | OFlags::NOFOLLOW
            | OFlags::SYNC
            | OFlags::DSYNC
            | OFlags::DIRECT
            | OFlags::NOATIME;
        if flags.intersects(currently_supported_oflags.complement()) {
            line_util_log::warn!(flags:? = flags; "open: unsupported open flag(s)");
            return Err(OpenError::PathError(PathError::InvalidPathname));
        }

        let path = self.absolute_path(path)?;
        let components: Vec<&str> = path
            .normalized_components()
            .map_err(|_| OpenError::PathError(PathError::InvalidPathname))?
            .collect();
        let lflags = Self::oflags_to_lopen(flags);
        let needs_create = flags.contains(super::OFlags::CREAT);

        let (new_qid, new_fid) = if needs_create {
            let (_, dfid) = self
                .client
                .walk(&self.root.1, &components[..components.len() - 1])?;
            self.client
                .create(dfid, components.last().unwrap(), lflags, mode.bits(), 0)?
        } else {
            let (_, new_fid) = self.client.walk(&self.root.1, &components)?;
            let qid = match self.client.open(&new_fid, lflags) {
                Ok(qid) => qid,
                Err(err) => {
                    self.client.clunk(new_fid);
                    return Err(err.into());
                }
            };
            (qid, new_fid)
        };

        let descriptor = Descriptor {
            fid: new_fid,
            offset: Arc::new(sync::Mutex::new(0)),
            qid: new_qid,
        };

        let fd = self.line.descriptor_table_mut().insert(descriptor);
        Ok(fd)
    }

    fn close(&self, fd: &FileFd<Platform, T>) -> Result<(), super::errors::CloseError> {
        let entry = self.line.descriptor_table_mut().remove(fd);
        if let Some(entry) = entry {
            self.client.clunk(entry.entry.fid);
        }
        Ok(())
    }

    fn read(
        &self,
        fd: &FileFd<Platform, T>,
        buf: &mut [u8],
        offset: Option<usize>,
    ) -> Result<usize, super::errors::ReadError> {
        let (fid, descriptor_offset) = self
            .line
            .descriptor_table()
            .with_entry(fd, |desc| {
                (desc.entry.fid.clone(), Arc::clone(&desc.entry.offset))
            })
            .ok_or(super::errors::ReadError::ClosedFd)?;

        if let Some(read_offset) = offset {
            return Ok(self.client.read(&fid, read_offset as u64, buf)?);
        }

        let mut current_offset = descriptor_offset.lock();
        let bytes_read = self.client.read(&fid, *current_offset as u64, buf)?;
        *current_offset = current_offset
            .checked_add(bytes_read)
            .ok_or(super::errors::ReadError::Io)?;
        Ok(bytes_read)
    }

    fn write(
        &self,
        fd: &FileFd<Platform, T>,
        buf: &[u8],
        offset: Option<usize>,
    ) -> Result<usize, super::errors::WriteError> {
        let (fid, descriptor_offset) = self
            .line
            .descriptor_table()
            .with_entry(fd, |desc| {
                (desc.entry.fid.clone(), Arc::clone(&desc.entry.offset))
            })
            .ok_or(super::errors::WriteError::ClosedFd)?;

        if let Some(write_offset) = offset {
            return Ok(self.client.write(&fid, write_offset as u64, buf)?);
        }

        let mut current_offset = descriptor_offset.lock();
        let bytes_written = self.client.write(&fid, *current_offset as u64, buf)?;
        *current_offset = current_offset
            .checked_add(bytes_written)
            .ok_or(super::errors::WriteError::Io)?;
        Ok(bytes_written)
    }

    fn seek(
        &self,
        fd: &FileFd<Platform, T>,
        offset: isize,
        whence: super::SeekWhence,
    ) -> Result<usize, SeekError> {
        let (fid, descriptor_offset) = self
            .line
            .descriptor_table()
            .with_entry(fd, |desc| {
                (desc.entry.fid.clone(), Arc::clone(&desc.entry.offset))
            })
            .ok_or(SeekError::ClosedFd)?;

        let new_offset = match whence {
            super::SeekWhence::RelativeToBeginning => 0,
            super::SeekWhence::RelativeToCurrentOffset => {
                let mut current_offset = descriptor_offset.lock();
                let new_offset = current_offset
                    .checked_add_signed(offset)
                    .ok_or(SeekError::InvalidOffset)?;
                *current_offset = new_offset;
                return Ok(new_offset);
            }
            super::SeekWhence::RelativeToEnd => {
                let attr = self.client.getattr(&fid, fcall::GetattrMask::SIZE)?;
                usize::try_from(attr.stat.size).map_err(|_| Error::InvalidResponse)?
            }
        }
        .checked_add_signed(offset)
        .ok_or(SeekError::InvalidOffset)?;

        *descriptor_offset.lock() = new_offset;
        Ok(new_offset)
    }

    fn truncate(
        &self,
        fd: &FileFd<Platform, T>,
        length: usize,
        reset_offset: bool,
    ) -> Result<(), super::errors::TruncateError> {
        let (fid, qid, descriptor_offset) = self
            .line
            .descriptor_table()
            .with_entry(fd, |desc| {
                (
                    desc.entry.fid.clone(),
                    desc.entry.qid,
                    Arc::clone(&desc.entry.offset),
                )
            })
            .ok_or(super::errors::TruncateError::ClosedFd)?;

        if qid.typ.contains(fcall::QidType::DIR) {
            return Err(super::errors::TruncateError::IsDirectory);
        }

        let stat = fcall::SetAttr {
            mode: 0,
            uid: 0,
            gid: 0,
            size: length as u64,
            ..Default::default()
        };

        self.client.setattr(&fid, fcall::SetattrMask::SIZE, stat)?;

        if reset_offset {
            *descriptor_offset.lock() = 0;
        }

        Ok(())
    }

    fn chmod_fd(
        &self,
        fd: &FileFd<Platform, T>,
        mode: super::Mode,
    ) -> Result<(), super::errors::ChmodError> {
        let fid = self
            .line
            .descriptor_table()
            .with_entry(fd, |desc| desc.entry.fid.clone())
            .ok_or(super::errors::ChmodError::Io)?;

        let stat = fcall::SetAttr {
            mode: mode.bits(),
            ..Default::default()
        };

        self.client
            .setattr(&fid, fcall::SetattrMask::MODE, stat)
            .map_err(ChmodError::from)
    }

    fn chmod(
        &self,
        path: impl crate::path::Arg,
        mode: super::Mode,
    ) -> Result<(), super::errors::ChmodError> {
        let path = self.absolute_path(path)?;
        let fid = self.walk_to(&path)?;

        let stat = fcall::SetAttr {
            mode: mode.bits(),
            ..Default::default()
        };

        let result = self.client.setattr(&fid, fcall::SetattrMask::MODE, stat);
        self.client.clunk(fid);

        result.map_err(ChmodError::from)
    }

    fn chown(
        &self,
        path: impl crate::path::Arg,
        user: Option<u16>,
        group: Option<u16>,
    ) -> Result<(), super::errors::ChownError> {
        let path = self.absolute_path(path)?;
        let fid = self.walk_to(&path)?;

        let mut valid = fcall::SetattrMask::empty();
        let uid = match user {
            Some(u) => {
                valid |= fcall::SetattrMask::UID;
                u32::from(u)
            }
            None => 0,
        };
        let gid = match group {
            Some(g) => {
                valid |= fcall::SetattrMask::GID;
                u32::from(g)
            }
            None => 0,
        };
        let stat = fcall::SetAttr {
            uid,
            gid,
            ..Default::default()
        };

        let result = self.client.setattr(&fid, valid, stat);
        self.client.clunk(fid);

        result.map_err(ChownError::from)
    }

    #[allow(
        clippy::similar_names,
        reason = "wire_atime/wire_mtime deliberately mirror atime/mtime, the wire-format encoding of the same values"
    )]
    fn set_times(
        &self,
        path: impl crate::path::Arg,
        atime: Option<Timestamp>,
        mtime: Option<Timestamp>,
    ) -> Result<(), SetTimesError> {
        let path = self.absolute_path(path)?;
        let fid = self.walk_to(&path)?;

        let mut valid = fcall::SetattrMask::empty();
        let wire_atime = match atime {
            Some(ts) => {
                valid |= fcall::SetattrMask::ATIME | fcall::SetattrMask::ATIME_SET;
                fcall::Time {
                    sec: u64::try_from(ts.sec).unwrap_or(0),
                    nsec: u64::from(ts.nsec),
                }
            }
            None => fcall::Time::default(),
        };
        let wire_mtime = match mtime {
            Some(ts) => {
                valid |= fcall::SetattrMask::MTIME | fcall::SetattrMask::MTIME_SET;
                fcall::Time {
                    sec: u64::try_from(ts.sec).unwrap_or(0),
                    nsec: u64::from(ts.nsec),
                }
            }
            None => fcall::Time::default(),
        };
        let stat = fcall::SetAttr {
            atime: wire_atime,
            mtime: wire_mtime,
            ..Default::default()
        };

        let result = self.client.setattr(&fid, valid, stat);
        self.client.clunk(fid);

        result.map_err(SetTimesError::from)
    }

    fn unlink(&self, path: impl crate::path::Arg) -> Result<(), super::errors::UnlinkError> {
        self.remove_file_or_dir(path, true)
            .map_err(UnlinkError::from)
    }

    fn rename(
        &self,
        from: impl crate::path::Arg,
        to: impl crate::path::Arg,
    ) -> Result<(), RenameError> {
        let from = self.absolute_path(from)?;
        let to = self.absolute_path(to)?;

        let from_fid = {
            let components: Vec<&str> = from
                .normalized_components()
                .map_err(|_| RenameError::PathError(PathError::InvalidPathname))?
                .collect();
            let (_, fid) = self.client.walk(&self.root.1, &components)?;
            fid
        };
        let (to_parent_fid, to_name) = self.walk_to_parent(&to)?;

        let result = self.client.rename(&from_fid, &to_parent_fid, to_name);
        self.client.clunk(from_fid);
        self.client.clunk(to_parent_fid);

        result.map_err(RenameError::from)
    }

    fn link(
        &self,
        oldpath: impl crate::path::Arg,
        newpath: impl crate::path::Arg,
    ) -> Result<(), LinkError> {
        let _ = (oldpath, newpath);
        Err(LinkError::Io)
    }

    fn symlink(
        &self,
        target: impl crate::path::Arg,
        linkpath: impl crate::path::Arg,
    ) -> Result<(), SymlinkError> {
        let _ = (target, linkpath);
        Err(SymlinkError::Io)
    }

    fn read_link(&self, path: impl crate::path::Arg) -> Result<String, ReadLinkError> {
        let _ = path;
        Err(ReadLinkError::Io)
    }

    fn mkdir(&self, path: impl crate::path::Arg, mode: super::Mode) -> Result<(), MkdirError> {
        let path = self.absolute_path(path)?;

        let (parent_fid, name) = self.walk_to_parent(&path)?;

        let result = self.client.mkdir(&parent_fid, name, mode.bits(), 0);
        self.client.clunk(parent_fid);

        result.map(|_| ()).map_err(MkdirError::from)
    }

    fn rmdir(&self, path: impl crate::path::Arg) -> Result<(), RmdirError> {
        self.remove_file_or_dir(path, false)
            .map_err(RmdirError::from)
    }

    fn read_dir(
        &self,
        fd: &FileFd<Platform, T>,
    ) -> Result<Vec<crate::fs::DirEntry>, super::errors::ReadDirError> {
        let (fid, qid) = self
            .line
            .descriptor_table()
            .with_entry(fd, |desc| (desc.entry.fid.clone(), desc.entry.qid))
            .ok_or(super::errors::ReadDirError::ClosedFd)?;

        if !qid.typ.contains(fcall::QidType::DIR) {
            return Err(super::errors::ReadDirError::NotADirectory);
        }

        let entries = self.client.readdir_all(&fid)?;

        let dir_entries: Vec<super::DirEntry> = entries
            .into_iter()
            .map(|e| {
                let file_type = if e.typ == fcall::QidType::DIR.bits() {
                    super::FileType::Directory
                } else {
                    super::FileType::RegularFile
                };

                Ok(super::DirEntry {
                    name: String::from_utf8_lossy(&e.name).into_owned(),
                    file_type,
                    ino_info: Some(super::NodeInfo {
                        dev: DEVICE_ID,
                        ino: usize::try_from(e.qid.path).map_err(|_| Error::InvalidResponse)?,
                        rdev: None,
                    }),
                })
            })
            .collect::<Result<_, Error>>()?;

        Ok(dir_entries)
    }

    fn file_status(
        &self,
        path: impl crate::path::Arg,
    ) -> Result<super::FileStatus, FileStatusError> {
        let path = self.absolute_path(path)?;
        let fid = self.walk_to(&path)?;

        let result = self.client.getattr(&fid, fcall::GetattrMask::ALL);
        self.client.clunk(fid);

        result
            .and_then(|attr| Self::rgetattr_to_file_status(&attr))
            .map_err(FileStatusError::from)
    }

    fn fd_file_status(
        &self,
        fd: &FileFd<Platform, T>,
    ) -> Result<super::FileStatus, super::errors::FileStatusError> {
        let fid = self
            .line
            .descriptor_table()
            .with_entry(fd, |desc| desc.entry.fid.clone())
            .ok_or(super::errors::FileStatusError::ClosedFd)?;

        let attr = self.client.getattr(&fid, fcall::GetattrMask::ALL)?;

        Ok(Self::rgetattr_to_file_status(&attr)?)
    }
}

struct Descriptor<Platform: sync::RawSyncPrimitivesProvider> {
    fid: client::Fid<Platform>,
    offset: Arc<sync::Mutex<Platform, usize>>,
    qid: fcall::Qid,
}

crate::fd::enable_fds_for_subsystem! {
    @Platform: { sync::RawSyncPrimitivesProvider }, T: { transport::Read + transport::Write };
    FileSystem<Platform, T>;
    @Platform: { sync::RawSyncPrimitivesProvider };
    Descriptor<Platform>;
    -> FileFd<Platform, T>;
}
