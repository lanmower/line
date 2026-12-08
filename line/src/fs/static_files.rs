use alloc::borrow::ToOwned as _;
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

pub type StaticFile = (String, Vec<u8>);

#[must_use]
pub fn file(path: &str, content: &[u8]) -> StaticFile {
    (path.to_owned(), content.to_owned())
}

fn split_parent(path: &str) -> (&str, &str) {
    match path.rfind('/') {
        Some(i) => (&path[..i], &path[i + 1..]),
        None => ("", path),
    }
}

pub struct StaticFiles<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    _line: Line<Platform>,
    files: Vec<StaticFile>,
    file_inodes: Vec<NodeInfo>,
    dirs: Vec<(String, NodeInfo)>,
    _alloc: InodeAllocator,
}

impl<Platform> StaticFiles<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    #[must_use]
    pub fn new(line: &Line<Platform>, allocator: InodeAllocator, files: Vec<StaticFile>) -> Self {
        let mut dirs: Vec<(String, NodeInfo)> = vec![(String::new(), allocator.next())];
        for (path, _) in &files {
            for (i, byte) in path.bytes().enumerate() {
                if byte != b'/' {
                    continue;
                }
                let prefix = &path[..i];
                if !dirs.iter().any(|(d, _)| d == prefix) {
                    dirs.push((prefix.to_owned(), allocator.next()));
                }
            }
        }
        let file_inodes = files.iter().map(|_| allocator.next()).collect();
        Self {
            _line: line.clone(),
            files,
            file_inodes,
            dirs,
            _alloc: allocator,
        }
    }

    fn child_dir(&self, parent: usize, name: &str) -> Option<usize> {
        let parent_path = self.dirs[parent].0.as_str();
        self.dirs.iter().position(|(d, _)| {
            let (p, n) = split_parent(d);
            !d.is_empty() && p == parent_path && n == name
        })
    }

    fn child_file(&self, parent: usize, name: &str) -> Option<usize> {
        let parent_path = self.dirs[parent].0.as_str();
        self.files.iter().position(|(path, _)| {
            let (p, n) = split_parent(path);
            p == parent_path && n == name
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct StaticFilesDirHandle(usize);

#[derive(Debug, Clone, Copy)]
pub struct StaticFilesFileHandle(usize);

impl<Platform> super::backend::private::Sealed for StaticFiles<Platform> where
    Platform: RawSyncPrimitivesProvider + 'static
{
}

impl<Platform> BackendHandles for StaticFiles<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    type WalkingDirHandle<'a> = StaticFilesDirHandle;
    type FileHandle = StaticFilesFileHandle;
    type DirHandle = StaticFilesDirHandle;
}

impl<Platform> Backend for StaticFiles<Platform>
where
    Platform: RawSyncPrimitivesProvider + 'static,
{
    fn root(&self) -> WalkingDirHandle<'_> {
        WalkingDirHandle::from_typed::<Self>(StaticFilesDirHandle(0))
    }

    fn walk_directories<'a>(
        &'a self,
        from: WalkingDirHandle<'a>,
        components: &[&str],
    ) -> Result<WalkOutcome<WalkingDirHandle<'a>>, WalkError> {
        let mut current = from.into_typed::<Self>();
        let mut walked = Vec::with_capacity(components.len());
        for component in components {
            if let Some(child) = self.child_dir(current.0, component) {
                walked.push(WalkedComponent {
                    permissions: PermissionCheck::ByBackend,
                });
                current = StaticFilesDirHandle(child);
                continue;
            }
            if self.child_file(current.0, component).is_some() {
                return Ok(WalkOutcome {
                    components: walked,
                    last: WalkingDirHandle::from_typed::<Self>(current),
                    stop_reason: WalkStopReason::StoppedAtNonDirectory,
                });
            }
            return Err(WalkError::PathError(PathError::NoSuchFileOrDirectory));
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
        if let Some(idx) = self.child_file(dir.0, name) {
            if flags.contains(OFlags::DIRECTORY) {
                return Err(OpenError::PathError(PathError::ComponentNotADirectory));
            }
            return Ok(Permissioned {
                item: FileHandle::from_typed::<Self>(StaticFilesFileHandle(idx)),
                permissions: PermissionCheck::ByBackend,
            });
        }
        if self.child_dir(dir.0, name).is_some() {
            return Err(OpenError::PathError(PathError::ComponentNotADirectory));
        }
        Err(OpenError::PathError(PathError::NoSuchFileOrDirectory))
    }

    fn list_dir_at(&self, handle: DirHandle) -> Result<Vec<DirEntry>, ReadDirError> {
        let handle = handle.into_typed::<Self>();
        let parent = self.dirs[handle.0].0.as_str();
        let mut entries: Vec<DirEntry> = Vec::new();
        for (idx, (path, node)) in self.dirs.iter().enumerate() {
            let _ = idx;
            if path.is_empty() {
                continue;
            }
            let (p, n) = split_parent(path);
            if p == parent {
                entries.push(DirEntry {
                    name: String::from(n),
                    file_type: FileType::Directory,
                    ino_info: Some(node.clone()),
                });
            }
        }
        for (idx, (path, _)) in self.files.iter().enumerate() {
            let (p, n) = split_parent(path);
            if p == parent {
                entries.push(DirEntry {
                    name: String::from(n),
                    file_type: FileType::RegularFile,
                    ino_info: Some(self.file_inodes[idx].clone()),
                });
            }
        }
        Ok(entries)
    }

    fn read(&self, h: &FileHandle, buf: &mut [u8], offset: usize) -> Result<usize, ReadError> {
        let content = self.files[h.get_typed::<Self>().0].1.as_slice();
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

    fn file_status(&self, h: &FileHandle) -> Result<FileStatus, FileStatusError> {
        let idx = h.get_typed::<Self>().0;
        Ok(FileStatus {
            nlink: 1,
            file_type: FileType::RegularFile,
            mode: Mode::RUSR | Mode::RGRP | Mode::ROTH,
            size: self.files[idx].1.len(),
            owner: UserInfo::ROOT,
            node_info: self.file_inodes[idx].clone(),
            blksize: 0x1000,
            atime: Timestamp::default(),
            mtime: Timestamp::default(),
        })
    }

    fn dir_status(&self, h: &DirHandle) -> Result<FileStatus, FileStatusError> {
        let idx = h.get_typed::<Self>().0;
        Ok(FileStatus {
            nlink: 1,
            file_type: FileType::Directory,
            mode: Mode::RWXU | Mode::RGRP | Mode::XGRP | Mode::ROTH | Mode::XOTH,
            size: super::DEFAULT_DIRECTORY_SIZE,
            owner: UserInfo::ROOT,
            node_info: self.dirs[idx].1.clone(),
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
