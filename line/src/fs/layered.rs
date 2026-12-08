use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use hashbrown::{HashMap, HashSet};

use crate::Line;
use crate::fd::{InternalFd, TypedFd};
use crate::path::Arg;
use crate::sync;

use super::errors::{
    ChmodError, ChownError, CloseError, FileStatusError, LinkError, MkdirError, OpenError,
    PathError, ReadDirError, ReadError, ReadLinkError, RenameError, RmdirError, SeekError,
    SetTimesError, SymlinkError, TruncateError, UnlinkError, WriteError,
};
use super::{DirEntry, FileStatus, FileType, Mode, NodeInfo, OFlags, SeekWhence};

const DEVICE_ID: usize = 0x4c797273;

#[non_exhaustive]
pub enum LayeringSemantics {
    LowerLayerReadOnly,
    LowerLayerWritableFiles,
}

pub struct FileSystem<
    Platform: sync::RawSyncPrimitivesProvider,
    Upper: super::FileSystem + 'static,
    Lower: super::FileSystem + 'static,
> {
    line: Line<Platform>,
    upper: Upper,
    lower: Lower,
    root: sync::RwLock<Platform, RootDir<Upper, Lower>>,
    layering_semantics: LayeringSemantics,
    current_working_dir: String,
    node_info_lookup: sync::RwLock<Platform, HashMap<NodeInfo, usize>>,
    migrate_lock: sync::Mutex<Platform, ()>,
}

impl<Platform: sync::RawSyncPrimitivesProvider, Upper: super::FileSystem, Lower: super::FileSystem>
    FileSystem<Platform, Upper, Lower>
{
    #[must_use]
    pub fn new(
        line: &Line<Platform>,
        upper: Upper,
        lower: Lower,
        layering_semantics: LayeringSemantics,
    ) -> Self {
        let root = sync::RwLock::new(RootDir::new());
        let node_info_lookup = sync::RwLock::new(HashMap::new());
        Self {
            line: line.clone(),
            upper,
            lower,
            root,
            current_working_dir: "/".into(),
            layering_semantics,
            node_info_lookup,
            migrate_lock: sync::Mutex::new(()),
        }
    }

    pub fn upper(&self) -> &Upper {
        &self.upper
    }

    fn ensure_lower_contains(&self, path: &str) -> Result<FileType, FileStatusError> {
        self.lower.file_status(path).map(|stat| stat.file_type)
    }

    fn resolve_symlink_chain(&self, path: &str) -> Result<Option<String>, PathError> {
        let mut current = String::from(path);
        let mut followed = false;
        for _ in 0..40 {
            if matches!(
                self.root.read().entries.get(current.as_str()).map(|e| &**e),
                Some(EntryX::Tombstone)
            ) {
                return Ok(followed.then_some(current));
            }
            let target = if self.upper.symlink_metadata(current.as_str()).is_ok() {
                self.upper.read_link(current.as_str()).ok()
            } else {
                self.lower.read_link(current.as_str()).ok()
            };
            let Some(target) = target else {
                return Ok(followed.then_some(current));
            };
            let joined = if target.starts_with('/') {
                target
            } else {
                let dir = current.rsplit_once('/').map_or("", |(dir, _)| dir);
                alloc::format!("{dir}/{target}")
            };
            current = joined
                .normalized()
                .map_err(|_| PathError::InvalidPathname)?;
            followed = true;
        }
        Err(PathError::TooManySymlinkHops)
    }

    fn mkdir_migrating_ancestor_dirs(&self, path: &str) -> Result<(), MkdirError> {
        let _root = super::ident::root_guard();
        let path = self.absolute_path(path)?;
        for dir in path.increasing_ancestors().map_err(PathError::from)? {
            if dir == path {
                return Ok(());
            }
            match self.ensure_lower_contains(dir) {
                Ok(FileType::Directory) => {
                    let lower_status = self.lower.file_status(dir).unwrap();
                    match self.upper.mkdir(dir, lower_status.mode) {
                        Ok(()) => {
                            let _ = self.upper.chown(
                                dir,
                                Some(lower_status.owner.user),
                                Some(lower_status.owner.group),
                            );
                        }
                        Err(e) => match e {
                            MkdirError::AlreadyExists => {}
                            MkdirError::ReadOnlyFileSystem
                            | MkdirError::Io
                            | MkdirError::NoWritePerms
                            | MkdirError::PathError(
                                PathError::ComponentNotADirectory
                                | PathError::InvalidPathname
                                | PathError::NoSearchPerms { .. }
                                | PathError::TooManySymlinkHops,
                            ) => {
                                return Err(e);
                            }
                            MkdirError::PathError(
                                PathError::NoSuchFileOrDirectory | PathError::MissingComponent,
                            ) => {
                                unreachable!()
                            }
                        },
                    }
                }
                Ok(
                    FileType::RegularFile
                    | FileType::CharacterDevice
                    | FileType::Symlink
                    | FileType::Fifo,
                )
                | Err(
                    FileStatusError::PathError(PathError::MissingComponent)
                    | FileStatusError::ClosedFd,
                ) => unreachable!(),
                Err(FileStatusError::PathError(PathError::InvalidPathname)) => {
                    unreachable!("we just confirmed valid path")
                }
                Err(FileStatusError::PathError(
                    e @ (PathError::ComponentNotADirectory
                    | PathError::NoSearchPerms { .. }
                    | PathError::TooManySymlinkHops),
                )) => {
                    Err(e)?;
                }
                Err(FileStatusError::PathError(PathError::NoSuchFileOrDirectory)) => {
                    assert_ne!(dir, path);
                    Err(PathError::MissingComponent)?;
                }
                Err(FileStatusError::Io) => return Err(MkdirError::Io),
            }
        }
        unreachable!()
    }

    fn write_through_lower(
        &self,
        path: &str,
        buf: &[u8],
        offset: Option<usize>,
    ) -> Result<usize, WriteError> {
        let write_fd = self
            .lower
            .open(path, OFlags::WRONLY, Mode::empty())
            .map_err(|_| WriteError::NotForWriting)?;
        let result = self.lower.write(&write_fd, buf, offset);
        let _ = self.lower.close(&write_fd);
        result
    }

    fn migrate_file_up(&self, path: &str, copy_data: bool) -> Result<(), MigrationError> {
        let _migrate_guard = self.migrate_lock.lock();
        let _root = super::ident::root_guard();

        match self.ensure_lower_contains(path) {
            Ok(FileType::RegularFile | FileType::Symlink) => {}
            Ok(_) => return Err(MigrationError::NotAFile),
            Err(FileStatusError::Io) => return Err(MigrationError::Io),
            Err(FileStatusError::PathError(e)) => return Err(e)?,
            Err(FileStatusError::ClosedFd) => unreachable!(),
        }

        let lower_fd = match self.lower.open(path, OFlags::RDONLY, Mode::empty()) {
            Ok(fd) => fd,
            Err(e) => match e {
                OpenError::AccessNotAllowed => return Err(MigrationError::NoReadPerms),
                OpenError::Io => return Err(MigrationError::Io),
                OpenError::NoWritePerms
                | OpenError::ReadOnlyFileSystem
                | OpenError::AlreadyExists
                | OpenError::TruncateError(_) => unreachable!(),
                OpenError::PathError(path_error) => return Err(path_error)?,
            },
        };
        let mut upper_fd = None;
        let mut temp_buf = [0u8; 4096];
        loop {
            match self.lower.read(&lower_fd, &mut temp_buf, None) {
                Ok(size) => {
                    if upper_fd.is_none() {
                        match self.mkdir_migrating_ancestor_dirs(path) {
                            Ok(()) => {}
                            Err(MkdirError::ReadOnlyFileSystem) => {
                                let _ = self.lower.close(&lower_fd);
                                return Err(MigrationError::UpperCannotHoldPath);
                            }
                            Err(e) => unimplemented!("{e} when setting up ancestor dirs"),
                        }
                        let lower_status = self.lower.fd_file_status(&lower_fd).unwrap();
                        upper_fd = Some(
                            self.upper
                                .open(path, OFlags::CREAT | OFlags::WRONLY, lower_status.mode)
                                .unwrap(),
                        );
                        let _ = self.upper.chown(
                            path,
                            Some(lower_status.owner.user),
                            Some(lower_status.owner.group),
                        );
                    }
                    let upper_fd = upper_fd.as_ref().unwrap();
                    if size > 0 && copy_data {
                        self.upper.write(upper_fd, &temp_buf[..size], None).expect(
                            "writing to upper layer must succeed, or layered file migration is in serious trouble",
                        );
                    } else {
                        break;
                    }
                }
                Err(e) => match e {
                    ReadError::NotAFile | ReadError::NotForReading => {
                        assert!(upper_fd.is_none());
                        return Err(MigrationError::NotAFile);
                    }
                    ReadError::ClosedFd => unreachable!(),
                    ReadError::Io => return Err(MigrationError::Io),
                },
            }
        }
        let found = self
            .node_info_lookup
            .read()
            .get(&self.lower.fd_file_status(&lower_fd).unwrap().node_info)
            .copied();
        if let Some(layered_id) = found {
            let old = self.node_info_lookup.write().insert(
                self.upper
                    .fd_file_status(upper_fd.as_ref().unwrap())
                    .unwrap()
                    .node_info,
                layered_id,
            );
            if let Some(old_id) = old
                && old_id != layered_id
            {
                line_util_log::warn!(
                    old_id:? = old_id, new_id:? = layered_id;
                    "migrate_file_up: node_info_lookup insert raced with a different \
                     layered_id for the same upper node-info key -- keeping the newer entry"
                );
            }
        }
        self.upper.close(&upper_fd.unwrap()).unwrap();
        self.lower.close(&lower_fd).unwrap();

        let mut root_guard = self.root.write();
        let RootDir {
            entries: root_entries,
        } = &mut *root_guard;
        let to_migrate: alloc::vec::Vec<(InternalFd, usize, OFlags, Entry<Upper, Lower>)> = self
            .line
            .descriptor_table()
            .iter::<Self>()
            .filter_map(|(internal_fd, e)| {
                if e.entry.path != path {
                    return None;
                }
                match &*e.entry.entry {
                    EntryX::Upper { fd: _ } => None,
                    EntryX::Lower { fd: _ } => Some((
                        internal_fd,
                        e.entry.position.load(SeqCst),
                        e.entry.flags,
                        Arc::clone(&e.entry.entry),
                    )),
                    EntryX::Tombstone => unreachable!(),
                }
            })
            .collect();
        for (internal_fd, position, flags, entry) in to_migrate {
            let upper_fd = self.upper.open(path, flags, Mode::empty()).unwrap();
            if position > 0 {
                self.upper
                    .seek(
                        &upper_fd,
                        isize::try_from(position).unwrap(),
                        SeekWhence::RelativeToBeginning,
                    )
                    .unwrap();
            }
            let upper_entry = Arc::new(EntryX::Upper { fd: upper_fd });
            match Arc::strong_count(&entry) {
                0..=2 => {
                    let EntryX::Upper { fd: upper_fd } = Arc::into_inner(upper_entry).unwrap()
                    else {
                        unreachable!()
                    };
                    self.upper.close(&upper_fd).ok();
                }
                3 => {
                    let old_entry = self
                        .line
                        .descriptor_table()
                        .with_entry_mut_via_internal_fd::<Self, _, _>(internal_fd, |slot| {
                            if Arc::ptr_eq(&slot.entry.entry, &entry) {
                                Some(core::mem::replace(&mut slot.entry.entry, upper_entry))
                            } else {
                                None
                            }
                        });
                    let Some(Some(old_entry)) = old_entry else {
                        continue;
                    };
                    assert!(Arc::ptr_eq(&old_entry, &entry));
                    drop(entry);
                    let root_entry = root_entries.remove(path).unwrap();
                    assert!(Arc::ptr_eq(&old_entry, &root_entry));
                    drop(root_entry);
                    let entry = Arc::into_inner(old_entry).unwrap();
                    match entry {
                        EntryX::Upper { .. } | EntryX::Tombstone => unreachable!(),
                        EntryX::Lower { fd } => {
                            self.lower.close(&fd).unwrap();
                        }
                    }
                }
                _ => {
                    let old_entry = self
                        .line
                        .descriptor_table()
                        .with_entry_mut_via_internal_fd::<Self, _, _>(internal_fd, |slot| {
                            if Arc::ptr_eq(&slot.entry.entry, &entry) {
                                Some(core::mem::replace(&mut slot.entry.entry, upper_entry))
                            } else {
                                None
                            }
                        });
                    let Some(Some(old_entry)) = old_entry else {
                        continue;
                    };
                    assert!(Arc::ptr_eq(&old_entry, &entry));
                }
            }
        }

        if let Some(existing) = root_entries.get(path)
            && matches!(**existing, EntryX::Lower { .. })
        {
            root_entries.remove(path);
        }

        Ok(())
    }

    fn migrate_entry_up_for_metadata(&self, path: &str) -> Result<(), MetadataMigrationError> {
        let lower_type = match self.ensure_lower_contains(path) {
            Ok(file_type) => file_type,
            Err(FileStatusError::Io | FileStatusError::ClosedFd) => {
                return Err(MetadataMigrationError::Io);
            }
            Err(FileStatusError::PathError(e)) => return Err(MetadataMigrationError::Path(e)),
        };
        if let FileType::Directory = lower_type {
            let lower_status = match self.lower.file_status(path) {
                Ok(status) => status,
                Err(FileStatusError::Io | FileStatusError::ClosedFd) => {
                    return Err(MetadataMigrationError::Io);
                }
                Err(FileStatusError::PathError(e)) => return Err(MetadataMigrationError::Path(e)),
            };
            match self.mkdir_migrating_ancestor_dirs(path) {
                Ok(()) | Err(MkdirError::AlreadyExists) => {}
                Err(MkdirError::Io) => return Err(MetadataMigrationError::Io),
                Err(MkdirError::PathError(e)) => return Err(MetadataMigrationError::Path(e)),
                Err(MkdirError::NoWritePerms) => return Err(MetadataMigrationError::NotPermitted),
                Err(MkdirError::ReadOnlyFileSystem) => {
                    return Err(MetadataMigrationError::ReadOnly);
                }
            }
            match self.upper.mkdir(path, lower_status.mode) {
                Ok(()) | Err(MkdirError::AlreadyExists) => {}
                Err(MkdirError::Io) => return Err(MetadataMigrationError::Io),
                Err(MkdirError::PathError(e)) => return Err(MetadataMigrationError::Path(e)),
                Err(MkdirError::NoWritePerms) => return Err(MetadataMigrationError::NotPermitted),
                Err(MkdirError::ReadOnlyFileSystem) => {
                    return Err(MetadataMigrationError::ReadOnly);
                }
            }
            let layered_id = self
                .node_info_lookup
                .read()
                .get(&lower_status.node_info)
                .copied();
            if let (Some(layered_id), Ok(upper_status)) = (layered_id, self.upper.file_status(path))
            {
                self.node_info_lookup
                    .write()
                    .insert(upper_status.node_info, layered_id);
            }
            return Ok(());
        }
        match self.migrate_file_up(path, true) {
            Ok(()) => Ok(()),
            Err(MigrationError::Io) => Err(MetadataMigrationError::Io),
            Err(MigrationError::PathError(e)) => Err(MetadataMigrationError::Path(e)),
            Err(MigrationError::NoReadPerms) => Err(MetadataMigrationError::NotPermitted),
            Err(MigrationError::NotAFile | MigrationError::UpperCannotHoldPath) => {
                Err(MetadataMigrationError::ReadOnly)
            }
        }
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

    fn get_layered_nodeinfo(&self, node_info: NodeInfo) -> NodeInfo {
        let mut node_info_lookup = self.node_info_lookup.write();
        let rdev = node_info.rdev;
        let new_id = layered_ino(node_info.dev, node_info.ino, node_info.rdev);
        let ino = *node_info_lookup.entry(node_info).or_insert(new_id);
        NodeInfo {
            dev: DEVICE_ID,
            ino,
            rdev,
        }
    }
}

#[allow(clippy::cast_possible_truncation)]
fn layered_ino(dev: usize, ino: usize, rdev: Option<core::num::NonZeroUsize>) -> usize {
    const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = FNV_OFFSET_BASIS;
    for word in [
        dev as u64,
        ino as u64,
        rdev.map_or(0, core::num::NonZeroUsize::get) as u64,
    ] {
        for byte in word.to_le_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
    }
    (hash | 1) as usize
}

enum MetadataMigrationError {
    Io,
    Path(PathError),
    NotPermitted,
    ReadOnly,
}

impl From<MetadataMigrationError> for ChmodError {
    fn from(error: MetadataMigrationError) -> Self {
        match error {
            MetadataMigrationError::Io => Self::Io,
            MetadataMigrationError::Path(e) => Self::PathError(e),
            MetadataMigrationError::NotPermitted => Self::NotTheOwner,
            MetadataMigrationError::ReadOnly => Self::ReadOnlyFileSystem,
        }
    }
}

impl From<MetadataMigrationError> for ChownError {
    fn from(error: MetadataMigrationError) -> Self {
        match error {
            MetadataMigrationError::Io => Self::Io,
            MetadataMigrationError::Path(e) => Self::PathError(e),
            MetadataMigrationError::NotPermitted => Self::NotTheOwner,
            MetadataMigrationError::ReadOnly => Self::ReadOnlyFileSystem,
        }
    }
}

impl From<MetadataMigrationError> for SetTimesError {
    fn from(error: MetadataMigrationError) -> Self {
        match error {
            MetadataMigrationError::Io => Self::Io,
            MetadataMigrationError::Path(e) => Self::PathError(e),
            MetadataMigrationError::NotPermitted => Self::NotPermitted,
            MetadataMigrationError::ReadOnly => Self::ReadOnlyFileSystem,
        }
    }
}

#[derive(thiserror::Error, Debug)]
pub enum MigrationError {
    #[error("does not point to a file")]
    NotAFile,
    #[error("no read access permissions")]
    NoReadPerms,
    #[error("I/O error")]
    Io,
    #[error(transparent)]
    PathError(#[from] PathError),
    #[error("upper layer cannot hold this path")]
    UpperCannotHoldPath,
}

impl<Platform: sync::RawSyncPrimitivesProvider, Upper: super::FileSystem, Lower: super::FileSystem>
    super::private::Sealed for FileSystem<Platform, Upper, Lower>
{
}

impl<
    Platform: sync::RawSyncPrimitivesProvider,
    Upper: super::FileSystem + 'static,
    Lower: super::FileSystem + 'static,
> super::FileSystem for FileSystem<Platform, Upper, Lower>
{
    fn open(
        &self,
        path: impl crate::path::Arg,
        flags: OFlags,
        mode: Mode,
    ) -> Result<FileFd<Platform, Upper, Lower>, OpenError> {
        let currently_supported_oflags: OFlags = OFlags::CREAT
            | OFlags::RDONLY
            | OFlags::WRONLY
            | OFlags::RDWR
            | OFlags::EXCL
            | OFlags::TRUNC
            | OFlags::NOCTTY
            | OFlags::DIRECTORY
            | OFlags::NONBLOCK
            | OFlags::LARGEFILE
            | OFlags::NOFOLLOW
            | OFlags::APPEND
            | OFlags::NOATIME
            | OFlags::DSYNC
            | OFlags::SYNC
            | OFlags::DIRECT
            | OFlags::ASYNC
            | OFlags::CLOEXEC
            | OFlags::PATH;
        if flags.intersects(currently_supported_oflags.complement()) {
            line_util_log::warn!(flags:? = flags; "open: unsupported open flag(s)");
            return Err(OpenError::PathError(PathError::InvalidPathname));
        }
        let path = self.absolute_path(path)?;
        if self.lower.services_own_writes(&path) {
            let lower_fd = self.lower.open(path.as_str(), flags, mode)?;
            return Ok(self.line.descriptor_table_mut().insert(Descriptor {
                path,
                flags,
                entry: Arc::new(EntryX::Lower { fd: lower_fd }),
                position: 0.into(),
            }));
        }
        if flags.contains(OFlags::CREAT) {
            if flags.contains(OFlags::EXCL) {
                if self.file_status(path.as_str()).is_ok() {
                    return Err(OpenError::AlreadyExists);
                }
            } else {
                if let Ok(fd) = self.open(path.as_str(), flags - OFlags::CREAT, mode) {
                    return Ok(fd);
                }
            }
        }
        let mut tombstone_removal = false;
        if let Some(entry) = self.root.read().entries.get(&path) {
            match entry.as_ref() {
                EntryX::Tombstone => {
                    if flags.contains(OFlags::CREAT) {
                        tombstone_removal = true;
                    } else {
                        Err(PathError::NoSuchFileOrDirectory)?;
                    }
                }
                EntryX::Upper { .. } => unreachable!(),
                EntryX::Lower { .. } => {
                    return Ok(self.line.descriptor_table_mut().insert(Descriptor {
                        path,
                        flags,
                        entry: Arc::clone(entry),
                        position: 0.into(),
                    }));
                }
            }
        }
        if tombstone_removal {
            if let Some(entry) = self.root.write().entries.remove(&path) {
                let EntryX::Tombstone = *entry else {
                    unreachable!()
                };
            } else {
            }
        }
        match self.upper.open(&*path, flags, mode) {
            Ok(fd) => {
                let entry = Arc::new(EntryX::Upper { fd });
                return Ok(self.line.descriptor_table_mut().insert(Descriptor {
                    path,
                    flags,
                    entry,
                    position: 0.into(),
                }));
            }
            Err(e) => match &e {
                OpenError::AccessNotAllowed
                | OpenError::Io
                | OpenError::NoWritePerms
                | OpenError::ReadOnlyFileSystem
                | OpenError::AlreadyExists
                | OpenError::TruncateError(
                    TruncateError::IsDirectory
                    | TruncateError::NotForWriting
                    | TruncateError::IsTerminalDevice
                    | TruncateError::ClosedFd
                    | TruncateError::PathOnlyFd
                    | TruncateError::FileTooLarge
                    | TruncateError::Io,
                )
                | OpenError::PathError(
                    PathError::ComponentNotADirectory
                    | PathError::InvalidPathname
                    | PathError::NoSearchPerms { .. }
                    | PathError::TooManySymlinkHops,
                ) => {
                    return Err(e);
                }
                OpenError::PathError(PathError::MissingComponent)
                    if flags.contains(OFlags::CREAT) =>
                {
                    let dirname = match path.rsplit_once('/').unwrap().0 {
                        "" => "/",
                        d => d,
                    };
                    if let Ok(FileType::Directory) = self.ensure_lower_contains(dirname) {
                        self.mkdir_migrating_ancestor_dirs(&path).unwrap();
                        return self.open(path, flags, mode);
                    }
                }
                OpenError::PathError(
                    PathError::NoSuchFileOrDirectory | PathError::MissingComponent,
                ) => {}
            },
        }
        if !flags.contains(OFlags::NOFOLLOW)
            && let Some(resolved) = self.resolve_symlink_chain(path.as_str())?
        {
            return self.open(resolved, flags, mode);
        }
        let original_flags = flags;
        let mut flags = flags;
        flags.remove(OFlags::CREAT);
        flags.remove(OFlags::TRUNC);
        match self.layering_semantics {
            LayeringSemantics::LowerLayerReadOnly => {
                flags.remove(OFlags::RDWR);
                flags.remove(OFlags::WRONLY);
                flags.insert(OFlags::RDONLY);
            }
            LayeringSemantics::LowerLayerWritableFiles => {
                assert!(!flags.contains(OFlags::CREAT));
                assert!(!flags.contains(OFlags::TRUNC));
            }
        }
        let lower_fd = if flags.contains(OFlags::WRONLY) {
            let mut wide = flags;
            wide.remove(OFlags::WRONLY);
            wide.insert(OFlags::RDWR);
            match self.lower.open(path.as_str(), wide, mode) {
                Ok(fd) => fd,
                Err(_) => self.lower.open(path.as_str(), flags, mode)?,
            }
        } else {
            self.lower.open(path.as_str(), flags, mode)?
        };
        let our_entry = Arc::new(EntryX::Lower { fd: lower_fd });
        let entry = {
            let mut root = self.root.write();
            if let Some(existing) = root.entries.get(&path) {
                let existing = Arc::clone(existing);
                drop(root);
                let EntryX::Lower { fd } = Arc::into_inner(our_entry)
                    .expect("our_entry was never shared, so this must be its sole owner")
                else {
                    unreachable!("our_entry was constructed as EntryX::Lower above")
                };
                self.lower.close(&fd).unwrap();
                existing
            } else {
                root.entries.insert(path.clone(), Arc::clone(&our_entry));
                our_entry
            }
        };
        let truncate_applies = original_flags.contains(OFlags::TRUNC)
            && matches!(self.ensure_lower_contains(&path), Ok(FileType::RegularFile))
            && !self.lower.services_own_writes(&path);
        let fd = self.line.descriptor_table_mut().insert(Descriptor {
            path,
            flags: original_flags,
            entry,
            position: 0.into(),
        });
        if truncate_applies {
            match self.truncate(&fd, 0, true) {
                Ok(()) | Err(TruncateError::IsTerminalDevice) => {}
                Err(e) => {
                    self.close(&fd).unwrap();
                    return Err(e.into());
                }
            }
        }
        Ok(fd)
    }

    fn close(&self, fd: &FileFd<Platform, Upper, Lower>) -> Result<(), CloseError> {
        let Some(removed_entry) = self.line.descriptor_table_mut().remove(fd) else {
            return Ok(());
        };
        let Descriptor {
            path,
            entry,
            flags: _,
            position: _,
        } = removed_entry.entry;
        match entry.as_ref() {
            EntryX::Upper { .. } | EntryX::Lower { .. } => {}
            EntryX::Tombstone => unreachable!(),
        }
        let RootDir {
            entries: root_entries,
        } = &mut *self.root.write();
        match *entry {
            EntryX::Tombstone => unreachable!(),
            EntryX::Upper { .. } => {
                assert_eq!(Arc::strong_count(&entry), 1);
                let EntryX::Upper { fd } = Arc::into_inner(entry).unwrap() else {
                    unreachable!()
                };
                self.upper.close(&fd)
            }
            EntryX::Lower { .. } => {
                let attached = root_entries
                    .get(&path)
                    .is_some_and(|root_entry| Arc::ptr_eq(root_entry, &entry));
                if !attached {
                    return match Arc::into_inner(entry) {
                        Some(EntryX::Lower { fd }) => self.lower.close(&fd),
                        Some(EntryX::Upper { .. } | EntryX::Tombstone) => unreachable!(),
                        None => Ok(()),
                    };
                }
                if Arc::strong_count(&entry) > 2 {
                    return Ok(());
                }
                match root_entries.get(&path).map(|root_entry| &**root_entry) {
                    Some(EntryX::Lower { .. }) => {}
                    Some(EntryX::Upper { .. } | EntryX::Tombstone) | None => {
                        match Arc::into_inner(entry) {
                            Some(EntryX::Upper { .. } | EntryX::Tombstone) => unreachable!(),
                            Some(EntryX::Lower { fd }) => {
                                return self.lower.close(&fd);
                            }
                            None => {
                                return Ok(());
                            }
                        }
                    }
                }
                let root_entry = root_entries.remove(&path).unwrap();
                assert!(Arc::ptr_eq(&entry, &root_entry));
                assert!(matches!(*root_entry, EntryX::Lower { .. }));
                drop(root_entry);
                let EntryX::Lower { fd, .. } = Arc::into_inner(entry).unwrap() else {
                    unreachable!()
                };
                self.lower.close(&fd)
            }
        }
    }

    fn read(
        &self,
        fd: &FileFd<Platform, Upper, Lower>,
        buf: &mut [u8],
        offset: Option<usize>,
    ) -> Result<usize, ReadError> {
        let (entry, this_position) = self
            .line
            .descriptor_table()
            .with_entry(fd, |descriptor| {
                let access_mode = descriptor.entry.flags & (OFlags::WRONLY | OFlags::RDWR);
                if access_mode == OFlags::WRONLY {
                    Err(ReadError::NotForReading)
                } else {
                    Ok((
                        Arc::clone(&descriptor.entry.entry),
                        descriptor.entry.position.load(SeqCst),
                    ))
                }
            })
            .ok_or(ReadError::ClosedFd)
            .flatten()?;
        let resolved_offset = match entry.as_ref() {
            EntryX::Upper { .. } => offset,
            EntryX::Lower { .. } => Some(offset.unwrap_or(this_position)),
            EntryX::Tombstone => unreachable!(),
        };
        let num_bytes = match entry.as_ref() {
            EntryX::Upper { fd } => self.upper.read(fd, buf, resolved_offset)?,
            EntryX::Lower { fd } => self.lower.read(fd, buf, resolved_offset)?,
            EntryX::Tombstone => unreachable!(),
        };
        if offset.is_none() {
            self.line
                .descriptor_table()
                .get_entry(fd)
                .ok_or(ReadError::ClosedFd)?
                .entry
                .position
                .fetch_add(num_bytes, SeqCst);
        }
        Ok(num_bytes)
    }

    fn write(
        &self,
        fd: &FileFd<Platform, Upper, Lower>,
        buf: &[u8],
        offset: Option<usize>,
    ) -> Result<usize, WriteError> {
        let (entry, path) = self
            .line
            .descriptor_table()
            .with_entry(fd, |descriptor| {
                if !descriptor.entry.flags.contains(OFlags::WRONLY)
                    && !descriptor.entry.flags.contains(OFlags::RDWR)
                {
                    Err(WriteError::NotForWriting)
                } else {
                    Ok((
                        Arc::clone(&descriptor.entry.entry),
                        descriptor.entry.path.clone(),
                    ))
                }
            })
            .ok_or(WriteError::ClosedFd)
            .flatten()?;
        match entry.as_ref() {
            EntryX::Upper { fd: upper_fd } => {
                let num_bytes = self.upper.write(upper_fd, buf, offset)?;
                self.line
                    .descriptor_table()
                    .get_entry(fd)
                    .unwrap()
                    .entry
                    .position
                    .fetch_add(num_bytes, SeqCst);
                return Ok(num_bytes);
            }
            EntryX::Lower { fd: lower_fd } => {
                match self.layering_semantics {
                    LayeringSemantics::LowerLayerReadOnly => {}
                    LayeringSemantics::LowerLayerWritableFiles => {
                        match self.lower.write(lower_fd, buf, offset) {
                            Ok(num_bytes) => {
                                if let Some(e) = self.line.descriptor_table().get_entry(fd) {
                                    e.entry.position.fetch_add(num_bytes, SeqCst);
                                }
                                return Ok(num_bytes);
                            }
                            Err(WriteError::NotForWriting)
                                if self.lower.services_own_writes(path.as_str()) =>
                            {
                                return Err(WriteError::NotForWriting);
                            }
                            Err(WriteError::NotForWriting) => {}
                            Err(e) => return Err(e),
                        }
                    }
                }
                match self.write_through_lower(path.as_str(), buf, offset) {
                    Ok(num_bytes) => {
                        if let Some(e) = self.line.descriptor_table().get_entry(fd) {
                            e.entry.position.fetch_add(num_bytes, SeqCst);
                        }
                        return Ok(num_bytes);
                    }
                    Err(WriteError::NotForWriting)
                        if self.lower.services_own_writes(path.as_str()) =>
                    {
                        return Err(WriteError::NotForWriting);
                    }
                    Err(WriteError::NotForWriting) => {}
                    Err(e) => return Err(e),
                }
                if !matches!(
                    self.ensure_lower_contains(path.as_str()),
                    Ok(FileType::RegularFile)
                ) {
                    return Err(WriteError::NotForWriting);
                }
            }
            EntryX::Tombstone => unreachable!(),
        }
        drop(entry);
        match self.migrate_file_up(&path, true) {
            Ok(()) => {}
            Err(MigrationError::NoReadPerms | MigrationError::Io) => return Err(WriteError::Io),
            Err(MigrationError::NotAFile) => {
                let Ok(lower_fd) = self
                    .lower
                    .open(path.as_str(), OFlags::WRONLY, Mode::empty())
                else {
                    return Err(WriteError::NotAFile);
                };
                let written = self.lower.write(&lower_fd, buf, offset);
                let _ = self.lower.close(&lower_fd);
                return written;
            }
            Err(MigrationError::PathError(_e)) => unreachable!(),
            Err(MigrationError::UpperCannotHoldPath) => return Err(WriteError::NotForWriting),
        }
        debug_assert!(matches!(
            *self
                .line
                .descriptor_table()
                .get_entry(fd)
                .unwrap()
                .entry
                .entry,
            EntryX::Upper { .. }
        ));
        self.write(fd, buf, offset)
    }

    fn seek(
        &self,
        fd: &FileFd<Platform, Upper, Lower>,
        offset: isize,
        whence: SeekWhence,
    ) -> Result<usize, SeekError> {
        let (entry, this_position) = self
            .line
            .descriptor_table()
            .with_entry(fd, |descriptor| {
                (
                    Arc::clone(&descriptor.entry.entry),
                    descriptor.entry.position.load(SeqCst),
                )
            })
            .ok_or(SeekError::ClosedFd)?;
        let position = match entry.as_ref() {
            EntryX::Upper { fd } => self.upper.seek(fd, offset, whence)?,
            EntryX::Lower { fd } => match whence {
                SeekWhence::RelativeToCurrentOffset => {
                    let absolute = this_position
                        .checked_add_signed(offset)
                        .ok_or(SeekError::InvalidOffset)?;
                    let absolute =
                        isize::try_from(absolute).map_err(|_| SeekError::InvalidOffset)?;
                    self.lower
                        .seek(fd, absolute, SeekWhence::RelativeToBeginning)?
                }
                SeekWhence::RelativeToBeginning | SeekWhence::RelativeToEnd => {
                    self.lower.seek(fd, offset, whence)?
                }
            },
            EntryX::Tombstone => unreachable!(),
        };
        if let Some(e) = self.line.descriptor_table().get_entry(fd) {
            e.entry.position.store(position, SeqCst);
        }
        Ok(position)
    }

    fn services_own_writes(&self, path: &str) -> bool {
        self.upper.services_own_writes(path) || self.lower.services_own_writes(path)
    }

    fn only_in_own_writable_layer(&self, path: &str) -> bool {
        self.upper.file_status(path).is_ok() && self.lower.file_status(path).is_err()
    }

    fn truncate(
        &self,
        fd: &FileFd<Platform, Upper, Lower>,
        length: usize,
        reset_offset: bool,
    ) -> Result<(), TruncateError> {
        let (flags, entry) = self
            .line
            .descriptor_table()
            .with_entry(fd, |descriptor| {
                (descriptor.entry.flags, Arc::clone(&descriptor.entry.entry))
            })
            .ok_or(TruncateError::ClosedFd)?;
        let layered_fd = fd;
        match entry.as_ref() {
            EntryX::Upper { fd } => self.upper.truncate(fd, length, reset_offset),
            EntryX::Lower { fd } => match self.layering_semantics {
                LayeringSemantics::LowerLayerWritableFiles => {
                    match self.lower.truncate(fd, length, reset_offset) {
                        Err(TruncateError::NotForWriting) => {
                            drop(entry);
                            let path = self
                                .line
                                .descriptor_table()
                                .with_entry(layered_fd, |descriptor| descriptor.entry.path.clone())
                                .ok_or(TruncateError::ClosedFd)?;
                            self.migrate_file_up(&path, false)
                                .map_err(|e| unreachable!("unexpected migration failure: {e}"))
                        }
                        other => other,
                    }
                }
                LayeringSemantics::LowerLayerReadOnly => {
                    if flags.contains(OFlags::WRONLY) || flags.contains(OFlags::RDWR) {
                        match self.lower.truncate(fd, length, reset_offset) {
                            Ok(()) | Err(TruncateError::ClosedFd) => unreachable!(),
                            Err(TruncateError::IsDirectory) => Err(TruncateError::IsDirectory),
                            Err(TruncateError::IsTerminalDevice) => {
                                Err(TruncateError::IsTerminalDevice)
                            }
                            Err(TruncateError::PathOnlyFd) => Err(TruncateError::PathOnlyFd),
                            Err(TruncateError::NotForWriting) => {
                                drop(entry);
                                let path = self
                                    .line
                                    .descriptor_table()
                                    .with_entry(layered_fd, |descriptor| {
                                        descriptor.entry.path.clone()
                                    })
                                    .ok_or(TruncateError::ClosedFd)?;
                                if self.lower.services_own_writes(path.as_str()) {
                                    return Err(TruncateError::NotForWriting);
                                }
                                match self.migrate_file_up(&path, false) {
                                    Ok(()) => Ok(()),
                                    Err(MigrationError::UpperCannotHoldPath) => {
                                        Err(TruncateError::NotForWriting)
                                    }
                                    Err(e) => {
                                        unreachable!("unexpected migration failure: {e}")
                                    }
                                }
                            }
                            Err(TruncateError::Io) => Err(TruncateError::Io),
                            Err(TruncateError::FileTooLarge) => Err(TruncateError::FileTooLarge),
                        }
                    } else {
                        self.lower.truncate(fd, length, reset_offset)
                    }
                }
            },
            EntryX::Tombstone => unreachable!(),
        }
    }

    fn chmod_fd(&self, fd: &FileFd<Platform, Upper, Lower>, mode: Mode) -> Result<(), ChmodError> {
        let entry = self
            .line
            .descriptor_table()
            .with_entry(fd, |descriptor| Arc::clone(&descriptor.entry.entry))
            .ok_or(ChmodError::Io)?;
        match entry.as_ref() {
            EntryX::Upper { fd } => self.upper.chmod_fd(fd, mode),
            EntryX::Lower { fd } => {
                let _ = fd;
                Err(ChmodError::Io)
            }
            EntryX::Tombstone => unreachable!(),
        }
    }

    fn open_flags(&self, fd: &FileFd<Platform, Upper, Lower>) -> Option<OFlags> {
        self.line.descriptor_table().with_entry(fd, |descriptor| {
            descriptor.entry.flags & OFlags::STATUS_FLAGS_MASK
        })
    }

    fn chmod(&self, path: impl crate::path::Arg, mode: Mode) -> Result<(), ChmodError> {
        let path = self.absolute_path(path)?;
        let mut migrated_up = false;
        loop {
            match self.upper.chmod(path.as_str(), mode) {
                Ok(()) => return Ok(()),
                Err(e) => match e {
                    ChmodError::NotTheOwner
                    | ChmodError::Io
                    | ChmodError::ReadOnlyFileSystem
                    | ChmodError::PathError(
                        PathError::ComponentNotADirectory
                        | PathError::InvalidPathname
                        | PathError::NoSearchPerms { .. }
                        | PathError::TooManySymlinkHops,
                    ) => {
                        return Err(e);
                    }
                    ChmodError::PathError(
                        PathError::NoSuchFileOrDirectory | PathError::MissingComponent,
                    ) => {
                        if migrated_up {
                            return Err(e);
                        }
                    }
                },
            }
            self.migrate_entry_up_for_metadata(&path)
                .map_err(ChmodError::from)?;
            migrated_up = true;
        }
    }

    fn chown(
        &self,
        path: impl crate::path::Arg,
        user: Option<u16>,
        group: Option<u16>,
    ) -> Result<(), ChownError> {
        let path = self.absolute_path(path)?;
        let mut migrated_up = false;
        loop {
            match self.upper.chown(path.as_str(), user, group) {
                Ok(()) => return Ok(()),
                Err(e) => match e {
                    ChownError::NotTheOwner
                    | ChownError::Io
                    | ChownError::ReadOnlyFileSystem
                    | ChownError::PathError(
                        PathError::ComponentNotADirectory
                        | PathError::InvalidPathname
                        | PathError::NoSearchPerms { .. }
                        | PathError::TooManySymlinkHops,
                    ) => {
                        return Err(e);
                    }
                    ChownError::PathError(
                        PathError::NoSuchFileOrDirectory | PathError::MissingComponent,
                    ) => {
                        if migrated_up {
                            return Err(e);
                        }
                    }
                },
            }
            self.migrate_entry_up_for_metadata(&path)
                .map_err(ChownError::from)?;
            migrated_up = true;
        }
    }

    fn set_times(
        &self,
        path: impl crate::path::Arg,
        atime: Option<super::Timestamp>,
        mtime: Option<super::Timestamp>,
    ) -> Result<(), SetTimesError> {
        let path = self.absolute_path(path)?;
        let mut migrated_up = false;
        loop {
            match self.upper.set_times(path.as_str(), atime, mtime) {
                Ok(()) => return Ok(()),
                Err(e) => match e {
                    SetTimesError::NotPermitted
                    | SetTimesError::Io
                    | SetTimesError::ReadOnlyFileSystem
                    | SetTimesError::PathError(
                        PathError::ComponentNotADirectory
                        | PathError::InvalidPathname
                        | PathError::NoSearchPerms { .. }
                        | PathError::TooManySymlinkHops,
                    ) => {
                        return Err(e);
                    }
                    SetTimesError::PathError(
                        PathError::NoSuchFileOrDirectory | PathError::MissingComponent,
                    ) => {
                        if migrated_up {
                            return Err(e);
                        }
                    }
                },
            }
            self.migrate_entry_up_for_metadata(&path)
                .map_err(SetTimesError::from)?;
            migrated_up = true;
        }
    }

    fn unlink(&self, path: impl crate::path::Arg) -> Result<(), UnlinkError> {
        let path = self.absolute_path(path)?;
        match self.upper.unlink(path.as_str()) {
            Ok(()) => {
                if self.ensure_lower_contains(&path).is_ok() {
                } else {
                    return Ok(());
                }
            }
            Err(e) => match e {
                UnlinkError::NoWritePerms
                | UnlinkError::Io
                | UnlinkError::IsADirectory
                | UnlinkError::ReadOnlyFileSystem
                | UnlinkError::PathError(
                    PathError::ComponentNotADirectory
                    | PathError::InvalidPathname
                    | PathError::NoSearchPerms { .. }
                    | PathError::TooManySymlinkHops,
                ) => {
                    return Err(e);
                }
                UnlinkError::PathError(
                    PathError::NoSuchFileOrDirectory | PathError::MissingComponent,
                ) => {
                    match self.ensure_lower_contains(&path).map_err(|e| match e {
                        FileStatusError::Io => UnlinkError::Io,
                        FileStatusError::PathError(p) => UnlinkError::PathError(p),
                        FileStatusError::ClosedFd => unreachable!(),
                    })? {
                        FileType::RegularFile
                        | FileType::Symlink
                        | FileType::Fifo
                        | FileType::CharacterDevice => {}
                        FileType::Directory => {
                            return Err(UnlinkError::IsADirectory);
                        }
                    }
                }
            },
        }
        self.root
            .write()
            .entries
            .insert(path, Arc::new(EntryX::Tombstone));
        Ok(())
    }

    fn rename(
        &self,
        from: impl crate::path::Arg,
        to: impl crate::path::Arg,
    ) -> Result<(), RenameError> {
        let from = self.absolute_path(from)?;
        let to = self.absolute_path(to)?;
        if self.ensure_lower_contains(&from).is_ok() {
            return Err(RenameError::CrossDevice);
        }
        match self.upper.rename(&from, &to) {
            Ok(()) => {}
            Err(RenameError::PathError(PathError::MissingComponent)) => {
                let dirname = to.rsplit_once('/').unwrap().0;
                if let Ok(FileType::Directory) = self.ensure_lower_contains(dirname) {
                    self.mkdir_migrating_ancestor_dirs(&to)
                        .map_err(|e| match e {
                            MkdirError::NoWritePerms => RenameError::NoWritePerms,
                            MkdirError::ReadOnlyFileSystem => RenameError::ReadOnlyFileSystem,
                            MkdirError::Io => RenameError::Io,
                            MkdirError::AlreadyExists => unreachable!(),
                            MkdirError::PathError(e) => RenameError::PathError(e),
                        })?;
                    self.upper.rename(&from, &to)?;
                } else {
                    return Err(RenameError::PathError(PathError::MissingComponent));
                }
            }
            Err(e) => return Err(e),
        }
        self.root.write().entries.remove(&to);
        Ok(())
    }

    fn link(
        &self,
        oldpath: impl crate::path::Arg,
        newpath: impl crate::path::Arg,
    ) -> Result<(), LinkError> {
        let oldpath = self.absolute_path(oldpath)?;
        let newpath = self.absolute_path(newpath)?;
        if self.upper.file_status(oldpath.as_str()).is_err()
            && self.ensure_lower_contains(&oldpath).is_ok()
        {
            self.migrate_file_up(&oldpath, true).map_err(|e| match e {
                MigrationError::NotAFile => LinkError::IsADirectory,
                MigrationError::NoReadPerms => LinkError::NoWritePerms,
                MigrationError::Io => LinkError::Io,
                MigrationError::PathError(p) => LinkError::PathError(p),
                MigrationError::UpperCannotHoldPath => LinkError::CrossDevice,
            })?;
        }
        if self.file_status(newpath.as_str()).is_ok() {
            return Err(LinkError::AlreadyExists);
        }
        match self.upper.link(&oldpath, newpath.as_str()) {
            Ok(()) => Ok(()),
            Err(LinkError::PathError(PathError::MissingComponent)) => {
                let dirname = newpath.rsplit_once('/').unwrap().0;
                if let Ok(FileType::Directory) = self.ensure_lower_contains(dirname) {
                    self.mkdir_migrating_ancestor_dirs(&newpath)
                        .map_err(|e| match e {
                            MkdirError::NoWritePerms => LinkError::NoWritePerms,
                            MkdirError::ReadOnlyFileSystem => LinkError::ReadOnlyFileSystem,
                            MkdirError::Io => LinkError::Io,
                            MkdirError::AlreadyExists => unreachable!(),
                            MkdirError::PathError(e) => LinkError::PathError(e),
                        })?;
                    self.upper.link(oldpath, newpath)
                } else {
                    Err(LinkError::PathError(PathError::MissingComponent))
                }
            }
            Err(e) => Err(e),
        }
    }

    fn make_fifo(&self, path: impl crate::path::Arg, mode: Mode) -> Result<(), MkdirError> {
        let path = self.absolute_path(path)?;
        if self.file_status(path.as_str()).is_ok() {
            return Err(MkdirError::AlreadyExists);
        }
        match self.upper.make_fifo(path.as_str(), mode) {
            Ok(()) => Ok(()),
            Err(MkdirError::PathError(PathError::MissingComponent)) => {
                let dirname = path.rsplit_once('/').unwrap().0;
                if let Ok(FileType::Directory) = self.ensure_lower_contains(dirname) {
                    self.mkdir_migrating_ancestor_dirs(&path)?;
                    self.upper.make_fifo(path.as_str(), mode)
                } else {
                    Err(MkdirError::PathError(PathError::MissingComponent))
                }
            }
            Err(e) => Err(e),
        }
    }

    fn symlink(
        &self,
        target: impl crate::path::Arg,
        linkpath: impl crate::path::Arg,
    ) -> Result<(), SymlinkError> {
        let linkpath = self.absolute_path(linkpath)?;
        if self.file_status(linkpath.as_str()).is_ok() {
            return Err(SymlinkError::AlreadyExists);
        }
        match self.upper.symlink(&target, linkpath.as_str()) {
            Ok(()) => Ok(()),
            Err(SymlinkError::PathError(PathError::MissingComponent)) => {
                let dirname = linkpath.rsplit_once('/').unwrap().0;
                if let Ok(FileType::Directory) = self.ensure_lower_contains(dirname) {
                    self.mkdir_migrating_ancestor_dirs(&linkpath)
                        .map_err(|e| match e {
                            MkdirError::NoWritePerms => SymlinkError::NoWritePerms,
                            MkdirError::ReadOnlyFileSystem => SymlinkError::ReadOnlyFileSystem,
                            MkdirError::Io => SymlinkError::Io,
                            MkdirError::AlreadyExists => unreachable!(),
                            MkdirError::PathError(e) => SymlinkError::PathError(e),
                        })?;
                    self.upper.symlink(target, linkpath)
                } else {
                    Err(SymlinkError::PathError(PathError::MissingComponent))
                }
            }
            Err(e) => Err(e),
        }
    }

    fn read_link(&self, path: impl crate::path::Arg) -> Result<String, ReadLinkError> {
        let path = self.absolute_path(path)?;
        match self.upper.read_link(path.as_str()) {
            Ok(target) => Ok(target),
            Err(e) => match e {
                ReadLinkError::NotASymlink | ReadLinkError::Io => Err(e),
                ReadLinkError::PathError(
                    PathError::ComponentNotADirectory
                    | PathError::InvalidPathname
                    | PathError::NoSearchPerms { .. }
                    | PathError::TooManySymlinkHops,
                ) => Err(e),
                ReadLinkError::PathError(
                    PathError::NoSuchFileOrDirectory | PathError::MissingComponent,
                ) => self.lower.read_link(path),
            },
        }
    }

    fn mkdir(&self, path: impl crate::path::Arg, mode: Mode) -> Result<(), MkdirError> {
        let path = self.absolute_path(path)?;
        match self.upper.mkdir(path.as_str(), mode) {
            Ok(()) => {
                if self.ensure_lower_contains(&path).is_ok() {
                    return Err(MkdirError::AlreadyExists);
                }
                return Ok(());
            }
            Err(e) => match e {
                MkdirError::NoWritePerms
                | MkdirError::Io
                | MkdirError::AlreadyExists
                | MkdirError::ReadOnlyFileSystem
                | MkdirError::PathError(
                    PathError::ComponentNotADirectory
                    | PathError::InvalidPathname
                    | PathError::NoSearchPerms { .. }
                    | PathError::TooManySymlinkHops,
                ) => {
                    return Err(e);
                }
                MkdirError::PathError(PathError::NoSuchFileOrDirectory) => {
                    unreachable!()
                }
                MkdirError::PathError(PathError::MissingComponent) => {}
            },
        }
        self.mkdir_migrating_ancestor_dirs(&path)?;
        self.upper.mkdir(path, mode)
    }

    fn rmdir(&self, path: impl crate::path::Arg) -> Result<(), RmdirError> {
        let path = self.absolute_path(path)?;

        if path == "/" {
            return Err(RmdirError::Busy);
        }

        let dir_fd = match self.open(
            path.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(e) => match e {
                OpenError::PathError(PathError::ComponentNotADirectory) => {
                    return Err(RmdirError::NotADirectory);
                }
                OpenError::PathError(pe) => return Err(pe.into()),
                OpenError::AccessNotAllowed => todo!(),
                OpenError::Io => return Err(RmdirError::Io),
                OpenError::ReadOnlyFileSystem => {
                    return Err(RmdirError::ReadOnlyFileSystem);
                }
                OpenError::NoWritePerms
                | OpenError::AlreadyExists
                | OpenError::TruncateError(_) => {
                    unreachable!()
                }
            },
        };
        let entries = match self.read_dir(&dir_fd) {
            Ok(entries) => entries,
            Err(
                ReadDirError::ClosedFd | ReadDirError::NotADirectory | ReadDirError::PathOnlyFd,
            ) => {
                unreachable!()
            }
            Err(ReadDirError::Io) => return Err(RmdirError::Io),
        };
        self.close(&dir_fd).expect("close dir fd failed");
        if entries.len() > 2 {
            return Err(RmdirError::NotEmpty);
        }

        if let Err(e) = self.upper.rmdir(path.as_str()) {
            match e {
                RmdirError::PathError(
                    PathError::NoSuchFileOrDirectory | PathError::MissingComponent,
                ) => {}
                RmdirError::NotEmpty
                | RmdirError::NotADirectory
                | RmdirError::ReadOnlyFileSystem
                | RmdirError::PathError(
                    PathError::ComponentNotADirectory | PathError::InvalidPathname,
                ) => unreachable!(),
                RmdirError::Busy
                | RmdirError::NoWritePerms
                | RmdirError::Io
                | RmdirError::PathError(
                    PathError::NoSearchPerms { .. } | PathError::TooManySymlinkHops,
                ) => return Err(e),
            }
        }

        if let LayeringSemantics::LowerLayerReadOnly = self.layering_semantics {
            self.root
                .write()
                .entries
                .insert(path, Arc::new(EntryX::Tombstone));
        } else {
            if let Err(e) = self.lower.rmdir(path.as_str()) {
                match e {
                    RmdirError::PathError(
                        PathError::NoSuchFileOrDirectory | PathError::MissingComponent,
                    ) => {}
                    RmdirError::NotEmpty
                    | RmdirError::NotADirectory
                    | RmdirError::ReadOnlyFileSystem
                    | RmdirError::PathError(
                        PathError::ComponentNotADirectory | PathError::InvalidPathname,
                    ) => unreachable!(),
                    RmdirError::Busy
                    | RmdirError::NoWritePerms
                    | RmdirError::Io
                    | RmdirError::PathError(
                        PathError::NoSearchPerms { .. } | PathError::TooManySymlinkHops,
                    ) => return Err(e),
                }
            }
        }
        Ok(())
    }

    fn read_dir(&self, fd: &FileFd<Platform, Upper, Lower>) -> Result<Vec<DirEntry>, ReadDirError> {
        let (entry, path) = self
            .line
            .descriptor_table()
            .with_entry(fd, |descriptor| {
                (
                    Arc::clone(&descriptor.entry.entry),
                    descriptor.entry.path.clone(),
                )
            })
            .ok_or(ReadDirError::ClosedFd)?;

        let mut entries = match entry.as_ref() {
            EntryX::Upper { fd } => {
                let mut upper_entries = self.upper.read_dir(fd)?;

                if let Ok(lower_fd) = self
                    .lower
                    .open(path.as_str(), OFlags::RDONLY, Mode::empty())
                {
                    if let Ok(lower_entries) = self.lower.read_dir(&lower_fd) {
                        let upper_names: HashSet<String> =
                            upper_entries.iter().map(|e| e.name.clone()).collect();

                        for lower_entry in lower_entries {
                            if !upper_names.contains(&lower_entry.name) {
                                upper_entries.push(lower_entry);
                            }
                        }
                    }
                    let _ = self.lower.close(&lower_fd);
                }

                upper_entries
            }
            EntryX::Lower { fd } => self.lower.read_dir(fd)?,
            EntryX::Tombstone => unreachable!(),
        };

        for e in &mut entries {
            if let Some(ni) = e.ino_info.take() {
                e.ino_info = Some(self.get_layered_nodeinfo(ni));
            }
        }
        Ok(entries)
    }

    fn file_status(&self, path: impl crate::path::Arg) -> Result<FileStatus, FileStatusError> {
        let path = self.absolute_path(path)?;
        if let Some(entry) = self.root.read().entries.get(&path) {
            let FileStatus {
                nlink,
                file_type,
                mode,
                size,
                owner,
                node_info,
                blksize,
                atime,
                mtime,
            } = match entry.as_ref() {
                EntryX::Upper { fd } => self.upper.fd_file_status(fd)?,
                EntryX::Lower { fd } => self.lower.fd_file_status(fd)?,
                EntryX::Tombstone => {
                    return Err(PathError::NoSuchFileOrDirectory)?;
                }
            };
            return Ok(FileStatus {
                nlink,
                file_type,
                mode,
                size,
                owner,
                node_info: self.get_layered_nodeinfo(node_info),
                blksize,
                atime,
                mtime,
            });
        }
        match self.upper.file_status(&*path) {
            Ok(FileStatus {
                nlink,
                file_type,
                mode,
                size,
                owner,
                node_info,
                blksize,
                atime,
                mtime,
            }) => {
                return Ok(FileStatus {
                    nlink,
                    file_type,
                    mode,
                    size,
                    owner,
                    node_info: self.get_layered_nodeinfo(node_info),
                    blksize,
                    atime,
                    mtime,
                });
            }
            Err(e) => match e {
                FileStatusError::PathError(
                    PathError::ComponentNotADirectory
                    | PathError::InvalidPathname
                    | PathError::NoSearchPerms { .. }
                    | PathError::TooManySymlinkHops,
                ) => {
                    return Err(e);
                }
                FileStatusError::Io => return Err(e),
                FileStatusError::PathError(
                    PathError::NoSuchFileOrDirectory | PathError::MissingComponent,
                ) => {}
                FileStatusError::ClosedFd => unreachable!(),
            },
        }
        if let Some(resolved) = self.resolve_symlink_chain(&path)? {
            return self.file_status(resolved);
        }
        let FileStatus {
            nlink,
            file_type,
            mode,
            size,
            owner,
            node_info,
            blksize,
            atime,
            mtime,
        } = self.lower.file_status(path)?;
        Ok(FileStatus {
            nlink,
            file_type,
            mode,
            size,
            owner,
            node_info: self.get_layered_nodeinfo(node_info),
            blksize,
            atime,
            mtime,
        })
    }

    fn symlink_metadata(&self, path: impl crate::path::Arg) -> Result<FileStatus, FileStatusError> {
        let path = self.absolute_path(path)?;
        if let Some(entry) = self.root.read().entries.get(&path) {
            let FileStatus {
                nlink,
                file_type,
                mode,
                size,
                owner,
                node_info,
                blksize,
                atime,
                mtime,
            } = match entry.as_ref() {
                EntryX::Upper { fd } => self.upper.fd_file_status(fd)?,
                EntryX::Lower { fd } => self.lower.fd_file_status(fd)?,
                EntryX::Tombstone => {
                    return Err(PathError::NoSuchFileOrDirectory)?;
                }
            };
            return Ok(FileStatus {
                nlink,
                file_type,
                mode,
                size,
                owner,
                node_info: self.get_layered_nodeinfo(node_info),
                blksize,
                atime,
                mtime,
            });
        }
        match self.upper.symlink_metadata(&*path) {
            Ok(FileStatus {
                nlink,
                file_type,
                mode,
                size,
                owner,
                node_info,
                blksize,
                atime,
                mtime,
            }) => {
                return Ok(FileStatus {
                    nlink,
                    file_type,
                    mode,
                    size,
                    owner,
                    node_info: self.get_layered_nodeinfo(node_info),
                    blksize,
                    atime,
                    mtime,
                });
            }
            Err(e) => match e {
                FileStatusError::PathError(
                    PathError::ComponentNotADirectory
                    | PathError::InvalidPathname
                    | PathError::NoSearchPerms { .. }
                    | PathError::TooManySymlinkHops,
                ) => {
                    return Err(e);
                }
                FileStatusError::Io => return Err(e),
                FileStatusError::PathError(
                    PathError::NoSuchFileOrDirectory | PathError::MissingComponent,
                ) => {}
                FileStatusError::ClosedFd => unreachable!(),
            },
        }
        let FileStatus {
            nlink,
            file_type,
            mode,
            size,
            owner,
            node_info,
            blksize,
            atime,
            mtime,
        } = self.lower.symlink_metadata(path)?;
        Ok(FileStatus {
            nlink,
            file_type,
            mode,
            size,
            owner,
            node_info: self.get_layered_nodeinfo(node_info),
            blksize,
            atime,
            mtime,
        })
    }

    fn fd_file_status(
        &self,
        fd: &FileFd<Platform, Upper, Lower>,
    ) -> Result<FileStatus, FileStatusError> {
        let entry = self
            .line
            .descriptor_table()
            .with_entry(fd, |descriptor| Arc::clone(&descriptor.entry.entry))
            .ok_or(FileStatusError::ClosedFd)?;
        let FileStatus {
            nlink,
            file_type,
            mode,
            size,
            owner,
            node_info,
            blksize,
            atime,
            mtime,
        } = match entry.as_ref() {
            EntryX::Upper { fd } => self.upper.fd_file_status(fd)?,
            EntryX::Lower { fd } => self.lower.fd_file_status(fd)?,
            EntryX::Tombstone => unreachable!(),
        };
        Ok(FileStatus {
            nlink,
            file_type,
            mode,
            size,
            owner,
            node_info: self.get_layered_nodeinfo(node_info),
            blksize,
            atime,
            mtime,
        })
    }

    fn get_static_backing_data(
        &self,
        fd: &FileFd<Platform, Upper, Lower>,
    ) -> Option<&'static [u8]> {
        let entry = self
            .line
            .descriptor_table()
            .with_entry(fd, |descriptor| Arc::clone(&descriptor.entry.entry))?;
        match entry.as_ref() {
            EntryX::Upper { fd } => self.upper.get_static_backing_data(fd),
            EntryX::Lower { fd } => self.lower.get_static_backing_data(fd),
            EntryX::Tombstone => unreachable!(),
        }
    }
}

struct Descriptor<Upper: super::FileSystem + 'static, Lower: super::FileSystem + 'static> {
    path: String,
    flags: OFlags,
    entry: Entry<Upper, Lower>,
    position: AtomicUsize,
}

struct RootDir<Upper: super::FileSystem + 'static, Lower: super::FileSystem + 'static> {
    entries: HashMap<String, Entry<Upper, Lower>>,
}

impl<Upper: super::FileSystem, Lower: super::FileSystem> RootDir<Upper, Lower> {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }
}

type Entry<Upper, Lower> = Arc<EntryX<Upper, Lower>>;

enum EntryX<Upper: super::FileSystem + 'static, Lower: super::FileSystem + 'static> {
    Upper { fd: TypedFd<Upper> },
    Lower { fd: TypedFd<Lower> },
    Tombstone,
}

impl<Upper: super::FileSystem + 'static, Lower: super::FileSystem + 'static> core::fmt::Debug
    for EntryX<Upper, Lower>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Upper { fd: _ } => f.debug_struct("Upper").finish_non_exhaustive(),
            Self::Lower { fd: _ } => f.debug_struct("Lower").finish_non_exhaustive(),
            Self::Tombstone => write!(f, "Tombstone"),
        }
    }
}

crate::fd::enable_fds_for_subsystem! {
    @Platform: { sync::RawSyncPrimitivesProvider }, Upper: { super::FileSystem + 'static }, Lower: { super::FileSystem + 'static };
    FileSystem<Platform, Upper, Lower>;
    @Upper: { super::FileSystem + 'static }, Lower: { super::FileSystem + 'static };
    Descriptor<Upper, Lower>;
    -> FileFd<Platform, Upper, Lower>;
}
