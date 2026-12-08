// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! An in-memory file system, not backed by any physical device.

use alloc::borrow::ToOwned;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use hashbrown::HashMap;

use crate::Line;
use crate::path::Arg;
use crate::sync;

use super::errors::{
    ChmodError, ChownError, CloseError, FileStatusError, LinkError, MkdirError, OpenError,
    PathError, ReadDirError, ReadError, ReadLinkError, RenameError, RmdirError, SeekError,
    SetTimesError, SymlinkError, TruncateError, UnlinkError, WriteError,
};
use super::{DirEntry, FileStatus, FileType, Mode, NodeInfo, SeekWhence, UserInfo};

/// Just a random constant that is distinct from other file systems. In this case, it is
/// `b'IMem'.hex()`.
const DEVICE_ID: usize = 0x494d656d;

/// Block size for file system I/O operations
// TODO(jayb): Determine appropriate block size
const BLOCK_SIZE: usize = 0;

/// A backing implementation for [`FileSystem`](super::FileSystem) storing all files in-memory.
///
/// # Warning
///
/// This has no physical backing store, thus any files in memory are erased as soon as this object
/// is dropped.
pub struct FileSystem<Platform: sync::RawSyncPrimitivesProvider> {
    line: Line<Platform>,
    // TODO: Possibly support a single-threaded variant that doesn't have the cost of requiring a
    // sync-primitives platform, as well as cost of mutexes and such?
    root: sync::RwLock<Platform, RootDir<Platform>>,
    current_user: UserInfo,
    identity_forced: bool,
    // cwd invariant: always ends with a `/`
    current_working_dir: String,
    // a source of freshness for providing unique IDs
    unique_id_freshness: core::sync::atomic::AtomicUsize,
}

impl<Platform: sync::RawSyncPrimitivesProvider> FileSystem<Platform> {
    /// Construct a new `FileSystem` instance
    ///
    /// This function is expected to only be invoked once per platform, as an initialiation step,
    /// and the created `FileSystem` handle is expected to be shared across all usage over the
    /// system.
    #[must_use]
    pub fn new(line: &Line<Platform>) -> Self {
        let line = line.clone();
        let root = sync::RwLock::new(RootDir::new());
        Self {
            line,
            root,
            current_user: UserInfo {
                user: 1000,
                group: 1000,
            },
            identity_forced: false,
            current_working_dir: "/".into(),
            unique_id_freshness: 1.into(), // the root dir gets unique ID of 0
        }
    }

    /// The identity permission checks act as: this file system's own user while forced
    /// (`with_root_privileges`), else the shim's per-thread/per-process one when set, else the
    /// process-wide effective identity, else the file system's own default user.
    fn acting_user(&self) -> UserInfo {
        if self.identity_forced {
            return self.current_user;
        }
        super::ident::get()
            .or_else(super::effective_identity)
            .unwrap_or(self.current_user)
    }

    /// Permanently change the fixed uid/gid used for every subsequent permission check against
    /// this file system -- the single set of credentials the whole sandboxed guest runs as.
    /// Unlike [`FileSystem::with_root_privileges`] the change outlives any closure; an OCI rootfs
    /// root-owned at `0755` needs root here to be writable: gm mut-1789043702913.
    pub fn set_default_user(&mut self, user: u16, group: u16) {
        self.current_user = UserInfo { user, group };
    }

    /// Execute `f` with superuser/root privileges.
    ///
    /// This function primarily exists to initialize files. Most regular interaction with the file
    /// system should be done without this function.
    pub fn with_root_privileges<F>(&mut self, f: F)
    where
        F: FnOnce(&mut Self),
    {
        let original_user = core::mem::replace(&mut self.current_user, UserInfo::ROOT);
        self.identity_forced = true;
        f(self);
        self.identity_forced = false;
        let root_again = core::mem::replace(&mut self.current_user, original_user);
        if root_again.user != UserInfo::ROOT.user || root_again.group != UserInfo::ROOT.group {
            unreachable!()
        }
    }

    /// Initialize an empty file with `data`, borrowed rather than copied.
    /// Held clone-on-write: reads and `mmap` (via `get_static_backing_data`) borrow it directly;
    /// the first write clones the whole buffer -- hence read-heavy files, not write-heavy ones.
    /// See gm mutable mut-1789043709443.
    ///
    /// # Panics
    ///
    /// Panics if used on
    /// - a closed FD
    /// - a non-file FD
    /// - a file that already contains data
    pub fn initialize_primarily_read_heavy_file(
        &mut self,
        fd: &FileFd<Platform>,
        data: alloc::borrow::Cow<'static, [u8]>,
    ) {
        let descriptor_table = self.line.descriptor_table();
        let Descriptor::File {
            file,
            read_allowed: _,
            write_allowed: _,
            position: _,
            append_mode: _,
        } = &mut descriptor_table.get_entry_mut(fd).unwrap().entry
        else {
            panic!("must only be used on files, not directories")
        };
        let mut file = file.write();
        assert!(
            file.data.is_empty(),
            "must only be used on empty files during initialization"
        );
        file.data = data;
    }

    /// Execute `f` as a specific user (for testing purposes).
    #[cfg(test)]
    pub fn with_user<F>(&mut self, user: u16, group: u16, f: F)
    where
        F: FnOnce(&mut Self),
    {
        let test_user = UserInfo { user, group };
        let original_user = core::mem::replace(&mut self.current_user, test_user);
        f(self);
        let test_user_again = core::mem::replace(&mut self.current_user, original_user);
        if test_user_again.user != test_user.user || test_user_again.group != test_user.group {
            unreachable!()
        }
    }

    /// (Private) Provide a fresh unique ID
    fn fresh_id(&self) -> usize {
        let res = self
            .unique_id_freshness
            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        assert_ne!(
            res,
            usize::MAX,
            "we never expect to hit this, but if we do, someone has made way too many files in this session"
        );
        res
    }
}

impl<Platform: sync::RawSyncPrimitivesProvider> super::private::Sealed for FileSystem<Platform> {}

/// Maximum number of final-component symlink hops [`FileSystem::resolve_final_symlinks`] will
/// transparently follow before giving up with `ELOOP`-equivalent behavior. Intentionally a small,
/// fixed bound, distinct from the 40-hop bound `RootDir::parent_and_entry` applies to intermediate
/// components.
const MAX_SYMLINK_HOPS: u32 = 8;

impl<Platform: sync::RawSyncPrimitivesProvider> FileSystem<Platform> {
    // Gives the absolute path for `path`, resolving any `.` or `..`s, and making sure to account
    // for any relative paths from current working directory.
    //
    // Note: does NOT account for symlinks.
    fn absolute_path(&self, path: impl crate::path::Arg) -> Result<String, PathError> {
        assert!(self.current_working_dir.ends_with('/'));
        let path = path.as_rust_str()?;
        if path.starts_with('/') {
            Ok(path.normalized()?)
        } else {
            Ok((self.current_working_dir.clone() + path.as_rust_str()?).normalized()?)
        }
    }

    /// Given an already-normalized absolute `path`, transparently follow the *final path
    /// component* if it names a symlink, repeatedly, up to [`MAX_SYMLINK_HOPS`] times.
    ///
    /// Intermediate components are handled by `RootDir::parent_and_entry`, which this calls and
    /// which follows them itself under its own 40-hop bound.
    ///
    /// A relative symlink target is resolved relative to the directory containing the symlink
    /// itself (matching Linux semantics). Returns `Ok(resolved_path)` where `resolved_path` is
    /// either `path` unchanged (not a symlink) or the final target path after following all hops.
    /// Returns [`PathError::TooManySymlinkHops`] (`ELOOP`) if more than [`MAX_SYMLINK_HOPS`] hops
    /// would be required. See gm mutable mut-1789043729871.
    fn resolve_final_symlinks(&self, path: String) -> Result<String, PathError> {
        let mut current = path;
        for _ in 0..MAX_SYMLINK_HOPS {
            let root = self.root.read();
            let (_, entry) = root.parent_and_entry(&current, self.acting_user())?;
            let Some(Entry::Symlink(symlink)) = entry else {
                return Ok(current);
            };
            let target = symlink.read().target.clone();
            drop(root);
            current = if target.starts_with('/') {
                target.normalized()?
            } else {
                let dir = current.rsplit_once('/').map_or("", |(dir, _)| dir);
                alloc::format!("{dir}/{target}").normalized()?
            };
        }
        Err(PathError::TooManySymlinkHops)
    }
}

/// Apply an optional new atime/mtime to `perms`, matching Linux's `utimensat` permission rule:
/// the caller needs either ownership (or root) or write permission on the file to change its
/// timestamps.
fn apply_times(
    perms: &mut Permissions,
    current_user: UserInfo,
    atime: Option<super::Timestamp>,
    mtime: Option<super::Timestamp>,
) -> Result<(), SetTimesError> {
    if !(current_user.user == 0
        || current_user.user == perms.userinfo.user
        || current_user.can_write(perms))
    {
        return Err(SetTimesError::NotPermitted);
    }
    if let Some(atime) = atime {
        perms.atime = atime;
    }
    if let Some(mtime) = mtime {
        perms.mtime = mtime;
    }
    Ok(())
}

impl<Platform: sync::RawSyncPrimitivesProvider> super::FileSystem for FileSystem<Platform> {
    fn open(
        &self,
        path: impl crate::path::Arg,
        mut flags: super::OFlags,
        mode: super::Mode,
    ) -> Result<FileFd<Platform>, OpenError> {
        use super::OFlags;
        let currently_supported_oflags: OFlags = OFlags::CREAT
            | OFlags::RDONLY
            | OFlags::WRONLY
            | OFlags::RDWR
            | OFlags::TRUNC
            | OFlags::NOCTTY
            | OFlags::EXCL
            | OFlags::DIRECTORY
            | OFlags::NONBLOCK
            | OFlags::LARGEFILE
            | OFlags::NOFOLLOW
            | OFlags::APPEND
            // Accepted and ignored: hints that say HOW to do the I/O, never WHAT to open, so none
            // of them changes what `open` returns or what the caller may then do. `NOATIME` (no
            // atime is kept here to suppress), `DSYNC`/`SYNC` (nothing here can lose a write),
            // `DIRECT` (no page cache exists), `ASYNC` (`SIGIO` belongs to the fd layer above),
            // `CLOEXEC` (a descriptor-table property the shim applies). gm mut-1789044616577.
            | OFlags::NOATIME
            | OFlags::DSYNC
            | OFlags::SYNC
            | OFlags::DIRECT
            | OFlags::ASYNC
            | OFlags::CLOEXEC
            | OFlags::PATH;
        // An unlisted flag is reported, never fatal: this was `unimplemented!("{flags:?}")`, which
        // panicked the HOST and with it every other guest in the runner. `EINVAL` is what Linux
        // reports for a flag combination it will not honour. See gm mutable mut-1789044062368.
        if flags.intersects(currently_supported_oflags.complement()) {
            line_util_log::warn!(flags:? = flags; "open: unsupported open flag(s)");
            return Err(OpenError::PathError(PathError::InvalidPathname));
        }
        let path_only = flags.contains(OFlags::PATH);
        let path = self.absolute_path(path)?;
        // `O_CREAT` must create/replace exactly the named path, never what a stale symlink points
        // at, and `O_NOFOLLOW` asks for the link itself. See gm mutable mut-1789044063125.
        let path = if flags.contains(OFlags::NOFOLLOW) || flags.contains(OFlags::CREAT) {
            path
        } else {
            self.resolve_final_symlinks(path)?
        };
        let (entry, created) = if flags.contains(OFlags::CREAT) {
            let mut root = self.root.write();
            let path = root.resolved_path(&path, self.acting_user())?;
            let (parent, entry) = root.parent_and_entry(&path, self.acting_user())?;
            if let Some(entry) = entry {
                if flags.contains(OFlags::EXCL) {
                    return Err(OpenError::AlreadyExists);
                }
                (entry, false)
            } else {
                let Some((_, parent)) = parent else {
                    // Only `/` does not have a parent; any other scenario (e.g., missing ancestor)
                    // is handled already by a `PathError`. If `/` was passed, then it would have
                    // gotten `Some(entry)` out already. Thus, this is unreachable.
                    unreachable!()
                };
                let mut parent = parent.write();
                if !self.acting_user().can_write(&parent.perms) {
                    return Err(OpenError::NoWritePerms);
                }
                // When both O_CREAT and O_DIRECTORY are specified in flags and the
                // file specified by pathname does not exist, open() will create a
                // regular file (i.e., O_DIRECTORY is ignored).
                flags.remove(OFlags::DIRECTORY);
                parent.perms.mtime = super::clock::now();
                let old = parent.children.insert(
                    path.components().unwrap().last().unwrap().into(),
                    FileType::RegularFile,
                );
                assert!(old.is_none());
                let entry = Entry::File(Arc::new(sync::RwLock::new(FileX {
                    perms: Permissions {
                        mode,
                        userinfo: self.acting_user(),
                        atime: super::clock::now(),
                        mtime: super::clock::now(),
                    },
                    data: Vec::new().into(),
                    unique_id: self.fresh_id(),
                    nlink: 1,
                    is_fifo: false,
                })));
                let old = root.entries.insert(path, entry.clone());
                assert!(old.is_none());
                (entry, true)
            }
        } else {
            let root = self.root.read();
            let (_, entry) = root.parent_and_entry(&path, self.acting_user())?;
            let Some(entry) = entry else {
                return Err(PathError::NoSuchFileOrDirectory)?;
            };
            (entry, false)
        };
        let access_mode = flags & (OFlags::WRONLY | OFlags::RDWR);
        // `O_PATH` must grant neither read nor write however `access_mode` computes (alone it
        // leaves `access_mode` at `O_RDONLY`, indistinguishable from a real read-only open), and
        // skips the permission check: a real `O_PATH` open needs only the path to resolve.
        // See gm mutable mut-1789044063125.
        let read_allowed = if path_only {
            false
        } else if access_mode == OFlags::RDONLY || access_mode == OFlags::RDWR {
            if !created && !self.acting_user().can_read(&entry.perms()) {
                return Err(OpenError::AccessNotAllowed);
            }
            true
        } else {
            false
        };
        let write_allowed = if path_only {
            false
        } else if access_mode == OFlags::WRONLY || access_mode == OFlags::RDWR {
            if !created && !self.acting_user().can_write(&entry.perms()) {
                return Err(OpenError::AccessNotAllowed);
            }
            true
        } else {
            false
        };
        let append_mode = flags.contains(OFlags::APPEND);
        let fd = match entry {
            Entry::File(file) => {
                if flags.contains(OFlags::DIRECTORY) {
                    return Err(OpenError::PathError(PathError::ComponentNotADirectory));
                }
                self.line.descriptor_table_mut().insert(Descriptor::File {
                    file: file.clone(),
                    read_allowed,
                    write_allowed,
                    position: 0,
                    append_mode,
                })
            }
            Entry::Dir(dir) => self
                .line
                .descriptor_table_mut()
                .insert(Descriptor::Dir { dir: dir.clone() }),
            Entry::Symlink(_) => {
                // Only reachable when the caller passed `O_NOFOLLOW` (symlink-following was
                // skipped above) and the final path component is in fact a symlink -- matches
                // Linux's `open(O_NOFOLLOW)` on a symlink, which fails with `ELOOP`.
                return Err(OpenError::PathError(PathError::TooManySymlinkHops));
            }
        };
        if flags.contains(OFlags::TRUNC) {
            match self.truncate(&fd, 0, true) {
                Ok(()) => {}
                Err(e) => {
                    self.close(&fd).unwrap();
                    return Err(e.into());
                }
            }
        }
        Ok(fd)
    }

    fn close(&self, fd: &FileFd<Platform>) -> Result<(), CloseError> {
        self.line.descriptor_table_mut().remove(fd);
        Ok(())
    }

    fn read(
        &self,
        fd: &FileFd<Platform>,
        buf: &mut [u8],
        mut offset: Option<usize>,
    ) -> Result<usize, ReadError> {
        let descriptor_table = self.line.descriptor_table();
        let Descriptor::File {
            file,
            read_allowed,
            write_allowed: _,
            position,
            append_mode: _,
        } = &mut descriptor_table
            .get_entry_mut(fd)
            .ok_or(ReadError::ClosedFd)?
            .entry
        else {
            return Err(ReadError::NotAFile);
        };
        if !*read_allowed {
            return Err(ReadError::NotForReading);
        }
        let position = offset.as_mut().unwrap_or(position);
        let file = file.read();
        let start = (*position).min(file.data.len());
        let end = position
            .checked_add(buf.len())
            .unwrap()
            .min(file.data.len());
        debug_assert!(start <= end);
        let retlen = end - start;
        buf[..retlen].copy_from_slice(&file.data[start..end]);
        // Advance by what was read, never assign `end`: `end` clamps to the file length, so on a
        // zero-byte read past EOF (reachable, see `seek`) assigning it would silently rewind the
        // descriptor, where real Linux leaves the offset alone. See gm mutable mut-1789044076728.
        *position += retlen;
        Ok(retlen)
    }

    fn write(
        &self,
        fd: &FileFd<Platform>,
        buf: &[u8],
        mut offset: Option<usize>,
    ) -> Result<usize, WriteError> {
        let descriptor_table = self.line.descriptor_table();
        let Descriptor::File {
            file,
            read_allowed: _,
            write_allowed,
            position,
            append_mode,
        } = &mut descriptor_table
            .get_entry_mut(fd)
            .ok_or(WriteError::ClosedFd)?
            .entry
        else {
            return Err(WriteError::NotAFile);
        };
        if !*write_allowed {
            return Err(WriteError::NotForWriting);
        }
        // For append mode, we always write at the end of the file.
        // Note: pwrite (offset != None) ignores append mode per POSIX.
        let mut file = file.write();
        let write_position = if *append_mode && offset.is_none() {
            file.data.len()
        } else {
            *offset.as_mut().unwrap_or(position)
        };
        let end_position = write_position
            .checked_add(buf.len())
            .ok_or(WriteError::FileTooLarge)?;
        // One fallible reserve for the whole growth this write can cause, so the `resize` and
        // `extend` below can never reallocate: same reason as `truncate`'s -- a length this
        // store cannot back must answer an error, and a `pwrite` at offset `1 << 40` is exactly
        // the guest-supplied number that used to reach an allocation that could only panic.
        if end_position > file.data.len() {
            let extra = end_position - file.data.len();
            file.data
                .to_mut()
                .try_reserve_exact(extra)
                .map_err(|_| WriteError::FileTooLarge)?;
        }
        let start = if write_position < file.data.len() {
            let start = write_position;
            let end = end_position.min(file.data.len());
            debug_assert!(start <= end);
            let first_half_len = end - start;
            file.data.to_mut()[start..end].copy_from_slice(&buf[..first_half_len]);
            first_half_len
        } else {
            if write_position > file.data.len() {
                // Need to pad with 0s because position was past the end of the file
                file.data.to_mut().resize(write_position, 0);
            }
            0
        };
        file.data.to_mut().extend(&buf[start..]);
        file.perms.mtime = super::clock::now();
        // Update the file position for positional writes (not pwrite)
        if offset.is_none() {
            *position = end_position;
        }
        Ok(buf.len())
    }

    fn seek(
        &self,
        fd: &FileFd<Platform>,
        offset: isize,
        whence: SeekWhence,
    ) -> Result<usize, SeekError> {
        let descriptor_table = self.line.descriptor_table();
        let Descriptor::File {
            file,
            read_allowed,
            write_allowed,
            position,
            append_mode: _,
        } = &mut descriptor_table
            .get_entry_mut(fd)
            .ok_or(SeekError::ClosedFd)?
            .entry
        else {
            return Err(SeekError::NotAFile);
        };
        // `resolver.rs`'s equivalent path rejects `seek` on an `O_PATH` fd outright (matching a
        // conservative reading of the real Linux contract); keep both backends consistent rather
        // than letting `O_PATH`-ness be observable via which backend happens to serve a path.
        if !*read_allowed && !*write_allowed {
            return Err(SeekError::PathOnlyFd);
        }
        let file_len = file.read().data.len();
        let base = match whence {
            SeekWhence::RelativeToBeginning => 0,
            SeekWhence::RelativeToCurrentOffset => *position,
            SeekWhence::RelativeToEnd => file_len,
        };
        let new_posn = base
            .checked_add_signed(offset)
            .ok_or(SeekError::InvalidOffset)?;
        // Seeking past EOF is legal and useful -- `write` above zero-pads up to the position, so
        // the gap becomes a hole; refusing it made that unreachable and broke skalibs'
        // `cdbmake_start`, hence `s6-rc-compile` and an s6-overlay boot. gm mut-1789044084650.
        let _ = file_len;
        *position = new_posn;
        Ok(new_posn)
    }

    fn truncate(
        &self,
        fd: &FileFd<Platform>,
        length: usize,
        reset_offset: bool,
    ) -> Result<(), TruncateError> {
        let descriptor_table = self.line.descriptor_table();
        let Descriptor::File {
            file,
            read_allowed,
            write_allowed,
            position,
            append_mode: _,
        } = &mut descriptor_table
            .get_entry_mut(fd)
            .ok_or(TruncateError::ClosedFd)?
            .entry
        else {
            return Err(TruncateError::IsDirectory);
        };
        // Both flags false means an `O_PATH` fd (a real read-only open always leaves
        // `read_allowed` true), which owes the caller Linux's `EBADF`, not `NotForWriting`'s
        // `EACCES`. See gm mutable mut-1789044076728.
        if !*read_allowed && !*write_allowed {
            return Err(TruncateError::PathOnlyFd);
        }
        if !*write_allowed {
            return Err(TruncateError::NotForWriting);
        }
        let mut file_data = file.write();
        match length.cmp(&file_data.data.len()) {
            core::cmp::Ordering::Less => match &mut file_data.data {
                alloc::borrow::Cow::Borrowed(d) => {
                    *d = &d[..length];
                }
                alloc::borrow::Cow::Owned(d) => d.truncate(length),
            },
            core::cmp::Ordering::Equal => (),
            // An in-mem file's bytes are ONE contiguous host allocation, so a length the host
            // cannot back is not a partial write -- it is an allocation the global allocator
            // cannot fail out of (`mm/allocator.rs`'s rescue has no way to say no), and a panic
            // here is the end of the whole guest session, not an errno. Reserve fallibly and
            // answer "too large" instead; `ftruncate(fd, 1 << 40)` is how panicx1 found this.
            core::cmp::Ordering::Greater => {
                let data = file_data.data.to_mut();
                data.try_reserve_exact(length - data.len())
                    .map_err(|_| TruncateError::FileTooLarge)?;
                data.resize(length, 0);
            }
        }
        file_data.perms.mtime = super::clock::now();
        if reset_offset {
            *position = 0;
        }
        Ok(())
    }

    fn chmod(&self, path: impl crate::path::Arg, mode: super::Mode) -> Result<(), ChmodError> {
        let path = self.absolute_path(path)?;
        let root = self.root.read();
        let (_, entry) = root.parent_and_entry(&path, self.acting_user())?;
        let Some(entry) = entry else {
            return Err(PathError::NoSuchFileOrDirectory)?;
        };
        match entry {
            Entry::File(file) => {
                let perms = &mut file.write().perms;
                if !(self.acting_user().user == 0 || self.acting_user().user == perms.userinfo.user)
                {
                    return Err(ChmodError::NotTheOwner);
                }
                perms.mode = mode;
                Ok(())
            }
            Entry::Dir(dir) => {
                let perms = &mut dir.write().perms;
                if !(self.acting_user().user == 0 || self.acting_user().user == perms.userinfo.user)
                {
                    return Err(ChmodError::NotTheOwner);
                }
                perms.mode = mode;
                Ok(())
            }
            Entry::Symlink(symlink) => {
                // Linux's `chmod` applies to a symlink's target; this implementation does not
                // recurse, and a symlink's own mode bits are never consulted, so writing them is
                // harmless where erroring would not be. See gm mutable mut-1789044090865.
                let perms = &mut symlink.write().perms;
                if !(self.acting_user().user == 0 || self.acting_user().user == perms.userinfo.user)
                {
                    return Err(ChmodError::NotTheOwner);
                }
                perms.mode = mode;
                Ok(())
            }
        }
    }

    fn chmod_fd(&self, fd: &FileFd<Platform>, mode: super::Mode) -> Result<(), ChmodError> {
        // Operates on the `Arc` the open descriptor already holds, never re-walking by name: a
        // caller may `unlink` the file and then `fchmod` the still-open fd (wlroots'
        // `allocate_shm_file_pair`), by which time a path lookup could only fail.
        // See gm mutable mut-1789044105548.
        let descriptor_table = self.line.descriptor_table();
        let entry = &descriptor_table
            .get_entry_mut(fd)
            .ok_or(ChmodError::Io)?
            .entry;
        match entry {
            Descriptor::File { file, .. } => {
                let perms = &mut file.write().perms;
                if !(self.acting_user().user == 0 || self.acting_user().user == perms.userinfo.user)
                {
                    return Err(ChmodError::NotTheOwner);
                }
                perms.mode = mode;
                Ok(())
            }
            Descriptor::Dir { dir } => {
                let perms = &mut dir.write().perms;
                if !(self.acting_user().user == 0 || self.acting_user().user == perms.userinfo.user)
                {
                    return Err(ChmodError::NotTheOwner);
                }
                perms.mode = mode;
                Ok(())
            }
        }
    }

    fn chown(
        &self,
        path: impl crate::path::Arg,
        user: Option<u16>,
        group: Option<u16>,
    ) -> Result<(), ChownError> {
        let path = self.absolute_path(path)?;
        let root = self.root.read();
        let (_, entry) = root.parent_and_entry(&path, self.acting_user())?;
        let Some(entry) = entry else {
            return Err(PathError::NoSuchFileOrDirectory)?;
        };
        match entry {
            Entry::File(file) => {
                let perms = &mut file.write().perms;
                if !(self.acting_user().user == 0 || self.acting_user().user == perms.userinfo.user)
                {
                    return Err(ChownError::NotTheOwner);
                }
                if let Some(new_user) = user {
                    perms.userinfo.user = new_user;
                }
                if let Some(new_group) = group {
                    perms.userinfo.group = new_group;
                }
                Ok(())
            }
            Entry::Dir(dir) => {
                let perms = &mut dir.write().perms;
                if !(self.acting_user().user == 0 || self.acting_user().user == perms.userinfo.user)
                {
                    return Err(ChownError::NotTheOwner);
                }
                if let Some(new_user) = user {
                    perms.userinfo.user = new_user;
                }
                if let Some(new_group) = group {
                    perms.userinfo.group = new_group;
                }
                Ok(())
            }
            Entry::Symlink(symlink) => {
                let perms = &mut symlink.write().perms;
                if !(self.acting_user().user == 0 || self.acting_user().user == perms.userinfo.user)
                {
                    return Err(ChownError::NotTheOwner);
                }
                if let Some(new_user) = user {
                    perms.userinfo.user = new_user;
                }
                if let Some(new_group) = group {
                    perms.userinfo.group = new_group;
                }
                Ok(())
            }
        }
    }

    fn set_times(
        &self,
        path: impl crate::path::Arg,
        atime: Option<super::Timestamp>,
        mtime: Option<super::Timestamp>,
    ) -> Result<(), SetTimesError> {
        let path = self.absolute_path(path)?;
        let root = self.root.read();
        let (_, entry) = root.parent_and_entry(&path, self.acting_user())?;
        let Some(entry) = entry else {
            return Err(PathError::NoSuchFileOrDirectory)?;
        };
        match entry {
            Entry::File(file) => {
                apply_times(&mut file.write().perms, self.acting_user(), atime, mtime)
            }
            Entry::Dir(dir) => {
                apply_times(&mut dir.write().perms, self.acting_user(), atime, mtime)
            }
            Entry::Symlink(symlink) => {
                apply_times(&mut symlink.write().perms, self.acting_user(), atime, mtime)
            }
        }
    }

    fn unlink(&self, path: impl crate::path::Arg) -> Result<(), UnlinkError> {
        let path = self.absolute_path(path)?;
        let mut root = self.root.write();
        let path = root.resolved_path(&path, self.acting_user())?;
        let (parent, entry) = root.parent_and_entry(&path, self.acting_user())?;
        let Some((_, parent)) = parent else {
            // Attempted to remove `/`
            return Err(UnlinkError::IsADirectory);
        };
        let Some(entry) = entry else {
            return Err(PathError::NoSuchFileOrDirectory)?;
        };
        if let Entry::Dir(_) = entry {
            return Err(UnlinkError::IsADirectory);
        }
        let mut parent = parent.write();
        if !self.acting_user().can_write(&parent.perms) {
            return Err(UnlinkError::NoWritePerms);
        }
        parent.perms.mtime = super::clock::now();
        let removed = parent
            .children
            .remove(path.components().unwrap().last().unwrap());
        assert!(matches!(
            removed,
            Some(FileType::RegularFile | FileType::Symlink | FileType::Fifo)
        ));
        let removed = root.entries.remove(&path).unwrap();
        assert!(matches!(
            removed,
            Entry::File(File { .. }) | Entry::Symlink(_)
        ));
        if let Entry::File(file) = &removed {
            let mut file = file.write();
            file.nlink = file.nlink.saturating_sub(1);
        }
        Ok(())
    }

    fn rename(
        &self,
        from: impl crate::path::Arg,
        to: impl crate::path::Arg,
    ) -> Result<(), RenameError> {
        let from = self.absolute_path(from)?;
        let to = self.absolute_path(to)?;
        if from == to {
            // Renaming a path onto itself is always a (redundant) success on Linux, provided the
            // path actually exists.
            let root = self.root.write();
            let (_, entry) = root.parent_and_entry(&from, self.acting_user())?;
            return if entry.is_some() {
                Ok(())
            } else {
                Err(PathError::NoSuchFileOrDirectory)?
            };
        }

        let mut root = self.root.write();
        let from = root.resolved_path(&from, self.acting_user())?;
        let to = root.resolved_path(&to, self.acting_user())?;

        let (from_parent, from_entry) = root.parent_and_entry(&from, self.acting_user())?;
        let Some((from_parent_path, from_parent)) = from_parent else {
            // Attempted to rename `/` itself.
            return Err(RenameError::IsADirectory);
        };
        let Some(from_entry) = from_entry else {
            return Err(PathError::NoSuchFileOrDirectory)?;
        };
        // Renaming a DIRECTORY onto a name that does not yet exist is supported: it is how a
        // program installs a tree atomically, and refusing it broke `s6-rc-init`'s publish of
        // `/run/s6-rc`, stopping an s6-overlay boot. An existing destination is refused whenever
        // either side is a directory; file-onto-file replaces, as Linux does. gm mut-1789044625250.
        let from_is_dir = matches!(from_entry, Entry::Dir(_));
        if from_is_dir {
            // A directory cannot be moved inside itself: the subtree would be unreachable from the
            // root and its own path keys would become self-referential.
            let mut inside = String::from(from.as_str());
            inside.push('/');
            if to.as_str().starts_with(inside.as_str()) {
                return Err(RenameError::IsADirectory);
            }
        }

        let (to_parent, to_entry) = root.parent_and_entry(&to, self.acting_user())?;
        let Some((to_parent_path, to_parent)) = to_parent else {
            // Attempted to rename onto `/` itself.
            return Err(RenameError::DestinationIsADirectory);
        };
        if let Some(Entry::Dir(_)) = to_entry {
            return Err(RenameError::DestinationIsADirectory);
        }
        if from_is_dir && to_entry.is_some() {
            // Directory onto an existing non-directory is never valid (`ENOTDIR` on Linux).
            return Err(RenameError::IsADirectory);
        }

        let from_name = from.components().unwrap().last().unwrap().to_owned();
        let to_name = to.components().unwrap().last().unwrap().to_owned();
        let same_parent = from_parent_path == to_parent_path;

        // Check write permission on both parent directories before mutating anything. When
        // `from` and `to` share a parent, lock it only once (`RwLock` is not reentrant, so
        // locking it twice here would deadlock).
        if same_parent {
            let mut parent = from_parent.write();
            if !self.acting_user().can_write(&parent.perms) {
                return Err(RenameError::NoWritePerms);
            }
            parent.perms.mtime = super::clock::now();
            let Some(ft) = parent.children.remove(&from_name) else {
                return Err(PathError::NoSuchFileOrDirectory)?;
            };
            parent.children.insert(to_name, ft);
        } else {
            if !self.acting_user().can_write(&from_parent.read().perms)
                || !self.acting_user().can_write(&to_parent.read().perms)
            {
                return Err(RenameError::NoWritePerms);
            }
            let ft = {
                let mut from_parent = from_parent.write();
                from_parent.perms.mtime = super::clock::now();
                from_parent
                    .children
                    .remove(&from_name)
                    .ok_or(PathError::NoSuchFileOrDirectory)?
            };
            {
                let mut to_parent = to_parent.write();
                to_parent.perms.mtime = super::clock::now();
                to_parent.children.insert(to_name, ft);
            }
        }

        let moved = root.entries.remove(&from).unwrap();
        // `RootDir::entries` is keyed by normalized path, so a moved directory must re-key every
        // descendant too, or old keys still resolve to the moved subtree. gm mut-1789044267194.
        if from_is_dir {
            let old_prefix = alloc::format!("{}/", from.as_str());
            let new_prefix = alloc::format!("{}/", to.as_str());
            let descendants: Vec<String> = root
                .entries
                .keys()
                .filter(|key| key.starts_with(old_prefix.as_str()))
                .cloned()
                .collect();
            for key in descendants {
                let entry = root.entries.remove(&key).unwrap();
                let rekeyed = alloc::format!("{new_prefix}{}", &key[old_prefix.len()..]);
                root.entries.insert(rekeyed, entry);
            }
        }
        if let Some(Entry::File(replaced)) = root.entries.insert(to, moved.clone())
            && !matches!(&moved, Entry::File(m) if Arc::ptr_eq(m, &replaced))
        {
            let mut replaced = replaced.write();
            replaced.nlink = replaced.nlink.saturating_sub(1);
        }

        Ok(())
    }

    fn link(
        &self,
        oldpath: impl crate::path::Arg,
        newpath: impl crate::path::Arg,
    ) -> Result<(), LinkError> {
        let oldpath = self.absolute_path(oldpath)?;
        let newpath = self.absolute_path(newpath)?;
        let mut root = self.root.write();

        // Resolve `oldpath` first: it must name an existing regular file (never a directory,
        // matching Linux's own `EPERM` restriction here -- kept acyclic filesystem trees).
        let (_, old_entry) = root.parent_and_entry(&oldpath, self.acting_user())?;
        let Some(old_entry) = old_entry else {
            return Err(PathError::NoSuchFileOrDirectory)?;
        };
        let Entry::File(file) = old_entry else {
            return Err(LinkError::IsADirectory);
        };
        // `parent_and_entry` hands back an owned `Entry` cloning only the `Arc`, so both paths
        // share one `FileX` and `unique_id` (`stat`'s `ino`) -- a real hard link, and unlinking
        // one name leaves the other's content alive. See gm mutable mut-1789044267194.

        let newpath = root.resolved_path(&newpath, self.acting_user())?;
        let (new_parent, new_entry) = root.parent_and_entry(&newpath, self.acting_user())?;
        if new_entry.is_some() {
            return Err(LinkError::AlreadyExists);
        }
        let Some((_, new_parent)) = new_parent else {
            // Only `/` does not have a parent; `/` always already exists, so `new_entry.is_some()`
            // above would already have returned `AlreadyExists`. Thus, this is unreachable.
            unreachable!()
        };
        let mut new_parent = new_parent.write();
        if !self.acting_user().can_write(&new_parent.perms) {
            return Err(LinkError::NoWritePerms);
        }
        new_parent.perms.mtime = super::clock::now();
        let old = new_parent.children.insert(
            newpath.components().unwrap().last().unwrap().into(),
            FileType::RegularFile,
        );
        assert!(old.is_none());
        file.write().nlink += 1;
        let old = root.entries.insert(newpath, Entry::File(file));
        assert!(old.is_none());
        Ok(())
    }

    fn make_fifo(&self, path: impl crate::path::Arg, mode: Mode) -> Result<(), MkdirError> {
        let path = self.absolute_path(path)?;
        let mut root = self.root.write();
        let path = root.resolved_path(&path, self.acting_user())?;
        let (parent, entry) = root.parent_and_entry(&path, self.acting_user())?;
        if entry.is_some() {
            return Err(MkdirError::AlreadyExists);
        }
        let Some((_, parent)) = parent else {
            // Only `/` has no parent, and `/` always exists, so the `AlreadyExists` above would
            // already have fired. Same reasoning as `symlink` below.
            unreachable!()
        };
        let mut parent = parent.write();
        if !self.acting_user().can_write(&parent.perms) {
            return Err(MkdirError::NoWritePerms);
        }
        parent.perms.mtime = super::clock::now();
        let old = parent.children.insert(
            path.components().unwrap().last().unwrap().into(),
            FileType::Fifo,
        );
        assert!(old.is_none());
        let entry = Entry::File(Arc::new(sync::RwLock::new(FileX {
            perms: Permissions {
                mode,
                userinfo: self.acting_user(),
                atime: super::Timestamp::default(),
                mtime: super::Timestamp::default(),
            },
            data: Vec::new().into(),
            unique_id: self.fresh_id(),
            nlink: 1,
            is_fifo: true,
        })));
        let old = root.entries.insert(path, entry);
        assert!(old.is_none());
        Ok(())
    }

    fn symlink(
        &self,
        target: impl crate::path::Arg,
        linkpath: impl crate::path::Arg,
    ) -> Result<(), SymlinkError> {
        let target = target.as_rust_str().map_err(PathError::from)?.to_owned();
        let linkpath = self.absolute_path(linkpath)?;
        let mut root = self.root.write();
        let linkpath = root.resolved_path(&linkpath, self.acting_user())?;
        let (parent, entry) = root.parent_and_entry(&linkpath, self.acting_user())?;
        if entry.is_some() {
            return Err(SymlinkError::AlreadyExists);
        }
        let Some((_, parent)) = parent else {
            // Only `/` does not have a parent; `/` always already exists, so `entry.is_some()`
            // above would already have returned `AlreadyExists`. Thus, this is unreachable.
            unreachable!()
        };
        let mut parent = parent.write();
        if !self.acting_user().can_write(&parent.perms) {
            return Err(SymlinkError::NoWritePerms);
        }
        parent.perms.mtime = super::clock::now();
        let old = parent.children.insert(
            linkpath.components().unwrap().last().unwrap().into(),
            FileType::Symlink,
        );
        assert!(old.is_none());
        let old = root.entries.insert(
            linkpath,
            Entry::Symlink(Arc::new(sync::RwLock::new(SymlinkX {
                perms: Permissions {
                    mode: Mode::RWXU | Mode::RWXG | Mode::RWXO,
                    userinfo: self.acting_user(),
                    atime: super::clock::now(),
                    mtime: super::clock::now(),
                },
                target,
                unique_id: self.fresh_id(),
            }))),
        );
        assert!(old.is_none());
        Ok(())
    }

    fn read_link(&self, path: impl crate::path::Arg) -> Result<String, ReadLinkError> {
        let path = self.absolute_path(path)?;
        let root = self.root.read();
        let (_, entry) = root.parent_and_entry(&path, self.acting_user())?;
        let Some(entry) = entry else {
            return Err(PathError::NoSuchFileOrDirectory)?;
        };
        let Entry::Symlink(symlink) = entry else {
            return Err(ReadLinkError::NotASymlink);
        };
        Ok(symlink.read().target.clone())
    }

    fn mkdir(&self, path: impl crate::path::Arg, mode: super::Mode) -> Result<(), MkdirError> {
        let path = self.absolute_path(path)?;
        let mut root = self.root.write();
        let path = root.resolved_path(&path, self.acting_user())?;
        let (parent, entry) = root.parent_and_entry(&path, self.acting_user())?;
        let Some((_parent_path, parent)) = parent else {
            // Attempted to make `/`
            return Err(MkdirError::AlreadyExists);
        };
        let None = entry else {
            return Err(MkdirError::AlreadyExists);
        };
        let mut parent = parent.write();
        if !self.acting_user().can_write(&parent.perms) {
            return Err(MkdirError::NoWritePerms);
        }
        parent.perms.mtime = super::clock::now();
        let old = parent.children.insert(
            path.components().unwrap().last().unwrap().into(),
            FileType::Directory,
        );
        assert!(old.is_none());
        let old = root.entries.insert(
            path,
            Entry::Dir(Arc::new(sync::RwLock::new(DirX {
                perms: Permissions {
                    mode,
                    userinfo: self.acting_user(),
                    atime: super::clock::now(),
                    mtime: super::clock::now(),
                },
                children: HashMap::default(),
                unique_id: self.fresh_id(),
            }))),
        );
        assert!(old.is_none());
        Ok(())
    }

    fn rmdir(&self, path: impl crate::path::Arg) -> Result<(), RmdirError> {
        let path = self.absolute_path(path)?;
        let mut root = self.root.write();
        let path = root.resolved_path(&path, self.acting_user())?;
        let (parent, entry) = root.parent_and_entry(&path, self.acting_user())?;
        let Some((_, parent)) = parent else {
            // Attempted to remove `/`
            return Err(RmdirError::Busy);
        };
        let Some(entry) = entry else {
            return Err(PathError::NoSuchFileOrDirectory)?;
        };
        let Entry::Dir(dir) = entry else {
            return Err(RmdirError::NotADirectory);
        };
        if !dir.read().children.is_empty() {
            return Err(RmdirError::NotEmpty);
        }
        let mut parent = parent.write();
        if !self.acting_user().can_write(&parent.perms) {
            return Err(RmdirError::NoWritePerms);
        }
        parent.perms.mtime = super::clock::now();
        let removed = parent
            .children
            .remove(path.components().unwrap().last().unwrap());
        assert!(matches!(removed, Some(FileType::Directory)));
        let removed = root.entries.remove(&path).unwrap();
        assert!(matches!(removed, Entry::Dir(_)));
        Ok(())
    }

    fn read_dir(&self, fd: &FileFd<Platform>) -> Result<Vec<DirEntry>, ReadDirError> {
        let descriptor_table = self.line.descriptor_table();
        let Descriptor::Dir { dir } = &descriptor_table
            .get_entry(fd)
            .ok_or(ReadDirError::ClosedFd)?
            .entry
        else {
            return Err(ReadDirError::NotADirectory);
        };

        // find the directory path in the root entries by pointer-equality of the Arc
        let mut parent_path = {
            let root = self.root.read();
            root.entries
                .iter()
                .find_map(|(path, entry)| match entry {
                    Entry::Dir(d) if alloc::sync::Arc::ptr_eq(d, dir) => Some(path.clone()),
                    _ => None,
                })
                .unwrap_or(String::new())
        };

        // helper to get NodeInfo by an entries-key (entries keys have no trailing '/')
        let get_node_info = |key: &str| -> Option<NodeInfo> {
            self.root.read().entries.get(key).map(|entry| {
                let ino = match entry {
                    Entry::File(file) => file.read().unique_id,
                    Entry::Dir(dir) => dir.read().unique_id,
                    Entry::Symlink(symlink) => symlink.read().unique_id,
                };
                NodeInfo {
                    dev: DEVICE_ID,
                    ino,
                    rdev: None,
                }
            })
        };

        let mut entries: Vec<DirEntry> = Vec::new();

        entries.push(DirEntry {
            name: ".".into(),
            file_type: FileType::Directory,
            ino_info: Some(NodeInfo {
                dev: DEVICE_ID,
                ino: dir.read().unique_id,
                rdev: None,
            }),
        });

        entries.push(DirEntry {
            name: "..".into(),
            file_type: FileType::Directory,
            ino_info: get_node_info(&parent_path),
        });

        // Append a trailing '/' to `parent_path`.
        // An empty string (`""`) represents the root.
        parent_path.push('/');

        // Add normal children
        entries.extend(dir.read().children.iter().map(|(name, file_type)| {
            let mut full_path = parent_path.clone();
            full_path.push_str(name);
            DirEntry {
                name: name.into(),
                file_type: file_type.clone(),
                ino_info: get_node_info(&full_path),
            }
        }));
        Ok(entries)
    }

    fn file_status(&self, path: impl crate::path::Arg) -> Result<FileStatus, FileStatusError> {
        let path = self.absolute_path(path)?;
        let root = self.root.read();
        let (_, entry) = root.parent_and_entry(&path, self.acting_user())?;
        let Some(entry) = entry else {
            return Err(PathError::NoSuchFileOrDirectory)?;
        };
        let mut nlink = 1;
        let (file_type, perms, size, unique_id) = match entry {
            Entry::File(file) => {
                let file = file.read();
                nlink = file.nlink;
                (
                    if file.is_fifo {
                        super::FileType::Fifo
                    } else {
                        super::FileType::RegularFile
                    },
                    file.perms.clone(),
                    file.data.len(),
                    file.unique_id,
                )
            }
            Entry::Dir(dir) => {
                let dir = dir.read();
                (
                    super::FileType::Directory,
                    dir.perms.clone(),
                    super::DEFAULT_DIRECTORY_SIZE,
                    dir.unique_id,
                )
            }
            Entry::Symlink(symlink) => {
                let symlink = symlink.read();
                (
                    super::FileType::Symlink,
                    symlink.perms.clone(),
                    symlink.target.len(),
                    symlink.unique_id,
                )
            }
        };
        Ok(FileStatus {
            nlink,
            file_type,
            mode: perms.mode,
            size,
            owner: perms.userinfo,
            node_info: NodeInfo {
                dev: DEVICE_ID,
                ino: unique_id,
                rdev: None,
            },
            blksize: BLOCK_SIZE,
            atime: perms.atime,
            mtime: perms.mtime,
        })
    }

    fn fd_file_status(&self, fd: &FileFd<Platform>) -> Result<FileStatus, FileStatusError> {
        let mut nlink = 1;
        let (file_type, perms, size, unique_id) = match &self
            .line
            .descriptor_table()
            .get_entry(fd)
            .ok_or(FileStatusError::ClosedFd)?
            .entry
        {
            Descriptor::File { file, .. } => {
                let file = file.read();
                nlink = file.nlink;
                (
                    if file.is_fifo {
                        super::FileType::Fifo
                    } else {
                        super::FileType::RegularFile
                    },
                    file.perms.clone(),
                    file.data.len(),
                    file.unique_id,
                )
            }
            Descriptor::Dir { dir, .. } => {
                let dir = dir.read();
                (
                    super::FileType::Directory,
                    dir.perms.clone(),
                    super::DEFAULT_DIRECTORY_SIZE,
                    dir.unique_id,
                )
            }
        };
        Ok(FileStatus {
            nlink,
            file_type,
            mode: perms.mode,
            size,
            owner: perms.userinfo,
            node_info: NodeInfo {
                dev: DEVICE_ID,
                ino: unique_id,
                rdev: None,
            },
            blksize: BLOCK_SIZE,
            atime: perms.atime,
            mtime: perms.mtime,
        })
    }

    fn get_static_backing_data(&self, fd: &FileFd<Platform>) -> Option<&'static [u8]> {
        let descriptor_table = self.line.descriptor_table();
        let entry = descriptor_table.get_entry(fd)?;
        match &entry.entry {
            Descriptor::File { file, .. } => {
                let file = file.read();
                match &file.data {
                    alloc::borrow::Cow::Borrowed(slice) => Some(*slice),
                    alloc::borrow::Cow::Owned(_) => None,
                }
            }
            Descriptor::Dir { .. } => None,
        }
    }
}

struct RootDir<Platform: sync::RawSyncPrimitivesProvider> {
    // keys are normalized paths; directories do not have the final `/` (thus the root would be at
    // the empty-string key "")
    entries: HashMap<String, Entry<Platform>>,
}

// Parent, if it exists, is the path as well as the directory
//
// The entry, if it exists, is just the entry itself
type ParentAndEntry<'a, D, E> = Result<(Option<(&'a str, D)>, Option<E>), PathError>;

impl<Platform: sync::RawSyncPrimitivesProvider> RootDir<Platform> {
    fn new() -> Self {
        Self {
            entries: [(
                String::new(),
                Entry::Dir(Arc::new(sync::RwLock::new(DirX {
                    perms: Permissions {
                        mode: Mode::RWXU | Mode::RGRP | Mode::XGRP | Mode::ROTH | Mode::XOTH,
                        userinfo: UserInfo { user: 0, group: 0 },
                        atime: super::clock::now(),
                        mtime: super::clock::now(),
                    },
                    children: HashMap::default(),
                    unique_id: 0,
                }))),
            )]
            .into_iter()
            .collect(),
        }
    }

    /// `path` with every INTERMEDIATE symlink expanded, the final component left as named.
    ///
    /// `entries` is keyed by full path, so an operation that inserts or removes a key has to use
    /// the path the entry really lives at. `parent_and_entry` already walks through symlinked
    /// directories to find the parent and entry; creating `/run/s6-rc/servicedirs/x` through a
    /// `/run/s6-rc -> /run/s6-rc:tmp` link used to record the new entry under the LITERAL path
    /// while adding it to the resolved parent's `children`, leaving a listed entry that no lookup
    /// could find.
    fn resolved_path(&self, path: &str, current_user: UserInfo) -> Result<String, PathError> {
        let (parent, _) = self.parent_and_entry(path, current_user)?;
        let Some((parent_path, _)) = parent else {
            // Only `/` has no parent.
            return Ok(String::from(path));
        };
        let name = path
            .normalized_components()?
            .filter(|c| !c.is_empty() && *c != "..")
            .last();
        Ok(match name {
            Some(name) => {
                let mut resolved = String::from(parent_path);
                resolved.push('/');
                resolved.push_str(name);
                resolved
            }
            None => String::from(path),
        })
    }

    /// Resolve `path` to its parent directory and its final entry, FOLLOWING any symlink that
    /// appears as an intermediate component.
    ///
    /// The final component is deliberately never followed -- it is returned as whatever it is, so
    /// `lstat`, `readlink`, `unlink` and `rename` keep operating on the link itself. Expanding the
    /// intermediate ones is what stopped `ln -s dir link; cat link/file` and `s6-rc-init`'s
    /// symlinked `/run/s6-rc` from failing with `ENOTDIR`. See gm mutable mut-1789044284240.
    fn parent_and_entry(
        &self,
        path: &str,
        current_user: UserInfo,
    ) -> ParentAndEntry<'_, Dir<Platform>, Entry<Platform>> {
        // Linux's own limit, and for the same reason: a symlink cycle has to terminate somewhere.
        const MAX_SYMLINK_HOPS: usize = 40;

        let mut owned_path;
        let mut path = path;
        let mut hops = 0usize;

        'walk: loop {
            let mut real_components_seen = false;
            let mut collected = String::new();
            let mut parent_dir = None;
            let components: Vec<&str> = path.normalized_components()?.collect();
            for (index, p) in components.iter().enumerate() {
                if p.is_empty() || *p == ".." {
                    // After normalization, these can only be at the start of the path, so can all
                    // be ignored. We do an `assert` here mostly as a sanity check.
                    assert!(!real_components_seen);
                    continue;
                }
                // We have seen real components, should no longer see any empty or `/`s.
                real_components_seen = true;
                match self
                    .entries
                    .get_key_value(&collected)
                    .ok_or(PathError::MissingComponent)?
                {
                    (_, Entry::File(_)) => {
                        return Err(PathError::ComponentNotADirectory);
                    }
                    // An intermediate component is a symlink: splice its target in and start over.
                    // A target starting with `/` is absolute; anything else is relative to the
                    // directory the link itself lives in, which is `collected` minus its own last
                    // component.
                    (_, Entry::Symlink(link)) => {
                        if hops >= MAX_SYMLINK_HOPS {
                            return Err(PathError::TooManySymlinkHops);
                        }
                        hops += 1;
                        let target = link.read().target.clone();
                        let base = if target.starts_with('/') {
                            String::new()
                        } else {
                            let parent = collected.rsplit_once('/').map_or("", |(head, _)| head);
                            String::from(parent)
                        };
                        let mut rebuilt = base;
                        rebuilt.push('/');
                        rebuilt.push_str(target.trim_start_matches('/'));
                        for rest in &components[index..] {
                            rebuilt.push('/');
                            rebuilt.push_str(rest);
                        }
                        owned_path = rebuilt;
                        path = &owned_path;
                        continue 'walk;
                    }
                    (parent_path, Entry::Dir(dir)) => {
                        if !current_user.can_execute(&dir.read().perms) {
                            return Err(PathError::NoSearchPerms {
                                #[cfg(debug_assertions)]
                                dir: parent_path.clone(),
                                #[cfg(debug_assertions)]
                                perms: dir.read().perms.mode,
                            });
                        }
                        parent_dir = Some((parent_path.as_str(), dir.clone()));
                    }
                }
                collected += "/";
                collected += p;
            }
            return Ok((parent_dir, self.entries.get(&collected).cloned()));
        }
    }
}

enum Entry<Platform: sync::RawSyncPrimitivesProvider> {
    File(File<Platform>),
    Dir(Dir<Platform>),
    Symlink(Symlink<Platform>),
}

impl<Platform: sync::RawSyncPrimitivesProvider> Entry<Platform> {
    fn perms(&self) -> Permissions {
        match self {
            Self::File(file) => file.read().perms.clone(),
            Self::Dir(dir) => dir.read().perms.clone(),
            Self::Symlink(symlink) => symlink.read().perms.clone(),
        }
    }
}

impl<Platform: sync::RawSyncPrimitivesProvider> Clone for Entry<Platform> {
    fn clone(&self) -> Self {
        match self {
            Self::File(file) => Self::File(file.clone()),
            Self::Dir(dir) => Self::Dir(dir.clone()),
            Self::Symlink(symlink) => Self::Symlink(symlink.clone()),
        }
    }
}

type Dir<Platform> = Arc<sync::RwLock<Platform, DirX>>;

pub(crate) struct DirX {
    perms: Permissions,
    children: HashMap<String, FileType>,
    unique_id: usize,
}

type File<Platform> = Arc<sync::RwLock<Platform, FileX>>;

pub(crate) struct FileX {
    perms: Permissions,
    data: alloc::borrow::Cow<'static, [u8]>,
    unique_id: usize,
    /// Number of directory entries (hard links) naming this file.
    nlink: usize,
    /// This entry is a named pipe (FIFO), not a regular file.
    ///
    /// A FIFO is stored as an ordinary `Entry::File` carrying no data, because everything a
    /// directory entry has to do -- exist, be walked past, be `stat`ed, be unlinked -- is
    /// identical. Only its reported [`FileType`] differs, and what a guest gets when it OPENS one
    /// is a pipe, which the shim arranges; see `FileSystem::make_fifo`.
    is_fifo: bool,
}

type Symlink<Platform> = Arc<sync::RwLock<Platform, SymlinkX>>;

pub(crate) struct SymlinkX {
    perms: Permissions,
    target: String,
    unique_id: usize,
}

#[derive(Clone, Debug)]
struct Permissions {
    mode: Mode,
    userinfo: UserInfo,
    atime: super::Timestamp,
    mtime: super::Timestamp,
}

impl UserInfo {
    fn can_read(self, perms: &Permissions) -> bool {
        perms.can_read_by(self)
    }
    fn can_write(self, perms: &Permissions) -> bool {
        perms.can_write_by(self)
    }
    fn can_execute(self, perms: &Permissions) -> bool {
        perms.can_execute_by(self)
    }
}

impl Permissions {
    fn can_read_by(&self, current: UserInfo) -> bool {
        if current.user == 0 {
            return true;
        }
        if self.userinfo.user == current.user {
            self.mode.contains(Mode::RUSR)
        } else if self.userinfo.group == current.group {
            self.mode.contains(Mode::RGRP)
        } else {
            self.mode.contains(Mode::ROTH)
        }
    }
    fn can_write_by(&self, current: UserInfo) -> bool {
        if current.user == 0 {
            return true;
        }
        if self.userinfo.user == current.user {
            self.mode.contains(Mode::WUSR)
        } else if self.userinfo.group == current.group {
            self.mode.contains(Mode::WGRP)
        } else {
            self.mode.contains(Mode::WOTH)
        }
    }
    fn can_execute_by(&self, current: UserInfo) -> bool {
        if current.user == 0 {
            return self.mode.intersects(Mode::XUSR | Mode::XGRP | Mode::XOTH);
        }
        if self.userinfo.user == current.user {
            self.mode.contains(Mode::XUSR)
        } else if self.userinfo.group == current.group {
            self.mode.contains(Mode::XGRP)
        } else {
            self.mode.contains(Mode::XOTH)
        }
    }
}

pub(crate) enum Descriptor<Platform: sync::RawSyncPrimitivesProvider> {
    File {
        file: File<Platform>,
        read_allowed: bool,
        write_allowed: bool,
        position: usize,
        append_mode: bool,
    },
    Dir {
        dir: Dir<Platform>,
    },
}

crate::fd::enable_fds_for_subsystem! {
    @ Platform: { sync::RawSyncPrimitivesProvider };
    FileSystem<Platform>;
    @ Platform: { sync::RawSyncPrimitivesProvider };
    Descriptor<Platform>;
    -> FileFd<Platform>;
}
