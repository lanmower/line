use alloc::{
    ffi::CString,
    string::{String, ToString as _},
    vec,
};
use line::{
    event::{Events, wait::CheckForInterrupt, wait::WaitError},
    fd::{FdEnabledSubsystem, MetadataError, TypedFd},
    fs::{Mode, OFlags, SeekWhence},
    mm::linux::PAGE_SIZE,
    path::{self, Arg as _},
    platform::{
        Instant as _, RawConstPointer as _, RawMutPointer as _, RawMutex as _, StdioStream,
        TimeProvider,
    },
    sync::RawSyncPrimitivesProvider,
    utils::{ReinterpretSignedExt as _, ReinterpretUnsignedExt as _, TruncateExt as _},
};
use line_common_linux::{
    AccessFlags, AtFlags, DrmPrimeHandle, EfdFlags, EpollCreateFlags, FcntlArg,
    FileDescriptorFlags, FileStat, InodeType, IoReadVec, IoWriteVec, IoctlArg, ItimerSpec,
    MfdFlags, SfdFlags, Statx, StatxMask, TfdFlags, TfdSettimeFlags, TimeParam,
    errno::Errno,
    signal::{SigSet, Signal},
};
use thiserror::Error;

use crate::{
    GlobalStateHandle, ShimFS, ShimPlatform, Task, TermiosState, UserPtr, UserPtrMut,
    syscalls::{file_spill::SpillEdit, signal},
};
use core::sync::atomic::{
    AtomicBool, AtomicI32, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};

#[derive(Clone, Copy)]
struct AccessUserInfo {
    user: u32,
    group: u32,
}

impl From<line::fs::UserInfo> for AccessUserInfo {
    fn from(value: line::fs::UserInfo) -> Self {
        Self {
            user: u32::from(value.user),
            group: u32::from(value.group),
        }
    }
}

const FILE_PUBLISH_PATH_MAX: usize = 108;

const FILE_PUBLISH_CONTENT_MAX: usize = 256;

const FILE_PUBLISH_CAPACITY: usize = 8;

const FILE_PUBLISH_EMPTY: u32 = 0;
const FILE_PUBLISH_WRITING: u32 = 1;
const FILE_PUBLISH_OCCUPIED: u32 = 2;

struct FilePublishSlot {
    state: AtomicU32,
    path_len: AtomicU32,
    content_len: AtomicU32,
    owner_pid: AtomicU32,
    path: [AtomicU8; FILE_PUBLISH_PATH_MAX],
    content: [AtomicU8; FILE_PUBLISH_CONTENT_MAX],
}

impl FilePublishSlot {
    fn new_empty() -> Self {
        Self {
            state: AtomicU32::new(FILE_PUBLISH_EMPTY),
            path_len: AtomicU32::new(0),
            content_len: AtomicU32::new(0),
            owner_pid: AtomicU32::new(0),
            path: core::array::from_fn(|_| AtomicU8::new(0)),
            content: core::array::from_fn(|_| AtomicU8::new(0)),
        }
    }

    fn matches_path(&self, path: &[u8]) -> bool {
        self.path_len.load(Ordering::Relaxed) as usize == path.len()
            && path
                .iter()
                .enumerate()
                .all(|(i, b)| self.path[i].load(Ordering::Relaxed) == *b)
    }
}

pub(crate) struct SharedFilePublishTable {
    slots: [FilePublishSlot; FILE_PUBLISH_CAPACITY],
}

impl SharedFilePublishTable {
    pub(crate) fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| FilePublishSlot::new_empty()),
        }
    }

    #[allow(clippy::cast_possible_truncation)]
    pub(crate) fn publish_at(
        &self,
        path: &[u8],
        offset: usize,
        bytes: &[u8],
        owner_pid: u32,
    ) -> bool {
        if path.len() > FILE_PUBLISH_PATH_MAX || offset > FILE_PUBLISH_CONTENT_MAX {
            return false;
        }
        let end = offset
            .saturating_add(bytes.len())
            .min(FILE_PUBLISH_CONTENT_MAX);
        let bytes = &bytes[..end.saturating_sub(offset)];
        for slot in &self.slots {
            if slot.state.load(Ordering::Acquire) == FILE_PUBLISH_OCCUPIED
                && slot.matches_path(path)
            {
                slot.state.store(FILE_PUBLISH_WRITING, Ordering::Release);
                for (i, b) in bytes.iter().enumerate() {
                    slot.content[offset + i].store(*b, Ordering::Relaxed);
                }
                let existing_len = slot.content_len.load(Ordering::Relaxed) as usize;
                let new_len = if offset == 0 {
                    end
                } else {
                    existing_len.max(end)
                };
                slot.content_len.store(new_len as u32, Ordering::Relaxed);
                slot.owner_pid.store(owner_pid, Ordering::Relaxed);
                slot.state.store(FILE_PUBLISH_OCCUPIED, Ordering::Release);
                return true;
            }
        }
        for slot in &self.slots {
            if slot
                .state
                .compare_exchange(
                    FILE_PUBLISH_EMPTY,
                    FILE_PUBLISH_WRITING,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                for (i, b) in path.iter().enumerate() {
                    slot.path[i].store(*b, Ordering::Relaxed);
                }
                slot.path_len.store(path.len() as u32, Ordering::Relaxed);
                for (i, b) in bytes.iter().enumerate() {
                    slot.content[offset + i].store(*b, Ordering::Relaxed);
                }
                slot.content_len.store(end as u32, Ordering::Relaxed);
                slot.owner_pid.store(owner_pid, Ordering::Relaxed);
                slot.state.store(FILE_PUBLISH_OCCUPIED, Ordering::Release);
                return true;
            }
        }
        false
    }

    pub(crate) fn lookup(&self, path: &[u8]) -> Option<alloc::vec::Vec<u8>> {
        if path.len() > FILE_PUBLISH_PATH_MAX {
            return None;
        }
        for slot in &self.slots {
            if slot.state.load(Ordering::Acquire) == FILE_PUBLISH_OCCUPIED
                && slot.matches_path(path)
            {
                let len = (slot.content_len.load(Ordering::Relaxed) as usize)
                    .min(FILE_PUBLISH_CONTENT_MAX);
                let mut out = alloc::vec::Vec::with_capacity(len);
                for slot_byte in &slot.content[..len] {
                    out.push(slot_byte.load(Ordering::Relaxed));
                }
                return Some(out);
            }
        }
        None
    }
}

const SHARED_PUBLISH_PATHS: &[&str] = &["/tmp/addr"];

pub(crate) struct FsState<Platform: ShimPlatform> {
    umask: core::sync::atomic::AtomicU32,
    pub(crate) cwd: line::sync::RwLock<Platform, String>,
    pub(crate) root: line::sync::RwLock<Platform, String>,
}

impl<Platform: ShimPlatform> Clone for FsState<Platform> {
    fn clone(&self) -> Self {
        Self {
            umask: self.umask.load(Ordering::Relaxed).into(),
            cwd: line::sync::RwLock::new(self.cwd.read().clone()),
            root: line::sync::RwLock::new(self.root.read().clone()),
        }
    }
}

impl<Platform: ShimPlatform> FsState<Platform> {
    pub fn new() -> Self {
        Self {
            umask: (Mode::WGRP | Mode::WOTH).bits().into(),
            cwd: line::sync::RwLock::new(String::from("/")),
            root: line::sync::RwLock::new(String::from("/")),
        }
    }

    fn umask(&self) -> Mode {
        Mode::from_bits_retain(self.umask.load(Ordering::Relaxed))
    }
}

fn join_root(root: &str, abs: &str) -> String {
    if root == "/" {
        return String::from(abs);
    }
    let mut components: alloc::vec::Vec<&str> = alloc::vec::Vec::new();
    for component in abs.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                components.pop();
            }
            _ => components.push(component),
        }
    }
    let mut joined = String::from(root);
    joined.push_str(&components.join("/"));
    joined
}

fn strip_root(root: &str, abs: &str) -> Result<String, Errno> {
    if root == "/" {
        return Ok(String::from(abs));
    }
    let Some(rest) = abs.strip_prefix(root.trim_end_matches('/')) else {
        return Err(Errno::ENOENT);
    };
    if rest.is_empty() {
        return Ok(String::from("/"));
    }
    if !rest.starts_with('/') {
        return Err(Errno::ENOENT);
    }
    Ok(String::from(rest))
}

pub(crate) struct FilesState<Platform: ShimPlatform, FS: ShimFS> {
    pub(crate) fs: alloc::sync::Arc<FS>,
    pub(crate) raw_descriptor_store: line::sync::RwLock<Platform, line::fd::RawDescriptorStorage>,
    max_fd: AtomicUsize,
    fd_paths: line::sync::RwLock<Platform, alloc::collections::BTreeMap<usize, CString>>,
    fd_append: line::sync::RwLock<Platform, alloc::collections::BTreeMap<usize, bool>>,
    shm_attachments: line::sync::RwLock<Platform, alloc::collections::BTreeMap<usize, i32>>,
}

impl<Platform: ShimPlatform, FS: ShimFS> FilesState<Platform, FS> {
    pub(crate) fn fork_duplicate(
        &self,
        line: &line::Line<Platform>,
        sysv_shm: &line::sync::Mutex<Platform, super::mm::SysvShmTable>,
    ) -> Self {
        fn dup_preserving_cloexec<Platform: line::sync::RawSyncPrimitivesProvider, Subsystem>(
            line: &line::Line<Platform>,
            fd: &TypedFd<Subsystem>,
        ) -> Option<TypedFd<Subsystem>>
        where
            Subsystem: line::fd::FdEnabledSubsystem,
        {
            let mut dt = line.descriptor_table_mut();
            let cloexec = dt
                .with_metadata(fd, |flags: &FileDescriptorFlags| {
                    flags.contains(FileDescriptorFlags::FD_CLOEXEC)
                })
                .unwrap_or(false);
            let narrowed = dt.with_metadata(fd, |ReopenedAccess(a)| *a).ok();
            let new_fd = dt.duplicate(fd)?;
            if cloexec {
                dt.set_fd_metadata(&new_fd, FileDescriptorFlags::FD_CLOEXEC);
            }
            if let Some(a) = narrowed {
                dt.set_fd_metadata(&new_fd, ReopenedAccess(a));
            }
            Some(new_fd)
        }

        let shm_attachments = self.shm_attachments.read().clone();
        if !shm_attachments.is_empty() {
            let mut table = sysv_shm.lock();
            table.record_inherited_attachments(shm_attachments.values().copied());
        }

        let raw_descriptor_store = self.raw_descriptor_store.read().fork_duplicate(
            |fd: &TypedFd<FS>| dup_preserving_cloexec(line, fd),
            |fd: &TypedFd<line::net::Network<Platform>>| dup_preserving_cloexec(line, fd),
            |fd: &TypedFd<line::pipes::Pipes<Platform>>| dup_preserving_cloexec(line, fd),
            |fd: &TypedFd<super::eventfd::EventfdSubsystem<Platform>>| {
                dup_preserving_cloexec(line, fd)
            },
            |fd: &TypedFd<super::epoll::EpollSubsystem<Platform, FS>>| {
                dup_preserving_cloexec(line, fd)
            },
            |fd: &TypedFd<super::unix::UnixSocketSubsystem<Platform, FS>>| {
                dup_preserving_cloexec(line, fd)
            },
            |fd: &TypedFd<super::pty::PtySubsystem<Platform>>| dup_preserving_cloexec(line, fd),
        );
        Self {
            fs: self.fs.clone(),
            raw_descriptor_store: line::sync::RwLock::new(raw_descriptor_store),
            max_fd: AtomicUsize::new(self.max_fd.load(Ordering::Relaxed)),
            fd_paths: line::sync::RwLock::new(self.fd_paths.read().clone()),
            fd_append: line::sync::RwLock::new(self.fd_append.read().clone()),
            shm_attachments: line::sync::RwLock::new(shm_attachments),
        }
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> FilesState<Platform, FS> {
    pub(crate) fn new(fs: alloc::sync::Arc<FS>) -> Self {
        Self {
            fs,
            raw_descriptor_store: line::sync::RwLock::new(line::fd::RawDescriptorStorage::new()),
            max_fd: AtomicUsize::new(usize::MAX),
            fd_paths: line::sync::RwLock::new(alloc::collections::BTreeMap::new()),
            fd_append: line::sync::RwLock::new(alloc::collections::BTreeMap::new()),
            shm_attachments: line::sync::RwLock::new(alloc::collections::BTreeMap::new()),
        }
    }

    pub(crate) fn set_max_fd(&self, max_fd: usize) {
        self.max_fd.store(max_fd, Ordering::Relaxed);
    }

    pub(crate) fn record_fd_path(&self, raw_fd: usize, path: CString) {
        self.fd_paths.write().insert(raw_fd, path);
    }

    pub(crate) fn lookup_fd_path(&self, raw_fd: usize) -> Option<CString> {
        self.fd_paths.read().get(&raw_fd).cloned()
    }

    pub(crate) fn fd_was_opened_append(&self, raw_fd: usize) -> bool {
        self.fd_append.read().get(&raw_fd).copied().unwrap_or(false)
    }

    pub(crate) fn record_fd_append(&self, raw_fd: usize) {
        self.fd_append.write().insert(raw_fd, true);
    }

    fn forget_fd_path(&self, raw_fd: usize) {
        self.fd_paths.write().remove(&raw_fd);
        self.fd_append.write().remove(&raw_fd);
    }

    pub(crate) fn record_shm_attachment(&self, addr: usize, shmid: i32) {
        self.shm_attachments.write().insert(addr, shmid);
    }

    pub(crate) fn take_shm_attachment(&self, addr: usize) -> Option<i32> {
        self.shm_attachments.write().remove(&addr)
    }

    pub(crate) fn take_all_shm_attachments(&self) -> alloc::vec::Vec<i32> {
        let mut attachments = self.shm_attachments.write();
        let shmids: alloc::vec::Vec<i32> = attachments.values().copied().collect();
        attachments.clear();
        shmids
    }

    pub(crate) fn insert_raw_fd<Subsystem: FdEnabledSubsystem>(
        &self,
        typed_fd: TypedFd<Subsystem>,
    ) -> Result<usize, TypedFd<Subsystem>> {
        let mut rds = self.raw_descriptor_store.write();
        let max_fd = self.max_fd.load(Ordering::Relaxed);
        if rds.next_free_raw_integer() > max_fd {
            return Err(typed_fd);
        }
        let raw_fd = rds.fd_into_raw_integer(typed_fd);
        Ok(raw_fd)
    }
}

pub(crate) type FlockRegistry<Platform> =
    alloc::collections::BTreeMap<(usize, usize), alloc::sync::Arc<FlockFile<Platform>>>;

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct FlockOp: i32 {
        const SH = 1;
        const EX = 2;
        const NB = 4;
        const UN = 8;
    }
}

type FlockHolder<Platform> = alloc::sync::Arc<FlockHolderInner<Platform>>;

struct FlockHolderInner<Platform: ShimPlatform> {
    id: u64,
    host: u32,
    dev: usize,
    path: [u8; SHARED_FLOCK_PATH_MAX],
    path_len: usize,
    region: usize,
    local: line::sync::Mutex<Platform, Option<alloc::sync::Arc<FlockFile<Platform>>>>,
}

impl<Platform: ShimPlatform> FlockHolderInner<Platform> {
    fn new(id: u64, host: u32, dev: usize, path: &[u8], region: usize) -> FlockHolder<Platform> {
        let mut stored = [0u8; SHARED_FLOCK_PATH_MAX];
        let len = path.len().min(SHARED_FLOCK_PATH_MAX);
        stored[..len].copy_from_slice(&path[..len]);
        alloc::sync::Arc::new(Self {
            id,
            host,
            dev,
            path: stored,
            path_len: len,
            region,
            local: line::sync::Mutex::new(None),
        })
    }

    fn key(&self) -> &[u8] {
        &self.path[..self.path_len]
    }

    fn shared_region(&self) -> Option<&'static SharedFlockRegion<Platform>> {
        (self.region != 0).then(|| unsafe { &*(self.region as *const SharedFlockRegion<Platform>) })
    }

    fn release(&self) {
        if let Some(region) = self.shared_region() {
            region.release(self.dev, self.key(), self.host, self.id);
        }
        if let Some(file) = self.local.lock().take() {
            file.unlock(self.id);
        }
    }
}

impl<Platform: ShimPlatform> Drop for FlockHolderInner<Platform> {
    fn drop(&mut self) {
        self.release();
    }
}

enum FlockLockState {
    Unlocked,
    Shared(alloc::collections::BTreeSet<u64>),
    Exclusive(u64),
}

pub(crate) struct FlockFile<Platform: RawSyncPrimitivesProvider + TimeProvider> {
    state: line::sync::Mutex<Platform, FlockLockState>,
    pollee: line::event::polling::Pollee<Platform>,
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> FlockFile<Platform> {
    fn new() -> Self {
        Self {
            state: line::sync::Mutex::new(FlockLockState::Unlocked),
            pollee: line::event::polling::Pollee::new(),
        }
    }

    fn try_lock_shared(&self, holder: u64) -> Result<(), line::event::polling::TryOpError<Errno>> {
        let mut state = self.state.lock();
        match &mut *state {
            FlockLockState::Unlocked => {
                let mut holders = alloc::collections::BTreeSet::new();
                holders.insert(holder);
                *state = FlockLockState::Shared(holders);
                Ok(())
            }
            FlockLockState::Shared(holders) => {
                holders.insert(holder);
                Ok(())
            }
            FlockLockState::Exclusive(owner) if *owner == holder => {
                let mut holders = alloc::collections::BTreeSet::new();
                holders.insert(holder);
                *state = FlockLockState::Shared(holders);
                Ok(())
            }
            FlockLockState::Exclusive(_) => Err(line::event::polling::TryOpError::TryAgain),
        }
    }

    fn try_lock_exclusive(
        &self,
        holder: u64,
    ) -> Result<(), line::event::polling::TryOpError<Errno>> {
        let mut state = self.state.lock();
        match &*state {
            FlockLockState::Unlocked => {
                *state = FlockLockState::Exclusive(holder);
                Ok(())
            }
            FlockLockState::Exclusive(owner) if *owner == holder => Ok(()),
            FlockLockState::Shared(holders) if holders.len() == 1 && holders.contains(&holder) => {
                *state = FlockLockState::Exclusive(holder);
                Ok(())
            }
            FlockLockState::Exclusive(_) | FlockLockState::Shared(_) => {
                Err(line::event::polling::TryOpError::TryAgain)
            }
        }
    }

    fn lock_shared(
        &self,
        cx: &line::event::wait::WaitContext<'_, Platform>,
        holder: u64,
        nonblock: bool,
    ) -> Result<u32, Errno> {
        self.pollee
            .wait(cx, nonblock, Events::IN, || self.try_lock_shared(holder))
            .map(|()| 0)
            .map_err(Errno::from)
    }

    fn lock_exclusive(
        &self,
        cx: &line::event::wait::WaitContext<'_, Platform>,
        holder: u64,
        nonblock: bool,
    ) -> Result<u32, Errno> {
        self.pollee
            .wait(cx, nonblock, Events::IN, || self.try_lock_exclusive(holder))
            .map(|()| 0)
            .map_err(Errno::from)
    }

    fn unlock(&self, holder: u64) {
        let mut state = self.state.lock();
        let changed = match &mut *state {
            FlockLockState::Exclusive(owner) if *owner == holder => {
                *state = FlockLockState::Unlocked;
                true
            }
            FlockLockState::Unlocked | FlockLockState::Exclusive(_) => false,
            FlockLockState::Shared(holders) => {
                let removed = holders.remove(&holder);
                if holders.is_empty() {
                    *state = FlockLockState::Unlocked;
                }
                removed
            }
        };
        drop(state);
        if changed {
            self.pollee.notify_observers(Events::IN);
        }
    }
}

const SHARED_FLOCK_CAPACITY: usize = 128;
const SHARED_FLOCK_PATH_MAX: usize = 128;
const SHARED_FLOCK_SHARED_HOLDERS: usize = 32;
const SHARED_FLOCK_WAIT_CHUNK: core::time::Duration = core::time::Duration::from_millis(25);
const SHARED_FLOCK_RECLAIM_EVERY: u32 = 40;

const FLOCK_SLOT_FREE: u32 = 0;
const FLOCK_SLOT_RESERVED: u32 = 1;
const FLOCK_SLOT_SHARED: u32 = 2;
const FLOCK_SLOT_EXCLUSIVE: u32 = 3;

enum SharedFlockOutcome {
    Acquired,
    Conflict,
    Unavailable,
}

pub(crate) struct SharedFlockTable<Platform: ShimPlatform> {
    region: Option<&'static SharedFlockRegion<Platform>>,
    degraded: AtomicU32,
}

struct SharedFlockRegion<Platform: ShimPlatform> {
    excludes: AtomicBool,
    guard: line::sync::Mutex<Platform, ()>,
    wake: Platform::RawMutex,
    slots: [SharedFlockSlot; SHARED_FLOCK_CAPACITY],
}

struct SharedFlockSlot {
    dev: AtomicUsize,
    path: [AtomicU8; SHARED_FLOCK_PATH_MAX],
    path_len: AtomicU32,
    kind: AtomicU32,
    reserver_pid: AtomicU32,
    exclusive_id: AtomicU64,
    exclusive_pid: AtomicU32,
    shared_ids: [AtomicU64; SHARED_FLOCK_SHARED_HOLDERS],
    shared_pids: [AtomicU32; SHARED_FLOCK_SHARED_HOLDERS],
}

impl SharedFlockSlot {
    fn new() -> Self {
        Self {
            dev: AtomicUsize::new(0),
            path: core::array::from_fn(|_| AtomicU8::new(0)),
            path_len: AtomicU32::new(0),
            kind: AtomicU32::new(FLOCK_SLOT_FREE),
            reserver_pid: AtomicU32::new(0),
            exclusive_id: AtomicU64::new(0),
            exclusive_pid: AtomicU32::new(0),
            shared_ids: core::array::from_fn(|_| AtomicU64::new(0)),
            shared_pids: core::array::from_fn(|_| AtomicU32::new(0)),
        }
    }

    fn key_matches(&self, dev: usize, path: &[u8]) -> bool {
        self.dev.load(Ordering::Acquire) == dev
            && self.path_len.load(Ordering::Acquire) as usize == path.len()
            && self
                .path
                .iter()
                .zip(path.iter())
                .all(|(stored, b)| stored.load(Ordering::Relaxed) == *b)
    }

    #[allow(clippy::cast_possible_truncation)]
    fn set_key(&self, dev: usize, path: &[u8]) {
        self.dev.store(dev, Ordering::Release);
        for (i, b) in path.iter().enumerate() {
            self.path[i].store(*b, Ordering::Release);
        }
        self.path_len.store(path.len() as u32, Ordering::Release);
    }

    fn shared_holder_count(&self) -> usize {
        self.shared_ids
            .iter()
            .filter(|id| id.load(Ordering::Acquire) != 0)
            .count()
    }

    fn holds_shared(&self, host: u32, id: u64) -> bool {
        self.shared_pids
            .iter()
            .zip(self.shared_ids.iter())
            .any(|(pid, sid)| {
                pid.load(Ordering::Acquire) == host && sid.load(Ordering::Acquire) == id
            })
    }

    fn first_free_shared(&self) -> Option<usize> {
        self.shared_ids
            .iter()
            .position(|id| id.load(Ordering::Acquire) == 0)
    }

    fn clear_shared(&self, host: u32, id: u64) -> bool {
        for (pid, sid) in self.shared_pids.iter().zip(self.shared_ids.iter()) {
            if pid.load(Ordering::Acquire) == host && sid.load(Ordering::Acquire) == id {
                sid.store(0, Ordering::Release);
                pid.store(0, Ordering::Release);
                return true;
            }
        }
        false
    }
}

impl<Platform: ShimPlatform> SharedFlockRegion<Platform> {
    fn holds_key(&self, i: usize, dev: usize, path: &[u8]) -> bool {
        self.slots[i].key_matches(dev, path)
    }

    fn bump(&self) {
        self.wake
            .underlying_atomic()
            .fetch_add(1, Ordering::Release);
        self.wake.wake_all();
    }

    fn release_slot(&self, i: usize, host: u32, id: u64) -> bool {
        let slot = &self.slots[i];
        let released = match slot.kind.load(Ordering::Acquire) {
            FLOCK_SLOT_RESERVED => {
                if slot.reserver_pid.load(Ordering::Acquire) == host
                    && slot.exclusive_id.load(Ordering::Acquire) == id
                {
                    slot.exclusive_id.store(0, Ordering::Release);
                    slot.exclusive_pid.store(0, Ordering::Release);
                    slot.reserver_pid.store(0, Ordering::Release);
                    slot.kind.store(FLOCK_SLOT_FREE, Ordering::Release);
                    true
                } else {
                    false
                }
            }
            FLOCK_SLOT_EXCLUSIVE => {
                if slot.exclusive_pid.load(Ordering::Acquire) == host
                    && slot.exclusive_id.load(Ordering::Acquire) == id
                {
                    slot.exclusive_id.store(0, Ordering::Release);
                    slot.exclusive_pid.store(0, Ordering::Release);
                    slot.kind.store(FLOCK_SLOT_FREE, Ordering::Release);
                    true
                } else {
                    false
                }
            }
            FLOCK_SLOT_SHARED => {
                let cleared = slot.clear_shared(host, id);
                if cleared && slot.shared_holder_count() == 0 {
                    slot.kind.store(FLOCK_SLOT_FREE, Ordering::Release);
                }
                cleared
            }
            _ => false,
        };
        if released {
            self.bump();
        }
        released
    }

    fn release(&self, dev: usize, path: &[u8], host: u32, id: u64) -> bool {
        if !self.excludes.load(Ordering::Acquire) || path.is_empty() {
            return false;
        }
        let _guard = self.guard.lock();
        for i in 0..SHARED_FLOCK_CAPACITY {
            if self.holds_key(i, dev, path) && self.release_slot(i, host, id) {
                return true;
            }
        }
        false
    }

    fn reclaim_dead(&self, platform: &Platform) -> bool {
        let mut reclaimed = false;
        for slot in &self.slots {
            match slot.kind.load(Ordering::Acquire) {
                FLOCK_SLOT_RESERVED | FLOCK_SLOT_EXCLUSIVE => {
                    let pid = slot.exclusive_pid.load(Ordering::Acquire);
                    if pid != 0 && !platform.is_process_alive(pid) {
                        slot.exclusive_id.store(0, Ordering::Release);
                        slot.exclusive_pid.store(0, Ordering::Release);
                        slot.reserver_pid.store(0, Ordering::Release);
                        slot.kind.store(FLOCK_SLOT_FREE, Ordering::Release);
                        reclaimed = true;
                    }
                }
                FLOCK_SLOT_SHARED => {
                    let mut dropped = false;
                    for (pid, sid) in slot.shared_pids.iter().zip(slot.shared_ids.iter()) {
                        let p = pid.load(Ordering::Acquire);
                        if p != 0 && !platform.is_process_alive(p) {
                            sid.store(0, Ordering::Release);
                            pid.store(0, Ordering::Release);
                            dropped = true;
                        }
                    }
                    if dropped {
                        reclaimed = true;
                        if slot.shared_holder_count() == 0 {
                            slot.kind.store(FLOCK_SLOT_FREE, Ordering::Release);
                        }
                    }
                }
                _ => {}
            }
        }
        if reclaimed {
            self.bump();
        }
        reclaimed
    }
}

impl<Platform: ShimPlatform> SharedFlockTable<Platform> {
    pub(crate) fn new(platform: &Platform) -> Self {
        let layout = core::alloc::Layout::new::<SharedFlockRegion<Platform>>();
        if let Some(ptr) = platform.shared_kernel_arena_alloc_bytes(layout) {
            Self::new_in(Some(ptr.cast::<SharedFlockRegion<Platform>>()), true)
        } else {
            line_util_log::error!(
                bytes:% = layout.size();
                "shared flock table: shared kernel arena exhausted; flock(2) excludes within \
                 this host process only"
            );
            let fallback = core::ptr::NonNull::new(unsafe { alloc::alloc::alloc_zeroed(layout) })
                .map(core::ptr::NonNull::cast::<SharedFlockRegion<Platform>>);
            if fallback.is_none() {
                line_util_log::error!(
                    bytes:% = layout.size();
                    "shared flock table: fallback allocation failed; flock(2) will not exclude \
                     at all in this host process"
                );
            }
            Self::new_in(fallback, false)
        }
    }

    fn new_in(
        ptr: Option<core::ptr::NonNull<SharedFlockRegion<Platform>>>,
        excludes: bool,
    ) -> Self {
        let Some(ptr) = ptr else {
            return Self {
                region: None,
                degraded: AtomicU32::new(0),
            };
        };
        unsafe {
            core::ptr::addr_of_mut!((*ptr.as_ptr()).excludes).write(AtomicBool::new(excludes));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).guard).write(line::sync::Mutex::new(()));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).wake)
                .write(<Platform as line::platform::RawMutexProvider>::RawMutex::INIT);
            for i in 0..SHARED_FLOCK_CAPACITY {
                core::ptr::addr_of_mut!((*ptr.as_ptr()).slots[i]).write(SharedFlockSlot::new());
            }
        }
        Self {
            region: Some(unsafe { &*ptr.as_ptr() }),
            degraded: AtomicU32::new(0),
        }
    }

    #[cfg(test)]
    pub(crate) fn new_local() -> Self {
        let layout = core::alloc::Layout::new::<SharedFlockRegion<Platform>>();
        let ptr = core::ptr::NonNull::new(unsafe { alloc::alloc::alloc_zeroed(layout) })
            .expect("shared flock table: test allocation failed")
            .cast::<SharedFlockRegion<Platform>>();
        Self::new_in(Some(ptr), true)
    }

    #[cfg(test)]
    pub(crate) fn new_absent() -> Self {
        Self::new_in(None, false)
    }

    fn region(&self) -> Option<&SharedFlockRegion<Platform>> {
        self.region
    }

    fn region_addr(&self) -> usize {
        self.region.map_or(0, |r| core::ptr::from_ref(r) as usize)
    }

    fn find_held(
        &self,
        region: &SharedFlockRegion<Platform>,
        dev: usize,
        path: &[u8],
    ) -> Option<usize> {
        (0..SHARED_FLOCK_CAPACITY).find(|i| {
            region.holds_key(*i, dev, path)
                && region.slots[*i].kind.load(Ordering::Acquire) != FLOCK_SLOT_FREE
        })
    }

    fn claim_free(
        &self,
        region: &SharedFlockRegion<Platform>,
        dev: usize,
        path: &[u8],
        host: u32,
        id: u64,
    ) -> Option<usize> {
        for i in 0..SHARED_FLOCK_CAPACITY {
            let slot = &region.slots[i];
            if slot.kind.load(Ordering::Acquire) != FLOCK_SLOT_FREE {
                continue;
            }
            slot.set_key(dev, path);
            slot.reserver_pid.store(host, Ordering::Release);
            slot.exclusive_id.store(id, Ordering::Release);
            slot.exclusive_pid.store(host, Ordering::Release);
            slot.kind.store(FLOCK_SLOT_RESERVED, Ordering::Release);
            return Some(i);
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn try_lock(
        &self,
        region: &SharedFlockRegion<Platform>,
        platform: &Platform,
        dev: usize,
        path: &[u8],
        host: u32,
        id: u64,
        exclusive: bool,
    ) -> SharedFlockOutcome {
        let _guard = region.guard.lock();
        let idx = match self.find_held(region, dev, path) {
            Some(i) => i,
            None => match self.claim_free(region, dev, path, host, id) {
                Some(i) => i,
                None if region.reclaim_dead(platform) => {
                    if let Some(i) = self.claim_free(region, dev, path, host, id) {
                        i
                    } else {
                        self.log_degraded();
                        return SharedFlockOutcome::Unavailable;
                    }
                }
                None => {
                    self.log_degraded();
                    return SharedFlockOutcome::Unavailable;
                }
            },
        };
        let slot = &region.slots[idx];
        match slot.kind.load(Ordering::Acquire) {
            FLOCK_SLOT_RESERVED => {
                if slot.reserver_pid.load(Ordering::Acquire) != host
                    || slot.exclusive_id.load(Ordering::Acquire) != id
                {
                    return SharedFlockOutcome::Conflict;
                }
                slot.kind.store(
                    if exclusive {
                        FLOCK_SLOT_EXCLUSIVE
                    } else {
                        FLOCK_SLOT_SHARED
                    },
                    Ordering::Release,
                );
                if !exclusive {
                    self.move_to_shared(slot, host, id);
                }
                region.bump();
                SharedFlockOutcome::Acquired
            }
            FLOCK_SLOT_EXCLUSIVE => {
                if slot.exclusive_pid.load(Ordering::Acquire) != host
                    || slot.exclusive_id.load(Ordering::Acquire) != id
                {
                    return SharedFlockOutcome::Conflict;
                }
                if !exclusive {
                    slot.kind.store(FLOCK_SLOT_SHARED, Ordering::Release);
                    self.move_to_shared(slot, host, id);
                }
                region.bump();
                SharedFlockOutcome::Acquired
            }
            FLOCK_SLOT_SHARED => {
                if slot.holds_shared(host, id) {
                    if exclusive {
                        if slot.shared_holder_count() != 1 {
                            return SharedFlockOutcome::Conflict;
                        }
                        slot.clear_shared(host, id);
                        slot.exclusive_id.store(id, Ordering::Release);
                        slot.exclusive_pid.store(host, Ordering::Release);
                        slot.kind.store(FLOCK_SLOT_EXCLUSIVE, Ordering::Release);
                    }
                    region.bump();
                    return SharedFlockOutcome::Acquired;
                }
                if exclusive {
                    return SharedFlockOutcome::Conflict;
                }
                if let Some(j) = slot.first_free_shared() {
                    slot.shared_ids[j].store(id, Ordering::Release);
                    slot.shared_pids[j].store(host, Ordering::Release);
                    region.bump();
                    SharedFlockOutcome::Acquired
                } else {
                    self.log_degraded();
                    SharedFlockOutcome::Unavailable
                }
            }
            _ => SharedFlockOutcome::Conflict,
        }
    }

    fn move_to_shared(&self, slot: &SharedFlockSlot, host: u32, id: u64) {
        if let Some(j) = slot.first_free_shared() {
            slot.exclusive_id.store(0, Ordering::Release);
            slot.exclusive_pid.store(0, Ordering::Release);
            slot.shared_ids[j].store(id, Ordering::Release);
            slot.shared_pids[j].store(host, Ordering::Release);
        } else {
            slot.exclusive_id.store(id, Ordering::Release);
            slot.exclusive_pid.store(host, Ordering::Release);
            slot.kind.store(FLOCK_SLOT_EXCLUSIVE, Ordering::Release);
            self.log_degraded();
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn lock(
        &self,
        platform: &Platform,
        dev: usize,
        path: &[u8],
        host: u32,
        id: u64,
        exclusive: bool,
        nonblock: bool,
        interrupted: &dyn Fn() -> bool,
    ) -> Option<Result<(), Errno>> {
        if path.is_empty() || path.len() > SHARED_FLOCK_PATH_MAX {
            self.log_degraded();
            return None;
        }
        let Some(region) = self.region() else {
            self.log_degraded();
            return None;
        };
        if !region.excludes.load(Ordering::Acquire) {
            self.log_degraded();
            return None;
        }
        let mut chunks = 0u32;
        loop {
            match self.try_lock(region, platform, dev, path, host, id, exclusive) {
                SharedFlockOutcome::Acquired => return Some(Ok(())),
                SharedFlockOutcome::Unavailable => return None,
                SharedFlockOutcome::Conflict => {
                    if nonblock {
                        return Some(Err(Errno::EWOULDBLOCK));
                    }
                    if interrupted() {
                        return Some(Err(Errno::EINTR));
                    }
                    let sampled = region.wake.underlying_atomic().load(Ordering::Acquire);
                    let _ = region
                        .wake
                        .block_or_timeout(sampled, SHARED_FLOCK_WAIT_CHUNK);
                    chunks = chunks.wrapping_add(1);
                    if chunks.is_multiple_of(SHARED_FLOCK_RECLAIM_EVERY) {
                        let _guard = region.guard.lock();
                        region.reclaim_dead(platform);
                    }
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn unlock(&self, dev: usize, path: &[u8], host: u32, id: u64) -> bool {
        self.region()
            .is_some_and(|r| r.release(dev, path, host, id))
    }

    #[cfg(test)]
    pub(crate) fn excludes(&self) -> bool {
        self.region()
            .is_some_and(|r| r.excludes.load(Ordering::Acquire))
    }

    fn log_degraded(&self) {
        let n = self.degraded.fetch_add(1, Ordering::Relaxed);
        if n.trailing_zeros() >= 6 {
            line_util_log::warn!(
                capacity:% = SHARED_FLOCK_CAPACITY,
                degraded:% = n + 1;
                "flock(2): shared lock table cannot hold this file; excluding within this host \
                 process only"
            );
        }
    }
}

const SHARED_RECORD_LOCK_ROWS: usize = 256;
const SHARED_RECORD_LOCK_PATH_MAX: usize = 128;
const SHARED_RECORD_LOCK_WAIT_CHUNK: core::time::Duration = core::time::Duration::from_millis(25);
const SHARED_RECORD_LOCK_RECLAIM_EVERY: u32 = 40;

enum SharedRecordLockOutcome {
    Applied,
    Conflict,
    Full,
}

pub(crate) enum SharedRecordLockQuery {
    NoConflict,
    Conflict {
        guest_pid: i32,
        write: bool,
        start: u64,
        end: u64,
    },
    Unavailable,
}

struct SharedRecordLockRow {
    dev: AtomicUsize,
    path: [AtomicU8; SHARED_RECORD_LOCK_PATH_MAX],
    path_len: AtomicU32,
    host_pid: AtomicU32,
    guest_pid: AtomicI32,
    write: AtomicBool,
    start: AtomicU64,
    end: AtomicU64,
}

impl SharedRecordLockRow {
    fn new() -> Self {
        Self {
            dev: AtomicUsize::new(0),
            path: core::array::from_fn(|_| AtomicU8::new(0)),
            path_len: AtomicU32::new(0),
            host_pid: AtomicU32::new(0),
            guest_pid: AtomicI32::new(0),
            write: AtomicBool::new(false),
            start: AtomicU64::new(0),
            end: AtomicU64::new(0),
        }
    }

    fn is_free(&self) -> bool {
        self.path_len.load(Ordering::Acquire) == 0
    }

    fn key_matches(&self, dev: usize, path: &[u8]) -> bool {
        self.dev.load(Ordering::Acquire) == dev
            && self.path_len.load(Ordering::Acquire) as usize == path.len()
            && self
                .path
                .iter()
                .zip(path.iter())
                .all(|(stored, b)| stored.load(Ordering::Relaxed) == *b)
    }

    fn owned_by(&self, host: u32, guest: i32) -> bool {
        self.host_pid.load(Ordering::Acquire) == host
            && self.guest_pid.load(Ordering::Acquire) == guest
    }

    fn overlaps(&self, start: u64, end: u64) -> bool {
        self.start.load(Ordering::Acquire) < end && start < self.end.load(Ordering::Acquire)
    }

    fn claim(&self) -> (bool, u64, u64) {
        (
            self.write.load(Ordering::Acquire),
            self.start.load(Ordering::Acquire),
            self.end.load(Ordering::Acquire),
        )
    }

    #[allow(clippy::cast_possible_truncation, clippy::too_many_arguments)]
    fn set(
        &self,
        dev: usize,
        path: &[u8],
        host: u32,
        guest: i32,
        write: bool,
        start: u64,
        end: u64,
    ) {
        self.dev.store(dev, Ordering::Release);
        for (i, b) in path.iter().enumerate() {
            self.path[i].store(*b, Ordering::Release);
        }
        self.path_len.store(path.len() as u32, Ordering::Release);
        self.host_pid.store(host, Ordering::Release);
        self.guest_pid.store(guest, Ordering::Release);
        self.write.store(write, Ordering::Release);
        self.start.store(start, Ordering::Release);
        self.end.store(end, Ordering::Release);
    }

    fn clear(&self) {
        self.path_len.store(0, Ordering::Release);
        self.host_pid.store(0, Ordering::Release);
        self.guest_pid.store(0, Ordering::Release);
    }
}

struct SharedRecordLockRegion<Platform: ShimPlatform> {
    excludes: AtomicBool,
    guard: line::sync::Mutex<Platform, ()>,
    wake: Platform::RawMutex,
    rows: [SharedRecordLockRow; SHARED_RECORD_LOCK_ROWS],
}

impl<Platform: ShimPlatform> SharedRecordLockRegion<Platform> {
    fn bump(&self) {
        self.wake
            .underlying_atomic()
            .fetch_add(1, Ordering::Release);
        self.wake.wake_all();
    }

    fn free_row_count(&self) -> usize {
        self.rows.iter().filter(|r| r.is_free()).count()
    }

    fn reclaim_dead(&self, platform: &Platform) -> bool {
        let mut reclaimed = false;
        for row in &self.rows {
            let host = row.host_pid.load(Ordering::Acquire);
            if !row.is_free() && host != 0 && !platform.is_process_alive(host) {
                row.clear();
                reclaimed = true;
            }
        }
        if reclaimed {
            self.bump();
        }
        reclaimed
    }
}

pub(crate) struct SharedRecordLockTable<Platform: ShimPlatform> {
    region: Option<&'static SharedRecordLockRegion<Platform>>,
    degraded: AtomicU32,
}

impl<Platform: ShimPlatform> SharedRecordLockTable<Platform> {
    pub(crate) fn new(platform: &Platform) -> Self {
        let layout = core::alloc::Layout::new::<SharedRecordLockRegion<Platform>>();
        if let Some(ptr) = platform.shared_kernel_arena_alloc_bytes(layout) {
            Self::new_in(Some(ptr.cast::<SharedRecordLockRegion<Platform>>()), true)
        } else {
            line_util_log::error!(
                bytes:% = layout.size();
                "shared record lock table: shared kernel arena exhausted; fcntl(2) record locks \
                 exclude within this host process only"
            );
            let fallback = core::ptr::NonNull::new(unsafe { alloc::alloc::alloc_zeroed(layout) })
                .map(core::ptr::NonNull::cast::<SharedRecordLockRegion<Platform>>);
            if fallback.is_none() {
                line_util_log::error!(
                    bytes:% = layout.size();
                    "shared record lock table: fallback allocation failed; fcntl(2) record locks \
                     will not exclude at all in this host process"
                );
            }
            Self::new_in(fallback, false)
        }
    }

    fn new_in(
        ptr: Option<core::ptr::NonNull<SharedRecordLockRegion<Platform>>>,
        excludes: bool,
    ) -> Self {
        let Some(ptr) = ptr else {
            return Self {
                region: None,
                degraded: AtomicU32::new(0),
            };
        };
        unsafe {
            core::ptr::addr_of_mut!((*ptr.as_ptr()).excludes).write(AtomicBool::new(excludes));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).guard).write(line::sync::Mutex::new(()));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).wake)
                .write(<Platform as line::platform::RawMutexProvider>::RawMutex::INIT);
            for i in 0..SHARED_RECORD_LOCK_ROWS {
                core::ptr::addr_of_mut!((*ptr.as_ptr()).rows[i]).write(SharedRecordLockRow::new());
            }
        }
        Self {
            region: Some(unsafe { &*ptr.as_ptr() }),
            degraded: AtomicU32::new(0),
        }
    }

    #[cfg(test)]
    pub(crate) fn new_local() -> Self {
        let layout = core::alloc::Layout::new::<SharedRecordLockRegion<Platform>>();
        let ptr = core::ptr::NonNull::new(unsafe { alloc::alloc::alloc_zeroed(layout) })
            .expect("shared record lock table: test allocation failed")
            .cast::<SharedRecordLockRegion<Platform>>();
        Self::new_in(Some(ptr), true)
    }

    #[cfg(test)]
    pub(crate) fn new_absent() -> Self {
        Self::new_in(None, false)
    }

    fn region(&self) -> Option<&SharedRecordLockRegion<Platform>> {
        self.region
    }

    fn excludes(&self) -> bool {
        self.region()
            .is_some_and(|r| r.excludes.load(Ordering::Acquire))
    }

    fn log_degraded(&self) {
        let n = self.degraded.fetch_add(1, Ordering::Relaxed);
        if n.trailing_zeros() >= 6 {
            line_util_log::warn!(
                rows:% = SHARED_RECORD_LOCK_ROWS,
                degraded:% = n + 1;
                "fcntl(2): shared record lock table cannot hold this lock; excluding within this \
                 host process only"
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn try_apply(
        &self,
        region: &SharedRecordLockRegion<Platform>,
        platform: &Platform,
        dev: usize,
        path: &[u8],
        host: u32,
        guest: i32,
        start: u64,
        end: u64,
        write: bool,
        unlock: bool,
    ) -> SharedRecordLockOutcome {
        let _guard = region.guard.lock();
        for _ in 0..2 {
            let mut mine: alloc::vec::Vec<(usize, bool, u64, u64)> = alloc::vec::Vec::new();
            let mut parts = 0usize;
            let mut conflict = false;
            for (i, row) in region.rows.iter().enumerate() {
                if row.is_free() || !row.key_matches(dev, path) {
                    continue;
                }
                if !row.owned_by(host, guest) {
                    if !unlock && row.overlaps(start, end) && (write || row.claim().0) {
                        conflict = true;
                    }
                    continue;
                }
                if row.overlaps(start, end) {
                    let (w, rs, re) = row.claim();
                    parts += usize::from(rs < start) + usize::from(re > end);
                    mine.push((i, w, rs, re));
                }
            }
            if conflict && region.reclaim_dead(platform) {
                continue;
            }
            if conflict {
                return SharedRecordLockOutcome::Conflict;
            }
            let needed = parts + usize::from(!unlock);
            if needed > mine.len() + region.free_row_count() {
                return SharedRecordLockOutcome::Full;
            }
            let mut pool: alloc::vec::Vec<usize> = mine.iter().map(|m| m.0).collect();
            for (i, row) in region.rows.iter().enumerate() {
                if row.is_free() {
                    pool.push(i);
                }
            }
            for (i, _, _, _) in &mine {
                region.rows[*i].clear();
            }
            let mut at = 0usize;
            for (_, w, rs, re) in &mine {
                if *rs < start {
                    region.rows[pool[at]].set(dev, path, host, guest, *w, *rs, start);
                    at += 1;
                }
                if *re > end {
                    region.rows[pool[at]].set(dev, path, host, guest, *w, end, *re);
                    at += 1;
                }
            }
            if !unlock {
                region.rows[pool[at]].set(dev, path, host, guest, write, start, end);
            }
            region.bump();
            return SharedRecordLockOutcome::Applied;
        }
        SharedRecordLockOutcome::Conflict
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply(
        &self,
        platform: &Platform,
        dev: usize,
        path: &[u8],
        host: u32,
        guest: i32,
        start: u64,
        end: u64,
        write: bool,
        unlock: bool,
        nonblocking: bool,
        interrupted: &dyn Fn() -> bool,
    ) -> Option<Result<(), Errno>> {
        let Some(region) = self.region() else {
            self.log_degraded();
            return None;
        };
        if path.is_empty() || path.len() > SHARED_RECORD_LOCK_PATH_MAX || !self.excludes() {
            self.log_degraded();
            return None;
        }
        let mut chunks = 0u32;
        loop {
            match self.try_apply(
                region, platform, dev, path, host, guest, start, end, write, unlock,
            ) {
                SharedRecordLockOutcome::Applied => return Some(Ok(())),
                SharedRecordLockOutcome::Full => return Some(Err(Errno::ENOLCK)),
                SharedRecordLockOutcome::Conflict => {
                    if nonblocking {
                        return Some(Err(Errno::EAGAIN));
                    }
                    if interrupted() {
                        return Some(Err(Errno::EINTR));
                    }
                    let sampled = region.wake.underlying_atomic().load(Ordering::Acquire);
                    let _ = region
                        .wake
                        .block_or_timeout(sampled, SHARED_RECORD_LOCK_WAIT_CHUNK);
                    chunks = chunks.wrapping_add(1);
                    if chunks.is_multiple_of(SHARED_RECORD_LOCK_RECLAIM_EVERY) {
                        let _guard = region.guard.lock();
                        region.reclaim_dead(platform);
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn conflicting_claim(
        &self,
        dev: usize,
        path: &[u8],
        host: u32,
        guest: i32,
        start: u64,
        end: u64,
        want_write: bool,
    ) -> SharedRecordLockQuery {
        if path.is_empty() || path.len() > SHARED_RECORD_LOCK_PATH_MAX || !self.excludes() {
            return SharedRecordLockQuery::Unavailable;
        }
        let Some(region) = self.region() else {
            return SharedRecordLockQuery::Unavailable;
        };
        let _guard = region.guard.lock();
        for row in &region.rows {
            if row.is_free() || !row.key_matches(dev, path) || row.owned_by(host, guest) {
                continue;
            }
            let (write, rs, re) = row.claim();
            if rs < end && start < re && (want_write || write) {
                return SharedRecordLockQuery::Conflict {
                    guest_pid: row.guest_pid.load(Ordering::Acquire),
                    write,
                    start: rs,
                    end: re,
                };
            }
        }
        SharedRecordLockQuery::NoConflict
    }

    pub(crate) fn release_process(&self, host: u32, guest: i32) {
        let Some(region) = self.region() else {
            return;
        };
        if !self.excludes() {
            return;
        }
        let _guard = region.guard.lock();
        let mut released = false;
        for row in &region.rows {
            if !row.is_free() && row.owned_by(host, guest) {
                row.clear();
                released = true;
            }
        }
        if released {
            region.bump();
        }
    }
}

#[derive(Clone)]
pub(crate) struct RecordLock {
    key: (usize, usize),
    pid: i32,
    write: bool,
    start: u64,
    end: u64,
}

impl RecordLock {
    fn overlaps(&self, start: u64, end: u64) -> bool {
        self.start < end && start < self.end
    }
}

#[derive(Debug)]
enum FsPath {
    Absolute { path: CString },
    Cwd,
    FdRelative { fd: u32, path: CString },
    Fd(u32),
}

pub const PATH_MAX: usize = 4096;

impl FsPath {
    fn new(
        dirfd: i32,
        path: impl path::Arg,
        get_cwd: impl FnOnce() -> String,
        root: &str,
    ) -> Result<Self, Errno> {
        let path_str = path.as_rust_str()?;
        if path_str.len() > PATH_MAX {
            return Err(Errno::ENAMETOOLONG);
        }
        let fs_path = if path_str.starts_with('/') {
            let cpath = if root == "/" {
                path.to_c_str()?.into_owned()
            } else {
                CString::new(join_root(root, path_str)).map_err(|_| Errno::EINVAL)?
            };
            FsPath::Absolute { path: cpath }
        } else if dirfd >= 0 {
            let dirfd = u32::try_from(dirfd).expect("dirfd >= 0");
            if path_str.is_empty() {
                FsPath::Fd(dirfd)
            } else {
                let cpath = path.to_c_str()?.into_owned();
                FsPath::FdRelative {
                    fd: dirfd,
                    path: cpath,
                }
            }
        } else if dirfd == line_common_linux::AT_FDCWD {
            if path_str.is_empty() {
                FsPath::Cwd
            } else {
                let mut abs = get_cwd();
                abs.push_str(path_str);
                let abs = join_root(root, &abs);
                let cpath = CString::new(abs).map_err(|_| Errno::EINVAL)?;
                FsPath::Absolute { path: cpath }
            }
        } else {
            return Err(Errno::EBADF);
        };
        Ok(fs_path)
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    fn get_umask(&self) -> Mode {
        self.fs.borrow().umask()
    }

    fn proc_fd_target(&self, files: &FilesState<Platform, FS>, fd: usize) -> String {
        let stdio_default = match fd {
            0 => Some("/dev/stdin"),
            1 => Some("/dev/stdout"),
            2 => Some("/dev/stderr"),
            _ => None,
        };
        files
            .lookup_fd_path(fd)
            .and_then(|p| p.into_string().ok())
            .unwrap_or_else(|| match stdio_default {
                Some(default) => default.to_string(),
                None => alloc::format!("anon_inode:[fd{fd}]"),
            })
    }

    fn refresh_proc_fd_snapshot(&self, path: &str) {
        let Some(rest) = path.strip_prefix("/proc/") else {
            return;
        };
        let Some((owner, tail)) = rest.split_once('/') else {
            return;
        };
        let own_pid = self.pid.get().to_string();
        if owner != "self" && owner != "thread-self" && owner != own_pid {
            return;
        }
        if !matches!(tail, "fd" | "fdinfo")
            && !tail.starts_with("fd/")
            && !tail.starts_with("fdinfo/")
        {
            return;
        }
        let snapshot: alloc::vec::Vec<(u32, String)> = {
            let files = self.files.borrow();
            let alive: alloc::vec::Vec<usize> =
                files.raw_descriptor_store.read().iter_alive().collect();
            alive
                .into_iter()
                .filter_map(|raw| {
                    let fd = u32::try_from(raw).ok()?;
                    Some((fd, self.proc_fd_target(&files, raw)))
                })
                .collect()
        };
        let fds: alloc::vec::Vec<(i32, String)> = snapshot
            .into_iter()
            .filter_map(|(fd, target)| Some((i32::try_from(fd).ok()?, target)))
            .collect();
        self.global
            .proc_self_info
            .write()
            .with_mut(self.pid.get(), |info| {
                info.fds = Some(alloc::sync::Arc::new(move || fds.clone()));
            });
    }

    pub(crate) fn resolve_path(&self, path: impl path::Arg) -> Result<CString, Errno> {
        let path_str = path.as_rust_str().map_err(|_| Errno::EINVAL)?;
        if path_str.is_empty() {
            return Err(Errno::ENOENT);
        }
        let root = self.fs.borrow().root.read().clone();
        if path_str.starts_with('/') {
            self.refresh_proc_fd_snapshot(path_str);
            CString::new(join_root(&root, path_str)).map_err(|_| Errno::EINVAL)
        } else {
            let mut cwd = self.fs.borrow().cwd.read().clone();
            cwd.push_str(path_str);
            CString::new(join_root(&root, &cwd)).map_err(|_| Errno::EINVAL)
        }
    }

    fn fs_path(&self, dirfd: i32, pathname: impl path::Arg) -> Result<FsPath, Errno> {
        let get_cwd = || self.fs.borrow().cwd.read().clone();
        let root = self.fs.borrow().root.read().clone();
        FsPath::new(dirfd, pathname, get_cwd, &root)
    }

    fn rooted_cwd(&self) -> String {
        let fs = self.fs.borrow();
        let root = fs.root.read().clone();
        let cwd = fs.cwd.read().clone();
        join_root(&root, &cwd)
    }

    fn join_dir_relative_path(dir_path: &CString, relative: &CString) -> Result<CString, Errno> {
        let mut joined = dir_path.to_str().map_err(|_| Errno::EINVAL)?.to_string();
        if !joined.ends_with('/') {
            joined.push('/');
        }
        joined.push_str(relative.to_str().map_err(|_| Errno::EINVAL)?);
        CString::new(joined).map_err(|_| Errno::EINVAL)
    }

    fn resolve_dirfd_path(&self, fd: u32) -> Result<CString, Errno> {
        self.files
            .borrow()
            .lookup_fd_path(fd as usize)
            .ok_or(Errno::EBADF)
    }

    fn resolve_path_at(&self, dirfd: i32, pathname: impl path::Arg) -> Result<CString, Errno> {
        let fs_path = self.fs_path(dirfd, pathname)?;
        let resolved = match fs_path {
            FsPath::Absolute { path } => path,
            FsPath::Cwd | FsPath::Fd(_) => return Err(Errno::ENOENT),
            FsPath::FdRelative { fd, path } => {
                let dir_path = self.resolve_dirfd_path(fd)?;
                Self::join_dir_relative_path(&dir_path, &path)?
            }
        };
        if let Ok(resolved_str) = resolved.to_str() {
            self.refresh_proc_fd_snapshot(resolved_str);
        }
        Ok(resolved)
    }

    pub(crate) fn do_open(
        &self,
        path: impl path::Arg,
        flags: OFlags,
        mode: Mode,
    ) -> Result<TypedFd<FS>, Errno> {
        let mode = mode & !self.get_umask();
        self.files
            .borrow()
            .fs
            .open(path, flags - OFlags::CLOEXEC, mode)
            .map_err(Errno::from)
    }

    fn do_openat(
        &self,
        dirfd: i32,
        pathname: impl path::Arg,
        flags: OFlags,
        mode: Mode,
    ) -> Result<TypedFd<FS>, Errno> {
        let path = self.resolve_path_at(dirfd, pathname)?;
        self.do_open(path, flags, mode)
    }

    fn insert_raw_file_fd_with_path(
        &self,
        file: TypedFd<FS>,
        flags: OFlags,
        path: Option<CString>,
    ) -> Result<u32, Errno> {
        if flags.contains(OFlags::CLOEXEC) {
            let None = self
                .global
                .line
                .descriptor_table_mut()
                .set_fd_metadata(&file, FileDescriptorFlags::FD_CLOEXEC)
            else {
                unreachable!()
            };
        }
        if let Some(path) = &path
            && let Some(stream) = stdio_stream_for_path(path)
        {
            let _ = self
                .global
                .line
                .descriptor_table_mut()
                .set_entry_metadata(&file, stream);
            let _ = self.global.line.descriptor_table_mut().set_entry_metadata(
                &file,
                crate::StdioStatusFlags(flags & OFlags::STATUS_FLAGS_MASK),
            );
        }
        if let Some(path) = &path
            && is_evdev_path(path)
        {
            let _ = self
                .global
                .line
                .descriptor_table_mut()
                .set_entry_metadata(&file, EvdevFd);
        }
        if let Some(path) = &path
            && is_dri_path(path)
        {
            let _ = self
                .global
                .line
                .descriptor_table_mut()
                .set_entry_metadata(&file, DriFd);
        }
        if let Some(path) = &path
            && is_dev_shm_path(path)
        {
            let _ = self
                .global
                .line
                .descriptor_table_mut()
                .set_entry_metadata(&file, MemfdMarker);
        }
        let files = self.files.borrow();
        let raw_fd = files.insert_raw_fd(file).map_err(|file| {
            files.fs.close(&file).unwrap();
            Errno::EMFILE
        })?;
        if let Some(path) = path {
            files.record_fd_path(raw_fd, path);
        }
        if flags.contains(OFlags::APPEND) {
            files.record_fd_append(raw_fd);
        }
        Ok(u32::try_from(raw_fd).unwrap())
    }

    pub(crate) fn sys_umask(&self, new_mask: u32) -> Mode {
        let new_mask = Mode::from_bits_truncate(new_mask) & (Mode::RWXU | Mode::RWXG | Mode::RWXO);
        let old_mask = self
            .fs
            .borrow()
            .umask
            .swap(new_mask.bits(), Ordering::Relaxed);
        Mode::from_bits_retain(old_mask)
    }

    pub fn sys_open(&self, path: impl path::Arg, flags: OFlags, mode: Mode) -> Result<u32, Errno> {
        let path = self.resolve_path(path)?;
        self.do_open_resolved(path, flags, mode)
    }

    pub fn sys_openat(
        &self,
        dirfd: i32,
        pathname: impl path::Arg,
        flags: OFlags,
        mode: Mode,
    ) -> Result<u32, Errno> {
        let path = self.resolve_path_at(dirfd, pathname)?;
        if flags.contains(OFlags::TMPFILE) {
            return self.open_tmpfile(&path, flags, mode);
        }
        let watching =
            self.inotify_is_watching() && flags.intersects(OFlags::CREAT | OFlags::TRUNC);
        let existed = watching && self.files.borrow().fs.file_status(path.clone()).is_ok();
        let result = self.do_open_resolved(path.clone(), flags, mode);
        if watching && result.is_ok() {
            use super::inotify::{IN_CREATE, IN_MODIFY};
            if !existed && flags.contains(OFlags::CREAT) {
                self.inotify_path(&path, IN_CREATE, false);
            } else if existed && flags.contains(OFlags::TRUNC) {
                self.inotify_path(&path, IN_MODIFY, false);
            }
        }
        line_util_log::debug!(
            tid:% = self.tid.get(), path:% = path.to_string_lossy(), fd:? = result.as_ref().ok(), flags:? = flags;
            "sys_openat"
        );
        result
    }

    fn open_tmpfile(&self, dir: &CString, flags: OFlags, mode: Mode) -> Result<u32, Errno> {
        static NEXT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
        if !flags.intersects(OFlags::WRONLY | OFlags::RDWR) {
            return Err(Errno::EINVAL);
        }
        let dir_str = dir.to_str().map_err(|_| Errno::EINVAL)?;
        let is_dir = self
            .files
            .borrow()
            .fs
            .file_status(dir.clone())
            .is_ok_and(|st| st.file_type == line::fs::FileType::Directory);
        if !is_dir {
            return Err(Errno::ENOTDIR);
        }
        let name = alloc::format!(
            "{}/.line-tmpfile-{}-{}",
            dir_str.trim_end_matches('/'),
            self.pid.get(),
            NEXT.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
        );
        let path = CString::new(name).map_err(|_| Errno::EINVAL)?;
        let open_flags = (flags & !(OFlags::TMPFILE)) | OFlags::CREAT | OFlags::EXCL;
        let fd = self.do_open_resolved(path.clone(), open_flags, mode)?;
        self.files.borrow().fs.unlink(path).map_err(Errno::from)?;
        Ok(fd)
    }

    fn do_open_resolved(&self, path: CString, flags: OFlags, mode: Mode) -> Result<u32, Errno> {
        let path_str = path.to_str().unwrap_or_default();
        if path_str == "/dev/ptmx" {
            let (master, _id) = self.global.ptmx_open();
            return self.insert_raw_pty_fd(master, flags, path);
        }
        if path_str == "/dev/pts" {
            self.global.sync_pts_registry();
        }
        if let Some(id_str) = path_str.strip_prefix("/dev/pts/")
            && let Ok(id) = id_str.parse::<u32>()
        {
            let slave = self.global.pts_open(id)?;
            return self.insert_raw_pty_fd(slave, flags, path);
        }
        if let Some(fd_str) = path_str
            .strip_prefix("/proc/self/fd/")
            .or_else(|| path_str.strip_prefix("/dev/fd/"))
            .or_else(|| {
                path_str.strip_prefix("/proc/").and_then(|rest| {
                    rest.strip_prefix(alloc::format!("{}/fd/", self.pid.get()).as_str())
                })
            })
            && let Ok(fd) = fd_str.parse::<usize>()
        {
            self.check_raw_fd_exists(i32::try_from(fd).map_err(|_| Errno::ENOENT)?)
                .map_err(|_| Errno::ENOENT)?;
            let target = self.files.borrow().lookup_fd_path(fd);
            return match target {
                Some(target) if target != path => self.do_open_resolved(
                    target,
                    flags & !(OFlags::CREAT | OFlags::EXCL | OFlags::TRUNC),
                    mode,
                ),
                None => {
                    let reopenable = self
                        .files
                        .borrow()
                        .run_on_raw_fd(
                            fd,
                            |_fd| true,
                            |_fd| false,
                            |_fd| true,
                            |_fd| false,
                            |_fd| false,
                            |_fd| false,
                            |_fd| false,
                            |_fd| false,
                            |_fd| false,
                            |_fd| false,
                        )
                        .unwrap_or(false);
                    if !reopenable {
                        return Err(Errno::ENXIO);
                    }
                    let new_fd = self
                        .do_dup_inner(
                            fd,
                            if flags.contains(OFlags::CLOEXEC) {
                                OFlags::CLOEXEC
                            } else {
                                OFlags::empty()
                            },
                            DupFdRequest::LowestAtOrAbove(0),
                        )
                        .map_err(|_| Errno::EMFILE)?;
                    let access = flags & ACCESS_MODE_MASK;
                    if access != OFlags::RDWR {
                        let files = self.files.borrow();
                        let _ = files.run_on_raw_fd(
                            new_fd,
                            |typed| {
                                self.global
                                    .line
                                    .descriptor_table_mut()
                                    .set_fd_metadata(typed, ReopenedAccess(access));
                            },
                            |_| {},
                            |_| {},
                            |_| {},
                            |_| {},
                            |_| {},
                            |_| {},
                            |_| {},
                            |_| {},
                            |_| {},
                        );
                    }
                    Ok(u32::try_from(new_fd).unwrap())
                }
                _ => Err(Errno::ENXIO),
            };
        }
        if let Ok(status) = self.files.borrow().fs.symlink_metadata(path.as_c_str())
            && status.file_type == line::fs::FileType::Fifo
        {
            return self.open_fifo(status.node_info, flags, path);
        }
        self.refresh_from_spill(path_str);
        let creating_spilled_file = flags.contains(OFlags::CREAT)
            && self.spill_enabled_for(path_str)
            && self.files.borrow().fs.file_status(path.as_c_str()).is_err();
        let file = match self.do_open(path.clone(), flags, mode) {
            Ok(file) => file,
            Err(Errno::ENOENT) if self.materialize_shared_publish(path_str) => {
                self.do_open(path.clone(), flags, mode)?
            }
            Err(errno) => return Err(errno),
        };
        let truncating =
            flags.contains(OFlags::TRUNC) && flags.intersects(OFlags::WRONLY | OFlags::RDWR);
        if creating_spilled_file || truncating {
            self.publish_spilled(path_str, SpillEdit::Reset);
        }
        self.insert_raw_file_fd_with_path(file, flags, Some(path))
    }

    fn open_fifo(
        &self,
        node_info: line::fs::NodeInfo,
        flags: OFlags,
        path: CString,
    ) -> Result<u32, Errno> {
        let key = (node_info.dev, node_info.ino);
        let want_write = flags.contains(OFlags::WRONLY);
        {
            let registry = self.global.fifo_registry.read();
            if let Some(fifo) = registry.get(&key) {
                let end = if want_write {
                    &fifo.writer
                } else {
                    &fifo.reader
                };
                let dup = self
                    .global
                    .line
                    .descriptor_table_mut()
                    .duplicate(end)
                    .ok_or(Errno::ENXIO)?;
                drop(registry);
                self.apply_fifo_open_status(&dup, flags)?;
                return self.insert_raw_fifo_fd(dup, flags, path);
            }
        }
        let ends = self.global.create_linux_pipe(OFlags::empty())?;
        let mut registry = self.global.fifo_registry.write();
        let fifo = registry.entry(key).or_insert(crate::FifoPipe {
            reader: ends.reader,
            writer: ends.writer,
        });
        let end = if want_write {
            &fifo.writer
        } else {
            &fifo.reader
        };
        let dup = self
            .global
            .line
            .descriptor_table_mut()
            .duplicate(end)
            .ok_or(Errno::ENXIO)?;
        drop(registry);
        self.apply_fifo_open_status(&dup, flags)?;
        self.insert_raw_fifo_fd(dup, flags, path)
    }

    fn apply_fifo_open_status(
        &self,
        fd: &line::pipes::PipeFd<Platform>,
        flags: OFlags,
    ) -> Result<(), Errno> {
        self.global
            .set_linux_pipe_status_flags(fd, flags & OFlags::NONBLOCK, OFlags::NONBLOCK)
    }

    fn insert_raw_fifo_fd(
        &self,
        fd: line::pipes::PipeFd<Platform>,
        flags: OFlags,
        path: CString,
    ) -> Result<u32, Errno> {
        if flags.contains(OFlags::CLOEXEC) {
            let old = self
                .global
                .line
                .descriptor_table_mut()
                .set_fd_metadata(&fd, FileDescriptorFlags::FD_CLOEXEC);
            assert!(old.is_none());
        }
        let files = self.files.borrow();
        let raw_fd = files.insert_raw_fd(fd).map_err(|fd| {
            drop(self.global.line.descriptor_table_mut().remove(&fd));
            Errno::EMFILE
        })?;
        files.record_fd_path(raw_fd, path);
        Ok(u32::try_from(raw_fd).unwrap())
    }

    fn insert_raw_pty_fd(
        &self,
        fd: super::pty::PtyFd<Platform>,
        flags: OFlags,
        path: CString,
    ) -> Result<u32, Errno> {
        if flags.contains(OFlags::CLOEXEC) {
            let old = self
                .global
                .line
                .descriptor_table_mut()
                .set_fd_metadata(&fd, FileDescriptorFlags::FD_CLOEXEC);
            assert!(old.is_none());
        }
        if flags.contains(OFlags::NONBLOCK)
            && let Some(h) = self.global.line.descriptor_table().entry_handle(&fd)
        {
            h.with_entry(|end: &super::pty::PtyEnd<Platform>| {
                end.set_status(OFlags::NONBLOCK, true);
            });
        }
        let files = self.files.borrow();
        let raw_fd = files.insert_raw_fd(fd).map_err(|fd| {
            drop(self.global.line.descriptor_table_mut().remove(&fd));
            Errno::EMFILE
        })?;
        files.record_fd_path(raw_fd, path);
        Ok(u32::try_from(raw_fd).unwrap())
    }

    pub(crate) fn sys_ftruncate(&self, fd: i32, length: usize) -> Result<(), Errno> {
        line_util_log::debug!(
            tid:% = self.tid.get(), fd:% = fd, length:% = length;
            "sys_ftruncate: entry"
        );
        let Ok(raw_fd) = u32::try_from(fd).and_then(usize::try_from) else {
            return Err(Errno::EBADF);
        };
        let spilled_path = self.spilled_path_of_fd(raw_fd);
        let files = self.files.borrow();
        let truncated = files
            .run_on_raw_fd(
                raw_fd,
                |fd| {
                    files.fs.truncate(fd, length, false)?;
                    if self
                        .global
                        .line
                        .descriptor_table()
                        .with_metadata(fd, |_: &MemfdMarker| ())
                        .is_ok()
                    {
                        self.resize_memfd_shared_backing(fd, length)?;
                    }
                    Ok(())
                },
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
            )
            .flatten();
        drop(files);
        if truncated.is_ok() {
            if let Some(path) = spilled_path {
                self.publish_spilled(&path, SpillEdit::Truncate(length));
            }
            self.inotify_fd(raw_fd, super::inotify::IN_MODIFY);
        }
        truncated
    }

    pub(crate) fn sys_fallocate(
        &self,
        fd: i32,
        mode: i32,
        offset: i64,
        len: i64,
    ) -> Result<(), Errno> {
        line_util_log::debug!(fd:% = fd, mode:% = mode, offset:% = offset, len:% = len; "sys_fallocate: entry");
        if mode != 0 {
            return Err(Errno::EOPNOTSUPP);
        }
        if offset < 0 || len <= 0 {
            return Err(Errno::EINVAL);
        }
        let target_len = usize::try_from(offset)
            .ok()
            .and_then(|o| usize::try_from(len).ok().and_then(|l| o.checked_add(l)))
            .ok_or(Errno::EFBIG)?;
        let Ok(raw_fd) = u32::try_from(fd).and_then(usize::try_from) else {
            return Err(Errno::EBADF);
        };
        let files = self.files.borrow();
        files
            .run_on_raw_fd(
                raw_fd,
                |fd| {
                    let current_len = files.fs.fd_file_status(fd).map_err(Errno::from)?.size;
                    line_util_log::debug!(current_len:% = current_len, target_len:% = target_len; "sys_fallocate: pre-truncate");
                    if target_len <= current_len {
                        return Ok(());
                    }
                    files.fs.truncate(fd, target_len, false)?;
                    if self
                        .global
                        .line
                        .descriptor_table()
                        .with_metadata(fd, |_: &MemfdMarker| ())
                        .is_ok()
                    {
                        self.resize_memfd_shared_backing(fd, target_len)?;
                    }
                    Ok(())
                },
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL))
            .flatten()
    }

    fn resize_memfd_shared_backing(&self, fd: &TypedFd<FS>, length: usize) -> Result<(), Errno> {
        let files = self.files.borrow();
        let status = files.fs.fd_file_status(fd).map_err(Errno::from)?;
        let key = (status.node_info.dev, status.node_info.ino);
        drop(files);
        let page_aligned_size = length.next_multiple_of(PAGE_SIZE).max(PAGE_SIZE);

        let old_entry = {
            let memfds = self.global.memfds.lock();
            memfds.get(&key).map(|e| (e.handle, e.size, e.mapped))
        };
        let old_was_mapped = old_entry.is_some_and(|(_, _, mapped)| mapped);
        let old_entry = old_entry.map(|(handle, size, _)| (handle, size));
        let mut carry_bytes: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
        if let Some((old_handle, old_size)) = old_entry
            && let Some(old_len) = line::mm::linux::NonZeroPageSize::new(
                old_size.next_multiple_of(PAGE_SIZE).max(PAGE_SIZE),
            )
        {
            if let Ok(ptr) = unsafe {
                self.process().pm().map_existing_shared_pages(
                    None,
                    old_len,
                    line::mm::linux::CreatePagesFlags::empty(),
                    old_handle,
                )
            } {
                let readable_len = old_size.min(old_len.as_usize());
                let mut buf = alloc::vec![0u8; readable_len];
                for (offset, slot) in buf.iter_mut().enumerate() {
                    if let Some(v) = ptr.read_at_offset(isize::try_from(offset).unwrap_or(0)) {
                        *slot = v;
                    }
                }
                carry_bytes = buf;
                let user_ptr = UserPtrMut::from_platform_ptr::<Platform>(ptr);
                let _ = line_common_linux::mm::sys_munmap(
                    &self.process().pm(),
                    user_ptr,
                    old_len.as_usize(),
                );
            }
        } else if old_entry.is_none() {
            let files = self.files.borrow();
            let size = files.fs.fd_file_status(fd).map_or(0, |s| s.size);
            if size > 0 {
                let mut buf = alloc::vec::Vec::new();
                buf.try_reserve_exact(size).map_err(|_| Errno::ENOMEM)?;
                buf.resize(size, 0);
                let n = files.fs.read(fd, &mut buf, Some(0)).unwrap_or(0);
                buf.truncate(n);
                carry_bytes = buf;
            }
        }

        let handle = self
            .global
            .platform
            .create_shared_memory(page_aligned_size)
            .map_err(|_| Errno::ENOMEM)?;
        let object_name = self.global.platform.shared_memory_token_for(handle);
        if !carry_bytes.is_empty()
            && let Some(new_len) = line::mm::linux::NonZeroPageSize::new(page_aligned_size)
        {
            if let Ok(ptr) = unsafe {
                self.process().pm().map_existing_shared_pages(
                    None,
                    new_len,
                    line::mm::linux::CreatePagesFlags::empty(),
                    handle,
                )
            } {
                let copy_len = carry_bytes.len().min(page_aligned_size);
                let _ = ptr.write_slice_at_offset(0, &carry_bytes[..copy_len]);
                let user_ptr = UserPtrMut::from_platform_ptr::<Platform>(ptr);
                let _ = line_common_linux::mm::sys_munmap(
                    &self.process().pm(),
                    user_ptr,
                    page_aligned_size,
                );
            }
        }
        self.global.memfds.lock().insert(
            key,
            super::mm::MemfdEntry {
                handle,
                size: length,
                mapped: old_was_mapped,
                name: object_name,
            },
        );
        Ok(())
    }

    fn memfd_key_for_raw_fd(&self, raw_fd: usize) -> Option<(usize, usize)> {
        let files = self.files.borrow();
        files
            .run_on_raw_fd(
                raw_fd,
                |typed_fd| {
                    let status = files.fs.fd_file_status(typed_fd).ok()?;
                    Some((status.node_info.dev, status.node_info.ino))
                },
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
            )
            .ok()
            .flatten()
    }

    pub(crate) fn has_memfd_backings(&self) -> bool {
        !self.global.memfds.lock().is_empty()
    }

    pub(crate) fn memfd_write_through(
        &self,
        raw_fd: usize,
        start: usize,
        bytes: &[u8],
    ) -> Result<(), Errno> {
        if bytes.is_empty() {
            return Ok(());
        }
        let Some(key) = self.memfd_key_for_raw_fd(raw_fd) else {
            return Ok(());
        };
        let needed_end = start.checked_add(bytes.len()).ok_or(Errno::EFBIG)?;
        let grow_to = {
            let memfds = self.global.memfds.lock();
            match memfds.get(&key) {
                None => return Ok(()),
                Some(entry) => {
                    let capacity = entry.size.next_multiple_of(PAGE_SIZE).max(PAGE_SIZE);
                    (needed_end > capacity).then_some(needed_end)
                }
            }
        };
        if let Some(new_len) = grow_to {
            if new_len > usize::MAX - PAGE_SIZE {
                return Err(Errno::EFBIG);
            }
            let files = self.files.borrow();
            files
                .run_on_raw_fd(
                    raw_fd,
                    |fd| self.resize_memfd_shared_backing(fd, new_len),
                    |_| Err(Errno::EINVAL),
                    |_| Err(Errno::EINVAL),
                    |_| Err(Errno::EINVAL),
                    |_| Err(Errno::EINVAL),
                    |_| Err(Errno::EINVAL),
                    |_| Err(Errno::EINVAL),
                    |_| Err(Errno::EINVAL),
                    |_| Err(Errno::EINVAL),
                    |_| Err(Errno::EINVAL),
                )
                .flatten()?;
        }
        let (handle, end) = {
            let mut memfds = self.global.memfds.lock();
            match memfds.get_mut(&key) {
                Some(entry) => {
                    let capacity = entry.size.next_multiple_of(PAGE_SIZE).max(PAGE_SIZE);
                    let end = start.saturating_add(bytes.len()).min(capacity);
                    if start >= end {
                        return Ok(());
                    }
                    entry.size = entry.size.max(end);
                    (entry.handle, end)
                }
                None => return Ok(()),
            }
        };
        let Some(length) = line::mm::linux::NonZeroPageSize::new(end.next_multiple_of(PAGE_SIZE))
        else {
            return Ok(());
        };
        if let Ok(ptr) = unsafe {
            self.process().pm().map_existing_shared_pages(
                None,
                length,
                line::mm::linux::CreatePagesFlags::empty(),
                handle,
            )
        } {
            #[allow(clippy::cast_possible_wrap)]
            let _ = ptr.write_slice_at_offset(start as isize, &bytes[..end - start]);
            let user_ptr = UserPtrMut::from_platform_ptr::<Platform>(ptr);
            let _ = line_common_linux::mm::sys_munmap(
                &self.process().pm(),
                user_ptr,
                end.next_multiple_of(PAGE_SIZE),
            );
        }
        Ok(())
    }

    fn memfd_read_through(
        &self,
        key: (usize, usize),
        raw_fd: usize,
        buf: &mut [u8],
        offset: Option<usize>,
    ) -> Option<Result<usize, Errno>> {
        let (handle, size) = {
            let memfds = self.global.memfds.lock();
            let entry = memfds.get(&key)?;
            (entry.handle, entry.size)
        };
        let start = match offset {
            Some(explicit) => explicit,
            None => i32::try_from(raw_fd)
                .ok()
                .and_then(|raw| {
                    self.sys_lseek(raw, 0, SeekWhence::RelativeToCurrentOffset)
                        .ok()
                })
                .unwrap_or(0),
        };
        let n = buf.len().min(size.saturating_sub(start));
        if n == 0 {
            return Some(Ok(0));
        }
        let mapped_len = (start + n).next_multiple_of(PAGE_SIZE);
        let length = line::mm::linux::NonZeroPageSize::new(mapped_len)?;
        let Ok(ptr) = (unsafe {
            self.process().pm().map_existing_shared_pages(
                None,
                length,
                line::mm::linux::CreatePagesFlags::empty(),
                handle,
            )
        }) else {
            return None;
        };
        let mut read = 0usize;
        for (i, slot) in buf[..n].iter_mut().enumerate() {
            match ptr.read_at_offset(isize::try_from(start + i).unwrap_or(isize::MAX)) {
                Some(v) => {
                    *slot = v;
                    read += 1;
                }
                None => break,
            }
        }
        let user_ptr = UserPtrMut::from_platform_ptr::<Platform>(ptr);
        let _ = line_common_linux::mm::sys_munmap(&self.process().pm(), user_ptr, mapped_len);
        Some(Ok(read))
    }

    fn regular_file_getfl<Subsystem>(&self, open_flags: OFlags, fd: &TypedFd<Subsystem>) -> OFlags
    where
        Subsystem: line::fd::FdEnabledSubsystem,
    {
        let mut flags = open_flags;
        if let Ok(narrowed) = self
            .global
            .line
            .descriptor_table()
            .with_metadata(fd, |ReopenedAccess(a)| *a)
        {
            flags = (flags & ACCESS_MODE_MASK.complement()) | narrowed;
        }
        let set = self
            .global
            .line
            .descriptor_table()
            .with_metadata(fd, |crate::StdioStatusFlags(f)| *f & SETFL_MUTABLE_FLAGS);
        match set {
            Ok(set) => (flags & SETFL_MUTABLE_FLAGS.complement()) | set,
            Err(_) => flags,
        }
    }

    pub(crate) fn carriable_shm_for_raw_fd(
        &self,
        raw_fd: usize,
    ) -> Option<(alloc::string::String, usize, u32)> {
        let files = self.files.borrow();
        let (key, flags) = files
            .run_on_raw_fd(
                raw_fd,
                |fd| {
                    self.global
                        .line
                        .descriptor_table()
                        .with_metadata(fd, |_: &MemfdMarker| ())
                        .ok()?;
                    let status = files.fs.fd_file_status(fd).ok()?;
                    let open_flags = files.fs.open_flags(fd)?;
                    let flags = self.regular_file_getfl(open_flags, fd);
                    Some(((status.node_info.dev, status.node_info.ino), flags.bits()))
                },
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
            )
            .ok()
            .flatten()?;
        drop(files);
        let memfds = self.global.memfds.lock();
        let entry = memfds.get(&key)?;
        Some((entry.name.clone()?, entry.size, flags))
    }

    const CARRIER_NAME_ATTEMPTS: usize = 64;

    pub(crate) fn install_shm_file(
        &self,
        name: &str,
        size: usize,
        flags: u32,
        cloexec: bool,
    ) -> Result<usize, Errno> {
        const AT_FDCWD: i32 = -100;
        let handle = self
            .global
            .platform
            .create_named_shared_memory(name, size.next_multiple_of(PAGE_SIZE).max(PAGE_SIZE))
            .map_err(|_| Errno::ENOMEM)?;
        let _root = line::fs::ident::root_guard();
        let create_flags = OFlags::RDWR | OFlags::CREAT | OFlags::EXCL | OFlags::CLOEXEC;
        let mut path = alloc::string::String::new();
        let mut creator = None;
        for _ in 0..Self::CARRIER_NAME_ATTEMPTS {
            path = alloc::format!(
                "/.line-carried-{}-{}",
                self.global.platform.current_host_pid(),
                MEMFD_OBJECT_COUNTER.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
            );
            match self.sys_openat(
                AT_FDCWD,
                path.as_str(),
                create_flags,
                Mode::RUSR | Mode::WUSR,
            ) {
                Ok(fd) => {
                    creator = Some(fd);
                    break;
                }
                Err(Errno::EEXIST) => {}
                Err(e) => return Err(e),
            }
        }
        let creator = creator.ok_or(Errno::EEXIST)?;
        let key = {
            let files = self.files.borrow();
            files
                .run_on_raw_fd(
                    creator as usize,
                    |fd| {
                        files.fs.truncate(fd, size, false).ok()?;
                        let status = files.fs.fd_file_status(fd).ok()?;
                        Some((status.node_info.dev, status.node_info.ino))
                    },
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                )
                .ok()
                .flatten()
        };
        let mut reopen_flags =
            OFlags::from_bits_truncate(flags) & !(OFlags::CREAT | OFlags::EXCL | OFlags::TRUNC);
        if cloexec {
            reopen_flags |= OFlags::CLOEXEC;
        }
        let raw = self.sys_openat(AT_FDCWD, path.as_str(), reopen_flags, Mode::empty());
        let _ = self.sys_close(i32::try_from(creator).map_err(|_| Errno::EINVAL)?);
        let _ = self.sys_unlinkat(AT_FDCWD, path.as_str(), line_common_linux::AtFlags::empty());
        let raw = raw?;
        let key = key.ok_or_else(|| {
            let _ = i32::try_from(raw).map(|fd| self.sys_close(fd));
            Errno::EBADF
        })?;
        self.global.memfds.lock().insert(
            key,
            super::mm::MemfdEntry {
                handle,
                size,
                mapped: true,
                name: Some(alloc::string::String::from(name)),
            },
        );
        usize::try_from(raw).map_err(|_| Errno::EINVAL)
    }

    const SNAPSHOT_MAX_BYTES: usize = 64 * 1024 * 1024;

    const SNAPSHOT_MIN_BYTES: usize = 65536;

    pub(crate) fn snapshot_carriable_file_for_raw_fd(&self, raw_fd: usize) -> bool {
        let files = self.files.borrow();
        files
            .run_on_raw_fd(
                raw_fd,
                |fd| {
                    let status = files.fs.fd_file_status(fd).ok()?;
                    if status.file_type != line::fs::FileType::RegularFile
                        || status.size > Self::SNAPSHOT_MAX_BYTES
                    {
                        return None;
                    }
                    Some(())
                },
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
            )
            .ok()
            .flatten()
            .is_some()
    }

    pub(crate) fn snapshot_nameless_file_for_carry(
        &self,
        raw_fd: usize,
    ) -> Option<alloc::string::String> {
        self.snapshot_nameless_file_stage(raw_fd).ok()
    }

    pub(crate) fn snapshot_nameless_file_stage(
        &self,
        raw_fd: usize,
    ) -> Result<alloc::string::String, &'static str> {
        let (flags, bytes) = {
            let files = self.files.borrow();
            files
                .run_on_raw_fd(
                    raw_fd,
                    |fd| {
                        let status = files.fs.fd_file_status(fd).ok()?;
                        if status.file_type != line::fs::FileType::RegularFile
                            || status.size > Self::SNAPSHOT_MAX_BYTES
                        {
                            return None;
                        }
                        let flags = files.fs.open_flags(fd)?;
                        let mut buf = alloc::vec![0u8; status.size.max(Self::SNAPSHOT_MIN_BYTES)];
                        let n = files.fs.read(fd, &mut buf, Some(0)).ok()?;
                        buf.truncate(n);
                        Some((flags.bits(), buf))
                    },
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                )
                .ok()
                .flatten()
                .ok_or("not-a-snapshottable-file")?
        };
        let aligned = bytes.len().next_multiple_of(PAGE_SIZE).max(PAGE_SIZE);
        let handle = self
            .global
            .platform
            .create_shared_memory(aligned)
            .map_err(|_| "create_shared_memory failed")?;
        let name = self
            .global
            .platform
            .shared_memory_token_for(handle)
            .ok_or("shared object has no cross-process identity")?;
        let length = line::mm::linux::NonZeroPageSize::new(aligned)
            .ok_or("snapshot size is not a whole number of pages")?;
        let ptr = unsafe {
            self.process().pm().map_existing_shared_pages(
                None,
                length,
                line::mm::linux::CreatePagesFlags::empty(),
                handle,
            )
        }
        .map_err(|_| "map_existing_shared_pages failed")?;
        let written = ptr.write_slice_at_offset(0, &bytes);
        let user_ptr = UserPtrMut::from_platform_ptr::<Platform>(ptr);
        let _ = line_common_linux::mm::sys_munmap(&self.process().pm(), user_ptr, aligned);
        written.ok_or("write_slice_at_offset failed")?;
        Ok(alloc::format!("T|{flags}|{}|{name}", bytes.len()))
    }

    fn snapshot_via_readonly_reopen(
        &self,
        path: &str,
        sender_flags: u32,
    ) -> Option<alloc::string::String> {
        const AT_FDCWD: i32 = -100;
        let raw = self
            .sys_openat(
                AT_FDCWD,
                path,
                OFlags::RDONLY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .ok()?;
        let spec = usize::try_from(raw)
            .ok()
            .and_then(|raw| self.snapshot_nameless_file_stage(raw).ok());
        let _ = self.sys_close(i32::try_from(raw).unwrap_or(-1));
        let spec = spec?;
        let mut parts = spec.splitn(4, '|');
        let kind = parts.next()?;
        let _flags = parts.next()?;
        let size = parts.next()?;
        let name = parts.next()?;
        Some(alloc::format!("{kind}|{sender_flags}|{size}|{name}"))
    }

    fn mkdir_chain(&self, path: &str) {
        const AT_FDCWD: i32 = -100;
        let _root = line::fs::ident::root_guard();
        let mode = (Mode::RUSR
            | Mode::WUSR
            | Mode::XUSR
            | Mode::RGRP
            | Mode::WGRP
            | Mode::XGRP
            | Mode::ROTH
            | Mode::WOTH
            | Mode::XOTH)
            .bits();
        for (i, c) in path.char_indices() {
            if c == '/' && i > 0 {
                let _ = self.sys_mkdirat(AT_FDCWD, &path[..i], mode);
            }
        }
        let _ = self.sys_mkdirat(AT_FDCWD, path, mode);
    }

    pub(crate) fn install_shm_at_fd(&self, target_fd: i32, spec: &str) -> Option<()> {
        let mut parts = spec.splitn(4, '|');
        let cloexec = parts.next()? == "1";
        let flags: u32 = parts.next()?.parse().ok()?;
        let size: usize = parts.next()?.parse().ok()?;
        let name = parts.next()?;
        let raw = i32::try_from(self.install_shm_file(name, size, flags, cloexec).ok()?).ok()?;
        if raw != target_fd {
            let moved = self
                .sys_dup(raw, Some(target_fd), cloexec.then_some(OFlags::CLOEXEC))
                .is_ok();
            let _ = self.sys_close(raw);
            return moved.then_some(());
        }
        Some(())
    }

    pub(crate) fn install_snapshot_at_fd(&self, target_fd: i32, spec: &str) -> Option<()> {
        let mut parts = spec.splitn(5, '|');
        let cloexec = parts.next()? == "1";
        if parts.next()? != "T" {
            return None;
        }
        let flags: u32 = parts.next()?.parse().ok()?;
        let size: usize = parts.next()?.parse().ok()?;
        let name = parts.next()?;
        let raw = i32::try_from(self.install_shm_file(name, size, flags, cloexec).ok()?).ok()?;
        if raw != target_fd {
            let moved = self
                .sys_dup(raw, Some(target_fd), cloexec.then_some(OFlags::CLOEXEC))
                .is_ok();
            let _ = self.sys_close(raw);
            return moved.then_some(());
        }
        Some(())
    }

    pub(crate) fn sys_mknodat(
        &self,
        dirfd: i32,
        pathname: impl path::Arg,
        mode_and_type: u32,
        _dev: u32,
    ) -> Result<(), Errno> {
        const FILE_TYPE_MASK: u32 = 0o170000;

        let file_type = mode_and_type & FILE_TYPE_MASK;
        let file_type = if file_type == 0 {
            InodeType::File
        } else {
            InodeType::try_from(file_type).map_err(|_| Errno::EINVAL)?
        };
        match file_type {
            InodeType::File => {
                let mode = Mode::from_bits_truncate(mode_and_type & !FILE_TYPE_MASK);
                let file = self.do_openat(
                    dirfd,
                    pathname,
                    OFlags::CREAT | OFlags::EXCL | OFlags::WRONLY,
                    mode,
                )?;
                let files = self.files.borrow();
                let _ = files.fs.close(&file);
            }
            InodeType::NamedPipe => {
                let mode = Mode::from_bits_truncate(mode_and_type & !FILE_TYPE_MASK);
                let path = self.resolve_path_at(dirfd, pathname)?;
                self.files
                    .borrow()
                    .fs
                    .make_fifo(path, mode & !self.get_umask())
                    .map_err(Errno::from)?;
            }
            InodeType::Socket | InodeType::BlockDevice | InodeType::CharDevice | InodeType::Dir => {
                return Err(Errno::EPERM);
            }
            InodeType::SymLink => return Err(Errno::EINVAL),
        }
        Ok(())
    }

    pub(crate) fn sys_unlinkat(
        &self,
        dirfd: i32,
        pathname: impl path::Arg,
        flags: AtFlags,
    ) -> Result<(), Errno> {
        if flags.intersects(AtFlags::AT_REMOVEDIR.complement()) {
            return Err(Errno::EINVAL);
        }

        let path = self.resolve_path_at(dirfd, pathname)?;
        let result = if flags.contains(AtFlags::AT_REMOVEDIR) {
            self.files
                .borrow()
                .fs
                .rmdir(path.clone())
                .map_err(Errno::from)
        } else {
            let node_info = self
                .files
                .borrow()
                .fs
                .symlink_metadata(path.clone())
                .ok()
                .filter(|status| status.file_type == line::fs::FileType::RegularFile)
                .map(|status| status.node_info);
            self.refresh_from_spill(path.to_str().unwrap_or_default());
            let result = self
                .files
                .borrow()
                .fs
                .unlink(path.clone())
                .map_err(Errno::from);
            if result.is_ok()
                && let Some(node_info) = node_info
            {
                self.tag_unlinked_regular_file_as_shm_like(node_info);
            }
            if result.is_ok() {
                self.publish_spilled(path.to_str().unwrap_or_default(), SpillEdit::Remove);
            }
            result
        };
        if result.is_ok() {
            self.inotify_path(
                &path,
                super::inotify::IN_DELETE,
                flags.contains(AtFlags::AT_REMOVEDIR),
            );
        }
        line_util_log::debug!(
            tid:% = self.tid.get(), path:% = path.to_string_lossy(), ok:? = result.is_ok(), err:? = result.as_ref().err();
            "sys_unlinkat"
        );
        result
    }

    fn tag_unlinked_regular_file_as_shm_like(&self, node_info: line::fs::NodeInfo) {
        let files = self.files.borrow();
        let alive_fds: alloc::vec::Vec<usize> =
            files.raw_descriptor_store.read().iter_alive().collect();
        for raw_fd in alive_fds {
            let matches = files
                .run_on_raw_fd(
                    raw_fd,
                    |fd| {
                        files
                            .fs
                            .fd_file_status(fd)
                            .is_ok_and(|status| status.node_info == node_info)
                    },
                    |_fd| false,
                    |_fd| false,
                    |_fd| false,
                    |_fd| false,
                    |_fd| false,
                    |_fd| false,
                    |_fd| false,
                    |_fd| false,
                    |_fd| false,
                )
                .unwrap_or(false);
            if matches {
                let _ = files.run_on_raw_fd(
                    raw_fd,
                    |fd| {
                        let old = self
                            .global
                            .line
                            .descriptor_table_mut()
                            .set_entry_metadata(fd, MemfdMarker);
                        debug_assert!(old.is_none());
                    },
                    |_fd| {},
                    |_fd| {},
                    |_fd| {},
                    |_fd| {},
                    |_fd| {},
                    |_fd| {},
                    |_fd| {},
                    |_fd| {},
                    |_fd| {},
                );
            }
        }
    }

    pub(crate) fn sys_renameat(
        &self,
        olddirfd: i32,
        oldpath: impl path::Arg,
        newdirfd: i32,
        newpath: impl path::Arg,
        flags: u32,
    ) -> Result<(), Errno> {
        if flags != 0 {
            return Err(Errno::EINVAL);
        }

        let old_path = self.resolve_path_at(olddirfd, oldpath)?;
        let new_path = self.resolve_path_at(newdirfd, newpath)?;
        self.refresh_from_spill(old_path.to_str().unwrap_or_default());
        let moved_is_dir = self.inotify_is_watching()
            && self
                .files
                .borrow()
                .fs
                .symlink_metadata(old_path.clone())
                .is_ok_and(|s| s.file_type == line::fs::FileType::Directory);
        let result = self
            .files
            .borrow()
            .fs
            .rename(old_path.clone(), new_path.clone())
            .map_err(Errno::from);
        if result.is_ok() {
            self.publish_spilled_rename(
                old_path.to_str().unwrap_or_default(),
                new_path.to_str().unwrap_or_default(),
            );
        }
        if result.is_ok() && self.inotify_is_watching() {
            let cookie = Self::inotify_cookie();
            if let (Ok(from), Ok(to)) = (old_path.to_str(), new_path.to_str()) {
                self.inotify_notify(from, super::inotify::IN_MOVED_FROM, moved_is_dir, cookie);
                self.inotify_notify(to, super::inotify::IN_MOVED_TO, moved_is_dir, cookie);
            }
        }
        line_util_log::debug!(
            tid:% = self.tid.get(),
            from:% = old_path.to_string_lossy(),
            to:% = new_path.to_string_lossy(),
            err:? = result.as_ref().err();
            "sys_renameat"
        );
        result
    }

    pub(crate) fn sys_linkat(
        &self,
        olddirfd: i32,
        oldpath: impl path::Arg,
        newdirfd: i32,
        newpath: impl path::Arg,
        flags: AtFlags,
    ) -> Result<(), Errno> {
        if !flags.is_empty() {
            return Err(Errno::EINVAL);
        }

        let old_path = self.resolve_path_at(olddirfd, oldpath)?;
        let new_path = self.resolve_path_at(newdirfd, newpath)?;
        let result = self
            .files
            .borrow()
            .fs
            .link(old_path, new_path.clone())
            .map_err(Errno::from);
        if result.is_ok() {
            self.inotify_path(&new_path, super::inotify::IN_CREATE, false);
        }
        result
    }

    pub(crate) fn sys_symlinkat(
        &self,
        target: impl path::Arg,
        newdirfd: i32,
        linkpath: impl path::Arg,
    ) -> Result<(), Errno> {
        let linkpath = self.resolve_path_at(newdirfd, linkpath)?;
        let target = target.to_c_str()?.into_owned();
        let result = self
            .files
            .borrow()
            .fs
            .symlink(&target, linkpath.clone())
            .map_err(Errno::from);
        line_util_log::debug!(
            tid:% = self.tid.get(),
            link:% = linkpath.to_string_lossy(),
            target:% = target.to_string_lossy(),
            err:? = result.as_ref().err();
            "sys_symlinkat"
        );
        if result.is_ok() {
            self.inotify_path(&linkpath, super::inotify::IN_CREATE, false);
        }
        result
    }

    pub fn sys_read(&self, fd: i32, buf: &mut [u8], offset: Option<usize>) -> Result<usize, Errno> {
        let Ok(raw_fd) = u32::try_from(fd) else {
            return Err(Errno::EBADF);
        };
        self.sync_spilled_fd(raw_fd as usize);
        let result = self.do_read(raw_fd, buf, offset);
        line_util_log::debug!(
            tid:% = self.tid.get(),
            fd:% = fd,
            len:% = buf.len(),
            offset:? = offset,
            result:? = result.as_ref().map(|n| *n);
            "sys_read"
        );
        result
    }
    pub(crate) fn do_read(
        &self,
        fd: u32,
        buf: &mut [u8],
        offset: Option<usize>,
    ) -> Result<usize, Errno> {
        let files = self.files.borrow();
        let buf: core::cell::RefCell<&mut [u8]> = core::cell::RefCell::new(buf);
        let raw_fd_num = fd as usize;
        let n = files
            .run_on_raw_fd(
                fd as usize,
                |fd| {
                    let is_nonblocking_stdin = matches!(
                        self.global
                            .line
                            .descriptor_table()
                            .with_metadata(fd, |stream: &StdioStream| *stream),
                        Ok(StdioStream::Stdin)
                    ) && matches!(
                        self.global
                            .line
                            .descriptor_table()
                            .with_metadata(fd, |crate::StdioStatusFlags(flags)| flags
                                .contains(OFlags::NONBLOCK)),
                        Ok(true)
                    );
                    if is_nonblocking_stdin && !self.global.platform.stdin_ready() {
                        return Err(Errno::EAGAIN);
                    }
                    let (is_dri, is_input) = self.classify_device_fd(&files.fs, fd)?;
                    if is_dri {
                        let Some(event_bytes) = self.global.drm.pop_flip_event_bytes() else {
                            return Err(Errno::EAGAIN);
                        };
                        let mut out = buf.borrow_mut();
                        let n = event_bytes.len().min(out.len());
                        out[..n].copy_from_slice(&event_bytes[..n]);
                        return Ok(n);
                    }
                    if is_input {
                        let Some(event_bytes) = self.global.evdev.pop_event_bytes() else {
                            return Err(Errno::EAGAIN);
                        };
                        let mut out = buf.borrow_mut();
                        let n = event_bytes.len().min(out.len());
                        out[..n].copy_from_slice(&event_bytes[..n]);
                        return Ok(n);
                    }
                    let key = files
                        .fs
                        .fd_file_status(fd)
                        .ok()
                        .map(|s| (s.node_info.dev, s.node_info.ino));
                    if let Some(key) = key
                        && let Some(result) =
                            self.memfd_read_through(key, raw_fd_num, &mut buf.borrow_mut(), offset)
                    {
                        if offset.is_none()
                            && let Ok(n) = result
                            && n > 0
                            && let Ok(raw) = i32::try_from(raw_fd_num)
                        {
                            let _ = self.sys_lseek(
                                raw,
                                isize::try_from(n).unwrap_or(0),
                                SeekWhence::RelativeToCurrentOffset,
                            );
                        }
                        return result;
                    }
                    files
                        .fs
                        .read(fd, &mut buf.borrow_mut(), offset)
                        .map_err(Errno::from)
                },
                |sock_fd| {
                    espipe_for_non_seekable_offset(offset)?;
                    self.global.receive(
                        &self.wait_cx(),
                        sock_fd,
                        &mut buf.borrow_mut(),
                        line_common_linux::ReceiveFlags::empty(),
                        None,
                    )
                },
                |fd| {
                    espipe_for_non_seekable_offset(offset)?;
                    self.global
                        .read_linux_pipe(&self.wait_cx(), fd, &mut buf.borrow_mut())
                },
                |fd| {
                    let handle = self
                        .global
                        .line
                        .descriptor_table()
                        .entry_handle(fd)
                        .ok_or(Errno::EBADF)?;
                    espipe_for_non_seekable_offset(offset)?;
                    handle.with_entry(|file| {
                        let buf = &mut buf.borrow_mut();
                        if buf.len() < size_of::<u64>() {
                            return Err(Errno::EINVAL);
                        }
                        let value = file.read(&self.wait_cx())?;
                        buf[..size_of::<u64>()].copy_from_slice(&value.to_le_bytes());
                        Ok(size_of::<u64>())
                    })
                },
                |_fd| Err(Errno::EINVAL),
                |unix_fd| {
                    let handle = self
                        .global
                        .line
                        .descriptor_table()
                        .entry_handle(unix_fd)
                        .ok_or(Errno::EBADF)?;
                    espipe_for_non_seekable_offset(offset)?;
                    handle.with_entry(|file| {
                        file.recvfrom(
                            &self.global,
                            &self.wait_cx(),
                            &mut buf.borrow_mut(),
                            line_common_linux::ReceiveFlags::empty(),
                            None,
                        )
                    })
                },
                |fd| {
                    let handle = self
                        .global
                        .line
                        .descriptor_table()
                        .entry_handle(fd)
                        .ok_or(Errno::EBADF)?;
                    espipe_for_non_seekable_offset(offset)?;
                    handle.with_entry(|end| {
                        end.read(
                            &self.wait_cx(),
                            &mut buf.borrow_mut(),
                            &self.global.pty_io(),
                        )
                    })
                },
                |fd| {
                    let handle = self
                        .global
                        .line
                        .descriptor_table()
                        .entry_handle(fd)
                        .ok_or(Errno::EBADF)?;
                    espipe_for_non_seekable_offset(offset)?;
                    handle.with_entry(|file| file.read(&self.wait_cx(), &mut buf.borrow_mut()))
                },
                |fd| {
                    let handle = self
                        .global
                        .line
                        .descriptor_table()
                        .entry_handle(fd)
                        .ok_or(Errno::EBADF)?;
                    espipe_for_non_seekable_offset(offset)?;
                    handle.with_entry(|file| {
                        let buf = &mut buf.borrow_mut();
                        if buf.len() < size_of::<u64>() {
                            return Err(Errno::EINVAL);
                        }
                        let value = file.read()?;
                        buf[..size_of::<u64>()].copy_from_slice(&value.to_le_bytes());
                        Ok(size_of::<u64>())
                    })
                },
                |_fd| Err(Errno::EINVAL),
            )
            .flatten()?;
        let capped_size = n.min(buf.borrow().len());
        Ok(capped_size)
    }

    pub fn sys_write(&self, fd: i32, buf: &[u8], offset: Option<usize>) -> Result<usize, Errno> {
        self.sync_spilled_fd(usize::try_from(fd).unwrap_or(usize::MAX));
        let result = self.do_write(fd, buf, offset);
        let preview_len = buf.len().min(if fd == 2 { 4096 } else { 64 });
        line_util_log::debug!(
            tid:% = self.tid.get(),
            fd:% = fd,
            len:% = buf.len(),
            offset:? = offset,
            preview:? = core::str::from_utf8(&buf[..preview_len]).unwrap_or("<binary>"),
            result:? = result.as_ref().map(|n| *n);
            "sys_write"
        );
        result
    }
    fn do_write(&self, fd: i32, buf: &[u8], offset: Option<usize>) -> Result<usize, Errno> {
        let Ok(raw_fd) = u32::try_from(fd).and_then(usize::try_from) else {
            return Err(Errno::EBADF);
        };
        let publish_target = {
            let files = self.files.borrow();
            files.lookup_fd_path(raw_fd).and_then(|p| {
                let path = p.to_str().ok()?;
                SHARED_PUBLISH_PATHS
                    .contains(&path)
                    .then(|| path.to_string())
            })
        };
        let publish_offset = match (&publish_target, offset) {
            (None, _) => None,
            (Some(_), Some(explicit)) => Some(explicit),
            (Some(_), None) => self
                .sys_lseek(fd, 0, SeekWhence::RelativeToCurrentOffset)
                .ok(),
        };
        let spilled_path = self.spilled_path_of_fd(raw_fd);
        let mut wrote_file: Option<usize> = None;
        let files = self.files.borrow();
        let res = files
            .run_on_raw_fd(
                raw_fd,
                |fd| {
                    if let Ok(narrowed) = self
                        .global
                        .line
                        .descriptor_table()
                        .with_metadata(fd, |ReopenedAccess(a)| *a)
                        && narrowed == OFlags::empty()
                    {
                        return Err(Errno::EBADF);
                    }
                    let r = files.fs.write(fd, buf, offset).map_err(Errno::from);
                    if let Ok(n) = r
                        && n > 0
                    {
                        wrote_file = Some(n);
                    }
                    r
                },
                |fd| {
                    espipe_for_non_seekable_offset(offset)?;
                    self.global.sendto(
                        &self.wait_cx(),
                        fd,
                        buf,
                        line_common_linux::SendFlags::empty(),
                        None,
                    )
                },
                |fd| {
                    espipe_for_non_seekable_offset(offset)?;
                    self.global.write_linux_pipe(&self.wait_cx(), fd, buf)
                },
                |fd| {
                    let handle = self
                        .global
                        .line
                        .descriptor_table()
                        .entry_handle(fd)
                        .ok_or(Errno::EBADF)?;
                    espipe_for_non_seekable_offset(offset)?;
                    handle.with_entry(|file| {
                        if buf.len() < size_of::<u64>() {
                            return Err(Errno::EINVAL);
                        }
                        let value: u64 = u64::from_le_bytes(
                            buf[..size_of::<u64>()]
                                .try_into()
                                .map_err(|_| Errno::EINVAL)?,
                        );
                        file.write(&self.wait_cx(), value)
                    })
                },
                |_fd| Err(Errno::EINVAL),
                |fd| {
                    let handle = self
                        .global
                        .line
                        .descriptor_table()
                        .entry_handle(fd)
                        .ok_or(Errno::EBADF)?;
                    espipe_for_non_seekable_offset(offset)?;
                    handle.with_entry(|file| {
                        file.sendto(self, buf, line_common_linux::SendFlags::empty(), None)
                    })
                },
                |fd| {
                    let handle = self
                        .global
                        .line
                        .descriptor_table()
                        .entry_handle(fd)
                        .ok_or(Errno::EBADF)?;
                    espipe_for_non_seekable_offset(offset)?;
                    handle.with_entry(|end| {
                        end.write(&self.wait_cx(), buf, &self.global.pty_io(), &|pgid, sig| {
                            self.global.xproc_signal_group(pgid, sig)
                        })
                    })
                },
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
            )
            .flatten();
        drop(files);
        if let Some(n) = wrote_file {
            self.propagate_write_to_shared_mapping(raw_fd, offset, &buf[..n.min(buf.len())]);
        }
        if wrote_file.is_some() {
            self.inotify_fd(raw_fd, super::inotify::IN_MODIFY);
        }
        if let (Ok(n), Some(path)) = (&res, &spilled_path)
            && n > &0
        {
            let start = match offset {
                Some(explicit) => Some(explicit),
                None => self
                    .sys_lseek(fd, 0, SeekWhence::RelativeToCurrentOffset)
                    .ok()
                    .and_then(|end| end.checked_sub(*n)),
            };
            if let Some(start) = start {
                let appending =
                    offset.is_none() && self.files.borrow().fd_was_opened_append(raw_fd);
                if appending {
                    self.publish_spilled(
                        path,
                        SpillEdit::Append {
                            bytes: &buf[..*n],
                            local_start: start,
                        },
                    );
                } else {
                    self.publish_spilled(
                        path,
                        SpillEdit::Write {
                            start,
                            bytes: &buf[..*n],
                        },
                    );
                }
            }
        }
        if let Ok(n) = res
            && n > 0
            && (self.has_shared_file_mappings() || self.has_memfd_backings())
        {
            let start = match offset {
                Some(explicit) => Some(explicit),
                None => self
                    .sys_lseek(fd, 0, SeekWhence::RelativeToCurrentOffset)
                    .ok()
                    .and_then(|end| end.checked_sub(n)),
            };
            if let Some(start) = start {
                self.shared_file_write_through(raw_fd, start, &buf[..n]);
                self.memfd_write_through(raw_fd, start, &buf[..n])?;
            }
        }
        if let Ok(n) = res
            && let (Some(path), Some(pos)) = (&publish_target, publish_offset)
        {
            #[allow(clippy::cast_sign_loss)]
            self.global.shared_file_publish.publish_at(
                path.as_bytes(),
                pos,
                &buf[..n],
                self.pid.get() as u32,
            );
        }
        if let Err(Errno::EPIPE) = res {
            self.send_signal(Signal::SIGPIPE, signal::siginfo_kill(Signal::SIGPIPE));
        }
        res
    }

    pub fn sys_pread64(&self, fd: i32, buf: &mut [u8], offset: i64) -> Result<usize, Errno> {
        let pos = usize::try_from(offset).map_err(|_| Errno::EINVAL)?;
        self.sys_read(fd, buf, Some(pos))
    }

    pub fn sys_pwrite64(&self, fd: i32, buf: &[u8], offset: i64) -> Result<usize, Errno> {
        let pos = usize::try_from(offset).map_err(|_| Errno::EINVAL)?;
        self.sys_write(fd, buf, Some(pos))
    }

    fn rewind_sendfile_in_fd(&self, in_raw_fd: usize, unread_n: usize) -> Result<(), Errno> {
        if unread_n == 0 {
            return Ok(());
        }

        let rewind = isize::try_from(unread_n).map_err(|_| Errno::EOVERFLOW)?;
        let files = self.files.borrow();
        files
            .run_on_raw_fd(
                in_raw_fd,
                |fd| {
                    files
                        .fs
                        .seek(fd, -rewind, SeekWhence::RelativeToCurrentOffset)
                        .map(|_| ())
                        .map_err(Errno::from)
                },
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
            )
            .flatten()
    }

    pub(crate) fn sys_sendfile(
        &self,
        out_fd: i32,
        in_fd: i32,
        offset_ptr: Option<UserPtrMut<i64>>,
        count: usize,
    ) -> Result<usize, Errno> {
        let Ok(in_raw_fd) = u32::try_from(in_fd).and_then(usize::try_from) else {
            return Err(Errno::EBADF);
        };
        self.check_raw_fd_exists(out_fd)?;

        let mut cur_off = offset_ptr
            .map(|p| {
                let off = p.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
                if off < 0 {
                    return Err(Errno::EINVAL);
                }
                usize::try_from(off).map_err(|_| Errno::EINVAL)
            })
            .transpose()?;

        let mut kernel_buf = vec![0u8; count.min(PAGE_SIZE)];
        let mut total: usize = 0;

        while total < count {
            let to_read = (count - total).min(kernel_buf.len());

            let non_fs_err = if cur_off.is_some() {
                Errno::ESPIPE
            } else {
                Errno::EINVAL
            };
            let read_result = {
                let buf_slice = &mut kernel_buf[..to_read];
                let files = self.files.borrow();
                files
                    .run_on_raw_fd(
                        in_raw_fd,
                        |fd| files.fs.read(fd, buf_slice, cur_off).map_err(Errno::from),
                        |_fd| Err(non_fs_err),
                        |_fd| Err(non_fs_err),
                        |_fd| Err(non_fs_err),
                        |_fd| Err(non_fs_err),
                        |_fd| Err(non_fs_err),
                        |_fd| Err(non_fs_err),
                        |_fd| Err(non_fs_err),
                        |_fd| Err(non_fs_err),
                        |_fd| Err(non_fs_err),
                    )
                    .flatten()
            };
            let read_n = match read_result {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if total == 0 => return Err(e),
                Err(_) => break,
            };

            let write_result = self.sys_write(out_fd, &kernel_buf[..read_n], None);
            let write_n = match write_result {
                Ok(n) => n,
                Err(e) => {
                    if offset_ptr.is_none() {
                        self.rewind_sendfile_in_fd(in_raw_fd, read_n)?;
                    }
                    if total == 0 {
                        return Err(e);
                    }
                    break;
                }
            };

            total += write_n;
            if let Some(ref mut off) = cur_off {
                *off += write_n;
            }
            if write_n < read_n {
                if offset_ptr.is_none() {
                    self.rewind_sendfile_in_fd(in_raw_fd, read_n - write_n)?;
                }
                break;
            }
        }

        if let (Some(p), Some(off)) = (offset_ptr, cur_off) {
            let off = i64::try_from(off).map_err(|_| Errno::EOVERFLOW)?;
            p.write_at_offset::<Platform>(0, off).ok_or(Errno::EFAULT)?;
        }

        Ok(total)
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    fn copy_between_fds(
        &self,
        fd_in: i32,
        off_in: Option<UserPtrMut<i64>>,
        fd_out: i32,
        off_out: Option<UserPtrMut<i64>>,
        len: usize,
        loop_until_done: bool,
    ) -> Result<usize, Errno> {
        self.check_raw_fd_exists(fd_in)?;
        self.check_raw_fd_exists(fd_out)?;
        let read_off = |p: Option<UserPtrMut<i64>>| -> Result<Option<usize>, Errno> {
            p.map(|p| {
                let off = p.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
                usize::try_from(off).map_err(|_| Errno::EINVAL)
            })
            .transpose()
        };
        let mut in_off = read_off(off_in)?;
        let mut out_off = read_off(off_out)?;
        let mut buf = vec![0u8; len.min(64 * 1024)];
        let mut total = 0usize;
        while total < len {
            let want = (len - total).min(buf.len());
            let n = match self.sys_read(fd_in, &mut buf[..want], in_off) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if total == 0 => return Err(e),
                Err(_) => break,
            };
            let mut written = 0;
            while written < n {
                match self.sys_write(fd_out, &buf[written..n], out_off.map(|o| o + written)) {
                    Ok(0) => break,
                    Ok(w) => written += w,
                    Err(e) if total == 0 && written == 0 => return Err(e),
                    Err(_) => break,
                }
            }
            total += written;
            if let Some(o) = in_off.as_mut() {
                *o += written;
            }
            if let Some(o) = out_off.as_mut() {
                *o += written;
            }
            if written < n || !loop_until_done {
                break;
            }
        }
        if let (Some(p), Some(o)) = (off_in, in_off) {
            p.write_at_offset::<Platform>(0, i64::try_from(o).map_err(|_| Errno::EOVERFLOW)?)
                .ok_or(Errno::EFAULT)?;
        }
        if let (Some(p), Some(o)) = (off_out, out_off) {
            p.write_at_offset::<Platform>(0, i64::try_from(o).map_err(|_| Errno::EOVERFLOW)?)
                .ok_or(Errno::EFAULT)?;
        }
        Ok(total)
    }

    pub(crate) fn sys_copy_file_range(
        &self,
        fd_in: i32,
        off_in: Option<UserPtrMut<i64>>,
        fd_out: i32,
        off_out: Option<UserPtrMut<i64>>,
        len: usize,
        flags: u32,
    ) -> Result<usize, Errno> {
        if flags != 0 {
            return Err(Errno::EINVAL);
        }
        self.copy_between_fds(fd_in, off_in, fd_out, off_out, len, true)
    }

    pub(crate) fn sys_splice(
        &self,
        fd_in: i32,
        off_in: Option<UserPtrMut<i64>>,
        fd_out: i32,
        off_out: Option<UserPtrMut<i64>>,
        len: usize,
        _flags: u32,
    ) -> Result<usize, Errno> {
        self.copy_between_fds(fd_in, off_in, fd_out, off_out, len, false)
    }
}

fn espipe_for_non_seekable_offset(offset: Option<usize>) -> Result<(), Errno> {
    if offset.is_some() {
        Err(Errno::ESPIPE)
    } else {
        Ok(())
    }
}

fn stdio_stream_for_path(path: &CString) -> Option<StdioStream> {
    match path.to_str().ok()? {
        "/dev/stdin" => Some(StdioStream::Stdin),
        "/dev/stdout" => Some(StdioStream::Stdout),
        "/dev/stderr" => Some(StdioStream::Stderr),
        _ => None,
    }
}

#[derive(Clone, Copy)]
pub(crate) struct EvdevFd;

#[derive(Clone, Copy)]
pub(crate) struct DriFd;

#[derive(Clone, Copy)]
pub(crate) struct MemfdMarker;

static MEMFD_OBJECT_COUNTER: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
#[derive(Clone, Copy)]
pub(crate) struct ReopenedAccess(pub OFlags);

const ACCESS_MODE_MASK: OFlags = OFlags::WRONLY.union(OFlags::RDWR);

#[derive(Clone, Copy)]
pub(crate) struct DrmPrimeFdMarker {
    pub(crate) map_offset: u64,
}

fn is_evdev_path(path: &CString) -> bool {
    path.to_str() == Ok("/dev/input/event0")
}

fn is_dri_path(path: &CString) -> bool {
    path.to_str() == Ok("/dev/dri/card0")
}

fn is_dev_shm_path(path: &CString) -> bool {
    path.to_str().is_ok_and(|p| {
        p.strip_prefix("/dev/shm/")
            .is_some_and(|rest| !rest.is_empty())
    })
}

const SEEK_SET: i16 = 0;
const SEEK_CUR: i16 = 1;
const SEEK_END: i16 = 2;

pub(crate) fn try_into_whence(value: i16) -> Result<SeekWhence, i16> {
    match value {
        SEEK_SET => Ok(SeekWhence::RelativeToBeginning),
        SEEK_CUR => Ok(SeekWhence::RelativeToCurrentOffset),
        SEEK_END => Ok(SeekWhence::RelativeToEnd),
        _ => Err(value),
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    pub fn sys_lseek(&self, fd: i32, offset: isize, whence: SeekWhence) -> Result<usize, Errno> {
        let Ok(raw_fd) = u32::try_from(fd).and_then(usize::try_from) else {
            return Err(Errno::EBADF);
        };
        let files = self.files.borrow();
        files
            .run_on_raw_fd(
                raw_fd,
                |fd| match files.fs.seek(fd, offset, whence) {
                    Ok(pos) => Ok(pos),
                    Err(line::fs::errors::SeekError::NotAFile) => {
                        let base: usize = match whence {
                            SeekWhence::RelativeToBeginning => 0,
                            SeekWhence::RelativeToCurrentOffset => self
                                .global
                                .line
                                .descriptor_table()
                                .with_metadata(fd, |off: &Diroff| off.0)
                                .unwrap_or(0),
                            SeekWhence::RelativeToEnd => {
                                return Err(Errno::EINVAL);
                            }
                        };
                        let new_pos = base.checked_add_signed(offset).ok_or(Errno::EINVAL)?;
                        self.global
                            .line
                            .descriptor_table_mut()
                            .set_fd_metadata(fd, Diroff(new_pos));
                        Ok(new_pos)
                    }
                    Err(e) => Err(Errno::from(e)),
                },
                |_| Err(Errno::ESPIPE),
                |_| Err(Errno::ESPIPE),
                |_| Err(Errno::ESPIPE),
                |_| Err(Errno::ESPIPE),
                |_| Err(Errno::ESPIPE),
                |_| Err(Errno::ESPIPE),
                |_| Err(Errno::ESPIPE),
                |_| Err(Errno::ESPIPE),
                |_| Err(Errno::ESPIPE),
            )
            .flatten()
    }

    fn do_mkdir(&self, pathname: impl path::Arg, mode: Mode) -> Result<(), Errno> {
        let mode = mode & !self.get_umask();
        let pathname = pathname.to_c_str().map_err(|_| Errno::EINVAL)?.into_owned();
        self.files
            .borrow()
            .fs
            .mkdir(pathname.clone(), mode)
            .map_err(Errno::from)?;
        let now = self.real_time_as_duration_since_epoch().unwrap_or_default();
        let now = line::fs::Timestamp {
            sec: now.as_secs().reinterpret_as_signed(),
            nsec: now.subsec_nanos(),
        };
        let _ = self
            .files
            .borrow()
            .fs
            .set_times(pathname, Some(now), Some(now));
        Ok(())
    }

    pub(crate) fn sys_mkdirat(
        &self,
        dirfd: i32,
        pathname: impl path::Arg,
        mode: u32,
    ) -> Result<(), Errno> {
        let pathname = self.resolve_path_at(dirfd, pathname)?;
        let result = self.do_mkdir(pathname.clone(), Mode::from_bits_retain(mode));
        if result.is_ok() {
            self.inotify_path(&pathname, super::inotify::IN_CREATE, true);
        }
        line_util_log::debug!(
            tid:% = self.tid.get(), path:% = pathname.to_string_lossy(), err:? = result.as_ref().err();
            "sys_mkdirat"
        );
        result
    }

    pub(crate) fn sys_fchmodat(
        &self,
        dirfd: i32,
        pathname: impl path::Arg,
        mode: u32,
    ) -> Result<(), Errno> {
        let pathname = self.resolve_path_at(dirfd, pathname)?;
        let result = self
            .files
            .borrow()
            .fs
            .chmod(pathname.clone(), Mode::from_bits_retain(mode))
            .map_err(Errno::from);
        if result.is_ok() {
            self.inotify_path(&pathname, super::inotify::IN_ATTRIB, false);
        }
        result
    }

    pub(crate) fn sys_fchmod(&self, fd: u32, mode: u32) -> Result<(), Errno> {
        line_util_log::debug!(
            tid:% = self.tid.get(), fd:% = fd, mode:% = mode;
            "sys_fchmod: entry"
        );
        let Ok(raw_fd) = usize::try_from(fd) else {
            return Err(Errno::EBADF);
        };
        let mode = Mode::from_bits_retain(mode);
        let files = self.files.borrow();
        files
            .run_on_raw_fd(
                raw_fd,
                |fd| files.fs.chmod_fd(fd, mode).map_err(Errno::from),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
            )
            .flatten()
    }

    pub(crate) fn sys_fchownat(
        &self,
        dirfd: i32,
        pathname: impl path::Arg,
        owner: u32,
        group: u32,
    ) -> Result<(), Errno> {
        let pathname = self.resolve_path_at(dirfd, pathname)?;
        let pathname = self.resolve_final_symlinks(alloc::string::String::from(
            pathname.to_str().map_err(|_| Errno::EINVAL)?,
        ))?;
        self.do_chown(&pathname, owner, group)
    }

    fn do_chown(&self, path: &str, owner: u32, group: u32) -> Result<(), Errno> {
        let narrowed =
            |id: u32| (id != u32::MAX).then(|| u16::try_from(id).unwrap_or(u16::MAX - 1));
        let (user, group) = (narrowed(owner), narrowed(group));
        self.refresh_from_spill(path);
        let files = self.files.borrow();
        let status = files.fs.file_status(path)?;
        let unprivileged_owner_change =
            self.creds().euid != 0 && user.is_some_and(|user| user != status.owner.user);
        if unprivileged_owner_change {
            return Err(Errno::EPERM);
        }
        if user.is_none() && group.is_none() {
            return Ok(());
        }
        files.fs.chown(path, user, group).map_err(Errno::from)
    }
    pub(crate) fn sys_fchown(&self, fd: u32, owner: u32, group: u32) -> Result<(), Errno> {
        let Ok(raw_fd) = usize::try_from(fd) else {
            return Err(Errno::EBADF);
        };
        let path = self
            .files
            .borrow()
            .lookup_fd_path(raw_fd)
            .and_then(|path| path.into_string().ok());
        let is_file_fd = {
            let files = self.files.borrow();
            files
                .run_on_raw_fd(
                    raw_fd,
                    |fd| {
                        files
                            .fs
                            .fd_file_status(fd)
                            .map(|_| true)
                            .map_err(Errno::from)
                    },
                    |_fd| Ok(false),
                    |_fd| Ok(false),
                    |_fd| Ok(false),
                    |_fd| Ok(false),
                    |_fd| Ok(false),
                    |_fd| Ok(false),
                    |_fd| Ok(false),
                    |_fd| Ok(false),
                    |_fd| Ok(false),
                )
                .flatten()?
        };
        match path {
            Some(path) if is_file_fd => self.do_chown(&path, owner, group),
            _ => Ok(()),
        }
    }
    pub(crate) fn do_close(&self, raw_fd: usize) -> Result<(), Errno> {
        if !self.inotify_is_watching() {
            return self.do_close_and_replace::<FS>(raw_fd, None);
        }
        let (path, writable) = {
            let files = self.files.borrow();
            let path = files.lookup_fd_path(raw_fd);
            let writable = files
                .run_on_raw_fd(
                    raw_fd,
                    |typed| {
                        files
                            .fs
                            .open_flags(typed)
                            .is_some_and(|f| f.intersects(OFlags::WRONLY | OFlags::RDWR))
                    },
                    |_| false,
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
            (path, writable)
        };
        let result = self.do_close_and_replace::<FS>(raw_fd, None);
        if result.is_ok()
            && let Some(path) = path
        {
            use super::inotify::{IN_CLOSE_NOWRITE, IN_CLOSE_WRITE};
            self.inotify_path(
                &path,
                if writable {
                    IN_CLOSE_WRITE
                } else {
                    IN_CLOSE_NOWRITE
                },
                false,
            );
        }
        result
    }

    fn do_close_and_replace<S: FdEnabledSubsystem>(
        &self,
        raw_fd: usize,
        replace: Option<TypedFd<S>>,
    ) -> Result<(), Errno> {
        enum ConsumedFd<Platform: ShimPlatform, FS: ShimFS> {
            Fs(alloc::sync::Arc<TypedFd<FS>>),
            Network(alloc::sync::Arc<TypedFd<line::net::Network<Platform>>>),
            Pipes(alloc::sync::Arc<TypedFd<line::pipes::Pipes<Platform>>>),
            Eventfd(alloc::sync::Arc<TypedFd<super::eventfd::EventfdSubsystem<Platform>>>),
            Epoll(alloc::sync::Arc<TypedFd<super::epoll::EpollSubsystem<Platform, FS>>>),
            Unix(alloc::sync::Arc<TypedFd<super::unix::UnixSocketSubsystem<Platform, FS>>>),
            Pty(alloc::sync::Arc<TypedFd<super::pty::PtySubsystem<Platform>>>),
            Signalfd(alloc::sync::Arc<TypedFd<super::signalfd::SignalfdSubsystem<Platform>>>),
            Timerfd(alloc::sync::Arc<TypedFd<super::timerfd::TimerfdSubsystem<Platform>>>),
            Netlink(alloc::sync::Arc<TypedFd<super::netlink::NetlinkSocketSubsystem>>),
        }

        let files = self.files.borrow();
        let mut rds = files.raw_descriptor_store.write();
        let consumed: ConsumedFd<Platform, FS> = match rds.fd_consume_raw_integer::<FS>(raw_fd) {
            Ok(fd) => ConsumedFd::Fs(fd),
            Err(line::fd::ErrRawIntFd::NotFound) => {
                if let Some(new_fd) = replace {
                    let _ = rds.fd_into_specific_raw_integer(new_fd, raw_fd);
                }
                return Err(Errno::EBADF);
            }
            Err(line::fd::ErrRawIntFd::InvalidSubsystem) => {
                if let Ok(fd) = rds.fd_consume_raw_integer::<line::net::Network<Platform>>(raw_fd) {
                    ConsumedFd::Network(fd)
                } else if let Ok(fd) =
                    rds.fd_consume_raw_integer::<line::pipes::Pipes<Platform>>(raw_fd)
                {
                    ConsumedFd::Pipes(fd)
                } else if let Ok(fd) =
                    rds.fd_consume_raw_integer::<super::eventfd::EventfdSubsystem<Platform>>(raw_fd)
                {
                    ConsumedFd::Eventfd(fd)
                } else if let Ok(fd) =
                    rds.fd_consume_raw_integer::<super::epoll::EpollSubsystem<Platform, FS>>(raw_fd)
                {
                    ConsumedFd::Epoll(fd)
                } else if let Ok(fd) = rds
                    .fd_consume_raw_integer::<super::unix::UnixSocketSubsystem<Platform, FS>>(
                        raw_fd,
                    )
                {
                    ConsumedFd::Unix(fd)
                } else if let Ok(fd) =
                    rds.fd_consume_raw_integer::<super::pty::PtySubsystem<Platform>>(raw_fd)
                {
                    ConsumedFd::Pty(fd)
                } else if let Ok(fd) = rds
                    .fd_consume_raw_integer::<super::signalfd::SignalfdSubsystem<Platform>>(raw_fd)
                {
                    ConsumedFd::Signalfd(fd)
                } else if let Ok(fd) =
                    rds.fd_consume_raw_integer::<super::timerfd::TimerfdSubsystem<Platform>>(raw_fd)
                {
                    ConsumedFd::Timerfd(fd)
                } else if let Ok(fd) =
                    rds.fd_consume_raw_integer::<super::netlink::NetlinkSocketSubsystem>(raw_fd)
                {
                    ConsumedFd::Netlink(fd)
                } else {
                    return Err(Errno::EBADF);
                }
            }
        };

        if let Some(new_fd) = replace {
            let success = rds.fd_into_specific_raw_integer(new_fd, raw_fd);
            assert!(
                success,
                "we just consumed this raw_fd, so it must be available"
            );
        }
        drop(rds);
        files.forget_fd_path(raw_fd);

        match consumed {
            ConsumedFd::Fs(fd) => {
                if let Ok(raw_fd) = i32::try_from(raw_fd) {
                    self.finalize_elf_patch(raw_fd);
                }
                files.fs.close(&fd).map_err(Errno::from)
            }
            ConsumedFd::Network(fd) => self.global.close_socket(&self.wait_cx(), fd),
            ConsumedFd::Pipes(fd) => self.global.close_linux_pipe(&fd),
            ConsumedFd::Eventfd(fd) => {
                let entry = {
                    let mut dt = self.global.line.descriptor_table_mut();
                    dt.remove(&fd)
                };
                drop(entry);
                Ok(())
            }
            ConsumedFd::Epoll(fd) => {
                let entry = {
                    let mut dt = self.global.line.descriptor_table_mut();
                    dt.remove(&fd)
                };
                drop(entry);
                Ok(())
            }
            ConsumedFd::Unix(fd) => {
                let entry = {
                    let mut dt = self.global.line.descriptor_table_mut();
                    dt.remove(&fd)
                };
                drop(entry);
                Ok(())
            }
            ConsumedFd::Pty(fd) => {
                let entry = {
                    let mut dt = self.global.line.descriptor_table_mut();
                    dt.remove(&fd)
                };
                if let Some(end) = &entry {
                    self.global.pty_description_closed(end);
                }
                drop(entry);
                Ok(())
            }
            ConsumedFd::Signalfd(fd) => {
                let entry = {
                    let mut dt = self.global.line.descriptor_table_mut();
                    dt.remove(&fd)
                };
                drop(entry);
                Ok(())
            }
            ConsumedFd::Timerfd(fd) => {
                let entry = {
                    let mut dt = self.global.line.descriptor_table_mut();
                    dt.remove(&fd)
                };
                drop(entry);
                Ok(())
            }
            ConsumedFd::Netlink(fd) => {
                let entry = {
                    let mut dt = self.global.line.descriptor_table_mut();
                    dt.remove(&fd)
                };
                drop(entry);
                Ok(())
            }
        }
    }

    pub(crate) fn sys_close_range(&self, first: u32, last: u32, flags: u32) -> Result<(), Errno> {
        const CLOSE_RANGE_UNSHARE: u32 = 1 << 1;
        const CLOSE_RANGE_CLOEXEC: u32 = 1 << 2;

        if first > last {
            return Err(Errno::EINVAL);
        }
        if flags & !(CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC) != 0 {
            return Err(Errno::EINVAL);
        }

        let _ = CLOSE_RANGE_UNSHARE;

        let targets: alloc::vec::Vec<usize> = {
            let files = self.files.borrow();
            let store = files.raw_descriptor_store.read();
            store
                .iter_alive()
                .filter(|raw| u32::try_from(*raw).is_ok_and(|raw| raw >= first && raw <= last))
                .collect()
        };

        for raw_fd in targets {
            let Ok(fd) = i32::try_from(raw_fd) else {
                continue;
            };
            if flags & CLOSE_RANGE_CLOEXEC != 0 {
                let files = self.files.borrow();
                let _ = files.run_on_raw_fd(
                    raw_fd,
                    |fd| self.set_cloexec_on(fd),
                    |fd| self.set_cloexec_on(fd),
                    |fd| self.set_cloexec_on(fd),
                    |fd| self.set_cloexec_on(fd),
                    |fd| self.set_cloexec_on(fd),
                    |fd| self.set_cloexec_on(fd),
                    |fd| self.set_cloexec_on(fd),
                    |fd| self.set_cloexec_on(fd),
                    |fd| self.set_cloexec_on(fd),
                    |fd| self.set_cloexec_on(fd),
                );
            } else {
                let _ = self.sys_close(fd);
            }
        }
        Ok(())
    }

    pub(crate) fn mark_raw_fd_cloexec(&self, raw_fd: i32) {
        let Ok(raw_fd) = usize::try_from(raw_fd) else {
            return;
        };
        let files = self.files.borrow();
        let _ = files.run_on_raw_fd(
            raw_fd,
            |fd| self.set_cloexec_on(fd),
            |fd| self.set_cloexec_on(fd),
            |fd| self.set_cloexec_on(fd),
            |fd| self.set_cloexec_on(fd),
            |fd| self.set_cloexec_on(fd),
            |fd| self.set_cloexec_on(fd),
            |fd| self.set_cloexec_on(fd),
            |fd| self.set_cloexec_on(fd),
            |fd| self.set_cloexec_on(fd),
            |fd| self.set_cloexec_on(fd),
        );
    }

    fn set_cloexec_on<S: line::fd::FdEnabledSubsystem>(&self, fd: &line::fd::TypedFd<S>) {
        let _old = self
            .global
            .line
            .descriptor_table_mut()
            .set_fd_metadata(fd, FileDescriptorFlags::FD_CLOEXEC);
    }

    pub(crate) fn sys_close(&self, fd: i32) -> Result<(), Errno> {
        let Ok(raw_fd) = u32::try_from(fd).and_then(usize::try_from) else {
            return Err(Errno::EBADF);
        };
        let result = self.do_close(raw_fd);
        line_util_log::debug!(
            tid:% = self.tid.get(),
            fd:% = fd,
            result:? = result;
            "sys_close"
        );
        result
    }

    pub(crate) fn sys_fsync(&self, fd: i32) -> Result<(), Errno> {
        self.check_raw_fd_exists(fd)
    }

    pub(crate) fn sys_fdatasync(&self, fd: i32) -> Result<(), Errno> {
        self.check_raw_fd_exists(fd)
    }

    pub(crate) fn sys_preadv(
        &self,
        fd: i32,
        iovec: UserPtr<IoReadVec>,
        iovcnt: usize,
        offset: i64,
    ) -> Result<usize, Errno> {
        let base_offset = usize::try_from(offset).map_err(|_| Errno::EINVAL)?;
        self.check_raw_fd_exists(fd)?;
        check_iovcnt(iovcnt)?;
        let iovs: &[IoReadVec] = &iovec
            .to_owned_slice::<Platform>(iovcnt)
            .ok_or(Errno::EFAULT)?;
        let mut kernel_buffer = vec![0u8; PAGE_SIZE];
        read_from_iovec::<_, Platform>(iovs, &mut kernel_buffer, |buf, total| {
            let cur_offset = base_offset.checked_add(total).ok_or(Errno::EOVERFLOW)?;
            self.sys_read(fd, buf, Some(cur_offset))
        })
    }

    pub(crate) fn sys_pwritev(
        &self,
        fd: i32,
        iovec: UserPtr<IoWriteVec>,
        iovcnt: usize,
        offset: i64,
    ) -> Result<usize, Errno> {
        let base_offset = usize::try_from(offset).map_err(|_| Errno::EINVAL)?;
        self.check_raw_fd_exists(fd)?;
        check_iovcnt(iovcnt)?;
        let iovs: &[IoWriteVec] = &iovec
            .to_owned_slice::<Platform>(iovcnt)
            .ok_or(Errno::EFAULT)?;
        write_to_iovec::<_, Platform>(iovs, |buf, total| {
            let cur_offset = base_offset.checked_add(total).ok_or(Errno::EOVERFLOW)?;
            self.sys_write(fd, buf, Some(cur_offset))
        })
    }

    pub(crate) fn sys_readv(
        &self,
        fd: i32,
        iovec: UserPtr<IoReadVec>,
        iovcnt: usize,
    ) -> Result<usize, Errno> {
        self.check_raw_fd_exists(fd)?;
        check_iovcnt(iovcnt)?;
        let iovs: &[IoReadVec] = &iovec
            .to_owned_slice::<Platform>(iovcnt)
            .ok_or(Errno::EFAULT)?;
        let mut kernel_buffer = vec![0u8; PAGE_SIZE];
        read_from_iovec::<_, Platform>(iovs, &mut kernel_buffer, |buf, _total| {
            self.sys_read(fd, buf, None)
        })
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    fn check_raw_fd_exists(&self, fd: i32) -> Result<(), Errno> {
        let raw_fd = usize::try_from(fd).map_err(|_| Errno::EBADF)?;
        if self
            .files
            .borrow()
            .raw_descriptor_store
            .read()
            .is_alive(raw_fd)
        {
            Ok(())
        } else {
            Err(Errno::EBADF)
        }
    }
}

const SETFL_MUTABLE_FLAGS: OFlags = OFlags::APPEND
    .union(OFlags::NONBLOCK)
    .union(OFlags::NDELAY)
    .union(OFlags::DIRECT)
    .union(OFlags::NOATIME);

const IOV_MAX: usize = 1024;
const SSIZE_MAX: usize = isize::MAX as usize;

fn check_iovcnt(iovcnt: usize) -> Result<(), Errno> {
    if iovcnt > IOV_MAX {
        Err(Errno::EINVAL)
    } else {
        Ok(())
    }
}

fn check_iov_lens(iov_lens: impl IntoIterator<Item = usize>) -> Result<(), Errno> {
    let mut total = 0usize;
    for iov_len in iov_lens {
        total = total.checked_add(iov_len).ok_or(Errno::EINVAL)?;
        if total > SSIZE_MAX {
            return Err(Errno::EINVAL);
        }
    }
    Ok(())
}

fn read_from_iovec<F, Platform: ShimPlatform>(
    iovs: &[IoReadVec],
    kernel_buffer: &mut [u8],
    mut read_fn: F,
) -> Result<usize, Errno>
where
    F: FnMut(&mut [u8], usize) -> Result<usize, Errno>,
{
    check_iov_lens(iovs.iter().map(|iov| iov.iov_len))?;

    let bail = |total: usize, e: Errno| if total > 0 { Ok(total) } else { Err(e) };
    let mut total_read = 0;
    'outer: for iov in iovs {
        let iov_base = iov.iov_base;
        let iov_len = iov.iov_len;
        if iov_len == 0 {
            continue;
        }
        let mut iov_filled = 0;
        while iov_filled < iov_len {
            let to_read = (iov_len - iov_filled).min(kernel_buffer.len());
            let size = match read_fn(&mut kernel_buffer[..to_read], total_read) {
                Ok(0) => break 'outer,
                Ok(s) => s,
                Err(e) => return bail(total_read, e),
            };
            if iov_base
                .copy_from_slice::<Platform>(iov_filled, &kernel_buffer[..size])
                .is_none()
            {
                return bail(total_read, Errno::EFAULT);
            }
            iov_filled += size;
            total_read += size;
            if size < to_read {
                break 'outer;
            }
        }
    }
    Ok(total_read)
}

pub(super) fn write_to_iovec<F, Platform: ShimPlatform>(
    iovs: &[IoWriteVec],
    mut write_fn: F,
) -> Result<usize, Errno>
where
    F: FnMut(&[u8], usize) -> Result<usize, Errno>,
{
    check_iov_lens(iovs.iter().map(|iov| iov.iov_len))?;

    let bail = |total: usize, e: Errno| if total > 0 { Ok(total) } else { Err(e) };
    let mut kernel_buffer = alloc::vec::Vec::new();
    let mut total_written = 0;
    'outer: for iov in iovs {
        let iov_base = iov.iov_base;
        let iov_len = iov.iov_len;
        if iov_len == 0 {
            continue;
        }
        if kernel_buffer.is_empty() {
            kernel_buffer.resize(PAGE_SIZE, 0);
        }
        let mut iov_written = 0;
        while iov_written < iov_len {
            let to_write = (iov_len - iov_written).min(kernel_buffer.len());
            let base_offset = isize::try_from(iov_written).unwrap();
            for (byte_offset, byte) in (0_isize..).zip(kernel_buffer[..to_write].iter_mut()) {
                let Some(value) = iov_base.read_at_offset::<Platform>(base_offset + byte_offset)
                else {
                    return bail(total_written, Errno::EFAULT);
                };
                *byte = value;
            }
            let size = match write_fn(&kernel_buffer[..to_write], total_written) {
                Ok(size) => size,
                Err(err) => return bail(total_written, err),
            };
            iov_written += size;
            total_written += size;
            if size < to_write {
                break 'outer;
            }
        }
    }
    Ok(total_written)
}

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    pub(crate) fn sys_writev(
        &self,
        fd: i32,
        iovec: UserPtr<IoWriteVec>,
        iovcnt: usize,
    ) -> Result<usize, Errno> {
        self.check_raw_fd_exists(fd)?;
        check_iovcnt(iovcnt)?;
        let iovs: &[IoWriteVec] = &iovec
            .to_owned_slice::<Platform>(iovcnt)
            .ok_or(Errno::EFAULT)?;
        write_to_iovec::<_, Platform>(iovs, |buf, _total| self.sys_write(fd, buf, None))
    }

    fn validate_access_mode(mode: &AccessFlags) -> Result<(), Errno> {
        let valid_mode = AccessFlags::R_OK | AccessFlags::W_OK | AccessFlags::X_OK;
        if mode.intersects(valid_mode.complement()) {
            return Err(Errno::EINVAL);
        }
        Ok(())
    }

    fn do_access_mode(
        mode: Mode,
        owner: AccessUserInfo,
        caller: AccessUserInfo,
        access_mode: &AccessFlags,
    ) -> Result<(), Errno> {
        if access_mode.is_empty() {
            return Ok(());
        }
        if caller.user == 0 {
            if access_mode.contains(AccessFlags::X_OK)
                && !mode.intersects(Mode::XUSR | Mode::XGRP | Mode::XOTH)
            {
                return Err(Errno::EACCES);
            }
            return Ok(());
        }
        let (read, write, execute) = if caller.user == owner.user {
            (Mode::RUSR, Mode::WUSR, Mode::XUSR)
        } else if caller.group == owner.group {
            (Mode::RGRP, Mode::WGRP, Mode::XGRP)
        } else {
            (Mode::ROTH, Mode::WOTH, Mode::XOTH)
        };
        if access_mode.contains(AccessFlags::R_OK) && !mode.contains(read) {
            return Err(Errno::EACCES);
        }
        if access_mode.contains(AccessFlags::W_OK) && !mode.contains(write) {
            return Err(Errno::EACCES);
        }
        if access_mode.contains(AccessFlags::X_OK) && !mode.contains(execute) {
            return Err(Errno::EACCES);
        }
        Ok(())
    }

    fn access_user(&self, flags: &AtFlags) -> AccessUserInfo {
        if flags.contains(AtFlags::AT_EACCESS) {
            AccessUserInfo {
                user: self.creds().euid,
                group: self.creds().egid,
            }
        } else {
            AccessUserInfo {
                user: self.creds().uid,
                group: self.creds().gid,
            }
        }
    }

    fn do_access(
        &self,
        pathname: impl path::Arg,
        mode: AccessFlags,
        caller: AccessUserInfo,
    ) -> Result<(), Errno> {
        if let Ok(path_str) = pathname.as_rust_str() {
            self.refresh_proc_fd_snapshot(path_str);
            self.refresh_from_spill(path_str);
        }
        let status = match self.files.borrow().fs.file_status(&pathname) {
            Ok(status) => status,
            Err(line::fs::errors::FileStatusError::PathError(
                line::fs::errors::PathError::NoSuchFileOrDirectory,
            )) => {
                let path_str = pathname.as_rust_str()?;
                if self.materialize_shared_publish(path_str)
                    && let Ok(status) = self.files.borrow().fs.file_status(&pathname)
                {
                    status
                } else {
                    self.cross_process_bound_unix_socket_stat(path_str)
                        .ok_or(Errno::ENOENT)?
                }
            }
            Err(e) => return Err(e.into()),
        };
        let owner = status.owner.into();
        Self::do_access_mode(status.mode, owner, caller, &mode)
    }

    pub(crate) fn sys_faccessat(
        &self,
        dirfd: i32,
        pathname: impl path::Arg,
        mode: AccessFlags,
        flags: AtFlags,
    ) -> Result<(), Errno> {
        let supported_flags =
            AtFlags::AT_EACCESS | AtFlags::AT_SYMLINK_NOFOLLOW | AtFlags::AT_EMPTY_PATH;
        if flags.intersects(supported_flags.complement()) {
            return Err(Errno::EINVAL);
        }

        Self::validate_access_mode(&mode)?;
        let caller = self.access_user(&flags);
        let fs_path = self.fs_path(dirfd, pathname)?;
        match fs_path {
            FsPath::Absolute { path } => self.do_access(path, mode, caller),
            FsPath::Cwd if flags.contains(AtFlags::AT_EMPTY_PATH) => {
                let cwd = self.rooted_cwd();
                self.do_access(cwd, mode, caller)
            }
            FsPath::Fd(fd) if flags.contains(AtFlags::AT_EMPTY_PATH) => {
                let stat: FileStat = descriptor_stat(fd as usize, self)?;
                let owner = AccessUserInfo {
                    user: stat.st_uid,
                    group: stat.st_gid,
                };
                Self::do_access_mode(
                    Mode::from_bits_truncate(stat.st_mode & 0o7777),
                    owner,
                    caller,
                    &mode,
                )
            }
            FsPath::Cwd | FsPath::Fd(_) => Err(Errno::ENOENT),
            FsPath::FdRelative { fd, path } => {
                let dir_path = self.resolve_dirfd_path(fd)?;
                let full = Self::join_dir_relative_path(&dir_path, &path)?;
                self.do_access(full, mode, caller)
            }
        }
    }

    fn do_readlink(&self, fullpath: &str) -> Result<String, Errno> {
        if let Some(stripped) = fullpath.strip_prefix("/proc/self/fd/") {
            let fd = stripped.parse::<u32>().map_err(|_| Errno::EINVAL)?;
            if fd > 2 {
                self.check_raw_fd_exists(i32::try_from(fd).map_err(|_| Errno::EBADF)?)?;
            }
            return Ok(self.proc_fd_target(&self.files.borrow(), fd as usize));
        }

        self.files
            .borrow()
            .fs
            .read_link(fullpath)
            .map_err(Errno::from)
    }

    pub fn sys_readlink(&self, pathname: impl path::Arg, buf: &mut [u8]) -> Result<usize, Errno> {
        self.sys_readlinkat(line_common_linux::AT_FDCWD, pathname, buf)
    }

    pub fn sys_readlinkat(
        &self,
        dirfd: i32,
        pathname: impl path::Arg,
        buf: &mut [u8],
    ) -> Result<usize, Errno> {
        let pathname = self.resolve_path_at(dirfd, pathname)?;
        line_util_log::debug!(tid:% = self.tid.get(), path:? = pathname; "sys_readlinkat: entry");
        let result = (|| {
            let path = self.do_readlink(pathname.to_str().map_err(|_| Errno::EINVAL)?)?;
            let bytes = path.as_bytes();
            let min_len = core::cmp::min(buf.len(), bytes.len());
            buf[..min_len].copy_from_slice(&bytes[..min_len]);
            Ok::<_, Errno>((min_len, path))
        })();
        match &result {
            Ok((len, target)) => {
                line_util_log::debug!(tid:% = self.tid.get(), len:% = len, target:? = target; "sys_readlinkat: returning");
            }
            Err(e) => {
                line_util_log::debug!(tid:% = self.tid.get(), errno:? = e; "sys_readlinkat: error");
            }
        }
        result.map(|(len, _)| len)
    }
}

fn descriptor_stat<Platform: ShimPlatform, FS: ShimFS, T>(
    raw_fd: usize,
    task: &Task<Platform, FS>,
) -> Result<T, Errno>
where
    T: From<line::fs::FileStatus> + From<FileStat>,
{
    let synthetic = |mode_bits: u32, blksize: usize| FileStat {
        st_dev: 0,
        st_ino: 0,
        st_nlink: 1,
        st_mode: mode_bits.trunc(),
        st_uid: 0,
        st_gid: 0,
        st_rdev: 0,
        st_size: 0,
        #[cfg(target_arch = "aarch64")]
        st_blksize: i32::try_from(blksize).unwrap_or(i32::MAX),
        #[cfg(not(target_arch = "aarch64"))]
        st_blksize: blksize,
        st_blocks: 0,
        ..Default::default()
    };
    let socket_mode =
        line_common_linux::InodeType::Socket as u32 | (Mode::RWXU | Mode::RWXG | Mode::RWXO).bits();
    let rw_user_mode = (Mode::RUSR | Mode::WUSR).bits();
    let files = task.files.borrow();
    files
        .run_on_raw_fd(
            raw_fd,
            |fd| {
                files
                    .fs
                    .fd_file_status(fd)
                    .map(T::from)
                    .map_err(Errno::from)
            },
            |_fd| Ok(T::from(synthetic(socket_mode, 4096))),
            |fd| {
                Ok(T::from(synthetic(
                    task.global.linux_pipe_mode_bits(fd)?,
                    4096,
                )))
            },
            |_fd| Ok(T::from(synthetic(rw_user_mode, 4096))),
            |_fd| Ok(T::from(synthetic(rw_user_mode, 0))),
            |_fd| Ok(T::from(synthetic(socket_mode, 4096))),
            |fd| {
                let slave_id = task
                    .global
                    .line
                    .descriptor_table()
                    .entry_handle(fd)
                    .and_then(|h| h.with_entry(|end| end.is_slave().then(|| end.pty_id())));
                Ok(match slave_id {
                    Some(id) => T::from(line::fs::devices::devpts_slave_status(id)),
                    None => T::from(synthetic(
                        line_common_linux::InodeType::CharDevice as u32 | rw_user_mode,
                        0,
                    )),
                })
            },
            |_fd| {
                Ok(T::from(synthetic(
                    line_common_linux::InodeType::CharDevice as u32 | rw_user_mode,
                    0,
                )))
            },
            |_fd| {
                Ok(T::from(synthetic(
                    line_common_linux::InodeType::CharDevice as u32 | rw_user_mode,
                    0,
                )))
            },
            |_fd| {
                Ok(T::from(synthetic(
                    line_common_linux::InodeType::CharDevice as u32 | rw_user_mode,
                    0,
                )))
            },
        )
        .flatten()
}

pub(crate) fn get_file_descriptor_flags<Platform: ShimPlatform, FS: ShimFS>(
    raw_fd: usize,
    global: &GlobalStateHandle<Platform, FS>,
    files: &FilesState<Platform, FS>,
) -> Result<FileDescriptorFlags, Errno> {
    fn get_flags<Platform: ShimPlatform, FS: ShimFS, S: FdEnabledSubsystem>(
        global: &GlobalStateHandle<Platform, FS>,
        fd: &TypedFd<S>,
    ) -> FileDescriptorFlags {
        global
            .line
            .descriptor_table()
            .with_metadata(fd, |flags: &FileDescriptorFlags| *flags)
            .unwrap_or(FileDescriptorFlags::empty())
    }
    files.run_on_raw_fd(
        raw_fd,
        |fd| get_flags(global, fd),
        |fd| get_flags(global, fd),
        |fd| get_flags(global, fd),
        |fd| get_flags(global, fd),
        |fd| get_flags(global, fd),
        |fd| get_flags(global, fd),
        |fd| get_flags(global, fd),
        |fd| get_flags(global, fd),
        |fd| get_flags(global, fd),
        |fd| get_flags(global, fd),
    )
}

fn set_file_descriptor_flags<Platform: ShimPlatform, FS: ShimFS>(
    raw_fd: usize,
    global: &GlobalStateHandle<Platform, FS>,
    files: &FilesState<Platform, FS>,
    flags: FileDescriptorFlags,
) -> Result<(), Errno> {
    fn set_flags<Platform: ShimPlatform, FS: ShimFS, S: FdEnabledSubsystem>(
        global: &GlobalStateHandle<Platform, FS>,
        fd: &TypedFd<S>,
        flags: FileDescriptorFlags,
    ) {
        let _old = global
            .line
            .descriptor_table_mut()
            .set_fd_metadata(fd, flags);
    }

    files.run_on_raw_fd(
        raw_fd,
        |fd| set_flags(global, fd, flags),
        |fd| set_flags(global, fd, flags),
        |fd| set_flags(global, fd, flags),
        |fd| set_flags(global, fd, flags),
        |fd| set_flags(global, fd, flags),
        |fd| set_flags(global, fd, flags),
        |fd| set_flags(global, fd, flags),
        |fd| set_flags(global, fd, flags),
        |fd| set_flags(global, fd, flags),
        |fd| set_flags(global, fd, flags),
    )?;
    Ok(())
}

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    fn devpts_stat(&self, path: &str) -> Option<line::fs::FileStatus> {
        if path == "/dev/pts" {
            return Some(line::fs::devices::devpts_dir_status());
        }
        let id: u32 = path.strip_prefix("/dev/pts/")?.parse().ok()?;
        self.global
            .pty_exists(id)
            .then(|| line::fs::devices::devpts_slave_status(id))
    }

    fn cross_process_bound_unix_socket_stat(&self, path: &str) -> Option<line::fs::FileStatus> {
        self.global
            .unix_addr_presence
            .lookup(crate::syscalls::unix::UNIX_ADDR_KIND_PATH, path.as_bytes())?;
        Some(line::fs::devices::cross_process_bound_unix_socket_status(
            path,
        ))
    }

    fn materialize_shared_publish(&self, path: &str) -> bool {
        let Some(content) = self.global.shared_file_publish.lookup(path.as_bytes()) else {
            return false;
        };
        let Ok(fd) = self.sys_open(
            path,
            OFlags::CREAT | OFlags::WRONLY | OFlags::TRUNC,
            Mode::RUSR
                .union(Mode::WUSR)
                .union(Mode::RGRP)
                .union(Mode::ROTH),
        ) else {
            return false;
        };
        let Ok(fd) = i32::try_from(fd) else {
            return false;
        };
        let _ = self.sys_write(fd, &content, None);
        let _ = self.sys_close(fd);
        true
    }

    fn own_proc_fd_number(&self, path: &str) -> Option<usize> {
        let rest = path.strip_prefix("/proc/")?;
        let (owner, tail) = rest.split_once('/')?;
        if owner != "self" && owner != "thread-self" && owner != self.pid.get().to_string() {
            return None;
        }
        tail.strip_prefix("fd/")?.parse().ok()
    }

    fn do_stat<T: From<line::fs::FileStatus> + From<FileStat>>(
        &self,
        pathname: impl path::Arg,
        follow_symlink: bool,
    ) -> Result<T, Errno> {
        let normalized_path = pathname.normalized()?;
        if let Some(status) = self.devpts_stat(normalized_path.as_str()) {
            return Ok(T::from(status));
        }
        self.refresh_proc_fd_snapshot(normalized_path.as_str());
        if follow_symlink && let Some(n) = self.own_proc_fd_number(normalized_path.as_str()) {
            return descriptor_stat(n, self).map_err(|e| {
                let kind = self.files.borrow().run_on_raw_fd(
                    n,
                    |_| "fs",
                    |_| "net",
                    |_| "pipe",
                    |_| "eventfd",
                    |_| "epoll",
                    |_| "unix",
                    |_| "pty",
                    |_| "signalfd",
                    |_| "timerfd",
                    |_| "netlink",
                );
                line_util_log::warn!(fd = n, errno:? = e, kind:? = kind; "stat of /proc/self/fd entry failed");
                Errno::ENOENT
            });
        }
        self.refresh_from_spill(normalized_path.as_str());
        let lookup_path = if follow_symlink {
            self.resolve_final_symlinks(normalized_path)?
        } else {
            normalized_path
        };
        let status = if follow_symlink {
            self.files.borrow().fs.file_status(lookup_path.clone())
        } else {
            self.files.borrow().fs.symlink_metadata(lookup_path.clone())
        };
        match status {
            Ok(status) => Ok(T::from(status)),
            Err(line::fs::errors::FileStatusError::PathError(
                line::fs::errors::PathError::NoSuchFileOrDirectory,
            )) => {
                if self.materialize_shared_publish(&lookup_path) {
                    let retried = if follow_symlink {
                        self.files.borrow().fs.file_status(lookup_path.clone())
                    } else {
                        self.files.borrow().fs.symlink_metadata(lookup_path.clone())
                    };
                    if let Ok(status) = retried {
                        return Ok(T::from(status));
                    }
                }
                self.cross_process_bound_unix_socket_stat(&lookup_path)
                    .map(T::from)
                    .ok_or(Errno::ENOENT)
            }
            Err(e) => Err(e.into()),
        }
    }

    fn resolve_final_symlinks(&self, path: String) -> Result<String, Errno> {
        const MAX_SYMLINK_HOPS: u32 = 8;
        let mut current = path;
        for _ in 0..MAX_SYMLINK_HOPS {
            let Ok(target) = self.do_readlink(current.as_str()) else {
                return Ok(current);
            };
            current = if target.starts_with('/') {
                target.normalized()?
            } else {
                let dir = current.rsplit_once('/').map_or("", |(dir, _)| dir);
                alloc::format!("{dir}/{target}").normalized()?
            };
        }
        Err(Errno::ELOOP)
    }

    pub(crate) fn canonical_path_all_symlinks(&self, path: String) -> Result<String, Errno> {
        const MAX_SYMLINK_HOPS: u32 = 40;
        let mut hops = 0;
        let mut pending: alloc::vec::Vec<String> = path
            .normalized()?
            .split('/')
            .filter(|c| !c.is_empty())
            .map(String::from)
            .rev()
            .collect();
        let mut current = String::new();
        while let Some(component) = pending.pop() {
            let candidate = alloc::format!("{current}/{component}");
            match self.do_readlink(candidate.as_str()) {
                Ok(target) => {
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        return Err(Errno::ELOOP);
                    }
                    if target.starts_with('/') {
                        current.clear();
                    }
                    for c in target.split('/').filter(|c| !c.is_empty()).rev() {
                        pending.push(String::from(c));
                    }
                }
                Err(_) => match component.as_str() {
                    "." => {}
                    ".." => {
                        current = current
                            .rsplit_once('/')
                            .map_or(String::new(), |(d, _)| String::from(d));
                    }
                    _ => current = candidate,
                },
            }
        }
        Ok(if current.is_empty() {
            String::from("/")
        } else {
            current
        })
    }

    pub fn sys_stat(&self, pathname: impl path::Arg) -> Result<FileStat, Errno> {
        let pathname = self.resolve_path(pathname)?;
        line_util_log::debug!(tid:% = self.tid.get(), path:? = pathname; "sys_stat: entry");
        let result: Result<FileStat, Errno> = self.do_stat(pathname, true);
        match &result {
            Ok(st) => {
                let (mode, rdev) = (st.st_mode, st.st_rdev);
                line_util_log::debug!(tid:% = self.tid.get(), mode:% = mode, rdev:% = rdev; "sys_stat: returning");
            }
            Err(e) => {
                line_util_log::debug!(tid:% = self.tid.get(), errno:? = e; "sys_stat: error");
            }
        }
        result
    }

    pub fn sys_lstat(&self, pathname: impl path::Arg) -> Result<FileStat, Errno> {
        let pathname = self.resolve_path(pathname)?;
        self.do_stat(pathname, false)
    }

    pub fn sys_fstat(&self, fd: i32) -> Result<FileStat, Errno> {
        line_util_log::debug!(tid:% = self.tid.get(), fd:% = fd; "sys_fstat: entry");
        let Ok(raw_fd) = u32::try_from(fd).and_then(usize::try_from) else {
            return Err(Errno::EBADF);
        };
        let result: Result<FileStat, Errno> = descriptor_stat(raw_fd, self);
        match &result {
            Ok(st) => {
                let (mode, rdev) = (st.st_mode, st.st_rdev);
                line_util_log::debug!(tid:% = self.tid.get(), mode:% = mode, rdev:% = rdev; "sys_fstat: returning");
            }
            Err(e) => {
                line_util_log::debug!(tid:% = self.tid.get(), errno:? = e; "sys_fstat: error");
            }
        }
        result
    }

    fn do_fstatat<T>(
        &self,
        dirfd: i32,
        pathname: impl path::Arg,
        flags: AtFlags,
    ) -> Result<T, Errno>
    where
        T: From<line::fs::FileStatus> + From<FileStat>,
    {
        let fs_path = self.fs_path(dirfd, pathname)?;
        match fs_path {
            FsPath::Absolute { path } => {
                self.do_stat(path, !flags.contains(AtFlags::AT_SYMLINK_NOFOLLOW))
            }
            FsPath::Cwd if flags.contains(AtFlags::AT_EMPTY_PATH) => Ok(T::from(
                self.files.borrow().fs.file_status(self.rooted_cwd())?,
            )),
            FsPath::Fd(fd) if flags.contains(AtFlags::AT_EMPTY_PATH) => {
                descriptor_stat(fd as usize, self)
            }
            FsPath::Cwd | FsPath::Fd(_) => Err(Errno::ENOENT),
            FsPath::FdRelative { fd, path } => {
                let dir_path = self.resolve_dirfd_path(fd)?;
                let joined = Self::join_dir_relative_path(&dir_path, &path)?;
                self.do_stat(joined, !flags.contains(AtFlags::AT_SYMLINK_NOFOLLOW))
            }
        }
    }

    pub(crate) fn sys_newfstatat(
        &self,
        dirfd: i32,
        pathname: impl path::Arg,
        flags: AtFlags,
    ) -> Result<FileStat, Errno> {
        let current_support_flags = AtFlags::AT_EMPTY_PATH | AtFlags::AT_SYMLINK_NOFOLLOW;
        if flags.intersects(current_support_flags.complement()) {
            log_unsupported!("unsupported flags: {flags:?}");
            return Err(Errno::EINVAL);
        }

        line_util_log::debug!(
            tid:% = self.tid.get(), dirfd:% = dirfd, flags:? = flags; "sys_newfstatat: entry"
        );
        let result: Result<FileStat, Errno> = self.do_fstatat(dirfd, pathname, flags);
        match &result {
            Ok(st) => {
                let (mode, rdev) = (st.st_mode, st.st_rdev);
                line_util_log::debug!(
                    tid:% = self.tid.get(), mode:% = mode, rdev:% = rdev; "sys_newfstatat: returning"
                );
            }
            Err(e) => {
                line_util_log::debug!(tid:% = self.tid.get(), errno:? = e; "sys_newfstatat: error");
            }
        }
        result
    }

    pub(crate) fn sys_statx(
        &self,
        dirfd: i32,
        pathname: impl path::Arg,
        flags: AtFlags,
        mask: StatxMask,
    ) -> Result<Statx, Errno> {
        if mask.contains(StatxMask::STATX__RESERVED) {
            return Err(Errno::EINVAL);
        }
        let allowed = AtFlags::AT_EMPTY_PATH
            | AtFlags::AT_NO_AUTOMOUNT
            | AtFlags::AT_SYMLINK_NOFOLLOW
            | AtFlags::AT_STATX_FORCE_SYNC
            | AtFlags::AT_STATX_DONT_SYNC;
        if flags.intersects(allowed.complement()) {
            log_unsupported!("unsupported statx flags: {flags:?}");
            return Err(Errno::EINVAL);
        }
        if flags.contains(AtFlags::AT_STATX_FORCE_SYNC | AtFlags::AT_STATX_DONT_SYNC) {
            return Err(Errno::EINVAL);
        }

        self.do_fstatat(dirfd, pathname, flags)
    }

    fn resolve_utimes_pair(
        &self,
        atime: line_common_linux::Timespec,
        mtime: line_common_linux::Timespec,
    ) -> Result<(Option<line::fs::Timestamp>, Option<line::fs::Timestamp>), Errno> {
        let resolve_one =
            |ts: line_common_linux::Timespec| -> Result<Option<line::fs::Timestamp>, Errno> {
                #[allow(clippy::cast_possible_wrap)]
                let tv_nsec = ts.tv_nsec as i64;
                if tv_nsec == line_common_linux::UTIME_OMIT {
                    return Ok(None);
                }
                if tv_nsec == line_common_linux::UTIME_NOW {
                    let now = self.real_time_as_duration_since_epoch().unwrap_or_default();
                    return Ok(Some(line::fs::Timestamp {
                        sec: now.as_secs().reinterpret_as_signed(),
                        nsec: now.subsec_nanos(),
                    }));
                }
                if !(0..1_000_000_000).contains(&tv_nsec) {
                    return Err(Errno::EINVAL);
                }
                Ok(Some(line::fs::Timestamp {
                    sec: ts.tv_sec,
                    nsec: ts.tv_nsec.trunc(),
                }))
            };
        Ok((resolve_one(atime)?, resolve_one(mtime)?))
    }

    pub(crate) fn sys_utimensat(
        &self,
        dirfd: i32,
        pathname: impl path::Arg,
        times: Option<(line_common_linux::Timespec, line_common_linux::Timespec)>,
        flags: AtFlags,
    ) -> Result<(), Errno> {
        let allowed = AtFlags::AT_EMPTY_PATH | AtFlags::AT_SYMLINK_NOFOLLOW;
        if flags.intersects(allowed.complement()) {
            log_unsupported!("unsupported utimensat flags: {flags:?}");
            return Err(Errno::EINVAL);
        }

        let now = || {
            let now = self.real_time_as_duration_since_epoch().unwrap_or_default();
            line::fs::Timestamp {
                sec: now.as_secs().reinterpret_as_signed(),
                nsec: now.subsec_nanos(),
            }
        };
        let (atime, mtime) = match times {
            None => (Some(now()), Some(now())),
            Some((a, m)) => self.resolve_utimes_pair(a, m)?,
        };

        let fs_path = self.fs_path(dirfd, pathname)?;
        let path = match fs_path {
            FsPath::Absolute { path } => path,
            FsPath::Cwd => self.rooted_cwd().as_str().to_c_str()?.into_owned(),
            FsPath::Fd(fd) => self.resolve_dirfd_path(fd)?,
            FsPath::FdRelative { fd, path } => {
                let dir_path = self.resolve_dirfd_path(fd)?;
                Self::join_dir_relative_path(&dir_path, &path)?
            }
        };

        let result = self
            .files
            .borrow()
            .fs
            .set_times(path.clone(), atime, mtime)
            .map_err(Errno::from);
        if result.is_ok() {
            self.inotify_path(&path, super::inotify::IN_ATTRIB, false);
        }
        result
    }

    pub(crate) fn sys_fcntl(&self, fd: i32, arg: FcntlArg) -> Result<u32, Errno> {
        let arg_dbg = alloc::format!("{arg:?}");
        let result = self.do_fcntl(fd, arg);
        line_util_log::debug!(
            tid:% = self.tid.get(),
            fd:% = fd,
            arg:% = arg_dbg,
            result:? = result;
            "sys_fcntl"
        );
        result
    }
    fn do_fcntl(&self, fd: i32, arg: FcntlArg) -> Result<u32, Errno> {
        let Ok(desc) = u32::try_from(fd).and_then(usize::try_from) else {
            return Err(Errno::EBADF);
        };

        let files = self.files.borrow();
        match arg {
            FcntlArg::ADD_SEALS(_) | FcntlArg::GET_SEALS => Ok(0),
            FcntlArg::GETFD => Ok(get_file_descriptor_flags(desc, &self.global, &files)?.bits()),
            FcntlArg::SETFD(flags) => {
                set_file_descriptor_flags(desc, &self.global, &files, flags).map(|()| 0)
            }
            FcntlArg::GETFL => {
                macro_rules! getfl_from_metadata {
                    ($fd:expr, $MetaType:path) => {
                        Ok(self
                            .global
                            .line
                            .descriptor_table()
                            .with_metadata($fd, |$MetaType(flags)| {
                                *flags & OFlags::STATUS_FLAGS_MASK
                            })
                            .unwrap_or(OFlags::empty()))
                    };
                }
                macro_rules! getfl_from_handle {
                    ($fd:ident) => {{
                        let handle = self
                            .global
                            .line
                            .descriptor_table()
                            .entry_handle($fd)
                            .ok_or(Errno::EBADF)?;
                        handle.with_entry(|file| Ok(file.get_status()))
                    }};
                }
                Ok(files
                    .run_on_raw_fd(
                        desc,
                        |fd| {
                            Ok(self.regular_file_getfl(
                                files.fs.open_flags(fd).unwrap_or(OFlags::empty()),
                                fd,
                            ))
                        },
                        |fd| getfl_from_metadata!(fd, crate::syscalls::net::SocketOFlags),
                        |fd| self.global.linux_pipe_status_flags(fd),
                        |fd| getfl_from_handle!(fd),
                        |fd| getfl_from_handle!(fd),
                        |fd| getfl_from_handle!(fd),
                        |fd| getfl_from_handle!(fd),
                        |fd| getfl_from_handle!(fd),
                        |fd| getfl_from_handle!(fd),
                        |fd| getfl_from_handle!(fd),
                    )
                    .flatten()?
                    .bits())
            }
            FcntlArg::SETFL(flags) => {
                let setfl_mask = SETFL_MUTABLE_FLAGS;
                let flags = flags & setfl_mask;
                macro_rules! toggle_flags {
                    ($fd:ident) => {{
                        let handle = self
                            .global
                            .line
                            .descriptor_table()
                            .entry_handle($fd)
                            .ok_or(Errno::EBADF)?;
                        handle.with_entry(|file| {
                            let diff = (file.get_status() & setfl_mask) ^ flags;
                            if diff.intersects(OFlags::APPEND | OFlags::DIRECT | OFlags::NOATIME) {
                                log_unsupported!("unsupported flags");
                            }
                            file.set_status(flags & setfl_mask, true);
                            file.set_status(flags.complement() & setfl_mask, false);
                        });
                    }};
                }
                macro_rules! setfl_in_metadata {
                    ($fd:expr, $MetaType:path, $no_metadata_msg:expr) => {
                        setfl_in_metadata!($fd, $MetaType, $no_metadata_msg, |diff: OFlags| {
                            if diff.intersects(OFlags::APPEND | OFlags::DIRECT | OFlags::NOATIME) {
                                log_unsupported!("unsupported flags");
                            }
                        })
                    };
                    ($fd:expr, $MetaType:path, $no_metadata_msg:expr, $check_diff:expr) => {
                        self.global
                            .line
                            .descriptor_table_mut()
                            .with_metadata_mut($fd, |$MetaType(f)| {
                                let diff = (*f & setfl_mask) ^ flags;
                                $check_diff(diff);
                                f.toggle(diff);
                            })
                            .map_err(|err| match err {
                                MetadataError::ClosedFd => Errno::EBADF,
                                MetadataError::NoSuchMetadata => $no_metadata_msg,
                            })
                    };
                }
                files.run_on_raw_fd(
                    desc,
                    |fd| {
                        let apply = |f: &mut OFlags| {
                            let diff = (*f & setfl_mask) ^ flags;
                            if diff.intersects(OFlags::APPEND | OFlags::DIRECT | OFlags::NOATIME) {
                                log_unsupported!("unsupported flags");
                            }
                            f.toggle(diff);
                        };
                        let existing = self
                            .global
                            .line
                            .descriptor_table_mut()
                            .with_metadata_mut(fd, |crate::StdioStatusFlags(f)| apply(f));
                        match existing {
                            Ok(()) => Ok(()),
                            Err(MetadataError::NoSuchMetadata) => {
                                let mut f = files.fs.open_flags(fd).unwrap_or(OFlags::empty());
                                apply(&mut f);
                                self.global
                                    .line
                                    .descriptor_table_mut()
                                    .set_entry_metadata(fd, crate::StdioStatusFlags(f));
                                Ok(())
                            }
                            Err(MetadataError::ClosedFd) => Err(Errno::EBADF),
                        }
                    },
                    |fd| {
                        setfl_in_metadata!(
                            fd,
                            crate::syscalls::net::SocketOFlags,
                            unreachable!("all sockets have SocketOFlags when created")
                        )
                    },
                    |fd| {
                        self.global
                            .set_linux_pipe_status_flags(fd, flags, setfl_mask)
                    },
                    |fd| {
                        toggle_flags!(fd);
                        Ok(())
                    },
                    |_fd| Ok(()),
                    |fd| {
                        toggle_flags!(fd);
                        Ok(())
                    },
                    |fd| {
                        toggle_flags!(fd);
                        Ok(())
                    },
                    |fd| {
                        toggle_flags!(fd);
                        Ok(())
                    },
                    |fd| {
                        toggle_flags!(fd);
                        Ok(())
                    },
                    |fd| {
                        toggle_flags!(fd);
                        Ok(())
                    },
                )??;
                Ok(0)
            }
            FcntlArg::GETLK(lock) => {
                let path = self.files.borrow().lookup_fd_path(desc);
                self.files
                    .borrow()
                    .run_on_raw_fd(
                        desc,
                        |fd| {
                            let mut flock =
                                lock.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
                            let lock_type = line_common_linux::FlockType::try_from(flock.type_)
                                .map_err(|_| Errno::EINVAL)?;
                            if let line_common_linux::FlockType::Unlock = lock_type {
                                return Err(Errno::EINVAL);
                            }
                            let key = self.record_lock_key(fd)?;
                            let (start, end) = Self::record_lock_range(&flock)?;
                            let me = self.pid.get();
                            let want_write = lock_type == line_common_linux::FlockType::WriteLock;
                            let path: &[u8] = path.as_deref().map_or(&[], |p| {
                                let with_nul = p.to_bytes_with_nul();
                                &with_nul[..with_nul.len().saturating_sub(1)]
                            });
                            let shared = self.global.shared_record_locks.conflicting_claim(
                                key.0,
                                path,
                                self.global.platform.current_host_pid(),
                                me,
                                start,
                                end,
                                want_write,
                            );
                            let conflict: Option<Option<(i32, bool, u64, u64)>> = match shared {
                                SharedRecordLockQuery::NoConflict => Some(None),
                                SharedRecordLockQuery::Conflict {
                                    guest_pid,
                                    write,
                                    start,
                                    end,
                                } => Some(Some((guest_pid, write, start, end))),
                                SharedRecordLockQuery::Unavailable => Some(
                                    self.global
                                        .record_locks()
                                        .lock()
                                        .iter()
                                        .find(|l| {
                                            l.key == key
                                                && l.pid != me
                                                && l.overlaps(start, end)
                                                && (want_write || l.write)
                                        })
                                        .map(|l| (l.pid, l.write, l.start, l.end)),
                                ),
                            };
                            match conflict.flatten() {
                                None => {
                                    flock.type_ = line_common_linux::FlockType::Unlock as i16;
                                }
                                Some((pid, write, s, e)) => {
                                    flock.type_ = if write {
                                        line_common_linux::FlockType::WriteLock
                                    } else {
                                        line_common_linux::FlockType::ReadLock
                                    } as i16;
                                    flock.whence = 0;
                                    #[allow(clippy::cast_possible_truncation)]
                                    let start_bytes = s as usize;
                                    flock.start = start_bytes;
                                    #[allow(clippy::cast_possible_wrap)]
                                    let len_bytes = if e == u64::MAX {
                                        0
                                    } else {
                                        isize::try_from(e - s).unwrap_or(isize::MAX)
                                    };
                                    flock.len = len_bytes;
                                    flock.pid = pid;
                                }
                            }
                            lock.write_at_offset::<Platform>(0, flock)
                                .ok_or(Errno::EFAULT)?;
                            Ok(0)
                        },
                        |_fd| Err(Errno::EINVAL),
                        |_fd| Err(Errno::EINVAL),
                        |_fd| Err(Errno::EBADF),
                        |_fd| Err(Errno::EBADF),
                        |_fd| Err(Errno::EBADF),
                        |_fd| Err(Errno::EBADF),
                        |_fd| Err(Errno::EBADF),
                        |_fd| Err(Errno::EBADF),
                        |_fd| Err(Errno::EBADF),
                    )
                    .flatten()
            }
            FcntlArg::SETLK(lock) | FcntlArg::SETLKW(lock) => {
                let blocking = matches!(arg, FcntlArg::SETLKW(_));
                let path = self.files.borrow().lookup_fd_path(desc);
                self.files
                    .borrow()
                    .run_on_raw_fd(
                        desc,
                        |fd| {
                            let flock = lock.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
                            let lock_type = line_common_linux::FlockType::try_from(flock.type_)
                                .map_err(|_| Errno::EINVAL)?;
                            let key = self.record_lock_key(fd)?;
                            let (start, end) = Self::record_lock_range(&flock)?;
                            let path: &[u8] = path.as_deref().map_or(&[], |p| {
                                let with_nul = p.to_bytes_with_nul();
                                &with_nul[..with_nul.len().saturating_sub(1)]
                            });
                            self.do_record_lock(key, path, lock_type, start, end, blocking)?;
                            Ok(0)
                        },
                        |_fd| Err(Errno::EINVAL),
                        |_fd| Err(Errno::EINVAL),
                        |_fd| Err(Errno::EBADF),
                        |_fd| Err(Errno::EBADF),
                        |_fd| Err(Errno::EBADF),
                        |_fd| Err(Errno::EBADF),
                        |_fd| Err(Errno::EBADF),
                        |_fd| Err(Errno::EBADF),
                        |_fd| Err(Errno::EBADF),
                    )
                    .flatten()
            }
            FcntlArg::SETOWN(_) | FcntlArg::GETOWN => {
                self.check_raw_fd_exists(i32::try_from(desc).map_err(|_| Errno::EBADF)?)?;
                Ok(0)
            }
            FcntlArg::PIPE_SZ => {
                self.check_raw_fd_exists(i32::try_from(desc).map_err(|_| Errno::EBADF)?)?;
                Ok(65536)
            }
            FcntlArg::DUPFD { cloexec, min_fd } => {
                let new_file = self
                    .do_dup_inner(
                        desc,
                        if cloexec {
                            OFlags::CLOEXEC
                        } else {
                            OFlags::empty()
                        },
                        DupFdRequest::LowestAtOrAbove(min_fd as usize),
                    )
                    .map_err(|e| match e {
                        DupFdError::BadFd => Errno::EBADF,
                        DupFdError::TooManyFiles => Errno::EMFILE,
                        DupFdError::TargetFdExceedsLimit => Errno::EINVAL,
                    })?;
                {
                    let files = self.files.borrow();
                    if let Some(path) = files.lookup_fd_path(desc) {
                        files.record_fd_path(new_file, path);
                    }
                }
                Ok(new_file.try_into().unwrap())
            }
            _ => Err(Errno::EINVAL),
        }
    }

    fn record_lock_key(&self, fd: &TypedFd<FS>) -> Result<(usize, usize), Errno> {
        let node_info = self
            .files
            .borrow()
            .fs
            .fd_file_status(fd)
            .map_err(Errno::from)?
            .node_info;
        Ok((node_info.dev, node_info.ino))
    }

    fn record_lock_range(flock: &line_common_linux::Flock) -> Result<(u64, u64), Errno> {
        let start = flock.start as u64;
        match flock.len.cmp(&0) {
            core::cmp::Ordering::Equal => Ok((start, u64::MAX)),
            core::cmp::Ordering::Greater => {
                Ok((start, start.saturating_add(flock.len.unsigned_abs() as u64)))
            }
            core::cmp::Ordering::Less => {
                let len = flock.len.unsigned_abs() as u64;
                start
                    .checked_sub(len)
                    .map(|s| (s, start))
                    .ok_or(Errno::EINVAL)
            }
        }
    }

    fn do_record_lock(
        &self,
        key: (usize, usize),
        path: &[u8],
        lock_type: line_common_linux::FlockType,
        start: u64,
        end: u64,
        blocking: bool,
    ) -> Result<(), Errno> {
        let me = self.pid.get();
        let unlock = lock_type == line_common_linux::FlockType::Unlock;
        let write = lock_type == line_common_linux::FlockType::WriteLock;
        let table = &self.global.shared_record_locks;
        if let Some(res) = table.apply(
            self.global.platform,
            key.0,
            path,
            self.global.platform.current_host_pid(),
            me,
            start,
            end,
            write,
            unlock,
            !blocking,
            &|| self.check_for_interrupt(),
        ) {
            return res;
        }
        let try_apply = || -> Result<(), line::event::polling::TryOpError<Errno>> {
            let mut locks = self.global.record_locks().lock();
            let write = lock_type == line_common_linux::FlockType::WriteLock;
            let unlock = lock_type == line_common_linux::FlockType::Unlock;
            if !unlock
                && locks.iter().any(|l| {
                    l.key == key && l.pid != me && l.overlaps(start, end) && (write || l.write)
                })
            {
                return Err(line::event::polling::TryOpError::TryAgain);
            }
            let mut next = alloc::vec::Vec::with_capacity(locks.len() + 2);
            for l in locks.iter() {
                if l.key == key && l.pid == me && l.overlaps(start, end) {
                    if l.start < start {
                        next.push(RecordLock {
                            end: start,
                            ..l.clone()
                        });
                    }
                    if l.end > end {
                        next.push(RecordLock {
                            start: end,
                            ..l.clone()
                        });
                    }
                } else {
                    next.push(l.clone());
                }
            }
            if !unlock {
                next.push(RecordLock {
                    key,
                    pid: me,
                    write,
                    start,
                    end,
                });
            }
            *locks = next;
            Ok(())
        };
        let r = self
            .global
            .record_lock_pollee()
            .wait(&self.wait_cx(), !blocking, Events::IN, try_apply)
            .map_err(|e| match e {
                line::event::polling::TryOpError::TryAgain => Errno::EAGAIN,
                other => Errno::from(other),
            });
        self.global
            .record_lock_pollee()
            .notify_observers(Events::IN);
        r
    }

    pub(crate) fn release_record_locks(&self) {
        let me = self.pid.get();
        self.global
            .shared_record_locks
            .release_process(self.global.platform.current_host_pid(), me);
        let mut locks = self.global.record_locks().lock();
        let before = locks.len();
        locks.retain(|l| l.pid != me);
        let changed = locks.len() != before;
        drop(locks);
        if changed {
            self.global
                .record_lock_pollee()
                .notify_observers(Events::IN);
        }
    }

    pub(crate) fn sys_flock(&self, fd: i32, operation: i32) -> Result<u32, Errno> {
        let Ok(desc) = u32::try_from(fd).and_then(usize::try_from) else {
            return Err(Errno::EBADF);
        };

        let flags = FlockOp::from_bits_retain(operation);
        let nonblock = flags.contains(FlockOp::NB);
        let op = flags & !FlockOp::NB;
        if !matches!(op, FlockOp::SH | FlockOp::EX | FlockOp::UN) {
            return Err(Errno::EINVAL);
        }

        let path = self.files.borrow().lookup_fd_path(desc);

        let files = self.files.borrow();
        files
            .run_on_raw_fd(
                desc,
                |fd| self.do_flock(fd, op, nonblock, path.as_deref()),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
            )
            .flatten()
    }

    fn do_flock(
        &self,
        fd: &TypedFd<FS>,
        op: FlockOp,
        nonblock: bool,
        path: Option<&core::ffi::CStr>,
    ) -> Result<u32, Errno> {
        let node_info = self
            .files
            .borrow()
            .fs
            .fd_file_status(fd)
            .map_err(Errno::from)?
            .node_info;
        let dev = node_info.dev;
        let ino = node_info.ino;
        let path: &[u8] = path.map_or(&[], |p| {
            let with_nul = p.to_bytes_with_nul();
            &with_nul[..with_nul.len().saturating_sub(1)]
        });
        let host = self.global.platform.current_host_pid();

        let mut dt = self.global.line.descriptor_table_mut();
        let holder = match dt.with_metadata_mut(fd, |h: &mut FlockHolder<Platform>| h.clone()) {
            Ok(h) => h,
            Err(MetadataError::ClosedFd) => return Err(Errno::EBADF),
            Err(MetadataError::NoSuchMetadata) => {
                let id = self
                    .global
                    .next_flock_holder_id
                    .fetch_add(1, Ordering::Relaxed);
                let h = FlockHolderInner::new(
                    id,
                    host,
                    dev,
                    path,
                    self.global.shared_flock.region_addr(),
                );
                dt.set_entry_metadata(fd, h.clone());
                h
            }
        };
        drop(dt);

        match op {
            FlockOp::UN => {
                holder.release();
                Ok(0)
            }
            FlockOp::SH | FlockOp::EX => {
                let exclusive = op == FlockOp::EX;
                let table = &self.global.shared_flock;
                if let Some(res) = table.lock(
                    self.global.platform,
                    dev,
                    path,
                    host,
                    holder.id,
                    exclusive,
                    nonblock,
                    &|| self.check_for_interrupt(),
                ) {
                    return res.map(|()| 0);
                }
                let file = {
                    let mut registry = self.global.flock_registry.lock();
                    registry
                        .entry((dev, ino))
                        .or_insert_with(|| alloc::sync::Arc::new(FlockFile::new()))
                        .clone()
                };
                *holder.local.lock() = Some(file.clone());
                if exclusive {
                    file.lock_exclusive(&self.wait_cx(), holder.id, nonblock)
                } else {
                    file.lock_shared(&self.wait_cx(), holder.id, nonblock)
                }
            }
            _ => Err(Errno::EINVAL),
        }
    }

    pub fn sys_getcwd(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        let mut cwd = self.fs.borrow().cwd.read().clone();
        if cwd.len() > 1 && cwd.ends_with('/') {
            cwd.pop();
        }
        if cwd.len() >= buf.len() {
            return Err(Errno::ERANGE);
        }

        let Ok(name) = CString::new(cwd) else {
            return Err(Errno::EINVAL);
        };
        let bytes = name.as_bytes_with_nul();
        buf[..bytes.len()].copy_from_slice(bytes);
        Ok(bytes.len())
    }

    pub fn sys_chdir(&self, pathname: impl path::Arg) -> Result<(), Errno> {
        use line::fs::FileType;
        use line::fs::errors::{FileStatusError, PathError};
        use line::path::Arg as _;

        let resolved = self.resolve_path(pathname)?;
        let abs_path = resolved.normalized().map_err(|_| Errno::EINVAL)?;
        let abs_path = self.resolve_final_symlinks(abs_path)?;

        match self.files.borrow().fs.file_status(abs_path.as_str()) {
            Ok(status) => {
                if status.file_type != FileType::Directory {
                    return Err(Errno::ENOTDIR);
                }
            }
            Err(FileStatusError::PathError(PathError::NoSuchFileOrDirectory)) => {
                return Err(Errno::ENOENT);
            }
            Err(FileStatusError::PathError(_)) => {
                return Err(Errno::EACCES);
            }
            Err(_) => {
                return Err(Errno::ENOENT);
            }
        }

        let root = self.fs.borrow().root.read().clone();
        let mut new_cwd = strip_root(&root, &abs_path)?;
        if !new_cwd.ends_with('/') {
            new_cwd.push('/');
        }

        *self.fs.borrow().cwd.write() = new_cwd;
        Ok(())
    }

    pub fn sys_chroot(&self, pathname: impl path::Arg) -> Result<(), Errno> {
        use line::fs::FileType;
        use line::fs::errors::{FileStatusError, PathError};
        use line::path::Arg as _;

        const CAP_SYS_CHROOT_BIT: u64 = 1 << 18;
        let creds = self.creds();
        let permitted =
            creds.cap_eff & CAP_SYS_CHROOT_BIT != 0 || (creds.uid_map.is_none() && creds.euid == 0);
        if !permitted {
            return Err(Errno::EPERM);
        }

        let resolved = self.resolve_path(pathname)?;
        let abs_path = resolved.normalized().map_err(|_| Errno::EINVAL)?;
        let abs_path = self.resolve_final_symlinks(abs_path)?;

        match self.files.borrow().fs.file_status(abs_path.as_str()) {
            Ok(status) => {
                if status.file_type != FileType::Directory {
                    return Err(Errno::ENOTDIR);
                }
            }
            Err(FileStatusError::PathError(PathError::NoSuchFileOrDirectory)) => {
                return Err(Errno::ENOENT);
            }
            Err(FileStatusError::PathError(_)) => {
                return Err(Errno::EACCES);
            }
            Err(_) => {
                return Err(Errno::ENOENT);
            }
        }

        let mut new_root = abs_path;
        if !new_root.ends_with('/') {
            new_root.push('/');
        }

        *self.fs.borrow().root.write() = new_root;
        Ok(())
    }

    pub fn sys_fchdir(&self, fd: u32) -> Result<(), Errno> {
        use line::fs::FileType;
        use line::fs::errors::{FileStatusError, PathError};
        use line::path::Arg as _;

        let dir_path = self.resolve_dirfd_path(fd)?;
        let abs_path = dir_path
            .to_str()
            .map_err(|_| Errno::EINVAL)?
            .normalized()
            .map_err(|_| Errno::EINVAL)?;

        match self.files.borrow().fs.file_status(abs_path.as_str()) {
            Ok(status) => {
                if status.file_type != FileType::Directory {
                    return Err(Errno::ENOTDIR);
                }
            }
            Err(FileStatusError::PathError(PathError::NoSuchFileOrDirectory)) => {
                return Err(Errno::ENOENT);
            }
            Err(FileStatusError::PathError(_)) => {
                return Err(Errno::EACCES);
            }
            Err(_) => {
                return Err(Errno::ENOENT);
            }
        }

        let root = self.fs.borrow().root.read().clone();
        let mut new_cwd = strip_root(&root, &abs_path)?;
        if !new_cwd.ends_with('/') {
            new_cwd.push('/');
        }

        *self.fs.borrow().cwd.write() = new_cwd;
        Ok(())
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    pub fn sys_pipe2(&self, flags: OFlags) -> Result<(u32, u32), Errno> {
        let pipe = self.global.create_linux_pipe(flags)?;

        let files = self.files.borrow();
        let wr_raw_fd = files.insert_raw_fd(pipe.writer).map_err(|writer| {
            self.global.close_linux_pipe(&writer).unwrap();
            Errno::EMFILE
        })?;
        let rd_raw_fd = files.insert_raw_fd(pipe.reader).map_err(|reader| {
            let writer = files
                .raw_descriptor_store
                .write()
                .fd_consume_raw_integer(wr_raw_fd)
                .unwrap();
            self.global.close_linux_pipe(&writer).unwrap();
            self.global.close_linux_pipe(&reader).unwrap();
            Errno::EMFILE
        })?;
        line_util_log::debug!(
            tid:% = self.tid.get(),
            rd_fd:% = rd_raw_fd,
            wr_fd:% = wr_raw_fd;
            "sys_pipe2: created"
        );
        Ok((rd_raw_fd.try_into().unwrap(), wr_raw_fd.try_into().unwrap()))
    }

    pub fn sys_signalfd4(
        &self,
        fd: i32,
        mask_ptr: UserPtr<SigSet>,
        sizemask: usize,
        flags: SfdFlags,
    ) -> Result<u32, Errno> {
        if flags.intersects((SfdFlags::CLOEXEC | SfdFlags::NONBLOCK).complement()) {
            return Err(Errno::EINVAL);
        }
        if sizemask != core::mem::size_of::<SigSet>() {
            return Err(Errno::EINVAL);
        }
        let mask = mask_ptr
            .read_at_offset::<Platform>(0)
            .ok_or(Errno::EFAULT)?;

        if fd == -1 {
            let signalfd = super::signalfd::SignalfdFile::new(
                mask,
                flags,
                self.process().shared_pending.clone(),
            );
            let mut dt = self.global.line.descriptor_table_mut();
            let typed = dt.insert::<super::signalfd::SignalfdSubsystem<Platform>>(signalfd);
            if flags.contains(SfdFlags::CLOEXEC) {
                let old = dt.set_fd_metadata(&typed, FileDescriptorFlags::FD_CLOEXEC);
                assert!(old.is_none());
            }
            drop(dt);
            let files = self.files.borrow();
            let raw_fd = files.insert_raw_fd(typed).map_err(|typed| {
                self.global
                    .line
                    .descriptor_table_mut()
                    .remove(&typed)
                    .unwrap();
                Errno::EMFILE
            })?;
            Ok(raw_fd.try_into().unwrap())
        } else {
            let Ok(raw_fd) = u32::try_from(fd).and_then(usize::try_from) else {
                return Err(Errno::EBADF);
            };
            let files = self.files.borrow();
            files
                .run_on_raw_fd(
                    raw_fd,
                    |_fd| Err(Errno::EINVAL),
                    |_fd| Err(Errno::EINVAL),
                    |_fd| Err(Errno::EINVAL),
                    |_fd| Err(Errno::EINVAL),
                    |_fd| Err(Errno::EINVAL),
                    |_fd| Err(Errno::EINVAL),
                    |_fd| Err(Errno::EINVAL),
                    |signalfd| {
                        let handle = self
                            .global
                            .line
                            .descriptor_table()
                            .entry_handle(signalfd)
                            .ok_or(Errno::EBADF)?;
                        handle.with_entry(|file| {
                            file.set_mask(mask);
                            Ok(())
                        })
                    },
                    |_fd| Err(Errno::EINVAL),
                    |_fd| Err(Errno::EINVAL),
                )
                .flatten()?;
            Ok(fd.try_into().unwrap())
        }
    }

    pub fn sys_eventfd2(&self, initval: u32, flags: EfdFlags) -> Result<u32, Errno> {
        if flags
            .intersects((EfdFlags::SEMAPHORE | EfdFlags::CLOEXEC | EfdFlags::NONBLOCK).complement())
        {
            return Err(Errno::EINVAL);
        }

        let eventfd = super::eventfd::EventFile::new(u64::from(initval), flags);
        let mut dt = self.global.line.descriptor_table_mut();
        let typed = dt.insert::<super::eventfd::EventfdSubsystem<Platform>>(eventfd);
        if flags.contains(EfdFlags::CLOEXEC) {
            let old = dt.set_fd_metadata(&typed, FileDescriptorFlags::FD_CLOEXEC);
            assert!(old.is_none());
        }
        drop(dt);
        let files = self.files.borrow();
        let raw_fd = files.insert_raw_fd(typed).map_err(|typed| {
            self.global
                .line
                .descriptor_table_mut()
                .remove(&typed)
                .unwrap();
            Errno::EMFILE
        })?;
        line_util_log::debug!(
            tid:% = self.tid.get(),
            fd:% = raw_fd,
            initval:% = initval;
            "sys_eventfd2: created"
        );
        Ok(raw_fd.try_into().unwrap())
    }

    pub fn sys_timerfd_create(&self, clockid: i32, flags: TfdFlags) -> Result<u32, Errno> {
        if flags.intersects((TfdFlags::CLOEXEC | TfdFlags::NONBLOCK).complement()) {
            return Err(Errno::EINVAL);
        }
        let is_realtime = clockid == i32::from(line_common_linux::ClockId::RealTime);

        let timerfd = super::timerfd::TimerfdFile::new(self.global.platform, flags, is_realtime);
        let mut dt = self.global.line.descriptor_table_mut();
        let typed = dt.insert::<super::timerfd::TimerfdSubsystem<Platform>>(timerfd);
        if flags.contains(TfdFlags::CLOEXEC) {
            let old = dt.set_fd_metadata(&typed, FileDescriptorFlags::FD_CLOEXEC);
            assert!(old.is_none());
        }
        drop(dt);
        let files = self.files.borrow();
        let raw_fd = files.insert_raw_fd(typed).map_err(|typed| {
            self.global
                .line
                .descriptor_table_mut()
                .remove(&typed)
                .unwrap();
            Errno::EMFILE
        })?;
        line_util_log::debug!(
            tid:% = self.tid.get(),
            fd:% = raw_fd;
            "sys_timerfd_create: created"
        );
        Ok(raw_fd.try_into().unwrap())
    }

    pub fn sys_timerfd_settime(
        &self,
        fd: i32,
        flags: TfdSettimeFlags,
        new_value: UserPtr<ItimerSpec>,
        old_value: Option<UserPtrMut<ItimerSpec>>,
    ) -> Result<(), Errno> {
        if flags.intersects(
            (TfdSettimeFlags::TIMER_ABSTIME | TfdSettimeFlags::TIMER_CANCEL_ON_SET).complement(),
        ) {
            return Err(Errno::EINVAL);
        }
        let new = new_value
            .read_at_offset::<Platform>(0)
            .ok_or(Errno::EFAULT)?;
        let interval = core::time::Duration::try_from(new.it_interval)?;
        let value = core::time::Duration::try_from(new.it_value)?;
        line_util_log::debug!(
            tid:% = self.tid.get(),
            fd:% = fd,
            flags:? = flags,
            interval:? = interval,
            value:? = value;
            "sys_timerfd_settime: entry"
        );

        let Ok(raw_fd) = u32::try_from(fd).and_then(usize::try_from) else {
            return Err(Errno::EBADF);
        };
        let files = self.files.borrow();
        let (prev_interval, prev_remaining) = files
            .run_on_raw_fd(
                raw_fd,
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |timerfd| {
                    let handle = self
                        .global
                        .line
                        .descriptor_table()
                        .entry_handle(timerfd)
                        .ok_or(Errno::EBADF)?;
                    handle.with_entry(|file| {
                        let now = self.global.platform.now();
                        let deadline = if value.is_zero() {
                            None
                        } else if flags.contains(TfdSettimeFlags::TIMER_ABSTIME)
                            && !file.is_realtime()
                        {
                            self.global.boot_time.checked_add(value)
                        } else if flags.contains(TfdSettimeFlags::TIMER_ABSTIME) {
                            let wall_now =
                                self.real_time_as_duration_since_epoch().unwrap_or_default();
                            if value > wall_now {
                                now.checked_add(value.saturating_sub(wall_now))
                            } else {
                                Some(now)
                            }
                        } else {
                            now.checked_add(value)
                        };
                        Ok(file.set_time(deadline, interval))
                    })
                },
                |_fd| Err(Errno::EINVAL),
            )
            .flatten()?;

        if let Some(out) = old_value {
            out.write_at_offset::<Platform>(
                0,
                ItimerSpec {
                    it_interval: prev_interval.into(),
                    it_value: prev_remaining.into(),
                },
            )
            .ok_or(Errno::EFAULT)?;
        }
        Ok(())
    }

    pub fn sys_timerfd_gettime(
        &self,
        fd: i32,
        curr_value: UserPtrMut<ItimerSpec>,
    ) -> Result<(), Errno> {
        let Ok(raw_fd) = u32::try_from(fd).and_then(usize::try_from) else {
            return Err(Errno::EBADF);
        };
        let files = self.files.borrow();
        let (interval, remaining) = files
            .run_on_raw_fd(
                raw_fd,
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |_fd| Err(Errno::EINVAL),
                |timerfd| {
                    let handle = self
                        .global
                        .line
                        .descriptor_table()
                        .entry_handle(timerfd)
                        .ok_or(Errno::EBADF)?;
                    Ok(handle.with_entry(super::timerfd::TimerfdFile::get_time))
                },
                |_fd| Err(Errno::EINVAL),
            )
            .flatten()?;
        curr_value
            .write_at_offset::<Platform>(
                0,
                ItimerSpec {
                    it_interval: interval.into(),
                    it_value: remaining.into(),
                },
            )
            .ok_or(Errno::EFAULT)
    }

    pub fn sys_memfd_create(&self, flags: MfdFlags) -> Result<u32, Errno> {
        line_util_log::debug!(flags:? = flags; "sys_memfd_create: entry");
        if flags.intersects(
            (MfdFlags::CLOEXEC
                | MfdFlags::ALLOW_SEALING
                | MfdFlags::HUGETLB
                | MfdFlags::NOEXEC_SEAL
                | MfdFlags::EXEC)
                .complement(),
        ) {
            line_util_log::debug!("sys_memfd_create: EINVAL, bad flags");
            return Err(Errno::EINVAL);
        }
        let id = self.global.next_memfd_id.fetch_add(1, Ordering::Relaxed);
        let path = alloc::format!("/.memfd:{id}");
        let _root = line::fs::ident::root_guard();
        let file = self
            .do_open(
                path.as_str(),
                OFlags::CREAT | OFlags::EXCL | OFlags::RDWR,
                Mode::from_bits_truncate(0o600),
            )
            .inspect_err(|e| {
                line_util_log::debug!(err:? = e; "sys_memfd_create: do_open failed");
            })?;
        let files = self.files.borrow();
        files.fs.unlink(path.as_str()).map_err(|e| {
            let _ = files.fs.close(&file);
            line_util_log::debug!(err:? = e; "sys_memfd_create: unlink failed");
            Errno::from(e)
        })?;
        drop(files);

        let mut dt = self.global.line.descriptor_table_mut();
        if flags.contains(MfdFlags::CLOEXEC) {
            let old = dt.set_fd_metadata(&file, FileDescriptorFlags::FD_CLOEXEC);
            assert!(old.is_none());
        }
        let old = dt.set_entry_metadata(&file, MemfdMarker);
        assert!(old.is_none());
        drop(dt);

        let result = self.insert_raw_file_fd_with_path(file, OFlags::empty(), None);
        line_util_log::debug!(result:? = result; "sys_memfd_create: returning");
        result
    }

    fn stdio_ioctl(&self, fd: &TypedFd<FS>, arg: &IoctlArg) -> Result<u32, Errno> {
        match arg {
            IoctlArg::TCGETS(termios_ptr) => {
                let dt = self.global.line.descriptor_table();
                let termios = dt
                    .with_metadata(fd, |t: &TermiosState| t.0.clone())
                    .unwrap_or_else(|_| TermiosState::default().0);
                termios_ptr
                    .write_at_offset::<Platform>(0, termios)
                    .ok_or(Errno::EFAULT)?;
                Ok(0)
            }
            IoctlArg::TCSETS(termios_ptr)
            | IoctlArg::TCSETSW(termios_ptr)
            | IoctlArg::TCSETSF(termios_ptr) => {
                let termios = termios_ptr
                    .read_at_offset::<Platform>(0)
                    .ok_or(Errno::EFAULT)?;
                let mut dt = self.global.line.descriptor_table_mut();
                dt.set_entry_metadata(fd, TermiosState(termios));
                Ok(0)
            }
            IoctlArg::TCGETS2(termios_ptr) => {
                let dt = self.global.line.descriptor_table();
                let termios = dt
                    .with_metadata(fd, |t: &TermiosState| t.0.clone())
                    .unwrap_or_else(|_| TermiosState::default().0);
                termios_ptr
                    .write_at_offset::<Platform>(0, line_common_linux::Termios2::from(termios))
                    .ok_or(Errno::EFAULT)?;
                Ok(0)
            }
            IoctlArg::TCSETS2(termios_ptr)
            | IoctlArg::TCSETSW2(termios_ptr)
            | IoctlArg::TCSETSF2(termios_ptr) => {
                let termios: line_common_linux::Termios2 = termios_ptr
                    .read_at_offset::<Platform>(0)
                    .ok_or(Errno::EFAULT)?;
                let mut dt = self.global.line.descriptor_table_mut();
                dt.set_entry_metadata(fd, TermiosState(termios.into()));
                Ok(0)
            }
            IoctlArg::TIOCGWINSZ(ws) => {
                let (row, col) = self.global.platform.tty_window_size().unwrap_or((24, 80));
                ws.write_at_offset::<Platform>(
                    0,
                    line_common_linux::Winsize {
                        row,
                        col,
                        xpixel: 0,
                        ypixel: 0,
                    },
                )
                .ok_or(Errno::EFAULT)?;
                Ok(0)
            }
            IoctlArg::TIOCGPGRP(pgrp_ptr) => {
                let dt = self.global.line.descriptor_table();
                let pgid = dt
                    .with_metadata(fd, |p: &crate::ForegroundPgid| p.0)
                    .unwrap_or(self.pid.get());
                pgrp_ptr
                    .write_at_offset::<Platform>(0, pgid)
                    .ok_or(Errno::EFAULT)?;
                Ok(0)
            }
            IoctlArg::TIOCSPGRP(pgrp_ptr) => {
                let pgid = pgrp_ptr
                    .read_at_offset::<Platform>(0)
                    .ok_or(Errno::EFAULT)?;
                if pgid <= 0 {
                    return Err(Errno::EINVAL);
                }
                let mut dt = self.global.line.descriptor_table_mut();
                dt.set_entry_metadata(fd, crate::ForegroundPgid(pgid));
                Ok(0)
            }
            IoctlArg::TIOCSCTTY(_) => {
                let pgid = self.sys_getpgid(0)?;
                let mut dt = self.global.line.descriptor_table_mut();
                dt.set_entry_metadata(fd, crate::ForegroundPgid(pgid));
                Ok(0)
            }
            IoctlArg::TIOCSWINSZ(_) => Ok(0),
            _ => Err(Errno::ENOTTY),
        }
    }

    fn pty_ioctl(&self, end: &super::pty::PtyEnd<Platform>, arg: &IoctlArg) -> Result<u32, Errno> {
        let pair = end.pty_state(&self.global.shared_pty);
        match arg {
            IoctlArg::TCGETS(termios_ptr) => {
                termios_ptr
                    .write_at_offset::<Platform>(0, pair.get_termios())
                    .ok_or(Errno::EFAULT)?;
                Ok(0)
            }
            IoctlArg::TCSETS(termios_ptr)
            | IoctlArg::TCSETSW(termios_ptr)
            | IoctlArg::TCSETSF(termios_ptr) => {
                let termios = termios_ptr
                    .read_at_offset::<Platform>(0)
                    .ok_or(Errno::EFAULT)?;
                pair.set_termios(termios);
                Ok(0)
            }
            IoctlArg::TCGETS2(termios_ptr) => {
                termios_ptr
                    .write_at_offset::<Platform>(
                        0,
                        line_common_linux::Termios2::from(pair.get_termios()),
                    )
                    .ok_or(Errno::EFAULT)?;
                Ok(0)
            }
            IoctlArg::TCSETS2(termios_ptr)
            | IoctlArg::TCSETSW2(termios_ptr)
            | IoctlArg::TCSETSF2(termios_ptr) => {
                let termios: line_common_linux::Termios2 = termios_ptr
                    .read_at_offset::<Platform>(0)
                    .ok_or(Errno::EFAULT)?;
                pair.set_termios(termios.into());
                Ok(0)
            }
            IoctlArg::TIOCGWINSZ(ws) => {
                ws.write_at_offset::<Platform>(0, pair.get_winsize())
                    .ok_or(Errno::EFAULT)?;
                Ok(0)
            }
            IoctlArg::TIOCSWINSZ(ws) => {
                let winsize = ws.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
                pair.set_winsize(winsize);
                Ok(0)
            }
            IoctlArg::TIOCGPTN(ptr) => {
                if !end.is_master() {
                    return Err(Errno::ENOTTY);
                }
                ptr.write_at_offset::<Platform>(0, pair.id())
                    .ok_or(Errno::EFAULT)?;
                Ok(0)
            }
            IoctlArg::TIOCSPTLCK(ptr) => {
                if !end.is_master() {
                    return Err(Errno::ENOTTY);
                }
                let val = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
                pair.set_locked(val != 0);
                Ok(0)
            }
            IoctlArg::TIOCGPTPEER(flags) => {
                if !end.is_master() {
                    return Err(Errno::ENOTTY);
                }
                #[allow(clippy::cast_sign_loss)]
                let flags = OFlags::from_bits_truncate(*flags as u32);
                let slave = self.global.pts_open(pair.id())?;
                let path = alloc::ffi::CString::new(alloc::format!("/dev/pts/{}", pair.id()))
                    .map_err(|_| Errno::EINVAL)?;
                self.insert_raw_pty_fd(slave, flags, path)
            }
            IoctlArg::TIOCPKT(ptr) => {
                if !end.is_master() {
                    return Err(Errno::ENOTTY);
                }
                let val = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
                pair.set_packet_mode(val != 0);
                Ok(0)
            }
            IoctlArg::TIOCGPGRP(pgrp_ptr) => {
                let pgid = match pair.get_fg_pgid() {
                    0 => self.pid.get(),
                    pgid => pgid,
                };
                pgrp_ptr
                    .write_at_offset::<Platform>(0, pgid)
                    .ok_or(Errno::EFAULT)?;
                Ok(0)
            }
            IoctlArg::TIOCSPGRP(pgrp_ptr) => {
                let pgid = pgrp_ptr
                    .read_at_offset::<Platform>(0)
                    .ok_or(Errno::EFAULT)?;
                if pgid <= 0 {
                    return Err(Errno::EINVAL);
                }
                pair.set_fg_pgid(pgid);
                Ok(0)
            }
            IoctlArg::TIOCSCTTY(_) => {
                let pgid = self.sys_getpgid(0)?;
                pair.set_fg_pgid(pgid);
                Ok(0)
            }
            _ => Err(Errno::ENOTTY),
        }
    }

    fn is_stdio(&self, fs: &FS, fd: &TypedFd<FS>) -> Result<bool, Errno> {
        match fs.fd_file_status(fd) {
            Ok(status) => {
                let major = status.node_info.rdev.map_or(0, |v| v.get() >> 8);
                Ok((136..=143).contains(&major)
                    && status.file_type == line::fs::FileType::CharacterDevice)
            }
            Err(line::fs::errors::FileStatusError::ClosedFd) => Err(Errno::EBADF),
            Err(e) => Err(e.into()),
        }
    }

    pub(crate) fn is_dri_device(&self, fs: &FS, fd: &TypedFd<FS>) -> Result<bool, Errno> {
        match fs.fd_file_status(fd) {
            Ok(status) => {
                let major = status.node_info.rdev.map_or(0, |v| v.get() >> 8);
                Ok(major == 226 && status.file_type == line::fs::FileType::CharacterDevice)
            }
            Err(line::fs::errors::FileStatusError::ClosedFd) => Err(Errno::EBADF),
            Err(e) => Err(e.into()),
        }
    }

    pub(crate) fn classify_device_fd(
        &self,
        fs: &FS,
        fd: &TypedFd<FS>,
    ) -> Result<(bool, bool), Errno> {
        match fs.fd_file_status(fd) {
            Ok(status) => {
                let is_char = status.file_type == line::fs::FileType::CharacterDevice;
                if !is_char {
                    return Ok((false, false));
                }
                let major = status.node_info.rdev.map_or(0, |v| v.get() >> 8);
                line_util_log::debug!(
                    tid:% = self.tid.get(),
                    rdev:? = status.node_info.rdev.map(|v| (v.get() >> 8, v.get() & 0xff)),
                    file_type:? = status.file_type;
                    "classify_device_fd: character device"
                );
                Ok((major == 226, major == 13))
            }
            Err(line::fs::errors::FileStatusError::ClosedFd) => Err(Errno::EBADF),
            Err(e) => Err(e.into()),
        }
    }

    pub(crate) fn is_input_device(&self, fs: &FS, fd: &TypedFd<FS>) -> Result<bool, Errno> {
        match fs.fd_file_status(fd) {
            Ok(status) => {
                let major = status.node_info.rdev.map_or(0, |v| v.get() >> 8);
                let is_input =
                    major == 13 && status.file_type == line::fs::FileType::CharacterDevice;
                line_util_log::debug!(
                    tid:% = self.tid.get(),
                    rdev:? = status.node_info.rdev.map(|v| (v.get() >> 8, v.get() & 0xff)),
                    file_type:? = status.file_type,
                    is_input:% = is_input;
                    "is_input_device: checked"
                );
                Ok(is_input)
            }
            Err(line::fs::errors::FileStatusError::ClosedFd) => Err(Errno::EBADF),
            Err(e) => Err(e.into()),
        }
    }

    pub(crate) fn is_vt_device(&self, fs: &FS, fd: &TypedFd<FS>) -> Result<bool, Errno> {
        match fs.fd_file_status(fd) {
            Ok(status) => {
                let major = status.node_info.rdev.map_or(0, |v| v.get() >> 8);
                Ok(major == 4 && status.file_type == line::fs::FileType::CharacterDevice)
            }
            Err(line::fs::errors::FileStatusError::ClosedFd) => Err(Errno::EBADF),
            Err(e) => Err(e.into()),
        }
    }

    pub fn sys_ioctl(&self, fd: i32, arg: IoctlArg) -> Result<u32, Errno> {
        let Ok(desc) = u32::try_from(fd).and_then(usize::try_from) else {
            return Err(Errno::EBADF);
        };

        line_util_log::debug!(tid:% = self.tid.get(), fd:% = fd, arg:? = arg; "sys_ioctl: entry");
        let files = self.files.borrow();
        match arg {
            IoctlArg::FIONBIO(arg) => {
                let val = arg.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
                self.files
                    .borrow()
                    .run_on_raw_fd(
                        desc,
                        |file_fd| {
                            let existing = self
                                .global
                                .line
                                .descriptor_table_mut()
                                .with_metadata_mut(file_fd, |crate::StdioStatusFlags(flags)| {
                                    flags.set(OFlags::NONBLOCK, val != 0);
                                });
                            match existing {
                                Ok(()) => Ok(()),
                                Err(MetadataError::NoSuchMetadata) => {
                                    let mut flags =
                                        files.fs.open_flags(file_fd).unwrap_or(OFlags::empty());
                                    flags.set(OFlags::NONBLOCK, val != 0);
                                    self.global.line.descriptor_table_mut().set_entry_metadata(
                                        file_fd,
                                        crate::StdioStatusFlags(flags),
                                    );
                                    Ok(())
                                }
                                Err(MetadataError::ClosedFd) => Err(Errno::EBADF),
                            }
                        },
                        |socket_fd| {
                            if let Err(e) =
                                self.global.line.descriptor_table_mut().with_metadata_mut(
                                    socket_fd,
                                    |crate::syscalls::net::SocketOFlags(flags)| {
                                        flags.set(OFlags::NONBLOCK, val != 0);
                                    },
                                )
                            {
                                match e {
                                    MetadataError::ClosedFd => return Err(Errno::EBADF),
                                    MetadataError::NoSuchMetadata => unreachable!(),
                                }
                            }
                            Ok(())
                        },
                        |fd| {
                            self.global
                                .pipes()
                                .update_flags(fd, line::pipes::Flags::NON_BLOCKING, val != 0)
                                .map_err(Errno::from)
                        },
                        |fd| {
                            let handle = self
                                .global
                                .line
                                .descriptor_table()
                                .entry_handle(fd)
                                .ok_or(Errno::EBADF)?;
                            handle.with_entry(|file| {
                                file.set_status(OFlags::NONBLOCK, val != 0);
                            });
                            Ok(())
                        },
                        |fd| {
                            let handle = self
                                .global
                                .line
                                .descriptor_table()
                                .entry_handle(fd)
                                .ok_or(Errno::EBADF)?;
                            handle.with_entry(|file| {
                                file.set_status(OFlags::NONBLOCK, val != 0);
                            });
                            Ok(())
                        },
                        |fd| {
                            let handle = self
                                .global
                                .line
                                .descriptor_table()
                                .entry_handle(fd)
                                .ok_or(Errno::EBADF)?;
                            handle.with_entry(|file| {
                                file.set_status(OFlags::NONBLOCK, val != 0);
                            });
                            Ok(())
                        },
                        |fd| {
                            let handle = self
                                .global
                                .line
                                .descriptor_table()
                                .entry_handle(fd)
                                .ok_or(Errno::EBADF)?;
                            handle.with_entry(|end| {
                                end.set_status(OFlags::NONBLOCK, val != 0);
                            });
                            Ok(())
                        },
                        |fd| {
                            let handle = self
                                .global
                                .line
                                .descriptor_table()
                                .entry_handle(fd)
                                .ok_or(Errno::EBADF)?;
                            handle.with_entry(|file| {
                                file.set_status(OFlags::NONBLOCK, val != 0);
                            });
                            Ok(())
                        },
                        |fd| {
                            let handle = self
                                .global
                                .line
                                .descriptor_table()
                                .entry_handle(fd)
                                .ok_or(Errno::EBADF)?;
                            handle.with_entry(|file| {
                                file.set_status(OFlags::NONBLOCK, val != 0);
                            });
                            Ok(())
                        },
                        |fd| {
                            let handle = self
                                .global
                                .line
                                .descriptor_table()
                                .entry_handle(fd)
                                .ok_or(Errno::EBADF)?;
                            handle.with_entry(|file| {
                                file.set_status(OFlags::NONBLOCK, val != 0);
                            });
                            Ok(())
                        },
                    )
                    .flatten()?;
                Ok(0)
            }
            IoctlArg::FIONREAD(out) => {
                let pipe_bytes = files
                    .run_on_raw_fd(
                        desc,
                        |_| None,
                        |_| None,
                        |pipe| self.global.pipes().readable_bytes(pipe).ok(),
                        |_| None,
                        |_| None,
                        |_| None,
                        |_| None,
                        |_| None,
                        |_| None,
                        |_| None,
                    )
                    .ok()
                    .flatten();
                if let Some(n) = pipe_bytes {
                    out.write_at_offset::<Platform>(0, i32::try_from(n).unwrap_or(i32::MAX))
                        .ok_or(Errno::EFAULT)?;
                    return Ok(0);
                }
                let n = files.with_socket(
                    &self.global,
                    u32::try_from(desc).map_err(|_| Errno::EBADF)?,
                    |fd| {
                        let proxy = self.global.get_proxy(fd)?;
                        Ok(proxy.pending_rx_bytes())
                    },
                    |unix| unix.readable_bytes().ok_or(Errno::EINVAL),
                )?;
                out.write_at_offset::<Platform>(0, i32::try_from(n).unwrap_or(i32::MAX))
                    .ok_or(Errno::EFAULT)?;
                Ok(0)
            }
            IoctlArg::FIOASYNC(_) => {
                self.check_raw_fd_exists(i32::try_from(desc).map_err(|_| Errno::EBADF)?)?;
                Ok(0)
            }
            IoctlArg::FIOCLEX | IoctlArg::FIONCLEX => {
                let flags = if matches!(arg, IoctlArg::FIOCLEX) {
                    FileDescriptorFlags::FD_CLOEXEC
                } else {
                    FileDescriptorFlags::empty()
                };
                files.run_on_raw_fd(
                    desc,
                    |fd| {
                        let _old = self
                            .global
                            .line
                            .descriptor_table_mut()
                            .set_fd_metadata(fd, flags);
                        Ok(0)
                    },
                    |fd| {
                        let _old = self
                            .global
                            .line
                            .descriptor_table_mut()
                            .set_fd_metadata(fd, flags);
                        Ok(0)
                    },
                    |fd| {
                        let _old = self
                            .global
                            .line
                            .descriptor_table_mut()
                            .set_fd_metadata(fd, flags);
                        Ok(0)
                    },
                    |fd| {
                        let _old = self
                            .global
                            .line
                            .descriptor_table_mut()
                            .set_fd_metadata(fd, flags);
                        Ok(0)
                    },
                    |fd| {
                        let _old = self
                            .global
                            .line
                            .descriptor_table_mut()
                            .set_fd_metadata(fd, flags);
                        Ok(0)
                    },
                    |fd| {
                        let _old = self
                            .global
                            .line
                            .descriptor_table_mut()
                            .set_fd_metadata(fd, flags);
                        Ok(0)
                    },
                    |fd| {
                        let _old = self
                            .global
                            .line
                            .descriptor_table_mut()
                            .set_fd_metadata(fd, flags);
                        Ok(0)
                    },
                    |fd| {
                        let _old = self
                            .global
                            .line
                            .descriptor_table_mut()
                            .set_fd_metadata(fd, flags);
                        Ok(0)
                    },
                    |fd| {
                        let _old = self
                            .global
                            .line
                            .descriptor_table_mut()
                            .set_fd_metadata(fd, flags);
                        Ok(0)
                    },
                    |fd| {
                        let _old = self
                            .global
                            .line
                            .descriptor_table_mut()
                            .set_fd_metadata(fd, flags);
                        Ok(0)
                    },
                )?
            }
            IoctlArg::TCGETS(..)
            | IoctlArg::TCSETS(..)
            | IoctlArg::TCSETSW(..)
            | IoctlArg::TCSETSF(..)
            | IoctlArg::TCGETS2(..)
            | IoctlArg::TCSETS2(..)
            | IoctlArg::TCSETSW2(..)
            | IoctlArg::TCSETSF2(..)
            | IoctlArg::TIOCGWINSZ(..)
            | IoctlArg::TIOCSWINSZ(..)
            | IoctlArg::TIOCGPTN(..)
            | IoctlArg::TIOCSPTLCK(..)
            | IoctlArg::TIOCSCTTY(..)
            | IoctlArg::TIOCGPTPEER(..)
            | IoctlArg::TIOCPKT(..)
            | IoctlArg::TIOCGPGRP(..)
            | IoctlArg::TIOCSPGRP(..) => files.run_on_raw_fd(
                desc,
                |fd| {
                    if self.is_stdio(&files.fs, fd)? {
                        let stream = self
                            .global
                            .line
                            .descriptor_table()
                            .with_metadata(fd, |stream: &StdioStream| *stream)
                            .map_err(|_| {
                                line_util_log::error!(
                                    "standard stream is missing StdioStream metadata"
                                );
                                Errno::ENOTTY
                            })?;
                        if self.global.platform.is_a_tty(stream) {
                            self.stdio_ioctl(fd, &arg)
                        } else {
                            Err(Errno::ENOTTY)
                        }
                    } else {
                        Err(Errno::ENOTTY)
                    }
                },
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
                |fd| {
                    let handle = self
                        .global
                        .line
                        .descriptor_table()
                        .entry_handle(fd)
                        .ok_or(Errno::EBADF)?;
                    handle.with_entry(|end| self.pty_ioctl(end, &arg))
                },
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
            )?,
            IoctlArg::DrmModeGetResources(..)
            | IoctlArg::DrmModeGetCrtc(..)
            | IoctlArg::DrmModeSetCrtc(..)
            | IoctlArg::DrmModeGetEncoder(..)
            | IoctlArg::DrmModeGetConnector(..)
            | IoctlArg::DrmModeCreateDumb(..)
            | IoctlArg::DrmModeMapDumb(..)
            | IoctlArg::DrmModeDestroyDumb(..)
            | IoctlArg::DrmModeAddFb(..)
            | IoctlArg::DrmModeAddFb2(..)
            | IoctlArg::DrmModePageFlip(..)
            | IoctlArg::DrmModeDirtyFb(..)
            | IoctlArg::DrmModeGetPlaneResources(..)
            | IoctlArg::DrmModeGetPlane(..)
            | IoctlArg::DrmModeSetPlane(..)
            | IoctlArg::DrmVersion(..)
            | IoctlArg::DrmGetCap(..)
            | IoctlArg::DrmSetClientCap(..)
            | IoctlArg::DrmSetMaster
            | IoctlArg::DrmDropMaster
            | IoctlArg::DrmGetMagic(..)
            | IoctlArg::DrmAuthMagic(..)
            | IoctlArg::DrmModeObjGetProperties(..)
            | IoctlArg::DrmModeGetProperty(..)
            | IoctlArg::DrmModeConnectorSetProperty(..)
            | IoctlArg::DrmModeObjSetProperty(..)
            | IoctlArg::DrmModeGetPropBlob(..)
            | IoctlArg::DrmPrimeHandleToFd(..)
            | IoctlArg::DrmPrimeFdToHandle(..)
            | IoctlArg::DrmGemClose(..) => files.run_on_raw_fd(
                desc,
                |fd| {
                    if self.is_dri_device(&files.fs, fd)? {
                        self.drm_ioctl(&arg)
                    } else {
                        Err(Errno::ENOTTY)
                    }
                },
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
            )?,
            IoctlArg::VtOpenQry(..)
            | IoctlArg::VtGetMode(..)
            | IoctlArg::VtSetMode(..)
            | IoctlArg::VtGetState(..)
            | IoctlArg::VtActivate(..)
            | IoctlArg::VtWaitActive(..)
            | IoctlArg::KdSetMode(..)
            | IoctlArg::KdSkbMode(..) => files.run_on_raw_fd(
                desc,
                |fd| {
                    if self.is_vt_device(&files.fs, fd)? {
                        self.vt_ioctl(&arg)
                    } else {
                        Err(Errno::ENOTTY)
                    }
                },
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
            )?,
            IoctlArg::EvdevRevoke => files.run_on_raw_fd(
                desc,
                |fd| {
                    if self.is_input_device(&files.fs, fd)? {
                        Ok(0)
                    } else {
                        Err(Errno::ENOTTY)
                    }
                },
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
                |_fd| Err(Errno::ENOTTY),
            )?,
            IoctlArg::EvdevGetVersion(ptr) => {
                files.run_on_raw_fd(
                    desc,
                    |fd| {
                        if self.is_input_device(&files.fs, fd)? {
                            Ok(())
                        } else {
                            Err(Errno::ENOTTY)
                        }
                    },
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                )??;
                ptr.write_at_offset::<Platform>(0, line_common_linux::EV_VERSION)
                    .ok_or(Errno::EFAULT)?;
                Ok(0)
            }
            IoctlArg::EvdevGetId(ptr) => {
                files.run_on_raw_fd(
                    desc,
                    |fd| {
                        if self.is_input_device(&files.fs, fd)? {
                            Ok(())
                        } else {
                            Err(Errno::ENOTTY)
                        }
                    },
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                )??;
                let id = line_common_linux::InputId {
                    bustype: line_common_linux::BUS_VIRTUAL,
                    vendor: 0,
                    product: 0,
                    version: 0,
                };
                ptr.write_at_offset::<Platform>(0, id)
                    .ok_or(Errno::EFAULT)?;
                Ok(0)
            }
            IoctlArg::EvdevGetBits { ev, len, arg: ptr } => {
                files.run_on_raw_fd(
                    desc,
                    |fd| {
                        if self.is_input_device(&files.fs, fd)? {
                            Ok(())
                        } else {
                            Err(Errno::ENOTTY)
                        }
                    },
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                )??;
                let mut bits = vec![0u8; 96];
                let set_bit = |bits: &mut [u8], code: u16| {
                    let code = usize::from(code);
                    if let Some(byte) = bits.get_mut(code / 8) {
                        *byte |= 1 << (code % 8);
                    }
                };
                match ev {
                    0 => {
                        set_bit(&mut bits, line_common_linux::EV_SYN);
                        set_bit(&mut bits, line_common_linux::EV_KEY);
                        set_bit(&mut bits, line_common_linux::EV_REL);
                    }
                    ev if ev == u32::from(line_common_linux::EV_KEY) => {
                        for code in 1..=111u16 {
                            set_bit(&mut bits, code);
                        }
                        set_bit(&mut bits, line_common_linux::BTN_LEFT);
                        set_bit(&mut bits, line_common_linux::BTN_RIGHT);
                        set_bit(&mut bits, line_common_linux::BTN_MIDDLE);
                    }
                    ev if ev == u32::from(line_common_linux::EV_REL) => {
                        set_bit(&mut bits, line_common_linux::REL_X);
                        set_bit(&mut bits, line_common_linux::REL_Y);
                        set_bit(&mut bits, line_common_linux::REL_WHEEL);
                    }
                    _ => {}
                }
                let write_len = usize::try_from(len).unwrap_or(0).min(bits.len());
                ptr.write_slice_at_offset::<Platform>(0, &bits[..write_len])
                    .ok_or(Errno::EFAULT)?;
                Ok(u32::try_from(write_len).unwrap_or(0))
            }
            IoctlArg::EvdevGetName { len, arg: ptr } => {
                const NAME: &[u8] = b"line virtual input";
                files.run_on_raw_fd(
                    desc,
                    |fd| {
                        if self.is_input_device(&files.fs, fd)? {
                            Ok(())
                        } else {
                            Err(Errno::ENOTTY)
                        }
                    },
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                )??;
                let write_len = usize::try_from(len).unwrap_or(0).min(NAME.len());
                ptr.write_slice_at_offset::<Platform>(0, &NAME[..write_len])
                    .ok_or(Errno::EFAULT)?;
                Ok(u32::try_from(write_len).unwrap_or(0))
            }
            IoctlArg::EvdevGetPhysOrUniq => {
                files.run_on_raw_fd(
                    desc,
                    |fd| {
                        if self.is_input_device(&files.fs, fd)? {
                            Ok(())
                        } else {
                            Err(Errno::ENOTTY)
                        }
                    },
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                )??;
                Err(Errno::ENOENT)
            }
            IoctlArg::EvdevGetProp { len, arg: ptr } => {
                files.run_on_raw_fd(
                    desc,
                    |fd| {
                        if self.is_input_device(&files.fs, fd)? {
                            Ok(())
                        } else {
                            Err(Errno::ENOTTY)
                        }
                    },
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                )??;
                let bits = vec![0u8; usize::try_from(len).unwrap_or(0)];
                ptr.write_slice_at_offset::<Platform>(0, &bits)
                    .ok_or(Errno::EFAULT)?;
                Ok(u32::try_from(bits.len()).unwrap_or(0))
            }
            IoctlArg::EvdevGetKey { len, arg: ptr } => {
                files.run_on_raw_fd(
                    desc,
                    |fd| {
                        if self.is_input_device(&files.fs, fd)? {
                            Ok(())
                        } else {
                            Err(Errno::ENOTTY)
                        }
                    },
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                )??;
                let bits = vec![0u8; usize::try_from(len).unwrap_or(0)];
                ptr.write_slice_at_offset::<Platform>(0, &bits)
                    .ok_or(Errno::EFAULT)?;
                Ok(u32::try_from(bits.len()).unwrap_or(0))
            }
            IoctlArg::EvdevGetLed { len, arg: ptr } => {
                files.run_on_raw_fd(
                    desc,
                    |fd| {
                        if self.is_input_device(&files.fs, fd)? {
                            Ok(())
                        } else {
                            Err(Errno::ENOTTY)
                        }
                    },
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                )??;
                let bits = vec![0u8; usize::try_from(len).unwrap_or(0)];
                ptr.write_slice_at_offset::<Platform>(0, &bits)
                    .ok_or(Errno::EFAULT)?;
                Ok(u32::try_from(bits.len()).unwrap_or(0))
            }
            IoctlArg::EvdevGetSwitch { len, arg: ptr } => {
                files.run_on_raw_fd(
                    desc,
                    |fd| {
                        if self.is_input_device(&files.fs, fd)? {
                            Ok(())
                        } else {
                            Err(Errno::ENOTTY)
                        }
                    },
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                    |_fd| Err(Errno::ENOTTY),
                )??;
                let bits = vec![0u8; usize::try_from(len).unwrap_or(0)];
                ptr.write_slice_at_offset::<Platform>(0, &bits)
                    .ok_or(Errno::EFAULT)?;
                Ok(u32::try_from(bits.len()).unwrap_or(0))
            }
            _ => {
                log_unsupported!("ioctl with arg {:?}", arg);
                Err(Errno::EINVAL)
            }
        }
    }

    fn vt_ioctl(&self, arg: &IoctlArg) -> Result<u32, Errno> {
        match arg {
            IoctlArg::VtOpenQry(ptr) => crate::syscalls::vt::open_qry::<Platform>(*ptr),
            IoctlArg::VtGetMode(ptr) => crate::syscalls::vt::get_mode::<Platform>(*ptr),
            IoctlArg::VtSetMode(ptr) => crate::syscalls::vt::set_mode::<Platform>(*ptr),
            IoctlArg::VtGetState(ptr) => crate::syscalls::vt::get_state::<Platform>(*ptr),
            IoctlArg::VtActivate(vt) => crate::syscalls::vt::activate(*vt),
            IoctlArg::VtWaitActive(vt) => crate::syscalls::vt::wait_active(*vt),
            IoctlArg::KdSetMode(mode) => crate::syscalls::vt::set_mode_kd(*mode),
            IoctlArg::KdSkbMode(mode) => crate::syscalls::vt::set_kbmode(*mode),
            _ => unreachable!("vt_ioctl only ever called for VT/KD ioctl variants"),
        }
    }

    fn drm_ioctl(&self, arg: &IoctlArg) -> Result<u32, Errno> {
        match arg {
            IoctlArg::DrmModeGetResources(ptr) => self.global.drm.get_resources(*ptr),
            IoctlArg::DrmModeGetCrtc(ptr) => self.global.drm.get_crtc(*ptr),
            IoctlArg::DrmModeSetCrtc(ptr) => {
                self.global
                    .drm
                    .set_crtc(self.global.platform, &self.global.drm_flip_local, *ptr)
            }
            IoctlArg::DrmModeGetEncoder(ptr) => self.global.drm.get_encoder(*ptr),
            IoctlArg::DrmModeGetConnector(ptr) => self.global.drm.get_connector(*ptr),
            IoctlArg::DrmModeCreateDumb(ptr) => {
                self.global.drm.create_dumb(self.global.platform, *ptr)
            }
            IoctlArg::DrmModeMapDumb(ptr) => self.global.drm.map_dumb(*ptr),
            IoctlArg::DrmModeDestroyDumb(ptr) => {
                self.global.drm.destroy_dumb(self.global.platform, *ptr)
            }
            IoctlArg::DrmModeAddFb(ptr) => self.global.drm.add_fb(self.global.platform, *ptr),
            IoctlArg::DrmModeAddFb2(ptr) => self.global.drm.add_fb2(self.global.platform, *ptr),
            IoctlArg::DrmModePageFlip(ptr) => self.global.drm.page_flip(
                self.global.platform,
                &self.global.drm_flip_local,
                &self.global.boot_time,
                *ptr,
            ),
            IoctlArg::DrmModeDirtyFb(ptr) => {
                self.global
                    .drm
                    .dirty_fb(self.global.platform, &self.global.drm_flip_local, *ptr)
            }
            IoctlArg::DrmModeGetPlaneResources(ptr) => self.global.drm.get_plane_resources(*ptr),
            IoctlArg::DrmModeGetPlane(ptr) => self.global.drm.get_plane(*ptr),
            IoctlArg::DrmModeSetPlane(ptr) => self.global.drm.set_plane(*ptr),
            IoctlArg::DrmVersion(ptr) => self.global.drm.version(*ptr),
            IoctlArg::DrmGetCap(ptr) => self.global.drm.get_cap(*ptr),
            IoctlArg::DrmSetClientCap(ptr) => self.global.drm.set_client_cap(*ptr),
            IoctlArg::DrmSetMaster => self.global.drm.set_master(),
            IoctlArg::DrmDropMaster => self.global.drm.drop_master(),
            IoctlArg::DrmGetMagic(ptr) => self.global.drm.get_magic(*ptr),
            IoctlArg::DrmAuthMagic(ptr) => self.global.drm.auth_magic(*ptr),
            IoctlArg::DrmModeObjGetProperties(ptr) => self.global.drm.obj_get_properties(*ptr),
            IoctlArg::DrmModeGetProperty(ptr) => self.global.drm.get_property(*ptr),
            IoctlArg::DrmModeConnectorSetProperty(ptr) => {
                self.global.drm.connector_set_property(*ptr)
            }
            IoctlArg::DrmModeObjSetProperty(ptr) => self.global.drm.obj_set_property(*ptr),
            IoctlArg::DrmModeGetPropBlob(ptr) => self.global.drm.get_prop_blob(*ptr),
            IoctlArg::DrmPrimeHandleToFd(ptr) => self.drm_prime_handle_to_fd(*ptr),
            IoctlArg::DrmPrimeFdToHandle(ptr) => self.drm_prime_fd_to_handle(*ptr),
            IoctlArg::DrmGemClose(ptr) => {
                let req = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
                self.global.drm.gem_close(req.handle)
            }
            _ => unreachable!("drm_ioctl called with a non-DRM IoctlArg"),
        }
    }

    fn drm_prime_handle_to_fd(&self, ptr: UserPtrMut<DrmPrimeHandle>) -> Result<u32, Errno> {
        let mut req = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        let map_offset = self.global.drm.prime_export_offset(req.handle)?;
        let file = self.do_open(
            "/dev/dri/card0",
            OFlags::RDWR,
            Mode::from_bits_truncate(0o600),
        )?;
        let mut dt = self.global.line.descriptor_table_mut();
        let old = dt.set_fd_metadata(&file, DrmPrimeFdMarker { map_offset });
        assert!(old.is_none());
        drop(dt);
        let new_fd = self.insert_raw_file_fd_with_path(
            file,
            if req.flags & 1 != 0 {
                OFlags::CLOEXEC
            } else {
                OFlags::empty()
            },
            None,
        )?;
        req.fd = i32::try_from(new_fd).map_err(|_| Errno::EMFILE)?;
        ptr.write_at_offset::<Platform>(0, req)
            .ok_or(Errno::EFAULT)?;
        Ok(0)
    }

    fn drm_prime_fd_to_handle(&self, ptr: UserPtrMut<DrmPrimeHandle>) -> Result<u32, Errno> {
        let mut req = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        let raw_fd = u32::try_from(req.fd)
            .map(|v| v as usize)
            .map_err(|_| Errno::EBADF)?;
        let files = self.files.borrow();
        let map_offset = files
            .run_on_raw_fd(
                raw_fd,
                |typed_fd| {
                    self.global
                        .line
                        .descriptor_table()
                        .with_metadata(typed_fd, |m: &DrmPrimeFdMarker| m.map_offset)
                        .ok()
                },
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
            )
            .map_err(|_| Errno::EBADF)?
            .ok_or(Errno::EINVAL)?;
        drop(files);
        let handle = self
            .global
            .drm
            .lookup_handle_by_map_offset(map_offset)
            .ok_or(Errno::ENOENT)?;
        req.handle = handle;
        ptr.write_at_offset::<Platform>(0, req)
            .ok_or(Errno::EFAULT)?;
        Ok(0)
    }

    pub fn sys_epoll_create(&self, flags: EpollCreateFlags) -> Result<u32, Errno> {
        line_util_log::debug!(flags:? = flags; "sys_epoll_create: entry");
        if flags.intersects(EpollCreateFlags::EPOLL_CLOEXEC.complement()) {
            line_util_log::debug!("sys_epoll_create: EINVAL, bad flags");
            return Err(Errno::EINVAL);
        }

        let epoll_file = super::epoll::EpollFile::new();
        let mut dt = self.global.line.descriptor_table_mut();
        let typed = dt.insert::<super::epoll::EpollSubsystem<Platform, FS>>(epoll_file);
        if flags.contains(EpollCreateFlags::EPOLL_CLOEXEC) {
            let old = dt.set_fd_metadata(&typed, FileDescriptorFlags::FD_CLOEXEC);
            assert!(old.is_none());
        }
        drop(dt);
        let files = self.files.borrow();
        let raw_fd = files.insert_raw_fd(typed).map_err(|typed| {
            self.global
                .line
                .descriptor_table_mut()
                .remove(&typed)
                .unwrap();
            line_util_log::debug!("sys_epoll_create: EMFILE");
            Errno::EMFILE
        })?;
        line_util_log::debug!(raw_fd:% = raw_fd; "sys_epoll_create: returning");
        Ok(raw_fd.try_into().unwrap())
    }

    pub(crate) fn sys_epoll_ctl(
        &self,
        epfd: i32,
        op: line_common_linux::EpollOp,
        fd: i32,
        event: UserPtr<line_common_linux::EpollEvent>,
    ) -> Result<(), Errno> {
        let Ok(epfd) = u32::try_from(epfd) else {
            return Err(Errno::EBADF);
        };
        let Ok(fd) = u32::try_from(fd) else {
            return Err(Errno::EBADF);
        };
        if epfd == fd {
            return Err(Errno::EINVAL);
        }

        let files = self.files.borrow();

        let epoll_fd = files
            .raw_descriptor_store
            .read()
            .fd_from_raw_integer::<super::epoll::EpollSubsystem<Platform, FS>>(epfd as usize)
            .map_err(|_| Errno::EBADF)?;
        let file_descriptor = super::epoll::EpollDescriptor::try_from(&files, fd as usize)?;

        let event = if op == line_common_linux::EpollOp::EpollCtlDel {
            None
        } else {
            Some(event.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?)
        };
        let handle = self
            .global
            .line
            .descriptor_table()
            .entry_handle(&epoll_fd)
            .ok_or(Errno::EBADF)?;
        handle.with_entry(|entry| {
            entry.epoll_ctl(
                &self.global,
                op,
                fd,
                &file_descriptor,
                event,
                self.pid.get(),
            )
        })
    }

    pub fn sys_epoll_pwait(
        &self,
        epfd: i32,
        events: UserPtrMut<line_common_linux::EpollEvent>,
        maxevents: u32,
        timeout: i32,
        sigmask: Option<UserPtr<line_common_linux::signal::SigSet>>,
        sigsetsize: usize,
    ) -> Result<usize, Errno> {
        let sigmask = if let Some(sigmask) = sigmask {
            if sigsetsize != core::mem::size_of::<line_common_linux::signal::SigSet>() {
                return Err(Errno::EINVAL);
            }
            Some(sigmask.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?)
        } else {
            None
        };
        let Ok(epfd) = u32::try_from(epfd) else {
            return Err(Errno::EBADF);
        };
        let maxevents = maxevents as usize;
        if maxevents == 0
            || maxevents > i32::MAX as usize / size_of::<line_common_linux::EpollEvent>()
        {
            return Err(Errno::EINVAL);
        }
        let timeout = if timeout >= 0 {
            #[allow(clippy::cast_sign_loss, reason = "timeout is a positive integer")]
            Some(core::time::Duration::from_millis(timeout as u64))
        } else {
            None
        };
        let handle = {
            let files = self.files.borrow();
            {
                let raw_fd = usize::try_from(epfd).or(Err(Errno::EBADF))?;
                let Ok(fd) = files
                    .raw_descriptor_store
                    .read()
                    .fd_from_raw_integer::<crate::syscalls::epoll::EpollSubsystem<Platform, FS>>(
                    raw_fd,
                ) else {
                    return Err(Errno::EBADF);
                };
                self.global
                    .line
                    .descriptor_table()
                    .entry_handle(&fd)
                    .ok_or(Errno::EBADF)?
            }
        };
        line_util_log::debug!(
            tid:% = self.tid.get(),
            epfd:% = epfd,
            maxevents:% = maxevents,
            timeout:? = timeout;
            "sys_epoll_pwait: entry"
        );
        let do_wait = || {
            handle.with_entry(|epoll_file| {
                epoll_file.rebind_inherited(&self.global, &self.files.borrow(), self.pid.get());
                match epoll_file.wait(
                    &self.global,
                    &self.wait_cx().with_timeout(timeout),
                    maxevents,
                ) {
                    Ok(epoll_events) => {
                        if !epoll_events.is_empty() {
                            events
                                .copy_from_slice::<Platform>(0, &epoll_events)
                                .ok_or(Errno::EFAULT)?;
                        }
                        Ok(epoll_events.len())
                    }
                    Err(WaitError::TimedOut) => Ok(0),
                    Err(WaitError::Interrupted) => Err(Errno::EINTR),
                }
            })
        };
        let result = if let Some(sigmask) = sigmask {
            self.with_temporary_signal_mask(sigmask, do_wait)
        } else {
            do_wait()
        };
        line_util_log::debug!(
            tid:% = self.tid.get(),
            epfd:% = epfd,
            result:? = result;
            "sys_epoll_pwait: returning"
        );
        result
    }

    pub fn sys_ppoll(
        &self,
        fds: UserPtrMut<line_common_linux::Pollfd>,
        nfds: usize,
        timeout: TimeParam,
        sigmask: Option<UserPtr<line_common_linux::signal::SigSet>>,
        sigsetsize: usize,
    ) -> Result<usize, Errno> {
        let sigmask = if let Some(sigmask) = sigmask {
            if sigsetsize != core::mem::size_of::<line_common_linux::signal::SigSet>() {
                return Err(Errno::EINVAL);
            }
            Some(sigmask.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?)
        } else {
            None
        };
        let timeout = timeout.read::<Platform>()?;
        if nfds >= i32::MAX as usize
            || nfds
                > self
                    .process()
                    .limits
                    .get_rlimit_cur(line_common_linux::RlimitResource::NOFILE)
        {
            return Err(Errno::EINVAL);
        }
        let nfds_signed = isize::try_from(nfds).map_err(|_| Errno::EINVAL)?;

        let mut set = super::epoll::PollSet::with_capacity(nfds);
        for i in 0..nfds_signed {
            let fd = fds.read_at_offset::<Platform>(i).ok_or(Errno::EFAULT)?;

            let events =
                line::event::Events::from_bits_truncate(fd.events.reinterpret_as_unsigned().into());
            set.add_fd(fd.fd, events);
        }
        line_util_log::debug!(
            tid:% = self.tid.get(),
            timeout:? = timeout;
            "sys_ppoll: entry"
        );

        let mut do_wait = || {
            set.wait(
                &self.global,
                &self.wait_cx().with_timeout(timeout),
                &self.files.borrow(),
            )
        };
        let wait_result = if let Some(sigmask) = sigmask {
            self.with_temporary_signal_mask(sigmask, do_wait)
        } else {
            do_wait()
        };
        line_util_log::debug!(
            tid:% = self.tid.get(),
            wait_result:? = wait_result;
            "sys_ppoll: wait returned"
        );
        match wait_result {
            Ok(()) => {}
            Err(WaitError::Interrupted) => {
                return Err(Errno::EINTR);
            }
            Err(WaitError::TimedOut) => {
                set.scan(&self.global, &self.files.borrow());
            }
        }

        let fds_base_addr = fds.as_usize();
        let mut ready_count = 0;
        for (i, revents) in set.revents().enumerate() {
            let fd_addr = fds_base_addr + i * core::mem::size_of::<line_common_linux::Pollfd>();
            let revents_ptr = UserPtrMut::<i16>::from_usize(
                fd_addr + core::mem::offset_of!(line_common_linux::Pollfd, revents),
            );
            let revents: u16 = revents.bits().trunc();
            revents_ptr
                .write_at_offset::<Platform>(0, revents.reinterpret_as_signed())
                .ok_or(Errno::EFAULT)?;
            if revents != 0 {
                ready_count += 1;
            }
        }
        line_util_log::debug!(
            tid:% = self.tid.get(),
            ready_count:% = ready_count,
            revents:? = set
                .revents_with_fds()
                .map(|(fd, e)| {
                    let kind = super::epoll::EpollDescriptor::try_from(
                        &self.files.borrow(),
                        fd.reinterpret_as_unsigned() as usize,
                    )
                    .map_or("none", |d| d.kind());
                    (fd, kind, e.bits())
                })
                .collect::<alloc::vec::Vec<_>>();
            "sys_ppoll: returning"
        );
        Ok(ready_count)
    }

    pub(crate) fn do_pselect(
        &self,
        nfds: u32,
        readfds: Option<&mut bitvec::vec::BitVec>,
        writefds: Option<&mut bitvec::vec::BitVec>,
        exceptfds: Option<&mut bitvec::vec::BitVec>,
        timeout: Option<core::time::Duration>,
    ) -> Result<usize, Errno> {
        let file_table_len = usize::MAX;
        let mut set = super::epoll::PollSet::with_capacity(nfds as usize);
        for i in 0..nfds {
            let mut events = line::event::Events::empty();
            if readfds.as_ref().is_some_and(|set| set[i as usize]) {
                events |= line::event::Events::IN;
            }
            if writefds.as_ref().is_some_and(|set| set[i as usize]) {
                events |= line::event::Events::OUT;
            }
            if exceptfds.as_ref().is_some_and(|set| set[i as usize]) {
                events |= line::event::Events::PRI;
            }
            if !events.is_empty() {
                if i as usize >= file_table_len {
                    return Err(Errno::EBADF);
                }
                set.add_fd(i.reinterpret_as_signed(), events);
            }
        }

        match set.wait(
            &self.global,
            &self.wait_cx().with_timeout(timeout),
            &self.files.borrow(),
        ) {
            Ok(()) => {}
            Err(WaitError::Interrupted) => {
                return Err(Errno::EINTR);
            }
            Err(WaitError::TimedOut) => {
                set.scan(&self.global, &self.files.borrow());
            }
        }

        let mut ready_count = 0;
        let mut process_fdset =
            |fds: Option<&mut bitvec::vec::BitVec>, target_events: Events| -> Result<(), Errno> {
                if let Some(fds) = fds {
                    fds.fill(false);
                    for (i, revents) in set.revents_with_fds() {
                        if revents.contains(Events::NVAL) {
                            return Err(Errno::EBADF);
                        }
                        if revents.intersects(target_events) {
                            fds.set(i.reinterpret_as_unsigned() as usize, true);
                            ready_count += 1;
                        }
                    }
                }
                Ok(())
            };
        process_fdset(readfds, Events::IN | Events::ALWAYS_POLLED)?;
        process_fdset(writefds, Events::OUT | Events::ALWAYS_POLLED)?;
        process_fdset(exceptfds, Events::PRI)?;
        Ok(ready_count)
    }

    pub(crate) fn sys_pselect(
        &self,
        nfds: u32,
        readfds: Option<UserPtrMut<usize>>,
        writefds: Option<UserPtrMut<usize>>,
        exceptfds: Option<UserPtrMut<usize>>,
        timeout: TimeParam,
        sigsetpack: Option<UserPtr<line_common_linux::SigSetPack>>,
    ) -> Result<usize, Errno> {
        let sigmask = if let Some(sigsetpack) = sigsetpack {
            let sigsetpack = sigsetpack
                .read_at_offset::<Platform>(0)
                .ok_or(Errno::EFAULT)?;
            if sigsetpack.size != core::mem::size_of::<line_common_linux::signal::SigSet>() {
                return Err(Errno::EINVAL);
            }
            if sigsetpack.sigset.as_usize() == 0 {
                None
            } else {
                Some(
                    sigsetpack
                        .sigset
                        .read_at_offset::<Platform>(0)
                        .ok_or(Errno::EFAULT)?,
                )
            }
        } else {
            None
        };
        let timeout = timeout.read::<Platform>()?;
        if nfds >= i32::MAX as u32
            || nfds as usize
                > self
                    .process()
                    .limits
                    .get_rlimit_cur(line_common_linux::RlimitResource::NOFILE)
        {
            return Err(Errno::EINVAL);
        }
        let len = (nfds as usize).div_ceil(core::mem::size_of::<usize>() * 8);
        let mut kreadfds = readfds
            .map(|fds| fds.to_owned_slice::<Platform>(len).ok_or(Errno::EFAULT))
            .transpose()?
            .map(|fds| bitvec::vec::BitVec::from_vec(fds.into_vec()));
        let mut kwritefds = writefds
            .map(|fds| fds.to_owned_slice::<Platform>(len).ok_or(Errno::EFAULT))
            .transpose()?
            .map(|fds| bitvec::vec::BitVec::from_vec(fds.into_vec()));
        let mut kexceptfds = exceptfds
            .map(|fds| fds.to_owned_slice::<Platform>(len).ok_or(Errno::EFAULT))
            .transpose()?
            .map(|fds| bitvec::vec::BitVec::from_vec(fds.into_vec()));

        let mut do_pselect = || {
            self.do_pselect(
                nfds,
                kreadfds.as_mut(),
                kwritefds.as_mut(),
                kexceptfds.as_mut(),
                timeout,
            )
        };
        let count = if let Some(sigmask) = sigmask {
            self.with_temporary_signal_mask(sigmask, do_pselect)
        } else {
            do_pselect()
        }?;

        if let Some(fds) = kreadfds {
            readfds
                .unwrap()
                .write_slice_at_offset::<Platform>(0, fds.as_raw_slice())
                .ok_or(Errno::EFAULT)?;
        }
        if let Some(fds) = kwritefds {
            writefds
                .unwrap()
                .write_slice_at_offset::<Platform>(0, fds.as_raw_slice())
                .ok_or(Errno::EFAULT)?;
        }
        if let Some(fds) = kexceptfds {
            exceptfds
                .unwrap()
                .write_slice_at_offset::<Platform>(0, fds.as_raw_slice())
                .ok_or(Errno::EFAULT)?;
        }

        Ok(count)
    }

    fn do_dup(&self, file: usize, flags: OFlags) -> Result<usize, DupFdError> {
        self.do_dup_inner(file, flags, DupFdRequest::LowestAvailable)
    }

    fn do_dup_inner(
        &self,
        file: usize,
        flags: OFlags,
        target: DupFdRequest,
    ) -> Result<usize, DupFdError> {
        fn dup<Platform: ShimPlatform, FS: ShimFS, S: FdEnabledSubsystem>(
            task: &Task<Platform, FS>,
            files: &FilesState<Platform, FS>,
            fd: &TypedFd<S>,
            close_on_exec: bool,
            target: DupFdRequest,
        ) -> Result<usize, DupFdError> {
            let max_fd = task
                .process()
                .limits
                .get_rlimit_cur(line_common_linux::RlimitResource::NOFILE);
            match target {
                DupFdRequest::Exact(target) if target >= max_fd => {
                    return Err(DupFdError::TargetFdExceedsLimit);
                }
                DupFdRequest::LowestAtOrAbove(min_fd) if min_fd >= max_fd => {
                    return Err(DupFdError::TargetFdExceedsLimit);
                }
                _ => {}
            }

            let mut dt = task.global.line.descriptor_table_mut();
            let narrowed = dt.with_metadata(fd, |ReopenedAccess(a)| *a).ok();
            let fd: TypedFd<_> = dt.duplicate(fd).ok_or(DupFdError::BadFd)?;
            if let Some(a) = narrowed {
                let _ = dt.set_fd_metadata(&fd, ReopenedAccess(a));
            }
            let _ = dt.set_fd_metadata(
                &fd,
                if close_on_exec {
                    FileDescriptorFlags::FD_CLOEXEC
                } else {
                    FileDescriptorFlags::empty()
                },
            );
            drop(dt);

            let new_fd = match target {
                DupFdRequest::Exact(target) => {
                    let _ = task.do_close_and_replace(target, Some(fd));
                    target
                }
                DupFdRequest::LowestAvailable => {
                    let rds = &mut *files.raw_descriptor_store.write();
                    rds.fd_into_raw_integer(fd)
                }
                DupFdRequest::LowestAtOrAbove(min_fd) => {
                    let rds = &mut *files.raw_descriptor_store.write();
                    let mut raw_fd = min_fd;
                    for occupied_raw_fd in rds.iter_alive().skip_while(|&fd| fd < min_fd) {
                        if occupied_raw_fd != raw_fd {
                            break;
                        }
                        raw_fd += 1;
                    }
                    let success = rds.fd_into_specific_raw_integer(fd, raw_fd);
                    if !success {
                        return Err(DupFdError::TooManyFiles);
                    }
                    raw_fd
                }
            };
            if new_fd >= max_fd {
                let _ = task.do_close(new_fd);
                return Err(DupFdError::TooManyFiles);
            }
            Ok(new_fd)
        }

        let close_on_exec = flags.contains(OFlags::CLOEXEC);
        let files = self.files.borrow();
        files
            .run_on_raw_fd(
                file,
                |fd| dup(self, &files, fd, close_on_exec, target),
                |fd| dup(self, &files, fd, close_on_exec, target),
                |fd| dup(self, &files, fd, close_on_exec, target),
                |fd| dup(self, &files, fd, close_on_exec, target),
                |fd| dup(self, &files, fd, close_on_exec, target),
                |fd| dup(self, &files, fd, close_on_exec, target),
                |fd| dup(self, &files, fd, close_on_exec, target),
                |fd| dup(self, &files, fd, close_on_exec, target),
                |fd| dup(self, &files, fd, close_on_exec, target),
                |fd| dup(self, &files, fd, close_on_exec, target),
            )
            .map_err(|_| DupFdError::BadFd)?
    }

    pub(crate) fn install_pipe_write_end_at_fd(
        &self,
        target_fd: i32,
    ) -> Option<line::pipes::DetachedPipeEnd<Platform>> {
        let ends = self.global.create_linux_pipe(OFlags::empty()).ok()?;
        let reader_handle = self.global.pipes().detach_end(&ends.reader).ok()?;
        let temp_fd = {
            let files = self.files.borrow();
            let wr = files.insert_raw_fd(ends.writer).ok()?;
            let _ = self.global.pipes().close(&ends.reader);
            wr
        };
        let temp_fd = i32::try_from(temp_fd).ok()?;
        if temp_fd != target_fd {
            self.sys_dup(temp_fd, Some(target_fd), None).ok()?;
            let _ = self.sys_close(temp_fd);
        }
        Some(reader_handle)
    }

    pub(crate) fn install_pipe_read_end_at_fd(
        &self,
        target_fd: i32,
    ) -> Option<line::pipes::DetachedPipeEnd<Platform>> {
        let ends = self.global.create_linux_pipe(OFlags::empty()).ok()?;
        let writer_handle = self.global.pipes().detach_end(&ends.writer).ok()?;
        let temp_fd = {
            let files = self.files.borrow();
            let rd = files.insert_raw_fd(ends.reader).ok()?;
            let _ = self.global.pipes().close(&ends.writer);
            rd
        };
        let temp_fd = i32::try_from(temp_fd).ok()?;
        if temp_fd != target_fd {
            self.sys_dup(temp_fd, Some(target_fd), None).ok()?;
            let _ = self.sys_close(temp_fd);
        }
        Some(writer_handle)
    }

    pub(crate) fn carriable_file_for_raw_fd(
        &self,
        raw_fd: usize,
    ) -> Option<(alloc::string::String, u32, u64)> {
        let files = self.files.borrow();
        let path = files.lookup_fd_path(raw_fd)?;
        let path = path.to_str().ok()?;
        files.fs.symlink_metadata(path).ok()?;
        let path = alloc::string::String::from(path);
        files
            .run_on_raw_fd(
                raw_fd,
                |fd| {
                    let flags = files.fs.open_flags(fd)?;
                    let is_directory = files
                        .fs
                        .fd_file_status(fd)
                        .is_ok_and(|status| status.file_type == line::fs::FileType::Directory);
                    if is_directory {
                        return Some((path, (flags | OFlags::DIRECTORY).bits(), 0));
                    }
                    let offset = files
                        .fs
                        .seek(fd, 0, line::fs::SeekWhence::RelativeToCurrentOffset)
                        .ok()?;
                    Some((path, flags.bits(), offset as u64))
                },
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
            )
            .ok()
            .flatten()
    }

    pub(crate) fn carriable_file_spec_for_raw_fd(
        &self,
        raw_fd: usize,
    ) -> Option<alloc::string::String> {
        let (path, flags, offset) = self.carriable_file_for_raw_fd(raw_fd)?;
        if self.path_only_in_own_writable_layer(&path) || Self::path_names_another_process(&path) {
            match self.snapshot_nameless_file_stage(raw_fd) {
                Ok(spec) => return Some(spec),
                Err(_) => {
                    if let Some(spec) = self.snapshot_via_readonly_reopen(&path, flags) {
                        return Some(spec);
                    }
                }
            }
        }
        Some(alloc::format!("F|{flags}|{offset}|{path}"))
    }

    fn path_names_another_process(path: &str) -> bool {
        path.strip_prefix("/proc/")
            .filter(|rest| !rest.starts_with("self/"))
            .and_then(|rest| rest.split_once('/'))
            .is_some_and(|(pid, _)| !pid.is_empty())
    }

    fn degraded_carried_file(&self, flags: OFlags, cloexec: bool) -> Option<u32> {
        let handle = self.global.platform.create_shared_memory(PAGE_SIZE).ok()?;
        let token = self.global.platform.shared_memory_token_for(handle)?;
        let raw = self
            .install_shm_file(&token, PAGE_SIZE, flags.bits(), cloexec)
            .ok()?;
        u32::try_from(raw).ok()
    }

    fn path_only_in_own_writable_layer(&self, path: &str) -> bool {
        self.files.borrow().fs.only_in_own_writable_layer(path)
    }

    pub(crate) fn carriable_eventfd_for_raw_fd(&self, raw_fd: usize) -> Option<(u64, u32)> {
        let files = self.files.borrow();
        files
            .run_on_raw_fd(
                raw_fd,
                |_| None,
                |_| None,
                |_| None,
                |fd: &line::fd::TypedFd<super::eventfd::EventfdSubsystem<Platform>>| {
                    let handle = self.global.line.descriptor_table().entry_handle(fd)?;
                    Some(
                        handle.with_entry(|e: &super::eventfd::EventFile<Platform>| {
                            let (count, flags) = e.fork_state();
                            (count, flags.bits())
                        }),
                    )
                },
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
            )
            .ok()
            .flatten()
    }

    pub(crate) fn carriable_pty_slave_for_raw_fd(
        &self,
        raw_fd: usize,
    ) -> Option<(alloc::string::String, u32)> {
        let files = self.files.borrow();
        let id = files
            .run_on_raw_fd(
                raw_fd,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |fd: &line::fd::TypedFd<super::pty::PtySubsystem<Platform>>| {
                    let handle = self.global.line.descriptor_table().entry_handle(fd)?;
                    handle.with_entry(|end: &super::pty::PtyEnd<Platform>| {
                        (!end.is_master()).then(|| end.pty_state(&self.global.shared_pty).id())
                    })
                },
                |_| None,
                |_| None,
                |_| None,
            )
            .ok()
            .flatten()?;
        self.global.shared_pty.exists(id).then(|| {
            (
                alloc::format!("/dev/pts/{id}"),
                (OFlags::RDWR | OFlags::NOCTTY).bits(),
            )
        })
    }

    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    pub(crate) fn carriable_pty_master_for_raw_fd(&self, raw_fd: usize) -> Option<u32> {
        let files = self.files.borrow();
        files
            .run_on_raw_fd(
                raw_fd,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |fd: &line::fd::TypedFd<super::pty::PtySubsystem<Platform>>| {
                    let handle = self.global.line.descriptor_table().entry_handle(fd)?;
                    handle.with_entry(|end: &super::pty::PtyEnd<Platform>| {
                        (end.is_master() && end.shared_id().is_some())
                            .then(|| end.shared_id())
                            .flatten()
                    })
                },
                |_| None,
                |_| None,
                |_| None,
            )
            .ok()
            .flatten()
    }

    pub(crate) fn install_pty_master_at_fd(&self, target_fd: i32, spec: &str) -> Option<()> {
        let (cloexec, id) = spec.split_once('|')?;
        let id: u32 = id.parse().ok()?;
        let master = self.global.pty_master_attach(id)?;
        let flags = if cloexec == "1" {
            OFlags::CLOEXEC
        } else {
            OFlags::empty()
        };
        let raw = i32::try_from(
            self.insert_raw_pty_fd(master, flags, CString::new("/dev/ptmx").ok()?)
                .ok()?,
        )
        .ok()?;
        if raw != target_fd {
            let moved = self
                .sys_dup(
                    raw,
                    Some(target_fd),
                    (cloexec == "1").then_some(OFlags::CLOEXEC),
                )
                .is_ok();
            let _ = self.sys_close(raw);
            return moved.then_some(());
        }
        Some(())
    }

    pub(crate) fn install_eventfd_at_fd(
        &self,
        target_fd: i32,
        count: u64,
        flags: u32,
    ) -> Option<()> {
        let flags = line_common_linux::EfdFlags::from_bits_truncate(flags);
        let eventfd = super::eventfd::EventFile::<Platform>::new(count, flags);
        let typed = self
            .global
            .line
            .descriptor_table_mut()
            .insert::<super::eventfd::EventfdSubsystem<Platform>>(eventfd);
        let files = self.files.borrow();
        let raw = files
            .insert_raw_fd(typed)
            .map_err(|typed| {
                self.global
                    .line
                    .descriptor_table_mut()
                    .remove(&typed)
                    .unwrap();
            })
            .ok()?;
        let raw_i32 = i32::try_from(raw).ok()?;
        if raw_i32 == target_fd {
            return Some(());
        }
        let moved = self.sys_dup(raw_i32, Some(target_fd), None).is_ok();
        let _ = self.sys_close(raw_i32);
        moved.then_some(())
    }

    pub(crate) fn carry_refusal_detail(&self, raw_fd: usize) -> alloc::string::String {
        let (ftype, size, ino, dev, rdev, is_memfd) = {
            let files = self.files.borrow();
            files
                .run_on_raw_fd(
                    raw_fd,
                    |fd| {
                        let s = files.fs.fd_file_status(fd).ok()?;
                        let is_memfd = self
                            .global
                            .line
                            .descriptor_table()
                            .with_metadata(fd, |_: &MemfdMarker| ())
                            .is_ok();
                        Some((
                            alloc::format!("{:?}", s.file_type),
                            s.size,
                            s.node_info.ino,
                            s.node_info.dev,
                            s.node_info.rdev.map_or(0, core::num::NonZero::get),
                            is_memfd,
                        ))
                    },
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                    |_| None,
                )
                .ok()
                .flatten()
                .unwrap_or((
                    alloc::string::String::from("no-status"),
                    0usize,
                    0usize,
                    0usize,
                    0usize,
                    false,
                ))
        };
        let path_known = self.files.borrow().lookup_fd_path(raw_fd).is_some();
        let snapshottable = self.snapshot_carriable_file_for_raw_fd(raw_fd);
        let memfd_state = if is_memfd {
            match self.global.memfds.lock().get(&(dev, ino)) {
                None => "unregistered",
                Some(e) if e.name.is_none() => "registered-but-unnamed",
                Some(_) => "registered-and-named",
            }
        } else {
            "not-a-memfd"
        };
        let stage = match self.snapshot_nameless_file_stage(raw_fd) {
            Ok(_) => "snapshot-ok",
            Err(e) => e,
        };
        alloc::format!(
            "ftype={ftype} size={size} ino={ino} dev={dev} rdev={rdev} \
             path_known={path_known} snapshottable={snapshottable} memfd={memfd_state} stage={stage}"
        )
    }

    pub(crate) fn scm_carry_spec(
        &self,
        raw_fd: usize,
    ) -> Result<Option<alloc::string::String>, &'static str> {
        let mut unix_refusal: Option<&'static str> = None;
        if let Some(spec) = self.carriable_file_spec_for_raw_fd(raw_fd) {
            return Ok(Some(spec));
        }
        if let Some((path, flags)) = self.carriable_pty_slave_for_raw_fd(raw_fd) {
            return Ok(Some(alloc::format!("F|{flags}|0|{path}")));
        }
        if let Some((count, flags)) = self.carriable_eventfd_for_raw_fd(raw_fd) {
            return Ok(Some(alloc::format!("E|{count}|{flags}")));
        }
        if let Some((name, size, flags)) = self.carriable_shm_for_raw_fd(raw_fd) {
            return Ok(Some(alloc::format!("S|{flags}|{size}|{name}")));
        }
        if self.raw_fd_subsystem_name(raw_fd) == "unix-socket" {
            match self.raw_fd_unix_carry(raw_fd, 0, false) {
                Ok((spec, hold)) => match hold {
                    Some(hold @ crate::syscalls::unix::UnixCarryHold::Presence { .. }) => {
                        crate::syscalls::unix::UnixSocket::<Platform, FS>::fork_carry_abandon(
                            &self.global,
                            hold,
                        );
                        unix_refusal = Some("unix-socket(listener; carried presence entry)");
                    }
                    _ => return Ok(Some(alloc::format!("U|{spec}"))),
                },
                Err(reason) => unix_refusal = Some(reason),
            }
        }
        if let Some(spec) = self.raw_fd_inet_carry(raw_fd) {
            return Ok(Some(alloc::format!("N|{spec}")));
        }
        let spec = if raw_fd <= 2 && self.raw_fd_is_plain_stdio_device(raw_fd) {
            let (path, flags) = match raw_fd {
                0 => ("/dev/stdin", OFlags::RDONLY),
                1 => ("/dev/stdout", OFlags::WRONLY),
                _ => ("/dev/stderr", OFlags::WRONLY),
            };
            Some(alloc::format!("F|{}|0|{path}", flags.bits()))
        } else {
            self.snapshot_nameless_file_for_carry(raw_fd)
        };
        match spec {
            Some(spec) => Ok(Some(spec)),
            None => Err(unix_refusal.unwrap_or("fd kind has no cross-process rebuild")),
        }
    }

    pub(crate) fn rebuild_carried_fd(&self, spec: &str, cloexec: bool) -> Result<usize, Errno> {
        const AT_FDCWD: i32 = -100;
        if let Some(carried) = spec.strip_prefix("U|") {
            return self.rebuild_carried_unix(carried, cloexec);
        }
        if let Some(carried) = spec.strip_prefix("N|") {
            return self
                .install_inet_carried(carried, cloexec)
                .and_then(|raw| usize::try_from(raw).ok())
                .ok_or(Errno::EBADF);
        }
        let mut parts = spec.splitn(4, '|');
        let kind = parts.next().ok_or(Errno::EINVAL)?;
        let first: u64 = parts
            .next()
            .and_then(|p| p.parse().ok())
            .ok_or(Errno::EINVAL)?;
        let raw = match kind {
            "F" => {
                let offset: u64 = parts
                    .next()
                    .and_then(|p| p.parse().ok())
                    .ok_or(Errno::EINVAL)?;
                let path = parts.next().ok_or(Errno::EINVAL)?;
                let mut flags =
                    OFlags::from_bits_truncate(u32::try_from(first).map_err(|_| Errno::EINVAL)?)
                        & !(OFlags::CREAT | OFlags::EXCL | OFlags::TRUNC);
                if cloexec {
                    flags |= OFlags::CLOEXEC;
                }
                let tried = self.sys_openat(AT_FDCWD, path, flags, Mode::empty());
                let raw = match tried {
                    Ok(raw) => raw,
                    Err(e)
                        if matches!(e, Errno::ENOENT | Errno::EACCES)
                            && flags.contains(OFlags::DIRECTORY) =>
                    {
                        self.mkdir_chain(path);
                        self.sys_openat(AT_FDCWD, path, flags, Mode::empty())?
                    }
                    Err(e) if matches!(e, Errno::ENOENT | Errno::EACCES) => {
                        let own = path
                            .strip_prefix("/proc/")
                            .filter(|rest| !rest.starts_with("self/"))
                            .and_then(|rest| rest.split_once('/'))
                            .map(|(_, file)| file)
                            .filter(|file| !file.is_empty());
                        let substituted = own.map(|file| alloc::format!("/proc/self/{file}"));
                        let retried = substituted.as_ref().and_then(|p| {
                            self.sys_openat(AT_FDCWD, p.as_str(), flags, Mode::empty())
                                .ok()
                        });
                        match retried.or_else(|| self.degraded_carried_file(flags, cloexec)) {
                            Some(raw) => raw,
                            None => return Err(e),
                        }
                    }
                    Err(e) => return Err(e),
                };
                if offset != 0 {
                    let offset = isize::try_from(offset).map_err(|_| Errno::EINVAL)?;
                    self.sys_lseek(
                        i32::try_from(raw).map_err(|_| Errno::EINVAL)?,
                        offset,
                        line::fs::SeekWhence::RelativeToBeginning,
                    )?;
                }
                raw
            }
            "S" => {
                let size: usize = parts
                    .next()
                    .and_then(|p| p.parse().ok())
                    .ok_or(Errno::EINVAL)?;
                let name = parts.next().ok_or(Errno::EINVAL)?;
                self.install_shm_file(
                    name,
                    size,
                    u32::try_from(first).map_err(|_| Errno::EINVAL)?,
                    cloexec,
                )
                .and_then(|fd| u32::try_from(fd).map_err(|_| Errno::EINVAL))?
            }
            "T" => {
                let size: usize = parts
                    .next()
                    .and_then(|p| p.parse().ok())
                    .ok_or(Errno::EINVAL)?;
                let name = parts.next().ok_or(Errno::EINVAL)?;
                let raw = self.install_shm_file(
                    name,
                    size,
                    u32::try_from(first).map_err(|_| Errno::EINVAL)?,
                    cloexec,
                )?;
                return Ok(raw);
            }
            "E" => {
                let flags: u32 = parts
                    .next()
                    .and_then(|p| p.parse().ok())
                    .ok_or(Errno::EINVAL)?;
                let mut flags = line_common_linux::EfdFlags::from_bits_truncate(flags);
                if cloexec {
                    flags |= line_common_linux::EfdFlags::CLOEXEC;
                }
                self.sys_eventfd2(u32::try_from(first).map_err(|_| Errno::EINVAL)?, flags)?
            }
            _ => return Err(Errno::EINVAL),
        };
        usize::try_from(raw).map_err(|_| Errno::EINVAL)
    }

    fn rebuild_carried_unix(&self, carried: &str, cloexec: bool) -> Result<usize, Errno> {
        let (_sender_cloexec, spec) = carried.split_once('|').ok_or(Errno::EINVAL)?;
        let Some(socket) = crate::syscalls::unix::UnixSocket::from_fork_spec(self, spec) else {
            crate::syscalls::unix::UnixSocket::release_unadopted_carry(&self.global, spec);
            return Err(Errno::EINVAL);
        };
        let typed = self
            .global
            .line
            .descriptor_table_mut()
            .insert::<crate::syscalls::unix::UnixSocketSubsystem<Platform, FS>>(socket);
        let raw = {
            let files = self.files.borrow();
            files.insert_raw_fd(typed).map_err(|typed| {
                let _ = self.global.line.descriptor_table_mut().remove(&typed);
                Errno::EMFILE
            })?
        };
        if cloexec {
            let files = self.files.borrow();
            set_file_descriptor_flags(raw, &self.global, &files, FileDescriptorFlags::FD_CLOEXEC)?;
        }
        Ok(raw)
    }

    pub(crate) fn install_file_at_fd(
        &self,
        target_fd: i32,
        path: &str,
        flags: u32,
        offset: u64,
    ) -> Option<()> {
        const AT_FDCWD: i32 = -100;
        let flags =
            OFlags::from_bits_truncate(flags) & !(OFlags::CREAT | OFlags::EXCL | OFlags::TRUNC);
        let raw = self.sys_openat(AT_FDCWD, path, flags, Mode::empty()).ok()?;
        let raw = i32::try_from(raw).ok()?;
        if raw != target_fd {
            self.sys_dup(raw, Some(target_fd), None).ok()?;
            let _ = self.sys_close(raw);
        }
        if offset != 0 {
            let offset = isize::try_from(offset).ok()?;
            self.sys_lseek(target_fd, offset, line::fs::SeekWhence::RelativeToBeginning)
                .ok()?;
        }
        Some(())
    }

    pub(crate) fn raw_fd_is_plain_stdio_device(&self, raw_fd: usize) -> bool {
        let files = self.files.borrow();
        files
            .run_on_raw_fd(
                raw_fd,
                |fd| {
                    self.global
                        .line
                        .descriptor_table()
                        .with_metadata(fd, |_: &StdioStream| ())
                        .is_ok()
                },
                |_| false,
                |_| false,
                |_| false,
                |_| false,
                |_| false,
                |_| false,
                |_| false,
                |_| false,
                |_| false,
            )
            .unwrap_or(false)
    }

    pub(crate) fn raw_fd_is_cloexec(&self, raw_fd: usize) -> bool {
        let files = self.files.borrow();
        crate::syscalls::file::get_file_descriptor_flags(raw_fd, &self.global, &files)
            .is_ok_and(|f| f.contains(FileDescriptorFlags::FD_CLOEXEC))
    }

    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    pub(crate) fn raw_fd_unix_carry_check(
        &self,
        raw_fd: usize,
    ) -> Option<Result<(), &'static str>> {
        self.files
            .borrow()
            .raw_fd_unix_carry_check(&self.global, raw_fd)
    }

    pub(crate) fn raw_fd_unix_carry(
        &self,
        raw_fd: usize,
        child_pid: i32,
        for_spawn: bool,
    ) -> Result<
        (
            alloc::string::String,
            Option<crate::syscalls::unix::UnixCarryHold>,
        ),
        &'static str,
    > {
        let cloexec = self.raw_fd_is_cloexec(raw_fd);
        let (spec, hold) = self.files.borrow().raw_fd_unix_carry(
            &self.global,
            raw_fd,
            self.peer_cred(),
            child_pid,
            for_spawn,
        )?;
        Ok((alloc::format!("{}|{spec}", u8::from(cloexec)), hold))
    }

    pub(crate) fn install_unix_at_fd(&self, target_fd: i32, spec: &str) -> Option<()> {
        let (cloexec, spec) = spec.split_once('|')?;
        let socket = crate::syscalls::unix::UnixSocket::from_fork_spec(self, spec)?;
        let typed = self
            .global
            .line
            .descriptor_table_mut()
            .insert::<crate::syscalls::unix::UnixSocketSubsystem<Platform, FS>>(socket);
        let files = self.files.borrow();
        let raw = files
            .insert_raw_fd(typed)
            .map_err(|typed| {
                let _ = self.global.line.descriptor_table_mut().remove(&typed);
            })
            .ok()?;
        drop(files);
        let raw = i32::try_from(raw).ok()?;
        let flags = (cloexec == "1").then_some(OFlags::CLOEXEC);
        if raw != target_fd {
            let moved = self.sys_dup(raw, Some(target_fd), flags).is_ok();
            let _ = self.sys_close(raw);
            return moved.then_some(());
        }
        if flags.is_some() {
            let files = self.files.borrow();
            let desc = usize::try_from(target_fd).ok()?;
            set_file_descriptor_flags(desc, &self.global, &files, FileDescriptorFlags::FD_CLOEXEC)
                .ok()?;
        }
        Some(())
    }

    pub(crate) fn raw_fd_inet_carry(&self, raw_fd: usize) -> Option<alloc::string::String> {
        let cloexec = self.raw_fd_is_cloexec(raw_fd);
        let spec = self
            .files
            .borrow()
            .raw_fd_inet_carry(&self.global, raw_fd)?;
        Some(alloc::format!("{}|{spec}", u8::from(cloexec)))
    }

    pub(crate) fn install_inet_carried(&self, spec: &str, cloexec: bool) -> Option<i32> {
        use line_common_linux::{SockFlags, SockType};
        let mut parts = spec.split('|');
        let (Some(_carried_cloexec), Some(v6_flag), Some(nonblock_flag), Some(net_spec)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            line_util_log::warn!(
                spec:% = spec;
                "carry: malformed inet carry spec; this fd is left missing (EBADF)"
            );
            return None;
        };
        let (v6, nonblock) = (v6_flag == "1", nonblock_flag == "1");
        let sock_type = match net_spec.as_bytes().first() {
            Some(b'T' | b'L') => SockType::Stream,
            Some(b'U' | b'u') => SockType::Datagram,
            _ => {
                line_util_log::warn!(
                    spec:% = spec;
                    "carry: inet carry spec names no known socket; this fd is left missing (EBADF)"
                );
                return None;
            }
        };
        let mut flags = SockFlags::empty();
        flags.set(SockFlags::NONBLOCK, nonblock);
        flags.set(SockFlags::CLOEXEC, cloexec);
        let Some(socket) = self.global.net_lock().fork_adopt(net_spec) else {
            line_util_log::warn!(
                spec:% = net_spec;
                "carry: a carried inet socket could not be re-adopted here; this fd is left missing (EBADF)"
            );
            return None;
        };
        let proxy = self.global.initialize_socket(&socket, sock_type, flags);
        if let line::net::socket_channel::NetworkProxy::Datagram(channel) = proxy.as_ref() {
            let mut fields = net_spec.split(',');
            let kind = fields.next();
            let _lip = fields.next();
            let lport = fields.next().and_then(|p| u16::from_str_radix(p, 16).ok());
            let _rip = fields.next();
            let rport = fields.next().and_then(|p| u16::from_str_radix(p, 16).ok());
            if matches!(kind, Some("U")) {
                if let Some(lport) = lport {
                    let _ = channel.set_local_port(lport);
                }
                if rport.is_some_and(|p| p != 0) {
                    proxy.set_state(line::net::socket_channel::SocketState::Connected);
                }
            }
        }
        if v6 {
            let mut dt = self.global.line.descriptor_table_mut();
            let _ = dt.with_metadata_mut(&socket, |o: &mut super::net::SocketOptions| {
                o.is_v6 = true;
            });
        }
        let files = self.files.borrow();
        let raw = files
            .insert_raw_fd(socket)
            .map_err(|typed| {
                let _ = self.global.line.descriptor_table_mut().remove(&typed);
            })
            .ok()?;
        drop(files);
        let raw = i32::try_from(raw).ok()?;
        if cloexec {
            let files = self.files.borrow();
            let desc = usize::try_from(raw).ok()?;
            set_file_descriptor_flags(desc, &self.global, &files, FileDescriptorFlags::FD_CLOEXEC)
                .ok()?;
        }
        Some(raw)
    }

    pub(crate) fn install_inet_at_fd(&self, target_fd: i32, spec: &str) -> Option<()> {
        let cloexec = spec.split_once('|').is_some_and(|(c, _)| c == "1");
        let raw = self.install_inet_carried(spec, cloexec)?;
        if raw != target_fd {
            let moved = self
                .sys_dup(raw, Some(target_fd), cloexec.then_some(OFlags::CLOEXEC))
                .is_ok();
            let _ = self.sys_close(raw);
            return moved.then_some(());
        }
        Some(())
    }

    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    pub(crate) fn raw_fd_epoll_carry(&self, raw_fd: usize) -> Option<alloc::string::String> {
        let files = self.files.borrow();
        let epoll_fd = files
            .raw_descriptor_store
            .read()
            .fd_from_raw_integer::<super::epoll::EpollSubsystem<Platform, FS>>(raw_fd)
            .ok()?;
        let handle = self
            .global
            .line
            .descriptor_table()
            .entry_handle(&epoll_fd)?;
        let spec = handle.with_entry(super::epoll::EpollFile::fork_carry_spec);
        drop(files);
        Some(alloc::format!(
            "{}|{spec}",
            u8::from(self.raw_fd_is_cloexec(raw_fd))
        ))
    }

    pub(crate) fn install_epoll_at_fd(&self, target_fd: i32, spec: &str) -> Option<()> {
        let (cloexec, interests) = spec.split_once('|')?;
        let cloexec = cloexec == "1";
        let flags = if cloexec {
            line_common_linux::EpollCreateFlags::EPOLL_CLOEXEC
        } else {
            line_common_linux::EpollCreateFlags::empty()
        };
        let raw = i32::try_from(self.sys_epoll_create(flags).ok()?).ok()?;
        let epfd = if raw == target_fd {
            raw
        } else {
            let moved = self
                .sys_dup(raw, Some(target_fd), cloexec.then_some(OFlags::CLOEXEC))
                .is_ok();
            let _ = self.sys_close(raw);
            if !moved {
                return None;
            }
            target_fd
        };
        let epfd_u32 = u32::try_from(epfd).ok()?;
        let files = self.files.borrow();
        let epoll_fd = files
            .raw_descriptor_store
            .read()
            .fd_from_raw_integer::<super::epoll::EpollSubsystem<Platform, FS>>(epfd_u32 as usize)
            .ok()?;
        let handle = self
            .global
            .line
            .descriptor_table()
            .entry_handle(&epoll_fd)?;
        let mut restored = 0usize;
        let mut lost = 0usize;
        for item in interests.split(',').filter(|s| !s.is_empty()) {
            let mut parts = item.split(':');
            let parsed = parts
                .next()
                .and_then(|f| f.parse::<u32>().ok())
                .zip(parts.next().and_then(|e| e.parse::<u32>().ok()))
                .zip(parts.next().and_then(|d| d.parse::<u64>().ok()));
            let Some(((fd, events), data)) = parsed else {
                lost += 1;
                continue;
            };
            if fd == epfd_u32 {
                lost += 1;
                continue;
            }
            let Ok(target) = super::epoll::EpollDescriptor::try_from(&files, fd as usize) else {
                lost += 1;
                line_util_log::debug!(
                    epfd:% = epfd, target_fd:% = fd;
                    "fork child: a carried epoll interest names an fd that did not survive the fork; it is left unregistered"
                );
                continue;
            };
            let event = line_common_linux::EpollEvent { events, data };
            match handle.with_entry(|entry| {
                entry.add_interest(&self.global, fd, &target, event, self.pid.get())
            }) {
                Ok(()) => restored += 1,
                Err(errno) => {
                    lost += 1;
                    line_util_log::debug!(
                        epfd:% = epfd, target_fd:% = fd, errno:? = errno;
                        "fork child: a carried epoll interest could not be re-registered here"
                    );
                }
            }
        }
        line_util_log::debug!(
            epfd:% = epfd, restored:% = restored, lost:% = lost;
            "fork child: rebuilt a carried epoll set"
        );
        Some(())
    }

    pub(crate) fn raw_fd_subsystem_name(&self, raw_fd: usize) -> &'static str {
        let files = self.files.borrow();
        files
            .run_on_raw_fd(
                raw_fd,
                |_| "file",
                |_| "socket",
                |_| "pipe",
                |_| "eventfd",
                |_| "epoll",
                |_| "unix-socket",
                |_| "pty",
                |_| "signalfd",
                |_| "timerfd",
                |_| "netlink",
            )
            .unwrap_or("unknown")
    }

    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    pub(crate) fn detached_pipe_end_for_raw_fd(
        &self,
        raw_fd: usize,
    ) -> Option<(
        line::pipes::DetachedPipeEnd<Platform>,
        line::pipes::HalfPipeType,
    )> {
        let files = self.files.borrow();
        files
            .run_on_raw_fd(
                raw_fd,
                |_| None,
                |_| None,
                |pipe_fd| {
                    let half = self.global.pipes().half_pipe_type(pipe_fd).ok()?;
                    let end = self.global.pipes().detach_end(pipe_fd).ok()?;
                    Some((end, half))
                },
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
                |_| None,
            )
            .ok()
            .flatten()
    }

    pub fn sys_dup(
        &self,
        oldfd: i32,
        newfd: Option<i32>,
        flags: Option<OFlags>,
    ) -> Result<u32, Errno> {
        self.check_raw_fd_exists(oldfd)?;
        let oldfd = u32::try_from(oldfd).map_err(|_| Errno::EBADF)?;
        let oldfd_usize = usize::try_from(oldfd).or(Err(Errno::EBADF))?;
        if let Some(newfd) = newfd {
            let Ok(newfd) = u32::try_from(newfd) else {
                return Err(Errno::EBADF);
            };
            if oldfd == newfd {
                return if flags.is_some() {
                    Err(Errno::EINVAL)
                } else {
                    Ok(oldfd)
                };
            }
            let newfd_usize = usize::try_from(newfd).or(Err(Errno::EBADF))?;
            self.do_dup_inner(
                oldfd_usize,
                flags.unwrap_or(OFlags::empty()),
                DupFdRequest::Exact(newfd_usize),
            )
        } else {
            self.do_dup(oldfd_usize, flags.unwrap_or(OFlags::empty()))
        }
        .map_err(|e| match e {
            DupFdError::BadFd | DupFdError::TargetFdExceedsLimit => Errno::EBADF,
            DupFdError::TooManyFiles => Errno::EMFILE,
        })
        .map(|new_fd| {
            let files = self.files.borrow();
            if let Some(path) = files.lookup_fd_path(oldfd_usize) {
                files.record_fd_path(new_fd, path);
            }
            u32::try_from(new_fd).unwrap()
        })
    }
}

#[derive(Clone, Copy)]
enum DupFdRequest {
    LowestAvailable,
    LowestAtOrAbove(usize),
    Exact(usize),
}

#[derive(Error, Debug)]
enum DupFdError {
    #[error("Bad file descriptor")]
    BadFd,
    #[error("Too many open files")]
    TooManyFiles,
    #[error("Target fd exceeds process limit")]
    TargetFdExceedsLimit,
}

#[derive(Clone, Copy, Debug, Default)]
struct Diroff(usize);

const DIRENT_STRUCT_BYTES_WITHOUT_NAME: usize =
    core::mem::offset_of!(line_common_linux::LinuxDirent64, __name);

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    pub(crate) fn sys_getdirent64(
        &self,
        fd: i32,
        dirp: UserPtrMut<u8>,
        count: usize,
    ) -> Result<usize, Errno> {
        let Ok(fd) = u32::try_from(fd).and_then(usize::try_from) else {
            return Err(Errno::EBADF);
        };
        let listed_directory = self
            .files
            .borrow()
            .lookup_fd_path(fd)
            .and_then(|path| path.into_string().ok());
        if let Some(directory) = listed_directory {
            self.refresh_proc_fd_snapshot(&directory);
            self.refresh_spilled_directory(&directory);
        }
        let files = self.files.borrow();
        files.run_on_raw_fd(
            fd,
            |file| {
                let dir_off: Diroff = self
                    .global
                    .line
                    .descriptor_table()
                    .with_metadata(file, |off: &Diroff| *off)
                    .unwrap_or_default();
                let mut dir_off = dir_off.0;
                let mut nbytes = 0;

                let mut entries = files.fs.read_dir(file)?;
                entries.sort_by(|a, b| a.name.cmp(&b.name));

                for entry in entries.iter().skip(dir_off) {
                    let len = (DIRENT_STRUCT_BYTES_WITHOUT_NAME + entry.name.len() + 1)
                        .next_multiple_of(align_of::<line_common_linux::LinuxDirent64>());
                    if nbytes + len > count {
                        if nbytes == 0 {
                            return Err(Errno::EINVAL);
                        }
                        break;
                    }
                    let dirent64 = line_common_linux::LinuxDirent64 {
                        ino: entry.ino_info.as_ref().map_or(0, |node_info| node_info.ino) as u64,
                        off: dir_off as u64,
                        len: len.trunc(),
                        typ: line_common_linux::DirentType::from(entry.file_type.clone()) as u8,
                        __name: [0; 0],
                    };
                    let hdr_ptr = UserPtrMut::from_usize(dirp.as_usize() + nbytes);
                    hdr_ptr
                        .write_at_offset::<Platform>(0, dirent64)
                        .ok_or(Errno::EFAULT)?;
                    let name_ptr = UserPtrMut::from_usize(
                        hdr_ptr.as_usize() + DIRENT_STRUCT_BYTES_WITHOUT_NAME,
                    );
                    name_ptr
                        .write_slice_at_offset::<Platform>(0, entry.name.as_bytes())
                        .ok_or(Errno::EFAULT)?;
                    let zeros_len = len - (DIRENT_STRUCT_BYTES_WITHOUT_NAME + entry.name.len());
                    name_ptr
                        .write_slice_at_offset::<Platform>(
                            isize::try_from(entry.name.len()).unwrap(),
                            &vec![0; zeros_len],
                        )
                        .ok_or(Errno::EFAULT)?;
                    nbytes += len;
                    dir_off += 1;
                }
                let _old = self
                    .global
                    .line
                    .descriptor_table_mut()
                    .set_fd_metadata(file, Diroff(dir_off));
                Ok(nbytes)
            },
            |_fd| Err(Errno::ENOTDIR),
            |_fd| Err(Errno::ENOTDIR),
            |_fd| Err(Errno::ENOTDIR),
            |_fd| Err(Errno::ENOTDIR),
            |_fd| Err(Errno::ENOTDIR),
            |_fd| Err(Errno::ENOTDIR),
            |_fd| Err(Errno::ENOTDIR),
            |_fd| Err(Errno::ENOTDIR),
            |_fd| Err(Errno::ENOTDIR),
        )?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use core::cell::Cell;
    use line::fs::Mode;

    extern crate std;

    #[test]
    fn write_to_iovec_returns_partial_after_later_error() {
        let first = b"first";
        let second = b"second";
        let iovs = [
            IoWriteVec {
                iov_base: UserPtr::from_usize(first.as_ptr().expose_provenance()),
                iov_len: first.len(),
            },
            IoWriteVec {
                iov_base: UserPtr::from_usize(second.as_ptr().expose_provenance()),
                iov_len: second.len(),
            },
        ];
        let calls = Cell::new(0);

        let result =
            write_to_iovec::<_, crate::syscalls::tests::TestPlatform>(&iovs, |buf, total| {
                let call = calls.get();
                calls.set(call + 1);
                if call == 0 {
                    assert_eq!(buf, first);
                    assert_eq!(total, 0);
                    Ok(buf.len())
                } else {
                    assert_eq!(buf, second);
                    assert_eq!(total, first.len());
                    Err(Errno::EPIPE)
                }
            });

        assert_eq!(result, Ok(first.len()));
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn read_from_iovec_breaks_on_eof() {
        let mut first = [0u8; 4];
        let mut second = [0u8; 4];
        let iovs = [
            IoReadVec {
                iov_base: UserPtrMut::from_usize(first.as_mut_ptr().expose_provenance()),
                iov_len: first.len(),
            },
            IoReadVec {
                iov_base: UserPtrMut::from_usize(second.as_mut_ptr().expose_provenance()),
                iov_len: second.len(),
            },
        ];
        let mut kernel_buffer = [0u8; 8];
        let calls = Cell::new(0);

        let result = read_from_iovec::<_, crate::syscalls::tests::TestPlatform>(
            &iovs,
            &mut kernel_buffer,
            |buf, total| {
                let call = calls.get();
                calls.set(call + 1);
                if call == 0 {
                    assert_eq!(total, 0);
                    buf.fill(b'a');
                    Ok(buf.len())
                } else {
                    assert_eq!(total, 4);
                    Ok(0)
                }
            },
        );

        assert_eq!(result, Ok(4));
        assert_eq!(calls.get(), 2);
        assert_eq!(&first, b"aaaa");
        assert_eq!(&second, &[0u8; 4]);
    }

    #[test]
    fn read_from_iovec_chunks_iov_larger_than_kernel_buffer() {
        let mut dest = [0u8; 12];
        let iovs = [IoReadVec {
            iov_base: UserPtrMut::from_usize(dest.as_mut_ptr().expose_provenance()),
            iov_len: dest.len(),
        }];
        let mut kernel_buffer = [0u8; 4];
        let calls = Cell::new(0);

        let result = read_from_iovec::<_, crate::syscalls::tests::TestPlatform>(
            &iovs,
            &mut kernel_buffer,
            |buf, total| {
                assert_eq!(buf.len(), 4);
                assert_eq!(total, calls.get() * 4);
                let marker = b'a' + u8::try_from(calls.get()).unwrap();
                buf.fill(marker);
                calls.set(calls.get() + 1);
                Ok(buf.len())
            },
        );

        assert_eq!(result, Ok(12));
        assert_eq!(calls.get(), 3);
        assert_eq!(&dest, b"aaaabbbbcccc");
    }

    #[test]
    fn read_from_iovec_returns_partial_after_later_error() {
        let mut first = [0u8; 4];
        let mut second = [0u8; 4];
        let iovs = [
            IoReadVec {
                iov_base: UserPtrMut::from_usize(first.as_mut_ptr().expose_provenance()),
                iov_len: first.len(),
            },
            IoReadVec {
                iov_base: UserPtrMut::from_usize(second.as_mut_ptr().expose_provenance()),
                iov_len: second.len(),
            },
        ];
        let mut kernel_buffer = [0u8; 4];
        let calls = Cell::new(0);

        let result = read_from_iovec::<_, crate::syscalls::tests::TestPlatform>(
            &iovs,
            &mut kernel_buffer,
            |buf, total| {
                let call = calls.get();
                calls.set(call + 1);
                if call == 0 {
                    assert_eq!(total, 0);
                    buf.fill(b'x');
                    Ok(buf.len())
                } else {
                    assert_eq!(total, 4);
                    Err(Errno::EIO)
                }
            },
        );

        assert_eq!(result, Ok(4));
        assert_eq!(calls.get(), 2);
        assert_eq!(&first, b"xxxx");
    }

    #[test]
    fn fspath_new() {
        let fp = FsPath::new(
            line_common_linux::AT_FDCWD,
            "/usr/bin",
            || panic!("get_cwd should not be called for absolute paths"),
            "/",
        )
        .unwrap();
        assert!(matches!(fp, FsPath::Absolute { path } if path.to_str().unwrap() == "/usr/bin"));

        let fp = FsPath::new(
            line_common_linux::AT_FDCWD,
            "foo/bar",
            || String::from("/home/"),
            "/",
        )
        .unwrap();
        assert!(
            matches!(fp, FsPath::Absolute { path } if path.to_str().unwrap() == "/home/foo/bar")
        );

        let fp = FsPath::new(
            line_common_linux::AT_FDCWD,
            "",
            || panic!("get_cwd should not be called for empty Cwd path"),
            "/",
        )
        .unwrap();
        assert!(matches!(fp, FsPath::Cwd));

        let fp = FsPath::new(5, "", || panic!("should not be called"), "/").unwrap();
        assert!(matches!(fp, FsPath::Fd(5)));

        let err = FsPath::new(-1, "file.txt", || panic!("should not be called"), "/").unwrap_err();
        assert_eq!(err, Errno::EBADF);

        let long_path = "a".repeat(PATH_MAX + 1);
        let err = FsPath::new(
            line_common_linux::AT_FDCWD,
            long_path.as_str(),
            || String::from("/"),
            "/",
        )
        .unwrap_err();
        assert_eq!(err, Errno::ENAMETOOLONG);
    }

    #[test]
    fn getcwd_and_chdir() {
        let task = crate::syscalls::tests::init_platform(None);

        let mut buf = [0u8; 256];
        let len = task.sys_getcwd(&mut buf).unwrap();
        let cwd = core::str::from_utf8(&buf[..len - 1]).unwrap();
        assert_eq!(cwd, "/");

        task.sys_mkdirat(line_common_linux::AT_FDCWD, "/test_chdir_dir", 0o777)
            .unwrap();
        task.sys_chdir("/test_chdir_dir").unwrap();
        let len = task.sys_getcwd(&mut buf).unwrap();
        let cwd = core::str::from_utf8(&buf[..len - 1]).unwrap();
        assert_eq!(cwd, "/test_chdir_dir");

        assert_eq!(
            task.sys_chdir("/does_not_exist").unwrap_err(),
            Errno::ENOENT
        );

        let fd = task
            .sys_open(
                "/test_chdir_file",
                line::fs::OFlags::CREAT | line::fs::OFlags::WRONLY,
                Mode::RUSR | Mode::WUSR,
            )
            .unwrap();
        let _ = task.sys_close(i32::try_from(fd).unwrap());
        assert_eq!(
            task.sys_chdir("/test_chdir_file").unwrap_err(),
            Errno::ENOTDIR
        );

        let mut tiny = [0u8; 1];
        assert_eq!(task.sys_getcwd(&mut tiny).unwrap_err(), Errno::ERANGE);
    }

    #[test]
    fn chdir_relative_path() {
        let task = crate::syscalls::tests::init_platform(None);

        task.sys_mkdirat(line_common_linux::AT_FDCWD, "/rel_parent", 0o777)
            .unwrap();
        task.sys_mkdirat(line_common_linux::AT_FDCWD, "/rel_parent/rel_child", 0o777)
            .unwrap();

        task.sys_chdir("/rel_parent").unwrap();
        task.sys_chdir("rel_child").unwrap();

        let mut buf = [0u8; 256];
        let len = task.sys_getcwd(&mut buf).unwrap();
        let cwd = core::str::from_utf8(&buf[..len - 1]).unwrap();
        assert_eq!(cwd, "/rel_parent/rel_child");

        task.sys_chdir("..").unwrap();
        let len = task.sys_getcwd(&mut buf).unwrap();
        let cwd = core::str::from_utf8(&buf[..len - 1]).unwrap();
        assert_eq!(cwd, "/rel_parent");
    }

    #[test]
    fn mknodat_regular_file_does_not_consume_fd_limit() {
        use line_common_linux::{Rlimit, RlimitResource};

        let task = crate::syscalls::tests::init_platform(None);
        let old_limit = task.do_prlimit(RlimitResource::NOFILE, None).unwrap();
        task.do_prlimit(
            RlimitResource::NOFILE,
            Some(Rlimit {
                rlim_cur: 3,
                rlim_max: old_limit.rlim_max,
            }),
        )
        .unwrap();
        let path = "/mknodat_at_fd_limit";

        let result = task.sys_mknodat(
            line_common_linux::AT_FDCWD,
            path,
            InodeType::File as u32 | (Mode::RUSR | Mode::WUSR).bits(),
            0,
        );

        assert!(
            task.sys_stat(path).is_ok(),
            "mknodat created the file before returning {result:?}"
        );
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn linkat_creates_a_genuinely_shared_hard_link() {
        let task = crate::syscalls::tests::init_platform(None);

        let fd = task
            .sys_open(
                "/original",
                OFlags::CREAT | OFlags::WRONLY,
                Mode::RUSR | Mode::WUSR,
            )
            .unwrap();
        let fd = i32::try_from(fd).unwrap();
        task.sys_write(fd, b"hello", None).unwrap();
        task.sys_close(fd).unwrap();

        task.sys_linkat(
            line_common_linux::AT_FDCWD,
            "/original",
            line_common_linux::AT_FDCWD,
            "/linked",
            AtFlags::empty(),
        )
        .unwrap();

        let orig_ino = task.sys_stat("/original").unwrap().st_ino;
        let linked_ino = task.sys_stat("/linked").unwrap().st_ino;
        assert_eq!(orig_ino, linked_ino);

        let fd = task
            .sys_open("/linked", OFlags::WRONLY, Mode::empty())
            .unwrap();
        let fd = i32::try_from(fd).unwrap();
        task.sys_write(fd, b"world", None).unwrap();
        task.sys_close(fd).unwrap();

        let fd = task
            .sys_open("/original", OFlags::RDONLY, Mode::empty())
            .unwrap();
        let fd = i32::try_from(fd).unwrap();
        let mut buf = [0u8; 5];
        assert_eq!(task.sys_read(fd, &mut buf, None).unwrap(), 5);
        task.sys_close(fd).unwrap();
        assert_eq!(&buf, b"world");

        task.sys_unlinkat(line_common_linux::AT_FDCWD, "/original", AtFlags::empty())
            .unwrap();
        assert_eq!(task.sys_stat("/original").unwrap_err(), Errno::ENOENT);

        let fd = task
            .sys_open("/linked", OFlags::RDONLY, Mode::empty())
            .unwrap();
        let fd = i32::try_from(fd).unwrap();
        let mut buf = [0u8; 5];
        assert_eq!(task.sys_read(fd, &mut buf, None).unwrap(), 5);
        task.sys_close(fd).unwrap();
        assert_eq!(&buf, b"world");
    }

    #[test]
    fn o_path_fd_permits_stat_and_dirfd_use_but_rejects_read_write() {
        let task = crate::syscalls::tests::init_platform(None);

        let fd = task
            .sys_open(
                "/target",
                OFlags::CREAT | OFlags::WRONLY,
                Mode::RUSR | Mode::WUSR,
            )
            .unwrap();
        let fd = i32::try_from(fd).unwrap();
        task.sys_write(fd, b"hello", None).unwrap();
        task.sys_close(fd).unwrap();

        let path_fd = task
            .sys_open("/target", OFlags::PATH, Mode::empty())
            .unwrap();
        let path_fd = i32::try_from(path_fd).unwrap();

        let stat = task.sys_fstat(path_fd).unwrap();
        let st_size = stat.st_size;
        assert_eq!(st_size, 5);

        let mut buf = [0u8; 5];
        assert_eq!(
            task.sys_read(path_fd, &mut buf, None).unwrap_err(),
            Errno::EBADF
        );
        assert_eq!(
            task.sys_write(path_fd, b"world", None).unwrap_err(),
            Errno::EBADF
        );
        assert_eq!(
            task.sys_lseek(path_fd, 0, SeekWhence::RelativeToBeginning)
                .unwrap_err(),
            Errno::EBADF
        );
        assert_eq!(task.sys_ftruncate(path_fd, 0).unwrap_err(), Errno::EBADF);

        task.sys_close(path_fd).unwrap();

        let fd = task
            .sys_open("/target", OFlags::RDONLY, Mode::empty())
            .unwrap();
        let fd = i32::try_from(fd).unwrap();
        let mut buf = [0u8; 5];
        assert_eq!(task.sys_read(fd, &mut buf, None).unwrap(), 5);
        assert_eq!(&buf, b"hello");
    }

    #[test]
    fn linkat_rejects_directories_and_existing_destinations() {
        let task = crate::syscalls::tests::init_platform(None);

        task.sys_mkdirat(line_common_linux::AT_FDCWD, "/a_dir", 0o755)
            .unwrap();
        assert_eq!(
            task.sys_linkat(
                line_common_linux::AT_FDCWD,
                "/a_dir",
                line_common_linux::AT_FDCWD,
                "/a_dir_link",
                AtFlags::empty(),
            )
            .unwrap_err(),
            Errno::EPERM
        );

        let fd = task
            .sys_open(
                "/existing_a",
                OFlags::CREAT | OFlags::WRONLY,
                Mode::RUSR | Mode::WUSR,
            )
            .unwrap();
        task.sys_close(i32::try_from(fd).unwrap()).unwrap();
        let fd = task
            .sys_open(
                "/existing_b",
                OFlags::CREAT | OFlags::WRONLY,
                Mode::RUSR | Mode::WUSR,
            )
            .unwrap();
        task.sys_close(i32::try_from(fd).unwrap()).unwrap();

        assert_eq!(
            task.sys_linkat(
                line_common_linux::AT_FDCWD,
                "/existing_a",
                line_common_linux::AT_FDCWD,
                "/existing_b",
                AtFlags::empty(),
            )
            .unwrap_err(),
            Errno::EEXIST
        );

        assert_eq!(
            task.sys_linkat(
                line_common_linux::AT_FDCWD,
                "/does_not_exist",
                line_common_linux::AT_FDCWD,
                "/new_link",
                AtFlags::empty(),
            )
            .unwrap_err(),
            Errno::ENOENT
        );
    }

    #[test]
    fn empty_pathnames_return_enoent() {
        let task = crate::syscalls::tests::init_platform(None);

        assert_eq!(
            task.sys_open("", OFlags::RDONLY, Mode::empty())
                .unwrap_err(),
            Errno::ENOENT
        );
        assert_eq!(
            task.sys_open("", OFlags::CREAT | OFlags::WRONLY, Mode::RWXU)
                .unwrap_err(),
            Errno::ENOENT
        );
        assert_eq!(task.sys_stat("").unwrap_err(), Errno::ENOENT);
        assert_eq!(
            task.sys_unlinkat(line_common_linux::AT_FDCWD, "", AtFlags::empty())
                .unwrap_err(),
            Errno::ENOENT
        );
        assert_eq!(
            task.sys_mkdirat(line_common_linux::AT_FDCWD, "", 0o755)
                .unwrap_err(),
            Errno::ENOENT
        );
        assert_eq!(
            task.sys_mknodat(
                line_common_linux::AT_FDCWD,
                "",
                InodeType::File as u32 | Mode::RWXU.bits(),
                0,
            )
            .unwrap_err(),
            Errno::ENOENT
        );
        let mut buffer = [0u8; 16];
        assert_eq!(
            task.sys_readlinkat(line_common_linux::AT_FDCWD, "", &mut buffer)
                .unwrap_err(),
            Errno::ENOENT
        );
    }

    #[test]
    fn all_path_syscalls_respect_chdir() {
        use line_common_linux::{AccessFlags, AtFlags};

        let task = crate::syscalls::tests::init_platform(None);

        task.sys_mkdirat(line_common_linux::AT_FDCWD, "/cwd_test", 0o777)
            .unwrap();
        task.sys_chdir("/cwd_test").unwrap();

        let fd = task
            .sys_open(
                "file.txt",
                line::fs::OFlags::CREAT | line::fs::OFlags::WRONLY,
                Mode::RUSR | Mode::WUSR,
            )
            .unwrap();
        task.sys_close(i32::try_from(fd).unwrap()).unwrap();

        task.sys_stat("file.txt").unwrap();

        task.sys_lstat("file.txt").unwrap();

        task.sys_faccessat(
            line_common_linux::AT_FDCWD,
            "file.txt",
            AccessFlags::F_OK,
            AtFlags::empty(),
        )
        .unwrap();

        task.sys_mkdirat(line_common_linux::AT_FDCWD, "subdir", 0o777)
            .unwrap();
        task.sys_stat("/cwd_test/subdir").unwrap();

        let fd = task
            .sys_openat(
                line_common_linux::AT_FDCWD,
                "subdir/inner.txt",
                line::fs::OFlags::CREAT | line::fs::OFlags::WRONLY,
                Mode::RUSR | Mode::WUSR,
            )
            .unwrap();
        task.sys_close(i32::try_from(fd).unwrap()).unwrap();

        task.sys_newfstatat(
            line_common_linux::AT_FDCWD,
            "subdir/inner.txt",
            AtFlags::empty(),
        )
        .unwrap();

        task.sys_unlinkat(
            line_common_linux::AT_FDCWD,
            "subdir/inner.txt",
            AtFlags::empty(),
        )
        .unwrap();
        assert_eq!(
            task.sys_stat("/cwd_test/subdir/inner.txt").unwrap_err(),
            Errno::ENOENT
        );

        task.sys_unlinkat(line_common_linux::AT_FDCWD, "subdir", AtFlags::AT_REMOVEDIR)
            .unwrap();
        assert_eq!(
            task.sys_stat("/cwd_test/subdir").unwrap_err(),
            Errno::ENOENT
        );
    }

    #[test]
    fn lstat_on_a_real_symlink_returns_symlink_metadata_not_target_metadata() {
        let task = crate::syscalls::tests::init_platform(None);

        let target = task
            .sys_readlink("/sys/class/drm/card0/subsystem", &mut [0u8; 64])
            .is_ok();
        assert!(target, "test harness invariant: the symlink must exist");

        let lstat = task.sys_lstat("/sys/class/drm/card0/subsystem").unwrap();
        assert_eq!(
            lstat.st_mode & line_common_linux::InodeType::SymLink as u32,
            line_common_linux::InodeType::SymLink as u32,
            "lstat on a symlink must report S_IFLNK, not the target's file type"
        );

        let stat = task.sys_stat("/sys/class/drm/card0/subsystem").unwrap();
        assert_eq!(
            stat.st_mode & line_common_linux::InodeType::Dir as u32,
            line_common_linux::InodeType::Dir as u32,
            "stat (follow) on the same path must still resolve to the target directory"
        );
    }

    #[test]
    fn lstat_on_dangling_symlink_succeeds_but_stat_returns_enoent() {
        let task = crate::syscalls::tests::init_platform(None);

        task.sys_symlinkat("/does/not/exist", line_common_linux::AT_FDCWD, "/dangling")
            .unwrap();

        let lstat = task.sys_lstat("/dangling").unwrap();
        assert_eq!(
            lstat.st_mode & line_common_linux::InodeType::SymLink as u32,
            line_common_linux::InodeType::SymLink as u32
        );

        assert_eq!(task.sys_stat("/dangling").unwrap_err(), Errno::ENOENT);
    }

    #[test]
    fn tcsetsw_and_tcsetsf_round_trip_through_tcgets() {
        let task = crate::syscalls::tests::init_platform(None);
        let files = task.files.borrow();
        let raw_fd_lookup = files.raw_descriptor_store.read().fd_from_raw_integer(0);
        assert!(
            raw_fd_lookup.is_ok(),
            "test harness invariant: fd 0 must be the stdio-initialized stdin fd"
        );
        let Ok(stdin_fd) = raw_fd_lookup else {
            return;
        };

        let mut got = line_common_linux::Termios {
            c_iflag: 0xFFFF_FFFF,
            c_oflag: 0xFFFF_FFFF,
            c_cflag: 0xFFFF_FFFF,
            c_lflag: 0xFFFF_FFFF,
            c_line: 0xFF,
            c_cc: [0xFF; 19],
        };
        let got_ptr = UserPtrMut::from_usize((&raw mut got).expose_provenance());
        assert_eq!(
            task.stdio_ioctl(&stdin_fd, &IoctlArg::TCGETS(got_ptr)),
            Ok(0)
        );
        assert_eq!(got.c_lflag, 0);

        let mut raw_termios = line_common_linux::Termios {
            c_iflag: 0,
            c_oflag: 0,
            c_cflag: 0,
            c_lflag: 0x1234,
            c_line: 0,
            c_cc: [0; 19],
        };
        let set_ptr = UserPtr::from_usize((&raw mut raw_termios).expose_provenance());
        assert_eq!(
            task.stdio_ioctl(&stdin_fd, &IoctlArg::TCSETSF(set_ptr)),
            Ok(0)
        );

        let mut after_flush = line_common_linux::Termios {
            c_iflag: 0,
            c_oflag: 0,
            c_cflag: 0,
            c_lflag: 0,
            c_line: 0,
            c_cc: [0; 19],
        };
        let after_flush_ptr = UserPtrMut::from_usize((&raw mut after_flush).expose_provenance());
        assert_eq!(
            task.stdio_ioctl(&stdin_fd, &IoctlArg::TCGETS(after_flush_ptr)),
            Ok(0)
        );
        assert_eq!(after_flush.c_lflag, 0x1234);

        let mut drain_termios = line_common_linux::Termios {
            c_iflag: 0,
            c_oflag: 0,
            c_cflag: 0,
            c_lflag: 0x5678,
            c_line: 0,
            c_cc: [0; 19],
        };
        let drain_ptr = UserPtr::from_usize((&raw mut drain_termios).expose_provenance());
        assert_eq!(
            task.stdio_ioctl(&stdin_fd, &IoctlArg::TCSETSW(drain_ptr)),
            Ok(0)
        );
        let mut after_drain = line_common_linux::Termios {
            c_iflag: 0,
            c_oflag: 0,
            c_cflag: 0,
            c_lflag: 0,
            c_line: 0,
            c_cc: [0; 19],
        };
        let after_drain_ptr = UserPtrMut::from_usize((&raw mut after_drain).expose_provenance());
        assert_eq!(
            task.stdio_ioctl(&stdin_fd, &IoctlArg::TCGETS(after_drain_ptr)),
            Ok(0)
        );
        assert_eq!(after_drain.c_lflag, 0x5678);
    }

    #[test]
    fn tiocgwinsz_falls_back_to_80x24_when_platform_has_no_real_size() {
        let task = crate::syscalls::tests::init_platform(None);
        let files = task.files.borrow();
        let Ok(stdin_fd) = files.raw_descriptor_store.read().fd_from_raw_integer(0) else {
            panic!("test harness invariant: fd 0 must be the stdio-initialized stdin fd");
        };
        drop(files);

        let mut ws = line_common_linux::Winsize {
            row: 0xFFFF,
            col: 0xFFFF,
            xpixel: 0xFFFF,
            ypixel: 0xFFFF,
        };
        let ws_ptr = UserPtrMut::from_usize((&raw mut ws).expose_provenance());
        assert_eq!(
            task.stdio_ioctl(&stdin_fd, &IoctlArg::TIOCGWINSZ(ws_ptr)),
            Ok(0)
        );
        assert_eq!(ws.row, 24);
        assert_eq!(ws.col, 80);
        assert_ne!(
            (ws.row, ws.col),
            (20, 20),
            "must not regress to the old hardcoded 20x20 fake window size"
        );
    }

    #[test]
    fn tiocgpgrp_defaults_to_process_pid() {
        let task = crate::syscalls::tests::init_platform(None);
        let files = task.files.borrow();
        let Ok(stdin_fd) = files.raw_descriptor_store.read().fd_from_raw_integer(0) else {
            panic!("test harness invariant: fd 0 must be the stdio-initialized stdin fd");
        };
        drop(files);

        let mut pgrp: i32 = -1;
        let pgrp_ptr = UserPtrMut::from_usize((&raw mut pgrp).expose_provenance());
        assert_eq!(
            task.stdio_ioctl(&stdin_fd, &IoctlArg::TIOCGPGRP(pgrp_ptr)),
            Ok(0)
        );
        assert_eq!(pgrp, task.sys_getpid());
    }

    #[test]
    fn tiocspgrp_then_tiocgpgrp_round_trip() {
        let task = crate::syscalls::tests::init_platform(None);
        let files = task.files.borrow();
        let Ok(stdin_fd) = files.raw_descriptor_store.read().fd_from_raw_integer(0) else {
            panic!("test harness invariant: fd 0 must be the stdio-initialized stdin fd");
        };
        drop(files);

        let set_val: i32 = 4242;
        let set_ptr = UserPtr::from_usize((&raw const set_val).expose_provenance());
        assert_eq!(
            task.stdio_ioctl(&stdin_fd, &IoctlArg::TIOCSPGRP(set_ptr)),
            Ok(0)
        );

        let mut got: i32 = -1;
        let got_ptr = UserPtrMut::from_usize((&raw mut got).expose_provenance());
        assert_eq!(
            task.stdio_ioctl(&stdin_fd, &IoctlArg::TIOCGPGRP(got_ptr)),
            Ok(0)
        );
        assert_eq!(got, 4242);
    }

    #[test]
    fn tiocspgrp_rejects_nonpositive_pgid() {
        let task = crate::syscalls::tests::init_platform(None);
        let files = task.files.borrow();
        let Ok(stdin_fd) = files.raw_descriptor_store.read().fd_from_raw_integer(0) else {
            panic!("test harness invariant: fd 0 must be the stdio-initialized stdin fd");
        };
        drop(files);

        let bad_val: i32 = 0;
        let bad_ptr = UserPtr::from_usize((&raw const bad_val).expose_provenance());
        assert_eq!(
            task.stdio_ioctl(&stdin_fd, &IoctlArg::TIOCSPGRP(bad_ptr)),
            Err(Errno::EINVAL)
        );

        let negative_val: i32 = -1;
        let negative_ptr = UserPtr::from_usize((&raw const negative_val).expose_provenance());
        assert_eq!(
            task.stdio_ioctl(&stdin_fd, &IoctlArg::TIOCSPGRP(negative_ptr)),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn reopened_dev_stdin_gets_stdio_stream_metadata() {
        let task = crate::syscalls::tests::init_platform(None);

        let raw_fd = task
            .sys_open("/dev/stdin", OFlags::RDONLY, Mode::empty())
            .expect("reopening /dev/stdin must succeed");

        let files = task.files.borrow();
        let fd = files
            .raw_descriptor_store
            .read()
            .fd_from_raw_integer::<crate::DefaultFS<crate::syscalls::tests::TestPlatform>>(
                usize::try_from(raw_fd).unwrap(),
            )
            .expect("freshly opened /dev/stdin must resolve to a filesystem-backed fd");
        let stream = task
            .global
            .line
            .descriptor_table()
            .with_metadata(&fd, |stream: &StdioStream| *stream)
            .expect("reopened /dev/stdin must carry StdioStream::Stdin metadata");
        assert_eq!(stream, StdioStream::Stdin);
    }

    #[test]
    fn reopened_dev_stdin_with_o_nonblock_gets_stdio_status_flags_metadata() {
        let task = crate::syscalls::tests::init_platform(None);

        let raw_fd = task
            .sys_open(
                "/dev/stdin",
                OFlags::RDONLY | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .expect("reopening /dev/stdin with O_NONBLOCK must succeed, not panic");

        let files = task.files.borrow();
        let fd = files
            .raw_descriptor_store
            .read()
            .fd_from_raw_integer::<crate::DefaultFS<crate::syscalls::tests::TestPlatform>>(
                usize::try_from(raw_fd).unwrap(),
            )
            .expect("freshly opened /dev/stdin must resolve to a filesystem-backed fd");
        let flags = task
            .global
            .line
            .descriptor_table()
            .with_metadata(&fd, |crate::StdioStatusFlags(flags)| *flags)
            .expect("reopened /dev/stdin must carry StdioStatusFlags metadata");
        assert!(flags.contains(OFlags::NONBLOCK));
    }

    #[test]
    fn readlink_proc_self_fd_for_arbitrary_open_fd_does_not_panic() {
        let task = crate::syscalls::tests::init_platform(None);

        task.sys_open(
            "/readlink_target",
            OFlags::CREAT | OFlags::WRONLY,
            Mode::RWXU,
        )
        .unwrap();
        let fd = task
            .sys_open("/readlink_target", OFlags::RDONLY, Mode::empty())
            .unwrap();
        let mut buf = [0u8; 64];
        let n = task
            .sys_readlink(alloc::format!("/proc/self/fd/{fd}"), &mut buf)
            .unwrap();
        assert_eq!(core::str::from_utf8(&buf[..n]).unwrap(), "/readlink_target");

        let (reader, _writer) = task.sys_pipe2(OFlags::empty()).unwrap();
        let mut buf2 = [0u8; 64];
        let n = task
            .sys_readlink(alloc::format!("/proc/self/fd/{reader}"), &mut buf2)
            .unwrap();
        assert!(
            n > 0,
            "must return a non-empty synthetic path for a pathless fd"
        );

        assert_eq!(
            task.sys_readlink("/proc/self/fd/999999", &mut buf2)
                .unwrap_err(),
            Errno::EBADF
        );
    }

    #[test]
    fn reopened_dev_stdout_and_stderr_get_stdio_stream_metadata() {
        let task = crate::syscalls::tests::init_platform(None);
        let files = task.files.borrow();

        for (path, expected) in [
            ("/dev/stdout", StdioStream::Stdout),
            ("/dev/stderr", StdioStream::Stderr),
        ] {
            let raw_fd = task
                .sys_open(path, OFlags::WRONLY, Mode::empty())
                .unwrap_or_else(|e| panic!("reopening {path} must succeed: {e:?}"));
            let fd = files
                .raw_descriptor_store
                .read()
                .fd_from_raw_integer::<crate::DefaultFS<crate::syscalls::tests::TestPlatform>>(
                    usize::try_from(raw_fd).unwrap(),
                )
                .unwrap();
            let stream = task
                .global
                .line
                .descriptor_table()
                .with_metadata(&fd, |stream: &StdioStream| *stream)
                .unwrap_or_else(|_| panic!("reopened {path} must carry StdioStream metadata"));
            assert_eq!(stream, expected);
        }
    }

    #[test]
    fn open_o_trunc_on_a_directory_returns_eisdir_instead_of_panicking() {
        let task = crate::syscalls::tests::init_platform(None);
        task.sys_mkdirat(line_common_linux::AT_FDCWD, "/a_directory", 0o777)
            .unwrap();

        let err = task
            .sys_open(
                "/a_directory",
                OFlags::WRONLY | OFlags::TRUNC,
                Mode::empty(),
            )
            .unwrap_err();
        assert_eq!(err, Errno::EISDIR);
    }

    #[test]
    fn ppoll_with_sigmask_does_not_panic_and_reports_ready_fd() {
        let task = crate::syscalls::tests::init_platform(None);
        let (reader, writer) = task.sys_pipe2(OFlags::empty()).unwrap();
        task.sys_write(i32::try_from(writer).unwrap(), b"x", None)
            .unwrap();

        let mut pollfd = line_common_linux::Pollfd {
            fd: i32::try_from(reader).unwrap(),
            events: 0x0001,
            revents: 0,
        };
        let fds_ptr = UserPtrMut::from_usize((&raw mut pollfd).expose_provenance());

        let sigmask = line_common_linux::signal::SigSet::empty();
        let sigmask_ptr = UserPtr::from_usize((&raw const sigmask).expose_provenance());

        let ready = task
            .sys_ppoll(
                fds_ptr,
                1,
                TimeParam::None,
                Some(sigmask_ptr),
                core::mem::size_of::<line_common_linux::signal::SigSet>(),
            )
            .unwrap();
        assert_eq!(ready, 1);
        assert_eq!(pollfd.revents, 0x0001);
    }

    #[test]
    fn ppoll_with_wrong_sigsetsize_returns_einval_instead_of_panicking() {
        let task = crate::syscalls::tests::init_platform(None);
        let mut pollfd = line_common_linux::Pollfd {
            fd: 0,
            events: 0x0001,
            revents: 0,
        };
        let fds_ptr = UserPtrMut::from_usize((&raw mut pollfd).expose_provenance());
        let sigmask = line_common_linux::signal::SigSet::empty();
        let sigmask_ptr = UserPtr::from_usize((&raw const sigmask).expose_provenance());

        let err = task
            .sys_ppoll(fds_ptr, 1, TimeParam::None, Some(sigmask_ptr), 1)
            .unwrap_err();
        assert_eq!(err, Errno::EINVAL);
    }

    #[test]
    fn epoll_pwait_with_sigmask_does_not_panic_and_reports_ready_fd() {
        let task = crate::syscalls::tests::init_platform(None);
        let (reader, writer) = task.sys_pipe2(OFlags::empty()).unwrap();
        task.sys_write(i32::try_from(writer).unwrap(), b"x", None)
            .unwrap();

        let epfd = task
            .sys_epoll_create(line_common_linux::EpollCreateFlags::empty())
            .unwrap();
        let ctl_event = line_common_linux::EpollEvent {
            events: 0x0001,
            data: 0,
        };
        let ctl_event_ptr = UserPtr::from_usize((&raw const ctl_event).expose_provenance());
        task.sys_epoll_ctl(
            i32::try_from(epfd).unwrap(),
            line_common_linux::EpollOp::EpollCtlAdd,
            i32::try_from(reader).unwrap(),
            ctl_event_ptr,
        )
        .unwrap();

        let mut out_event = line_common_linux::EpollEvent { events: 0, data: 0 };
        let out_event_ptr = UserPtrMut::from_usize((&raw mut out_event).expose_provenance());
        let sigmask = line_common_linux::signal::SigSet::empty();
        let sigmask_ptr = UserPtr::from_usize((&raw const sigmask).expose_provenance());

        let ready = task
            .sys_epoll_pwait(
                i32::try_from(epfd).unwrap(),
                out_event_ptr,
                1,
                -1,
                Some(sigmask_ptr),
                core::mem::size_of::<line_common_linux::signal::SigSet>(),
            )
            .unwrap();
        assert_eq!(ready, 1);
        assert_eq!(out_event.events & 0x0001, 0x0001);
    }

    #[test]
    fn fcntl_getlk_and_setlk_on_a_pipe_return_einval_instead_of_panicking() {
        let task = crate::syscalls::tests::init_platform(None);
        let (reader, _writer) = task.sys_pipe2(OFlags::empty()).unwrap();
        let reader = i32::try_from(reader).unwrap();

        let mut flock = line_common_linux::Flock {
            type_: line_common_linux::FlockType::ReadLock as i16,
            whence: 0,
            #[cfg(target_pointer_width = "64")]
            __pad0: 0,
            start: 0,
            len: 0,
            pid: 0,
            #[cfg(target_pointer_width = "64")]
            __pad1: 0,
        };
        let lock_ptr = UserPtrMut::from_usize((&raw mut flock).expose_provenance());
        assert_eq!(
            task.sys_fcntl(reader, FcntlArg::GETLK(lock_ptr))
                .unwrap_err(),
            Errno::EINVAL
        );

        let lock_ptr = UserPtr::from_usize((&raw const flock).expose_provenance());
        assert_eq!(
            task.sys_fcntl(reader, FcntlArg::SETLK(lock_ptr))
                .unwrap_err(),
            Errno::EINVAL
        );
        assert_eq!(
            task.sys_fcntl(reader, FcntlArg::SETLKW(lock_ptr))
                .unwrap_err(),
            Errno::EINVAL
        );
    }

    #[test]
    fn fioclex_on_a_pipe_sets_cloexec_instead_of_panicking() {
        let task = crate::syscalls::tests::init_platform(None);
        let (reader, _writer) = task.sys_pipe2(OFlags::empty()).unwrap();
        let reader = i32::try_from(reader).unwrap();

        assert_eq!(task.sys_ioctl(reader, IoctlArg::FIOCLEX), Ok(0));
        let flags = task.sys_fcntl(reader, FcntlArg::GETFD).unwrap();
        assert_eq!(
            flags & line_common_linux::FileDescriptorFlags::FD_CLOEXEC.bits(),
            line_common_linux::FileDescriptorFlags::FD_CLOEXEC.bits()
        );
    }

    #[test]
    fn close_range_closes_everything_in_range_and_spares_everything_outside() {
        let task = crate::syscalls::tests::init_platform(None);
        let (a, b) = task.sys_pipe2(OFlags::empty()).unwrap();
        let (c, d) = task.sys_pipe2(OFlags::empty()).unwrap();
        let (a, b, c, d) = (
            i32::try_from(a).unwrap(),
            i32::try_from(b).unwrap(),
            i32::try_from(c).unwrap(),
            i32::try_from(d).unwrap(),
        );
        let (low, high) = (b.min(c), b.max(c));

        task.sys_close_range(u32::try_from(low).unwrap(), u32::try_from(high).unwrap(), 0)
            .expect("close_range over open fds must succeed");

        for fd in [low, high] {
            assert_eq!(
                task.sys_fcntl(fd, FcntlArg::GETFD).unwrap_err(),
                Errno::EBADF,
                "fd {fd} was in the range and must be closed"
            );
        }
        for fd in [a, d] {
            if fd < low || fd > high {
                task.sys_fcntl(fd, FcntlArg::GETFD)
                    .unwrap_or_else(|e| panic!("fd {fd} was outside the range: {e:?}"));
            }
        }

        task.sys_close_range(u32::try_from(low).unwrap(), u32::try_from(high).unwrap(), 0)
            .expect("a range with nothing open in it must still succeed");
    }

    #[test]
    fn close_range_cloexec_marks_instead_of_closing() {
        let task = crate::syscalls::tests::init_platform(None);
        let (reader, writer) = task.sys_pipe2(OFlags::empty()).unwrap();
        let (reader, writer) = (
            i32::try_from(reader).unwrap(),
            i32::try_from(writer).unwrap(),
        );
        task.sys_close_range(
            u32::try_from(reader.min(writer)).unwrap(),
            u32::try_from(reader.max(writer)).unwrap(),
            (1 << 1) | (1 << 2),
        )
        .expect("CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC must be accepted");

        let cloexec = line_common_linux::FileDescriptorFlags::FD_CLOEXEC.bits();
        for fd in [reader, writer] {
            let flags = task
                .sys_fcntl(fd, FcntlArg::GETFD)
                .unwrap_or_else(|e| panic!("fd {fd} must still be OPEN, not closed: {e:?}"));
            assert_eq!(flags & cloexec, cloexec, "fd {fd} must be close-on-exec");
        }
    }

    #[test]
    fn close_range_rejects_an_inverted_range_and_unknown_flags() {
        let task = crate::syscalls::tests::init_platform(None);
        assert_eq!(task.sys_close_range(9, 3, 0).unwrap_err(), Errno::EINVAL);
        assert_eq!(
            task.sys_close_range(3, 9, 1 << 7).unwrap_err(),
            Errno::EINVAL
        );
    }

    #[test]
    fn pipe2_o_direct_returns_einval_instead_of_panicking() {
        let task = crate::syscalls::tests::init_platform(None);
        assert_eq!(task.sys_pipe2(OFlags::DIRECT).unwrap_err(), Errno::EINVAL);
    }

    #[test]
    fn seatd_vt_handshake_sequence_succeeds() {
        use line_common_linux::{KD_GRAPHICS, VtMode, VtStat};

        let task = crate::syscalls::tests::init_platform(None);

        let tty0_fd = task
            .sys_open("/dev/tty0", OFlags::RDWR, Mode::empty())
            .expect("/dev/tty0 must exist and be openable, matching seatd's terminal_open(0)");
        let tty0_fd = i32::try_from(tty0_fd).unwrap();

        let mut st = VtStat {
            v_active: 0,
            v_signal: 0,
            v_state: 0,
        };
        let st_ptr = UserPtrMut::from_usize((&raw mut st).expose_provenance());
        assert_eq!(task.sys_ioctl(tty0_fd, IoctlArg::VtGetState(st_ptr)), Ok(0));
        assert_ne!(
            st.v_active, 0,
            "VT_GETSTATE must report a real (non-zero) active VT"
        );
        task.sys_close(tty0_fd).unwrap();

        let vt_path = alloc::format!("/dev/tty{}", st.v_active);
        let vt_fd = task
            .sys_open(&vt_path, OFlags::RDWR, Mode::empty())
            .unwrap_or_else(|_| {
                panic!("{vt_path} (the VT_GETSTATE-reported active VT) must exist and be openable")
            });
        let vt_fd = i32::try_from(vt_fd).unwrap();

        let mode = VtMode {
            mode: 1,
            waitv: 0,
            relsig: 10,
            acqsig: 12,
            frsig: 0,
        };
        let mode_ptr = UserPtr::from_usize((&raw const mode).expose_provenance());
        assert_eq!(task.sys_ioctl(vt_fd, IoctlArg::VtSetMode(mode_ptr)), Ok(0));
        assert_eq!(task.sys_ioctl(vt_fd, IoctlArg::KdSkbMode(4)), Ok(0));
        assert_eq!(
            task.sys_ioctl(vt_fd, IoctlArg::KdSetMode(KD_GRAPHICS)),
            Ok(0)
        );
        task.sys_close(vt_fd).unwrap();
    }

    #[test]
    fn kdsetmode_rejects_unrecognized_mode_value() {
        let task = crate::syscalls::tests::init_platform(None);
        let fd = task
            .sys_open("/dev/tty1", OFlags::RDWR, Mode::empty())
            .unwrap();
        let fd = i32::try_from(fd).unwrap();
        assert_eq!(
            task.sys_ioctl(fd, IoctlArg::KdSetMode(999)).unwrap_err(),
            Errno::EINVAL
        );
    }

    #[test]
    fn vt_ioctl_on_a_non_vt_fd_returns_enotty() {
        let task = crate::syscalls::tests::init_platform(None);
        let fd = task
            .sys_open(
                "/tmp_notvt.txt",
                OFlags::CREAT | OFlags::WRONLY,
                Mode::RUSR | Mode::WUSR,
            )
            .unwrap();
        let fd = i32::try_from(fd).unwrap();
        assert_eq!(
            task.sys_ioctl(fd, IoctlArg::KdSetMode(line_common_linux::KD_TEXT))
                .unwrap_err(),
            Errno::ENOTTY
        );
    }
}

#[cfg(test)]
mod degraded_lock_table_tests {
    use super::{SharedFlockTable, SharedRecordLockQuery, SharedRecordLockTable};
    use crate::syscalls::tests::{TestPlatform, test_platform};

    const DEV: usize = 0xde_ad_10_cc;

    #[test]
    fn a_flock_table_with_no_region_degrades_instead_of_panicking() {
        let platform = test_platform(None);
        let table = SharedFlockTable::<TestPlatform>::new_absent();
        let path = b"/tmp/degraded-flock".to_vec();
        let never = || false;

        assert!(
            !table.excludes(),
            "a table with no region must not claim it excludes"
        );
        assert_eq!(
            table.lock(platform, DEV, &path, 1, 100, true, true, &never),
            None
        );
        assert_eq!(
            table.lock(platform, DEV, &path, 1, 100, false, false, &never),
            None
        );
        assert!(!table.unlock(DEV, &path, 1, 100));
        assert_eq!(table.region_addr(), 0);

        let live = SharedFlockTable::<TestPlatform>::new_local();
        assert_eq!(
            live.lock(platform, DEV, &path, 1, 100, true, true, &never),
            Some(Ok(()))
        );
    }

    #[test]
    fn a_record_lock_table_with_no_region_degrades_instead_of_panicking() {
        let platform = test_platform(None);
        let table = SharedRecordLockTable::<TestPlatform>::new_absent();
        let path = b"/tmp/degraded-record".to_vec();
        let never = || false;

        assert!(
            !table.excludes(),
            "a table with no region must not claim it excludes"
        );
        assert_eq!(
            table.apply(
                platform, DEV, &path, 1, 100, 0, 64, true, false, false, &never
            ),
            None
        );
        assert_eq!(
            table.apply(
                platform, DEV, &path, 1, 100, 0, 64, false, true, false, &never
            ),
            None
        );
        assert_eq!(
            table.apply(
                platform, DEV, &path, 1, 100, 0, 64, false, false, true, &never
            ),
            None
        );
        assert!(matches!(
            table.conflicting_claim(DEV, &path, 1, 100, 0, 64, true),
            SharedRecordLockQuery::Unavailable
        ));
        table.release_process(1, 100);

        let live = SharedRecordLockTable::<TestPlatform>::new_local();
        assert_eq!(
            live.apply(
                platform, DEV, &path, 1, 100, 0, 64, true, false, true, &never
            ),
            Some(Ok(()))
        );
        assert!(matches!(
            live.conflicting_claim(DEV, &path, 1, 100, 0, 64, true),
            SharedRecordLockQuery::NoConflict
        ));
    }
}
