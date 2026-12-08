// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Implementation of file related syscalls, e.g., `open`, `read`, `write`, etc.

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

/// Longest path key [`SharedFilePublishTable`] indexes by. Matches
/// `syscalls::unix::UNIX_ADDR_KEY_MAX` for consistency -- there's no principled reason for either
/// bound to differ, and both simply cap a fixed-size atomic byte array.
const FILE_PUBLISH_PATH_MAX: usize = 108;

/// Longest content [`SharedFilePublishTable`] stores per entry. A D-Bus session address string
/// (`unix:path=/tmp/dbus-XXXXXXXXXX,guid=<32 hex chars>\n`) is well under 128 bytes in practice;
/// sized with headroom while staying tiny and fixed -- this table is not, and must never become,
/// a general byte-content sharing mechanism (see the table's own doc comment).
const FILE_PUBLISH_CONTENT_MAX: usize = 256;

/// A small, fixed number of slots: this table exists for a FEW well-known daemon-published files
/// per boot (today: exactly one, D-Bus's `/tmp/addr`), never a general "every small file" cache.
const FILE_PUBLISH_CAPACITY: usize = 8;

const FILE_PUBLISH_EMPTY: u32 = 0;
const FILE_PUBLISH_WRITING: u32 = 1;
const FILE_PUBLISH_OCCUPIED: u32 = 2;

/// One slot of [`SharedFilePublishTable`]. Same shape, and same reasoning, as
/// `syscalls::unix::UnixAddrPresenceSlot`: no `Vec`/`Box`/pointer anywhere, so the whole slot's
/// live state is its own inline bytes and needs no second `SharedKernelStateProvider` slot to be
/// genuinely cross-process-visible as an ordinary `GlobalState` field.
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

/// Cross-process-visible side channel for a SMALL, NAMED byte-string a long-lived, never-exiting
/// daemon publishes (and may occasionally republish) that a short-lived sibling process needs to
/// read -- the gap `syscalls::unix::SharedUnixAddrPresenceTable` deliberately left open (that
/// table proves only that a path exists, never its content -- see its own doc comment).
///
/// **Why this exists.** Line's ordinary writable-layer content only crosses process
/// boundaries at a cross-process `fork()`'s own spawn/exit instants
/// (`line_platform_windows_userland::process_fork::CONTAINER_FS_SNAPSHOT_ENV_VAR`'s doc
/// comment). `dbus-daemon --nofork --print-address > /tmp/addr` never forks or exits again once
/// it starts, so its write to `/tmp/addr` never reaches that sync point -- and the parent shell's
/// own poll loop (`webtop_stack.sh`, deliberately fork-free via `_nofork_tick`, to avoid the fork
/// corruption class a naive `bash -c` retry loop otherwise hits) never gets one either. Confirmed
/// live as the twenty-seventh pass's `DBUS_FAILED` root cause (`AGENTS.md` pickup item 3).
///
/// # Scope -- deliberately narrow
///
/// This is NOT a general writable-layer content-sync mechanism. That approach was tried, as a
/// periodic per-process full-tree export/merge thread, and PROVEN to cause a worse,
/// 100%-reproducible regression (a stale snapshot permanently clobbering a fresher one via
/// `publish_as_container_fs_snapshot`'s size-based tie-breaker -- see the twenty-seventh pass's
/// writeup in `docs/AGENTS_ARCHIVE_2026-09-18.md`). This table holds only a HANDFUL of entries
/// ([`FILE_PUBLISH_CAPACITY`]), each capped at [`FILE_PUBLISH_CONTENT_MAX`] bytes, for paths this
/// crate explicitly opts in via [`SHARED_PUBLISH_PATHS`] -- widening it to "every small file"
/// would BE the general mechanism already ruled out.
///
/// # How it's used
///
/// `do_write` publishes into this table (never instead of the real per-process write -- the
/// owning process's own filesystem view stays the actual source of truth) whenever a write to an
/// opted-in path succeeds, at the real byte offset being written (so a caller that emits its
/// publication across more than one `write()` call still ends up with the whole thing published,
/// not just its last call -- see `Task::maybe_publish_shared_file`). `do_stat`/`do_access`/
/// `do_open_resolved` consult it, on a real local `ENOENT`, to MATERIALIZE a genuine local copy
/// (`Task::materialize_shared_publish`) rather than only synthesizing a stat result the way
/// `cross_process_bound_unix_socket_status` does for an AF_UNIX bind path -- a bind path has no
/// content to copy (line has no `FileType::Socket` at all), but a short byte string can be
/// copied bit for bit, so the materialized file behaves completely normally for every subsequent
/// `stat`/`open`/`read` in this process, with no further special-casing needed anywhere else.
pub(crate) struct SharedFilePublishTable {
    slots: [FilePublishSlot; FILE_PUBLISH_CAPACITY],
}

impl SharedFilePublishTable {
    pub(crate) fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| FilePublishSlot::new_empty()),
        }
    }

    /// Publishes `bytes` at `offset` within `path`'s published content (creating the entry on its
    /// first call for a given path). An `offset` of `0` RESETS the published length to exactly
    /// this write's own extent -- matching real Linux `O_TRUNC` + sequential-write-from-start
    /// semantics, so a daemon that restarts and rewrites its address file from scratch doesn't
    /// leak stale trailing bytes from a previous incarnation. Any other `offset` extends the
    /// published length if this write reaches further than what's already recorded (a plain
    /// append), without disturbing bytes outside `[offset, offset + bytes.len())`. Returns
    /// `false` -- never panics, this is a guest-reachable path -- if `path` exceeds this table's
    /// fixed bounds or every slot is occupied by a DIFFERENT path; either only degrades this side
    /// channel, never the real per-process write a caller already performed first.
    // `path.len()` is checked against `FILE_PUBLISH_PATH_MAX` and every stored length is clamped to
    // `FILE_PUBLISH_CONTENT_MAX` (both far below `u32::MAX`), so the `u32` stores cannot truncate.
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

    /// Looks up `path`; returns its published content (owned, copied out of the shared slot) if
    /// ANY process in the fork family has published it.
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

/// Paths a long-lived, non-forking daemon publishes that a short-lived sibling process needs to
/// read -- see [`SharedFilePublishTable`]'s own doc comment for why this is a fixed, explicit
/// list rather than a general "every small write" mechanism. Extend this list, not the mechanism,
/// for the next daemon-published-file gap this shape fits.
const SHARED_PUBLISH_PATHS: &[&str] = &["/tmp/addr"];

/// LOUD, allocation-free diagnostic for an `open`/`openat` on a `/proc/` or `/sys/` path that
/// falls through to a generic error (almost always `ENOENT`) instead of being served by one of
/// the synthesized entries in `line::fs::procfs`/`line::fs::devices` -- see this codebase's
/// established convention for exactly this kind of "make an otherwise-silent failure observable"
/// print (`line_platform_windows_userland::diag_raw_print`,
/// `common_providers::userspace_pointers::diag_near_null_write`,
/// `line::fs::devices`'s own `diag_raw_print_dev_open_miss` for `/dev/<name>`). Without this, a
/// guest desktop session (XFCE/GLib/dbus) failing to start over a missing `/proc`/`/sys` path
/// surfaces no clue which path was missing -- only a generic ENOENT indistinguishable from any
/// other missing-file failure. Writes directly to stderr via
/// [`line::platform::StdioProvider::write_to`] using a fixed stack buffer -- no `format!`, no
/// heap allocation -- so this is safe to call from any open path, however early/constrained.
fn diag_raw_print_proc_sys_open_miss<Platform: line::platform::StdioProvider>(
    platform: &Platform,
    path: &str,
    errno: Errno,
) {
    const PREFIX: &[u8] = b"[diag-proc-sys-open-miss] unregistered path opened: ";
    const ERRNO_MARK: &[u8] = b" errno=";
    if !(path.starts_with("/proc/") || path.starts_with("/sys/")) {
        return;
    }
    let mut line = [0u8; 256];
    let mut pos = 0usize;
    let n = PREFIX.len().min(line.len());
    line[..n].copy_from_slice(&PREFIX[..n]);
    pos += n;
    let path_bytes = path.as_bytes();
    let avail = line.len().saturating_sub(pos).saturating_sub(1);
    let take = path_bytes.len().min(avail);
    line[pos..pos + take].copy_from_slice(&path_bytes[..take]);
    pos += take;
    let avail = line.len().saturating_sub(pos).saturating_sub(1);
    let n = ERRNO_MARK.len().min(avail);
    line[pos..pos + n].copy_from_slice(&ERRNO_MARK[..n]);
    pos += n;
    // Errno's numeric value, formatted by hand (no `format!`) -- at most 3 decimal digits for
    // every real errno value, so a small fixed local buffer suffices.
    let errno_val = i32::from(errno);
    let mut digits = [0u8; 10];
    let mut digit_count = 0usize;
    let mut v = errno_val.unsigned_abs();
    if v == 0 {
        digits[0] = b'0';
        digit_count = 1;
    } else {
        while v > 0 && digit_count < digits.len() {
            digits[digit_count] = b'0' + u8::try_from(v % 10).unwrap_or(0);
            v /= 10;
            digit_count += 1;
        }
    }
    if errno_val < 0 && pos < line.len() {
        line[pos] = b'-';
        pos += 1;
    }
    for i in (0..digit_count).rev() {
        if pos >= line.len() {
            break;
        }
        line[pos] = digits[i];
        pos += 1;
    }
    if pos < line.len() {
        line[pos] = b'\n';
        pos += 1;
    }
    let _ = platform.write_to(line::platform::StdioOutStream::Stderr, &line[..pos]);
}

/// Task state shared by `CLONE_FS`.
pub(crate) struct FsState<Platform: ShimPlatform> {
    umask: core::sync::atomic::AtomicU32,
    /// The current working directory
    ///
    /// Must end with a '/'.
    ///
    /// An absolute path in ROOT-space -- the way the guest spells it, so `/` means the chroot
    /// root, not the backend's own root -- which is what `getcwd` reports verbatim and what
    /// [`join_root`] turns into a backend path. `sys_chdir`/`sys_fchdir` therefore translate the
    /// path they validated back into this space with [`strip_root`].
    pub(crate) cwd: line::sync::RwLock<Platform, String>,
    /// The process's root directory (`chroot(2)`), as an absolute path that must end with '/'.
    ///
    /// Every guest-visible absolute path is resolved inside it (see [`join_root`]), so `"/"` means
    /// "no chroot in effect" and is the only value this ever holds until a `chroot` succeeds.
    /// Lives here, next to `cwd`, because `CLONE_FS` shares this whole struct's `Arc` between
    /// parent and child: a `clone(CLONE_FS)` child's `chroot` therefore changes its parent's root
    /// too, which is exactly what Chromium's zygote relies on when it drops filesystem access in a
    /// `CLONE_FS|CLONE_VFORK` child and then expects the parent to be rooted as well.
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

/// Resolve the guest-visible absolute path `abs` inside the chroot `root` (which ends with '/'),
/// returning the path the fs backend actually sees.
///
/// `root == "/"` is the common case (no `chroot` in effect) and returns `abs` as-is -- every path
/// resolution in the whole shim goes through here, so that case must stay a plain copy.
///
/// Lexically normalised (`.` dropped, `..` popping one component) and clamped at the root: `..`
/// can never walk out of the chroot, matching the kernel, which resolves `..` against the root
/// vfsmount and so turns `/..` into `/` for a `chroot`ed process.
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

/// The inverse of [`join_root`]: the guest-visible spelling of a path the backend holds, i.e. the
/// chroot `root` prefix taken off.
///
/// A path that is not inside the root -- a directory reached by a relative `chdir` from a CWD the
/// `chroot` left outside it, or through an `fchdir` to an fd opened before the `chroot` -- has no
/// spelling in that view, which is [`Errno::ENOENT`].
fn strip_root(root: &str, abs: &str) -> Result<String, Errno> {
    if root == "/" {
        return Ok(String::from(abs));
    }
    // `root` always ends in '/', but a path that has been through `normalized()` need not: the
    // root directory itself comes back as `/tmp/jail`, with no trailing slash of its own.
    let Some(rest) = abs.strip_prefix(root.trim_end_matches('/')) else {
        return Err(Errno::ENOENT);
    };
    if rest.is_empty() {
        return Ok(String::from("/"));
    }
    if !rest.starts_with('/') {
        // `/tmp/jail3` is NOT inside `/tmp/jail`, however much their prefixes agree.
        return Err(Errno::ENOENT);
    }
    Ok(String::from(rest))
}

/// Task state shared by `CLONE_FILES`.
pub(crate) struct FilesState<Platform: ShimPlatform, FS: ShimFS> {
    /// The filesystem implementation, shared across tasks that share file system.
    pub(crate) fs: alloc::sync::Arc<FS>,
    pub(crate) raw_descriptor_store: line::sync::RwLock<Platform, line::fd::RawDescriptorStorage>,
    max_fd: AtomicUsize,
    /// Absolute path each open file fd was opened with, so `openat`/`fstatat`-family syscalls can
    /// resolve a path given relative to that fd (`dirfd`-relative resolution). Only file fds
    /// (as opposed to sockets/pipes/etc, which cannot serve as a `dirfd`) are ever inserted here.
    fd_paths: line::sync::RwLock<Platform, alloc::collections::BTreeMap<usize, CString>>,
    /// File fds that were opened `O_APPEND`, so a write on one can be published to the shared write
    /// store as an append -- the store then picks the destination offset itself, which is the only
    /// way two host processes appending to one file do not overwrite each other. Absent means "not
    /// opened in append mode", which is the common case.
    fd_append: line::sync::RwLock<Platform, alloc::collections::BTreeMap<usize, bool>>,
    /// This process's own live SysV `shmat` attachments: THIS process's local mapping address ->
    /// `shmid`. `shmdt(shmaddr)` needs this to find which segment to detach, because (since the
    /// 51st pass, see `syscalls::mm::SysvShmSegment`'s own doc comment) a `shmat` address is now
    /// per-process, not a single value shared cross-process via `GlobalState`. Deliberately lives
    /// here rather than on `GlobalState`: it is address-space-scoped state, and piggybacking on
    /// `FilesState`'s own existing `CLONE_FILES`-vs-`fork_duplicate` split (see that type's own
    /// doc comment) gives it the same sharing shape address-space-scoped state needs for free
    /// -- shared with a real thread (`CLONE_FILES`, same process), copied (not aliased) into a
    /// forked child, exactly matching that a fork's child starts with the SAME attachments at the
    /// SAME (snapshot-carried) addresses, but diverges independently after that.
    shm_attachments: line::sync::RwLock<Platform, alloc::collections::BTreeMap<usize, i32>>,
}

impl<Platform: ShimPlatform, FS: ShimFS> FilesState<Platform, FS> {
    /// Duplicate the fd table for `fork()`: the new table starts as an independent copy of the
    /// current fd-number-to-descriptor mapping (each entry shares the same underlying open file
    /// description via `Arc`, matching POSIX `fork()` semantics), while `fs` (the filesystem
    /// backend itself) remains shared, since fork does not create a second filesystem.
    ///
    /// Deliberately **not** a `Clone` impl: uses
    /// [`line::fd::RawDescriptorStorage::fork_duplicate`], which needs `line` (to allocate
    /// each duplicated fd a genuinely new slot in the *global* descriptor table via
    /// [`line::Line::descriptor_table_mut`]) -- a naive `Clone` that merely `Arc::clone`d
    /// the raw store's per-slot ownership tokens would leave the parent and child sharing the
    /// same global-table slot (and hence the same close-tracking) for every fd both processes
    ///
    /// Known gap: [`line::fd::RawDescriptorStorage::fork_duplicate`]'s dispatch is hardcoded to
    /// 7 subsystems (`invoke_matching_subsystem_7`, in the core `line` crate, not this shim), so
    /// a `signalfd` fd (the 8th [`crate::syscalls::signalfd::SignalfdSubsystem`], added after this
    /// mechanism) silently does not survive `fork()` -- dropped from the child's table exactly like
    /// an fd whose underlying description vanished mid-fork, with no error. Widening
    /// `fork_duplicate` to 8 subsystems would touch this generic machinery itself, out of scope for
    /// what unblocking a signalfd *consumer* (weston's D-Bus/glib mainloop, which creates its own
    /// signalfd fresh after `execve`, never relies on inheriting one across `fork()`) needs.
    /// have, so closing/dup2-ing a raw fd in *either* process would spuriously invalidate it in
    /// the *other* (see `fork_duplicate`'s doc comment for the full failure mode this avoids --
    /// this was the actual root cause of `dup2()` returning `EBADF` for shell output-redirection
    /// fds surviving a `fork()`).
    /// `sysv_shm` is the byte-shared cross-process segment table this copy's attachments have to
    /// be registered against -- see the `shm_attachments` handling inside for why a fork cannot
    /// simply clone the map and stop there.
    pub(crate) fn fork_duplicate(
        &self,
        line: &line::Line<Platform>,
        sysv_shm: &line::sync::Mutex<Platform, super::mm::SysvShmTable>,
    ) -> Self {
        // `Descriptors::duplicate` (used per-subsystem below) is also `dup()`/`dup2()`'s own
        // primitive, and by design does *not* propagate `FD_CLOEXEC` -- POSIX requires a
        // duplicated fd to never inherit the original's close-on-exec flag. `fork()`, however, has
        // the opposite requirement: `FD_CLOEXEC` must survive fork() unchanged and only take
        // effect at the *child's* next `execve()`. Using `duplicate` unchanged here would
        // therefore silently clear `FD_CLOEXEC` on every fd a forked child inherits, causing an
        // fd the parent marked close-on-exec to leak into the child's own subsequent `execve()`
        // (observed in practice: `apk`'s fork()+exec() of a trigger script's `#!/bin/sh`
        // interpreter inheriting fds the parent never intended it to see). Re-read the source
        // fd's `FD_CLOEXEC` metadata and re-apply it to the freshly duplicated fd to restore
        // fork()'s actual semantics.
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

        // SysV shm: this copy is what makes the child hold the SAME attachments the parent does,
        // and the child's own exit decrements each one once (`take_all_shm_attachments` ->
        // `mm::Task::detach_sysv_shm_on_process_exit`). Real Linux is symmetric about that pair:
        // `dup_mmap()` calls `shm_open()` for every VMA it copies, i.e. a fork INCREMENTS
        // `shm_nattch` once per inherited attachment, and `exit_shm()`'s `shm_close()` is the
        // thing that takes it away. Cloning the records without the matching increment let a
        // child that merely INHERITED an attachment drive its segment's count down on exit: a
        // parent that did shmget+shmat+shmctl(IPC_RMID) and then forked -- chromium's
        // zygote/renderer, every XShm client -- saw `attaches` hit zero while IT still mapped
        // the segment, so the slot was freed and the backing store unlinked underneath it.
        //
        // Done FIRST, and released before the fd duplication below, for two reasons: (1)
        // `sysv_shm` is one of the shim-wide locks
        // `GlobalStateHandle::with_shimwide_locks_held` acquires around the native `fork()` call
        // itself, so it must never still be held when that runs -- and a native `fork()` child
        // resumes on this very stack, where a held guard would be duplicated mid-hold; (2) it
        // keeps this lock's critical section from overlapping the descriptor-table lock
        // `dup_preserving_cloexec` takes below. Nothing under it does host file IO either, the
        // same rule `sys_shmget`/`sys_shmdt` obey.
        //
        // One increment per RECORD, and the child's map is this same snapshot, so the child's
        // later decrement lands on exactly the entries charged here.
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

    /// Record the absolute path a raw file fd was opened with, so it can later serve as a
    /// `dirfd` for `openat`/`fstatat`-family syscalls.
    pub(crate) fn record_fd_path(&self, raw_fd: usize, path: CString) {
        self.fd_paths.write().insert(raw_fd, path);
    }

    pub(crate) fn lookup_fd_path(&self, raw_fd: usize) -> Option<CString> {
        self.fd_paths.read().get(&raw_fd).cloned()
    }

    /// Whether `raw_fd` was opened with `O_APPEND` -- see [`Self::fd_append`].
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

    /// Records that this process's own `shmat` mapped `shmid` at `addr` (a LOCAL address, valid
    /// only in this process -- see [`Self::shm_attachments`]'s own doc comment).
    pub(crate) fn record_shm_attachment(&self, addr: usize, shmid: i32) {
        self.shm_attachments.write().insert(addr, shmid);
    }

    /// `shmdt(shmaddr)`'s lookup: consumes and returns the `shmid` this process's `shmat`
    /// attached at `addr`, or `None` if this process never attached anything there.
    pub(crate) fn take_shm_attachment(&self, addr: usize) -> Option<i32> {
        self.shm_attachments.write().remove(&addr)
    }

    /// Process-exit teardown: consumes EVERY `shmid` this process still had attached, one entry
    /// per live attachment record (a process that `shmat`'d the same segment twice yields it
    /// twice, matching real Linux's one-`shm_nattch`-per-VMA accounting). Real Linux does the
    /// same in `exit_shm()` when a process's last thread drops its address space; see
    /// `mm::Task::detach_sysv_shm_on_process_exit` for what leaving this out costs.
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
        // XXX(jb): should we try to somehow enforce that it is set at the smallest
        // available/unassigned FD number?
        let mut rds = self.raw_descriptor_store.write();
        // Check the limit BEFORE handing `typed_fd` over: `fd_into_raw_integer` consumes it, so
        // an over-`RLIMIT_NOFILE` slot could otherwise only be undone by peeling the descriptor
        // back out of the table -- and that rollback needs `Arc::into_inner` to succeed, i.e. it
        // is sound only while `StoredFd`'s `Arc` has no other clone, which nothing here can
        // guarantee forever. Checking first keeps the `Err` variant (the descriptor itself, for
        // the caller to close) available on every path, so an over-limit `open`/`socket` answers
        // EMFILE the way it always did instead of taking the whole session down.
        let max_fd = self.max_fd.load(Ordering::Relaxed);
        if rds.next_free_raw_integer() > max_fd {
            return Err(typed_fd);
        }
        let raw_fd = rds.fd_into_raw_integer(typed_fd);
        Ok(raw_fd)
    }
}

/// Registry of `flock(2)` advisory-lock state, keyed by the underlying file's `(dev, ino)`. See
/// `GlobalStateHandle::flock_registry`'s doc comment for why it lives per host process rather than
/// on the byte-shared `GlobalState`: both halves of it -- the `BTreeMap`'s nodes and the
/// `Arc<FlockFile>`'s `Pollee` observers -- come from the ordinary private heap of whichever process
/// allocated them, so a byte-shared copy of the root pointer is garbage in every other process of
/// the fork family (twelfth instance of that defect class; the live panic was
/// `btree/node.rs` "range end index out of range for slice of length ...").
///
/// It is therefore only the FALLBACK: genuine cross-process contention is
/// [`SharedFlockTable`]'s job, and this registry serves a file only when that table cannot
/// represent it (see [`SharedFlockTable::lock`]'s `None` return) -- in which case `flock(2)`
/// degrades to excluding within this host process, exactly as it did before `SharedFlockTable`
/// existed, rather than failing the guest.
pub(crate) type FlockRegistry<Platform> =
    alloc::collections::BTreeMap<(usize, usize), alloc::sync::Arc<FlockFile<Platform>>>;

bitflags::bitflags! {
    /// `flock(2)` `operation` argument bits. `SH`/`EX`/`UN` are mutually exclusive operations while
    /// `NB` is a modifier flag that can be OR'd onto any of them.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct FlockOp: i32 {
        /// Request a shared lock.
        const SH = 1;
        /// Request an exclusive lock.
        const EX = 2;
        /// Don't block if the lock can't be acquired immediately.
        const NB = 4;
        /// Release an existing lock.
        const UN = 8;
    }
}

/// Identifies a single open file description to a [`FlockFile`], so that `flock()` calls made
/// through fds that are `dup()`-derived from the same `open()` (which share one `FlockHolder`, as
/// entry-shared metadata -- the `Arc` clones `with_metadata`/`with_metadata_mut` produce are cheap
/// aliases of the same underlying id, not new holders) are recognized as "the same locker" --
/// matching real `flock()` semantics, where re-locking (including up/downgrading between
/// `LOCK_SH`/`LOCK_EX`) or unlocking from the same open file description never contends with
/// itself, while a *different* open file description (from an independent `open()`, or in a
/// genuinely different process after `fork()`) on the same underlying file is a distinct,
/// contending holder.
///
/// Also releases any lock this open file description holds when the *last* fd referencing it is
/// closed (i.e. when the last `Arc<FlockHolderInner>` -- including the one held inside the
/// `DescriptorEntry`'s metadata itself, not just transient clones taken by individual `flock()`
/// calls -- is actually dropped), matching the kernel's "closing any fd referring to the open file
/// description drops its flock" behavior, without needing a separate explicit close-time hook into
/// every filesystem backend's `close()` implementation.
/// That release has to reach whichever table the lock was taken in: [`SharedFlockTable`] normally,
/// this process's own [`FlockFile`] when that table could not serve this file. So the holder stores
/// the shared region's ADDRESS instead of reaching it through `GlobalState` -- `Drop` runs without
/// one, and `(dev, ino)` plus this process's host pid identify the holding inside that region.
type FlockHolder<Platform> = alloc::sync::Arc<FlockHolderInner<Platform>>;

struct FlockHolderInner<Platform: ShimPlatform> {
    id: u64,
    /// This process's host pid, pairing with `id` to identify this open file description in
    /// [`SharedFlockTable`] (ids are handed out by a shim-wide counter shared by the whole fork
    /// family, so two processes never collide even though each numbers its own holders from 1).
    host: u32,
    dev: usize,
    /// The path this descriptor was opened with -- the part of the lock's key that survives a
    /// cross-process `fork()`, unlike `ino` (see [`SharedFlockSlot`]'s doc comment). Empty when this
    /// process has no name for the descriptor, which means the shared table cannot key it.
    path: [u8; SHARED_FLOCK_PATH_MAX],
    path_len: usize,
    /// Address of the [`SharedFlockRegion`] this holder takes its cross-process lock in, recorded
    /// at creation because `Drop` has neither a `&Platform` nor a `&GlobalState` to find it with.
    /// Zero when the file was never locked through the shared table (`flock(2)` was never called,
    /// or only `LOCK_UN` was), which `release` treats as "nothing to release there".
    region: usize,
    /// Non-`None` only on the fallback path, and holds the SAME `Arc<FlockFile>` this file's entry
    /// in `GlobalStateHandle::flock_registry` holds -- kept here because `Drop` has no way to reach
    /// that registry, exactly as it had no way to reach `GlobalState` before.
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

    /// This holder's key in [`SharedFlockTable`], possibly empty (see `path`'s own doc comment).
    fn key(&self) -> &[u8] {
        &self.path[..self.path_len]
    }

    /// The shared region this holder's cross-process lock lives in, if it has one.
    ///
    /// SAFETY-free alternative to a process-global "current table" static: the address was recorded
    /// by the process that created this holder, and the shared kernel arena is mapped at the same
    /// address in every process of a fork family, so it stays valid if a fork carries the holder
    /// into a child.
    fn shared_region(&self) -> Option<&'static SharedFlockRegion<Platform>> {
        // SAFETY: `self.region` is either 0 (checked) or the address `SharedFlockTable::new` got
        // from `shared_kernel_arena_alloc_bytes` (or, on the arena-exhausted path, a leaked
        // `alloc_zeroed`). That region is never freed and is only ever mutated under `guard`, so
        // re-forming a shared reference to it from its address is sound.
        (self.region != 0).then(|| unsafe { &*(self.region as *const SharedFlockRegion<Platform>) })
    }

    /// Releases whatever lock this open file description holds, in whichever table it took it.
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

/// Current lock state of a [`FlockFile`].
enum FlockLockState {
    Unlocked,
    /// Held by one or more open file descriptions in shared mode.
    Shared(alloc::collections::BTreeSet<u64>),
    /// Held by exactly one open file description in exclusive mode.
    Exclusive(u64),
}

/// Advisory-lock state for a single underlying file (identified by `(dev, ino)`), shared by every
/// open file description of that file -- including ones from entirely independent `open()` calls,
/// which is where real contention (as opposed to `dup()`-sharing, handled by [`FlockHolder`])
/// happens. One instance lives in `GlobalStateHandle::flock_registry` per distinct locked file.
pub(crate) struct FlockFile<Platform: RawSyncPrimitivesProvider + TimeProvider> {
    state: line::sync::Mutex<Platform, FlockLockState>,
    /// Woken whenever the lock is released or downgraded, so blocked waiters can retry.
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
                // Downgrade: same open file description already holds the exclusive lock.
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
                // Upgrade: same open file description is the sole shared-lock holder.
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

/// Cross-process `flock(2)` lock table: the genuinely shared half of `flock(2)`'s state.
///
/// `flock(2)` has to EXCLUDE across a fork family: a fork child runs in ITS OWN HOST PROCESS
/// (`LINE_PROCESS_FORK`), so a lock the parent took is only visible to the child through memory
/// every process of the family maps at the same address -- the shared kernel arena. `GlobalState`'s
/// bytes are shared, but anything holding a POINTER is not: the per-process `FlockRegistry`'s
/// `BTreeMap` nodes and every `FlockFile`'s `Pollee` observers are heap addresses that mean nothing
/// in a fork child. That is why `f5d73ff` moved the registry off `GlobalState` -- and why a child
/// that nonetheless touched it panicked in `btree/node.rs` with a garbage slice length.
///
/// So this table is POINTER-FREE: fixed slots of plain atomics, the `SharedUnixConnTable` shape.
/// Two consequences worth stating:
///
/// * The whole table is guarded by ONE cross-process mutex, and every slot lookup, claim and state
///   transition happens inside that single critical section, so there is no window in which two
///   processes can disagree about which slot owns which file. The sections are a handful of atomic
///   stores, so the coarse lock costs microseconds and buys an argument that is easy to check.
/// * A waiter cannot be woken through `Pollee`/`Waker` (those are process-local), so the table
///   carries a `RawMutex` used purely as a FUTEX WORD: a release bumps the word and `wake_all`s; a
///   waiter samples the word and then `block_or_timeout`s on the sample, which returns immediately
///   for a bump that already happened and cannot miss one that happens afterwards. The 25ms chunk
///   is the bound on how long a waiter can sit on a wakeup the platform lost, and it doubles as the
///   interrupt poll.
const SHARED_FLOCK_CAPACITY: usize = 128;
/// Longest path the table can key a lock on. A longer path degrades to the per-process `FlockFile`
/// (still correct within the host process) rather than being silently truncated into a key that
/// could collide with a different file's.
const SHARED_FLOCK_PATH_MAX: usize = 128;
/// Concurrent `LOCK_SH` holders one file can track. A guest SESSION -- the full XFCE stack runs
/// ~38 processes -- shares far more often than it excludes, and 32 keeps a slot a fixed, arena-sized
/// thing. A 33rd `LOCK_SH` holder degrades to the per-process `FlockFile`: still correct, because
/// `LOCK_SH` is compatible with `LOCK_SH` anyway.
const SHARED_FLOCK_SHARED_HOLDERS: usize = 32;
/// The bound on a lost wakeup, and the granularity at which a blocked `flock(2)` notices a signal.
const SHARED_FLOCK_WAIT_CHUNK: core::time::Duration = core::time::Duration::from_millis(25);
/// A waiter reaps holdings of processes that died without unlocking every Nth chunk (~1s).
const SHARED_FLOCK_RECLAIM_EVERY: u32 = 40;

const FLOCK_SLOT_FREE: u32 = 0;
const FLOCK_SLOT_RESERVED: u32 = 1;
const FLOCK_SLOT_SHARED: u32 = 2;
const FLOCK_SLOT_EXCLUSIVE: u32 = 3;

/// One attempt to take a slot, in the only terms its caller can act on.
enum SharedFlockOutcome {
    /// The lock is ours.
    Acquired,
    /// Somebody else holds it incompatibly.
    Conflict,
    /// The table cannot represent this lock (it is full, or out of shared-holder rows): the caller
    /// falls back to the per-process `FlockFile` rather than failing the guest.
    Unavailable,
}

pub(crate) struct SharedFlockTable<Platform: ShimPlatform> {
    /// `None` when NO memory could hold the region: neither the shared arena (exhausted) nor the
    /// process heap (allocation refused). That is a state the table must survive, not a reason to
    /// end the session -- every operation below then takes the same "cannot key this lock" path it
    /// already takes for `excludes == false`, i.e. the caller's per-process `FlockFile`. It is the
    /// single-region form of what `SharedUnixConnTable` does with a zero-length slice.
    region: Option<&'static SharedFlockRegion<Platform>>,
    /// Count of locks this process has had to degrade to the per-process `FlockFile`. Logged
    /// gap-filtered: a full table is a real (if soft) capacity signal, not a per-call event.
    degraded: AtomicU32,
}

/// The arena-resident half: ONE critical section, ONE futex word, and the pointer-free slots.
struct SharedFlockRegion<Platform: ShimPlatform> {
    /// Whether this region's bytes are in memory EVERY process that could contend for these locks
    /// can see -- the cross-process shared kernel arena in production. `false` means the arena was
    /// exhausted at construction, so every lock degrades to the per-process `FlockFile`: granting an
    /// "exclusive" lock out of process-private memory is a lie two processes could both act on. It
    /// lives here rather than on the table because a `FlockHolder`'s `Drop` reaches only the region.
    excludes: AtomicBool,
    /// Serializes every slot lookup, claim and transition in the whole family. Held for a handful
    /// of atomic stores; a holder killed mid-section is recovered by `RawMutex`'s `holder_pid`
    /// dead-holder path (see that platform's own `RawMutex::block` doc comment).
    guard: line::sync::Mutex<Platform, ()>,
    /// Futex word, never actually locked: `underlying_atomic()` is bumped on every release and
    /// `wake_all` unparks whoever is `block_or_timeout`ing on it.
    wake: Platform::RawMutex,
    slots: [SharedFlockSlot; SHARED_FLOCK_CAPACITY],
}

/// One locked file, identified by `(dev, path)` -- NOT by `(dev, ino)`.
///
/// Why the path and not the inode number: `ino` is NOT a cross-process-stable identity in line.
/// `line::fs::InodeAllocator` numbers entries from a per-backend-instance counter starting at 1,
/// and a cross-process `fork()` child rebuilds its filesystem from scratch -- a fresh
/// `in_mem::FileSystem`, the parent's writable layer imported back out of a tar
/// (`line_runner_linux_on_windows_userland::import_writable_layer`) -- so a file the parent
/// created at runtime is renumbered on the way in. Measured with `.wfgy/flockx2.sh` on
/// `/tmp/flockx/f`: `dev` is the same on both sides (1283027571) but `ino` is 527 in the parent and
/// 1 in the fork child. A shared table keyed on `(dev, ino)` therefore cannot exclude across a fork
/// family even when its memory genuinely is shared -- and could not have done so before `f5d73ff`
/// either. The path a descriptor was opened with (`FilesState::lookup_fd_path`, the same record
/// `readlink("/proc/self/fd/N")` reports) is the one file identity that survives that rebuild.
///
/// Known deviations this buys, both narrower than "no cross-process exclusion at all": two
/// hard links to one inode do not contend with each other, and a file deleted and recreated at the
/// same path does.
struct SharedFlockSlot {
    dev: AtomicUsize,
    path: [AtomicU8; SHARED_FLOCK_PATH_MAX],
    /// `0` marks a slot no one has claimed, which no real path can be.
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

    /// Whether this slot is the one holding `(dev, path)`.
    fn key_matches(&self, dev: usize, path: &[u8]) -> bool {
        self.dev.load(Ordering::Acquire) == dev
            && self.path_len.load(Ordering::Acquire) as usize == path.len()
            && self
                .path
                .iter()
                .zip(path.iter())
                .all(|(stored, b)| stored.load(Ordering::Relaxed) == *b)
    }

    /// Writes this slot's key. Callers hold `guard` and pass a path of at least one byte.
    // `path.len()` is at most the key array length (indexed above), which fits `u32`.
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

    /// Clears one shared-holder row. Returns whether it was ours.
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

    /// Bump the futex word and unpark every waiter. Callers hold `guard`.
    fn bump(&self) {
        self.wake
            .underlying_atomic()
            .fetch_add(1, Ordering::Release);
        self.wake.wake_all();
    }

    /// Releases `host`/`id`'s hold on slot `i`. Returns whether it held anything.
    /// Callers hold `guard`.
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

    /// Releases `host`/`id`'s hold on `(dev, path)`, if this region holds one.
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

    /// Frees every holding whose host process is gone. Callers hold `guard`.
    ///
    /// A fork child that is killed never runs `Drop`, and a child's exit path does not reach back
    /// into this table, so without this a dead process's lock would pin its file for the rest of
    /// the session. `is_process_alive` is the same check the platform's own dead-`RawMutex`-holder
    /// recovery makes. Pid 0 means "no holder recorded" and is skipped.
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
    /// Allocates the region in the cross-process SHARED kernel arena and initializes it.
    ///
    /// Runs exactly once per fork family, from `LinuxShimBuilder::build`'s create branch: every
    /// other process in the family attaches to the already-built `GlobalState` and never calls this
    /// (the same create-vs-attach split `SharedUnixConnTable::new` relies on).
    pub(crate) fn new(platform: &Platform) -> Self {
        let layout = core::alloc::Layout::new::<SharedFlockRegion<Platform>>();
        if let Some(ptr) = platform.shared_kernel_arena_alloc_bytes(layout) {
            Self::new_in(Some(ptr.cast::<SharedFlockRegion<Platform>>()), true)
        } else {
            // Arena exhausted: still never a panic (AGENTS.md's standing rule -- the host
            // process IS the whole guest session). Fall back to a process-private allocation,
            // leaked so every later access stays memory-safe, and let `excludes` disable the
            // table so this process stops pretending it can exclude anyone else.
            line_util_log::error!(
                bytes:% = layout.size();
                "shared flock table: shared kernel arena exhausted; flock(2) excludes within \
                 this host process only"
            );
            let fallback = core::ptr::NonNull::new(unsafe { alloc::alloc::alloc_zeroed(layout) })
                .map(core::ptr::NonNull::cast::<SharedFlockRegion<Platform>>);
            if fallback.is_none() {
                // Neither memory holds it. `new_in(None, _)` yields a table with no region, and
                // every operation on it answers "cannot key this lock" -- the caller's
                // per-process `FlockFile`, which is where `excludes == false` already lands.
                line_util_log::error!(
                    bytes:% = layout.size();
                    "shared flock table: fallback allocation failed; flock(2) will not exclude \
                     at all in this host process"
                );
            }
            Self::new_in(fallback, false)
        }
    }

    /// Builds the table over caller-owned memory, which [`Self::new`] takes from the shared arena.
    ///
    /// `excludes` is the caller's answer to "can every process that could contend for these locks
    /// see this memory?" -- see `SharedFlockRegion::excludes`. A unit test passes process-private
    /// memory and `true`, which is the honest answer for it: every contender it can create lives in
    /// its own process. `None` builds a table with no region at all, whose every operation
    /// degrades rather than panicking.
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
        // SAFETY (all three writes): `ptr` names one contiguous, uninitialized `SharedFlockRegion`
        // sized by [`Self::new`]'s `layout`, and writing a freshly built value into uninitialized
        // memory is what `write` is for. Initializing through the pointer ONE FIELD AT A TIME is
        // also the whole point: a `SharedFlockRegion` value is tens of KiB of stack at once, and
        // `GlobalState` is built by value on a stack that is already near its documented limit.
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
            // SAFETY: `ptr` is non-null and suitably aligned, and the region at it was just
            // initialized field-by-field above. `'static` is sound because this allocation is
            // arena-backed (or a deliberately leaked one) and never reclaimed, and nothing else
            // holds a reference to it.
            region: Some(unsafe { &*ptr.as_ptr() }),
            degraded: AtomicU32::new(0),
        }
    }

    /// Test-only: the same table over the process heap instead of the shared arena.
    ///
    /// A unit test cannot produce a second host process, so process-private memory exercises exactly
    /// the same exclusion and wakeup logic -- and it keeps the test from spending any of the one
    /// 128 MiB arena a test process shares between every `GlobalState` it builds, which the six
    /// `flock_tests` in this crate already use to the brim. What this cannot cover is the arena's
    /// cross-process visibility itself: that is what `.wfgy/flockx1.sh` is for.
    #[cfg(test)]
    pub(crate) fn new_local() -> Self {
        let layout = core::alloc::Layout::new::<SharedFlockRegion<Platform>>();
        let ptr = core::ptr::NonNull::new(unsafe { alloc::alloc::alloc_zeroed(layout) })
            .expect("shared flock table: test allocation failed")
            .cast::<SharedFlockRegion<Platform>>();
        Self::new_in(Some(ptr), true)
    }

    /// A table with no region at all: every operation on it degrades, as `new` produces when
    /// neither the shared arena nor the process heap can hold the region.
    #[cfg(test)]
    pub(crate) fn new_absent() -> Self {
        Self::new_in(None, false)
    }

    /// The region, or `None` when no memory could hold one.
    fn region(&self) -> Option<&SharedFlockRegion<Platform>> {
        self.region
    }

    /// The region's address, for a [`FlockHolder`] to record so that its `Drop` can release the
    /// lock without a `&Platform` or a `&GlobalState`. `0` when there is no region, which
    /// `FlockHolderInner::shared_region` already reads as "nothing to release".
    fn region_addr(&self) -> usize {
        self.region.map_or(0, |r| core::ptr::from_ref(r) as usize)
    }

    /// Lowest-index slot currently carrying `dev`/`path` in a non-free state. Callers hold `guard`.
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

    /// Claims the lowest free slot for `dev`/`path` and reserves it. Callers hold `guard`.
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

    /// One critical section that finds the slot for `dev`/`ino` (claiming a free one if this file is
    /// new here) AND applies the state transition. Doing both under one lock is what makes the
    /// "which slot owns this file" question unarguable.
    // Eight inputs are the lock-request fields; bundling them would only move the list elsewhere.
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
                // Table full: try once to take back holdings of processes that died without
                // unlocking, since those would otherwise pin their files for the whole session.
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
                // The slot this call just reserved. (`flock(2)` never yields mid-syscall, so a
                // reservation is only ever observed by the process that made it.)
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
                // Re-locking our own exclusive hold: `LOCK_SH` downgrades it and `LOCK_EX` keeps
                // it, exactly as Linux's own `flock(2)` conversion rules say.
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
                        // Upgrade, legal only when we are the sole holder -- same as Linux.
                        if slot.shared_holder_count() != 1 {
                            return SharedFlockOutcome::Conflict;
                        }
                        slot.clear_shared(host, id);
                        slot.exclusive_id.store(id, Ordering::Release);
                        slot.exclusive_pid.store(host, Ordering::Release);
                        slot.kind.store(FLOCK_SLOT_EXCLUSIVE, Ordering::Release);
                    }
                    // Already ours: Linux's `flock(2)` on an fd that already holds it is a no-op,
                    // not a second hold.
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
                    // Out of shared-holder rows. `LOCK_SH` is compatible with `LOCK_SH` anyway, so
                    // the caller's per-process fallback cannot produce a wrong answer here.
                    self.log_degraded();
                    SharedFlockOutcome::Unavailable
                }
            }
            _ => SharedFlockOutcome::Conflict,
        }
    }

    /// Moves a slot's single exclusive holder into a shared-holder row. Callers hold `guard`.
    ///
    /// Leaves the hold EXCLUSIVE if there is no row to put it in: stronger than the `LOCK_SH` that
    /// was asked for, but never a lost lock.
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

    /// Takes `flock(2)`'s cross-process lock on `(dev, path)` for holder `host`/`id`.
    ///
    /// Returns `None` when the table cannot represent this lock, meaning the caller must fall back
    /// to the per-process `FlockFile`; never a panic. `interrupted` is the task's own
    /// `check_for_interrupt`, so a blocked `flock(2)` stays responsive to signals.
    // The nine inputs are the flock(2) request fields; a struct would only rename the same list.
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
            // No path to key on (a descriptor opened from `/proc/self/fd/N`, or one whose name this
            // process never recorded), or one too long to store: the per-process `FlockFile` is the
            // honest answer, not a truncated key.
            self.log_degraded();
            return None;
        }
        // No region at all, or one no contending process can see: same answer either way --
        // the caller's per-process `FlockFile`, never a panic.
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
                    // Sample BEFORE blocking: a bump that already happened shows up as an immediate
                    // return, and one that happens after the sample sets this waiter's event, so a
                    // release cannot be missed in either order. The chunk bounds how long a waiter
                    // can sit on a wakeup the platform lost, and is the poll for `interrupted`.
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

    /// Releases `host`/`id`'s hold on `(dev, path)`, if this table holds one.
    ///
    /// `FlockHolderInner::drop` reaches the same thing through the region address it recorded, so
    /// this is the spelled-out form, for the tests, which drive the table without a holder.
    #[cfg(test)]
    pub(crate) fn unlock(&self, dev: usize, path: &[u8], host: u32, id: u64) -> bool {
        self.region()
            .is_some_and(|r| r.release(dev, path, host, id))
    }

    /// Whether the table can exclude at all (i.e. whether its region is in memory every contending
    /// process can see).
    #[cfg(test)]
    pub(crate) fn excludes(&self) -> bool {
        self.region()
            .is_some_and(|r| r.excludes.load(Ordering::Acquire))
    }

    fn log_degraded(&self) {
        let n = self.degraded.fetch_add(1, Ordering::Relaxed);
        // Gap-filtered: a full table is a capacity signal worth seeing, not a per-call event.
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

/// One `fcntl(2)` record lock claim every host process of the fork family can see.
///
/// Record locks exclude by BYTE RANGE rather than per file, so a row here is one claim -- one
/// (process, `start..end`, read-or-write) triple -- where [`SharedFlockTable`]'s row is one locked
/// file. The rest of the design is that table's, for the same reasons: pointer-free rows of plain
/// atomics in the shared kernel arena, one critical section for the scan and the commit, one futex
/// word for cross-process wakeup, dead-holder reclaim by host pid (`platform.is_process_alive`), and
/// `(dev, path)` rather than `(dev, ino)` as the key because `ino` is renumbered by a cross-process
/// `fork()` child's filesystem rebuild (see [`SharedFlockSlot`]).
///
/// A request that overlaps the caller's own claims splits them as Linux does, so the parts outside
/// the requested range stay held with their original mode. When a split needs more rows than are free
/// the call answers `ENOLCK` -- Linux's own errno for a full lock table -- instead of widening or
/// dropping a range: a claim narrower than the caller was told it holds is how two writers corrupt
/// one file, while a refusal is a failure the guest can see.
const SHARED_RECORD_LOCK_ROWS: usize = 256;
/// Longest path a claim can be keyed on. A longer path falls back to the per-process table rather
/// than being truncated into a key that could collide with a different file's.
const SHARED_RECORD_LOCK_PATH_MAX: usize = 128;
/// The bound on a lost wakeup, and the granularity at which a blocked `F_SETLKW` notices a signal.
const SHARED_RECORD_LOCK_WAIT_CHUNK: core::time::Duration = core::time::Duration::from_millis(25);
/// A waiter reaps claims of processes that died without unlocking every Nth chunk (~1s).
const SHARED_RECORD_LOCK_RECLAIM_EVERY: u32 = 40;

/// One attempt to apply a claim, in the only terms its caller can act on.
enum SharedRecordLockOutcome {
    /// The claim set now reflects the request.
    Applied,
    /// A live process holds an incompatible claim over the range.
    Conflict,
    /// This table is the live one but has no room for the split: the guest gets `ENOLCK`.
    Full,
}

/// What `F_GETLK` asks for: is there a conflicting claim, and whose.
// `pub(crate)` rather than private: `conflicting_claim` below is `pub(crate)`, and a private return
// type on a `pub(crate)` method is a `private_interfaces` warning.
pub(crate) enum SharedRecordLockQuery {
    NoConflict,
    Conflict {
        guest_pid: i32,
        write: bool,
        start: u64,
        end: u64,
    },
    /// This table cannot key the request: the caller asks its per-process table instead.
    Unavailable,
}

/// One claim row: pointer-free, so the same bytes mean the same thing in every host process.
struct SharedRecordLockRow {
    dev: AtomicUsize,
    path: [AtomicU8; SHARED_RECORD_LOCK_PATH_MAX],
    /// `0` marks a free row, which no real path can be.
    path_len: AtomicU32,
    /// Host process owning the claim: the identity dead-holder reclaim tests for liveness.
    host_pid: AtomicU32,
    /// Guest pid of the owner, which is what `F_GETLK` reports.
    guest_pid: AtomicI32,
    write: AtomicBool,
    start: AtomicU64,
    /// Exclusive; `u64::MAX` means "to end of file".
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

    /// Callers hold `guard` and pass a path of at least one byte.
    // `path.len()` is at most the key array length (indexed below), which fits `u32`. The eight
    // inputs are the record-lock row fields.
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

/// The arena-resident half: ONE critical section, ONE futex word, and the pointer-free rows.
struct SharedRecordLockRegion<Platform: ShimPlatform> {
    /// Whether these bytes sit in memory EVERY process that could contend for these locks can see --
    /// `false` means the arena was exhausted at construction, so every claim degrades to the
    /// per-process table: granting a lock out of process-private memory is a claim two processes
    /// could both act on.
    excludes: AtomicBool,
    /// Serializes every scan, claim and transition in the whole family. Held for a handful of atomic
    /// stores; a holder killed mid-section is recovered by `RawMutex`'s own dead-holder path.
    guard: line::sync::Mutex<Platform, ()>,
    /// Futex word, never actually locked: `underlying_atomic()` is bumped on every change and
    /// `wake_all` unparks whoever is `block_or_timeout`ing on it.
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

    /// Frees every claim whose host process is gone. Callers hold `guard`.
    ///
    /// A fork child that is killed never runs its exit path, so without this a dead process's claim
    /// would pin its byte range for the rest of the session. `is_process_alive` is the same check the
    /// platform's own dead-`RawMutex`-holder recovery makes. Pid 0 means "no owner recorded" and is
    /// skipped.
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
    /// `None` when NO memory could hold the region: neither the shared arena (exhausted) nor the
    /// process heap (allocation refused). Every operation then degrades to the per-process table,
    /// exactly as it already does for `excludes == false`.
    region: Option<&'static SharedRecordLockRegion<Platform>>,
    /// Count of claims this process has had to degrade to the per-process table.
    degraded: AtomicU32,
}

impl<Platform: ShimPlatform> SharedRecordLockTable<Platform> {
    /// Allocates the region in the cross-process SHARED kernel arena and initializes it.
    ///
    /// Runs exactly once per fork family, from `LinuxShimBuilder::build`'s create branch: every other
    /// process in the family attaches to the already-built `GlobalState` and never calls this.
    pub(crate) fn new(platform: &Platform) -> Self {
        let layout = core::alloc::Layout::new::<SharedRecordLockRegion<Platform>>();
        if let Some(ptr) = platform.shared_kernel_arena_alloc_bytes(layout) {
            Self::new_in(Some(ptr.cast::<SharedRecordLockRegion<Platform>>()), true)
        } else {
            // Arena exhausted: still never a panic (the host process IS the whole guest session).
            // Fall back to a process-private allocation, leaked so every later access stays
            // memory-safe, and let `excludes` disable the table.
            line_util_log::error!(
                bytes:% = layout.size();
                "shared record lock table: shared kernel arena exhausted; fcntl(2) record locks \
                 exclude within this host process only"
            );
            let fallback = core::ptr::NonNull::new(unsafe { alloc::alloc::alloc_zeroed(layout) })
                .map(core::ptr::NonNull::cast::<SharedRecordLockRegion<Platform>>);
            if fallback.is_none() {
                // Neither memory holds it: `new_in(None, _)` yields a table with no region, whose
                // every operation degrades instead of aborting the process.
                line_util_log::error!(
                    bytes:% = layout.size();
                    "shared record lock table: fallback allocation failed; fcntl(2) record locks \
                     will not exclude at all in this host process"
                );
            }
            Self::new_in(fallback, false)
        }
    }

    /// Builds the table over caller-owned memory, which [`Self::new`] takes from the shared arena.
    /// `None` builds a table with no region at all, whose every operation degrades rather than
    /// panicking.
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
        // SAFETY (all four writes): `ptr` names one contiguous, uninitialized
        // `SharedRecordLockRegion` sized by [`Self::new`]'s `layout`, and writing a freshly built
        // value into uninitialized memory is what `write` is for. Initializing through the pointer
        // ONE FIELD AT A TIME is also the point: a `SharedRecordLockRegion` value is tens of KiB of
        // stack at once, and `GlobalState` is built by value on a stack already near its documented
        // limit.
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
            // SAFETY: `ptr` is non-null and suitably aligned, and the region at it was just
            // initialized field-by-field above. `'static` is sound because this allocation is
            // arena-backed (or a deliberately leaked one) and never reclaimed.
            region: Some(unsafe { &*ptr.as_ptr() }),
            degraded: AtomicU32::new(0),
        }
    }

    /// Test-only: the same table over the process heap instead of the shared arena, with
    /// `excludes == true` -- the honest answer for a test, whose every contender lives in its own
    /// process. Keeps the test off the one shared arena, as `SharedFlockTable::new_local` does.
    #[cfg(test)]
    pub(crate) fn new_local() -> Self {
        let layout = core::alloc::Layout::new::<SharedRecordLockRegion<Platform>>();
        let ptr = core::ptr::NonNull::new(unsafe { alloc::alloc::alloc_zeroed(layout) })
            .expect("shared record lock table: test allocation failed")
            .cast::<SharedRecordLockRegion<Platform>>();
        Self::new_in(Some(ptr), true)
    }

    /// A table with no region at all, as `new` produces when neither the shared arena nor the
    /// process heap can hold the region: every operation on it degrades.
    #[cfg(test)]
    pub(crate) fn new_absent() -> Self {
        Self::new_in(None, false)
    }

    /// The region, or `None` when no memory could hold one.
    fn region(&self) -> Option<&SharedRecordLockRegion<Platform>> {
        self.region
    }

    /// Whether this table's bytes are in memory every contending process can see.
    fn excludes(&self) -> bool {
        self.region()
            .is_some_and(|r| r.excludes.load(Ordering::Acquire))
    }

    fn log_degraded(&self) {
        let n = self.degraded.fetch_add(1, Ordering::Relaxed);
        // Gap-filtered: a table that cannot key a lock is a capacity/reachability signal worth
        // seeing, not a per-call event.
        if n.trailing_zeros() >= 6 {
            line_util_log::warn!(
                rows:% = SHARED_RECORD_LOCK_ROWS,
                degraded:% = n + 1;
                "fcntl(2): shared record lock table cannot hold this lock; excluding within this \
                 host process only"
            );
        }
    }

    /// One critical section that scans for a conflicting claim AND commits the request, so two
    /// processes can never disagree about who holds a range.
    // The eleven inputs are the fcntl(2) request fields; a struct would only rename the same list.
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
        // Two passes at most: the second only happens after a pass that found a conflict ALSO freed
        // a dead holder's claim, which is what makes a killed process stop pinning its range without
        // waiting for some other process to block on it.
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
            // Commit: every row of ours that the request touches goes back into the pool, so a split
            // can reuse the row it came from instead of needing fresh ones.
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

    /// Applies this process's claim over `start..end` of `(dev, path)`.
    ///
    /// Returns `None` when the table cannot key the lock, meaning the caller must fall back to its
    /// per-process table; never a panic. `interrupted` is the task's own `check_for_interrupt`, so a
    /// blocked `F_SETLKW` stays responsive to signals.
    // The twelve inputs are the fcntl(2) request fields; a struct would only rename the same list.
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
        // No region at all, or one no contending process can see: same answer either way -- the
        // caller's per-process table, never a panic.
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
                    // Sample BEFORE blocking: a bump that already happened shows up as an immediate
                    // return, and one that happens after the sample sets this waiter's event, so a
                    // release cannot be missed in either order. The chunk bounds how long a waiter
                    // can sit on a wakeup the platform lost, and is the poll for `interrupted`.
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

    /// The first claim that would stop `(host, guest)` from taking `write` over `start..end`.
    // The seven inputs are the fcntl(2) query fields; a struct would only rename the same list.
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

    /// Drops every claim `host`/`guest` holds; called when that guest process exits.
    pub(crate) fn release_process(&self, host: u32, guest: i32) {
        // No region: nothing was ever recorded here (every `apply` degraded), so nothing to drop.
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

/// One POSIX record lock: `pid`'s claim on bytes `start..end` of the file `key`.
#[derive(Clone)]
pub(crate) struct RecordLock {
    key: (usize, usize),
    pid: i32,
    write: bool,
    start: u64,
    /// Exclusive; `u64::MAX` means "to end of file".
    end: u64,
}

impl RecordLock {
    fn overlaps(&self, start: u64, end: u64) -> bool {
        self.start < end && start < self.end
    }
}

#[derive(Debug)]
enum FsPath {
    Absolute {
        path: CString,
    },
    /// Current working directory
    Cwd,
    /// Path is relative to a file descriptor
    FdRelative {
        fd: u32,
        path: CString,
    },
    Fd(u32),
}

/// Maximum size of a file path
pub const PATH_MAX: usize = 4096;

impl FsPath {
    /// Create a new `FsPath` from a dirfd and path.
    ///
    /// CWD-relative paths are resolved immediately to absolute paths.
    ///
    /// `root` is the calling task's chroot (see [`join_root`]); it is applied to every path that
    /// is NOT resolved through a `dirfd`, because a `dirfd`-relative lookup starts from a directory
    /// an earlier `open` already reached, and on real Linux such an fd keeps reaching outside a
    /// later `chroot` (the fd predates the root change, and `*at` resolution is relative to the
    /// fd's own dentry, not to the process root).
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
                // Resolve CWD-relative path to absolute. The CWD is itself an absolute path in
                // root-space (after `chroot` + `chdir("/")` it is "/"), so the result needs the
                // same root prefix any other guest-visible absolute path gets.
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

    /// Publishes this process's open descriptors to the `/proc/<pid>/fd` directory backend
    /// whenever `path` names something under it.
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
        // `fdinfo` needs the same snapshot `fd` does: it is the same list of live descriptors.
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

    /// Resolve a path against the current working directory and the current chroot.
    ///
    /// Both spellings get the root prefix: the CWD is kept in root-space too (see
    /// [`FsState::cwd`]), so it is a guest-visible absolute path exactly like the other branch.
    pub(crate) fn resolve_path(&self, path: impl path::Arg) -> Result<CString, Errno> {
        let path_str = path.as_rust_str().map_err(|_| Errno::EINVAL)?;
        if path_str.is_empty() {
            return Err(Errno::ENOENT);
        }
        let root = self.fs.borrow().root.read().clone();
        if path_str.starts_with('/') {
            // The `/proc/<pid>/fd` snapshot is published under the path the GUEST named, so it is
            // refreshed with the pre-root path: what the guest can see through `/proc/self/fd` is
            // its own namespace's view, not the backend's.
            self.refresh_proc_fd_snapshot(path_str);
            CString::new(join_root(&root, path_str)).map_err(|_| Errno::EINVAL)
        } else {
            let mut cwd = self.fs.borrow().cwd.read().clone();
            cwd.push_str(path_str);
            CString::new(join_root(&root, &cwd)).map_err(|_| Errno::EINVAL)
        }
    }

    /// The one place a `dirfd` + pathname pair becomes an [`FsPath`] with the caller's chroot
    /// applied, so no syscall has to remember to do it itself.
    fn fs_path(&self, dirfd: i32, pathname: impl path::Arg) -> Result<FsPath, Errno> {
        let get_cwd = || self.fs.borrow().cwd.read().clone();
        // Held only for the duration of the classification below: `FsPath::new` reads it, and
        // every caller goes on to call into the fs backend (which may block) without it.
        let root = self.fs.borrow().root.read().clone();
        FsPath::new(dirfd, pathname, get_cwd, &root)
    }

    /// The current working directory as a path the fs backend can resolve: the CWD is an absolute
    /// path in root-space, so it takes the same root prefix as any other guest-visible one.
    fn rooted_cwd(&self) -> String {
        let fs = self.fs.borrow();
        let root = fs.root.read().clone();
        let cwd = fs.cwd.read().clone();
        join_root(&root, &cwd)
    }

    /// Join a directory's absolute path with a path given relative to it, matching the semantics
    /// `openat`/`fstatat`-family syscalls need for a `dirfd`-relative lookup.
    fn join_dir_relative_path(dir_path: &CString, relative: &CString) -> Result<CString, Errno> {
        let mut joined = dir_path.to_str().map_err(|_| Errno::EINVAL)?.to_string();
        if !joined.ends_with('/') {
            joined.push('/');
        }
        joined.push_str(relative.to_str().map_err(|_| Errno::EINVAL)?);
        CString::new(joined).map_err(|_| Errno::EINVAL)
    }

    /// Resolve `dirfd` (as recorded by a prior successful `open`/`openat` of a directory) to its
    /// absolute path, for `dirfd`-relative resolution.
    fn resolve_dirfd_path(&self, fd: u32) -> Result<CString, Errno> {
        self.files
            .borrow()
            .lookup_fd_path(fd as usize)
            .ok_or(Errno::EBADF)
    }

    /// Resolve a path relative to a dirfd.
    ///
    /// Note that an empty path is not valid for this function, and will be rejected with `ENOENT`.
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
        // A freshly-opened `/dev/stdin`/`/dev/stdout`/`/dev/stderr` gets its own new fd distinct
        // from fds 0/1/2, but ioctl's TCGETS/TCSETS*/TIOCGWINSZ handling in `sys_ioctl` requires
        // `StdioStream` metadata to route the request correctly (see `is_a_tty`'s dispatch). Node's
        // libuv (`uv__tty_make_raw`, backing `process.stdin.setRawMode`) reopens `/dev/stdin` to
        // get a private fd for termios operations rather than reusing fd 0 directly -- without this,
        // that reopened fd passes `is_stdio`'s character-device/rdev check (it has the same
        // STDIO_NODE_INFO as the original) but has no `StdioStream` tag, so the ioctl handler bails
        // with ENOTTY before ever reaching TCSETSF, surfacing as `setRawMode ENOTTY`.
        if let Some(path) = &path
            && let Some(stream) = stdio_stream_for_path(path)
        {
            let _ = self
                .global
                .line
                .descriptor_table_mut()
                .set_entry_metadata(&file, stream);
            // Also tag with `StdioStatusFlags` (derived from this open's actual `flags`, unlike
            // the bootstrap fd 0/1/2's hardcoded `APPEND | RDWR` in
            // `initialize_stdio_in_shared_descriptors_table`) so `GETFL`/`SETFL` report the real
            // status flags for a reopened stdio fd, and so `do_read`'s non-blocking-stdin check
            // sees `O_NONBLOCK` when the guest passed it to `open("/dev/stdin", ...)` directly
            // instead of via a later `fcntl(F_SETFL)` -- without this, a freshly reopened
            // `/dev/stdin` fd carried no `StdioStatusFlags` metadata at all, so `do_read` could
            // never treat it as non-blocking regardless of the flags it was opened with.
            let _ = self.global.line.descriptor_table_mut().set_entry_metadata(
                &file,
                crate::StdioStatusFlags(flags & OFlags::STATUS_FLAGS_MASK),
            );
        }
        // See `EvdevFd`'s own doc comment for why this tag exists: `poll`/`select`/`epoll_wait`
        // readiness for this fd needs it, the same structural reason the `StdioStream` tagging
        // above exists for `/dev/stdin`.
        if let Some(path) = &path
            && is_evdev_path(path)
        {
            let _ = self
                .global
                .line
                .descriptor_table_mut()
                .set_entry_metadata(&file, EvdevFd);
        }
        // See `DriFd`'s own doc comment for why this tag exists -- identical structural need to
        // `EvdevFd` just above, for `/dev/dri/card0` instead of `/dev/input/event0`.
        if let Some(path) = &path
            && is_dri_path(path)
        {
            let _ = self
                .global
                .line
                .descriptor_table_mut()
                .set_entry_metadata(&file, DriFd);
        }
        // `/dev/shm` is real Linux's own tmpfs mount (see the runner's `initialize_root_in_mem_layer`
        // doc comment for the directory itself), so unlike an ordinary regular file, ANY file
        // created under it is real shared memory as a matter of course -- glibc's `shm_open`
        // (there is no real `shm_open` syscall; it is `open("/dev/shm/<name>", O_CREAT, ...)`
        // under the hood) relies on exactly this property, which is otherwise reserved for
        // `memfd_create`-tagged files (see [`MemfdMarker`]'s own doc comment). Tagging here at
        // OPEN time (not just creation) mirrors `DriFd`/`EvdevFd` above and correctly handles a
        // second process opening the SAME already-existing `/dev/shm` path (the real wl_shm
        // pattern this exists to support: a compositor creates the keymap file, a client opens
        // it by the SAME name to map it -- both fds need this tag, not just the creator's).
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
        line_util_log::debug!(
            tid:% = self.tid.get(), path:% = path.to_string_lossy(), flags:? = flags;
            "DIAG sys_open: resolved path"
        );
        let result = self.do_open_resolved(path, flags, mode);
        line_util_log::debug!(
            tid:% = self.tid.get(), result:? = result;
            "DIAG sys_open: result"
        );
        result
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
        // Matches `sys_mmap`/`sys_munmap`'s own debug-log pattern (added the same investigation
        // session): without this, no trace can ever map an `init_elf_patch_state`/`sys_mmap`
        // log line's numeric `fd` back to the real file it refers to, blocking correlation of a
        // crashing memory region against which shared library/ELF actually backs it.
        line_util_log::debug!(
            tid:% = self.tid.get(), path:% = path.to_string_lossy(), fd:? = result.as_ref().ok(), flags:? = flags;
            "sys_openat"
        );
        result
    }

    /// `O_TMPFILE`: an unnamed regular file in directory `dir`, i.e. a file created under a private
    /// name and unlinked while still open.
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

    /// Open an already-resolved absolute `path`, routing `/dev/ptmx` and `/dev/pts/<id>` to the
    /// pty subsystem (see `syscalls::pty`) instead of the ordinary filesystem-backed path -- the
    /// underlying `FileSystem` layer has no live per-open state to back a pty pair (`Device` in
    /// `line::fs::devices` is stateless/`Copy`), so these two paths never reach `do_open`/`fs`
    /// at all.
    fn do_open_resolved(&self, path: CString, flags: OFlags, mode: Mode) -> Result<u32, Errno> {
        let path_str = path.to_str().unwrap_or_default();
        if path_str == "/dev/ptmx" {
            let (master, _id) = self.global.ptmx_open();
            return self.insert_raw_pty_fd(master, flags, path);
        }
        // Opening `/dev/pts` ITSELF (a directory listing, `ls /dev/pts`) is the one path whose
        // answer comes from the per-process mirror, so refresh that mirror from every pty this
        // fork family knows about first -- without this a second guest process lists nothing,
        // because it is a second HOST process and the mirror only ever holds its own allocations.
        // `LINE_PTS_LIST_SHARED_OFF=1` restores the per-process-only listing.
        if path_str == "/dev/pts"
            && self
                .global
                .platform
                .env_value("LINE_PTS_LIST_SHARED_OFF")
                .is_none()
        {
            self.global.sync_pts_registry();
        }
        if let Some(id_str) = path_str.strip_prefix("/dev/pts/")
            && let Ok(id) = id_str.parse::<u32>()
        {
            let slave = self.global.pts_open(id)?;
            return self.insert_raw_pty_fd(slave, flags, path);
        }
        // `open("/proc/self/fd/N")` re-opens whatever `N` names, as a new open file description.
        // Programs use it to reopen a memfd with different access (PulseAudio's shared memory
        // pool) or to get a fresh handle on a file they hold open.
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
                // An unnamed file (a memfd, or an unlinked file) or a pipe end: the new descriptor
                // shares the underlying object, which is all a reopen means for these.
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
                // Sockets, epoll and other descriptors with no filesystem name cannot be reopened.
                _ => Err(Errno::ENXIO),
            };
        }
        // A FIFO is a filesystem entry, but opening one has to produce a PIPE. Checked here,
        // alongside `/dev/ptmx` and `/dev/pts/<id>` above and for the same reason: the underlying
        // `FileSystem` has no live per-open state to hand back, so these paths never reach
        // `do_open` at all.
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
            // A real local `ENOENT` on a path a sibling has published content for (see
            // `SharedFilePublishTable`'s own doc comment): materialize a genuine local copy, then
            // retry the SAME open once against that now-real file -- e.g. `read -r A < /tmp/addr`
            // in `webtop_stack.sh` reaching here after `[ -s /tmp/addr ]` already saw the
            // materialized stat from `do_stat`'s matching fallback.
            Err(Errno::ENOENT) if self.materialize_shared_publish(path_str) => {
                match self.do_open(path.clone(), flags, mode) {
                    Ok(file) => file,
                    Err(errno) => {
                        diag_raw_print_proc_sys_open_miss(self.global.platform, path_str, errno);
                        return Err(errno);
                    }
                }
            }
            Err(errno) => {
                diag_raw_print_proc_sys_open_miss(self.global.platform, path_str, errno);
                return Err(errno);
            }
        };
        let truncating =
            flags.contains(OFlags::TRUNC) && flags.intersects(OFlags::WRONLY | OFlags::RDWR);
        if creating_spilled_file || truncating {
            self.publish_spilled(path_str, SpillEdit::Reset);
        }
        self.insert_raw_file_fd_with_path(file, flags, Some(path))
    }

    /// Open a FIFO: hand back a descriptor on the pipe that stands behind it.
    ///
    /// Every open of the same `(dev, ino)` shares one pipe, created on the first open and kept
    /// alive by `GlobalState::fifo_registry` afterwards -- the same mechanism `/dev/pts/<id>` uses,
    /// and for the same reason: a shared namespace any opener can reach by name.
    ///
    /// Which END an opener gets follows its access mode, as on real Linux: `O_WRONLY` writes,
    /// anything else reads. `O_RDWR` on a FIFO is Linux-specific and gets the read end here, the
    /// half a reader-writer actually blocks on.
    ///
    /// **Within one process only.** The registry is shim-wide, which covers every thread of this
    /// process -- but a cross-process `fork()` child is a genuinely separate OS process with its
    /// own registry, so a reader there does not see a writer here. The FIFO's existence and type
    /// do travel between them (they are filesystem state, carried by the writable layer), so a
    /// child opens a FIFO rather than a plain file and gets pipe semantics; only the bytes stay
    /// local. Making them meet needs a host transport shared by the whole guest, which does not
    /// exist yet -- until it does, a reader in one process and a writer in another wait on each
    /// other for ever, exactly as two processes on a real machine would if their FIFOs were
    /// somehow different objects.
    ///
    /// The open itself never blocks, unlike a real FIFO's rendezvous. The registry holds a
    /// reference to BOTH ends for the FIFO's lifetime, so the observable difference is confined to
    /// that -- a reader still blocks in `read()` rather than seeing a spurious EOF, which is the
    /// property programs actually depend on.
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
        // First open of this FIFO here: create its pipe, re-checking under the write lock since
        // another thread may have got there in between.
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

    /// Applies an `open()`'s `O_NONBLOCK` to the FIFO end it was handed.
    ///
    /// Blocking mode belongs to an open file description on Linux, so every `open()` of a FIFO gets
    /// its own. This implementation hands each opener a duplicate of ONE registry-held pipe end,
    /// which is a single description: the mode is therefore shared, and the most recent `open()`
    /// wins. That is exact for the usual pattern (a daemon opens its control FIFO `O_NONBLOCK`
    /// and clients write to a different end) and wrong only when two openers of the SAME end ask
    /// for different modes. Without this the flag was dropped entirely, so a non-blocking reader
    /// (`s6-svscan` draining its control FIFO until `EAGAIN`) blocked forever in `read`.
    fn apply_fifo_open_status(
        &self,
        fd: &line::pipes::PipeFd<Platform>,
        flags: OFlags,
    ) -> Result<(), Errno> {
        self.global
            .set_linux_pipe_status_flags(fd, flags & OFlags::NONBLOCK, OFlags::NONBLOCK)
    }

    /// Install a FIFO's pipe end into this process's raw fd table, mirroring
    /// `insert_raw_file_fd_with_path`'s `O_CLOEXEC`/path bookkeeping.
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

    /// Install a freshly allocated/looked-up pty fd (master via `/dev/ptmx`, slave via
    /// `/dev/pts/<id>`) into this process's raw fd table, mirroring
    /// `insert_raw_file_fd_with_path`'s `O_CLOEXEC`/path-bookkeeping handling for regular files.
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
        // `open(.., O_NONBLOCK)` (vte opens its master this way) must start the description
        // non-blocking, not only fcntl(F_SETFL).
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
                    // A `memfd_create` fd (tagged at creation, see `MemfdMarker`'s own doc
                    // comment) additionally needs a real, page-aligned
                    // `PageManagementProvider::create_shared_memory` object sized to match, so a
                    // LATER `mmap(MAP_SHARED|PROT_WRITE)` has real OS-level shared memory to bind
                    // to (see `syscalls::mm::try_memfd_mmap`) -- an ordinary regular file's own
                    // `ftruncate` (untagged) only ever touches its in-mem byte vector, exactly as
                    // before this change.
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

    /// Handle syscall `fallocate` -- ensure `[offset, offset+len)` is allocated in `fd`.
    ///
    /// line only supports `mode == 0` (the default allocate-and-grow mode; every real caller
    /// this shim needs to support -- `posix_fallocate()`, and weston's `os_create_anonymous_file()`
    /// via it -- uses exactly this mode). Real `fallocate(mode=0)` never shrinks the file even if
    /// `offset+len` is smaller than the current size, unlike `ftruncate`; this only grows.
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
                    // Same real-shared-memory-backing follow-up `sys_ftruncate` performs for a
                    // `memfd_create` fd -- see its own doc comment on why this is needed.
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

    /// Creates (or replaces, on a size change) the real shared-memory object backing a
    /// `memfd_create` fd. Registered/updated in `GlobalState::memfds`, keyed by the file's own
    /// `(dev, ino)` (stable across `dup()`/`fork()`, unlike the raw fd number).
    ///
    /// This handle is a sized memfd's ONE store, and the in-mem file is only its mirror: the
    /// object is seeded from the file here (so a `write(2)` made before this `ftruncate` survives)
    /// and carried across a resize, and from then on `Task::memfd_write_through` /
    /// `Task::memfd_read_through` keep `write(2)`/`read(2)` on the object rather than on the file.
    /// The file keeps doing what it always did for `fstat`'s size and the fd's read/write
    /// position; it is never again copied over the object, since it cannot reflect anyone's
    /// `mmap`'d writes (see `syscalls::mm::try_memfd_mmap`).
    fn resize_memfd_shared_backing(&self, fd: &TypedFd<FS>, length: usize) -> Result<(), Errno> {
        let files = self.files.borrow();
        let status = files.fs.fd_file_status(fd).map_err(Errno::from)?;
        let key = (status.node_info.dev, status.node_info.ino);
        drop(files);
        let page_aligned_size = length.next_multiple_of(PAGE_SIZE).max(PAGE_SIZE);

        // A Windows file mapping's size is fixed at creation (see `create_shared_memory`'s own
        // doc comment), so growing/shrinking a memfd genuinely requires a new handle -- but a
        // resize must not silently orphan whatever any existing mapper (the guest's own earlier
        // mapping, or a peer's, e.g. the compositor already holding the client's previous-size
        // `wl_shm` pool mapped) already wrote there. `libwayland-cursor`'s own pool-growth path
        // (`shm_pool_resize`: `ftruncate` then re-`mmap`) is exactly this pattern live. Copy the
        // OLD handle's real, live content into the new one before swapping the registry entry,
        // via the same private-transient-mapping trick `try_memfd_mmap` already uses -- copying
        // from the shared object itself, never from the (possibly stale) in-mem `Vec<u8>`.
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
            // SAFETY: a fresh, private, non-fixed, read-only-intent mapping of `old_handle` --
            // no guest code has ever observed this address; read and unmap immediately.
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
            // No object existed yet, so every byte the guest has written so far lives ONLY in the
            // in-mem file -- the store `write(2)`/`read(2)` use until one appears. Seed the new
            // object from those bytes, because from here on the OBJECT is the one store all three
            // of `read(2)`, `write(2)` and `mmap` share (see `memfd_read_through`): starting from a
            // fresh zeroed object here would silently discard a `write(2)` that happened before
            // this `ftruncate`, which is `shmvis9`'s write-then-grow case.
            let files = self.files.borrow();
            let size = files.fs.fd_file_status(fd).map_or(0, |s| s.size);
            if size > 0 {
                // `size` is the length the guest's own `ftruncate`+`write` gave this memfd, so
                // `alloc::vec![0u8; size]` would abort the host process on an absurd one -- and
                // the host process IS the whole guest session. Reserve fallibly instead.
                let mut buf = alloc::vec::Vec::new();
                buf.try_reserve_exact(size).map_err(|_| Errno::ENOMEM)?;
                buf.resize(size, 0);
                let n = files.fs.read(fd, &mut buf, Some(0)).unwrap_or(0);
                buf.truncate(n);
                carry_bytes = buf;
            }
        }

        let (handle, object_name) = if self.global.platform.env_flag("LINE_MEMFD_TOKEN_OFF") {
            let requested_name = alloc::format!(
                "Local\\line_memfd_{}_{}",
                self.global.platform.current_host_pid(),
                MEMFD_OBJECT_COUNTER.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
            );
            if let Ok(handle) = self
                .global
                .platform
                .create_named_shared_memory(&requested_name, page_aligned_size)
            {
                (handle, Some(requested_name))
            } else {
                let handle = self
                    .global
                    .platform
                    .create_shared_memory(page_aligned_size)
                    .map_err(|_| Errno::ENOMEM)?;
                // The named table is spent (128 slots, never freed -- see
                // `create_named_shared_memory`). The object still exists; it just has no NAME.
                // Ask the platform whether its handle is itself a cross-process identity and
                // use that in place of a name, so the memfd is still carryable. Without this
                // the object was uncarryable and the whole `sendmsg(SCM_RIGHTS)` was refused,
                // which killed the receiving child (`cs4`: 8 refused fds, all `size=131072`,
                // all `memfd=registered-but-unnamed`).
                (handle, self.global.platform.shared_memory_token_for(handle))
            }
        } else {
            // A counter-derived name is unique only inside one process: a fork child starts from
            // the same counter value as its parent, so two siblings' fresh objects get the SAME
            // name and `create_named_shared_memory` hands back the existing segment. A pool handle
            // is unique by construction (`pool_segment(0, ..)` reserves a fresh offset under
            // `pool_lock` and takes no `pool_table` slot), so it is the identity instead.
            let handle = self
                .global
                .platform
                .create_shared_memory(page_aligned_size)
                .map_err(|_| Errno::ENOMEM)?;
            (handle, self.global.platform.shared_memory_token_for(handle))
        };
        line_util_log::warn!(
            name:% = object_name.as_deref().unwrap_or("-"), size:% = page_aligned_size,
            handle:? = handle, host_pid:% = self.global.platform.current_host_pid();
            "diag-memfd: named shared object created"
        );
        if !carry_bytes.is_empty()
            && let Some(new_len) = line::mm::linux::NonZeroPageSize::new(page_aligned_size)
        {
            // SAFETY: same transient-private-mapping pattern as the read above, on the freshly
            // created (so definitely unobserved) `handle`.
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
                // Carry `old_was_mapped` forward, NOT unconditionally `false` (a real gap in an
                // earlier version of this fix, caught in review): once ANY second party has ever
                // `mmap`'d this memfd, the shared object may hold writes that never went through
                // this fd's own `write()`/`pwrite()` (the compositor drawing directly into a
                // `wl_shm` pool it mapped itself is exactly this) -- the in-mem file's `Vec<u8>`
                // does not and cannot reflect those, so it must never again be allowed to
                // overwrite the shared object once that has happened, resize or not. The
                // `carry_bytes` copy above already preserved that content into the new handle;
                // marking the new entry `mapped: true` here (when `old_was_mapped`) is what keeps
                // it preserved through the FIRST mmap after this resize too. Only when the old
                // entry was NEVER mapped by more than this fd's own writer (`old_was_mapped ==
                // false`, e.g. a fresh memfd's very first `ftruncate`) does `mapped: false` remain
                // correct/needed, so the eventual first `mmap` still runs the ordinary
                // `write()`-then-`mmap()` sync path once.
                mapped: old_was_mapped,
                name: object_name,
            },
        );
        Ok(())
    }

    /// `(dev, ino)` identity of the file behind `raw_fd`, the key every shared-memory registry in
    /// this shim is keyed by. `None` for any fd that is not a live `FS`-subsystem fd.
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

    /// Whether any fd in this process has a memfd backing object registered, so the `write(2)`
    /// path can skip the lookup entirely in the overwhelmingly common case -- the same gate
    /// [`Self::has_shared_file_mappings`] already is for the `shared_files` registry.
    pub(crate) fn has_memfd_backings(&self) -> bool {
        !self.global.memfds.lock().is_empty()
    }

    /// Mirror `bytes` into the shared-memory object backing the memfd at `raw_fd`, at `start`.
    ///
    /// The OBJECT -- not the in-mem file -- is a sized memfd's ONE store: `mmap(MAP_SHARED)`
    /// reads and writes it directly (`syscalls::mm::try_memfd_mmap`), and it is the only thing a
    /// `fork` child or an `SCM_RIGHTS` receiver ever sees, since both rebuild the fd from the
    /// object's NAME (`install_shm_file`), never from this process's private writable layer. A
    /// `write(2)` that stayed in that layer would therefore be invisible to every other view and
    /// to every other process, with no errno -- measured in `shmvis10`: an `mmap` write followed
    /// by `read(2)` returned zeros, and a fork child read a zeroed buffer while the parent still
    /// read its own bytes back. Writing through here on every successful file write keeps the
    /// object (and so every other view and process) current; the in-mem file stays a mirror whose
    /// only remaining jobs are `fstat`'s size and the fd's position.
    ///
    /// `Ok(())` when the bytes reached the object (or the fd has no backing object at all, so the
    /// in-mem file is legitimately the only store); `Err` when they could not be, which the caller
    /// must surface rather than swallow -- a `write(2)` that reports success while its bytes exist
    /// only in this process's private file is the silent divergence this whole path exists to
    /// prevent.
    ///
    /// A `write(2)` past EOF GROWS a memfd on real Linux (a memfd is a shmem-backed FILE, not a
    /// fixed-size buffer), and this object is its ONE store, so a write that would run past the
    /// object's page-rounded capacity grows the store here instead of being clipped to it. A
    /// Windows file mapping's size is fixed at creation (see `create_shared_memory`'s own doc
    /// comment), so growing means a NEW object seeded from the old one -- exactly the
    /// `resize_memfd_shared_backing` path `ftruncate`/`fallocate` growth already uses. Leaving the
    /// tail clipped (the previous behaviour) put those bytes in the in-mem file alone, where
    /// `mmap(MAP_SHARED)`, a fork child and an `SCM_RIGHTS` receiver never see them: `write` 1MB
    /// into a memfd last `ftruncate`d to 0 reported 1MB and grew `fstat`'s size, while `read(2)`
    /// -- which answers from the object -- returned one page.
    ///
    /// KNOWN LIMITATION, not papered over: the grown store is a NEW object, so a `MAP_SHARED`
    /// mapping established BEFORE the growth still points at the old one and silently diverges
    /// from `read(2)`/`write(2)` afterwards. That is pre-existing and not specific to this path --
    /// `ftruncate`-growth has always replaced the object the same way -- and closing it needs the
    /// mmapper to re-map, which nothing here can force.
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
        // Real Linux: `size = max(old size, start + n)`. `start` is where this write actually
        // landed (the caller derived it from the post-write position), so this is exact for
        // `write(2)`, `pwrite(2)` and an `O_APPEND` fd alike -- unlike any start guessed before
        // the write, which would have to second-guess append mode.
        let needed_end = start.checked_add(bytes.len()).ok_or(Errno::EFBIG)?;
        let grow_to = {
            let memfds = self.global.memfds.lock();
            match memfds.get(&key) {
                // No backing object at all (an unsized memfd): the in-mem file IS this fd's only
                // store and `shared_files` covers any later `mmap`, so there is nothing to grow.
                None => return Ok(()),
                Some(entry) => {
                    // The object was created at `size.next_multiple_of(PAGE_SIZE).max(PAGE_SIZE)`
                    // and `entry.size` only ever grows up to that, so this is its real capacity.
                    let capacity = entry.size.next_multiple_of(PAGE_SIZE).max(PAGE_SIZE);
                    (needed_end > capacity).then_some(needed_end)
                }
            }
        };
        if let Some(new_len) = grow_to {
            // `usize::next_multiple_of` panics on overflow and `resize_memfd_shared_backing`
            // rounds with it, so refuse the absurd size here -- guest-reachable code returns an
            // errno, never a panic, and the host process is the whole guest session.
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
                    // The object's size is fixed at creation (see `create_shared_memory`'s own doc
                    // comment), so a write can reach at most its capacity -- which the growth
                    // above just made at least `needed_end`. Within that, writing past the last
                    // `ftruncate`d length extends the memfd exactly as on real Linux -- a memfd is
                    // a file and `write(2)` past EOF grows it -- which is what `entry.size`
                    // records for later `read(2)`s.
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
        // SAFETY: a fresh, private, non-fixed mapping of `handle`, written and unmapped here; no
        // guest code ever observes this address and `handle` is owned by `memfds`, so it outlives
        // this transient mapping.
        if let Ok(ptr) = unsafe {
            self.process().pm().map_existing_shared_pages(
                None,
                length,
                line::mm::linux::CreatePagesFlags::empty(),
                handle,
            )
        } {
            // `start` is a page-aligned-mapping offset inside the memfd's length, far below `isize::MAX`.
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

    /// Read a memfd's bytes from its shared-memory object -- the ONE store -- rather than from the
    /// per-process in-mem file. Returns `None` when `raw_fd` has no registered backing object (an
    /// unsized memfd, or an ordinary file), so the caller falls through to the ordinary file read.
    ///
    /// The read half of [`Self::memfd_write_through`], needed for the same reason: a `write(2)`
    /// and an `mmap` write must be the same bytes to `read(2)` as to each other, and a `fork`
    /// child / `SCM_RIGHTS` receiver -- whose fd is rebuilt from the object, never from this
    /// process's file -- must see them too. Answering from the in-mem file would read a store the
    /// mmapper's writes never reach, which is `shmvis10`'s `mmap`-write-then-`read(2)` zeros and
    /// its zeroed child buffer.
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
        // `read(2)` with no explicit offset reads at the fd's own current position; the shared
        // object carries no position of its own, so ask the file for it. A pure query -- it moves
        // nothing, and the caller advances the position by what was actually read.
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
        // Past the memfd's length is EOF, exactly as for a read of a real file.
        let n = buf.len().min(size.saturating_sub(start));
        if n == 0 {
            return Some(Ok(0));
        }
        let mapped_len = (start + n).next_multiple_of(PAGE_SIZE);
        let length = line::mm::linux::NonZeroPageSize::new(mapped_len)?;
        // SAFETY: a fresh, private, non-fixed mapping of `handle`, read and unmapped here; no
        // guest code ever observes this address and `handle` is owned by `memfds`, so it outlives
        // this transient mapping.
        // Fall through to the ordinary file read rather than failing a read the fd can still
        // serve from its own bytes.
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

    /// The flags `fcntl(F_GETFL)` answers for a regular-file descriptor: its open-time flags, with
    /// the access mode REPLACED by any narrower one a `/proc/self/fd/N` reopen recorded, and with
    /// the `F_SETFL`-mutable flags taken from `StdioStatusFlags`.
    ///
    /// Both halves of that are load-bearing and MUST be read from here, never from
    /// `fs.open_flags(fd)` directly, because the raw open flags are NOT what the guest sees. A
    /// `/proc/self/fd/N` reopen of an unnamed file is a `dup` (`sys_openat`), so the new descriptor
    /// inherits the ORIGINAL access mode and its read-only-ness exists only as `ReopenedAccess`
    /// metadata; `F_SETFL` likewise writes metadata and nothing else.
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
            // No per-description state means nothing has called `F_SETFL` on this fd.
            Err(_) => flags,
        }
    }

    /// `(host-wide object name, size, open flags)` of a `memfd_create`/`/dev/shm` fd whose shared
    /// backing is a named object, else `None`. Such a descriptor can be handed to another host
    /// process, which opens the same object by name and so shares the memory rather than a copy.
    ///
    /// The flags reported here are the ones `fcntl(F_GETFL)` answers for this descriptor -- NOT the
    /// descriptor's raw open-time flags. Those two differ for exactly the fd chromium builds every
    /// shared-memory pair out of: `open("/proc/self/fd/" + fd, O_RDONLY|O_CLOEXEC)` on an unnamed
    /// file is a `dup` here (`sys_openat`'s `/proc/self/fd` arm), so the new descriptor KEEPS the
    /// original `O_RDWR` in its open flags and its read-only-ness lives only in the
    /// `ReopenedAccess` metadata that arm attaches. `F_GETFL` reads that metadata; this used to
    /// read the raw flags, so every Mojo `ScopedFDPair` reached the receiver with BOTH halves
    /// `O_RDWR`, and `PlatformSharedMemoryRegion::Take` -- which demands `O_RDWR` on the first fd
    /// and `O_RDONLY` on the second -- failed the region with error 3. Chromium answers that with
    /// `IMMEDIATE_CRASH`, so the GPU process died and was respawned ~3x/second and no renderer was
    /// ever launched.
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
                    // Diagnostic A/B only: `LINE_SHM_CARRY_GETFL_OFF=1` restores the raw
                    // open-time flags, so one binary proves both sides of the FDPair bug.
                    let flags = if self.global.platform.env_flag("LINE_SHM_CARRY_GETFL_OFF") {
                        open_flags
                    } else {
                        self.regular_file_getfl(open_flags, fd)
                    };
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

    /// Carrier-file names [`Self::install_shm_file`] tries before it gives up on placing one. A
    /// name can already be taken (see that function), so one name is not enough, but a name that
    /// stays taken is a real failure and must not spin forever.
    const CARRIER_NAME_ATTEMPTS: usize = 64;

    /// Builds a descriptor for the named shared object `name` in this process and returns its raw
    /// fd. The backing file is an anonymous `/dev/shm` file (created then unlinked, exactly what
    /// `memfd_create` does here) sized to `size` without allocating a new object, and its registry
    /// entry points at the existing object, marked as already mapped so the first `mmap` here
    /// never overwrites the live shared contents with this file's empty bytes.
    pub(crate) fn install_shm_file(
        &self,
        name: &str,
        size: usize,
        flags: u32,
        cloexec: bool,
    ) -> Result<usize, Errno> {
        const AT_FDCWD: i32 = -100;
        // Root, NOT `/dev/shm` (what this used to use): this carrier file is shim bookkeeping --
        // it is unlinked before this returns, so no guest code ever observes the name -- and it
        // therefore must not depend on the guest rootfs happening to contain a `/dev/shm`
        // directory. Chromium's rootfs has none, so EVERY memfd Mojo carried into a child failed
        // to rebuild here with ENOENT, and `recvmsg` reported that as its OWN error, killing the
        // child's Mojo channel (96 dead children a run, each logging "Terminating current process
        // after 15 seconds with no connection"). Same reasoning -- and the same root-level
        // placement -- as `sys_memfd_create`'s `/.memfd:{id}`.
        let stage_log = |stage: &str, path: &str, e: Errno| {
            line_util_log::warn!(
                stage:% = stage, name:% = name, size:% = size, path:% = path,
                errno:% = format_args!("{:?}", e),
                host_pid:% = self.global.platform.current_host_pid();
                "diag-shmcarry: install_shm_file failed"
            );
            e
        };
        let handle = self
            .global
            .platform
            .create_named_shared_memory(name, size.next_multiple_of(PAGE_SIZE).max(PAGE_SIZE))
            .map_err(|_| stage_log("create_named_shared_memory", "", Errno::ENOMEM))?;
        // Creating and unlinking that name is the kernel's own bookkeeping, never subject to the
        // caller's permissions on `/`, exactly as in `sys_memfd_create`.
        let _root = line::fs::ident::root_guard();
        let create_flags = OFlags::RDWR | OFlags::CREAT | OFlags::EXCL | OFlags::CLOEXEC;
        // `current_host_pid()` reads 0 for EVERY process on the Linux host and the counter is
        // process-local, so two processes of one fork family issue the SAME carrier name -- a fork
        // child that inherited a name its own counter is about to re-issue hits `O_EXCL`'s EEXIST,
        // the carried memfd is dropped, `recvmsg` raises `MSG_CTRUNC` for it, and Mojo reads that
        // as a closed channel (`socket_utils_posix.cc`: `return missing_fds ? 0 : result;`), which
        // is a renderer that activates its seccomp sandbox and then `_exit(0)`. Take the next name
        // instead. `LINE_SHM_CARRIER_RETRY_OFF=1` restores the single-name behaviour.
        let retry = !self.global.platform.env_flag("LINE_SHM_CARRIER_RETRY_OFF");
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
                Err(Errno::EEXIST) if retry => {}
                Err(e) => return Err(stage_log("carrier_create_openat", path.as_str(), e)),
            }
        }
        let creator = creator
            .ok_or_else(|| stage_log("carrier_create_openat", path.as_str(), Errno::EEXIST))?;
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
        let raw = raw.map_err(|e| stage_log("carrier_reopen_openat", path.as_str(), e))?;
        let key = key.ok_or_else(|| {
            let _ = i32::try_from(raw).map(|fd| self.sys_close(fd));
            stage_log("carrier_truncate_or_status", path.as_str(), Errno::EBADF)
        })?;
        // 2026-10-08: the success counterpart of the `diag-shmcarry` failure lines above -- without
        // a count of the carries that DO land, "one EEXIST" cannot be told apart from "every Mojo
        // buffer fails" and "one flaky carrier path out of a hundred good ones".
        line_util_log::warn!(
            name:% = name, size:% = size, flags:% = flags, cloexec:% = cloexec,
            fd:% = raw, host_pid:% = self.global.platform.current_host_pid();
            "diag-shmcarry: install_shm_file ok"
        );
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

    /// Cap on a [`Self::snapshot_nameless_file_for_carry`] payload. Module-level so the fork-side
    /// eligibility check and the snapshot itself can never drift apart on what size still travels.
    const SNAPSHOT_MAX_BYTES: usize = 64 * 1024 * 1024;

    /// Floor for the buffer a snapshot reads into, so a file that reports `size == 0` because its
    /// bytes are generated on read still carries them.
    const SNAPSHOT_MIN_BYTES: usize = 65536;

    /// Whether `raw_fd` is a regular file whose bytes could still travel as a
    /// [`Self::snapshot_nameless_file_for_carry`] snapshot.
    ///
    /// This is the fork-side counterpart of `scm_carry_spec`'s `T|` fallback and exists for one
    /// measured reason: a `memfd_create` fd is an unlinked regular file (see that syscall's own doc
    /// comment), so `carriable_file_for_raw_fd` cannot name it and -- until something calls
    /// `ftruncate`/`fallocate` -- `carriable_shm_for_raw_fd` has no named object to hand over
    /// either. Such an fd therefore fell through to "uncarriable" in `clone`, which REFUSED the
    /// cross-process fork and forced the thread-based relocating fallback; that fallback is what
    /// actually faults the child (`shmvis3`: every child of a process holding a memfd died with
    /// SIGSEGV, while `shmvis4`'s children -- whose parent had closed its memfd first -- all
    /// reached status=0). Cheap preconditions only; the real snapshot is built after the fork is
    /// known eligible, mirroring `raw_fd_unix_carry_check`/`raw_fd_unix_carry`.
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

    /// Content of a regular file that has no name left (unlinked temporary files Chromium hands to
    /// its children), copied into a fresh named shared object so the receiving process can rebuild
    /// a private copy: `T|<flags>|<size>|<object name>`. A read-only handoff is exact; writes made
    /// afterwards by either side are not shared.
    /// [`Self::snapshot_nameless_file_stage`] with the stage collapsed to "it worked or it did
    /// not", for the two call sites that only need the spec.
    pub(crate) fn snapshot_nameless_file_for_carry(
        &self,
        raw_fd: usize,
    ) -> Option<alloc::string::String> {
        self.snapshot_nameless_file_stage(raw_fd).ok()
    }

    /// Same work, but naming the step that failed. A refusal log line that says only "cannot
    /// cross a process boundary" is unactionable -- see [`Self::carry_refusal_detail`].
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
                        // A `/proc/<pid>/<file>` reports `size == 0` because its bytes are
                        // generated on read, so a buffer sized from `size` alone would carry
                        // nothing back. Oversizing is safe: `read` reports how much it filled.
                        let mut buf = alloc::vec![0u8; status.size.max(Self::SNAPSHOT_MIN_BYTES)];
                        let capacity = buf.len();
                        let n = files.fs.read(fd, &mut buf, Some(0)).ok()?;
                        buf.truncate(n);
                        // A generated file has no size to size the buffer from, so a full buffer
                        // means its content was longer than the floor and the tail is lost.
                        if status.size == 0 && n == capacity {
                            line_util_log::warn!(
                                bytes:% = n;
                                "diag-snap: snapshot of a size-0 file filled the buffer and may be truncated"
                            );
                        }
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
        // Same identity choice as `resize_memfd_shared_backing`: a pool handle token, not a
        // counter-derived name (see the comment there), unless `LINE_MEMFD_TOKEN_OFF` is set.
        let (handle, name) = if self.global.platform.env_flag("LINE_MEMFD_TOKEN_OFF") {
            let name = alloc::format!(
                "Local\\line_snap_{}_{}",
                self.global.platform.current_host_pid(),
                MEMFD_OBJECT_COUNTER.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
            );
            // A spent name table must not cost the sender its ability to carry this file at all.
            if let Ok(h) = self
                .global
                .platform
                .create_named_shared_memory(&name, aligned)
            {
                (h, Some(name))
            } else {
                let h = self
                    .global
                    .platform
                    .create_shared_memory(aligned)
                    .map_err(|_| "create_shared_memory failed")?;
                (h, self.global.platform.shared_memory_token_for(h))
            }
        } else {
            let h = self
                .global
                .platform
                .create_shared_memory(aligned)
                .map_err(|_| "create_shared_memory failed")?;
            (h, self.global.platform.shared_memory_token_for(h))
        };
        // Still needed: a non-pool fallback handle (pool spent or shared heap off) has no token.
        let name = name.ok_or("shared object has no cross-process identity")?;
        line_util_log::warn!(
            name:% = name.as_str(), size:% = aligned, handle:? = handle,
            host_pid:% = self.global.platform.current_host_pid();
            "diag-memfd: snapshot object created"
        );
        let length = line::mm::linux::NonZeroPageSize::new(aligned)
            .ok_or("snapshot size is not a whole number of pages")?;
        // SAFETY: a fresh, private, non-fixed mapping of `handle`, unmapped before returning.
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

    /// [`Self::snapshot_nameless_file_stage`] for a descriptor that cannot be read through --
    /// an `O_WRONLY` fd -- by reading the same bytes through a temporary read-only handle on the
    /// same path, then restoring the SENDER's own flags on the spec so the receiver's copy is as
    /// writable as the sender's was.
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
        // `T|<flags>|<size>|<name>`: the temporary handle is `O_RDONLY`, the sender's fd was not.
        let mut parts = spec.splitn(4, '|');
        let kind = parts.next()?;
        let _flags = parts.next()?;
        let size = parts.next()?;
        let name = parts.next()?;
        Some(alloc::format!("{kind}|{sender_flags}|{size}|{name}"))
    }

    /// One-token-per-ancestor view of what this process can actually see at `path`: `d` exists,
    /// `-` missing, `x` the lookup itself failed. Purely a diagnostic for the carried-directory
    /// rebuild above -- it never changes anything.
    fn diag_dir_chain(&self, path: &str) -> alloc::string::String {
        let mut out = alloc::string::String::new();
        for (i, c) in path.char_indices() {
            if c != '/' || i == 0 {
                continue;
            }
            out.push(match self.files.borrow().fs.file_status(&path[..i]) {
                Ok(_) => 'd',
                Err(_) => '-',
            });
        }
        out.push(match self.files.borrow().fs.file_status(path) {
            Ok(_) => 'd',
            Err(_) => '-',
        });
        out
    }

    /// Create every missing ancestor of `path` and then `path` itself, returning how many
    /// `mkdir`s succeeded. Only ever used to give a carried directory fd somewhere to land, and
    /// every failure is ignored: a missing parent must not become a new reason to lose the fd.
    fn mkdir_chain(&self, path: &str) -> usize {
        const AT_FDCWD: i32 = -100;
        let _root = line::fs::ident::root_guard();
        // 0777, not 0700: the directories are created under `root_guard()`, so they are owned by
        // root, and a receiver running as an unprivileged guest uid then cannot search or open
        // them at all -- the reopen answered EACCES even though `mkdir` had just succeeded, and
        // the carried directory fd was still lost. Measured: `chain=dddd created=1
        // reopened=false`, i.e. the leaf really was created and still refused the opener.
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
        let mut created = 0;
        for (i, c) in path.char_indices() {
            if c == '/' && i > 0 && self.sys_mkdirat(AT_FDCWD, &path[..i], mode).is_ok() {
                created += 1;
            }
        }
        if self.sys_mkdirat(AT_FDCWD, path, mode).is_ok() {
            created += 1;
        }
        created
    }

    fn rebuild_snapshot_file(
        &self,
        flags: u32,
        size: usize,
        name: &str,
        cloexec: bool,
    ) -> Result<usize, Errno> {
        const AT_FDCWD: i32 = -100;
        // 2026-10-08: this used to build its carrier file under `/dev/shm`, which the chromium
        // rootfs does not contain at all (`diag-snap`: every directory the receiver could reach
        // answered ENOENT, and `/` EACCES), so EVERY `T|` byte-snapshot failed to rebuild with
        // ENOENT -- the same shape `install_shm_file` had already been moved off of for memfds.
        // The snapshot's bytes already live in the named shared object, so hand it to
        // `install_shm_file`: it attaches by name and puts the carrier at the ROOT under
        // `root_guard`, which needs no guest directory, and it truncates to `size` exactly.
        if !self.global.platform.env_flag("LINE_FILE_CARRY_FIX_OFF") {
            return self.install_shm_file(name, size, flags, cloexec);
        }
        let aligned = size.next_multiple_of(PAGE_SIZE).max(PAGE_SIZE);
        let handle = self
            .global
            .platform
            .create_named_shared_memory(name, aligned)
            .map_err(|_| {
                line_util_log::warn!(
                    name:% = name, size:% = aligned;
                    "diag-snap: snapshot rebuild lost the carried object"
                );
                Errno::ENOMEM
            })?;
        let length = line::mm::linux::NonZeroPageSize::new(aligned).ok_or(Errno::EINVAL)?;
        // SAFETY: a fresh, private, non-fixed mapping of `handle`, unmapped before returning.
        let ptr = unsafe {
            self.process().pm().map_existing_shared_pages(
                None,
                length,
                line::mm::linux::CreatePagesFlags::empty(),
                handle,
            )
        }
        .map_err(|_| Errno::ENOMEM)?;
        let mut bytes = alloc::vec![0u8; size];
        for (offset, slot) in bytes.iter_mut().enumerate() {
            if let Some(v) = ptr.read_at_offset(isize::try_from(offset).unwrap_or(0)) {
                *slot = v;
            }
        }
        let user_ptr = UserPtrMut::from_platform_ptr::<Platform>(ptr);
        let _ = line_common_linux::mm::sys_munmap(&self.process().pm(), user_ptr, aligned);
        // The rebuilt copy is created and then unlinked, so it needs a directory that exists in
        // THIS guest: `/dev/shm` is not guaranteed (the chromium rootfs has no `/dev` at all), and
        // a missing directory cost every `T|` carry its ENOENT.
        // Legacy path (kill switch): `/dev/shm` only, the behaviour before this fix.
        let dirs: &[&str] = &["/dev/shm"];
        let mut path: Option<alloc::string::String> = None;
        let mut creator: Option<i32> = None;
        for dir in dirs {
            let candidate = alloc::format!(
                "{}/.line-snapshot-{}-{}",
                dir,
                self.global.platform.current_host_pid(),
                MEMFD_OBJECT_COUNTER.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
            );
            match self.sys_openat(
                AT_FDCWD,
                candidate.as_str(),
                OFlags::RDWR | OFlags::CREAT | OFlags::EXCL | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            ) {
                Ok(raw) => {
                    creator = Some(i32::try_from(raw).map_err(|_| Errno::EINVAL)?);
                    path = Some(candidate);
                    break;
                }
                Err(e)
                    if matches!(
                        e,
                        Errno::ENOENT | Errno::EACCES | Errno::EPERM | Errno::ENOTDIR
                    ) =>
                {
                    line_util_log::warn!(
                        dir:% = dir, errno:? = e;
                        "diag-snap: snapshot scratch directory unusable"
                    );
                }
                Err(e) => {
                    line_util_log::warn!(
                        dir:% = dir, errno:? = e;
                        "diag-snap: snapshot scratch directory refused"
                    );
                    return Err(e);
                }
            }
        }
        if path.is_none() {
            line_util_log::warn!(
                name:% = name;
                "diag-snap: no usable snapshot scratch directory"
            );
        }
        let path = path.ok_or(Errno::ENOENT)?;
        let creator = creator.ok_or(Errno::ENOENT)?;
        let written = self.sys_write(creator, &bytes, None);
        let _ = self.sys_close(creator);
        if let Err(e) = written {
            let _ = self.sys_unlinkat(AT_FDCWD, path.as_str(), line_common_linux::AtFlags::empty());
            line_util_log::warn!(
                path:% = path.as_str(), size:% = size, errno:? = e;
                "diag-snap: writing the snapshot copy failed"
            );
            return Err(e);
        }
        let mut reopen =
            OFlags::from_bits_truncate(flags) & !(OFlags::CREAT | OFlags::EXCL | OFlags::TRUNC);
        if cloexec {
            reopen |= OFlags::CLOEXEC;
        }
        let raw = self.sys_openat(AT_FDCWD, path.as_str(), reopen, Mode::empty());
        let _ = self.sys_unlinkat(AT_FDCWD, path.as_str(), line_common_linux::AtFlags::empty());
        if let Err(e) = &raw {
            line_util_log::warn!(
                path:% = path.as_str(), flags:% = flags, errno:? = e;
                "diag-snap: reopening the snapshot copy failed"
            );
        }
        raw.map(|fd| fd as usize)
    }

    /// Fork-child form of [`Self::install_shm_file`]: `spec` is `<cloexec 0|1>|<flags>|<size>|<name>`,
    /// installed at exactly `target_fd`.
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

    /// Fork-child form of [`Self::rebuild_snapshot_file`]: `spec` is
    /// `<cloexec 0|1>|T|<flags>|<size>|<object name>`, installed at exactly `target_fd`.
    ///
    /// The rebuilt file is created and then unlinked under `/dev/shm`, so
    /// `sys_unlinkat`'s `tag_unlinked_regular_file_as_shm_like` tags it `MemfdMarker` -- the child
    /// gets a memfd-shaped fd (bytes and all) whose later `ftruncate`/`mmap(MAP_SHARED)` gets real
    /// shared-memory backing, exactly like the parent's.
    pub(crate) fn install_snapshot_at_fd(&self, target_fd: i32, spec: &str) -> Option<()> {
        let mut parts = spec.splitn(5, '|');
        let cloexec = parts.next()? == "1";
        // The `T` marker comes from `snapshot_nameless_file_for_carry`'s own spec, kept verbatim
        // rather than re-derived so the two ends cannot disagree on what was snapshotted.
        if parts.next()? != "T" {
            return None;
        }
        let flags: u32 = parts.next()?.parse().ok()?;
        let size: usize = parts.next()?.parse().ok()?;
        let name = parts.next()?;
        let raw = i32::try_from(
            self.rebuild_snapshot_file(flags, size, name, cloexec)
                .ok()?,
        )
        .ok()?;
        if raw != target_fd {
            let moved = self
                .sys_dup(raw, Some(target_fd), cloexec.then_some(OFlags::CLOEXEC))
                .is_ok();
            let _ = self.sys_close(raw);
            return moved.then_some(());
        }
        Some(())
    }

    /// Handle syscall `mknodat` — create a filesystem node.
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
            // zero translates to S_IFREG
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
            // TODO: socket, block and char files are not supported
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
            // Capture the about-to-be-unlinked file's `(dev, ino)` BEFORE calling `unlink` (the
            // path won't resolve afterwards) so a successful unlink can tag any fd(s) still open
            // on this same file (see `self.tag_unlinked_regular_file_as_shm_like` below) -- a
            // failed lookup here (e.g. the path is a directory, or doesn't exist) just means
            // there is nothing to tag; `unlink` itself still runs and reports its own real error.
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

    /// After a regular file at `node_info` has just been `unlink`ed, tag any fd(s) STILL OPEN on
    /// it (in this process's own fd table) with [`MemfdMarker`] -- the same tag
    /// `sys_memfd_create` applies at creation time -- so a later `ftruncate`/`fallocate` on that
    /// fd goes through `resize_memfd_shared_backing` and gets real
    /// `PageManagementProvider::create_shared_memory` backing (see `syscalls::mm::try_memfd_mmap`)
    /// instead of `sys_mmap`'s `ENODEV` rejection of `MAP_SHARED|PROT_WRITE` on an ordinary file.
    ///
    /// This closes the real gap wlroots' (and weston's) `allocate_shm_file_pair`/
    /// `os_create_anonymous_file` hit: both build their shm fd by hand with the EXACT SAME
    /// `open` + `unlink` + `fchmod`/`ftruncate` recipe `sys_memfd_create` itself uses internally
    /// (see that function's own doc comment) -- they just do it via plain `open`/`unlink` instead
    /// of the `memfd_create` syscall, so the fd was never tagged. Structurally, "a regular file
    /// whose directory entry is gone while a fd is still open on it" IS this shim's definition of
    /// an anonymous/memfd-shaped file (`sys_memfd_create` has no other distinguishing state of
    /// its own) -- there is no other real use of `unlink`-while-still-open in this codebase for
    /// which becoming real-shared-memory-backed on a later `ftruncate` would be observably wrong:
    /// an ordinary already-closed file's bytes stay exactly the in-mem `Vec<u8>` they always were
    /// (an untagged fd's `ftruncate`/`fallocate` path is entirely unchanged, see their own doc
    /// comments), and a still-open, never-mmapped-shared-write fd pays only a `symlink_metadata`
    /// lookup here plus a bounded scan of this process's OWN (not global) alive fd table below --
    /// never unbounded, since a real process holds at most a few hundred fds.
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
                // Best-effort: `run_on_raw_fd` above already proved this fd is currently a live
                // `FS`-subsystem fd, but re-resolve it fresh here rather than threading a
                // borrowed `TypedFd` out of the closure above (its lifetime is tied to the
                // `raw_descriptor_store` read lock, which `set_entry_metadata` below cannot be
                // called while holding, since it needs the line-wide descriptor table's own
                // write lock instead). A fd closed concurrently between the two lookups just
                // means `with_metadata`'s callers below silently observe the untagged/closed fd,
                // same as any other close-race.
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
        // `FileSystem::rename` doesn't support any renameat2 flags (e.g. RENAME_NOREPLACE,
        // RENAME_EXCHANGE, RENAME_WHITEOUT); reject rather than silently ignoring a semantic
        // the caller explicitly asked for, matching `sys_unlinkat`'s handling of unsupported flags.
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
        // `AT_EMPTY_PATH`/`AT_SYMLINK_FOLLOW` are real, valid `linkat(2)` flags, but no known
        // guest use of `link`/`linkat` in this codebase needs them (Xorg's own lock-file
        // acquisition -- the concrete use case this exists for -- calls plain `link(2)`, which is
        // `linkat(AT_FDCWD, old, AT_FDCWD, new, 0)`) -- reject rather than silently ignore a
        // semantic the caller explicitly asked for, matching `sys_renameat`'s handling of
        // unsupported flags.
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

    /// Handle syscall `read`
    ///
    /// `offset` is an optional offset to read from. If `None`, it will read from the current file position.
    /// If `Some`, it will read from the specified offset without changing the current file position.
    pub fn sys_read(&self, fd: i32, buf: &mut [u8], offset: Option<usize>) -> Result<usize, Errno> {
        let Ok(raw_fd) = u32::try_from(fd) else {
            return Err(Errno::EBADF);
        };
        // `pread(2)` routes here with `Some(offset)` and `readv(2)` loops over `sys_read`, so this
        // one call covers every read of a spilled file -- see `sync_spilled_fd`.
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
        // We need to do this cell dance because otherwise Rust can't recognize that the two
        // closures are mutually exclusive.
        let buf: core::cell::RefCell<&mut [u8]> = core::cell::RefCell::new(buf);
        // Resolve the raw fd number once: `run_on_raw_fd`'s closures take a `TypedFd` named `fd`
        // too, and the memfd read hook below needs the NUMBER, not the typed handle.
        let raw_fd_num = fd as usize;
        let n = files
            .run_on_raw_fd(
                fd as usize,
                |fd| {
                    // Stdin is the one raw-fd device backed by a platform call
                    // (`StdioProvider::read_from_stdin`) that can genuinely block indefinitely
                    // with no way for line to cancel it mid-call (see that trait's and
                    // `stdin_ready`'s doc comments) -- unlike a regular file's `read`, which
                    // always completes immediately regardless of `O_NONBLOCK`. When the guest
                    // has set `O_NONBLOCK` on stdin (via `fcntl(F_SETFL, ...)`, tracked in
                    // `StdioStatusFlags`), honor it the same way a real Linux `read(2)` on a
                    // non-blocking fd with no pending input would: consult the platform's
                    // non-blocking readiness probe first and return `EAGAIN` instead of
                    // descending into the blocking call. This is what actually closes the
                    // `node -e` hang: libuv puts its `uv_tty_t` stdin fd into non-blocking mode
                    // and expects `EAGAIN` on an empty read, not an indefinite block -- the
                    // epoll-readiness fix on its own only helps a caller that reliably re-polls
                    // before every read, which libuv's persistent read-arm loop does not
                    // guarantee.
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
                    // A DRM device fd's `read()` delivers queued page-flip/vblank completion
                    // events (`struct drm_event`-prefixed), never raw pixel bytes -- the
                    // filesystem backend's own `read` (`line::fs::devices::DriDevices`)
                    // deliberately rejects every read outright, since it has no reach into
                    // `SharedDrmTable`'s event queue (a higher-crate-layer state, `line` cannot
                    // depend on `line_shim_linux`). Intercept here instead, the same layer
                    // that already special-cases DRI-fd `ioctl`/`mmap`.
                    // One stat answers both device questions (see `classify_device_fd`);
                    // this read path previously paid two full fd_file_status lookups.
                    let (is_dri, is_input) = self.classify_device_fd(&files.fs, fd)?;
                    if is_dri {
                        let Some(event_bytes) = self.global.drm.pop_flip_event_bytes() else {
                            // Real Linux blocks here until an event arrives; this device
                            // completes every flip synchronously inside the PAGE_FLIP ioctl
                            // itself (see `SharedDrmTable::page_flip`'s doc comment), so by the
                            // time a client reads for a flip it requested, the event is already
                            // queued -- an empty queue here means no flip was ever requested with
                            // `DRM_MODE_PAGE_FLIP_EVENT`, which is a genuine client bug (blocking
                            // for an event that will never come), not a timing race this device
                            // needs to actually wait out. Fail fast with `EAGAIN` rather than
                            // hanging the guest forever.
                            return Err(Errno::EAGAIN);
                        };
                        let mut out = buf.borrow_mut();
                        let n = event_bytes.len().min(out.len());
                        out[..n].copy_from_slice(&event_bytes[..n]);
                        return Ok(n);
                    }
                    // An evdev device fd's `read()` delivers queued `struct input_event`
                    // records, handled the same way as the DRI-fd branch immediately above --
                    // `line::fs::devices::InputDevices`'s own `read` deliberately rejects
                    // every read outright (it has no reach into `SharedEvdevTable`'s event queue,
                    // a higher-crate-layer state `line` cannot depend on), so intercept here.
                    if is_input {
                        let Some(event_bytes) = self.global.evdev.pop_event_bytes() else {
                            // Real Linux blocks a blocking-mode `read()` here until an event
                            // arrives; this shim has no real blocking-wait wired for evdev yet
                            // (see `SharedEvdevTable`'s own doc comment's "what this pass does not
                            // implement" list), so a genuinely empty queue reports `EAGAIN`
                            // regardless of the fd's blocking mode -- a client polling in a loop
                            // (the common shape for a GUI toolkit's input thread) works
                            // correctly; a client that truly blocks forever waiting for the
                            // first event would hang, a known, disclosed gap.
                            return Err(Errno::EAGAIN);
                        };
                        let mut out = buf.borrow_mut();
                        let n = event_bytes.len().min(out.len());
                        out[..n].copy_from_slice(&event_bytes[..n]);
                        return Ok(n);
                    }
                    // A memfd whose backing object exists reads from THAT, not from the in-mem
                    // file -- the object is the one store `read(2)`, `write(2)` and `mmap` share,
                    // and the only one a fork child / SCM_RIGHTS receiver ever sees (see
                    // `memfd_read_through`). `None` means "not a backed memfd": fall through to
                    // the ordinary file read below.
                    let key = files
                        .fs
                        .fd_file_status(fd)
                        .ok()
                        .map(|s| (s.node_info.dev, s.node_info.ino));
                    if let Some(key) = key
                        && let Some(result) =
                            self.memfd_read_through(key, raw_fd_num, &mut buf.borrow_mut(), offset)
                    {
                        // `read(2)` (no explicit offset) advances the fd's position by what it
                        // got; `pread(2)` deliberately does not.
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
                    let result = self.global.receive(
                        &self.wait_cx(),
                        sock_fd,
                        &mut buf.borrow_mut(),
                        line_common_linux::ReceiveFlags::empty(),
                        None,
                    );
                    // Mirrors sys_recvmsg's own hex-payload-preview diagnostic
                    // (net.rs::do_recvmsg, 69th pass) -- plain read(2) on a socket fd is a
                    // SEPARATE code path (GlobalState::receive here, never do_recvmsg), so a
                    // trace that only enabled recvmsg-side logging silently missed every byte a
                    // caller receives via read() specifically. Real X11 clients' Xtrans Unix-socket
                    // transport calls plain read()/write(), not recvmsg()/sendmsg() -- root-caused
                    // (71st pass) as the true cause of the 70th pass's own X11-stream-reassembly
                    // desync: a stream built from recvmsg previews ALONE is a fragmentary, gapped
                    // subset of the real bytes (missing every read()-delivered chunk entirely), not
                    // evidence of a real X11 framing/protocol gap.
                    // Uses a DEDICATED tracing target ("line_diag::socket_read"), deliberately
                    // NOT nested under `line_shim_linux::syscalls::file` -- that parent target's
                    // own pre-existing `sys_read` debug log fires on EVERY read() of EVERY fd kind
                    // system-wide (regular files, pipes, ttys, ...), which is what makes a blanket
                    // `syscalls::file=debug` filter cost 50MB+/s of guest time (AGENTS.md's own
                    // standing note) and, live-observed this same pass, slow/destabilize a full
                    // `webtop_stack.sh` boot badly enough to perturb its own timing (an `xdpyinfo`
                    // pre-DE probe that normally succeeds failed with "unable to open display"
                    // under that blanket filter). A caller only investigating a SPECIFIC socket's
                    // read-side wire bytes (X11, D-Bus, ...) can enable just
                    // `line_diag::socket_read=debug` and get complete, low-overhead coverage of
                    // every read()/readv() delivered chunk on that fd without paying for every
                    // other process's file I/O too.
                    //
                    // 74th pass: `is_socket_read_target_comm` is an additional, OPTIONAL gate
                    // (via `LINE_DIAG_SOCKET_READ_TARGET`) checked before the hex-format
                    // below runs at all -- unset, it is a single relaxed atomic load that
                    // always returns true (no behavior change); set (e.g. to `xfwm4` for this
                    // investigation), every other process's socket reads skip the format!/
                    // event! work entirely instead of relying on the tracing target's own
                    // enabled-check, which still costs a per-event interest lookup across
                    // every process once the target itself is on.
                    if let Ok(n) = result
                        && crate::diag::is_socket_read_target_comm(&self.comm.get())
                    {
                        let _ = n;
                        line_util_log::__private::tracing::event!(
                            target: "line_diag::socket_read",
                            line_util_log::__private::tracing::Level::DEBUG,
                            tid = %self.tid.get(),
                            fd = %fd,
                            preview = ?alloc::format!("{:02x?}", &buf.borrow()[..n.min(4096)]),
                            "DIAG sys_read: payload"
                        );
                    }
                    result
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
                    let result = handle.with_entry(|file| {
                        file.recvfrom(
                            &self.global,
                            &self.wait_cx(),
                            &mut buf.borrow_mut(),
                            line_common_linux::ReceiveFlags::empty(),
                            None,
                        )
                    });
                    // AF_UNIX's own read() branch -- a plain read(2) on a Unix-domain socket fd
                    // (X11's real Xtrans transport, confirmed 71st pass) dispatches HERE, through
                    // `run_on_raw_fd`'s dedicated `unix` closure, never through the `net` closure
                    // immediately above (that one's plain-TCP/generic-Network `sock_fd` path,
                    // where the 71st pass's own diagnostic was actually placed). Zero
                    // `line_diag::socket_read` events were ever emitted for a live X11 stream
                    // as a direct result -- this is the missing half of that same diagnostic,
                    // same target, same shape, covering the code path X11 actually uses.
                    //
                    // 74th pass: same optional comm-scoped gate as the plain-socket branch
                    // above -- see that branch's own comment.
                    if let Ok(n) = &result
                        && crate::diag::is_socket_read_target_comm(&self.comm.get())
                    {
                        let _ = n;
                        line_util_log::__private::tracing::event!(
                            target: "line_diag::socket_read",
                            line_util_log::__private::tracing::Level::DEBUG,
                            tid = %self.tid.get(),
                            fd = %fd,
                            preview = ?alloc::format!("{:02x?}", &buf.borrow()[..(*n).min(4096)]),
                            "DIAG sys_read (unix): payload"
                        );
                    }
                    result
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
        // For datagrams, the returned size represents the actual size of the message,
        // which may be larger than the buffer size.
        let capped_size = n.min(buf.borrow().len());
        Ok(capped_size)
    }

    /// Handle syscall `write`
    ///
    /// `offset` is an optional offset to write to. If `None`, it will write to the current file position.
    /// If `Some`, it will write to the specified offset without changing the current file position.
    pub fn sys_write(&self, fd: i32, buf: &[u8], offset: Option<usize>) -> Result<usize, Errno> {
        // A write must land on the store's CURRENT bytes, not on a private copy another process has
        // already moved past: appending at a stale end-of-file, or writing a page that was read
        // before a sibling's write, silently drops the sibling's bytes. `pwrite(2)` and `writev(2)`
        // both route here.
        self.sync_spilled_fd(usize::try_from(fd).unwrap_or(usize::MAX));
        let result = self.do_write(fd, buf, offset);
        // A guest's own error text -- panics, assertion failures, library diagnostics -- reaches
        // us only through this write, and 64 bytes truncates essentially all of it. A real
        // example: a glycin decoder panic logged as
        //   "thread 'main' (18) panicked at glycin-utils/src/instruction_han"
        // cutting off exactly where the reason would have been. When a guest process writes to
        // stderr and then dies, this line is frequently the ONLY record of why.
        //
        // Cap generously for stderr (fd 2), which is low-volume and diagnostic by definition,
        // and keep stdout and files short so a chatty program does not flood the log.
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
        // Dedicated, separately-targeted event for stderr traffic only -- the `sys_write` event
        // above shares a target (module path) with `sys_read`/every other `file.rs` syscall, so
        // enabling it via `LINE_LOG` to catch a guest's own crash-time stderr text (glibc
        // `abort()`/`assert()`/Xorg `ErrorF` messages, all unbuffered writes to fd 2) also floods
        // the log with every `sys_read` from every process in the boot -- a single `LINE_LOG`
        // grant that pulled in unrelated `sys_read` spam produced 400MB+ of log in under 9 real
        // seconds on a real boot (2026-09-21, thirty-first pass). A distinct target lets a caller
        // enable ONLY this signal (`line_diag::stderr_capture=debug`) at the volume stderr
        // actually has (diagnostic by definition, never a hot loop).
        if fd == 2 {
            line_util_log::__private::tracing::event!(
                target: "line_diag::stderr_capture",
                line_util_log::__private::tracing::Level::DEBUG,
                pid = self.pid.get(),
                tid = self.tid.get(),
                comm = core::str::from_utf8(&self.comm.get())
                    .unwrap_or("<non-utf8>")
                    .trim_end_matches('\0'),
                text = core::str::from_utf8(&buf[..preview_len]).unwrap_or("<binary>"),
                "stderr_write"
            );
        }
        result
    }
    fn do_write(&self, fd: i32, buf: &[u8], offset: Option<usize>) -> Result<usize, Errno> {
        let Ok(raw_fd) = u32::try_from(fd).and_then(usize::try_from) else {
            return Err(Errno::EBADF);
        };
        // `SharedFilePublishTable`'s write-side hook (see its own doc comment): resolve the real
        // byte offset THIS write will land at, before performing it, only for a path this crate
        // has explicitly opted in via `SHARED_PUBLISH_PATHS` -- `sys_lseek(fd, 0, CUR)` reports
        // the current position without requiring read access on `fd` (unlike a real read-back
        // would, and `dbus-daemon --print-address > /tmp/addr`'s fd is write-only), and without
        // moving it either (`offset=0` on `SEEK_CUR` is a pure query on real Linux, mirrored by
        // `sys_lseek`'s own implementation here).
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
        // Keeps MAP_SHARED mappings of this file coherent with the bytes just written (SQLite maps
        // its database and writes it with pwrite). Dropped by merge 764fb303; restored here.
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
                // An `O_APPEND` fd's destination is the store's own end, not wherever this process's
                // copy happened to end: publishing the local offset instead lets a sibling that
                // appended in the same instant have its bytes overwritten (`SpillEdit::Append`).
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
                // A sized memfd's object is its ONE store, so this write has to reach it too --
                // otherwise `mmap`, and every other host process holding this memfd, never see it
                // (see `memfd_write_through`). Its `Err` is propagated rather than ignored: the
                // bytes are already in this process's in-mem file, but that file is the store
                // `mmap`/a fork child/an `SCM_RIGHTS` receiver never read, so reporting success
                // here is precisely the silent two-store divergence this path exists to prevent.
                // It only fails when the backing object could not be grown (ENOMEM), i.e. a host
                // condition, not a guest-reachable panic.
                self.memfd_write_through(raw_fd, start, &buf[..n])?;
            }
        }
        if let Ok(n) = res
            && let (Some(path), Some(pos)) = (&publish_target, publish_offset)
        {
            // The guest pid is a positive `i32`; the publish table stores it as the `u32` owner.
            #[allow(clippy::cast_sign_loss)]
            let published = self.global.shared_file_publish.publish_at(
                path.as_bytes(),
                pos,
                &buf[..n],
                self.pid.get() as u32,
            );
            if published {
                line_util_log::warn!(
                    path:% = path, offset:% = pos, len:% = n, self_pid:% = self.pid.get();
                    "DIAG shared_file_publish: republished a sibling-visible file after a local write"
                );
            }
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
        // TODO: Linux rejects `sendfile` with `EINVAL` when `out_fd` has `O_APPEND` set.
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

            // Non-FS sources are not seekable; Linux returns ESPIPE for any
            // non-pread-capable source when an offset is supplied, EINVAL otherwise.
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
    /// `copy_file_range(2)` (`loop_until_done`) and `splice(2)` (one chunk): both are a read from
    /// `fd_in` followed by a write of the same bytes to `fd_out`, with optional explicit offsets
    /// on either side that are advanced in the caller's memory rather than in the fd.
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

/// Maps an absolute path to the [`StdioStream`] it should be tagged with, if it refers to one of
/// the process's standard streams.
///
/// Used to attach `StdioStream` metadata to a *freshly re-opened* `/dev/stdin`/`/dev/stdout`/
/// `/dev/stderr` fd, not just the original bootstrap fds 0/1/2 -- see the call site in
/// `insert_raw_file_fd_with_path` for why this matters (libuv reopens `/dev/stdin` to get a
/// private fd for `tcsetattr`/raw-mode operations).
fn stdio_stream_for_path(path: &CString) -> Option<StdioStream> {
    match path.to_str().ok()? {
        "/dev/stdin" => Some(StdioStream::Stdin),
        "/dev/stdout" => Some(StdioStream::Stdout),
        "/dev/stderr" => Some(StdioStream::Stderr),
        _ => None,
    }
}

/// Marker metadata tagged onto an `/dev/input/event0` fd at `open()` time -- see this metadata's
/// consumer, `syscalls::epoll::EpollDescriptor::poll`'s `File` arm, for why this exists:
/// `poll`/`select`/`epoll_wait` readiness for a plain filesystem-backed fd is computed there from
/// `global`+the fd handle alone (no `FS`/`FilesState` reachable at that call site), the exact same
/// structural gap `StdioStream` metadata already works around for `/dev/stdin`'s genuinely
/// non-blocking-vs-not readiness -- an evdev fd needs the identical treatment so a guest's
/// `select()`/`poll()` loop can observe `SharedEvdevTable::has_pending()` becoming true, rather than
/// falling into that `File` arm's untagged-fd default (`Events::OUT`, permanently "not readable").
#[derive(Clone, Copy)]
pub(crate) struct EvdevFd;

/// Marker metadata tagged onto a `/dev/dri/card0` fd at `open()` time -- mirrors [`EvdevFd`]'s
/// identical role and identical reason for existing: a plain filesystem-backed fd's
/// `poll`/`select`/`epoll_wait` readiness (`syscalls::epoll::EpollDescriptor::poll`'s `File` arm)
/// is computed from `global`+the fd handle alone, with no reach into `SharedDrmTable`'s own
/// `pending_flip_events` queue without this tag identifying which fd to check.
#[derive(Clone, Copy)]
pub(crate) struct DriFd;

/// Marker metadata tagged onto a `memfd_create` fd's underlying entry at creation time --
/// distinguishes it from an ordinary regular file so `sys_ftruncate` knows to also
/// create/resize the real backing `PageManagementProvider::create_shared_memory` object it needs
/// for `MAP_SHARED|PROT_WRITE` (see `syscalls::mm::try_memfd_mmap`'s own doc comment for why an
/// ordinary in-mem file can't support that directly). `ftruncate` on an UNTAGGED regular file
/// must never register a `memfds` entry -- this tag is what keeps the two cases apart.
#[derive(Clone, Copy)]
pub(crate) struct MemfdMarker;

static MEMFD_OBJECT_COUNTER: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Per-fd metadata: the access mode (`O_RDONLY`/`O_WRONLY`, as [`OFlags`]) a descriptor was
/// REOPENED with via `open("/proc/self/fd/N", ...)` on a file that has no name to reopen by (a
/// `memfd`). The reopen shares the underlying file, so this records the narrower access the new
/// descriptor was promised: `F_GETFL` reports it, and `write`/`mmap(PROT_WRITE, MAP_SHARED)` honor
/// it. Chromium's read-only shared-memory regions depend on exactly this (it verifies the
/// read-only fd cannot be mapped writable, and aborts if it can).
#[derive(Clone, Copy)]
pub(crate) struct ReopenedAccess(pub OFlags);

const ACCESS_MODE_MASK: OFlags = OFlags::WRONLY.union(OFlags::RDWR);

/// Per-fd metadata (see [`line::fd::Descriptors::set_fd_metadata`]'s fd-vs-entry distinction)
/// tagged onto a fd freshly opened by `DRM_IOCTL_PRIME_HANDLE_TO_FD` -- carries the fake
/// `MAP_DUMB`-style offset of the dumb buffer this PRIME fd exports, so `syscalls::mm`'s
/// `try_dri_dumb_buffer_mmap` can resolve a real client's `mmap(prime_fd, ..., MAP_SHARED, 0)`
/// (real PRIME/dma-buf fds are always mapped at offset 0 -- there is no second offset namespace
/// the way `MAP_DUMB` has one for the original DRM device fd) back onto the SAME underlying
/// dumb-buffer shared-memory handle, without requiring the caller to know or replay the
/// `MAP_DUMB` offset itself. See `DRM_IOCTL_PRIME_HANDLE_TO_FD`'s own doc comment
/// (`line_common_linux`) for why a real dma-buf subsystem is unnecessary here.
#[derive(Clone, Copy)]
pub(crate) struct DrmPrimeFdMarker {
    pub(crate) map_offset: u64,
}

/// Mirrors [`stdio_stream_for_path`]'s shape for the one evdev device path this shim exposes.
fn is_evdev_path(path: &CString) -> bool {
    path.to_str() == Ok("/dev/input/event0")
}

/// Mirrors [`is_evdev_path`]'s shape for the one DRM device path this shim exposes.
fn is_dri_path(path: &CString) -> bool {
    path.to_str() == Ok("/dev/dri/card0")
}

/// True for any path under `/dev/shm/` (but not `/dev/shm` itself, the directory) -- unlike
/// [`is_evdev_path`]/[`is_dri_path`]'s single fixed path, `/dev/shm` is a real writable directory
/// that can hold arbitrarily-named files (see `initialize_root_in_mem_layer`'s doc comment), so
/// this checks a prefix rather than an exact match.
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
    /// Handle syscall `lseek`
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
        // `FileSystem::mkdir` (and every other creation path across its backends) has no clock of
        // its own -- it is a deliberately storage-only trait (see `Timestamp`'s own doc comment:
        // "callers ... are responsible for resolving current time"), so a freshly-created
        // directory is left with `Timestamp::default()` (the Unix epoch, `mtime=0`) instead of a
        // real creation time. Real Linux always stamps a new directory with the actual creation
        // time; npm's own lock-integrity check (`libnpmexec`'s `with-lock.js`, used by every
        // `npx`/`npm exec` invocation) relies on this -- it `stat()`s its lock directory twice a
        // moment apart and aborts (or, in the `forever: true` retry path used by `npx <spec>`,
        // loops FOREVER) if the `mtime` looks tampered with, which an always-zero `mtime` trivially
        // triggers on every single check. Confirmed live: this was the root cause of `npx
        // github:AnEntrypoint/casey` hanging indefinitely in a genuine non-terminating native loop
        // inside npm's own retry logic, and of a real `npx cowsay` invocation failing outright with
        // `ECOMPROMISED`. Immediately stamping the real current time here, through the same
        // already-correct `set_times` path `utimensat(2)` uses, fixes every creation path that
        // funnels through `do_mkdir` (all of `mkdir`/`mkdirat`) without touching the `FileSystem`
        // trait's `mkdir` signature or any of its many backends -- `set_times` alone already
        // has this deliberately storage-only contract satisfied correctly by its own real caller
        // (`sys_utimensat`), so reusing it here needs no new plumbing at all.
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

    /// Handle syscall `chmod`/`fchmodat`/`fchmodat2`.
    ///
    /// `chmod(path, mode)` is dispatched as `fchmodat(AT_FDCWD, path, mode)` (see the
    /// `Sysno::chmod` mapping), matching the `mkdir`/`mkdirat` pattern already used above.
    /// `fchmodat2`'s extra `flags` argument is not currently forwarded here (only `flags == 0`,
    /// i.e. no `AT_SYMLINK_NOFOLLOW`, is meaningful on Linux for `chmod` anyway, since POSIX
    /// requires symlink permission bits to be ignored/not-followable in the first place).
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

    /// Handle syscall `fchmod`.
    ///
    /// Operates directly on the already-open file descriptor via `FileSystem::chmod_fd`,
    /// mirroring `sys_ftruncate`'s `run_on_raw_fd`-based dispatch -- NOT by re-resolving `fd`
    /// back to a path and calling the path-based `FileSystem::chmod` (as this used to before
    /// `chmod_fd` existed). That re-resolution was a real, confirmed bug: a caller that
    /// `unlink`s the file and then `fchmod`s the still-open fd (e.g. wlroots' `util/shm.c`
    /// `allocate_shm_file_pair`, which does exactly `open`+`open`+`unlink`+`fchmod`+`ftruncate`
    /// in that order to build its read-write/read-only shm fd pair) would always get `ENOENT`
    /// from the path-based re-walk, since `unlink` immediately removes the directory entry --
    /// silently breaking every `allocate_shm_file_pair` call (format-table and keymap shm
    /// allocation both go through it) with no syscall-level error ever logged, because this
    /// function previously had no `debug!` logging of its own to reveal it.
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
        // The path and access mode are gone once the descriptor is: read them first.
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

    /// Close the file at `raw_fd` and optionally place a new file in the same slot.
    ///
    /// This function ensure `close` and `insert` are done atomically.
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
                    // `raw_fd` is not a slot this descriptor table has: Linux answers EBADF for a
                    // `dup2` target it cannot install. An insert that fails (the store could not
                    // grow to `raw_fd`) drops `new_fd`, i.e. closes it -- the same "nothing was
                    // installed" outcome as the assert this replaces, and never a panic (a panic
                    // here lands in the host process, which IS the whole guest session).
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
                    // The raw number is in this process's descriptor store but no subsystem
                    // enumerated here claims it, so there is nothing to close and the slot stays
                    // occupied. This is `close(2)`-reachable, so answer EBADF -- what Linux
                    // answers for a number nothing owns -- and leave the slot alone rather than
                    // taking the whole session down over a subsystem this path does not know.
                    return Err(Errno::EBADF);
                }
            }
        };

        // Insert the replacement into the now-vacated slot while still holding the lock.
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
                // do not hold any locks while dropping the entry
                drop(entry);
                Ok(())
            }
            ConsumedFd::Epoll(fd) => {
                let entry = {
                    let mut dt = self.global.line.descriptor_table_mut();
                    dt.remove(&fd)
                };
                // do not hold any locks while dropping the entry
                drop(entry);
                Ok(())
            }
            ConsumedFd::Unix(fd) => {
                let entry = {
                    let mut dt = self.global.line.descriptor_table_mut();
                    dt.remove(&fd)
                };
                // do not hold any locks while dropping the entry
                drop(entry);
                Ok(())
            }
            ConsumedFd::Pty(fd) => {
                let entry = {
                    let mut dt = self.global.line.descriptor_table_mut();
                    dt.remove(&fd)
                };
                // The last close of a master releases the pty (see `GlobalState::ptmx_closed`);
                // the last close of a shared slave drops it from the open-slave count that
                // decides when master reads report `EIO`.
                if let Some(end) = &entry {
                    self.global.pty_description_closed(end);
                }
                // do not hold any locks while dropping the entry
                drop(entry);
                Ok(())
            }
            ConsumedFd::Signalfd(fd) => {
                let entry = {
                    let mut dt = self.global.line.descriptor_table_mut();
                    dt.remove(&fd)
                };
                // do not hold any locks while dropping the entry
                drop(entry);
                Ok(())
            }
            ConsumedFd::Timerfd(fd) => {
                let entry = {
                    let mut dt = self.global.line.descriptor_table_mut();
                    dt.remove(&fd)
                };
                // do not hold any locks while dropping the entry
                drop(entry);
                Ok(())
            }
            ConsumedFd::Netlink(fd) => {
                let entry = {
                    let mut dt = self.global.line.descriptor_table_mut();
                    dt.remove(&fd)
                };
                // do not hold any locks while dropping the entry
                drop(entry);
                Ok(())
            }
        }
    }

    /// Handle syscall `close_range`
    ///
    /// Closes every open descriptor in `first..=last`, or -- with `CLOSE_RANGE_CLOEXEC` -- marks
    /// them close-on-exec instead of closing them.
    ///
    /// # Why this is worth implementing rather than refusing
    ///
    /// It is not a convenience. `close_range` is how modern libc closes inherited descriptors
    /// before `exec`, and when it is missing CPython (and glibc, and Go) fall back to listing
    /// `/proc/self/fd` -- which this shim also does not serve as a directory -- and from there to
    /// brute-forcing every integer up to `RLIMIT_NOFILE`. A live XFCE session was observed asking
    /// for `/proc/self/fd` 282 times in one boot for exactly this reason, once per process spawn.
    ///
    /// Returning `ENOSYS` is also the wrong kind of answer for a caller that cannot proceed
    /// without closing its descriptors: it is the difference between "this is slow" and "this
    /// child inherits fds it must not have".
    ///
    /// A descriptor in the range that is not open is not an error, per Linux.
    pub(crate) fn sys_close_range(&self, first: u32, last: u32, flags: u32) -> Result<(), Errno> {
        /// `CLOSE_RANGE_UNSHARE` -- unshare the descriptor table from any `CLONE_FILES` sharer
        /// before acting.
        const CLOSE_RANGE_UNSHARE: u32 = 1 << 1;
        /// `CLOSE_RANGE_CLOEXEC` -- set close-on-exec rather than closing.
        const CLOSE_RANGE_CLOEXEC: u32 = 1 << 2;

        if first > last {
            return Err(Errno::EINVAL);
        }
        if flags & !(CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC) != 0 {
            return Err(Errno::EINVAL);
        }

        // `CLOSE_RANGE_UNSHARE` only has meaning for a descriptor table shared via `CLONE_FILES`.
        // Accepted and ignored rather than refused: the request is "do not let my sharer see
        // this", and for a caller that has no sharer that is already true. Refusing would break
        // the common `CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC` pairing that libcs use by
        // default, over a flag that asks for nothing here.
        let _ = CLOSE_RANGE_UNSHARE;

        // Snapshot the alive fds first. Closing walks the same store this iterates, and the range
        // is an inclusive `u32` range that can legitimately be `0..=u32::MAX` (the idiom for
        // "close everything above my stdio"), so iterating the RANGE rather than the open
        // descriptors would mean four billion lookups per spawn.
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
                // Same descriptor-table flag `ioctl(FIOCLEX)` and `fcntl(F_SETFD)` set, applied the
                // same way for every fd type.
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
                // A close that fails (e.g. the fd was closed concurrently) is not a failure of
                // `close_range` -- Linux reports success as long as the range is valid.
                let _ = self.sys_close(fd);
            }
        }
        Ok(())
    }

    /// Set `FD_CLOEXEC` on the descriptor at raw number `raw_fd`, whatever it is; a no-op when
    /// nothing is open there.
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

    /// Set `FD_CLOEXEC` on one descriptor, whatever subsystem it belongs to.
    ///
    /// Close-on-exec is a property of the descriptor table entry, not of the file behind it, so
    /// this is identical for every fd type -- which is why it is written once here instead of ten
    /// times at each `run_on_raw_fd` arm that needs it.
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
        // `close` had NO logging, so fd REUSE was invisible: a trace would show the same fd
        // number opened twice with no close between, which reads as a collision bug when it is
        // normal reuse. fd lifetime is exactly what matters when diagnosing an inherited-fd
        // failure (a child getting EPIPE on a socket it was handed), so make it visible.
        let result = self.do_close(raw_fd);
        line_util_log::debug!(
            tid:% = self.tid.get(),
            fd:% = fd,
            result:? = result;
            "sys_close"
        );
        result
    }

    /// Handle syscall `fsync`
    ///
    /// line's filesystem backend has no write-buffering/durability model to actually flush
    /// (confirmed: no `fn sync`/`fn flush` anywhere under `line/src/fs/`), so once the fd is
    /// validated there is nothing left to do -- an honest no-op success, matching real Unix
    /// semantics for a backend with no in-flight buffered writes.
    pub(crate) fn sys_fsync(&self, fd: i32) -> Result<(), Errno> {
        self.check_raw_fd_exists(fd)
    }

    /// Handle syscall `fdatasync`
    ///
    /// See `sys_fsync`: same no-op-after-validation rationale applies.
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
        // TODO: Linux ignores pwritev's offset for O_APPEND files; see the O_APPEND bug documented in pwrite(2).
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
        // TODO: The data transfers performed by readv() and writev() are atomic: the data
        // written by writev() is written as a single block that is not intermingled with
        // output from writes in other processes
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

/// Linux's `IOV_MAX` / `UIO_MAXIOV`: the kernel rejects iovec counts above this
/// with `EINVAL` for `readv`/`writev`/`preadv`/`pwritev`.
/// The `O_*` bits `fcntl(F_SETFL)` is permitted to change on an already-open fd.
///
/// Real Linux ignores every other bit in the `F_SETFL` argument: the access mode
/// (`O_RDONLY`/`O_WRONLY`/`O_RDWR`) and the creation flags (`O_CREAT`, `O_EXCL`, `O_TRUNC`,
/// `O_CLOEXEC`) are fixed at `open` time and cannot be changed afterwards.
///
/// Shared by `F_GETFL` and `F_SETFL` deliberately, rather than written out in each: the two have
/// to agree on exactly which bits live in the mutable per-description state and which come from
/// the filesystem record of the original `open`, and they did not. See `F_GETFL`'s raw-fd branch.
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
                // Short read from the source — treat as EOF for the remaining iovecs.
                break 'outer;
            }
        }
    }
    Ok(total_read)
}

/// Drain writes from a sequence of user iovecs.
///
/// `write_fn` receives the contents of each iovec along with the total number of
/// bytes already written from earlier iovecs.
pub(super) fn write_to_iovec<F, Platform: ShimPlatform>(
    iovs: &[IoWriteVec],
    mut write_fn: F,
) -> Result<usize, Errno>
where
    F: FnMut(&[u8], usize) -> Result<usize, Errno>,
{
    check_iov_lens(iovs.iter().map(|iov| iov.iov_len))?;

    // If any bytes have already been delivered from earlier iovecs, an error
    // collapses to `Ok(total)` so partial progress is reported to user space.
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
                // Okay to transfer fewer bytes than requested.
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
        // TODO: The data transfers performed by readv() and writev() are atomic: the data
        // written by writev() is written as a single block that is not intermingled with
        // output from writes in other processes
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
        // TODO: Linux also uses group bits when `owner.group` is in the caller's supplementary
        // group list. `AccessUserInfo` only carries the real/effective primary group today.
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
        // TODO: `AT_SYMLINK_NOFOLLOW` is accepted for Linux compatibility, but Line file
        // status lookups do not currently follow symlinks in any backend.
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
            // Resolve exactly as `resolve_path_at` does for every other `*at` syscall -- the
            // `dirfd`'s recorded path joined with the relative one. There was nothing special
            // about `faccessat` here; it simply predated that helper.
            //
            // Returning `EINVAL` instead was not a harmless stub: `s6-rc-compile` checks each
            // service definition with `faccessat(dirfd, "flag-essential", ...)`, and reported the
            // errno verbatim as `unable to read /etc/s6-overlay/s6-rc.d/<svc>/flag-essential:
            // Invalid argument`, which stops an s6-overlay container's boot outright.
            FsPath::FdRelative { fd, path } => {
                let dir_path = self.resolve_dirfd_path(fd)?;
                let full = Self::join_dir_relative_path(&dir_path, &path)?;
                self.do_access(full, mode, caller)
            }
        }
    }

    /// Read the target of a symbolic link
    ///
    /// The caller must pass an absolute path.
    ///
    /// Handles the hardcoded `/proc/self/fd/<fd>` case, then falls through to real symlinks
    /// stored on the filesystem (e.g. shared-library symlinks like `libfoo.so -> libfoo.so.1`
    /// extracted by a package manager).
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
    // TODO: give correct values for the synthesized branches.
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
                // A pty slave stats exactly like its `/dev/pts/<id>` path does, so glibc's
                // `ttyname()` (fstat(fd) vs stat(readlink(/proc/self/fd/N))) recognizes it.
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
    // Currently, only one such flag is defined: FD_CLOEXEC, the close-on-exec flag.
    // See https://www.man7.org/linux/man-pages/man2/F_GETFD.2const.html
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
    /// Get the file status of `pathname`.
    ///
    /// The `pathname` must be absolute.
    /// `FileStatus` for `/dev/pts` and `/dev/pts/<id>`, or `None` if `path` is neither.
    ///
    /// These are answered here rather than by the filesystem for the same reason `do_open_resolved`
    /// intercepts them: a pty pair is live per-open state held in `GlobalState::pty_registry`, which
    /// the stateless `line::fs::devices` table cannot represent. Answering from that registry
    /// means `stat` agrees exactly with what `open` would do -- a slave that exists stats, one that
    /// does not gets `ENOENT`, with no approximation either way.
    ///
    /// Why it matters: glibc's `openpty` calls `ptsname_r`, which issues `TIOCGPTN`, builds
    /// `/dev/pts/<n>` and then STATS it before opening it. With nothing answering that stat, the
    /// stat failed, `openpty` failed, and `xfce4-terminal` reported "error creating pty" -- on a
    /// shim whose pty subsystem works. `/dev/ptmx` itself is a static node and lives in the device
    /// table proper; only the dynamic half is here.
    fn devpts_stat(&self, path: &str) -> Option<line::fs::FileStatus> {
        // The devpts mount point itself. `grantpt` and several shells probe for it to decide
        // whether ptys are available at all.
        if path == "/dev/pts" {
            return Some(line::fs::devices::devpts_dir_status());
        }
        let id: u32 = path.strip_prefix("/dev/pts/")?.parse().ok()?;
        // Existence comes from the same registry `pts_open` consults, so `stat` and `open` can
        // never disagree about a given slave.
        self.global
            .pty_exists(id)
            .then(|| line::fs::devices::devpts_slave_status(id))
    }

    /// Cross-process fallback for a `stat`/`access` miss on `path`: if this process's own
    /// `SharedUnixAddrPresenceTable` (genuinely cross-process-visible, unlike the writable-layer
    /// content itself) shows a listening AF_UNIX socket bound at `path` ANYWHERE in the fork
    /// family, synthesize the same minimal status the OWNING process's own filesystem view
    /// already gives it, instead of a real (but structurally-blind) `ENOENT`. See
    /// `line::fs::devices::cross_process_bound_unix_socket_status`'s doc comment for the full
    /// reasoning and the pass that root-caused this.
    fn cross_process_bound_unix_socket_stat(&self, path: &str) -> Option<line::fs::FileStatus> {
        let owner_pid = self
            .global
            .unix_addr_presence
            .lookup(crate::syscalls::unix::UNIX_ADDR_KIND_PATH, path.as_bytes())?;
        // `warn!`, not `debug!`: this fires at most a handful of times per real boot (once per
        // distinct bound-but-locally-invisible path a caller actually stats/accesses), so its
        // cost is negligible -- and firing at `warn` makes it visible in the project's own
        // default `LINE_LOG` filter (AGENTS.md: `warn,...fork_verify=error`) without needing
        // the extremely hot, boot-slowing `syscalls::file=debug` target (every `sys_read` etc.
        // logs at `debug` too -- confirmed live, twenty-fifth pass, 300+MB/14s of log at that
        // level on this exact repro).
        line_util_log::warn!(
            path:% = path, owner_pid:% = owner_pid, self_pid:% = self.pid.get();
            "DIAG cross_process_bound_unix_socket_stat: synthesizing stat for a sibling-bound AF_UNIX path"
        );
        Some(line::fs::devices::cross_process_bound_unix_socket_status(
            path,
        ))
    }

    /// Cross-process fallback for a real local `ENOENT` on `path`: if `SharedFilePublishTable`
    /// holds a sibling's published content for it, copy that content, byte for byte, into a REAL
    /// file at `path` in THIS process's own private filesystem view before returning. See
    /// `syscalls::file::SharedFilePublishTable`'s own doc comment for why this is safe to do
    /// (unlike `cross_process_bound_unix_socket_stat` above, which can only ever synthesize a
    /// stat -- a bind path has no bytes to copy, but a short published byte string does). Once
    /// materialized, every subsequent `stat`/`access`/`open`/`read` in this process sees an
    /// entirely ordinary local file, with no further special-casing needed anywhere else. Returns
    /// whether anything was actually materialized (so a caller can retry its real lookup only
    /// when there is a genuine reason to).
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
        line_util_log::warn!(
            path:% = path, len:% = content.len(), self_pid:% = self.pid.get();
            "DIAG materialize_shared_publish: copied a sibling's published file content into this \
             process's own filesystem view"
        );
        true
    }

    /// The descriptor number when `path` is `/proc/self/fd/N`, `/proc/thread-self/fd/N` or this
    /// process's own `/proc/<pid>/fd/N`. `stat` of such a magic link describes the open file itself
    /// (a socket, pipe or anonymous file has no path the link could resolve to), which Chromium's
    /// sandbox helpers rely on when they `fstatat` every entry of `/proc/self/fd`.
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

    /// Given an already-normalized absolute path, transparently follow the *final* path
    /// component if it names a symlink, repeatedly, up to `MAX_SYMLINK_HOPS` times -- matching
    /// real Linux `stat()`/`ELOOP` semantics.
    ///
    /// `do_readlink` (the syscall-level `readlink()` primitive) correctly returns a symlink's raw
    /// target string verbatim, per POSIX -- but `do_stat`'s `follow_symlink=true` path previously
    /// passed that raw string straight into `fs.file_status()` as if it were already a resolvable
    /// path. For an ABSOLUTE target that happens to work by coincidence; for the far more common
    /// RELATIVE target (e.g. npm's own `.bin/<name> -> ../<pkg>/cli.js` symlinks) it is wrong: a
    /// relative symlink target must be resolved relative to the directory CONTAINING the symlink,
    /// never passed through as-is. Confirmed live: `stat()` on `node_modules/.bin/cowsay` (a
    /// symlink to `../cowsay/cli.js`) kept reporting the symlink's OWN metadata (size 16, mode
    /// `lrwxrwxrwx`) instead of the target file's -- Node's own CJS module resolver relies on a
    /// working `stat()`-follows-symlinks to recognize `.bin/cowsay` as a real, requireable file,
    /// so every `npx`/direct `node node_modules/.bin/<pkg>` invocation of an npm-installed binary
    /// failed with `MODULE_NOT_FOUND`, even though the symlink itself, `readlink()`, and `cat`
    /// (plain `open()`+`read()`, which doesn't need the target's `stat()` shape) all worked fine.
    ///
    /// Mirrors `line::fs::in_mem::FileSystem::resolve_final_symlinks`'s already-correct
    /// algorithm (absolute-vs-relative target handling, hop limit, `ELOOP` on overflow) -- that
    /// version is private to the writable in-memory layer and not reachable from this shim crate,
    /// so this duplicates the same proven-correct shape at the syscall layer instead of changing
    /// its visibility.
    fn resolve_final_symlinks(&self, path: String) -> Result<String, Errno> {
        const MAX_SYMLINK_HOPS: u32 = 8;
        let mut current = path;
        for _ in 0..MAX_SYMLINK_HOPS {
            let Ok(target) = self.do_readlink(current.as_str()) else {
                // Not a symlink (or unreadable as one): `current` is the final answer, whatever
                // it is -- `fs.file_status` below will surface the real error if it doesn't exist.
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

    /// `path` (absolute) with EVERY symlink expanded, intermediate components and the final one
    /// alike -- `realpath` without the existence check. Components that do not exist are kept
    /// as written (a socket about to be `bind`ed has no file yet).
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

    /// Handle syscall `lstat`
    ///
    /// `lstat` is identical to `stat`, except that if `pathname` is a symbolic link,
    /// then it returns information about the link itself, not the file that the link refers to.
    /// TODO: we do not support symbolic links yet.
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
        // `AT_NO_AUTOMOUNT` and the `AT_STATX_*` sync
        // hints are accepted as no-ops since Line filesystems
        // do not automount or sync to a remote.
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

        // `mask` is informational past this point: the underlying FS doesn't
        // support field selection, so we always fill the basic stats and
        // report the actual filled set via `Statx::stx_mask`. Matches Linux's
        // documented behavior of returning more than what was asked.
        self.do_fstatat(dirfd, pathname, flags)
    }

    /// Resolve a `(atime_spec, mtime_spec)` pair of raw `struct timespec` values (as read from
    /// the guest's `times[2]` array, or synthesized for `times == NULL`) into the
    /// `Option<line::fs::Timestamp>` pair `FileSystem::set_times` expects: `UTIME_NOW`
    /// resolves against the shim's current wall-clock time, `UTIME_OMIT` becomes `None` (leave
    /// unchanged), and any other value is taken as an explicit timestamp.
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

    /// Handle syscall `utimensat`.
    ///
    /// Also covers `futimens`/`futimesat`/`utimes`/`utime`, which on this shim's target (musl
    /// libc, e.g. Alpine) are all implemented purely as userspace wrappers around this syscall
    /// (`futimens(fd, times)` in particular compiles down to `utimensat(fd, NULL, times, 0)`),
    /// so no separate handling of those syscall numbers is needed.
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
            // Unlike most `*at` syscalls, `utimensat` does NOT require `AT_EMPTY_PATH` for the
            // empty/NULL-path form: `utimensat(fd, NULL, times, 0)` is defined to operate on
            // `fd` itself, and is exactly what musl's `futimens(fd, times)` compiles down to
            // (see this function's own doc comment). Gating it on `AT_EMPTY_PATH` made every
            // such call return `ENOENT`. The flag is still accepted, it is just not required.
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
            // memfd sealing. `MFD_ALLOW_SEALING` is already accepted on `memfd_create`, so
            // rejecting the follow-up fcntl would be inconsistent -- and EINVAL would claim the
            // caller's arguments are malformed rather than that sealing is unavailable. Clients
            // that seal a buffer before sharing it (the wl_shm idiom) can treat that as a fatal
            // protocol error. Seals are accepted and reported back, but NOT enforced: nothing
            // here can write to a guest's memfd behind its back, so the protection a seal buys
            // on real Linux (guarding against a malicious peer shrinking a shared buffer) has no
            // corresponding threat in this single-address-space shim.
            // Report no seals set. Claiming seals we do not enforce would be worse: a caller
            // that checks before trusting a buffer would get a false assurance.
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
                        // TODO: Consider shared metadata table?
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
                        // A plain regular-file fd has no `StdioStatusFlags` metadata attached
                        // (that's only ever set on a re-opened `/dev/stdin`/`/dev/stdout`/
                        // `/dev/stderr` fd -- see `insert_raw_file_fd_with_path`), so
                        // `getfl_from_metadata!` here always missed and silently reported
                        // `O_RDONLY` (0) regardless of the fd's real access mode. Read the actual
                        // open-time flags the layered fs itself already tracks per fd instead --
                        // see `layered::FileSystem::open_flags`'s doc comment for the real bug
                        // this fixes (confirmed live: `xkbcomp`'s `fdopen(fd, "w")` failing on an
                        // `O_WRONLY`-opened fd because `F_GETFL` lied and reported `O_RDONLY`).
                        |fd| {
                            // Two sources, and BOTH are needed. The filesystem knows the flags the
                            // fd was opened with -- crucially its access mode, which is what the
                            // comment above is about. The per-description `StdioStatusFlags`
                            // metadata knows what `F_SETFL` has changed SINCE then.
                            //
                            // Reading only the first was a real, silent bug: `F_SETFL` writes that
                            // metadata and nothing else, so every flag a guest set after open --
                            // `O_NONBLOCK` above all -- vanished from the very next `F_GETFL`. The
                            // universal idiom is `flags = F_GETFL; F_SETFL(flags | O_NONBLOCK)`,
                            // and a library that then re-checks `F_GETFL & O_NONBLOCK` to decide
                            // whether to use non-blocking reads concluded the fd was still
                            // blocking. `stdio::tests::test_stdio_flags_with_dup` asserts exactly
                            // this round-trip and had been failing it invisibly -- the test binary
                            // was crashing before the failure could be reported.
                            // Both sources are read by `regular_file_getfl`, which is also what the
                            // `S|` shared-memory carry spec uses to describe an fd to another
                            // process -- the two MUST agree, or a descriptor changes access mode
                            // on its way across `SCM_RIGHTS`.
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
                        // TODO: Consider shared metadata table?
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
                        // Most `fd`s dispatched here are plain regular files (not stdio), which
                        // carry no `StdioStatusFlags` metadata at all. Line's `FileSystem`
                        // trait has no mechanism to store or honor per-fd status flags for
                        // regular files (mirroring `GETFL`'s `fs` closure above, which likewise
                        // falls back to `OFlags::empty()` when this metadata is absent). On real
                        // Linux, `fcntl(F_SETFL, ...)` on a regular file is accepted but has no
                        // effect on read/write blocking behavior, so treat a missing-metadata fd
                        // here as a successful no-op rather than an error.
                        let apply = |f: &mut OFlags| {
                            let diff = (*f & setfl_mask) ^ flags;
                            if diff.intersects(OFlags::APPEND | OFlags::DIRECT | OFlags::NOATIME) {
                                log_unsupported!("unsupported flags");
                            }
                            f.toggle(diff);
                        };
                        // Bound to a `let` rather than used directly as the `match` scrutinee,
                        // and this is load-bearing: a temporary in a scrutinee lives for the
                        // WHOLE `match`, so the `descriptor_table_mut()` write guard would still
                        // be held inside the `NoSuchMetadata` arm below -- which takes it again.
                        // `RawRwLock` is not reentrant, so that is an immediate self-deadlock with
                        // the descriptor table held forever, and every other thread that touches
                        // an fd piles up behind it. Observed exactly that: a live XFCE session
                        // stopped dead at ~49s with 20 of 34 host threads parked in
                        // `RawMutex::block` and nobody holding the lock in a runnable state.
                        let existing = self
                            .global
                            .line
                            .descriptor_table_mut()
                            .with_metadata_mut(fd, |crate::StdioStatusFlags(f)| apply(f));
                        match existing {
                            Ok(()) => Ok(()),
                            // No per-description status state on this fd yet. This used to be
                            // reported as success and then DISCARD the write -- so `F_SETFL` was a
                            // silent no-op on every fd that had not been opened through a
                            // `/dev/stdin`-style re-open, which is what attaches this metadata (see
                            // `insert_raw_file_fd_with_path`). Real Linux accepts `F_SETFL` on any
                            // fd and a later `F_GETFL` reflects it, so create the state instead,
                            // seeded from the flags the file was actually opened with so the bits
                            // `F_SETFL` does not govern stay truthful.
                            Err(MetadataError::NoSuchMetadata) => {
                                let mut f = files.fs.open_flags(fd).unwrap_or(OFlags::empty());
                                apply(&mut f);
                                // `set_entry_metadata`, not `set_fd_metadata`: status flags belong
                                // to the open file DESCRIPTION, so every fd duplicated from this
                                // one must see the change -- which is what
                                // `stdio::tests::test_stdio_flags_with_dup` asserts when it reads
                                // the flag back through the original fd after setting it on the
                                // duplicate.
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
                    // Real Linux's generic `setfl` accepts `F_SETFL` on an epoll fd - epoll has no
                    // `check_flags`, so the flags are stored and simply mean nothing.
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
                            // A conflict another host process holds is only visible in the shared
                            // table; the per-process one can no longer see is the fallback.
                            let shared =
                                if self.global.platform.env_flag("LINE_RECORD_LOCK_SHARED_OFF") {
                                    SharedRecordLockQuery::Unavailable
                                } else {
                                    self.global.shared_record_locks.conflicting_claim(
                                        key.0,
                                        path,
                                        self.global.platform.current_host_pid(),
                                        me,
                                        start,
                                        end,
                                        want_write,
                                    )
                                };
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
                                    // line runs only on 64-bit hosts, where `usize` is 64 bits wide.
                                    #[allow(clippy::cast_possible_truncation)]
                                    let start_bytes = s as usize;
                                    flock.start = start_bytes;
                                    // Same value as the cast it replaces; only the sign-changing cast is named here.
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
                        // Real Linux's fcntl(2) record locks (F_GETLK/F_SETLK/F_SETLKW) only
                        // apply to regular files; calling them on a socket or pipe fd returns
                        // EINVAL, not a panic.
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
                // The path this descriptor was opened with: the one file identity that survives a
                // cross-process `fork()` (see `SharedRecordLockRow`'s own doc comment), and what the
                // cross-process table keys on.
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
                // Carry the source fd's recorded path over, exactly as `sys_dup` does. Without
                // this, an fd duplicated through `fcntl(F_DUPFD)` -- rather than `dup`/`dup2` --
                // loses the one thing `record_fd_path` exists to provide, and that is precisely
                // the shape a shell produces: `savefd()` moves its own script fd up out of the way
                // with `F_DUPFD`, and the result then cannot serve as a `dirfd` for the
                // `openat`-family syscalls, nor be reopened by a cross-process `fork()` child.
                // Observed as `/init`'s `preinit` presenting `fd=10 subsystem=file` with no path,
                // which kept every one of its forks off the cross-process path.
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

    /// The `[start, end)` byte range an `fcntl` `struct flock` names (`SEEK_SET` semantics;
    /// `len == 0` means "to end of file").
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

    /// Applies (or, for `Unlock`, removes) this process's record lock over `start..end`.
    ///
    /// `key` is `(dev, ino)`, which identifies the file within this host process; `path` is what the
    /// cross-process table keys on, because `ino` is renumbered by a `fork()` child's filesystem
    /// rebuild (see [`SharedRecordLockRow`]).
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
        // Cross-process exclusion first: the per-process table below cannot see another host
        // process's claim, so two guest processes would both be granted the same write lock.
        // Diagnostic A/B only: `LINE_RECORD_LOCK_SHARED_OFF=1` skips it, so one binary can be
        // measured both with the shared table and with the per-process behaviour it replaced.
        if !self.global.platform.env_flag("LINE_RECORD_LOCK_SHARED_OFF") {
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
        // Any change may unblock a waiter (unlock, downgrade, or a shrunken range).
        self.global
            .record_lock_pollee()
            .notify_observers(Events::IN);
        r
    }

    /// Drops every record lock this process holds; called when it exits.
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

    /// Handle syscall `flock`.
    ///
    /// `flock(2)` locks are associated with the *open file description*, not the file descriptor
    /// number: two fds obtained via `dup()`/`dup2()`/`dup3()` (or inherited across `fork()`) from
    /// the same `open()` call share one lock and release/re-acquire it together, while two
    /// independent `open()` calls on the same path get independent open file descriptions whose
    /// locks nonetheless *contend* with each other (real kernel flock semantics: the lock is
    /// conceptually attached to the open file description, but mutual exclusion is checked against
    /// every other open file description of the same underlying file).
    ///
    /// This is implemented with two pieces of state:
    ///   - [`SharedFlockTable`] (a `GlobalState` field, so genuinely shared by every host process
    ///     of the fork family): one slot per underlying file, keyed by `(dev, path)` -- the path,
    ///     because `ino` is renumbered by a cross-process `fork()` child's filesystem rebuild, see
    ///     [`SharedFlockSlot`]'s doc comment -- tracking who currently holds the lock.
    ///     This is the actual contention/mutual-exclusion point across PROCESSES, matching kernel
    ///     semantics for independent `open()`s in different processes -- including a cross-process
    ///     `fork()` child, which is a different host process here.
    ///     When that table cannot represent a lock (its fixed capacity is full), `flock()` degrades
    ///     to [`FlockFile`] below, which excludes within this host process only -- never to a
    ///     failure the guest could not have provoked on real Linux.
    ///   - [`FlockFile`]: this host process's own per-file lock state, the pre-`SharedFlockTable`
    ///     behavior, now only the fallback.
    ///   - A holder id stored in this open file description's `DescriptorEntry`-scoped metadata
    ///     (via `set_entry_metadata`/`with_metadata_mut`, which is exactly Line's existing
    ///     "shared across `dup()`'d fds of the same open, independent across separate `open()`s"
    ///     mechanism -- see `line::fd::Descriptors::duplicate` -- already used for e.g. file
    ///     offsets), identifying *which* open file description currently holds the lock so a
    ///     `LOCK_UN`/re-`LOCK_EX` from the same open file description is idempotent/self-consistent
    ///     rather than contending with itself.
    ///
    /// Known deviation from real `flock()`, unchanged by `SharedFlockTable`: a `fork()`ed child that
    /// INHERITS an already-locked fd gets its own holder id rather than sharing the parent's open
    /// file description's, so it contends with its parent where real Linux would see one holder.
    /// Real `flock()` callers that mean to contend open the file themselves (what
    /// `.wfgy/flockx1.sh`, chromium's profile lock and SQLite all do), which this gets right.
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

        // The path this descriptor was opened with -- the one file identity that survives a
        // cross-process `fork()`, where `ino` does not (see `SharedFlockSlot`'s own doc comment).
        // Absent for a descriptor this process has no name for (a memfd, an unlinked file, or one
        // inherited without its record): the shared table then cannot key it, and `flock()`
        // degrades to the per-process `FlockFile` below instead of failing the guest.
        let path = self.files.borrow().lookup_fd_path(desc);

        let files = self.files.borrow();
        files
            .run_on_raw_fd(
                desc,
                |fd| self.do_flock(fd, op, nonblock, path.as_deref()),
                // `flock()` on a non-regular-file fd (socket/pipe/eventfd/epoll/unix socket) is
                // rejected with `EINVAL`, matching Linux (only regular files, directories, and a
                // handful of special files support `flock()`; none of Line's other fd kinds do).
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
        // `to_bytes_with_nul` minus its terminator: `core::ffi::CStr` has no `as_bytes` in this
        // crate's `no_std` build, and the nul is not part of the key.
        let path: &[u8] = path.map_or(&[], |p| {
            let with_nul = p.to_bytes_with_nul();
            &with_nul[..with_nul.len().saturating_sub(1)]
        });
        // Host pid + holder id identify this open file description in the shared table: ids come
        // from `GlobalState::next_flock_holder_id`, which is itself in the shared arena, so two
        // processes never hand out the same one.
        let host = self.global.platform.current_host_pid();

        // The holder id identifies this open file description (not this fd number) to the
        // `FlockFile`. It is stored as entry-shared metadata so it is visible to (and shared by)
        // every fd `dup()`-derived from this one, but independent of any other `open()` of the
        // same path. `with_metadata_mut` takes the fd-table write lock for the duration of the
        // closure, so the read-if-present/insert-if-absent below is atomic with respect to other
        // `flock()` calls racing to lazily initialize the same entry's holder.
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
                // Diagnostic A/B only: `LINE_FLOCK_SHARED_OFF=1` skips the cross-process table,
                // so one binary can be measured both with it and with the pre-`SharedFlockTable`
                // per-process behaviour it replaced.
                if !self.global.platform.env_flag("LINE_FLOCK_SHARED_OFF") {
                    let table = &self.global.shared_flock;
                    if let Some(res) = table.lock(
                        self.global.platform,
                        dev,
                        path,
                        host,
                        holder.id,
                        exclusive,
                        nonblock,
                        // Signals (and an exiting task) interrupt a blocked `flock(2)`, as on real
                        // Linux: checked once per wait chunk, so delivery latency is bounded by
                        // `SHARED_FLOCK_WAIT_CHUNK`, not by the unlock.
                        &|| self.check_for_interrupt(),
                    ) {
                        return res.map(|()| 0);
                    }
                }
                // Fallback: this host process's own registry (per-process exclusion only, the
                // pre-`SharedFlockTable` behavior). The `Arc<FlockFile>` is also stashed on the
                // holder so its `Drop` -- which cannot reach this registry -- can release it.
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

    /// Handle syscall `getcwd`
    ///
    /// The CWD is an absolute path in root-space already (see [`FsState::cwd`]), so this is it
    /// verbatim: inside a chroot, the root directory reads as "/".
    pub fn sys_getcwd(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        let mut cwd = self.fs.borrow().cwd.read().clone();
        if cwd.len() > 1 && cwd.ends_with('/') {
            cwd.pop();
        }
        // need to account for the null terminator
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

    /// Handle syscall `chdir`
    pub fn sys_chdir(&self, pathname: impl path::Arg) -> Result<(), Errno> {
        use line::fs::FileType;
        use line::fs::errors::{FileStatusError, PathError};
        use line::path::Arg as _;

        let resolved = self.resolve_path(pathname)?;
        let abs_path = resolved.normalized().map_err(|_| Errno::EINVAL)?;
        // `chdir` follows a symlink in the final component (`chdir link-to-dir` is how
        // `s6-supervise` enters each `/run/service/<name> -> servicedir`); `file_status` does not.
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

        // The fs backend sees the root prefix; the CWD is stored the way the GUEST spells it, so
        // it is translated back here (inside a chroot, the root directory itself is "/"). A path
        // that is not inside the root at all -- reachable only through a relative `chdir` from a
        // CWD the `chroot` left outside it -- has no guest spelling, hence `ENOENT`.
        let root = self.fs.borrow().root.read().clone();
        let mut new_cwd = strip_root(&root, &abs_path)?;
        if !new_cwd.ends_with('/') {
            new_cwd.push('/');
        }

        *self.fs.borrow().cwd.write() = new_cwd;
        Ok(())
    }

    /// Handle syscall `chroot`
    ///
    /// The root is kept on [`FsState`], which `CLONE_FS` shares by `Arc`, so a `clone(CLONE_FS)`
    /// child's `chroot` changes the root of every task sharing that state -- parent included. That
    /// is the whole point for Chromium, whose zygote drops filesystem access by `chroot`-ing inside
    /// a `CLONE_FS | CLONE_VFORK` child and then carrying on, rooted, in the parent.
    pub fn sys_chroot(&self, pathname: impl path::Arg) -> Result<(), Errno> {
        use line::fs::FileType;
        use line::fs::errors::{FileStatusError, PathError};
        use line::path::Arg as _;

        // `CAP_SYS_CHROOT` is capability 18. Root in the initial user namespace holds it; so does
        // the owner of a user namespace, which holds every capability inside its own namespace.
        const CAP_SYS_CHROOT_BIT: u64 = 1 << 18;
        let creds = self.creds();
        let permitted =
            creds.cap_eff & CAP_SYS_CHROOT_BIT != 0 || (creds.uid_map.is_none() && creds.euid == 0);
        if !permitted {
            return Err(Errno::EPERM);
        }

        // Resolved against the CURRENT root, exactly as `chdir` is: the target of a `chroot` is
        // looked up the way the caller can see the filesystem right now, not in the backend's own
        // coordinates.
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

        // Ensure the root ends with '/', so `join_root` can concatenate onto it directly.
        let mut new_root = abs_path;
        if !new_root.ends_with('/') {
            new_root.push('/');
        }

        *self.fs.borrow().root.write() = new_root;
        Ok(())
    }

    /// Handle syscall `fchdir`
    pub fn sys_fchdir(&self, fd: u32) -> Result<(), Errno> {
        use line::fs::FileType;
        use line::fs::errors::{FileStatusError, PathError};
        use line::path::Arg as _;

        // `resolve_dirfd_path` already records the absolute path an fd was opened at (as used by
        // `openat`/`*at`-family syscalls' dirfd resolution), which is exactly what `fchdir` needs
        // to translate an already-open directory fd into the CWD path `chdir` itself works with.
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

        // The fs backend sees the root prefix; the CWD is stored the way the GUEST spells it, so
        // it is translated back here -- a directory reached through an fd opened before a `chroot`
        // lies outside the root and has no guest spelling, hence `ENOENT`.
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

    /// Handle syscalls `signalfd`/`signalfd4`.
    ///
    /// `fd == -1` creates a new signalfd; otherwise `fd` must already be a signalfd (real Linux
    /// `signalfd(2)`/`signalfd4(2)` semantics), whose mask this call replaces in place -- the fd
    /// number itself is unchanged and returned back.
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

    /// Handle syscall `timerfd_create`. See `syscalls::timerfd`'s module doc comment for the
    /// scope of what this shim's timerfd support actually covers.
    pub fn sys_timerfd_create(&self, clockid: i32, flags: TfdFlags) -> Result<u32, Errno> {
        if flags.intersects((TfdFlags::CLOEXEC | TfdFlags::NONBLOCK).complement()) {
            return Err(Errno::EINVAL);
        }
        // Only CLOCK_REALTIME and CLOCK_MONOTONIC are meaningfully distinct here (see
        // `TimerfdFile::new`'s `is_realtime` doc comment) -- every other real clockid
        // (BOOTTIME, MONOTONIC_RAW, etc.) behaves like CLOCK_MONOTONIC for this shim's purposes
        // (all backed by the same `Platform::Instant`), matching how `sys_clock_gettime` already
        // narrows the same set of clockids elsewhere in this crate.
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
                            // `value` is an absolute deadline against this fd's own `CLOCK_MONOTONIC`
                            // (or equivalent) domain -- i.e. a duration since the same monotonic
                            // reference point `self.global.boot_time` anchors (see
                            // `gettime_as_duration`'s identical `ClockId::Monotonic` handling).
                            // Getting this branch wrong (previously: always treating `value` as a
                            // realtime/wall-clock epoch timestamp regardless of the fd's real
                            // clockid) meant a monotonic-relative deadline like "327s since boot"
                            // compared as far in the past against a ~1.7-billion-second wall-clock
                            // "now", firing the timer immediately instead of ~327s in the future --
                            // see `TimerfdFile::is_realtime`'s doc comment for the confirmed-live
                            // symptom this produced.
                            self.global.boot_time.checked_add(value)
                        } else if flags.contains(TfdSettimeFlags::TIMER_ABSTIME) {
                            // `value` is an absolute deadline since the epoch (real
                            // `timerfd_settime`'s `TFD_TIMER_ABSTIME` against `CLOCK_REALTIME`).
                            // Convert by comparing against the current wall-clock reading and
                            // applying the same offset to `now`.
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

    /// Handle syscall `memfd_create` -- anonymous, unlinked, shared-memory-backed file.
    ///
    /// Real Linux backs this with a tmpfs inode that never appears in any directory listing
    /// (only reachable via `/proc/self/fd/<n>`, which this shim does not implement -- no known
    /// consumer needs it, they always keep the fd `memfd_create` itself returns). This shim
    /// reproduces the same "no discoverable path" property via the standard fallback trick real
    /// libc implementations use on kernels without the real syscall: create an ordinary file at
    /// a private, guaranteed-unique path, then `unlink()` it immediately -- the already-open fd's
    /// underlying `Entry` stays alive (see `in_mem::FileSystem::unlink`'s doc comment) exactly
    /// like a real unlinked-while-open file, just with no name left to find it by.
    ///
    /// The file itself only provides `ftruncate`'s bookkeeping (real Linux `mmap`/`ftruncate`
    /// both operate against the SAME backing store as a matter of course; this shim's ordinary
    /// in-mem files are plain guest-heap bytes, not real OS shared memory, so `MAP_SHARED|
    /// PROT_WRITE` needs a separate real `PageManagementProvider::create_shared_memory` object --
    /// see `syscalls::mm::MemfdRegistry`/`try_memfd_mmap`, the same two-tier shape
    /// `SharedDrmTable`'s dumb buffers already established). A fresh memfd is 0 bytes, matching
    /// real Linux (nothing is mmapped until the client calls `ftruncate`); `sys_ftruncate`
    /// creates/resizes the real handle lazily on first (or later) growth.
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
        // Root (not `/tmp`) so this never depends on a writable `/tmp` existing in every guest
        // rootfs -- the path is unlinked immediately below regardless, so where it briefly lives
        // is never guest-observable.
        let path = alloc::format!("/.memfd:{id}");
        // Creating and unlinking the backing name is the kernel's own bookkeeping, never subject
        // to the caller's permissions on `/`: an unprivileged `memfd_create` must work.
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
        // Unlink immediately -- the fd stays valid (see this method's own doc comment), but the
        // path is gone before any guest code could ever observe/race it.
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

    /// Handle a `TCGETS`/`TCSETS`/`TCSETSW`/`TCSETSF`/`TIOCGWINSZ` ioctl on a stdio fd.
    ///
    /// `line` has no real POSIX termios/tty layer underneath on every platform, so this
    /// tracks the guest-requested `termios` state per fd (mirroring `flock`'s
    /// `FlockHolder`/`with_metadata_mut` idiom) and accepts every `TCSETS*` variant as success --
    /// `TCGETS` then reflects back whatever was last set, so a `tcgetattr`/`tcsetattr`/`tcgetattr`
    /// round-trip (exactly what libuv's `uv__tty_make_raw` performs to save/restore terminal
    /// state around raw mode) observes consistent, self-coherent state instead of always reading
    /// back zeroed flags regardless of what was set.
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
            // The `termios2` (glibc 2.42+) twins: same stored state, converted to/from the
            // 44-byte `Termios2` ABI by `From`, which re-derives `c_ispeed`/`c_ospeed` from
            // `c_cflag`'s `CBAUD`/`CBAUDEX` bits on the way out.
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
                // Query the real terminal size where the platform can provide it (e.g. via
                // `GetConsoleScreenBufferInfo` on Windows); fall back to the traditional 80x24
                // default otherwise. A guest's own line editor (e.g. `ash`'s `lineedit.c`) uses
                // this to decide the column width at which to wrap its *own* echoed-input
                // redisplay, so returning a fake, too-narrow size here (previously hardcoded to
                // 20x20) caused spurious wraps in the echo of typed input well before the real
                // terminal would ever need to wrap.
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
                // Make this fd the calling process's controlling terminal: accept, and make the
                // caller's own process group the terminal's foreground group (real Linux's
                // default when a session leader with no controlling terminal issues this),
                // mirroring `TIOCSPGRP`'s own metadata handling directly above.
                let pgid = self.sys_getpgid(0)?;
                let mut dt = self.global.line.descriptor_table_mut();
                dt.set_entry_metadata(fd, crate::ForegroundPgid(pgid));
                Ok(0)
            }
            IoctlArg::TIOCSWINSZ(_) => {
                // No window-size state is tracked for plain stdio fds (unlike ptys, where
                // `pty_ioctl` stores it on the shared `PtyPair`): accept-and-ignore, matching
                // this build's "accept every TCSETS*-family ioctl" stance rather than ENOTTY.
                Ok(0)
            }
            // `TIOCGPTN`/`TIOCSPTLCK`/`TIOCGPTPEER`/`TIOCPKT` are ptmx-master-specific: meaningless
            // (and `ENOTTY` on real Linux) for a plain stdio fd, unlike `pty_ioctl`'s handling of the
            // same commands on an actual pty. They land here with every other unhandled command.
            _ => Err(Errno::ENOTTY),
        }
    }

    /// Handle a `TCGETS`/`TCSETS*`/`TIOCGWINSZ`/`TIOCSWINSZ`/`TIOCGPTN`/`TIOCSPTLCK`/
    /// `TIOCGPTPEER`/`TIOCGPGRP`/`TIOCSPGRP` ioctl on a pty fd (master or slave).
    ///
    /// `TIOCGPTN`/`TIOCSPTLCK`/`TIOCGPTPEER` are master-only (matching real Linux, which returns
    /// `ENOTTY` for them on the slave); every other command works on both sides, reading/writing the state
    /// shared on the pty's [`super::pty::PtyPair`] so master and slave observe the same tty
    /// state, exactly as real Linux's master/slave pair do.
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
            // Atomically open the peer (slave) and return its fd directly as this ioctl's
            // result -- the fast path real glibc's `openpty()` actually takes (see the variant's
            // doc comment in `line_common_linux`). Reuses `GlobalState::pts_open`, the exact
            // function `open("/dev/pts/<id>")` itself calls, so the two paths agree on
            // everything: the `EIO`-while-locked check, the shared underlying entry, all of it.
            IoctlArg::TIOCGPTPEER(flags) => {
                if !end.is_master() {
                    return Err(Errno::ENOTTY);
                }
                // The ioctl carries the open(2) flag word as a C `int`; its bit pattern is the `u32` mask.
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
                // Make this pty the calling process's controlling terminal. We don't track "does
                // this process already have a different controlling terminal" or "is another
                // session already using this pty" (no session model at all -- see
                // `sys_setsid`'s doc comment), so this always succeeds, matching this build's
                // "accept and remember" idiom. Setting the terminal's foreground process group to
                // the caller's own group is what real Linux does by default here, and is exactly
                // what glibc's `login_tty()` (the primitive under `forkpty()`/`node-pty`/tmux)
                // relies on: it calls `setsid()` then `ioctl(fd, TIOCSCTTY, 0)` and expects the
                // pty to already be routing job-control signals to its own new group afterward.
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
                // See https://www.kernel.org/doc/Documentation/admin-guide/devices.txt
                let major = status.node_info.rdev.map_or(0, |v| v.get() >> 8);
                Ok((136..=143).contains(&major)
                    && status.file_type == line::fs::FileType::CharacterDevice)
            }
            Err(line::fs::errors::FileStatusError::ClosedFd) => Err(Errno::EBADF),
            Err(e) => Err(e.into()),
        }
    }

    /// Whether `fd` refers to a DRM device node (`/dev/dri/card0`/`renderD128`, major 226 --
    /// see `line::fs::devices::DriDevice`'s node-info constants), mirroring [`Self::is_stdio`]'s
    /// major-number check. `pub(crate)` (not module-private like `is_stdio`) so `syscalls::mm`'s
    /// `sys_mmap` can also route a DRI-fd `mmap()` to the DRM dumb-buffer bridge instead of the
    /// ordinary file-backed-mapping path.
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

    /// Whether `fd` refers to an evdev input device node (`/dev/input/event0`, major 13 -- see
    /// `line::fs::devices::InputDevice`'s node-info constants), mirroring
    /// [`Self::is_dri_device`]'s identical major-number-check shape.
    /// Classify a file descriptor's special-device identity in ONE `fd_file_status` call.
    ///
    /// `read()` previously asked [`Self::is_dri_device`] and then [`Self::is_input_device`]
    /// separately, and each performs its own full `fd_file_status` stat -- so every read of every
    /// fd paid TWO stats purely to discover it was an ordinary file. Live trace of one busybox
    /// exec: 386 reads, and the checks fire on each. Both tests read the same two fields
    /// (`rdev`'s major number and `file_type`), so one lookup answers both.
    ///
    /// Returns `(is_dri, is_input)`.
    pub(crate) fn classify_device_fd(
        &self,
        fs: &FS,
        fd: &TypedFd<FS>,
    ) -> Result<(bool, bool), Errno> {
        match fs.fd_file_status(fd) {
            Ok(status) => {
                let is_char = status.file_type == line::fs::FileType::CharacterDevice;
                // Non-character-device fds -- the overwhelming majority, every regular file,
                // pipe and socket -- can skip the major-number arithmetic entirely.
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

    /// Whether `fd` refers to a VT device node (`/dev/tty0`/`/dev/tty1`, major 4 -- see
    /// `line::fs::devices::Device::Tty0`/`Tty1`'s node-info constants), mirroring
    /// [`Self::is_dri_device`]'s identical major-number-check shape.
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
                            // `ioctl(FIONBIO)` is the other way a guest sets `O_NONBLOCK`, and it
                            // must leave the fd in the same state `fcntl(F_SETFL)` would -- the
                            // two are interchangeable on real Linux, and `do_read`'s
                            // non-blocking-stdin check reads whichever one of them ran last.
                            //
                            // Previously a missing-metadata result was reported as success and the
                            // write discarded, which made `FIONBIO` a silent no-op on every fd not
                            // opened through a `/dev/stdin`-style re-open. Create the state
                            // instead, seeded from the flags the file was opened with, exactly as
                            // `F_SETFL`'s raw-fd branch now does.
                            //
                            // Bound to a `let`, not used as the `match` scrutinee: a scrutinee
                            // temporary lives for the whole `match`, and the arm below takes the
                            // same non-reentrant write lock. See `F_SETFL`'s own comment for the
                            // deadlock that shape produced.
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
                // A pipe (inotify descriptors included) reports its queued bytes.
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
                    |unix| {
                        // Linux's `FIONREAD` (`SIOCINQ`) reports the bytes queued for a receive on
                        // a unix socket too: `unix_ioctl` only refuses it for a *listening* inet
                        // socket. EINVAL here made a guest that polls its Mojo channel for how
                        // much is pending conclude the descriptor was not a socket at all.
                        if self.global.platform.env_flag("LINE_UNIX_RECV_FIDELITY_OFF") {
                            return Err(Errno::EINVAL);
                        }
                        unix.readable_bytes().ok_or(Errno::EINVAL)
                    },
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
                // Descriptor-table-level flag, identical for every fd kind. `FIONCLEX` clears it;
                // Python's `os.set_inheritable(fd, True)` (uvloop's subprocess stdio redirect)
                // uses it and only falls back to `fcntl` on ENOTTY, so EINVAL here broke every
                // uvloop/asyncio subprocess spawn.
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
                        // FIOCLEX (set close-on-exec) is a descriptor-table-level flag, not a
                        // file-type-specific one, so it applies identically regardless of what kind
                        // of fd this is -- unlike `net`/`pipes` above, which used to panic
                        // (`todo!()`) here despite `set_fd_metadata` working the same way for them
                        // as for every other fd type in this match.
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
                                // A character device in the tty major-number range without
                                // `StdioStream` metadata: shouldn't happen now that
                                // `insert_raw_file_fd_with_path` tags a freshly (re)opened
                                // `/dev/stdin`/`/dev/stdout`/`/dev/stderr`, but keep this as a
                                // defensive fallback for any other path into a stdio-shaped fd.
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
                        // See `IoctlArg::EvdevRevoke`'s own doc comment: a correct no-op for
                        // line's single-client, static-device-set model.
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
                // The device only ever emits `EV_KEY`/`EV_REL` events (see
                // `SharedEvdevTable::push_key`/`push_rel`) -- report exactly that supported-types
                // set for `ev == 0`, the real code ranges for `EV_KEY`/`EV_REL` themselves
                // (matching what `push_key`/`push_rel` actually accept), and an all-zero
                // bitmask for every other event type: a real, correct "device supports none of
                // these" answer per libevdev's own source, not a stub.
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
                // Real `EVIOCGBIT` returns the number of bytes actually written, not a bare
                // success code -- `libevdev_new_from_fd`'s capability sync reads this return
                // value to know how many bytes of the bitmask are valid, so returning 0 here
                // told libevdev every event type had zero capability bytes regardless of what
                // was actually written to the buffer.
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
                // `EVIOCGNAME` failing is unconditionally fatal to `libevdev_new_from_fd()`
                // (unlike `EVIOCGPHYS`/`EVIOCGUNIQ`, which tolerate `ENOENT`) -- a real,
                // non-empty name string is mandatory, not optional. The kernel does NOT
                // NUL-terminate if the name fills the whole buffer; callers size their own
                // buffer and rely on the returned byte count, so truncate to fit without
                // requiring a trailing NUL.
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
                // This synthetic device has no physical-location/unique-ID string, matching real
                // uinput/virtual-device behavior -- `ENOENT` here is what `libevdev_new_from_fd()`
                // specifically tolerates, not a stub.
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
                // A plain keyboard+mouse device has no `INPUT_PROP_*` bits set (only
                // touchpads/pointing-sticks/direct-input devices set any) -- an all-zero
                // bitmap is the correct, real answer for this synthetic device, not a stub.
                let bits = vec![0u8; usize::try_from(len).unwrap_or(0)];
                ptr.write_slice_at_offset::<Platform>(0, &bits)
                    .ok_or(Errno::EFAULT)?;
                // See `EvdevGetBits`'s matching fix: real `EVIOCGPROP` also returns the byte
                // count written, not a bare success code.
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
                // No keys are currently held down on this synthetic device -- an all-zero
                // bitmap is the correct, real answer, matching real hardware at attach time.
                // Real `EVIOCGKEY` returns the byte count written, same as `EVIOCGBIT`/
                // `EVIOCGPROP`.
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
                // No LEDs are lit on this synthetic device -- an all-zero bitmap is the
                // correct, real answer, matching real hardware at attach time.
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
                // No switches are active on this synthetic device -- an all-zero bitmap is
                // the correct, real answer, matching real hardware at attach time.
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

    /// Dispatch a `VT_*`/`KD*` request (already confirmed to target a real VT device fd by the
    /// caller) to [`crate::syscalls::vt`].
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

    /// Dispatch a `DRM_IOCTL_MODE_*` request (already confirmed to target a real DRI device fd
    /// by the caller) to the shim-wide [`crate::syscalls::drm::SharedDrmTable`].
    fn drm_ioctl(&self, arg: &IoctlArg) -> Result<u32, Errno> {
        // Every DRM ioctl funnels through here, so this one line makes the whole
        // guest<->KMS conversation visible. Gated behind `LINE_DRM_TRACE=1` so it
        // costs nothing by default: an ungated per-ioctl log floods a real session
        // (page flips arrive at vblank rate) and has previously throttled the
        // emulator badly enough to change what is being measured.
        if crate::syscalls::drm::drm_trace_enabled() {
            line_util_log::debug!(pid:% = self.pid.get(), ioctl:? = arg; "diag-drm-ioctl");
        }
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

    /// `DRM_IOCTL_PRIME_HANDLE_TO_FD` -- see [`line_common_linux::DRM_IOCTL_PRIME_HANDLE_TO_FD`]'s
    /// own doc comment for why this device hands back a second real fd onto the same dumb-buffer
    /// storage instead of implementing a real dma-buf subsystem.
    ///
    /// Opens a fresh fd on `/dev/dri/card0` itself (real `DRM_IOCTL_GET_CAP`-style access, not a
    /// synthetic type) -- reopening the real device node keeps every existing DRI-fd check
    /// (`is_dri_device`'s major-number match, this same `drm_ioctl` dispatch on the new fd)
    /// automatically correct for the returned fd with zero new fd-kind plumbing, matching how a
    /// real client's own `open("/dev/dri/card0")` produces an ordinary DRI fd too. Tags the new
    /// fd (not its underlying entry -- see [`DrmPrimeFdMarker`]'s own doc comment) with the
    /// exported buffer's fake `MAP_DUMB` offset so `syscalls::mm::try_dri_dumb_buffer_mmap`
    /// resolves the guest's later `mmap(new_fd, ..., 0)` back onto the identical shared-memory
    /// handle the original `CREATE_DUMB`/`MAP_DUMB` path already established.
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
        // `DRM_CLOEXEC` (bit 0, real kernel `drm.h`) is the one `flags` bit real clients actually
        // set here (mirroring `O_CLOEXEC`'s own real-Linux meaning) -- honored the same way
        // `sys_memfd_create`'s `MfdFlags::CLOEXEC` handling is, immediately above in this file.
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

    /// `DRM_IOCTL_PRIME_FD_TO_HANDLE` -- the reverse of [`Self::drm_prime_handle_to_fd`]. See
    /// [`line_common_linux::DRM_IOCTL_PRIME_FD_TO_HANDLE`]'s own doc comment for why this is a
    /// same-handle self-import round-trip on this single-client device rather than a real
    /// cross-device dma-buf import.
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
        line_util_log::debug!(
            tid:% = self.tid.get(),
            epfd:% = epfd,
            op:? = op,
            fd:% = fd;
            "DIAG sys_epoll_ctl: entry"
        );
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
                    self.tid.get(),
                    epfd,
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
                // Expected via ppoll(2) manpage
                return Err(Errno::EINVAL);
            }
            Some(sigmask.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?)
        } else {
            None
        };
        let timeout = timeout.read::<Platform>()?;
        // `nfds` is a guest-supplied count, not a size this host may allocate with: `PollSet::
        // with_capacity(nfds)` and `Vec::with_capacity(nfds)` below would otherwise try to
        // allocate it before a single guest byte is read. Same bound `sys_pselect` applies to
        // its own `nfds`, and Linux answers EINVAL for it.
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
        let mut diag_fds: alloc::vec::Vec<(i32, u32)> = alloc::vec::Vec::with_capacity(nfds);
        for i in 0..nfds_signed {
            let fd = fds.read_at_offset::<Platform>(i).ok_or(Errno::EFAULT)?;

            let events =
                line::event::Events::from_bits_truncate(fd.events.reinterpret_as_unsigned().into());
            diag_fds.push((fd.fd, events.bits()));
            set.add_fd(fd.fd, events);
        }
        // Diagnostic logging (sys_ppoll had zero logging before this, the same
        // silently-unlogged-syscall pattern this investigation has found repeatedly for other
        // calls -- see AGENTS.md sub-session 39). Kept landed: cheap (one line per ppoll call),
        // and directly shows which fds/events a GLib/GTK main loop is watching and what came back.
        line_util_log::debug!(
            tid:% = self.tid.get(),
            fds:? = diag_fds,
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
                // TODO: update the remaining time.
                return Err(Errno::EINTR);
            }
            Err(WaitError::TimedOut) => {
                // A timeout occurred. Scan one last time.
                set.scan(&self.global, &self.files.borrow());
            }
        }

        let fds_base_addr = fds.as_usize();
        let mut ready_count = 0;
        for (i, revents) in set.revents().enumerate() {
            // TODO: This is not great from a provenance perspective. Consider
            // adding cast+add methods to UserPtr/UserPtrMut.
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
        // Throttled (<=1 line per 250 ms per process): the `debug!`s above are the right level for
        // an ordinary main loop, but a guest thread spinning `ppoll` at ~16k/s drowns every other
        // line in the run, and THIS one answers "did the wait sleep, and what came back" for the
        // thread that never sleeps.
        {
            static LAST: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
            let now = crate::diag::now_ms(self.global.platform);
            let prev = LAST.load(core::sync::atomic::Ordering::Relaxed);
            if now.saturating_sub(prev) >= 250
                && LAST
                    .compare_exchange(
                        prev,
                        now,
                        core::sync::atomic::Ordering::Relaxed,
                        core::sync::atomic::Ordering::Relaxed,
                    )
                    .is_ok()
            {
                line_util_log::warn!(
                    tid:% = self.tid.get(),
                    pid:% = self.pid.get(),
                    timeout:? = timeout,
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
                    "sys_ppoll: returning (throttled)"
                );
            }
        }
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
        // XXX: semantic issue likely should be fixed here to make sure EBADF is triggered early
        // enough if needed. Previously, `file_table_len` used to be
        // `self.files.borrow().file_descriptors.read().len()` before `file_descriptors` was
        // removed to clean up the table handling.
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
                // TODO: update the remaining time.
                return Err(Errno::EINTR);
            }
            Err(WaitError::TimedOut) => {
                // A timeout occurred. Scan one last time.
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
                            // no negative fds added to the set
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
            // glibc's `pselect` always passes the pack, with a NULL `sigset` when the caller gave
            // no mask: the kernel treats that as "leave the mask alone".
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
            // A read-only/write-only reopen stays that way through `dup` (Chromium duplicates
            // the read-only fd and re-checks its access mode).
            if let Some(a) = narrowed {
                let _ = dt.set_fd_metadata(&fd, ReopenedAccess(a));
            }
            // FD_CLOEXEC belongs to the descriptor, not the open file description: a duplicate
            // starts with it clear unless the caller asked for it (dup3/F_DUPFD_CLOEXEC),
            // whatever the source had.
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
                        // The store could not grow to `raw_fd`, so this dup has no slot to land in.
                        // EMFILE, never a panic: the host process IS the whole guest session.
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

    /// Handle syscall `dup/dup2/dup3`
    ///
    /// The dup() system call creates a copy of the file descriptor oldfd, using the lowest-numbered unused file descriptor for the new descriptor.
    /// The dup2() system call performs the same task as dup(), but instead of using the lowest-numbered unused file descriptor, it uses the file descriptor number specified in newfd.
    /// The dup3() system call is similar to dup2(), but it also takes an additional flags argument that can be used to set the close-on-exec flag for the new file descriptor.
    /// Create a pipe and place its WRITE end at exactly `target_fd`, returning a
    /// descriptor-independent handle on the READ end for a host pump thread.
    ///
    /// This is how a cross-process `fork()` child reconstructs a pipe fd it could not inherit:
    /// line's pipes are in-memory objects with no OS handle behind them, so the child builds a
    /// fresh local pipe at the same fd number and a host thread bridges it to the real Windows
    /// handle the parent passed across.
    ///
    /// Goes through the ordinary descriptor paths rather than reaching into the table --
    /// `create_linux_pipe` for the ends, `insert_raw_fd` to land the writer, then `sys_dup`'s
    /// exact-fd form to move it, exactly as a guest's own `dup2` would.
    pub(crate) fn install_pipe_write_end_at_fd(
        &self,
        target_fd: i32,
    ) -> Option<line::pipes::DetachedPipeEnd<Platform>> {
        let ends = self.global.create_linux_pipe(OFlags::empty()).ok()?;
        let reader_handle = self.global.pipes().detach_end(&ends.reader).ok()?;
        let temp_fd = {
            let files = self.files.borrow();
            let wr = files.insert_raw_fd(ends.writer).ok()?;
            // The reader half is never inserted: the HOST owns it, via `reader_handle` above.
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

    /// Create a pipe and place its READ end at exactly `target_fd`, returning a
    /// descriptor-independent handle on the WRITE end for a host pump thread.
    ///
    /// The mirror of [`Self::install_pipe_write_end_at_fd`], for the fd a cross-process `fork()`
    /// child READS -- a shell pipeline's `cmd2` in `cmd1 | cmd2`. The host pump feeds this pipe
    /// from the real Windows pipe the parent handed across, so the child's `read(0, ..)` sees the
    /// same bytes the parent's own copy of the pipe holds.
    pub(crate) fn install_pipe_read_end_at_fd(
        &self,
        target_fd: i32,
    ) -> Option<line::pipes::DetachedPipeEnd<Platform>> {
        let ends = self.global.create_linux_pipe(OFlags::empty()).ok()?;
        let writer_handle = self.global.pipes().detach_end(&ends.writer).ok()?;
        let temp_fd = {
            let files = self.files.borrow();
            let rd = files.insert_raw_fd(ends.reader).ok()?;
            // The writer half is never inserted: the HOST owns it, via `writer_handle` above.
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

    /// Describe a regular-file fd well enough for a cross-process `fork()` child to reproduce it,
    /// or `None` if it is not a file or cannot be reproduced.
    ///
    /// "Reproduce" means reopen the same path and seek to the same offset -- see
    /// [`line::platform::ForkInheritedFile`] for what that does and does not preserve. Requires
    /// a path (an fd opened through a path this shim never recorded, or one whose file has since
    /// been unlinked, cannot be reopened) and a seekable offset, so a directory fd or an anonymous
    /// file simply stays uncarriable and the fork falls back.
    pub(crate) fn carriable_file_for_raw_fd(
        &self,
        raw_fd: usize,
    ) -> Option<(alloc::string::String, u32, u64)> {
        let files = self.files.borrow();
        let path = files.lookup_fd_path(raw_fd)?;
        let path = path.to_str().ok()?;
        // The path must still resolve: an unlinked file is perfectly usable through the parent's
        // open fd and completely unreachable by name, which is exactly the case a reopen cannot
        // serve.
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

    /// Cross-process carry spec for a regular-file fd, or `None` if `raw_fd` is not one.
    ///
    /// `F|<flags>|<offset>|<path>` says "reopen this path", which is right for rootfs content --
    /// both sides then hold the same stored bytes -- and wrong for a file that exists only in
    /// this process's own writable layer: the writable layer is per host process, so the
    /// receiver's `open` answers `ENOENT`. Chromium hit exactly that handing a
    /// `--user-data-dir` fd back out of `/tmp/cu3` (`.wfgy/chr16.err`:
    /// `spec=F|1|0|/tmp/cu3/Default/Local Storage/leveldb/LOG`). Those are carried as `T|`, a
    /// byte-level [`Self::snapshot_nameless_file_for_carry`], so the receiver gets the real
    /// bytes rather than a name it cannot resolve.
    ///
    /// The two are not interchangeable the other way: a rootfs file MUST stay `F|`, because two
    /// processes that each hold a private snapshot of it would silently stop sharing writes.
    ///
    /// A file only in this layer that has no snapshot form -- a directory, or one over the
    /// 64 MiB snapshot cap -- falls back to `F|`, which is the reopen that already fails there
    /// today. Wrong, and unchanged, but it is an errno the receiver sees and reports; nothing
    /// here panics, since the host process is the whole guest session.
    ///
    /// Known over-application: a cross-process fork child ADOPTS the parent's writable layer into
    /// its own `in_mem` (`import_writable_layer`), so a file it merely inherited also answers
    /// "mine alone" and goes out as `T|`. That is still the sender's bytes, which is closer to
    /// real `SCM_RIGHTS` (one shared open file description) than a reopen landing on a copy that
    /// has since diverged; what the receiver loses is the path, its fd being unlinked under
    /// `/dev/shm`.
    pub(crate) fn carriable_file_spec_for_raw_fd(
        &self,
        raw_fd: usize,
    ) -> Option<alloc::string::String> {
        let (path, flags, offset) = self.carriable_file_for_raw_fd(raw_fd)?;
        if self.path_only_in_own_writable_layer(&path)
            || (Self::path_names_another_process(&path)
                && !self
                    .global
                    .platform
                    .env_flag("LINE_PROC_FD_CARRY_SNAPSHOT_OFF"))
        {
            match self.snapshot_nameless_file_stage(raw_fd) {
                Ok(spec) => return Some(spec),
                Err(reason) => {
                    // A descriptor opened `O_WRONLY` cannot be read through, and that alone used to
                    // cost the carry its snapshot: the file then went out as `F|` and the receiver
                    // -- where this path does not exist, the whole reason it is "own layer" --
                    // answered ENOENT. The bytes are still reachable by name, so snapshot them
                    // through a temporary read-only handle and put the SENDER's own flags back, so
                    // the receiver's copy is writable as the sender's was.
                    let via_reopen = if self.global.platform.env_flag("LINE_FILE_CARRY_FIX_OFF") {
                        None
                    } else {
                        self.snapshot_via_readonly_reopen(&path, flags)
                    };
                    line_util_log::warn!(
                        path:% = path.as_str(), flags:% = flags, reason:% = reason,
                        reopened:% = via_reopen.is_some();
                        "diag-fcarry: own-writable-layer file could not be snapshotted through its own descriptor"
                    );
                    if let Some(spec) = via_reopen {
                        return Some(spec);
                    }
                }
            }
        }
        Some(alloc::format!("F|{flags}|{offset}|{path}"))
    }

    /// Whether `path` is `/proc/<pid>/<file>` for a numeric `<pid>` other than `self`.
    ///
    /// Such a path names a PROCESS, not a filesystem object: the bytes are generated per reader,
    /// and `<pid>` is the sender's numbering, which a receiving host process cannot resolve (a pid
    /// that crossed one process boundary too many is in none of the tables there). Linux never has
    /// this problem because the kernel installs a donated fd without reopening anything.
    fn path_names_another_process(path: &str) -> bool {
        path.strip_prefix("/proc/")
            .filter(|rest| !rest.starts_with("self/"))
            .and_then(|rest| rest.split_once('/'))
            .is_some_and(|(pid, _)| !pid.is_empty())
    }

    /// A private, empty file to stand in for a carried fd this process cannot reopen, so `recvmsg`
    /// still has something to install in that slot.
    ///
    /// An fd nobody can install costs the receiver its entire Mojo channel: `recvmsg` reports
    /// `MSG_CTRUNC` and Mojo folds that into a zero-length read and terminates the child. Measured
    /// one-to-one -- uz10's two `/usr/share/fonts/...` failures, uz11's eight `/proc/<pid>/...`
    /// ones, each followed by one `exit_group(status=0)` within 3 ms. A degraded fd is strictly
    /// better than a dead child, and there is no kernel behaviour to copy because Linux never fails
    /// to install a donated fd.
    fn degraded_carried_file(&self, flags: OFlags, cloexec: bool) -> Option<u32> {
        if self.global.platform.env_flag("LINE_FD_CARRY_DEGRADE_OFF") {
            return None;
        }
        let handle = self.global.platform.create_shared_memory(PAGE_SIZE).ok()?;
        let token = self.global.platform.shared_memory_token_for(handle)?;
        let raw = self
            .install_shm_file(&token, PAGE_SIZE, flags.bits(), cloexec)
            .ok()?;
        line_util_log::warn!(
            fd:% = raw, flags:% = flags.bits();
            "diag-fcarry: carried fd installed as a degraded private file"
        );
        u32::try_from(raw).ok()
    }

    /// Whether `path` resolves only inside this process's own writable layer, so that another
    /// host process reopening it would not find these bytes.
    ///
    /// Thin wrapper: the answer comes from the fs itself (`FileSystem::only_in_own_writable_layer`,
    /// answered by the layered fs, the only thing that knows which layer holds the entry).
    fn path_only_in_own_writable_layer(&self, path: &str) -> bool {
        self.files.borrow().fs.only_in_own_writable_layer(path)
    }

    /// An eventfd's carryable state, if `raw_fd` names one.
    ///
    /// Counterpart to [`Self::carriable_file_for_raw_fd`] for the cheapest subsystem that was
    /// keeping forks off the cross-process path: an eventfd has no OS object and no path, only a
    /// counter and two behaviour bits. See `line::platform::ForkInheritedEventfd`.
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

    /// The `/dev/pts/<id>` path and open flags of a pty SLAVE fd whose pty is published in
    /// `SharedPtyTable`, or `None` for anything else (including a master, which has no path to
    /// reopen that would not allocate a new pty).
    ///
    /// Lets a cross-process `fork()` child come up with the slave at the same fd -- the child of
    /// `forkpty()`/`script`/a terminal emulator, and every command a shell inside a pty runs,
    /// has its stdio on the slave. Reopening by path lands on `GlobalStateHandle::pts_open`'s
    /// shared-slave fallback, which reaches the same byte rings and control state.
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

    /// The pty id of `raw_fd` when it is a MASTER of a published (cross-process-visible) pty, else
    /// `None`. Such a master carries nothing process-private -- it is just the id -- so a
    /// cross-process fork child can re-attach it; see [`Self::install_pty_master_at_fd`].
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

    /// Child side of carrying a published pty's master across a cross-process `fork()`: re-attaches
    /// master `id` at exactly `target_fd`. `spec` is `<cloexec 0|1>|<id>`.
    ///
    /// Without this the master is simply absent in the child, but GLib/VTE's child setup (every GTK
    /// terminal) uses the INHERITED master before `exec` -- `ioctl(master, TIOCGPTPEER)` to get its
    /// slave -- and failed with "Failed to open PTY peer: Bad file descriptor".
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

    /// Recreate an eventfd at exactly `target_fd` with `count` and `flags`.
    ///
    /// How a cross-process `fork()` child restores an inherited eventfd, mirroring
    /// [`Self::install_file_at_fd`].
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
        // `insert_raw_fd` picks the lowest free number; the child needs this exact one.
        let raw_i32 = i32::try_from(raw).ok()?;
        if raw_i32 == target_fd {
            return Some(());
        }
        let moved = self.sys_dup(raw_i32, Some(target_fd), None).is_ok();
        let _ = self.sys_close(raw_i32);
        moved.then_some(())
    }

    /// Text spec another process can rebuild `raw_fd` from, for `SCM_RIGHTS` over a cross-process
    /// connection: `F|<open flags>|<offset>|<path>` for a regular file, pty slave or plain stdio
    /// device, `E|<count>|<efd flags>` for an eventfd, `S|<flags>|<size>|<name>` for a
    /// memfd/shm named section, `T|<flags>|<size>|<name>` for a snapshot of a nameless file, and
    /// `U|<unix spec>` for a unix socket -- the last is `UnixSocket::fork_carry`'s own spec
    /// (`unix.rs`), so an `SCM_RIGHTS` carry and a cross-process fork carry are ONE code path. It
    /// rebuilds a connected endpoint (the `C` kind: same shared slot, same side, same peer,
    /// whatever was queued already moved into the slot's ring), an unbound stream/datagram
    /// socket, and a listener (`L`); `fork_carry` refuses the states it genuinely cannot
    /// describe -- a bound-but-unconnected socket, a connect in progress, and a bound or
    /// connected DATAGRAM socket -- and this returns that reason as `Err` rather than a fd the
    /// receiver would silently have to drop.
    ///
    /// `Ok(None)` is the ordinary "this kind has no cross-process rebuild" case (pipes, epoll,
    /// pty masters ...); `Err(reason)` is a unix socket we COULD have carried had it
    /// been in a reachable state, which is the one worth reading in a log.
    ///
    /// An EPOLL fd is deliberately left unnameable: a set's interest list is rebuilt by FD NUMBER
    /// (`Task::install_epoll_at_fd`), which is right for a fork child whose numbers the fork
    /// reproduced, but a donation lands in a process whose fd numbers name unrelated objects - so
    /// rebuilding it here would silently register the RECEIVER's fd 5 against the sender's events.
    /// Refusing is `EOPNOTSUPP` on `sendmsg`, which the guest can see; a wrong interest cannot be.
    ///
    /// A regular file whose bytes live only in THIS process's writable layer is carried as `T|`,
    /// not `F|` -- see [`Self::carriable_file_spec_for_raw_fd`].
    ///
    /// 2026-10-08: a refusal used to log only `kind=file`, which named neither the object nor the
    /// reason, while one uncarryable fd refuses the WHOLE `sendmsg` -- so a single unnamed file
    /// silently cost Chromium's children their Mojo IPC channel ("Terminating current process
    /// after 15 seconds with no connection", every child, forever). [`Self::carry_refusal_detail`]
    /// is what the log line now prints alongside it.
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
        // Which half of the memfd carry failed: the registry lookup (this fd was never
        // `ftruncate`d, so no shared object exists yet) or the name (an object with no name
        // cannot be reopened by another host process).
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
            // 2026-10-08: `PlatformSharedMemoryRegion::Take()` rejects a carried memfd when
            // `fcntl(fd,F_GETFL) & O_ACCMODE` is not the access mode the sender's descriptor had --
            // chromium's FDPair is `{O_RDWR fd, O_RDONLY fd}` and the read-only half comes back
            // O_RDWR here. Log the SENDER's own flags so that claim can be checked against the
            // receiving side's `install_shm_file` line instead of inferred.
            line_util_log::warn!(
                raw_fd:% = raw_fd, name:% = name.as_str(), size:% = size,
                flags:% = flags, accmode:% = flags & 0x3;
                "diag-shmcarry: S-spec from sender descriptor"
            );
            return Ok(Some(alloc::format!("S|{flags}|{size}|{name}")));
        }
        if self.raw_fd_subsystem_name(raw_fd) == "unix-socket" {
            match self.raw_fd_unix_carry(raw_fd, 0, false) {
                Ok((spec, hold)) => {
                    // A CONNECTED endpoint's carry counts an extra hold on the shared slot under
                    // THIS host pid, and the receiver releases exactly that pid when it adopts the
                    // fd (`from_fork_spec`'s `C` branch reads the spec's `me` field, which
                    // `fork_carry` set to this pid because `for_spawn` is false here). Without it
                    // the slot can be reclaimed between `sendmsg` and adoption, so a `Conn` hold is
                    // the carry working -- abandoning it is what used to refuse every socketpair
                    // end Chromium hands its children over Mojo. A `Presence` hold is the real
                    // anomaly: it would advertise a listening address under a pid no process has
                    // (`child_pid == 0`), and `connect()` would find a listener nobody can accept.
                    match hold {
                        Some(hold @ crate::syscalls::unix::UnixCarryHold::Presence { .. }) => {
                            crate::syscalls::unix::UnixSocket::<Platform, FS>::fork_carry_abandon(
                                &self.global,
                                hold,
                            );
                            unix_refusal = Some("unix-socket(listener; carried presence entry)");
                        }
                        _ => return Ok(Some(alloc::format!("U|{spec}"))),
                    }
                }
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

    /// Receiving half of [`Self::scm_carry_spec`]: builds the descriptor in this process and
    /// returns its raw fd number.
    pub(crate) fn rebuild_carried_fd(&self, spec: &str, cloexec: bool) -> Result<usize, Errno> {
        const AT_FDCWD: i32 = -100;
        if let Some(carried) = spec.strip_prefix("U|") {
            return self.rebuild_carried_unix(carried, cloexec);
        }
        if let Some(carried) = spec.strip_prefix("N|") {
            // `EBADF` is this codebase's vocabulary for "the carried fd is gone" (the fork path
            // logs exactly that when a spec cannot be re-adopted), and it is what the receiver
            // gets to see: the byte payload beside it was still genuinely delivered.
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
                // A carried DIRECTORY fd names a path that may exist only in the SENDER's own
                // writable layer (that layer is per host process), so this process's reopen
                // answers ENOENT (a path nobody here ever created) or EACCES (a path whose
                // ancestor is missing from this process's tree, so the lookup itself is refused),
                // `recvmsg` reports MSG_CTRUNC and the child dies. Measured: 396 of 402 rebuild
                // failures in one 120 s run were `EACCES` on
                // `--user-data-dir`/Default/Session Storage, and each one killed the
                // `Chrome_ChildIOT` process it was handed to (399 of them in that run). Recreate
                // the chain so the receiver at least holds a dirfd at the path the sender had; a
                // directory has no bytes to carry.
                let tried = self.sys_openat(AT_FDCWD, path, flags, Mode::empty());
                let raw = match tried {
                    Ok(raw) => raw,
                    Err(e)
                        if matches!(e, Errno::ENOENT | Errno::EACCES)
                            && flags.contains(OFlags::DIRECTORY)
                            && !self.global.platform.env_flag("LINE_FILE_CARRY_FIX_OFF") =>
                    {
                        let chain = self.diag_dir_chain(path);
                        let created = self.mkdir_chain(path);
                        let retried = self.sys_openat(AT_FDCWD, path, flags, Mode::empty());
                        line_util_log::warn!(
                            path:% = path, err:? = e, chain:% = chain,
                            created:% = created, reopened:% = retried.is_ok();
                            "diag-fcarry: carried directory was not in this process's tree"
                        );
                        retried?
                    }
                    Err(e)
                        if matches!(e, Errno::ENOENT | Errno::EACCES)
                            && !self.global.platform.env_flag("LINE_PROC_FD_CARRY_FIX_OFF") =>
                    {
                        // A `/proc/<pid>/<file>` fd names a PROCESS, not a filesystem object, and
                        // `pid` is the sender's: this process's `/proc` cannot resolve it (a pid
                        // that crossed one process boundary too many is in none of the tables
                        // here), so the reopen answers ENOENT, `recvmsg` reports `MSG_CTRUNC`, and
                        // Mojo folds that into a zero-length read and terminates the child
                        // (`socket_utils_posix.cc`: `return missing_fds ? 0 : result;`). Real Linux
                        // never fails to install a donated fd, so there is no kernel behaviour to
                        // copy; the one copy of this file the receiver CAN name is its own, which
                        // is what `/proc/self` means, and an fd nobody can install is strictly
                        // worse than one naming this process.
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
                        // Whether the receiver's view of this path differs from the donor's, or
                        // whether the leaf itself is what is missing: opening the PARENT directory
                        // answers it. Both answers are real -- the renderer is chrooted by layer-1,
                        // so an absolute path that names a file in one process can name nothing in
                        // another -- and it is the difference between "reopen by another key" and
                        // "this path is not reachable here at all".
                        let (parent, _) = path.rsplit_once('/').unwrap_or(("/", ""));
                        let parent_err = match self.sys_openat(
                            AT_FDCWD,
                            parent,
                            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                            Mode::empty(),
                        ) {
                            Ok(raw) => {
                                let _ = self.sys_close(i32::try_from(raw).unwrap_or(-1));
                                None
                            }
                            Err(parent_err) => Some(parent_err),
                        };
                        line_util_log::warn!(
                            spec:% = spec, path:% = path, first_err:? = e,
                            substituted:% = substituted.as_deref().unwrap_or("none"),
                            reopened:% = retried.is_some(), parent:% = parent,
                            parent_err:? = parent_err;
                            "diag-procary: carried fd could not be reopened here"
                        );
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
                let raw = self.rebuild_snapshot_file(
                    u32::try_from(first).map_err(|_| Errno::EINVAL)?,
                    size,
                    name,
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

    /// Receiving half of a unix socket passed by `SCM_RIGHTS` over a cross-process connection:
    /// `carried` is `<cloexec 0|1>|<fork spec>` as produced by [`Self::raw_fd_unix_carry`].
    fn rebuild_carried_unix(&self, carried: &str, cloexec: bool) -> Result<usize, Errno> {
        let (_sender_cloexec, spec) = carried.split_once('|').ok_or(Errno::EINVAL)?;
        let Some(socket) = crate::syscalls::unix::UnixSocket::from_fork_spec(self, spec) else {
            // A spec this process cannot rebuild still carries the sender's counted hold;
            // without this the shared connection slot stays occupied (see
            // `UnixSocket::release_unadopted_carry`).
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

    /// Reopen `path` at exactly `target_fd`, positioned at `offset`.
    ///
    /// How a cross-process `fork()` child restores an inherited regular-file fd. Creation flags
    /// are stripped: the parent had this file open, so it exists, and honouring `O_CREAT`/`O_TRUNC`
    /// here would let restoring a descriptor destroy the very data it is restoring access to.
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

    /// True when `raw_fd` (0, 1, or 2) is still the plain, untouched `/dev/stdin`/`/dev/stdout`/
    /// `/dev/stderr` fd this process started with -- i.e. it still carries `StdioStream`
    /// metadata (attached by `initialize_stdio_in_shared_descriptors_table` at process start, or
    /// by `stdio_stream_for_path` on a later explicit reopen of one of those three paths).
    ///
    /// A cross-process `fork()` child gets fds 0/1/2 for free from `CreateProcessW`'s own stdio
    /// handle inheritance, so a plain stdio fd needs no carrying -- that is the ONE case the old
    /// `raw >= 3` cutoff got right. But a guest that redirected 0/1/2 onto a pipe or regular file
    /// before forking (`cmd 2>&1 | sed`, `exec 3<>path; dup2(3,1)`, any shell pipeline) replaces
    /// the descriptor-table entry entirely via `dup2`, and the replacement carries no
    /// `StdioStream` tag -- so this correctly returns `false` for a redirected 0/1/2, marking it
    /// as needing the same real carrying (pipe bridge / file reopen) any other fd gets. See
    /// `try_cross_process_fork`'s own use of this for the full mechanism and the observability
    /// bug this was silently causing (`docs/AGENTS_ARCHIVE_2026-09-22.md`, "Guest-diagnostic-
    /// must-travel-by-pipe").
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

    /// Name the fd subsystem `raw_fd` belongs to, for diagnostics.
    ///
    /// The cross-process `fork()` gate can only carry pipes, and "some fd was in the way" is a
    /// useless thing to read in a log when the question is which subsystem to teach next.
    /// Is `raw_fd` marked close-on-exec?
    ///
    /// Reported alongside the subsystem when a cross-process `fork()` refuses an fd, because the
    /// two facts together decide what carrying it would even mean: a `CLOEXEC` fd is one the guest
    /// has already declared its exec'd children must NOT have, so for the fork+exec pair that is
    /// almost every fork, carrying it faithfully and then closing it at exec are the same outcome.
    pub(crate) fn raw_fd_is_cloexec(&self, raw_fd: usize) -> bool {
        let files = self.files.borrow();
        crate::syscalls::file::get_file_descriptor_flags(raw_fd, &self.global, &files)
            .is_ok_and(|f| f.contains(FileDescriptorFlags::FD_CLOEXEC))
    }

    /// See `FilesState::raw_fd_unix_carry_check` (`net.rs`).
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    pub(crate) fn raw_fd_unix_carry_check(
        &self,
        raw_fd: usize,
    ) -> Option<Result<(), &'static str>> {
        self.files
            .borrow()
            .raw_fd_unix_carry_check(&self.global, raw_fd)
    }

    /// See `FilesState::raw_fd_unix_carry` (`net.rs`). The spec is prefixed with whether the fd
    /// is close-on-exec, so the child can restore that too.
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

    /// Rebuilds, at exactly `target_fd`, a unix socket a cross-process fork parent carried (see
    /// `Task::raw_fd_unix_carry`).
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

    /// See `FilesState::raw_fd_inet_carry` (`net.rs`). `None` means this fd is an INET socket
    /// whose state cannot be named across a process boundary; the caller then DROPS the fd in the
    /// child instead of refusing the fork (see `try_cross_process_fork`).
    pub(crate) fn raw_fd_inet_carry(&self, raw_fd: usize) -> Option<alloc::string::String> {
        let cloexec = self.raw_fd_is_cloexec(raw_fd);
        let spec = self
            .files
            .borrow()
            .raw_fd_inet_carry(&self.global, raw_fd)?;
        Some(alloc::format!("{}|{spec}", u8::from(cloexec)))
    }

    /// Rebuilds the INET socket a carry spec names (see `Task::raw_fd_inet_carry`) and returns its
    /// NEW raw fd number. This process attaches to the SAME `Network` socket the sender holds,
    /// located by endpoints -- a carried TCP connection or bound UDP socket is a borrowed
    /// reference, so closing it here cannot tear down the sender's.
    ///
    /// `cloexec` is the RECEIVER's own close-on-exec disposition, not the bit the spec carries: an
    /// SCM_RIGHTS donation is a new descriptor here, and Linux lets the receiver choose it
    /// (`MSG_CMSG_CLOEXEC`) - the sender's bit describes the sender's fd, which this process does
    /// not have. The fork path passes the spec's own bit, where the child's fd is meant to be the
    /// same fd.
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

    /// Rebuilds, at exactly `target_fd`, an INET socket a cross-process fork parent carried.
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

    /// See `EpollFile::fork_carry_spec` (`epoll.rs`). `None` when `raw_fd` is not an epoll fd.
    ///
    /// Unlike every other carry this one ships no shared object and no reopenable name: it ships
    /// the interest list, which the child re-registers against its own rebuilt descriptors.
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

    /// Rebuilds, at exactly `target_fd`, an epoll set a cross-process fork parent carried (see
    /// `Task::raw_fd_epoll_carry`). `spec` is `<cloexec 0|1>|<interest>[,<interest>...]`, an
    /// interest being `<target fd>:<events>:<data>`.
    ///
    /// The child gets a fresh `EpollFile` and re-registers each interest against its OWN
    /// descriptor for the same fd number -- its carried listening socket, eventfd or pipe is a
    /// different object here than the parent's, so the parent's `Arc`s cannot simply be copied.
    /// An interest whose target did not survive the fork is dropped and counted, not fatal: the
    /// alternative is the whole fd being absent, which is what a daemon's `epoll_wait` reads as
    /// `EBADF`.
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
            // `epoll_ctl` refuses an epoll set registering itself; Linux answers EINVAL.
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

    /// If `raw_fd` is a pipe, return a descriptor-independent handle on its end plus which end it
    /// is; `None` otherwise.
    ///
    /// The parent needs this before a cross-process `fork()`: a `SenderHalf` means the child will
    /// WRITE, so the child is given an OS pipe's write handle and the parent pumps that OS pipe's
    /// read handle back into this in-memory pipe. The handle must be descriptor-independent
    /// because the guest typically closes its own copy right after forking.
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
            // dup2/dup3
            let Ok(newfd) = u32::try_from(newfd) else {
                return Err(Errno::EBADF);
            };
            if oldfd == newfd {
                // Different from dup3, if oldfd is a valid file descriptor, and newfd has the same value
                // as oldfd, then dup2() does nothing.
                return if flags.is_some() {
                    // dup3
                    Err(Errno::EINVAL)
                } else {
                    // dup2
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
            // dup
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
    /// Duplicate to the specified fd, closing it first if it's open.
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
                    // include null terminator and make it aligned
                    let len = (DIRENT_STRUCT_BYTES_WITHOUT_NAME + entry.name.len() + 1)
                        .next_multiple_of(align_of::<line_common_linux::LinuxDirent64>());
                    if nbytes + len > count {
                        if nbytes == 0 {
                            // not enough space for even a single entry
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
                    // set the null terminator and padding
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
        // Absolute paths should never invoke the get_cwd closure.
        let fp = FsPath::new(
            line_common_linux::AT_FDCWD,
            "/usr/bin",
            || panic!("get_cwd should not be called for absolute paths"),
            "/",
        )
        .unwrap();
        assert!(matches!(fp, FsPath::Absolute { path } if path.to_str().unwrap() == "/usr/bin"));

        // Relative path resolves against CWD.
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

        // Empty path at AT_FDCWD → Cwd variant.
        let fp = FsPath::new(
            line_common_linux::AT_FDCWD,
            "",
            || panic!("get_cwd should not be called for empty Cwd path"),
            "/",
        )
        .unwrap();
        assert!(matches!(fp, FsPath::Cwd));

        // Positive fd + empty path → Fd variant.
        let fp = FsPath::new(5, "", || panic!("should not be called"), "/").unwrap();
        assert!(matches!(fp, FsPath::Fd(5)));

        // Invalid dirfd → EBADF.
        let err = FsPath::new(-1, "file.txt", || panic!("should not be called"), "/").unwrap_err();
        assert_eq!(err, Errno::EBADF);

        // Path exceeding PATH_MAX → ENAMETOOLONG.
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

        // Default CWD is root.
        let mut buf = [0u8; 256];
        let len = task.sys_getcwd(&mut buf).unwrap();
        let cwd = core::str::from_utf8(&buf[..len - 1]).unwrap(); // strip NUL
        assert_eq!(cwd, "/");

        // chdir + getcwd round trip.
        task.sys_mkdirat(line_common_linux::AT_FDCWD, "/test_chdir_dir", 0o777)
            .unwrap();
        task.sys_chdir("/test_chdir_dir").unwrap();
        let len = task.sys_getcwd(&mut buf).unwrap();
        let cwd = core::str::from_utf8(&buf[..len - 1]).unwrap();
        // Real Linux has no trailing slash here -- verified against the host: `os.getcwd()` after
        // `chdir("/tmp/x/y")` is "/tmp/x/y", and only the root directory itself reads as "/".
        assert_eq!(cwd, "/test_chdir_dir");

        // chdir to nonexistent path → ENOENT.
        assert_eq!(
            task.sys_chdir("/does_not_exist").unwrap_err(),
            Errno::ENOENT
        );

        // chdir to a regular file → ENOTDIR.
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

        // getcwd with too-small buffer → ERANGE.
        let mut tiny = [0u8; 1];
        assert_eq!(task.sys_getcwd(&mut tiny).unwrap_err(), Errno::ERANGE);
    }

    #[test]
    fn chdir_relative_path() {
        let task = crate::syscalls::tests::init_platform(None);

        // Create nested dirs: /rel_parent/rel_child
        task.sys_mkdirat(line_common_linux::AT_FDCWD, "/rel_parent", 0o777)
            .unwrap();
        task.sys_mkdirat(line_common_linux::AT_FDCWD, "/rel_parent/rel_child", 0o777)
            .unwrap();

        // chdir to /rel_parent first, then relative chdir into child.
        task.sys_chdir("/rel_parent").unwrap();
        task.sys_chdir("rel_child").unwrap();

        let mut buf = [0u8; 256];
        let len = task.sys_getcwd(&mut buf).unwrap();
        let cwd = core::str::from_utf8(&buf[..len - 1]).unwrap();
        // No trailing slash -- see `getcwd_and_chdir`'s own "Real Linux has no trailing slash"
        // note, verified against the host the same way.
        assert_eq!(cwd, "/rel_parent/rel_child");

        // chdir("..") should normalize back to /rel_parent.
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

        // Same inode on both paths (genuine shared identity, not a copy).
        let orig_ino = task.sys_stat("/original").unwrap().st_ino;
        let linked_ino = task.sys_stat("/linked").unwrap().st_ino;
        assert_eq!(orig_ino, linked_ino);

        // A write through the NEW path is visible through the ORIGINAL path.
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

        // Unlinking one path leaves the other intact and still readable with the same content.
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

        // A real O_PATH open succeeds even though no read/write access mode bit is meaningful
        // for it (matching real Linux: the path only needs to RESOLVE, not be openable for I/O).
        let path_fd = task
            .sys_open("/target", OFlags::PATH, Mode::empty())
            .unwrap();
        let path_fd = i32::try_from(path_fd).unwrap();

        // fstat works and reports the real file's info.
        let stat = task.sys_fstat(path_fd).unwrap();
        let st_size = stat.st_size;
        assert_eq!(st_size, 5);

        // Real I/O operations are rejected with EBADF, exactly like real Linux -- not silently
        // allowed, and not a panic.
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

        // The original fd (opened for real I/O) is unaffected by the O_PATH fd's restrictions.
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
        // Hard-linking a directory is `EPERM` on real Linux, never allowed.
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

        // Linking onto an already-existing destination path is `EEXIST`.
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

        // A nonexistent `oldpath` is `ENOENT`.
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

    /// Verify every path-taking syscall resolves relative paths after `chdir`.
    #[test]
    fn all_path_syscalls_respect_chdir() {
        use line_common_linux::{AccessFlags, AtFlags};

        let task = crate::syscalls::tests::init_platform(None);

        // Set up: mkdir + chdir into /cwd_test/.
        task.sys_mkdirat(line_common_linux::AT_FDCWD, "/cwd_test", 0o777)
            .unwrap();
        task.sys_chdir("/cwd_test").unwrap();

        // ── sys_open: create a file via relative path ──
        let fd = task
            .sys_open(
                "file.txt",
                line::fs::OFlags::CREAT | line::fs::OFlags::WRONLY,
                Mode::RUSR | Mode::WUSR,
            )
            .unwrap();
        task.sys_close(i32::try_from(fd).unwrap()).unwrap();

        // ── sys_stat: stat the relative file ──
        task.sys_stat("file.txt").unwrap();

        // ── sys_lstat: lstat the relative file ──
        task.sys_lstat("file.txt").unwrap();

        // ── sys_faccessat: check relative file is accessible ──
        task.sys_faccessat(
            line_common_linux::AT_FDCWD,
            "file.txt",
            AccessFlags::F_OK,
            AtFlags::empty(),
        )
        .unwrap();

        // ── create a subdirectory via relative path ──
        task.sys_mkdirat(line_common_linux::AT_FDCWD, "subdir", 0o777)
            .unwrap();
        task.sys_stat("/cwd_test/subdir").unwrap(); // verify via absolute

        // ── sys_openat (AT_FDCWD + relative): open inside the new subdir ──
        let fd = task
            .sys_openat(
                line_common_linux::AT_FDCWD,
                "subdir/inner.txt",
                line::fs::OFlags::CREAT | line::fs::OFlags::WRONLY,
                Mode::RUSR | Mode::WUSR,
            )
            .unwrap();
        task.sys_close(i32::try_from(fd).unwrap()).unwrap();

        // ── sys_newfstatat (AT_FDCWD + relative) ──
        task.sys_newfstatat(
            line_common_linux::AT_FDCWD,
            "subdir/inner.txt",
            AtFlags::empty(),
        )
        .unwrap();

        // ── sys_unlinkat: remove a file via relative path ──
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

        // ── sys_unlinkat (AT_REMOVEDIR): remove directory via relative path ──
        task.sys_unlinkat(line_common_linux::AT_FDCWD, "subdir", AtFlags::AT_REMOVEDIR)
            .unwrap();
        assert_eq!(
            task.sys_stat("/cwd_test/subdir").unwrap_err(),
            Errno::ENOENT
        );
    }

    /// Regression test for `sys_lstat` on a real symlink served through the read-only
    /// `Resolver<Composer>`-backed layer (`/sys/class/drm/card0/subsystem`, wired via
    /// `SysClassDrm`) -- the exact path `find /sys/class/drm -type l` uses under the hood. Prior
    /// to the fix, `lstat` on this path transparently followed the symlink (via `open()`'s
    /// normal final-component-following behavior) and returned the TARGET's metadata
    /// (`/sys/class/drm`, a directory) instead of the symlink's own, so no caller relying on
    /// `S_ISLNK(lstat(...).st_mode)` could ever detect it as a symlink.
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

        // A plain `stat` (follow) on the very same path must still resolve through to the
        // target directory -- confirming this fix only changed `lstat`'s behavior, not `stat`'s.
        let stat = task.sys_stat("/sys/class/drm/card0/subsystem").unwrap();
        assert_eq!(
            stat.st_mode & line_common_linux::InodeType::Dir as u32,
            line_common_linux::InodeType::Dir as u32,
            "stat (follow) on the same path must still resolve to the target directory"
        );
    }

    /// `lstat` on a dangling symlink (target does not exist) must still succeed and report the
    /// symlink's own metadata -- unlike `stat` (follow), which must fail with `ENOENT`. Uses a
    /// symlink created on the writable upper (`in_mem`) layer, since only that layer supports
    /// `symlink(2)`.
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

    // Coverage for `lstat` still following an INTERMEDIATE (non-final) symlink component lives
    // in `line::fs::tests::tar_ro::symlink_metadata_still_follows_intermediate_symlink_components`,
    // using the `lib -> usr/lib` fixture that is genuinely walkable (unlike this crate's own
    // `TEST_TAR_FILE`/`/sys/class/drm` mount, whose one symlink is documented as
    // non-independently-walkable, see `devices.rs`'s `read_link_at`).

    #[test]
    fn tcsetsw_and_tcsetsf_round_trip_through_tcgets() {
        // Regression test for the ENOTTY node.js `setRawMode` crash: libuv's
        // `uv__tty_make_raw` calls `tcsetattr(fd, TCSAFLUSH, ...)`, i.e. ioctl command
        // `TCSETSF`, never plain `TCSETS`. Exercise `stdio_ioctl` directly (bypassing
        // `is_a_tty`, which the mock platform always reports `false` for) to verify the
        // real per-fd `TermiosState` storage/round-trip logic added to close that gap.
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

        // Before any TCSETS*, TCGETS must succeed with the documented all-zero default
        // rather than erroring (there is no real termios layer underneath).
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

        // TCSETSF (what libuv actually issues for raw mode) must be accepted, not rejected
        // as an unrecognized/`Raw` ioctl command.
        let mut raw_termios = line_common_linux::Termios {
            c_iflag: 0,
            c_oflag: 0,
            c_cflag: 0,
            // ICANON/ECHO cleared is what raw mode disables; use a recognizable nonzero
            // value here purely to prove round-trip fidelity through storage.
            c_lflag: 0x1234,
            c_line: 0,
            c_cc: [0; 19],
        };
        let set_ptr = UserPtr::from_usize((&raw mut raw_termios).expose_provenance());
        assert_eq!(
            task.stdio_ioctl(&stdin_fd, &IoctlArg::TCSETSF(set_ptr)),
            Ok(0)
        );

        // TCGETS afterwards must reflect exactly what TCSETSF stored.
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

        // TCSETSW (TCSADRAIN) must also be accepted and likewise observable via TCGETS.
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
        // Regression test for a genuine echo-wrapping bug: `TIOCGWINSZ` used to unconditionally
        // report a hardcoded 20x20 window, regardless of the real terminal size. Guests' own
        // line editors (e.g. `ash`'s `lineedit.c`) query this to decide the column width at
        // which to wrap their own echoed-input redisplay, so a fake 20-column width caused
        // spurious `\r\n` wraps to be inserted into the echo of typed input at ~20 characters,
        // well before the real terminal (which may be 80, 120, or wider) would ever need to
        // wrap. `MockPlatform::tty_window_size` returns `None` (no real terminal to query), so
        // this exercises the fallback path: it must be the traditional 80x24 default, not the
        // old hardcoded 20x20.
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
        // Before any TIOCSPGRP, TIOCGPGRP must reflect the calling process's own pgid (which
        // defaults to its own pid), matching real Linux's default for a freshly opened
        // controlling terminal.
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
        // Regression test for the real ENOTTY node.js `setRawMode` crash reproduced live via a
        // genuinely console-attached process: node's libuv (`uv__tty_make_raw`) doesn't issue
        // TCGETS/TCSETSF on fd 0 directly -- it reopens `/dev/stdin` to get a private fd first.
        // That fresh fd passes `is_stdio`'s character-device/rdev-major check (same
        // STDIO_NODE_INFO as the original), but before this fix it had no `StdioStream` metadata
        // attached (that was only ever set once at process bootstrap for fds 0/1/2 in
        // `initialize_stdio_in_shared_descriptors_table`), so `sys_ioctl`'s TCGETS/TCSETS*
        // handling unconditionally bailed with ENOTTY before even reaching `is_a_tty` --
        // independent of, and not fixed by, the earlier TCSETSW/TCSETSF-command-mapping fix
        // alone. `sys_ioctl`'s end-to-end behavior additionally depends on the platform's
        // `is_a_tty` (which the mock platform always reports `false` for, orthogonal to this fix
        // -- see `tcsetsw_and_tcsetsf_round_trip_through_tcgets` above), so this test verifies the
        // metadata-attachment half directly rather than through the full ioctl dispatch.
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
        // Regression test for the `open("/dev/stdin", O_NONBLOCK)` panic (fixed in
        // `line::fs::devices`'s `open_file_at`, which used to `unimplemented!()`
        // unconditionally for `O_NONBLOCK` on any of the devices it serves) and its follow-on
        // gap: even with that panic fixed, a freshly reopened `/dev/stdin` fd carried no
        // `StdioStatusFlags` metadata at all -- only `StdioStream`, attached above in
        // `reopened_dev_stdin_gets_stdio_stream_metadata` -- so `do_read`'s non-blocking-stdin
        // `EAGAIN` check (which consults `StdioStatusFlags`) could never see `O_NONBLOCK` for
        // it, regardless of the flags it was actually opened with. Confirms
        // `insert_raw_file_fd_with_path` now also tags a reopened `/dev/stdin` with
        // `StdioStatusFlags` reflecting its real open flags.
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
        // Regression test: `readlink("/proc/self/fd/<N>")` used to unconditionally panic
        // (`unimplemented!()`) for any fd other than 0/1/2 -- something as ordinary as Python's
        // `os.readlink(f"/proc/self/fd/{fd}")` (used by introspection/sandboxing libraries) or a
        // shell's `<()` process substitution would crash the whole runner.
        let task = crate::syscalls::tests::init_platform(None);

        // A path-backed fd: must resolve back to the path it was opened with.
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

        // A pathless fd (a pipe): must not panic, and must return a non-empty synthetic path
        // rather than erroring, matching real Linux's "pipe:[ino]"-style fallback.
        let (reader, _writer) = task.sys_pipe2(OFlags::empty()).unwrap();
        let mut buf2 = [0u8; 64];
        let n = task
            .sys_readlink(alloc::format!("/proc/self/fd/{reader}"), &mut buf2)
            .unwrap();
        assert!(
            n > 0,
            "must return a non-empty synthetic path for a pathless fd"
        );

        // An fd that was never opened: EBADF, not a panic.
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
        // Regression test: `open(dir_path, O_TRUNC, ...)` used to panic (`unimplemented!()`) in
        // `From<OpenError> for Errno`, because the `OpenError::TruncateError(TruncateError::
        // IsDirectory)` case fell through to the catch-all arm instead of being mapped to
        // `EISDIR`. Triggerable via ordinary shell redirection (`cmd > /some/existing/dir`) or
        // any program that opens a path for writing without first checking whether it is a
        // directory.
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
        // Regression test: `ppoll()` with a non-null sigmask used to unconditionally panic
        // (`unimplemented!("no sigmask support yet")`), which is the standard signal-safe-
        // polling idiom used by many real-world event loops/daemons to avoid the self-pipe
        // race. Mirrors the sigmask handling `sys_pselect` already implements correctly via
        // `with_temporary_signal_mask`.
        let task = crate::syscalls::tests::init_platform(None);
        let (reader, writer) = task.sys_pipe2(OFlags::empty()).unwrap();
        task.sys_write(i32::try_from(writer).unwrap(), b"x", None)
            .unwrap();

        let mut pollfd = line_common_linux::Pollfd {
            fd: i32::try_from(reader).unwrap(),
            events: 0x0001, // POLLIN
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
        // Regression test: `epoll_pwait()` with a non-null sigmask used to unconditionally
        // panic (`todo!("sigmask not supported")`).
        let task = crate::syscalls::tests::init_platform(None);
        let (reader, writer) = task.sys_pipe2(OFlags::empty()).unwrap();
        task.sys_write(i32::try_from(writer).unwrap(), b"x", None)
            .unwrap();

        let epfd = task
            .sys_epoll_create(line_common_linux::EpollCreateFlags::empty())
            .unwrap();
        let ctl_event = line_common_linux::EpollEvent {
            events: 0x0001, // EPOLLIN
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
        // Regression test: `fcntl(F_GETLK/F_SETLK/F_SETLKW)` on a pipe (or socket) fd used to
        // unconditionally panic (`todo!("pipes")`/`todo!("net")`). Real Linux's record locks
        // only apply to regular files and return EINVAL for a pipe/socket fd.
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
        // Regression test: `ioctl(fd, FIOCLEX)` on a pipe (or socket) fd used to unconditionally
        // panic (`todo!("pipes")`/`todo!("net")`), even though the underlying `set_fd_metadata`
        // call it needs to make is identical to every other fd type in this dispatch.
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
        // The four pipe ends are consecutive above stdio; close the middle two only, so the test
        // distinguishes "closed the range" from "closed everything".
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

        // Re-closing an already-closed range is success, not `EBADF`: a descriptor in the range
        // that is not open is explicitly not an error on Linux, and the whole point of the
        // `0..=u32::MAX` idiom is that almost nothing in the range is open.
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
        // `CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC`, which is the pairing libcs actually pass --
        // `UNSHARE` must be accepted rather than rejected as an unknown flag.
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
        // Regression test: pipe2(..., O_DIRECT) ("packet mode", not implemented by this shim's
        // pipes) used to unconditionally panic (todo!("O_DIRECT not supported")).
        let task = crate::syscalls::tests::init_platform(None);
        assert_eq!(task.sys_pipe2(OFlags::DIRECT).unwrap_err(), Errno::EINVAL);
    }

    /// Regression/live-protocol test for the VT device gap that blocked `seatd` from granting a
    /// client (e.g. `weston`) DRM device access: `seatd`'s real `seat_update_vt`/`vt_open` call
    /// sequence (`common/terminal.c`/`seatd/seat.c` in the real `seatd` source) is exercised
    /// verbatim here -- open `/dev/tty0`, `VT_GETSTATE` to learn the active VT, open
    /// `/dev/tty<v_active>`, then `VT_SETMODE`/`KDSKBMODE`/`KDSETMODE(KD_GRAPHICS)` on it, exactly
    /// what `vt_open` in `seatd/seat.c` does once a client is granted its VT. Before this fix,
    /// `/dev/tty0` did not exist at all (`ENOENT`), matching the real error this session
    /// live-reproduced: `Could not open target tty: No such file or directory`.
    #[test]
    fn seatd_vt_handshake_sequence_succeeds() {
        use line_common_linux::{KD_GRAPHICS, VtMode, VtStat};

        let task = crate::syscalls::tests::init_platform(None);

        // -- seat_update_vt: open /dev/tty0, VT_GETSTATE to learn the active VT --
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

        // -- vt_open(cur_vt): open /dev/tty<cur_vt>, VT_SETMODE + KDSKBMODE + KDSETMODE --
        let vt_path = alloc::format!("/dev/tty{}", st.v_active);
        let vt_fd = task
            .sys_open(&vt_path, OFlags::RDWR, Mode::empty())
            .unwrap_or_else(|_| {
                panic!("{vt_path} (the VT_GETSTATE-reported active VT) must exist and be openable")
            });
        let vt_fd = i32::try_from(vt_fd).unwrap();

        let mode = VtMode {
            mode: 1, // VT_PROCESS
            waitv: 0,
            relsig: 10,
            acqsig: 12,
            frsig: 0,
        };
        let mode_ptr = UserPtr::from_usize((&raw const mode).expose_provenance());
        assert_eq!(task.sys_ioctl(vt_fd, IoctlArg::VtSetMode(mode_ptr)), Ok(0));
        assert_eq!(task.sys_ioctl(vt_fd, IoctlArg::KdSkbMode(4)), Ok(0)); // K_OFF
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
        // A VT ioctl issued against an unrelated fd (a real file, not /dev/tty0 or /dev/tty1)
        // must be rejected as ENOTTY, matching real Linux -- not silently succeed or panic.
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

/// What [`SharedFlockTable::new`] and [`SharedRecordLockTable::new`] produce when NEITHER the
/// shared arena nor the process heap can hold the region, driven directly.
///
/// That state used to be an `.expect("fallback allocation failed")`, i.e. a panic inside the one
/// host process that IS the whole guest session. What it has to be instead is the same answer
/// `excludes == false` already gives: `None`, meaning "this table cannot key this lock", so the
/// caller falls back to its per-process table and the guest sees a lock it can still hold or be
/// refused -- never a dead session. These are the assertions that make that more than a comment,
/// and they need no second host process to make: a table with no region has nothing to share.
#[cfg(test)]
mod degraded_lock_table_tests {
    use super::{SharedFlockTable, SharedRecordLockQuery, SharedRecordLockTable};
    use crate::syscalls::tests::{TestPlatform, test_platform};

    /// A `(dev, path)` no other test in this file uses.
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
        // `None` is "the caller's per-process `FlockFile` takes over", and it is the answer for a
        // BLOCKING request too: a waiter must not park on a futex word that does not exist.
        assert_eq!(
            table.lock(platform, DEV, &path, 1, 100, true, true, &never),
            None
        );
        assert_eq!(
            table.lock(platform, DEV, &path, 1, 100, false, false, &never),
            None
        );
        assert!(!table.unlock(DEV, &path, 1, 100));
        // No region means no address for a `FlockHolder` to record, which `FlockHolderInner`
        // already reads as "nothing to release" -- so a lock taken while degraded (i.e. in the
        // per-process table) never reaches back into a region that is not there.
        assert_eq!(table.region_addr(), 0);

        // CONTROL: the same call against a table that DOES have a region must succeed, so the
        // `None`s above are the absent region's answer and not a request this test mis-shaped.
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
        // Both the blocking (`F_SETLKW`) and non-blocking (`F_SETLK`) forms, and the unlock.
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
        // `F_GETLK` cannot answer from a table that holds nothing: the per-process table is asked.
        assert!(matches!(
            table.conflicting_claim(DEV, &path, 1, 100, 0, 64, true),
            SharedRecordLockQuery::Unavailable
        ));
        // Process exit dropping every claim is a no-op here, not a walk over absent rows.
        table.release_process(1, 100);

        // CONTROL: the same claim against a table that DOES have a region is applied, and `F_GETLK`
        // finds nothing to conflict with -- so the `None`s above are the absent region's answer.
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
