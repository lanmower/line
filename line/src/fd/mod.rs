// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! File descriptors used in Line

#![expect(
    dead_code,
    reason = "still under development, remove before merging PR"
)]

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::marker::PhantomData;
use core::sync::atomic::AtomicBool;
use hashbrown::HashMap;
use thiserror::Error;

use crate::sync::{RawSyncPrimitivesProvider, RwLock};
use crate::utilities::anymap::AnyMap;

#[cfg(test)]
mod tests;

/// Storage of file descriptors and their entries.
pub struct Descriptors<Platform: RawSyncPrimitivesProvider> {
    entries: Vec<Option<IndividualEntry<Platform>>>,
}

impl<Platform: RawSyncPrimitivesProvider> Descriptors<Platform> {
    pub(crate) fn new_from_line_creation() -> Self {
        Self { entries: vec![] }
    }

    #[expect(
        clippy::missing_panics_doc,
        reason = "panics impossible due to type invariants"
    )]
    #[must_use]
    pub fn insert<Subsystem: FdEnabledSubsystem>(
        &mut self,
        entry: impl Into<Subsystem::Entry>,
    ) -> TypedFd<Subsystem> {
        let entry = DescriptorEntry {
            entry: alloc::boxed::Box::new(entry.into()),
            metadata: AnyMap::new(),
        };
        let idx = self
            .entries
            .iter()
            .position(Option::is_none)
            .unwrap_or_else(|| {
                self.entries.push(None);
                self.entries.len() - 1
            });
        let old = self.entries[idx].replace(IndividualEntry::new(Arc::new(RwLock::new(entry))));
        assert!(old.is_none());
        TypedFd {
            _phantom: PhantomData,
            x: OwnedFd::new(idx),
        }
    }

    /// Create a duplicate of the provided `fd`.
    ///
    /// This newly-created FD shares all behavior with the existing FD, including (for example)
    /// offsets. Any metadata stored via [`Self::set_entry_metadata`] is (as expected) maintained as
    /// aliased metadata at the new FD. However, any metadata that was stored via
    /// [`Self::set_fd_metadata`] is **not** duplicated; if you want that data to be copied over to
    /// the new entry, you must copy it over yourself.
    ///
    /// If the fd has already been closed (potentially on a different thread), this duplication will
    /// fail and will return `None`.
    #[expect(
        clippy::missing_panics_doc,
        reason = "panic is impossible due to type invariants"
    )]
    pub fn duplicate<Subsystem: FdEnabledSubsystem>(
        &mut self,
        fd: &TypedFd<Subsystem>,
    ) -> Option<TypedFd<Subsystem>> {
        let idx = self
            .entries
            .iter()
            .position(Option::is_none)
            .unwrap_or_else(|| {
                self.entries.push(None);
                self.entries.len() - 1
            });
        let new_ind_entry = IndividualEntry::new(Arc::clone(
            &self.entries[fd.x.as_usize()?].as_ref().unwrap().x,
        ));
        let old = self.entries[idx].replace(new_ind_entry);
        assert!(old.is_none());
        Some(TypedFd {
            _phantom: PhantomData,
            x: OwnedFd::new(idx),
        })
    }

    /// Removes the entry at `fd`, closing out the file descriptor.
    ///
    /// Returns the descriptor entry if it is unique (i.e., it was not duplicated, or all duplicates
    /// have been cleared out).
    ///
    /// If the `fd` was already closed out, then (obviously) it does not return an entry.
    pub fn remove<Subsystem: FdEnabledSubsystem>(
        &mut self,
        fd: &TypedFd<Subsystem>,
    ) -> Option<Subsystem::Entry> {
        let Some(old) = self.entries[fd.x.as_usize()?].take() else {
            // Same shape as `close_and_duplicate_if_shared`: the number outlived its entry, so
            // there is no entry to hand back. `close(2)`-reachable, so EBADF, never a panic.
            line_util_log::warn!(
                fd:% = fd.x.as_usize().unwrap_or(usize::MAX);
                "diag-fd-remove: descriptor slot is already empty, nothing to remove"
            );
            return None;
        };
        fd.x.mark_as_closed();
        Arc::into_inner(old.x)
            .map(RwLock::into_inner)
            .map(DescriptorEntry::into_subsystem_entry::<Subsystem>)
    }

    /// Close the provided `fd`, and remove the corresponding entry if it is unique.
    /// If not unique, duplicate the `fd` for future closure.
    ///
    /// This method takes a closure `can_close_immediately` that is called with the entry to determine
    /// whether the file descriptor can be closed immediately. This allows the caller to implement
    /// custom logic (e.g., checking for pending data) before allowing the close to proceed.
    pub(crate) fn close_and_duplicate_if_shared<
        Subsystem: FdEnabledSubsystem,
        F: FnOnce(&Subsystem::Entry) -> bool,
    >(
        &mut self,
        fd: &TypedFd<Subsystem>,
        can_close_immediately: F,
    ) -> Option<CloseResult<Subsystem>> {
        let idx = fd.x.as_usize()?;
        let Some(old) = self.entries[idx].take() else {
            // Guest-reachable, and a real run reached it (chrD91: `unreachable` at this line
            // killed a cross-process fork child's guest-execution thread). An owned, unclosed
            // `TypedFd` whose slot is empty means the number outlived its entry -- a second
            // close racing the first, or an fd rebuilt in a fork child without its entry. Linux
            // answers EBADF for a close of a number nothing owns, so report it and let the caller
            // turn that into EBADF; taking the entry out twice must never kill the session.
            line_util_log::warn!(
                fd:% = idx;
                "diag-fd-close: descriptor slot is already empty, close() answers EBADF"
            );
            return None;
        };
        if Arc::strong_count(&old.x) == 1 {
            if can_close_immediately(old.x.read().as_subsystem::<Subsystem>()) {
                fd.x.mark_as_closed();
                let entry = Arc::into_inner(old.x)
                    .map(RwLock::into_inner)
                    .map(DescriptorEntry::into_subsystem_entry::<Subsystem>)
                    .unwrap();
                Some(CloseResult::Closed(entry))
            } else {
                let old = self.entries[idx].replace(old);
                assert!(old.is_none());
                Some(CloseResult::Deferred)
            }
        } else {
            fd.x.mark_as_closed();
            let old = self.entries[idx].replace(old);
            assert!(old.is_none());
            Some(CloseResult::Duplicated(TypedFd {
                _phantom: PhantomData,
                x: OwnedFd::new(idx),
            }))
        }
    }

    /// Drain all entries that are fully accounted for by the `fds`, removing those FDs from `fd`s,
    /// and returning their corresponding entries.
    ///
    /// This is similar to [`Self::remove`] except it allows draining a whole collection of FDs,
    /// which is helpful if there are duplicated FDs in the mix. This is particularly useful if one
    /// is unsure if there are ongoing operations on some entries in the FD, and thus wants to delay
    /// some sort of `close` operation.
    ///
    /// No ordering guarantees are provided by this function; the resulting entries can be
    /// arbitrarily ordered.
    ///
    /// If an FD remains in `fds` after this function finishes running, then it is guaranteed to
    /// have at least one other duplicate floating around and still accessing an entry somewhere
    /// outside of `fds`; if an entry is returned, then all possible FDs to it have been removed
    /// removed from `fds` (and no other operation was concurrently accessing an entry).
    /// Takes `fds` as a slice of `Option` slots, rather than a `Vec`, specifically so a caller
    /// whose OWN backing storage for `fds` is a fixed-size, pointer-free array placed in a
    /// cross-process-shared struct (e.g. `line::net::Network::queued_for_closure`) never needs
    /// a private-heap `Vec` of its own just to call this function -- see that field's own doc
    /// comment for the cross-process-dangling-pointer defect class this signature exists to let
    /// callers avoid entirely, live-caught as a real `TypedFd::as_usize().unwrap()` panic on a
    /// `None` read through exactly such a foreign `Vec` pointer.
    ///
    /// **A further, DIFFERENT cross-process gap, also live-caught (twenty-eighth pass), once the
    /// above was fixed**: `self` (`Descriptors`) is deliberately PER-PROCESS-PRIVATE (see
    /// `GlobalStateHandle::line`'s own doc comment), but `fds` -- when it is
    /// `Network::queued_for_closure` -- is genuinely CROSS-PROCESS-SHARED, and every process runs
    /// its own periodic tick that calls this function against that SAME shared queue. A `TypedFd`
    /// one process pushed encodes an index into THAT process's own private `entries`, meaningless
    /// (out of bounds, or resolving to an unrelated live entry) in a DIFFERENT process's table --
    /// confirmed live: `index out of bounds: the len is 16 but the index is 31`. Every lookup
    /// below is therefore a best-effort, `None`-tolerant lookup: an index this process's own
    /// table cannot resolve is left untouched in `fds` (never cleared, never force-removed) so
    /// whichever process's OWN tick the index actually belongs to can still resolve and close it
    /// correctly later -- the accepted, disclosed cost is that an entry belonging to a process
    /// that exits before its own next tick can leak (stay queued forever, never closed), the same
    /// class of bounded trade-off already accepted elsewhere in this codebase (e.g.
    /// `Network::reset_after_poisoning`'s own doc comment) rather than a crash on a guest-
    /// reachable path.
    ///
    /// **A THIRD variant of the same gap, also live-caught immediately after the above two**: an
    /// in-bounds index can resolve to a REAL, live entry that belongs to a completely different
    /// `FdEnabledSubsystem` (a pipe, a pty, a plain file -- `Descriptors::entries` numbers every
    /// fd kind in one shared index space per process). `DescriptorEntry::into_subsystem_entry`'s
    /// own `downcast().unwrap()` then panics with `called Result::unwrap() on an Err value`
    /// instead of the type mismatch it should just refuse. Guarded the same way: check
    /// `matches_subsystem::<Subsystem>()` before trusting the index at all.
    pub(crate) fn drain_entries_full_covered_by<Subsystem: FdEnabledSubsystem>(
        &mut self,
        fds: &mut [Option<TypedFd<Subsystem>>],
    ) -> Vec<Subsystem::Entry> {
        // A queued count equal to the entry's strong count means every reference to it is in
        // `fds`, so nothing outside `fds` can still reach it.
        let removable_entries: Vec<*const RwLock<_, _>> = {
            let mut strong_and_queued_counts = HashMap::<*const _, (usize, usize)>::new();
            for fd in fds.iter().flatten() {
                let Some(idx) = fd.x.as_usize() else { continue };
                let Some(Some(entry)) = self.entries.get(idx) else {
                    continue;
                };
                if !entry.read().matches_subsystem::<Subsystem>() {
                    continue;
                }
                strong_and_queued_counts
                    .entry(Arc::as_ptr(&entry.x))
                    .or_insert((Arc::strong_count(&entry.x), 0))
                    .1 += 1;
            }
            strong_and_queued_counts
                .into_iter()
                .filter(|(_ptr, (strong_count, queued_count))| strong_count == queued_count)
                .map(|(ptr, _)| ptr)
                .collect()
        };
        let entries: Vec<Subsystem::Entry> = {
            let mut entries = vec![];
            for slot in fds.iter_mut() {
                let Some(fd) = slot else { continue };
                let Some(idx) = fd.x.as_usize() else { continue };
                let Some(Some(entry)) = self.entries.get(idx) else {
                    continue;
                };
                if !entry.read().matches_subsystem::<Subsystem>() {
                    continue;
                }
                let entry_ptr = Arc::as_ptr(&entry.x);
                if !removable_entries.contains(&entry_ptr) {
                    continue;
                }
                let entry = self.remove(fd);
                if let Some(entry) = entry {
                    entries.push(entry);
                }
                *slot = None;
            }
            entries
        };
        debug_assert_eq!(entries.len(), removable_entries.len());
        entries
    }

    /// Like [`Self::drain_entries_full_covered_by`], but skips (leaves queued) any entry whose
    /// per-entry lock cannot be taken without waiting, instead of blocking on it.
    ///
    /// For a caller that is already holding a lock other threads need -- a shared worker such as
    /// [`crate::net::Network::attempt_to_close_queued`], which runs while the cross-process
    /// `net_lock` is held. Blocking there closes a cycle: a guest thread holding one descriptor's
    /// entry lock (see [`Self::iter_mut`]) and then asking for `net_lock` waits for the worker,
    /// while the worker waits for that entry -- and because `net_lock` lives in the shared arena,
    /// every process in the fork family queues behind it (live: 16 host processes parked on one
    /// arena mutex, chrD5). The skipped entry is simply visited on the next pass, the same
    /// accepted trade-off [`Self::iter_mut_nowait`] already documents.
    pub(crate) fn drain_entries_full_covered_by_nowait<Subsystem: FdEnabledSubsystem>(
        &mut self,
        fds: &mut [Option<TypedFd<Subsystem>>],
    ) -> Vec<Subsystem::Entry> {
        let removable_entries: Vec<*const RwLock<_, _>> = {
            let mut strong_and_queued_counts = HashMap::<*const _, (usize, usize)>::new();
            for fd in fds.iter().flatten() {
                let Some(idx) = fd.x.as_usize() else { continue };
                let Some(Some(entry)) = self.entries.get(idx) else {
                    continue;
                };
                let Some(guard) = entry.try_read() else {
                    continue;
                };
                if !guard.matches_subsystem::<Subsystem>() {
                    continue;
                }
                strong_and_queued_counts
                    .entry(Arc::as_ptr(&entry.x))
                    .or_insert((Arc::strong_count(&entry.x), 0))
                    .1 += 1;
            }
            strong_and_queued_counts
                .into_iter()
                .filter(|(_ptr, (strong_count, queued_count))| strong_count == queued_count)
                .map(|(ptr, _)| ptr)
                .collect()
        };
        let mut entries = vec![];
        for slot in fds.iter_mut() {
            let Some(fd) = slot else { continue };
            let Some(idx) = fd.x.as_usize() else { continue };
            let Some(Some(entry)) = self.entries.get(idx) else {
                continue;
            };
            let Some(guard) = entry.try_read() else {
                continue;
            };
            if !guard.matches_subsystem::<Subsystem>() {
                continue;
            }
            let entry_ptr = Arc::as_ptr(&entry.x);
            // Released before `self.remove`: the guard borrows `self.entries` through `entry`, and
            // `remove` needs `&mut self`. (The blocking variant never had to say this because its
            // guard was a temporary, dropped at the end of its own `if` condition.)
            drop(guard);
            if !removable_entries.contains(&entry_ptr) {
                continue;
            }
            let entry = self.remove(fd);
            if let Some(entry) = entry {
                entries.push(entry);
            }
            *slot = None;
        }
        entries
    }

    /// An iterator of descriptors and entries for a subsystem
    ///
    /// Note: each of the entries take locks, thus should not be held on to for too long, in order
    /// to prevent dead-locks.
    pub(crate) fn iter<Subsystem: FdEnabledSubsystem>(
        &self,
    ) -> impl Iterator<Item = (InternalFd, impl core::ops::Deref<Target = Subsystem::Entry>)> {
        self.entries.iter().enumerate().filter_map(|(i, entry)| {
            entry.as_ref().and_then(|e| {
                let entry = e.read();
                if entry.matches_subsystem::<Subsystem>() {
                    Some((
                        InternalFd {
                            raw: i.try_into().unwrap(),
                        },
                        crate::sync::RwLockReadGuard::map(entry, |e| e.as_subsystem::<Subsystem>()),
                    ))
                } else {
                    None
                }
            })
        })
    }

    /// Like [`Self::iter`], but skips any entry that cannot be read-locked without waiting (see
    /// [`Self::iter_mut_nowait`]).
    pub(crate) fn iter_nowait<Subsystem: FdEnabledSubsystem>(
        &self,
    ) -> impl Iterator<Item = (InternalFd, impl core::ops::Deref<Target = Subsystem::Entry>)> {
        self.entries.iter().enumerate().filter_map(|(i, entry)| {
            entry.as_ref().and_then(|e| {
                let entry = e.try_read()?;
                if entry.matches_subsystem::<Subsystem>() {
                    Some((
                        InternalFd {
                            raw: i.try_into().unwrap(),
                        },
                        crate::sync::RwLockReadGuard::map(entry, |e| e.as_subsystem::<Subsystem>()),
                    ))
                } else {
                    None
                }
            })
        })
    }

    /// An iterator of descriptors and (mutable) entries for a subsystem
    ///
    /// Note: each of the entries take locks, thus should not be held on to for too long, in order
    /// to prevent dead-locks.
    pub(crate) fn iter_mut<Subsystem: FdEnabledSubsystem>(
        &self,
    ) -> impl Iterator<
        Item = (
            InternalFd,
            impl core::ops::DerefMut<Target = Subsystem::Entry>,
        ),
    > {
        self.entries.iter().enumerate().filter_map(|(i, entry)| {
            entry.as_ref().and_then(|e| {
                if !e.read().matches_subsystem::<Subsystem>() {
                    return None;
                }
                let entry = e.write();
                if !entry.matches_subsystem::<Subsystem>() {
                    return None;
                }
                Some((
                    InternalFd {
                        raw: i.try_into().unwrap(),
                    },
                    crate::sync::RwLockWriteGuard::map(entry, |e| {
                        e.as_subsystem_mut::<Subsystem>()
                    }),
                ))
            })
        })
    }

    /// Like [`Self::iter_mut`], but skips any entry whose lock cannot be taken without waiting.
    ///
    /// For a single shared worker that must never stall behind a guest thread that holds one
    /// descriptor across a blocking call: the skipped entry is simply visited on the next pass.
    pub(crate) fn iter_mut_nowait<Subsystem: FdEnabledSubsystem>(
        &self,
    ) -> impl Iterator<
        Item = (
            InternalFd,
            impl core::ops::DerefMut<Target = Subsystem::Entry>,
        ),
    > {
        self.entries.iter().enumerate().filter_map(|(i, entry)| {
            entry.as_ref().and_then(|e| {
                if !e.try_read()?.matches_subsystem::<Subsystem>() {
                    return None;
                }
                let entry = e.try_write()?;
                if !entry.matches_subsystem::<Subsystem>() {
                    return None;
                }
                Some((
                    InternalFd {
                        raw: i.try_into().unwrap(),
                    },
                    crate::sync::RwLockWriteGuard::map(entry, |e| {
                        e.as_subsystem_mut::<Subsystem>()
                    }),
                ))
            })
        })
    }

    /// Use the entry at `fd` as read-only.
    ///
    /// If the `fd` has been closed, then skips applying `f` and returns `None`. Also returns
    /// `None` -- rather than panicking -- if `fd`'s index does not resolve in THIS table at all.
    ///
    /// That second case is not merely defensive: a `TypedFd` can end up read back against a
    /// `Descriptors` table other than the one that created it whenever one process's fd index
    /// travels into a cross-process-shared structure and a DIFFERENT process (most commonly a
    /// freshly cross-process-forked child, whose own table starts out far smaller than the
    /// parent's) later resolves it -- see `Self::drain_entries_full_covered_by`'s own doc comment
    /// for the fully-diagnosed sibling instances of this exact defect class
    /// (`Network::queued_for_closure`). Live-caught here too, unfixed until now: `index out of
    /// bounds: the len is 1 but the index is 13` inside a cross-process-forked child barely past
    /// `CreateProcessW`, `line/src/fd/mod.rs:422` (`docs/AGENTS_ARCHIVE_2026-09-22.md`, 54th
    /// pass) -- a foreign index a `None`-tolerant `.get()` now simply treats as "not open here"
    /// instead of taking down the entire guest process it happened to land in.
    ///
    /// The `matches_subsystem` gate below is that same defect class one step further in: an index
    /// that DOES resolve, but to an entry of a different subsystem, used to `unwrap()` a failed
    /// downcast and panic the entire guest process -- selkies died exactly this way
    /// (`line/src/fd/mod.rs:1095`, exit 101) the moment a browser client made it spawn
    /// `xfconf-query`. A mistyped fd is EBADF, never a panic.
    pub fn with_entry<Subsystem, F, R>(&self, fd: &TypedFd<Subsystem>, f: F) -> Option<R>
    where
        Subsystem: FdEnabledSubsystem,
        F: FnOnce(&Subsystem::Entry) -> R,
    {
        let entry = self.entries.get(fd.x.as_usize()?)?.as_ref()?.read();
        if !entry.matches_subsystem::<Subsystem>() {
            return None;
        }
        Some(f(entry.as_subsystem::<Subsystem>()))
    }

    /// Use the entry at `fd` as mutably.
    ///
    /// If the `fd` has been closed, then skips applying `f` and returns `None`. See
    /// [`Self::with_entry`]'s doc comment for why an out-of-bounds/foreign index is `None`, not a
    /// panic, here too.
    pub fn with_entry_mut<Subsystem, F, R>(&self, fd: &TypedFd<Subsystem>, f: F) -> Option<R>
    where
        Subsystem: FdEnabledSubsystem,
        F: FnOnce(&mut Subsystem::Entry) -> R,
    {
        let mut entry = self.entries.get(fd.x.as_usize()?)?.as_ref()?.write();
        if !entry.matches_subsystem::<Subsystem>() {
            return None;
        }
        Some(f(entry.as_subsystem_mut::<Subsystem>()))
    }

    /// Obtain a handle to the underlying entry for the `fd`.
    ///
    /// Similar to [`Self::with_entry`], except it does not require maintaining access to the
    /// table. See that method's doc comment for why an out-of-bounds/foreign index is `None`, not
    /// a panic, here too.
    pub fn entry_handle<Subsystem: FdEnabledSubsystem>(
        &self,
        fd: &TypedFd<Subsystem>,
    ) -> Option<EntryHandle<Platform, Subsystem>> {
        let entry = self.entries.get(fd.x.as_usize()?)?.as_ref()?;
        if !entry.read().matches_subsystem::<Subsystem>() {
            return None;
        }
        Some(EntryHandle(Arc::clone(&entry.x), PhantomData))
    }

    /// Use the entry at `internal_fd` as mutably.
    ///
    /// NOTE: Ideally, prefer using [`Self::with_entry_mut`] instead of this, since it provides a
    /// nicer experience with respect to types. This current function is only to be used with
    /// specialized usages that involve dealing with stuff around [`Self::iter`] and locking
    /// disciplines, and thus should be considered an "advanced" usage.
    ///
    /// `f` is run iff it is the correct subsystem. Returns `Some` iff it is the correct subsystem.
    pub(crate) fn with_entry_mut_via_internal_fd<Subsystem, F, R>(
        &self,
        internal_fd: InternalFd,
        f: F,
    ) -> Option<R>
    where
        Subsystem: FdEnabledSubsystem,
        F: FnOnce(&mut Subsystem::Entry) -> R,
    {
        let idx = usize::try_from(internal_fd.raw).ok()?;
        let mut entry = self.entries.get(idx)?.as_ref()?.write();
        if entry.matches_subsystem::<Subsystem>() {
            Some(f(entry.as_subsystem_mut::<Subsystem>()))
        } else {
            None
        }
    }

    /// Get the entry at `fd`.
    ///
    /// Note: this grabs a lock, thus the result should not be held for too long, to prevent
    /// deadlocks. Prefer using [`Self::with_entry`] when possible, to make life easier.
    ///
    /// Returns `None` (never panics) if `fd`'s index does not resolve in this table -- see
    /// [`Self::with_entry`]'s doc comment.
    pub(crate) fn get_entry<Subsystem: FdEnabledSubsystem>(
        &self,
        fd: &TypedFd<Subsystem>,
    ) -> Option<impl core::ops::Deref<Target = Subsystem::Entry> + use<'_, Platform, Subsystem>>
    {
        let entry = self.entries.get(fd.x.as_usize()?)?.as_ref()?;
        if !entry.read().matches_subsystem::<Subsystem>() {
            return None;
        }
        Some(crate::sync::RwLockReadGuard::map(entry.read(), |e| {
            e.as_subsystem::<Subsystem>()
        }))
    }

    /// Get the entry at `fd`, mutably.
    ///
    /// Note: this grabs a lock, thus the result should not be held for too long, to prevent
    /// deadlocks. Prefer using [`Self::with_entry_mut`] when possible, to make life easier.
    /// Returns `None` (never panics) if `fd`'s index does not resolve in this table -- see
    /// [`Self::with_entry`]'s doc comment.
    pub(crate) fn get_entry_mut<Subsystem: FdEnabledSubsystem>(
        &self,
        fd: &TypedFd<Subsystem>,
    ) -> Option<impl core::ops::DerefMut<Target = Subsystem::Entry> + use<'_, Platform, Subsystem>>
    {
        let entry = self.entries.get(fd.x.as_usize()?)?.as_ref()?;
        if !entry.read().matches_subsystem::<Subsystem>() {
            return None;
        }
        Some(crate::sync::RwLockWriteGuard::map(entry.write(), |e| {
            e.as_subsystem_mut::<Subsystem>()
        }))
    }

    /// Apply `f` on metadata at an fd, if it exists.
    ///
    /// This returns the most-specific metadata available for the file descriptor---specifically, if
    /// both [`Self::set_fd_metadata`] and [`Self::set_entry_metadata`]) are run on the same
    /// fd, this will only return the value from the fd one, which will shadow the file one. If no
    /// fd-specific one is set, this returns the entry-specific one.
    pub fn with_metadata<Subsystem, T, R>(
        &self,
        fd: &TypedFd<Subsystem>,
        f: impl FnOnce(&T) -> R,
    ) -> Result<R, MetadataError>
    where
        Subsystem: FdEnabledSubsystem,
        T: core::any::Any + Clone + Send + Sync,
    {
        let idx = fd.x.as_usize().ok_or(MetadataError::ClosedFd)?;
        let ind_entry = self
            .entries
            .get(idx)
            .and_then(Option::as_ref)
            .ok_or(MetadataError::ClosedFd)?;
        match ind_entry.metadata.get::<T>() {
            Some(m) => Ok(f(m)),
            None => ind_entry
                .read()
                .metadata
                .get::<T>()
                .map(f)
                .ok_or(MetadataError::NoSuchMetadata),
        }
    }

    pub fn with_metadata_mut<Subsystem, T, R>(
        &mut self,
        fd: &TypedFd<Subsystem>,
        f: impl FnOnce(&mut T) -> R,
    ) -> Result<R, MetadataError>
    where
        Subsystem: FdEnabledSubsystem,
        T: core::any::Any + Clone + Send + Sync,
    {
        let idx = fd.x.as_usize().ok_or(MetadataError::ClosedFd)?;
        let ind_entry = self
            .entries
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(MetadataError::ClosedFd)?;
        match ind_entry.metadata.get_mut::<T>() {
            Some(m) => Ok(f(m)),
            None => ind_entry
                .write()
                .metadata
                .get_mut::<T>()
                .map(f)
                .ok_or(MetadataError::NoSuchMetadata),
        }
    }

    /// Store arbitrary metadata into a file.
    ///
    /// Such metadata is visible to any open fd on the entry associated with the fd. See similar
    /// [`Self::set_fd_metadata`] which is specific to fds, and does not alias the metadata.
    ///
    /// Returns the old metadata if any such metadata exists.
    ///
    /// Silently drops the store if the FD has been closed out.
    pub fn set_entry_metadata<Subsystem, T>(
        &mut self,
        fd: &TypedFd<Subsystem>,
        metadata: T,
    ) -> Option<T>
    where
        Subsystem: FdEnabledSubsystem,
        T: core::any::Any + Clone + Send + Sync,
    {
        self.entries
            .get(fd.x.as_usize()?)?
            .as_ref()?
            .x
            .write()
            .metadata
            .insert(metadata)
    }

    /// Store arbitrary metadata into a file descriptor.
    ///
    /// Such metadata is specific to the current fd and is NOT shared with other open fds to the
    /// same entry. See the similar [`Self::set_entry_metadata`] which aliases metadata over all fds
    /// opened for the same entry.
    ///
    /// Silently drops the store if the FD has been closed out.
    pub fn set_fd_metadata<Subsystem, T>(
        &mut self,
        fd: &TypedFd<Subsystem>,
        metadata: T,
    ) -> Option<T>
    where
        Subsystem: FdEnabledSubsystem,
        T: core::any::Any + Clone + Send + Sync,
    {
        self.entries
            .get_mut(fd.x.as_usize()?)?
            .as_mut()?
            .metadata
            .insert(metadata)
    }
}

/// A handle to a descriptor entry (via [`Descriptors::entry_handle`]) that can be used without
/// maintaining access to the descriptor table itself.
pub struct EntryHandle<Platform: RawSyncPrimitivesProvider, Subsystem: FdEnabledSubsystem>(
    Arc<RwLock<Platform, DescriptorEntry>>,
    PhantomData<Subsystem>,
);
impl<Platform: RawSyncPrimitivesProvider, Subsystem: FdEnabledSubsystem>
    EntryHandle<Platform, Subsystem>
{
    /// Get the entry behind this handle.
    ///
    /// Note: this grabs a lock, thus the result should not be held for too long, to prevent
    /// deadlocks. Prefer using [`Self::with_entry`] when possible, to make life easier.
    pub fn get_entry(
        &self,
    ) -> impl core::ops::Deref<Target = Subsystem::Entry> + use<'_, Platform, Subsystem> {
        crate::sync::RwLockReadGuard::map(self.0.read(), |e| e.as_subsystem::<Subsystem>())
    }

    /// Get the entry behind this handle mutably.
    ///
    /// Note: this grabs a lock, thus the result should not be held for too long, to prevent
    /// deadlocks. Prefer using [`Self::with_entry_mut`] when possible, to make life easier.
    pub fn get_entry_mut(
        &self,
    ) -> impl core::ops::DerefMut<Target = Subsystem::Entry> + use<'_, Platform, Subsystem> {
        crate::sync::RwLockWriteGuard::map(self.0.write(), |e| e.as_subsystem_mut::<Subsystem>())
    }

    pub fn with_entry<R>(&self, f: impl FnOnce(&Subsystem::Entry) -> R) -> R {
        f(self.0.read().as_subsystem::<Subsystem>())
    }

    pub fn with_entry_mut<R>(&self, f: impl FnOnce(&mut Subsystem::Entry) -> R) -> R {
        f(self.0.write().as_subsystem_mut::<Subsystem>())
    }
}

/// Result of a [`Descriptors::close_and_duplicate_if_shared`] operation
pub(crate) enum CloseResult<Subsystem: FdEnabledSubsystem> {
    /// The FD was the last reference and has been closed, returning the entry
    Closed(Subsystem::Entry),
    /// There are other references, so a new duplicate was created for queued closure
    Duplicated(TypedFd<Subsystem>),
    /// The FD was unique but couldn't be closed immediately (e.g., due to pending data)
    Deferred,
}

/// Safe(r) conversions between safely-typed file descriptors and unsafely-typed integers.
///
/// This particular object is also able to turn safely-typed file descriptors to/from unsafely-typed
/// integers, with a reasonable amount of safety---this will not be able to check for "ABA" style
/// issues, but will at least prevent using a descriptor for an unintended subsystem at the point of
/// conversion.
/// Deliberately **not** `Clone`/`Copy`: see [`RawDescriptorStorage::fork_duplicate`] for why a
/// naive derived `Clone` (which would `Arc::clone` every stored ownership token) is unsound for
/// `fork()`'s per-process fd-table duplication.
pub struct RawDescriptorStorage {
    stored_fds: Vec<Option<StoredFd>>,
}

struct StoredFd {
    x: Arc<OwnedFd>,
    subsystem_entry_type_id: core::any::TypeId,
}
impl StoredFd {
    fn new<Subsystem: FdEnabledSubsystem>(fd: TypedFd<Subsystem>) -> Self {
        Self {
            x: Arc::new(fd.x),
            subsystem_entry_type_id: core::any::TypeId::of::<Subsystem::Entry>(),
        }
    }
    #[must_use]
    fn matches_subsystem<Subsystem: FdEnabledSubsystem>(&self) -> bool {
        self.subsystem_entry_type_id == core::any::TypeId::of::<Subsystem::Entry>()
    }
}

impl RawDescriptorStorage {
    #[expect(clippy::new_without_default)]
    pub fn new() -> Self {
        Self { stored_fds: vec![] }
    }

    /// Produces an independent duplicate of this raw fd table, for `fork()`'s per-process
    /// fd-table duplication.
    ///
    /// This is **not** a plain `Clone`: the internal `OwnedFd` ownership token is deliberately not
    /// clonable (see its doc comment), and for good reason -- it is not merely a "closed" flag, it
    /// is a claim on a specific slot in the *global* descriptor table
    /// ([`crate::line::Line::descriptor_table_mut`]). A naive derived `Clone` that
    /// `Arc::clone`s each stored ownership token would leave the parent and the fork()ed child sharing
    /// the exact same `OwnedFd` (and hence the same global-table slot and the same `closed` flag)
    /// for every raw fd number both processes have -- so closing/dup2-ing a raw fd in *either*
    /// process (e.g. the parent tearing down a `>`-redirection's saved fd, or the child doing the
    /// same) would remove the shared global-table slot (or mark the shared `OwnedFd` closed) out
    /// from under the *other* process too. The other process would then see
    /// `TypedFd::as_usize()`/`as_internal_fd()` fail (treated as EBADF) for a raw fd its own
    /// table still lists as occupied -- exactly the symptom that motivated this method (a shell's
    /// `fork()` + `dup2()`-based output-redirection sequence spinning forever on a spurious EBADF
    /// once the parent or child closed its copy of a shared saved fd).
    ///
    /// Instead, every occupied slot's underlying entry is duplicated into a **genuinely new**
    /// global-table slot -- exactly the same `Descriptors::duplicate` machinery `dup()`/`dup2()`
    /// already use to give two raw fd numbers independent `OwnedFd` tokens over a shared open
    /// file description -- so each process's fd *slot lifetime* is its own from the moment of
    /// `fork()`, while the *open file description* itself remains correctly shared (matching
    /// POSIX `fork()` semantics).
    ///
    /// One duplicator callback per supported subsystem is dispatched according to each occupied
    /// slot's own subsystem (the same per-subsystem dispatch shape used elsewhere for raw-fd
    /// operations, e.g. `line_shim_linux`'s `run_on_raw_fd`). Each callback is expected to call
    /// [`Descriptors::duplicate`] on the caller's global descriptor table and hand back the new
    /// `TypedFd`, or `None` if the fd could not be duplicated (e.g. already closed concurrently
    /// on the global table), in which case the slot is dropped from the duplicate table.
    #[must_use]
    #[expect(clippy::too_many_arguments)]
    pub fn fork_duplicate<S1, S2, S3, S4, S5, S6, S7>(
        &self,
        mut f1: impl FnMut(&TypedFd<S1>) -> Option<TypedFd<S1>>,
        mut f2: impl FnMut(&TypedFd<S2>) -> Option<TypedFd<S2>>,
        mut f3: impl FnMut(&TypedFd<S3>) -> Option<TypedFd<S3>>,
        mut f4: impl FnMut(&TypedFd<S4>) -> Option<TypedFd<S4>>,
        mut f5: impl FnMut(&TypedFd<S5>) -> Option<TypedFd<S5>>,
        mut f6: impl FnMut(&TypedFd<S6>) -> Option<TypedFd<S6>>,
        mut f7: impl FnMut(&TypedFd<S7>) -> Option<TypedFd<S7>>,
    ) -> Self
    where
        S1: FdEnabledSubsystem,
        S2: FdEnabledSubsystem,
        S3: FdEnabledSubsystem,
        S4: FdEnabledSubsystem,
        S5: FdEnabledSubsystem,
        S6: FdEnabledSubsystem,
        S7: FdEnabledSubsystem,
    {
        let mut new = Self { stored_fds: vec![] };
        for raw_fd in self.iter_alive() {
            let new_fd = self
                .invoke_matching_subsystem_7(
                    raw_fd,
                    |fd: Arc<TypedFd<S1>>| f1(&fd).map(StoredFd::new::<S1>),
                    |fd: Arc<TypedFd<S2>>| f2(&fd).map(StoredFd::new::<S2>),
                    |fd: Arc<TypedFd<S3>>| f3(&fd).map(StoredFd::new::<S3>),
                    |fd: Arc<TypedFd<S4>>| f4(&fd).map(StoredFd::new::<S4>),
                    |fd: Arc<TypedFd<S5>>| f5(&fd).map(StoredFd::new::<S5>),
                    |fd: Arc<TypedFd<S6>>| f6(&fd).map(StoredFd::new::<S6>),
                    |fd: Arc<TypedFd<S7>>| f7(&fd).map(StoredFd::new::<S7>),
                )
                .ok()
                .flatten();
            let Some(new_fd) = new_fd else {
                // The fd could not be duplicated (closed concurrently, or the global-table
                // duplication failed) -- drop it from the fork()ed table, matching what would
                // happen to a raw fd whose underlying open file description vanished mid-fork.
                continue;
            };
            if raw_fd >= new.stored_fds.len() {
                new.stored_fds.resize_with(raw_fd + 1, || None);
            }
            new.stored_fds[raw_fd] = Some(new_fd);
        }
        new
    }

    /// The raw integer [`Self::fd_into_raw_integer`] would assign next, without storing
    /// anything.
    ///
    /// Lets a caller enforce its own limit BEFORE handing a descriptor over: `fd_into_raw_integer`
    /// consumes the `TypedFd`, so an over-limit slot could otherwise only be undone by peeling the
    /// descriptor back out of the table, which needs an owned `TypedFd` the table cannot always
    /// give back (see `line_shim_linux`'s `FilesState::insert_raw_fd`, whose `Err` variant
    /// hands the descriptor to its caller so it can be closed).
    #[must_use]
    pub fn next_free_raw_integer(&self) -> usize {
        self.stored_fds
            .iter()
            .position(Option::is_none)
            .unwrap_or(self.stored_fds.len())
    }

    /// Get the corresponding integer value of the provided `fd`.
    ///
    /// This explicitly consumes the `fd`.
    #[expect(
        clippy::missing_panics_doc,
        reason = "panics are only within assertions"
    )]
    pub fn fd_into_raw_integer<Subsystem: FdEnabledSubsystem>(
        &mut self,
        fd: TypedFd<Subsystem>,
    ) -> usize {
        let ret = self
            .stored_fds
            .iter()
            .position(Option::is_none)
            .unwrap_or(self.stored_fds.len());
        let success = self.fd_into_specific_raw_integer(fd, ret);
        assert!(success);
        ret
    }

    /// Store the provided `fd` at the provided _specific_ raw integer FD.
    ///
    /// This is similar to [`Self::fd_into_raw_integer`] except that it specifies a specific FD to
    /// be stored into.
    ///
    /// Will return with `true` iff it succeeds (i.e., nothing else was using that raw integer FD).
    /// If you want to replace a used slot, you must first consume that slot via
    /// [`Self::fd_consume_raw_integer`].
    #[must_use]
    #[expect(
        clippy::missing_panics_doc,
        reason = "not guaranteed as an API-level guarantee, but instead as a defensive panic to re-consider implementation if we hit it"
    )]
    pub fn fd_into_specific_raw_integer<Subsystem: FdEnabledSubsystem>(
        &mut self,
        fd: TypedFd<Subsystem>,
        raw_fd: usize,
    ) -> bool {
        // A dense table is fine for realistic workloads; callers enforce RLIMIT_NOFILE before
        // reaching here (e.g. `fcntl(F_DUPFD, 1000)` or a spawner parking fds high), so growing to
        // the requested slot is bounded by that limit rather than by an arbitrary constant that
        // turned a legal request into a panic.
        if self.stored_fds.get(raw_fd).is_some_and(Option::is_some) {
            return false;
        }
        if raw_fd >= self.stored_fds.len() {
            self.stored_fds.resize_with(raw_fd + 1, || None);
        }
        let old = self.stored_fds[raw_fd].replace(StoredFd::new(fd));
        assert!(old.is_none());
        true
    }

    /// Get the typed FD for the raw integer value of the `fd`.
    ///
    /// To fully remove this FD from see [`Self::fd_consume_raw_integer`].
    pub fn fd_from_raw_integer<Subsystem: FdEnabledSubsystem>(
        &self,
        fd: usize,
    ) -> Result<Arc<TypedFd<Subsystem>>, ErrRawIntFd> {
        self.typed_fd_at_raw_1(fd)
    }

    /// Obtain the typed FD for the raw integer value of the `fd`, "consuming" the raw integer.
    ///
    /// Since this operation "consumes" the raw integer, future [`Self::fd_from_raw_integer`] might
    /// not refer to this file descriptor.
    ///
    /// You almost definitely want [`Self::fd_from_raw_integer`] instead, and should only use this
    /// if you really know you want to consume the descriptor.
    pub fn fd_consume_raw_integer<Subsystem: FdEnabledSubsystem>(
        &mut self,
        fd: usize,
    ) -> Result<Arc<TypedFd<Subsystem>>, ErrRawIntFd> {
        let ret = self.fd_from_raw_integer(fd)?;
        let underlying = self.stored_fds[fd].take();
        debug_assert!(underlying.is_some());
        drop(underlying);
        Ok(ret)
    }

    /// Check if there is a valid FD at the raw integer value `fd`.
    ///
    /// This function is entirely subsystem-irrelevant. If you want to check against a subsystem,
    /// you might wish to use [`Self::fd_from_raw_integer`].
    #[must_use]
    pub fn is_alive(&self, fd: usize) -> bool {
        self.stored_fds.get(fd).is_some_and(Option::is_some)
    }

    pub fn iter_alive(&self) -> impl Iterator<Item = usize> + '_ {
        self.stored_fds
            .iter()
            .enumerate()
            .filter_map(|(i, slot)| slot.as_ref().map(|_| i))
    }
}

macro_rules! multi_subsystem_generic {
    ($ident_f:ident, $ident_i:ident, $($f:ident $subsystem:ident),+ $(,)?) => {
        /// Invoke the corresponding function that matches the subsystem.
        ///
        /// Equivalent versions of this function exist at differing number of subsystems.
        #[allow(clippy::too_many_arguments)]
        fn $ident_f<R, $($subsystem),+>(
            &self,
            fd: usize,
            $(
                $f: impl FnOnce(Arc<TypedFd<$subsystem>>) -> R
            ),+
        ) -> Result<R, ErrRawIntFd>
        where
            $($subsystem: FdEnabledSubsystem),+
        {
            let Some(Some(stored_fd)) = self.stored_fds.get(fd) else {
                return Err(ErrRawIntFd::NotFound);
            };
            $(
                if stored_fd.matches_subsystem::<$subsystem>() {
                    let typed_fd: Arc<TypedFd<$subsystem>> = {
                        let fd: Arc<OwnedFd> = Arc::clone(&stored_fd.x);
                        let fd: *const OwnedFd = Arc::into_raw(fd);
                        // SAFETY: We are effectively converting an `Arc<OwnedFd>` to an
                        // `Arc<TypedFd<Subsystem>>`.
                        //
                        // This is safe because:
                        //
                        //   - `TypedFd` is a `#[repr(transparent)]` wrapper on `OwnedFd`.
                        //
                        //   - We just confirmed that it is of the correct subsystem.
                        //
                        //   - Thus, `OwnedFd` and `TypedFd` are effectively the same type, and
                        //     thus are safely castable.
                        //
                        //   - `Arc::from_raw`'s safety documentation requires the standard safe
                        //     castability constraints between the two.
                        unsafe { Arc::from_raw(fd.cast()) }
                    };
                    return Ok($f(typed_fd));
                }
            )+
                Err(ErrRawIntFd::InvalidSubsystem)
        }

        /// Get a conversion of the typed FD for any of the N subsystems for the raw integer
        /// value of the `fd`.
        ///
        /// Equivalent versions of this function exist at differing number of subsystems.
        pub fn $ident_i<R, $($subsystem),+>(
            &self,
            fd: usize,
        ) -> Result<R, ErrRawIntFd>
        where
            $($subsystem: FdEnabledSubsystem, R: From<Arc<TypedFd<$subsystem>>>),+
        {
            self.$ident_f(fd, $(
                |x: Arc<TypedFd<$subsystem>>| R::from(x)
            ),+)
        }
    };
}

impl RawDescriptorStorage {
    multi_subsystem_generic! {invoke_matching_subsystem_1, typed_fd_at_raw_1, f1 S1}
    multi_subsystem_generic! {invoke_matching_subsystem_2, typed_fd_at_raw_2, f1 S1, f2 S2}
    multi_subsystem_generic! {invoke_matching_subsystem_3, typed_fd_at_raw_3, f1 S1, f2 S2, f3 S3}
    multi_subsystem_generic! {invoke_matching_subsystem_4, typed_fd_at_raw_4, f1 S1, f2 S2, f3 S3, f4 S4}
    multi_subsystem_generic! {invoke_matching_subsystem_7, typed_fd_at_raw_7, f1 S1, f2 S2, f3 S3, f4 S4, f5 S5, f6 S6, f7 S7}
}

/// A Line subsystem that support having file descriptors.
pub trait FdEnabledSubsystem: Sized {
    /// The per-FD entry type stored in the descriptor table for this subsystem
    type Entry: FdEnabledSubsystemEntry + 'static;
}

/// A per-FD entry stored in the descriptor table for a specific [`FdEnabledSubsystem`]
pub trait FdEnabledSubsystemEntry: Send + Sync + core::any::Any {}

/// Possible errors from [`RawDescriptorStorage::fd_from_raw_integer`] and
/// [`RawDescriptorStorage::fd_consume_raw_integer`].
#[derive(Error, Debug)]
pub enum ErrRawIntFd {
    #[error("no such file descriptor found")]
    NotFound,
    #[error("fd for invalid subsystem")]
    InvalidSubsystem,
}

/// Possible errors from getting metadata
#[derive(Error, Debug)]
pub enum MetadataError {
    #[error("no such metadata available")]
    NoSuchMetadata,
    #[error("fd has been closed")]
    ClosedFd,
}

/// A module-internal fd-specific individual entry
struct IndividualEntry<Platform: RawSyncPrimitivesProvider> {
    x: Arc<RwLock<Platform, DescriptorEntry>>,
    metadata: AnyMap,
}
impl<Platform: RawSyncPrimitivesProvider> core::ops::Deref for IndividualEntry<Platform> {
    type Target = Arc<RwLock<Platform, DescriptorEntry>>;
    fn deref(&self) -> &Self::Target {
        &self.x
    }
}
impl<Platform: RawSyncPrimitivesProvider> IndividualEntry<Platform> {
    fn new(x: Arc<RwLock<Platform, DescriptorEntry>>) -> Self {
        Self {
            x,
            metadata: AnyMap::new(),
        }
    }
}

pub(crate) struct DescriptorEntry {
    entry: alloc::boxed::Box<dyn FdEnabledSubsystemEntry>,
    metadata: AnyMap,
}

impl DescriptorEntry {
    #[must_use]
    fn matches_subsystem<Subsystem: FdEnabledSubsystem>(&self) -> bool {
        core::any::TypeId::of::<Subsystem::Entry>() == core::any::Any::type_id(self.entry.as_ref())
    }

    /// Obtains `self` as the subsystem's entry type.
    ///
    /// # Panics
    ///
    /// Panics if invalid for the particular subsystem.
    fn as_subsystem<Subsystem: FdEnabledSubsystem>(&self) -> &Subsystem::Entry {
        (self.entry.as_ref() as &dyn core::any::Any)
            .downcast_ref()
            .unwrap()
    }

    /// Obtains `self` as the subsystem's entry type, mutably.
    ///
    /// # Panics
    ///
    /// Panics if invalid for the particular subsystem.
    fn as_subsystem_mut<Subsystem: FdEnabledSubsystem>(&mut self) -> &mut Subsystem::Entry {
        (self.entry.as_mut() as &mut dyn core::any::Any)
            .downcast_mut()
            .unwrap()
    }

    /// Obtains `self` as the subsystem's entry type.
    ///
    /// # Panics
    ///
    /// Panics if invalid for the particular subsystem.
    fn into_subsystem_entry<Subsystem: FdEnabledSubsystem>(self) -> Subsystem::Entry {
        *(self.entry as alloc::boxed::Box<dyn core::any::Any>)
            .downcast()
            .unwrap()
    }
}

/// A file descriptor that refers to entries by the `Subsystem`.
#[repr(transparent)] // this allows us to cast safely
pub struct TypedFd<Subsystem: FdEnabledSubsystem> {
    // Invariant in `Subsystem`: <https://doc.rust-lang.org/nomicon/phantom-data.html#table-of-phantomdata-patterns>
    _phantom: PhantomData<fn(Subsystem) -> Subsystem>,
    x: OwnedFd,
}

impl<Subsystem: FdEnabledSubsystem> TypedFd<Subsystem> {
    pub(crate) fn as_internal_fd(&self) -> InternalFd {
        assert!(!self.x.is_closed());
        InternalFd { raw: self.x.raw }
    }
}

/// A crate-internal representation of file descriptors that supports cloning/copying, and does
/// *not* indicate validity/existence/ownership.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct InternalFd {
    pub(crate) raw: u32,
}

/// An explicitly-private shared-common element of [`TypedFd`], denoting an owned (non-clonable)
/// token of ownership over a file descriptor.
///
/// Note: this indicates ownership over the descriptor itself, but not necessarily the underlying
/// entry, since there might be duplicates to the underlying entry.
struct OwnedFd {
    raw: u32,
    closed: AtomicBool,
}

impl OwnedFd {
    /// Produce a new owned token from a raw index
    ///
    /// Panics if outside the u32 range
    pub(crate) fn new(raw: usize) -> Self {
        Self {
            raw: raw.try_into().unwrap(),
            closed: AtomicBool::new(false),
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(core::sync::atomic::Ordering::SeqCst)
    }

    pub(crate) fn mark_as_closed(&self) {
        let was_closed = self
            .closed
            .fetch_or(true, core::sync::atomic::Ordering::SeqCst);
        assert!(!was_closed);
    }

    /// Obtain the raw index it was created with if it has not been closed.
    ///
    /// Returns `None` if it has already been closed.
    pub(crate) fn as_usize(&self) -> Option<usize> {
        if self.is_closed() {
            return None;
        }
        let v: usize = self.raw.try_into().unwrap();
        Some(v)
    }
}

impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.is_closed() {
            // This has been closed out by a valid close operation
        } else {
            // The owned fd is dropped without being consumed by a `close` operation that has
            // properly marked it as being safely closed
            #[cfg(feature = "panic_on_unclosed_fd_drop")]
            panic!("Un-closed OwnedFd ({}) being dropped", self.raw)
        }
    }
}

/// Enable FD support for a particular subsystem conveniently
#[doc(hidden)]
macro_rules! enable_fds_for_subsystem {
    (
        $(@ $($sys_param:ident $(: { $($sys_constraint:tt)* })?),*;)?
        $system:ty;
        $(@ $($ent_param:ident $(: { $($ent_constraint:tt)* })?),*;)?
        $entry:ty;
        $(-> $fd:ident $(<$($fd_param:ident),*>)?;)?
    ) => {
        #[doc(hidden)]
        // This wrapper type exists just to make sure `$entry` itself is not public, but we can
        // still satisfy requirements for `FdEnabledSubsystem`.
        pub struct DescriptorEntry $(< $($ent_param $(: $($ent_constraint)*)?),* >)? {
            entry: $entry,
        }
        impl $(< $($sys_param $(: $($sys_constraint)*)?),* >)? $crate::fd::FdEnabledSubsystem
            for $system
        {
            type Entry = DescriptorEntry $(< $($ent_param),* >)?;
        }
        impl $(< $($ent_param $(: $($ent_constraint)*)?),* >)? $crate::fd::FdEnabledSubsystemEntry
            for DescriptorEntry $(< $($ent_param),* >)?
        {
        }
        impl $(< $($ent_param $(: $($ent_constraint)*)?),* >)? From<$entry>
            for DescriptorEntry $(< $($ent_param),* >)?
        {
            fn from(entry: $entry) -> Self {
                Self { entry }
            }
        }
        $(
            pub type $fd $(<$($fd_param),*>)? = $crate::fd::TypedFd<$system>;
        )?
    };
}
pub(crate) use enable_fds_for_subsystem;
