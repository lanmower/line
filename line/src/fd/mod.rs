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

    pub fn remove<Subsystem: FdEnabledSubsystem>(
        &mut self,
        fd: &TypedFd<Subsystem>,
    ) -> Option<Subsystem::Entry> {
        let Some(old) = self.entries[fd.x.as_usize()?].take() else {
            return None;
        };
        fd.x.mark_as_closed();
        Arc::into_inner(old.x)
            .map(RwLock::into_inner)
            .map(DescriptorEntry::into_subsystem_entry::<Subsystem>)
    }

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

    pub(crate) fn drain_entries_full_covered_by<Subsystem: FdEnabledSubsystem>(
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

pub struct EntryHandle<Platform: RawSyncPrimitivesProvider, Subsystem: FdEnabledSubsystem>(
    Arc<RwLock<Platform, DescriptorEntry>>,
    PhantomData<Subsystem>,
);
impl<Platform: RawSyncPrimitivesProvider, Subsystem: FdEnabledSubsystem>
    EntryHandle<Platform, Subsystem>
{
    pub fn get_entry(
        &self,
    ) -> impl core::ops::Deref<Target = Subsystem::Entry> + use<'_, Platform, Subsystem> {
        crate::sync::RwLockReadGuard::map(self.0.read(), |e| e.as_subsystem::<Subsystem>())
    }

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

pub(crate) enum CloseResult<Subsystem: FdEnabledSubsystem> {
    Closed(Subsystem::Entry),
    Duplicated(TypedFd<Subsystem>),
    Deferred,
}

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
                continue;
            };
            if raw_fd >= new.stored_fds.len() {
                new.stored_fds.resize_with(raw_fd + 1, || None);
            }
            new.stored_fds[raw_fd] = Some(new_fd);
        }
        new
    }

    #[must_use]
    pub fn next_free_raw_integer(&self) -> usize {
        self.stored_fds
            .iter()
            .position(Option::is_none)
            .unwrap_or(self.stored_fds.len())
    }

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

    pub fn fd_from_raw_integer<Subsystem: FdEnabledSubsystem>(
        &self,
        fd: usize,
    ) -> Result<Arc<TypedFd<Subsystem>>, ErrRawIntFd> {
        self.typed_fd_at_raw_1(fd)
    }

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
                        unsafe { Arc::from_raw(fd.cast()) }
                    };
                    return Ok($f(typed_fd));
                }
            )+
                Err(ErrRawIntFd::InvalidSubsystem)
        }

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

pub trait FdEnabledSubsystem: Sized {
    type Entry: FdEnabledSubsystemEntry + 'static;
}

pub trait FdEnabledSubsystemEntry: Send + Sync + core::any::Any {}

#[derive(Error, Debug)]
pub enum ErrRawIntFd {
    #[error("no such file descriptor found")]
    NotFound,
    #[error("fd for invalid subsystem")]
    InvalidSubsystem,
}

#[derive(Error, Debug)]
pub enum MetadataError {
    #[error("no such metadata available")]
    NoSuchMetadata,
    #[error("fd has been closed")]
    ClosedFd,
}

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

    fn as_subsystem<Subsystem: FdEnabledSubsystem>(&self) -> &Subsystem::Entry {
        (self.entry.as_ref() as &dyn core::any::Any)
            .downcast_ref()
            .unwrap()
    }

    fn as_subsystem_mut<Subsystem: FdEnabledSubsystem>(&mut self) -> &mut Subsystem::Entry {
        (self.entry.as_mut() as &mut dyn core::any::Any)
            .downcast_mut()
            .unwrap()
    }

    fn into_subsystem_entry<Subsystem: FdEnabledSubsystem>(self) -> Subsystem::Entry {
        *(self.entry as alloc::boxed::Box<dyn core::any::Any>)
            .downcast()
            .unwrap()
    }
}

#[repr(transparent)]
pub struct TypedFd<Subsystem: FdEnabledSubsystem> {
    _phantom: PhantomData<fn(Subsystem) -> Subsystem>,
    x: OwnedFd,
}

impl<Subsystem: FdEnabledSubsystem> TypedFd<Subsystem> {
    pub(crate) fn as_internal_fd(&self) -> InternalFd {
        assert!(!self.x.is_closed());
        InternalFd { raw: self.x.raw }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct InternalFd {
    pub(crate) raw: u32,
}

struct OwnedFd {
    raw: u32,
    closed: AtomicBool,
}

impl OwnedFd {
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
        } else {
            #[cfg(feature = "panic_on_unclosed_fd_drop")]
            panic!("Un-closed OwnedFd ({}) being dropped", self.raw)
        }
    }
}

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
