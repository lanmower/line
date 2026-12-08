use core::cell::UnsafeCell;
use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};

use crate::platform::{RawMutex, UnblockedOrTimedOut};

const RECOVERY_INTERVAL: core::time::Duration = core::time::Duration::from_secs(2);

use super::RawSyncPrimitivesProvider;

struct RawRwLock<Platform: RawSyncPrimitivesProvider> {
    state: Platform::RawMutex,
    writer_notify: Platform::RawMutex,
    writer_owner: core::sync::atomic::AtomicU32,
    reader_owners: [core::sync::atomic::AtomicU32; READER_SLOTS],
}

const READER_SLOTS: usize = 4;

const READ_LOCKED: u32 = 1;
const MASK: u32 = (1 << 30) - 1;
const WRITE_LOCKED: u32 = MASK;
const MAX_READERS: u32 = MASK - 1;
const READERS_WAITING: u32 = 1 << 30;
const WRITERS_WAITING: u32 = 1 << 31;

#[inline]
fn is_unlocked(state: u32) -> bool {
    state & MASK == 0
}

#[inline]
fn is_write_locked(state: u32) -> bool {
    state & MASK == WRITE_LOCKED
}

#[inline]
fn has_readers_waiting(state: u32) -> bool {
    state & READERS_WAITING != 0
}

#[inline]
fn has_writers_waiting(state: u32) -> bool {
    state & WRITERS_WAITING != 0
}

#[inline]
fn is_read_lockable(state: u32) -> bool {
    state & MASK < MAX_READERS && !has_readers_waiting(state) && !has_writers_waiting(state)
}

#[inline]
fn has_reached_max_readers(state: u32) -> bool {
    state & MASK == MAX_READERS
}

impl<Platform: RawSyncPrimitivesProvider> RawRwLock<Platform> {
    #[inline]
    const fn new() -> Self {
        Self {
            state: <Platform::RawMutex as RawMutex>::INIT,
            writer_notify: <Platform::RawMutex as RawMutex>::INIT,
            writer_owner: core::sync::atomic::AtomicU32::new(0),
            reader_owners: [const { core::sync::atomic::AtomicU32::new(0) }; READER_SLOTS],
        }
    }

    #[inline]
    fn try_read(&self) -> bool {
        self.state
            .underlying_atomic()
            .fetch_update(Acquire, Relaxed, |s| {
                is_read_lockable(s).then(|| s + READ_LOCKED)
            })
            .is_ok()
    }

    #[inline]
    fn read(&self) {
        let state = self.state.underlying_atomic().load(Relaxed);
        if !is_read_lockable(state)
            || self
                .state
                .underlying_atomic()
                .compare_exchange_weak(state, state + READ_LOCKED, Acquire, Relaxed)
                .is_err()
        {
            self.read_contended();
        }
    }

    #[inline]
    fn note_reader(&self) {
        let token = crate::fs::ident::thread_token();
        if token == 0 {
            return;
        }
        for slot in &self.reader_owners {
            if slot.compare_exchange(0, token, Relaxed, Relaxed).is_ok() {
                return;
            }
        }
    }

    #[inline]
    unsafe fn read_unlock(&self) {
        let token = crate::fs::ident::thread_token();
        if token != 0 {
            for slot in &self.reader_owners {
                if slot.compare_exchange(token, 0, Relaxed, Relaxed).is_ok() {
                    break;
                }
            }
        }
        unsafe { self.read_unlock_raw() };
    }

    #[cold]
    fn recover_dead_readers(&self) {
        for slot in &self.reader_owners {
            let token = slot.load(Relaxed);
            if token != 0
                && !crate::fs::ident::thread_token_alive(token)
                && slot.compare_exchange(token, 0, Relaxed, Relaxed).is_ok()
            {
                unsafe { self.read_unlock_raw() };
            }
        }
    }

    #[inline]
    unsafe fn read_unlock_raw(&self) {
        let state = self
            .state
            .underlying_atomic()
            .fetch_sub(READ_LOCKED, Release)
            - READ_LOCKED;

        debug_assert!(!has_readers_waiting(state) || has_writers_waiting(state));

        if is_unlocked(state) && has_writers_waiting(state) {
            self.wake_writer_or_readers(state);
        }
    }

    #[cold]
    fn read_contended(&self) {
        let mut state = self.spin_read();

        loop {
            if is_read_lockable(state) {
                match self.state.underlying_atomic().compare_exchange_weak(
                    state,
                    state + READ_LOCKED,
                    Acquire,
                    Relaxed,
                ) {
                    Ok(_) => return,
                    Err(s) => {
                        state = s;
                        continue;
                    }
                }
            }

            assert!(
                !has_reached_max_readers(state),
                "too many active read locks on RwLock"
            );

            if !has_readers_waiting(state)
                && let Err(s) = self.state.underlying_atomic().compare_exchange(
                    state,
                    state | READERS_WAITING,
                    Relaxed,
                    Relaxed,
                )
            {
                state = s;
                continue;
            }

            if let Ok(UnblockedOrTimedOut::TimedOut) = self
                .state
                .block_or_timeout(state | READERS_WAITING, RECOVERY_INTERVAL)
            {
                self.recover_dead_writer();
            }

            state = self.spin_read();
        }
    }

    #[inline]
    fn try_write(&self) -> bool {
        let locked = self
            .state
            .underlying_atomic()
            .fetch_update(Acquire, Relaxed, |s| {
                is_unlocked(s).then(|| s + WRITE_LOCKED)
            })
            .is_ok();
        if locked {
            self.note_writer();
        }
        locked
    }

    #[inline]
    fn note_writer(&self) {
        self.writer_owner
            .store(crate::fs::ident::thread_token(), Relaxed);
    }

    #[cold]
    fn recover_dead_writer(&self) {
        self.recover_dead_readers();
        let state = self.state.underlying_atomic().load(Relaxed);
        if !is_write_locked(state) {
            return;
        }
        let owner = self.writer_owner.load(Relaxed);
        if owner == 0 || crate::fs::ident::thread_token_alive(owner) {
            return;
        }
        if self
            .writer_owner
            .compare_exchange(owner, 0, Relaxed, Relaxed)
            .is_ok()
        {
            unsafe { self.write_unlock_raw() };
        }
    }

    #[inline]
    fn write(&self) {
        if self
            .state
            .underlying_atomic()
            .compare_exchange_weak(0, WRITE_LOCKED, Acquire, Relaxed)
            .is_err()
        {
            self.write_contended();
        }
        self.note_writer();
    }

    #[inline]
    unsafe fn write_unlock(&self) {
        self.writer_owner.store(0, Relaxed);
        unsafe { self.write_unlock_raw() };
    }

    #[inline]
    unsafe fn write_unlock_raw(&self) {
        let state = self
            .state
            .underlying_atomic()
            .fetch_sub(WRITE_LOCKED, Release)
            - WRITE_LOCKED;

        debug_assert!(is_unlocked(state));

        if has_writers_waiting(state) || has_readers_waiting(state) {
            self.wake_writer_or_readers(state);
        }
    }

    #[cold]
    fn write_contended(&self) {
        let mut state = self.spin_write();

        let mut other_writers_waiting = 0;

        loop {
            if is_unlocked(state) {
                match self.state.underlying_atomic().compare_exchange_weak(
                    state,
                    state | WRITE_LOCKED | other_writers_waiting,
                    Acquire,
                    Relaxed,
                ) {
                    Ok(_) => return,
                    Err(s) => {
                        state = s;
                        continue;
                    }
                }
            }

            if !has_writers_waiting(state)
                && let Err(s) = self.state.underlying_atomic().compare_exchange(
                    state,
                    state | WRITERS_WAITING,
                    Relaxed,
                    Relaxed,
                )
            {
                state = s;
                continue;
            }

            other_writers_waiting = WRITERS_WAITING;

            let seq = self.writer_notify.underlying_atomic().load(Acquire);

            state = self.state.underlying_atomic().load(Relaxed);
            if is_unlocked(state) || !has_writers_waiting(state) {
                continue;
            }

            if let Ok(UnblockedOrTimedOut::TimedOut) =
                self.writer_notify.block_or_timeout(seq, RECOVERY_INTERVAL)
            {
                self.recover_dead_writer();
            }

            state = self.spin_write();
        }
    }

    #[cold]
    fn wake_writer_or_readers(&self, mut state: u32) {
        assert!(is_unlocked(state));

        if state == WRITERS_WAITING {
            match self
                .state
                .underlying_atomic()
                .compare_exchange(state, 0, Relaxed, Relaxed)
            {
                Ok(_) => {
                    self.wake_writer();
                    return;
                }
                Err(s) => {
                    state = s;
                }
            }
        }

        if state == READERS_WAITING + WRITERS_WAITING {
            if self
                .state
                .underlying_atomic()
                .compare_exchange(state, READERS_WAITING, Relaxed, Relaxed)
                .is_err()
            {
                return;
            }
            if self.wake_writer() {
                return;
            }
            state = READERS_WAITING;
        }

        if state == READERS_WAITING
            && self
                .state
                .underlying_atomic()
                .compare_exchange(state, 0, Relaxed, Relaxed)
                .is_ok()
        {
            self.state.wake_all();
        }
    }

    fn wake_writer(&self) -> bool {
        self.writer_notify.underlying_atomic().fetch_add(1, Release);
        self.writer_notify.wake_one()
    }

    #[inline]
    fn spin_until(&self, f: impl Fn(u32) -> bool) -> u32 {
        let mut spin = 100;
        loop {
            let state = self.state.underlying_atomic().load(Relaxed);
            if f(state) || spin == 0 {
                return state;
            }
            core::hint::spin_loop();
            spin -= 1;
        }
    }

    #[inline]
    fn spin_write(&self) -> u32 {
        self.spin_until(|state| is_unlocked(state) || has_writers_waiting(state))
    }

    #[inline]
    fn spin_read(&self) -> u32 {
        self.spin_until(|state| {
            !is_write_locked(state) || has_readers_waiting(state) || has_writers_waiting(state)
        })
    }
}

pub struct RwLock<Platform: RawSyncPrimitivesProvider, T: ?Sized> {
    raw: RawRwLock<Platform>,
    data: UnsafeCell<T>,
}

pub struct RwLockReadGuard<'a, Platform: RawSyncPrimitivesProvider, T> {
    rwlock: &'a RwLock<Platform, T>,
}

pub struct MappedRwLockReadGuard<'a, Platform: RawSyncPrimitivesProvider, T> {
    data: core::ptr::NonNull<T>,
    raw_lock: &'a RawRwLock<Platform>,
}

pub struct RwLockWriteGuard<'a, Platform: RawSyncPrimitivesProvider, T> {
    rwlock: &'a RwLock<Platform, T>,
}

pub struct MappedRwLockWriteGuard<'a, Platform: RawSyncPrimitivesProvider, T> {
    data: core::ptr::NonNull<T>,
    raw_lock: &'a RawRwLock<Platform>,
}

impl<Platform: RawSyncPrimitivesProvider, T> core::ops::Deref for RwLockReadGuard<'_, Platform, T> {
    type Target = T;

    fn deref(&self) -> &T {
        unsafe { &*self.rwlock.data.get() }
    }
}

impl<Platform: RawSyncPrimitivesProvider, T> Drop for RwLockReadGuard<'_, Platform, T> {
    fn drop(&mut self) {
        unsafe {
            self.rwlock.raw.read_unlock();
        }
    }
}

impl<Platform: RawSyncPrimitivesProvider, T> core::ops::Deref
    for RwLockWriteGuard<'_, Platform, T>
{
    type Target = T;

    fn deref(&self) -> &T {
        unsafe { &*self.rwlock.data.get() }
    }
}

impl<Platform: RawSyncPrimitivesProvider, T> core::ops::DerefMut
    for RwLockWriteGuard<'_, Platform, T>
{
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.rwlock.data.get() }
    }
}

impl<Platform: RawSyncPrimitivesProvider, T> Drop for RwLockWriteGuard<'_, Platform, T> {
    fn drop(&mut self) {
        unsafe {
            self.rwlock.raw.write_unlock();
        }
    }
}

impl<Platform: RawSyncPrimitivesProvider, T> core::ops::Deref
    for MappedRwLockReadGuard<'_, Platform, T>
{
    type Target = T;

    fn deref(&self) -> &T {
        unsafe { self.data.as_ref() }
    }
}

impl<Platform: RawSyncPrimitivesProvider, T> Drop for MappedRwLockReadGuard<'_, Platform, T> {
    fn drop(&mut self) {
        unsafe {
            self.raw_lock.read_unlock();
        }
    }
}

impl<Platform: RawSyncPrimitivesProvider, T> core::ops::Deref
    for MappedRwLockWriteGuard<'_, Platform, T>
{
    type Target = T;

    fn deref(&self) -> &T {
        unsafe { self.data.as_ref() }
    }
}

impl<Platform: RawSyncPrimitivesProvider, T> core::ops::DerefMut
    for MappedRwLockWriteGuard<'_, Platform, T>
{
    fn deref_mut(&mut self) -> &mut T {
        unsafe { self.data.as_mut() }
    }
}

impl<Platform: RawSyncPrimitivesProvider, T> Drop for MappedRwLockWriteGuard<'_, Platform, T> {
    fn drop(&mut self) {
        unsafe {
            self.raw_lock.write_unlock();
        }
    }
}

impl<'a, Platform: RawSyncPrimitivesProvider, T> RwLockReadGuard<'a, Platform, T> {
    pub fn map<U, F: FnOnce(&T) -> &U>(orig: Self, f: F) -> MappedRwLockReadGuard<'a, Platform, U> {
        let data_t: *mut T = orig.rwlock.data.get();
        let data_t: *const T = data_t;
        let data_u: &U = f(unsafe { &*data_t });
        let data = core::ptr::NonNull::from(data_u);

        let orig = core::mem::ManuallyDrop::new(orig);
        MappedRwLockReadGuard {
            data,
            raw_lock: &orig.rwlock.raw,
        }
    }
}

impl<'a, Platform: RawSyncPrimitivesProvider, T> RwLockWriteGuard<'a, Platform, T> {
    pub fn map<U, F: FnOnce(&mut T) -> &mut U>(
        orig: Self,
        f: F,
    ) -> MappedRwLockWriteGuard<'a, Platform, U> {
        let data_t: *mut T = orig.rwlock.data.get();
        let data_u: &mut U = f(unsafe { &mut *data_t });
        let data = core::ptr::NonNull::from(data_u);

        let orig = core::mem::ManuallyDrop::new(orig);
        MappedRwLockWriteGuard {
            data,
            raw_lock: &orig.rwlock.raw,
        }
    }
}

impl<Platform: RawSyncPrimitivesProvider, T> RwLock<Platform, T> {
    #[inline]
    pub const fn new(val: T) -> Self {
        Self {
            raw: RawRwLock::new(),
            data: UnsafeCell::new(val),
        }
    }
}

impl<Platform: RawSyncPrimitivesProvider, T> RwLock<Platform, T> {
    #[inline]
    #[track_caller]
    pub fn read(&self) -> RwLockReadGuard<'_, Platform, T> {
        self.raw.read();
        self.raw.note_reader();
        RwLockReadGuard { rwlock: self }
    }

    #[inline]
    #[track_caller]
    pub fn write(&self) -> RwLockWriteGuard<'_, Platform, T> {
        self.raw.write();
        RwLockWriteGuard { rwlock: self }
    }

    #[inline]
    #[track_caller]
    pub fn try_read(&self) -> Option<RwLockReadGuard<'_, Platform, T>> {
        if !self.raw.try_read() {
            return None;
        }
        self.raw.note_reader();
        Some(RwLockReadGuard { rwlock: self })
    }

    #[inline]
    #[track_caller]
    pub fn try_write(&self) -> Option<RwLockWriteGuard<'_, Platform, T>> {
        if !self.raw.try_write() {
            return None;
        }
        Some(RwLockWriteGuard { rwlock: self })
    }

    #[inline]
    pub fn into_inner(self) -> T {
        self.data.into_inner()
    }

    #[inline]
    pub fn get_mut(&mut self) -> &mut T {
        self.data.get_mut()
    }
}

unsafe impl<Platform: RawSyncPrimitivesProvider, T: Send> Send for RwLock<Platform, T> {}
unsafe impl<Platform: RawSyncPrimitivesProvider, T: Send + Sync> Sync for RwLock<Platform, T> {}

#[cfg(test)]
mod tests {
    extern crate std;

    use core::cell::Cell;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    use crate::platform::mock::MockPlatform;

    use super::RwLock;

    const DEAD_THREAD: usize = 999_001;
    static NEXT: AtomicUsize = AtomicUsize::new(1);

    std::thread_local! {
        static ID: Cell<usize> = Cell::new(NEXT.fetch_add(1, Ordering::Relaxed));
    }

    #[test]
    fn write_lock_is_recovered_from_a_dead_holder() {
        crate::fs::ident::set_thread_id_fn(|| ID.with(Cell::get));
        crate::fs::ident::set_thread_alive_fn(|tid| tid != DEAD_THREAD);

        let lock = alloc::sync::Arc::new(RwLock::<MockPlatform, u32>::new(7));
        {
            let lock = lock.clone();
            thread::spawn(move || {
                ID.with(|id| id.set(DEAD_THREAD));
                core::mem::forget(lock.write());
            })
            .join()
            .unwrap();
        }
        let started = std::time::Instant::now();
        *lock.write() += 1;
        assert!(started.elapsed() >= core::time::Duration::from_secs(1));
        assert_eq!(*lock.read(), 8);
    }

    #[test]
    fn read_lock_is_recovered_from_a_dead_holder() {
        crate::fs::ident::set_thread_id_fn(|| ID.with(Cell::get));
        crate::fs::ident::set_thread_alive_fn(|tid| tid != DEAD_THREAD);

        let lock = alloc::sync::Arc::new(RwLock::<MockPlatform, u32>::new(1));
        {
            let lock = lock.clone();
            thread::spawn(move || {
                ID.with(|id| id.set(DEAD_THREAD));
                core::mem::forget(lock.read());
            })
            .join()
            .unwrap();
        }
        *lock.write() += 1;
        assert_eq!(*lock.read(), 2);
    }

    #[test]
    fn write_lock_is_not_recovered_from_a_live_holder() {
        crate::fs::ident::set_thread_id_fn(|| ID.with(Cell::get));
        crate::fs::ident::set_thread_alive_fn(|tid| tid != DEAD_THREAD);

        let lock = alloc::sync::Arc::new(RwLock::<MockPlatform, u32>::new(0));
        let guard = lock.write();
        let waiter = {
            let lock = lock.clone();
            thread::spawn(move || {
                *lock.write() += 1;
            })
        };
        thread::sleep(core::time::Duration::from_millis(2500));
        assert!(
            !waiter.is_finished(),
            "waiter must still be blocked on a live holder"
        );
        drop(guard);
        waiter.join().unwrap();
        assert_eq!(*lock.read(), 1);
    }
}
