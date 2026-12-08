use core::cell::UnsafeCell;
use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};

use crate::platform::RawMutex as _;

use super::RawSyncPrimitivesProvider;

struct SpinEnabledRawMutex<Platform: RawSyncPrimitivesProvider> {
    raw: Platform::RawMutex,
}

impl<Platform: RawSyncPrimitivesProvider> SpinEnabledRawMutex<Platform> {
    #[inline]
    const fn new(raw: Platform::RawMutex) -> Self {
        Self { raw }
    }

    #[inline]
    #[must_use]
    fn try_lock(&self) -> bool {
        let acquired = self
            .raw
            .underlying_atomic()
            .compare_exchange(0, 1, Acquire, Relaxed)
            .is_ok();
        if acquired {
            self.raw.note_locked();
        }
        acquired
    }

    #[inline]
    fn lock(&self) {
        if self.try_lock() {
        } else {
            self.lock_contended();
        }
    }

    #[cold]
    fn lock_contended(&self) {
        let mut state = self.spin();

        if state == 0 {
            match self
                .raw
                .underlying_atomic()
                .compare_exchange(0, 1, Acquire, Relaxed)
            {
                Ok(_) => {
                    self.raw.note_locked();
                    return;
                }
                Err(s) => state = s,
            }
        }

        loop {
            if state != 2 && self.raw.underlying_atomic().swap(2, Acquire) == 0 {
                self.raw.note_locked();
                return;
            }

            let _ = self.raw.block(2);

            state = self.spin();
        }
    }

    fn spin(&self) -> u32 {
        let mut spin = 100;
        loop {
            let state = self.raw.underlying_atomic().load(Relaxed);

            if state != 1 || spin == 0 {
                return state;
            }

            core::hint::spin_loop();
            spin -= 1;
        }
    }

    #[inline]
    unsafe fn unlock(&self) {
        self.raw.note_unlocked();
        if self.raw.underlying_atomic().swap(0, Release) == 2 {
            self.raw.wake_one();
        }
    }
}

pub struct MutexGuard<'a, Platform: RawSyncPrimitivesProvider, T: ?Sized + 'a> {
    mutex: &'a Mutex<Platform, T>,
}

impl<Platform: RawSyncPrimitivesProvider, T: ?Sized> core::ops::Deref
    for MutexGuard<'_, Platform, T>
{
    type Target = T;

    fn deref(&self) -> &T {
        unsafe { &*self.mutex.data.get() }
    }
}

impl<Platform: RawSyncPrimitivesProvider, T: ?Sized> core::ops::DerefMut
    for MutexGuard<'_, Platform, T>
{
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.mutex.data.get() }
    }
}

impl<Platform: RawSyncPrimitivesProvider, T: ?Sized> Drop for MutexGuard<'_, Platform, T> {
    fn drop(&mut self) {
        unsafe {
            self.mutex.raw.unlock();
        }
    }
}

pub struct Mutex<Platform: RawSyncPrimitivesProvider, T: ?Sized> {
    raw: SpinEnabledRawMutex<Platform>,
    data: UnsafeCell<T>,
}

impl<Platform: RawSyncPrimitivesProvider, T> Mutex<Platform, T> {
    #[inline]
    pub const fn new(val: T) -> Self {
        Self {
            raw: SpinEnabledRawMutex::new(
                <Platform as crate::platform::RawMutexProvider>::RawMutex::INIT,
            ),
            data: UnsafeCell::new(val),
        }
    }
}

unsafe impl<Platform: RawSyncPrimitivesProvider, T: Send> Send for Mutex<Platform, T> {}
unsafe impl<Platform: RawSyncPrimitivesProvider, T: Send> Sync for Mutex<Platform, T> {}

impl<Platform: RawSyncPrimitivesProvider, T> Mutex<Platform, T> {
    #[inline]
    pub fn lock(&self) -> MutexGuard<'_, Platform, T> {
        self.raw.lock();

        MutexGuard { mutex: self }
    }

    #[inline]
    pub fn lock_recovering_poison(&self) -> (MutexGuard<'_, Platform, T>, bool) {
        let guard = self.lock();
        let recovered = self.raw.raw.take_poison();
        (guard, recovered)
    }

    pub fn get_mut(&mut self) -> &mut T {
        unsafe { &mut *self.data.get() }
    }
}
