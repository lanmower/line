#![expect(unused, reason = "currently unimplemented")]

use crate::platform::RawMutexProvider;

pub struct Condvar<Platform: RawMutexProvider> {
    futex: Platform::RawMutex,
}

impl<Platform: RawMutexProvider> Condvar<Platform> {
    #[inline]
    pub(super) const fn new() -> Self {
        Self {
            futex: <Platform::RawMutex as crate::platform::RawMutex>::INIT,
        }
    }
}
