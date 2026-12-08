use core::sync::atomic::{AtomicU32, Ordering};
use std::io;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_TIMEOUT, GetLastError, HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, INFINITE, SetEvent, WaitForSingleObject,
};

const FREE: u32 = 0;
const LOCKED: u32 = 1;
const CONTENDED: u32 = 2;

const SPIN_LIMIT: u32 = 200;

#[repr(C)]
#[derive(Debug)]
pub struct CrossProcessMutex {
    state: AtomicU32,
}

unsafe impl Send for CrossProcessMutex {}
unsafe impl Sync for CrossProcessMutex {}

impl Default for CrossProcessMutex {
    fn default() -> Self {
        Self::new()
    }
}

impl CrossProcessMutex {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU32::new(FREE),
        }
    }

    #[must_use]
    pub fn raw_state(&self) -> &AtomicU32 {
        &self.state
    }

    pub fn try_lock(&self) -> bool {
        self.state
            .compare_exchange(FREE, LOCKED, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    }

    pub fn lock(&self, event: &CrossProcessEvent) -> io::Result<CrossProcessMutexGuard<'_>> {
        if self.try_lock() {
            return Ok(CrossProcessMutexGuard { mutex: self });
        }
        self.lock_slow(event)?;
        Ok(CrossProcessMutexGuard { mutex: self })
    }

    #[cold]
    fn lock_slow(&self, event: &CrossProcessEvent) -> io::Result<()> {
        for _ in 0..SPIN_LIMIT {
            core::hint::spin_loop();
            if self.try_lock() {
                return Ok(());
            }
        }

        loop {
            if self.state.swap(CONTENDED, Ordering::AcqRel) == FREE {
                return Ok(());
            }
            event.wait()?;
        }
    }

    pub fn unlock(&self, event: &CrossProcessEvent) -> io::Result<()> {
        match self.state.swap(FREE, Ordering::Release) {
            CONTENDED => event.signal(),
            LOCKED => Ok(()),
            FREE => panic!("CrossProcessMutex::unlock called on an unlocked mutex"),
            other => panic!("CrossProcessMutex state word corrupted: {other}"),
        }
    }
}

#[derive(Debug)]
#[must_use = "the lock is released as soon as the guard is dropped"]
pub struct CrossProcessMutexGuard<'a> {
    mutex: &'a CrossProcessMutex,
}

impl CrossProcessMutexGuard<'_> {
    pub fn unlock(self, event: &CrossProcessEvent) -> io::Result<()> {
        let mutex = self.mutex;
        core::mem::forget(self);
        mutex.unlock(event)
    }
}

impl Drop for CrossProcessMutexGuard<'_> {
    fn drop(&mut self) {
        let prev = self.mutex.state.swap(FREE, Ordering::Release);
        assert_ne!(
            prev, CONTENDED,
            "CrossProcessMutexGuard dropped while a waiter was blocked; \
             use `guard.unlock(&event)` so the waiter can be woken"
        );
    }
}

#[derive(Debug)]
pub struct CrossProcessEvent {
    handle: HANDLE,
}

unsafe impl Send for CrossProcessEvent {}
unsafe impl Sync for CrossProcessEvent {}

impl CrossProcessEvent {
    pub fn open(name: &str) -> io::Result<Self> {
        let wide: Vec<u16> = name.encode_utf16().chain(core::iter::once(0)).collect();

        let handle = unsafe { CreateEventW(core::ptr::null(), 0, 0, wide.as_ptr()) };

        if handle.is_null() {
            return Err(io::Error::from_raw_os_error(
                i32::try_from(unsafe { GetLastError() }).unwrap_or(-1),
            ));
        }

        Ok(Self { handle })
    }

    pub fn wait(&self) -> io::Result<()> {
        let rc = unsafe { WaitForSingleObject(self.handle, INFINITE) };
        match rc {
            WAIT_OBJECT_0 => Ok(()),
            WAIT_FAILED => Err(io::Error::from_raw_os_error(
                i32::try_from(unsafe { GetLastError() }).unwrap_or(-1),
            )),
            other => Err(io::Error::other(format!(
                "WaitForSingleObject on cross-process event returned unexpected {other:#x}"
            ))),
        }
    }

    pub fn wait_timeout(&self, timeout_ms: u32) -> io::Result<bool> {
        let rc = unsafe { WaitForSingleObject(self.handle, timeout_ms) };
        match rc {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            WAIT_FAILED => {
                let err = unsafe { GetLastError() };
                if err == ERROR_TIMEOUT {
                    return Ok(false);
                }
                Err(io::Error::from_raw_os_error(
                    i32::try_from(err).unwrap_or(-1),
                ))
            }
            other => Err(io::Error::other(format!(
                "WaitForSingleObject on cross-process event returned unexpected {other:#x}"
            ))),
        }
    }

    pub fn signal(&self) -> io::Result<()> {
        if unsafe { SetEvent(self.handle) } == 0 {
            return Err(io::Error::from_raw_os_error(
                i32::try_from(unsafe { GetLastError() }).unwrap_or(-1),
            ));
        }
        Ok(())
    }
}

impl Drop for CrossProcessEvent {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.handle);
        }
    }
}
