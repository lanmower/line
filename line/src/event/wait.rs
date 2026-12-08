use alloc::sync::Arc;
use core::{marker::PhantomData, sync::atomic::Ordering};

use crate::{
    platform::{
        ImmediatelyWokenUp, Instant as _, RawMutex, ThreadProvider, TimeProvider,
        UnblockedOrTimedOut,
    },
    sync::RawSyncPrimitivesProvider,
};
use thiserror::Error;

pub struct WaitState<Platform: RawSyncPrimitivesProvider> {
    waker: Waker<Platform>,
    _phantom: PhantomData<core::cell::Cell<()>>,
}

struct WaitStateInner<Platform: RawSyncPrimitivesProvider> {
    platform: &'static Platform,
    condvar: Platform::RawMutex,
}

pub struct Waker<Platform: RawSyncPrimitivesProvider>(Arc<WaitStateInner<Platform>>);

impl<Platform: RawSyncPrimitivesProvider> Clone for Waker<Platform> {
    fn clone(&self) -> Self {
        Waker(self.0.clone())
    }
}

impl<Platform: RawSyncPrimitivesProvider> Waker<Platform> {
    pub fn wake(&self) {
        self.0.wake();
    }
}

impl<Platform: RawSyncPrimitivesProvider> WaitState<Platform> {
    pub fn new(platform: &'static Platform) -> Self {
        Self {
            waker: Waker(Arc::new(WaitStateInner {
                platform,
                condvar: <Platform::RawMutex as RawMutex>::INIT,
            })),
            _phantom: PhantomData,
        }
    }

    pub fn context(&self) -> WaitContext<'_, Platform>
    where
        Platform: TimeProvider,
    {
        WaitContext::new(&self.waker)
    }

    pub fn thread_handle(&self) -> ThreadHandle<Platform>
    where
        Platform: ThreadProvider,
    {
        let current_thread = self.waker.0.platform.current_thread();
        ThreadHandle {
            waker: self.waker.clone(),
            thread: current_thread,
        }
    }

    #[must_use]
    pub fn prepare_to_run_guest(&self, f: impl FnOnce() -> bool) -> bool {
        assert_eq!(
            self.waker.0.state_for_assert(),
            ThreadState::RUNNING_IN_HOST
        );
        self.waker
            .0
            .set_state(ThreadState::RUNNING_IN_GUEST, Ordering::SeqCst);
        core::sync::atomic::fence(Ordering::SeqCst);
        let ready_to_run_guest = f();
        if !ready_to_run_guest {
            self.waker
                .0
                .set_state(ThreadState::RUNNING_IN_HOST, Ordering::Relaxed);
        }
        ready_to_run_guest
    }

    pub fn finish_running_guest(&self) {
        let state = self.waker.0.state_for_assert();
        assert!(
            state == ThreadState::RUNNING_IN_GUEST || state == ThreadState::INTERRUPTED_GUEST,
            "{state:?}"
        );
        self.waker
            .0
            .set_state(ThreadState::RUNNING_IN_HOST, Ordering::Relaxed);
    }
}

impl<Platform: RawSyncPrimitivesProvider> WaitStateInner<Platform> {
    fn wake(&self) {
        core::sync::atomic::fence(Ordering::SeqCst);
        let condvar = &self.condvar;
        let v = condvar.underlying_atomic().fetch_update(
            Ordering::Release,
            Ordering::Relaxed,
            |state| match ThreadState(state) {
                ThreadState::RUNNING_IN_HOST
                | ThreadState::WOKEN
                | ThreadState::INTERRUPTED_GUEST
                | ThreadState::RUNNING_IN_GUEST => None,
                ThreadState::WAITING => Some(ThreadState::WOKEN.0),
                state => unreachable!("{state:?}"),
            },
        );
        match v.map(ThreadState) {
            Ok(ThreadState::WAITING) => {
                condvar.wake_one();
            }
            Ok(state) => unreachable!("{state:?}"),
            Err(_) => {
                core::sync::atomic::fence(Ordering::Release);
            }
        }
    }

    fn state_for_assert(&self) -> ThreadState {
        ThreadState(self.condvar.underlying_atomic().load(Ordering::Relaxed))
    }

    fn set_state(&self, new_state: ThreadState, ordering: Ordering) {
        self.condvar
            .underlying_atomic()
            .store(new_state.0, ordering);
    }
}

pub struct ThreadHandle<Platform: RawSyncPrimitivesProvider + ThreadProvider> {
    waker: Waker<Platform>,
    thread: Platform::ThreadHandle,
}

impl<Platform: RawSyncPrimitivesProvider + ThreadProvider> ThreadHandle<Platform> {
    pub fn wake_if_waiting(&self) {
        self.waker.wake();
    }

    pub fn interrupt(&self) {
        core::sync::atomic::fence(Ordering::SeqCst);
        let condvar = &self.waker.0.condvar;
        let v = condvar.underlying_atomic().fetch_update(
            Ordering::Release,
            Ordering::Relaxed,
            |state| match ThreadState(state) {
                ThreadState::RUNNING_IN_HOST
                | ThreadState::WOKEN
                | ThreadState::INTERRUPTED_GUEST => None,
                ThreadState::WAITING => Some(ThreadState::WOKEN.0),
                ThreadState::RUNNING_IN_GUEST => Some(ThreadState::INTERRUPTED_GUEST.0),
                state => unreachable!("{state:?}"),
            },
        );
        match v.map(ThreadState) {
            Ok(ThreadState::WAITING) => {
                condvar.wake_one();
            }
            Ok(ThreadState::RUNNING_IN_GUEST) => {
                self.waker.0.platform.interrupt_thread(&self.thread);
            }
            Ok(state) => unreachable!("{state:?}"),
            Err(_) => {
                core::sync::atomic::fence(Ordering::Release);
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ThreadState(u32);

impl ThreadState {
    const RUNNING_IN_HOST: Self = Self(0);
    const WAITING: Self = Self(1);
    const WOKEN: Self = Self(2);
    const RUNNING_IN_GUEST: Self = Self(3);
    const INTERRUPTED_GUEST: Self = Self(4);
}

impl core::fmt::Debug for ThreadState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let v = match *self {
            Self::RUNNING_IN_HOST => "RUNNING_IN_HOST",
            Self::WAITING => "WAITING",
            Self::WOKEN => "WOKEN",
            Self::RUNNING_IN_GUEST => "RUNNING_IN_GUEST",
            Self::INTERRUPTED_GUEST => "INTERRUPTED_GUEST",
            Self(v) => return write!(f, "UNKNOWN({v})"),
        };
        f.write_str(v)
    }
}

pub struct WaitContext<'a, Platform: RawSyncPrimitivesProvider + TimeProvider> {
    waker: &'a Waker<Platform>,
    deadline: Option<Platform::Instant>,
    check_interrupt: &'a dyn CheckForInterrupt,
    _phantom: PhantomData<*mut ()>,
}

pub trait CheckForInterrupt {
    fn check_for_interrupt(&self) -> bool;
}

struct NeverInterrupt;

impl CheckForInterrupt for NeverInterrupt {
    fn check_for_interrupt(&self) -> bool {
        false
    }
}

impl<'a, Platform: RawSyncPrimitivesProvider + TimeProvider> WaitContext<'a, Platform> {
    fn new(waker: &'a Waker<Platform>) -> WaitContext<'a, Platform> {
        WaitContext {
            waker,
            deadline: None,
            check_interrupt: &NeverInterrupt,
            _phantom: PhantomData,
        }
    }

    #[must_use]
    pub fn with_check_for_interrupt(&self, f: &'a dyn CheckForInterrupt) -> Self {
        Self {
            check_interrupt: f,
            ..*self
        }
    }

    #[must_use]
    pub fn with_timeout(&self, timeout: impl Into<Option<core::time::Duration>>) -> Self {
        if let Some(deadline) = timeout
            .into()
            .and_then(|timeout| self.waker.0.platform.now().checked_add(timeout))
        {
            self.with_deadline(deadline)
        } else {
            Self { ..*self }
        }
    }

    #[must_use]
    pub fn with_deadline(&self, deadline: impl Into<Option<Platform::Instant>>) -> Self {
        let mut this = Self { ..*self };
        if let Some(deadline) = deadline.into()
            && self.deadline.is_none_or(|d| deadline < d)
        {
            this.deadline = Some(deadline);
        }
        this
    }

    pub fn deadline(&self) -> Option<Platform::Instant> {
        self.deadline
    }

    pub fn remaining_timeout(&self) -> Option<core::time::Duration> {
        self.deadline.and_then(|deadline| {
            let now = self.waker.0.platform.now();
            deadline.checked_duration_since(&now)
        })
    }

    fn start_wait(&self) {
        self.waker.0.platform.update_waker(Some(self.waker.clone()));
        self.waker
            .0
            .set_state(ThreadState::WAITING, Ordering::SeqCst);
        core::sync::atomic::fence(Ordering::SeqCst);
    }

    fn end_wait(&self) {
        self.waker
            .0
            .set_state(ThreadState::RUNNING_IN_HOST, Ordering::Relaxed);
        self.waker.0.platform.update_waker(None);
    }

    fn commit_wait(&self) -> Result<(), WaitError> {
        let timeout = if self.deadline.is_some() {
            Some(self.remaining_timeout().ok_or(WaitError::TimedOut)?)
        } else {
            None
        };
        if self.check_interrupt.check_for_interrupt() {
            return Err(WaitError::Interrupted);
        }

        if let Some(timeout) = timeout {
            let r = self
                .waker
                .0
                .condvar
                .block_or_timeout(ThreadState::WAITING.0, timeout);
            match r {
                Ok(UnblockedOrTimedOut::Unblocked) | Err(ImmediatelyWokenUp) => Ok(()),
                Ok(UnblockedOrTimedOut::TimedOut) => Err(WaitError::TimedOut),
            }
        } else {
            let _ = self.waker.0.condvar.block(ThreadState::WAITING.0);
            Ok(())
        }
    }

    pub fn sleep(&self) -> WaitError {
        self.wait_until(|| false).unwrap_err()
    }

    pub fn wait_until(&self, mut ready: impl FnMut() -> bool) -> Result<(), WaitError> {
        assert_eq!(
            self.waker.0.state_for_assert(),
            ThreadState::RUNNING_IN_HOST
        );
        let _end_wait = crate::utils::defer(|| self.end_wait());
        loop {
            self.start_wait();
            if ready() {
                break Ok(());
            }
            match self.commit_wait() {
                Ok(()) => {}
                Err(e) => break Err(e),
            }
        }
    }

    pub fn waker(&self) -> &Waker<Platform> {
        self.waker
    }
}

#[derive(Debug, Error)]
pub enum WaitError {
    #[error("wait was interrupted")]
    Interrupted,
    #[error("wait timed out")]
    TimedOut,
}
