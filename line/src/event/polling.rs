use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use alloc::sync::{Arc, Weak};
use thiserror::Error;

use super::{
    Events,
    observer::{Observer, Subject},
};
use crate::{
    event::wait::{WaitContext, WaitError},
    platform::TimeProvider,
    sync::RawSyncPrimitivesProvider,
};

static EXTERNAL_WAKE_EPOCH: AtomicU64 = AtomicU64::new(0);

pub fn bump_external_wake_epoch() {
    EXTERNAL_WAKE_EPOCH.fetch_add(1, Ordering::AcqRel);
}

pub struct Pollee<Platform: RawSyncPrimitivesProvider> {
    subject: Subject<Events, Events, Platform>,
}

#[derive(Error, Debug)]
pub enum TryOpError<E> {
    #[error("operation should be retried")]
    TryAgain,
    #[error("wait error")]
    WaitError(#[source] WaitError),
    #[error(transparent)]
    Other(E),
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> WaitContext<'_, Platform> {
    pub fn wait_on_events<R, E>(
        &self,
        nonblock: bool,
        events: Events,
        register_observer: impl FnOnce(Weak<dyn Observer<Events>>, Events) -> Result<(), E>,
        mut try_op: impl FnMut() -> Result<R, TryOpError<E>>,
    ) -> Result<R, TryOpError<E>>
    where
        Platform: RawSyncPrimitivesProvider + TimeProvider,
    {
        match try_op() {
            Err(TryOpError::TryAgain) if !nonblock => {}
            ret => return ret,
        }
        let observer = Arc::new(PolleeObserver::new(self.waker().clone()));
        register_observer(
            Arc::downgrade(&observer) as _,
            events | Events::ALWAYS_POLLED,
        )
        .map_err(TryOpError::Other)?;
        loop {
            let seen_epoch = EXTERNAL_WAKE_EPOCH.load(Ordering::Acquire);
            match try_op() {
                Err(TryOpError::TryAgain) => {}
                ret => return ret,
            }
            match self.wait_until(|| {
                observer.is_ready() || EXTERNAL_WAKE_EPOCH.load(Ordering::Acquire) != seen_epoch
            }) {
                Ok(()) => {}
                Err(err) => return Err(TryOpError::WaitError(err)),
            }
            observer.reset();
        }
    }
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> Default for Pollee<Platform> {
    fn default() -> Self {
        Self::new()
    }
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> Pollee<Platform> {
    pub fn new() -> Self {
        Self {
            subject: Subject::new(),
        }
    }

    pub fn wait<R, E>(
        &self,
        cx: &WaitContext<'_, Platform>,
        nonblock: bool,
        events: Events,
        try_op: impl FnMut() -> Result<R, TryOpError<E>>,
    ) -> Result<R, TryOpError<E>> {
        cx.wait_on_events(
            nonblock,
            events,
            |observer, filter| {
                self.register_observer(observer, filter);
                Ok(())
            },
            try_op,
        )
    }

    pub fn register_observer(&self, observer: Weak<dyn Observer<Events>>, filter: Events) {
        self.subject
            .register_observer(observer, filter | Events::ALWAYS_POLLED);
    }

    pub fn unregister_observer(&self, observer: Weak<dyn Observer<Events>>) {
        self.subject.unregister_observer(observer);
    }

    pub fn has_observers(&self) -> bool {
        self.subject.has_observers()
    }

    pub fn notify_observers(&self, events: Events) {
        self.subject.notify_observers(events);
    }
}

struct PolleeObserver<Platform: RawSyncPrimitivesProvider> {
    ready: AtomicBool,
    waker: super::wait::Waker<Platform>,
}

impl<Platform: RawSyncPrimitivesProvider> PolleeObserver<Platform> {
    fn new(waker: super::wait::Waker<Platform>) -> Self {
        Self {
            ready: AtomicBool::new(false),
            waker,
        }
    }

    fn reset(&self) {
        self.ready
            .store(false, core::sync::atomic::Ordering::SeqCst);
    }

    fn is_ready(&self) -> bool {
        self.ready.load(core::sync::atomic::Ordering::SeqCst)
    }
}

impl<Platform: RawSyncPrimitivesProvider> Observer<Events> for PolleeObserver<Platform> {
    fn on_events(&self, _events: &Events) {
        self.ready
            .store(true, core::sync::atomic::Ordering::Release);
        self.waker.wake();
    }
}
