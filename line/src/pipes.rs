use core::{
    num::NonZeroUsize,
    sync::atomic::{
        AtomicBool, AtomicU32,
        Ordering::{self, Relaxed},
    },
};

use alloc::sync::{Arc, Weak};
use ringbuf::{
    HeapCons, HeapProd, HeapRb,
    traits::{Consumer as _, Observer as _, Producer as _, Split as _},
};
use thiserror::Error;

use crate::{
    Line,
    event::{
        Events, IOPollable,
        observer::Observer,
        polling::{Pollee, TryOpError},
        wait::{WaitContext, WaitError},
    },
    fs::OFlags,
    platform::TimeProvider,
    sync::{Mutex, RawSyncPrimitivesProvider},
};

pub struct Pipes<Platform: RawSyncPrimitivesProvider + TimeProvider> {
    _platform: core::marker::PhantomData<fn() -> Platform>,
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> Default for Pipes<Platform> {
    fn default() -> Self {
        Self::new()
    }
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> Pipes<Platform> {
    #[must_use]
    pub fn new() -> Self {
        Self {
            _platform: core::marker::PhantomData,
        }
    }

    pub fn create_pipe(
        &self,
        line: &Line<Platform>,
        capacity: usize,
        flags: Flags,
        atomic_slice_guarantee_size: Option<NonZeroUsize>,
    ) -> (PipeFd<Platform>, PipeFd<Platform>) {
        let (sender, receiver) =
            new_pipe::<Platform, u8>(capacity, OFlags::from(flags), atomic_slice_guarantee_size);
        let sender = PipeEnd::Sender(sender);
        let receiver = PipeEnd::Receiver(receiver);
        let mut dt = line.descriptor_table_mut();
        let sender = dt.insert(sender);
        let receiver = dt.insert(receiver);
        (sender, receiver)
    }

    pub fn close(
        &self,
        line: &Line<Platform>,
        fd: &PipeFd<Platform>,
    ) -> Result<(), errors::CloseError> {
        let removed = line.descriptor_table_mut().remove(fd);
        line_util_log::debug!(unique:% = removed.is_some(); "pipes: closed a pipe end");
        Ok(())
    }

    pub fn read(
        &self,
        line: &Line<Platform>,
        cx: &WaitContext<'_, Platform>,
        fd: &PipeFd<Platform>,
        buf: &mut [u8],
    ) -> Result<usize, errors::ReadError> {
        let dt = line.descriptor_table();
        let p = match &dt.get_entry(fd).ok_or(errors::ReadError::ClosedFd)?.entry {
            PipeEnd::Receiver(p) => Arc::clone(p),
            PipeEnd::Sender(_) => return Err(errors::ReadError::NotForReading),
        };
        drop(dt);
        p.read(cx, buf).map_err(From::from)
    }

    pub fn write(
        &self,
        line: &Line<Platform>,
        cx: &WaitContext<'_, Platform>,
        fd: &PipeFd<Platform>,
        buf: &[u8],
    ) -> Result<usize, errors::WriteError> {
        let dt = line.descriptor_table();
        let p = match &dt.get_entry(fd).ok_or(errors::WriteError::ClosedFd)?.entry {
            PipeEnd::Sender(p) => Arc::clone(p),
            PipeEnd::Receiver(_) => return Err(errors::WriteError::NotForWriting),
        };
        drop(dt);
        p.write(cx, buf).map_err(From::from)
    }

    pub fn detach_end(
        &self,
        line: &Line<Platform>,
        fd: &PipeFd<Platform>,
    ) -> Result<DetachedPipeEnd<Platform>, errors::ClosedError> {
        let dt = line.descriptor_table();
        let end = match &dt.get_entry(fd).ok_or(errors::ClosedError::ClosedFd)?.entry {
            PipeEnd::Receiver(p) => PipeEnd::Receiver(Arc::clone(p)),
            PipeEnd::Sender(p) => PipeEnd::Sender(Arc::clone(p)),
        };
        Ok(DetachedPipeEnd { end })
    }

    pub fn readable_bytes(
        &self,
        line: &Line<Platform>,
        fd: &PipeFd<Platform>,
    ) -> Result<usize, errors::ClosedError> {
        let dt = line.descriptor_table();
        match &dt.get_entry(fd).ok_or(errors::ClosedError::ClosedFd)?.entry {
            PipeEnd::Receiver(p) => Ok(p.endpoint.rb.lock().occupied_len()),
            PipeEnd::Sender(_) => Ok(0),
        }
    }

    pub fn half_pipe_type(
        &self,
        line: &Line<Platform>,
        fd: &PipeFd<Platform>,
    ) -> Result<HalfPipeType, errors::ClosedError> {
        let dt = line.descriptor_table();
        match dt.get_entry(fd).ok_or(errors::ClosedError::ClosedFd)?.entry {
            PipeEnd::Sender(_) => Ok(HalfPipeType::SenderHalf),
            PipeEnd::Receiver(_) => Ok(HalfPipeType::ReceiverHalf),
        }
    }

    pub fn get_flags(
        &self,
        line: &Line<Platform>,
        fd: &PipeFd<Platform>,
    ) -> Result<Flags, errors::ClosedError> {
        let dt = line.descriptor_table();
        let oflags = match &dt.get_entry(fd).ok_or(errors::ClosedError::ClosedFd)?.entry {
            PipeEnd::Receiver(p) => p.get_status(),
            PipeEnd::Sender(p) => p.get_status(),
        };
        Ok(Flags::from_oflags_truncate(oflags))
    }

    pub fn update_flags(
        &self,
        line: &Line<Platform>,
        fd: &PipeFd<Platform>,
        mask: Flags,
        on: bool,
    ) -> Result<(), errors::ClosedError> {
        let dt = line.descriptor_table();
        match &dt.get_entry(fd).ok_or(errors::ClosedError::ClosedFd)?.entry {
            PipeEnd::Receiver(p) => p.set_status(OFlags::from(mask), on),
            PipeEnd::Sender(p) => p.set_status(OFlags::from(mask), on),
        }
        Ok(())
    }

    pub fn with_iopollable<R>(
        &self,
        line: &Line<Platform>,
        fd: &PipeFd<Platform>,
        f: impl FnOnce(&dyn IOPollable) -> R,
    ) -> Result<R, errors::ClosedError> {
        let dt = line.descriptor_table();
        match &dt.get_entry(fd).ok_or(errors::ClosedError::ClosedFd)?.entry {
            PipeEnd::Receiver(p) => Ok(f(p)),
            PipeEnd::Sender(p) => Ok(f(p)),
        }
    }
}

pub struct DetachedPipeEnd<Platform: RawSyncPrimitivesProvider + TimeProvider> {
    end: PipeEnd<Platform>,
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> DetachedPipeEnd<Platform> {
    #[must_use]
    pub fn strong_count(&self) -> usize {
        match &self.end {
            PipeEnd::Receiver(p) => Arc::strong_count(p),
            PipeEnd::Sender(p) => Arc::strong_count(p),
        }
    }

    #[must_use]
    pub fn identity(&self) -> usize {
        match &self.end {
            PipeEnd::Receiver(p) => Arc::as_ptr(p).cast::<()>() as usize,
            PipeEnd::Sender(p) => Arc::as_ptr(p).cast::<()>() as usize,
        }
    }

    #[must_use]
    pub fn at_eof(&self) -> bool {
        match &self.end {
            PipeEnd::Receiver(p) => p.is_peer_shutdown() && p.endpoint.rb.lock().is_empty(),
            PipeEnd::Sender(_) => false,
        }
    }

    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        match &self.end {
            PipeEnd::Receiver(p) => p.endpoint.rb.lock().occupied_len(),
            PipeEnd::Sender(_) => 0,
        }
    }

    #[must_use]
    pub fn peer_shutdown(&self) -> bool {
        match &self.end {
            PipeEnd::Receiver(p) => p.is_peer_shutdown(),
            PipeEnd::Sender(_) => false,
        }
    }

    #[must_use]
    pub fn peek(&self, buf: &mut [u8]) -> usize {
        match &self.end {
            PipeEnd::Receiver(p) => p.peek(buf),
            PipeEnd::Sender(_) => 0,
        }
    }

    #[must_use]
    pub fn half_pipe_type(&self) -> HalfPipeType {
        match &self.end {
            PipeEnd::Sender(_) => HalfPipeType::SenderHalf,
            PipeEnd::Receiver(_) => HalfPipeType::ReceiverHalf,
        }
    }

    pub fn read(
        &self,
        cx: &WaitContext<'_, Platform>,
        buf: &mut [u8],
    ) -> Result<usize, errors::ReadError> {
        match &self.end {
            PipeEnd::Receiver(p) => p.read(cx, buf).map_err(From::from),
            PipeEnd::Sender(_) => Err(errors::ReadError::NotForReading),
        }
    }

    pub fn write(
        &self,
        cx: &WaitContext<'_, Platform>,
        buf: &[u8],
    ) -> Result<usize, errors::WriteError> {
        match &self.end {
            PipeEnd::Sender(p) => p.write(cx, buf).map_err(From::from),
            PipeEnd::Receiver(_) => Err(errors::WriteError::NotForWriting),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HalfPipeType {
    SenderHalf,
    ReceiverHalf,
}

enum PipeEnd<Platform: RawSyncPrimitivesProvider + TimeProvider> {
    Receiver(Arc<ReadEnd<Platform, u8>>),
    Sender(Arc<WriteEnd<Platform, u8>>),
}

bitflags::bitflags! {
    #[repr(transparent)]
    #[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
    pub struct Flags: u32 {
        const NON_BLOCKING = 0x1;
    }
}

impl Flags {
    fn from_oflags_truncate(oflags: OFlags) -> Self {
        let mut flags = Flags::empty();
        flags.set(Flags::NON_BLOCKING, oflags.contains(OFlags::NONBLOCK));
        flags
    }
}
impl From<Flags> for OFlags {
    fn from(flags: Flags) -> Self {
        let mut oflags = OFlags::empty();
        oflags.set(OFlags::NONBLOCK, flags.contains(Flags::NON_BLOCKING));
        oflags
    }
}

pub mod errors {
    use crate::event::wait::WaitError;

    #[expect(
        unused_imports,
        reason = "used for doc string links to work out, but not for code"
    )]
    use super::Pipes;

    use thiserror::Error;

    #[non_exhaustive]
    #[derive(Error, Debug)]
    pub enum CloseError {}

    #[non_exhaustive]
    #[derive(Error, Debug)]
    pub enum ReadError {
        #[error("not an open file descriptor")]
        ClosedFd,
        #[error("not open for reading")]
        NotForReading,
        #[error("read would block")]
        WouldBlock,
        #[error("wait error")]
        WaitError(WaitError),
    }

    #[non_exhaustive]
    #[derive(Error, Debug)]
    pub enum WriteError {
        #[error("not an open file descriptor")]
        ClosedFd,
        #[error("the reading end of this pipe is closed")]
        ReadEndClosed,
        #[error("not open for writing")]
        NotForWriting,
        #[error("write would block")]
        WouldBlock,
        #[error("wait error")]
        WaitError(WaitError),
    }

    #[derive(Error, Debug)]
    pub enum ClosedError {
        #[error("not an open file descriptor")]
        ClosedFd,
    }
}

struct EndPointer<Platform: RawSyncPrimitivesProvider + TimeProvider, T> {
    rb: Mutex<Platform, T>,
    pollee: Pollee<Platform>,
    is_shutdown: AtomicBool,
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider, T> EndPointer<Platform, T> {
    fn new(rb: T) -> Self {
        Self {
            rb: Mutex::new(rb),
            pollee: Pollee::new(),
            is_shutdown: AtomicBool::new(false),
        }
    }

    fn is_shutdown(&self) -> bool {
        self.is_shutdown.load(Ordering::Acquire)
    }

    fn shutdown(&self) {
        self.is_shutdown.store(true, Ordering::Release);
    }
}

macro_rules! common_functions_for_channel {
    () => {
        fn get_status(&self) -> OFlags {
            OFlags::from_bits(self.status.load(Relaxed)).unwrap() & OFlags::STATUS_FLAGS_MASK
        }

        fn set_status(&self, mask: OFlags, on: bool) {
            if on {
                self.status.fetch_or(mask.bits(), Relaxed);
            } else {
                self.status.fetch_and(mask.complement().bits(), Relaxed);
            }
        }

        fn is_shutdown(&self) -> bool {
            self.endpoint.is_shutdown()
        }

        fn shutdown(&self) {
            self.endpoint.shutdown();
        }

        fn is_peer_shutdown(&self) -> bool {
            if let Some(peer) = self.peer.upgrade() {
                peer.endpoint.is_shutdown()
            } else {
                true
            }
        }
    };
}

struct WriteEnd<Platform: RawSyncPrimitivesProvider + TimeProvider, T> {
    endpoint: EndPointer<Platform, HeapProd<T>>,
    peer: Weak<ReadEnd<Platform, T>>,
    status: AtomicU32,
    atomic_slice_guarantee_size: usize,
}

#[derive(Error, Debug)]
#[non_exhaustive]
enum PipeError {
    #[error("this end has been shut down")]
    ThisEndShutdown,
    #[error("peer has been shut down")]
    PeerShutdown,
    #[error("this operation would block")]
    WouldBlock,
    #[error("wait error")]
    WaitError(WaitError),
}

impl From<PipeError> for errors::ReadError {
    fn from(err: PipeError) -> Self {
        match err {
            PipeError::ThisEndShutdown => errors::ReadError::ClosedFd,
            PipeError::PeerShutdown => {
                unreachable!("unreachable for now; see documentation of `read`")
            }
            PipeError::WouldBlock => errors::ReadError::WouldBlock,
            PipeError::WaitError(e) => errors::ReadError::WaitError(e),
        }
    }
}
impl From<PipeError> for errors::WriteError {
    fn from(err: PipeError) -> Self {
        match err {
            PipeError::ThisEndShutdown => errors::WriteError::ClosedFd,
            PipeError::PeerShutdown => errors::WriteError::ReadEndClosed,
            PipeError::WouldBlock => errors::WriteError::WouldBlock,
            PipeError::WaitError(e) => errors::WriteError::WaitError(e),
        }
    }
}

impl From<TryOpError<PipeError>> for PipeError {
    fn from(err: TryOpError<PipeError>) -> Self {
        match err {
            TryOpError::TryAgain => PipeError::WouldBlock,
            TryOpError::WaitError(e) => PipeError::WaitError(e),
            TryOpError::Other(e) => e,
        }
    }
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider, T> WriteEnd<Platform, T> {
    fn new(rb: HeapProd<T>, flags: OFlags, atomic_slice_guarantee_size: usize) -> Self {
        Self {
            endpoint: EndPointer::new(rb),
            peer: Weak::new(),
            status: AtomicU32::new((flags | OFlags::WRONLY).bits()),
            atomic_slice_guarantee_size,
        }
    }

    fn try_write(&self, buf: &[T]) -> Result<usize, TryOpError<PipeError>>
    where
        T: Copy,
    {
        if self.is_shutdown() {
            return Err(TryOpError::Other(PipeError::ThisEndShutdown));
        }
        if self.is_peer_shutdown() {
            return Err(TryOpError::Other(PipeError::PeerShutdown));
        }
        if buf.is_empty() {
            return Ok(0);
        }

        let write_len = {
            let mut rb = self.endpoint.rb.lock();
            let total_size = buf.len();
            if rb.vacant_len() < total_size && total_size <= self.atomic_slice_guarantee_size {
                0
            } else {
                rb.push_slice(buf)
            }
        };
        if write_len > 0 {
            if let Some(peer) = self.peer.upgrade() {
                peer.endpoint.pollee.notify_observers(Events::IN);
            }
            Ok(write_len)
        } else {
            Err(TryOpError::TryAgain)
        }
    }

    fn write(&self, cx: &WaitContext<'_, Platform>, buf: &[T]) -> Result<usize, PipeError>
    where
        T: Copy,
    {
        self.endpoint
            .pollee
            .wait(
                cx,
                self.get_status().contains(OFlags::NONBLOCK),
                Events::OUT,
                || self.try_write(buf),
            )
            .map_err(PipeError::from)
    }

    common_functions_for_channel!();
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider, T> IOPollable for WriteEnd<Platform, T> {
    fn register_observer(&self, observer: alloc::sync::Weak<dyn Observer<Events>>, filter: Events) {
        self.endpoint.pollee.register_observer(observer, filter);
    }

    fn check_io_events(&self) -> Events {
        let rb = self.endpoint.rb.lock();
        let mut events = Events::empty();
        if self.is_peer_shutdown() {
            events |= Events::ERR;
        }
        if !self.is_shutdown() && !rb.is_full() {
            events |= Events::OUT;
        }
        events
    }
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider, T> Drop for WriteEnd<Platform, T> {
    fn drop(&mut self) {
        self.shutdown();

        if let Some(peer) = self.peer.upgrade() {
            peer.endpoint.pollee.notify_observers(Events::HUP);
        }
    }
}

struct ReadEnd<Platform: RawSyncPrimitivesProvider + TimeProvider, T> {
    endpoint: EndPointer<Platform, HeapCons<T>>,
    peer: Weak<WriteEnd<Platform, T>>,
    status: AtomicU32,
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider, T> IOPollable for ReadEnd<Platform, T> {
    fn register_observer(&self, observer: alloc::sync::Weak<dyn Observer<Events>>, filter: Events) {
        self.endpoint.pollee.register_observer(observer, filter);
    }

    fn check_io_events(&self) -> Events {
        let rb = self.endpoint.rb.lock();
        let mut events = Events::empty();
        let peer_shutdown = self.is_peer_shutdown();
        if peer_shutdown {
            events |= Events::HUP;
        }
        if !self.is_shutdown() && (!rb.is_empty() || peer_shutdown) {
            events |= Events::IN;
        }
        events
    }
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider, T> ReadEnd<Platform, T> {
    fn new(rb: HeapCons<T>, flags: OFlags) -> Self {
        Self {
            endpoint: EndPointer::new(rb),
            peer: Weak::new(),
            status: AtomicU32::new((flags | OFlags::RDONLY).bits()),
        }
    }

    fn try_read(&self, buf: &mut [T]) -> Result<usize, TryOpError<PipeError>>
    where
        T: Copy,
    {
        if self.is_shutdown() {
            return Err(TryOpError::Other(PipeError::ThisEndShutdown));
        }
        if buf.is_empty() {
            return Ok(0);
        }

        let read_len = self.endpoint.rb.lock().pop_slice(buf);
        if read_len > 0 {
            if let Some(peer) = self.peer.upgrade() {
                peer.endpoint.pollee.notify_observers(Events::OUT);
            }
            Ok(read_len)
        } else {
            if self.is_peer_shutdown() {
                return Ok(self.endpoint.rb.lock().pop_slice(buf));
            }
            Err(TryOpError::TryAgain)
        }
    }

    fn peek(&self, buf: &mut [T]) -> usize
    where
        T: Copy,
    {
        if buf.is_empty() {
            return 0;
        }
        self.endpoint.rb.lock().peek_slice(buf)
    }

    fn read(&self, cx: &WaitContext<'_, Platform>, buf: &mut [T]) -> Result<usize, PipeError>
    where
        T: Copy,
    {
        self.endpoint
            .pollee
            .wait(
                cx,
                self.get_status().contains(OFlags::NONBLOCK),
                Events::IN,
                || self.try_read(buf),
            )
            .map_err(PipeError::from)
    }

    common_functions_for_channel!();
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider, T> Drop for ReadEnd<Platform, T> {
    fn drop(&mut self) {
        self.shutdown();

        if let Some(peer) = self.peer.upgrade() {
            peer.endpoint.pollee.notify_observers(Events::ERR);
        }
    }
}

#[expect(
    clippy::type_complexity,
    reason = "clippy believes this result type to be complex, but factoring it out into a type def would not help readability in any way"
)]
fn new_pipe<Platform: RawSyncPrimitivesProvider + TimeProvider, T>(
    capacity: usize,
    flags: OFlags,
    atomic_slice_guarantee_size: Option<NonZeroUsize>,
) -> (Arc<WriteEnd<Platform, T>>, Arc<ReadEnd<Platform, T>>) {
    let rb: HeapRb<T> = HeapRb::new(capacity);
    let (rb_prod, rb_cons) = rb.split();

    let mut producer = Arc::new(WriteEnd::new(
        rb_prod,
        flags,
        atomic_slice_guarantee_size
            .map(NonZeroUsize::get)
            .unwrap_or_default(),
    ));
    let consumer = Arc::new_cyclic(|weak_self| {
        Arc::get_mut(&mut producer).unwrap().peer = weak_self.clone();
        let mut consumer = ReadEnd::new(rb_cons, flags);
        consumer.peer = Arc::downgrade(&producer);
        consumer
    });

    (producer, consumer)
}

#[cfg(test)]
mod tests {
    use crate::{
        event::wait::WaitState,
        pipes::errors::{ReadError, WriteError},
    };

    extern crate std;

    #[test]
    fn test_blocking_channel() {
        let platform = crate::platform::mock::MockPlatform::new();
        let line = &crate::Line::new(platform);
        let pipes = &super::Pipes::new();

        let (prod, cons) = pipes.create_pipe(line, 2, super::Flags::empty(), None);

        std::thread::scope(|scope| {
            scope.spawn(move || {
                let data = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
                let mut i = 0;
                while i < data.len() {
                    let ret = pipes
                        .write(line, &WaitState::new(platform).context(), &prod, &data[i..])
                        .unwrap();
                    i += ret;
                }
                pipes.close(line, &prod).unwrap();
                assert_eq!(i, data.len());
            });

            let mut buf = [0; 10];
            let mut i = 0;
            loop {
                let ret = pipes
                    .read(
                        line,
                        &WaitState::new(platform).context(),
                        &cons,
                        &mut buf[i..],
                    )
                    .unwrap();
                if ret == 0 {
                    pipes.close(line, &cons).unwrap();
                    break;
                }
                i += ret;
            }
            assert_eq!(buf, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        });
    }

    #[test]
    fn test_nonblocking_channel() {
        let platform = crate::platform::mock::MockPlatform::new();
        let line = &crate::Line::new(platform);
        let pipes = &super::Pipes::new();

        let (prod, cons) = pipes.create_pipe(line, 2, super::Flags::NON_BLOCKING, None);

        std::thread::scope(|scope| {
            scope.spawn(move || {
                let data = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
                let mut i = 0;
                while i < data.len() {
                    match pipes.write(line, &WaitState::new(platform).context(), &prod, &data[i..])
                    {
                        Ok(n) => {
                            i += n;
                        }
                        Err(WriteError::WouldBlock) => {}
                        Err(e) => {
                            panic!("Error writing to channel: {e:?}");
                        }
                    }
                }
                pipes.close(line, &prod).unwrap();
                assert_eq!(i, data.len());
            });

            let mut buf = [0; 10];
            let mut i = 0;
            loop {
                match pipes.read(
                    line,
                    &WaitState::new(platform).context(),
                    &cons,
                    &mut buf[i..],
                ) {
                    Ok(n) => {
                        if n == 0 {
                            break;
                        }
                        i += n;
                    }
                    Err(ReadError::WouldBlock) => {}
                    Err(e) => {
                        panic!("Error reading from channel: {e:?}");
                    }
                }
            }
            pipes.close(line, &cons).unwrap();
            assert_eq!(buf, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        });
    }
}

crate::fd::enable_fds_for_subsystem! {
    @Platform: { RawSyncPrimitivesProvider + TimeProvider };
    Pipes<Platform>;
    @Platform: { RawSyncPrimitivesProvider + TimeProvider };
    PipeEnd<Platform>;
    -> PipeFd<Platform>;
}
