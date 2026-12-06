// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Unidirectional communication channels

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

/// Support for unidirectional communication channels.
///
/// # Why `Pipes` holds no `Line`
///
/// `Pipes` is a `GlobalState` field (`line_shim_linux`), so in a cross-process-fork guest its
/// bytes are placed inline in the fixed-base shared kernel arena and are visible to every process
/// of the fork family. A `Line<Platform>` handle is effectively an `Arc` pointer into ONE
/// process's private heap: any copy stored here is a foreign, meaningless (or dangling) pointer in
/// every other process. An earlier design kept one in a `Mutex` and had each process "rebind" it
/// to its own before use, which is racy by construction -- another process can rebind between
/// this process's rebind and its use, and even cloning the foreign handle dereferences another
/// process's memory. That produced host `STATUS_ACCESS_VIOLATION`s inside
/// `Descriptors::get_entry` (epoll on pipes, selkies) and inside a descriptor table's `Drop`.
/// So every operation takes the CALLING process's own `Line` explicitly, and `Pipes` itself
/// carries no process-relative state at all.
pub struct Pipes<Platform: RawSyncPrimitivesProvider + TimeProvider> {
    _platform: core::marker::PhantomData<fn() -> Platform>,
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> Default for Pipes<Platform> {
    fn default() -> Self {
        Self::new()
    }
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> Pipes<Platform> {
    /// Construct a new `Pipes` instance.
    ///
    /// This function is expected to only be invoked once per platform, as an initialization step,
    /// and the created `Pipes` handle is expected to be shared across all usage over the system.
    #[must_use]
    pub fn new() -> Self {
        Self {
            _platform: core::marker::PhantomData,
        }
    }

    /// Create a unidirectional communication channel for sending messages of (slices of) bytes.
    ///
    /// This function returns the sender and receiver halves respectively.
    ///
    /// `capacity` defines the maximum capacity of the channel, beyond which it will block or refuse to
    /// write, depending on flags.
    ///
    /// `flags` sets up the initial flags for the channel.
    ///
    /// `atomic_slice_guarantee_size` (if provided) is the number of elements that are guaranteed to be
    /// written atomically (i.e., not interleaved with other writes) if a slice of those many (or fewer)
    /// elements are passed at once. Slices longer than this length have no guarantees on atomicity of
    /// writes and might be interleaved with other writes.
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

    /// Close the pipe at `fd`.
    ///
    /// Future operations on the `fd` will start to return `ClosedFd` errors.
    pub fn close(
        &self,
        line: &Line<Platform>,
        fd: &PipeFd<Platform>,
    ) -> Result<(), errors::CloseError> {
        let removed = line.descriptor_table_mut().remove(fd);
        // `unique` is the invariant that decides whether the guest on the other end gets EOF:
        // only a unique entry is actually dropped here, and only that drop runs `WriteEnd::drop`.
        // A `false` on what should be the last close means some other descriptor-table duplicate
        // is still pinning this end open -- which presents to the guest as a `read()` that blocks
        // forever, with nothing else to see. Worth a line.
        line_util_log::debug!(unique:% = removed.is_some(); "pipes: closed a pipe end");
        // Shutdowns are taken care of automatically by the drop implementations
        Ok(())
    }

    /// Read values in the pipe into `buf`, returning the number of elements read.
    ///
    /// See [`Self::create_pipe`] for details on blocking behavior.
    ///
    /// Note: currently, this function returns `Ok(0)` if the peer end has been shut down, this may
    /// change in the future to an explicit "peer has shut down" error.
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

    /// Write the values in `buf` into the pipe, returning the number of elements written.
    ///
    /// See [`Self::create_pipe`] for details on blocking and atomicity of writes.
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

    /// Take a handle on the end at `fd` that is independent of the descriptor table.
    ///
    /// Every other read/write path here is keyed by a live [`PipeFd`], which is exactly right for
    /// guest syscalls: pipe lifetime follows descriptors. It cannot serve a HOST-side bridge that
    /// must outlive the guest's descriptor, though, and the cross-process `fork()` path needs
    /// precisely that. A shell performing command substitution closes its own copy of the write
    /// end immediately after forking -- that close is what eventually gives the reader EOF -- so
    /// by the time the forked child is running there is no descriptor left in the parent to pump
    /// the child's output through.
    ///
    /// This clones the same `Arc` the fd-keyed paths already clone before doing I/O (see
    /// [`Self::read`]/[`Self::write`]), so it introduces no new sharing rule -- only a second way
    /// to name an end. Lifetime semantics are unchanged and still correct: dropping the returned
    /// handle drops its `Arc`, and `WriteEnd`'s own `Drop` shuts the end down and notifies the
    /// peer with `HUP`. A host pump therefore signals EOF by dropping the handle when its child
    /// exits, exactly as a guest signals it by closing the last descriptor.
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

    /// The number of bytes waiting to be read from the receiver end at `fd` (`FIONREAD`).
    ///
    /// A sender end reports `0`.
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

    /// Whether the provided FD points to a reader or a writer end.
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

    /// Get the flags set on the pipe at `fd`.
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

    /// Update the flags set on the pipe at `fd`.
    ///
    /// Specifically, sets the bits in the `mask` to `on`, leaving the others unchanged.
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

    /// Perform `f` with the [`IOPollable`] associated with the pipe at `fd`.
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

/// One end of a pipe, held independently of any descriptor table entry.
///
/// Obtained from [`Pipes::detach_end`]; see that method for why this exists and why its lifetime
/// semantics match the descriptor path exactly.
pub struct DetachedPipeEnd<Platform: RawSyncPrimitivesProvider + TimeProvider> {
    end: PipeEnd<Platform>,
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> DetachedPipeEnd<Platform> {
    /// How many references to this pipe end are alive, this handle included.
    ///
    /// Diagnostic only. A host pump uses it to tell "I am the last owner, so dropping me will
    /// shut the end down and give the peer EOF" from "a descriptor somewhere still holds this
    /// end open", which are indistinguishable from the outside and produce very different
    /// behaviour for the guest on the other side.
    #[must_use]
    pub fn strong_count(&self) -> usize {
        match &self.end {
            PipeEnd::Receiver(p) => Arc::strong_count(p),
            PipeEnd::Sender(p) => Arc::strong_count(p),
        }
    }

    /// Stable identity of the underlying pipe end, shared by every handle to it.
    #[must_use]
    pub fn identity(&self) -> usize {
        match &self.end {
            PipeEnd::Receiver(p) => Arc::as_ptr(p).cast::<()>() as usize,
            PipeEnd::Sender(p) => Arc::as_ptr(p).cast::<()>() as usize,
        }
    }

    /// Whether a read on this end can only ever return end-of-file: it is a receiver half with
    /// every writer gone and nothing left buffered. Delivering that EOF to a second reader steals
    /// no bytes, which is what lets a bridge release a child's copy of the end without waiting for
    /// its sibling bridges.
    #[must_use]
    pub fn at_eof(&self) -> bool {
        match &self.end {
            PipeEnd::Receiver(p) => p.is_peer_shutdown() && p.endpoint.rb.lock().is_empty(),
            PipeEnd::Sender(_) => false,
        }
    }

    /// How many bytes are waiting to be read from a receiver half (`FIONREAD`); `0` on a sender
    /// half.
    ///
    /// Sampled twice, this is the only evidence available about whether the holder of a second
    /// reference to this end is actually reading: a count that never moves means nobody is
    /// draining it, whatever `strong_count` says about who still holds one.
    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        match &self.end {
            PipeEnd::Receiver(p) => p.endpoint.rb.lock().occupied_len(),
            PipeEnd::Sender(_) => 0,
        }
    }

    /// Whether every writer on the other end is gone, so that once the buffer is drained no read
    /// can ever return anything but end-of-file.
    ///
    /// Deliberately NOT the same question as [`Self::at_eof`], which additionally requires the
    /// buffer to be empty: "no writer is left" is the point at which a reader's fate is sealed and
    /// the only remaining question is who gets the bytes still queued, while "nothing is queued
    /// either" depends on when somebody reads them. A host pump forwarding a `fork()` child's
    /// inherited read end must start draining at the former, not wait for the latter -- waiting for
    /// an empty buffer it is itself the one that has to empty is a deadlock.
    #[must_use]
    pub fn peer_shutdown(&self) -> bool {
        match &self.end {
            PipeEnd::Receiver(p) => p.is_peer_shutdown(),
            PipeEnd::Sender(_) => false,
        }
    }

    /// Copy up to `buf.len()` bytes out of a receiver half WITHOUT consuming them, returning how
    /// many were copied; `0` on a sender half.
    ///
    /// A `fork()` leaves parent and child reading from ONE queue, so a byte either of them takes
    /// is gone for the other -- and line's cross-process child cannot share the queue, only
    /// have bytes copied into it. Copying instead of draining is what lets that copy be a gift
    /// rather than a theft: the parent's own read end still holds every byte it held before, so
    /// forwarding to a child cannot empty a pipe the guest is still going to read (libuv's global
    /// signal lock, a pipe holding one byte whose disappearance hangs the next locker, is the case
    /// that made draining unsafe).
    #[must_use]
    pub fn peek(&self, buf: &mut [u8]) -> usize {
        match &self.end {
            PipeEnd::Receiver(p) => p.peek(buf),
            PipeEnd::Sender(_) => 0,
        }
    }

    /// Whether this is the sender half or the receiver half.
    #[must_use]
    pub fn half_pipe_type(&self) -> HalfPipeType {
        match &self.end {
            PipeEnd::Sender(_) => HalfPipeType::SenderHalf,
            PipeEnd::Receiver(_) => HalfPipeType::ReceiverHalf,
        }
    }

    /// Read from this end. Fails with `NotForReading` on a sender half, matching
    /// [`Pipes::read`].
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

    /// Write into this end. Fails with `NotForWriting` on a receiver half, matching
    /// [`Pipes::write`].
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

/// Whether a particular pipe end is the sender half or the receiver half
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
    /// Flags for controlling the pipe behaviors.
    #[repr(transparent)]
    #[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
    pub struct Flags: u32 {
        /// `NON_BLOCKING` impacts what happens when a full channel is written, or an empty channel
        /// is read from. If set, the operations returns immediately with a `WouldBlock` error.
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

    /// Possible errors from [`Pipes::close`]
    #[non_exhaustive]
    #[derive(Error, Debug)]
    pub enum CloseError {}

    /// Possible errors from [`Pipes::read`]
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

    /// Possible errors from [`Pipes::write`]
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

    /// Possible errors from functions that always succeed unless the descriptor is closed.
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
        /// Get the status flags for this channel
        fn get_status(&self) -> OFlags {
            OFlags::from_bits(self.status.load(Relaxed)).unwrap() & OFlags::STATUS_FLAGS_MASK
        }

        /// Update the status flags for `mask` to `on`.
        fn set_status(&self, mask: OFlags, on: bool) {
            if on {
                self.status.fetch_or(mask.bits(), Relaxed);
            } else {
                self.status.fetch_and(mask.complement().bits(), Relaxed);
            }
        }

        /// Has this been shut down?
        fn is_shutdown(&self) -> bool {
            self.endpoint.is_shutdown()
        }

        /// Shut this channel down.
        fn shutdown(&self) {
            self.endpoint.shutdown();
        }

        /// Has the peer (i.e., other end) been shut down?
        fn is_peer_shutdown(&self) -> bool {
            if let Some(peer) = self.peer.upgrade() {
                peer.endpoint.is_shutdown()
            } else {
                true
            }
        }
    };
}

/// The "writer" (aka producer or transmit) side of a pipe
struct WriteEnd<Platform: RawSyncPrimitivesProvider + TimeProvider, T> {
    endpoint: EndPointer<Platform, HeapProd<T>>,
    peer: Weak<ReadEnd<Platform, T>>,
    /// File status flags (see [`OFlags::STATUS_FLAGS_MASK`])
    status: AtomicU32,
    /// Slice length that is guaranteed to be an atomic write (i.e., non-interleaved).
    atomic_slice_guarantee_size: usize,
}

/// Potential errors when writing or reading from a pipe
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
                // No sufficient space for an atomic write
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

    /// Write the values in `buf` into the pipe, returning the number of elements written.
    ///
    /// See [`new_pipe`] for details on blocking and atomicity of writes.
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
            // when reading from a channel such as a pipe or a stream socket, this event
            // merely indicates that the peer closed its end of the channel.
            peer.endpoint.pollee.notify_observers(Events::HUP);
        }
    }
}

/// The "reader" (aka consumer or receive) side of a pipe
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
        // Real Linux's pipe read side (`fs/pipe.c`'s `pipe_poll`) reports `EPOLLIN` once the
        // write end has closed even when the ring buffer is already empty, not just `EPOLLHUP`
        // alone: a `read()` on this fd will not block anymore -- it returns `0` (EOF)
        // immediately -- so `EPOLLIN`'s own contract ("a `read()` will not block") already holds.
        // libuv's stream-close machinery (`uv__stream_io`) relies on seeing `POLLIN` to issue the
        // final zero-byte `read()` that observes EOF and completes the stream's `close` sequence;
        // reporting `HUP` alone left that final `read()` never issued, so `child_process.spawn()`
        // with piped stdio got a correct `exit` event but never a `close` event, hanging forever.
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
                // Note: we need to read again to ensure no data sent between `pop_slice`
                // and `is_peer_shutdown` are lost.
                return Ok(self.endpoint.rb.lock().pop_slice(buf));
            }
            Err(TryOpError::TryAgain)
        }
    }

    /// Copy up to `buf.len()` values out of the pipe WITHOUT consuming them, returning how many
    /// were copied.
    ///
    /// Same bytes a [`Self::read`] would return, left in place for whoever reads them next. See
    /// [`DetachedPipeEnd::peek`] for why a `fork()` bridge needs the copy and not the read.
    fn peek(&self, buf: &mut [T]) -> usize
    where
        T: Copy,
    {
        if buf.is_empty() {
            return 0;
        }
        self.endpoint.rb.lock().peek_slice(buf)
    }

    /// Read values in the pipe into `buf`, returning the number of elements read.
    ///
    /// See [`new_pipe`] for details on blocking behavior.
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
            // This bit is also set for a file descriptor referring to the write end
            // of a pipe when the read end has been closed.
            peer.endpoint.pollee.notify_observers(Events::ERR);
        }
    }
}

/// Create a unidirectional communication channel for sending messages of (slices of) type `T`.
///
/// This function returns the sender and receiver halves.
///
/// `capacity` defines the maximum capacity of the channel, beyond which it will block or refuse to
/// write, depending on flags.
///
/// `flags` sets up the initial flags for the channel. An important flag is `OFlags::NONBLOCK` which
/// impacts what happens when the channel is full, and an attempt is made to write to it.
///
/// `atomic_slice_guarantee_size` (if provided) is the number of elements that are guaranteed to be
/// written atomically (i.e., not interleaved with other writes) if a slice of those many (or fewer)
/// elements are passed at once. Slices longer than this length have no guarantees on atomicity of
/// writes and might be interleaved with other writes.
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

    // Create the producer and consumer, and set up cyclic references.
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
                        Err(WriteError::WouldBlock) => {
                            // busy wait
                            // TODO: use poll rather than busy wait
                        }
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
                    Err(ReadError::WouldBlock) => {
                        // busy wait
                        // TODO: use poll rather than busy wait
                    }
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
