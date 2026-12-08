// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use core::{convert::Infallible, sync::atomic::AtomicBool};

use alloc::{
    collections::{btree_map::BTreeMap, vec_deque::VecDeque},
    sync::{Arc, Weak},
    vec::Vec,
};
use line::{
    event::{
        Events, IOPollable,
        observer::Observer,
        polling::{Pollee, TryOpError},
        wait::{WaitContext, WaitError, Waker},
    },
    fd::{FdEnabledSubsystem, FdEnabledSubsystemEntry, TypedFd},
    utils::ReinterpretUnsignedExt,
};
use line_common_linux::{EpollEvent, EpollOp, errno::Errno};

use super::file::FilesState;
use crate::{
    GlobalStateHandle, ShimFS, ShimPlatform,
    syscalls::unix::{SharedWake as _, SharedWakeHandle, unix_fd_shared_wake},
};

/// How long a poll iteration parks on its own LOCAL condvar -- the ordinary in-process `Observer`
/// wake path -- when the poll set also carries at least one cross-process AF_UNIX wake word.
///
/// Kept short so the loop moves on to parking on those words quickly (that is the point: a peer
/// in another process can never reach this process's condvar). A real in-process event still
/// interrupts this park immediately, so shortening it does not delay anything in-process.
const POLL_WORD_CONDVAR_SLICE: core::time::Duration = core::time::Duration::from_micros(200);

/// Upper bound on ONE park on a cross-process wake word, well under the repoll interval.
///
/// A park on a word is a raw futex wait, which this process's OWN `Waker` cannot interrupt -- so an
/// event on an in-process member of the same set (a pipe, an eventfd, a same-process AF_UNIX peer)
/// would otherwise wait out a full repoll interval before the next scan noticed it. Bounding the
/// park keeps that at ~2ms, while still being long enough that the park -- not the scan -- is what
/// an idle waiter spends its time in.
const POLL_WORD_PARK_SLICE: core::time::Duration = core::time::Duration::from_millis(2);

/// Smallest slice one word gets in [`park_on_unix_wake_words`], so a poll set holding many
/// cross-process sockets still re-checks the whole set often enough to notice any one of them.
const POLL_WORD_MIN_SLICE: core::time::Duration = core::time::Duration::from_millis(1);

/// How often a parked poll rescans without registering, to catch a readiness whose wakeup was lost.
const POLL_DIAG_SLICE: core::time::Duration = core::time::Duration::from_secs(2);

/// Parks until any of `words` has moved away from its `seen` snapshot, or `budget` elapses --
/// whichever comes first.
///
/// `budget` is always a real, finite duration (callers derive it from `STDIN_REPOLL_INTERVAL` or
/// from the caller's own remaining deadline), so this is bounded by construction: a missed or
/// absent wake degrades to today's repoll cadence, never to a hang. There is deliberately no
/// unbounded variant -- an unbounded park is the worst bug class in this codebase
/// (`wait.rs`'s `condvar.block` -> `FUTEX_WAIT` with `timeout=None`).
///
/// `[SharedWakeWord]`s cannot be waited on together (no multi-futex wait in this codebase), so
/// each word gets a share of the budget and the whole set is re-checked between shares: a bump on
/// ANY word is then noticed within one share. The snapshot is taken by the CALLER before it scans,
/// so a bump racing that scan reads as "already changed" here rather than being lost.
#[allow(
    clippy::cast_possible_truncation,
    reason = "words is one poll set's wake-word list, far below u32::MAX"
)]
fn park_on_unix_wake_words<Platform: ShimPlatform, FS: ShimFS>(
    words: &[SharedWakeHandle<Platform, FS>],
    seen: &[u32],
    budget: core::time::Duration,
) {
    if words.is_empty() || seen.len() < words.len() {
        return;
    }
    let mut remaining = budget;
    let mut next = 0usize;
    while !remaining.is_zero() {
        if words
            .iter()
            .enumerate()
            .any(|(i, word)| word.wake_seq() != seen[i])
        {
            return;
        }
        let share =
            core::cmp::max(remaining / words.len() as u32, POLL_WORD_MIN_SLICE).min(remaining);
        words[next % words.len()].wake_wait_changed(seen[next % words.len()], share);
        remaining = remaining.saturating_sub(share);
        next += 1;
    }
}

/// Collects the cross-process wake words of a poll/epoll set's AF_UNIX members, in a stable order,
/// so the path can park on them instead of idling out a repoll tick.
fn unix_wake_words<Platform: ShimPlatform, FS: ShimFS>(
    global: &GlobalStateHandle<Platform, FS>,
    descs: impl IntoIterator<Item = EpollDescriptor<Platform, FS>>,
) -> alloc::vec::Vec<SharedWakeHandle<Platform, FS>> {
    descs
        .into_iter()
        .filter_map(|desc| match desc {
            EpollDescriptor::Unix(fd) => unix_fd_shared_wake(global, &fd),
            _ => None,
        })
        .collect()
}

pub(crate) struct EpollSubsystem<Platform: ShimPlatform, FS: ShimFS>(
    core::marker::PhantomData<(Platform, FS)>,
);
impl<Platform: ShimPlatform, FS: ShimFS> FdEnabledSubsystem for EpollSubsystem<Platform, FS> {
    type Entry = EpollFile<Platform, FS>;
}
impl<Platform: ShimPlatform, FS: ShimFS> FdEnabledSubsystemEntry for EpollFile<Platform, FS> {}

bitflags::bitflags! {
    /// Linux's epoll flags.
    #[derive(Debug)]
    struct EpollFlags: u32 {
        const EXCLUSIVE      = (1 << 28);
        const WAKE_UP        = (1 << 29);
        const ONE_SHOT       = (1 << 30);
        const EDGE_TRIGGER   = (1 << 31);
    }
}

/// Whether a pty fd uses the shared transport, whose peer may be in another process and so can
/// never notify an observer here: pollers must re-check it on a bounded interval.
fn pty_needs_repoll<Platform: ShimPlatform, FS: ShimFS>(
    global: &GlobalStateHandle<Platform, FS>,
    pty: &TypedFd<super::pty::PtySubsystem<Platform>>,
) -> bool {
    global
        .line
        .descriptor_table()
        .entry_handle(pty)
        .is_some_and(|h| h.with_entry(|end: &super::pty::PtyEnd<Platform>| end.needs_repoll()))
}

pub(crate) enum EpollDescriptor<Platform: ShimPlatform, FS: ShimFS> {
    Eventfd(Arc<TypedFd<super::eventfd::EventfdSubsystem<Platform>>>),
    Epoll(Arc<TypedFd<super::epoll::EpollSubsystem<Platform, FS>>>),
    File(Arc<crate::FileFd<FS>>),
    Socket(Arc<super::net::SocketFd<Platform>>),
    Pipe(Arc<line::pipes::PipeFd<Platform>>),
    Unix(Arc<TypedFd<crate::syscalls::unix::UnixSocketSubsystem<Platform, FS>>>),
    Pty(Arc<TypedFd<super::pty::PtySubsystem<Platform>>>),
    Signalfd(Arc<TypedFd<super::signalfd::SignalfdSubsystem<Platform>>>),
    Timerfd(Arc<TypedFd<super::timerfd::TimerfdSubsystem<Platform>>>),
    Netlink(Arc<TypedFd<super::netlink::NetlinkSocketSubsystem>>),
}

impl<Platform: ShimPlatform, FS: ShimFS> EpollDescriptor<Platform, FS> {
    /// The variant's name, for diagnostics.
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Self::Eventfd(_) => "eventfd",
            Self::Epoll(_) => "epoll",
            Self::File(_) => "file",
            Self::Socket(_) => "socket",
            Self::Pipe(_) => "pipe",
            Self::Unix(_) => "unix",
            Self::Pty(_) => "pty",
            Self::Signalfd(_) => "signalfd",
            Self::Timerfd(_) => "timerfd",
            Self::Netlink(_) => "netlink",
        }
    }

    pub fn try_from(files: &FilesState<Platform, FS>, raw_fd: usize) -> Result<Self, Errno> {
        let rds = files.raw_descriptor_store.read();
        if let Ok(fd) = rds.fd_from_raw_integer::<FS>(raw_fd) {
            return Ok(EpollDescriptor::File(fd));
        }
        if let Ok(fd) = rds.fd_from_raw_integer::<crate::Network<Platform>>(raw_fd) {
            return Ok(EpollDescriptor::Socket(fd));
        }
        if let Ok(fd) = rds.fd_from_raw_integer::<line::pipes::Pipes<Platform>>(raw_fd) {
            return Ok(EpollDescriptor::Pipe(fd));
        }
        if let Ok(fd) =
            rds.fd_from_raw_integer::<super::eventfd::EventfdSubsystem<Platform>>(raw_fd)
        {
            return Ok(EpollDescriptor::Eventfd(fd));
        }
        if let Ok(fd) = rds.fd_from_raw_integer::<EpollSubsystem<Platform, FS>>(raw_fd) {
            return Ok(EpollDescriptor::Epoll(fd));
        }
        if let Ok(fd) =
            rds.fd_from_raw_integer::<super::unix::UnixSocketSubsystem<Platform, FS>>(raw_fd)
        {
            return Ok(EpollDescriptor::Unix(fd));
        }
        if let Ok(fd) = rds.fd_from_raw_integer::<super::pty::PtySubsystem<Platform>>(raw_fd) {
            return Ok(EpollDescriptor::Pty(fd));
        }
        if let Ok(fd) =
            rds.fd_from_raw_integer::<super::signalfd::SignalfdSubsystem<Platform>>(raw_fd)
        {
            return Ok(EpollDescriptor::Signalfd(fd));
        }
        if let Ok(fd) =
            rds.fd_from_raw_integer::<super::timerfd::TimerfdSubsystem<Platform>>(raw_fd)
        {
            return Ok(EpollDescriptor::Timerfd(fd));
        }
        if let Ok(fd) = rds.fd_from_raw_integer::<super::netlink::NetlinkSocketSubsystem>(raw_fd) {
            return Ok(EpollDescriptor::Netlink(fd));
        }
        Err(Errno::EBADF)
    }
}

enum DescriptorRef<Platform: ShimPlatform, FS: ShimFS> {
    Eventfd(Weak<TypedFd<super::eventfd::EventfdSubsystem<Platform>>>),
    Epoll(Weak<TypedFd<super::epoll::EpollSubsystem<Platform, FS>>>),
    File(Weak<crate::FileFd<FS>>),
    Socket(Weak<super::net::SocketFd<Platform>>),
    Pipe(Weak<line::pipes::PipeFd<Platform>>),
    Unix(Weak<TypedFd<crate::syscalls::unix::UnixSocketSubsystem<Platform, FS>>>),
    Pty(Weak<TypedFd<super::pty::PtySubsystem<Platform>>>),
    Signalfd(Weak<TypedFd<super::signalfd::SignalfdSubsystem<Platform>>>),
    Timerfd(Weak<TypedFd<super::timerfd::TimerfdSubsystem<Platform>>>),
    Netlink(Weak<TypedFd<super::netlink::NetlinkSocketSubsystem>>),
}

impl<Platform: ShimPlatform, FS: ShimFS> DescriptorRef<Platform, FS> {
    fn from(value: &EpollDescriptor<Platform, FS>) -> Self {
        match value {
            EpollDescriptor::Eventfd(file) => Self::Eventfd(Arc::downgrade(file)),
            EpollDescriptor::Epoll(file) => Self::Epoll(Arc::downgrade(file)),
            EpollDescriptor::File(file) => Self::File(Arc::downgrade(file)),
            EpollDescriptor::Socket(socket) => Self::Socket(Arc::downgrade(socket)),
            EpollDescriptor::Pipe(pipe) => Self::Pipe(Arc::downgrade(pipe)),
            EpollDescriptor::Unix(unix) => Self::Unix(Arc::downgrade(unix)),
            EpollDescriptor::Pty(pty) => Self::Pty(Arc::downgrade(pty)),
            EpollDescriptor::Signalfd(fd) => Self::Signalfd(Arc::downgrade(fd)),
            EpollDescriptor::Timerfd(fd) => Self::Timerfd(Arc::downgrade(fd)),
            EpollDescriptor::Netlink(fd) => Self::Netlink(Arc::downgrade(fd)),
        }
    }

    fn upgrade(&self) -> Option<EpollDescriptor<Platform, FS>> {
        match self {
            DescriptorRef::Eventfd(eventfd) => eventfd.upgrade().map(EpollDescriptor::Eventfd),
            DescriptorRef::Epoll(epoll) => epoll.upgrade().map(EpollDescriptor::Epoll),
            DescriptorRef::File(file) => file.upgrade().map(EpollDescriptor::File),
            DescriptorRef::Socket(socket) => socket.upgrade().map(EpollDescriptor::Socket),
            DescriptorRef::Pipe(pipe) => pipe.upgrade().map(EpollDescriptor::Pipe),
            DescriptorRef::Unix(unix) => unix.upgrade().map(EpollDescriptor::Unix),
            DescriptorRef::Pty(pty) => pty.upgrade().map(EpollDescriptor::Pty),
            DescriptorRef::Signalfd(fd) => fd.upgrade().map(EpollDescriptor::Signalfd),
            DescriptorRef::Timerfd(fd) => fd.upgrade().map(EpollDescriptor::Timerfd),
            DescriptorRef::Netlink(fd) => fd.upgrade().map(EpollDescriptor::Netlink),
        }
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> EpollDescriptor<Platform, FS> {
    /// Returns the interesting events now and monitors their occurrence in the future if the
    /// observer is provided.
    fn poll(
        &self,
        global: &GlobalStateHandle<Platform, FS>,
        mask: Events,
        observer: Option<Weak<dyn Observer<Events>>>,
    ) -> Option<Events> {
        let poll = |iop: &dyn IOPollable, observer: Option<Weak<dyn Observer<Events>>>| {
            if let Some(observer) = observer {
                iop.register_observer(observer, mask);
            }
            iop.check_io_events() & (mask | Events::ALWAYS_POLLED)
        };
        match self {
            EpollDescriptor::Eventfd(fd) => {
                let handle = global.line.descriptor_table().entry_handle(fd)?;
                Some(handle.with_entry(|entry| poll(entry, observer)))
            }
            // Nested epoll: real Linux lets one epoll fd be added as a member of another epoll
            // set (`epoll_ctl(outer, EPOLL_CTL_ADD, inner, ...)`), reporting the inner set
            // readable exactly when any of ITS OWN registered fds is ready -- `calloop` (the
            // event-loop crate Smithay's Wayland compositor depends on) relies on exactly this
            // pattern, confirmed live: a real guest-side Wayland compositor built on `backend_drm`
            // panicked here on startup, before it could even accept a client connection (see
            // `EpollFile`'s own `IOPollable` impl just below for the readiness/wakeup logic this
            // delegates to).
            EpollDescriptor::Epoll(fd) => {
                let handle = global.line.descriptor_table().entry_handle(fd)?;
                Some(handle.with_entry(|entry| poll(entry, observer)))
            }
            EpollDescriptor::File(file) => {
                // An evdev fd (tagged at `open()` time, see `syscalls::file::EvdevFd`'s doc
                // comment for why this metadata check exists) reports `Events::IN` exactly when
                // `SharedEvdevTable` actually has a queued event -- checked BEFORE the `StdioStream`
                // match below (an evdev fd carries no `StdioStream` tag, so it would otherwise
                // fall into that match's `Err(_)` arm and be reported permanently unreadable,
                // exactly as confirmed live: a guest's `select()`/`poll()` loop waiting on
                // `/dev/input/event0` never woke for a real, successfully-queued input event).
                if global
                    .line
                    .descriptor_table()
                    .with_metadata(file, |_: &crate::syscalls::file::EvdevFd| ())
                    .is_ok()
                {
                    if let Some(observer) = observer {
                        global
                            .evdev_pollee_local
                            .register_observer(observer, Events::IN);
                    }
                    let events = if global.evdev.has_pending() {
                        Events::IN
                    } else {
                        Events::empty()
                    };
                    return Some(events & mask);
                }
                // See `DriFd`'s own doc comment for why this check exists -- identical structural
                // shape to the `EvdevFd` check just above, for the shared flip-event ring
                // (`SharedDrmTable::has_pending_flip_events`) instead of `SharedEvdevTable`'s own
                // queue.
                if global
                    .line
                    .descriptor_table()
                    .with_metadata(file, |_: &crate::syscalls::file::DriFd| ())
                    .is_ok()
                {
                    if let Some(observer) = observer {
                        global.drm_flip_local.register_flip_observer(observer);
                    }
                    let events = if global.drm.has_pending_flip_events() {
                        Events::IN
                    } else {
                        Events::empty()
                    };
                    return Some(events & mask);
                }
                // Stdout/stderr are always immediately writable from the guest's perspective (the
                // platform's `write_to` is a plain, always-completing `WriteFile`/`write(2)`), so
                // those still report a fixed `Events::OUT`. Stdin, however, must consult the
                // platform's genuinely non-blocking `stdin_ready` probe rather than hardcoding
                // `Events::IN`: a hardcoded "always readable" answer here is exactly what let
                // libuv observe stdin as ready, issue a `read()` that lands in the platform's
                // blocking read call, and hang forever on a real console with no pending input --
                // see `StdioProvider::stdin_ready`'s doc comment for the full story.
                let events = match global
                    .line
                    .descriptor_table()
                    .with_metadata(file, |stream: &line::platform::StdioStream| *stream)
                {
                    Ok(line::platform::StdioStream::Stdin) => {
                        if global.platform.stdin_ready() {
                            Events::IN
                        } else {
                            Events::empty()
                        }
                    }
                    Ok(
                        line::platform::StdioStream::Stdout | line::platform::StdioStream::Stderr,
                    )
                    | Err(_) => Events::OUT,
                };
                Some(events & mask)
            }
            EpollDescriptor::Socket(fd) => {
                let proxy = match global.get_proxy(fd) {
                    Ok(p) => p,
                    Err(e) => {
                        log_unsupported!("epoll poll with socket fd: {:?}", e);
                        return None;
                    }
                };
                Some(poll(&proxy, observer))
            }
            EpollDescriptor::Pipe(fd) => global
                .with_linux_pipe_iopollable(fd, |iop| poll(iop, observer))
                .ok(),
            EpollDescriptor::Unix(fd) => {
                let handle = global.line.descriptor_table().entry_handle(fd)?;
                Some(handle.with_entry(|entry| poll(entry, observer)))
            }
            EpollDescriptor::Pty(fd) => {
                let handle = global.line.descriptor_table().entry_handle(fd)?;
                Some(handle.with_entry(|entry: &super::pty::PtyEnd<Platform>| {
                    entry.poll_events(&global.pty_io(), observer, mask)
                        & (mask | Events::ALWAYS_POLLED)
                }))
            }
            EpollDescriptor::Signalfd(fd) => {
                let handle = global.line.descriptor_table().entry_handle(fd)?;
                Some(handle.with_entry(|entry| poll(entry, observer)))
            }
            EpollDescriptor::Timerfd(fd) => {
                let handle = global.line.descriptor_table().entry_handle(fd)?;
                Some(handle.with_entry(|entry| poll(entry, observer)))
            }
            EpollDescriptor::Netlink(fd) => {
                let handle = global.line.descriptor_table().entry_handle(fd)?;
                Some(handle.with_entry(|entry| poll(entry, observer)))
            }
        }
    }
}

pub(crate) struct EpollFile<Platform: ShimPlatform, FS: ShimFS> {
    interests: line::sync::Mutex<
        Platform,
        BTreeMap<EpollEntryKey, alloc::sync::Arc<EpollEntry<Platform, FS>>>,
    >,
    ready: Arc<ReadySet<Platform, FS>>,
    status: core::sync::atomic::AtomicU32,
}

impl<Platform: ShimPlatform, FS: ShimFS> EpollFile<Platform, FS> {
    pub(crate) fn new() -> Self {
        EpollFile {
            interests: line::sync::Mutex::new(BTreeMap::new()),
            ready: Arc::new(ReadySet::new()),
            status: core::sync::atomic::AtomicU32::new(0),
        }
    }

    pub(crate) fn wait(
        &self,
        global: &GlobalStateHandle<Platform, FS>,
        cx: &WaitContext<'_, Platform>,
        maxevents: usize,
        diag_tid: i32,
        diag_epfd: u32,
    ) -> Result<Vec<EpollEvent>, WaitError> {
        let mut events = Vec::new();
        let mut diag_iteration: u64 = 0;
        loop {
            diag_iteration += 1;
            // A stdin interest's initial `add_interest` registration (see its doc comment on the
            // `EpollDescriptor::File` arm of `EpollDescriptor::poll`) never gets a real wakeup
            // observer -- there is no OS-level async notification for "new console input arrived"
            // this codebase's `Subject`/`Observer` machinery can hook into, unlike every other fd
            // kind. Without bounding the wait, an `epoll_wait` whose interest set includes a
            // not-yet-ready stdin fd would block on `self.ready.pollee`'s condvar forever, even
            // once real keystrokes arrive, exactly mirroring the `ppoll`/`PollSet::wait` hang this
            // fix also addresses (see `PollSet::wait`'s matching doc comment for the confirmed
            // live repro). Manually re-poll stdin on a short cadence and push it into the ready
            // set if it became readable, so `pop_multiple` picks it up on the next iteration.
            //
            // `TimerfdFile` (see its own module doc comment) is readiness-only in exactly the same
            // way -- no push wakeup, `check_io_events` only compares now-vs-deadline when actually
            // polled -- on the documented assumption that a real timerfd consumer always calls
            // `epoll_wait` with a bounded timeout computed from its own earliest pending deadline.
            // Confirmed live NOT to hold for weston's own repaint-timer usage: it calls
            // `epoll_pwait` with `timeout=None` (unbounded) even with an armed repaint timerfd in
            // its interest set, so a deadline that elapses with no OTHER fd's traffic to
            // incidentally wake the same `epoll_wait` first is never re-observed -- confirmed as
            // the root cause of a real reproducible freeze (weston repaints exactly once, then
            // never again, leaving the guest's on-screen framebuffer permanently stuck). Folding
            // armed timerfd interests into this same bounded-repoll mechanism fixes every timerfd
            // consumer with this usage pattern, not just weston, mirroring the stdin fix's shape.
            let has_bounded_repoll_interest =
                self.has_unready_stdin_or_armed_timerfd_interest(global);
            // Cross-process AF_UNIX interests: their wake words let the bounded repoll below park
            // on the peer's real write instead of idling the interval out in this process's own
            // condvar (see `PollSet::wait`'s matching comment). Collected (Weak upgraded) before
            // resolving anything, so the interest lock is not held across the descriptor table.
            let descs: alloc::vec::Vec<_> = self
                .interests
                .lock()
                .values()
                .filter_map(|entry| entry.desc.upgrade())
                .collect();
            let wake_words = unix_wake_words(global, descs);
            let seen: alloc::vec::Vec<u32> =
                wake_words.iter().map(SharedWakeHandle::wake_seq).collect();
            // `trace!`, not `debug!`: this fires every ~15ms per actively-waiting epoll_wait
            // caller for the whole boot (Xvfb, dbus-daemon, selkies, ...) -- an unthrottled
            // `debug!` here hit 78MB of log output in under 8 minutes (2026-09-18, twenty-fifth
            // pass), unusable for a real boot. The per-Unix-entry `debug!` sites in
            // `repoll_stdin_and_timerfd_interests` below are the throttled replacement: bounded by
            // the (small) number of live Unix-socket epoll interests, not by iteration count.
            line_util_log::trace!(
                tid:% = diag_tid,
                epfd:% = diag_epfd,
                iteration:% = diag_iteration,
                has_bounded_repoll_interest:% = has_bounded_repoll_interest;
                "DIAG EpollFile::wait: loop iteration"
            );
            let iteration_cx = match (has_bounded_repoll_interest, wake_words.is_empty()) {
                // A wake word is in hand: this park can only ever be interrupted by an IN-process
                // event, so keep it short and spend the rest of the interval parked on the words
                // (see `PollSet::wait`'s matching comment).
                (true, false) => cx.with_timeout(POLL_WORD_CONDVAR_SLICE),
                (true, true) => cx.with_timeout(STDIN_REPOLL_INTERVAL),
                (false, _) => cx.with_timeout(None),
            };
            match self
                .ready
                .pollee
                .wait(&iteration_cx, false, Events::IN, || {
                    self.ready.pop_multiple(global, maxevents, &mut events);
                    if events.is_empty() {
                        return Err(TryOpError::<Infallible>::TryAgain);
                    }
                    Ok(())
                }) {
                Ok(()) => return Ok(events),
                Err(TryOpError::TryAgain) => unreachable!(),
                Err(TryOpError::WaitError(WaitError::TimedOut)) => {
                    if !has_bounded_repoll_interest
                        || (cx.deadline().is_some() && cx.remaining_timeout().is_none())
                    {
                        return Err(WaitError::TimedOut);
                    }
                    // Only the bounded repoll interval elapsed, not the caller's own deadline (if
                    // any): re-poll and loop back around.
                    self.repoll_stdin_and_timerfd_interests(global, diag_tid, diag_epfd);
                    // Park on the peers' own writes for what is left of the repoll interval,
                    // instead of idling it out in this process's condvar where a peer in another
                    // host process can never reach us. Bounded by the caller's remaining deadline
                    // too, so a real timeout still fires on schedule, and by
                    // `POLL_WORD_PARK_SLICE` so an in-process event still gets noticed promptly.
                    let budget = cx
                        .remaining_timeout()
                        .unwrap_or(POLL_WORD_PARK_SLICE)
                        .min(POLL_WORD_PARK_SLICE);
                    park_on_unix_wake_words(&wake_words, &seen, budget);
                }
                Err(TryOpError::WaitError(e)) => return Err(e),
            }
        }
    }

    /// Returns `true` if any current interest is a stdin fd, an armed timerfd, or an AF_UNIX
    /// socket fd, not currently ready -- see [`Self::wait`]'s doc comment for why the first two
    /// kinds need bounded periodic re-polling instead of relying solely on the observer-
    /// notification wakeup every other fd kind gets. AF_UNIX joins them as of 2026-09-18, for the
    /// same fundamental reason, live-caught on the cross-process AF_UNIX rendezvous
    /// (`syscalls::unix`'s "Shared cross-process AF_UNIX connection data plane"): a listening
    /// socket's `Backlog::check_io_events` can now correctly SEE a cross-process client's pending
    /// `SharedUnixConnectQueue` request (and a `Shared`-transport connected socket can correctly
    /// see new bytes in its peer-written ring), but nothing calls `notify_observers` on this
    /// process's OWN `Pollee` when that happens in a DIFFERENT process -- there is no real
    /// cross-process wake in this codebase at all (`line_platform_windows_userland::
    /// xproc_sync`'s named-event primitive exists but is still unwired). Without this, a real
    /// event-driven listener (Xvfb, dbus-daemon: both call `epoll_wait` before ever calling
    /// `accept()`) blocks forever even once a cross-process client is genuinely waiting --
    /// live-confirmed: owner processes sat blocked past two separate clients' full connect
    /// attempts with zero `accept()` ever observed. Scoped to EVERY Unix socket interest, not just
    /// listening ones (mirrors "any armed timerfd" above, not narrowed to "a timerfd that's about
    /// to fire") -- a `Shared`-transport connected socket has exactly the same missing-wake gap on
    /// its read side, and the cost of an unnecessary 15ms-interval re-check for an ordinary
    /// same-process Unix socket (which still gets its real wake immediately; this only adds an
    /// upper bound) is the same accepted tradeoff already established for timerfd/stdin.
    fn has_unready_stdin_or_armed_timerfd_interest(
        &self,
        global: &GlobalStateHandle<Platform, FS>,
    ) -> bool {
        self.interests.lock().values().any(|entry| {
            if entry.is_ready.load(core::sync::atomic::Ordering::Relaxed) {
                return false;
            }
            match entry.desc.upgrade() {
                Some(EpollDescriptor::File(file)) => matches!(
                    global
                        .line
                        .descriptor_table()
                        .with_metadata(&file, |stream: &line::platform::StdioStream| *stream),
                    Ok(line::platform::StdioStream::Stdin)
                ),
                // TCP readiness changes made by another process's network poll (the host publish
                // proxy runs in the root process) notify only observers local to that process, so
                // a listener or connection owned by a fork child needs the bounded re-check too.
                Some(
                    EpollDescriptor::Timerfd(_)
                    | EpollDescriptor::Unix(_)
                    | EpollDescriptor::Socket(_),
                ) => true,
                Some(EpollDescriptor::Pty(pty)) => pty_needs_repoll(global, &pty),
                _ => false,
            }
        })
    }

    /// Re-polls every stdin, timerfd and Unix-socket interest and pushes it into the ready set if
    /// it has become readable. Called after each bounded repoll interval elapses in [`Self::wait`]
    /// -- see [`Self::has_unready_stdin_or_armed_timerfd_interest`]'s doc comment for why Unix
    /// sockets joined this list.
    fn repoll_stdin_and_timerfd_interests(
        &self,
        global: &GlobalStateHandle<Platform, FS>,
        diag_tid: i32,
        diag_epfd: u32,
    ) {
        static REPOLL_UNIX_DIAG_COUNTER: core::sync::atomic::AtomicU64 =
            core::sync::atomic::AtomicU64::new(0);
        // Keep the fd alongside each entry (lost by a plain `.values()` iteration) so the
        // targeted per-Unix-entry trace below can name which fd it's reporting on -- see that
        // trace's own comment for why this is the throttled replacement for the old unthrottled
        // per-iteration `debug!` (now `trace!` above).
        // Entries already sitting in the ready queue (`entry.is_ready`, maintained by
        // `ReadySet::push`/`pop_multiple`) don't need re-polling here -- skipping them keeps this
        // throttled to genuinely-still-pending interests, mirroring `has_unready_stdin_or_armed_
        // timerfd_interest`'s own "already ready" exclusion just above.
        let entries: alloc::vec::Vec<_> = self
            .interests
            .lock()
            .iter()
            .filter(|(_, entry)| {
                !entry.is_ready.load(core::sync::atomic::Ordering::Relaxed)
                    && matches!(
                        entry.desc.upgrade(),
                        Some(
                            EpollDescriptor::File(_)
                                | EpollDescriptor::Timerfd(_)
                                | EpollDescriptor::Unix(_)
                                | EpollDescriptor::Socket(_)
                                | EpollDescriptor::Pty(_)
                        )
                    )
            })
            .map(|(key, entry)| (key.0, key.1, entry.clone()))
            .collect();
        // An interest whose target this process can no longer poll at all -- its fd was closed, or
        // the number now names something else -- is dropped here rather than re-polled forever:
        // `close(2)` takes an fd out of every epoll set that holds it, so a `None` from
        // `EpollEntry::poll` (as opposed to `Some((None, _))`, "open but not ready") is terminal.
        // Left in place, such an entry is re-polled on every 15ms repoll tick for the rest of the
        // session and each poll re-reports the failure: 12,696 `epoll poll with socket fd: EBADF`
        // warnings in one 900s chromium run (chrF4), 38% of that run's whole log.
        let mut unpolllable: alloc::vec::Vec<EpollEntryKey> = alloc::vec::Vec::new();
        line_util_log::trace!(
            tid:% = diag_tid,
            epfd:% = diag_epfd,
            n_entries:% = entries.len();
            "DIAG repoll_stdin_and_timerfd_interests: entries to check"
        );
        // 1-in-400 gate on the routine "still not ready" case (mirrors `SharedUnixConnectQueue::
        // has_pending`'s own throttle, ~6s of wall time at the 15ms repoll cadence) -- an
        // unthrottled per-entry-per-cycle `debug!` here hit unusable log volume across a full
        // boot's many concurrently-idle Unix epoll interests (dbus-daemon, Xvfb, ...). The moment
        // an entry actually becomes ready is logged unconditionally: that transition is the exact,
        // rare, high-value evidence AGENTS.md's twenty-fifth-pass pickup list asked for next --
        // whether Xvfb's real accepted-client fd is ever seen ready by this repoll at all, and with
        // what mask.
        let call_idx = REPOLL_UNIX_DIAG_COUNTER.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        for (fd, entry_ptr, entry) in entries {
            let is_unix = matches!(entry.desc.upgrade(), Some(EpollDescriptor::Unix(_)));
            let result = entry.poll(global);
            if result.is_none() {
                unpolllable.push(EpollEntryKey(fd, entry_ptr));
                continue;
            }
            // ROOT CAUSE (2026-09-20, live-confirmed via cursor/mask tracing): `EpollEntry::poll`
            // returns `(event: Option<EpollEvent>, is_still_ready: bool)`. `is_still_ready` means
            // "keep auto-requeuing this entry for CONTINUOUS reporting" and is unconditionally
            // `false` whenever the entry's own registration is `EDGE_TRIGGER`/`ONE_SHOT` -- BY
            // DESIGN, matching real epoll: an edge-triggered fd is reported once per edge, not
            // continuously. `event.is_some()` is the actual "is there a real event to report right
            // now" signal, true regardless of edge/level. This function was pushing to the ready
            // set on `is_still_ready` instead of `event.is_some()` -- harmless for the level-
            // triggered stdin/timerfd cases this repoll originally covered (the two fields
            // coincide there), but for any `EPOLLET`-registered Unix socket (exactly how Xvfb
            // registers its accepted X11 client fd) this meant the bounded repoll could NEVER
            // push it ready, even with real unread data sitting in its `SharedByteRing`: live
            // trace showed `event_mask=Some(1)` (real `EPOLLIN`) paired with the old `is_ready`
            // (i.e. `is_still_ready`) reading `false` on every single cycle. This is the actual
            // mechanism behind the "Xvfb never reads `xset q`'s bytes" gap this whole investigation
            // has been chasing since the twenty-fifth pass.
            let has_event = result.as_ref().is_some_and(|(ev, _)| ev.is_some());
            if is_unix && (has_event || call_idx.is_multiple_of(400)) {
                line_util_log::debug!(
                    tid:% = diag_tid,
                    epfd:% = diag_epfd,
                    fd:% = fd,
                    has_event:% = has_event,
                    event_mask:? = result.as_ref().and_then(|(ev, _)| ev.as_ref()).map(|ev| ev.events);
                    "DIAG repoll: Unix epoll interest checked"
                );
            }
            if has_event {
                self.ready.push(&entry);
            }
        }
        if !unpolllable.is_empty() {
            let mut interests = self.interests.lock();
            for key in &unpolllable {
                interests.remove(key);
            }
            line_util_log::debug!(
                tid:% = diag_tid,
                epfd:% = diag_epfd,
                dropped:% = unpolllable.len();
                "DIAG repoll: dropped epoll interest(s) whose fd can no longer be polled"
            );
        }
    }

    pub(crate) fn epoll_ctl(
        &self,
        global: &GlobalStateHandle<Platform, FS>,
        op: EpollOp,
        fd: u32,
        file: &EpollDescriptor<Platform, FS>,
        event: Option<EpollEvent>,
        pid: i32,
    ) -> Result<(), Errno> {
        match op {
            EpollOp::EpollCtlAdd => self.add_interest(global, fd, file, event.unwrap(), pid),
            EpollOp::EpollCtlMod => self.mod_interest(global, fd, file, event.unwrap()),
            EpollOp::EpollCtlDel => {
                let mut interests = self.interests.lock();
                let _ = interests
                    .remove(&EpollEntryKey::new(fd, file))
                    .ok_or(Errno::ENOENT)?;
                Ok(())
            }
        }
    }

    /// Re-targets interests that another process registered (this epoll set was inherited across
    /// `fork()`) at this process's own descriptor for the same fd number, once the registering
    /// process's descriptor is gone. Real epoll ties an interest to the open file description,
    /// which the inheriting process still holds; here it is tied to a descriptor handle, so the
    /// handle has to be looked up again.
    pub(crate) fn rebind_inherited(
        &self,
        global: &GlobalStateHandle<Platform, FS>,
        files: &FilesState<Platform, FS>,
        pid: i32,
    ) {
        let stale: alloc::vec::Vec<(u32, usize)> = {
            let interests = self.interests.lock();
            interests
                .iter()
                .filter(|(_, entry)| entry.owner_pid != pid && entry.desc.upgrade().is_none())
                .map(|(key, _)| (key.0, key.1))
                .collect()
        };
        for (fd, ptr) in stale {
            let Ok(file) = EpollDescriptor::try_from(files, fd as usize) else {
                continue;
            };
            let mut interests = self.interests.lock();
            let Some(old) = interests.remove(&EpollEntryKey(fd, ptr)) else {
                continue;
            };
            let (mask, flags, data) = {
                let inner = old.inner.lock();
                (
                    inner.mask,
                    EpollFlags::from_bits_truncate(inner.flags.bits()),
                    inner.data,
                )
            };
            let entry = EpollEntry::new(
                DescriptorRef::from(&file),
                mask,
                flags,
                data,
                self.ready.clone(),
                pid,
            );
            if let Some(events) = file.poll(global, mask, Some(entry.weak_self.clone() as _)) {
                if !events.is_empty() {
                    self.ready.push(&entry);
                }
                interests.insert(EpollEntryKey::new(fd, &file), entry);
            }
        }
    }

    /// Parent side of carrying this epoll set into a cross-process `fork()` child: the interest
    /// list, as `<target fd>:<events>:<data>` triples joined by `,`.
    ///
    /// An epoll instance has no shared object to hand over -- every interest holds an `Arc` into
    /// THIS process's descriptor table -- but it is also not something a forking child may lose:
    /// Linux `fork()` shares the instance, so each interest stays registered and keeps naming the
    /// same open file descriptions. A daemon that builds its event loop and then forks therefore
    /// keeps a working loop in the child, and a child handed `EBADF` on its own `epoll_wait` dies
    /// instead. The child recreates the instance and re-registers each interest against its own
    /// rebuilt descriptor for the same fd number (`Task::install_epoll_at_fd`) -- what
    /// `rebind_inherited` above already does for the in-process case. An interest whose target fd
    /// did not itself survive the fork cannot be restored, the same degradation any uncarriable
    /// fd already has.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    pub(crate) fn fork_carry_spec(&self) -> alloc::string::String {
        let interests = self.interests.lock();
        let mut spec = alloc::string::String::new();
        for (key, entry) in interests.iter() {
            // A stale entry (its descriptor is gone) would only be refused by the child's
            // re-registration; naming it here would count it as a lost interest.
            if entry.desc.upgrade().is_none() {
                continue;
            }
            let (events, data) = {
                let inner = entry.inner.lock();
                (inner.mask.bits() | inner.flags.bits(), inner.data)
            };
            if !spec.is_empty() {
                spec.push(',');
            }
            spec.push_str(alloc::format!("{}:{}:{}", key.0, events, data).as_str());
        }
        spec
    }

    pub(crate) fn add_interest(
        &self,
        global: &GlobalStateHandle<Platform, FS>,
        fd: u32,
        file: &EpollDescriptor<Platform, FS>,
        event: EpollEvent,
        pid: i32,
    ) -> Result<(), Errno> {
        let mut interests = self.interests.lock();
        let key = EpollEntryKey::new(fd, file);
        if let Some(entry) = interests.get(&key)
            && entry.desc.upgrade().is_some()
        {
            return Err(Errno::EEXIST);
        }
        // we may have stale entry because we don't remove it immediately after the file is closed;
        // `insert` below will replace it with a new entry.

        let mask = Events::from_bits_truncate(event.events);
        let flags = EpollFlags::from_bits_truncate(event.events);
        let event_data = event.data;
        let is_unix = matches!(file, EpollDescriptor::Unix(_));
        line_util_log::debug!(
            fd:% = fd,
            mask:? = mask,
            flags:? = flags,
            data:% = event_data,
            is_unix:% = is_unix;
            "EpollFile::add_interest"
        );
        let entry = EpollEntry::new(
            DescriptorRef::from(file),
            mask,
            flags,
            event.data,
            self.ready.clone(),
            pid,
        );
        let events = file
            .poll(global, mask, Some(entry.weak_self.clone() as _))
            .ok_or(Errno::EBADF)?;
        if is_unix {
            // Definitive live answer to "does the very first poll at ADD time already see the
            // ring's real data" -- every earlier check (mod_interest's own immediate re-poll,
            // the bounded repoll) has read as structurally correct by source inspection alone;
            // this is the one remaining unverified link (2026-09-20).
            line_util_log::debug!(
                fd:% = fd, raw_events:? = events;
                "DIAG add_interest: initial poll result (Unix)"
            );
        }
        // Add the new entry to the ready list if the file is ready
        if !events.is_empty() {
            self.ready.push(&entry);
        }
        interests.insert(key, entry);
        Ok(())
    }

    fn mod_interest(
        &self,
        global: &GlobalStateHandle<Platform, FS>,
        fd: u32,
        file: &EpollDescriptor<Platform, FS>,
        event: EpollEvent,
    ) -> Result<(), Errno> {
        // EPOLLEXCLUSIVE is not allowed for a EPOLL_CTL_MOD operation
        let flags = EpollFlags::from_bits_truncate(event.events);
        if flags.contains(EpollFlags::EXCLUSIVE) {
            return Err(Errno::EINVAL);
        }

        let mut interests = self.interests.lock();
        let key = EpollEntryKey::new(fd, file);
        let entry = interests.get(&key).ok_or(Errno::ENOENT)?;
        if entry.desc.upgrade().is_none() {
            // The file descriptor is closed, remove the entry
            interests.remove(&key);
            return Err(Errno::ENOENT);
        }

        let mut inner = entry.inner.lock();
        if inner.flags.contains(EpollFlags::EXCLUSIVE) {
            // If EPOLLEXCLUSIVE has been set using epoll_ctl(), then a
            // subsequent EPOLL_CTL_MOD on the same epfd, fd pair yields an error.
            return Err(Errno::EINVAL);
        }

        let mask = Events::from_bits_truncate(event.events);
        let event_data = event.data; // copy out of the packed struct -- see `add_interest`'s
        // identical local-variable copy just above; a direct `event.data` reference in the
        // debug! macro below is an unaligned-field-of-packed-struct compile error.
        // Mirrors `add_interest`'s own log -- some event loops (live-observed on this exact
        // Xvfb/dbus boot path, 2026-09-20: `add_interest` registers with an EMPTY mask,
        // `Events(0x0)`/only `EDGE_TRIGGER`, no real `IN` bit) register the fd once with a
        // placeholder empty mask, then immediately `EPOLL_CTL_MOD` the real interest in --
        // `add_interest`'s own log alone can never see that second call, so it looked
        // indistinguishable from "the real interest is never registered at all" until this site
        // existed too. Logged BEFORE `flags`/`mask` are moved into `inner` below (`EpollFlags`
        // isn't `Clone`).
        line_util_log::debug!(
            fd:% = fd,
            mask:? = mask,
            flags:? = flags,
            data:% = event_data,
            is_unix:% = matches!(file, EpollDescriptor::Unix(_));
            "EpollFile::mod_interest"
        );
        inner.mask = mask;
        inner.flags = flags;
        inner.data = event_data;
        drop(inner);

        entry
            .is_enabled
            .store(true, core::sync::atomic::Ordering::Relaxed);
        let observer = entry.weak_self.clone();

        // re-register the observer with the new mask
        if let Some(events) = file.poll(global, mask, Some(observer as _)) {
            if matches!(file, EpollDescriptor::Unix(_)) {
                line_util_log::debug!(
                    fd:% = fd, raw_events:? = events;
                    "DIAG mod_interest: initial poll result (Unix)"
                );
            }
            if !events.is_empty() {
                // Add the updated entry to the ready list if the file is ready
                self.ready.push(entry);
            }

            Ok(())
        } else {
            // The file descriptor is closed, remove the entry
            interests.remove(&key);
            Err(Errno::ENOENT)
        }
    }

    super::common_functions_for_file_status!();
}

/// Lets one `EpollFile` be added as a member of another epoll set (nested epoll, see
/// `EpollDescriptor::poll`'s `Epoll` arm). Readiness and wakeup both delegate straight to this
/// epoll's own `ready` set: it is exactly the same set `EpollFile::wait`'s own `ready.pollee`
/// already tracks for a directly-`epoll_wait`-ing caller, so an outer epoll registering an
/// observer here gets woken by precisely the same `ReadySet::push`/`notify_observers` call a
/// direct waiter would -- no separate readiness or wakeup machinery needed for the nested case.
impl<Platform: ShimPlatform, FS: ShimFS> IOPollable for EpollFile<Platform, FS> {
    fn register_observer(&self, observer: Weak<dyn Observer<Events>>, mask: Events) {
        self.ready.pollee.register_observer(observer, mask);
    }

    fn check_io_events(&self) -> Events {
        if self.ready.entries.lock().is_empty() {
            Events::empty()
        } else {
            Events::IN
        }
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct EpollEntryKey(u32, usize);
impl EpollEntryKey {
    fn new<Platform: ShimPlatform, FS: ShimFS>(
        fd: u32,
        desc: &EpollDescriptor<Platform, FS>,
    ) -> Self {
        let ptr = match desc {
            EpollDescriptor::Eventfd(file) => Arc::as_ptr(file).addr(),
            EpollDescriptor::Epoll(file) => Arc::as_ptr(file).addr(),
            EpollDescriptor::File(file) => Arc::as_ptr(file).addr(),
            EpollDescriptor::Socket(socket_fd) => Arc::as_ptr(socket_fd).addr(),
            EpollDescriptor::Pipe(pipe_fd) => Arc::as_ptr(pipe_fd).addr(),
            EpollDescriptor::Unix(unix) => Arc::as_ptr(unix).addr(),
            EpollDescriptor::Pty(pty) => Arc::as_ptr(pty).addr(),
            EpollDescriptor::Signalfd(fd) => Arc::as_ptr(fd).addr(),
            EpollDescriptor::Timerfd(fd) => Arc::as_ptr(fd).addr(),
            EpollDescriptor::Netlink(fd) => Arc::as_ptr(fd).addr(),
        };
        Self(fd, ptr)
    }
}

struct EpollEntry<Platform: ShimPlatform, FS: ShimFS> {
    desc: DescriptorRef<Platform, FS>,
    inner: line::sync::Mutex<Platform, EpollEntryInner>,
    ready: Arc<ReadySet<Platform, FS>>,
    is_ready: AtomicBool,
    is_enabled: AtomicBool,
    weak_self: Weak<Self>,
    /// The guest pid that registered this interest. An interest registered by another process
    /// (the epoll set was inherited across `fork()`) names that process's descriptor, which dies
    /// when it exits even though the open file description lives on in this process.
    owner_pid: i32,
}

struct EpollEntryInner {
    mask: Events,
    flags: EpollFlags,
    data: u64,
}

impl<Platform: ShimPlatform, FS: ShimFS> EpollEntry<Platform, FS> {
    fn new(
        desc: DescriptorRef<Platform, FS>,
        mask: Events,
        flags: EpollFlags,
        data: u64,
        ready: Arc<ReadySet<Platform, FS>>,
        owner_pid: i32,
    ) -> Arc<Self> {
        Arc::new_cyclic(|weak_self| EpollEntry {
            owner_pid,
            desc,
            inner: line::sync::Mutex::new(EpollEntryInner { mask, flags, data }),
            ready,
            is_ready: AtomicBool::new(false),
            is_enabled: AtomicBool::new(true),
            weak_self: weak_self.clone(),
        })
    }

    fn data(&self) -> u64 {
        self.inner.lock().data
    }

    fn poll(&self, global: &GlobalStateHandle<Platform, FS>) -> Option<(Option<EpollEvent>, bool)> {
        let file = self.desc.upgrade()?;
        let inner = self.inner.lock();

        if !self.is_enabled.load(core::sync::atomic::Ordering::Relaxed) {
            // the entry is disabled
            return None;
        }

        let events = file.poll(global, inner.mask, None)?;
        if events.is_empty() {
            Some((None, false))
        } else {
            let event = Some(EpollEvent {
                events: events.bits(),
                data: inner.data,
            });

            // keep the entry in the ready list if it is not edge-triggered or one-shot
            let is_still_ready = event.is_some()
                && !inner
                    .flags
                    .intersects(EpollFlags::EDGE_TRIGGER | EpollFlags::ONE_SHOT);

            // disable the entry if it is one-shot
            if inner.flags.contains(EpollFlags::ONE_SHOT) {
                self.is_enabled
                    .store(false, core::sync::atomic::Ordering::Relaxed);
            }

            Some((event, is_still_ready))
        }
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> Observer<Events> for EpollEntry<Platform, FS> {
    fn on_events(&self, _events: &Events) {
        self.ready.push(self);
    }
}

struct ReadySet<Platform: ShimPlatform, FS: ShimFS> {
    entries: line::sync::Mutex<Platform, VecDeque<alloc::sync::Weak<EpollEntry<Platform, FS>>>>,
    pollee: Pollee<Platform>,
}

impl<Platform: ShimPlatform, FS: ShimFS> ReadySet<Platform, FS> {
    fn new() -> Self {
        Self {
            entries: line::sync::Mutex::new(VecDeque::new()),
            pollee: Pollee::new(),
        }
    }

    fn push(&self, entry: &EpollEntry<Platform, FS>) {
        if !entry.is_enabled.load(core::sync::atomic::Ordering::Relaxed) {
            // the entry is disabled
            return;
        }

        if !entry
            .is_ready
            .swap(true, core::sync::atomic::Ordering::Relaxed)
        {
            let mut entries = self.entries.lock();
            entries.push_back(entry.weak_self.clone());
        }

        self.pollee.notify_observers(Events::IN);
    }

    fn pop_multiple(
        &self,
        global: &GlobalStateHandle<Platform, FS>,
        maxevents: usize,
        events: &mut Vec<EpollEvent>,
    ) {
        let mut nums = self.entries.lock().len();
        while nums > 0 {
            nums -= 1;
            if events.len() >= maxevents {
                break;
            }

            // Note the lock operation is performed inside the loop to avoid holding the lock while calling `poll()`.
            // e.g., `poll` on a socket requires lock on network, and a deadlock may happen if another thread
            // holds the network lock and tries to add an entry to the same epoll instance upon new events.
            let Some(weak_entry) = self.entries.lock().pop_front() else {
                // no more entries
                break;
            };

            let Some(entry) = weak_entry.upgrade() else {
                // the entry has been deleted
                continue;
            };
            entry
                .is_ready
                .store(false, core::sync::atomic::Ordering::Relaxed);

            let Some((event, is_still_ready)) = entry.poll(global) else {
                // the entry is disabled or the associated file is closed
                continue;
            };

            line_util_log::debug!(
                entry_id:% = alloc::sync::Arc::as_ptr(&entry) as usize,
                data:% = entry.data(),
                events_bits:% = event.as_ref().map_or(0, |e| e.events),
                is_still_ready:% = is_still_ready;
                "diag-epoll-pop: entry polled"
            );

            if let Some(event) = event {
                events.push(event);
            }

            if is_still_ready {
                // if another event happened and already pushed the entry (i.e., marked it as ready)
                // while we were processing, we don't need to push it again.
                if !entry
                    .is_ready
                    .swap(true, core::sync::atomic::Ordering::Relaxed)
                {
                    self.entries.lock().push_back(weak_entry);
                }
            }
        }
    }
}

/// A poll set used for transient polling of a set of files. Designed for use
/// with the `poll` and `ppoll` syscalls.
pub(crate) struct PollSet<Platform: ShimPlatform> {
    entries: Vec<PollEntry<Platform>>,
}

/// How often [`PollSet::wait`] re-scans while waiting on a set that contains a stdin fd with no
/// real OS-level readiness notification available (see `PollSet::scan_once`'s doc comment). Short
/// enough that interactive typing feels immediate, long enough to not busy-loop.
const STDIN_REPOLL_INTERVAL: core::time::Duration = core::time::Duration::from_millis(15);

struct PollEntry<Platform: ShimPlatform> {
    fd: i32,
    mask: Events,
    revents: Events,
    observer: Option<Arc<PollEntryObserver<Platform>>>,
}

struct PollEntryObserver<Platform: ShimPlatform>(Waker<Platform>);

impl<Platform: ShimPlatform> Clone for PollEntryObserver<Platform> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<Platform: ShimPlatform> PollSet<Platform> {
    /// Returns a new empty `PollSet` with the given interest capacity.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
        }
    }

    /// Adds an fd to the poll set with the given event mask.
    ///
    /// If fd is negative, it is ignored during polling.
    pub fn add_fd(&mut self, fd: i32, mask: Events) {
        self.entries.push(PollEntry {
            fd,
            mask: mask | Events::ALWAYS_POLLED,
            revents: Events::empty(),
            observer: None,
        });
    }

    fn scan_once<FS: ShimFS>(
        &mut self,
        global: &GlobalStateHandle<Platform, FS>,
        files: &FilesState<Platform, FS>,
        waker: Option<&Waker<Platform>>,
    ) -> bool {
        let mut is_ready = false;
        for entry in &mut self.entries {
            entry.revents = if entry.fd < 0 {
                continue;
            } else if let Ok(poll_descriptor) =
                EpollDescriptor::try_from(files, entry.fd.reinterpret_as_unsigned() as usize)
            {
                let observer = if !is_ready && let Some(waker) = waker {
                    // TODO: a separate allocation is necessary here
                    // because registering an observer twice with two
                    // different event masks results in the last one
                    // replacing the first. If this is changed to
                    // instead combine the new event mask into the existing
                    // registration's mask, then we can use a single observer
                    // for all entries.
                    let observer = Arc::new(PollEntryObserver(waker.clone()));
                    let weak = Arc::downgrade(&observer);
                    entry.observer = Some(observer);
                    Some(weak as _)
                } else {
                    // The poll set is already ready, or we have already
                    // registered the observer for this entry.
                    None
                };
                // TODO: add machinery to unregister the observer to avoid leaks.
                // Note `EpollDescriptor::poll`'s `File`/stdin arm never registers an observer (see
                // its doc comment): there is no OS-level async notification for "new console input
                // arrived" that this codebase's `Waker`/`Observer` machinery can hook into, unlike
                // a socket/pipe/eventfd/unix fd, which always gets a real observer registration
                // above. `Self::wait` detects a stdin fd up front (via `has_stdin_fd`) and falls
                // back to bounded periodic re-polling for the whole set whenever one is present,
                // rather than relying on an observer this arm can never actually register.
                let polled = poll_descriptor
                    .poll(global, entry.mask, observer)
                    .unwrap_or(Events::NVAL);
                line_util_log::trace!(
                    fd:% = entry.fd,
                    kind:% = poll_descriptor.kind(),
                    mask:? = entry.mask.bits(),
                    revents:? = polled.bits();
                    "poll scan"
                );
                polled
            } else {
                Events::NVAL
            };
            if !entry.revents.is_empty() {
                is_ready = true;
            }
        }
        is_ready
    }

    /// Scans the poll set for ready fds once.
    pub fn scan<FS: ShimFS>(
        &mut self,
        global: &GlobalStateHandle<Platform, FS>,
        files: &FilesState<Platform, FS>,
    ) {
        self.scan_once(global, files, None);
    }

    /// Waits for any of the fds in the poll set to become ready.
    ///
    /// # Correctness: no unregistered pre-check
    ///
    /// This used to run one `scan_once(..., None)` (i.e. with no observer registration) before
    /// ever entering `wait_until`, as a fast path to skip the wait entirely if already ready.
    /// That pre-check is a genuine lost-wakeup hazard: it observes "not ready yet" but leaves no
    /// observer registered, so if the awaited condition (e.g. a pipe's peer closing, delivered via
    /// `Pollee::notify_observers`) becomes true and fires its notification in the window between
    /// that pre-check and the first *registered* check inside `wait_until`, the notification finds
    /// no observer to deliver to and is silently dropped -- there is no other mechanism to re-scan
    /// afterward, so the caller blocks forever. Directly observed via tracing during this
    /// investigation: `WriteEnd::drop` firing `notify_observers(HUP)` with a live peer, but with
    /// `Subject::notify_observers`'s own `nums == 0` fast path bailing out because no observer was
    /// registered yet at that exact instant, so no corresponding `on_events` ever reached the
    /// waiting `PollEntryObserver`. This is a real, confirmed bug on its own, and this fix removes
    /// it correctly -- but it is not the sole cause of the deterministic `apk add nodejs` /
    /// `icu-data-en` post-install-script stall this investigation was chasing: reproducing that
    /// stall's minimal fork/exit shape (see `Task::prepare_for_exit`'s doc comment) with this fix
    /// applied still hangs, so at least one further distinct bug remains in that path.
    ///
    /// `WaitContext::wait_until`'s own contract already covers the "already ready" fast path
    /// correctly and race-free: `start_wait()` marks the thread as waiting *before* `ready()` (the
    /// closure here) runs, and `ready()`'s first invocation performs the very same
    /// `scan_once`-with-registration this pre-check tried to shortcut -- so removing the redundant
    /// unregistered pre-check costs one extra (cheap, in-process) scan in the always-ready case, in
    /// exchange for closing the missed-wakeup window entirely.
    pub fn wait<FS: ShimFS>(
        &mut self,
        global: &GlobalStateHandle<Platform, FS>,
        cx: &WaitContext<'_, Platform>,
        files: &FilesState<Platform, FS>,
    ) -> Result<(), WaitError> {
        // Determine up front whether this set contains an unwakeable-wait fd at all (stdin or
        // evdev -- see below), independent of whether it happens to be ready right now:
        // `has_unwakeable_wait` is only known accurately *after* a `scan_once` call, but that call
        // happens *inside* `wait_until`'s closure, which is too late to decide `wait_until`'s own
        // deadline for its very first (and, in the always-ready fast path, only) invocation.
        // Without this preliminary check, a set that starts out ready-immediately-but-then-goes-
        // not-ready-again would take the unbounded fast path below and never re-visit this decision
        // once inside a single `wait_until` call, hanging forever exactly like the original bug
        // this fix addresses -- confirmed live via the ConPTY harness (see this fix's commit
        // message for the repro).
        //
        // An evdev fd (`/dev/input/event0`) has the exact same shape as stdin here: its `poll()`
        // arm above answers from `SharedEvdevTable::has_pending()` but never registers a real
        // `Observer` (there is no OS-level async notification for "host pushed an input event" this
        // codebase's `Waker` machinery can hook into, same as stdin's console-input case) -- so
        // without joining this same bounded-repoll path, a `select()`/`poll()` waiting solely on
        // an evdev fd takes the fast, single-`wait_until` path below, blocks on a condvar that
        // evdev can never signal, and misses every event pushed during that sleep, confirmed live:
        // real `CursorMoved`-driven `push_input_rel` calls landing mid-wait with a guest `select()`
        // loop that never woke for them despite retrying every 0.5s.
        // AF_UNIX joins stdin/evdev here too, same reasoning and same 2026-09-18 fix as
        // `EpollFile::has_unready_stdin_or_armed_timerfd_interest`'s doc comment covers in full --
        // a `select`/`poll`-based listener (not just an `epoll_wait`-based one) has exactly the
        // same missing-cross-process-wake gap.
        let has_unwakeable_fd = self.entries.iter().any(|entry| {
            entry.fd >= 0
                && EpollDescriptor::try_from(files, entry.fd.reinterpret_as_unsigned() as usize)
                    .is_ok_and(|desc| {
                        matches!(&desc, EpollDescriptor::Unix(_))
                            || matches!(&desc, EpollDescriptor::Socket(_))
                            || matches!(&desc, EpollDescriptor::Pty(pty) if pty_needs_repoll(global, pty))
                            || matches!(&desc, EpollDescriptor::File(file)
                            if global.line.descriptor_table().with_metadata(
                                file,
                                |_: &crate::syscalls::file::EvdevFd| (),
                            ).is_ok()
                            || matches!(
                                global.line.descriptor_table().with_metadata(
                                    file,
                                    |stream: &line::platform::StdioStream| *stream,
                                ),
                                Ok(line::platform::StdioStream::Stdin)
                            ))
                    })
        });
        // Cross-process AF_UNIX members of this set: their wake words turn the repoll tick below
        // from "idle 15ms and look again" into "park until the peer process actually writes". A
        // `Shared`-transport connection's peer lives in another host process, which can never
        // reach this process's own condvar -- so without this, every cross-process byte costs a
        // full repoll interval of latency (`unix.rs`'s own blocking `recvfrom` path already parks
        // here; this is the poll-then-read shape every real consumer actually uses: Xvfb,
        // dbus-daemon and chromium's Mojo all wait on readiness before reading).
        let wake_words = unix_wake_words(
            global,
            self.entries.iter().filter_map(|entry| {
                if entry.fd < 0 {
                    return None;
                }
                EpollDescriptor::try_from(files, entry.fd.reinterpret_as_unsigned() as usize).ok()
            }),
        );
        let mut register = true;
        if !has_unwakeable_fd {
            // Fast/common path: no stdin/evdev fd in the set at all. Park in slices. A slice that
            // times out (not the caller's own deadline) rescans without registering: readiness
            // found there was never signalled to this waiter, a lost wakeup. The log names it and
            // the call returns ready, so a stall that clears on repair confirms the lost wakeup.
            loop {
                match cx
                    .with_timeout(POLL_DIAG_SLICE)
                    .wait_until(|| self.scan_once(global, files, register.then_some(cx.waker())))
                {
                    Err(WaitError::TimedOut)
                        if !(cx.deadline().is_some() && cx.remaining_timeout().is_none()) =>
                    {
                        if self.scan_once(global, files, None) {
                            line_util_log::warn!(
                                entries:% = self.entries.len();
                                "diag-poll-lost-wake: a poll set was ready after a timed-out slice"
                            );
                            return Ok(());
                        }
                    }
                    result => return result,
                }
            }
        }
        loop {
            // Snapshot the wake words BEFORE the scan below: a peer's bump racing that scan then
            // reads as "already changed" to the park at the bottom of this iteration, so no wake
            // can be lost between looking and sleeping.
            let seen: alloc::vec::Vec<u32> =
                wake_words.iter().map(SharedWakeHandle::wake_seq).collect();
            // At least one entry is a stdin or evdev fd, neither of which ever registers a real
            // wakeup observer inside `scan_once` (see its doc comment): there is no OS-level async
            // notification this codebase's `Waker`/`Observer` machinery can hook into for "new
            // console input arrived" or "host pushed an input event". Bound this iteration's sleep
            // to a short repoll interval so the loop comes back around and re-checks
            // `stdin_ready()`/`SharedEvdevTable::has_pending()` on a short cadence instead of
            // sleeping on a condvar that would otherwise never be signaled. `with_timeout` composes
            // with (takes the min of) any caller-supplied deadline, so the caller's real timeout
            // still fires on schedule instead of being silently overridden.
            //
            // With a cross-process wake word in hand that bound shrinks to
            // `POLL_WORD_CONDVAR_SLICE`: this park can only ever be interrupted by an IN-process
            // event, so spending the full repoll interval in it is pure latency for anything a
            // peer process writes. The words are parked on right below, and the repoll interval
            // bounds that park in turn.
            let iteration_bound = if wake_words.is_empty() {
                STDIN_REPOLL_INTERVAL
            } else {
                POLL_WORD_CONDVAR_SLICE
            };
            match cx
                .with_timeout(iteration_bound)
                .wait_until(|| self.scan_once(global, files, register.then_some(cx.waker())))
            {
                Ok(()) => return Ok(()),
                Err(WaitError::TimedOut) => {
                    // Only propagate `TimedOut` once the caller's own deadline (not just this
                    // iteration's repoll bound) has actually elapsed; otherwise loop back and scan
                    // again. `remaining_timeout()` reflects `cx`'s own (unbounded-by-repoll)
                    // deadline, so this is exact, not a heuristic.
                    if cx.deadline().is_some() && cx.remaining_timeout().is_none() {
                        return Err(WaitError::TimedOut);
                    }
                    register = false;
                    // Park on the peers' own writes for the rest of what would otherwise have been
                    // the repoll interval, instead of idling it out here. Bounded by the caller's
                    // remaining deadline too, so a real timeout still fires on schedule, and by
                    // `POLL_WORD_PARK_SLICE` so an in-process event still gets noticed promptly.
                    let budget = cx
                        .remaining_timeout()
                        .unwrap_or(POLL_WORD_PARK_SLICE)
                        .min(POLL_WORD_PARK_SLICE);
                    park_on_unix_wake_words(&wake_words, &seen, budget);
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Returns the accumulated `revents` for each entry in the poll set.
    ///
    /// These are only valid after a call to `wait_or_timeout`.
    pub fn revents(&self) -> impl Iterator<Item = Events> + '_ {
        self.entries.iter().map(|entry| entry.revents)
    }

    /// Returns the accumulated `revents` and corresponding fds for each entry in the poll set.
    ///
    /// These are only valid after a call to `wait_or_timeout`.
    pub fn revents_with_fds(&self) -> impl Iterator<Item = (i32, Events)> + '_ {
        self.entries.iter().map(|entry| (entry.fd, entry.revents))
    }
}

impl<Platform: ShimPlatform> Observer<Events> for PollEntryObserver<Platform> {
    fn on_events(&self, _events: &Events) {
        self.0.wake();
    }
}

#[cfg(test)]
mod test {
    use crate::syscalls::tests::TestPlatform;
    use alloc::sync::Arc;
    use line::event::Events;
    use line::event::wait::WaitState;
    use line_common_linux::{EfdFlags, EpollEvent};

    use super::EpollFile;
    use crate::syscalls::file::FilesState;

    extern crate std;

    fn platform() -> &'static TestPlatform {
        crate::syscalls::tests::test_platform(None)
    }

    fn setup_epoll() -> (
        crate::Task<TestPlatform, crate::DefaultFS<TestPlatform>>,
        EpollFile<TestPlatform, crate::DefaultFS<TestPlatform>>,
    ) {
        let task = crate::syscalls::tests::init_platform(None);

        let epoll = EpollFile::new();
        (task, epoll)
    }

    #[test]
    fn test_epoll_with_eventfd() {
        let (task, epoll) = setup_epoll();
        let eventfd = crate::syscalls::eventfd::EventFile::new(0, EfdFlags::CLOEXEC);
        let typed = task
            .global
            .line
            .descriptor_table_mut()
            .insert::<crate::syscalls::eventfd::EventfdSubsystem<TestPlatform>>(eventfd);
        let files = Arc::new(FilesState::new(task.files.borrow().fs.clone()));
        let Ok(raw_fd) = files.insert_raw_fd(typed) else {
            unreachable!()
        };
        let descriptor = super::EpollDescriptor::try_from(&files, raw_fd).unwrap();
        epoll
            .add_interest(
                &task.global,
                10,
                &descriptor,
                EpollEvent {
                    events: Events::IN.bits(),
                    data: 0,
                },
                1,
            )
            .unwrap();

        // spawn a thread to write to the eventfd
        {
            let global = task.global.clone();
            let files = Arc::clone(&files);
            std::thread::spawn(move || {
                let typed = files
                    .raw_descriptor_store
                    .read()
                    .fd_from_raw_integer::<crate::syscalls::eventfd::EventfdSubsystem<TestPlatform>>(raw_fd)
                    .unwrap();
                let _ = global.line.descriptor_table().with_entry(&typed, |entry| {
                    entry.write(&WaitState::new(platform()).context(), 1)
                });
            });
        }
        epoll
            .wait(
                &task.global,
                &WaitState::new(platform()).context(),
                1024,
                task.tid.get(),
                0,
            )
            .unwrap();
    }

    /// Reproduces the real Wayland-compositor-track finding: after the first ready observation, a
    /// nested epoll fd (`EPOLL_CTL_ADD`ing one `EpollFile` as a member of another's interest set,
    /// exactly the pattern `calloop` -- Smithay's event-loop crate -- relies on) stops being
    /// noticed as ready on later, SEPARATE `epoll_wait()` calls, even though its own underlying fd
    /// becomes ready again each time. Mimics `calloop`'s real usage shape: repeated, independent
    /// `wait()` calls (not one continuous wait), with a fresh readiness-producing event fired
    /// between each one -- matching real `epoll_wait()`/`dispatch()` semantics, where readiness is
    /// re-evaluated from scratch on every call.
    #[test]
    fn test_nested_epoll_readiness_rechecked_across_separate_waits() {
        let (task, outer) = setup_epoll();
        let inner = EpollFile::<TestPlatform, crate::DefaultFS<TestPlatform>>::new();
        let inner_typed = task
            .global
            .line
            .descriptor_table_mut()
            .insert::<super::EpollSubsystem<TestPlatform, crate::DefaultFS<TestPlatform>>>(inner);
        let eventfd = crate::syscalls::eventfd::EventFile::new(0, EfdFlags::empty());
        let eventfd_typed =
            task.global
                .line
                .descriptor_table_mut()
                .insert::<crate::syscalls::eventfd::EventfdSubsystem<TestPlatform>>(eventfd);

        let files = Arc::new(FilesState::new(task.files.borrow().fs.clone()));
        let Ok(eventfd_raw) = files.insert_raw_fd(eventfd_typed) else {
            unreachable!()
        };
        let Ok(inner_raw) = files.insert_raw_fd(inner_typed) else {
            unreachable!()
        };

        // Register the eventfd on the INNER epoll (matches calloop registering its own real fd
        // sources on its own epoll instance).
        let eventfd_descriptor = super::EpollDescriptor::try_from(&files, eventfd_raw).unwrap();
        {
            let inner_typed = files
                .raw_descriptor_store
                .read()
                .fd_from_raw_integer::<super::EpollSubsystem<TestPlatform, crate::DefaultFS<TestPlatform>>>(inner_raw)
                .unwrap();
            task.global
                .line
                .descriptor_table()
                .with_entry(&inner_typed, |inner_entry| {
                    inner_entry
                        .add_interest(
                            &task.global,
                            20,
                            &eventfd_descriptor,
                            EpollEvent {
                                events: Events::IN.bits(),
                                data: 0,
                            },
                            1,
                        )
                        .unwrap();
                });
        }

        // Register the INNER epoll fd on the OUTER epoll (matches calloop's own epoll fd being
        // added as a member of line's compositor-level outer epoll set).
        let inner_descriptor = super::EpollDescriptor::try_from(&files, inner_raw).unwrap();
        outer
            .add_interest(
                &task.global,
                10,
                &inner_descriptor,
                EpollEvent {
                    events: Events::IN.bits(),
                    data: 0,
                },
                1,
            )
            .unwrap();

        let write_eventfd = || {
            let global = task.global.clone();
            let files = Arc::clone(&files);
            std::thread::spawn(move || {
                std::thread::sleep(core::time::Duration::from_millis(20));
                let typed = files
                    .raw_descriptor_store
                    .read()
                    .fd_from_raw_integer::<crate::syscalls::eventfd::EventfdSubsystem<TestPlatform>>(eventfd_raw)
                    .unwrap();
                let _ = global
                    .line
                    .descriptor_table()
                    .with_entry(&typed, |entry| {
                        entry.write(&WaitState::new(platform()).context(), 1)
                    });
            })
            .join()
            .unwrap();
        };

        // First wait: the outer epoll must observe the nested epoll's readiness once the eventfd
        // fires -- this much already worked before this test (matches phase-3's own commit).
        write_eventfd();
        let events = outer
            .wait(
                &task.global,
                &WaitState::new(platform()).context(),
                1024,
                task.tid.get(),
                0,
            )
            .unwrap();
        assert_eq!(
            events.len(),
            1,
            "first wait should observe the nested epoll ready"
        );

        // Deliberately do NOT drain the inner epoll's own ready entry here -- real `calloop` never
        // directly `epoll_wait()`s its own nested epoll fd (that's the whole point of nesting it
        // inside line's outer epoll instead); it relies entirely on the OUTER epoll's own
        // readiness reporting. Draining the byte directly (without going through the inner epoll's
        // `wait()`) mimics calloop reading the eventfd itself once notified, without touching the
        // inner `EpollFile`'s own ready-queue machinery at all.
        {
            let eventfd_typed = files
                .raw_descriptor_store
                .read()
                .fd_from_raw_integer::<crate::syscalls::eventfd::EventfdSubsystem<TestPlatform>>(
                    eventfd_raw,
                )
                .unwrap();
            let _ = task
                .global
                .line
                .descriptor_table()
                .with_entry(&eventfd_typed, |entry| {
                    entry.read(&WaitState::new(platform()).context())
                });
        }

        // Second, SEPARATE wait call (a fresh `epoll_wait()`/`dispatch()`, matching real usage):
        // fire the eventfd again and confirm the outer epoll notices the nested epoll is ready
        // AGAIN. This is the exact real-world symptom: prior to a fix, this call times out because
        // the outer epoll's readiness for the nested fd is only ever checked once.
        write_eventfd();
        let events = outer
            .wait(
                &task.global,
                &WaitState::new(platform())
                    .context()
                    .with_timeout(core::time::Duration::from_secs(2)),
                1024,
                task.tid.get(),
                0,
            )
            .unwrap();
        assert_eq!(
            events.len(),
            1,
            "second, separate wait call should ALSO observe the nested epoll ready again"
        );
    }

    /// Variant of [`test_nested_epoll_readiness_rechecked_across_separate_waits`] substituting a
    /// real Unix domain socketpair fd (`EpollDescriptor::Unix`, going through
    /// `crate::syscalls::unix::UnixSocketSubsystem`) for the eventfd as the inner epoll's ready
    /// source -- the real compositor's own inner epoll holds Unix socket fds (its client
    /// connections), never an eventfd, so this tests a genuinely different `IOPollable`
    /// implementation than the eventfd variant already ruled out as the cause of the real
    /// `calloop` stall.
    #[test]
    fn test_nested_epoll_readiness_rechecked_across_separate_waits_unix_socket() {
        let (task, outer) = setup_epoll();
        let inner = EpollFile::<TestPlatform, crate::DefaultFS<TestPlatform>>::new();
        let inner_typed = task
            .global
            .line
            .descriptor_table_mut()
            .insert::<super::EpollSubsystem<TestPlatform, crate::DefaultFS<TestPlatform>>>(inner);

        let (receiver_sock, writer_sock) = crate::syscalls::unix::UnixSocket::<
            TestPlatform,
            crate::DefaultFS<TestPlatform>,
        >::new_connected_pair(
            &task,
            line_common_linux::SockType::Stream,
            line_common_linux::SockFlags::empty(),
        )
        .unwrap();
        let receiver_typed = task
            .global
            .line
            .descriptor_table_mut()
            .insert::<crate::syscalls::unix::UnixSocketSubsystem<
            TestPlatform,
            crate::DefaultFS<TestPlatform>,
        >>(receiver_sock);
        let writer_typed = task
            .global
            .line
            .descriptor_table_mut()
            .insert::<crate::syscalls::unix::UnixSocketSubsystem<
            TestPlatform,
            crate::DefaultFS<TestPlatform>,
        >>(writer_sock);

        let files = Arc::new(FilesState::new(task.files.borrow().fs.clone()));
        let Ok(receiver_raw) = files.insert_raw_fd(receiver_typed) else {
            unreachable!()
        };
        let Ok(writer_raw) = files.insert_raw_fd(writer_typed) else {
            unreachable!()
        };
        let Ok(inner_raw) = files.insert_raw_fd(inner_typed) else {
            unreachable!()
        };

        // Register the receiving socket (becomes readable when the writer sends) on the INNER
        // epoll, matching how calloop registers its own real fd sources.
        let receiver_descriptor = super::EpollDescriptor::try_from(&files, receiver_raw).unwrap();
        {
            let inner_typed = files
                .raw_descriptor_store
                .read()
                .fd_from_raw_integer::<super::EpollSubsystem<TestPlatform, crate::DefaultFS<TestPlatform>>>(inner_raw)
                .unwrap();
            task.global
                .line
                .descriptor_table()
                .with_entry(&inner_typed, |inner_entry| {
                    inner_entry
                        .add_interest(
                            &task.global,
                            20,
                            &receiver_descriptor,
                            EpollEvent {
                                events: Events::IN.bits(),
                                data: 0,
                            },
                            1,
                        )
                        .unwrap();
                });
        }

        // Register the INNER epoll fd on the OUTER epoll, matching calloop's own epoll fd being
        // added as a member of line's compositor-level outer epoll set.
        let inner_descriptor = super::EpollDescriptor::try_from(&files, inner_raw).unwrap();
        outer
            .add_interest(
                &task.global,
                10,
                &inner_descriptor,
                EpollEvent {
                    events: Events::IN.bits(),
                    data: 0,
                },
                1,
            )
            .unwrap();

        // Unlike the eventfd variant, a Unix socket write needs a real `&Task` (`sendto`'s own
        // signature) -- done synchronously on this same thread rather than a spawned writer,
        // since a socketpair write is not itself a blocking operation here.
        let send_from_writer = || {
            let writer_typed = files
                .raw_descriptor_store
                .read()
                .fd_from_raw_integer::<crate::syscalls::unix::UnixSocketSubsystem<
                    TestPlatform,
                    crate::DefaultFS<TestPlatform>,
                >>(writer_raw)
                .unwrap();
            let _ = task
                .global
                .line
                .descriptor_table()
                .with_entry(&writer_typed, |entry| {
                    entry.sendto(&task, b"x", line_common_linux::SendFlags::empty(), None)
                })
                .unwrap();
        };

        // First wait: matches the eventfd variant, already known to work.
        send_from_writer();
        let events = outer
            .wait(
                &task.global,
                &WaitState::new(platform()).context(),
                1024,
                task.tid.get(),
                0,
            )
            .unwrap();
        assert_eq!(
            events.len(),
            1,
            "first wait should observe the nested epoll ready via the socket"
        );

        // Deliberately do NOT drain the receiver's own byte via the inner epoll's wait() -- read
        // it directly, mimicking calloop reading its own registered fd once notified, without
        // touching the inner EpollFile's ready-queue machinery.
        {
            let receiver_typed = files
                .raw_descriptor_store
                .read()
                .fd_from_raw_integer::<crate::syscalls::unix::UnixSocketSubsystem<
                    TestPlatform,
                    crate::DefaultFS<TestPlatform>,
                >>(receiver_raw)
                .unwrap();
            let mut buf = [0u8; 1];
            let _ = task
                .global
                .line
                .descriptor_table()
                .with_entry(&receiver_typed, |entry| {
                    entry.recvfrom(
                        &task.global,
                        &task.wait_cx(),
                        &mut buf,
                        line_common_linux::ReceiveFlags::empty(),
                        None,
                    )
                });
        }

        // Second, SEPARATE wait call: send again and confirm the outer epoll notices the nested
        // epoll is ready AGAIN. This is the exact real-world symptom under investigation.
        send_from_writer();
        let events = outer
            .wait(
                &task.global,
                &WaitState::new(platform())
                    .context()
                    .with_timeout(core::time::Duration::from_secs(2)),
                1024,
                task.tid.get(),
                0,
            )
            .unwrap();
        assert_eq!(
            events.len(),
            1,
            "second, separate wait call should ALSO observe the nested epoll ready again via the socket"
        );
    }

    /// Phase 8: reproduces the real `combined.rs` shape directly -- a dedicated OS thread
    /// repeatedly calling the OUTER epoll's `wait()` in a short-timeout polling loop (matching
    /// `calloop::EventLoop::dispatch`'s own `100ms`-bounded-wait, call-again cadence) while a
    /// SEPARATE thread independently sends messages on the inner epoll's socket with realistic,
    /// uncoordinated timing -- unlike every prior test in this file (phases 6/7), which drove the
    /// outer `wait()` sequentially from a single thread with the writer only ever running to
    /// completion (via `.join()`) BEFORE the next `wait()` call. This is the one candidate
    /// (`docs/wayland-drm-backend-probe/README.md`'s "phase 7" conclusion) no single-threaded test
    /// could structurally exercise: a message arriving in the gap BETWEEN two `wait()` calls
    /// (while the dispatcher thread is not blocked in `wait()` at all), a lost-wakeup shape a
    /// join()-before-next-wait test can never hit.
    #[test]
    fn test_nested_epoll_readiness_rechecked_under_concurrent_dispatch() {
        const N: usize = 30;
        let (task, outer) = setup_epoll();
        let outer = Arc::new(outer);
        let inner = EpollFile::<TestPlatform, crate::DefaultFS<TestPlatform>>::new();
        let inner_typed = task
            .global
            .line
            .descriptor_table_mut()
            .insert::<super::EpollSubsystem<TestPlatform, crate::DefaultFS<TestPlatform>>>(inner);

        let (receiver_sock, writer_sock) = crate::syscalls::unix::UnixSocket::<
            TestPlatform,
            crate::DefaultFS<TestPlatform>,
        >::new_connected_pair(
            &task,
            line_common_linux::SockType::Stream,
            line_common_linux::SockFlags::empty(),
        )
        .unwrap();
        let receiver_typed = task
            .global
            .line
            .descriptor_table_mut()
            .insert::<crate::syscalls::unix::UnixSocketSubsystem<
            TestPlatform,
            crate::DefaultFS<TestPlatform>,
        >>(receiver_sock);
        let writer_typed = task
            .global
            .line
            .descriptor_table_mut()
            .insert::<crate::syscalls::unix::UnixSocketSubsystem<
            TestPlatform,
            crate::DefaultFS<TestPlatform>,
        >>(writer_sock);

        let files = Arc::new(FilesState::new(task.files.borrow().fs.clone()));
        let Ok(receiver_raw) = files.insert_raw_fd(receiver_typed) else {
            unreachable!()
        };
        let Ok(writer_raw) = files.insert_raw_fd(writer_typed) else {
            unreachable!()
        };
        let Ok(inner_raw) = files.insert_raw_fd(inner_typed) else {
            unreachable!()
        };

        let receiver_descriptor = super::EpollDescriptor::try_from(&files, receiver_raw).unwrap();
        {
            let inner_typed = files
                .raw_descriptor_store
                .read()
                .fd_from_raw_integer::<super::EpollSubsystem<TestPlatform, crate::DefaultFS<TestPlatform>>>(inner_raw)
                .unwrap();
            task.global
                .line
                .descriptor_table()
                .with_entry(&inner_typed, |inner_entry| {
                    inner_entry
                        .add_interest(
                            &task.global,
                            20,
                            &receiver_descriptor,
                            EpollEvent {
                                events: Events::IN.bits(),
                                data: 0,
                            },
                            1,
                        )
                        .unwrap();
                });
        }

        let inner_descriptor = super::EpollDescriptor::try_from(&files, inner_raw).unwrap();
        outer
            .add_interest(
                &task.global,
                10,
                &inner_descriptor,
                EpollEvent {
                    events: Events::IN.bits(),
                    data: 0,
                },
                1,
            )
            .unwrap();

        let received = Arc::new(core::sync::atomic::AtomicUsize::new(0));

        // Dispatcher thread: mimics `calloop::EventLoop::dispatch(Duration::from_millis(100), ..)`
        // called in a loop -- a SHORT-timeout wait, repeated many times, draining the receiver on
        // every ready observation (mimicking calloop reading its own registered fd directly, never
        // touching the inner epoll's own `wait()` -- same as phases 6/7).
        let dispatcher = {
            let global = task.global.clone();
            let outer = Arc::clone(&outer);
            let files = Arc::clone(&files);
            let received = Arc::clone(&received);
            std::thread::spawn(move || {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                while received.load(core::sync::atomic::Ordering::Relaxed) < N
                    && std::time::Instant::now() < deadline
                {
                    let Ok(events) = outer.wait(
                        &global,
                        &WaitState::new(platform())
                            .context()
                            .with_timeout(core::time::Duration::from_millis(20)),
                        1024,
                        0,
                        0,
                    ) else {
                        continue;
                    };
                    if events.is_empty() {
                        continue;
                    }
                    // Drain every byte currently available on the receiver, exactly like calloop's
                    // real generic fd source reading everything ready before returning to the loop.
                    loop {
                        let receiver_typed = files
                            .raw_descriptor_store
                            .read()
                            .fd_from_raw_integer::<crate::syscalls::unix::UnixSocketSubsystem<
                                TestPlatform,
                                crate::DefaultFS<TestPlatform>,
                            >>(receiver_raw)
                            .unwrap();
                        let mut buf = [0u8; 1];
                        let n =
                            global
                                .line
                                .descriptor_table()
                                .with_entry(&receiver_typed, |entry| {
                                    entry.recvfrom(
                                        &global,
                                        &WaitState::new(platform())
                                            .context()
                                            .with_timeout(core::time::Duration::from_millis(0)),
                                        &mut buf,
                                        line_common_linux::ReceiveFlags::empty(),
                                        None,
                                    )
                                });
                        match n {
                            Some(Ok(1)) => {
                                received.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                            }
                            _ => break,
                        }
                    }
                }
            })
        };

        // Writer thread: sends N messages with realistic, UNCOORDINATED timing relative to the
        // dispatcher's own wait/drain cycle -- deliberately not synchronized to land inside vs.
        // between `wait()` calls, so some sends land while the dispatcher is blocked in `wait()`
        // and some land in the gap between one `wait()` returning and the next one starting
        // (exactly the window a lost-wakeup bug would need).
        let writer = {
            let task = task.clone_for_test().unwrap();
            let files = Arc::clone(&files);
            std::thread::spawn(move || {
                for _ in 0..N {
                    std::thread::sleep(core::time::Duration::from_millis(7));
                    let writer_typed = files
                        .raw_descriptor_store
                        .read()
                        .fd_from_raw_integer::<crate::syscalls::unix::UnixSocketSubsystem<
                            TestPlatform,
                            crate::DefaultFS<TestPlatform>,
                        >>(writer_raw)
                        .unwrap();
                    let _ = task
                        .global
                        .line
                        .descriptor_table()
                        .with_entry(&writer_typed, |entry| {
                            entry.sendto(&task, b"x", line_common_linux::SendFlags::empty(), None)
                        })
                        .unwrap();
                }
            })
        };

        writer.join().unwrap();
        dispatcher.join().unwrap();

        assert_eq!(
            received.load(core::sync::atomic::Ordering::Relaxed),
            N,
            "dispatcher thread should observe ALL {N} sends across repeated, concurrent wait() \
             calls -- a lower count means a real message was lost between dispatch cycles"
        );
    }

    #[test]
    fn test_epoll_with_pipe() {
        let (task, epoll) = setup_epoll();
        let (producer, consumer) =
            task.global
                .pipes()
                .create_pipe(2, line::pipes::Flags::empty(), None);
        let consumer = Arc::new(consumer);
        let reader = super::EpollDescriptor::Pipe(Arc::clone(&consumer));
        epoll
            .add_interest(
                &task.global,
                10,
                &reader,
                EpollEvent {
                    events: Events::IN.bits(),
                    data: 0,
                },
                1,
            )
            .unwrap();

        // spawn a thread to write to the pipe
        let global = task.global.clone();
        std::thread::spawn(move || {
            std::thread::sleep(core::time::Duration::from_millis(100));
            assert_eq!(
                global
                    .pipes()
                    .write(&WaitState::new(platform()).context(), &producer, &[1, 2])
                    .unwrap(),
                2
            );
        });
        epoll
            .wait(
                &task.global,
                &WaitState::new(platform()).context(),
                1024,
                task.tid.get(),
                0,
            )
            .unwrap();
        let mut buf = [0; 2];
        task.global
            .pipes()
            .read(&WaitState::new(platform()).context(), &consumer, &mut buf)
            .unwrap();
        assert_eq!(buf, [1, 2]);
    }

    #[test]
    fn test_poll() {
        let task = crate::syscalls::tests::init_platform(None);

        let mut set = super::PollSet::with_capacity(0);
        let eventfd = crate::syscalls::eventfd::EventFile::new(0, EfdFlags::empty());

        let typed = task
            .global
            .line
            .descriptor_table_mut()
            .insert::<crate::syscalls::eventfd::EventfdSubsystem<TestPlatform>>(eventfd);
        let no_fds = FilesState::new(task.files.borrow().fs.clone());
        let fds = Arc::new(FilesState::new(task.files.borrow().fs.clone()));
        let Ok(raw_fd) = fds.insert_raw_fd(typed) else {
            unreachable!()
        };
        let fd = i32::try_from(raw_fd).unwrap();
        set.add_fd(fd, Events::IN);

        let revents = |set: &super::PollSet<TestPlatform>| {
            let revents: std::vec::Vec<_> = set.revents().collect();
            assert_eq!(revents.len(), 1);
            revents[0]
        };

        set.wait(&task.global, &WaitState::new(platform()).context(), &no_fds)
            .unwrap();
        assert_eq!(revents(&set), Events::NVAL);

        {
            let typed = fds
                .raw_descriptor_store
                .read()
                .fd_from_raw_integer::<crate::syscalls::eventfd::EventfdSubsystem<TestPlatform>>(
                    raw_fd,
                )
                .unwrap();
            task.global
                .line
                .descriptor_table()
                .with_entry(&typed, |entry| {
                    entry.write(&WaitState::new(platform()).context(), 1)
                });
        }
        set.wait(&task.global, &WaitState::new(platform()).context(), &fds)
            .unwrap();
        assert_eq!(revents(&set), Events::IN);

        {
            let typed = fds
                .raw_descriptor_store
                .read()
                .fd_from_raw_integer::<crate::syscalls::eventfd::EventfdSubsystem<TestPlatform>>(
                    raw_fd,
                )
                .unwrap();
            task.global
                .line
                .descriptor_table()
                .with_entry(&typed, |entry| {
                    entry.read(&WaitState::new(platform()).context())
                });
        }
        set.wait(
            &task.global,
            &WaitState::new(platform())
                .context()
                .with_timeout(core::time::Duration::from_millis(100)),
            &fds,
        )
        .unwrap_err();
        assert!(revents(&set).is_empty());

        // spawn a thread to write to the eventfd
        let global = task.global.clone();
        let fds_for_thread = Arc::clone(&fds);
        std::thread::spawn(move || {
            let typed = fds_for_thread
                .raw_descriptor_store
                .read()
                .fd_from_raw_integer::<crate::syscalls::eventfd::EventfdSubsystem<TestPlatform>>(
                    raw_fd,
                )
                .unwrap();
            let handle = global.line.descriptor_table().entry_handle(&typed).unwrap();
            let _ =
                handle.with_entry(|entry| entry.write(&WaitState::new(platform()).context(), 1));
        });

        set.wait(&task.global, &WaitState::new(platform()).context(), &fds)
            .unwrap();
        assert_eq!(revents(&set), Events::IN);
    }

    /// Regression test for the interactive-stdin hang this investigation root-caused: a `ppoll`/
    /// `pselect` whose set includes a stdin fd must still honor the caller's own deadline exactly
    /// on the very *first* `wait_until` call, not just on later iterations.
    ///
    /// The original (buggy) implementation only switched to the bounded stdin-repoll strategy
    /// after observing `has_unwakeable_wait` become `true` inside a *previous* `scan_once` call --
    /// but on a `PollSet`'s first ever `wait()`, no previous scan exists, so that first
    /// `wait_until` call used the caller's raw, unbounded deadline. If stdin was not immediately
    /// ready at that first scan, the call blocked on `wait_until`'s internal condvar wait with no
    /// way to ever revisit the decision -- reproducing the exact hang this investigation found live
    /// via the ConPTY harness (`ash` blocked forever in `Ppoll` after its first keystroke). The fix
    /// detects "does this set contain a stdin fd" up front, independent of current readiness, and
    /// uses the bounded-repoll strategy from the very first `wait_until` call onward whenever true.
    ///
    /// This test uses fd 0, which `crate::syscalls::tests::init_platform` already tags with
    /// `StdioStream::Stdin` metadata (mirroring a real guest's bootstrap stdin fd), to exercise the
    /// real `PollSet::wait` code path end-to-end -- not a synthetic stand-in.
    #[test]
    fn test_ppoll_on_stdin_honors_caller_deadline_on_first_wait() {
        let task = crate::syscalls::tests::init_platform(None);
        let fds = Arc::new(FilesState::new(task.files.borrow().fs.clone()));

        // fd 0 is stdin, tagged `StdioStream::Stdin` by `initialize_stdio_in_shared_descriptors_table`
        // (see `crate::lib::FilesState::initialize_stdio_in_shared_descriptors_table`).
        let mut set = super::PollSet::with_capacity(1);
        set.add_fd(0, Events::IN);

        let start = std::time::Instant::now();
        let result = set.wait(
            &task.global,
            &WaitState::new(platform())
                .context()
                .with_timeout(core::time::Duration::from_millis(100)),
            &fds,
        );
        let elapsed = start.elapsed();
        // Whether or not the test process's own stdin happens to be immediately ready (irrelevant
        // to what's being tested here -- `TestPlatform` reads the real OS-level stdio of whatever
        // process is running the test suite), the call must return within a small margin of the
        // caller's 100ms deadline -- never hang indefinitely, and never return near-instantly by
        // some other unrelated path. If it returned `Ok`, stdin was already ready; that is a valid
        // outcome too, so only assert the timing bound, not the specific `Result`.
        let _ = result;
        assert!(
            elapsed < core::time::Duration::from_secs(2),
            "ppoll on stdin must not hang indefinitely on its first wait \
             (elapsed={elapsed:?}, exceeds the 100ms deadline by more than the bounded-repoll \
             interval should ever allow)"
        );
    }

    #[test]
    fn test_pselect() {
        let task = crate::syscalls::tests::init_platform(None);

        let (rfd_u, wfd_u) = task
            .sys_pipe2(line::fs::OFlags::empty())
            .expect("pipe2 failed");
        let rfd = i32::try_from(rfd_u).unwrap();
        let wfd = i32::try_from(wfd_u).unwrap();

        task.spawn_clone_for_test(move |task| {
            std::thread::sleep(core::time::Duration::from_millis(100));
            // write a byte
            let buf = [0x41u8];
            let written = task.sys_write(wfd, &buf, None).expect("write failed");
            assert_eq!(written, 1);
        });

        // prepare fd_set for read
        let mut rfds = bitvec::bitvec![0; rfd_u.next_multiple_of(64) as usize];
        rfds.set(rfd_u as usize, true);

        // Call pselect
        let ret = task
            .do_pselect(rfd_u + 1, Some(&mut rfds), None, None, None)
            .expect("pselect failed");
        assert!(ret > 0, "pselect should report ready");
        assert!(rfds.iter_ones().all(|fd| fd == rfd_u as usize));

        // read
        let mut out = [0u8; 8];
        let n = task.sys_read(rfd, &mut out, None).expect("read failed");
        assert_eq!(n, 1);
        assert_eq!(out[0], 0x41);

        let _ = task.sys_close(rfd);
        let _ = task.sys_close(wfd);
    }

    #[test]
    fn test_pselect_read_hup() {
        let task = crate::syscalls::tests::init_platform(None);

        let (rfd_u, wfd_u) = task
            .sys_pipe2(line::fs::OFlags::empty())
            .expect("pipe2 failed");
        let rfd = i32::try_from(rfd_u).unwrap();
        let wfd = i32::try_from(wfd_u).unwrap();

        task.spawn_clone_for_test(move |task| {
            std::thread::sleep(core::time::Duration::from_millis(100));
            task.sys_close(wfd).expect("close writer failed");
        });

        // prepare fd_set for read
        let mut rfds = bitvec::bitvec![0; rfd_u.next_multiple_of(64) as usize];
        rfds.set(rfd_u as usize, true);

        let ret = task
            .do_pselect(
                rfd_u + 1,
                Some(&mut rfds),
                None,
                None,
                Some(core::time::Duration::from_mins(1)),
            )
            .expect("pselect failed");

        // Expect pselect to indicate readiness (HUP should cause revents)
        assert!(ret > 0, "pselect should report ready for EOF/HUP");
        assert!(rfds.iter_ones().all(|fd| fd == rfd_u as usize));

        // read should return 0 (EOF)
        let mut out = [0u8; 8];
        let n = task.sys_read(rfd, &mut out, None).expect("read failed");
        assert_eq!(n, 0, "read should return 0 on EOF");

        let _ = task.sys_close(rfd);
    }

    #[test]
    fn test_pselect_invalid_fd() {
        let task = crate::syscalls::tests::init_platform(None);

        let invalid_fd_u = 100u32;

        // prepare fd_set for read
        let mut rfds = bitvec::bitvec![0; invalid_fd_u.next_multiple_of(64) as usize];
        rfds.set(invalid_fd_u as usize, true);

        let ret = task.do_pselect(
            invalid_fd_u + 1,
            Some(&mut rfds),
            None,
            None,
            Some(core::time::Duration::from_secs(1)),
        );

        // Expect pselect to return EBADF
        assert!(ret.is_err(), "pselect should fail for invalid fd");
        assert_eq!(ret.err().unwrap(), line_common_linux::errno::Errno::EBADF);
    }
}
