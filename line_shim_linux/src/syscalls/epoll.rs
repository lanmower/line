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

const POLL_WORD_CONDVAR_SLICE: core::time::Duration = core::time::Duration::from_micros(200);

const POLL_WORD_PARK_SLICE: core::time::Duration = core::time::Duration::from_millis(2);

const POLL_WORD_MIN_SLICE: core::time::Duration = core::time::Duration::from_millis(1);

const POLL_DIAG_SLICE: core::time::Duration = core::time::Duration::from_secs(2);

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
    #[derive(Debug)]
    struct EpollFlags: u32 {
        const EXCLUSIVE      = (1 << 28);
        const WAKE_UP        = (1 << 29);
        const ONE_SHOT       = (1 << 30);
        const EDGE_TRIGGER   = (1 << 31);
    }
}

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
            EpollDescriptor::Epoll(fd) => {
                let handle = global.line.descriptor_table().entry_handle(fd)?;
                Some(handle.with_entry(|entry| poll(entry, observer)))
            }
            EpollDescriptor::File(file) => {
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
    ) -> Result<Vec<EpollEvent>, WaitError> {
        let mut events = Vec::new();
        loop {
            let has_bounded_repoll_interest =
                self.has_unready_stdin_or_armed_timerfd_interest(global);
            let descs: alloc::vec::Vec<_> = self
                .interests
                .lock()
                .values()
                .filter_map(|entry| entry.desc.upgrade())
                .collect();
            let wake_words = unix_wake_words(global, descs);
            let seen: alloc::vec::Vec<u32> =
                wake_words.iter().map(SharedWakeHandle::wake_seq).collect();
            let iteration_cx = match (has_bounded_repoll_interest, wake_words.is_empty()) {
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
                    self.repoll_stdin_and_timerfd_interests(global);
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

    fn repoll_stdin_and_timerfd_interests(&self, global: &GlobalStateHandle<Platform, FS>) {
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
        let mut unpolllable: alloc::vec::Vec<EpollEntryKey> = alloc::vec::Vec::new();
        for (fd, entry_ptr, entry) in entries {
            let result = entry.poll(global);
            if result.is_none() {
                unpolllable.push(EpollEntryKey(fd, entry_ptr));
                continue;
            }
            let has_event = result.as_ref().is_some_and(|(ev, _)| ev.is_some());
            if has_event {
                self.ready.push(&entry);
            }
        }
        if !unpolllable.is_empty() {
            let mut interests = self.interests.lock();
            for key in &unpolllable {
                interests.remove(key);
            }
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

    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    pub(crate) fn fork_carry_spec(&self) -> alloc::string::String {
        let interests = self.interests.lock();
        let mut spec = alloc::string::String::new();
        for (key, entry) in interests.iter() {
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
        let flags = EpollFlags::from_bits_truncate(event.events);
        if flags.contains(EpollFlags::EXCLUSIVE) {
            return Err(Errno::EINVAL);
        }

        let mut interests = self.interests.lock();
        let key = EpollEntryKey::new(fd, file);
        let entry = interests.get(&key).ok_or(Errno::ENOENT)?;
        if entry.desc.upgrade().is_none() {
            interests.remove(&key);
            return Err(Errno::ENOENT);
        }

        let mut inner = entry.inner.lock();
        if inner.flags.contains(EpollFlags::EXCLUSIVE) {
            return Err(Errno::EINVAL);
        }

        let mask = Events::from_bits_truncate(event.events);
        let event_data = event.data;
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

        if let Some(events) = file.poll(global, mask, Some(observer as _)) {
            if !events.is_empty() {
                self.ready.push(entry);
            }

            Ok(())
        } else {
            interests.remove(&key);
            Err(Errno::ENOENT)
        }
    }

    super::common_functions_for_file_status!();
}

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

    fn poll(&self, global: &GlobalStateHandle<Platform, FS>) -> Option<(Option<EpollEvent>, bool)> {
        let file = self.desc.upgrade()?;
        let inner = self.inner.lock();

        if !self.is_enabled.load(core::sync::atomic::Ordering::Relaxed) {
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

            let is_still_ready = event.is_some()
                && !inner
                    .flags
                    .intersects(EpollFlags::EDGE_TRIGGER | EpollFlags::ONE_SHOT);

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

            let Some(weak_entry) = self.entries.lock().pop_front() else {
                break;
            };

            let Some(entry) = weak_entry.upgrade() else {
                continue;
            };
            entry
                .is_ready
                .store(false, core::sync::atomic::Ordering::Relaxed);

            let Some((event, is_still_ready)) = entry.poll(global) else {
                continue;
            };

            if let Some(event) = event {
                events.push(event);
            }

            if is_still_ready {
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

pub(crate) struct PollSet<Platform: ShimPlatform> {
    entries: Vec<PollEntry<Platform>>,
}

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
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
        }
    }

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
                    let observer = Arc::new(PollEntryObserver(waker.clone()));
                    let weak = Arc::downgrade(&observer);
                    entry.observer = Some(observer);
                    Some(weak as _)
                } else {
                    None
                };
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

    pub fn scan<FS: ShimFS>(
        &mut self,
        global: &GlobalStateHandle<Platform, FS>,
        files: &FilesState<Platform, FS>,
    ) {
        self.scan_once(global, files, None);
    }

    pub fn wait<FS: ShimFS>(
        &mut self,
        global: &GlobalStateHandle<Platform, FS>,
        cx: &WaitContext<'_, Platform>,
        files: &FilesState<Platform, FS>,
    ) -> Result<(), WaitError> {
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
            let seen: alloc::vec::Vec<u32> =
                wake_words.iter().map(SharedWakeHandle::wake_seq).collect();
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
                    if cx.deadline().is_some() && cx.remaining_timeout().is_none() {
                        return Err(WaitError::TimedOut);
                    }
                    register = false;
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

    pub fn revents(&self) -> impl Iterator<Item = Events> + '_ {
        self.entries.iter().map(|entry| entry.revents)
    }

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
                    ) else {
                        continue;
                    };
                    if events.is_empty() {
                        continue;
                    }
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

    #[test]
    fn test_ppoll_on_stdin_honors_caller_deadline_on_first_wait() {
        let task = crate::syscalls::tests::init_platform(None);
        let fds = Arc::new(FilesState::new(task.files.borrow().fs.clone()));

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
            let buf = [0x41u8];
            let written = task.sys_write(wfd, &buf, None).expect("write failed");
            assert_eq!(written, 1);
        });

        let mut rfds = bitvec::bitvec![0; rfd_u.next_multiple_of(64) as usize];
        rfds.set(rfd_u as usize, true);

        let ret = task
            .do_pselect(rfd_u + 1, Some(&mut rfds), None, None, None)
            .expect("pselect failed");
        assert!(ret > 0, "pselect should report ready");
        assert!(rfds.iter_ones().all(|fd| fd == rfd_u as usize));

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

        assert!(ret > 0, "pselect should report ready for EOF/HUP");
        assert!(rfds.iter_ones().all(|fd| fd == rfd_u as usize));

        let mut out = [0u8; 8];
        let n = task.sys_read(rfd, &mut out, None).expect("read failed");
        assert_eq!(n, 0, "read should return 0 on EOF");

        let _ = task.sys_close(rfd);
    }

    #[test]
    fn test_pselect_invalid_fd() {
        let task = crate::syscalls::tests::init_platform(None);

        let invalid_fd_u = 100u32;

        let mut rfds = bitvec::bitvec![0; invalid_fd_u.next_multiple_of(64) as usize];
        rfds.set(invalid_fd_u as usize, true);

        let ret = task.do_pselect(
            invalid_fd_u + 1,
            Some(&mut rfds),
            None,
            None,
            Some(core::time::Duration::from_secs(1)),
        );

        assert!(ret.is_err(), "pselect should fail for invalid fd");
        assert_eq!(ret.err().unwrap(), line_common_linux::errno::Errno::EBADF);
    }
}
