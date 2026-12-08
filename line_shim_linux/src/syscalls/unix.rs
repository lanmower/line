use core::{
    sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering},
    time::Duration,
};

use alloc::{
    collections::{btree_map::BTreeMap, vec_deque::VecDeque},
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use line::{
    event::{
        Events, IOPollable,
        polling::{Pollee, TryOpError},
        wait::WaitContext,
    },
    fd::{FdEnabledSubsystem, FdEnabledSubsystemEntry},
    fs::{Mode, OFlags, errors::OpenError},
    platform::RawMutex as _,
    sync::{Mutex, RwLock},
    utils::TruncateExt as _,
};
use line_common_linux::{
    AddressFamily, IpOption, ReceiveFlags, SendFlags, ShutdownHow, SockFlags, SockType,
    SocketOption, SocketOptionName, Ucred, errno::Errno,
};

use crate::{
    FileFd, GlobalStateHandle, ShimFS, ShimPlatform, Task, UserPtr, UserPtrMut,
    channel::{Channel, ReadEnd, WriteEnd},
    syscalls::net::{SocketOptionValue, SocketOptions},
};

pub(crate) struct UnixSocketSubsystem<Platform: ShimPlatform, FS: ShimFS>(
    core::marker::PhantomData<(Platform, FS)>,
);
impl<Platform: ShimPlatform, FS: ShimFS> FdEnabledSubsystem for UnixSocketSubsystem<Platform, FS> {
    type Entry = UnixSocket<Platform, FS>;
}

impl<Platform: ShimPlatform, FS: ShimFS> FdEnabledSubsystemEntry for UnixSocket<Platform, FS> {}

const UNIX_PATH_MAX: usize = 108;
#[repr(C)]
pub(super) struct CSockUnixAddr {
    pub(super) family: i16,
    pub(super) path: [u8; UNIX_PATH_MAX],
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum UnixSocketAddr {
    Unnamed,
    Path(String),
    Abstract(Vec<u8>),
}

enum UnixBoundSocketAddr<FS: ShimFS> {
    Path((String, FileFd<FS>, Arc<FS>)),
    UnopenedPath(String),
    Abstract(Vec<u8>),
}

#[derive(PartialEq, Eq, Hash, Debug, Ord, PartialOrd)]
pub(crate) enum UnixSocketAddrKey {
    Path(String),
    Abstract(Vec<u8>),
}

impl UnixSocketAddr {
    fn is_unnamed(&self) -> bool {
        matches!(self, UnixSocketAddr::Unnamed)
    }

    fn bind<Platform: ShimPlatform, FS: ShimFS>(
        self,
        task: &Task<Platform, FS>,
        is_server: bool,
    ) -> Result<UnixBoundSocketAddr<FS>, Errno> {
        match self {
            UnixSocketAddr::Path(path) => {
                let flags = if is_server {
                    OFlags::CREAT | OFlags::EXCL | OFlags::RDWR
                } else {
                    OFlags::RDWR
                };
                let file = task
                    .files
                    .borrow()
                    .fs
                    .open(
                        path.as_str(),
                        flags,
                        Mode::RWXU | Mode::RGRP | Mode::XGRP | Mode::ROTH | Mode::XOTH,
                    )
                    .map_err(|err| match err {
                        OpenError::AlreadyExists => Errno::EADDRINUSE,
                        other => Errno::from(other),
                    })?;
                Ok(UnixBoundSocketAddr::Path((
                    path,
                    file,
                    task.files.borrow().fs.clone(),
                )))
            }
            UnixSocketAddr::Abstract(data) => Ok(UnixBoundSocketAddr::Abstract(data)),
            UnixSocketAddr::Unnamed => {
                let id = task
                    .global
                    .next_unix_autobind_id
                    .fetch_add(1, Ordering::Relaxed)
                    & 0xFFFFF;
                let mut addr = alloc::vec![0u8];
                addr.extend_from_slice(alloc::format!("{id:05x}").as_bytes());
                Ok(UnixBoundSocketAddr::Abstract(addr))
            }
        }
    }

    fn to_key(&self) -> Option<UnixSocketAddrKey> {
        match self {
            Self::Unnamed => None,
            Self::Path(path) => Some(UnixSocketAddrKey::Path(path.clone())),
            Self::Abstract(addr) => Some(UnixSocketAddrKey::Abstract(addr.clone())),
        }
    }
}

impl<FS: ShimFS> UnixBoundSocketAddr<FS> {
    fn to_key(&self) -> UnixSocketAddrKey {
        match self {
            Self::Path((path, ..)) | Self::UnopenedPath(path) => {
                UnixSocketAddrKey::Path(path.clone())
            }
            Self::Abstract(addr) => UnixSocketAddrKey::Abstract(addr.clone()),
        }
    }
}

impl<FS: ShimFS> Drop for UnixBoundSocketAddr<FS> {
    fn drop(&mut self) {
        match self {
            Self::Path((_, file, fs)) => {
                let _ = fs.close(file);
            }
            Self::UnopenedPath(_) | Self::Abstract(_) => {}
        }
    }
}

impl<FS: ShimFS> From<&UnixBoundSocketAddr<FS>> for UnixSocketAddr {
    fn from(addr: &UnixBoundSocketAddr<FS>) -> Self {
        match addr {
            UnixBoundSocketAddr::Path((path, ..)) | UnixBoundSocketAddr::UnopenedPath(path) => {
                UnixSocketAddr::Path(path.clone())
            }
            UnixBoundSocketAddr::Abstract(data) => UnixSocketAddr::Abstract(data.clone()),
        }
    }
}

struct UnixInitStream<Platform: ShimPlatform, FS: ShimFS> {
    addr: Option<UnixBoundSocketAddr<FS>>,
    pollee: Pollee<Platform>,
    read_shutdown: AtomicBool,
    write_shutdown: AtomicBool,
}

impl<Platform: ShimPlatform, FS: ShimFS> UnixInitStream<Platform, FS> {
    fn new() -> Self {
        Self {
            addr: None,
            pollee: Pollee::new(),
            read_shutdown: AtomicBool::new(false),
            write_shutdown: AtomicBool::new(false),
        }
    }

    fn shutdown(&self, how: ShutdownHow) {
        if how.is_shutdown_read() && !self.read_shutdown.swap(true, Ordering::Release) {
            self.pollee.notify_observers(Events::IN);
        }
        if how.is_shutdown_write() {
            self.write_shutdown.store(true, Ordering::Release);
        }
    }

    fn bind(&mut self, task: &Task<Platform, FS>, addr: UnixSocketAddr) -> Result<(), Errno> {
        if self.addr.is_some() && !addr.is_unnamed() {
            return Err(Errno::EINVAL);
        }
        if self.addr.is_none() {
            let bound_addr = addr.bind(task, true)?;
            self.addr = Some(bound_addr);
        }
        Ok(())
    }

    fn listen(
        self,
        task: &Task<Platform, FS>,
        backlog: u16,
        global: &GlobalStateHandle<Platform, FS>,
    ) -> Result<UnixListenStream<Platform, FS>, (Self, Errno)> {
        let Some(addr) = self.addr else {
            return Err((self, Errno::EINVAL));
        };
        let key = addr.to_key();
        let cred = task.peer_cred();
        let backlog = Arc::new(Backlog::new(addr, backlog, self.pollee, cred));
        #[allow(clippy::cast_sign_loss)]
        let owner_pid = task.pid.get() as u32;
        let (presence_kind, presence_bytes) = presence_kind_and_bytes(&key);
        global
            .unix_addr_presence
            .insert(presence_kind, presence_bytes, owner_pid);
        global
            .unix_addr_table
            .write()
            .insert(key, UnixEntry(UnixEntryInner::Stream(backlog.clone())));
        Ok(UnixListenStream {
            backlog,
            global: global.clone(),
            owner_pid,
            carried: false,
        })
    }

    fn into_connected(
        self,
        peer_addr: Arc<UnixBoundSocketAddr<FS>>,
        client_cred: Ucred,
        server_cred: Ucred,
    ) -> (
        UnixConnectedStream<Platform, FS>,
        UnixConnectedStream<Platform, FS>,
    ) {
        let UnixInitStream {
            addr,
            pollee,
            read_shutdown,
            write_shutdown,
        } = self;
        UnixConnectedStream::new_pair(
            addr.map(Arc::new),
            Some(Arc::new(pollee)),
            Some(peer_addr),
            read_shutdown.load(Ordering::Acquire),
            write_shutdown.load(Ordering::Acquire),
            client_cred,
            server_cred,
        )
    }
}

struct UnixConnectingStream<Platform: ShimPlatform, FS: ShimFS> {
    request_idx: usize,
    peer_addr: UnixSocketAddr,
    global: GlobalStateHandle<Platform, FS>,
    pollee: Pollee<Platform>,
}

impl<Platform: ShimPlatform, FS: ShimFS> UnixConnectingStream<Platform, FS> {
    fn try_complete(&self) -> Option<UnixConnectedStream<Platform, FS>> {
        let slot = self
            .global
            .unix_shared_connect_queue
            .poll_result(self.request_idx)?;
        Some(UnixConnectedStream::new_shared(
            self.global.clone(),
            slot,
            true,
            UnixSocketAddr::Unnamed,
            self.peer_addr.clone(),
            self.global.unix_shared_conn_table.get(slot).server_cred(),
        ))
    }
}

struct Backlog<Platform: ShimPlatform, FS: ShimFS> {
    addr: Arc<UnixBoundSocketAddr<FS>>,
    state: Mutex<Platform, BacklogState<Platform, FS>>,
    pollee: Pollee<Platform>,
    listener_cred: Ucred,
}

struct BacklogState<Platform: ShimPlatform, FS: ShimFS> {
    sockets: VecDeque<UnixConnectedStream<Platform, FS>>,
    limit: u16,
    is_shutdown: bool,
}

impl<Platform: ShimPlatform, FS: ShimFS> Backlog<Platform, FS> {
    fn new(
        addr: UnixBoundSocketAddr<FS>,
        backlog: u16,
        pollee: Pollee<Platform>,
        listener_cred: Ucred,
    ) -> Self {
        Self {
            addr: Arc::new(addr),
            state: line::sync::Mutex::new(BacklogState {
                sockets: VecDeque::new(),
                limit: backlog,
                is_shutdown: false,
            }),
            pollee,
            listener_cred,
        }
    }

    fn set_backlog(&self, backlog: u16) {
        self.state.lock().limit = backlog;
    }

    fn try_connect(
        &self,
        init: UnixInitStream<Platform, FS>,
        client_cred: Ucred,
    ) -> Result<UnixConnectedStream<Platform, FS>, (UnixInitStream<Platform, FS>, Errno)> {
        let mut state = self.state.lock();
        if state.is_shutdown {
            return Err((init, Errno::ECONNREFUSED));
        }

        if state.sockets.len() >= state.limit as usize {
            return Err((init, Errno::EAGAIN));
        }

        let (client, server) =
            init.into_connected(self.addr.clone(), client_cred, self.listener_cred);
        state.sockets.push_back(server);

        self.pollee.notify_observers(Events::IN);
        Ok(client)
    }

    fn try_accept(
        &self,
        global: &GlobalStateHandle<Platform, FS>,
    ) -> Result<UnixConnectedStream<Platform, FS>, TryOpError<Errno>> {
        {
            let mut state = self.state.lock();
            match state.sockets.pop_front() {
                Some(stream) => {
                    if !state.is_shutdown {
                        self.pollee.notify_observers(Events::OUT);
                    }
                    return Ok(stream);
                }
                None if state.is_shutdown => return Err(TryOpError::Other(Errno::ESHUTDOWN)),
                None => {}
            }
        }
        match self.try_accept_shared(global) {
            Some(stream) => Ok(stream),
            None => Err(TryOpError::TryAgain),
        }
    }

    fn try_accept_shared(
        &self,
        global: &GlobalStateHandle<Platform, FS>,
    ) -> Option<UnixConnectedStream<Platform, FS>> {
        let key = self.addr.to_key();
        let (kind, key_bytes) = presence_kind_and_bytes(&key);
        let (request_idx, client_cred) = global
            .unix_shared_connect_queue
            .try_claim(kind, key_bytes)?;
        let Some(slot) = global.unix_shared_conn_table.alloc(
            global.line.platform(),
            &client_cred,
            &self.listener_cred,
        ) else {
            return None;
        };
        global.unix_shared_connect_queue.complete(request_idx, slot);
        let local_addr = UnixSocketAddr::from(self.addr.as_ref());
        let stream = UnixConnectedStream::new_shared(
            global.clone(),
            slot,
            false,
            local_addr,
            UnixSocketAddr::Unnamed,
            client_cred,
        );
        self.pollee.notify_observers(Events::IN);
        Some(stream)
    }

    fn check_io_events(&self, global: &GlobalStateHandle<Platform, FS>) -> Events {
        let state = self.state.lock();
        let mut events = Events::empty();
        if !state.sockets.is_empty() {
            events |= Events::IN;
        } else if !state.is_shutdown {
            let key = self.addr.to_key();
            let (kind, key_bytes) = presence_kind_and_bytes(&key);
            if global
                .unix_shared_connect_queue
                .has_pending(kind, key_bytes)
            {
                events |= Events::IN;
            }
        }
        if state.is_shutdown {
            events |= Events::IN | Events::HUP;
        } else if state.sockets.len() < state.limit as usize {
            events |= Events::OUT;
        }
        events
    }

    fn shutdown(&self) {
        let mut state = self.state.lock();
        if !state.is_shutdown {
            state.is_shutdown = true;
            self.pollee.notify_observers(Events::HUP);
        }
    }
}

struct UnixListenStream<Platform: ShimPlatform, FS: ShimFS> {
    backlog: Arc<Backlog<Platform, FS>>,
    global: GlobalStateHandle<Platform, FS>,
    owner_pid: u32,
    carried: bool,
}

impl<Platform: ShimPlatform, FS: ShimFS> UnixListenStream<Platform, FS> {
    fn listen(&self, backlog: u16) {
        self.backlog.set_backlog(backlog);
    }

    fn register_observer(
        &self,
        observer: Weak<dyn line::event::observer::Observer<line::event::Events>>,
        mask: line::event::Events,
    ) {
        self.backlog.pollee.register_observer(observer, mask);
    }

    fn get_local_addr(&self) -> &UnixBoundSocketAddr<FS> {
        self.backlog.addr.as_ref()
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> Drop for UnixListenStream<Platform, FS> {
    fn drop(&mut self) {
        self.backlog.shutdown();

        let key = self.backlog.addr.to_key();
        let mut table = self.global.unix_addr_table.write();
        let registered_here = matches!(
            table.get(&key),
            Some(UnixEntry(UnixEntryInner::Stream(backlog))) if Arc::ptr_eq(backlog, &self.backlog)
        );
        if registered_here {
            table.remove(&key);
        }
        if registered_here || self.carried {
            let (presence_kind, presence_bytes) = presence_kind_and_bytes(&key);
            self.global
                .unix_addr_presence
                .remove(presence_kind, presence_bytes, self.owner_pid);
        }
    }
}

struct AddrView<FS: ShimFS> {
    addr: Option<Arc<UnixBoundSocketAddr<FS>>>,
    peer: Option<Arc<UnixBoundSocketAddr<FS>>>,
}

impl<FS: ShimFS> AddrView<FS> {
    fn new_pair(
        addr: Option<Arc<UnixBoundSocketAddr<FS>>>,
        peer: Option<Arc<UnixBoundSocketAddr<FS>>>,
    ) -> (Self, Self) {
        let first = Self {
            addr: addr.clone(),
            peer: peer.clone(),
        };
        let second = Self {
            addr: peer,
            peer: addr,
        };
        (first, second)
    }

    fn get_local_addr(&self) -> Option<&UnixBoundSocketAddr<FS>> {
        self.addr.as_deref()
    }

    fn get_peer_addr(&self) -> Option<&UnixBoundSocketAddr<FS>> {
        self.peer.as_deref()
    }
}

pub(super) enum AnyDupFd<Platform: ShimPlatform, FS: ShimFS> {
    Fs(line::fd::TypedFd<FS>),
    Net(line::fd::TypedFd<line::net::Network<Platform>>),
    Pipes(line::fd::TypedFd<line::pipes::Pipes<Platform>>),
    Eventfd(line::fd::TypedFd<crate::syscalls::eventfd::EventfdSubsystem<Platform>>),
    Epoll(line::fd::TypedFd<crate::syscalls::epoll::EpollSubsystem<Platform, FS>>),
    Unix(line::fd::TypedFd<UnixSocketSubsystem<Platform, FS>>),
    Pty(line::fd::TypedFd<crate::syscalls::pty::PtySubsystem<Platform>>),
    Signalfd(line::fd::TypedFd<crate::syscalls::signalfd::SignalfdSubsystem<Platform>>),
    Timerfd(line::fd::TypedFd<crate::syscalls::timerfd::TimerfdSubsystem<Platform>>),
    Netlink(line::fd::TypedFd<crate::syscalls::netlink::NetlinkSocketSubsystem>),
    Carried(String),
}

pub(super) type AnyDupFds<Platform, FS> = Vec<AnyDupFd<Platform, FS>>;

impl<Platform: ShimPlatform, FS: ShimFS> AnyDupFd<Platform, FS> {
    pub(super) fn insert_into(
        self,
        line: &line::Line<Platform>,
        files: &crate::syscalls::file::FilesState<Platform, FS>,
        cloexec: bool,
    ) -> Result<usize, Errno> {
        fn go<Platform: ShimPlatform, FS: ShimFS, S: FdEnabledSubsystem>(
            line: &line::Line<Platform>,
            files: &crate::syscalls::file::FilesState<Platform, FS>,
            fd: line::fd::TypedFd<S>,
            cloexec: bool,
        ) -> Result<usize, ()> {
            if cloexec {
                let _ = line
                    .descriptor_table_mut()
                    .set_fd_metadata(&fd, line_common_linux::FileDescriptorFlags::FD_CLOEXEC);
            }
            files.insert_raw_fd(fd).map_err(|_| ())
        }
        let res = match self {
            AnyDupFd::Fs(fd) => go(line, files, fd, cloexec),
            AnyDupFd::Net(fd) => go(line, files, fd, cloexec),
            AnyDupFd::Pipes(fd) => go(line, files, fd, cloexec),
            AnyDupFd::Eventfd(fd) => go(line, files, fd, cloexec),
            AnyDupFd::Epoll(fd) => go(line, files, fd, cloexec),
            AnyDupFd::Unix(fd) => go(line, files, fd, cloexec),
            AnyDupFd::Pty(fd) => go(line, files, fd, cloexec),
            AnyDupFd::Signalfd(fd) => go(line, files, fd, cloexec),
            AnyDupFd::Timerfd(fd) => go(line, files, fd, cloexec),
            AnyDupFd::Netlink(fd) => go(line, files, fd, cloexec),
            AnyDupFd::Carried(_) => return Err(Errno::EINVAL),
        };
        res.map_err(|()| Errno::EMFILE)
    }

    pub(super) fn release_undelivered_duplicate(self, global: &GlobalStateHandle<Platform, FS>) {
        fn go<Platform: ShimPlatform, FS: ShimFS, S: FdEnabledSubsystem>(
            global: &GlobalStateHandle<Platform, FS>,
            fd: line::fd::TypedFd<S>,
        ) {
            let _ = global.line.descriptor_table_mut().remove(&fd);
        }
        match self {
            AnyDupFd::Fs(fd) => go(global, fd),
            AnyDupFd::Pipes(fd) => go(global, fd),
            AnyDupFd::Eventfd(fd) => go(global, fd),
            AnyDupFd::Epoll(fd) => go(global, fd),
            AnyDupFd::Unix(fd) => go(global, fd),
            AnyDupFd::Pty(fd) => go(global, fd),
            AnyDupFd::Signalfd(fd) => go(global, fd),
            AnyDupFd::Timerfd(fd) => go(global, fd),
            AnyDupFd::Netlink(fd) => go(global, fd),
            AnyDupFd::Net(fd) => global.net_lock().release_duplicate_descriptor(&fd),
            AnyDupFd::Carried(_) => {}
        }
    }
}

struct Message<Platform: ShimPlatform, FS: ShimFS> {
    data: Vec<u8>,
    fds: Vec<AnyDupFd<Platform, FS>>,
    fd_specs: Vec<Option<String>>,
}

enum ConnTransport<Platform: ShimPlatform, FS: ShimFS> {
    Local {
        addr: AddrView<FS>,
        recv_channel: crate::channel::ReadEnd<Platform, Message<Platform, FS>>,
        connected_send_channel: crate::channel::WriteEnd<Platform, Message<Platform, FS>>,
        link: Arc<ConnLink<Platform, FS>>,
        is_client: bool,
    },
    Shared {
        global: GlobalStateHandle<Platform, FS>,
        slot: u32,
        is_client: bool,
        local_addr: UnixSocketAddr,
        peer_addr: UnixSocketAddr,
        self_read_shutdown: AtomicBool,
    },
}

struct ConnLink<Platform: ShimPlatform, FS: ShimFS> {
    lock: Mutex<Platform, ()>,
    slot: AtomicU32,
    global: once_cell::race::OnceBox<GlobalStateHandle<Platform, FS>>,
}

impl<Platform: ShimPlatform, FS: ShimFS> ConnLink<Platform, FS> {
    fn new() -> Self {
        Self {
            lock: Mutex::new(()),
            slot: AtomicU32::new(u32::MAX),
            global: once_cell::race::OnceBox::new(),
        }
    }
}

struct SharedView<'a, Platform: ShimPlatform, FS: ShimFS> {
    global: &'a GlobalStateHandle<Platform, FS>,
    slot: u32,
    is_client: bool,
}

impl<Platform: ShimPlatform, FS: ShimFS> SharedView<'_, Platform, FS> {
    fn slot_ref(&self) -> &SharedConnSlot<Platform> {
        self.global.unix_shared_conn_table.get(self.slot)
    }

    fn rings(
        &self,
    ) -> (
        &SharedByteRing<Platform, SHARED_UNIX_CONN_BUF>,
        &SharedByteRing<Platform, SHARED_UNIX_CONN_BUF>,
    ) {
        let slot_ref = self.slot_ref();
        if self.is_client {
            (&slot_ref.server_to_client, &slot_ref.client_to_server)
        } else {
            (&slot_ref.client_to_server, &slot_ref.server_to_client)
        }
    }

    fn platform(&self) -> &Platform {
        self.global.platform
    }

    fn peer_gone(&self) -> bool {
        let (read_ring, _) = self.rings();
        if read_ring.is_shutdown() {
            return true;
        }
        if self.slot_ref().side_gone(!self.is_client, self.platform()) {
            read_ring.shutdown();
            return true;
        }
        false
    }

    fn hold(&self) {
        self.slot_ref().hold(
            self.is_client,
            self.platform().current_host_pid(),
            self.platform(),
        );
    }

    fn poke_peer(&self) {
        let platform = self.platform();
        self.slot_ref().wake.bump();
        self.slot_ref()
            .for_each_holder_host(!self.is_client, |host| {
                platform.wake_signal_listener(host);
            });
    }

    fn release_holder(&self) {
        self.release_holder_for(self.platform().current_host_pid());
    }

    fn release_holder_for(&self, host: u32) {
        let slot_ref = self.slot_ref();
        slot_ref.release(self.is_client, host);
        if slot_ref.side_gone(self.is_client, self.platform()) {
            let (_, write_ring) = self.rings();
            write_ring.shutdown();
            self.poke_peer();
            if slot_ref.side_gone(!self.is_client, self.platform()) {
                self.global.unix_shared_conn_table.free(self.slot);
            }
        }
    }

    fn send(
        &self,
        mut msg: Message<Platform, FS>,
    ) -> Result<usize, (Message<Platform, FS>, Errno)> {
        let donated = core::mem::take(&mut msg.fds);
        let n_donated = donated.len();
        for fd in donated {
            fd.release_undelivered_duplicate(self.global);
        }
        let fd_specs = if n_donated == 0 {
            None
        } else {
            let specs: Option<Vec<&str>> = msg.fd_specs.iter().map(|s| s.as_deref()).collect();
            let joined = specs
                .filter(|s| s.len() == n_donated)
                .map(|s| s.join("\u{1e}"))
                .filter(|s| s.len() <= RING_FD_MAIL_SPEC_BYTES);
            let Some(joined) = joined else {
                UnixSocket::<Platform, FS>::release_unadopted_carries(self.global, &msg.fd_specs);
                line_util_log::warn!(
                    slot:% = self.slot, n_fds:% = n_donated;
                    "unix socket: SCM_RIGHTS over a cross-process connection carries only regular \
                     files, pty slaves, eventfds, shm/memfd snapshots and unix sockets that \
                     `UnixSocket::fork_carry` can describe (a connected endpoint, an unbound or \
                     bound-but-unconnected socket, a bound or connected datagram socket, or a \
                     listener); a connect in progress is refused -- refusing the send with \
                     EOPNOTSUPP rather than dropping the fds"
                );
                return Err((msg, Errno::EOPNOTSUPP));
            };
            Some(joined)
        };
        let fd_specs = fd_specs.as_deref();
        let (_, write_ring) = self.rings();
        if write_ring.is_shutdown() || self.slot_ref().side_gone(!self.is_client, self.platform()) {
            UnixSocket::<Platform, FS>::release_unadopted_carries(self.global, &msg.fd_specs);
            return Err((msg, Errno::EPIPE));
        }
        if self.slot_ref().framed.load(Ordering::Acquire) {
            if msg.data.len() + 4 > SHARED_UNIX_CONN_BUF {
                UnixSocket::<Platform, FS>::release_unadopted_carries(self.global, &msg.fd_specs);
                return Err((msg, Errno::EMSGSIZE));
            }
            return if write_ring.try_write_record_with_fds(&msg.data, fd_specs) {
                self.poke_peer();
                Ok(msg.data.len())
            } else {
                Err((msg, Errno::EAGAIN))
            };
        }
        if msg.data.is_empty() {
            UnixSocket::<Platform, FS>::release_unadopted_carries(self.global, &msg.fd_specs);
            return Ok(0);
        }
        if msg.data.len() > SHARED_UNIX_CONN_BUF {
            let n = write_ring.try_write_with_fds(&msg.data[..SHARED_UNIX_CONN_BUF], fd_specs);
            return if n == 0 {
                Err((msg, Errno::EAGAIN))
            } else {
                self.poke_peer();
                Ok(n)
            };
        }
        if !write_ring.try_write_all_with_fds(&msg.data, fd_specs) {
            return Err((msg, Errno::EAGAIN));
        }
        self.poke_peer();
        Ok(msg.data.len())
    }

    fn recv(
        &self,
        buf: &mut [u8],
        self_read_shutdown: bool,
        peek: bool,
    ) -> Result<(usize, AnyDupFds<Platform, FS>), TryOpError<Errno>> {
        if self_read_shutdown {
            return Err(TryOpError::Other(Errno::ESHUTDOWN));
        }
        let (read_ring, _) = self.rings();
        let framed = self.slot_ref().framed.load(Ordering::Acquire);
        if peek {
            let peeked = if framed {
                read_ring.try_peek_record(buf)
            } else {
                Some(read_ring.try_peek(buf)).filter(|&n| n > 0)
            };
            if let Some(n) = peeked {
                return Ok((n, Vec::new()));
            }
            let peer_gone = self.peer_gone();
            if peer_gone && read_ring.is_empty() {
                return Err(TryOpError::Other(Errno::ESHUTDOWN));
            }
            return Err(TryOpError::TryAgain);
        }
        let got = if framed {
            read_ring.try_read_record_with_fds(buf)
        } else {
            let (n, specs) = read_ring.try_read_with_fds(buf);
            (n > 0).then_some((n, specs))
        };
        if let Some((n, specs)) = got {
            self.poke_peer();
            return Ok((n, specs.into_iter().map(AnyDupFd::Carried).collect()));
        }
        let peer_gone = self.peer_gone();
        if peer_gone && read_ring.is_empty() {
            return Err(TryOpError::Other(Errno::ESHUTDOWN));
        }
        Err(TryOpError::TryAgain)
    }

    fn events(&self, self_read_shutdown: bool) -> Events {
        let (read_ring, write_ring) = self.rings();
        let mut events = Events::empty();
        let peer_gone = self.peer_gone();
        if self_read_shutdown || peer_gone {
            events |= Events::RDHUP | Events::IN;
            if write_ring.is_shutdown() || peer_gone {
                events |= Events::HUP;
            }
        }
        if !read_ring.is_empty() {
            events |= Events::IN;
        }
        if write_ring.writable() {
            events |= Events::OUT;
        }
        events
    }

    fn shutdown_write(&self) -> bool {
        let (_, write_ring) = self.rings();
        if write_ring.is_shutdown() {
            return false;
        }
        write_ring.shutdown();
        self.poke_peer();
        true
    }
}

struct UnixConnectedStream<Platform: ShimPlatform, FS: ShimFS> {
    transport: ConnTransport<Platform, FS>,
    pollee: Arc<Pollee<Platform>>,
    peer_cred: Ucred,
    send_cred: Arc<[AtomicU32; 3]>,
    recv_cred: Arc<[AtomicU32; 3]>,
}

impl<Platform: ShimPlatform, FS: ShimFS> Drop for ConnTransport<Platform, FS> {
    fn drop(&mut self) {
        match self {
            ConnTransport::Shared {
                global,
                slot,
                is_client,
                ..
            } => SharedView {
                global,
                slot: *slot,
                is_client: *is_client,
            }
            .release_holder(),
            ConnTransport::Local {
                link, is_client, ..
            } => {
                let slot = link.slot.load(Ordering::Acquire);
                if slot != u32::MAX
                    && let Some(global) = link.global.get()
                {
                    SharedView {
                        global,
                        slot,
                        is_client: *is_client,
                    }
                    .release_holder();
                }
            }
        }
    }
}

const UNIX_BUF_SIZE: usize = 65536;
impl<Platform: ShimPlatform, FS: ShimFS> UnixConnectedStream<Platform, FS> {
    fn new_pair(
        addr: Option<Arc<UnixBoundSocketAddr<FS>>>,
        pollee: Option<Arc<Pollee<Platform>>>,
        peer: Option<Arc<UnixBoundSocketAddr<FS>>>,
        read_shutdown: bool,
        write_shutdown: bool,
        first_cred: Ucred,
        second_cred: Ucred,
    ) -> (Self, Self) {
        let (addr1, addr2) = AddrView::new_pair(addr, peer);
        let cred_a: Arc<[AtomicU32; 3]> = Arc::new([const { AtomicU32::new(0) }; 3]);
        let cred_b: Arc<[AtomicU32; 3]> = Arc::new([const { AtomicU32::new(0) }; 3]);
        let pollee1 = pollee.unwrap_or(Arc::new(Pollee::new()));
        let pollee2 = Arc::new(Pollee::new());
        let (send_channel, recv_channel) =
            crate::channel::Channel::new(UNIX_BUF_SIZE, pollee2.clone(), pollee1.clone()).split();
        let (send_channel_peer, recv_channel_peer) =
            crate::channel::Channel::new(UNIX_BUF_SIZE, pollee1.clone(), pollee2.clone()).split();
        let link = Arc::new(ConnLink::new());
        let first = UnixConnectedStream {
            transport: ConnTransport::Local {
                addr: addr1,
                recv_channel,
                connected_send_channel: send_channel_peer,
                link: link.clone(),
                is_client: true,
            },
            pollee: pollee1,
            peer_cred: second_cred,
            send_cred: cred_a.clone(),
            recv_cred: cred_b.clone(),
        };
        let second = UnixConnectedStream {
            transport: ConnTransport::Local {
                addr: addr2,
                recv_channel: recv_channel_peer,
                connected_send_channel: send_channel,
                link,
                is_client: false,
            },
            pollee: pollee2,
            peer_cred: first_cred,
            send_cred: cred_b,
            recv_cred: cred_a,
        };
        let ConnTransport::Local {
            recv_channel,
            connected_send_channel,
            ..
        } = &first.transport
        else {
            unreachable!("first's transport was just constructed as ConnTransport::Local above");
        };
        if read_shutdown {
            recv_channel.shutdown();
        }
        if write_shutdown {
            connected_send_channel.shutdown();
        }
        (first, second)
    }

    fn new_shared(
        global: GlobalStateHandle<Platform, FS>,
        slot: u32,
        is_client: bool,
        local_addr: UnixSocketAddr,
        peer_addr: UnixSocketAddr,
        peer_cred: Ucred,
    ) -> Self {
        SharedView {
            global: &global,
            slot,
            is_client,
        }
        .hold();
        Self {
            transport: ConnTransport::Shared {
                global,
                slot,
                is_client,
                local_addr,
                peer_addr,
                self_read_shutdown: AtomicBool::new(false),
            },
            pollee: Arc::new(Pollee::new()),
            peer_cred,
            send_cred: Arc::new([const { AtomicU32::new(0) }; 3]),
            recv_cred: Arc::new([const { AtomicU32::new(0) }; 3]),
        }
    }

    fn shared_view(&self) -> Option<SharedView<'_, Platform, FS>> {
        match &self.transport {
            ConnTransport::Shared {
                global,
                slot,
                is_client,
                ..
            } => Some(SharedView {
                global,
                slot: *slot,
                is_client: *is_client,
            }),
            ConnTransport::Local {
                link, is_client, ..
            } => {
                let slot = link.slot.load(Ordering::Acquire);
                if slot == u32::MAX {
                    return None;
                }
                Some(SharedView {
                    global: link.global.get()?,
                    slot,
                    is_client: *is_client,
                })
            }
        }
    }

    fn shared_wake(&self) -> Option<SharedWakeHandle<Platform, FS>> {
        let (global, slot) = match &self.transport {
            ConnTransport::Shared { global, slot, .. } => (global.clone(), *slot),
            ConnTransport::Local { link, .. } => {
                let slot = link.slot.load(Ordering::Acquire);
                if slot == u32::MAX {
                    return None;
                }
                (link.global.get()?.clone(), slot)
            }
        };
        Some(SharedWakeHandle { global, slot })
    }

    fn self_read_shutdown(&self) -> bool {
        match &self.transport {
            ConnTransport::Shared {
                self_read_shutdown, ..
            } => self_read_shutdown.load(Ordering::Acquire),
            ConnTransport::Local { recv_channel, .. } => recv_channel.is_shutdown(),
        }
    }

    fn readable_bytes(&self) -> usize {
        let mut n = 0;
        if let ConnTransport::Local { recv_channel, .. } = &self.transport {
            n += recv_channel.fold_queued(0usize, |acc, m| acc + m.data.len());
        }
        if let Some(view) = self.shared_view() {
            let (read_ring, _) = view.rings();
            n += read_ring.readable_bytes();
        }
        n
    }

    fn promote_for_fork(
        &self,
        global: &GlobalStateHandle<Platform, FS>,
        own_cred: Ucred,
        framed: bool,
    ) -> Result<(u32, bool), &'static str> {
        let (recv_channel, link, is_client) = match &self.transport {
            ConnTransport::Shared {
                slot, is_client, ..
            } => return Ok((*slot, *is_client)),
            ConnTransport::Local {
                recv_channel,
                link,
                is_client,
                ..
            } => (recv_channel, link, *is_client),
        };
        let _guard = link.lock.lock();
        let (bytes, messages, has_fds) = recv_channel
            .fold_queued((0usize, 0usize, false), |(b, n, f), m| {
                (b + m.data.len(), n + 1, f || !m.fds.is_empty())
            });
        if has_fds {
            return Err("unread SCM_RIGHTS fds queued on a unix socket");
        }
        let need = bytes + if framed { 4 * messages } else { 0 };
        let table = &global.unix_shared_conn_table;
        let existing = link.slot.load(Ordering::Acquire);
        let first_promotion = existing == u32::MAX;
        let slot = if existing == u32::MAX {
            if need > SHARED_UNIX_CONN_BUF {
                return Err("more unread data queued on a unix socket than a shared ring holds");
            }
            let (client_cred, server_cred) = if is_client {
                (own_cred, self.peer_cred)
            } else {
                (self.peer_cred, own_cred)
            };
            let slot = table
                .alloc(global.platform, &client_cred, &server_cred)
                .ok_or("shared unix connection table full")?;
            let slot_ref = table.get(slot);
            slot_ref.framed.store(framed, Ordering::Release);
            let me = global.platform.current_host_pid();
            slot_ref.hold(is_client, me, global.platform);
            if recv_channel.is_peer_shutdown() {
                slot_ref.mark_side_gone(!is_client);
            } else {
                slot_ref.hold(!is_client, me, global.platform);
            }
            let _ = link.global.set(alloc::boxed::Box::new(global.clone()));
            link.slot.store(slot, Ordering::Release);
            slot
        } else {
            let view = SharedView {
                global,
                slot: existing,
                is_client,
            };
            let (read_ring, _) = view.rings();
            if need > 0 && !read_ring.is_empty() {
                return Err("unread data queued on both a unix socket's channel and its slot");
            }
            if need > read_ring.free_space() {
                return Err("more unread data queued on a unix socket than its shared ring holds");
            }
            existing
        };
        let view = SharedView {
            global,
            slot,
            is_client,
        };
        let (read_ring, _) = view.rings();
        while let Ok(data) =
            recv_channel.peek_and_consume_one(|m| Ok((true, core::mem::take(&mut m.data))))
        {
            let written = if framed {
                read_ring.try_write_record(&data)
            } else {
                read_ring.try_write_all(&data)
            };
            if !written {
                return Err("more unread data queued on a unix socket than its shared ring holds");
            }
        }
        if first_promotion && recv_channel.is_peer_shutdown() {
            read_ring.shutdown();
        }
        Ok((slot, is_client))
    }

    fn get_local_addr(&self) -> UnixSocketAddr {
        match &self.transport {
            ConnTransport::Local { addr, .. } => match addr.get_local_addr() {
                Some(addr) => UnixSocketAddr::from(addr),
                None => UnixSocketAddr::Unnamed,
            },
            ConnTransport::Shared { local_addr, .. } => local_addr.clone(),
        }
    }

    fn get_peer_addr(&self) -> UnixSocketAddr {
        match &self.transport {
            ConnTransport::Local { addr, .. } => match addr.get_peer_addr() {
                Some(addr) => UnixSocketAddr::from(addr),
                None => UnixSocketAddr::Unnamed,
            },
            ConnTransport::Shared { peer_addr, .. } => peer_addr.clone(),
        }
    }

    fn try_sendto(
        &self,
        mut msg: Message<Platform, FS>,
        global: &GlobalStateHandle<Platform, FS>,
    ) -> Result<usize, (Message<Platform, FS>, Errno)> {
        let (connected_send_channel, link) = match &self.transport {
            ConnTransport::Shared { .. } => {
                return self.shared_view().expect("shared endpoint").send(msg);
            }
            ConnTransport::Local {
                connected_send_channel,
                link,
                ..
            } => (connected_send_channel, link),
        };
        let guard = link.lock.lock();
        if let Some(view) = self.shared_view() {
            drop(guard);
            return view.send(msg);
        }
        UnixSocket::<Platform, FS>::release_unadopted_carries(
            global,
            &core::mem::take(&mut msg.fd_specs),
        );
        let len = msg.data.len();
        let result = connected_send_channel.try_write_one(msg).map(|()| len);
        result
    }

    fn try_recvfrom(
        &self,
        buf: &mut [u8],
        peek: bool,
    ) -> Result<(usize, AnyDupFds<Platform, FS>), TryOpError<Errno>> {
        let recv_channel = match &self.transport {
            ConnTransport::Local { recv_channel, .. } => recv_channel,
            ConnTransport::Shared { .. } => {
                return self.shared_view().expect("shared endpoint").recv(
                    buf,
                    self.self_read_shutdown(),
                    peek,
                );
            }
        };
        if recv_channel.is_empty()
            && let Some(view) = self.shared_view()
        {
            return view.recv(buf, self.self_read_shutdown(), peek);
        }
        if peek {
            return recv_channel
                .peek_all(|messages| {
                    let mut total = 0;
                    for msg in messages {
                        if total == buf.len() {
                            break;
                        }
                        let n = (buf.len() - total).min(msg.data.len());
                        buf[total..total + n].copy_from_slice(&msg.data[..n]);
                        total += n;
                    }
                    (total, Vec::new())
                })
                .map_err(|e| match e {
                    Errno::EAGAIN => TryOpError::TryAgain,
                    other => TryOpError::Other(other),
                });
        }
        let mut total_read = 0;
        let mut fds = Vec::new();
        let mut buf: &mut [u8] = buf;
        while !buf.is_empty() {
            let n = match recv_channel.peek_and_consume_one(|msg| {
                fds.append(&mut msg.fds);
                if buf.len() >= msg.data.len() {
                    buf[..msg.data.len()].copy_from_slice(&msg.data);
                    Ok((true, msg.data.len()))
                } else {
                    buf.copy_from_slice(&msg.data[..buf.len()]);
                    msg.data = msg.data.split_off(buf.len());
                    Ok((false, buf.len()))
                }
            }) {
                Ok(n) => n,
                Err(e) => {
                    if total_read > 0 {
                        break;
                    }
                    return match e {
                        Errno::EAGAIN => Err(TryOpError::TryAgain),
                        Errno::ESHUTDOWN => Err(TryOpError::Other(Errno::ESHUTDOWN)),
                        other => Err(TryOpError::Other(other)),
                    };
                }
            };
            total_read += n;
            buf = &mut buf[n..];
        }
        Ok((total_read, fds))
    }

    fn try_recvfrom_one_message(
        &self,
        buf: &mut [u8],
        peek: bool,
    ) -> Result<(usize, AnyDupFds<Platform, FS>), TryOpError<Errno>> {
        let recv_channel = match &self.transport {
            ConnTransport::Local { recv_channel, .. } => recv_channel,
            ConnTransport::Shared { .. } => {
                return self.shared_view().expect("shared endpoint").recv(
                    buf,
                    self.self_read_shutdown(),
                    peek,
                );
            }
        };
        if recv_channel.is_empty()
            && let Some(view) = self.shared_view()
        {
            return view.recv(buf, self.self_read_shutdown(), peek);
        }
        if peek {
            return recv_channel
                .peek_all(|messages| {
                    let n = messages.next().map_or(0, |msg| {
                        let n = buf.len().min(msg.data.len());
                        buf[..n].copy_from_slice(&msg.data[..n]);
                        n
                    });
                    (n, Vec::new())
                })
                .map_err(|e| match e {
                    Errno::EAGAIN => TryOpError::TryAgain,
                    other => TryOpError::Other(other),
                });
        }
        let mut fds = Vec::new();
        let n = recv_channel.peek_and_consume_one(|msg| {
            fds.append(&mut msg.fds);
            let n = core::cmp::min(buf.len(), msg.data.len());
            buf[..n].copy_from_slice(&msg.data[..n]);
            Ok((true, n))
        });
        match n {
            Ok(n) => Ok((n, fds)),
            Err(Errno::EAGAIN) => Err(TryOpError::TryAgain),
            Err(other) => Err(TryOpError::Other(other)),
        }
    }

    fn check_io_events(&self) -> Events {
        let (recv_channel, connected_send_channel) = match &self.transport {
            ConnTransport::Local {
                recv_channel,
                connected_send_channel,
                ..
            } => (recv_channel, connected_send_channel),
            ConnTransport::Shared { .. } => {
                return self
                    .shared_view()
                    .expect("shared endpoint")
                    .events(self.self_read_shutdown());
            }
        };
        if let Some(view) = self.shared_view() {
            let mut events = view.events(recv_channel.is_shutdown());
            if !recv_channel.is_empty() {
                events |= Events::IN;
            }
            return events;
        }
        let mut events = Events::empty();
        let is_read_shutdown = recv_channel.is_shutdown();
        let is_peer_write_shutdown = recv_channel.is_peer_shutdown();
        let is_write_shutdown = connected_send_channel.is_shutdown();
        let peer_closed = is_peer_write_shutdown && connected_send_channel.is_peer_shutdown();
        if is_read_shutdown || is_peer_write_shutdown {
            events |= Events::RDHUP | Events::IN;
            if is_write_shutdown || peer_closed {
                events |= Events::HUP;
            }
        }
        if !recv_channel.is_empty() {
            events |= Events::IN;
        }
        if !connected_send_channel.is_full() {
            events |= Events::OUT;
        }
        events
    }

    fn shutdown(&self, how: ShutdownHow) {
        let mut events = Events::empty();
        match &self.transport {
            ConnTransport::Local {
                recv_channel,
                connected_send_channel,
                ..
            } => {
                if how.is_shutdown_read() && recv_channel.shutdown() {
                    events |= Events::IN | Events::RDHUP;
                }
                if how.is_shutdown_write() && connected_send_channel.shutdown() {
                    events |= Events::OUT | Events::HUP;
                }
                if how.is_shutdown_write()
                    && let Some(view) = self.shared_view()
                    && view.shutdown_write()
                {
                    events |= Events::OUT | Events::HUP;
                }
            }
            ConnTransport::Shared {
                self_read_shutdown, ..
            } => {
                if how.is_shutdown_read() && !self_read_shutdown.swap(true, Ordering::AcqRel) {
                    events |= Events::IN | Events::RDHUP;
                }
                if how.is_shutdown_write()
                    && self
                        .shared_view()
                        .expect("shared endpoint")
                        .shutdown_write()
                {
                    events |= Events::OUT | Events::HUP;
                }
            }
        }
        self.pollee.notify_observers(events);
    }
}

enum UnixStreamState<Platform: ShimPlatform, FS: ShimFS> {
    Init(UnixInitStream<Platform, FS>),
    Listen(UnixListenStream<Platform, FS>),
    Connecting(UnixConnectingStream<Platform, FS>),
    Connected(UnixConnectedStream<Platform, FS>),
}

impl<Platform: ShimPlatform, FS: ShimFS> UnixStreamState<Platform, FS> {
    fn connected(&self) -> Option<&UnixConnectedStream<Platform, FS>> {
        match self {
            UnixStreamState::Connected(conn) => Some(conn),
            _ => None,
        }
    }
    fn listen(&self) -> Option<&UnixListenStream<Platform, FS>> {
        match self {
            UnixStreamState::Listen(listen) => Some(listen),
            _ => None,
        }
    }
}

struct UnixStream<Platform: ShimPlatform, FS: ShimFS> {
    state: RwLock<Platform, Option<UnixStreamState<Platform, FS>>>,
    preserve_boundaries: bool,
}

impl<Platform: ShimPlatform, FS: ShimFS> UnixStream<Platform, FS> {
    fn note_sender(&self, cred: &Ucred) {
        self.with_state_ref(|state| {
            if let Some(conn) = state.connected() {
                if let Some(view) = conn.shared_view() {
                    view.slot_ref().set_last_writer(view.is_client, *cred);
                } else {
                    conn.send_cred[0].store(cred.pid, Ordering::Relaxed);
                    conn.send_cred[1].store(cred.uid, Ordering::Relaxed);
                    conn.send_cred[2].store(cred.gid, Ordering::Relaxed);
                }
            }
        });
    }

    fn readable_bytes(&self) -> Option<usize> {
        self.with_state_ref(|state| match state {
            UnixStreamState::Listen(_) => None,
            UnixStreamState::Connected(conn) => Some(conn.readable_bytes()),
            UnixStreamState::Init(_) | UnixStreamState::Connecting(_) => Some(0),
        })
    }

    pub(crate) fn shared_wake(&self) -> Option<SharedWakeHandle<Platform, FS>> {
        self.with_state_ref(|state| state.connected().and_then(UnixConnectedStream::shared_wake))
    }

    fn new(state: UnixStreamState<Platform, FS>, preserve_boundaries: bool) -> Self {
        Self {
            state: line::sync::RwLock::new(Some(state)),
            preserve_boundaries,
        }
    }

    fn with_state_ref<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&UnixStreamState<Platform, FS>) -> R,
    {
        let old = self.state.read();
        f(old.as_ref().expect("state should never be None"))
    }

    fn with_state_mut_ref<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut UnixStreamState<Platform, FS>) -> R,
    {
        let mut old = self.state.write();
        f(old.as_mut().expect("state should never be None"))
    }

    fn with_state<F, R>(&self, f: F) -> R
    where
        F: FnOnce(UnixStreamState<Platform, FS>) -> (UnixStreamState<Platform, FS>, R),
    {
        let mut old = self.state.write();
        let (new, result) = f(old.take().expect("state should never be None"));
        *old = Some(new);
        result
    }

    fn bind(&self, task: &Task<Platform, FS>, addr: UnixSocketAddr) -> Result<(), Errno> {
        self.with_state_mut_ref(|state| match state {
            UnixStreamState::Init(init) => init.bind(task, addr),
            UnixStreamState::Listen(_) => Err(Errno::EINVAL),
            UnixStreamState::Connecting(_) | UnixStreamState::Connected(_) => Err(Errno::EISCONN),
        })
    }

    fn listen(
        &self,
        task: &Task<Platform, FS>,
        backlog: u16,
        global: &GlobalStateHandle<Platform, FS>,
    ) -> Result<(), Errno> {
        self.with_state(|state| {
            let ret = match state {
                UnixStreamState::Init(init) => {
                    return match init.listen(task, backlog, global) {
                        Ok(listen) => (UnixStreamState::Listen(listen), Ok(())),
                        Err((init, err)) => (UnixStreamState::Init(init), Err(err)),
                    };
                }
                UnixStreamState::Listen(ref listen) => {
                    listen.listen(backlog);
                    Ok(())
                }
                UnixStreamState::Connecting(_) | UnixStreamState::Connected(_) => {
                    Err(Errno::EISCONN)
                }
            };
            (state, ret)
        })
    }

    fn lookup(
        &self,
        task: &Task<Platform, FS>,
        addr: &UnixSocketAddr,
    ) -> Result<Arc<Backlog<Platform, FS>>, Errno> {
        let guard = task.global.unix_addr_table.read();
        let Some(key) = addr.to_key() else {
            return Err(Errno::EINVAL);
        };
        let Some(entry) = guard.get(&key) else {
            return Err(Errno::ECONNREFUSED);
        };
        match &entry.0 {
            UnixEntryInner::Stream(backlog) => Ok(backlog.clone()),
            UnixEntryInner::Datagram(_) => Err(Errno::EPROTOTYPE),
        }
    }
    fn try_connect(
        &self,
        backlog: &Backlog<Platform, FS>,
        client_cred: Ucred,
    ) -> Result<(), TryOpError<Errno>> {
        self.with_state(|state| match state {
            UnixStreamState::Init(init) => match backlog.try_connect(init, client_cred) {
                Ok(connected) => (UnixStreamState::Connected(connected), Ok(())),
                Err((init, err)) => (UnixStreamState::Init(init), Err(err)),
            },
            UnixStreamState::Listen(s) => (UnixStreamState::Listen(s), Err(Errno::EINVAL)),
            UnixStreamState::Connecting(s) => {
                (UnixStreamState::Connecting(s), Err(Errno::EALREADY))
            }
            UnixStreamState::Connected(s) => (UnixStreamState::Connected(s), Err(Errno::EISCONN)),
        })
        .map_err(|err| match err {
            Errno::EAGAIN => TryOpError::TryAgain,
            other => TryOpError::Other(other),
        })
    }
    fn connect(
        &self,
        task: &Task<Platform, FS>,
        addr: UnixSocketAddr,
        is_nonblocking: bool,
    ) -> Result<(), Errno> {
        let already_connecting = self.with_state(|state| match state {
            UnixStreamState::Connecting(connecting) => {
                if let Some(connected) = connecting.try_complete() {
                    (UnixStreamState::Connected(connected), Some(Ok(())))
                } else {
                    (
                        UnixStreamState::Connecting(connecting),
                        Some(Err(Errno::EALREADY)),
                    )
                }
            }
            other => (other, None),
        });
        if let Some(result) = already_connecting {
            return result;
        }
        let backlog = match self.lookup(task, &addr) {
            Ok(b) => b,
            Err(Errno::ECONNREFUSED) => {
                return match self.connect_cross_process(task, &addr, is_nonblocking) {
                    Err(Errno::ECONNREFUSED) => Err(Self::refused_or_missing(task, &addr)),
                    other => other,
                };
            }
            Err(e) => {
                return Err(e);
            }
        };
        let _ = addr.clone().bind(task, false)?;
        let client_cred = task.peer_cred();
        let connect_cx = task
            .wait_cx()
            .with_timeout(SHARED_UNIX_CROSS_CONNECT_TIMEOUT);
        let result = wait_on_events_polling(
            &connect_cx,
            is_nonblocking,
            Events::OUT,
            |observer, mask| {
                backlog.pollee.register_observer(observer, mask);
                Ok(())
            },
            || self.try_connect(&backlog, client_cred),
        )
        .map_err(|err| match err {
            TryOpError::TryAgain => Errno::EINPROGRESS,
            TryOpError::WaitError(line::event::wait::WaitError::TimedOut) => Errno::ETIMEDOUT,
            other => Errno::from(other),
        });
        result
    }

    fn refused_or_missing(task: &Task<Platform, FS>, addr: &UnixSocketAddr) -> Errno {
        if let UnixSocketAddr::Path(path) = addr
            && let Err(line::fs::errors::FileStatusError::PathError(
                line::fs::errors::PathError::NoSuchFileOrDirectory
                | line::fs::errors::PathError::MissingComponent,
            )) = task.files.borrow().fs.symlink_metadata(path.as_str())
        {
            return Errno::ENOENT;
        }
        Errno::ECONNREFUSED
    }

    fn connect_cross_process(
        &self,
        task: &Task<Platform, FS>,
        addr: &UnixSocketAddr,
        is_nonblocking: bool,
    ) -> Result<(), Errno> {
        let Some(key) = addr.to_key() else {
            return Err(Errno::ECONNREFUSED);
        };
        let (kind, key_bytes) = presence_kind_and_bytes(&key);
        #[allow(clippy::cast_sign_loss)]
        let self_pid = task.pid.get() as u32;
        if task
            .global
            .unix_addr_presence
            .lookup(kind, key_bytes)
            .is_none()
        {
            log_cross_process_presence_miss(task, &key);
            return Err(Errno::ECONNREFUSED);
        }
        let client_cred = task.peer_cred();
        let Some(request_idx) =
            task.global
                .unix_shared_connect_queue
                .post(kind, key_bytes, &client_cred)
        else {
            line_util_log::warn!(
                self_pid:% = self_pid, kind:% = kind, key_len:% = key_bytes.len();
                "SharedUnixConnectQueue::post: queue full (all SHARED_UNIX_CONNECT_QUEUE_CAPACITY \
                 slots busy) -- returning EAGAIN"
            );
            return Err(Errno::EAGAIN);
        };
        let cx = task
            .wait_cx()
            .with_timeout(SHARED_UNIX_CROSS_CONNECT_TIMEOUT);
        let result = wait_on_events_polling(
            &cx,
            is_nonblocking,
            Events::empty(),
            |_observer, _mask| Ok::<(), Errno>(()),
            || match task
                .global
                .unix_shared_connect_queue
                .poll_result(request_idx)
            {
                Some(slot) => Ok(slot),
                None => Err(TryOpError::TryAgain),
            },
        );
        let slot = match result {
            Ok(slot) => slot,
            Err(TryOpError::WaitError(line::event::wait::WaitError::TimedOut)) => {
                line_util_log::warn!(
                    self_pid:% = self_pid,
                    request_idx:% = request_idx,
                    key_bytes:? = key_bytes;
                    "connect_cross_process: listener in another process never accepted within \
                     SHARED_UNIX_CROSS_CONNECT_TIMEOUT, cancelling and returning ECONNREFUSED"
                );
                task.global
                    .unix_shared_connect_queue
                    .cancel(&task.global, addr, request_idx);
                return Err(Errno::ECONNREFUSED);
            }
            Err(TryOpError::TryAgain) => {
                let connecting = UnixConnectingStream {
                    request_idx,
                    peer_addr: addr.clone(),
                    global: task.global.clone(),
                    pollee: Pollee::new(),
                };
                return self.with_state(|state| match state {
                    UnixStreamState::Init(_) => (
                        UnixStreamState::Connecting(connecting),
                        Err(Errno::EINPROGRESS),
                    ),
                    other => {
                        task.global.unix_shared_connect_queue.cancel(
                            &task.global,
                            addr,
                            request_idx,
                        );
                        (other, Err(Errno::EINPROGRESS))
                    }
                });
            }
            Err(e) => {
                task.global
                    .unix_shared_connect_queue
                    .cancel(&task.global, addr, request_idx);
                return Err(Errno::from(e));
            }
        };
        let stream = UnixConnectedStream::new_shared(
            task.global.clone(),
            slot,
            true,
            UnixSocketAddr::Unnamed,
            addr.clone(),
            task.global.unix_shared_conn_table.get(slot).server_cred(),
        );
        self.with_state(|state| match state {
            UnixStreamState::Init(_) => (UnixStreamState::Connected(stream), Ok(())),
            other => (other, Err(Errno::EISCONN)),
        })
    }

    fn accept(
        &self,
        cx: &WaitContext<'_, Platform>,
        global: &GlobalStateHandle<Platform, FS>,
        mut peer: Option<&mut UnixSocketAddr>,
        is_nonblocking: bool,
    ) -> Result<UnixSocketInner<Platform, FS>, Errno> {
        let backlog =
            self.with_state_ref(|state| -> Result<Arc<Backlog<Platform, FS>>, Errno> {
                let listen = state.listen().ok_or(Errno::EINVAL)?;
                Ok(listen.backlog.clone())
            })?;
        let res = wait_on_events_polling(
            cx,
            is_nonblocking,
            Events::IN,
            |observer, mask| {
                backlog.pollee.register_observer(observer, mask);
                Ok(())
            },
            || {
                let accepted = backlog.try_accept(global)?;
                if let Some(peer) = peer.as_deref_mut() {
                    *peer = accepted.get_peer_addr();
                }
                Ok(UnixSocketInner::Stream(UnixStream::new(
                    UnixStreamState::Connected(accepted),
                    self.preserve_boundaries,
                )))
            },
        )
        .map_err(Errno::from);
        match res {
            Err(Errno::ESHUTDOWN) if is_nonblocking => Err(Errno::EAGAIN),
            Err(Errno::ESHUTDOWN) => Err(Errno::EINVAL),
            other => other,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn sendto(
        &self,
        cx: &WaitContext<'_, Platform>,
        timeout: Option<Duration>,
        buf: &[u8],
        is_nonblocking: bool,
        addr: Option<UnixSocketAddr>,
        fds: Vec<AnyDupFd<Platform, FS>>,
        fd_specs: Vec<Option<String>>,
        global: &GlobalStateHandle<Platform, FS>,
    ) -> Result<usize, Errno> {
        let mut msg = Some(Message {
            data: buf.to_vec(),
            fds,
            fd_specs,
        });
        let wake = self
            .with_state_ref(|state| state.connected().and_then(UnixConnectedStream::shared_wake));
        let res = wait_on_events_polling_woken(
            &cx.with_timeout(timeout),
            is_nonblocking,
            Events::OUT,
            |observer, mask| {
                self.with_state_ref(|state| {
                    let conn = state.connected().ok_or(Errno::ENOTCONN)?;
                    conn.pollee.register_observer(observer, mask);
                    Ok(())
                })
            },
            || {
                self.with_state_ref(|state| {
                    let conn = state
                        .connected()
                        .ok_or(TryOpError::Other(Errno::ENOTCONN))?;
                    if addr.is_some() {
                        return Err(TryOpError::Other(Errno::EISCONN));
                    }
                    match conn.try_sendto(msg.take().unwrap(), global) {
                        Ok(n) => Ok(n),
                        Err((m, Errno::EAGAIN)) => {
                            let _ = msg.replace(m);
                            Err(TryOpError::TryAgain)
                        }
                        Err((_, err)) => Err(TryOpError::Other(err)),
                    }
                })
            },
            wake.as_ref().map(|w| w as &dyn SharedWake),
        )
        .map_err(Errno::from);
        if let Some(msg) = msg {
            UnixSocket::<Platform, FS>::release_unadopted_carries(global, &msg.fd_specs);
        }
        res
    }

    fn recvfrom(
        &self,
        cx: &WaitContext<'_, Platform>,
        timeout: Option<Duration>,
        buf: &mut [u8],
        is_nonblocking: bool,
        peek: bool,
        mut source_addr: Option<&mut Option<UnixSocketAddr>>,
    ) -> Result<(usize, AnyDupFds<Platform, FS>), Errno> {
        let wake = self
            .with_state_ref(|state| state.connected().and_then(UnixConnectedStream::shared_wake));
        let res = wait_on_events_polling_woken(
            &cx.with_timeout(timeout),
            is_nonblocking,
            Events::IN,
            |observer, mask| {
                self.with_state_ref(|state| {
                    let conn = state.connected().ok_or(Errno::ENOTCONN)?;
                    conn.pollee.register_observer(observer, mask);
                    Ok(())
                })
            },
            || {
                self.with_state_ref(|state| {
                    let conn = state
                        .connected()
                        .ok_or(TryOpError::Other(Errno::ENOTCONN))?;
                    let n = if self.preserve_boundaries {
                        conn.try_recvfrom_one_message(buf, peek)?
                    } else {
                        conn.try_recvfrom(buf, peek)?
                    };
                    if let Some(source_addr) = source_addr.as_deref_mut() {
                        *source_addr = None;
                    }
                    Ok(n)
                })
            },
            wake.as_ref().map(|w| w as &dyn SharedWake),
        )
        .map_err(Errno::from);
        match res {
            Err(Errno::ETIMEDOUT) => Err(Errno::EAGAIN),
            other => other,
        }
    }

    fn get_local_addr(&self) -> UnixSocketAddr {
        self.with_state_ref(|state| match state {
            UnixStreamState::Init(init) => init
                .addr
                .as_ref()
                .map_or(UnixSocketAddr::Unnamed, UnixSocketAddr::from),
            UnixStreamState::Listen(listen) => UnixSocketAddr::from(listen.get_local_addr()),
            UnixStreamState::Connecting(_) => UnixSocketAddr::Unnamed,
            UnixStreamState::Connected(connect) => connect.get_local_addr(),
        })
    }
    fn get_peer_addr(&self) -> Option<UnixSocketAddr> {
        self.with_state_ref(|state| match state {
            UnixStreamState::Init(_)
            | UnixStreamState::Listen(_)
            | UnixStreamState::Connecting(_) => None,
            UnixStreamState::Connected(connect) => Some(connect.get_peer_addr()),
        })
    }

    fn register_observer(
        &self,
        observer: Weak<dyn line::event::observer::Observer<Events>>,
        mask: Events,
    ) {
        self.with_state_ref(|state| match state {
            UnixStreamState::Init(init) => init.pollee.register_observer(observer, mask),
            UnixStreamState::Listen(listen) => listen.register_observer(observer, mask),
            UnixStreamState::Connecting(connecting) => {
                connecting.pollee.register_observer(observer, mask);
            }
            UnixStreamState::Connected(connect) => {
                connect.pollee.register_observer(observer, mask);
            }
        });
    }
    fn check_io_events(&self) -> Events {
        self.with_state(|state| match state {
            UnixStreamState::Init(init) => {
                let mut events = Events::OUT | Events::HUP;
                if init.read_shutdown.load(Ordering::Acquire) {
                    events |= Events::IN;
                }
                (UnixStreamState::Init(init), events)
            }
            UnixStreamState::Listen(listen) => {
                let events = listen.backlog.check_io_events(&listen.global);
                (UnixStreamState::Listen(listen), events)
            }
            UnixStreamState::Connecting(connecting) => match connecting.try_complete() {
                Some(connected) => {
                    let events = connected.check_io_events();
                    (UnixStreamState::Connected(connected), events)
                }
                None => (UnixStreamState::Connecting(connecting), Events::empty()),
            },
            UnixStreamState::Connected(conn) => {
                let events = conn.check_io_events();
                (UnixStreamState::Connected(conn), events)
            }
        })
    }

    fn shutdown(&self, how: ShutdownHow) {
        self.with_state(|state| {
            match &state {
                UnixStreamState::Init(init) => init.shutdown(how),
                UnixStreamState::Listen(listen) => {
                    if how.is_shutdown_read() {
                        listen.backlog.shutdown();
                    }
                }
                UnixStreamState::Connecting(connecting) => {
                    connecting.global.unix_shared_connect_queue.cancel(
                        &connecting.global,
                        &connecting.peer_addr,
                        connecting.request_idx,
                    );
                }
                UnixStreamState::Connected(conn) => conn.shutdown(how),
            }
            (state, ())
        });
    }
}

#[derive(Clone)]
struct DatagramMessage {
    data: Vec<u8>,
    source: UnixSocketAddr,
    cred: Ucred,
}

impl<Platform: ShimPlatform> WriteEnd<Platform, DatagramMessage> {
    fn try_write(&self, msg: DatagramMessage) -> Result<(), (DatagramMessage, Errno)> {
        self.try_write_one(msg)
    }
    fn write(
        &self,
        cx: &WaitContext<'_, Platform>,
        timeout: Option<Duration>,
        msg: DatagramMessage,
        is_nonblocking: bool,
    ) -> Result<(), Errno> {
        let mut msg = Some(msg);
        cx.with_timeout(timeout)
            .wait_on_events(
                is_nonblocking,
                Events::OUT,
                |observer, mask| {
                    self.register_observer(observer, mask);
                    Ok(())
                },
                || match self.try_write(msg.take().unwrap()) {
                    Ok(()) => Ok(()),
                    Err((m, Errno::EAGAIN)) => {
                        let _ = msg.replace(m);
                        Err(TryOpError::TryAgain)
                    }
                    Err((_, err)) => Err(TryOpError::Other(err)),
                },
            )
            .map_err(Errno::from)
    }
}
impl<Platform: ShimPlatform> ReadEnd<Platform, DatagramMessage> {
    fn try_read(
        &self,
        buf: &mut [u8],
        mut source_addr: Option<&mut Option<UnixSocketAddr>>,
        peek: bool,
        mut sender_cred: Option<&mut Option<Ucred>>,
    ) -> Result<usize, TryOpError<Errno>> {
        let is_self_shutdown = self.is_shutdown();
        self.peek_and_consume_one(|msg| {
            let copy_len = buf.len().min(msg.data.len());
            buf[..copy_len].copy_from_slice(&msg.data[..copy_len]);
            if let Some(source_addr) = source_addr.as_deref_mut() {
                *source_addr = Some(msg.source.clone());
            }
            if let Some(sender_cred) = sender_cred.as_deref_mut() {
                *sender_cred = Some(msg.cred);
            }
            Ok((!peek, msg.data.len()))
        })
        .map_err(|e| match e {
            Errno::EAGAIN => TryOpError::TryAgain,
            Errno::ESHUTDOWN if !is_self_shutdown => TryOpError::TryAgain,
            other => TryOpError::Other(other),
        })
    }
}

type BoundDatagramAddr<Platform, FS> = (
    UnixBoundSocketAddr<FS>,
    GlobalStateHandle<Platform, FS>,
    u32,
);

struct DatagramSlot<Platform: ShimPlatform, FS: ShimFS> {
    link: Arc<ConnLink<Platform, FS>>,
    is_client: bool,
    peer: UnixSocketAddr,
    peer_here: bool,
}

impl<Platform: ShimPlatform, FS: ShimFS> DatagramSlot<Platform, FS> {
    fn view(&self) -> Option<SharedView<'_, Platform, FS>> {
        let slot = self.link.slot.load(Ordering::Acquire);
        if slot == u32::MAX {
            return None;
        }
        Some(SharedView {
            global: self.link.global.get()?,
            slot,
            is_client: self.is_client,
        })
    }
}

struct UnixDatagramInner<Platform: ShimPlatform, FS: ShimFS> {
    addr: Option<BoundDatagramAddr<Platform, FS>>,
    recv_channel: Option<ReadEnd<Platform, DatagramMessage>>,
    connected_send_channel: Option<(WriteEnd<Platform, DatagramMessage>, UnixSocketAddr)>,
    read_shutdown: bool,
    write_shutdown: bool,
    pollee: Arc<Pollee<Platform>>,
    last_sender: Option<Ucred>,
    slot: Option<DatagramSlot<Platform, FS>>,
}
struct UnixDatagram<Platform: ShimPlatform, FS: ShimFS> {
    inner: RwLock<Platform, UnixDatagramInner<Platform, FS>>,
}

impl<Platform: ShimPlatform, FS: ShimFS> Drop for UnixDatagramInner<Platform, FS> {
    fn drop(&mut self) {
        if let Some(carried) = &self.slot
            && let Some(view) = carried.view()
        {
            view.release_holder();
        }
        if let Some((addr, global, owner_pid)) = self.addr.take() {
            let key = addr.to_key();
            let mut table = global.unix_addr_table.write();
            if let Some(UnixEntry(UnixEntryInner::Datagram(send_channel))) = table.get(&key)
                && let Some(recv_channel) = &self.recv_channel
                && send_channel.is_pair(recv_channel)
            {
                table.remove(&key);
                let (presence_kind, presence_bytes) = presence_kind_and_bytes(&key);
                global
                    .unix_addr_presence
                    .remove(presence_kind, presence_bytes, owner_pid);
            }
        }
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> UnixDatagramInner<Platform, FS> {
    fn bind(&mut self, task: &Task<Platform, FS>, addr: UnixSocketAddr) -> Result<(), Errno> {
        if self.addr.is_some() {
            if addr.is_unnamed() {
                return Ok(());
            }
            return Err(Errno::EINVAL);
        }

        let bound_addr = addr.bind(task, true)?;
        self.attach(task, bound_addr);
        Ok(())
    }

    fn attach(&mut self, task: &Task<Platform, FS>, bound_addr: UnixBoundSocketAddr<FS>) {
        let key = bound_addr.to_key();
        #[allow(clippy::cast_sign_loss)]
        let owner_pid = task.pid.get() as u32;
        let (presence_kind, presence_bytes) = presence_kind_and_bytes(&key);
        task.global
            .unix_addr_presence
            .insert(presence_kind, presence_bytes, owner_pid);
        let (send_channel, recv_channel) =
            Channel::new(UNIX_BUF_SIZE, Arc::new(Pollee::new()), self.pollee.clone()).split();
        let _ = task
            .global
            .unix_addr_table
            .write()
            .insert(key, UnixEntry(UnixEntryInner::Datagram(send_channel)));
        self.addr = Some((bound_addr, task.global.clone(), owner_pid));
        if self.read_shutdown {
            recv_channel.shutdown();
        }
        self.recv_channel = Some(recv_channel);
    }

    fn shutdown(&mut self, how: ShutdownHow) {
        let mut events = Events::empty();
        if how.is_shutdown_read() {
            self.read_shutdown = true;
            if let Some(recv_channel) = &self.recv_channel {
                recv_channel.shutdown();
            }
            events |= Events::IN | Events::RDHUP;
        }
        if how.is_shutdown_write() {
            self.write_shutdown = true;
            if let Some((connected_send_channel, _)) = &self.connected_send_channel {
                connected_send_channel.shutdown();
            }
            if let Some(view) = self.slot.as_ref().and_then(DatagramSlot::view) {
                let (_, write_ring) = view.rings();
                if !write_ring.is_shutdown() {
                    write_ring.shutdown();
                    view.poke_peer();
                }
            }
            events |= Events::OUT | Events::HUP;
        }
        self.pollee.notify_observers(events);
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> UnixDatagram<Platform, FS> {
    fn readable_bytes(&self) -> usize {
        self.inner
            .read()
            .recv_channel
            .as_ref()
            .map_or(0, |ch| ch.fold_queued(0usize, |acc, m| acc + m.data.len()))
    }

    fn new() -> Self {
        Self {
            inner: RwLock::new(UnixDatagramInner {
                addr: None,
                recv_channel: None,
                connected_send_channel: None,
                read_shutdown: false,
                write_shutdown: false,
                pollee: Arc::new(Pollee::new()),
                last_sender: None,
                slot: None,
            }),
        }
    }

    fn new_pair() -> (UnixDatagram<Platform, FS>, UnixDatagram<Platform, FS>) {
        let pollee1 = Arc::new(Pollee::new());
        let pollee2 = Arc::new(Pollee::new());
        let (send_channel, recv_channel) =
            crate::channel::Channel::new(UNIX_BUF_SIZE, pollee2.clone(), pollee1.clone()).split();
        let (send_channel_peer, recv_channel_peer) =
            crate::channel::Channel::new(UNIX_BUF_SIZE, pollee1.clone(), pollee2.clone()).split();
        let link = Arc::new(ConnLink::new());
        (
            UnixDatagram {
                inner: RwLock::new(UnixDatagramInner {
                    addr: None,
                    recv_channel: Some(recv_channel),
                    connected_send_channel: Some((send_channel_peer, UnixSocketAddr::Unnamed)),
                    read_shutdown: false,
                    write_shutdown: false,
                    pollee: pollee1,
                    last_sender: None,
                    slot: Some(DatagramSlot {
                        link: link.clone(),
                        is_client: true,
                        peer: UnixSocketAddr::Unnamed,
                        peer_here: true,
                    }),
                }),
            },
            UnixDatagram {
                inner: RwLock::new(UnixDatagramInner {
                    addr: None,
                    recv_channel: Some(recv_channel_peer),
                    connected_send_channel: Some((send_channel, UnixSocketAddr::Unnamed)),
                    read_shutdown: false,
                    write_shutdown: false,
                    pollee: pollee2,
                    last_sender: None,
                    slot: Some(DatagramSlot {
                        link,
                        is_client: false,
                        peer: UnixSocketAddr::Unnamed,
                        peer_here: true,
                    }),
                }),
            },
        )
    }

    fn is_plain(&self) -> bool {
        let inner = self.inner.read();
        inner.addr.is_none()
            && inner.recv_channel.is_none()
            && inner.connected_send_channel.is_none()
    }

    fn new_shared(
        task: &Task<Platform, FS>,
        slot: u32,
        is_client: bool,
        local_addr: UnixSocketAddr,
        peer_addr: UnixSocketAddr,
    ) -> Self {
        let link = Arc::new(ConnLink::new());
        link.slot.store(slot, Ordering::Release);
        let _ = link.global.set(alloc::boxed::Box::new(task.global.clone()));
        SharedView {
            global: &task.global,
            slot,
            is_client,
        }
        .hold();
        let mut inner = UnixDatagramInner {
            addr: None,
            recv_channel: None,
            connected_send_channel: None,
            read_shutdown: false,
            write_shutdown: false,
            pollee: Arc::new(Pollee::new()),
            last_sender: None,
            slot: Some(DatagramSlot {
                link,
                is_client,
                peer: peer_addr,
                peer_here: false,
            }),
        };
        if !local_addr.is_unnamed() {
            match local_addr.bind(task, false) {
                Ok(bound) => inner.attach(task, bound),
                Err(err) => line_util_log::warn!(
                    err:? = err;
                    "carried unix datagram socket: could not open its socket file; rebuilding it \
                     unnamed"
                ),
            }
        }
        Self {
            inner: RwLock::new(inner),
        }
    }

    fn from_fork_spec_g(
        task: &Task<Platform, FS>,
        fields: &mut core::str::Split<'_, char>,
    ) -> Option<Self> {
        let slot: u32 = fields.next()?.parse().ok()?;
        let is_client = fields.next()? == "1";
        let parent_host: u32 = fields.next()?.parse().ok()?;
        let local_addr = decode_unix_addr(fields.next()?)?;
        let peer_addr = decode_unix_addr(fields.next()?)?;
        if slot as usize >= SHARED_UNIX_CONN_CAPACITY {
            return None;
        }
        let datagram = Self::new_shared(task, slot, is_client, local_addr, peer_addr);
        let release_host = if parent_host == 0 {
            task.global.platform.current_host_pid()
        } else {
            parent_host
        };
        task.global
            .unix_shared_conn_table
            .get(slot)
            .release(is_client, release_host);
        Some(datagram)
    }

    fn promote_for_fork(
        &self,
        global: &GlobalStateHandle<Platform, FS>,
        own_cred: Ucred,
    ) -> Result<(u32, bool), &'static str> {
        {
            let mut inner = self.inner.write();
            if inner.slot.is_none() {
                let peer = inner
                    .connected_send_channel
                    .as_ref()
                    .map_or(UnixSocketAddr::Unnamed, |(_, addr)| addr.clone());
                inner.slot = Some(DatagramSlot {
                    link: Arc::new(ConnLink::new()),
                    is_client: true,
                    peer,
                    peer_here: false,
                });
            }
        }
        let inner = self.inner.read();
        let Some(carried) = inner.slot.as_ref() else {
            return Err("unix datagram socket has no shared slot");
        };
        let link = carried.link.clone();
        let is_client = carried.is_client;
        let peer_here = carried.peer_here;
        let recv = inner.recv_channel.as_ref();
        let _guard = link.lock.lock();
        let (bytes, messages) = match recv {
            Some(channel) => {
                channel.fold_queued((0usize, 0usize), |(b, n), m| (b + m.data.len(), n + 1))
            }
            None => (0, 0),
        };
        let need = bytes + 4 * messages;
        let me = global.platform.current_host_pid();
        let existing = link.slot.load(Ordering::Acquire);
        let peer_shutdown = recv.is_some_and(ReadEnd::is_peer_shutdown);
        let slot = if existing == u32::MAX {
            if need > SHARED_UNIX_CONN_BUF {
                return Err(
                    "more unread data queued on a unix datagram socket than a shared ring holds",
                );
            }
            let slot = global
                .unix_shared_conn_table
                .alloc(global.platform, &own_cred, &own_cred)
                .ok_or("shared unix connection table full")?;
            let slot_ref = global.unix_shared_conn_table.get(slot);
            slot_ref.framed.store(true, Ordering::Release);
            let _ = link.global.set(alloc::boxed::Box::new(global.clone()));
            link.slot.store(slot, Ordering::Release);
            slot_ref.hold(is_client, me, global.platform);
            if peer_here && !peer_shutdown {
                slot_ref.hold(!is_client, me, global.platform);
            }
            slot
        } else {
            let existing_view = SharedView {
                global,
                slot: existing,
                is_client,
            };
            let (read_ring, _) = existing_view.rings();
            if need > read_ring.free_space() {
                return Err(
                    "more unread data queued on a unix datagram socket than its shared ring holds",
                );
            }
            existing
        };
        let view = SharedView {
            global,
            slot,
            is_client,
        };
        let (read_ring, _) = view.rings();
        if let Some(channel) = recv {
            while let Ok(data) =
                channel.peek_and_consume_one(|m| Ok((true, core::mem::take(&mut m.data))))
            {
                if !read_ring.try_write_record(&data) {
                    return Err(
                        "more unread data queued on a unix datagram socket than a shared ring holds",
                    );
                }
            }
            if existing == u32::MAX && peer_shutdown {
                read_ring.shutdown();
            }
        }
        Ok((slot, is_client))
    }

    fn note_last_sender(&self, cred: Ucred) {
        self.inner.write().last_sender = Some(cred);
    }

    fn last_sender(&self) -> Option<Ucred> {
        self.inner.read().last_sender
    }

    fn bind(&self, task: &Task<Platform, FS>, addr: UnixSocketAddr) -> Result<(), Errno> {
        self.inner.write().bind(task, addr)
    }

    fn lookup(
        &self,
        task: &Task<Platform, FS>,
        addr: UnixSocketAddr,
    ) -> Result<WriteEnd<Platform, DatagramMessage>, Errno> {
        let guard = task.global.unix_addr_table.read();
        let Some(key) = addr.to_key() else {
            return Err(Errno::EINVAL);
        };
        let Some(entry) = guard.get(&key) else {
            log_cross_process_presence_miss(task, &key);
            return Err(Errno::ECONNREFUSED);
        };
        let _ = addr.bind(task, false)?;
        match &entry.0 {
            UnixEntryInner::Stream(_) => Err(Errno::EPROTOTYPE),
            UnixEntryInner::Datagram(send_channel) => Ok(send_channel.clone()),
        }
    }

    fn connect(&self, task: &Task<Platform, FS>, addr: UnixSocketAddr) -> Result<(), Errno> {
        let send_channel = self.lookup(task, addr.clone())?;
        let mut inner = self.inner.write();
        if inner.write_shutdown {
            send_channel.shutdown();
        }
        inner.connected_send_channel = Some((send_channel, addr));
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn recvfrom(
        &self,
        cx: &WaitContext<'_, Platform>,
        timeout: Option<Duration>,
        buf: &mut [u8],
        is_nonblocking: bool,
        peek: bool,
        mut source_addr: Option<&mut Option<UnixSocketAddr>>,
        mut sender_cred: Option<&mut Option<Ucred>>,
    ) -> Result<usize, Errno> {
        let res = wait_on_events_polling(
            &cx.with_timeout(timeout),
            is_nonblocking,
            Events::IN,
            |observer, mask| {
                self.inner.read().pollee.register_observer(observer, mask);
                Ok(())
            },
            || {
                let guard = self.inner.read();
                if let Some(recv_channel) = &guard.recv_channel
                    && !recv_channel.is_empty()
                {
                    return recv_channel.try_read(
                        buf,
                        source_addr.as_deref_mut(),
                        peek,
                        sender_cred.as_deref_mut(),
                    );
                }
                if let Some(view) = guard.slot.as_ref().and_then(DatagramSlot::view) {
                    if guard.read_shutdown {
                        return Err(TryOpError::Other(Errno::ESHUTDOWN));
                    }
                    if let Some(source_addr) = source_addr.as_deref_mut() {
                        *source_addr = None;
                    }
                    let (read_ring, _) = view.rings();
                    let got = if peek {
                        read_ring.try_peek_record(buf)
                    } else {
                        read_ring.try_read_record(buf)
                    };
                    if let Some(n) = got {
                        view.poke_peer();
                        return Ok(n);
                    }
                    if view.peer_gone() && read_ring.is_empty() {
                        return Err(TryOpError::Other(Errno::ESHUTDOWN));
                    }
                    return Err(TryOpError::TryAgain);
                }
                let Some(recv_channel) = &guard.recv_channel else {
                    return Err(TryOpError::Other(Errno::ENOTCONN));
                };
                recv_channel.try_read(
                    buf,
                    source_addr.as_deref_mut(),
                    peek,
                    sender_cred.as_deref_mut(),
                )
            },
        )
        .map_err(Errno::from);
        match res {
            Err(Errno::ESHUTDOWN) if is_nonblocking => Err(Errno::EAGAIN),
            Err(Errno::ETIMEDOUT) => Err(Errno::EAGAIN),
            other => other,
        }
    }

    fn sendto(
        &self,
        task: &Task<Platform, FS>,
        timeout: Option<Duration>,
        buf: &[u8],
        is_nonblocking: bool,
        addr: Option<UnixSocketAddr>,
    ) -> Result<usize, Errno> {
        let source = self.get_local_addr();
        let promoted = {
            let inner = self.inner.read();
            if inner.write_shutdown {
                return Err(Errno::EPIPE);
            }
            inner
                .slot
                .as_ref()
                .is_some_and(|carried| carried.link.slot.load(Ordering::Acquire) != u32::MAX)
        };
        if addr.is_none() && promoted {
            return self.sendto_slot(task, timeout, buf, is_nonblocking);
        }
        let connected_send_channel = {
            let inner = self.inner.read();
            if inner.write_shutdown {
                return Err(Errno::EPIPE);
            }
            inner
                .connected_send_channel
                .as_ref()
                .map(|(send_channel, _)| send_channel.clone())
        };

        let send_channel = if let Some(addr) = addr {
            self.lookup(task, addr)?
        } else if let Some(connected_send_channel) = connected_send_channel {
            connected_send_channel
        } else {
            return Err(Errno::ENOTCONN);
        };
        send_channel.write(
            &task.wait_cx(),
            timeout,
            DatagramMessage {
                data: buf.to_vec(),
                source,
                cred: task.scm_cred(),
            },
            is_nonblocking,
        )?;
        Ok(buf.len())
    }

    fn sendto_slot(
        &self,
        task: &Task<Platform, FS>,
        timeout: Option<Duration>,
        buf: &[u8],
        is_nonblocking: bool,
    ) -> Result<usize, Errno> {
        let cx = task.wait_cx();
        let cx = cx.with_timeout(timeout);
        wait_on_events_polling(
            &cx,
            is_nonblocking,
            Events::OUT,
            |observer, mask| {
                self.inner.read().pollee.register_observer(observer, mask);
                Ok(())
            },
            || {
                let inner = self.inner.read();
                let Some(view) = inner.slot.as_ref().and_then(DatagramSlot::view) else {
                    return Err(TryOpError::Other(Errno::ENOTCONN));
                };
                if inner.write_shutdown {
                    return Err(TryOpError::Other(Errno::EPIPE));
                }
                let (_, write_ring) = view.rings();
                if write_ring.is_shutdown()
                    || view.slot_ref().side_gone(!view.is_client, view.platform())
                {
                    return Err(TryOpError::Other(Errno::EPIPE));
                }
                if buf.len() + 4 > SHARED_UNIX_CONN_BUF {
                    return Err(TryOpError::Other(Errno::EMSGSIZE));
                }
                if write_ring.try_write_record(buf) {
                    view.poke_peer();
                    Ok(buf.len())
                } else {
                    Err(TryOpError::TryAgain)
                }
            },
        )
        .map_err(Errno::from)
    }

    fn get_local_addr(&self) -> UnixSocketAddr {
        self.inner
            .read()
            .addr
            .as_ref()
            .map_or(UnixSocketAddr::Unnamed, |(addr, _, _)| {
                UnixSocketAddr::from(addr)
            })
    }
    fn get_peer_addr(&self) -> Option<UnixSocketAddr> {
        let inner = self.inner.read();
        if let Some(carried) = &inner.slot
            && carried.link.slot.load(Ordering::Acquire) != u32::MAX
        {
            return Some(carried.peer.clone());
        }
        inner
            .connected_send_channel
            .as_ref()
            .map(|(_, addr)| addr.clone())
    }

    fn check_io_events(&self) -> Events {
        let inner = self.inner.read();
        let recv_shutdown = inner.read_shutdown;
        let send_shutdown = inner.write_shutdown;
        if let Some(view) = inner.slot.as_ref().and_then(DatagramSlot::view) {
            let mut events = view.events(recv_shutdown);
            if let Some(recv_channel) = &inner.recv_channel
                && !recv_channel.is_empty()
            {
                events |= Events::IN;
            }
            return events;
        }
        let mut events = Events::empty();

        if recv_shutdown {
            events |= Events::IN | Events::RDHUP;
        } else if let Some(recv_channel) = &inner.recv_channel
            && !recv_channel.is_empty()
        {
            events |= Events::IN;
        }

        if let Some((connected_send_channel, _)) = &inner.connected_send_channel {
            if !connected_send_channel.is_full() {
                events |= Events::OUT;
            }
        } else if !send_shutdown {
            events |= Events::OUT;
        }
        if recv_shutdown && send_shutdown {
            events |= Events::HUP;
        }
        events
    }

    fn shutdown(&self, how: ShutdownHow) {
        let mut inner = self.inner.write();
        inner.shutdown(how);
    }
}

enum UnixSocketInner<Platform: ShimPlatform, FS: ShimFS> {
    Stream(UnixStream<Platform, FS>),
    Datagram(UnixDatagram<Platform, FS>),
}
pub(crate) fn unix_fd_shared_wake<Platform: ShimPlatform, FS: ShimFS>(
    global: &GlobalStateHandle<Platform, FS>,
    fd: &line::fd::TypedFd<UnixSocketSubsystem<Platform, FS>>,
) -> Option<SharedWakeHandle<Platform, FS>> {
    let handle = global.line.descriptor_table().entry_handle(fd)?;
    handle.with_entry(|entry: &UnixSocket<Platform, FS>| entry.shared_wake())
}

pub(crate) struct UnixSocket<Platform: ShimPlatform, FS: ShimFS> {
    inner: UnixSocketInner<Platform, FS>,
    status: AtomicU32,
    options: Mutex<Platform, SocketOptions>,
}

impl<Platform: ShimPlatform, FS: ShimFS> UnixSocket<Platform, FS> {
    pub(crate) fn shared_wake(&self) -> Option<SharedWakeHandle<Platform, FS>> {
        match &self.inner {
            UnixSocketInner::Stream(stream) => stream.shared_wake(),
            UnixSocketInner::Datagram(_) => None,
        }
    }

    fn new_with_inner(inner: UnixSocketInner<Platform, FS>, flags: SockFlags) -> Self {
        let mut status = OFlags::RDWR;
        status.set(OFlags::NONBLOCK, flags.contains(SockFlags::NONBLOCK));
        Self {
            inner,
            status: AtomicU32::new(status.bits()),
            options: line::sync::Mutex::new(SocketOptions::default()),
        }
    }

    pub(super) fn new(sock_type: SockType, flags: SockFlags) -> Option<Self> {
        let inner = match sock_type {
            SockType::Stream | SockType::SeqPacket => UnixSocketInner::Stream(UnixStream::new(
                UnixStreamState::Init(UnixInitStream::new()),
                matches!(sock_type, SockType::SeqPacket),
            )),
            SockType::Datagram => UnixSocketInner::Datagram(UnixDatagram::new()),
            e => {
                log_unsupported!("Unsupported unix socket type: {:?}", e);
                return None;
            }
        };
        Some(Self::new_with_inner(inner, flags))
    }

    pub(super) fn readable_bytes(&self) -> Option<usize> {
        match &self.inner {
            UnixSocketInner::Stream(stream) => stream.readable_bytes(),
            UnixSocketInner::Datagram(datagram) => Some(datagram.readable_bytes()),
        }
    }

    pub(super) fn bind(
        &self,
        task: &Task<Platform, FS>,
        addr: UnixSocketAddr,
    ) -> Result<(), Errno> {
        match &self.inner {
            UnixSocketInner::Stream(stream) => stream.bind(task, addr),
            UnixSocketInner::Datagram(datagram) => datagram.bind(task, addr),
        }
    }

    pub(super) fn listen(
        &self,
        task: &Task<Platform, FS>,
        backlog: u16,
        global: &GlobalStateHandle<Platform, FS>,
    ) -> Result<(), Errno> {
        match &self.inner {
            UnixSocketInner::Stream(stream) => stream.listen(task, backlog, global),
            UnixSocketInner::Datagram(_) => Err(Errno::EOPNOTSUPP),
        }
    }

    pub(super) fn connect(
        &self,
        task: &Task<Platform, FS>,
        addr: UnixSocketAddr,
    ) -> Result<(), Errno> {
        match &self.inner {
            UnixSocketInner::Stream(stream) => {
                stream.connect(task, addr, self.get_status().contains(OFlags::NONBLOCK))
            }
            UnixSocketInner::Datagram(datagram) => datagram.connect(task, addr),
        }
    }

    pub(super) fn accept(
        &self,
        cx: &WaitContext<'_, Platform>,
        global: &GlobalStateHandle<Platform, FS>,
        flags: SockFlags,
        peer: Option<&mut UnixSocketAddr>,
    ) -> Result<UnixSocket<Platform, FS>, Errno> {
        match &self.inner {
            UnixSocketInner::Stream(stream) => {
                let accepted = stream.accept(
                    cx,
                    global,
                    peer,
                    self.get_status().contains(OFlags::NONBLOCK)
                        | flags.contains(SockFlags::NONBLOCK),
                )?;
                Ok(UnixSocket::new_with_inner(accepted, flags))
            }
            UnixSocketInner::Datagram(_) => Err(Errno::EOPNOTSUPP),
        }
    }

    pub(super) fn sendto(
        &self,
        task: &Task<Platform, FS>,
        buf: &[u8],
        flags: SendFlags,
        addr: Option<UnixSocketAddr>,
    ) -> Result<usize, Errno> {
        self.sendmsg(task, buf, flags, addr, Vec::new(), Vec::new())
    }

    pub(super) fn sendmsg(
        &self,
        task: &Task<Platform, FS>,
        buf: &[u8],
        flags: SendFlags,
        addr: Option<UnixSocketAddr>,
        fds: Vec<AnyDupFd<Platform, FS>>,
        fd_specs: Vec<Option<String>>,
    ) -> Result<usize, Errno> {
        let supported_flags = SendFlags::DONTWAIT | SendFlags::NOSIGNAL;
        if flags.intersects(supported_flags.complement()) {
            log_unsupported!("Unsupported sendto flags: {:?}", flags);
            return Err(Errno::EINVAL);
        }
        let is_nonblocking =
            flags.contains(SendFlags::DONTWAIT) || self.get_status().contains(OFlags::NONBLOCK);
        let timeout = self.options.lock().send_timeout;
        match &self.inner {
            UnixSocketInner::Stream(stream) => {
                stream.note_sender(&task.scm_cred());
                stream.sendto(
                    &task.wait_cx(),
                    timeout,
                    buf,
                    is_nonblocking,
                    addr,
                    fds,
                    fd_specs,
                    &task.global,
                )
            }
            UnixSocketInner::Datagram(datagram) => {
                datagram.sendto(task, timeout, buf, is_nonblocking, addr)
            }
        }
    }

    pub(super) fn recvfrom(
        &self,
        global: &GlobalStateHandle<Platform, FS>,
        cx: &WaitContext<'_, Platform>,
        buf: &mut [u8],
        flags: ReceiveFlags,
        source_addr: Option<&mut Option<UnixSocketAddr>>,
    ) -> Result<usize, Errno> {
        let (n, fds) = self.recvmsg(cx, buf, flags, source_addr)?;
        for fd in fds {
            if let AnyDupFd::Carried(spec) = fd {
                Self::release_unadopted_carry(global, &spec);
            }
        }
        Ok(n)
    }

    pub(super) fn is_datagram(&self) -> bool {
        matches!(&self.inner, UnixSocketInner::Datagram(_))
    }

    pub(super) fn passcred_ucred(&self) -> Option<Ucred> {
        if !self.options.lock().passcred {
            return None;
        }
        match &self.inner {
            UnixSocketInner::Stream(stream) => stream.with_state_ref(|state| match state {
                UnixStreamState::Connected(conn) => Some(if let Some(view) = conn.shared_view() {
                    view.slot_ref()
                        .last_writer(!view.is_client)
                        .unwrap_or(conn.peer_cred)
                } else {
                    let pid = conn.recv_cred[0].load(Ordering::Relaxed);
                    if pid == 0 {
                        conn.peer_cred
                    } else {
                        Ucred {
                            pid: pid as _,
                            uid: conn.recv_cred[1].load(Ordering::Relaxed),
                            gid: conn.recv_cred[2].load(Ordering::Relaxed),
                        }
                    }
                }),
                _ => None,
            }),
            UnixSocketInner::Datagram(datagram) => datagram.last_sender(),
        }
    }

    pub(super) fn recvmsg(
        &self,
        cx: &WaitContext<'_, Platform>,
        buf: &mut [u8],
        flags: ReceiveFlags,
        source_addr: Option<&mut Option<UnixSocketAddr>>,
    ) -> Result<(usize, AnyDupFds<Platform, FS>), Errno> {
        let supported_flags = ReceiveFlags::DONTWAIT
            | ReceiveFlags::TRUNC
            | ReceiveFlags::CMSG_CLOEXEC
            | ReceiveFlags::PEEK
            | ReceiveFlags::WAITALL;
        if flags.intersects(supported_flags.complement()) {
            log_unsupported!("Unsupported recvfrom flags: {:?}", flags);
            return Err(Errno::EINVAL);
        }
        let is_nonblocking =
            flags.contains(ReceiveFlags::DONTWAIT) || self.get_status().contains(OFlags::NONBLOCK);
        let peek = flags.contains(ReceiveFlags::PEEK);
        let timeout = self.options.lock().recv_timeout;
        let is_datagram = matches!(&self.inner, UnixSocketInner::Datagram(_));
        let target = if flags.contains(ReceiveFlags::WAITALL) && !peek && !is_datagram {
            buf.len()
        } else {
            self.options.lock().recv_lowat().min(buf.len())
        };

        let mut source = source_addr;
        let mut total = 0usize;
        let mut carried: AnyDupFds<Platform, FS> = Vec::new();
        while total < target {
            let ret = match &self.inner {
                UnixSocketInner::Stream(stream) => stream.recvfrom(
                    cx,
                    timeout,
                    &mut buf[total..],
                    is_nonblocking,
                    peek,
                    if total == 0 { source.take() } else { None },
                ),
                UnixSocketInner::Datagram(datagram) => {
                    let mut sender = None;
                    datagram
                        .recvfrom(
                            cx,
                            timeout,
                            &mut buf[total..],
                            is_nonblocking,
                            peek,
                            if total == 0 { source.take() } else { None },
                            Some(&mut sender),
                        )
                        .map(|n| {
                            if let Some(cred) = sender {
                                datagram.note_last_sender(cred);
                            }
                            (n, Vec::new())
                        })
                }
            };
            match ret {
                Err(Errno::ESHUTDOWN) if total == 0 => return Ok((0, Vec::new())),
                Err(_) if total > 0 => return Ok((total, carried)),
                Err(e) => return Err(e),
                Ok((0, _)) => break,
                Ok((n, mut fds)) => {
                    total += n;
                    carried.append(&mut fds);
                    if !carried.is_empty() {
                        break;
                    }
                    if peek {
                        break;
                    }
                }
            }
        }
        Ok((total, carried))
    }

    pub(super) fn get_local_addr(&self) -> UnixSocketAddr {
        match &self.inner {
            UnixSocketInner::Stream(stream) => stream.get_local_addr(),
            UnixSocketInner::Datagram(datagram) => datagram.get_local_addr(),
        }
    }
    pub(super) fn get_peer_addr(&self) -> Option<UnixSocketAddr> {
        match &self.inner {
            UnixSocketInner::Stream(stream) => stream.get_peer_addr(),
            UnixSocketInner::Datagram(datagram) => datagram.get_peer_addr(),
        }
    }

    pub(super) fn new_connected_pair(
        task: &Task<Platform, FS>,
        ty: SockType,
        flags: SockFlags,
    ) -> Option<(UnixSocket<Platform, FS>, UnixSocket<Platform, FS>)> {
        match ty {
            SockType::Stream | SockType::SeqPacket => {
                let cred = task.peer_cred();
                let (conn1, conn2) =
                    UnixConnectedStream::new_pair(None, None, None, false, false, cred, cred);
                let preserve_boundaries = matches!(ty, SockType::SeqPacket);
                Some((
                    UnixSocket::new_with_inner(
                        UnixSocketInner::Stream(UnixStream::new(
                            UnixStreamState::Connected(conn1),
                            preserve_boundaries,
                        )),
                        flags,
                    ),
                    UnixSocket::new_with_inner(
                        UnixSocketInner::Stream(UnixStream::new(
                            UnixStreamState::Connected(conn2),
                            preserve_boundaries,
                        )),
                        flags,
                    ),
                ))
            }
            SockType::Datagram => {
                let (datagram1, datagram2) = UnixDatagram::new_pair();
                Some((
                    UnixSocket::new_with_inner(UnixSocketInner::Datagram(datagram1), flags),
                    UnixSocket::new_with_inner(UnixSocketInner::Datagram(datagram2), flags),
                ))
            }
            _ => None,
        }
    }

    pub(super) fn setsockopt(
        &self,
        global: &GlobalStateHandle<Platform, FS>,
        optname: SocketOptionName,
        optval: UserPtr<u8>,
        optlen: usize,
    ) -> Result<(), Errno> {
        match global.setsockopt_common(optname, optval, optlen, |so, value| {
            match (so, value) {
                (SocketOption::RCVTIMEO, SocketOptionValue::Timeout(timeout)) => {
                    self.options.lock().recv_timeout = timeout;
                }
                (SocketOption::SNDTIMEO, SocketOptionValue::Timeout(timeout)) => {
                    self.options.lock().send_timeout = timeout;
                }
                (SocketOption::LINGER, SocketOptionValue::Timeout(timeout)) => {
                    self.options.lock().linger_timeout = timeout;
                }
                (SocketOption::REUSEADDR, SocketOptionValue::U32(val)) => {
                    self.options.lock().reuse_address = val != 0;
                }
                (SocketOption::KEEPALIVE, SocketOptionValue::U32(val)) => {
                    self.options.lock().keep_alive = val != 0;
                }
                (SocketOption::BROADCAST, SocketOptionValue::U32(val)) => {
                    self.options.lock().broadcast = val != 0;
                }
                (SocketOption::RCVLOWAT, SocketOptionValue::U32(val)) => {
                    self.options.lock().recv_lowat = val;
                }
                _ => unreachable!(),
            }
            Ok(())
        }) {
            Err(Errno::ENOPROTOOPT) => {}
            other => return other,
        }

        match optname {
            SocketOptionName::IP(ip) => match ip {
                IpOption::TOS | IpOption::RECVERR => Err(Errno::EOPNOTSUPP),
                _ => Err(Errno::ENOPROTOOPT),
            },
            SocketOptionName::IPV6(_) => Err(Errno::ENOPROTOOPT),
            SocketOptionName::Socket(so) => match so {
                SocketOption::RCVTIMEO
                | SocketOption::SNDTIMEO
                | SocketOption::LINGER
                | SocketOption::REUSEADDR
                | SocketOption::KEEPALIVE
                | SocketOption::BROADCAST => {
                    unreachable!()
                }
                SocketOption::TYPE | SocketOption::PEERCRED | SocketOption::ERROR => {
                    Err(Errno::ENOPROTOOPT)
                }
                SocketOption::DOMAIN | SocketOption::PROTOCOL => Err(Errno::ENOPROTOOPT),
                SocketOption::RCVBUF | SocketOption::SNDBUF => {
                    line_util_log::debug!(
                        "accepting and ignoring setsockopt(SO_RCVBUF/SO_SNDBUF) on unix socket; using fixed buffer size"
                    );
                    Ok(())
                }
                SocketOption::PASSCRED => {
                    let val: u32 = super::read_from_user::<_, Platform>(optval, optlen)?;
                    self.options.lock().passcred = val != 0;
                    Ok(())
                }
                SocketOption::PRIORITY | SocketOption::REUSEPORT => Ok(()),
                SocketOption::RCVLOWAT => {
                    let val: u32 = super::read_from_user::<_, Platform>(optval, optlen)?;
                    self.options.lock().recv_lowat = val;
                    Ok(())
                }
            },
            SocketOptionName::TCP(_) => Err(Errno::EOPNOTSUPP),
        }
    }
    pub(super) fn getsockopt(
        &self,
        global: &GlobalStateHandle<Platform, FS>,
        optname: SocketOptionName,
        optval: UserPtrMut<u8>,
        len: u32,
    ) -> Result<usize, Errno> {
        match global.getsockopt_common(optname, optval, len, |sopt| match sopt {
            SocketOption::RCVTIMEO => SocketOptionValue::Timeout(self.options.lock().recv_timeout),
            SocketOption::SNDTIMEO => SocketOptionValue::Timeout(self.options.lock().send_timeout),
            SocketOption::LINGER => SocketOptionValue::Timeout(self.options.lock().linger_timeout),
            SocketOption::REUSEADDR => {
                SocketOptionValue::U32(u32::from(self.options.lock().reuse_address))
            }
            SocketOption::KEEPALIVE => {
                SocketOptionValue::U32(u32::from(self.options.lock().keep_alive))
            }
            SocketOption::BROADCAST => {
                SocketOptionValue::U32(u32::from(self.options.lock().broadcast))
            }
            SocketOption::RCVLOWAT => SocketOptionValue::U32(
                u32::try_from(self.options.lock().recv_lowat()).unwrap_or(u32::MAX),
            ),
            _ => unreachable!(),
        }) {
            Err(Errno::ENOPROTOOPT) => {}
            other => return other,
        }

        let val: u32 = match optname {
            SocketOptionName::IP(ip) => match ip {
                IpOption::TOS | IpOption::RECVERR => return Err(Errno::EOPNOTSUPP),
                _ => return Err(Errno::ENOPROTOOPT),
            },
            SocketOptionName::IPV6(_) => return Err(Errno::ENOPROTOOPT),
            SocketOptionName::Socket(so) => match so {
                SocketOption::RCVTIMEO
                | SocketOption::SNDTIMEO
                | SocketOption::LINGER
                | SocketOption::REUSEADDR
                | SocketOption::KEEPALIVE
                | SocketOption::BROADCAST => {
                    unreachable!()
                }
                SocketOption::ERROR
                | SocketOption::PROTOCOL
                | SocketOption::PRIORITY
                | SocketOption::REUSEPORT => 0,
                SocketOption::DOMAIN => AddressFamily::UNIX as u32,
                SocketOption::TYPE => match &self.inner {
                    UnixSocketInner::Stream(stream) if stream.preserve_boundaries => {
                        SockType::SeqPacket as u32
                    }
                    UnixSocketInner::Stream(_) => SockType::Stream as u32,
                    UnixSocketInner::Datagram(_) => SockType::Datagram as u32,
                },
                SocketOption::RCVBUF | SocketOption::SNDBUF => UNIX_BUF_SIZE.trunc(),
                SocketOption::PASSCRED => u32::from(self.options.lock().passcred),
                SocketOption::RCVLOWAT => {
                    u32::try_from(self.options.lock().recv_lowat()).unwrap_or(u32::MAX)
                }
                SocketOption::PEERCRED => match &self.inner {
                    UnixSocketInner::Stream(stream) => {
                        let ucred = stream.with_state_ref(|state| -> Result<Ucred, Errno> {
                            match state {
                                UnixStreamState::Connected(conn) => Ok(conn.peer_cred),
                                _ => Ok(line_common_linux::Ucred {
                                    pid: 0,
                                    uid: u32::MAX,
                                    gid: u32::MAX,
                                }),
                            }
                        })?;
                        return super::write_to_user::<_, Platform>(ucred, optval, len);
                    }
                    UnixSocketInner::Datagram(_) => {
                        log_unsupported!("get PEERCRED for unix datagram socket");
                        return Err(Errno::EOPNOTSUPP);
                    }
                },
            },
            SocketOptionName::TCP(_) => return Err(Errno::EOPNOTSUPP),
        };
        super::write_to_user::<_, Platform>(val, optval, len)
    }

    pub(super) fn shutdown(&self, how: ShutdownHow) {
        match &self.inner {
            UnixSocketInner::Stream(stream) => stream.shutdown(how),
            UnixSocketInner::Datagram(datagram) => datagram.shutdown(how),
        }
    }

    super::common_functions_for_file_status!();
}

impl<Platform: ShimPlatform, FS: ShimFS> IOPollable for UnixSocket<Platform, FS> {
    fn register_observer(
        &self,
        observer: Weak<dyn line::event::observer::Observer<Events>>,
        mask: Events,
    ) {
        match &self.inner {
            UnixSocketInner::Stream(stream) => {
                stream.register_observer(observer, mask);
            }
            UnixSocketInner::Datagram(datagram) => {
                datagram
                    .inner
                    .read()
                    .pollee
                    .register_observer(observer, mask);
            }
        }
    }

    fn check_io_events(&self) -> Events {
        match &self.inner {
            UnixSocketInner::Stream(stream) => stream.check_io_events(),
            UnixSocketInner::Datagram(datagram) => datagram.check_io_events(),
        }
    }
}

pub(crate) struct UnixEntry<Platform: ShimPlatform, FS: ShimFS>(UnixEntryInner<Platform, FS>);
enum UnixEntryInner<Platform: ShimPlatform, FS: ShimFS> {
    Stream(Arc<Backlog<Platform, FS>>),
    Datagram(WriteEnd<Platform, DatagramMessage>),
}

pub(crate) type UnixAddrTable<Platform, FS> = BTreeMap<UnixSocketAddrKey, UnixEntry<Platform, FS>>;

pub(crate) const UNIX_ADDR_KEY_MAX: usize = 108;

pub(crate) const UNIX_ADDR_PRESENCE_CAPACITY: usize = 256;

const PRESENCE_SLOT_EMPTY: u32 = 0;
const PRESENCE_SLOT_WRITING: u32 = 1;
const PRESENCE_SLOT_OCCUPIED: u32 = 2;

pub(crate) const UNIX_ADDR_KIND_PATH: u32 = 0;
pub(crate) const UNIX_ADDR_KIND_ABSTRACT: u32 = 1;

struct UnixAddrPresenceSlot {
    state: AtomicU32,
    kind: AtomicU32,
    len: AtomicU32,
    owner_pid: AtomicU32,
    bytes: [AtomicU8; UNIX_ADDR_KEY_MAX],
}

impl UnixAddrPresenceSlot {
    fn new_empty() -> Self {
        Self {
            state: AtomicU32::new(PRESENCE_SLOT_EMPTY),
            kind: AtomicU32::new(0),
            len: AtomicU32::new(0),
            owner_pid: AtomicU32::new(0),
            bytes: core::array::from_fn(|_| AtomicU8::new(0)),
        }
    }

    fn matches(&self, kind: u32, key: &[u8]) -> bool {
        self.kind.load(Ordering::Relaxed) == kind
            && self.len.load(Ordering::Relaxed) as usize == key.len()
            && key
                .iter()
                .enumerate()
                .all(|(i, b)| self.bytes[i].load(Ordering::Relaxed) == *b)
    }
}

pub(crate) struct SharedUnixAddrPresenceTable {
    slots: [UnixAddrPresenceSlot; UNIX_ADDR_PRESENCE_CAPACITY],
}

impl SharedUnixAddrPresenceTable {
    pub(crate) fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| UnixAddrPresenceSlot::new_empty()),
        }
    }

    pub(crate) fn insert(&self, kind: u32, key: &[u8], owner_pid: u32) -> bool {
        if key.len() > UNIX_ADDR_KEY_MAX {
            return false;
        }
        for slot in &self.slots {
            if slot
                .state
                .compare_exchange(
                    PRESENCE_SLOT_EMPTY,
                    PRESENCE_SLOT_WRITING,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                for (i, b) in key.iter().enumerate() {
                    slot.bytes[i].store(*b, Ordering::Relaxed);
                }
                #[allow(clippy::cast_possible_truncation)]
                slot.len.store(key.len() as u32, Ordering::Relaxed);
                slot.kind.store(kind, Ordering::Relaxed);
                slot.owner_pid.store(owner_pid, Ordering::Relaxed);
                slot.state.store(PRESENCE_SLOT_OCCUPIED, Ordering::Release);
                return true;
            }
        }
        false
    }

    pub(crate) fn remove(&self, kind: u32, key: &[u8], owner_pid: u32) {
        if key.len() > UNIX_ADDR_KEY_MAX {
            return;
        }
        for slot in &self.slots {
            if slot.state.load(Ordering::Acquire) == PRESENCE_SLOT_OCCUPIED
                && slot.owner_pid.load(Ordering::Relaxed) == owner_pid
                && slot.matches(kind, key)
            {
                slot.state.store(PRESENCE_SLOT_EMPTY, Ordering::Release);
                return;
            }
        }
    }

    pub(crate) fn lookup(&self, kind: u32, key: &[u8]) -> Option<u32> {
        if key.len() > UNIX_ADDR_KEY_MAX {
            return None;
        }
        for slot in &self.slots {
            if slot.state.load(Ordering::Acquire) == PRESENCE_SLOT_OCCUPIED
                && slot.matches(kind, key)
            {
                return Some(slot.owner_pid.load(Ordering::Relaxed));
            }
        }
        None
    }
}

pub(crate) fn presence_kind_and_bytes(key: &UnixSocketAddrKey) -> (u32, &[u8]) {
    match key {
        UnixSocketAddrKey::Path(path) => (UNIX_ADDR_KIND_PATH, path.as_bytes()),
        UnixSocketAddrKey::Abstract(bytes) => (UNIX_ADDR_KIND_ABSTRACT, bytes.as_slice()),
    }
}

#[allow(clippy::cast_sign_loss)]
fn log_cross_process_presence_miss<Platform: ShimPlatform, FS: ShimFS>(
    task: &Task<Platform, FS>,
    key: &UnixSocketAddrKey,
) {
    let (presence_kind, presence_bytes) = presence_kind_and_bytes(key);
    match task
        .global
        .unix_addr_presence
        .lookup(presence_kind, presence_bytes)
    {
        Some(owner_pid) if owner_pid != task.pid.get() as u32 => {
            line_util_log::warn!(
                self_pid:% = task.pid.get(), owner_pid:% = owner_pid;
                "[unix_addr_presence] ECONNREFUSED but address IS bound, by a DIFFERENT guest pid -- \
                 cross-process AF_UNIX data-plane sharing gap (unix_addr_table's Backlog/Channel \
                 values are not yet shared-memory-native), not a genuinely absent listener"
            );
        }
        _ => {}
    }
}

pub(crate) struct SharedWakeWord<Platform: ShimPlatform> {
    word: <Platform as line::platform::RawMutexProvider>::RawMutex,
    waiters: AtomicU32,
}

impl<Platform: ShimPlatform> SharedWakeWord<Platform> {
    fn new() -> Self {
        Self {
            word: <<Platform as line::platform::RawMutexProvider>::RawMutex as line::platform::RawMutex>::INIT,
            waiters: AtomicU32::new(0),
        }
    }

    fn seq(&self) -> u32 {
        self.word.underlying_atomic().load(Ordering::Acquire)
    }

    fn bump(&self) {
        self.word.underlying_atomic().fetch_add(1, Ordering::AcqRel);
        if BUMPED
            .fetch_add(1, Ordering::Relaxed)
            .is_multiple_of(XWAKE_LOG_STRIDE)
        {}
        if self.waiters.load(Ordering::Acquire) != 0 {
            self.word.wake_all();
        }
    }

    fn wait_changed(&self, seen: u32, timeout: Duration) {
        if timeout.is_zero() {
            return;
        }
        self.waiters.fetch_add(1, Ordering::AcqRel);
        if PARKED
            .fetch_add(1, Ordering::Relaxed)
            .is_multiple_of(XWAKE_LOG_STRIDE)
        {}
        let _ = self.word.block_or_timeout(seen, timeout);
        self.waiters.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) trait SharedWake {
    fn wake_seq(&self) -> u32;
    fn wake_wait_changed(&self, seen: u32, timeout: Duration);
}

static BUMPED: AtomicU32 = AtomicU32::new(0);
static PARKED: AtomicU32 = AtomicU32::new(0);
const XWAKE_LOG_STRIDE: u32 = 4096;

pub(crate) struct SharedWakeHandle<Platform: ShimPlatform, FS: ShimFS> {
    global: GlobalStateHandle<Platform, FS>,
    slot: u32,
}

impl<Platform: ShimPlatform, FS: ShimFS> SharedWake for SharedWakeHandle<Platform, FS> {
    fn wake_seq(&self) -> u32 {
        self.global
            .unix_shared_conn_table
            .wake_word(self.slot)
            .seq()
    }

    fn wake_wait_changed(&self, seen: u32, timeout: Duration) {
        self.global
            .unix_shared_conn_table
            .wake_word(self.slot)
            .wait_changed(seen, timeout);
    }
}

pub(crate) const SHARED_UNIX_POLL_INTERVAL: Duration = Duration::from_millis(15);

pub(crate) const SHARED_UNIX_CROSS_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

pub(crate) fn wait_on_events_polling<Platform, R, E>(
    cx: &WaitContext<'_, Platform>,
    nonblock: bool,
    events: Events,
    register_observer: impl FnMut(
        Weak<dyn line::event::observer::Observer<Events>>,
        Events,
    ) -> Result<(), E>,
    try_op: impl FnMut() -> Result<R, TryOpError<E>>,
) -> Result<R, TryOpError<E>>
where
    Platform: ShimPlatform,
{
    wait_on_events_polling_woken(
        cx,
        nonblock,
        events,
        register_observer,
        try_op,
        None::<&dyn SharedWake>,
    )
}

pub(crate) fn wait_on_events_polling_woken<Platform, R, E>(
    cx: &WaitContext<'_, Platform>,
    nonblock: bool,
    events: Events,
    mut register_observer: impl FnMut(
        Weak<dyn line::event::observer::Observer<Events>>,
        Events,
    ) -> Result<(), E>,
    mut try_op: impl FnMut() -> Result<R, TryOpError<E>>,
    wake: Option<&dyn SharedWake>,
) -> Result<R, TryOpError<E>>
where
    Platform: ShimPlatform,
{
    let has_real_deadline = cx.deadline().is_some();
    let mut first_attempt = true;
    loop {
        let remaining = cx.remaining_timeout();
        if has_real_deadline && remaining.is_none() && !first_attempt {
            return Err(TryOpError::WaitError(
                line::event::wait::WaitError::TimedOut,
            ));
        }
        let this_iter_timeout = match remaining {
            None if has_real_deadline => core::time::Duration::ZERO,
            None => SHARED_UNIX_POLL_INTERVAL,
            Some(d) => d.min(SHARED_UNIX_POLL_INTERVAL),
        };
        let seen = wake.map(SharedWake::wake_seq);
        let this_iter_park = if wake.is_some() {
            core::time::Duration::ZERO
        } else {
            this_iter_timeout
        };
        let bounded = cx.with_timeout(this_iter_park);
        first_attempt = false;
        match bounded.wait_on_events(nonblock, events, &mut register_observer, &mut try_op) {
            Err(TryOpError::WaitError(line::event::wait::WaitError::TimedOut))
                if !has_real_deadline || remaining.is_some_and(|d| d > this_iter_timeout) =>
            {
                if let (Some(w), Some(seen)) = (wake, seen) {
                    w.wake_wait_changed(seen, this_iter_timeout);
                }
            }
            other => return other,
        }
    }
}

pub(crate) const SHARED_UNIX_CONN_CAPACITY: usize = 4096;

const SHARED_UNIX_CONN_BUF: usize = 2048;

pub(crate) const PTY_RING_BYTES: usize = 4096;

const CONN_SLOT_EMPTY: u32 = 0;
const CONN_SLOT_OCCUPIED: u32 = 1;

pub(crate) struct SharedByteRing<Platform: ShimPlatform, const RING_BYTES: usize> {
    cursor: Mutex<Platform, RingCursor>,
    buf: [AtomicU8; RING_BYTES],
}

#[derive(Clone, Copy)]
struct RingCursor {
    write_pos: usize,
    read_pos: usize,
    write_shutdown: bool,
    fd_mail: [RingFdMail; RING_FD_MAIL_ENTRIES],
    blocked_need: usize,
    blocked_fd: bool,
}

impl Default for RingCursor {
    fn default() -> Self {
        Self {
            write_pos: 0,
            read_pos: 0,
            write_shutdown: false,
            fd_mail: [RingFdMail::EMPTY; RING_FD_MAIL_ENTRIES],
            blocked_need: 0,
            blocked_fd: false,
        }
    }
}

const RING_FD_MAIL_ENTRIES: usize = 2;
const RING_FD_MAIL_SPEC_BYTES: usize = 640;

pub(crate) const RING_FD_SPEC_SEPARATOR: char = '\u{1e}';

#[derive(Clone, Copy)]
struct RingFdMail {
    used: bool,
    offset: usize,
    len: usize,
    spec: [u8; RING_FD_MAIL_SPEC_BYTES],
}

impl RingFdMail {
    const EMPTY: Self = Self {
        used: false,
        offset: 0,
        len: 0,
        spec: [0; RING_FD_MAIL_SPEC_BYTES],
    };
}

impl RingCursor {
    fn post_fds(&mut self, offset: usize, specs: &str) -> bool {
        if specs.len() > RING_FD_MAIL_SPEC_BYTES {
            return false;
        }
        let Some(slot) = self.fd_mail.iter_mut().find(|m| !m.used) else {
            return false;
        };
        slot.used = true;
        slot.offset = offset;
        slot.len = specs.len();
        slot.spec[..specs.len()].copy_from_slice(specs.as_bytes());
        true
    }

    fn readable_before_next_fd_mail(&self, avail: usize) -> usize {
        self.fd_mail
            .iter()
            .filter(|m| m.used)
            .map(|m| m.offset.wrapping_sub(self.read_pos))
            .filter(|distance| *distance > 0 && *distance < avail)
            .min()
            .unwrap_or(avail)
    }

    fn take_fds_in(&mut self, start: usize, consumed: usize) -> Vec<String> {
        let mut out = Vec::new();
        for mail in self.fd_mail.iter_mut().filter(|m| m.used) {
            if mail.offset.wrapping_sub(start) < consumed {
                mail.used = false;
                if let Ok(text) = core::str::from_utf8(&mail.spec[..mail.len]) {
                    out.extend(text.split(RING_FD_SPEC_SEPARATOR).map(String::from));
                }
            }
        }
        out
    }
}

impl<Platform: ShimPlatform, const RING_BYTES: usize> SharedByteRing<Platform, RING_BYTES> {
    pub(crate) fn new_empty() -> Self {
        Self {
            cursor: Mutex::new(RingCursor::default()),
            buf: core::array::from_fn(|_| AtomicU8::new(0)),
        }
    }

    pub(crate) fn reset(&self) {
        *self.cursor.lock() = RingCursor::default();
    }

    pub(crate) fn try_write_all(&self, data: &[u8]) -> bool {
        self.try_write_all_with_fds(data, None)
    }

    pub(crate) fn try_write_all_with_fds(&self, data: &[u8], fd_specs: Option<&str>) -> bool {
        let mut cursor = self.cursor.lock();
        if cursor.write_shutdown {
            return false;
        }
        let used = cursor.write_pos.wrapping_sub(cursor.read_pos);
        let free = RING_BYTES - used;
        if data.len() > free {
            cursor.blocked_need = data.len();
            cursor.blocked_fd = fd_specs.is_some();
            return false;
        }
        if let Some(specs) = fd_specs {
            let at = cursor.write_pos;
            if !cursor.post_fds(at, specs) {
                cursor.blocked_need = data.len();
                cursor.blocked_fd = true;
                return false;
            }
        }
        for (i, b) in data.iter().enumerate() {
            self.buf[(cursor.write_pos.wrapping_add(i)) % RING_BYTES].store(*b, Ordering::Relaxed);
        }
        cursor.write_pos = cursor.write_pos.wrapping_add(data.len());
        cursor.blocked_need = 0;
        cursor.blocked_fd = false;
        true
    }

    pub(crate) fn writable(&self) -> bool {
        let cursor = self.cursor.lock();
        let free = RING_BYTES - cursor.write_pos.wrapping_sub(cursor.read_pos);
        free > 0
            && free >= cursor.blocked_need
            && (!cursor.blocked_fd || cursor.fd_mail.iter().any(|m| !m.used))
    }

    pub(crate) fn try_write(&self, data: &[u8]) -> usize {
        self.try_write_with_fds(data, None)
    }

    pub(crate) fn try_write_with_fds(&self, data: &[u8], fd_specs: Option<&str>) -> usize {
        if data.is_empty() {
            return 0;
        }
        let mut cursor = self.cursor.lock();
        if cursor.write_shutdown {
            return 0;
        }
        let used = cursor.write_pos.wrapping_sub(cursor.read_pos);
        let free = RING_BYTES - used;
        let n = data.len().min(free);
        if n == 0 {
            return 0;
        }
        if let Some(specs) = fd_specs {
            let at = cursor.write_pos;
            if !cursor.post_fds(at, specs) {
                return 0;
            }
        }
        for (i, b) in data.iter().take(n).enumerate() {
            self.buf[(cursor.write_pos.wrapping_add(i)) % RING_BYTES].store(*b, Ordering::Relaxed);
        }
        cursor.write_pos = cursor.write_pos.wrapping_add(n);
        n
    }

    pub(crate) fn try_peek(&self, out: &mut [u8]) -> usize {
        let cursor = self.cursor.lock();
        let avail = cursor.write_pos.wrapping_sub(cursor.read_pos);
        let n = out.len().min(cursor.readable_before_next_fd_mail(avail));
        for (i, slot) in out.iter_mut().take(n).enumerate() {
            *slot =
                self.buf[(cursor.read_pos.wrapping_add(i)) % RING_BYTES].load(Ordering::Relaxed);
        }
        n
    }

    pub(crate) fn try_read(&self, out: &mut [u8]) -> usize {
        self.try_read_with_fds(out).0
    }

    pub(crate) fn try_read_with_fds(&self, out: &mut [u8]) -> (usize, Vec<String>) {
        let mut cursor = self.cursor.lock();
        let avail = cursor.write_pos.wrapping_sub(cursor.read_pos);
        let n = out.len().min(cursor.readable_before_next_fd_mail(avail));
        for (i, slot) in out.iter_mut().take(n).enumerate() {
            *slot =
                self.buf[(cursor.read_pos.wrapping_add(i)) % RING_BYTES].load(Ordering::Relaxed);
        }
        let start = cursor.read_pos;
        cursor.read_pos = cursor.read_pos.wrapping_add(n);
        let specs = if n > 0 {
            cursor.take_fds_in(start, n)
        } else {
            Vec::new()
        };
        (n, specs)
    }

    pub(crate) fn is_empty(&self) -> bool {
        let cursor = self.cursor.lock();
        cursor.write_pos == cursor.read_pos
    }

    pub(crate) fn readable_bytes(&self) -> usize {
        RING_BYTES - self.free_space()
    }

    pub(crate) fn free_space(&self) -> usize {
        let cursor = self.cursor.lock();
        RING_BYTES - cursor.write_pos.wrapping_sub(cursor.read_pos)
    }

    pub(crate) fn try_write_record(&self, data: &[u8]) -> bool {
        self.try_write_record_with_fds(data, None)
    }

    pub(crate) fn try_write_record_with_fds(&self, data: &[u8], fd_specs: Option<&str>) -> bool {
        let Ok(len) = u32::try_from(data.len()) else {
            return false;
        };
        let mut framed = Vec::with_capacity(4 + data.len());
        framed.extend_from_slice(&len.to_le_bytes());
        framed.extend_from_slice(data);
        self.try_write_all_with_fds(&framed, fd_specs)
    }

    pub(crate) fn try_read_record(&self, out: &mut [u8]) -> Option<usize> {
        self.try_read_record_with_fds(out).map(|(n, _)| n)
    }

    pub(crate) fn try_read_record_with_fds(&self, out: &mut [u8]) -> Option<(usize, Vec<String>)> {
        let mut cursor = self.cursor.lock();
        let avail = cursor.write_pos.wrapping_sub(cursor.read_pos);
        if avail < 4 {
            return None;
        }
        let at = |cursor: &RingCursor, i: usize| {
            self.buf[(cursor.read_pos.wrapping_add(i)) % RING_BYTES].load(Ordering::Relaxed)
        };
        let len = u32::from_le_bytes([
            at(&cursor, 0),
            at(&cursor, 1),
            at(&cursor, 2),
            at(&cursor, 3),
        ]) as usize;
        if avail < 4 + len {
            return None;
        }
        let n = out.len().min(len);
        for (i, b) in out.iter_mut().take(n).enumerate() {
            *b = at(&cursor, 4 + i);
        }
        let start = cursor.read_pos;
        cursor.read_pos = cursor.read_pos.wrapping_add(4 + len);
        let specs = cursor.take_fds_in(start, 4 + len);
        Some((n, specs))
    }

    pub(crate) fn try_peek_record(&self, out: &mut [u8]) -> Option<usize> {
        let cursor = self.cursor.lock();
        let avail = cursor.write_pos.wrapping_sub(cursor.read_pos);
        if avail < 4 {
            return None;
        }
        let at = |i: usize| {
            self.buf[(cursor.read_pos.wrapping_add(i)) % RING_BYTES].load(Ordering::Relaxed)
        };
        let len = u32::from_le_bytes([at(0), at(1), at(2), at(3)]) as usize;
        if avail < 4 + len {
            return None;
        }
        let n = out.len().min(len);
        for (i, b) in out.iter_mut().take(n).enumerate() {
            *b = at(4 + i);
        }
        Some(n)
    }

    pub(crate) fn is_full(&self) -> bool {
        let cursor = self.cursor.lock();
        cursor.write_pos.wrapping_sub(cursor.read_pos) >= RING_BYTES
    }

    pub(crate) fn shutdown(&self) {
        self.cursor.lock().write_shutdown = true;
    }

    pub(crate) fn is_shutdown(&self) -> bool {
        self.cursor.lock().write_shutdown
    }
}

struct SharedConnSlot<Platform: ShimPlatform> {
    state: AtomicU32,
    client_to_server: SharedByteRing<Platform, SHARED_UNIX_CONN_BUF>,
    server_to_client: SharedByteRing<Platform, SHARED_UNIX_CONN_BUF>,
    client_pid: AtomicU32,
    client_uid: AtomicU32,
    client_gid: AtomicU32,
    server_pid: AtomicU32,
    server_uid: AtomicU32,
    server_gid: AtomicU32,
    holder_hosts: [[AtomicU32; CONN_HOLDER_HOSTS]; 2],
    holder_counts: [[AtomicU32; CONN_HOLDER_HOSTS]; 2],
    side_ever_held: [AtomicBool; 2],
    framed: AtomicBool,
    last_writer_c2s: [AtomicU32; 3],
    last_writer_s2c: [AtomicU32; 3],
    wake: SharedWakeWord<Platform>,
}

const CONN_HOLDER_HOSTS: usize = 32;

fn conn_side(is_client: bool) -> usize {
    usize::from(!is_client)
}

impl<Platform: ShimPlatform> SharedConnSlot<Platform> {
    fn hold(&self, is_client: bool, host: u32, platform: &Platform) {
        let side = conn_side(is_client);
        self.side_ever_held[side].store(true, Ordering::Release);
        let hosts = &self.holder_hosts[side];
        let counts = &self.holder_counts[side];
        for (h, c) in hosts.iter().zip(counts) {
            if h.load(Ordering::Acquire) == host && c.load(Ordering::Acquire) > 0 {
                c.fetch_add(1, Ordering::AcqRel);
                return;
            }
        }
        for (h, c) in hosts.iter().zip(counts) {
            if c.load(Ordering::Acquire) != 0 {
                continue;
            }
            let prev = h.load(Ordering::Acquire);
            if h.compare_exchange(prev, host, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                c.fetch_add(1, Ordering::AcqRel);
                return;
            }
        }
        for (h, c) in hosts.iter().zip(counts) {
            let prev = h.load(Ordering::Acquire);
            if c.load(Ordering::Acquire) == 0 || prev == host {
                continue;
            }
            if !platform.is_process_alive(prev)
                && h.compare_exchange(prev, host, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                c.store(1, Ordering::Release);
                return;
            }
        }
        line_util_log::warn!(
            host:% = host, is_client:% = is_client;
            "shared unix connection: more host processes hold one side than tracked; this \
             holder is not counted"
        );
    }

    fn release(&self, is_client: bool, host: u32) -> bool {
        let side = conn_side(is_client);
        for (h, c) in self.holder_hosts[side]
            .iter()
            .zip(&self.holder_counts[side])
        {
            if h.load(Ordering::Acquire) == host
                && c.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                    .is_ok()
            {
                return true;
            }
        }
        false
    }

    fn side_liveness(&self, is_client: bool, platform: &Platform) -> (bool, bool) {
        let side = conn_side(is_client);
        if !self.side_ever_held[side].load(Ordering::Acquire) {
            return (true, false);
        }
        let me = platform.current_host_pid();
        let mut any = false;
        let mut retired = false;
        for (h, c) in self.holder_hosts[side]
            .iter()
            .zip(&self.holder_counts[side])
        {
            if c.load(Ordering::Acquire) == 0 {
                continue;
            }
            let host = h.load(Ordering::Acquire);
            if host == me || platform.is_process_alive(host) {
                any = true;
            } else {
                c.store(0, Ordering::Release);
                retired = true;
            }
        }
        (any, retired)
    }

    fn side_gone(&self, is_client: bool, platform: &Platform) -> bool {
        !self.side_liveness(is_client, platform).0
    }

    fn for_each_holder_host(&self, is_client: bool, mut f: impl FnMut(u32)) {
        let side = conn_side(is_client);
        for (h, c) in self.holder_hosts[side]
            .iter()
            .zip(&self.holder_counts[side])
        {
            if c.load(Ordering::Acquire) > 0 {
                f(h.load(Ordering::Acquire));
            }
        }
    }

    fn mark_side_gone(&self, is_client: bool) {
        self.side_ever_held[conn_side(is_client)].store(true, Ordering::Release);
    }

    fn reset_holders(&self) {
        for side in 0..2 {
            for c in &self.holder_counts[side] {
                c.store(0, Ordering::Release);
            }
            self.side_ever_held[side].store(false, Ordering::Release);
        }
        self.framed.store(false, Ordering::Release);
    }

    fn new_empty() -> Self {
        Self {
            state: AtomicU32::new(CONN_SLOT_EMPTY),
            client_to_server: SharedByteRing::new_empty(),
            server_to_client: SharedByteRing::new_empty(),
            client_pid: AtomicU32::new(0),
            client_uid: AtomicU32::new(0),
            client_gid: AtomicU32::new(0),
            server_pid: AtomicU32::new(0),
            server_uid: AtomicU32::new(0),
            server_gid: AtomicU32::new(0),
            holder_hosts: core::array::from_fn(|_| core::array::from_fn(|_| AtomicU32::new(0))),
            holder_counts: core::array::from_fn(|_| core::array::from_fn(|_| AtomicU32::new(0))),
            side_ever_held: [AtomicBool::new(false), AtomicBool::new(false)],
            framed: AtomicBool::new(false),
            last_writer_c2s: [const { AtomicU32::new(0) }; 3],
            last_writer_s2c: [const { AtomicU32::new(0) }; 3],
            wake: SharedWakeWord::new(),
        }
    }

    fn set_last_writer(&self, from_client: bool, cred: Ucred) {
        let w = if from_client {
            &self.last_writer_c2s
        } else {
            &self.last_writer_s2c
        };
        w[0].store(cred.pid, Ordering::Relaxed);
        w[1].store(cred.uid, Ordering::Relaxed);
        w[2].store(cred.gid, Ordering::Relaxed);
    }

    fn last_writer(&self, from_client: bool) -> Option<Ucred> {
        let w = if from_client {
            &self.last_writer_c2s
        } else {
            &self.last_writer_s2c
        };
        let pid = w[0].load(Ordering::Relaxed);
        (pid != 0).then(|| Ucred {
            pid: pid as _,
            uid: w[1].load(Ordering::Relaxed),
            gid: w[2].load(Ordering::Relaxed),
        })
    }

    fn server_cred(&self) -> Ucred {
        Ucred {
            pid: self.server_pid.load(Ordering::Relaxed),
            uid: self.server_uid.load(Ordering::Relaxed),
            gid: self.server_gid.load(Ordering::Relaxed),
        }
    }
}

pub(crate) struct SharedUnixConnTable<Platform: ShimPlatform> {
    slots: &'static mut [SharedConnSlot<Platform>],
    arena_backed: bool,
}

impl<Platform: ShimPlatform> SharedUnixConnTable<Platform> {
    pub(crate) fn new(platform: &Platform) -> Self {
        let layout =
            core::alloc::Layout::array::<SharedConnSlot<Platform>>(SHARED_UNIX_CONN_CAPACITY)
                .expect("SHARED_UNIX_CONN_CAPACITY slot-array layout computation cannot overflow");
        let arena = platform.shared_kernel_arena_alloc_bytes(layout);
        let (ptr, count, arena_backed) = if let Some(ptr) = arena {
            (
                ptr.cast::<SharedConnSlot<Platform>>(),
                SHARED_UNIX_CONN_CAPACITY,
                true,
            )
        } else {
            line_util_log::error!(
                capacity:% = SHARED_UNIX_CONN_CAPACITY,
                bytes:% = layout.size();
                "shared unix connection table: shared kernel arena exhausted; cross-process \
                 AF_UNIX is disabled in this process"
            );
            if let Some(ptr) =
                core::ptr::NonNull::new(unsafe { alloc::alloc::alloc_zeroed(layout) })
            {
                (
                    ptr.cast::<SharedConnSlot<Platform>>(),
                    SHARED_UNIX_CONN_CAPACITY,
                    false,
                )
            } else {
                line_util_log::error!(
                    bytes:% = layout.size();
                    "shared unix connection table: fallback allocation failed; \
                     cross-process AF_UNIX is disabled in this process"
                );
                (
                    core::ptr::NonNull::<SharedConnSlot<Platform>>::dangling(),
                    0,
                    false,
                )
            }
        };
        for i in 0..count {
            unsafe {
                ptr.as_ptr().add(i).write(SharedConnSlot::new_empty());
            }
        }
        Self {
            slots: unsafe { core::slice::from_raw_parts_mut(ptr.as_ptr(), count) },
            arena_backed,
        }
    }

    fn alloc(&self, platform: &Platform, client_cred: &Ucred, server_cred: &Ucred) -> Option<u32> {
        if !self.arena_backed {
            return None;
        }
        if let Some(idx) = self.try_claim_empty(client_cred, server_cred) {
            return Some(idx);
        }
        for slot in self.slots.iter() {
            if self.reclaim_dead_slot(slot, platform)
                && let Some(idx) = self.try_claim_empty(client_cred, server_cred)
            {
                return Some(idx);
            }
        }
        self.log_full(platform);
        None
    }

    const FULL_LOG_STRIDE: u64 = 64;

    fn log_full(&self, platform: &Platform) {
        static STRIDE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
        if !STRIDE
            .fetch_add(1, Ordering::Relaxed)
            .is_multiple_of(Self::FULL_LOG_STRIDE)
        {
            return;
        }
        let mut occupied = 0usize;
        let mut held_live = 0usize;
        let mut orphaned = 0usize;
        let mut unheld = 0usize;
        let mut one_host = 0usize;
        let mut multi_host = 0usize;
        let first_census = STRIDE.load(Ordering::Relaxed) == 1;
        let mut samples = 0usize;
        for slot in self.slots.iter() {
            if slot.state.load(Ordering::Acquire) != CONN_SLOT_OCCUPIED {
                continue;
            }
            occupied += 1;
            let mut hosts = [0u32; 2 * CONN_HOLDER_HOSTS];
            let mut hosts_n = 0usize;
            for side in 0..2 {
                for (h, c) in slot.holder_hosts[side]
                    .iter()
                    .zip(&slot.holder_counts[side])
                {
                    if c.load(Ordering::Acquire) == 0 {
                        continue;
                    }
                    let host = h.load(Ordering::Acquire);
                    if hosts[..hosts_n].contains(&host) {
                        continue;
                    }
                    if let Some(dst) = hosts.get_mut(hosts_n) {
                        *dst = host;
                        hosts_n += 1;
                    }
                }
            }
            if hosts_n == 1 {
                one_host += 1;
            } else if hosts_n > 1 {
                multi_host += 1;
            }
            if first_census && samples < 6 {
                samples += 1;
            }
            if !slot.side_ever_held[0].load(Ordering::Acquire)
                && !slot.side_ever_held[1].load(Ordering::Acquire)
            {
                unheld += 1;
            } else if slot.side_gone(true, platform) && slot.side_gone(false, platform) {
                orphaned += 1;
            } else {
                held_live += 1;
            }
        }
        line_util_log::warn!(
            capacity:% = SHARED_UNIX_CONN_CAPACITY,
            slot_bytes:% = core::mem::size_of::<SharedConnSlot<Platform>>(),
            arena_backed:% = self.arena_backed,
            occupied:% = occupied,
            held_live:% = held_live,
            one_host:% = one_host,
            multi_host:% = multi_host,
            orphaned:% = orphaned,
            unheld:% = unheld;
            "shared unix connection table full"
        );
    }

    fn try_claim_empty(&self, client_cred: &Ucred, server_cred: &Ucred) -> Option<u32> {
        for (i, slot) in self.slots.iter().enumerate() {
            if slot
                .state
                .compare_exchange(
                    CONN_SLOT_EMPTY,
                    CONN_SLOT_OCCUPIED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                slot.client_to_server.reset();
                slot.server_to_client.reset();
                slot.reset_holders();
                slot.client_pid.store(client_cred.pid, Ordering::Relaxed);
                slot.client_uid.store(client_cred.uid, Ordering::Relaxed);
                slot.client_gid.store(client_cred.gid, Ordering::Relaxed);
                slot.server_pid.store(server_cred.pid, Ordering::Relaxed);
                slot.server_uid.store(server_cred.uid, Ordering::Relaxed);
                slot.server_gid.store(server_cred.gid, Ordering::Relaxed);
                #[allow(clippy::cast_possible_truncation)]
                return Some(i as u32);
            }
        }
        None
    }

    fn reclaim_dead_slot(&self, slot: &SharedConnSlot<Platform>, platform: &Platform) -> bool {
        if slot.state.load(Ordering::Acquire) != CONN_SLOT_OCCUPIED {
            return false;
        }
        if !(slot.side_gone(true, platform) && slot.side_gone(false, platform)) {
            return false;
        }
        let reclaimed = slot
            .state
            .compare_exchange(
                CONN_SLOT_OCCUPIED,
                CONN_SLOT_EMPTY,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok();
        if reclaimed {
            slot.client_to_server.reset();
            slot.server_to_client.reset();
        }
        reclaimed
    }

    fn get(&self, idx: u32) -> &SharedConnSlot<Platform> {
        &self.slots[idx as usize]
    }

    fn wake_word(&self, idx: u32) -> &SharedWakeWord<Platform> {
        &self.slots[idx as usize].wake
    }

    fn free(&self, idx: u32) {
        let slot = &self.slots[idx as usize];
        slot.client_to_server.reset();
        slot.server_to_client.reset();
        slot.state.store(CONN_SLOT_EMPTY, Ordering::Release);
        slot.wake.bump();
    }
}

const REQ_EMPTY: u32 = 0;
const REQ_WRITING: u32 = 1;
const REQ_PENDING: u32 = 2;
const REQ_CLAIMED: u32 = 3;
const REQ_ACCEPTED: u32 = 4;

pub(crate) const SHARED_UNIX_CONNECT_QUEUE_CAPACITY: usize = 256;

struct PendingConnectRequest {
    state: AtomicU32,
    kind: AtomicU32,
    len: AtomicU32,
    bytes: [AtomicU8; UNIX_ADDR_KEY_MAX],
    client_pid: AtomicU32,
    client_uid: AtomicU32,
    client_gid: AtomicU32,
    conn_slot: AtomicU32,
}

impl PendingConnectRequest {
    fn new_empty() -> Self {
        Self {
            state: AtomicU32::new(REQ_EMPTY),
            kind: AtomicU32::new(0),
            len: AtomicU32::new(0),
            bytes: core::array::from_fn(|_| AtomicU8::new(0)),
            client_pid: AtomicU32::new(0),
            client_uid: AtomicU32::new(0),
            client_gid: AtomicU32::new(0),
            conn_slot: AtomicU32::new(u32::MAX),
        }
    }

    fn matches(&self, kind: u32, key: &[u8]) -> bool {
        self.kind.load(Ordering::Relaxed) == kind
            && self.len.load(Ordering::Relaxed) as usize == key.len()
            && key
                .iter()
                .enumerate()
                .all(|(i, b)| self.bytes[i].load(Ordering::Relaxed) == *b)
    }
}

pub(crate) struct SharedUnixConnectQueue {
    requests: [PendingConnectRequest; SHARED_UNIX_CONNECT_QUEUE_CAPACITY],
}

impl SharedUnixConnectQueue {
    pub(crate) fn new() -> Self {
        Self {
            requests: core::array::from_fn(|_| PendingConnectRequest::new_empty()),
        }
    }

    fn post(&self, kind: u32, key: &[u8], client_cred: &Ucred) -> Option<usize> {
        if key.len() > UNIX_ADDR_KEY_MAX {
            return None;
        }
        for (i, req) in self.requests.iter().enumerate() {
            if req
                .state
                .compare_exchange(REQ_EMPTY, REQ_WRITING, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                for (j, b) in key.iter().enumerate() {
                    req.bytes[j].store(*b, Ordering::Relaxed);
                }
                #[allow(clippy::cast_possible_truncation)]
                req.len.store(key.len() as u32, Ordering::Relaxed);
                req.kind.store(kind, Ordering::Relaxed);
                req.client_pid.store(client_cred.pid, Ordering::Relaxed);
                req.client_uid.store(client_cred.uid, Ordering::Relaxed);
                req.client_gid.store(client_cred.gid, Ordering::Relaxed);
                req.conn_slot.store(u32::MAX, Ordering::Relaxed);
                req.state.store(REQ_PENDING, Ordering::Release);
                return Some(i);
            }
        }
        None
    }

    fn has_pending(&self, kind: u32, key: &[u8]) -> bool {
        if key.len() > UNIX_ADDR_KEY_MAX {
            return false;
        }
        self.requests
            .iter()
            .any(|req| req.state.load(Ordering::Acquire) == REQ_PENDING && req.matches(kind, key))
    }

    fn try_claim(&self, kind: u32, key: &[u8]) -> Option<(usize, Ucred)> {
        if key.len() > UNIX_ADDR_KEY_MAX {
            return None;
        }
        for (i, req) in self.requests.iter().enumerate() {
            if req.state.load(Ordering::Acquire) == REQ_PENDING
                && req.matches(kind, key)
                && req
                    .state
                    .compare_exchange(
                        REQ_PENDING,
                        REQ_CLAIMED,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
            {
                let cred = Ucred {
                    pid: req.client_pid.load(Ordering::Relaxed),
                    uid: req.client_uid.load(Ordering::Relaxed),
                    gid: req.client_gid.load(Ordering::Relaxed),
                };
                return Some((i, cred));
            }
        }
        None
    }

    fn complete(&self, idx: usize, conn_slot: u32) {
        let req = &self.requests[idx];
        req.conn_slot.store(conn_slot, Ordering::Relaxed);
        req.state.store(REQ_ACCEPTED, Ordering::Release);
    }

    fn poll_result(&self, idx: usize) -> Option<u32> {
        let req = &self.requests[idx];
        if req.state.load(Ordering::Acquire) == REQ_ACCEPTED {
            let slot = req.conn_slot.load(Ordering::Relaxed);
            req.state.store(REQ_EMPTY, Ordering::Release);
            Some(slot)
        } else {
            None
        }
    }

    fn cancel<Platform: ShimPlatform, FS: ShimFS>(
        &self,
        global: &GlobalStateHandle<Platform, FS>,
        peer_addr: &UnixSocketAddr,
        idx: usize,
    ) {
        let req = &self.requests[idx];
        if req
            .state
            .compare_exchange(REQ_PENDING, REQ_EMPTY, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return;
        }
        for _ in 0..100_000 {
            if req.state.load(Ordering::Acquire) == REQ_ACCEPTED {
                let conn_slot = req.conn_slot.load(Ordering::Relaxed);
                req.state.store(REQ_EMPTY, Ordering::Release);
                if conn_slot != u32::MAX {
                    line_util_log::debug!(
                        idx:% = idx, conn_slot:% = conn_slot;
                        "SharedUnixConnectQueue::cancel: lost the claim race, draining the \
                         abandoned conn_slot instead of leaking it"
                    );
                    let server_cred = global.unix_shared_conn_table.get(conn_slot).server_cred();
                    drop(UnixConnectedStream::<Platform, FS>::new_shared(
                        global.clone(),
                        conn_slot,
                        true,
                        UnixSocketAddr::Unnamed,
                        peer_addr.clone(),
                        server_cred,
                    ));
                }
                return;
            }
            core::hint::spin_loop();
        }
        line_util_log::warn!(
            idx:% = idx;
            "SharedUnixConnectQueue::cancel: listener claimed this request but never completed \
             it within a bounded spin -- leaking this slot (existing degrade-not-panic \
             philosophy, self-healing once the whole fork family exits)"
        );
    }
}

fn encode_unix_addr(addr: &UnixSocketAddr) -> String {
    let hex = |bytes: &[u8]| {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            let _ = core::fmt::Write::write_fmt(&mut out, format_args!("{b:02x}"));
        }
        out
    };
    match addr {
        UnixSocketAddr::Unnamed => String::from("u"),
        UnixSocketAddr::Path(p) => alloc::format!("p{}", hex(p.as_bytes())),
        UnixSocketAddr::Abstract(a) => alloc::format!("a{}", hex(a)),
    }
}

fn decode_unix_addr(s: &str) -> Option<UnixSocketAddr> {
    let unhex = |h: &str| -> Option<Vec<u8>> {
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(h.get(i..i + 2)?, 16).ok())
            .collect()
    };
    match s.split_at_checked(1)? {
        ("u", "") => Some(UnixSocketAddr::Unnamed),
        ("p", h) => Some(UnixSocketAddr::Path(String::from_utf8(unhex(h)?).ok()?)),
        ("a", h) => Some(UnixSocketAddr::Abstract(unhex(h)?)),
        _ => None,
    }
}

pub(crate) enum UnixCarryHold {
    Conn {
        slot: u32,
        is_client: bool,
        host: u32,
    },
    Presence {
        key: UnixSocketAddrKey,
        owner_pid: u32,
    },
}

impl<Platform: ShimPlatform, FS: ShimFS> UnixSocket<Platform, FS> {
    pub(super) fn fork_carry_check(
        &self,
        global: &GlobalStateHandle<Platform, FS>,
    ) -> Result<(), &'static str> {
        match &self.inner {
            UnixSocketInner::Stream(stream) => stream.with_state_ref(|state| match state {
                UnixStreamState::Init(_)
                | UnixStreamState::Listen(_)
                | UnixStreamState::Connected(_) => Ok(()),
                UnixStreamState::Connecting(_) => Err("unix-socket(connect-in-progress)"),
            }),
            UnixSocketInner::Datagram(datagram) => {
                if !datagram.is_plain() && global.platform.env_flag("LINE_UNIX_DGRAM_CARRY_OFF") {
                    Err("unix-datagram(bound-or-connected)")
                } else {
                    Ok(())
                }
            }
        }
    }

    pub(super) fn fork_carry(
        &self,
        global: &GlobalStateHandle<Platform, FS>,
        own_cred: Ucred,
        child_pid: i32,
        for_spawn: bool,
    ) -> Result<(String, Option<UnixCarryHold>), &'static str> {
        self.fork_carry_check(global)?;
        let status = self.get_status().bits();
        let body = match &self.inner {
            UnixSocketInner::Datagram(datagram) => {
                if datagram.is_plain() {
                    return Ok((alloc::format!("{status:x};D"), None));
                }
                let (slot, is_client) = datagram.promote_for_fork(global, own_cred)?;
                let me = global.platform.current_host_pid();
                let carried_me = if for_spawn { 0 } else { me };
                global
                    .unix_shared_conn_table
                    .get(slot)
                    .hold(is_client, me, global.platform);
                (
                    alloc::format!(
                        "G,{slot},{},{carried_me},{},{}",
                        u8::from(is_client),
                        encode_unix_addr(&datagram.get_local_addr()),
                        encode_unix_addr(
                            &datagram.get_peer_addr().unwrap_or(UnixSocketAddr::Unnamed)
                        )
                    ),
                    Some(UnixCarryHold::Conn {
                        slot,
                        is_client,
                        host: me,
                    }),
                )
            }
            UnixSocketInner::Stream(stream) => {
                let seq = u8::from(stream.preserve_boundaries);
                stream.with_state_ref(|state| match state {
                    UnixStreamState::Init(init) => {
                        let Some(addr) = init.addr.as_ref() else {
                            return Ok((alloc::format!("I,{seq}"), None));
                        };
                        Ok((
                            alloc::format!(
                                "B,{seq},{},{},{}",
                                encode_unix_addr(&UnixSocketAddr::from(addr)),
                                u8::from(init.read_shutdown.load(Ordering::Acquire)),
                                u8::from(init.write_shutdown.load(Ordering::Acquire))
                            ),
                            None,
                        ))
                    }
                    UnixStreamState::Listen(listen) => {
                        let backlog = &listen.backlog;
                        let cred = backlog.listener_cred;
                        let key = backlog.addr.to_key();
                        let owner_pid = child_pid.cast_unsigned();
                        let receiver_registers_presence = child_pid == 0;
                        if !receiver_registers_presence {
                            let (kind, bytes) = presence_kind_and_bytes(&key);
                            if !global.unix_addr_presence.insert(kind, bytes, owner_pid) {
                                return Err("unix-socket(listener; shared presence table full)");
                            }
                        }
                        Ok((
                            alloc::format!(
                                "L,{seq},{},{},{},{},{},{}",
                                backlog.state.lock().limit,
                                cred.pid,
                                cred.uid,
                                cred.gid,
                                encode_unix_addr(&UnixSocketAddr::from(backlog.addr.as_ref())),
                                u8::from(receiver_registers_presence)
                            ),
                            if receiver_registers_presence {
                                None
                            } else {
                                Some(UnixCarryHold::Presence { key, owner_pid })
                            },
                        ))
                    }
                    UnixStreamState::Connected(conn) => {
                        let (slot, is_client) =
                            conn.promote_for_fork(global, own_cred, stream.preserve_boundaries)?;
                        let me = global.platform.current_host_pid();
                        let carried_me = if for_spawn { 0 } else { me };
                        global.unix_shared_conn_table.get(slot).hold(
                            is_client,
                            me,
                            global.platform,
                        );
                        let peer = conn.peer_cred;
                        Ok((
                            alloc::format!(
                                "C,{seq},{slot},{},{carried_me},{},{},{},{},{}",
                                u8::from(is_client),
                                peer.pid,
                                peer.uid,
                                peer.gid,
                                encode_unix_addr(&conn.get_local_addr()),
                                encode_unix_addr(&conn.get_peer_addr())
                            ),
                            Some(UnixCarryHold::Conn {
                                slot,
                                is_client,
                                host: me,
                            }),
                        ))
                    }
                    UnixStreamState::Connecting(_) => Err("unix-socket(connect-in-progress)"),
                })?
            }
        };
        Ok((alloc::format!("{status:x};{}", body.0), body.1))
    }

    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    pub(super) fn fork_carry_move_to_child(
        global: &GlobalStateHandle<Platform, FS>,
        hold: &mut UnixCarryHold,
        child_host: u32,
    ) {
        let UnixCarryHold::Conn {
            slot,
            is_client,
            host,
        } = hold
        else {
            return;
        };
        if *host == child_host {
            return;
        }
        let slot_ref = global.unix_shared_conn_table.get(*slot);
        slot_ref.hold(*is_client, child_host, global.platform);
        slot_ref.release(*is_client, *host);
        *host = child_host;
    }

    pub(super) fn fork_carry_abandon(
        global: &GlobalStateHandle<Platform, FS>,
        hold: UnixCarryHold,
    ) {
        match hold {
            UnixCarryHold::Conn {
                slot,
                is_client,
                host,
            } => SharedView {
                global,
                slot,
                is_client,
            }
            .release_holder_for(host),
            UnixCarryHold::Presence { key, owner_pid } => {
                let (kind, bytes) = presence_kind_and_bytes(&key);
                global.unix_addr_presence.remove(kind, bytes, owner_pid);
            }
        }
    }

    pub(super) fn release_unadopted_carry(global: &GlobalStateHandle<Platform, FS>, spec: &str) {
        let Some((_status, body)) = spec.split_once(';') else {
            return;
        };
        let mut fields = body.split(',');
        let Some(kind) = fields.next() else {
            return;
        };
        if kind != "C" && kind != "G" {
            return;
        }
        if kind == "C" {
            let _seq = fields.next();
        }
        let (Some(slot), Some(is_client), Some(host)) = (
            fields.next().and_then(|s| s.parse::<u32>().ok()),
            fields.next().map(|s| s == "1"),
            fields.next().and_then(|s| s.parse::<u32>().ok()),
        ) else {
            return;
        };
        if slot as usize >= SHARED_UNIX_CONN_CAPACITY {
            return;
        }
        let release_host = if host == 0 {
            global.platform.current_host_pid()
        } else {
            host
        };
        SharedView {
            global,
            slot,
            is_client,
        }
        .release_holder_for(release_host);
    }

    pub(super) fn release_unadopted_carries(
        global: &GlobalStateHandle<Platform, FS>,
        specs: &[Option<String>],
    ) {
        for spec in specs.iter().flatten() {
            Self::release_unadopted_carry(global, spec);
        }
    }

    pub(super) fn from_fork_spec(task: &Task<Platform, FS>, spec: &str) -> Option<Self> {
        let (status, body) = spec.split_once(';')?;
        let status = OFlags::from_bits_truncate(u32::from_str_radix(status, 16).ok()?);
        let mut fields = body.split(',');
        let kind = fields.next()?;
        let inner = if kind == "D" {
            UnixSocketInner::Datagram(UnixDatagram::new())
        } else if kind == "G" {
            let datagram = UnixDatagram::<Platform, FS>::from_fork_spec_g(task, &mut fields)?;
            UnixSocketInner::Datagram(datagram)
        } else {
            let seq = fields.next()? == "1";
            let state = match kind {
                "I" => UnixStreamState::Init(UnixInitStream::new()),
                "B" => {
                    let addr = decode_unix_addr(fields.next()?)?;
                    let read_shutdown = fields.next() == Some("1");
                    let write_shutdown = fields.next() == Some("1");
                    let addr = match (addr.clone().bind(task, false), addr) {
                        (Ok(bound), _) => bound,
                        (Err(err), UnixSocketAddr::Path(path)) => {
                            line_util_log::debug!(
                                path:% = path, err:? = err;
                                "carried bound unix socket: could not open its socket file; keeping \
                                 the name only"
                            );
                            UnixBoundSocketAddr::UnopenedPath(path)
                        }
                        (Err(_), _) => return None,
                    };
                    UnixStreamState::Init(UnixInitStream {
                        addr: Some(addr),
                        pollee: Pollee::new(),
                        read_shutdown: AtomicBool::new(read_shutdown),
                        write_shutdown: AtomicBool::new(write_shutdown),
                    })
                }
                "L" => {
                    let limit = fields.next()?.parse().ok()?;
                    let cred = Ucred {
                        pid: fields.next()?.parse().ok()?,
                        uid: fields.next()?.parse().ok()?,
                        gid: fields.next()?.parse().ok()?,
                    };
                    let addr = decode_unix_addr(fields.next()?)?;
                    let register_own_presence = fields.next() == Some("1");
                    let addr = match (addr.clone().bind(task, false), addr) {
                        (Ok(bound), _) => bound,
                        (Err(err), UnixSocketAddr::Path(path)) => {
                            line_util_log::debug!(
                                path:% = path, err:? = err;
                                "carried unix listener: could not open its socket file; keeping                                  the name only"
                            );
                            UnixBoundSocketAddr::UnopenedPath(path)
                        }
                        (Err(_), _) => return None,
                    };
                    let owner_pid = task.pid.get().cast_unsigned();
                    if register_own_presence {
                        let key = addr.to_key();
                        let (presence_kind, presence_bytes) = presence_kind_and_bytes(&key);
                        let inserted = task.global.unix_addr_presence.insert(
                            presence_kind,
                            presence_bytes,
                            owner_pid,
                        );
                        if !inserted {
                            line_util_log::warn!(
                                owner_pid:% = owner_pid;
                                "carried unix listener: shared presence table full, address not \
                                 advertised cross-process"
                            );
                        }
                    }
                    UnixStreamState::Listen(UnixListenStream {
                        backlog: Arc::new(Backlog::new(addr, limit, Pollee::new(), cred)),
                        global: task.global.clone(),
                        owner_pid,
                        carried: true,
                    })
                }
                "C" => {
                    let slot: u32 = fields.next()?.parse().ok()?;
                    let is_client = fields.next()? == "1";
                    let parent_host: u32 = fields.next()?.parse().ok()?;
                    let peer_cred = Ucred {
                        pid: fields.next()?.parse().ok()?,
                        uid: fields.next()?.parse().ok()?,
                        gid: fields.next()?.parse().ok()?,
                    };
                    let local_addr = decode_unix_addr(fields.next()?)?;
                    let peer_addr = decode_unix_addr(fields.next()?)?;
                    if slot as usize >= SHARED_UNIX_CONN_CAPACITY {
                        return None;
                    }
                    let conn = UnixConnectedStream::new_shared(
                        task.global.clone(),
                        slot,
                        is_client,
                        local_addr,
                        peer_addr,
                        peer_cred,
                    );
                    let release_host = if parent_host == 0 {
                        task.global.platform.current_host_pid()
                    } else {
                        parent_host
                    };
                    task.global
                        .unix_shared_conn_table
                        .get(slot)
                        .release(is_client, release_host);
                    UnixStreamState::Connected(conn)
                }
                _ => return None,
            };
            UnixSocketInner::Stream(UnixStream::new(state, seq))
        };
        let socket = Self::new_with_inner(inner, SockFlags::empty());
        socket.set_status(status, true);
        Some(socket)
    }
}
