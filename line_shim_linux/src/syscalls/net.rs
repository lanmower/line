// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Socket-related syscalls, e.g., socket, bind, listen, etc.

use core::{
    mem::{offset_of, size_of},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
};

use alloc::string::ToString;
use alloc::sync::Arc;
use line::{
    event::{
        Events, IOPollable,
        polling::TryOpError,
        wait::{WaitContext, WaitError},
    },
    fs::OFlags,
    net::{
        CloseBehavior, TcpOptionData,
        errors::AcceptError,
        socket_channel::{ChannelReadError, ChannelWriteError, NetworkProxy, SocketState},
    },
    platform::Instant as _,
    utils::TruncateExt as _,
};
use line_common_linux::{
    AddressFamily, FileDescriptorFlags, IPProtocol, ReceiveFlags, SendFlags, ShutdownHow,
    SockFlags, SockType, SocketOption, SocketOptionName, TcpOption, UnixProtocol, UserMmsgHdr,
    UserMsgHdr, errno::Errno, signal::Signal,
};
use zerocopy::{FromBytes, Immutable, IntoBytes};

use crate::syscalls::unix::{AnyDupFd, AnyDupFds, CSockUnixAddr, UnixSocket, UnixSocketAddr};
use crate::{GlobalStateHandle, ShimFS, ShimPlatform, Task};
use crate::{UserPtr, UserPtrMut, syscalls::signal};

/// Linux's hard cap on the number of iovecs per `*msg`-style call, and on the
/// number of entries per `sendmmsg`. See `UIO_MAXIOV` in `<uapi/linux/uio.h>`.
const UIO_MAXIOV: usize = 1024;

/// `SOL_SOCKET` (verified against the real kernel `include/uapi/asm-generic/socket.h`).
const SOL_SOCKET: i32 = 1;
/// `SCM_RIGHTS`: "access rights (array of int)" (verified against the real kernel
/// `include/linux/socket.h`).
const SCM_RIGHTS: i32 = 0x01;
/// `SCM_CREDENTIALS`: `struct ucred` (pid, uid, gid).
const SCM_CREDENTIALS: i32 = 0x02;

/// Linux's `struct cmsghdr` (verified against the real kernel `include/linux/socket.h`):
/// `{ size_t cmsg_len; int cmsg_level; int cmsg_type; }`, 16 bytes on a 64-bit target with no
/// padding (`size_t`+`int`+`int` = 8+4+4, already 8-aligned) -- the variable-length payload
/// follows immediately, itself padded up to the next 8-byte boundary before the next `cmsghdr`
/// (`CMSG_ALIGN`, POSIX 1003.1g table 5-14).
// Field names deliberately match the real kernel struct's own names verbatim (readability of the
// C-ABI correspondence outweighs the shared-prefix lint here).
#[allow(clippy::struct_field_names)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
struct CmsgHdr {
    cmsg_len: usize,
    cmsg_level: i32,
    cmsg_type: i32,
}
const CMSG_ALIGN: usize = size_of::<usize>();
fn cmsg_align(len: usize) -> usize {
    (len + CMSG_ALIGN - 1) & !(CMSG_ALIGN - 1)
}

macro_rules! convert_flags {
    ($src:expr, $src_type:ty, $dst_type:ty, $($flag:ident),+ $(,)?) => {
        {
            let mut result = <$dst_type>::empty();
            $(
                if $src.contains(<$src_type>::$flag) {
                    result |= <$dst_type>::$flag;
                }
            )+
            result
        }
    };
}

pub(crate) type SocketFd<Platform> = line::net::SocketFd<Platform>;

impl<Platform: ShimPlatform, FS: ShimFS> super::file::FilesState<Platform, FS> {
    /// Helper to dispatch socket operations based on socket type (INET vs Unix).
    ///
    /// This method handles the common pattern of:
    /// 1. Looking up the file descriptor
    /// 2. Matching on descriptor type
    /// 3. Dropping the file table lock before potentially-blocking operations
    /// 4. Dispatching to the appropriate handler
    ///
    /// For `LineRawFd` sockets, the `inet_op` closure is called with the socket fd.
    /// For Unix sockets, the `unix_op` closure is called with a cloned Arc to the socket.
    pub(super) fn with_socket<R>(
        &self,
        global: &GlobalStateHandle<Platform, FS>,
        sockfd: u32,
        inet_op: impl FnOnce(&SocketFd<Platform>) -> Result<R, Errno>,
        unix_op: impl FnOnce(&UnixSocket<Platform, FS>) -> Result<R, Errno>,
    ) -> Result<R, Errno> {
        self.with_socket_netlink(global, sockfd, inet_op, unix_op, |_| Err(Errno::EOPNOTSUPP))
    }

    /// Same dispatch as [`Self::with_socket`], with an additional `netlink_op` arm for the
    /// handful of syscalls (`bind`, `getsockname`, `sendmsg`/`recvmsg`) that meaningfully apply
    /// to a `NETLINK_KOBJECT_UEVENT` socket -- see `netlink.rs`'s module doc comment for why this
    /// minimal, no-real-delivery implementation is faithful in this shim's static-device-set
    /// environment.
    fn with_socket_netlink<R>(
        &self,
        global: &GlobalStateHandle<Platform, FS>,
        sockfd: u32,
        inet_op: impl FnOnce(&SocketFd<Platform>) -> Result<R, Errno>,
        unix_op: impl FnOnce(&UnixSocket<Platform, FS>) -> Result<R, Errno>,
        netlink_op: impl FnOnce(&crate::syscalls::netlink::NetlinkSocket) -> Result<R, Errno>,
    ) -> Result<R, Errno> {
        let raw_fd = sockfd as usize;
        let inet_fd = {
            let rds = self.raw_descriptor_store.read();
            rds.fd_from_raw_integer(raw_fd).ok()
        };
        if let Some(fd) = inet_fd {
            return inet_op(&fd);
        }
        let unix_result = self
            .raw_descriptor_store
            .read()
            .fd_from_raw_integer::<crate::syscalls::unix::UnixSocketSubsystem<Platform, FS>>(
            raw_fd,
        );
        match unix_result {
            Ok(unix) => {
                let handle = global
                    .line
                    .descriptor_table()
                    .entry_handle(&unix)
                    .ok_or(Errno::EBADF)?;
                return handle.with_entry(|entry| unix_op(entry));
            }
            Err(line::fd::ErrRawIntFd::NotFound) => return Err(Errno::EBADF),
            Err(line::fd::ErrRawIntFd::InvalidSubsystem) => {}
        }
        let netlink = self
            .raw_descriptor_store
            .read()
            .fd_from_raw_integer::<crate::syscalls::netlink::NetlinkSocketSubsystem>(raw_fd)
            .map_err(|err| match err {
                line::fd::ErrRawIntFd::NotFound => Errno::EBADF,
                line::fd::ErrRawIntFd::InvalidSubsystem => Errno::ENOTSOCK,
            })?;
        let handle = global
            .line
            .descriptor_table()
            .entry_handle(&netlink)
            .ok_or(Errno::EBADF)?;
        handle.with_entry(|entry| netlink_op(entry))
    }

    /// Whether the unix socket at `raw_fd` can be carried into a cross-process fork child (see
    /// `UnixSocket::fork_carry_check`); `None` when `raw_fd` is not a unix socket.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    pub(crate) fn raw_fd_unix_carry_check(
        &self,
        global: &GlobalStateHandle<Platform, FS>,
        raw_fd: usize,
    ) -> Option<Result<(), &'static str>> {
        let raw_fd = u32::try_from(raw_fd).ok()?;
        self.with_socket_netlink(
            global,
            raw_fd,
            |_inet| Err(Errno::ENOTSOCK),
            |unix| Ok(unix.fork_carry_check(global)),
            |_netlink| Err(Errno::ENOTSOCK),
        )
        .ok()
    }

    /// Describes the unix socket at `raw_fd` for a cross-process fork child, promoting a
    /// connection onto a shared slot (see `UnixSocket::fork_carry`).
    pub(crate) fn raw_fd_unix_carry(
        &self,
        global: &GlobalStateHandle<Platform, FS>,
        raw_fd: usize,
        own_cred: line_common_linux::Ucred,
        child_pid: i32,
        for_spawn: bool,
    ) -> Result<
        (
            alloc::string::String,
            Option<crate::syscalls::unix::UnixCarryHold>,
        ),
        &'static str,
    > {
        let raw_fd = u32::try_from(raw_fd).map_err(|_| "fd out of range")?;
        self.with_socket_netlink(
            global,
            raw_fd,
            |_inet| Err(Errno::ENOTSOCK),
            |unix| Ok(unix.fork_carry(global, own_cred, child_pid, for_spawn)),
            |_netlink| Err(Errno::ENOTSOCK),
        )
        .map_err(|_| "not a unix socket")?
    }

    /// Describes the INET socket at `raw_fd` for a cross-process fork child (see
    /// `Network::fork_carry_spec`). `None` when `raw_fd` is not an INET socket at all, or is one
    /// whose state cannot be named across a process boundary -- in which case the caller DROPS the
    /// fd in the child rather than refusing the fork, because a fork pushed onto the thread-based
    /// relocating fallback faults the child before it runs one instruction, while a missing fd is
    /// an `EBADF` the guest can see and recover from.
    ///
    /// The spec is `<v6>|<nonblock>|<net spec>`: the two flags are shim-level descriptor metadata
    /// (they decide what `getsockname` reports and whether `recv` returns `EAGAIN`), so they ride
    /// along with the network-side description rather than living inside it. `Task::
    /// raw_fd_inet_carry` prefixes `<cloexec>`, and `install_inet_at_fd` parses the result in
    /// EXACTLY that order -- `<net spec>` is last because it is the only field whose width varies,
    /// and a fixed-arity prefix read off the front is what the other carry specs do too.
    pub(crate) fn raw_fd_inet_carry(
        &self,
        global: &GlobalStateHandle<Platform, FS>,
        raw_fd: usize,
    ) -> Option<alloc::string::String> {
        let raw_fd = u32::try_from(raw_fd).ok()?;
        self.with_socket_netlink(
            global,
            raw_fd,
            |inet| {
                let Some(net_spec) = global.net_lock().fork_carry_spec(inet) else {
                    return Ok(None);
                };
                let dt = global.line.descriptor_table();
                let v6 = dt
                    .with_metadata(inet, |o: &SocketOptions| o.is_v6)
                    .unwrap_or(false);
                let nonblock = dt
                    .with_metadata(inet, |f: &SocketOFlags| f.0.contains(OFlags::NONBLOCK))
                    .unwrap_or(false);
                Ok(Some(alloc::format!(
                    "{net_spec}|{}|{}",
                    u8::from(v6),
                    u8::from(nonblock)
                )))
            },
            |_unix| Err(Errno::ENOTSOCK),
            |_netlink| Err(Errno::ENOTSOCK),
        )
        .ok()
        .flatten()
    }
}

/// Linux's `struct sockaddr_nl` (verified against the real kernel
/// `include/uapi/linux/netlink.h`): `{ sa_family_t nl_family; unsigned short nl_pad; __u32
/// nl_pid; __u32 nl_groups; }`, 12 bytes total on every architecture (no alignment padding: all
/// fields are 2- or 4-byte and already naturally aligned at these offsets).
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
struct CSockNetlinkAddr {
    family: u16,
    pad: u16,
    pid: u32,
    groups: u32,
}

#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable)]
#[repr(C, packed)]
struct CSockInetAddr {
    family: i16,
    port: u16,
    addr: [u8; 4],
    __pad: u64,
}

/// `struct sockaddr_in6`. Only the fields dual-stack mapping needs are named; `sin6_flowinfo` and
/// `sin6_scope_id` are carried so the layout and size match what a guest writes.
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable)]
struct CSockInet6Addr {
    family: i16,
    port: u16,
    flowinfo: u32,
    addr: [u8; 16],
    scope_id: u32,
}

impl From<CSockInetAddr> for SocketAddrV4 {
    fn from(c_addr: CSockInetAddr) -> Self {
        SocketAddrV4::new(Ipv4Addr::from(c_addr.addr), u16::from_be(c_addr.port))
    }
}

impl From<SocketAddrV4> for CSockInetAddr {
    fn from(addr: SocketAddrV4) -> Self {
        CSockInetAddr {
            family: AddressFamily::INET as i16,
            port: addr.port().to_be(),
            addr: addr.ip().octets(),
            __pad: 0,
        }
    }
}

/// Socket address structure for different address families.
/// Currently only supports IPv4 (AF_INET).
#[non_exhaustive]
#[derive(Clone, PartialEq, Debug)]
pub(crate) enum SocketAddress {
    Inet(SocketAddr),
    Unix(UnixSocketAddr),
    Netlink { pid: u32, groups: u32 },
}

impl Default for SocketAddress {
    fn default() -> Self {
        SocketAddress::Inet(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))
    }
}

impl SocketAddress {
    pub(crate) fn inet(self) -> Option<SocketAddr> {
        match self {
            SocketAddress::Inet(addr) => Some(addr),
            _ => None,
        }
    }

    pub(crate) fn unix(self) -> Option<UnixSocketAddr> {
        match self {
            SocketAddress::Unix(addr) => Some(addr),
            _ => None,
        }
    }
}

// Each flag is an independent setsockopt/getsockopt bit the guest sets on its own.
#[allow(clippy::struct_excessive_bools)]
#[derive(Default, Clone)]
pub(super) struct SocketOptions {
    pub(super) reuse_address: bool,
    pub(super) keep_alive: bool,
    pub(super) broadcast: bool,
    /// Receiving timeout, None (default value) means no timeout
    pub(super) recv_timeout: Option<core::time::Duration>,
    /// Sending timeout, None (default value) means no timeout
    pub(super) send_timeout: Option<core::time::Duration>,
    /// Linger timeout, None (default value) means closing in the background.
    /// If it is `Some`, a close or shutdown will not return
    /// until all queued messages for the socket have been
    /// successfully sent or the timeout has been reached.
    pub(super) linger_timeout: Option<core::time::Duration>,
    /// Created with `AF_INET6`. The socket runs on the IPv4 machinery, but addresses reported
    /// back to the guest (`getsockname`, `accept`, `recvfrom`, ...) must be `sockaddr_in6`, as
    /// glibc's `getaddrinfo` asserts.
    pub(super) is_v6: bool,
    /// `IPV6_V6ONLY`, as last set by the guest.
    pub(super) v6_only: bool,
    /// `SO_PASSCRED` (unix sockets): deliver `SCM_CREDENTIALS` with received data.
    pub(super) passcred: bool,
    /// `SO_RCVLOWAT`: minimum bytes a blocking receive waits for before it returns. Linux's
    /// default is 1, which is what `0` here means (the struct is `Default`), so reads of this
    /// field go through [`Self::recv_lowat`]. `MSG_WAITALL` overrides it: `sock_rcvlowat()` is
    /// `waitall ? len : min(rcvlowat, len)`.
    pub(super) recv_lowat: u32,
}

impl SocketOptions {
    /// The effective `SO_RCVLOWAT`, never below Linux's own default of 1.
    pub(super) fn recv_lowat(&self) -> usize {
        usize::try_from(self.recv_lowat).unwrap_or(0).max(1)
    }
}

#[derive(Clone)]
pub(crate) struct SocketOFlags(pub OFlags);
pub(crate) struct SocketProxy<Platform: ShimPlatform>(pub Arc<NetworkProxy<Platform>>);

impl<Platform: ShimPlatform> Clone for SocketProxy<Platform> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

pub(super) enum SocketOptionValue {
    Timeout(Option<core::time::Duration>),
    U32(u32),
}

/// Socket-related implementation. Currently these methods are on `GlobalState`
/// so that they can access `net` and the line descriptor table. This might
/// change if the nature of the line descriptor table changes, or if network
/// namespaces are implemented.
impl<Platform: ShimPlatform, FS: ShimFS> GlobalStateHandle<Platform, FS> {
    pub(crate) fn initialize_socket(
        &self,
        fd: &SocketFd<Platform>,
        sock_type: SockType,
        flags: SockFlags,
    ) -> Arc<NetworkProxy<Platform>> {
        let mut status = OFlags::RDWR;
        status.set(OFlags::NONBLOCK, flags.contains(SockFlags::NONBLOCK));

        let mut dt = self.line.descriptor_table_mut();
        let old = dt.set_entry_metadata(fd, SocketOptions::default());
        assert!(old.is_none());
        if flags.contains(SockFlags::CLOEXEC) {
            let old = dt.set_fd_metadata(fd, line_common_linux::FileDescriptorFlags::FD_CLOEXEC);
            assert!(old.is_none());
        }
        // Entry-scoped, not fd-scoped: a socket's type belongs to the open socket, so every
        // descriptor `dup()`ed or `fork()`ed from it must see it too.
        let old = dt.set_entry_metadata(fd, sock_type);
        assert!(old.is_none());
        let old = dt.set_entry_metadata(fd, SocketOFlags(status));
        assert!(old.is_none());

        // Unknown socket types fall back to raw, exactly as `SockType::Raw` does.
        #[allow(clippy::match_same_arms)]
        let proxy = match sock_type {
            SockType::Stream => {
                let proxy = line::net::socket_channel::StreamSocketChannel::new();
                NetworkProxy::Stream(proxy)
            }
            SockType::Datagram | SockType::SeqPacket => {
                let proxy = line::net::socket_channel::DatagramSocketChannel::new();
                NetworkProxy::Datagram(proxy)
            }
            SockType::Raw => NetworkProxy::Raw,
            _ => NetworkProxy::Raw,
        };
        // Save the proxy in both the descriptor table and the network subsystem so that the shim layer
        // can access it without holding the network lock and the network subsystem can access it without
        // involving the descriptor table (for both performance and convenience).
        let proxy = Arc::new(proxy);
        let old = dt.set_entry_metadata(fd, SocketProxy(proxy.clone()));
        assert!(old.is_none());
        drop(dt);

        if !self.net_lock().set_socket_proxy(fd, proxy.clone()) {
            unreachable!("failed to set socket proxy for a newly-created socket");
        }
        proxy
    }

    /// A socket's stored options, or EBADF when this descriptor table holds no entry at that
    /// number.
    ///
    /// A cross-process fork child is handed every fd NUMBER its parent held and only some of them
    /// are carried -- a dropped one is documented to read EBADF there -- so an empty slot is an
    /// ordinary thing for a guest to hold and touch. `.unwrap()` here panicked the child's host
    /// process on its first socket call: `.wfgy/pubx2a.err` has 13 fork children, every one dead
    /// on `called Result::unwrap() on an Err value: ClosedFd`, which then killed the run. An fd
    /// that is not there is an errno, never a panic.
    fn with_socket_options<R>(
        &self,
        fd: &SocketFd<Platform>,
        f: impl FnOnce(&SocketOptions) -> R,
    ) -> Result<R, Errno> {
        self.line
            .descriptor_table()
            .with_metadata(fd, |opt| f(opt))
            .map_err(|e| match e {
                line::fd::MetadataError::NoSuchMetadata => Errno::ENOTSOCK,
                line::fd::MetadataError::ClosedFd => Errno::EBADF,
            })
    }
    fn with_socket_options_mut<R>(
        &self,
        fd: &SocketFd<Platform>,
        f: impl FnOnce(&mut SocketOptions) -> R,
    ) -> Result<R, Errno> {
        self.line
            .descriptor_table_mut()
            .with_metadata_mut(fd, |opt| f(opt))
            .map_err(|e| match e {
                line::fd::MetadataError::NoSuchMetadata => Errno::ENOTSOCK,
                line::fd::MetadataError::ClosedFd => Errno::EBADF,
            })
    }

    /// Common implementation for setsockopt for options that are stored in [`SocketOptions`]:
    ///
    /// This method handles the common logic of reading option values from user memory and
    /// converting them to appropriate types, then delegates the actual storage to a callback.
    /// It supports the following socket options:
    /// - RCVTIMEO
    /// - SNDTIMEO
    /// - LINGER
    /// - REUSEADDR
    /// - KEEPALIVE
    /// - BROADCAST
    ///
    /// # Parameters
    /// - `optname`: The name of the socket option to set.
    /// - `optval`: A pointer to the option value in user memory.
    /// - `optlen`: The length of the option value.
    /// - `set_option` - Callback invoked with the parsed option and value for storage.
    pub(super) fn setsockopt_common<F>(
        &self,
        optname: SocketOptionName,
        optval: UserPtr<u8>,
        optlen: usize,
        set_option: F,
    ) -> Result<(), Errno>
    where
        F: FnOnce(SocketOption, SocketOptionValue) -> Result<(), Errno>,
    {
        match optname {
            SocketOptionName::Socket(sopt) => match sopt {
                SocketOption::RCVTIMEO | SocketOption::SNDTIMEO => {
                    let timeval = super::read_from_user::<line_common_linux::TimeVal, Platform>(
                        optval, optlen,
                    )?;
                    let duration = core::time::Duration::try_from(timeval)?;
                    let duration = if duration.is_zero() {
                        None
                    } else {
                        Some(duration)
                    };
                    set_option(sopt, SocketOptionValue::Timeout(duration))
                }
                SocketOption::LINGER => {
                    let linger: line_common_linux::Linger =
                        super::read_from_user::<_, Platform>(optval, optlen)?;
                    let timeout = if linger.onoff != 0 {
                        Some(core::time::Duration::from_secs(u64::from(linger.linger)))
                    } else {
                        None
                    };
                    set_option(sopt, SocketOptionValue::Timeout(timeout))
                }
                SocketOption::REUSEADDR
                | SocketOption::BROADCAST
                | SocketOption::KEEPALIVE
                | SocketOption::RCVLOWAT => {
                    let val: u32 = super::read_from_user::<_, Platform>(optval, optlen)?;
                    set_option(sopt, SocketOptionValue::U32(val))
                }
                _ => Err(Errno::ENOPROTOOPT),
            },
            _ => Err(Errno::ENOPROTOOPT),
        }
    }
    fn setsockopt(
        &self,
        fd: &SocketFd<Platform>,
        optname: SocketOptionName,
        optval: UserPtr<u8>,
        optlen: usize,
    ) -> Result<(), Errno> {
        match self.setsockopt_common(optname, optval, optlen, |so, value| {
            // Collect any TCP option that needs to be applied via Network after
            // releasing the descriptor table write lock, to avoid a deadlock:
            // `with_socket_options_mut` holds a write lock on descriptors, while
            // `Network::set_tcp_option` acquires a read lock on the same RwLock.
            let mut deferred_tcp_option = None;
            self.with_socket_options_mut(fd, |opt| {
                match (so, value) {
                    (SocketOption::RCVTIMEO, SocketOptionValue::Timeout(timeout)) => {
                        opt.recv_timeout = timeout;
                    }
                    (SocketOption::SNDTIMEO, SocketOptionValue::Timeout(timeout)) => {
                        opt.send_timeout = timeout;
                    }
                    (SocketOption::LINGER, SocketOptionValue::Timeout(timeout)) => {
                        opt.linger_timeout = timeout;
                    }
                    (SocketOption::REUSEADDR, SocketOptionValue::U32(val)) => {
                        opt.reuse_address = val != 0;
                    }
                    (SocketOption::BROADCAST, SocketOptionValue::U32(val)) => {
                        // `opt.broadcast` is a pure software flag here (only ever read back via
                        // `getsockopt`, see the `SocketOption::BROADCAST` arm below -- nothing
                        // else in this shim consults it to gate/enforce broadcast sends), so this
                        // assignment already fully implements both enabling and disabling; the
                        // `val == 0` case used to unconditionally panic (`todo!("disable
                        // SO_BROADCAST")`) despite there being nothing further to do.
                        opt.broadcast = val != 0;
                    }
                    (SocketOption::KEEPALIVE, SocketOptionValue::U32(val)) => {
                        let keep_alive = val != 0;
                        deferred_tcp_option = Some(if keep_alive {
                            // default time interval is 2 hours
                            line::net::TcpOptionData::KEEPALIVE(Some(
                                core::time::Duration::from_hours(2),
                            ))
                        } else {
                            line::net::TcpOptionData::KEEPALIVE(None)
                        });
                        opt.keep_alive = keep_alive;
                    }
                    (SocketOption::RCVLOWAT, SocketOptionValue::U32(val)) => {
                        opt.recv_lowat = val;
                    }
                    _ => unreachable!(),
                }
            })?;
            // Apply deferred TCP option after releasing the descriptor table write lock.
            if let Some(tcp_data) = deferred_tcp_option
                && let Err(err) = self.net_lock().set_tcp_option(fd, tcp_data)
            {
                match err {
                    line::net::errors::SetTcpOptionError::InvalidFd => {
                        return Err(Errno::EBADF);
                    }
                    line::net::errors::SetTcpOptionError::NotTcpSocket => {
                        // `SO_KEEPALIVE` is a generic `SOL_SOCKET` option real Linux accepts on
                        // any socket type -- it's simply a no-op for a non-connection-oriented
                        // protocol like UDP, not an error. `opt.keep_alive` (read back by
                        // `getsockopt`) was already updated above regardless of this deferred
                        // TCP-specific step failing, so there's nothing further to do. Reachable
                        // via e.g. `s=socket(AF_INET,SOCK_DGRAM); setsockopt(s,SOL_SOCKET,
                        // SO_KEEPALIVE,&1,4)`, a real pattern in libraries that set a common
                        // socket-option baseline before checking the actual protocol.
                    }
                    other => return Err(other.into()),
                }
            }
            Ok(())
        }) {
            Err(Errno::ENOPROTOOPT) => {} // fallthrough to handle other options
            other => return other,
        }

        match optname {
            SocketOptionName::IP(ip) => match ip {
                // IP_TOS is an advisory traffic-class hint. Accept it (we don't
                // propagate the bit anywhere) instead of returning EOPNOTSUPP,
                // which Node's Socket.setTypeOfService treats as fatal and
                // cascades into tearing down the connection. Log at debug so the
                // accepted-but-ignored option stays visible.
                line_common_linux::IpOption::TOS => {
                    line_util_log::debug!("accepting and ignoring setsockopt(IP_TOS)");
                    return Ok(());
                }
                // Advisory or error-reporting knobs with no effect on this stack. No ICMP errors
                // are ever queued for a datagram socket here, so an empty error queue is what
                // enabling RECVERR would show anyway.
                line_common_linux::IpOption::TTL
                | line_common_linux::IpOption::PKTINFO
                | line_common_linux::IpOption::MTU_DISCOVER
                | line_common_linux::IpOption::RECVERR => return Ok(()),
            },
            SocketOptionName::IPV6(v6opt) => match v6opt {
                line_common_linux::Ipv6Option::V6ONLY => {
                    let val: u32 = super::read_from_user::<_, Platform>(optval, optlen)?;
                    self.with_socket_options_mut(fd, |opt| opt.v6_only = val != 0)?;
                    return Ok(());
                }
                line_common_linux::Ipv6Option::UNICAST_HOPS
                | line_common_linux::Ipv6Option::MULTICAST_HOPS
                | line_common_linux::Ipv6Option::RECVERR
                | line_common_linux::Ipv6Option::RECVPKTINFO => return Ok(()),
            },
            SocketOptionName::Socket(so) => match so {
                // handled by `setsockopt_common`
                SocketOption::RCVTIMEO
                | SocketOption::SNDTIMEO
                | SocketOption::LINGER
                | SocketOption::REUSEADDR
                | SocketOption::BROADCAST
                | SocketOption::KEEPALIVE => unreachable!(),
                // SO_RCVBUF / SO_SNDBUF are advisory hints. Accept them and keep
                // the fixed internal buffer size that getsockopt reports, instead
                // of returning EOPNOTSUPP (which Node's TLS socket path treats as
                // fatal). Log at debug so the accepted-but-ignored option stays
                // visible.
                SocketOption::RCVBUF | SocketOption::SNDBUF => {
                    line_util_log::debug!(
                        "accepting and ignoring setsockopt(SO_RCVBUF/SO_SNDBUF); using fixed buffer size"
                    );
                    return Ok(());
                }
                SocketOption::PRIORITY | SocketOption::REUSEPORT | SocketOption::PASSCRED => {
                    return Ok(());
                }
                // Socket does not support these options
                SocketOption::TYPE | SocketOption::PEERCRED | SocketOption::ERROR => {
                    return Err(Errno::ENOPROTOOPT);
                }
                // `SO_DOMAIN`/`SO_PROTOCOL` are read-only on Linux (they report what `socket()`
                // was called with); `setsockopt` on them falls through to `ENOPROTOOPT`.
                SocketOption::DOMAIN | SocketOption::PROTOCOL => return Err(Errno::ENOPROTOOPT),
                // Handled by `setsockopt_common`; the arm is here so a future change there cannot
                // turn a plain `SO_RCVLOWAT` set into the `unreachable!()` above.
                SocketOption::RCVLOWAT => {
                    let val: u32 = super::read_from_user::<_, Platform>(optval, optlen)?;
                    self.with_socket_options_mut(fd, |opt| opt.recv_lowat = val)?;
                    return Ok(());
                }
            },
            SocketOptionName::TCP(to) => match to {
                TcpOption::CONGESTION => {
                    const TCP_CONGESTION_NAME_MAX: usize = 16;
                    let data = optval
                        .to_owned_slice::<Platform>(TCP_CONGESTION_NAME_MAX.min(optlen))
                        .ok_or(Errno::EFAULT)?;
                    let name = core::str::from_utf8(&data).map_err(|_| Errno::EINVAL)?;
                    self.net_lock().set_tcp_option(
                        fd,
                        match name {
                            "reno" | "cubic" => {
                                log_unsupported!("enable {} for smoltcp?", name);
                                return Err(Errno::EINVAL);
                            }
                            "none" => line::net::TcpOptionData::CONGESTION(
                                line::net::CongestionControl::None,
                            ),
                            _ => return Err(Errno::EINVAL),
                        },
                    )?;
                }
                TcpOption::KEEPCNT | TcpOption::KEEPIDLE => {
                    // smoltcp keeps a single keep-alive interval (TCP_KEEPINTVL); the idle time
                    // and probe count are validated and otherwise not modelled.
                    let val: u32 = super::read_from_user::<_, Platform>(optval, size_of::<u32>())?;
                    if val == 0 || val > 32767 {
                        return Err(Errno::EINVAL);
                    }
                }
                TcpOption::INFO => {
                    return Err(Errno::EOPNOTSUPP);
                }
                TcpOption::NODELAY | TcpOption::CORK => {
                    let val: u32 = super::read_from_user::<_, Platform>(optval, size_of::<u32>())?;
                    // Some applications use Nagle's Algorithm (via the TCP_NODELAY option) for a similar effect.
                    // However, TCP_CORK offers more fine-grained control, as it's designed for applications that
                    // send variable-length chunks of data that don't necessarily fit nicely into a full TCP segment.
                    // Because smoltcp does not support TCP_CORK, we emulate it by enabling/disabling Nagle's Algorithm.
                    let on = if let TcpOption::NODELAY = to {
                        val != 0
                    } else {
                        // CORK is the opposite of NODELAY
                        val == 0
                    };
                    self.net_lock()
                        .set_tcp_option(fd, line::net::TcpOptionData::NODELAY(on))?;
                }
                TcpOption::KEEPINTVL => {
                    const MAX_TCP_KEEPINTVL: u32 = 32767;
                    let val: u32 = super::read_from_user::<_, Platform>(optval, size_of::<u32>())?;
                    if !(1..=MAX_TCP_KEEPINTVL).contains(&val) {
                        return Err(Errno::EINVAL);
                    }
                    // A `TCP_*` option on a non-TCP socket is an ordinary errno, never a panic:
                    // `setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, ..)` on a UDP socket reaches
                    // this with `NotTcpSocket`, which is Linux's `ENOPROTOOPT` (92).
                    self.net_lock().set_tcp_option(
                        fd,
                        line::net::TcpOptionData::KEEPALIVE(Some(core::time::Duration::from_secs(
                            u64::from(val),
                        ))),
                    )?;
                }
            },
        }
        Ok(())
    }

    /// Common implementation for getsockopt for options that are stored in [`SocketOptions`]:
    ///
    /// This method handles the common logic of retrieving option values via a callback and
    /// writing them to user memory in the appropriate format. It supports the following socket
    /// options:
    /// - RCVTIMEO
    /// - SNDTIMEO
    /// - LINGER
    /// - REUSEADDR
    /// - KEEPALIVE
    /// - BROADCAST
    ///
    /// # Parameters
    ///
    /// * `optname` - The socket option name to retrieve
    /// * `optval` - Pointer to user memory where the option value will be written
    /// * `len` - Maximum length to write in bytes
    /// * `get_option` - Callback invoked to retrieve the current option value
    pub(super) fn getsockopt_common<F>(
        &self,
        optname: SocketOptionName,
        optval: UserPtrMut<u8>,
        len: u32,
        get_option: F,
    ) -> Result<usize, Errno>
    where
        F: FnOnce(SocketOption) -> SocketOptionValue,
    {
        match optname {
            SocketOptionName::Socket(sopt) => match sopt {
                SocketOption::RCVTIMEO | SocketOption::SNDTIMEO | SocketOption::LINGER => {
                    let SocketOptionValue::Timeout(timeout) = get_option(sopt) else {
                        unreachable!()
                    };
                    let tv = timeout.map_or_else(
                        line_common_linux::TimeVal::default,
                        line_common_linux::TimeVal::from,
                    );
                    super::write_to_user::<_, Platform>(tv, optval, len)
                }
                SocketOption::REUSEADDR
                | SocketOption::KEEPALIVE
                | SocketOption::BROADCAST
                | SocketOption::RCVLOWAT => {
                    let SocketOptionValue::U32(val) = get_option(sopt) else {
                        unreachable!()
                    };
                    super::write_to_user::<_, Platform>(val, optval, len)
                }
                _ => Err(Errno::ENOPROTOOPT),
            },
            _ => Err(Errno::ENOPROTOOPT),
        }
    }
    fn getsockopt(
        &self,
        fd: &SocketFd<Platform>,
        optname: SocketOptionName,
        optval: UserPtrMut<u8>,
        len: u32,
    ) -> Result<usize, Errno> {
        // Read the options once: this fd may not be one this descriptor table holds at all (a fork
        // child's dropped fd), and that is EBADF for the whole call rather than a panic.
        let options = self.with_socket_options(fd, SocketOptions::clone)?;
        match self.getsockopt_common(optname, optval, len, |sopt| match sopt {
            SocketOption::RCVTIMEO => SocketOptionValue::Timeout(options.recv_timeout),
            SocketOption::SNDTIMEO => SocketOptionValue::Timeout(options.send_timeout),
            SocketOption::LINGER => SocketOptionValue::Timeout(options.linger_timeout),
            SocketOption::REUSEADDR => SocketOptionValue::U32(u32::from(options.reuse_address)),
            SocketOption::KEEPALIVE => SocketOptionValue::U32(u32::from(options.keep_alive)),
            SocketOption::BROADCAST => SocketOptionValue::U32(u32::from(options.broadcast)),
            SocketOption::RCVLOWAT => {
                SocketOptionValue::U32(u32::try_from(options.recv_lowat()).unwrap_or(u32::MAX))
            }
            _ => unreachable!(),
        }) {
            Err(Errno::ENOPROTOOPT) => {} // fallthrough to handle other options
            other => return other,
        }

        let val: u32 = match optname {
            SocketOptionName::IP(ipopt) => match ipopt {
                line_common_linux::IpOption::TOS => return Err(Errno::EOPNOTSUPP),
                line_common_linux::IpOption::RECVERR => 0,
                _ => return Err(Errno::ENOPROTOOPT),
            },
            SocketOptionName::IPV6(v6opt) => match v6opt {
                line_common_linux::Ipv6Option::V6ONLY => u32::from(options.v6_only),
                line_common_linux::Ipv6Option::RECVERR => 0,
                _ => return Err(Errno::ENOPROTOOPT),
            },
            SocketOptionName::Socket(sopt) => match sopt {
                // handled by `getsockopt_common`
                SocketOption::RCVTIMEO
                | SocketOption::SNDTIMEO
                | SocketOption::LINGER
                | SocketOption::REUSEADDR
                | SocketOption::KEEPALIVE
                | SocketOption::BROADCAST
                | SocketOption::RCVLOWAT => {
                    unreachable!()
                }
                SocketOption::ERROR => {
                    // SO_ERROR is self-clearing: atomically read and reset to 0.
                    let proxy = self.get_proxy(fd)?;
                    match proxy.get_async_error(true) {
                        Some(err) => {
                            let errno: Errno = err.into();
                            i32::from(errno).cast_unsigned()
                        }
                        None => 0,
                    }
                }
                SocketOption::TYPE => self.get_socket_type(fd)? as u32,
                // `SO_DOMAIN`: the family `socket(2)` was called with. `is_v6` is recorded at
                // creation and inherited by `accept`, and is already what `getsockname`/`accept`
                // use to report a `sockaddr_in6`, so it is the one field that knows this.
                SocketOption::DOMAIN => {
                    if options.is_v6 {
                        AddressFamily::INET6 as u32
                    } else {
                        AddressFamily::INET as u32
                    }
                }
                // `SO_PROTOCOL`: `sys_socket` only ever builds an inet socket of two kinds
                // (SOCK_STREAM -> TCP, SOCK_DGRAM -> UDP, everything else refused), so the
                // socket's own type determines the protocol; this is not a guess about what the
                // peer or the connection does.
                SocketOption::PROTOCOL => match self.get_socket_type(fd)? {
                    SockType::Stream => IPProtocol::TCP as u32,
                    SockType::Datagram => IPProtocol::UDP as u32,
                    // `SOCK_RAW` is refused at creation (`EPERM`, see `sys_socket`) and this
                    // stack has no other inet protocol, so there is no protocol number to
                    // report; 0 (`IPPROTO_IP`) is Linux's own "unset" value.
                    _ => 0,
                },
                SocketOption::RCVBUF | SocketOption::SNDBUF => {
                    line::net::SOCKET_BUFFER_SIZE.trunc()
                }
                SocketOption::PEERCRED => return Err(Errno::ENOPROTOOPT),
                SocketOption::PRIORITY | SocketOption::REUSEPORT | SocketOption::PASSCRED => 0,
            },
            SocketOptionName::TCP(tcpopt) => {
                match tcpopt {
                    TcpOption::CONGESTION => {
                        let TcpOptionData::CONGESTION(congestion) = self
                            .net_lock()
                            .get_tcp_option(fd, line::net::TcpOptionName::CONGESTION)?
                        else {
                            unreachable!()
                        };
                        // `_` must stay a fallback for future variants, so Cubic keeps its own arm for clarity.
                        #[allow(clippy::match_same_arms)]
                        let name = match congestion {
                            line::net::CongestionControl::Reno => "reno",
                            line::net::CongestionControl::Cubic => "cubic",
                            line::net::CongestionControl::None => "none",
                            _ => "cubic",
                        };
                        let len = name.len().min(len as usize);
                        optval
                            .write_slice_at_offset::<Platform>(0, &name.as_bytes()[..len])
                            .ok_or(Errno::EFAULT)?;
                        return Ok(len);
                    }
                    TcpOption::KEEPCNT | TcpOption::KEEPIDLE | TcpOption::INFO => {
                        return Err(Errno::EOPNOTSUPP);
                    }
                    TcpOption::KEEPINTVL => {
                        let TcpOptionData::KEEPALIVE(interval) = self
                            .net_lock()
                            .get_tcp_option(fd, line::net::TcpOptionName::KEEPALIVE)?
                        else {
                            unreachable!()
                        };
                        interval.map_or(0, |d| d.as_secs().try_into().unwrap())
                    }
                    TcpOption::NODELAY | TcpOption::CORK => {
                        let TcpOptionData::NODELAY(nodelay) = self
                            .net_lock()
                            .get_tcp_option(fd, line::net::TcpOptionName::NODELAY)?
                        else {
                            unreachable!()
                        };
                        u32::from(if let TcpOption::NODELAY = tcpopt {
                            nodelay
                        } else {
                            // CORK is the opposite of NODELAY
                            !nodelay
                        })
                    }
                }
            }
        };
        super::write_to_user::<_, Platform>(val, optval, len)
    }

    fn try_accept(
        &self,
        fd: &SocketFd<Platform>,
        peer: Option<&mut SocketAddr>,
    ) -> Result<SocketFd<Platform>, TryOpError<Errno>> {
        self.net_lock().accept(fd, peer).map_err(|e| match e {
            AcceptError::NoConnectionsReady => TryOpError::TryAgain,
            AcceptError::InvalidFd | AcceptError::NotListening | _ => TryOpError::Other(e.into()),
        })
    }

    fn accept(
        &self,
        cx: &WaitContext<'_, Platform>,
        fd: &SocketFd<Platform>,
        mut peer: Option<&mut SocketAddr>,
    ) -> Result<SocketFd<Platform>, Errno> {
        // Bounded polling instead of a bare observer wait: the socket's state is advanced by the
        // fork family's owner process (`Network::internal_perform_platform_interaction`), whose
        // notifications only reach observers living in ITS address space, so a wake for a socket
        // this process waits on is otherwise lost.
        super::unix::wait_on_events_polling(
            cx,
            self.get_status(fd)?.contains(OFlags::NONBLOCK),
            Events::IN,
            |observer, filter| {
                let proxy = self.get_proxy(fd)?;
                proxy.register_observer(observer, filter);
                Ok(())
            },
            || self.try_accept(fd, peer.as_deref_mut()),
        )
        .map_err(Errno::from)
    }

    fn bind(&self, fd: &SocketFd<Platform>, sockaddr: SocketAddr) -> Result<(), Errno> {
        self.net_lock().bind(fd, &sockaddr).map_err(Errno::from)
    }

    fn connect(
        &self,
        cx: &WaitContext<'_, Platform>,
        fd: &SocketFd<Platform>,
        sockaddr: SocketAddr,
    ) -> Result<(), Errno> {
        if sockaddr.port() == 0 || sockaddr.ip().is_unspecified() {
            return Err(Errno::ECONNREFUSED);
        }
        let mut check_progress = false;
        super::unix::wait_on_events_polling::<_, _, Errno>(
            cx,
            self.get_status(fd)?.contains(OFlags::NONBLOCK),
            Events::IN | Events::OUT,
            |observer, filter| {
                let proxy = self.get_proxy(fd)?;
                proxy.register_observer(observer, filter);
                Ok(())
            },
            || match self.net_lock().connect(fd, &sockaddr, check_progress) {
                Ok(()) => Ok(()),
                Err(line::net::errors::ConnectError::InProgress) => {
                    check_progress = true;
                    Err(TryOpError::TryAgain)
                }
                Err(e) => Err(TryOpError::Other(e.into())),
            },
        )
        .map_err(|err| match err {
            TryOpError::TryAgain => Errno::EINPROGRESS,
            err => err.into(),
        })
    }

    fn listen(&self, fd: &SocketFd<Platform>, backlog: u16) -> Result<(), Errno> {
        self.net_lock().listen(fd, backlog).map_err(Errno::from)
    }

    fn shutdown(&self, fd: &SocketFd<Platform>, how: ShutdownHow) -> Result<(), Errno> {
        self.net_lock()
            .shutdown(fd, how.is_shutdown_write())
            .map_err(Errno::from)
    }

    /// Send data via socket channel (lock-free path).
    ///
    /// This uses the channel-based approach where the user writes to a TX ring buffer,
    /// and the network worker later drains it.
    pub(crate) fn sendto(
        &self,
        cx: &WaitContext<'_, Platform>,
        fd: &SocketFd<Platform>,
        buf: &[u8],
        flags: SendFlags,
        sockaddr: Option<SocketAddr>,
    ) -> Result<usize, Errno> {
        let proxy = self.get_proxy(fd)?;

        // Auto-bind UDP sockets if not already bound (Linux behavior: sendto() on an unbound
        // UDP socket implicitly binds it to an ephemeral port before sending).
        // This is mostly lock-free: we only take the network lock if we need to allocate a port.
        if let NetworkProxy::Datagram(proxy) = proxy.as_ref()
            && proxy.local_port() == 0
        {
            // UDP socket is unbound - bind to an ephemeral port
            let mut net = self.net_lock();
            // Bind with port 0 to get an ephemeral port
            if let Err(err) = net.bind(
                fd,
                &SocketAddr::V4(core::net::SocketAddrV4::new(
                    core::net::Ipv4Addr::UNSPECIFIED,
                    0,
                )),
            ) {
                match err {
                    line::net::errors::BindError::AlreadyBound => {
                        // Another thread bound it in the meantime - that's fine
                    }
                    line::net::errors::BindError::InvalidFd => return Err(Errno::EBADF),
                    _ => return Err(err.into()),
                }
            }
            // Get the assigned port
            let local_addr = net.get_local_addr(fd).map_err(Errno::from)?;
            // If another thread already set a port, that's fine - we'll use theirs
            let _ = proxy.set_local_port(local_addr.port());
        }

        // Convert `SendFlags` to `line::net::SendFlags`
        // `DONTWAIT` is handled in this function and `NOSIGNAL` should be handled by caller,
        // so we don't convert them.
        let new_flags = convert_flags!(
            flags,
            SendFlags,
            line::net::SendFlags,
            CONFIRM,
            DONTROUTE,
            EOR,
            MORE,
            OOB,
        );

        let timeout = self.with_socket_options(fd, |opt| opt.send_timeout)?;
        let is_nonblock =
            self.get_status(fd)?.contains(OFlags::NONBLOCK) || flags.contains(SendFlags::DONTWAIT);
        let is_empty_stream = buf.is_empty() && matches!(proxy.as_ref(), NetworkProxy::Stream(_));

        super::unix::wait_on_events_polling(
            &cx.with_timeout(timeout),
            is_nonblock,
            Events::OUT,
            |observer, filter| {
                proxy.register_observer(observer, filter);
                Ok(())
            },
            || match proxy.try_write(buf, new_flags, sockaddr) {
                Ok(0) if buf.is_empty() => Ok(0),
                Ok(0) => Err(TryOpError::TryAgain),
                Ok(n) => Ok(n),
                Err(ChannelWriteError::BufferFull) if is_empty_stream => Ok(0),
                Err(ChannelWriteError::BufferFull) => Err(TryOpError::TryAgain),
                Err(e) => Err(TryOpError::Other(Errno::from(e))),
            },
        )
        .map_err(Errno::from)
    }

    /// Receive data via socket channel (lock-free path).
    ///
    /// This uses the channel-based approach where the user reads from an RX ring buffer
    /// that the network worker populates.
    pub(crate) fn receive(
        &self,
        cx: &WaitContext<'_, Platform>,
        fd: &SocketFd<Platform>,
        buf: &mut [u8],
        flags: ReceiveFlags,
        mut source_addr: Option<&mut Option<SocketAddr>>,
    ) -> Result<usize, Errno> {
        let timeout = self.with_socket_options(fd, |opt| opt.recv_timeout)?;
        let is_nonblock = self.get_status(fd)?.contains(OFlags::NONBLOCK)
            || flags.contains(ReceiveFlags::DONTWAIT);

        let mut new_flags = convert_flags!(
            flags,
            ReceiveFlags,
            line::net::ReceiveFlags,
            CMSG_CLOEXEC,
            ERRQUEUE,
            OOB,
            PEEK,
            WAITALL,
        );
        // `MSG_TRUNC` behavior depends on the socket type
        if flags.contains(ReceiveFlags::TRUNC) {
            match self.get_socket_type(fd)? {
                SockType::Datagram | SockType::Raw | SockType::SeqPacket => {
                    new_flags.insert(line::net::ReceiveFlags::TRUNC);
                }
                SockType::Stream => {
                    new_flags.insert(line::net::ReceiveFlags::DISCARD);
                }
                _ => unimplemented!(),
            }
        }

        let proxy = self.get_proxy(fd)?;
        // A socket another process of the fork family also refers to only gets its RX delivered to
        // a process that is actually waiting on it (see `Network::drain_socket_channel_buffers`),
        // so a read here has to fetch for itself instead of trusting the last tick.
        let pulls_own_rx = match proxy.as_ref() {
            NetworkProxy::Stream(channel) => channel.is_shared_across_fork(),
            NetworkProxy::Datagram(channel) => channel.is_shared_across_fork(),
            NetworkProxy::Raw => false,
        };
        super::unix::wait_on_events_polling(
            &cx.with_timeout(timeout),
            is_nonblock,
            Events::IN,
            |observer, filter| {
                proxy.register_observer(observer, filter);
                Ok(())
            },
            || {
                if pulls_own_rx {
                    self.net_lock().drain_rx_into_proxy(fd);
                }
                match proxy.try_read(buf, new_flags, source_addr.as_deref_mut()) {
                    Ok(0) => Err(TryOpError::TryAgain),
                    Ok(n) => Ok(n),
                    Err(ChannelReadError::ReadShutdown) => Ok(0),
                    Err(ChannelReadError::ConnectionClosed) => match proxy.get_async_error(true) {
                        Some(err) => Err(TryOpError::Other(err.into())),
                        None => Ok(0),
                    },
                    Err(ChannelReadError::NotConnected) => Err(TryOpError::Other(Errno::ENOTCONN)),
                }
            },
        )
        .map_err(Errno::from)
    }

    fn get_socket_type(&self, fd: &SocketFd<Platform>) -> Result<SockType, Errno> {
        self.line
            .descriptor_table()
            .with_metadata(fd, |sock_type: &SockType| *sock_type)
            .map_err(|e| match e {
                line::fd::MetadataError::NoSuchMetadata => Errno::ENOTSOCK,
                line::fd::MetadataError::ClosedFd => Errno::EBADF,
            })
    }

    fn get_status(&self, fd: &SocketFd<Platform>) -> Result<line::fs::OFlags, Errno> {
        Ok(self
            .line
            .descriptor_table()
            .with_metadata(fd, |SocketOFlags(flags)| *flags)
            .map_err(|e| match e {
                line::fd::MetadataError::NoSuchMetadata => Errno::ENOTSOCK,
                line::fd::MetadataError::ClosedFd => Errno::EBADF,
            })?
            & line::fs::OFlags::STATUS_FLAGS_MASK)
    }

    pub(crate) fn get_proxy(
        &self,
        fd: &SocketFd<Platform>,
    ) -> Result<Arc<NetworkProxy<Platform>>, Errno> {
        self.line
            .descriptor_table()
            .with_metadata(fd, |SocketProxy(proxy)| proxy.clone())
            .map_err(|e| match e {
                // A socket-subsystem fd with NO `SocketProxy` means the index does not name a
                // live socket in THIS descriptor table -- most often a `TypedFd` whose slot was
                // recycled for another subsystem. `unreachable!()` here panicked the whole guest
                // process (chrD89: selkies' `xfconf-query` fork child died this way, which is what
                // killed the stream). A mistyped fd is an errno, never a panic.
                line::fd::MetadataError::NoSuchMetadata => {
                    line_util_log::warn!("a socket fd has no SocketProxy metadata in this descriptor table (stale or recycled TypedFd); EBADF, not a panic");
                    Errno::EBADF
                }
                line::fd::MetadataError::ClosedFd => Errno::EBADF,
            })
    }

    pub(crate) fn close_socket(
        &self,
        cx: &WaitContext<'_, Platform>,
        fd: Arc<SocketFd<Platform>>,
    ) -> Result<(), Errno> {
        let linger_timeout = self.with_socket_options(&fd, |opt| opt.linger_timeout)?;
        let behavior = match linger_timeout {
            Some(timeout) if timeout.is_zero() => CloseBehavior::Immediate,
            Some(_) => CloseBehavior::GracefulIfNoPendingData,
            None => CloseBehavior::Graceful,
        };
        let proxy = self.get_proxy(&fd)?;
        match cx.with_timeout(linger_timeout).wait_on_events(
            self.get_status(&fd)?.contains(OFlags::NONBLOCK),
            Events::HUP,
            |observer, filter| {
                proxy.register_observer(observer, filter);
                Ok(())
            },
            || match self.net_lock().close(&fd, behavior) {
                Ok(()) => Ok(()),
                Err(line::net::errors::CloseError::DataPending) => {
                    // Only reachable with `SO_LINGER` set to a non-zero timeout
                    // (`GracefulIfNoPendingData`): `close(2)` with linger unset takes the queued
                    // bytes and returns, so this is the one branch that can park the calling guest
                    // thread waiting on `Events::HUP` -- for as long as `linger_timeout` says, and
                    // that wait is what makes a guest-visible `close(2)` look like a hang (chrD3:
                    // 38 threads frozen in `sys_close` across 17 host processes). Named so the
                    // branch is visible instead of inferred.
                    line_util_log::warn!(
                        behavior:? = behavior,
                        linger_ms:? = linger_timeout.map(|t| t.as_millis());
                        "close_socket: deferring, send queue not drained yet"
                    );
                    Err(TryOpError::TryAgain)
                }
                Err(line::net::errors::CloseError::InvalidFd) => {
                    Err(TryOpError::Other(Errno::EBADF))
                }
                Err(e) => Err(TryOpError::Other(e.into())),
            },
        ) {
            Ok(()) => Ok(()),
            Err(TryOpError::WaitError(WaitError::TimedOut)) => self
                .net_lock()
                .close(&fd, CloseBehavior::Immediate)
                .map_err(Errno::from),
            Err(e) => Err(e.into()),
        }
    }
}

fn parse_type_and_flags(type_and_flags: u32) -> Result<(SockType, SockFlags), Errno> {
    let ty = type_and_flags & 0x0f;
    let flags = type_and_flags & !0x0f;
    let ty = SockType::try_from(ty).map_err(|_| {
        log_unsupported!("socket(type = {ty})");
        Errno::EINVAL
    })?;
    let flags = SockFlags::from_bits_truncate(flags);
    Ok((ty, flags))
}

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    /// Handle syscall `socket`
    pub(crate) fn sys_socket(
        &self,
        domain: u32,
        type_and_flags: u32,
        protocol: u8,
    ) -> Result<u32, Errno> {
        let result = self.do_sys_socket(domain, type_and_flags, protocol);
        line_util_log::debug!(
            tid:% = self.tid.get(),
            domain:% = domain,
            type_and_flags:% = type_and_flags,
            protocol:% = protocol,
            result:? = result;
            "sys_socket"
        );
        result
    }
    fn do_sys_socket(&self, domain: u32, type_and_flags: u32, protocol: u8) -> Result<u32, Errno> {
        let (ty, flags) = parse_type_and_flags(type_and_flags)?;
        let domain = AddressFamily::try_from(domain).map_err(|_| {
            log_unsupported!("socket(domain = {domain})");
            Errno::EINVAL
        })?;
        self.do_socket(domain, ty, flags, protocol)
    }
    fn do_socket(
        &self,
        domain: AddressFamily,
        ty: SockType,
        flags: SockFlags,
        protocol: u8,
    ) -> Result<u32, Errno> {
        let files = self.files.borrow();
        let file = match domain {
            // `AF_INET6` is served by the SAME IPv4 machinery, the way Linux serves a v6 socket
            // when `net.ipv6.bindv6only` is 0 (its default): one socket accepts both families, and
            // v4 peers appear as v4-mapped addresses.
            //
            // Refusing outright with `EAFNOSUPPORT` is what a kernel built without IPv6 does, and
            // ordinary server configuration does not survive it. The linuxserver webtop image's
            // stock nginx config has a `listen [::]:80` line; `socket(AF_INET6)` failing makes
            // nginx treat it as fatal --
            // `nginx: [emerg] socket() [::]:80 failed (97: Address family not supported by
            // protocol)` -- so nginx exits and the desktop has no web front end at all. That is
            // the whole reason the image could not serve its own UI.
            //
            // Only the addresses that HAVE a v4 meaning are accepted (see `parse_sockaddr`'s
            // `INET6` arm): the wildcard `::`, loopback `::1`, and v4-mapped `::ffff:a.b.c.d`.
            // A genuine v6 address gets `EADDRNOTAVAIL`, which is honest -- this stack has no IPv6
            // routing -- rather than pretending to bind something it cannot reach.
            AddressFamily::INET6 | AddressFamily::INET => {
                let protocol = IPProtocol::try_from(protocol).map_err(|_| {
                    log_unsupported!("protocol = {protocol}");
                    Errno::EPROTONOSUPPORT
                })?;
                let protocol = match ty {
                    SockType::Stream => {
                        if !matches!(protocol, IPProtocol::Default | IPProtocol::TCP) {
                            return Err(Errno::EINVAL);
                        }
                        line::net::Protocol::Tcp
                    }
                    SockType::Datagram => {
                        if !matches!(protocol, IPProtocol::Default | IPProtocol::UDP) {
                            return Err(Errno::EINVAL);
                        }
                        line::net::Protocol::Udp
                    }
                    SockType::Raw => {
                        // Raw sockets require CAP_NET_RAW on real Linux; this shim's guest always
                        // runs as a single, fixed, unprivileged identity with no capability model
                        // (see the shim-wide credentials design), so it's never entitled to one --
                        // matching what an unprivileged process (e.g. `ping`/`traceroute` without
                        // the setuid-root/CAP_NET_RAW bit, or inside a container missing that
                        // capability) sees on real Linux, rather than panicking.
                        log_unsupported!("raw sockets (SOCK_RAW)");
                        return Err(Errno::EPERM);
                    }
                    _ => {
                        log_unsupported!("socket(type = {ty:?})");
                        return Err(Errno::EPROTONOSUPPORT);
                    }
                };
                let socket = self.global.net_lock().socket(protocol)?;
                let _ = self.global.initialize_socket(&socket, ty, flags);
                if matches!(domain, AddressFamily::INET6) {
                    self.global
                        .with_socket_options_mut(&socket, |options| options.is_v6 = true)?;
                }
                files.insert_raw_fd(socket).map_err(|socket| {
                    // Mirrors the `AddressFamily::UNIX` arm below: `insert_raw_fd` failing
                    // means the fd table is at its `RLIMIT_NOFILE`/shim-wide limit -- an
                    // ordinary, guest-triggerable condition (e.g. `setrlimit(RLIMIT_NOFILE,
                    // small)` then `socket()`, or a server `socket()`/`accept()`ing past its
                    // fd limit under load), not something that should crash the runner. This
                    // fd was never exposed to the guest, so there's no pending data to drain
                    // gracefully -- tear down the network-subsystem-side state
                    // `initialize_socket`/`net.lock().socket()` already allocated immediately
                    // (the same way `close_socket`'s own timed-out-wait path does) before
                    // reporting `EMFILE`.
                    let _ = self
                        .global
                        .net_lock()
                        .close(&socket, CloseBehavior::Immediate);
                    Errno::EMFILE
                })?
            }
            AddressFamily::UNIX => {
                let _ = UnixProtocol::try_from(protocol).map_err(|_| Errno::EPROTONOSUPPORT)?;
                let socket = UnixSocket::new(ty, flags).ok_or(Errno::ESOCKTNOSUPPORT)?;
                let typed =
                    self.global
                        .line
                        .descriptor_table_mut()
                        .insert::<crate::syscalls::unix::UnixSocketSubsystem<Platform, FS>>(socket);
                if flags.contains(SockFlags::CLOEXEC) {
                    let old = self
                        .global
                        .line
                        .descriptor_table_mut()
                        .set_fd_metadata(&typed, FileDescriptorFlags::FD_CLOEXEC);
                    assert!(old.is_none());
                }

                files.insert_raw_fd(typed).map_err(|typed| {
                    let _ = self.global.line.descriptor_table_mut().remove(&typed);
                    Errno::EMFILE
                })?
            }
            AddressFamily::NETLINK => {
                let socket =
                    crate::syscalls::netlink::NetlinkSocket::new_with_protocol(flags, protocol);
                let typed = self
                    .global
                    .line
                    .descriptor_table_mut()
                    .insert::<crate::syscalls::netlink::NetlinkSocketSubsystem>(socket);
                if flags.contains(SockFlags::CLOEXEC) {
                    let old = self
                        .global
                        .line
                        .descriptor_table_mut()
                        .set_fd_metadata(&typed, FileDescriptorFlags::FD_CLOEXEC);
                    assert!(old.is_none());
                }
                files.insert_raw_fd(typed).map_err(|typed| {
                    let _ = self.global.line.descriptor_table_mut().remove(&typed);
                    Errno::EMFILE
                })?
            }

            _ => {
                log_unsupported!("socket(domain = {domain:?})");
                return Err(Errno::EAFNOSUPPORT);
            }
        };
        Ok(u32::try_from(file).unwrap())
    }

    pub(crate) fn sys_socketpair(
        &self,
        domain: u32,
        type_and_flags: u32,
        protocol: u8,
        sockvec: UserPtrMut<u32>,
    ) -> Result<(), Errno> {
        let (ty, flags) = parse_type_and_flags(type_and_flags)?;
        let domain = AddressFamily::try_from(domain).map_err(|_| {
            log_unsupported!("socket(domain = {domain})");
            Errno::EINVAL
        })?;
        let (sock1, sock2) = self.do_socketpair(domain, ty, flags, protocol)?;
        // `socketpair` had NO logging, unlike `sys_socket` next door, which made an fd pair
        // appear in a trace with no visible origin -- exactly the guesswork that costs hours
        // when a child inherits one of the two fds and then fails on it (glycin's decoder
        // receives its D-Bus socket this way via --dbus-fd).
        line_util_log::debug!(
            tid:% = self.tid.get(),
            ty:? = ty,
            sock1:% = sock1,
            sock2:% = sock2;
            "sys_socketpair: created"
        );
        sockvec
            .write_at_offset::<Platform>(0, sock1)
            .ok_or(Errno::EFAULT)?;
        sockvec
            .write_at_offset::<Platform>(1, sock2)
            .ok_or(Errno::EFAULT)?;
        Ok(())
    }
    fn do_socketpair(
        &self,
        domain: AddressFamily,
        ty: SockType,
        flags: SockFlags,
        protocol: u8,
    ) -> Result<(u32, u32), Errno> {
        let (desc1, desc2) = match domain {
            AddressFamily::UNIX => {
                let _ = UnixProtocol::try_from(protocol).map_err(|_| Errno::EPROTONOSUPPORT)?;
                let (sock1, sock2) = UnixSocket::new_connected_pair(self, ty, flags)
                    .ok_or(Errno::ESOCKTNOSUPPORT)?;
                let files = self.files.borrow();
                let mut dt = self.global.line.descriptor_table_mut();
                let typed1 =
                    dt.insert::<crate::syscalls::unix::UnixSocketSubsystem<Platform, FS>>(sock1);
                let typed2 =
                    dt.insert::<crate::syscalls::unix::UnixSocketSubsystem<Platform, FS>>(sock2);
                if flags.contains(SockFlags::CLOEXEC) {
                    let old = dt.set_fd_metadata(&typed1, FileDescriptorFlags::FD_CLOEXEC);
                    assert!(old.is_none());
                    let old = dt.set_fd_metadata(&typed2, FileDescriptorFlags::FD_CLOEXEC);
                    assert!(old.is_none());
                }
                drop(dt);
                let raw_fd1 = files.insert_raw_fd(typed1).map_err(|typed| {
                    let _ = self.global.line.descriptor_table_mut().remove(&typed);
                    Errno::EMFILE
                })?;
                let raw_fd2 = files.insert_raw_fd(typed2).map_err(|typed| {
                    // `raw_fd1` was inserted successfully just above, so closing it is expected
                    // to succeed -- but a failure there is an ordinary fd leak, not something
                    // that may kill the session: the guest's answer is `EMFILE` either way.
                    if let Err(close_err) = self.do_close(raw_fd1) {
                        line_util_log::warn!(
                            tid:% = self.tid.get(),
                            fd:% = raw_fd1,
                            errno:? = close_err;
                            "socketpair: closing the first fd after the second hit EMFILE failed"
                        );
                    }
                    let _ = self.global.line.descriptor_table_mut().remove(&typed);
                    Errno::EMFILE
                })?;
                (raw_fd1, raw_fd2)
            }
            AddressFamily::INET | AddressFamily::INET6 | AddressFamily::NETLINK => {
                return Err(Errno::EOPNOTSUPP);
            }
            _ => {
                log_unsupported!("socketpair(domain = {domain:?})");
                return Err(Errno::EAFNOSUPPORT);
            }
        };
        Ok((u32::try_from(desc1).unwrap(), u32::try_from(desc2).unwrap()))
    }
}
pub(crate) fn read_sockaddr_from_user<Platform: ShimPlatform>(
    sockaddr: UserPtr<u8>,
    addrlen: usize,
) -> Result<SocketAddress, Errno> {
    if addrlen < 2 {
        return Err(Errno::EINVAL);
    }

    let ptr: UserPtr<u16> = UserPtr::from_usize(sockaddr.as_usize());
    let family = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
    let family = AddressFamily::try_from(u32::from(family)).map_err(|_| Errno::EAFNOSUPPORT)?;
    match family {
        AddressFamily::INET => {
            if addrlen < size_of::<CSockInetAddr>() {
                return Err(Errno::EINVAL);
            }
            let ptr: UserPtr<CSockInetAddr> = UserPtr::from_usize(sockaddr.as_usize());
            // Note it reads the first 2 bytes (i.e., sa_family) again, but it is not used.
            // SocketAddrV4 only needs the port and addr.
            let inet_addr = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
            Ok(SocketAddress::Inet(SocketAddr::V4(SocketAddrV4::from(
                inet_addr,
            ))))
        }
        AddressFamily::UNIX => {
            let path = sockaddr
                .to_owned_slice::<Platform>(addrlen)
                .ok_or(Errno::EFAULT)?;
            // skip the first two bytes (sa_family)
            let path = &path[offset_of!(CSockUnixAddr, path)..];
            if path.is_empty() {
                return Ok(SocketAddress::Unix(UnixSocketAddr::Unnamed));
            }
            if path[0] == 0 {
                return Ok(SocketAddress::Unix(UnixSocketAddr::Abstract(
                    path[1..].to_vec(),
                )));
            }
            // Real Linux's `unix(7)` does NOT require `sun_path` to be NUL-terminated when
            // `addrlen` is sized exactly to `offsetof(sockaddr_un, sun_path) + strlen(path)` (no
            // trailing NUL byte at all) -- this is a legal, common pattern (confirmed live: real
            // `dbus-daemon` binds this way, e.g. `/tmp/dbus-xK0Y6NnEUG`, addrlen giving exactly
            // 20 bytes with no NUL anywhere in them). `CStr::from_bytes_until_nul` previously
            // required a NUL to be present, incorrectly rejecting this legal form with EINVAL.
            // Take the NUL-terminated prefix if one exists (the other legal form, a path shorter
            // than `sun_path`'s buffer with the remainder zero-padded); otherwise the whole slice
            // is the path verbatim, matching the exact-addrlen form.
            let path_bytes = match path.iter().position(|&b| b == 0) {
                Some(nul_pos) => &path[..nul_pos],
                None => path,
            };
            let s = core::str::from_utf8(path_bytes).map_err(|_| Errno::EINVAL)?;
            Ok(SocketAddress::Unix(UnixSocketAddr::Path(s.to_string())))
        }
        AddressFamily::NETLINK => {
            if addrlen < size_of::<CSockNetlinkAddr>() {
                return Err(Errno::EINVAL);
            }
            let ptr: UserPtr<CSockNetlinkAddr> = UserPtr::from_usize(sockaddr.as_usize());
            let nl_addr = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
            Ok(SocketAddress::Netlink {
                pid: nl_addr.pid,
                groups: nl_addr.groups,
            })
        }
        // Dual-stack: a `sockaddr_in6` whose address has a v4 meaning becomes that v4 address,
        // which is how a Linux socket with `bindv6only=0` behaves. See the `INET6` arm of
        // `sys_socket` for why this matters (stock nginx configs `listen [::]:80`).
        //
        // The three that map are the ones real configuration actually uses:
        //
        //   `::`                 the wildcard      -> `0.0.0.0`
        //   `::1`                loopback          -> `127.0.0.1`
        //   `::ffff:a.b.c.d`     v4-mapped         -> `a.b.c.d`
        //
        // Anything else is a real IPv6 address, and this stack has no IPv6 routing to offer it.
        // `EADDRNOTAVAIL` says exactly that -- the address cannot be assigned here -- rather than
        // silently binding some unrelated v4 address the caller never asked for.
        AddressFamily::INET6 => {
            if addrlen < size_of::<CSockInet6Addr>() {
                return Err(Errno::EINVAL);
            }
            let ptr: UserPtr<CSockInet6Addr> = UserPtr::from_usize(sockaddr.as_usize());
            let in6 = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
            let port = u16::from_be(in6.port);
            let a = in6.addr;
            let v4 = if a == [0u8; 16] {
                Ipv4Addr::UNSPECIFIED
            } else if a == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1] {
                Ipv4Addr::LOCALHOST
            } else if a[..10] == [0u8; 10] && a[10] == 0xff && a[11] == 0xff {
                Ipv4Addr::new(a[12], a[13], a[14], a[15])
            } else {
                log_unsupported!("sockaddr_in6 with a non-v4-mappable address");
                return Err(Errno::EADDRNOTAVAIL);
            };
            Ok(SocketAddress::Inet(SocketAddr::V4(SocketAddrV4::new(
                v4, port,
            ))))
        }
        // `AddressFamily` is a closed, 4-variant enum, and every other wire value already fails
        // the `try_from` above with `EAFNOSUPPORT`.
        _ => {
            log_unsupported!("sockaddr with family {family:?}");
            Err(Errno::EAFNOSUPPORT)
        }
    }
}

pub(crate) fn write_sockaddr_to_user<Platform: ShimPlatform>(
    sock_addr: SocketAddress,
    addr: UserPtrMut<u8>,
    addrlen: UserPtrMut<u32>,
) -> Result<(), Errno> {
    let addrlen_val = addrlen.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
    if addrlen_val >= i32::MAX as u32 {
        return Err(Errno::EINVAL);
    }
    let len: u32 = match sock_addr {
        SocketAddress::Inet(SocketAddr::V4(v4_addr)) => {
            let addrlen_val = size_of::<CSockInetAddr>().min(addrlen_val as usize);
            let c_addr: CSockInetAddr = v4_addr.into();
            let bytes: &[u8] = c_addr.as_bytes();
            addr.write_slice_at_offset::<Platform>(0, &bytes[..addrlen_val])
                .ok_or(Errno::EFAULT)?;
            size_of::<CSockInetAddr>()
        }
        SocketAddress::Inet(SocketAddr::V6(v6_addr)) => {
            let addrlen_val = size_of::<CSockInet6Addr>().min(addrlen_val as usize);
            let c_addr = CSockInet6Addr {
                family: AddressFamily::INET6 as i16,
                port: v6_addr.port().to_be(),
                flowinfo: 0,
                addr: v6_addr.ip().octets(),
                scope_id: 0,
            };
            addr.write_slice_at_offset::<Platform>(0, &c_addr.as_bytes()[..addrlen_val])
                .ok_or(Errno::EFAULT)?;
            size_of::<CSockInet6Addr>()
        }
        SocketAddress::Unix(v) => {
            // `*addrlen` is the guest's DECLARED buffer size, which may be smaller than the full
            // address (0 and 1 both underflowed the subtraction below: a panic in debug, and in
            // release a wrapped length that copied the whole path past the guest's buffer). Linux
            // never fails here: it copies at most the declared length and reports the FULL length
            // of the address back (see the `Inet` arms above, which do the same).
            if addrlen_val as usize >= size_of::<u16>() {
                let family_ptr = UserPtrMut::<u16>::from_usize(addr.as_usize());
                family_ptr
                    .write_at_offset::<Platform>(0, AddressFamily::UNIX as u16)
                    .ok_or(Errno::EFAULT)?;
            }
            match v {
                UnixSocketAddr::Unnamed => {
                    // only write family
                    size_of::<u16>()
                }
                UnixSocketAddr::Abstract(name) => {
                    let offset = offset_of!(CSockUnixAddr, path);
                    if addrlen_val as usize > offset {
                        addr.write_at_offset::<Platform>(isize::try_from(offset).unwrap(), 0)
                            .ok_or(Errno::EFAULT)?;
                        let max_len = addrlen_val as usize - offset - 1;
                        addr.write_slice_at_offset::<Platform>(
                            isize::try_from(offset + 1).unwrap(),
                            &name[..name.len().min(max_len)],
                        )
                        .ok_or(Errno::EFAULT)?;
                    }
                    offset + 1 + name.len()
                }
                UnixSocketAddr::Path(path) => {
                    let offset = offset_of!(CSockUnixAddr, path);
                    let max_len = (addrlen_val as usize).saturating_sub(offset);
                    let name = &path.as_bytes()[..path.len().min(max_len)];
                    addr.write_slice_at_offset::<Platform>(isize::try_from(offset).unwrap(), name)
                        .ok_or(Errno::EFAULT)?;
                    let null_offset = offset + name.len();
                    // write null terminator if there is space
                    if addrlen_val as usize > null_offset {
                        addr.write_at_offset::<Platform>(isize::try_from(null_offset).unwrap(), 0)
                            .ok_or(Errno::EFAULT)?;
                    }
                    offset + path.len() + 1
                }
            }
        }
        SocketAddress::Netlink { pid, groups } => {
            let addrlen_val = size_of::<CSockNetlinkAddr>().min(addrlen_val as usize);
            let c_addr = CSockNetlinkAddr {
                family: AddressFamily::NETLINK as u16,
                pad: 0,
                pid,
                groups,
            };
            let bytes: &[u8] = c_addr.as_bytes();
            addr.write_slice_at_offset::<Platform>(0, &bytes[..addrlen_val])
                .ok_or(Errno::EFAULT)?;
            size_of::<CSockNetlinkAddr>()
        }
    }
    .trunc();
    addrlen
        .write_at_offset::<Platform>(0, len)
        .ok_or(Errno::EFAULT)
}

fn copy_iovs_to_vec<Platform: ShimPlatform>(
    iovs: &[line_common_linux::IoVec],
) -> Result<alloc::vec::Vec<u8>, Errno> {
    let total_len = iovs.iter().try_fold(0usize, |total_len, iov| {
        total_len.checked_add(iov.iov_len).ok_or(Errno::EINVAL)
    })?;
    let mut data = alloc::vec::Vec::new();
    data.try_reserve_exact(total_len)
        .map_err(|_| Errno::ENOMEM)?;
    data.resize(total_len, 0);
    let mut offset = 0;
    for iov in iovs {
        if iov.iov_len == 0 {
            continue;
        }
        let end = offset + iov.iov_len;
        for (byte_offset, byte) in (0_isize..).zip(data[offset..end].iter_mut()) {
            *byte = iov
                .iov_base
                .read_at_offset::<Platform>(byte_offset)
                .ok_or(Errno::EFAULT)?;
        }
        offset = end;
    }
    Ok(data)
}

/// Presents an address of an `AF_INET6` socket (served by the IPv4 stack) as the `sockaddr_in6` a
/// guest expects: the wildcard becomes `::`, anything else its v4-mapped form.
fn as_v6_view(addr: SocketAddress) -> SocketAddress {
    match addr {
        SocketAddress::Inet(SocketAddr::V4(v4)) => {
            let ip = if v4.ip().is_unspecified() {
                core::net::Ipv6Addr::UNSPECIFIED
            } else {
                v4.ip().to_ipv6_mapped()
            };
            SocketAddress::Inet(SocketAddr::V6(core::net::SocketAddrV6::new(
                ip,
                v4.port(),
                0,
                0,
            )))
        }
        other => other,
    }
}

/// The duplicated SCM_RIGHTS fds of one message, each with an optional path label.
type ScmRightsFds<Platform, FS> = (
    AnyDupFds<Platform, FS>,
    alloc::vec::Vec<Option<alloc::string::String>>,
);

/// What one `recvmsg` returns besides its byte count: the carried fds and the sender's credentials.
type RecvMsgFds<Platform, FS> = (
    usize,
    AnyDupFds<Platform, FS>,
    Option<line_common_linux::Ucred>,
);

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    /// Whether `sockfd` is an `AF_INET6` socket.
    /// Whether `sockfd` is a `SOCK_DGRAM` unix socket (see `unix::Task::is_datagram`).
    fn socket_is_unix_datagram(&self, sockfd: u32) -> bool {
        self.files
            .borrow()
            .with_socket(
                &self.global,
                sockfd,
                |_| Ok(false),
                |entry| Ok(entry.is_datagram()),
            )
            .unwrap_or(false)
    }

    fn socket_is_v6(&self, sockfd: u32) -> bool {
        self.files
            .borrow()
            .with_socket(
                &self.global,
                sockfd,
                |fd| self.global.with_socket_options(fd, |options| options.is_v6),
                |_| Ok(false),
            )
            .unwrap_or(false)
    }

    /// Handle syscall `accept`
    pub(crate) fn sys_accept(
        &self,
        sockfd: i32,
        addr: Option<UserPtrMut<u8>>,
        addrlen: Option<UserPtrMut<u32>>,
        flags: SockFlags,
    ) -> Result<u32, Errno> {
        let Ok(sockfd) = u32::try_from(sockfd) else {
            return Err(Errno::EBADF);
        };
        let mut remote_addr = addr.is_some().then(SocketAddress::default);
        let fd = self.do_accept(sockfd, remote_addr.as_mut(), flags)?;
        if self.socket_is_v6(sockfd) {
            remote_addr = remote_addr.map(as_v6_view);
        }
        if let (Some(addr), Some(remote_addr)) = (addr, remote_addr) {
            let addrlen = addrlen.ok_or(Errno::EFAULT)?;
            if let Err(err) = write_sockaddr_to_user::<Platform>(remote_addr, addr, addrlen) {
                // If we fail to write the address back to user, we need to close the accepted
                // socket. Failing to close it leaks an fd (the guest still gets the address
                // write's errno), which must never take the whole session down with it -- a
                // reachable `expect` here killed every guest in the process.
                if let Err(close_err) = self.sys_close(i32::try_from(fd).unwrap()) {
                    line_util_log::warn!(
                        tid:% = self.tid.get(),
                        fd:% = fd,
                        errno:? = close_err;
                        "accept: closing a newly-accepted socket failed"
                    );
                }
                return Err(err);
            }
        }
        Ok(fd)
    }
    fn do_accept(
        &self,
        sockfd: u32,
        peer: Option<&mut SocketAddress>,
        flags: SockFlags,
    ) -> Result<u32, Errno> {
        let files = self.files.borrow();
        let want_peer = peer.is_some();
        let (file, peer_addr) = files.with_socket(
            &self.global,
            sockfd,
            |fd| {
                let sock_type = self.global.get_socket_type(fd)?;
                let mut socket_addr =
                    want_peer.then(|| SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)));
                let accepted_file =
                    self.global
                        .accept(&self.wait_cx(), fd, socket_addr.as_mut())?;
                let peer_addr = socket_addr.map(SocketAddress::Inet);

                let proxy = self
                    .global
                    .initialize_socket(&accepted_file, sock_type, flags);
                if self
                    .global
                    .with_socket_options(fd, |options| options.is_v6)?
                {
                    self.global
                        .with_socket_options_mut(&accepted_file, |options| options.is_v6 = true)?;
                }
                proxy.set_state(SocketState::Connected);
                let raw_fd = files
                    .insert_raw_fd(accepted_file)
                    .map_err(|accepted_file| {
                        // Mirrors `do_socket`'s identical `insert_raw_fd` handling: a busy server
                        // `accept()`ing past its fd limit under load is an ordinary,
                        // guest-triggerable condition on real Linux (which returns `EMFILE` from
                        // `accept()` itself in exactly this case), not something that should crash
                        // the runner. The accepted connection was never exposed to the guest, so
                        // tear down its network-subsystem-side state immediately rather than
                        // leaking it, before reporting `EMFILE`.
                        let _ = self
                            .global
                            .net_lock()
                            .close(&accepted_file, CloseBehavior::Immediate);
                        Errno::EMFILE
                    })?;
                Ok((raw_fd, peer_addr))
            },
            |file| {
                let mut socket_addr = want_peer.then_some(UnixSocketAddr::Unnamed);
                let accepted_file =
                    file.accept(&self.wait_cx(), &self.global, flags, socket_addr.as_mut())?;
                let peer_addr = socket_addr.map(SocketAddress::Unix);
                let mut dt = self.global.line.descriptor_table_mut();
                let typed = dt.insert::<crate::syscalls::unix::UnixSocketSubsystem<Platform, FS>>(
                    accepted_file,
                );
                if flags.contains(SockFlags::CLOEXEC) {
                    let old = dt.set_fd_metadata(&typed, FileDescriptorFlags::FD_CLOEXEC);
                    assert!(old.is_none());
                }
                drop(dt);
                let raw_fd = files.insert_raw_fd(typed).map_err(|typed| {
                    let _ = self.global.line.descriptor_table_mut().remove(&typed);
                    Errno::EMFILE
                })?;
                Ok((raw_fd, peer_addr))
            },
        )?;

        if let (Some(peer), Some(addr)) = (peer, peer_addr) {
            *peer = addr;
        }

        Ok(u32::try_from(file).unwrap())
    }

    /// Handle syscall `connect`
    pub(crate) fn sys_connect(
        &self,
        fd: i32,
        sockaddr: UserPtr<u8>,
        addrlen: usize,
    ) -> Result<(), Errno> {
        let Ok(fd) = u32::try_from(fd) else {
            return Err(Errno::EBADF);
        };
        let sockaddr =
            self.canonicalize_unix_addr(read_sockaddr_from_user::<Platform>(sockaddr, addrlen)?)?;
        self.do_connect(fd, sockaddr)
    }
    /// Gives a filesystem-path `AF_UNIX` address its canonical spelling: made absolute against the
    /// caller's working directory, with every symlink expanded.
    ///
    /// The address table is keyed by the path string, so `bind("s")` from inside a service
    /// directory and `connect("/run/service/x/s")` (reached through a symlink) must produce the
    /// same key. Without this a daemon that `chdir`s and binds a relative name (`s6-ipcserver`) is
    /// unreachable by anyone who spells the path differently: `ECONNREFUSED`.
    fn canonicalize_unix_addr(&self, addr: SocketAddress) -> Result<SocketAddress, Errno> {
        match addr {
            SocketAddress::Unix(UnixSocketAddr::Path(path)) => {
                let resolved = self.resolve_path(path.as_str())?;
                let resolved = resolved.to_str().map_err(|_| Errno::EINVAL)?.to_string();
                let canonical = self.canonical_path_all_symlinks(resolved)?;
                Ok(SocketAddress::Unix(UnixSocketAddr::Path(canonical)))
            }
            other => Ok(other),
        }
    }

    fn do_connect(&self, sockfd: u32, sockaddr: SocketAddress) -> Result<(), Errno> {
        self.files.borrow().with_socket(
            &self.global,
            sockfd,
            |fd| {
                let addr = sockaddr.clone().inet().ok_or(Errno::EAFNOSUPPORT)?;
                self.global.connect(&self.wait_cx(), fd, addr)
            },
            |file| {
                let addr = sockaddr.clone().unix().ok_or(Errno::EAFNOSUPPORT)?;
                file.connect(self, addr)
            },
        )
    }

    /// Handle syscall `bind`
    pub(crate) fn sys_bind(
        &self,
        sockfd: i32,
        sockaddr: UserPtr<u8>,
        addrlen: usize,
    ) -> Result<(), Errno> {
        let Ok(sockfd) = u32::try_from(sockfd) else {
            return Err(Errno::EBADF);
        };
        // Binding an `AF_INET6` address succeeds and listens on nothing.
        //
        // This stack has no IPv6 transport, so an IPv6 LISTENER can never receive a packet no
        // matter what it is bound to -- accepting the bind and never delivering anything to it is
        // an accurate model of a host with IPv6 configured but no IPv6 connectivity. (Outbound is
        // different and still mapped: `connect()` to `::1`/`::ffff:a.b.c.d` reaches the v4 address
        // it names -- see `parse_sockaddr`.)
        //
        // Mapping a v6 bind onto the v4 wildcard instead is what fails: an ordinary server config
        // listens on BOTH families, so `0.0.0.0:80` and `[::]:80` would become the same address
        // and the second bind returns `EADDRINUSE`. That is what the linuxserver webtop's stock
        // nginx hit -- `bind() to [::]:80 failed (98: Address already in use)`, logged `[emerg]`,
        // so nginx exited and the image served nothing. Real Linux avoids the collision with
        // `IPV6_V6ONLY`, which this shim has no separate address space to implement.
        {
            let ptr: UserPtr<u16> = UserPtr::from_usize(sockaddr.as_usize());
            let fam = ptr.read_at_offset::<Platform>(0);
            if addrlen >= 2
                && fam.is_some_and(|f| {
                    matches!(
                        AddressFamily::try_from(u32::from(f)),
                        Ok(AddressFamily::INET6)
                    )
                })
            {
                line_util_log::debug!(tid:% = self.tid.get(), fd:% = sockfd;
                    "bind(AF_INET6): accepted as a listener nothing can reach");
                return Ok(());
            }
        }
        let sockaddr =
            self.canonicalize_unix_addr(read_sockaddr_from_user::<Platform>(sockaddr, addrlen)?)?;
        self.do_bind(sockfd, sockaddr)
    }
    fn do_bind(&self, sockfd: u32, sockaddr: SocketAddress) -> Result<(), Errno> {
        self.files.borrow().with_socket_netlink(
            &self.global,
            sockfd,
            |fd| {
                let addr = sockaddr.clone().inet().ok_or(Errno::EAFNOSUPPORT)?;
                self.global.bind(fd, addr)
            },
            |file| {
                let addr = sockaddr.clone().unix().ok_or(Errno::EAFNOSUPPORT)?;
                file.bind(self, addr)
            },
            |netlink| {
                let SocketAddress::Netlink { pid, groups } = sockaddr.clone() else {
                    return Err(Errno::EAFNOSUPPORT);
                };
                netlink.bind(pid, groups)
            },
        )
    }

    /// Handle syscall `listen`
    pub(crate) fn sys_listen(&self, sockfd: i32, backlog: u16) -> Result<(), Errno> {
        let Ok(sockfd) = u32::try_from(sockfd) else {
            return Err(Errno::EBADF);
        };
        self.do_listen(sockfd, backlog)
    }
    fn do_listen(&self, sockfd: u32, backlog: u16) -> Result<(), Errno> {
        self.files.borrow().with_socket(
            &self.global,
            sockfd,
            |fd| self.global.listen(fd, backlog),
            |file| file.listen(self, backlog, &self.global),
        )
    }

    /// Handle syscall `sendto`
    pub(crate) fn sys_sendto(
        &self,
        fd: i32,
        buf: UserPtr<u8>,
        len: usize,
        flags: SendFlags,
        addr: Option<UserPtr<u8>>,
        addrlen: u32,
    ) -> Result<usize, Errno> {
        let Ok(fd) = u32::try_from(fd) else {
            return Err(Errno::EBADF);
        };
        let sockaddr = addr
            .map(|addr| {
                self.canonicalize_unix_addr(read_sockaddr_from_user::<Platform>(
                    addr,
                    addrlen as usize,
                )?)
            })
            .transpose()?;
        let buf = buf.to_owned_slice::<Platform>(len).ok_or(Errno::EFAULT)?;
        let result = self.do_sendto(fd, &buf, flags, sockaddr);
        let preview_len = buf.len().min(64);
        line_util_log::debug!(
            tid:% = self.tid.get(),
            fd:% = fd,
            len:% = buf.len(),
            preview:? = core::str::from_utf8(&buf[..preview_len]).unwrap_or("<binary>"),
            result:? = result;
            "sys_sendto"
        );
        result
    }
    fn do_sendto(
        &self,
        sockfd: u32,
        buf: &[u8],
        flags: SendFlags,
        sockaddr: Option<SocketAddress>,
    ) -> Result<usize, Errno> {
        let res = self.files.borrow().with_socket_netlink(
            &self.global,
            sockfd,
            |fd| {
                let sockaddr = sockaddr
                    .clone()
                    .map(|addr| addr.inet().ok_or(Errno::EAFNOSUPPORT))
                    .transpose()?;
                self.global
                    .sendto(&self.wait_cx(), fd, buf, flags, sockaddr)
            },
            |file| {
                let addr = sockaddr
                    .clone()
                    .map(|addr| addr.unix().ok_or(Errno::EAFNOSUPPORT))
                    .transpose()?;
                file.sendto(self, buf, flags, addr)
            },
            |netlink| netlink.send(buf),
        );
        if let Err(Errno::EPIPE) = res
            && !flags.contains(SendFlags::NOSIGNAL)
        {
            self.send_signal(Signal::SIGPIPE, signal::siginfo_kill(Signal::SIGPIPE));
        }
        res
    }

    /// Handle syscall `sendmsg`
    pub(crate) fn sys_sendmsg(
        &self,
        fd: i32,
        msg: UserPtr<line_common_linux::UserMsgHdr>,
        flags: SendFlags,
    ) -> Result<usize, Errno> {
        let Ok(fd) = u32::try_from(fd) else {
            return Err(Errno::EBADF);
        };
        let msg = msg.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        let preview = msg
            .msg_iov
            .to_owned_slice::<Platform>(msg.msg_iovlen.min(UIO_MAXIOV))
            .and_then(|iovs| copy_iovs_to_vec::<Platform>(&iovs).ok())
            .map(|data| {
                // Full-length hex dump (bounded at 4096B so a giant payload can't blow up the
                // log line) -- a 64B preview silently hid a wire-protocol corruption past that
                // offset in a real Wayland `wl_registry.bind` message (424B) that only manifested
                // as a downstream "error in client communication" from the compositor; see the
                // `sys_sendmsg`-preview investigation this comment documents.
                let n = data.len().min(4096);
                alloc::format!("{:02x?}", &data[..n])
            });
        let result = self.do_sendmsg(fd, &msg, flags);
        line_util_log::debug!(
            tid:% = self.tid.get(),
            fd:% = fd,
            preview:? = preview,
            result:? = result;
            "sys_sendmsg"
        );
        result
    }
    /// Parses `SCM_RIGHTS` cmsgs out of a raw `msg_control` byte buffer (already copied in from
    /// user memory), resolving each donated raw fd via the same per-subsystem
    /// `crate::FilesState::run_on_raw_fd` dispatch `dup()`/`fork()` already use, then
    /// [`line::fd::Descriptors::duplicate`]-ing it into a fresh global-table entry the sender
    /// no longer owns exclusively -- exactly `dup()`'s own primitive, giving the eventual
    /// receiver (a different `Task`, possibly a different process, with its own separate raw fd
    /// table) an independent reference to the SAME underlying open file description, matching
    /// real Linux `SCM_RIGHTS` semantics. Any cmsg that isn't `SOL_SOCKET`/`SCM_RIGHTS` is
    /// ignored (Linux itself only interprets a handful of `SOL_SOCKET`-level cmsg types; none of
    /// the others line doesn't otherwise support are safety-relevant to reject outright).
    fn resolve_scm_rights_fds(&self, control: &[u8]) -> Result<ScmRightsFds<Platform, FS>, Errno> {
        let mut fds = alloc::vec::Vec::new();
        let mut specs = alloc::vec::Vec::new();
        let mut offset = 0usize;
        while offset + size_of::<CmsgHdr>() <= control.len() {
            let hdr = CmsgHdr::read_from_bytes(&control[offset..offset + size_of::<CmsgHdr>()])
                .map_err(|_| Errno::EINVAL)?;
            if hdr.cmsg_len < size_of::<CmsgHdr>() || offset + hdr.cmsg_len > control.len() {
                return Err(Errno::EINVAL);
            }
            let payload = &control[offset + size_of::<CmsgHdr>()..offset + hdr.cmsg_len];
            if hdr.cmsg_level == SOL_SOCKET && hdr.cmsg_type == SCM_RIGHTS {
                for raw_fd_bytes in payload.as_chunks::<{ size_of::<i32>() }>().0 {
                    let raw_fd = i32::read_from_bytes(raw_fd_bytes).map_err(|_| Errno::EINVAL)?;
                    let raw_fd = usize::try_from(raw_fd).map_err(|_| Errno::EBADF)?;
                    let files = self.files.borrow();
                    let any = files
                        .run_on_raw_fd(
                            raw_fd,
                            |fd| {
                                let mut dt = self.global.line.descriptor_table_mut();
                                let narrowed = dt
                                    .with_metadata(fd, |super::file::ReopenedAccess(a)| *a)
                                    .ok();
                                let dup = dt.duplicate(fd);
                                if let (Some(d), Some(a)) = (&dup, narrowed) {
                                    let _ = dt.set_fd_metadata(d, super::file::ReopenedAccess(a));
                                }
                                dup.map(AnyDupFd::Fs)
                            },
                            |fd| {
                                self.global
                                    .line
                                    .descriptor_table_mut()
                                    .duplicate(fd)
                                    .map(AnyDupFd::Net)
                            },
                            |fd| {
                                self.global
                                    .line
                                    .descriptor_table_mut()
                                    .duplicate(fd)
                                    .map(AnyDupFd::Pipes)
                            },
                            |fd| {
                                self.global
                                    .line
                                    .descriptor_table_mut()
                                    .duplicate(fd)
                                    .map(AnyDupFd::Eventfd)
                            },
                            |fd| {
                                self.global
                                    .line
                                    .descriptor_table_mut()
                                    .duplicate(fd)
                                    .map(AnyDupFd::Epoll)
                            },
                            |fd| {
                                self.global
                                    .line
                                    .descriptor_table_mut()
                                    .duplicate(fd)
                                    .map(AnyDupFd::Unix)
                            },
                            |fd| {
                                self.global
                                    .line
                                    .descriptor_table_mut()
                                    .duplicate(fd)
                                    .map(AnyDupFd::Pty)
                            },
                            |fd| {
                                self.global
                                    .line
                                    .descriptor_table_mut()
                                    .duplicate(fd)
                                    .map(AnyDupFd::Signalfd)
                            },
                            |fd| {
                                self.global
                                    .line
                                    .descriptor_table_mut()
                                    .duplicate(fd)
                                    .map(AnyDupFd::Timerfd)
                            },
                            |fd| {
                                self.global
                                    .line
                                    .descriptor_table_mut()
                                    .duplicate(fd)
                                    .map(AnyDupFd::Netlink)
                            },
                        )
                        .map_err(|_| Errno::EBADF)?
                        .ok_or(Errno::EBADF)?;
                    drop(files);
                    let (spec, refusal) = match self.scm_carry_spec(raw_fd) {
                        Ok(spec) => (spec, None),
                        Err(reason) => (None, Some(reason)),
                    };
                    if spec.is_none() {
                        line_util_log::warn!(
                            fd:% = raw_fd, kind:% = self.raw_fd_subsystem_name(raw_fd),
                            path:% = self.files.borrow().lookup_fd_path(raw_fd).and_then(|p| p.to_str().ok().map(alloc::string::String::from)).unwrap_or_default(),
                            reason:% = refusal.unwrap_or("this fd kind has no cross-process rebuild"),
                            detail:% = self.carry_refusal_detail(raw_fd);
                            "SCM_RIGHTS: this fd cannot cross a process boundary"
                        );
                    }
                    specs.push(spec);
                    fds.push(any);
                }
            }
            offset += cmsg_align(hdr.cmsg_len);
        }
        Ok((fds, specs))
    }

    fn do_sendmsg(
        &self,
        sockfd: u32,
        msg: &line_common_linux::UserMsgHdr,
        flags: SendFlags,
    ) -> Result<usize, Errno> {
        let msg_name = msg.msg_name;
        let sock_addr = if msg_name.as_usize() != 0 {
            Some(
                self.canonicalize_unix_addr(read_sockaddr_from_user::<Platform>(
                    UserPtr::from_usize(msg_name.as_usize()),
                    msg.msg_namelen as usize,
                )?)?,
            )
        } else {
            None
        };
        let control = if msg.msg_controllen == 0 {
            alloc::vec::Vec::new()
        } else {
            msg.msg_control
                .to_owned_slice::<Platform>(msg.msg_controllen)
                .ok_or(Errno::EFAULT)?
                .into_vec()
        };
        let diag_iovlen = msg.msg_iovlen;
        line_util_log::debug!(
            sockfd:% = sockfd, controllen:% = control.len(), iovlen:% = diag_iovlen;
            "diag-sendmsg"
        );
        if msg.msg_iovlen > UIO_MAXIOV {
            return Err(Errno::EMSGSIZE);
        }
        let iovs = if msg.msg_iovlen == 0 {
            None
        } else {
            Some(
                msg.msg_iov
                    .to_owned_slice::<Platform>(msg.msg_iovlen)
                    .ok_or(Errno::EFAULT)?,
            )
        };
        let res = self.files.borrow().with_socket_netlink(
            &self.global,
            sockfd,
            |fd| {
                if !control.is_empty() {
                    log_unsupported!("ancillary data is not supported on non-Unix sockets");
                    return Err(Errno::EINVAL);
                }
                let sock_addr = sock_addr
                    .clone()
                    .map(|addr| addr.inet().ok_or(Errno::EAFNOSUPPORT))
                    .transpose()?;
                let data = copy_iovs_to_vec::<Platform>(iovs.as_deref().unwrap_or_default())?;
                self.global
                    .sendto(&self.wait_cx(), fd, &data, flags, sock_addr)
            },
            |file| {
                let unix_addr = sock_addr
                    .clone()
                    .map(|addr| addr.unix().ok_or(Errno::EAFNOSUPPORT))
                    .transpose()?;
                let data = copy_iovs_to_vec::<Platform>(iovs.as_deref().unwrap_or_default())?;
                let (fds, fd_specs) = self.resolve_scm_rights_fds(&control)?;
                file.sendmsg(self, &data, flags, unix_addr, fds, fd_specs)
            },
            |netlink| {
                let data = copy_iovs_to_vec::<Platform>(iovs.as_deref().unwrap_or_default())?;
                netlink.send(&data)
            },
        );
        if let Err(Errno::EPIPE) = res
            && !flags.contains(SendFlags::NOSIGNAL)
        {
            self.send_signal(Signal::SIGPIPE, signal::siginfo_kill(Signal::SIGPIPE));
        }
        res
    }

    /// Handle syscall `sendmmsg`
    pub(crate) fn sys_sendmmsg(
        &self,
        fd: i32,
        msgvec: UserPtrMut<line_common_linux::UserMmsgHdr>,
        vlen: u32,
        flags: SendFlags,
    ) -> Result<usize, Errno> {
        let Ok(sockfd) = u32::try_from(fd) else {
            return Err(Errno::EBADF);
        };

        let vlen = (vlen as usize).min(UIO_MAXIOV);

        // Linux looks up the fd before touching vlen/msgvec, so a bogus fd
        // takes priority over a bogus msgvec pointer or vlen == 0.
        self.files.borrow().with_socket(
            &self.global,
            sockfd,
            |_| Ok::<(), Errno>(()),
            |_| Ok::<(), Errno>(()),
        )?;

        if vlen == 0 {
            return Ok(0);
        }

        let stride = core::mem::size_of::<line_common_linux::UserMmsgHdr>();
        let msg_len_off = core::mem::offset_of!(line_common_linux::UserMmsgHdr, msg_len);

        let mut sent: usize = 0;
        for i in 0..vlen {
            let bail = |e: Errno| if sent > 0 { Ok(sent) } else { Err(e) };
            let Some(mmh) = msgvec.read_at_offset::<Platform>(isize::try_from(i).unwrap()) else {
                return bail(Errno::EFAULT);
            };
            let inner = mmh.msg_hdr;
            let n = match self.do_sendmsg(sockfd, &inner, flags) {
                Ok(n) => n,
                Err(e) => return bail(e),
            };
            let msg_len_ptr =
                UserPtrMut::<u32>::from_usize(msgvec.as_usize() + i * stride + msg_len_off);
            if msg_len_ptr
                .write_at_offset::<Platform>(0, n.trunc())
                .is_none()
            {
                return bail(Errno::EFAULT);
            }
            sent += 1;
        }
        Ok(sent)
    }

    /// Handle syscall `recvfrom`
    pub(crate) fn sys_recvfrom(
        &self,
        fd: i32,
        buf: UserPtrMut<u8>,
        len: usize,
        flags: ReceiveFlags,
        addr: Option<UserPtrMut<u8>>,
        addrlen: UserPtrMut<u32>,
    ) -> Result<usize, Errno> {
        const MAX_LEN: usize = 4096;
        let Ok(sockfd) = u32::try_from(fd) else {
            return Err(Errno::EBADF);
        };
        let mut source_addr = None;
        let mut buffer = [0u8; MAX_LEN];
        let recv_buf = &mut buffer[..MAX_LEN.min(len)];
        let size = self.do_recvfrom(
            sockfd,
            recv_buf,
            flags,
            if addr.is_some() {
                Some(&mut source_addr)
            } else {
                None
            },
        );
        let size = match size {
            Ok(size) => size,
            Err(e) => {
                line_util_log::debug!(
                    tid:% = self.tid.get(),
                    fd:% = fd,
                    len:% = len,
                    result:? = Err::<usize, _>(e);
                    "sys_recvfrom"
                );
                return Err(e);
            }
        };
        let capped_size = size.min(recv_buf.len());
        let preview_len = capped_size.min(64);
        line_util_log::debug!(
            tid:% = self.tid.get(),
            fd:% = fd,
            len:% = len,
            preview:? = core::str::from_utf8(&recv_buf[..preview_len]).unwrap_or("<binary>"),
            result:? = Ok::<usize, Errno>(capped_size);
            "sys_recvfrom"
        );
        buf.copy_from_slice::<Platform>(0, &recv_buf[..capped_size])
            .ok_or(Errno::EFAULT)?;
        if let Some(src_addr) = source_addr
            && let Some(sock_ptr) = addr
        {
            let src_addr = if self.socket_is_v6(sockfd) {
                as_v6_view(src_addr)
            } else {
                src_addr
            };
            write_sockaddr_to_user::<Platform>(src_addr, sock_ptr, addrlen)?;
        }

        if flags.contains(ReceiveFlags::TRUNC) {
            // the actual message size
            Ok(size)
        } else {
            // the number of bytes copied
            Ok(capped_size)
        }
    }
    /// Receive data from a socket.
    ///
    /// `source_addr` can be provided to receive the source address if available.
    ///
    /// On success, returns the number of bytes received. Note that for datagram sockets,
    /// this may be larger than the provided buffer length as the excessive data will be truncated.
    fn do_recvfrom(
        &self,
        sockfd: u32,
        buf: &mut [u8],
        flags: ReceiveFlags,
        source_addr: Option<&mut Option<SocketAddress>>,
    ) -> Result<usize, Errno> {
        let want_source = source_addr.is_some();
        let files = self.files.borrow();
        let raw_fd = usize::try_from(sockfd).or(Err(Errno::EBADF))?;
        let (size, addr) = {
            // We need to do this cell dance because otherwise Rust can't recognize that the two
            // closures are mutually exclusive.
            let buf: core::cell::RefCell<&mut [u8]> = core::cell::RefCell::new(buf);
            files.with_socket_netlink(
                &self.global,
                raw_fd.trunc(),
                |fd| {
                    let mut addr = None;
                    // The inet ring honours PEEK but has no wait-for-full support, so WAITALL is
                    // dropped here rather than silently short-reading a caller that asked Linux
                    // for the full amount.
                    let size = self.global.receive(
                        &self.wait_cx(),
                        fd,
                        &mut buf.borrow_mut(),
                        flags.difference(ReceiveFlags::WAITALL),
                        if want_source { Some(&mut addr) } else { None },
                    )?;
                    let src_addr = addr.map(SocketAddress::Inet);
                    Ok((size, src_addr))
                },
                |entry| {
                    let mut addr = None;
                    let size = entry.recvfrom(
                        &self.global,
                        &self.wait_cx(),
                        &mut buf.borrow_mut(),
                        flags,
                        if want_source { Some(&mut addr) } else { None },
                    )?;
                    let src_addr = addr.map(SocketAddress::Unix);
                    Ok((size, src_addr))
                },
                |netlink| {
                    let size = netlink.receive(&mut buf.borrow_mut(), flags)?;
                    Ok((size, Some(SocketAddress::Netlink { pid: 0, groups: 0 })))
                },
            )?
        };

        if let (Some(source_addr), Some(addr)) = (source_addr, addr) {
            *source_addr = Some(addr);
        }
        Ok(size)
    }

    /// `do_recvfrom`'s own superset for `recvmsg`: also returns any `SCM_RIGHTS` fds delivered
    /// alongside the bytes read (always empty for a non-Unix socket, which never carries them).
    fn do_recvfrom_with_fds(
        &self,
        sockfd: u32,
        buf: &mut [u8],
        flags: ReceiveFlags,
        source_addr: Option<&mut Option<SocketAddress>>,
    ) -> Result<RecvMsgFds<Platform, FS>, Errno> {
        let want_source = source_addr.is_some();
        let files = self.files.borrow();
        let raw_fd = usize::try_from(sockfd).or(Err(Errno::EBADF))?;
        let creds_cell: core::cell::Cell<Option<line_common_linux::Ucred>> =
            core::cell::Cell::new(None);
        let (size, addr, fds) = {
            let buf: core::cell::RefCell<&mut [u8]> = core::cell::RefCell::new(buf);
            files.with_socket_netlink(
                &self.global,
                raw_fd.trunc(),
                |fd| {
                    let mut addr = None;
                    // The inet ring honours PEEK but has no wait-for-full support, so WAITALL is
                    // dropped here rather than silently short-reading a caller that asked Linux
                    // for the full amount.
                    let size = self.global.receive(
                        &self.wait_cx(),
                        fd,
                        &mut buf.borrow_mut(),
                        flags.difference(ReceiveFlags::WAITALL),
                        if want_source { Some(&mut addr) } else { None },
                    )?;
                    let src_addr = addr.map(SocketAddress::Inet);
                    Ok((size, src_addr, alloc::vec::Vec::new()))
                },
                |entry| {
                    let mut addr = None;
                    let (size, fds) = entry.recvmsg(
                        &self.wait_cx(),
                        &mut buf.borrow_mut(),
                        flags,
                        if want_source { Some(&mut addr) } else { None },
                    )?;
                    let src_addr = addr.map(SocketAddress::Unix);
                    creds_cell.set(entry.passcred_ucred());
                    Ok((size, src_addr, fds))
                },
                |netlink| {
                    let size = netlink.receive(&mut buf.borrow_mut(), flags)?;
                    let kernel_address = SocketAddress::Netlink { pid: 0, groups: 0 };
                    Ok((size, Some(kernel_address), alloc::vec::Vec::new()))
                },
            )?
        };

        if let (Some(source_addr), Some(addr)) = (source_addr, addr) {
            *source_addr = Some(addr);
        }
        Ok((size, fds, creds_cell.get()))
    }

    /// Handle syscall `recvmsg`
    pub(crate) fn sys_recvmsg(
        &self,
        fd: i32,
        msg_ptr: UserPtrMut<line_common_linux::UserMsgHdr>,
        flags: ReceiveFlags,
    ) -> Result<usize, Errno> {
        let Ok(sockfd) = u32::try_from(fd) else {
            return Err(Errno::EBADF);
        };

        line_util_log::debug!(
            tid:% = self.tid.get(),
            fd:% = sockfd,
            flags:? = flags;
            "DIAG sys_recvmsg: entry"
        );

        // CMSG_CLOEXEC is honored: do_recvmsg sets FD_CLOEXEC on every SCM_RIGHTS fd it delivers
        // when this flag is present (see AnyDupFd::insert_into's own cloexec parameter).
        //
        // `MSG_PEEK`/`MSG_WAITALL` are accepted: Linux accepts both on `AF_UNIX` stream and
        // seqpacket sockets (and on inet ones), and `unix.rs` already implemented PEEK. EINVAL
        // here made Mojo's IPC channel reject the very flags it uses. `do_recvfrom_with_fds`
        // drops WAITALL again for an inet socket, whose ring has no wait-for-full support.
        let mut supported_flags =
            ReceiveFlags::DONTWAIT | ReceiveFlags::TRUNC | ReceiveFlags::CMSG_CLOEXEC;
        if !self.global.platform.env_flag("LINE_UNIX_RECV_FIDELITY_OFF") {
            supported_flags |= ReceiveFlags::PEEK | ReceiveFlags::WAITALL;
        }
        if flags.intersects(supported_flags.complement()) {
            log_unsupported!("Unsupported recvmsg flags: {:?}", flags);
            return Err(Errno::EINVAL);
        }

        let result = self.do_recvmsg(sockfd, msg_ptr, flags);
        line_util_log::debug!(
            tid:% = self.tid.get(),
            fd:% = sockfd,
            result:? = result;
            "DIAG sys_recvmsg: returning"
        );
        result
    }
    fn do_recvmsg(
        &self,
        sockfd: u32,
        msg_ptr: UserPtrMut<line_common_linux::UserMsgHdr>,
        flags: ReceiveFlags,
    ) -> Result<usize, Errno> {
        let msg = msg_ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;

        // Copy fields out of the packed struct to avoid unaligned references.
        let msg_name = msg.msg_name;
        let msg_iov = msg.msg_iov;
        let msg_iovlen = msg.msg_iovlen;
        let msg_control = msg.msg_control;
        let msg_controllen = msg.msg_controllen;
        line_util_log::debug!(
            sockfd:% = sockfd, iovlen:% = msg_iovlen, controllen:% = msg_controllen;
            "diag-recvmsg"
        );

        if msg_iovlen > UIO_MAXIOV {
            return Err(Errno::EMSGSIZE);
        }

        let iovs = msg_iov
            .to_owned_slice::<Platform>(msg_iovlen)
            .ok_or(Errno::EFAULT)?;

        let total_iov_capacity = iovs.iter().try_fold(0usize, |capacity, iov| {
            capacity.checked_add(iov.iov_len).ok_or(Errno::EINVAL)
        })?;

        // Perform a single recv into a contiguous buffer.
        let want_source = msg_name.as_usize() != 0;
        let mut source_addr = None;
        let mut ret_flags = ReceiveFlags::empty();

        // Heap-allocate the recv buffer to avoid stack overflow for large iovecs.
        let mut buffer = alloc::vec::Vec::new();
        buffer
            .try_reserve_exact(total_iov_capacity)
            .map_err(|_| Errno::ENOMEM)?;
        buffer.resize(total_iov_capacity, 0);
        // A zero-capacity receive on a unix datagram socket still dequeues one message, and Linux
        // reports `MSG_TRUNC` when that message was non-empty. The unix layer copies nothing into
        // an empty buffer, so receive into a one-byte probe instead: the message is dequeued, and
        // `size > total_iov_capacity` marks it as non-empty. The probe byte is never copied to the
        // caller. The size reported for a truncated read is then 1, not the datagram's length.
        let mut probe = [0u8; 1];
        let recv_buf: &mut [u8] = if total_iov_capacity == 0 && self.socket_is_unix_datagram(sockfd)
        {
            &mut probe
        } else {
            &mut buffer[..]
        };
        let (size, fds, creds) = self.do_recvfrom_with_fds(
            sockfd,
            recv_buf,
            flags,
            if want_source {
                Some(&mut source_addr)
            } else {
                None
            },
        )?;

        if size > total_iov_capacity {
            ret_flags.insert(ReceiveFlags::TRUNC);
        }

        // Scatter the received data across iovecs sequentially.
        let data_to_copy = size.min(total_iov_capacity);

        // Mirrors sys_sendmsg's own full-length (bounded 4096B) hex-dump preview -- recvmsg had
        // none before this (69th pass, xfwm4/xfconf D-Bus-payload investigation), so a caller's
        // OWN outgoing method calls were visible in a debug trace but never the peer's replies,
        // making it impossible to tell "sent a request, got a real reply" apart from "sent a
        // request, reply never arrived" from logs alone. Dumped BEFORE the TRUNC/scatter logic
        // above so this always reflects the real bytes read off the wire even when the caller's
        // iovec is smaller than `size`.
        line_util_log::debug!(
            tid:% = self.tid.get(),
            fd:% = sockfd,
            preview:? = alloc::format!("{:02x?}", &recv_buf[..data_to_copy.min(4096)]);
            "DIAG sys_recvmsg: payload"
        );
        // Mirrors the `line_diag::socket_read` hook `sys_read`/`sys_readv` already carry
        // (`syscalls/file.rs`): a dedicated, comm-filterable, cheap-when-unset target so a caller
        // investigating one process's wire bytes doesn't have to pay for the whole
        // `syscalls::net` module's debug output (every socket, every process). `recvmsg` was
        // never covered by this -- real X11/Xtrans/ICE clients (Xlib, GLib's GDBusConnection) use
        // `recvmsg`, not plain `read`, so a caller who only enabled `line_diag::socket_read`
        // expecting to see an X11 connection's bytes saw nothing at all.
        if crate::diag::is_socket_read_target_comm(&self.comm.get()) {
            line_util_log::__private::tracing::event!(
                target: "line_diag::socket_read",
                line_util_log::__private::tracing::Level::DEBUG,
                tid = %self.tid.get(),
                fd = %sockfd,
                size = %size,
                preview = ?alloc::format!("{:02x?}", &recv_buf[..data_to_copy.min(4096)]),
                "DIAG sys_recvmsg: payload"
            );
        }
        let mut offset = 0usize;
        for iov in &iovs {
            if offset >= data_to_copy {
                break;
            }
            if iov.iov_len == 0 {
                continue;
            }
            let chunk = (data_to_copy - offset).min(iov.iov_len);
            iov.iov_base
                .copy_from_slice::<Platform>(0, &recv_buf[offset..offset + chunk])
                .ok_or(Errno::EFAULT)?;
            offset += chunk;
        }

        let total_received = if flags.contains(ReceiveFlags::TRUNC) {
            // the actual message size
            size
        } else {
            // the number of bytes copied
            size.min(total_iov_capacity)
        };

        // Write back source address if requested.
        if want_source {
            let addrlen_ptr = UserPtrMut::<u32>::from_usize(
                msg_ptr.as_usize()
                    + core::mem::offset_of!(line_common_linux::UserMsgHdr, msg_namelen),
            );
            if let Some(src_addr) = source_addr {
                let src_addr = if self.socket_is_v6(sockfd) {
                    as_v6_view(src_addr)
                } else {
                    src_addr
                };
                write_sockaddr_to_user::<Platform>(src_addr, msg_name, addrlen_ptr)?;
            } else {
                // No source address (e.g. connected stream socket) — zero out msg_namelen.
                addrlen_ptr
                    .write_at_offset::<Platform>(0, 0u32)
                    .ok_or(Errno::EFAULT)?;
            }
        }

        // Deliver any SCM_RIGHTS fds: allocate each a fresh raw fd number in THIS (the
        // receiving) task's own fd table -- `insert_into` is exactly `socketpair()`'s own
        // per-subsystem `insert_raw_fd` dispatch, reused here for the cross-process-donation
        // case. A fd that doesn't fit under the receiver's own RLIMIT_NOFILE is simply dropped
        // (closed) rather than failing the whole read, matching real Linux: the byte payload it
        // was sent alongside is still genuinely delivered.
        let cloexec = flags.contains(ReceiveFlags::CMSG_CLOEXEC);
        let mut written_fds = alloc::vec::Vec::new();
        // Set when a donated fd had to be dropped below, so the read can report `MSG_CTRUNC`.
        let mut dropped_fd = false;
        for fd in fds {
            let carried_spec = match &fd {
                AnyDupFd::Carried(spec) => Some(spec.clone()),
                _ => None,
            };
            let inserted = match fd {
                AnyDupFd::Carried(spec) => self.rebuild_carried_fd(&spec, cloexec),
                other => other.insert_into(&self.global.line, &self.files.borrow(), cloexec),
            };
            match inserted {
                Ok(raw_fd) => written_fds.push(raw_fd),
                Err(Errno::EMFILE) => {
                    // Linux closes an over-limit donated fd and reports `MSG_CTRUNC` rather than
                    // failing the read. Closing it also matters here for a carried unix socket:
                    // the hold its sender counted is only released when this fd is adopted or
                    // dropped, so an unrebuilt spec leaks its shared connection slot for the
                    // whole session.
                    if let Some(spec) = carried_spec {
                        crate::syscalls::unix::UnixSocket::release_unadopted_carry(
                            &self.global,
                            &spec,
                        );
                    }
                }
                Err(e) => {
                    // The `EMFILE` rule above, generalized to EVERY way a donated fd can fail to
                    // be rebuilt: the fd is DROPPED and the read still succeeds (with
                    // `MSG_CTRUNC`), never turned into `recvmsg`'s own errno. The bytes were
                    // already consumed from the socket by the time we get here, so returning `Err`
                    // loses a perfectly good message -- which is exactly what killed every
                    // Chromium child: one un-rebuildable memfd made the child's Mojo `recvmsg`
                    // answer ENOENT, so the invitation was never seen and the child terminated
                    // itself after 15 s. Linux behaves this way for a reason: an ancillary
                    // failure is never a transport failure.
                    if let Some(spec) = carried_spec {
                        line_util_log::warn!(
                            "recvmsg: rebuilding a carried SCM_RIGHTS fd failed errno={e:?} spec={spec}"
                        );
                        crate::syscalls::unix::UnixSocket::release_unadopted_carry(
                            &self.global,
                            &spec,
                        );
                    }
                    dropped_fd = true;
                }
            }
        }

        let controllen_offset =
            core::mem::offset_of!(line_common_linux::UserMsgHdr, msg_controllen);
        let controllen_ptr =
            UserPtrMut::<usize>::from_usize(msg_ptr.as_usize() + controllen_offset);
        // Ancillary data: SCM_RIGHTS fds, then SCM_CREDENTIALS if SO_PASSCRED is on.
        let mut out = alloc::vec::Vec::new();
        if !written_fds.is_empty() {
            let payload_len = written_fds.len() * size_of::<i32>();
            let hdr = CmsgHdr {
                cmsg_len: size_of::<CmsgHdr>() + payload_len,
                cmsg_level: SOL_SOCKET,
                cmsg_type: SCM_RIGHTS,
            };
            out.extend_from_slice(hdr.as_bytes());
            for raw_fd in &written_fds {
                out.extend_from_slice(&i32::try_from(*raw_fd).unwrap_or(-1).to_ne_bytes());
            }
        }
        if let Some(cred) = creds {
            let pad = cmsg_align(out.len()) - out.len();
            out.resize(out.len() + pad, 0);
            let hdr = CmsgHdr {
                cmsg_len: size_of::<CmsgHdr>() + 12,
                cmsg_level: SOL_SOCKET,
                cmsg_type: SCM_CREDENTIALS,
            };
            out.extend_from_slice(hdr.as_bytes());
            out.extend_from_slice(&cred.pid.to_ne_bytes());
            out.extend_from_slice(&cred.uid.to_ne_bytes());
            out.extend_from_slice(&cred.gid.to_ne_bytes());
        }
        // A caller with `SO_PASSCRED` on but no control buffer (`msg_control` NULL) must still get
        // its bytes: Linux drops the ancillary data and raises `MSG_CTRUNC`, it does not fail the
        // read. Without this the first `recvmsg` after `SO_PASSCRED` started taking effect would
        // fault writing the cmsg through a NULL pointer.
        let control_capacity = if msg_control.as_usize() == 0 {
            0
        } else {
            msg_controllen
        };
        if out.is_empty() {
            controllen_ptr
                .write_at_offset::<Platform>(0, 0)
                .ok_or(Errno::EFAULT)?;
        } else {
            let written = out.len().min(control_capacity);
            if written < out.len() {
                ret_flags.insert(ReceiveFlags::CTRUNC);
                // Linux's `scm_detach_fds` installs only the fds that FIT and closes the rest;
                // leaving them open leaks one descriptor per truncated message, and for a carried
                // unix socket it also keeps the sender's shared-connection hold counted (a hold
                // only goes away when the fd is adopted or dropped), so the slot never frees.
                let delivered =
                    control_capacity.saturating_sub(size_of::<CmsgHdr>()) / size_of::<i32>();
                for raw_fd in written_fds.iter().skip(delivered) {
                    if let Ok(fd) = i32::try_from(*raw_fd) {
                        let _ = self.sys_close(fd);
                    }
                }
            }
            if written > 0 {
                UserPtrMut::<u8>::from_usize(msg_control.as_usize())
                    .copy_from_slice::<Platform>(0, &out[..written])
                    .ok_or(Errno::EFAULT)?;
            }
            controllen_ptr
                .write_at_offset::<Platform>(0, written)
                .ok_or(Errno::EFAULT)?;
        }

        // Write back msg_flags with any status flags (e.g. MSG_TRUNC).
        let flags_offset = core::mem::offset_of!(line_common_linux::UserMsgHdr, msg_flags);
        let flags_ptr = UserPtrMut::<ReceiveFlags>::from_usize(msg_ptr.as_usize() + flags_offset);
        let out_flags = if dropped_fd {
            ret_flags | ReceiveFlags::CTRUNC
        } else {
            ret_flags
        };
        flags_ptr
            .write_at_offset::<Platform>(0, out_flags)
            .ok_or(Errno::EFAULT)?;

        Ok(total_received)
    }

    /// Handle syscall `recvmmsg`
    pub(crate) fn sys_recvmmsg(
        &self,
        fd: i32,
        msgvec: UserPtrMut<line_common_linux::UserMmsgHdr>,
        vlen: u32,
        flags: ReceiveFlags,
        timeout: line_common_linux::TimeParam,
    ) -> Result<usize, Errno> {
        let supported_flags =
            ReceiveFlags::DONTWAIT | ReceiveFlags::TRUNC | ReceiveFlags::WAITFORONE;
        if flags.intersects(supported_flags.complement()) {
            log_unsupported!("Unsupported recvmmsg flags: {:?}", flags);
            return Err(Errno::EINVAL);
        }

        // Linux's `do_recvmmsg` validates the timespec before looking up the fd,
        // so a bad timeout takes precedence over EBADF.
        let timeout_duration = timeout.read::<Platform>()?;

        let Ok(sockfd) = u32::try_from(fd) else {
            return Err(Errno::EBADF);
        };

        let vlen = vlen as usize;

        // Linux looks up the fd before touching vlen/msgvec, so a bogus fd
        // takes priority over a bogus msgvec pointer or vlen == 0.
        let inet_proxy = self.files.borrow().with_socket(
            &self.global,
            sockfd,
            |fd| self.global.get_proxy(fd).map(Some),
            |_| Ok(None),
        )?;

        if vlen == 0 {
            return Ok(0);
        }

        // A `None` deadline means either no user-supplied timeout or a saturating overflow
        // — both are treated as "no deadline".
        let deadline = timeout_duration.and_then(|d| self.global.platform.now().checked_add(d));

        let stride = size_of::<UserMmsgHdr>();
        let msg_len_off = offset_of!(UserMmsgHdr, msg_len);
        let msgvec_base = msgvec.as_usize();
        let msgvec_len = vlen.checked_mul(stride).ok_or(Errno::EFAULT)?;
        if msgvec_base.checked_add(msgvec_len).is_none() {
            return Err(Errno::EFAULT);
        }

        // WAITFORONE is mmsg-only; the inner recvmsg doesn't recognize it.
        let waitforone = flags.contains(ReceiveFlags::WAITFORONE);
        let mut iter_flags = flags.difference(ReceiveFlags::WAITFORONE);
        let mut received: usize = 0;
        let mut last_err: Option<Errno> = None;
        let mut async_error_to_restore = None;
        for i in 0..vlen {
            let base = msgvec_base + i * stride;
            let inner_ptr = UserPtrMut::<UserMsgHdr>::from_usize(base);
            let n = match self.do_recvmsg(sockfd, inner_ptr, iter_flags) {
                Ok(n) => n,
                Err(e) => {
                    if received > 0 {
                        async_error_to_restore = e.try_into().ok();
                    }
                    last_err = Some(e);
                    break;
                }
            };
            let msg_len_ptr = UserPtrMut::<u32>::from_usize(base + msg_len_off);
            if msg_len_ptr
                .write_at_offset::<Platform>(0, n.trunc())
                .is_none()
            {
                last_err = Some(Errno::EFAULT);
                break;
            }
            received += 1;
            if waitforone {
                iter_flags.insert(ReceiveFlags::DONTWAIT);
            }

            // Per the man page, the timeout is checked only after the receipt of each datagram.
            if let Some(deadline) = deadline
                && self.global.platform.now() >= deadline
            {
                break;
            }
        }

        if received == 0 {
            // The only way to exit the loop with received=0 is via an inner
            // recvmsg error; EAGAIN is the conservative fallback for the
            // structurally unreachable case.
            return Err(last_err.unwrap_or(Errno::EAGAIN));
        }

        // Stash the suppressed async socket error back onto the socket.
        if let (Some(async_error), Some(proxy)) = (async_error_to_restore, inet_proxy) {
            proxy.set_async_error(async_error);
        }

        // Match Linux's `__sys_recvmmsg`: the remaining timespec is only
        // written back when at least one datagram was received. A write
        // EFAULT here overrides the success return, mirroring Linux.
        let remaining = deadline
            .and_then(|d| d.checked_duration_since(&self.global.platform.now()))
            .unwrap_or(core::time::Duration::ZERO);
        timeout.write::<Platform>(remaining)?;

        Ok(received)
    }

    pub(crate) fn sys_setsockopt(
        &self,
        sockfd: i32,
        level: u32,
        optname: u32,
        optval: UserPtr<u8>,
        optlen: usize,
    ) -> Result<(), Errno> {
        const SOL_SOCKET: u32 = 1;
        const SO_PASSCRED: u32 = 16;
        let Ok(sockfd) = u32::try_from(sockfd) else {
            return Err(Errno::EBADF);
        };
        // `ENOPROTOOPT`, not `EINVAL` -- same contract as `sys_getsockopt`, whose own comment
        // records the failure that exposed it.
        // `SO_PASSCRED` only has meaning on `AF_UNIX`, where `unix.rs` stores the flag and
        // `recvmsg` then attaches an `SCM_CREDENTIALS` cmsg carrying the sender's credentials.
        // Dispatching it there is what makes the option take effect; returning `Ok(())` here
        // without dispatching is what kept it a no-op, leaving `passcred` false forever so a
        // receiver that enabled it -- Chromium's crashpad handler -- never received the cmsg it
        // asked for and gave up with "missing credentials".
        //
        // Every other family has no credential passing to turn on, so it keeps accepting the
        // option while ignoring it: inet's own `setsockopt` answers `Ok(())` for it, and netlink
        // (which reaches neither arm) must keep doing the same rather than start failing.
        if level == SOL_SOCKET && optname == SO_PASSCRED {
            return match self.do_setsockopt(
                sockfd,
                SocketOptionName::Socket(SocketOption::PASSCRED),
                optval,
                optlen,
            ) {
                Err(Errno::EOPNOTSUPP | Errno::ENOPROTOOPT) => Ok(()),
                other => other,
            };
        }
        let optname = SocketOptionName::try_from(level, optname).ok_or_else(|| {
            log_unsupported!("setsockopt(level = {level}, optname = {optname})");
            Errno::ENOPROTOOPT
        })?;
        self.do_setsockopt(sockfd, optname, optval, optlen)
    }
    fn do_setsockopt(
        &self,
        sockfd: u32,
        optname: SocketOptionName,
        optval: UserPtr<u8>,
        optlen: usize,
    ) -> Result<(), Errno> {
        self.files.borrow().with_socket(
            &self.global,
            sockfd,
            |fd| self.global.setsockopt(fd, optname, optval, optlen),
            |file| file.setsockopt(&self.global, optname, optval, optlen),
        )
    }

    /// Handle syscall `getsockopt`
    pub(crate) fn sys_getsockopt(
        &self,
        sockfd: i32,
        level: u32,
        optname: u32,
        optval: UserPtrMut<u8>,
        optlen: UserPtrMut<u32>,
    ) -> Result<(), Errno> {
        let Ok(sockfd) = u32::try_from(sockfd) else {
            return Err(Errno::EBADF);
        };
        // `ENOPROTOOPT`, not `EINVAL`. Callers branch on exactly this distinction: `ENOPROTOOPT`
        // means "this kernel does not know that option", which every portable caller is written
        // to shrug off, while `EINVAL` means "your arguments are malformed", which is a bug on
        // the caller's side and is escalated as a hard error. Linux itself answers an unknown
        // level/optname with `ENOPROTOOPT`.
        //
        // Found via a real failure, not by reading the manual: `getsockopt(SOL_SOCKET, 77)` is
        // `SO_PEERPIDFD` (Linux 6.5+), which zbus queries to identify a D-Bus peer without a
        // pid-reuse race. On any older kernel it returns `ENOPROTOOPT` and zbus falls back to
        // `SO_PEERCRED`, which this shim already implements and answers correctly. Returning
        // `EINVAL` instead turned that optional probe into a fatal transport error, surfacing to
        // the user as `D-Bus error: I/O error: Invalid argument (os error 22)` -- which is how a
        // MATE desktop under Line lost ALL icon and image decoding: GdkPixbuf delegates to
        // glycin, glycin decodes out-of-process over a D-Bus peer connection, so every PNG load
        // failed and `mate-panel` aborted outright (`Gtk:ERROR ... ensure_surface_for_gicon`)
        // while `marco` respawned in a loop.
        let optname = SocketOptionName::try_from(level, optname).ok_or_else(|| {
            log_unsupported!("getsockopt(level = {level}, optname = {optname})");
            Errno::ENOPROTOOPT
        })?;
        let len = optlen.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        if len > i32::MAX as u32 {
            return Err(Errno::EINVAL);
        }
        let new_len = self.do_getsockopt(sockfd, optname, optval, len);
        line_util_log::debug!(
            tid:% = self.tid.get(),
            sockfd:% = sockfd,
            optname:? = optname,
            result:? = new_len;
            "sys_getsockopt"
        );
        let new_len = new_len?;
        optlen
            .write_at_offset::<Platform>(0, new_len.trunc())
            .ok_or(Errno::EFAULT)?;
        Ok(())
    }
    /// Actual implementation of `getsockopt`
    ///
    /// Returns the length of the option value written to `optval` on success.
    fn do_getsockopt(
        &self,
        sockfd: u32,
        optname: SocketOptionName,
        optval: UserPtrMut<u8>,
        len: u32,
    ) -> Result<usize, Errno> {
        self.files.borrow().with_socket(
            &self.global,
            sockfd,
            |fd| self.global.getsockopt(fd, optname, optval, len),
            |file| file.getsockopt(&self.global, optname, optval, len),
        )
    }

    /// Handle syscall `getsockname`
    pub(crate) fn sys_getsockname(
        &self,
        sockfd: i32,
        addr: UserPtrMut<u8>,
        addrlen: UserPtrMut<u32>,
    ) -> Result<(), Errno> {
        let Ok(sockfd) = u32::try_from(sockfd) else {
            return Err(Errno::EBADF);
        };
        let mut sockaddr = self.do_getsockname(sockfd)?;
        if self.socket_is_v6(sockfd) {
            sockaddr = as_v6_view(sockaddr);
        }
        write_sockaddr_to_user::<Platform>(sockaddr, addr, addrlen)
    }
    fn do_getsockname(&self, sockfd: u32) -> Result<SocketAddress, Errno> {
        self.files.borrow().with_socket_netlink(
            &self.global,
            sockfd,
            |fd| {
                self.global
                    .net_lock()
                    .get_local_addr(fd)
                    .map(SocketAddress::Inet)
                    .map_err(Errno::from)
            },
            |unix| Ok(SocketAddress::Unix(unix.get_local_addr())),
            |netlink| {
                let (pid, groups) = netlink.local_addr();
                Ok(SocketAddress::Netlink { pid, groups })
            },
        )
    }

    /// Handle syscall `getpeername`
    pub(crate) fn sys_getpeername(
        &self,
        sockfd: i32,
        addr: UserPtrMut<u8>,
        addrlen: UserPtrMut<u32>,
    ) -> Result<(), Errno> {
        let Ok(sockfd) = u32::try_from(sockfd) else {
            return Err(Errno::EBADF);
        };
        let mut sockaddr = self.do_getpeername(sockfd)?;
        if self.socket_is_v6(sockfd) {
            sockaddr = as_v6_view(sockaddr);
        }
        write_sockaddr_to_user::<Platform>(sockaddr, addr, addrlen)
    }
    fn do_getpeername(&self, sockfd: u32) -> Result<SocketAddress, Errno> {
        self.files.borrow().with_socket(
            &self.global,
            sockfd,
            |fd| {
                self.global
                    .net_lock()
                    .get_remote_addr(fd)
                    .map(SocketAddress::Inet)
                    .map_err(Errno::from)
            },
            |file| {
                file.get_peer_addr()
                    .ok_or(Errno::ENOTCONN)
                    .map(SocketAddress::Unix)
            },
        )
    }

    /// Handle syscall `shutdown`
    pub(crate) fn sys_shutdown(&self, sockfd: i32, how: i32) -> Result<(), Errno> {
        let Ok(sockfd) = u32::try_from(sockfd) else {
            return Err(Errno::EBADF);
        };
        self.do_shutdown(sockfd, how)
    }
    fn do_shutdown(&self, sockfd: u32, how: i32) -> Result<(), Errno> {
        // Linux validates the fd (EBADF, ENOTSOCK) before `how` (EINVAL),
        // so resolve the socket through `with_socket` first and validate `how`
        // only inside the matching branch.
        self.files.borrow().with_socket(
            &self.global,
            sockfd,
            |fd| {
                let how = ShutdownHow::try_from(how).map_err(|_| Errno::EINVAL)?;
                self.global.shutdown(fd, how)
            },
            |file| {
                let how = ShutdownHow::try_from(how).map_err(|_| Errno::EINVAL)?;
                file.shutdown(how);
                Ok(())
            },
        )
    }
}

#[cfg(target_os = "linux")]
#[cfg(test)]
mod tests {
    use core::net::SocketAddr;

    type TestTask = crate::Task<
        crate::syscalls::tests::TestPlatform,
        crate::DefaultFS<crate::syscalls::tests::TestPlatform>,
    >;

    use alloc::string::ToString as _;
    use line::utils::TruncateExt as _;
    use line_common_linux::{
        AddressFamily, ReceiveFlags, SendFlags, SockFlags, SockType, SocketOption,
        SocketOptionName, TcpOption, errno::Errno,
    };
    use zerocopy::FromZeros as _;

    use super::SocketAddress;
    use crate::{
        UserPtr, UserPtrMut,
        syscalls::{
            net::{CSockInetAddr, CSockNetlinkAddr, read_sockaddr_from_user},
            tests::{init_platform, init_tun_platform},
        },
    };

    extern crate alloc;
    extern crate std;

    // Compile-time layout check: UserMsgHdr must match Linux's struct user_msghdr.
    const _USER_MSG_HDR_SIZE: () = assert!(
        core::mem::size_of::<line_common_linux::UserMsgHdr>()
            == core::mem::size_of::<libc::msghdr>()
    );

    const TUN_IP_ADDR: [u8; 4] = [10, 0, 0, 2];
    const TUN_IP_ADDR_STR: &str = "10.0.0.2";
    const TUN_DEVICE_NAME: &str = "tun99";
    const SERVER_PORT: u16 = 8080;
    const CLIENT_PORT: u16 = 8081;

    /// Regression test: a sockaddr with `sa_family` set to `AF_INET6` used to unconditionally
    /// panic (`todo!("unsupported family {family:?}")`) in `read_sockaddr_from_user`, crashing
    /// the whole runner -- reachable from any guest `connect`/`bind`/`sendto`/`sendmsg` call,
    /// independent of which family the fd itself was created with (e.g. IPv6 being the default
    /// result of DNS resolution on many systems, or a mismatched sockaddr passed to an unrelated
    /// fd). `AddressFamily` is a closed, 4-variant enum (any other wire value already correctly
    /// fails with `EAFNOSUPPORT` above the old panic site), so `INET6` is the only variant that
    /// reaches the shim but is genuinely unimplemented; IPv6 is now served (v4-mapped), so a truncated `sockaddr_in6`
    /// must fail cleanly with `EINVAL`, not panic.
    #[test]
    fn read_sockaddr_from_user_rejects_unsupported_families_instead_of_panicking() {
        let mut buf = [0u8; core::mem::size_of::<CSockInetAddr>()];
        buf[..2].copy_from_slice(&(AddressFamily::INET6 as u16).to_ne_bytes());
        let result = read_sockaddr_from_user::<crate::syscalls::tests::TestPlatform>(
            UserPtr::from_usize(buf.as_ptr() as usize),
            buf.len(),
        );
        assert_eq!(
            result.unwrap_err(),
            Errno::EINVAL,
            "a truncated AF_INET6 sockaddr must fail cleanly, not panic"
        );
    }

    /// `AF_NETLINK` is a genuinely supported family (the udev `NETLINK_KOBJECT_UEVENT` shim in
    /// `netlink.rs` routes `socket`/`bind`/`getsockname` through here), so `read_sockaddr_from_user`
    /// must parse a `sockaddr_nl` into `SocketAddress::Netlink { pid, groups }` -- not reject it
    /// (and never panic). Guards against regressing the netlink support added for the XFCE/udev
    /// session binder.
    #[test]
    fn read_sockaddr_from_user_parses_supported_netlink_family() {
        let mut buf = [0u8; core::mem::size_of::<CSockNetlinkAddr>()];
        buf[..2].copy_from_slice(&(AddressFamily::NETLINK as u16).to_ne_bytes());
        let result = read_sockaddr_from_user::<crate::syscalls::tests::TestPlatform>(
            UserPtr::from_usize(buf.as_ptr() as usize),
            buf.len(),
        );
        assert_eq!(
            result.expect("AF_NETLINK must parse, not reject or panic"),
            SocketAddress::Netlink { pid: 0, groups: 0 }
        );
    }

    /// Regression test: `socket(AF_INET, ...)` used to unconditionally panic
    /// (`unimplemented!()`) when `insert_raw_fd` failed because the fd table was at its
    /// `RLIMIT_NOFILE`/shim-wide limit -- an ordinary, guest-triggerable condition (e.g. a
    /// server hitting its fd limit under load, or a guest explicitly lowering its own
    /// `RLIMIT_NOFILE`), not something that should crash the runner. Confirms it now returns
    /// `EMFILE`, matching the already-correct `AddressFamily::UNIX` sibling arm right below the
    /// old panic site.
    #[test]
    fn socket_fails_with_emfile_instead_of_panicking_at_the_fd_limit() {
        use line_common_linux::{Rlimit, RlimitResource};

        let task = init_platform(None);

        let cur = task
            .do_prlimit(RlimitResource::NOFILE, None)
            .expect("getrlimit(NOFILE) failed");
        let probe_fd = task.sys_dup(0, None, None).expect("probe dup failed");
        task.do_prlimit(
            RlimitResource::NOFILE,
            Some(Rlimit {
                rlim_cur: probe_fd as usize + 1,
                rlim_max: cur.rlim_max,
            }),
        )
        .expect("lowering NOFILE cur limit should succeed");

        let err = task
            .do_socket(AddressFamily::INET, SockType::Stream, SockFlags::empty(), 0)
            .expect_err("socket() at the fd limit must fail cleanly, not panic");
        assert_eq!(err, Errno::EMFILE);
    }

    fn close_socket(task: &TestTask, fd: u32) {
        task.sys_close(i32::try_from(fd).unwrap())
            .expect("close socket failed");
    }

    /// Helper to read SO_ERROR from a socket via getsockopt.
    /// Returns the errno integer value (0 means no error).
    fn get_so_error(task: &TestTask, sockfd: u32) -> u32 {
        let mut optval: u32 = 0xDEAD;
        let len = task
            .do_getsockopt(
                sockfd,
                SocketOptionName::Socket(SocketOption::ERROR),
                UserPtrMut::from_usize((&raw mut optval).cast::<u8>() as usize),
                core::mem::size_of::<u32>().trunc(),
            )
            .expect("getsockopt SO_ERROR failed");
        assert_eq!(len, core::mem::size_of::<u32>());
        optval
    }

    fn epoll_add(task: &TestTask, epfd: i32, target_fd: u32, events: line::event::Events) {
        let ev = line_common_linux::EpollEvent {
            events: events.bits(),
            data: u64::from(target_fd),
        };
        let ev_ptr = (&raw const ev).cast::<line_common_linux::EpollEvent>();
        let ev_const = UserPtr::from_usize(ev_ptr as usize);
        task.sys_epoll_ctl(
            epfd,
            line_common_linux::EpollOp::EpollCtlAdd,
            i32::try_from(target_fd).unwrap(),
            ev_const,
        )
        .expect("epoll_ctl add server failed");
    }

    fn epoll_wait(
        task: &TestTask,
        epfd: i32,
        events: &mut [line_common_linux::EpollEvent],
    ) -> usize {
        let events_ptr = UserPtrMut::from_usize(events.as_mut_ptr() as usize);
        task.sys_epoll_pwait(epfd, events_ptr, events.len().trunc(), -1, None, 0)
            .expect("epoll_wait failed")
    }

    fn test_tcp_socket_as_server(
        task: &TestTask,
        ip: [u8; 4],
        port: u16,
        is_nonblocking: bool,
        test_trunc: bool,
        option: &'static str,
    ) {
        let server = task
            .do_socket(
                AddressFamily::INET,
                SockType::Stream,
                if is_nonblocking {
                    SockFlags::NONBLOCK
                } else {
                    SockFlags::empty()
                },
                0,
            )
            .unwrap();
        let server_sockaddr = SocketAddress::Inet(SocketAddr::V4(core::net::SocketAddrV4::new(
            core::net::Ipv4Addr::from(ip),
            port,
        )));
        task.do_bind(server, server_sockaddr.clone())
            .expect("Failed to bind socket");
        task.do_listen(server, 1)
            .expect("Failed to listen on socket");

        // Create an epoll instance and register the server fd for EPOLLIN
        let epfd = task
            .sys_epoll_create(line_common_linux::EpollCreateFlags::empty())
            .expect("failed to create epoll");
        let epfd = i32::try_from(epfd).unwrap();
        epoll_add(task, epfd, server, line::event::Events::IN);

        let buf = "Hello, world!";
        let child_handle = std::thread::spawn(move || {
            std::thread::sleep(core::time::Duration::from_millis(200)); // Give server time to start
            match option {
                "sendto" | "sendmsg" => std::process::Command::new("nc")
                    .args([
                        "-w", // timeout for connects and final net reads
                        "1",
                        TUN_IP_ADDR_STR,
                        SERVER_PORT.to_string().as_str(),
                    ])
                    .stdout(std::process::Stdio::piped())
                    .output(),
                "recvfrom" | "recvmsg" => std::process::Command::new("sh")
                    .args([
                        "-c",
                        &alloc::format!(
                            "echo -n '{buf}' | nc -w 1 {TUN_IP_ADDR_STR} {SERVER_PORT}",
                        ),
                    ])
                    .output(),
                _ => panic!("Unknown option"),
            }
        });

        if is_nonblocking {
            // wait on epoll for server to be readable (incoming connection)
            let mut events = [line_common_linux::EpollEvent { events: 0, data: 0 }; 2];
            let n = epoll_wait(task, epfd, &mut events);
            assert_eq!(n, 1);
            for ev in &events[..n] {
                let events = ev.events;
                assert!(events & line::event::Events::IN.bits() != 0);
            }
        }

        let mut remote_addr = super::SocketAddress::default();
        let client_fd = task
            .do_accept(
                server,
                Some(&mut remote_addr),
                if is_nonblocking {
                    SockFlags::NONBLOCK
                } else {
                    SockFlags::empty()
                },
            )
            .expect("Failed to accept connection");
        assert_eq!(server_sockaddr, task.do_getsockname(client_fd).unwrap());
        assert_eq!(remote_addr, task.do_getpeername(client_fd).unwrap());
        let super::SocketAddress::Inet(SocketAddr::V4(remote_addr)) = remote_addr else {
            panic!("Expected IPv4 address");
        };
        assert_eq!(remote_addr.ip().octets(), [10, 0, 0, 1]);
        assert_ne!(remote_addr.port(), 0);

        match option {
            "sendto" => {
                let n = task
                    .do_sendto(client_fd, buf.as_bytes(), SendFlags::empty(), None)
                    .expect("Failed to send data");
                assert_eq!(n, buf.len());
                let output = child_handle
                    .join()
                    .unwrap()
                    .expect("Failed to wait for client");
                let stdout = alloc::string::String::from_utf8_lossy(&output.stdout);
                assert_eq!(stdout, buf);
            }
            "sendmsg" => {
                let buf1 = "Hello,";
                let buf2 = " world!\n";
                let iovec = [
                    line_common_linux::IoVec {
                        iov_base: UserPtrMut::from_usize(buf1.as_ptr().expose_provenance()),
                        iov_len: buf1.len(),
                    },
                    line_common_linux::IoVec {
                        iov_base: UserPtrMut::from_usize(buf2.as_ptr().expose_provenance()),
                        iov_len: buf2.len(),
                    },
                ];
                let hdr = {
                    let mut h = line_common_linux::UserMsgHdr::new_zeroed();
                    h.msg_iov = UserPtr::from_usize(iovec.as_ptr() as usize);
                    h.msg_iovlen = iovec.len();
                    h
                };
                assert_eq!(
                    task.do_sendmsg(client_fd, &hdr, SendFlags::empty())
                        .expect("Failed to sendmsg"),
                    buf1.len() + buf2.len()
                );
                let output = child_handle
                    .join()
                    .unwrap()
                    .expect("Failed to wait for client");
                let stdout = alloc::string::String::from_utf8_lossy(&output.stdout);
                assert_eq!(stdout, alloc::format!("{buf1}{buf2}"));
            }
            "recvfrom" | "recvmsg" => {
                if is_nonblocking {
                    epoll_add(task, epfd, client_fd, line::event::Events::IN);
                    let mut events = [line_common_linux::EpollEvent { events: 0, data: 0 }; 2];
                    let n = epoll_wait(task, epfd, &mut events);
                    for ev in &events[..n] {
                        assert!(ev.events & line::event::Events::IN.bits() != 0);
                        let fd = u32::try_from(ev.data).unwrap();
                        assert_eq!(fd, client_fd);
                    }
                }
                let mut recv_buf = [0u8; 48];
                let flags = if test_trunc {
                    ReceiveFlags::TRUNC
                } else {
                    ReceiveFlags::empty()
                };
                let n = match option {
                    "recvfrom" => task
                        .do_recvfrom(client_fd, &mut recv_buf, flags, None)
                        .expect("Failed to receive data"),
                    "recvmsg" => {
                        let iovec = [line_common_linux::IoVec {
                            iov_base: UserPtrMut::from_usize(
                                recv_buf.as_mut_ptr().expose_provenance(),
                            ),
                            iov_len: recv_buf.len(),
                        }];
                        let mut msg_hdr = line_common_linux::UserMsgHdr::new_zeroed();
                        msg_hdr.msg_iov = UserPtr::from_usize(iovec.as_ptr() as usize);
                        msg_hdr.msg_iovlen = iovec.len();
                        let msg_ptr = UserPtrMut::from_usize(&raw mut msg_hdr as usize);
                        task.sys_recvmsg(i32::try_from(client_fd).unwrap(), msg_ptr, flags)
                            .expect("failed to recvmsg")
                    }
                    _ => unreachable!(),
                };
                if test_trunc {
                    assert!(recv_buf.iter().all(|&b| b == 0)); // buf remains unchanged
                } else {
                    assert_eq!(recv_buf[..n], buf.as_bytes()[..n]);
                }
                assert_eq!(n, buf.len()); // even with truncation, it returns the actual length
                let _ = child_handle.join().expect("Failed to wait for client");
            }
            _ => panic!("Unknown option"),
        }

        close_socket(task, client_fd);
        close_socket(task, server);
    }

    fn test_tcp_socket_with_external_client(port: u16, is_nonblocking: bool, test_trunc: bool) {
        // A host without a usable TUN device is a missing capability, not a shim defect, so the
        // TUN-backed tests report as skipped there instead of failing (see `init_tun_platform`).
        let Some(task) = init_tun_platform(TUN_DEVICE_NAME) else {
            return;
        };
        test_tcp_socket_as_server(
            &task,
            TUN_IP_ADDR,
            port,
            is_nonblocking,
            test_trunc,
            "recvfrom",
        );
        test_tcp_socket_as_server(
            &task,
            TUN_IP_ADDR,
            port,
            is_nonblocking,
            test_trunc,
            "recvmsg",
        );
    }

    fn test_tcp_socket_send(is_nonblocking: bool, test_trunc: bool) {
        // A host without a usable TUN device is a missing capability, not a shim defect, so the
        // TUN-backed tests report as skipped there instead of failing (see `init_tun_platform`).
        let Some(task) = init_tun_platform(TUN_DEVICE_NAME) else {
            return;
        };
        test_tcp_socket_as_server(
            &task,
            TUN_IP_ADDR,
            SERVER_PORT,
            is_nonblocking,
            test_trunc,
            "sendto",
        );
        test_tcp_socket_as_server(
            &task,
            TUN_IP_ADDR,
            SERVER_PORT,
            is_nonblocking,
            test_trunc,
            "sendmsg",
        );
    }

    #[test]
    fn test_tun_blocking_send_tcp_socket() {
        test_tcp_socket_send(false, false);
    }

    #[test]
    fn test_tun_nonblocking_send_tcp_socket() {
        test_tcp_socket_send(true, false);
    }

    #[test]
    fn test_tun_blocking_recvfrom_tcp_socket() {
        test_tcp_socket_with_external_client(SERVER_PORT, false, false);
    }

    #[test]
    fn test_tun_nonblocking_recvfrom_tcp_socket() {
        test_tcp_socket_with_external_client(SERVER_PORT, true, false);
    }

    #[test]
    fn test_tun_blocking_recvfrom_tcp_socket_with_truncation() {
        test_tcp_socket_with_external_client(SERVER_PORT, false, true);
    }

    #[test]
    fn test_tun_tcp_connection_refused() {
        // A host without a usable TUN device is a missing capability, not a shim defect, so the
        // TUN-backed tests report as skipped there instead of failing (see `init_tun_platform`).
        let Some(task) = init_tun_platform(TUN_DEVICE_NAME) else {
            return;
        };
        let socket_fd = task
            .do_socket(AddressFamily::INET, SockType::Stream, SockFlags::empty(), 0)
            .expect("failed to create socket");
        let socket_fd2 = task
            .sys_dup(i32::try_from(socket_fd).unwrap(), None, None)
            .unwrap();

        close_socket(&task, socket_fd);
        let err = task
            .do_connect(
                socket_fd2,
                SocketAddress::Inet(SocketAddr::V4(core::net::SocketAddrV4::new(
                    core::net::Ipv4Addr::from([10, 0, 0, 1]),
                    SERVER_PORT,
                ))),
            )
            .unwrap_err();
        assert_eq!(err, line_common_linux::errno::Errno::ECONNREFUSED);

        let so_err = get_so_error(&task, socket_fd2);
        assert_eq!(so_err, i32::from(Errno::ECONNREFUSED).cast_unsigned());

        // Second read should be cleared (self-clearing semantics)
        assert_eq!(get_so_error(&task, socket_fd2), 0);
    }

    #[test]
    fn test_tun_tcp_socket_as_client() {
        // A host without a usable TUN device is a missing capability, not a shim defect, so the
        // TUN-backed tests report as skipped there instead of failing (see `init_tun_platform`).
        let Some(task) = init_tun_platform(TUN_DEVICE_NAME) else {
            return;
        };

        let child_handle = std::thread::spawn(|| {
            std::process::Command::new("nc")
                .args([
                    "-w",
                    "1",
                    "-l",
                    "10.0.0.1",
                    SERVER_PORT.to_string().as_str(),
                ])
                .output()
        });
        std::thread::sleep(core::time::Duration::from_secs(1));

        // Client socket
        let client_fd = task
            .do_socket(AddressFamily::INET, SockType::Stream, SockFlags::empty(), 0)
            .expect("failed to create client socket");

        let server_addr = SocketAddress::Inet(SocketAddr::V4(core::net::SocketAddrV4::new(
            core::net::Ipv4Addr::from([10, 0, 0, 1]),
            SERVER_PORT,
        )));
        task.do_connect(client_fd, server_addr)
            .expect("failed to connect to server");
        let so_error = get_so_error(&task, client_fd);
        assert_eq!(
            so_error, 0,
            "SO_ERROR should be 0 after successful connect, got {so_error}"
        );

        let buf = "Hello, world!";
        let n = task
            .do_sendto(client_fd, buf.as_bytes(), SendFlags::empty(), None)
            .unwrap();
        assert_eq!(n, buf.len());

        let linger = line_common_linux::Linger {
            onoff: 1,   // enable linger
            linger: 60, // timeout in seconds
        };
        let optval = UserPtr::from_usize((&raw const linger).cast::<u8>() as usize);
        task.do_setsockopt(
            client_fd,
            SocketOptionName::Socket(SocketOption::LINGER),
            optval,
            core::mem::size_of::<line_common_linux::Linger>(),
        )
        .expect("Failed to set SO_LINGER");

        close_socket(&task, client_fd);

        let output = child_handle
            .join()
            .unwrap()
            .expect("Failed to wait for client");
        let stdout = alloc::string::String::from_utf8_lossy(&output.stdout);
        assert_eq!(stdout, buf);
    }

    fn blocking_udp_server_socket(
        task: &TestTask,
        test_trunc: bool,
        set_trunc_flag: bool,
        is_nonblocking: bool,
        op: &str,
    ) {
        // Server socket and bind
        let server_fd = task
            .do_socket(
                AddressFamily::INET,
                SockType::Datagram,
                if is_nonblocking {
                    SockFlags::NONBLOCK
                } else {
                    SockFlags::empty()
                },
                line_common_linux::IPProtocol::UDP as u8,
            )
            .expect("failed to create server socket");
        let server_addr = SocketAddress::Inet(SocketAddr::V4(core::net::SocketAddrV4::new(
            core::net::Ipv4Addr::from(TUN_IP_ADDR),
            SERVER_PORT,
        )));
        task.do_bind(server_fd, server_addr.clone())
            .expect("failed to bind server");
        assert_eq!(
            server_addr,
            task.do_getsockname(server_fd).expect("getsockname failed")
        );

        // Create an epoll instance and register the server fd for EPOLLIN
        let epfd = task
            .sys_epoll_create(line_common_linux::EpollCreateFlags::empty())
            .expect("failed to create epoll");
        let epfd = i32::try_from(epfd).unwrap();
        epoll_add(task, epfd, server_fd, line::event::Events::IN);

        let msg = "Hello from client";
        let mut child = std::process::Command::new("nc")
            .args([
                "-u", // udp mode
                "-N", // Shutdown the network socket after EOF on stdin
                "-q", // quit after EOF on stdin and delay of secs
                "1",
                "-p", // Specify local port for remote connects
                CLIENT_PORT.to_string().as_str(),
                TUN_IP_ADDR_STR,
                SERVER_PORT.to_string().as_str(),
            ])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .expect("Failed to spawn client");
        {
            use std::io::Write as _;
            let mut stdin = child.stdin.take().expect("Failed to open stdin");
            stdin
                .write_all(msg.as_bytes())
                .expect("Failed to write to stdin");
            stdin.flush().ok();
            drop(stdin);
        }

        // Server receives and inspects sender addr
        let mut recv_buf = [0u8; 48];
        let mut recv_flags = ReceiveFlags::empty();
        if test_trunc && set_trunc_flag {
            recv_flags.insert(ReceiveFlags::TRUNC);
        }
        if is_nonblocking {
            let mut events = [line_common_linux::EpollEvent { events: 0, data: 0 }; 2];
            let n = epoll_wait(task, epfd, &mut events);
            assert_eq!(n, 1);
            for ev in &events[..n] {
                assert!(ev.events & line::event::Events::IN.bits() != 0);
                let fd = u32::try_from(ev.data).unwrap();
                assert_eq!(fd, server_fd);
            }
        }
        let recv_len = if test_trunc {
            8 // intentionally small size to test truncation
        } else {
            recv_buf.len()
        };
        let source_addr = [0u8; core::mem::size_of::<CSockInetAddr>()];
        let n = match op {
            "recvfrom" => {
                let mut addrlen = core::mem::size_of::<CSockInetAddr>();
                task.sys_recvfrom(
                    i32::try_from(server_fd).unwrap(),
                    UserPtrMut::from_usize(recv_buf.as_mut_ptr() as usize),
                    recv_len,
                    recv_flags,
                    Some(UserPtrMut::from_usize(source_addr.as_ptr() as usize)),
                    UserPtrMut::from_usize(&raw mut addrlen as usize),
                )
                .expect("recvfrom failed")
            }
            "recvmsg" => {
                let iovec = [line_common_linux::IoVec {
                    iov_base: UserPtrMut::from_usize(recv_buf.as_mut_ptr() as usize),
                    iov_len: recv_len,
                }];
                let mut msg_hdr = line_common_linux::UserMsgHdr::new_zeroed();
                msg_hdr.msg_iov = UserPtr::from_usize(iovec.as_ptr() as usize);
                msg_hdr.msg_iovlen = iovec.len();
                msg_hdr.msg_name = UserPtrMut::from_usize(source_addr.as_ptr() as usize);
                msg_hdr.msg_namelen = source_addr.len().trunc();
                let msg_ptr = UserPtrMut::from_usize(&raw mut msg_hdr as usize);
                let n = task
                    .sys_recvmsg(i32::try_from(server_fd).unwrap(), msg_ptr, recv_flags)
                    .expect("recvmsg failed");
                if test_trunc {
                    let flags = msg_hdr.msg_flags;
                    assert!(flags.contains(ReceiveFlags::TRUNC));
                }
                n
            }
            _ => panic!("Unknown operation"),
        };
        let sender_addr = read_sockaddr_from_user::<crate::syscalls::tests::TestPlatform>(
            UserPtr::from_usize(source_addr.as_ptr() as usize),
            source_addr.len(),
        )
        .ok();
        if test_trunc && set_trunc_flag {
            assert_eq!(n, msg.len()); // return the actual length of the datagram rather than the received length
            assert_eq!(recv_buf[..8], msg.as_bytes()[..8]); // only part of the message is received
        }
        if test_trunc && !set_trunc_flag {
            assert_eq!(n, 8); // returns the size of the copied data, not the actual message length
            assert_eq!(recv_buf[..n], msg.as_bytes()[..n]);
        }
        if !test_trunc {
            assert_eq!(n, msg.len());
            assert_eq!(recv_buf[..n], msg.as_bytes()[..n]);
        }
        let SocketAddress::Inet(sender_addr) = sender_addr.unwrap() else {
            panic!("Expected Inet socket address");
        };
        assert_eq!(sender_addr.port(), CLIENT_PORT);

        close_socket(task, server_fd);

        child.wait().expect("Failed to wait for client");
    }

    #[test]
    fn test_tun_blocking_udp_server_socket() {
        // A host without a usable TUN device is a missing capability, not a shim defect, so the
        // TUN-backed tests report as skipped there instead of failing (see `init_tun_platform`).
        let Some(task) = init_tun_platform(TUN_DEVICE_NAME) else {
            return;
        };
        blocking_udp_server_socket(&task, false, false, false, "recvfrom");
        blocking_udp_server_socket(&task, false, false, false, "recvmsg");
    }

    #[test]
    fn test_tun_nonblocking_udp_server_socket() {
        // A host without a usable TUN device is a missing capability, not a shim defect, so the
        // TUN-backed tests report as skipped there instead of failing (see `init_tun_platform`).
        let Some(task) = init_tun_platform(TUN_DEVICE_NAME) else {
            return;
        };
        blocking_udp_server_socket(&task, false, false, true, "recvfrom");
        blocking_udp_server_socket(&task, false, false, true, "recvmsg");
    }

    #[test]
    fn test_tun_blocking_udp_server_socket_with_truncation() {
        // A host without a usable TUN device is a missing capability, not a shim defect, so the
        // TUN-backed tests report as skipped there instead of failing (see `init_tun_platform`).
        let Some(task) = init_tun_platform(TUN_DEVICE_NAME) else {
            return;
        };
        blocking_udp_server_socket(&task, true, true, false, "recvfrom");
        blocking_udp_server_socket(&task, true, true, false, "recvmsg");
        blocking_udp_server_socket(&task, true, false, false, "recvmsg");
    }

    #[test]
    fn test_tun_udp_client_socket_without_server() {
        // We do not support loopback yet, so this test only checks that
        // the client can send packets without a server.
        // A host without a usable TUN device is a missing capability, not a shim defect, so the
        // TUN-backed tests report as skipped there instead of failing (see `init_tun_platform`).
        let Some(task) = init_tun_platform(TUN_DEVICE_NAME) else {
            return;
        };

        // Client socket and explicit bind
        let client_fd = task
            .do_socket(
                AddressFamily::INET,
                SockType::Datagram,
                SockFlags::empty(),
                line_common_linux::IPProtocol::UDP as u8,
            )
            .expect("failed to create client socket");

        let server_addr = SocketAddress::Inet(SocketAddr::V4(core::net::SocketAddrV4::new(
            core::net::Ipv4Addr::from([127, 0, 0, 1]),
            SERVER_PORT,
        )));

        // Send from client to server
        let msg = "Hello without connect()";
        task.do_sendto(
            client_fd,
            msg.as_bytes(),
            SendFlags::empty(),
            Some(server_addr.clone()),
        )
        .expect("failed to sendto");

        // Client implicitly bound to an ephemeral port via sendto
        let SocketAddress::Inet(client_addr) =
            task.do_getsockname(client_fd).expect("getsockname failed")
        else {
            panic!("Expected Inet socket address");
        };
        assert_ne!(client_addr.port(), 0);

        // Client connects to server address
        task.do_connect(client_fd, server_addr.clone())
            .expect("failed to connect");

        // Now client can send without specifying addr
        let msg = "Hello with connect()";
        task.do_sendto(client_fd, msg.as_bytes(), SendFlags::empty(), None)
            .expect("failed to sendto");

        close_socket(&task, client_fd);
    }

    #[test]
    fn test_tun_tcp_sockopt() {
        // A host without a usable TUN device is a missing capability, not a shim defect, so the
        // TUN-backed tests report as skipped there instead of failing (see `init_tun_platform`).
        let Some(task) = init_tun_platform(TUN_DEVICE_NAME) else {
            return;
        };
        let sockfd = task
            .do_socket(AddressFamily::INET, SockType::Stream, SockFlags::empty(), 0)
            .expect("failed to create socket");

        let mut congestion_name = [0u8; 16];
        let optlen = task
            .do_getsockopt(
                sockfd,
                SocketOptionName::TCP(TcpOption::CONGESTION),
                UserPtrMut::from_usize(congestion_name.as_mut_ptr() as usize),
                congestion_name.len().trunc(),
            )
            .expect("Failed to get TCP_CONGESTION");
        assert_eq!(optlen, 4);
        assert_eq!(
            core::str::from_utf8(&congestion_name[..optlen]).unwrap(),
            "none"
        );

        task.do_setsockopt(
            sockfd,
            SocketOptionName::TCP(TcpOption::CONGESTION),
            UserPtr::from_usize(congestion_name.as_ptr() as usize),
            optlen,
        )
        .expect("Failed to set TCP_CONGESTION");

        let congestion_name = b"cubic\0";
        let err = task
            .do_setsockopt(
                sockfd,
                SocketOptionName::TCP(TcpOption::CONGESTION),
                UserPtr::from_usize(congestion_name.as_ptr() as usize),
                congestion_name.len(),
            )
            .unwrap_err();
        assert_eq!(err, Errno::EINVAL);

        let val: u32 = 1;
        let optval = UserPtr::from_usize((&raw const val).cast::<u8>() as usize);
        task.do_setsockopt(
            sockfd,
            SocketOptionName::Socket(SocketOption::KEEPALIVE),
            optval,
            core::mem::size_of::<u32>(),
        )
        .expect("failed to set SO_KEEPALIVE");

        // Verify SO_KEEPALIVE is enabled
        let mut result: u32 = 0;
        let optval_out = UserPtrMut::from_usize((&raw mut result).cast::<u8>() as usize);
        let len = task
            .do_getsockopt(
                sockfd,
                SocketOptionName::Socket(SocketOption::KEEPALIVE),
                optval_out,
                core::mem::size_of::<u32>().trunc(),
            )
            .expect("failed to get SO_KEEPALIVE");
        assert_eq!(len, core::mem::size_of::<u32>());
        assert_eq!(result, 1);
    }

    #[test]
    fn raw_socket_returns_eperm_instead_of_panicking() {
        // Regression test: socket(AF_INET, SOCK_RAW, ...) used to unconditionally panic
        // (todo!()). Real Linux requires CAP_NET_RAW, which this shim's guest (a single, fixed,
        // unprivileged identity with no capability model) never has -- matching what an
        // unprivileged real-Linux process (e.g. ping/traceroute without CAP_NET_RAW) sees.
        let task = init_platform(None);
        let err = task
            .do_socket(AddressFamily::INET, SockType::Raw, SockFlags::empty(), 0)
            .unwrap_err();
        assert_eq!(err, Errno::EPERM);
    }

    #[test]
    fn so_broadcast_can_be_disabled_after_being_enabled() {
        // Regression test: setsockopt(SOL_SOCKET, SO_BROADCAST, 0) (disabling it) used to
        // unconditionally panic (todo!("disable SO_BROADCAST")), even though the assignment right
        // before the panic already fully updates the (purely software) flag.
        let task = init_platform(None);
        let sockfd = task
            .do_socket(
                AddressFamily::INET,
                SockType::Datagram,
                SockFlags::empty(),
                0,
            )
            .expect("failed to create socket");

        let enable: u32 = 1;
        let optval = UserPtr::from_usize((&raw const enable).cast::<u8>() as usize);
        task.do_setsockopt(
            sockfd,
            SocketOptionName::Socket(SocketOption::BROADCAST),
            optval,
            core::mem::size_of::<u32>(),
        )
        .expect("failed to enable SO_BROADCAST");

        let disable: u32 = 0;
        let optval = UserPtr::from_usize((&raw const disable).cast::<u8>() as usize);
        task.do_setsockopt(
            sockfd,
            SocketOptionName::Socket(SocketOption::BROADCAST),
            optval,
            core::mem::size_of::<u32>(),
        )
        .expect("failed to disable SO_BROADCAST");

        let mut result: u32 = 42;
        let optval_out = UserPtrMut::from_usize((&raw mut result).cast::<u8>() as usize);
        task.do_getsockopt(
            sockfd,
            SocketOptionName::Socket(SocketOption::BROADCAST),
            optval_out,
            core::mem::size_of::<u32>().trunc(),
        )
        .expect("failed to get SO_BROADCAST");
        assert_eq!(result, 0);
    }

    #[test]
    fn so_keepalive_on_a_udp_socket_is_a_no_op_not_a_panic() {
        // Regression test: setsockopt(SOL_SOCKET, SO_KEEPALIVE, 1) on a non-TCP socket used to
        // unconditionally panic (unimplemented!("SO_KEEPALIVE is not supported for non-TCP
        // sockets")). Real Linux accepts SO_KEEPALIVE on any socket type -- it's a generic
        // SOL_SOCKET option that's simply a no-op for a connectionless protocol like UDP, not an
        // error -- so this must succeed, and the software-only flag getsockopt reads back must
        // reflect the value that was set.
        let task = init_platform(None);
        let sockfd = task
            .do_socket(
                AddressFamily::INET,
                SockType::Datagram,
                SockFlags::empty(),
                0,
            )
            .expect("failed to create socket");

        let enable: u32 = 1;
        let optval = UserPtr::from_usize((&raw const enable).cast::<u8>() as usize);
        task.do_setsockopt(
            sockfd,
            SocketOptionName::Socket(SocketOption::KEEPALIVE),
            optval,
            core::mem::size_of::<u32>(),
        )
        .expect("SO_KEEPALIVE on a UDP socket must succeed, not panic");

        let mut result: u32 = 0;
        let optval_out = UserPtrMut::from_usize((&raw mut result).cast::<u8>() as usize);
        task.do_getsockopt(
            sockfd,
            SocketOptionName::Socket(SocketOption::KEEPALIVE),
            optval_out,
            core::mem::size_of::<u32>().trunc(),
        )
        .expect("failed to get SO_KEEPALIVE");
        assert_eq!(result, 1);
    }

    #[ignore = "timeout is 75s"]
    #[test]
    fn test_tun_tcp_so_error_network_unreachable() {
        // A host without a usable TUN device is a missing capability, not a shim defect, so the
        // TUN-backed tests report as skipped there instead of failing (see `init_tun_platform`).
        let Some(task) = init_tun_platform(TUN_DEVICE_NAME) else {
            return;
        };
        let sockfd = task
            .do_socket(AddressFamily::INET, SockType::Stream, SockFlags::empty(), 0)
            .expect("failed to create socket");

        // Connect to an off-subnet IP (TEST-NET, 192.0.2.1).
        // smoltcp does not report errors when route table lookup fails. Instead, it just dicards the packets.
        // Our current implementation returns `ETIMEDOUT` instead of `ENETUNREACH`.
        let err = task
            .do_connect(
                sockfd,
                SocketAddress::Inet(SocketAddr::V4(core::net::SocketAddrV4::new(
                    core::net::Ipv4Addr::from([192, 0, 2, 1]),
                    SERVER_PORT,
                ))),
            )
            .unwrap_err();
        assert_eq!(err, Errno::ETIMEDOUT);

        let so_err = get_so_error(&task, sockfd);
        assert_eq!(so_err, i32::from(Errno::ETIMEDOUT).cast_unsigned());

        close_socket(&task, sockfd);
    }

    #[test]
    fn test_socket_dup_and_close() {
        let task = init_platform(None);
        let socket_fd = task
            .do_socket(
                line_common_linux::AddressFamily::INET,
                line_common_linux::SockType::Stream,
                line_common_linux::SockFlags::empty(),
                0,
            )
            .unwrap();
        let socket_fd2 = task
            .sys_dup(i32::try_from(socket_fd).unwrap(), None, None)
            .unwrap();
        close_socket(&task, socket_fd);
        close_socket(&task, socket_fd2);
    }
}

#[cfg(test)]
mod unix_tests {
    use core::time::Duration;

    type TestTask = crate::Task<
        crate::syscalls::tests::TestPlatform,
        crate::DefaultFS<crate::syscalls::tests::TestPlatform>,
    >;

    use alloc::{string::ToString, vec::Vec};
    use line::event::Events;
    use line_common_linux::{
        AddressFamily, AtFlags, ReceiveFlags, SendFlags, SockFlags, SockType, SocketOption,
        SocketOptionName, TimeParam, errno::Errno,
    };

    use crate::{
        UserPtr, UserPtrMut,
        syscalls::{net::SocketAddress, tests::init_platform, unix::UnixSocketAddr},
    };

    extern crate std;

    fn create_unix_socket(task: &TestTask, ty: SockType, flags: SockFlags) -> u32 {
        task.do_socket(AddressFamily::UNIX, ty, flags, 0).unwrap()
    }

    fn create_unix_server_socket(
        task: &TestTask,
        addr: &str,
        flags: SockFlags,
    ) -> Result<u32, Errno> {
        let server_fd = create_unix_socket(task, SockType::Stream, flags);
        task.do_bind(
            server_fd,
            SocketAddress::Unix(UnixSocketAddr::Path(addr.to_string())),
        )?;
        task.do_listen(server_fd, 1)?;
        Ok(server_fd)
    }

    fn close_socket(task: &TestTask, fd: u32) {
        task.sys_close(i32::try_from(fd).unwrap())
            .expect("close socket failed");
    }

    fn ppoll(task: &TestTask, fd: u32, events: Events) {
        let fd = i32::try_from(fd).unwrap();
        let mut pollfd = [line_common_linux::Pollfd {
            fd,
            events: i16::try_from(events.bits()).unwrap(),
            revents: 0,
        }];

        let n = task
            .sys_ppoll(
                UserPtrMut::from_usize(pollfd.as_mut_ptr() as usize),
                1,
                TimeParam::None,
                None,
                0,
            )
            .expect("ppoll");
        assert!(n != 0);
        assert!(pollfd[0].revents != 0);
    }

    #[test]
    fn test_unix_datagram_socket() {
        let task = init_platform(None);

        for _ in 0..10 {
            let server_path = "/unix_stream_socket_server.sock";
            let client_path = "/unix_stream_socket_client.sock";
            let server_fd = create_unix_socket(&task, SockType::Datagram, SockFlags::empty());
            let client_fd = create_unix_socket(&task, SockType::Datagram, SockFlags::empty());
            let server_addr = SocketAddress::Unix(UnixSocketAddr::Path(server_path.to_string()));
            let client_addr = SocketAddress::Unix(UnixSocketAddr::Path(client_path.to_string()));
            task.do_bind(server_fd, server_addr.clone())
                .expect("server bind failed");
            task.do_bind(client_fd, client_addr.clone())
                .expect("client bind failed");

            // send message from server to client
            let msg1 = "Hello from server";
            let n = task
                .do_sendto(
                    server_fd,
                    msg1.as_bytes(),
                    SendFlags::empty(),
                    Some(client_addr.clone()),
                )
                .expect("sendto failed");
            assert_eq!(n, msg1.len());

            let mut buf = [0u8; 64];
            let mut source = None;
            let n = task
                .do_recvfrom(
                    client_fd,
                    &mut buf,
                    ReceiveFlags::empty(),
                    Some(&mut source),
                )
                .expect("recvfrom failed");
            assert_eq!(n, msg1.len());
            assert_eq!(&buf[..n], b"Hello from server");
            assert_eq!(source, Some(server_addr.clone()));

            // send message from client to server
            let msg2 = "Hello from client";
            let n = task
                .do_sendto(
                    client_fd,
                    msg2.as_bytes(),
                    SendFlags::empty(),
                    Some(server_addr),
                )
                .expect("sendto failed");
            assert_eq!(n, msg2.len());

            let mut buf = [0u8; 64];
            let mut source = None;
            let n = task
                .do_recvfrom(
                    server_fd,
                    &mut buf,
                    ReceiveFlags::empty(),
                    Some(&mut source),
                )
                .expect("recvfrom failed");
            assert_eq!(n, msg2.len());
            assert_eq!(&buf[..n], b"Hello from client");
            assert_eq!(source, Some(client_addr));

            close_socket(&task, server_fd);
            close_socket(&task, client_fd);
            task.sys_unlinkat(-1, server_path, AtFlags::empty())
                .unwrap();
            task.sys_unlinkat(-1, client_path, AtFlags::empty())
                .unwrap();
        }
    }

    #[test]
    fn test_unix_stream_socket() {
        let task = init_platform(None);

        for _ in 0..10 {
            let addr = "/unix_stream_socket.sock";
            let server_fd = create_unix_server_socket(&task, addr, SockFlags::empty()).unwrap();
            let client_fd = create_unix_socket(&task, SockType::Stream, SockFlags::empty());
            task.do_connect(
                client_fd,
                SocketAddress::Unix(UnixSocketAddr::Path(addr.to_string())),
            )
            .unwrap();

            let mut peer_addr = SocketAddress::default();
            let server_conn = task
                .do_accept(server_fd, Some(&mut peer_addr), SockFlags::empty())
                .unwrap();
            assert!(matches!(
                peer_addr,
                SocketAddress::Unix(UnixSocketAddr::Unnamed)
            ));
            let msg1 = "Hello, ";
            let n = task
                .do_sendto(server_conn, msg1.as_bytes(), SendFlags::empty(), None)
                .expect("sendto failed");
            assert_eq!(n, msg1.len());
            let msg2 = "world!";
            let n = task
                .do_sendto(server_conn, msg2.as_bytes(), SendFlags::empty(), None)
                .expect("sendto failed");
            assert_eq!(n, msg2.len());

            let mut buf = [0u8; 64];
            let n = task
                .do_recvfrom(client_fd, &mut buf, ReceiveFlags::empty(), None)
                .expect("recvfrom failed");
            assert_eq!(n, msg1.len() + msg2.len());
            assert_eq!(&buf[..n], b"Hello, world!");

            close_socket(&task, server_fd);
            close_socket(&task, client_fd);
            task.sys_unlinkat(-1, addr, AtFlags::empty()).unwrap();
        }
    }

    #[test]
    fn so_peercred_on_a_connected_unix_stream_socket_reports_real_credentials() {
        // Regression test: getsockopt(SOL_SOCKET, SO_PEERCRED) on a connected Unix stream
        // socket used to unconditionally return EOPNOTSUPP ("Not supported"), which is
        // exactly what real daemons like seatd use to authenticate a connecting client
        // before servicing it -- seatd's own server-side accept() fails outright without
        // this. Real Linux returns the peer task's actual (pid, euid, egid) here.
        let task = init_platform(None);
        let addr = "/so_peercred_unix_stream.sock";
        let server_fd = create_unix_server_socket(&task, addr, SockFlags::empty()).unwrap();
        let client_fd = create_unix_socket(&task, SockType::Stream, SockFlags::empty());
        task.do_connect(
            client_fd,
            SocketAddress::Unix(UnixSocketAddr::Path(addr.to_string())),
        )
        .unwrap();
        let server_conn = task.do_accept(server_fd, None, SockFlags::empty()).unwrap();

        let expected = task.peer_cred();

        let mut client_cred = line_common_linux::Ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let optval_out = UserPtrMut::from_usize((&raw mut client_cred).cast::<u8>() as usize);
        task.do_getsockopt(
            client_fd,
            SocketOptionName::Socket(SocketOption::PEERCRED),
            optval_out,
            u32::try_from(core::mem::size_of::<line_common_linux::Ucred>())
                .expect("Ucred fits in u32"),
        )
        .expect("getsockopt(SO_PEERCRED) on connected client socket must succeed");
        assert_eq!(client_cred.pid, expected.pid);
        assert_eq!(client_cred.uid, expected.uid);
        assert_eq!(client_cred.gid, expected.gid);

        let mut server_cred = line_common_linux::Ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let optval_out = UserPtrMut::from_usize((&raw mut server_cred).cast::<u8>() as usize);
        task.do_getsockopt(
            server_conn,
            SocketOptionName::Socket(SocketOption::PEERCRED),
            optval_out,
            u32::try_from(core::mem::size_of::<line_common_linux::Ucred>())
                .expect("Ucred fits in u32"),
        )
        .expect("getsockopt(SO_PEERCRED) on accepted server socket must succeed");
        assert_eq!(server_cred.pid, expected.pid);
        assert_eq!(server_cred.uid, expected.uid);
        assert_eq!(server_cred.gid, expected.gid);

        close_socket(&task, server_conn);
        close_socket(&task, client_fd);
        close_socket(&task, server_fd);
        task.sys_unlinkat(-1, addr, AtFlags::empty()).unwrap();
    }

    #[test]
    fn so_peercred_on_a_socketpair_reports_the_creating_tasks_own_credentials() {
        // Regression test companion: socketpair(2) sockets are symmetric -- both ends are
        // created by the same task, so real Linux reports that one task's own credentials
        // as the peer identity on *both* ends.
        let task = init_platform(None);
        let (sock1, sock2) = task
            .do_socketpair(AddressFamily::UNIX, SockType::Stream, SockFlags::empty(), 0)
            .expect("socketpair failed");

        let expected = task.peer_cred();
        for fd in [sock1, sock2] {
            let mut cred = line_common_linux::Ucred {
                pid: 0,
                uid: 0,
                gid: 0,
            };
            let optval_out = UserPtrMut::from_usize((&raw mut cred).cast::<u8>() as usize);
            task.do_getsockopt(
                fd,
                SocketOptionName::Socket(SocketOption::PEERCRED),
                optval_out,
                u32::try_from(core::mem::size_of::<line_common_linux::Ucred>())
                    .expect("Ucred fits in u32"),
            )
            .expect("getsockopt(SO_PEERCRED) on socketpair fd must succeed");
            assert_eq!(cred.pid, expected.pid);
            assert_eq!(cred.uid, expected.uid);
            assert_eq!(cred.gid, expected.gid);
        }

        close_socket(&task, sock1);
        close_socket(&task, sock2);
    }

    #[test]
    fn test_unix_stream_socket_refused() {
        let task = init_platform(None);
        let client_fd = create_unix_socket(&task, SockType::Stream, SockFlags::empty());
        let addr = "/unix_stream_socket_refused.sock";
        let result = task.do_connect(
            client_fd,
            SocketAddress::Unix(UnixSocketAddr::Path(addr.to_string())),
        );
        assert_eq!(result.unwrap_err(), Errno::ENOENT);
        close_socket(&task, client_fd);

        let server_fd = create_unix_server_socket(&task, addr, SockFlags::empty()).unwrap();
        let client_fd = create_unix_socket(&task, SockType::Stream, SockFlags::empty());
        let result = task.do_connect(
            client_fd,
            SocketAddress::Unix(UnixSocketAddr::Path(addr.to_string())),
        );
        assert!(result.is_ok());

        // close the server socket
        close_socket(&task, server_fd);

        let another_client = create_unix_socket(&task, SockType::Stream, SockFlags::empty());
        let result = task.do_connect(
            another_client,
            SocketAddress::Unix(UnixSocketAddr::Path(addr.to_string())),
        );
        assert_eq!(result.unwrap_err(), Errno::ECONNREFUSED);

        close_socket(&task, another_client);
        close_socket(&task, client_fd);

        let addr = "/unix_stream_socket_refused2.sock";
        let server_fd = create_unix_server_socket(&task, addr, SockFlags::empty()).unwrap();
        let client_fd = create_unix_socket(&task, SockType::Stream, SockFlags::empty());

        // remove the sock file
        task.sys_unlinkat(-1, addr, AtFlags::empty()).unwrap();
        let result = task.do_connect(
            client_fd,
            SocketAddress::Unix(UnixSocketAddr::Path(addr.to_string())),
        );
        assert_eq!(result.unwrap_err(), Errno::ENOENT);

        close_socket(&task, server_fd);
        close_socket(&task, client_fd);
    }

    fn test_multiple_unix_stream_connections(is_nonblocking: bool) {
        let task = init_platform(None);
        let addr = "/unix_multi_stream_socket.sock";
        let server_fd = create_unix_server_socket(
            &task,
            addr,
            if is_nonblocking {
                SockFlags::NONBLOCK
            } else {
                SockFlags::empty()
            },
        )
        .unwrap();

        task.spawn_clone_for_test(move |task| {
            let mut client_fds = Vec::new();
            for _ in 0..10 {
                let client_fd = create_unix_socket(
                    &task,
                    SockType::Stream,
                    if is_nonblocking {
                        SockFlags::NONBLOCK
                    } else {
                        SockFlags::empty()
                    },
                );
                if is_nonblocking {
                    ppoll(&task, server_fd, Events::OUT);
                }
                task.do_connect(
                    client_fd,
                    SocketAddress::Unix(UnixSocketAddr::Path(addr.to_string())),
                )
                .unwrap();
                client_fds.push(client_fd);
            }

            for (i, client_fd) in client_fds.iter().enumerate() {
                let msg = alloc::format!("message from connection {i}");
                let n = task
                    .do_sendto(*client_fd, msg.as_bytes(), SendFlags::empty(), None)
                    .expect("sendto failed");
                assert_eq!(n, msg.len());
            }

            for client_fd in client_fds {
                close_socket(&task, client_fd);
            }
        });

        let mut server_conn_fds = Vec::new();
        for _ in 0..10 {
            if is_nonblocking {
                ppoll(&task, server_fd, Events::IN);
            }
            let server_conn = task
                .do_accept(
                    server_fd,
                    None,
                    if is_nonblocking {
                        SockFlags::NONBLOCK
                    } else {
                        SockFlags::empty()
                    },
                )
                .unwrap();
            server_conn_fds.push(server_conn);
        }

        for (i, server_conn_fd) in server_conn_fds.iter().enumerate() {
            let msg = alloc::format!("message from connection {i}");
            let mut buf = [0u8; 64];
            if is_nonblocking {
                ppoll(&task, *server_conn_fd, Events::IN);
            }
            let n = task
                .do_recvfrom(*server_conn_fd, &mut buf, ReceiveFlags::empty(), None)
                .expect("recvfrom failed");
            assert_eq!(n, msg.len());
            assert_eq!(&buf[..n], msg.as_bytes());
        }

        for server_conn_fd in server_conn_fds {
            close_socket(&task, server_conn_fd);
        }
        close_socket(&task, server_fd);
    }

    #[test]
    fn test_multiple_blocking_unix_stream_connections() {
        test_multiple_unix_stream_connections(false);
    }

    #[test]
    fn test_multiple_non_blocking_unix_stream_connections() {
        test_multiple_unix_stream_connections(true);
    }

    #[test]
    fn test_unix_stream_socket_on_same_addr() {
        let task = init_platform(None);
        for _ in 0..10 {
            let addr = "/unix_stream_socket_server.sock";
            let server1_fd = create_unix_server_socket(&task, addr, SockFlags::NONBLOCK).unwrap();
            let err = create_unix_server_socket(&task, addr, SockFlags::empty()).unwrap_err();
            assert_eq!(err, Errno::EADDRINUSE);

            // remove the socket file to allow another server to bind to the same address
            task.sys_unlinkat(-1, addr, AtFlags::empty()).unwrap();
            let server2_fd = create_unix_server_socket(&task, addr, SockFlags::NONBLOCK).unwrap();

            let client1_fd = create_unix_socket(&task, SockType::Stream, SockFlags::empty());
            task.do_connect(
                client1_fd,
                SocketAddress::Unix(UnixSocketAddr::Path(addr.to_string())),
            )
            .unwrap();

            // server one is still alive but cannot accept connections
            let err = task
                .do_accept(server1_fd, None, SockFlags::empty())
                .unwrap_err();
            assert_eq!(err, Errno::EAGAIN);

            let conn_fd = task
                .do_accept(server2_fd, None, SockFlags::empty())
                .unwrap();
            close_socket(&task, conn_fd);
            close_socket(&task, client1_fd);

            // close server one and connect again
            close_socket(&task, server1_fd);
            let client2_fd = create_unix_socket(&task, SockType::Stream, SockFlags::empty());
            task.do_connect(
                client2_fd,
                SocketAddress::Unix(UnixSocketAddr::Path(addr.to_string())),
            )
            .unwrap();
            close_socket(&task, client2_fd);
            close_socket(&task, server2_fd);

            // still fail after we close the server
            let err = create_unix_server_socket(&task, addr, SockFlags::empty()).unwrap_err();
            assert_eq!(err, Errno::EADDRINUSE);

            task.sys_unlinkat(-1, addr, AtFlags::empty()).unwrap();
        }
    }

    #[test]
    fn test_unix_datagram_socket_on_same_addr() {
        let task = init_platform(None);
        for _ in 0..10 {
            let addr = "/unix_datagram_socket_server.sock";
            let server_fd = create_unix_socket(&task, SockType::Datagram, SockFlags::empty());
            task.do_bind(
                server_fd,
                SocketAddress::Unix(UnixSocketAddr::Path(addr.to_string())),
            )
            .unwrap();

            let server_fd2 = create_unix_socket(&task, SockType::Datagram, SockFlags::empty());
            let err = task
                .do_bind(
                    server_fd2,
                    SocketAddress::Unix(UnixSocketAddr::Path(addr.to_string())),
                )
                .unwrap_err();
            assert_eq!(err, Errno::EADDRINUSE);

            task.sys_unlinkat(-1, addr, AtFlags::empty()).unwrap();
            let server_fd2 = create_unix_socket(&task, SockType::Datagram, SockFlags::empty());
            task.do_bind(
                server_fd2,
                SocketAddress::Unix(UnixSocketAddr::Path(addr.to_string())),
            )
            .unwrap();

            close_socket(&task, server_fd);
            close_socket(&task, server_fd2);
            task.sys_unlinkat(-1, addr, AtFlags::empty()).unwrap();
        }
    }

    fn unix_socketpair_bidirectional(ty: SockType, is_nonblocking: bool) {
        let task = init_platform(None);
        let mut sv_ptr = alloc::vec![0u32; 2];
        let sv_mut_ptr = UserPtrMut::from_usize(sv_ptr.as_mut_ptr() as usize);

        let ty_and_flags = if is_nonblocking {
            SockFlags::NONBLOCK.bits()
        } else {
            0
        } | ty as u32;
        task.sys_socketpair(AddressFamily::UNIX as u32, ty_and_flags, 0, sv_mut_ptr)
            .unwrap();

        let sock1 = sv_ptr[0];
        let sock2 = sv_ptr[1];

        // Receive on sock2 (from sock1)
        task.spawn_clone_for_test(move |task| {
            let mut buf = [0u8; 64];
            if is_nonblocking {
                ppoll(&task, sock2, Events::IN);
            }
            let n = task
                .do_recvfrom(sock2, &mut buf, ReceiveFlags::empty(), None)
                .expect("recvfrom failed");
            assert_eq!(&buf[..n], b"Message from sock1");
        });

        std::thread::sleep(core::time::Duration::from_millis(100));
        // Send from sock1 to sock2
        let msg1 = "Message from sock1";
        task.do_sendto(sock1, msg1.as_bytes(), SendFlags::empty(), None)
            .expect("sendto failed");

        task.spawn_clone_for_test(move |task| {
            // Receive on sock1 (from sock2)
            let mut buf = [0u8; 64];
            if is_nonblocking {
                ppoll(&task, sock1, Events::IN);
            }
            let n = task
                .do_recvfrom(sock1, &mut buf, ReceiveFlags::empty(), None)
                .expect("recvfrom failed");
            assert_eq!(&buf[..n], b"Message from sock2");
        });

        std::thread::sleep(core::time::Duration::from_millis(100));
        // Send from sock2 to sock1
        let msg2 = "Message from sock2";
        task.do_sendto(sock2, msg2.as_bytes(), SendFlags::empty(), None)
            .expect("sendto failed");

        std::thread::sleep(core::time::Duration::from_millis(500));
        close_socket(&task, sock1);
        close_socket(&task, sock2);
    }

    // One `#[test]` per case, not one test that loops: each case builds its own shim, and the
    // Windows shared kernel arena holds two builds per process (a third panics in
    // `create_shared_kernel_state`). nextest runs each test in its own process.
    #[test]
    fn test_unix_socketpair_bidirectional_stream() {
        unix_socketpair_bidirectional(SockType::Stream, false);
    }

    #[test]
    fn test_unix_socketpair_bidirectional_datagram() {
        unix_socketpair_bidirectional(SockType::Datagram, false);
    }

    #[test]
    fn test_unix_socketpair_bidirectional_seqpacket() {
        unix_socketpair_bidirectional(SockType::SeqPacket, false);
    }

    #[test]
    fn test_unix_socketpair_bidirectional_nonblocking_stream() {
        unix_socketpair_bidirectional(SockType::Stream, true);
    }

    #[test]
    fn test_unix_socketpair_bidirectional_nonblocking_datagram() {
        unix_socketpair_bidirectional(SockType::Datagram, true);
    }

    #[test]
    fn test_unix_socketpair_bidirectional_nonblocking_seqpacket() {
        unix_socketpair_bidirectional(SockType::SeqPacket, true);
    }

    /// `SOCK_SEQPACKET`'s defining behavior versus `SOCK_STREAM`: two `send()`s never merge into
    /// one `recv()`. Send two short messages back-to-back (no synchronization between them, so
    /// both are queued before the reader ever runs -- exactly the shape a naive `SOCK_STREAM`
    /// implementation would incorrectly concatenate), then confirm two separate `recv()` calls
    /// are needed, each returning exactly one message's own bytes.
    #[test]
    fn test_unix_seqpacket_preserves_message_boundaries() {
        let task = init_platform(None);
        let mut sv_ptr = alloc::vec![0u32; 2];
        let sv_mut_ptr = UserPtrMut::from_usize(sv_ptr.as_mut_ptr() as usize);
        task.sys_socketpair(
            AddressFamily::UNIX as u32,
            SockType::SeqPacket as u32,
            0,
            sv_mut_ptr,
        )
        .unwrap();
        let sock1 = sv_ptr[0];
        let sock2 = sv_ptr[1];

        task.do_sendto(sock1, b"first", SendFlags::empty(), None)
            .expect("first sendto failed");
        task.do_sendto(sock1, b"second-msg", SendFlags::empty(), None)
            .expect("second sendto failed");

        let mut buf = [0u8; 64];
        let n = task
            .do_recvfrom(sock2, &mut buf, ReceiveFlags::empty(), None)
            .expect("first recvfrom failed");
        assert_eq!(
            &buf[..n],
            b"first",
            "first recv should return only the first message"
        );

        let n = task
            .do_recvfrom(sock2, &mut buf, ReceiveFlags::empty(), None)
            .expect("second recvfrom failed");
        assert_eq!(
            &buf[..n],
            b"second-msg",
            "second recv should return only the second message, not leftover stream bytes"
        );

        close_socket(&task, sock1);
        close_socket(&task, sock2);
    }

    /// A message larger than the reader's buffer is truncated to the buffer size, and the excess
    /// is discarded rather than left queued for a follow-up read (real `recv(2)` semantics for
    /// message-boundary-preserving socket types).
    #[test]
    fn test_unix_seqpacket_truncates_oversized_message() {
        let task = init_platform(None);
        let mut sv_ptr = alloc::vec![0u32; 2];
        let sv_mut_ptr = UserPtrMut::from_usize(sv_ptr.as_mut_ptr() as usize);
        task.sys_socketpair(
            AddressFamily::UNIX as u32,
            SockType::SeqPacket as u32,
            0,
            sv_mut_ptr,
        )
        .unwrap();
        let sock1 = sv_ptr[0];
        let sock2 = sv_ptr[1];

        task.do_sendto(sock1, b"0123456789", SendFlags::empty(), None)
            .expect("sendto failed");
        task.do_sendto(sock1, b"next", SendFlags::empty(), None)
            .expect("sendto failed");

        let mut small_buf = [0u8; 4];
        let n = task
            .do_recvfrom(sock2, &mut small_buf, ReceiveFlags::empty(), None)
            .expect("recvfrom failed");
        assert_eq!(n, 4);
        assert_eq!(&small_buf, b"0123");

        // The rest of "0123456789" must be discarded, not delivered on the next read.
        let mut buf = [0u8; 64];
        let n = task
            .do_recvfrom(sock2, &mut buf, ReceiveFlags::empty(), None)
            .expect("recvfrom failed");
        assert_eq!(&buf[..n], b"next");

        close_socket(&task, sock1);
        close_socket(&task, sock2);
    }

    fn unix_socket_recv_timeout(ty: SockType) {
        let task = init_platform(None);
        let (sock1, _sock2) = task
            .do_socketpair(AddressFamily::UNIX, ty, SockFlags::empty(), 0)
            .expect("socketpair failed");
        let timeout = Duration::from_millis(200);
        let tv = line_common_linux::TimeVal::from(timeout);
        let optval = UserPtr::from_usize((&raw const tv).cast::<u8>() as usize);
        task.do_setsockopt(
            sock1,
            SocketOptionName::Socket(SocketOption::RCVTIMEO),
            optval,
            core::mem::size_of::<line_common_linux::TimeVal>(),
        )
        .expect("Failed to set SO_RCVTIMEO");
        let mut buf = [0u8; 16];
        let start = std::time::Instant::now();
        let err = task
            .do_recvfrom(sock1, &mut buf, ReceiveFlags::empty(), None)
            .unwrap_err();
        let elapsed = start.elapsed();
        // Linux returns EAGAIN (not ETIMEDOUT) when SO_RCVTIMEO expires on a blocking recv.
        assert_eq!(err, Errno::EAGAIN);
        // Allow a small tolerance (5ms) for timing imprecision
        let tolerance = Duration::from_millis(5);
        assert!(
            elapsed + tolerance >= timeout,
            "elapsed: {elapsed:?} < timeout: {timeout:?} (with {tolerance:?} tolerance)"
        );
    }
    #[test]
    fn test_unix_socket_recv_timeout() {
        unix_socket_recv_timeout(SockType::Stream);
        unix_socket_recv_timeout(SockType::Datagram);
    }

    #[test]
    fn test_unix_stream_addr() {
        let task = init_platform(None);
        let server_path = "/unix_stream_sockname.sock";
        let server_fd = create_unix_server_socket(&task, server_path, SockFlags::empty()).unwrap();

        // Server socket should have its bound address
        let server_addr = task.do_getsockname(server_fd).unwrap();
        assert_eq!(
            server_addr,
            SocketAddress::Unix(UnixSocketAddr::Path(server_path.to_string()))
        );

        // Create client and connect
        let client_fd = create_unix_socket(&task, SockType::Stream, SockFlags::empty());

        // Before connect, client should have unnamed address
        let client_addr = task.do_getsockname(client_fd).unwrap();
        assert!(matches!(
            client_addr,
            SocketAddress::Unix(UnixSocketAddr::Unnamed)
        ));

        // Connect client to server
        task.do_connect(
            client_fd,
            SocketAddress::Unix(UnixSocketAddr::Path(server_path.to_string())),
        )
        .unwrap();

        // After connect, client's getsockname should still be unnamed
        let client_local_addr = task.do_getsockname(client_fd).unwrap();
        assert!(matches!(
            client_local_addr,
            SocketAddress::Unix(UnixSocketAddr::Unnamed)
        ));

        // Client's getpeername should return server's address
        let client_peer_addr = task.do_getpeername(client_fd).unwrap();
        assert_eq!(
            client_peer_addr,
            SocketAddress::Unix(UnixSocketAddr::Path(server_path.to_string()))
        );

        // Accept connection on server
        let server_conn = task.do_accept(server_fd, None, SockFlags::empty()).unwrap();

        // Server connection's local address should be the server's bound address
        let server_conn_local = task.do_getsockname(server_conn).unwrap();
        assert_eq!(
            server_conn_local,
            SocketAddress::Unix(UnixSocketAddr::Path(server_path.to_string()))
        );

        // Server connection's peer address should be unnamed (client didn't bind)
        let server_conn_peer = task.do_getpeername(server_conn).unwrap();
        assert!(matches!(
            server_conn_peer,
            SocketAddress::Unix(UnixSocketAddr::Unnamed)
        ));

        close_socket(&task, client_fd);
        close_socket(&task, server_conn);
        close_socket(&task, server_fd);
        task.sys_unlinkat(-1, server_path, AtFlags::empty())
            .unwrap();
    }

    #[test]
    fn test_unix_socket_autobind_does_not_panic_and_assigns_unique_abstract_addrs() {
        // Regression test: `bind()` called with no address at all (`addrlen ==
        // sizeof(sa_family_t)`, i.e. `UnixSocketAddr::Unnamed`) used to unconditionally panic
        // (`todo!("autobind for unnamed unix socket")`). Real Linux auto-assigns an
        // abstract-namespace address in this case (see `unix(7)`); verify two independent
        // autobind calls get distinct, non-empty abstract addresses starting with a NUL byte,
        // matching Linux's format.
        let task = init_platform(None);
        let fd1 = create_unix_socket(&task, SockType::Datagram, SockFlags::empty());
        let fd2 = create_unix_socket(&task, SockType::Datagram, SockFlags::empty());

        task.do_bind(fd1, SocketAddress::Unix(UnixSocketAddr::Unnamed))
            .unwrap();
        task.do_bind(fd2, SocketAddress::Unix(UnixSocketAddr::Unnamed))
            .unwrap();

        let SocketAddress::Unix(UnixSocketAddr::Abstract(addr1)) =
            task.do_getsockname(fd1).unwrap()
        else {
            panic!("autobind must assign an abstract-namespace address");
        };
        let SocketAddress::Unix(UnixSocketAddr::Abstract(addr2)) =
            task.do_getsockname(fd2).unwrap()
        else {
            panic!("autobind must assign an abstract-namespace address");
        };

        assert_ne!(addr1.len(), 0);
        assert_ne!(addr2.len(), 0);
        assert_ne!(
            addr1, addr2,
            "two autobind calls must get distinct addresses"
        );

        close_socket(&task, fd1);
        close_socket(&task, fd2);
    }

    #[test]
    fn test_unix_datagram_addr() {
        let task = init_platform(None);
        let server_path = "/unix_datagram_sockname_server.sock";
        let client_path = "/unix_datagram_sockname_client.sock";

        let server_fd = create_unix_socket(&task, SockType::Datagram, SockFlags::empty());
        let client_fd = create_unix_socket(&task, SockType::Datagram, SockFlags::empty());

        // Before bind, both should have unnamed addresses
        let server_addr = task.do_getsockname(server_fd).unwrap();
        assert!(matches!(
            server_addr,
            SocketAddress::Unix(UnixSocketAddr::Unnamed)
        ));

        let client_addr = task.do_getsockname(client_fd).unwrap();
        assert!(matches!(
            client_addr,
            SocketAddress::Unix(UnixSocketAddr::Unnamed)
        ));

        // Bind server
        task.do_bind(
            server_fd,
            SocketAddress::Unix(UnixSocketAddr::Path(server_path.to_string())),
        )
        .unwrap();

        // After bind, server should have its bound address
        let server_local = task.do_getsockname(server_fd).unwrap();
        assert_eq!(
            server_local,
            SocketAddress::Unix(UnixSocketAddr::Path(server_path.to_string()))
        );

        // Bind client
        task.do_bind(
            client_fd,
            SocketAddress::Unix(UnixSocketAddr::Path(client_path.to_string())),
        )
        .unwrap();

        // After bind, client should have its bound address
        let client_local = task.do_getsockname(client_fd).unwrap();
        assert_eq!(
            client_local,
            SocketAddress::Unix(UnixSocketAddr::Path(client_path.to_string()))
        );

        // Connect client to server
        task.do_connect(
            client_fd,
            SocketAddress::Unix(UnixSocketAddr::Path(server_path.to_string())),
        )
        .unwrap();

        // After connect, getsockname should still return client's bound address
        let client_local_after_connect = task.do_getsockname(client_fd).unwrap();
        assert_eq!(
            client_local_after_connect,
            SocketAddress::Unix(UnixSocketAddr::Path(client_path.to_string()))
        );

        // getpeername should return server's address
        let client_peer = task.do_getpeername(client_fd).unwrap();
        assert_eq!(
            client_peer,
            SocketAddress::Unix(UnixSocketAddr::Path(server_path.to_string()))
        );

        // Server hasn't connected, so getpeername should fail with ENOTCONN
        let server_peer_result = task.do_getpeername(server_fd);
        assert_eq!(server_peer_result.unwrap_err(), Errno::ENOTCONN);

        close_socket(&task, server_fd);
        close_socket(&task, client_fd);
        task.sys_unlinkat(-1, server_path, AtFlags::empty())
            .unwrap();
        task.sys_unlinkat(-1, client_path, AtFlags::empty())
            .unwrap();
    }

    /// Regression test: a Unix-domain `sockaddr_un` with `sun_path` sized EXACTLY to
    /// `offsetof(sockaddr_un, sun_path) + strlen(path)` -- no trailing NUL byte anywhere in the
    /// address bytes at all -- used to fail with a spurious `EINVAL` (`read_sockaddr_from_user`
    /// used `CStr::from_bytes_until_nul`, which requires a NUL to be present). This is a real,
    /// legal `bind()`/`connect()` form real Linux's kernel accepts (`unix(7)`: `sun_path` need not
    /// be NUL-terminated when `addrlen` is sized exactly) -- confirmed live: real `dbus-daemon
    /// --session` binds its listening socket exactly this way (e.g. `/tmp/dbus-xK0Y6NnEUG`, 20 raw
    /// bytes, zero NULs), blocking any D-Bus-using guest program (`xfce4-session` and the rest of a
    /// real XFCE desktop among them) from starting.
    #[test]
    fn read_sockaddr_from_user_accepts_unix_path_with_no_nul_terminator() {
        let path = b"/tmp/dbus-xK0Y6NnEUG";
        assert!(
            !path.contains(&0),
            "test fixture itself must contain no NUL byte"
        );
        let offset = core::mem::offset_of!(super::CSockUnixAddr, path);
        let mut buf = alloc::vec![0u8; offset + path.len()];
        buf[..2].copy_from_slice(&(AddressFamily::UNIX as u16).to_ne_bytes());
        buf[offset..].copy_from_slice(path);
        let result = super::read_sockaddr_from_user::<crate::syscalls::tests::TestPlatform>(
            UserPtr::from_usize(buf.as_ptr() as usize),
            buf.len(),
        );
        assert_eq!(
            result,
            Ok(SocketAddress::Unix(UnixSocketAddr::Path(
                core::str::from_utf8(path).unwrap().to_string()
            ))),
            "a sockaddr_un with no NUL terminator and addrlen sized exactly to the path length \
             must be accepted, matching real Linux -- not rejected with a spurious EINVAL"
        );
    }

    /// A `sun_path` shorter than its buffer, NUL-padded (the OTHER legal real-Linux form -- most
    /// C code that fills a fixed-size `struct sockaddr_un` and passes `sizeof(sockaddr_un)` as
    /// `addrlen` produces exactly this shape) must still resolve to just the pre-NUL prefix, not
    /// the NUL byte(s) or anything after them.
    #[test]
    fn read_sockaddr_from_user_stops_unix_path_at_first_nul_when_padded() {
        let path = b"/tmp/short\0\0\0\0\0\0\0\0\0\0";
        let offset = core::mem::offset_of!(super::CSockUnixAddr, path);
        let mut buf = alloc::vec![0u8; offset + path.len()];
        buf[..2].copy_from_slice(&(AddressFamily::UNIX as u16).to_ne_bytes());
        buf[offset..].copy_from_slice(path);
        let result = super::read_sockaddr_from_user::<crate::syscalls::tests::TestPlatform>(
            UserPtr::from_usize(buf.as_ptr() as usize),
            buf.len(),
        );
        assert_eq!(
            result,
            Ok(SocketAddress::Unix(UnixSocketAddr::Path(
                "/tmp/short".to_string()
            )))
        );
    }
}
