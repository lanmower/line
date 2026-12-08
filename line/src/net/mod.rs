use alloc::vec;
use alloc::vec::Vec;
use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use core::sync::atomic::{AtomicBool, Ordering};

use crate::event::Events;
use crate::net::socket_channel::NetworkProxy;
use crate::platform::{Instant, TimeProvider};
use crate::sync::RawSyncPrimitivesProvider;
use crate::{Line, platform, sync};

use bitflags::bitflags;
use smoltcp::socket::{raw, tcp, udp};

pub mod errors;
pub mod local_ports;
mod phy;
pub mod socket_channel;

#[cfg(test)]
mod tests;

use errors::{
    AcceptError, BindError, CloseError, ConnectError, ListenError, LocalAddrError, ReceiveError,
    RemoteAddrError, SendError, ShutdownError, SocketError,
};
use local_ports::{LocalPort, LocalPortAllocator};

pub const INTERFACE_IP_ADDR: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

pub const GATEWAY_IP_ADDR: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

pub const SOCKET_BUFFER_SIZE: usize = 65536;

pub const SOCKET_RING_SIZE: usize = 32768;

const MAX_PACKET_COUNT: usize = 32;

pub(crate) const MAX_SOCKETS: usize = 256;

const LISTEN_QUEUE_SLOTS: usize = 64;

const MAX_QUEUE_REF_OWNERS: usize = 8;

const MAX_BACKLOG_SLOTS: usize = 16;

mod socket_buffers;
use socket_buffers::SocketBuffers;

const TCP_CONNECT_TIMEOUT: smoltcp::time::Duration = smoltcp::time::Duration::from_secs(75);

pub(crate) type SlotGenerationRow = Option<(smoltcp::iface::SocketHandle, u32)>;

pub(crate) type AcceptedSlot = Option<(smoltcp::iface::SocketHandle, u32)>;

pub struct Network<Platform>
where
    Platform: platform::IPInterfaceProvider
        + platform::TimeProvider
        + sync::RawSyncPrimitivesProvider
        + platform::SharedKernelStateProvider,
{
    line: Line<Platform>,
    socket_set: smoltcp::iface::SocketSet<'static>,
    device: phy::Device<Platform>,
    interface: smoltcp::iface::Interface,
    zero_time: Platform::Instant,
    local_port_allocator: LocalPortAllocator,
    platform_interaction: PlatformInteraction,
    queued_for_closure: [Option<SocketFd<Platform>>; MAX_SOCKETS],
    closing_in_background: [Option<smoltcp::iface::SocketHandle>; MAX_SOCKETS],
    shared_across_fork: [Option<smoltcp::iface::SocketHandle>; MAX_SOCKETS],
    accepted_slots: [AcceptedSlot; MAX_SOCKETS],
    listen_queues: [ListenQueue; LISTEN_QUEUE_SLOTS],
    reclaim_tick: u32,
    slot_generations: [SlotGenerationRow; MAX_SOCKETS],
    buffers: SocketBuffers,
}

impl<Platform> Network<Platform>
where
    Platform: platform::IPInterfaceProvider
        + platform::TimeProvider
        + sync::RawSyncPrimitivesProvider
        + platform::SharedKernelStateProvider
        + platform::SystemInfoProvider,
{
    pub fn new(line: &Line<Platform>) -> Self {
        let mut device = phy::Device::new(line.x.platform);
        let config = smoltcp::iface::Config::new(smoltcp::wire::HardwareAddress::Ip);
        let mut interface =
            smoltcp::iface::Interface::new(config, &mut device, smoltcp::time::Instant::ZERO);
        interface.update_ip_addrs(|ip_addrs| {
            match ip_addrs.push(smoltcp::wire::IpCidr::new(
                smoltcp::wire::IpAddress::Ipv4(INTERFACE_IP_ADDR),
                24,
            )) {
                Ok(()) => {}
                Err(_) => unreachable!(),
            }
            match ip_addrs.push(smoltcp::wire::IpCidr::new(
                smoltcp::wire::IpAddress::Ipv4(Ipv4Addr::LOCALHOST),
                8,
            )) {
                Ok(()) => {}
                Err(_) => unreachable!(),
            }
        });
        match interface
            .routes_mut()
            .add_default_ipv4_route(GATEWAY_IP_ADDR)
        {
            Ok(None) => {}
            _ => unreachable!(),
        }
        Self {
            line: line.clone(),
            socket_set: smoltcp::iface::SocketSet::new(alloc_shared_socket_storage(
                line.x.platform,
            )),
            device,
            interface,
            zero_time: line.x.platform.now(),
            local_port_allocator: LocalPortAllocator::new(),
            platform_interaction: PlatformInteraction::Automatic,
            queued_for_closure: core::array::from_fn(|_| None),
            closing_in_background: [None; MAX_SOCKETS],
            shared_across_fork: [None; MAX_SOCKETS],
            accepted_slots: [None; MAX_SOCKETS],
            listen_queues: core::array::from_fn(|_| ListenQueue::EMPTY),
            reclaim_tick: 0,
            slot_generations: [None; MAX_SOCKETS],
            buffers: SocketBuffers::new(line.x.platform),
        }
    }
}

fn alloc_shared_socket_storage<Platform>(
    platform: &Platform,
) -> &'static mut [smoltcp::iface::SocketStorage<'static>]
where
    Platform: platform::SharedKernelStateProvider,
{
    let layout = core::alloc::Layout::array::<smoltcp::iface::SocketStorage<'static>>(MAX_SOCKETS)
        .expect("MAX_SOCKETS layout computation cannot overflow");
    let ptr = platform
        .shared_kernel_arena_alloc_bytes(layout)
        .expect("shared_kernel_arena_alloc_bytes failed for Network::socket_set (arena exhausted)")
        .cast::<smoltcp::iface::SocketStorage<'static>>();
    for i in 0..MAX_SOCKETS {
        unsafe {
            ptr.add(i).write(smoltcp::iface::SocketStorage::EMPTY);
        }
    }
    unsafe { core::slice::from_raw_parts_mut(ptr.as_ptr(), MAX_SOCKETS) }
}

pub(crate) struct SocketHandle<Platform: RawSyncPrimitivesProvider + TimeProvider> {
    consider_closed: core::sync::atomic::AtomicBool,
    shutdown_wr_pending: bool,
    handle: smoltcp::iface::SocketHandle,
    slot_gen: u32,
    specific: ProtocolSpecific,
    proxy: Option<alloc::sync::Arc<NetworkProxy<Platform>>>,
    borrowed: bool,
    own_slot: bool,
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> SocketHandle<Platform> {
    fn with_socket<TCP, UDP, R>(
        &self,
        socket_set: &smoltcp::iface::SocketSet<'static>,
        slot_generations: &[SlotGenerationRow; MAX_SOCKETS],
        tcp: TCP,
        udp: UDP,
    ) -> Option<R>
    where
        TCP: FnOnce(&tcp::Socket) -> R,
        UDP: FnOnce(&udp::Socket) -> R,
    {
        match self.protocol() {
            crate::net::Protocol::Tcp => {
                let tcp_socket = try_get_socket(
                    socket_set,
                    self.handle,
                    Some(SlotIdentity {
                        slot_generations,
                        stamped: self.slot_gen,
                    }),
                )?;
                Some(tcp(tcp_socket))
            }
            crate::net::Protocol::Udp => {
                let udp_socket = try_get_socket(
                    socket_set,
                    self.handle,
                    Some(SlotIdentity {
                        slot_generations,
                        stamped: self.slot_gen,
                    }),
                )?;
                Some(udp(udp_socket))
            }
            crate::net::Protocol::Icmp | crate::net::Protocol::Raw { protocol: _ } => {
                unimplemented!()
            }
        }
    }

    fn with_socket_mut<TCP, UDP, R>(
        &mut self,
        socket_set: &mut smoltcp::iface::SocketSet<'static>,
        slot_generations: &[SlotGenerationRow; MAX_SOCKETS],
        tcp: TCP,
        udp: UDP,
    ) -> Option<R>
    where
        TCP: FnOnce(&mut tcp::Socket) -> R,
        UDP: FnOnce(&mut udp::Socket) -> R,
    {
        match self.protocol() {
            crate::net::Protocol::Tcp => {
                let tcp_socket = try_get_socket_mut(
                    socket_set,
                    self.handle,
                    Some(SlotIdentity {
                        slot_generations,
                        stamped: self.slot_gen,
                    }),
                )?;
                Some(tcp(tcp_socket))
            }
            crate::net::Protocol::Udp => {
                let udp_socket = try_get_socket_mut(
                    socket_set,
                    self.handle,
                    Some(SlotIdentity {
                        slot_generations,
                        stamped: self.slot_gen,
                    }),
                )?;
                Some(udp(udp_socket))
            }
            crate::net::Protocol::Icmp | crate::net::Protocol::Raw { protocol: _ } => {
                unimplemented!()
            }
        }
    }
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> core::ops::Deref
    for SocketHandle<Platform>
{
    type Target = ProtocolSpecific;
    fn deref(&self) -> &Self::Target {
        &self.specific
    }
}
impl<Platform: RawSyncPrimitivesProvider + TimeProvider> core::ops::DerefMut
    for SocketHandle<Platform>
{
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.specific
    }
}

#[expect(
    dead_code,
    reason = "these might eventually get used, they exist for completeness sake"
)]
pub(crate) enum ProtocolSpecific {
    Tcp(TcpSpecific),
    Udp(UdpSpecific),
    Icmp(IcmpSpecific),
    Raw(RawSpecific),
}

pub(crate) struct TcpSpecific {
    local_port: Option<LocalPort>,
    server_socket: Option<TcpServerSpecific>,
    immediate_close: AtomicBool,
    connect_initiated_at_us: Option<smoltcp::time::Instant>,
    connect_peer_port: Option<u16>,
}

struct ListenQueue {
    ip_listen_endpoint: smoltcp::wire::IpListenEndpoint,
    refs: u16,
    ref_pids: [u32; MAX_QUEUE_REF_OWNERS],
    backlog: u16,
    handles: [Option<smoltcp::iface::SocketHandle>; MAX_BACKLOG_SLOTS],
}

impl ListenQueue {
    const EMPTY: Self = Self {
        ip_listen_endpoint: smoltcp::wire::IpListenEndpoint {
            addr: None,
            port: 0,
        },
        refs: 0,
        ref_pids: [0; MAX_QUEUE_REF_OWNERS],
        backlog: 0,
        handles: [None; MAX_BACKLOG_SLOTS],
    };

    fn live_handles(&self) -> usize {
        self.handles.iter().flatten().count()
    }

    fn record_referent(&mut self, pid: u32) {
        if pid == 0 || self.ref_pids.contains(&pid) {
            return;
        }
        if let Some(slot) = self.ref_pids.iter_mut().find(|slot| **slot == 0) {
            *slot = pid;
        }
    }

    fn drop_referent(&mut self, pid: u32) {
        for slot in &mut self.ref_pids {
            if *slot == pid {
                *slot = 0;
            }
        }
    }

    fn referent_pids(&self) -> [u32; MAX_QUEUE_REF_OWNERS] {
        self.ref_pids
    }

    #[allow(clippy::cast_possible_truncation)]
    fn set_backlog(&mut self, backlog: u16) {
        self.backlog = backlog.max(1).min(MAX_BACKLOG_SLOTS as u16);
    }

    fn refill(&mut self, socket_set: &mut smoltcp::iface::SocketSet, buffers: &mut SocketBuffers) {
        let backlog = usize::from(self.backlog);
        for _ in self.live_handles()..backlog {
            if socket_set.iter().count() >= MAX_SOCKETS {
                line_util_log::warn!(
                    port = self.ip_listen_endpoint.port;
                    "listen backlog cannot be refilled: the socket table is full"
                );
                break;
            }
            let Some((rx, tx, claim)) = buffers.tcp() else {
                break;
            };
            let mut listening_socket = tcp::Socket::new(rx, tx);
            match listening_socket.listen(self.ip_listen_endpoint) {
                Ok(()) => {}
                Err(tcp::ListenError::InvalidState) => {
                    unreachable!()
                }
                Err(tcp::ListenError::Unaddressable) => {
                    unreachable!()
                }
            }
            let handle = socket_set.add(listening_socket);
            buffers.adopt(handle, claim);
            let Some(slot) = self.handles.iter_mut().find(|slot| slot.is_none()) else {
                break;
            };
            *slot = Some(handle);
        }
    }
}

struct TcpServerSpecific {
    ip_listen_endpoint: smoltcp::wire::IpListenEndpoint,
    backlog: Option<u16>,
}

pub(crate) struct UdpSpecific {
    remote_endpoint: Option<smoltcp::wire::IpEndpoint>,
}
pub(crate) struct IcmpSpecific {}

pub(crate) struct RawSpecific {
    protocol: u8,
}

#[expect(
    dead_code,
    reason = "the dead ones exist for completeness sake, might eventually get used"
)]
impl ProtocolSpecific {
    fn protocol(&self) -> Protocol {
        match self {
            ProtocolSpecific::Tcp(_) => Protocol::Tcp,
            ProtocolSpecific::Udp(_) => Protocol::Udp,
            ProtocolSpecific::Icmp(_) => Protocol::Icmp,
            ProtocolSpecific::Raw(RawSpecific { protocol, .. }) => Protocol::Raw {
                protocol: *protocol,
            },
        }
    }

    fn tcp(&self) -> &TcpSpecific {
        match self {
            ProtocolSpecific::Tcp(specific) => specific,
            _ => unreachable!(),
        }
    }

    fn tcp_mut(&mut self) -> &mut TcpSpecific {
        match self {
            ProtocolSpecific::Tcp(specific) => specific,
            _ => unreachable!(),
        }
    }

    fn udp(&self) -> &UdpSpecific {
        match self {
            ProtocolSpecific::Udp(specific) => specific,
            _ => unreachable!(),
        }
    }

    fn udp_mut(&mut self) -> &mut UdpSpecific {
        match self {
            ProtocolSpecific::Udp(specific) => specific,
            _ => unreachable!(),
        }
    }

    fn icmp(&self) -> &IcmpSpecific {
        match self {
            ProtocolSpecific::Icmp(specific) => specific,
            _ => unreachable!(),
        }
    }

    fn icmp_mut(&mut self) -> &mut IcmpSpecific {
        match self {
            ProtocolSpecific::Icmp(specific) => specific,
            _ => unreachable!(),
        }
    }

    fn raw(&self) -> &RawSpecific {
        match self {
            ProtocolSpecific::Raw(specific) => specific,
            _ => unreachable!(),
        }
    }

    fn raw_mut(&mut self) -> &mut RawSpecific {
        match self {
            ProtocolSpecific::Raw(specific) => specific,
            _ => unreachable!(),
        }
    }
}

pub enum PlatformInteraction {
    Automatic,
    Manual,
}

#[derive(Clone, Copy)]
enum PollDirection {
    Ingress,
    Egress,
    Both,
}

#[derive(Clone, Copy, Debug)]
pub enum PlatformInteractionReinvocationAdvice {
    CallAgainImmediately,
    WaitOnDeviceOrSocketInteraction {
        timeout: Option<core::time::Duration>,
    },
}
impl PlatformInteractionReinvocationAdvice {
    #[must_use]
    pub fn call_again_immediately(self) -> bool {
        matches!(self, Self::CallAgainImmediately)
    }
}

fn slot_generation(
    slot_generations: &[SlotGenerationRow; MAX_SOCKETS],
    handle: smoltcp::iface::SocketHandle,
) -> Option<u32> {
    for row in slot_generations {
        if let Some((marked, generation)) = *row
            && marked == handle
        {
            return Some(generation);
        }
    }
    None
}

fn mint_slot_generation(
    slot_generations: &mut [SlotGenerationRow; MAX_SOCKETS],
    handle: smoltcp::iface::SocketHandle,
) -> u32 {
    for row in slot_generations.iter_mut() {
        if let Some((marked, generation)) = *row
            && marked == handle
        {
            return generation;
        }
    }
    for row in slot_generations.iter_mut() {
        if row.is_none() {
            *row = Some((handle, 1));
            return 1;
        }
    }
    0
}

fn bump_slot_generation(
    slot_generations: &mut [SlotGenerationRow; MAX_SOCKETS],
    handle: smoltcp::iface::SocketHandle,
) {
    for row in slot_generations.iter_mut() {
        if let Some((marked, generation)) = row.as_mut()
            && *marked == handle
        {
            *generation = generation.wrapping_add(1);
            return;
        }
    }
    for row in slot_generations.iter_mut() {
        if row.is_none() {
            *row = Some((handle, 1));
            return;
        }
    }
}

struct SlotIdentity<'a> {
    slot_generations: &'a [SlotGenerationRow; MAX_SOCKETS],
    stamped: u32,
}

impl SlotIdentity<'_> {
    fn matches(&self, handle: smoltcp::iface::SocketHandle) -> bool {
        slot_generation(self.slot_generations, handle) == Some(self.stamped)
    }
}

fn try_get_socket<'a, T: smoltcp::socket::AnySocket<'static>>(
    socket_set: &'a smoltcp::iface::SocketSet<'static>,
    handle: smoltcp::iface::SocketHandle,
    identity: Option<SlotIdentity<'_>>,
) -> Option<&'a T> {
    if identity.is_some_and(|identity| !identity.matches(handle)) {
        return None;
    }
    socket_set.iter().find_map(|(candidate, socket)| {
        if candidate == handle {
            T::downcast(socket)
        } else {
            None
        }
    })
}

fn try_get_socket_mut<'a, T: smoltcp::socket::AnySocket<'static>>(
    socket_set: &'a mut smoltcp::iface::SocketSet<'static>,
    handle: smoltcp::iface::SocketHandle,
    identity: Option<SlotIdentity<'_>>,
) -> Option<&'a mut T> {
    if identity.is_some_and(|identity| !identity.matches(handle)) {
        return None;
    }
    socket_set.iter_mut().find_map(|(candidate, socket)| {
        if candidate == handle {
            T::downcast_mut(socket)
        } else {
            None
        }
    })
}

impl<Platform> Network<Platform>
where
    Platform: platform::IPInterfaceProvider
        + platform::TimeProvider
        + sync::RawSyncPrimitivesProvider
        + platform::SharedKernelStateProvider
        + platform::SystemInfoProvider,
{
    pub fn rebind_per_process_fields(&mut self, line: &Line<Platform>) {
        let loopback = core::mem::take(&mut self.device.loopback);
        self.device = phy::Device::new(line.x.platform);
        self.device.loopback = loopback;
        let stale_line = core::mem::replace(&mut self.line, line.clone());
        core::mem::forget(stale_line);
    }

    pub fn reset_after_poisoning(&mut self) {
        let stale_handles: Vec<smoltcp::iface::SocketHandle> =
            self.socket_set.iter().map(|(handle, _)| handle).collect();
        for handle in stale_handles {
            if !Self::socket_set_contains(&self.socket_set, handle) {
                continue;
            }
            core::mem::forget(Self::remove_socket(
                &mut self.socket_set,
                &mut self.buffers,
                &mut self.slot_generations,
                handle,
            ));
        }
        self.closing_in_background = [None; MAX_SOCKETS];
        for queue in &mut self.listen_queues {
            queue.handles = [None; MAX_BACKLOG_SLOTS];
        }
        self.buffers.reset();
        self.queued_for_closure = core::array::from_fn(|_| None);
        self.local_port_allocator.reset_after_poisoning();
    }

    pub fn set_platform_interaction(&mut self, platform_interaction: PlatformInteraction) {
        self.platform_interaction = platform_interaction;
    }

    pub fn perform_platform_interaction(&mut self) -> PlatformInteractionReinvocationAdvice {
        assert!(
            matches!(self.platform_interaction, PlatformInteraction::Manual),
            "Requires manual-mode interactions"
        );
        match self.internal_perform_platform_interaction() {
            smoltcp::iface::PollResult::SocketStateChanged => {
                PlatformInteractionReinvocationAdvice::CallAgainImmediately
            }
            smoltcp::iface::PollResult::None => {
                let poll_at = self.poll_at();
                PlatformInteractionReinvocationAdvice::WaitOnDeviceOrSocketInteraction {
                    timeout: poll_at,
                }
            }
        }
    }

    fn poll_at(&mut self) -> Option<core::time::Duration> {
        let timestamp = self.now();
        self.interface
            .poll_at(timestamp, &self.socket_set)
            .map(|instant| {
                if timestamp < instant {
                    let diff = instant - timestamp;
                    diff.into()
                } else {
                    core::time::Duration::ZERO
                }
            })
    }

    fn internal_perform_platform_interaction(&mut self) -> smoltcp::iface::PollResult {
        self.attempt_to_close_queued();
        self.remove_dead_sockets();
        self.close_pending_sockets();

        self.drain_all_socket_channel_buffers();
        self.maintain_listening_queues();
        if !platform::IPInterfaceProvider::owns_ip_interface(self.device.platform) {
            return smoltcp::iface::PollResult::None;
        }
        self.interface
            .poll(self.now(), &mut self.device, &mut self.socket_set)
    }

    fn automated_platform_interaction(&mut self, _direction: PollDirection) {
        match self.platform_interaction {
            PlatformInteraction::Automatic => {
                self.internal_perform_platform_interaction();
            }
            PlatformInteraction::Manual => {}
        }
    }

    fn socket_set_contains(
        socket_set: &smoltcp::iface::SocketSet<'static>,
        handle: smoltcp::iface::SocketHandle,
    ) -> bool {
        socket_set.iter().any(|(h, _)| h == handle)
    }

    fn remove_socket(
        socket_set: &mut smoltcp::iface::SocketSet<'static>,
        buffers: &mut SocketBuffers,
        slot_generations: &mut [SlotGenerationRow; MAX_SOCKETS],
        handle: smoltcp::iface::SocketHandle,
    ) -> smoltcp::socket::Socket<'static> {
        bump_slot_generation(slot_generations, handle);
        let socket = socket_set.remove(handle);
        buffers.release(handle);
        socket
    }

    fn mint_handle_generation(&mut self, handle: smoltcp::iface::SocketHandle) -> u32 {
        mint_slot_generation(&mut self.slot_generations, handle)
    }

    fn handle_is_live(
        socket_set: &smoltcp::iface::SocketSet<'static>,
        slot_generations: &[SlotGenerationRow; MAX_SOCKETS],
        handle: smoltcp::iface::SocketHandle,
        stamped: u32,
    ) -> bool {
        socket_set.iter().any(|(h, _)| h == handle)
            && SlotIdentity {
                slot_generations,
                stamped,
            }
            .matches(handle)
    }

    fn reclaim_finished_backlog_slots(
        socket_set: &mut smoltcp::iface::SocketSet<'static>,
        buffers: &mut SocketBuffers,
        slot_generations: &mut [SlotGenerationRow; MAX_SOCKETS],
        handles: &mut [Option<smoltcp::iface::SocketHandle>; MAX_BACKLOG_SLOTS],
    ) -> usize {
        let mut reclaimed = 0usize;
        for slot in handles.iter_mut() {
            let Some(handle) = *slot else {
                continue;
            };
            if !Self::socket_set_contains(socket_set, handle) {
                *slot = None;
                continue;
            }
            let Some(socket) = try_get_socket::<tcp::Socket>(socket_set, handle, None) else {
                *slot = None;
                continue;
            };
            let terminal = matches!(
                socket.state(),
                tcp::State::Closed
                    | tcp::State::TimeWait
                    | tcp::State::Closing
                    | tcp::State::LastAck
                    | tcp::State::FinWait1
                    | tcp::State::FinWait2
            );
            if !terminal
                || (socket.state() == tcp::State::Closed && socket.remote_endpoint().is_some())
            {
                continue;
            }
            core::mem::forget(Self::remove_socket(
                socket_set,
                buffers,
                slot_generations,
                handle,
            ));
            *slot = None;
            reclaimed += 1;
        }
        reclaimed
    }

    fn listen_queue_index(&self, port: u16) -> Option<usize> {
        self.listen_queues
            .iter()
            .position(|queue| queue.ip_listen_endpoint.port == port)
    }

    fn register_listen_queue(
        &mut self,
        ip_listen_endpoint: smoltcp::wire::IpListenEndpoint,
        backlog: u16,
    ) -> Option<usize> {
        let port = ip_listen_endpoint.port;
        let me = self.line.platform().current_pid();
        if let Some(index) = self.listen_queue_index(port) {
            let queue = &mut self.listen_queues[index];
            queue.set_backlog(backlog);
            queue.refs = queue.refs.saturating_add(1);
            queue.record_referent(me);
            return Some(index);
        }
        let index = self
            .listen_queues
            .iter()
            .position(|queue| queue.ip_listen_endpoint.port == 0)?;
        let queue = &mut self.listen_queues[index];
        queue.ip_listen_endpoint = ip_listen_endpoint;
        queue.refs = 1;
        queue.set_backlog(backlog);
        queue.ref_pids = [0; MAX_QUEUE_REF_OWNERS];
        queue.record_referent(me);
        Some(index)
    }

    fn release_listen_queue(&mut self, port: u16) {
        let Some(index) = self.listen_queue_index(port) else {
            return;
        };
        let me = self.line.platform().current_pid();
        let queue = &mut self.listen_queues[index];
        queue.refs = queue.refs.saturating_sub(1);
        queue.drop_referent(me);
        let remaining = queue.referent_pids();
        let live = remaining
            .iter()
            .filter(|pid| {
                **pid != 0 && (**pid == me || self.line.platform().is_process_alive(**pid))
            })
            .count();
        let retire = live == 0 && queue.refs == 0;
        if !retire {
            return;
        }
        self.retire_listen_queue(index);
    }

    fn retire_listen_queue(&mut self, index: usize) {
        let queue = &mut self.listen_queues[index];
        let handles = core::mem::replace(&mut queue.handles, [None; MAX_BACKLOG_SLOTS]);
        queue.ip_listen_endpoint.port = 0;
        queue.backlog = 0;
        queue.refs = 0;
        queue.ref_pids = [0; MAX_QUEUE_REF_OWNERS];
        for handle in handles.into_iter().flatten() {
            if try_get_socket::<tcp::Socket>(&self.socket_set, handle, None).is_none() {
                continue;
            }
            let _ = Self::remove_socket(
                &mut self.socket_set,
                &mut self.buffers,
                &mut self.slot_generations,
                handle,
            );
        }
    }

    fn remove_dead_sockets(&mut self) {
        for slot in &mut self.closing_in_background {
            let Some(handle) = *slot else { continue };
            if !Self::socket_set_contains(&self.socket_set, handle) {
                *slot = None;
                continue;
            }
            let Some(tcp_socket) = try_get_socket::<tcp::Socket>(&self.socket_set, handle, None)
            else {
                *slot = None;
                continue;
            };
            if !tcp_socket.is_open() && tcp_socket.remote_endpoint().is_none() {
                core::mem::forget(Self::remove_socket(
                    &mut self.socket_set,
                    &mut self.buffers,
                    &mut self.slot_generations,
                    handle,
                ));
                *slot = None;
            }
        }
    }

    fn close_pending_sockets(&mut self) {
        let Some(table) = self.line.try_descriptor_table() else {
            return;
        };
        for (_, mut handle) in table.iter_mut_nowait::<Network<Platform>>() {
            let socket_handle = &mut handle.entry;
            if socket_handle.shutdown_wr_pending {
                if !Self::handle_is_live(
                    &self.socket_set,
                    &self.slot_generations,
                    socket_handle.handle,
                    socket_handle.slot_gen,
                ) {
                    socket_handle.shutdown_wr_pending = false;
                } else if !socket_handle
                    .proxy
                    .as_ref()
                    .is_some_and(|proxy| proxy.has_pending_tx())
                {
                    let sent_fin = socket_handle.with_socket_mut(
                        &mut self.socket_set,
                        &self.slot_generations,
                        |tcp_socket| {
                            let has_pending_data =
                                tcp_socket.may_send() && tcp_socket.send_queue() > 0;
                            if !has_pending_data {
                                tcp_socket.close();
                            }
                            !has_pending_data
                        },
                        |_| true,
                    );
                    if sent_fin.unwrap_or(true) {
                        socket_handle.shutdown_wr_pending = false;
                    }
                }
            }
            if socket_handle
                .consider_closed
                .load(core::sync::atomic::Ordering::Relaxed)
            {
                if !Self::handle_is_live(
                    &self.socket_set,
                    &self.slot_generations,
                    socket_handle.handle,
                    socket_handle.slot_gen,
                ) {
                    socket_handle
                        .consider_closed
                        .store(false, core::sync::atomic::Ordering::Relaxed);
                    continue;
                }
                if let Some(proxy) = &socket_handle.proxy
                    && proxy.has_pending_tx()
                {
                    continue;
                }

                let closed = socket_handle.with_socket_mut(
                    &mut self.socket_set,
                    &self.slot_generations,
                    |tcp_socket| {
                        let has_pending_data = tcp_socket.may_send() && tcp_socket.send_queue() > 0;
                        if !has_pending_data {
                            tcp_socket.close();
                        }
                        !has_pending_data
                    },
                    |udp_socket| {
                        let has_pending_data = udp_socket.is_open() && udp_socket.send_queue() > 0;
                        if !has_pending_data {
                            udp_socket.close();
                        }
                        !has_pending_data
                    },
                );
                if closed.unwrap_or(true) {
                    socket_handle
                        .consider_closed
                        .store(false, core::sync::atomic::Ordering::Relaxed);
                }
            }
        }
    }

    fn mark_shared_across_fork(&mut self, handle: smoltcp::iface::SocketHandle) {
        if self.is_shared_across_fork(handle) {
            return;
        }
        if let Some(slot) = self
            .shared_across_fork
            .iter_mut()
            .find(|slot| slot.is_none())
        {
            *slot = Some(handle);
        }
    }

    fn is_shared_across_fork(&self, handle: smoltcp::iface::SocketHandle) -> bool {
        self.shared_across_fork.contains(&Some(handle))
    }

    fn mark_accepted_in(
        accepted_slots: &mut [AcceptedSlot; MAX_SOCKETS],
        slot_generations: &mut [SlotGenerationRow; MAX_SOCKETS],
        handle: smoltcp::iface::SocketHandle,
    ) {
        if Self::is_accepted_in(accepted_slots, slot_generations, handle) {
            return;
        }
        let generation = mint_slot_generation(slot_generations, handle);
        if let Some(slot) = accepted_slots.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some((handle, generation));
        }
    }

    fn is_accepted_in(
        accepted_slots: &[AcceptedSlot; MAX_SOCKETS],
        slot_generations: &[SlotGenerationRow; MAX_SOCKETS],
        handle: smoltcp::iface::SocketHandle,
    ) -> bool {
        let current = slot_generation(slot_generations, handle);
        accepted_slots.iter().any(|marked| {
            marked.is_some_and(|(marked_handle, generation)| {
                marked_handle == handle && current == Some(generation)
            })
        })
    }

    fn clear_accepted_in(
        accepted_slots: &mut [AcceptedSlot; MAX_SOCKETS],
        handle: smoltcp::iface::SocketHandle,
    ) {
        for slot in accepted_slots.iter_mut() {
            if slot.is_some_and(|(marked_handle, _)| marked_handle == handle) {
                *slot = None;
            }
        }
    }

    fn unclaimed_connection_on(
        socket_set: &smoltcp::iface::SocketSet<'static>,
        accepted_slots: &[AcceptedSlot; MAX_SOCKETS],
        slot_generations: &[SlotGenerationRow; MAX_SOCKETS],
        port: u16,
    ) -> Option<smoltcp::iface::SocketHandle> {
        socket_set.iter().find_map(|(handle, socket)| {
            let smoltcp::socket::Socket::Tcp(socket) = socket else {
                return None;
            };
            let established = matches!(
                socket.state(),
                tcp::State::Established | tcp::State::CloseWait
            );
            let on_port = socket
                .local_endpoint()
                .is_some_and(|local| local.port == port);
            let claimed = Self::is_accepted_in(accepted_slots, slot_generations, handle);
            (established && on_port && socket.remote_endpoint().is_some() && !claimed)
                .then_some(handle)
        })
    }

    fn take_ready_backlog_slot(
        socket_set: &mut smoltcp::iface::SocketSet<'static>,
        buffers: &mut SocketBuffers,
        accepted_slots: &mut [AcceptedSlot; MAX_SOCKETS],
        slot_generations: &mut [SlotGenerationRow; MAX_SOCKETS],
        queue: &mut ListenQueue,
    ) -> Option<smoltcp::iface::SocketHandle> {
        Self::reap_stale_claims_in(socket_set, accepted_slots, slot_generations);
        let position = queue.handles.iter().position(|slot| {
            let Some(handle) = *slot else {
                return false;
            };
            try_get_socket::<tcp::Socket>(socket_set, handle, None).is_some_and(|socket| {
                matches!(
                    socket.state(),
                    tcp::State::Established | tcp::State::CloseWait
                )
            }) && !Self::is_accepted_in(accepted_slots, slot_generations, handle)
        })?;
        let ready_handle = queue.handles[position].take()?;
        Self::mark_accepted_in(accepted_slots, slot_generations, ready_handle);
        queue.refill(socket_set, buffers);
        Some(ready_handle)
    }

    fn reap_stale_claims_in(
        socket_set: &smoltcp::iface::SocketSet<'static>,
        accepted_slots: &mut [AcceptedSlot; MAX_SOCKETS],
        slot_generations: &[SlotGenerationRow; MAX_SOCKETS],
    ) {
        let stale: alloc::vec::Vec<smoltcp::iface::SocketHandle> = accepted_slots
            .iter()
            .flatten()
            .copied()
            .filter(|(handle, generation)| {
                if slot_generation(slot_generations, *handle) != Some(*generation) {
                    return true;
                }
                !socket_set.iter().any(|(live, socket)| {
                    live == *handle
                        && matches!(socket, smoltcp::socket::Socket::Tcp(socket) if matches!(
                            socket.state(),
                            tcp::State::Established | tcp::State::CloseWait
                        ))
                })
            })
            .map(|(handle, _)| handle)
            .collect();
        for handle in stale {
            Self::clear_accepted_in(accepted_slots, handle);
        }
    }

    fn drain_all_socket_channel_buffers(&mut self) {
        let now = self.now();
        Self::reap_stale_claims_in(
            &self.socket_set,
            &mut self.accepted_slots,
            &self.slot_generations,
        );
        let Some(table) = self.line.try_descriptor_table() else {
            return;
        };
        for (_, entry) in table.iter_nowait::<Network<Platform>>() {
            let shared_across_fork = self.is_shared_across_fork(entry.entry.handle);
            Self::drain_socket_channel_buffers(
                &mut self.socket_set,
                &self.slot_generations,
                &entry.entry,
                now,
                shared_across_fork,
                false,
                &self.accepted_slots,
            );
        }
        drop(table);
    }

    fn reclaim_orphaned_listen_queues(&mut self) {
        let tick = self.reclaim_tick;
        self.reclaim_tick = self.reclaim_tick.wrapping_add(1);
        if tick == 0 || !tick.is_multiple_of(512) {
            return;
        }
        let me = self.line.platform().current_pid();
        for index in 0..LISTEN_QUEUE_SLOTS {
            let port = self.listen_queues[index].ip_listen_endpoint.port;
            if port == 0 {
                continue;
            }
            let remaining = self.listen_queues[index].referent_pids();
            if !remaining.iter().any(|pid| *pid != 0) {
                continue;
            }
            let live = remaining
                .iter()
                .filter(|pid| {
                    **pid != 0 && (**pid == me || self.line.platform().is_process_alive(**pid))
                })
                .count();
            if live > 0 {
                continue;
            }
            self.retire_listen_queue(index);
        }
    }

    fn maintain_listening_queues(&mut self) {
        self.reclaim_orphaned_listen_queues();
        for index in 0..LISTEN_QUEUE_SLOTS {
            if self.listen_queues[index].ip_listen_endpoint.port == 0 {
                continue;
            }
            let Self {
                listen_queues,
                socket_set,
                buffers,
                slot_generations,
                ..
            } = self;
            Self::maintain_one_listening_queue(
                socket_set,
                buffers,
                slot_generations,
                &mut listen_queues[index],
            );
        }
    }

    fn maintain_one_listening_queue(
        socket_set: &mut smoltcp::iface::SocketSet<'static>,
        buffers: &mut SocketBuffers,
        slot_generations: &mut [SlotGenerationRow; MAX_SOCKETS],
        queue: &mut ListenQueue,
    ) {
        let backlog = usize::from(queue.backlog);
        let handles_before = queue.live_handles();
        for slot in &mut queue.handles {
            if let Some(handle) = *slot
                && !Self::socket_set_contains(socket_set, handle)
            {
                *slot = None;
            }
        }
        Self::reclaim_finished_backlog_slots(
            socket_set,
            buffers,
            slot_generations,
            &mut queue.handles,
        );
        if queue.live_handles() == handles_before && handles_before >= backlog {
            return;
        }
        if socket_set.iter().count() >= MAX_SOCKETS {
            return;
        }
        queue.refill(socket_set, buffers);
    }

    fn drain_socket_channel_buffers(
        socket_set: &mut smoltcp::iface::SocketSet<'static>,
        slot_generations: &[SlotGenerationRow; MAX_SOCKETS],
        socket_handle: &SocketHandle<Platform>,
        now: smoltcp::time::Instant,
        shared_across_fork: bool,
        pull_rx: bool,
        accepted_slots: &[AcceptedSlot; MAX_SOCKETS],
    ) {
        let proxy = match &socket_handle.proxy {
            Some(proxy) => proxy.as_ref(),
            None => return,
        };
        if shared_across_fork {
            match proxy {
                NetworkProxy::Stream(channel) => channel.mark_shared_across_fork(),
                NetworkProxy::Datagram(channel) => channel.mark_shared_across_fork(),
                NetworkProxy::Raw => {}
            }
        }
        if !Self::handle_is_live(
            socket_set,
            slot_generations,
            socket_handle.handle,
            socket_handle.slot_gen,
        ) {
            return;
        }
        match (socket_handle.protocol(), proxy) {
            (Protocol::Tcp, NetworkProxy::Stream(proxy)) => {
                let Some(tcp_socket) = try_get_socket_mut::<tcp::Socket>(
                    socket_set,
                    socket_handle.handle,
                    Some(SlotIdentity {
                        slot_generations,
                        stamped: socket_handle.slot_gen,
                    }),
                ) else {
                    return;
                };

                while tcp_socket.can_send() {
                    let sent = proxy
                        .pop_tx_data_with(|data| tcp_socket.send_slice(data).unwrap_or_default());
                    if sent == 0 {
                        break;
                    }
                }

                if proxy.is_write_shutdown() && !proxy.has_pending_tx() && tcp_socket.may_send() {
                    tcp_socket.close();
                }

                if !shared_across_fork || pull_rx {
                    while tcp_socket.can_recv() {
                        let received = proxy.push_rx_data_with(|buf| {
                            tcp_socket.recv_slice(buf).unwrap_or_default()
                        });
                        if received == 0 {
                            break;
                        }
                    }
                }
                if shared_across_fork {
                    proxy.set_smoltcp_rx_pending(tcp_socket.can_recv());
                }

                if let tcp::State::Established = tcp_socket.state() {
                    proxy.set_state(socket_channel::SocketState::Connected);
                    proxy.clear_async_error();
                }
                let tcp_specific = socket_handle.specific.tcp();
                if tcp_specific.server_socket.is_none()
                    && !tcp_socket.can_recv()
                    && matches!(
                        tcp_socket.state(),
                        tcp::State::CloseWait
                            | tcp::State::LastAck
                            | tcp::State::Closing
                            | tcp::State::TimeWait
                    )
                {
                    proxy.mark_peer_closed();
                }
                if !tcp_socket.is_open() && tcp_specific.server_socket.is_none() {
                    match proxy.state() {
                        socket_channel::SocketState::Connecting => {
                            let error = match tcp_specific.connect_initiated_at_us {
                                Some(initiated_at) if now - initiated_at >= TCP_CONNECT_TIMEOUT => {
                                    errors::SocketAsyncError::TimedOut
                                }
                                _ => errors::SocketAsyncError::ConnectionRefused,
                            };
                            proxy.set_async_error(error);
                            proxy.set_state(socket_channel::SocketState::Error);
                        }
                        socket_channel::SocketState::Connected => {
                            proxy.set_async_error(errors::SocketAsyncError::ConnectionReset);
                            proxy.set_state(socket_channel::SocketState::Closed);
                        }
                        _ => {
                            proxy.set_state(socket_channel::SocketState::Closed);
                        }
                    }
                }

                if let Some(server_socket) = tcp_specific.server_socket.as_ref()
                    && !proxy.is_readable()
                {
                    let pending = Self::unclaimed_connection_on(
                        socket_set,
                        accepted_slots,
                        slot_generations,
                        server_socket.ip_listen_endpoint.port,
                    )
                    .is_some();
                    if pending {
                        proxy.set_readable(true);
                        proxy.notify_io_event(Events::IN);
                    }
                }
            }
            (Protocol::Udp, NetworkProxy::Datagram(udp_proxy)) => {
                let Some(udp_socket) = try_get_socket_mut::<udp::Socket>(
                    socket_set,
                    socket_handle.handle,
                    Some(SlotIdentity {
                        slot_generations,
                        stamped: socket_handle.slot_gen,
                    }),
                ) else {
                    return;
                };
                let remote_endpoint = socket_handle.udp().remote_endpoint;

                while udp_socket.can_send() {
                    let result = udp_proxy.try_send_datagram_with(|data, addr| {
                        let destination = addr
                            .map(|s| match s {
                                SocketAddr::V4(addr) => smoltcp::wire::IpEndpoint::from(addr),
                                SocketAddr::V6(_) => unimplemented!(),
                            })
                            .or(remote_endpoint);
                        if let Some(endpoint) = destination {
                            udp_socket.send_slice(data, endpoint).is_ok()
                        } else {
                            true
                        }
                    });
                    if result != Some(true) {
                        break;
                    }
                }

                if !shared_across_fork || pull_rx {
                    while udp_socket.can_recv() {
                        let received = udp_proxy.try_recv_datagram_with(|| {
                            let (data, meta) = udp_socket.recv().ok()?;
                            let source_addr = match meta.endpoint.addr {
                                smoltcp::wire::IpAddress::Ipv4(ipv4) => SocketAddr::V4(
                                    core::net::SocketAddrV4::new(ipv4, meta.endpoint.port),
                                ),
                            };
                            Some((data.into(), source_addr))
                        });
                        if received.is_none() {
                            break;
                        }
                    }
                }
                if shared_across_fork {
                    udp_proxy.set_smoltcp_rx_pending(udp_socket.can_recv());
                }
            }
            (Protocol::Icmp | Protocol::Raw { .. }, _) => {
                unimplemented!()
            }
            _ => panic!("Mismatched protocol and proxy type"),
        }
    }

    pub fn drain_rx_into_proxy(&mut self, fd: &SocketFd<Platform>) -> bool {
        let now = self.now();
        let Some(table) = self.line.try_descriptor_table() else {
            return false;
        };
        let Some(entry) = table.get_entry(fd) else {
            return false;
        };
        let shared_across_fork = self.is_shared_across_fork(entry.entry.handle);
        Self::drain_socket_channel_buffers(
            &mut self.socket_set,
            &self.slot_generations,
            &entry.entry,
            now,
            shared_across_fork,
            true,
            &self.accepted_slots,
        );
        true
    }
}

impl<Platform> Network<Platform>
where
    Platform: platform::IPInterfaceProvider
        + platform::TimeProvider
        + sync::RawSyncPrimitivesProvider
        + platform::SharedKernelStateProvider
        + platform::SystemInfoProvider,
{
    fn now(&self) -> smoltcp::time::Instant {
        smoltcp::time::Instant::from_micros(
            i64::try_from(
                self.device
                    .platform
                    .now()
                    .duration_since(&self.zero_time)
                    .as_micros(),
            )
            .unwrap(),
        )
    }

    pub fn socket(&mut self, protocol: Protocol) -> Result<SocketFd<Platform>, SocketError> {
        if self.socket_set.iter().count() >= MAX_SOCKETS {
            return Err(SocketError::TooManySockets);
        }
        let handle = match protocol {
            Protocol::Tcp => {
                let Some((rx, tx, claim)) = self.buffers.tcp() else {
                    return Err(SocketError::TooManySockets);
                };
                let handle = self.socket_set.add(tcp::Socket::new(rx, tx));
                self.buffers.adopt(handle, claim);
                handle
            }
            Protocol::Udp => {
                let Some((rx, tx, claim)) = self.buffers.udp() else {
                    return Err(SocketError::TooManySockets);
                };
                let handle = self.socket_set.add(udp::Socket::new(rx, tx));
                self.buffers.adopt(handle, claim);
                handle
            }
            Protocol::Icmp => return Err(SocketError::UnsupportedProtocol(1)),
            Protocol::Raw { protocol } => {
                return Err(SocketError::UnsupportedProtocol(protocol));

                #[expect(
                    unreachable_code,
                    reason = "currently raw is just directly disallowed; we might bring this code back in the future"
                )]
                self.socket_set.add(raw::Socket::new(
                    smoltcp::wire::IpVersion::Ipv4,
                    smoltcp::wire::IpProtocol::from(protocol),
                    smoltcp::storage::PacketBuffer::new(
                        vec![smoltcp::storage::PacketMetadata::EMPTY; MAX_PACKET_COUNT],
                        vec![0u8; SOCKET_BUFFER_SIZE],
                    ),
                    smoltcp::storage::PacketBuffer::new(
                        vec![smoltcp::storage::PacketMetadata::EMPTY; MAX_PACKET_COUNT],
                        vec![0u8; SOCKET_BUFFER_SIZE],
                    ),
                ))
            }
        };

        let slot_gen = self.mint_handle_generation(handle);
        Ok(self.new_socket_fd_for(SocketHandle {
            consider_closed: core::sync::atomic::AtomicBool::new(false),
            shutdown_wr_pending: false,
            handle,
            slot_gen,
            specific: match protocol {
                Protocol::Tcp => ProtocolSpecific::Tcp(TcpSpecific {
                    local_port: None,
                    server_socket: None,
                    immediate_close: AtomicBool::new(false),
                    connect_initiated_at_us: None,
                    connect_peer_port: None,
                }),
                Protocol::Udp => ProtocolSpecific::Udp(UdpSpecific {
                    remote_endpoint: None,
                }),
                Protocol::Icmp => unimplemented!(),
                Protocol::Raw { protocol: _ } => unimplemented!(),
            },
            proxy: None,
            borrowed: false,
            own_slot: false,
        }))
    }

    fn new_socket_fd_for(&mut self, socket_handle: SocketHandle<Platform>) -> SocketFd<Platform> {
        self.line.descriptor_table_mut().insert(socket_handle)
    }

    #[must_use]
    pub fn set_socket_proxy(
        &mut self,
        fd: &SocketFd<Platform>,
        proxy: alloc::sync::Arc<NetworkProxy<Platform>>,
    ) -> bool {
        let descriptor_table = self.line.descriptor_table();
        let Some(mut table_entry) = descriptor_table.get_entry_mut(fd) else {
            return false;
        };
        let shared_across_fork = {
            let borrowed = table_entry.entry.borrowed;
            let handle = table_entry.entry.handle;
            borrowed || self.shared_across_fork.contains(&Some(handle))
        };
        if shared_across_fork {
            match proxy.as_ref() {
                NetworkProxy::Stream(channel) => channel.mark_shared_across_fork(),
                NetworkProxy::Datagram(channel) => channel.mark_shared_across_fork(),
                NetworkProxy::Raw => {}
            }
        }
        let socket_handle = &mut table_entry.entry;
        socket_handle.proxy = Some(proxy);
        true
    }

    pub fn fork_carry_spec(&self, fd: &SocketFd<Platform>) -> Option<alloc::string::String> {
        let descriptor_table = self.line.descriptor_table();
        let table_entry = descriptor_table.get_entry_mut(fd)?;
        let socket_handle = &table_entry.entry;
        if !Self::handle_is_live(
            &self.socket_set,
            &self.slot_generations,
            socket_handle.handle,
            socket_handle.slot_gen,
        ) {
            return None;
        }
        match socket_handle.protocol() {
            Protocol::Tcp => {
                if let Some(server) = socket_handle.tcp().server_socket.as_ref() {
                    let endpoint = server.ip_listen_endpoint;
                    let backlog = server.backlog?;
                    return Some(alloc::format!(
                        "L,{:x},{:x},{:x}",
                        v4_to_u32(endpoint.addr),
                        endpoint.port,
                        backlog
                    ));
                }
                let socket = try_get_socket::<tcp::Socket>(
                    &self.socket_set,
                    socket_handle.handle,
                    Some(SlotIdentity {
                        slot_generations: &self.slot_generations,
                        stamped: socket_handle.slot_gen,
                    }),
                )?;
                let (local, remote) = (socket.local_endpoint()?, socket.remote_endpoint()?);
                Some(alloc::format!(
                    "T,{:x},{:x},{:x},{:x}",
                    v4_to_u32(Some(local.addr)),
                    local.port,
                    v4_to_u32(Some(remote.addr)),
                    remote.port
                ))
            }
            Protocol::Udp => {
                let socket = try_get_socket::<udp::Socket>(
                    &self.socket_set,
                    socket_handle.handle,
                    Some(SlotIdentity {
                        slot_generations: &self.slot_generations,
                        stamped: socket_handle.slot_gen,
                    }),
                )?;
                let endpoint = socket.endpoint();
                let remote = socket_handle.udp().remote_endpoint;
                if endpoint.port == 0 && remote.is_none() {
                    return Some(alloc::string::String::from("u"));
                }
                Some(alloc::format!(
                    "U,{:x},{:x},{:x},{:x}",
                    v4_to_u32(endpoint.addr),
                    endpoint.port,
                    v4_to_u32(remote.map(|ep| ep.addr)),
                    remote.map_or(0, |ep| ep.port)
                ))
            }
            Protocol::Icmp | Protocol::Raw { .. } => None,
        }
    }

    #[allow(clippy::cast_possible_truncation)]
    pub fn fork_adopt(&mut self, spec: &str) -> Option<SocketFd<Platform>> {
        let mut parts = spec.split(',');
        let kind = parts.next()?;
        let hex = |p: Option<&str>| -> Option<u32> { u32::from_str_radix(p?, 16).ok() };
        match kind {
            "T" => {
                let (lip, lport, rip, rport) = (
                    hex(parts.next())?,
                    hex(parts.next())? as u16,
                    hex(parts.next())?,
                    hex(parts.next())? as u16,
                );
                let local = smoltcp::wire::IpEndpoint {
                    addr: smoltcp::wire::IpAddress::Ipv4(u32_to_v4(lip)),
                    port: lport,
                };
                let remote = smoltcp::wire::IpEndpoint {
                    addr: smoltcp::wire::IpAddress::Ipv4(u32_to_v4(rip)),
                    port: rport,
                };
                let handle = self.socket_set.iter().find_map(|(handle, socket)| {
                    let smoltcp::socket::Socket::Tcp(socket) = socket else {
                        return None;
                    };
                    (socket.local_endpoint() == Some(local)
                        && socket.remote_endpoint() == Some(remote))
                    .then_some(handle)
                })?;
                self.mark_shared_across_fork(handle);
                let slot_gen = self.mint_handle_generation(handle);
                Some(self.new_socket_fd_for(SocketHandle {
                    consider_closed: core::sync::atomic::AtomicBool::new(false),
                    shutdown_wr_pending: false,
                    handle,
                    slot_gen,
                    specific: ProtocolSpecific::Tcp(TcpSpecific {
                        local_port: None,
                        server_socket: None,
                        immediate_close: AtomicBool::new(false),
                        connect_initiated_at_us: None,
                        connect_peer_port: None,
                    }),
                    proxy: None,
                    borrowed: true,
                    own_slot: false,
                }))
            }
            "L" => {
                let (lip, lport, backlog) = (
                    hex(parts.next())?,
                    hex(parts.next())? as u16,
                    hex(parts.next())? as u16,
                );
                if self.socket_set.iter().count() >= MAX_SOCKETS {
                    return None;
                }
                let (rx, tx, claim) = self.buffers.tcp()?;
                let handle = self.socket_set.add(tcp::Socket::new(rx, tx));
                self.buffers.adopt(handle, claim);
                self.register_listen_queue(
                    smoltcp::wire::IpListenEndpoint {
                        addr: Some(smoltcp::wire::IpAddress::Ipv4(u32_to_v4(lip))),
                        port: lport,
                    },
                    backlog.max(1),
                );
                let slot_gen = self.mint_handle_generation(handle);
                Some(self.new_socket_fd_for(SocketHandle {
                    consider_closed: core::sync::atomic::AtomicBool::new(false),
                    shutdown_wr_pending: false,
                    handle,
                    slot_gen,
                    specific: ProtocolSpecific::Tcp(TcpSpecific {
                        local_port: None,
                        server_socket: Some(TcpServerSpecific {
                            ip_listen_endpoint: smoltcp::wire::IpListenEndpoint {
                                addr: Some(smoltcp::wire::IpAddress::Ipv4(u32_to_v4(lip))),
                                port: lport,
                            },
                            backlog: Some(backlog.max(1)),
                        }),
                        immediate_close: AtomicBool::new(false),
                        connect_initiated_at_us: None,
                        connect_peer_port: None,
                    }),
                    proxy: None,
                    borrowed: true,
                    own_slot: true,
                }))
            }
            "U" => {
                let (lip, lport, rip, rport) = (
                    hex(parts.next())?,
                    hex(parts.next())? as u16,
                    hex(parts.next())?,
                    hex(parts.next())? as u16,
                );
                let handle = self.socket_set.iter().find_map(|(handle, socket)| {
                    let smoltcp::socket::Socket::Udp(socket) = socket else {
                        return None;
                    };
                    let endpoint = socket.endpoint();
                    (endpoint.port == lport && v4_to_u32(endpoint.addr) == lip).then_some(handle)
                })?;
                self.mark_shared_across_fork(handle);
                let slot_gen = self.mint_handle_generation(handle);
                Some(self.new_socket_fd_for(SocketHandle {
                    consider_closed: core::sync::atomic::AtomicBool::new(false),
                    shutdown_wr_pending: false,
                    handle,
                    slot_gen,
                    specific: ProtocolSpecific::Udp(UdpSpecific {
                        remote_endpoint: (rport != 0).then(|| smoltcp::wire::IpEndpoint {
                            addr: smoltcp::wire::IpAddress::Ipv4(u32_to_v4(rip)),
                            port: rport,
                        }),
                    }),
                    proxy: None,
                    borrowed: true,
                    own_slot: false,
                }))
            }
            "u" => {
                if self.socket_set.iter().count() >= MAX_SOCKETS {
                    return None;
                }
                let (rx, tx, claim) = self.buffers.udp()?;
                let handle = self.socket_set.add(udp::Socket::new(rx, tx));
                self.buffers.adopt(handle, claim);
                let slot_gen = self.mint_handle_generation(handle);
                Some(self.new_socket_fd_for(SocketHandle {
                    consider_closed: core::sync::atomic::AtomicBool::new(false),
                    shutdown_wr_pending: false,
                    handle,
                    slot_gen,
                    specific: ProtocolSpecific::Udp(UdpSpecific {
                        remote_endpoint: None,
                    }),
                    proxy: None,
                    borrowed: false,
                    own_slot: false,
                }))
            }
            _ => None,
        }
    }

    pub fn close(
        &mut self,
        fd: &SocketFd<Platform>,
        behavior: CloseBehavior,
    ) -> Result<(), CloseError> {
        let now = self.now();
        let mut dt = self.line.descriptor_table_mut();
        match dt
            .close_and_duplicate_if_shared(fd, |entry| {
                match behavior {
                    CloseBehavior::Immediate => {
                        let socket_handle = &entry.entry;
                        if let crate::net::Protocol::Tcp = socket_handle.protocol() {
                            socket_handle
                                .tcp()
                                .immediate_close
                                .store(true, Ordering::SeqCst);
                        }
                        return true;
                    }
                    CloseBehavior::Graceful | CloseBehavior::GracefulIfNoPendingData => {
                        let handle = entry.entry.handle;
                        let shared_across_fork = self.shared_across_fork.contains(&Some(handle));
                        Self::drain_socket_channel_buffers(
                            &mut self.socket_set,
                            &self.slot_generations,
                            &entry.entry,
                            now,
                            shared_across_fork,
                            false,
                            &self.accepted_slots,
                        );
                    }
                }
                let socket_handle = &entry.entry;
                if let Some(proxy) = &socket_handle.proxy
                    && proxy.has_pending_tx()
                {
                    return false;
                }
                if !Self::handle_is_live(
                    &self.socket_set,
                    &self.slot_generations,
                    socket_handle.handle,
                    socket_handle.slot_gen,
                ) {
                    return true;
                }
                let queued = socket_handle.with_socket(
                    &self.socket_set,
                    &self.slot_generations,
                    |tcp_socket| tcp_socket.may_send() && tcp_socket.send_queue() > 0,
                    |udp_socket| udp_socket.is_open() && udp_socket.send_queue() > 0,
                );
                if matches!(behavior, CloseBehavior::Graceful) {
                    return true;
                }
                !queued.unwrap_or(false)
            })
            .ok_or(CloseError::InvalidFd)?
        {
            super::fd::CloseResult::Closed(socket_handle) => {
                drop(dt);
                self.close_handle(socket_handle.entry);
            }
            super::fd::CloseResult::Duplicated(dup_fd) => {
                if let Some(slot) = self.queued_for_closure.iter_mut().find(|s| s.is_none()) {
                    *slot = Some(dup_fd);
                }
            }
            super::fd::CloseResult::Deferred => {
                let Some(()) = dt.with_entry(fd, |entry| {
                    entry
                        .entry
                        .consider_closed
                        .store(true, core::sync::atomic::Ordering::Relaxed);
                }) else {
                    return Ok(());
                };
                return match behavior {
                    CloseBehavior::GracefulIfNoPendingData => Err(CloseError::DataPending),
                    CloseBehavior::Graceful | CloseBehavior::Immediate => Ok(()),
                };
            }
        }
        Ok(())
    }

    fn attempt_to_close_queued(&mut self) -> bool {
        if self.queued_for_closure.iter().all(Option::is_none) {
            return false;
        }
        let Some(mut dt) = self.line.try_descriptor_table_mut() else {
            return false;
        };
        let entries = dt.drain_entries_full_covered_by_nowait(&mut self.queued_for_closure);
        drop(dt);
        if entries.is_empty() {
            return false;
        }
        for entry in entries {
            self.close_handle(entry.entry);
        }
        true
    }

    pub fn release_duplicate_descriptor(&mut self, fd: &SocketFd<Platform>) {
        let last_reference = self.line.descriptor_table_mut().remove(fd);
        if let Some(descriptor_entry) = last_reference {
            self.close_handle(descriptor_entry.entry);
        }
    }

    pub(crate) fn close_handle(&mut self, socket_handle: SocketHandle<Platform>) {
        let SocketHandle {
            consider_closed: _,
            shutdown_wr_pending: _,
            handle,
            slot_gen,
            mut specific,
            proxy,
            borrowed,
            own_slot,
        } = socket_handle;
        if borrowed {
            if let ProtocolSpecific::Tcp(tcp_specific) = &mut specific
                && let Some(server_socket) = tcp_specific.server_socket.take()
            {
                self.release_listen_queue(server_socket.ip_listen_endpoint.port);
            }
            if let Some(proxy) = proxy {
                proxy.set_state(socket_channel::SocketState::Closed);
            }
            if !own_slot {
                return;
            }
            if Self::handle_is_live(&self.socket_set, &self.slot_generations, handle, slot_gen) {
                let _ = Self::remove_socket(
                    &mut self.socket_set,
                    &mut self.buffers,
                    &mut self.slot_generations,
                    handle,
                );
            }
            return;
        }
        let handle_is_live =
            Self::handle_is_live(&self.socket_set, &self.slot_generations, handle, slot_gen);
        match specific.protocol() {
            Protocol::Raw { .. } | Protocol::Icmp => {
                if handle_is_live {
                    let _ = Self::remove_socket(
                        &mut self.socket_set,
                        &mut self.buffers,
                        &mut self.slot_generations,
                        handle,
                    );
                }
            }
            Protocol::Udp => {
                if handle_is_live {
                    let removed = Self::remove_socket(
                        &mut self.socket_set,
                        &mut self.buffers,
                        &mut self.slot_generations,
                        handle,
                    );
                    if let smoltcp::socket::Socket::Udp(mut socket) = removed {
                        self.local_port_allocator
                            .deallocate_port(socket.endpoint().port);
                        socket.close();
                    }
                }
            }
            Protocol::Tcp => {
                let tcp_specific = specific.tcp_mut();
                if let Some(server_socket) = tcp_specific.server_socket.take() {
                    self.release_listen_queue(server_socket.ip_listen_endpoint.port);
                }
                if let Some(local_port) = tcp_specific.local_port.take() {
                    self.local_port_allocator.deallocate(local_port);
                }
                if handle_is_live {
                    let mut retired_later = false;
                    if let Some(tcp_socket) = try_get_socket_mut::<tcp::Socket>(
                        &mut self.socket_set,
                        handle,
                        Some(SlotIdentity {
                            slot_generations: &self.slot_generations,
                            stamped: slot_gen,
                        }),
                    ) {
                        if tcp_specific.immediate_close.load(Ordering::Relaxed) {
                            tcp_socket.abort();
                        } else {
                            tcp_socket.close();
                        }
                        let slot = self
                            .closing_in_background
                            .iter_mut()
                            .find(|slot| slot.is_none())
                            .expect(
                                "closing_in_background has MAX_SOCKETS slots, one per possible live \
                                 socket_set entry -- a socket being closed here always currently \
                                 occupies one, so a free slot always exists",
                            );
                        *slot = Some(handle);
                        retired_later = true;
                    }
                    if !retired_later {
                        core::mem::forget(Self::remove_socket(
                            &mut self.socket_set,
                            &mut self.buffers,
                            &mut self.slot_generations,
                            handle,
                        ));
                    }
                }
            }
        }
        if let Some(proxy) = proxy {
            proxy.set_state(socket_channel::SocketState::Closed);
        }
        self.automated_platform_interaction(PollDirection::Both);
    }

    pub fn connect(
        &mut self,
        fd: &SocketFd<Platform>,
        addr: &SocketAddr,
        check_progress: bool,
    ) -> Result<(), ConnectError> {
        let SocketAddr::V4(addr) = addr else {
            return Err(ConnectError::UnsupportedAddress(*addr));
        };

        let descriptor_table = self.line.descriptor_table();
        let mut table_entry = descriptor_table
            .get_entry_mut(fd)
            .ok_or(ConnectError::InvalidFd)?;
        let socket_handle = &mut table_entry.entry;
        let now = self.now();
        let ret = match socket_handle.protocol() {
            Protocol::Tcp => {
                let check_state = |state: tcp::State| -> Result<(), ConnectError> {
                    match state {
                        tcp::State::Established
                        | tcp::State::CloseWait
                        | tcp::State::FinWait1
                        | tcp::State::FinWait2
                        | tcp::State::Closing
                        | tcp::State::LastAck => Ok(()),
                        tcp::State::SynSent => Err(ConnectError::InProgress),
                        tcp::State::Closed
                        | tcp::State::TimeWait
                        | tcp::State::Listen
                        | tcp::State::SynReceived => Err(ConnectError::InvalidState),
                    }
                };

                if !Self::handle_is_live(
                    &self.socket_set,
                    &self.slot_generations,
                    socket_handle.handle,
                    socket_handle.slot_gen,
                ) {
                    return Err(ConnectError::InvalidState);
                }
                let Some(socket) = try_get_socket_mut::<tcp::Socket>(
                    &mut self.socket_set,
                    socket_handle.handle,
                    Some(SlotIdentity {
                        slot_generations: &self.slot_generations,
                        stamped: socket_handle.slot_gen,
                    }),
                ) else {
                    return Err(ConnectError::InvalidState);
                };
                if check_progress {
                    check_state(socket.state())
                } else {
                    let local_port = self.local_port_allocator.ephemeral_port()?;
                    let local_endpoint: smoltcp::wire::IpListenEndpoint = local_port.port().into();
                    let addr: smoltcp::wire::IpEndpoint = (*addr).into();
                    match socket.connect(self.interface.context(), addr, local_endpoint) {
                        Ok(()) => {
                            socket.set_timeout(Some(TCP_CONNECT_TIMEOUT));
                            let tcp_specific = socket_handle.tcp_mut();
                            tcp_specific.connect_initiated_at_us = Some(now);
                            tcp_specific.connect_peer_port = Some(addr.port);
                            let old_port = tcp_specific.local_port.replace(local_port);
                            if old_port.is_some() {
                                unimplemented!()
                            }
                            check_state(socket.state())
                        }
                        Err(tcp::ConnectError::InvalidState) => unreachable!(),
                        Err(tcp::ConnectError::Unaddressable) => {
                            self.local_port_allocator.deallocate(local_port);
                            Err(ConnectError::Unaddressable)
                        }
                    }
                }
            }
            Protocol::Udp => {
                if addr.port() == 0 {
                    return Err(ConnectError::Unaddressable);
                }
                if !Self::handle_is_live(
                    &self.socket_set,
                    &self.slot_generations,
                    socket_handle.handle,
                    socket_handle.slot_gen,
                ) {
                    return Err(ConnectError::InvalidState);
                }
                let Some(socket) = try_get_socket_mut::<udp::Socket>(
                    &mut self.socket_set,
                    socket_handle.handle,
                    Some(SlotIdentity {
                        slot_generations: &self.slot_generations,
                        stamped: socket_handle.slot_gen,
                    }),
                ) else {
                    return Err(ConnectError::InvalidState);
                };
                if !socket.is_open() {
                    let local_port = self.local_port_allocator.ephemeral_port()?;
                    let local_endpoint: smoltcp::wire::IpListenEndpoint = local_port.port().into();
                    let Ok(()) = socket.bind(local_endpoint) else {
                        unreachable!("binding to a free port cannot fail")
                    };
                }
                let addr: smoltcp::wire::IpEndpoint = (*addr).into();
                socket_handle.udp_mut().remote_endpoint = Some(addr);
                Ok(())
            }
            Protocol::Icmp => unimplemented!(),
            Protocol::Raw { protocol: _ } => unimplemented!(),
        };

        let mut result = ret;
        if let Some(proxy) = &socket_handle.proxy {
            match ret {
                Ok(()) => proxy.set_state(socket_channel::SocketState::Connected),
                Err(ConnectError::InProgress) => {
                    proxy.set_state(socket_channel::SocketState::Connecting);
                }
                Err(ConnectError::Unaddressable) => {
                    proxy.set_async_error(errors::SocketAsyncError::ConnectionRefused);
                }
                Err(ConnectError::InvalidState) => {
                    match socket_handle.tcp().connect_initiated_at_us {
                        Some(initiated_at) if now - initiated_at >= TCP_CONNECT_TIMEOUT => {
                            proxy.set_async_error(errors::SocketAsyncError::TimedOut);
                            result = Err(ConnectError::TimedOut);
                        }
                        _ => proxy.set_async_error(errors::SocketAsyncError::ConnectionRefused),
                    }
                }
                Err(_) => {}
            }
        }
        drop(table_entry);
        drop(descriptor_table);

        self.automated_platform_interaction(PollDirection::Both);
        result
    }

    pub fn get_local_addr(&self, fd: &SocketFd<Platform>) -> Result<SocketAddr, LocalAddrError> {
        let descriptor_table = self.line.descriptor_table();
        let mut table_entry = descriptor_table
            .get_entry_mut(fd)
            .ok_or(LocalAddrError::InvalidFd)?;
        let socket_handle = &mut table_entry.entry;

        if !Self::handle_is_live(
            &self.socket_set,
            &self.slot_generations,
            socket_handle.handle,
            socket_handle.slot_gen,
        ) {
            return Ok(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)));
        }
        match socket_handle.protocol() {
            Protocol::Tcp => {
                if let Some(server) = socket_handle.tcp().server_socket.as_ref() {
                    let endpoint = server.ip_listen_endpoint;
                    let ip = match endpoint.addr {
                        Some(smoltcp::wire::IpAddress::Ipv4(ipv4)) => ipv4,
                        None => Ipv4Addr::UNSPECIFIED,
                    };
                    return Ok(SocketAddr::V4(SocketAddrV4::new(ip, endpoint.port)));
                }
                let Some(socket) = try_get_socket::<tcp::Socket>(
                    &self.socket_set,
                    socket_handle.handle,
                    Some(SlotIdentity {
                        slot_generations: &self.slot_generations,
                        stamped: socket_handle.slot_gen,
                    }),
                ) else {
                    return Ok(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)));
                };
                if let Some(endpoint) = socket.local_endpoint() {
                    match endpoint.addr {
                        smoltcp::wire::IpAddress::Ipv4(ipv4) => {
                            Ok(SocketAddr::V4(SocketAddrV4::new(ipv4, endpoint.port)))
                        }
                    }
                } else {
                    let specific = socket_handle.tcp();
                    if let Some(server) = &specific.server_socket {
                        let ip = match server.ip_listen_endpoint.addr {
                            Some(smoltcp::wire::IpAddress::Ipv4(ipv4)) => ipv4,
                            None => Ipv4Addr::UNSPECIFIED,
                        };
                        Ok(SocketAddr::V4(SocketAddrV4::new(
                            ip,
                            server.ip_listen_endpoint.port,
                        )))
                    } else if let Some(local_port) = &specific.local_port {
                        Ok(SocketAddr::V4(SocketAddrV4::new(
                            Ipv4Addr::UNSPECIFIED,
                            local_port.port(),
                        )))
                    } else {
                        Ok(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))
                    }
                }
            }
            Protocol::Udp => {
                let Some(socket) = try_get_socket::<udp::Socket>(
                    &self.socket_set,
                    socket_handle.handle,
                    Some(SlotIdentity {
                        slot_generations: &self.slot_generations,
                        stamped: socket_handle.slot_gen,
                    }),
                ) else {
                    return Ok(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)));
                };
                let local_endpoint = socket.endpoint();
                match local_endpoint.addr {
                    Some(smoltcp::wire::IpAddress::Ipv4(ipv4)) => {
                        Ok(SocketAddr::V4(SocketAddrV4::new(ipv4, local_endpoint.port)))
                    }
                    None => {
                        let source_address = socket_handle.udp().remote_endpoint.map_or(
                            Ipv4Addr::UNSPECIFIED,
                            |remote| match remote.addr {
                                smoltcp::wire::IpAddress::Ipv4(ip) if ip.is_loopback() => ip,
                                smoltcp::wire::IpAddress::Ipv4(_) => INTERFACE_IP_ADDR,
                            },
                        );
                        Ok(SocketAddr::V4(SocketAddrV4::new(
                            source_address,
                            local_endpoint.port,
                        )))
                    }
                }
            }
            Protocol::Icmp => unimplemented!(),
            Protocol::Raw { protocol: _ } => unimplemented!(),
        }
    }

    pub fn get_remote_addr(&self, fd: &SocketFd<Platform>) -> Result<SocketAddr, RemoteAddrError> {
        let descriptor_table = self.line.descriptor_table();
        let mut table_entry = descriptor_table
            .get_entry_mut(fd)
            .ok_or(RemoteAddrError::InvalidFd)?;
        let socket_handle = &mut table_entry.entry;
        self.get_remote_addr_for_handle(socket_handle)
    }

    fn get_remote_addr_for_handle(
        &self,
        socket_handle: &SocketHandle<Platform>,
    ) -> Result<SocketAddr, RemoteAddrError> {
        if !Self::handle_is_live(
            &self.socket_set,
            &self.slot_generations,
            socket_handle.handle,
            socket_handle.slot_gen,
        ) {
            return Err(RemoteAddrError::NotConnected);
        }
        let endpoint = match socket_handle.protocol() {
            Protocol::Tcp => try_get_socket::<tcp::Socket>(
                &self.socket_set,
                socket_handle.handle,
                Some(SlotIdentity {
                    slot_generations: &self.slot_generations,
                    stamped: socket_handle.slot_gen,
                }),
            )
            .and_then(tcp::Socket::remote_endpoint)
            .ok_or(RemoteAddrError::NotConnected)?,
            Protocol::Udp => socket_handle
                .udp()
                .remote_endpoint
                .ok_or(RemoteAddrError::NotConnected)?,
            Protocol::Icmp => unimplemented!(),
            Protocol::Raw { protocol: _ } => unimplemented!(),
        };
        match endpoint.addr {
            smoltcp::wire::IpAddress::Ipv4(ipv4) => {
                Ok(SocketAddr::V4(SocketAddrV4::new(ipv4, endpoint.port)))
            }
        }
    }

    pub fn bind(
        &mut self,
        fd: &SocketFd<Platform>,
        socket_addr: &SocketAddr,
    ) -> Result<(), BindError> {
        let SocketAddr::V4(addr) = socket_addr else {
            return Err(BindError::UnsupportedAddress(*socket_addr));
        };

        let descriptor_table = self.line.descriptor_table();
        let mut table_entry = descriptor_table
            .get_entry_mut(fd)
            .ok_or(BindError::InvalidFd)?;
        let socket_handle = &mut table_entry.entry;
        match socket_handle.protocol() {
            Protocol::Tcp => {
                if socket_handle.tcp().server_socket.is_some() {
                    return Err(BindError::AlreadyBound);
                }
                let lp = self
                    .local_port_allocator
                    .allocate_local_port(addr.port())
                    .map_err(|_| BindError::PortAlreadyInUse(addr.port()))?;
                let new_port = lp.port();
                let old_lp = socket_handle.tcp_mut().local_port.replace(lp);
                if let Some(old) = old_lp {
                    self.local_port_allocator.deallocate(old);
                    unimplemented!()
                }
                let bind_addr = if addr.ip().is_unspecified() {
                    None
                } else {
                    Some(smoltcp::wire::IpAddress::Ipv4(*addr.ip()))
                };
                socket_handle.tcp_mut().server_socket = Some(TcpServerSpecific {
                    ip_listen_endpoint: smoltcp::wire::IpListenEndpoint {
                        addr: bind_addr,
                        port: new_port,
                    },
                    backlog: None,
                });
            }
            Protocol::Udp => {
                let lp = self
                    .local_port_allocator
                    .allocate_local_port(addr.port())
                    .map_err(|_| BindError::PortAlreadyInUse(addr.port()))?;
                let bind_addr = if addr.ip().is_unspecified() {
                    None
                } else {
                    Some(smoltcp::wire::IpAddress::Ipv4(*addr.ip()))
                };
                let local_endpoint = smoltcp::wire::IpListenEndpoint {
                    addr: bind_addr,
                    port: lp.port(),
                };
                if !Self::handle_is_live(
                    &self.socket_set,
                    &self.slot_generations,
                    socket_handle.handle,
                    socket_handle.slot_gen,
                ) {
                    self.local_port_allocator.deallocate(lp);
                    return Err(BindError::InvalidFd);
                }
                let Some(socket) = try_get_socket_mut::<udp::Socket>(
                    &mut self.socket_set,
                    socket_handle.handle,
                    Some(SlotIdentity {
                        slot_generations: &self.slot_generations,
                        stamped: socket_handle.slot_gen,
                    }),
                ) else {
                    self.local_port_allocator.deallocate(lp);
                    return Err(BindError::InvalidFd);
                };
                if let Err(e) = socket.bind(local_endpoint) {
                    self.local_port_allocator.deallocate(lp);
                    return Err(match e {
                        udp::BindError::InvalidState => BindError::AlreadyBound,
                        udp::BindError::Unaddressable => unreachable!(),
                    });
                }
            }
            Protocol::Icmp => unimplemented!(),
            Protocol::Raw { protocol: _ } => unimplemented!(),
        }

        drop(table_entry);
        drop(descriptor_table);

        self.automated_platform_interaction(PollDirection::Both);
        Ok(())
    }

    pub fn shutdown(
        &mut self,
        fd: &SocketFd<Platform>,
        write_half: bool,
    ) -> Result<(), ShutdownError> {
        let descriptor_table = self.line.descriptor_table();
        let mut table_entry = descriptor_table
            .get_entry_mut(fd)
            .ok_or(ShutdownError::InvalidFd)?;
        let socket_handle = &mut table_entry.entry;
        if !write_half {
            return Ok(());
        }
        match &socket_handle.specific {
            ProtocolSpecific::Tcp(_) => {
                if Self::handle_is_live(
                    &self.socket_set,
                    &self.slot_generations,
                    socket_handle.handle,
                    socket_handle.slot_gen,
                ) {
                    if let Some(socket_channel::NetworkProxy::Stream(channel)) =
                        socket_handle.proxy.as_deref()
                    {
                        channel.shutdown_write();
                        let now = self.now();
                        let shared_across_fork = self.is_shared_across_fork(socket_handle.handle);
                        Self::drain_socket_channel_buffers(
                            &mut self.socket_set,
                            &self.slot_generations,
                            socket_handle,
                            now,
                            shared_across_fork,
                            false,
                            &self.accepted_slots,
                        );
                    } else {
                        let pending_in_channel = socket_handle
                            .proxy
                            .as_ref()
                            .is_some_and(|proxy| proxy.has_pending_tx());
                        let Some(tcp_socket) = try_get_socket_mut::<tcp::Socket>(
                            &mut self.socket_set,
                            socket_handle.handle,
                            Some(SlotIdentity {
                                slot_generations: &self.slot_generations,
                                stamped: socket_handle.slot_gen,
                            }),
                        ) else {
                            return Ok(());
                        };
                        if pending_in_channel
                            || (tcp_socket.may_send() && tcp_socket.send_queue() > 0)
                        {
                            socket_handle.shutdown_wr_pending = true;
                        } else {
                            tcp_socket.close();
                        }
                    }
                }
                Ok(())
            }
            ProtocolSpecific::Udp(_) | ProtocolSpecific::Icmp(_) | ProtocolSpecific::Raw(_) => {
                Err(ShutdownError::NotConnected)
            }
        }
    }

    pub fn listen(&mut self, fd: &SocketFd<Platform>, backlog: u16) -> Result<(), ListenError> {
        let descriptor_table = self.line.descriptor_table();
        let mut table_entry = descriptor_table
            .get_entry_mut(fd)
            .ok_or(ListenError::InvalidFd)?;
        let socket_handle = &mut table_entry.entry;
        let backlog = backlog.max(1);

        let backlog = backlog.min(8);

        let armed_endpoint = match &mut socket_handle.specific {
            ProtocolSpecific::Tcp(handle) => {
                if handle.server_socket.is_none() {
                    let local_port =
                        self.local_port_allocator
                            .ephemeral_port()
                            .map_err(|e| match e {
                                local_ports::LocalPortAllocationError::AlreadyInUse(_) => {
                                    unreachable!()
                                }
                                local_ports::LocalPortAllocationError::NoAvailableFreePorts => {
                                    ListenError::NoAvailableFreeEphemeralPorts
                                }
                            })?;
                    let port = local_port.port();
                    let old_local_port = handle.local_port.replace(local_port);
                    if let Some(lp) = old_local_port {
                        self.local_port_allocator.deallocate(lp);
                        unimplemented!()
                    }
                    handle.server_socket = Some(TcpServerSpecific {
                        ip_listen_endpoint: smoltcp::wire::IpListenEndpoint {
                            addr: Some(smoltcp::wire::IpAddress::v4(0, 0, 0, 0)),
                            port,
                        },
                        backlog: None,
                    });
                }
                let Some(server_socket) = &mut handle.server_socket else {
                    unreachable!()
                };
                if server_socket.ip_listen_endpoint.port == 0 {
                    return Err(ListenError::InvalidAddress);
                }
                server_socket.backlog = Some(backlog);
                Some(server_socket.ip_listen_endpoint)
            }
            ProtocolSpecific::Udp(_) => unimplemented!(),
            ProtocolSpecific::Icmp(_) => unimplemented!(),
            ProtocolSpecific::Raw(_) => unimplemented!(),
        };

        if let Some(proxy) = &socket_handle.proxy {
            proxy.set_state(socket_channel::SocketState::Listening);
        }

        drop(table_entry);
        drop(descriptor_table);

        if let Some(ip_listen_endpoint) = armed_endpoint
            && let Some(index) = self.register_listen_queue(ip_listen_endpoint, backlog)
        {
            let Self {
                listen_queues,
                socket_set,
                buffers,
                ..
            } = self;
            listen_queues[index].refill(socket_set, buffers);
        }

        self.automated_platform_interaction(PollDirection::Ingress);
        Ok(())
    }

    pub fn accept(
        &mut self,
        fd: &SocketFd<Platform>,
        peer: Option<&mut SocketAddr>,
    ) -> Result<SocketFd<Platform>, AcceptError> {
        self.automated_platform_interaction(PollDirection::Both);
        let descriptor_table = self.line.descriptor_table();
        let mut table_entry = descriptor_table
            .get_entry_mut(fd)
            .ok_or(AcceptError::InvalidFd)?;
        let socket_handle = &mut table_entry.entry;
        match &mut socket_handle.specific {
            ProtocolSpecific::Tcp(handle) => {
                let Some(server_socket) = &mut handle.server_socket else {
                    return Err(AcceptError::NotListening);
                };
                if server_socket.backlog.is_none() {
                    return Err(AcceptError::NotListening);
                }
                let port = server_socket.ip_listen_endpoint.port;
                let ready_handle = match self.listen_queue_index(port) {
                    Some(index) => {
                        let Self {
                            listen_queues,
                            socket_set,
                            buffers,
                            accepted_slots,
                            slot_generations,
                            ..
                        } = self;
                        Self::take_ready_backlog_slot(
                            socket_set,
                            buffers,
                            accepted_slots,
                            slot_generations,
                            &mut listen_queues[index],
                        )
                    }
                    None => Self::unclaimed_connection_on(
                        &self.socket_set,
                        &self.accepted_slots,
                        &self.slot_generations,
                        port,
                    ),
                };
                let Some(ready_handle) = ready_handle else {
                    if let Some(proxy) = &socket_handle.proxy {
                        proxy.set_readable(false);
                    }
                    return Err(AcceptError::NoConnectionsReady);
                };
                if let Some(proxy) = &socket_handle.proxy {
                    proxy.set_readable(false);
                }
                let local_port = handle
                    .local_port
                    .as_ref()
                    .map(|lp| self.local_port_allocator.allocate_same_local_port(lp));
                drop(table_entry);
                drop(descriptor_table);
                let slot_gen = self.mint_handle_generation(ready_handle);
                let handle = SocketHandle {
                    consider_closed: core::sync::atomic::AtomicBool::new(false),
                    shutdown_wr_pending: false,
                    handle: ready_handle,
                    slot_gen,
                    specific: ProtocolSpecific::Tcp(TcpSpecific {
                        local_port,
                        server_socket: None,
                        immediate_close: AtomicBool::new(false),
                        connect_initiated_at_us: None,
                        connect_peer_port: None,
                    }),
                    proxy: None,
                    borrowed: false,
                    own_slot: false,
                };
                if let Some(peer) = peer {
                    let Ok(remote_addr) = self.get_remote_addr_for_handle(&handle) else {
                        unreachable!("a connected TCP socket must have a remote address")
                    };
                    *peer = remote_addr;
                }
                Ok(self.new_socket_fd_for(handle))
            }
            ProtocolSpecific::Udp(_) => unimplemented!(),
            ProtocolSpecific::Icmp(_) => unimplemented!(),
            ProtocolSpecific::Raw(_) => unimplemented!(),
        }
    }

    pub fn send(
        &mut self,
        fd: &SocketFd<Platform>,
        buf: &[u8],
        flags: SendFlags,
        destination: Option<SocketAddr>,
    ) -> Result<usize, SendError> {
        let descriptor_table = self.line.descriptor_table();
        let mut table_entry = descriptor_table
            .get_entry_mut(fd)
            .ok_or(SendError::InvalidFd)?;
        let socket_handle = &mut table_entry.entry;
        if !flags.is_empty() {
            unimplemented!()
        }

        let ret = match socket_handle.protocol() {
            Protocol::Tcp => {
                if destination.is_some() {
                    return Err(SendError::UnnecessaryDestinationAddress);
                }
                if !Self::handle_is_live(
                    &self.socket_set,
                    &self.slot_generations,
                    socket_handle.handle,
                    socket_handle.slot_gen,
                ) {
                    return Err(SendError::SocketInInvalidState);
                }
                try_get_socket_mut::<tcp::Socket>(
                    &mut self.socket_set,
                    socket_handle.handle,
                    Some(SlotIdentity {
                        slot_generations: &self.slot_generations,
                        stamped: socket_handle.slot_gen,
                    }),
                )
                .ok_or(SendError::SocketInInvalidState)?
                .send_slice(buf)
                .map_err(|tcp::SendError::InvalidState| SendError::SocketInInvalidState)
            }
            Protocol::Udp => {
                let destination = destination
                    .map(|s| match s {
                        SocketAddr::V4(addr) => smoltcp::wire::IpEndpoint::from(addr),
                        SocketAddr::V6(_) => unimplemented!(),
                    })
                    .or_else(|| socket_handle.udp().remote_endpoint);
                let Some(remote_endpoint) = destination else {
                    return Err(SendError::DestinationAddressRequired);
                };
                if !Self::handle_is_live(
                    &self.socket_set,
                    &self.slot_generations,
                    socket_handle.handle,
                    socket_handle.slot_gen,
                ) {
                    return Err(SendError::SocketInInvalidState);
                }
                let Some(udp_socket) = try_get_socket_mut::<udp::Socket>(
                    &mut self.socket_set,
                    socket_handle.handle,
                    Some(SlotIdentity {
                        slot_generations: &self.slot_generations,
                        stamped: socket_handle.slot_gen,
                    }),
                ) else {
                    return Err(SendError::SocketInInvalidState);
                };
                if !udp_socket.is_open() {
                    let local_port = self
                        .local_port_allocator
                        .ephemeral_port()
                        .map_err(SendError::PortAllocationFailure)?;
                    let port = local_port.port();
                    let Ok(()) =
                        udp_socket.bind(smoltcp::wire::IpListenEndpoint { addr: None, port })
                    else {
                        self.local_port_allocator.deallocate(local_port);
                        unreachable!("binding to a free port cannot fail")
                    };
                }
                udp_socket
                    .send_slice(buf, remote_endpoint)
                    .map(|()| buf.len())
                    .map_err(|e| match e {
                        udp::SendError::BufferFull => SendError::BufferFull,
                        udp::SendError::Unaddressable => SendError::Unaddressable,
                    })
            }
            Protocol::Icmp => unimplemented!(),
            Protocol::Raw { protocol: _ } => unimplemented!(),
        };

        drop(table_entry);
        drop(descriptor_table);

        self.automated_platform_interaction(PollDirection::Egress);
        ret
    }

    pub fn receive(
        &mut self,
        fd: &SocketFd<Platform>,
        buf: &mut [u8],
        flags: ReceiveFlags,
        source_addr: Option<&mut Option<SocketAddr>>,
    ) -> Result<usize, ReceiveError> {
        self.automated_platform_interaction(PollDirection::Ingress);
        let descriptor_table = self.line.descriptor_table();
        let mut table_entry = descriptor_table
            .get_entry_mut(fd)
            .ok_or(ReceiveError::InvalidFd)?;
        let socket_handle = &mut table_entry.entry;
        if flags.intersects(
            (ReceiveFlags::DONTWAIT | ReceiveFlags::TRUNC | ReceiveFlags::DISCARD).complement(),
        ) {
            unimplemented!("flags: {:?}", flags);
        }

        let ret = match socket_handle.protocol() {
            Protocol::Tcp => {
                if let Some(source_addr) = source_addr {
                    *source_addr = None;
                }
                if !Self::handle_is_live(
                    &self.socket_set,
                    &self.slot_generations,
                    socket_handle.handle,
                    socket_handle.slot_gen,
                ) {
                    return Err(ReceiveError::SocketInInvalidState);
                }
                let Some(tcp_socket) = try_get_socket_mut::<tcp::Socket>(
                    &mut self.socket_set,
                    socket_handle.handle,
                    Some(SlotIdentity {
                        slot_generations: &self.slot_generations,
                        stamped: socket_handle.slot_gen,
                    }),
                ) else {
                    return Err(ReceiveError::SocketInInvalidState);
                };
                if flags.contains(ReceiveFlags::TRUNC) {
                    unimplemented!("TRUNC flag for tcp");
                }
                if flags.contains(ReceiveFlags::DISCARD) {
                    let discard_slice =
                        |tcp_socket: &mut tcp::Socket<'_>| -> Result<usize, tcp::RecvError> {
                            let size1 = tcp_socket.recv(|data| (data.len(), data.len()))?;
                            let size2 = tcp_socket.recv(|data| (data.len(), data.len()))?;
                            Ok(size1 + size2)
                        };
                    discard_slice(tcp_socket)
                } else {
                    tcp_socket.recv_slice(buf)
                }
                .map_err(|e| match e {
                    tcp::RecvError::InvalidState => ReceiveError::SocketInInvalidState,
                    tcp::RecvError::Finished => ReceiveError::OperationFinished,
                })
            }
            Protocol::Udp => {
                if !Self::handle_is_live(
                    &self.socket_set,
                    &self.slot_generations,
                    socket_handle.handle,
                    socket_handle.slot_gen,
                ) {
                    return Err(ReceiveError::SocketInInvalidState);
                }
                let Some(udp_socket) = try_get_socket_mut::<udp::Socket>(
                    &mut self.socket_set,
                    socket_handle.handle,
                    Some(SlotIdentity {
                        slot_generations: &self.slot_generations,
                        stamped: socket_handle.slot_gen,
                    }),
                ) else {
                    return Err(ReceiveError::SocketInInvalidState);
                };
                match udp_socket.recv() {
                    Ok((data, meta)) => {
                        if let Some(source_addr) = source_addr {
                            let remote_addr = match meta.endpoint.addr {
                                smoltcp::wire::IpAddress::Ipv4(ipv4_addr) => {
                                    SocketAddr::V4(SocketAddrV4::new(ipv4_addr, meta.endpoint.port))
                                }
                            };
                            *source_addr = Some(remote_addr);
                        }
                        let n = if flags.contains(ReceiveFlags::DISCARD) {
                            data.len()
                        } else {
                            let length = data.len().min(buf.len());
                            buf[..length].copy_from_slice(&data[..length]);
                            if flags.contains(ReceiveFlags::TRUNC) {
                                data.len()
                            } else {
                                length
                            }
                        };
                        Ok(n)
                    }
                    Err(udp::RecvError::Exhausted) => Ok(0),
                    Err(udp::RecvError::Truncated) => unreachable!(),
                }
            }
            Protocol::Icmp => unimplemented!(),
            Protocol::Raw { protocol: _ } => unimplemented!(),
        };

        drop(table_entry);
        drop(descriptor_table);

        self.automated_platform_interaction(PollDirection::Ingress);
        ret
    }

    pub fn set_tcp_option(
        &mut self,
        fd: &SocketFd<Platform>,
        data: TcpOptionData,
    ) -> Result<(), errors::SetTcpOptionError> {
        let descriptor_table = self.line.descriptor_table();
        let mut table_entry = descriptor_table
            .get_entry_mut(fd)
            .ok_or(errors::SetTcpOptionError::InvalidFd)?;
        let socket_handle = &mut table_entry.entry;
        match socket_handle.protocol() {
            Protocol::Tcp => {
                if !Self::handle_is_live(
                    &self.socket_set,
                    &self.slot_generations,
                    socket_handle.handle,
                    socket_handle.slot_gen,
                ) {
                    return Err(errors::SetTcpOptionError::InvalidFd);
                }
                let Some(tcp_socket) = try_get_socket_mut::<tcp::Socket>(
                    &mut self.socket_set,
                    socket_handle.handle,
                    Some(SlotIdentity {
                        slot_generations: &self.slot_generations,
                        stamped: socket_handle.slot_gen,
                    }),
                ) else {
                    return Err(errors::SetTcpOptionError::InvalidFd);
                };
                match data {
                    TcpOptionData::NODELAY(nodelay) => {
                        tcp_socket.set_nagle_enabled(!nodelay);
                    }
                    TcpOptionData::KEEPALIVE(keepalive) => {
                        tcp_socket.set_keep_alive(keepalive.map(smoltcp::time::Duration::from));
                    }
                    TcpOptionData::CONGESTION(congestion) => match congestion {
                        CongestionControl::None => {
                            tcp_socket.set_congestion_control(tcp::CongestionControl::None);
                        }
                        _ => unimplemented!(),
                    },
                }
                Ok(())
            }
            Protocol::Udp | Protocol::Icmp | Protocol::Raw { .. } => {
                Err(errors::SetTcpOptionError::NotTcpSocket)
            }
        }
    }
    pub fn get_tcp_option(
        &self,
        fd: &SocketFd<Platform>,
        name: TcpOptionName,
    ) -> Result<TcpOptionData, errors::GetTcpOptionError> {
        let descriptor_table = self.line.descriptor_table();
        let mut table_entry = descriptor_table
            .get_entry_mut(fd)
            .ok_or(errors::GetTcpOptionError::InvalidFd)?;
        let socket_handle = &mut table_entry.entry;
        match socket_handle.protocol() {
            Protocol::Tcp => {
                if !Self::handle_is_live(
                    &self.socket_set,
                    &self.slot_generations,
                    socket_handle.handle,
                    socket_handle.slot_gen,
                ) {
                    return Err(errors::GetTcpOptionError::InvalidFd);
                }
                let Some(tcp_socket) = try_get_socket::<tcp::Socket>(
                    &self.socket_set,
                    socket_handle.handle,
                    Some(SlotIdentity {
                        slot_generations: &self.slot_generations,
                        stamped: socket_handle.slot_gen,
                    }),
                ) else {
                    return Err(errors::GetTcpOptionError::InvalidFd);
                };
                match name {
                    TcpOptionName::NODELAY => {
                        Ok(TcpOptionData::NODELAY(!tcp_socket.nagle_enabled()))
                    }
                    TcpOptionName::KEEPALIVE => Ok(TcpOptionData::KEEPALIVE(
                        tcp_socket.keep_alive().map(core::time::Duration::from),
                    )),
                    TcpOptionName::CONGESTION => Ok(TcpOptionData::CONGESTION(
                        match tcp_socket.congestion_control() {
                            tcp::CongestionControl::None => CongestionControl::None,
                        },
                    )),
                }
            }
            Protocol::Udp | Protocol::Icmp | Protocol::Raw { .. } => {
                Err(errors::GetTcpOptionError::NotTcpSocket)
            }
        }
    }
}

#[non_exhaustive]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Raw { protocol: u8 },
}

bitflags! {
    #[derive(Clone, Copy, Debug)]
    pub struct ReceiveFlags: u32 {
        const CMSG_CLOEXEC = 0x40000000;
        const DONTWAIT = 0x40;
        const ERRQUEUE = 0x2000;
        const OOB = 0x1;
        const PEEK = 0x2;
        const TRUNC = 0x20;
        const WAITALL = 0x100;
        const DISCARD = 0x8000;
    }
}

bitflags! {
    #[derive(Clone, Copy, Debug)]
    pub struct SendFlags: u32 {
        const CONFIRM = 0x800;
        const DONTROUTE = 0x4;
        const DONTWAIT = 0x40;
        const EOR = 0x80;
        const MORE = 0x8000;
        const NOSIGNAL = 0x4000;
        const OOB = 0x1;
    }
}

#[non_exhaustive]
pub enum TcpOptionName {
    NODELAY,
    KEEPALIVE,
    CONGESTION,
}

#[non_exhaustive]
pub enum TcpOptionData {
    NODELAY(bool),
    KEEPALIVE(Option<core::time::Duration>),
    CONGESTION(CongestionControl),
}

#[non_exhaustive]
pub enum CongestionControl {
    None,
    Reno,
    Cubic,
}

#[derive(Debug, Clone, Copy)]
pub enum CloseBehavior {
    Immediate,
    Graceful,
    GracefulIfNoPendingData,
}

fn v4_to_u32(addr: impl Into<Option<smoltcp::wire::IpAddress>>) -> u32 {
    match Into::<Option<smoltcp::wire::IpAddress>>::into(addr) {
        Some(smoltcp::wire::IpAddress::Ipv4(v4)) => u32::from_be_bytes(v4.octets()),
        _ => 0,
    }
}

fn u32_to_v4(addr: u32) -> smoltcp::wire::Ipv4Address {
    smoltcp::wire::Ipv4Address::from_octets(u32::to_be_bytes(addr))
}

crate::fd::enable_fds_for_subsystem! {
    @Platform: { platform::IPInterfaceProvider + platform::TimeProvider + sync::RawSyncPrimitivesProvider + platform::SharedKernelStateProvider };
    Network<Platform>;
    @Platform: { platform::TimeProvider + sync::RawSyncPrimitivesProvider };
    SocketHandle<Platform>;
    -> SocketFd<Platform>;
}
