#![allow(clippy::pedantic)]

use std::collections::HashMap;
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, IpProtocol, Ipv4Packet, TcpPacket,
    UdpPacket,
};

const GUEST_IP_ADDR: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

const GATEWAY_IP_ADDR: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

const DEVICE_MTU: usize = 1600;

const SOCKET_BUFFER_SIZE: usize = 65536 * 4;

const PRE_LISTENED_PORTS: &[u16] = &[53, 80, 443];

const UDP_FLOW_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

const LISTEN_BACKLOG_PER_PORT: usize = 4;

#[derive(Default)]
struct LoopbackQueue {
    to_gateway: std::collections::VecDeque<Vec<u8>>,
    to_guest: std::collections::VecDeque<Vec<u8>>,
}

struct GatewayDevice {
    queue: Arc<Mutex<LoopbackQueue>>,
}

impl Device for GatewayDevice {
    type RxToken<'a> = GatewayRxToken;
    type TxToken<'a> = GatewayTxToken;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let mut q = self.queue.lock().unwrap();
        let packet = q.to_gateway.pop_front()?;
        Some((
            GatewayRxToken { packet },
            GatewayTxToken {
                queue: self.queue.clone(),
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(GatewayTxToken {
            queue: self.queue.clone(),
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = DEVICE_MTU;
        caps
    }
}

struct GatewayRxToken {
    packet: Vec<u8>,
}
impl RxToken for GatewayRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.packet)
    }
}

struct GatewayTxToken {
    queue: Arc<Mutex<LoopbackQueue>>,
}
impl TxToken for GatewayTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.queue.lock().unwrap().to_guest.push_back(buf);
        res
    }
}

struct TcpFlow {
    state: TcpFlowState,
    real_eof_or_error: bool,
    pending_to_real: Vec<u8>,
    pending_to_guest: Vec<u8>,
    graceful_fin_sent: bool,
}

enum TcpFlowState {
    Connecting(std::sync::mpsc::Receiver<std::io::Result<std::net::TcpStream>>),
    Connected(std::net::TcpStream),
}

struct UdpFlow {
    real: std::net::UdpSocket,
    last_active: std::time::Instant,
}

struct GatewayState {
    device: GatewayDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    tcp_listeners: HashMap<(u16, usize), SocketHandle>,
    tcp_flows: HashMap<SocketHandle, TcpFlow>,
    udp_listeners: HashMap<u16, SocketHandle>,
    udp_flows: HashMap<(u16, u16), UdpFlow>,
    zero_time: std::time::Instant,
    inbound_rx: Option<std::sync::mpsc::Receiver<InboundConnection>>,
    next_ephemeral_port: u16,
    ports_claimed_by_inbound_flows: std::collections::HashSet<u16>,
    inbound_flow_ports: HashMap<SocketHandle, u16>,
}

impl GatewayState {
    fn new(
        queue: Arc<Mutex<LoopbackQueue>>,
        inbound_rx: Option<std::sync::mpsc::Receiver<InboundConnection>>,
    ) -> Self {
        let mut device = GatewayDevice { queue };
        let config = Config::new(HardwareAddress::Ip);
        let mut iface = Interface::new(config, &mut device, SmolInstant::ZERO);
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(IpAddress::Ipv4(GATEWAY_IP_ADDR), 24))
                .unwrap();
        });
        iface.set_any_ip(true);
        iface
            .routes_mut()
            .add_default_ipv4_route(GATEWAY_IP_ADDR)
            .unwrap();

        let mut sockets = SocketSet::new(vec![]);

        let mut tcp_listeners = HashMap::new();
        for &port in PRE_LISTENED_PORTS {
            for slot in 0..LISTEN_BACKLOG_PER_PORT {
                let handle = new_listening_tcp_socket(&mut sockets, port);
                tcp_listeners.insert((port, slot), handle);
            }
        }

        let mut udp_listeners = HashMap::new();
        for &port in PRE_LISTENED_PORTS {
            let handle = new_wildcard_udp_socket(&mut sockets, port);
            udp_listeners.insert(port, handle);
        }

        Self {
            device,
            iface,
            sockets,
            tcp_listeners,
            tcp_flows: HashMap::new(),
            udp_listeners,
            udp_flows: HashMap::new(),
            zero_time: std::time::Instant::now(),
            inbound_rx,
            next_ephemeral_port: 49152,
            ports_claimed_by_inbound_flows: std::collections::HashSet::new(),
            inbound_flow_ports: HashMap::new(),
        }
    }

    fn accept_inbound_flows(&mut self) {
        let Some(rx) = &self.inbound_rx else {
            return;
        };
        let pending: Vec<InboundConnection> = rx.try_iter().collect();
        for conn in pending {
            let local_port = self.next_ephemeral_port;
            self.next_ephemeral_port = if self.next_ephemeral_port == u16::MAX {
                49152
            } else {
                self.next_ephemeral_port + 1
            };
            let Some(handle) = new_connecting_tcp_socket(
                &mut self.sockets,
                &mut self.iface,
                conn.guest_port,
                local_port,
            ) else {
                continue;
            };
            self.ports_claimed_by_inbound_flows.insert(local_port);
            self.inbound_flow_ports.insert(handle, local_port);
            self.tcp_flows.insert(
                handle,
                TcpFlow {
                    state: TcpFlowState::Connected(conn.real),
                    real_eof_or_error: false,
                    pending_to_real: Vec::new(),
                    pending_to_guest: Vec::new(),
                    graceful_fin_sent: false,
                },
            );
        }
    }

    fn now(&self) -> SmolInstant {
        SmolInstant::from_micros_const(
            i64::try_from(self.zero_time.elapsed().as_micros()).unwrap_or(i64::MAX),
        )
    }

    fn ensure_listening(&mut self, port: u16) {
        if self.tcp_listeners.contains_key(&(port, 0)) {
            return;
        }
        let handle = new_listening_tcp_socket(&mut self.sockets, port);
        self.tcp_listeners.insert((port, 0), handle);
    }

    fn port_is_claimed_by_an_inbound_flow(&self, port: u16) -> bool {
        self.ports_claimed_by_inbound_flows.contains(&port)
    }

    fn ensure_listeners_for_queued_packets(&mut self) {
        let queued: Vec<Vec<u8>> = {
            let q = self.device.queue.lock().unwrap();
            q.to_gateway.iter().cloned().collect()
        };
        for packet in queued {
            let Ok(ipv4) = Ipv4Packet::new_checked(&packet) else {
                continue;
            };
            match ipv4.next_header() {
                IpProtocol::Tcp => {
                    if let Ok(tcp) = TcpPacket::new_checked(ipv4.payload())
                        && !self.port_is_claimed_by_an_inbound_flow(tcp.dst_port())
                    {
                        self.ensure_listening(tcp.dst_port());
                    }
                }
                IpProtocol::Udp => {
                    if let Ok(udp) = UdpPacket::new_checked(ipv4.payload()) {
                        self.ensure_udp_listening(udp.dst_port());
                    }
                }
                _ => {}
            }
        }
    }

    fn drive(&mut self) {
        self.ensure_listeners_for_queued_packets();
        self.accept_inbound_flows();

        let now = self.now();
        self.iface.poll(now, &mut self.device, &mut self.sockets);

        let listener_handles: Vec<((u16, usize), SocketHandle)> =
            self.tcp_listeners.iter().map(|(&k, &v)| (k, v)).collect();
        for ((port, slot), handle) in listener_handles {
            let established = {
                let socket: &tcp::Socket = self.sockets.get(handle);
                socket.state() == tcp::State::Established
            };
            if established {
                self.tcp_listeners.remove(&(port, slot));
                self.accept_tcp_flow(handle, port);
                let new_handle = new_listening_tcp_socket(&mut self.sockets, port);
                self.tcp_listeners.insert((port, slot), new_handle);
            }
        }

        self.pump_tcp_flows();
        self.pump_udp();

        let now = self.now();
        self.iface.poll(now, &mut self.device, &mut self.sockets);
    }

    fn accept_tcp_flow(&mut self, handle: SocketHandle, listen_port: u16) {
        let dest = {
            let socket: &tcp::Socket = self.sockets.get(handle);
            socket.local_endpoint()
        };
        let Some(dest) = dest else {
            return;
        };
        let IpAddress::Ipv4(dest_ip) = dest.addr;
        let dest_addr = SocketAddr::V4(SocketAddrV4::new(dest_ip, listen_port));

        let (tx, rx) = std::sync::mpsc::channel();
        let spawn_result = std::thread::Builder::new()
            .name("line-tcp-flow-connect".to_owned())
            .spawn(move || {
                let result = (|| -> std::io::Result<std::net::TcpStream> {
                    let socket = socket2::Socket::new(
                        socket2::Domain::IPV4,
                        socket2::Type::STREAM,
                        Some(socket2::Protocol::TCP),
                    )?;
                    socket.connect_timeout(&dest_addr.into(), Duration::from_secs(10))?;
                    socket.set_nonblocking(true)?;
                    Ok(socket.into())
                })();
                let _ = tx.send(result);
            });
        if let Err(e) = spawn_result {
            eprintln!("[net] failed to spawn tcp-flow-connect thread: {e}");
            return;
        }

        self.tcp_flows.insert(
            handle,
            TcpFlow {
                state: TcpFlowState::Connecting(rx),
                real_eof_or_error: false,
                graceful_fin_sent: false,
                pending_to_real: Vec::new(),
                pending_to_guest: Vec::new(),
            },
        );
    }

    fn pump_tcp_flows(&mut self) {
        let mut to_remove = Vec::new();
        for (&handle, flow) in &mut self.tcp_flows {
            if let TcpFlowState::Connecting(rx) = &flow.state {
                match rx.try_recv() {
                    Ok(Ok(stream)) => flow.state = TcpFlowState::Connected(stream),
                    Ok(Err(_)) | Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        flow.real_eof_or_error = true;
                        continue;
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => continue,
                }
            }
            let TcpFlowState::Connected(real) = &mut flow.state else {
                unreachable!("just transitioned out of Connecting above, or continued out")
            };

            let socket: &mut tcp::Socket = self.sockets.get_mut(handle);

            if !flow.real_eof_or_error {
                if !flow.pending_to_real.is_empty() {
                    match real.write(&flow.pending_to_real) {
                        Ok(n) => {
                            flow.pending_to_real.drain(..n);
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                        Err(_) => {
                            flow.real_eof_or_error = true;
                        }
                    }
                }
                while flow.pending_to_real.is_empty() && socket.can_recv() {
                    let mut buf = [0u8; 4096];
                    let n = socket
                        .recv_slice(&mut buf)
                        .unwrap_or_default()
                        .min(buf.len());
                    if n == 0 {
                        break;
                    }
                    match real.write(&buf[..n]) {
                        Ok(written) if written == n => {}
                        Ok(written) => {
                            flow.pending_to_real.extend_from_slice(&buf[written..n]);
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            flow.pending_to_real.extend_from_slice(&buf[..n]);
                        }
                        Err(_) => {
                            flow.real_eof_or_error = true;
                            break;
                        }
                    }
                }
                if !flow.pending_to_guest.is_empty() && socket.can_send() {
                    match socket.send_slice(&flow.pending_to_guest) {
                        Ok(n) => {
                            flow.pending_to_guest.drain(..n);
                        }
                        Err(_) => flow.real_eof_or_error = true,
                    }
                }
                while flow.pending_to_guest.is_empty() && socket.can_send() {
                    let mut buf = [0u8; 4096];
                    match real.read(&mut buf) {
                        Ok(0) => {
                            flow.real_eof_or_error = true;
                            break;
                        }
                        Ok(n) => match socket.send_slice(&buf[..n]) {
                            Ok(sent) if sent == n => {}
                            Ok(sent) => {
                                flow.pending_to_guest.extend_from_slice(&buf[sent..n]);
                            }
                            Err(_) => {
                                flow.real_eof_or_error = true;
                                break;
                            }
                        },
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(_) => {
                            flow.real_eof_or_error = true;
                            break;
                        }
                    }
                }
            }

            if flow.real_eof_or_error
                && flow.pending_to_guest.is_empty()
                && socket.send_queue() == 0
            {
                socket.close();
            }
            let peer_closed = matches!(
                socket.state(),
                tcp::State::CloseWait
                    | tcp::State::Closing
                    | tcp::State::LastAck
                    | tcp::State::TimeWait
            );
            if (peer_closed || !socket.is_open())
                && !flow.graceful_fin_sent
                && flow.pending_to_real.is_empty()
                && !socket.can_recv()
            {
                shutdown_write_not_close_to_avoid_windows_rst(real);
                flow.graceful_fin_sent = true;
            }
            if flow.graceful_fin_sent && flow.pending_to_guest.is_empty() && socket.is_open() {
                socket.close();
            }
            let guest_side_done = !socket.is_open() || flow.graceful_fin_sent;
            if guest_side_done
                && flow.real_eof_or_error
                && flow.pending_to_guest.is_empty()
                && socket.send_queue() == 0
            {
                to_remove.push(handle);
            }
        }
        for handle in to_remove {
            self.tcp_flows.remove(&handle);
            if let Some(port) = self.inbound_flow_ports.remove(&handle) {
                self.ports_claimed_by_inbound_flows.remove(&port);
            }
            self.sockets.remove(handle);
        }
    }

    fn ensure_udp_listening(&mut self, dest_port: u16) -> SocketHandle {
        *self
            .udp_listeners
            .entry(dest_port)
            .or_insert_with(|| new_wildcard_udp_socket(&mut self.sockets, dest_port))
    }

    fn pump_udp(&mut self) {
        let dest_ports: Vec<u16> = self.udp_listeners.keys().copied().collect();
        for dest_port in dest_ports {
            let handle = self.udp_listeners[&dest_port];
            let socket: &mut udp::Socket = self.sockets.get_mut(handle);
            while socket.can_recv() {
                let Ok((data, meta)) = socket.recv() else {
                    break;
                };
                let guest_port = meta.endpoint.port;
                let Some(IpAddress::Ipv4(dest_ip)) = meta.local_address else {
                    continue;
                };
                let dest_addr = SocketAddrV4::new(dest_ip, dest_port);

                let flow = self
                    .udp_flows
                    .entry((dest_port, guest_port))
                    .or_insert_with(|| {
                        let real = std::net::UdpSocket::bind("0.0.0.0:0")
                            .expect("failed to bind ephemeral UDP socket");
                        let _ = real.set_nonblocking(true);
                        UdpFlow {
                            real,
                            last_active: std::time::Instant::now(),
                        }
                    });
                flow.last_active = std::time::Instant::now();
                let _ = flow.real.send_to(data, SocketAddr::V4(dest_addr));
            }
        }

        let mut dead_flows = Vec::new();
        for (&(dest_port, guest_port), flow) in &mut self.udp_flows {
            let Some(&handle) = self.udp_listeners.get(&dest_port) else {
                continue;
            };
            let socket: &mut udp::Socket = self.sockets.get_mut(handle);
            let mut buf = [0u8; 4096];
            loop {
                match flow.real.recv_from(&mut buf) {
                    Ok((n, SocketAddr::V4(from))) => {
                        flow.last_active = std::time::Instant::now();
                        if !socket.can_send() {
                            break;
                        }
                        let meta = udp::UdpMetadata {
                            endpoint: smoltcp::wire::IpEndpoint {
                                addr: IpAddress::Ipv4(GUEST_IP_ADDR),
                                port: guest_port,
                            },
                            local_address: Some(IpAddress::Ipv4(*from.ip())),
                            meta: smoltcp::phy::PacketMeta::default(),
                        };
                        let _ = socket.send_slice(&buf[..n], meta);
                    }
                    Ok((_, SocketAddr::V6(_))) => {}
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        if flow.last_active.elapsed() >= UDP_FLOW_IDLE_TIMEOUT {
                            dead_flows.push((dest_port, guest_port));
                        }
                        break;
                    }
                    Err(_) => {
                        dead_flows.push((dest_port, guest_port));
                        break;
                    }
                }
            }
        }
        for key in dead_flows {
            self.udp_flows.remove(&key);
        }
    }
}

fn shutdown_write_not_close_to_avoid_windows_rst(real: &std::net::TcpStream) {
    let _ = real.shutdown(std::net::Shutdown::Write);
}

fn new_wildcard_udp_socket(sockets: &mut SocketSet<'static>, port: u16) -> SocketHandle {
    let mut socket = udp::Socket::new(
        smoltcp::storage::PacketBuffer::new(
            vec![smoltcp::storage::PacketMetadata::EMPTY; 32],
            vec![0u8; SOCKET_BUFFER_SIZE],
        ),
        smoltcp::storage::PacketBuffer::new(
            vec![smoltcp::storage::PacketMetadata::EMPTY; 32],
            vec![0u8; SOCKET_BUFFER_SIZE],
        ),
    );
    socket
        .bind(IpListenEndpoint { addr: None, port })
        .expect("bind on a freshly-created UDP socket cannot fail for a nonzero port");
    sockets.add(socket)
}

struct InboundConnection {
    real: std::net::TcpStream,
    guest_port: u16,
}

fn spawn_publish_listener(
    host_port: u16,
    guest_port: u16,
    tx: std::sync::mpsc::Sender<InboundConnection>,
) -> std::io::Result<()> {
    let listener = std::net::TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::LOCALHOST,
        host_port,
    )))?;
    std::thread::Builder::new()
        .name(format!("line-publish-{host_port}"))
        .spawn(move || {
            for stream in listener.incoming() {
                let Ok(real) = stream else { continue };
                if real.set_nonblocking(true).is_err() {
                    continue;
                }
                if tx.send(InboundConnection { real, guest_port }).is_err() {
                    return;
                }
            }
        })?;
    Ok(())
}

fn new_connecting_tcp_socket(
    sockets: &mut SocketSet<'static>,
    iface: &mut Interface,
    guest_port: u16,
    local_port: u16,
) -> Option<SocketHandle> {
    let mut socket = tcp::Socket::new(
        smoltcp::storage::RingBuffer::new(vec![0u8; SOCKET_BUFFER_SIZE]),
        smoltcp::storage::RingBuffer::new(vec![0u8; SOCKET_BUFFER_SIZE]),
    );
    socket
        .connect(
            iface.context(),
            (IpAddress::Ipv4(GUEST_IP_ADDR), guest_port),
            local_port,
        )
        .ok()?;
    Some(sockets.add(socket))
}

fn new_listening_tcp_socket(sockets: &mut SocketSet<'static>, port: u16) -> SocketHandle {
    let mut socket = tcp::Socket::new(
        smoltcp::storage::RingBuffer::new(vec![0u8; SOCKET_BUFFER_SIZE]),
        smoltcp::storage::RingBuffer::new(vec![0u8; SOCKET_BUFFER_SIZE]),
    );
    socket
        .listen(IpListenEndpoint { addr: None, port })
        .expect("listen on a freshly-created socket cannot fail");
    sockets.add(socket)
}

pub struct NatGateway {
    queue: Arc<Mutex<LoopbackQueue>>,
    notify: Arc<std::sync::Condvar>,
    notify_lock: Arc<Mutex<()>>,
}

impl NatGateway {
    fn new() -> Self {
        let queue = Arc::new(Mutex::new(LoopbackQueue::default()));
        let notify = Arc::new(std::sync::Condvar::new());
        let notify_lock = Arc::new(Mutex::new(()));

        let inbound_rx = Self::spawn_published_listeners();

        let gateway_queue = queue.clone();
        let gateway_notify = notify.clone();
        std::thread::Builder::new()
            .name("line-nat-gateway".into())
            .spawn(move || {
                let mut state = GatewayState::new(gateway_queue, inbound_rx);
                loop {
                    state.drive();
                    gateway_notify.notify_all();
                    std::thread::sleep(Duration::from_millis(5));
                }
            })
            .expect("failed to spawn NAT gateway thread");

        line_util_log::info!(
            "Userspace NAT gateway ready (no Administrator privileges required): guest side {GUEST_IP_ADDR}, gateway side {GATEWAY_IP_ADDR}"
        );

        Self {
            queue,
            notify,
            notify_lock,
        }
    }

    fn spawn_published_listeners() -> Option<std::sync::mpsc::Receiver<InboundConnection>> {
        let spec = std::env::var("LINE_PUBLISH")
            .ok()
            .filter(|v| !v.trim().is_empty())?;
        let (tx, rx) = std::sync::mpsc::channel();
        let mut bound_any = false;
        for entry in spec.split(',').map(str::trim).filter(|e| !e.is_empty()) {
            let (host_str, guest_str) = entry.split_once(':').unwrap_or((entry, entry));
            let (Ok(host_port), Ok(guest_port)) = (
                host_str.trim().parse::<u16>(),
                guest_str.trim().parse::<u16>(),
            ) else {
                line_util_log::warn!(
                    "LINE_PUBLISH: ignoring malformed entry {entry:?} (expected `host:guest`, e.g. `3000:3000`)"
                );
                continue;
            };
            match spawn_publish_listener(host_port, guest_port, tx.clone()) {
                Ok(()) => {
                    bound_any = true;
                    line_util_log::info!(
                        "published 127.0.0.1:{host_port} -> guest {GUEST_IP_ADDR}:{guest_port}"
                    );
                }
                Err(e) => {
                    line_util_log::warn!("LINE_PUBLISH: failed to bind 127.0.0.1:{host_port}: {e}")
                }
            }
        }
        bound_any.then_some(rx)
    }
}

fn gateway(slot: &OnceLock<NatGateway>) -> &NatGateway {
    slot.get_or_init(NatGateway::new)
}

pub fn init_gateway(slot: &OnceLock<NatGateway>) {
    let _ = gateway(slot);
}

pub fn init_published_ports(slot: &OnceLock<NatGateway>) {
    if std::env::var("LINE_PUBLISH").is_ok_and(|v| !v.trim().is_empty()) {
        let _ = gateway(slot);
    }
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "return type is fixed by the IPInterfaceProvider trait"
)]
#[allow(
    clippy::unnecessary_wraps,
    reason = "the Result is the platform send-hook contract shared with other call sites; this path cannot fail today, and changing the signature belongs to those files"
)]
pub fn send_ip_packet(
    slot: &OnceLock<NatGateway>,
    packet: &[u8],
) -> Result<(), line::platform::SendError> {
    let gw = gateway(slot);
    let mut queue = gw.queue.lock().unwrap();
    queue.to_gateway.push_back(packet.to_vec());
    drop(queue);
    Ok(())
}

pub fn receive_ip_packet(
    slot: &OnceLock<NatGateway>,
    packet: &mut [u8],
) -> Result<usize, line::platform::ReceiveError> {
    let gw = gateway(slot);
    let mut q = gw.queue.lock().unwrap();
    let Some(data) = q.to_guest.pop_front() else {
        return Err(line::platform::ReceiveError::WouldBlock);
    };
    let n = data.len().min(packet.len());
    packet[..n].copy_from_slice(&data[..n]);
    Ok(n)
}

pub fn wait_on_tun(slot: &OnceLock<NatGateway>, timeout: Option<core::time::Duration>, owns: bool) {
    if !owns {
        std::thread::sleep(timeout.unwrap_or(Duration::from_millis(50)));
        return;
    }
    let gw = gateway(slot);
    let has_packet = || !gw.queue.lock().unwrap().to_guest.is_empty();
    if has_packet() {
        return;
    }
    let guard = gw.notify_lock.lock().unwrap();
    let timeout = timeout.unwrap_or(Duration::from_millis(50));
    let _ = gw.notify.wait_timeout(guard, timeout);
}
