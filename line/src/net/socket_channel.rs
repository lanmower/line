use alloc::boxed::Box;
use core::{
    net::SocketAddr,
    sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicUsize, Ordering},
};

use ringbuf::{
    HeapCons, HeapProd, HeapRb,
    traits::{Consumer as _, Observer as _, Producer as _, Split as _},
};

use crate::sync::{Mutex, RawSyncPrimitivesProvider};
use crate::{
    event::{Events, IOPollable, observer::Observer, polling::Pollee},
    net::ReceiveFlags,
    platform::TimeProvider,
};

macro_rules! impl_socket_async_error_accessors {
    () => {
        pub(super) fn set_async_error(&self, error: super::errors::SocketAsyncError) {
            self.inner.socket_error.set(error);
        }

        #[allow(dead_code)]
        pub(super) fn clear_async_error(&self) {
            let _ = self.inner.socket_error.get(true);
        }

        fn get_async_error(&self, clear: bool) -> Option<super::errors::SocketAsyncError> {
            self.inner.socket_error.get(clear)
        }
    };
}

struct SocketAsyncErrorState {
    value: AtomicU32,
}

impl SocketAsyncErrorState {
    fn new() -> Self {
        Self {
            value: AtomicU32::new(0),
        }
    }

    fn set(&self, error: super::errors::SocketAsyncError) {
        self.value.store(error as u32, Ordering::Release);
    }

    fn get(&self, clear: bool) -> Option<super::errors::SocketAsyncError> {
        let raw = if clear {
            self.value.swap(0, Ordering::AcqRel)
        } else {
            self.value.load(Ordering::Acquire)
        };
        super::errors::SocketAsyncError::from_u32(raw)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum SocketState {
    Initial = 0,
    Connecting = 1,
    Connected = 2,
    Listening = 3,
    Error = 4,
    Closed = 5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelReadError {
    ReadShutdown,
    NotConnected,
    ConnectionClosed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelWriteError {
    WriteShutdown,
    NotConnected,
    ConnectionClosed,
    Unaddressable,
    BufferFull,
    DestinationAddressRequired,
}

impl From<u32> for SocketState {
    fn from(v: u32) -> Self {
        match v {
            0 => SocketState::Initial,
            1 => SocketState::Connecting,
            2 => SocketState::Connected,
            3 => SocketState::Listening,
            5 => SocketState::Closed,
            _ => SocketState::Error,
        }
    }
}

pub enum NetworkProxy<Platform: RawSyncPrimitivesProvider + TimeProvider> {
    Stream(StreamSocketChannel<Platform>),
    Datagram(DatagramSocketChannel<Platform>),
    Raw,
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> NetworkProxy<Platform> {
    pub fn set_state(&self, state: SocketState) {
        match self {
            NetworkProxy::Stream(channel) => channel.set_state(state),
            NetworkProxy::Datagram(channel) => {
                channel.set_connected(state == SocketState::Connected);
            }
            NetworkProxy::Raw => {}
        }
    }

    pub fn set_async_error(&self, error: super::errors::SocketAsyncError) {
        match self {
            NetworkProxy::Stream(channel) => channel.set_async_error(error),
            NetworkProxy::Datagram(channel) => channel.set_async_error(error),
            NetworkProxy::Raw => {}
        }
    }

    pub fn get_async_error(&self, clear: bool) -> Option<super::errors::SocketAsyncError> {
        match self {
            NetworkProxy::Stream(channel) => channel.get_async_error(clear),
            NetworkProxy::Datagram(channel) => channel.get_async_error(clear),
            NetworkProxy::Raw => None,
        }
    }

    pub fn try_read(
        &self,
        buf: &mut [u8],
        flags: super::ReceiveFlags,
        source_addr: Option<&mut Option<SocketAddr>>,
    ) -> Result<usize, ChannelReadError> {
        match self {
            NetworkProxy::Stream(channel) => channel.try_read(buf, flags, source_addr),
            NetworkProxy::Datagram(channel) => channel.try_read(buf, flags, source_addr),
            NetworkProxy::Raw => unimplemented!(),
        }
    }

    pub fn try_write(
        &self,
        buf: &[u8],
        flags: super::SendFlags,
        destination: Option<SocketAddr>,
    ) -> Result<usize, ChannelWriteError> {
        if !flags.is_empty() {
            unimplemented!()
        }
        if let Some(addr) = destination
            && (addr.port() == 0 || addr.ip().is_unspecified())
        {
            return Err(ChannelWriteError::Unaddressable);
        }
        match self {
            NetworkProxy::Stream(channel) => channel.try_write(buf),
            NetworkProxy::Datagram(channel) => channel.send_to(buf, destination),
            NetworkProxy::Raw => unimplemented!(),
        }
    }
}
impl<Platform: RawSyncPrimitivesProvider + TimeProvider> IOPollable for NetworkProxy<Platform> {
    fn register_observer(&self, observer: alloc::sync::Weak<dyn Observer<Events>>, mask: Events) {
        match self {
            NetworkProxy::Stream(channel) => channel.register_observer(observer, mask),
            NetworkProxy::Datagram(channel) => channel.register_observer(observer, mask),
            NetworkProxy::Raw => {}
        }
    }

    fn check_io_events(&self) -> Events {
        match self {
            NetworkProxy::Stream(channel) => channel.check_io_events(),
            NetworkProxy::Datagram(channel) => channel.check_io_events(),
            NetworkProxy::Raw => unimplemented!(),
        }
    }
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> NetworkProxy<Platform> {
    pub(super) fn set_readable(&self, readable: bool) {
        match self {
            NetworkProxy::Stream(channel) => channel.set_readable(readable),
            NetworkProxy::Datagram(channel) => channel.set_readable(readable),
            NetworkProxy::Raw => {}
        }
    }

    #[must_use]
    pub fn pending_rx_bytes(&self) -> usize {
        match self {
            NetworkProxy::Stream(channel) => channel.inner.rx_cons.lock().occupied_len(),
            NetworkProxy::Datagram(channel) => channel
                .inner
                .rx_cons
                .lock()
                .iter()
                .next()
                .map_or(0, |m| m.data.len()),
            NetworkProxy::Raw => 0,
        }
    }

    pub(super) fn has_pending_tx(&self) -> bool {
        match self {
            NetworkProxy::Stream(channel) => channel.has_pending_tx(),
            NetworkProxy::Datagram(channel) => channel.has_pending_tx(),
            NetworkProxy::Raw => false,
        }
    }
}

pub struct StreamSocketChannel<Platform: RawSyncPrimitivesProvider + TimeProvider> {
    inner: StreamChannelInner<Platform>,
}

struct StreamChannelInner<Platform: RawSyncPrimitivesProvider + TimeProvider> {
    rx_prod: Mutex<Platform, HeapProd<u8>>,
    rx_cons: Mutex<Platform, HeapCons<u8>>,
    tx_prod: Mutex<Platform, HeapProd<u8>>,
    tx_cons: Mutex<Platform, HeapCons<u8>>,

    state: AtomicU32,
    read_shutdown: AtomicBool,
    write_shutdown: AtomicBool,
    peer_closed: AtomicBool,
    rx_available: AtomicUsize,
    tx_available: AtomicUsize,

    shared_across_fork: AtomicBool,
    smoltcp_rx_pending: AtomicBool,

    socket_error: SocketAsyncErrorState,

    pollee: Pollee<Platform>,
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> StreamChannelInner<Platform> {
    fn new(rx_capacity: usize, tx_capacity: usize) -> Self {
        let rx_rb: HeapRb<u8> = HeapRb::new(rx_capacity);
        let (rx_prod, rx_cons) = rx_rb.split();

        let tx_rb: HeapRb<u8> = HeapRb::new(tx_capacity);
        let (tx_prod, tx_cons) = tx_rb.split();

        Self {
            rx_prod: Mutex::new(rx_prod),
            rx_cons: Mutex::new(rx_cons),
            tx_prod: Mutex::new(tx_prod),
            tx_cons: Mutex::new(tx_cons),

            state: AtomicU32::new(SocketState::Initial as u32),
            read_shutdown: AtomicBool::new(false),
            write_shutdown: AtomicBool::new(false),
            peer_closed: AtomicBool::new(false),
            rx_available: AtomicUsize::new(0),
            tx_available: AtomicUsize::new(tx_capacity),

            shared_across_fork: AtomicBool::new(false),
            smoltcp_rx_pending: AtomicBool::new(false),

            socket_error: SocketAsyncErrorState::new(),

            pollee: Pollee::new(),
        }
    }

    fn state(&self) -> SocketState {
        SocketState::from(self.state.load(Ordering::Acquire))
    }

    fn set_state(&self, state: SocketState) {
        self.state.store(state as u32, Ordering::Release);
    }
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> Default for StreamSocketChannel<Platform> {
    fn default() -> Self {
        Self::new()
    }
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> StreamSocketChannel<Platform> {
    pub fn new() -> Self {
        Self::new_with_capacity(super::SOCKET_BUFFER_SIZE, super::SOCKET_BUFFER_SIZE)
    }

    pub fn new_with_capacity(rx_capacity: usize, tx_capacity: usize) -> Self {
        let inner = StreamChannelInner::new(rx_capacity, tx_capacity);
        StreamSocketChannel { inner }
    }

    pub fn try_read(
        &self,
        buf: &mut [u8],
        flags: super::ReceiveFlags,
        source_addr: Option<&mut Option<SocketAddr>>,
    ) -> Result<usize, ChannelReadError> {
        if self.inner.read_shutdown.load(Ordering::Acquire) {
            return Err(ChannelReadError::ReadShutdown);
        }

        let mut rx_cons = self.inner.rx_cons.lock();
        if flags.contains(super::ReceiveFlags::PEEK) {
            let (a, b) = rx_cons.as_slices();
            let n1 = a.len().min(buf.len());
            buf[..n1].copy_from_slice(&a[..n1]);
            let n2 = b.len().min(buf.len() - n1);
            buf[n1..n1 + n2].copy_from_slice(&b[..n2]);
            let n = n1 + n2;
            if n > 0 {
                return Ok(n);
            }
            return match self.inner.state() {
                SocketState::Connected => Ok(0),
                SocketState::Closed | SocketState::Error => Err(ChannelReadError::ConnectionClosed),
                _ => Err(ChannelReadError::NotConnected),
            };
        }
        let n = if flags.contains(super::ReceiveFlags::DISCARD) {
            rx_cons.clear()
        } else if flags.contains(super::ReceiveFlags::TRUNC) {
            let n1 = rx_cons.pop_slice(buf);
            let n2 = rx_cons.clear();
            n1 + n2
        } else {
            rx_cons.pop_slice(buf)
        };

        if let Some(source_addr) = source_addr {
            *source_addr = None;
        }

        self.inner.rx_available.fetch_sub(n, Ordering::Release);

        if n > 0 {
            return Ok(n);
        }
        if self.inner.peer_closed.load(Ordering::Acquire) {
            return Err(ChannelReadError::ReadShutdown);
        }
        match self.inner.state() {
            SocketState::Connected => Ok(0),
            SocketState::Closed | SocketState::Error => Err(ChannelReadError::ConnectionClosed),
            _ => Err(ChannelReadError::NotConnected),
        }
    }

    pub fn try_write(&self, buf: &[u8]) -> Result<usize, ChannelWriteError> {
        if self.inner.write_shutdown.load(Ordering::Acquire) {
            return Err(ChannelWriteError::WriteShutdown);
        }

        match self.state() {
            SocketState::Connected => {}
            SocketState::Closed | SocketState::Error => {
                return Err(ChannelWriteError::ConnectionClosed);
            }
            _ => return Err(ChannelWriteError::NotConnected),
        }

        let mut tx_prod = self.inner.tx_prod.lock();
        let n = tx_prod.push_slice(buf);

        if n > 0 {
            self.inner.tx_available.fetch_sub(n, Ordering::Release);
            Ok(n)
        } else {
            Err(ChannelWriteError::BufferFull)
        }
    }

    pub fn is_writable(&self) -> bool {
        self.inner.tx_available.load(Ordering::Acquire) > 0
    }

    pub fn is_shared_across_fork(&self) -> bool {
        self.inner.shared_across_fork.load(Ordering::Acquire)
    }

    pub fn mark_shared_across_fork(&self) {
        self.inner.shared_across_fork.store(true, Ordering::Release);
    }

    pub fn shutdown_read(&self) {
        self.inner.read_shutdown.store(true, Ordering::Release);
    }

    pub fn shutdown_write(&self) {
        self.inner.write_shutdown.store(true, Ordering::Release);
    }

    pub(super) fn is_write_shutdown(&self) -> bool {
        self.inner.write_shutdown.load(Ordering::Acquire)
    }
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> IOPollable
    for StreamSocketChannel<Platform>
{
    fn register_observer(&self, observer: alloc::sync::Weak<dyn Observer<Events>>, mask: Events) {
        self.inner.pollee.register_observer(observer, mask);
    }

    fn check_io_events(&self) -> Events {
        let mut events = Events::empty();

        if self.is_readable() {
            events |= Events::IN;
        }

        match self.inner.state() {
            SocketState::Initial | SocketState::Closed => events |= Events::HUP | Events::OUT,
            SocketState::Error => events |= Events::ERR | Events::OUT,
            SocketState::Connected if self.is_writable() => events |= Events::OUT,
            _ => {}
        }

        events
    }
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> StreamSocketChannel<Platform> {
    pub(super) fn push_rx_data_with<F>(&self, mut f: F) -> usize
    where
        F: FnMut(&mut [u8]) -> usize,
    {
        let mut rx_prod = self.inner.rx_prod.lock();
        let (first, second) = (*rx_prod).vacant_slices_mut();

        let first: &mut [u8] = unsafe {
            core::slice::from_raw_parts_mut(first.as_mut_ptr().cast::<u8>(), first.len())
        };
        let second: &mut [u8] = unsafe {
            core::slice::from_raw_parts_mut(second.as_mut_ptr().cast::<u8>(), second.len())
        };

        let mut total = 0;

        if !first.is_empty() {
            let written = f(first);
            total += written;
        }

        if total == first.len() && !second.is_empty() {
            let written = f(second);
            total += written;
        }

        if total > 0 {
            unsafe { (*rx_prod).advance_write_index(total) };
            self.inner.rx_available.fetch_add(total, Ordering::Release);
            self.inner.pollee.notify_observers(Events::IN);
        }

        total
    }

    #[cfg(test)]
    pub(super) fn pop_tx_data(&self, buf: &mut [u8]) -> usize {
        let mut tx_cons = self.inner.tx_cons.lock();
        let n = tx_cons.pop_slice(buf);

        if n > 0 {
            self.inner.tx_available.fetch_add(n, Ordering::Release);
            self.inner.pollee.notify_observers(Events::OUT);
        }

        n
    }

    pub(super) fn pop_tx_data_with<F>(&self, mut f: F) -> usize
    where
        F: FnMut(&[u8]) -> usize,
    {
        let tx_cons = self.inner.tx_cons.lock();
        let (first, second) = tx_cons.as_slices();

        let mut total = 0;

        if !first.is_empty() {
            let consumed = f(first);
            total += consumed;
        }

        if total == first.len() && !second.is_empty() {
            let consumed = f(second);
            total += consumed;
        }

        if total > 0 {
            unsafe { tx_cons.advance_read_index(total) };
            self.inner.tx_available.fetch_add(total, Ordering::Release);
            self.inner.pollee.notify_observers(Events::OUT);
        }

        total
    }

    pub(super) fn is_readable(&self) -> bool {
        self.inner.rx_available.load(Ordering::Acquire) > 0
            || self.inner.peer_closed.load(Ordering::Acquire)
            || self.inner.smoltcp_rx_pending.load(Ordering::Acquire)
    }

    pub(super) fn set_smoltcp_rx_pending(&self, pending: bool) {
        if self
            .inner
            .smoltcp_rx_pending
            .swap(pending, Ordering::AcqRel)
            != pending
            && pending
        {
            self.inner.pollee.notify_observers(Events::IN);
        }
    }

    pub(super) fn mark_peer_closed(&self) {
        if !self.inner.peer_closed.swap(true, Ordering::AcqRel) {
            self.inner.pollee.notify_observers(Events::IN | Events::HUP);
        }
    }

    pub(super) fn set_readable(&self, readable: bool) {
        if readable {
            self.inner.rx_available.store(1, Ordering::Release);
        } else {
            self.inner.rx_available.store(0, Ordering::Release);
        }
    }

    pub(super) fn has_pending_tx(&self) -> bool {
        let tx_cons = self.inner.tx_cons.lock();
        !tx_cons.is_empty()
    }

    #[cfg(test)]
    pub(super) fn rx_space(&self) -> usize {
        let rx_prod = self.inner.rx_prod.lock();
        rx_prod.vacant_len()
    }

    pub(super) fn set_state(&self, state: SocketState) {
        let old_state = self.inner.state();
        if old_state == state {
            return;
        }
        self.inner.set_state(state);

        match state {
            SocketState::Connected => {
                self.inner.pollee.notify_observers(Events::OUT);
            }
            SocketState::Closed => {
                self.inner.pollee.notify_observers(Events::HUP);
            }
            SocketState::Error => {
                self.inner.pollee.notify_observers(Events::ERR);
            }
            _ => {}
        }
    }

    pub(super) fn state(&self) -> SocketState {
        self.inner.state()
    }

    pub(super) fn notify_io_event(&self, events: Events) {
        self.inner.pollee.notify_observers(events);
    }

    impl_socket_async_error_accessors!();
}

#[derive(Clone, Debug)]
pub struct DatagramMessage {
    pub data: Box<[u8]>,
    pub addr: Option<core::net::SocketAddr>,
}

pub struct DatagramSocketChannel<Platform: RawSyncPrimitivesProvider + TimeProvider> {
    inner: DatagramChannelInner<Platform>,
}

struct DatagramChannelInner<Platform: RawSyncPrimitivesProvider + TimeProvider> {
    rx_prod: Mutex<Platform, HeapProd<DatagramMessage>>,
    rx_cons: Mutex<Platform, HeapCons<DatagramMessage>>,
    tx_prod: Mutex<Platform, HeapProd<DatagramMessage>>,
    tx_cons: Mutex<Platform, HeapCons<DatagramMessage>>,

    rx_count: AtomicUsize,
    tx_space: AtomicUsize,

    shared_across_fork: AtomicBool,
    smoltcp_rx_pending: AtomicBool,

    local_port: AtomicU16,

    is_connected: AtomicBool,

    socket_error: SocketAsyncErrorState,

    pollee: Pollee<Platform>,
}

const DEFAULT_DATAGRAM_QUEUE_SIZE: usize = 64;

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> DatagramChannelInner<Platform> {
    fn new(queue_size: usize) -> Self {
        let rx_rb: HeapRb<DatagramMessage> = HeapRb::new(queue_size);
        let (rx_prod, rx_cons) = rx_rb.split();

        let tx_rb: HeapRb<DatagramMessage> = HeapRb::new(queue_size);
        let (tx_prod, tx_cons) = tx_rb.split();

        Self {
            rx_prod: Mutex::new(rx_prod),
            rx_cons: Mutex::new(rx_cons),
            tx_prod: Mutex::new(tx_prod),
            tx_cons: Mutex::new(tx_cons),

            rx_count: AtomicUsize::new(0),
            tx_space: AtomicUsize::new(queue_size),

            shared_across_fork: AtomicBool::new(false),
            smoltcp_rx_pending: AtomicBool::new(false),

            local_port: AtomicU16::new(0),
            is_connected: AtomicBool::new(false),

            socket_error: SocketAsyncErrorState::new(),

            pollee: Pollee::new(),
        }
    }
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> Default
    for DatagramSocketChannel<Platform>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> DatagramSocketChannel<Platform> {
    pub fn new() -> Self {
        Self::new_with_capacity(DEFAULT_DATAGRAM_QUEUE_SIZE)
    }

    pub fn new_with_capacity(queue_size: usize) -> Self {
        let inner = DatagramChannelInner::new(queue_size);
        DatagramSocketChannel { inner }
    }

    pub fn try_read(
        &self,
        buf: &mut [u8],
        flags: super::ReceiveFlags,
        source_addr: Option<&mut Option<SocketAddr>>,
    ) -> Result<usize, ChannelReadError> {
        let mut rx_cons = self.inner.rx_cons.lock();

        if flags.contains(ReceiveFlags::PEEK) {
            let Some(DatagramMessage { data, addr }) = rx_cons.iter().next() else {
                return Ok(0);
            };
            if let Some(source_addr) = source_addr {
                *source_addr = *addr;
            }
            if !flags.contains(ReceiveFlags::DISCARD) {
                let to_copy = core::cmp::min(buf.len(), data.len());
                buf[..to_copy].copy_from_slice(&data[..to_copy]);
            }
            return Ok(data.len());
        }

        if let Some(msg) = rx_cons.try_pop() {
            let DatagramMessage { data, addr } = msg;
            if let Some(source_addr) = source_addr {
                *source_addr = addr;
            }
            if !flags.contains(ReceiveFlags::DISCARD) {
                let to_copy = core::cmp::min(buf.len(), data.len());
                buf[..to_copy].copy_from_slice(&data[..to_copy]);
            }
            self.inner.rx_count.fetch_sub(1, Ordering::Release);
            Ok(data.len())
        } else {
            Ok(0)
        }
    }

    pub fn send_to(
        &self,
        data: &[u8],
        addr: Option<SocketAddr>,
    ) -> Result<usize, ChannelWriteError> {
        if addr.is_none() && !self.inner.is_connected.load(Ordering::Acquire) {
            return Err(ChannelWriteError::DestinationAddressRequired);
        }

        let size = data.len();
        let msg = DatagramMessage {
            data: data.into(),
            addr,
        };
        let mut tx_prod = self.inner.tx_prod.lock();

        match tx_prod.try_push(msg) {
            Ok(()) => {
                self.inner.tx_space.fetch_sub(1, Ordering::Release);
                Ok(size)
            }
            Err(_) => Err(ChannelWriteError::BufferFull),
        }
    }

    pub fn is_readable(&self) -> bool {
        self.inner.rx_count.load(Ordering::Acquire) > 0
            || self.inner.smoltcp_rx_pending.load(Ordering::Acquire)
    }

    pub(super) fn set_smoltcp_rx_pending(&self, pending: bool) {
        if self
            .inner
            .smoltcp_rx_pending
            .swap(pending, Ordering::AcqRel)
            != pending
            && pending
        {
            self.inner.pollee.notify_observers(Events::IN);
        }
    }

    pub fn is_writable(&self) -> bool {
        self.inner.tx_space.load(Ordering::Acquire) > 0
    }

    pub fn local_port(&self) -> u16 {
        self.inner.local_port.load(Ordering::Acquire)
    }

    pub fn is_shared_across_fork(&self) -> bool {
        self.inner.shared_across_fork.load(Ordering::Acquire)
    }

    pub fn mark_shared_across_fork(&self) {
        self.inner.shared_across_fork.store(true, Ordering::Release);
    }

    pub fn set_local_port(&self, port: u16) -> Result<(), u16> {
        debug_assert!(port != 0, "Port 0 is not a valid bound port");
        match self
            .inner
            .local_port
            .compare_exchange(0, port, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Ok(()),
            Err(current) => Err(current),
        }
    }
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> IOPollable
    for DatagramSocketChannel<Platform>
{
    fn register_observer(&self, observer: alloc::sync::Weak<dyn Observer<Events>>, mask: Events) {
        self.inner.pollee.register_observer(observer, mask);
    }

    fn check_io_events(&self) -> Events {
        let mut events = Events::empty();

        if self.is_readable() {
            events |= Events::IN;
        }

        if self.inner.tx_space.load(Ordering::Acquire) > 0 {
            events |= Events::OUT;
        }

        events
    }
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> DatagramSocketChannel<Platform> {
    pub(super) fn try_recv_datagram_with<F>(&self, f: F) -> Option<usize>
    where
        F: FnOnce() -> Option<(Box<[u8]>, SocketAddr)>,
    {
        let mut rx_prod = self.inner.rx_prod.lock();

        if rx_prod.is_full() {
            return None;
        }

        let (data, source_addr) = f()?;
        let len = data.len();

        let msg = DatagramMessage {
            data,
            addr: Some(source_addr),
        };

        match rx_prod.try_push(msg) {
            Ok(()) => {
                self.inner.rx_count.fetch_add(1, Ordering::Release);
                self.inner.pollee.notify_observers(Events::IN);
                Some(len)
            }
            Err(_) => None,
        }
    }

    pub(super) fn try_send_datagram_with<F>(&self, f: F) -> Option<bool>
    where
        F: FnOnce(&[u8], Option<SocketAddr>) -> bool,
    {
        let mut tx_cons = self.inner.tx_cons.lock();

        let msg = tx_cons.iter().next()?;
        let success = f(&msg.data, msg.addr);

        if success {
            let consumed = tx_cons.try_pop();
            assert!(consumed.is_some());
            self.inner.tx_space.fetch_add(1, Ordering::Release);
            self.inner.pollee.notify_observers(Events::OUT);
        }

        Some(success)
    }

    #[cfg(test)]
    pub(super) fn is_rx_full(&self) -> bool {
        let rx_prod = self.inner.rx_prod.lock();
        rx_prod.is_full()
    }

    pub(super) fn has_pending_tx(&self) -> bool {
        let tx_cons = self.inner.tx_cons.lock();
        !tx_cons.is_empty()
    }

    pub(super) fn set_readable(&self, readable: bool) {
        if readable {
            self.inner.rx_count.store(1, Ordering::Release);
        } else {
            self.inner.rx_count.store(0, Ordering::Release);
        }
    }

    fn set_connected(&self, connected: bool) {
        self.inner.is_connected.store(connected, Ordering::Release);
    }

    impl_socket_async_error_accessors!();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::mock::MockPlatform;

    type TestPlatform = MockPlatform;

    #[test]
    fn stream_channel_initial_state() {
        let channel: StreamSocketChannel<TestPlatform> = StreamSocketChannel::new();

        assert_eq!(channel.state(), SocketState::Initial);

        assert!(!channel.is_readable());

        assert!(channel.is_writable());

        assert!(!channel.has_pending_tx());
    }

    #[test]
    fn stream_channel_push_rx_and_read() {
        let channel: StreamSocketChannel<TestPlatform> = StreamSocketChannel::new();
        channel.set_state(SocketState::Connected);

        let data = b"Hello, World!";
        let pushed = channel.push_rx_data_with(|buf: &mut [u8]| {
            let to_copy = core::cmp::min(buf.len(), data.len());
            buf[..to_copy].copy_from_slice(&data[..to_copy]);
            to_copy
        });
        assert_eq!(pushed, data.len());

        assert!(channel.is_readable());

        let mut buf = [0u8; 32];
        let read = channel
            .try_read(&mut buf, super::super::ReceiveFlags::empty(), None)
            .unwrap();
        assert_eq!(read, data.len());
        assert_eq!(&buf[..read], data);

        assert!(!channel.is_readable());
    }

    #[test]
    fn stream_channel_write_and_pop_tx() {
        let channel: StreamSocketChannel<TestPlatform> = StreamSocketChannel::new();
        channel.set_state(SocketState::Connected);

        let data = b"Hello, Network!";
        let written = channel.try_write(data).unwrap();
        assert_eq!(written, data.len());

        assert!(channel.has_pending_tx());

        let mut buf = [0u8; 32];
        let popped = channel.pop_tx_data(&mut buf);
        assert_eq!(popped, data.len());
        assert_eq!(&buf[..popped], data);

        assert!(!channel.has_pending_tx());
    }

    #[test]
    fn stream_channel_not_connected() {
        let channel: StreamSocketChannel<TestPlatform> = StreamSocketChannel::new();

        let mut buf = [0u8; 32];
        let result = channel.try_read(&mut buf, super::super::ReceiveFlags::empty(), None);
        assert!(matches!(result, Err(ChannelReadError::NotConnected)));

        let data = b"test";
        let result = channel.try_write(data);
        assert!(matches!(result, Err(ChannelWriteError::NotConnected)));
    }

    #[test]
    fn stream_channel_shutdown_read() {
        let channel: StreamSocketChannel<TestPlatform> = StreamSocketChannel::new();
        channel.set_state(SocketState::Connected);

        let data = b"data";
        channel.push_rx_data_with(|buf: &mut [u8]| {
            let to_copy = core::cmp::min(buf.len(), data.len());
            buf[..to_copy].copy_from_slice(&data[..to_copy]);
            to_copy
        });

        channel.shutdown_read();

        let mut buf = [0u8; 32];
        let result = channel.try_read(&mut buf, super::super::ReceiveFlags::empty(), None);
        assert!(matches!(result, Err(ChannelReadError::ReadShutdown)));
    }

    #[test]
    fn stream_channel_closed_after_connected_drains_rx_before_eof() {
        let channel: StreamSocketChannel<TestPlatform> = StreamSocketChannel::new();
        channel.set_state(SocketState::Connected);

        let data = b"data";
        channel.push_rx_data_with(|buf: &mut [u8]| {
            let to_copy = core::cmp::min(buf.len(), data.len());
            buf[..to_copy].copy_from_slice(&data[..to_copy]);
            to_copy
        });
        channel.set_state(SocketState::Closed);

        let mut buf = [0u8; 32];
        let read = channel
            .try_read(&mut buf, super::super::ReceiveFlags::empty(), None)
            .unwrap();
        assert_eq!(read, data.len());
        assert_eq!(&buf[..read], data);

        let result = channel.try_read(&mut buf, super::super::ReceiveFlags::empty(), None);
        assert!(matches!(result, Err(ChannelReadError::ConnectionClosed)));
    }

    #[test]
    fn stream_channel_shutdown_write() {
        let channel: StreamSocketChannel<TestPlatform> = StreamSocketChannel::new();
        channel.set_state(SocketState::Connected);

        channel.shutdown_write();

        let result = channel.try_write(b"data");
        assert!(matches!(result, Err(ChannelWriteError::WriteShutdown)));
    }

    #[test]
    fn stream_channel_rx_space() {
        let capacity = 1024;
        let channel: StreamSocketChannel<TestPlatform> =
            StreamSocketChannel::new_with_capacity(capacity, capacity);
        channel.set_state(SocketState::Connected);

        assert_eq!(channel.rx_space(), capacity);

        let pushed = channel.push_rx_data_with(|buf: &mut [u8]| {
            let to_write = core::cmp::min(buf.len(), 100);
            buf[..to_write].fill(0);
            to_write
        });
        assert_eq!(pushed, 100);

        assert_eq!(channel.rx_space(), capacity - 100);
    }

    #[test]
    fn stream_channel_partial_read() {
        let channel: StreamSocketChannel<TestPlatform> = StreamSocketChannel::new();
        channel.set_state(SocketState::Connected);

        let pushed = channel.push_rx_data_with(|buf: &mut [u8]| {
            let to_write = core::cmp::min(buf.len(), 100);
            buf[..to_write].fill(42);
            to_write
        });
        assert_eq!(pushed, 100);

        let mut buf = [0u8; 50];
        let read = channel
            .try_read(&mut buf, super::super::ReceiveFlags::empty(), None)
            .unwrap();
        assert_eq!(read, 50);
        assert!(buf.iter().all(|&b| b == 42));

        assert!(channel.is_readable());

        let read = channel
            .try_read(&mut buf, super::super::ReceiveFlags::empty(), None)
            .unwrap();
        assert_eq!(read, 50);
    }

    #[test]
    fn stream_channel_io_events() {
        let channel: StreamSocketChannel<TestPlatform> = StreamSocketChannel::new();

        let events = channel.check_io_events();
        assert!(events.contains(Events::HUP));

        channel.set_state(SocketState::Connected);
        let events = channel.check_io_events();
        assert!(!events.contains(Events::IN));
        assert!(events.contains(Events::OUT));

        let data = b"data";
        channel.push_rx_data_with(|buf: &mut [u8]| {
            let to_copy = core::cmp::min(buf.len(), data.len());
            buf[..to_copy].copy_from_slice(&data[..to_copy]);
            to_copy
        });
        let events = channel.check_io_events();
        assert!(events.contains(Events::IN));
        assert!(events.contains(Events::OUT));
    }

    const DUMMY_ADDR: core::net::SocketAddr = core::net::SocketAddr::V4(
        core::net::SocketAddrV4::new(core::net::Ipv4Addr::LOCALHOST, 1234),
    );

    #[test]
    fn datagram_channel_initial_state() {
        let channel: DatagramSocketChannel<TestPlatform> = DatagramSocketChannel::new();

        assert!(!channel.is_readable());

        assert!(channel.is_writable());

        assert!(!channel.has_pending_tx());

        assert!(!channel.is_rx_full());
    }

    #[test]
    fn datagram_channel_send_and_receive() {
        let channel: DatagramSocketChannel<TestPlatform> = DatagramSocketChannel::new();

        let addr = Some(core::net::SocketAddr::V4(core::net::SocketAddrV4::new(
            core::net::Ipv4Addr::new(10, 0, 0, 1),
            8080,
        )));
        let result = channel.send_to(b"Hello, UDP!", addr);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 11);

        assert!(channel.has_pending_tx());

        let mut received_data = None;
        let mut received_addr = None;
        let result = channel.try_send_datagram_with(|data, dest| {
            received_data = Some(data.to_vec());
            received_addr = Some(dest);
            true
        });
        assert_eq!(result, Some(true));
        assert_eq!(received_data.unwrap(), b"Hello, UDP!");
        assert_eq!(received_addr.unwrap(), addr);

        assert!(!channel.has_pending_tx());
    }

    #[test]
    fn datagram_channel_push_and_read() {
        let channel: DatagramSocketChannel<TestPlatform> = DatagramSocketChannel::new();

        let addr = core::net::SocketAddr::V4(core::net::SocketAddrV4::new(
            core::net::Ipv4Addr::new(192, 168, 1, 1),
            1234,
        ));
        let result =
            channel.try_recv_datagram_with(|| Some((Box::from(*b"Incoming packet"), addr)));
        assert_eq!(result, Some(15));

        assert!(channel.is_readable());

        let mut buf = [0u8; 64];
        let mut source = None;
        let read = channel
            .try_read(
                &mut buf,
                super::super::ReceiveFlags::empty(),
                Some(&mut source),
            )
            .unwrap();
        assert_eq!(read, 15);
        assert_eq!(&buf[..read], b"Incoming packet");
        assert_eq!(source, Some(addr));
    }

    #[test]
    fn datagram_channel_read_empty() {
        let channel: DatagramSocketChannel<TestPlatform> = DatagramSocketChannel::new();

        let mut buf = [0u8; 64];
        let result = channel.try_read(&mut buf, super::super::ReceiveFlags::empty(), None);
        assert!(matches!(result, Ok(0)));
    }

    #[test]
    fn datagram_channel_queue_full() {
        let queue_size = 4;
        let channel: DatagramSocketChannel<TestPlatform> =
            DatagramSocketChannel::new_with_capacity(queue_size);

        for i in 0..queue_size {
            let result = channel.send_to(&alloc::vec![0; i], Some(DUMMY_ADDR));
            assert!(result.is_ok());
        }

        let result = channel.send_to(&[99], Some(DUMMY_ADDR));
        assert!(matches!(result, Err(ChannelWriteError::BufferFull)));
    }

    #[test]
    fn datagram_channel_unconnected_send_without_address() {
        let channel: DatagramSocketChannel<TestPlatform> = DatagramSocketChannel::new();

        let result = channel.send_to(&[1, 2, 3], None);
        assert!(matches!(
            result,
            Err(ChannelWriteError::DestinationAddressRequired)
        ));
    }

    #[test]
    fn datagram_channel_rx_full() {
        let queue_size = 4;
        let channel: DatagramSocketChannel<TestPlatform> =
            DatagramSocketChannel::new_with_capacity(queue_size);

        for i in 0..queue_size {
            let data: Box<[u8]> = alloc::vec![0; i].into_boxed_slice();
            let result = channel.try_recv_datagram_with(|| Some((data, DUMMY_ADDR)));
            assert!(result.is_some());
        }

        assert!(channel.is_rx_full());

        let result = channel.try_recv_datagram_with(|| Some((Box::from([99u8]), DUMMY_ADDR)));
        assert!(result.is_none());
    }

    #[test]
    fn datagram_channel_truncation() {
        let channel: DatagramSocketChannel<TestPlatform> = DatagramSocketChannel::new();

        let data: Box<[u8]> = alloc::vec![42u8; 100].into_boxed_slice();
        channel
            .try_recv_datagram_with(|| Some((data.clone(), DUMMY_ADDR)))
            .unwrap();

        let mut buf = [0u8; 10];
        let read = channel
            .try_read(&mut buf, super::super::ReceiveFlags::empty(), None)
            .unwrap();
        assert_eq!(read, data.len());
    }

    #[test]
    fn datagram_channel_trunc_flag() {
        let channel: DatagramSocketChannel<TestPlatform> = DatagramSocketChannel::new();

        let dummy_addr = core::net::SocketAddr::V4(core::net::SocketAddrV4::new(
            core::net::Ipv4Addr::LOCALHOST,
            1234,
        ));

        let data: Box<[u8]> = alloc::vec![42u8; 100].into_boxed_slice();
        channel
            .try_recv_datagram_with(|| Some((data.clone(), dummy_addr)))
            .unwrap();

        let mut buf = [0u8; 10];
        let read = channel
            .try_read(&mut buf, super::super::ReceiveFlags::TRUNC, None)
            .unwrap();
        assert_eq!(read, 100);
    }

    #[test]
    fn datagram_channel_io_events() {
        let channel: DatagramSocketChannel<TestPlatform> = DatagramSocketChannel::new();

        let dummy_addr = core::net::SocketAddr::V4(core::net::SocketAddrV4::new(
            core::net::Ipv4Addr::LOCALHOST,
            1234,
        ));

        let events = channel.check_io_events();
        assert!(!events.contains(Events::IN));
        assert!(events.contains(Events::OUT));

        channel
            .try_recv_datagram_with(|| Some((Box::from(*b"test"), dummy_addr)))
            .unwrap();

        let events = channel.check_io_events();
        assert!(events.contains(Events::IN));
        assert!(events.contains(Events::OUT));
    }

    #[test]
    fn datagram_channel_try_send_failure() {
        let channel: DatagramSocketChannel<TestPlatform> = DatagramSocketChannel::new();

        let addr = Some(core::net::SocketAddr::V4(core::net::SocketAddrV4::new(
            core::net::Ipv4Addr::new(10, 0, 0, 1),
            8080,
        )));
        channel.send_to(b"Hello!", addr).unwrap();

        let result = channel.try_send_datagram_with(|_data, _dest| false);
        assert_eq!(result, Some(false));

        assert!(channel.has_pending_tx());

        let result = channel.try_send_datagram_with(|data, dest| {
            assert_eq!(data, b"Hello!");
            assert_eq!(dest, addr);
            true
        });
        assert_eq!(result, Some(true));

        assert!(!channel.has_pending_tx());
    }

    #[test]
    fn datagram_channel_try_recv_none() {
        let channel: DatagramSocketChannel<TestPlatform> = DatagramSocketChannel::new();

        let result = channel.try_recv_datagram_with(|| None);
        assert!(result.is_none());

        assert!(!channel.is_readable());
    }
}
