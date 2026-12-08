use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};
use core::time::Duration;

use line::{
    event::{
        Events, IOPollable,
        observer::Observer,
        polling::{Pollee, TryOpError},
        wait::WaitContext,
    },
    fd::{FdEnabledSubsystem, FdEnabledSubsystemEntry, TypedFd},
    fs::OFlags,
    sync::Mutex,
};
use line_common_linux::{Termios, Winsize, errno::Errno};

use crate::{
    GlobalStateHandle, ShimPlatform, Task,
    channel::{Channel, ReadEnd, WriteEnd},
};

const PTY_BUF_SIZE: usize = 8192;

type PtyRing<Platform> =
    crate::syscalls::unix::SharedByteRing<Platform, { crate::syscalls::unix::PTY_RING_BYTES }>;

pub(crate) struct PtySubsystem<Platform: ShimPlatform>(core::marker::PhantomData<Platform>);
impl<Platform: ShimPlatform> FdEnabledSubsystem for PtySubsystem<Platform> {
    type Entry = PtyEnd<Platform>;
}
impl<Platform: ShimPlatform> FdEnabledSubsystemEntry for PtyEnd<Platform> {}

pub(crate) type PtyFd<Platform> = TypedFd<PtySubsystem<Platform>>;

pub(crate) struct PtyPair<Platform: ShimPlatform> {
    pub(crate) id: u32,
    termios: Mutex<Platform, Termios>,
    winsize: Mutex<Platform, Winsize>,
    fg_pgid: AtomicI32,
    locked: AtomicBool,
    packet_mode: AtomicBool,
    eof_pending: AtomicU32,
}

impl<Platform: ShimPlatform> PtyPair<Platform> {
    pub(crate) fn get_termios(&self) -> Termios {
        self.termios.lock().clone()
    }

    pub(crate) fn set_termios(&self, t: Termios) {
        *self.termios.lock() = t;
    }

    pub(crate) fn get_winsize(&self) -> Winsize {
        self.winsize.lock().clone()
    }

    pub(crate) fn set_winsize(&self, ws: Winsize) {
        *self.winsize.lock() = ws;
    }

    pub(crate) fn get_fg_pgid(&self) -> i32 {
        self.fg_pgid.load(Ordering::Relaxed)
    }

    pub(crate) fn set_fg_pgid(&self, pgid: i32) {
        self.fg_pgid.store(pgid, Ordering::Relaxed);
    }

    pub(crate) fn is_locked(&self) -> bool {
        self.locked.load(Ordering::Acquire)
    }

    pub(crate) fn set_locked(&self, locked: bool) {
        self.locked.store(locked, Ordering::Release);
    }

    pub(crate) fn set_packet_mode(&self, enabled: bool) {
        self.packet_mode.store(enabled, Ordering::Relaxed);
    }

    pub(crate) fn packet_mode(&self) -> bool {
        self.packet_mode.load(Ordering::Relaxed)
    }
}

pub(crate) struct PtyHalf<Platform: ShimPlatform> {
    read: ReadEnd<Platform, u8>,
    write: WriteEnd<Platform, u8>,
    pollee: Arc<Pollee<Platform>>,
    status: AtomicU32,
    pair: Arc<PtyPair<Platform>>,
    echo_write: Option<WriteEnd<Platform, u8>>,
    dsr_reply_write: Option<WriteEnd<Platform, u8>>,
    ldisc: Mutex<Platform, super::pty_ldisc::LineDiscipline>,
    peer_pollee: Option<Arc<Pollee<Platform>>>,
}

impl<Platform: ShimPlatform> PtyHalf<Platform> {
    super::common_functions_for_file_status!();

    fn try_ldisc_write(
        &self,
        buf: &[u8],
        t: &Termios,
        signals: &mut alloc::vec::Vec<i32>,
    ) -> Result<usize, TryOpError<Errno>> {
        use super::pty_ldisc::Action;
        let mut n = 0;
        while n < buf.len() {
            if self.write.is_full() {
                break;
            }
            let actions = self.ldisc.lock().input(buf[n], t);
            for a in actions {
                match a {
                    Action::Deliver(bytes) => {
                        for b in bytes {
                            let _ = self.write.try_write_one(b);
                        }
                    }
                    Action::Echo(bytes) => {
                        if let Some(w) = &self.echo_write {
                            for b in bytes {
                                let _ = w.try_write_one(b);
                            }
                        }
                    }
                    Action::Signal(sig) => signals.push(sig),
                    Action::Eof => {
                        self.pair.eof_pending.fetch_add(1, Ordering::AcqRel);
                        if let Some(p) = &self.peer_pollee {
                            p.notify_observers(Events::IN);
                        }
                    }
                }
            }
            n += 1;
        }
        if n == 0 && !buf.is_empty() {
            Err(TryOpError::TryAgain)
        } else {
            Ok(n)
        }
    }

    fn write_ldisc(
        &self,
        cx: &WaitContext<'_, Platform>,
        buf: &[u8],
        t: &Termios,
        signals: &mut alloc::vec::Vec<i32>,
    ) -> Result<usize, Errno> {
        self.pollee
            .wait(
                cx,
                self.get_status().contains(OFlags::NONBLOCK),
                Events::OUT,
                || self.try_ldisc_write(buf, t, signals),
            )
            .map_err(Errno::from)
    }

    fn try_read_into(&self, buf: &mut [u8]) -> Result<usize, TryOpError<Errno>> {
        let mut n = 0;
        while n < buf.len() {
            match self.read.peek_and_consume_one(|byte| {
                buf[n] = *byte;
                Ok((true, ()))
            }) {
                Ok(()) => n += 1,
                Err(Errno::ESHUTDOWN) => return Ok(n),
                Err(_) => break,
            }
        }
        if n == 0 {
            if self.echo_write.is_none()
                && self
                    .pair
                    .eof_pending
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| v.checked_sub(1))
                    .is_ok()
            {
                return Ok(0);
            }
            Err(TryOpError::TryAgain)
        } else {
            Ok(n)
        }
    }

    fn read(&self, cx: &WaitContext<'_, Platform>, buf: &mut [u8]) -> Result<usize, Errno> {
        self.pollee
            .wait(
                cx,
                self.get_status().contains(OFlags::NONBLOCK),
                Events::IN,
                || self.try_read_into(buf),
            )
            .map_err(Errno::from)
    }

    fn try_write_from(&self, buf: &[u8], onlcr: bool) -> Result<usize, TryOpError<Errno>> {
        let mut n = 0;
        let mut first_err = None;
        'outer: while n < buf.len() {
            let byte = buf[n];
            let translated: &[u8] = if onlcr && byte == b'\n' {
                b"\r\n"
            } else {
                core::slice::from_ref(&byte)
            };
            for &out_byte in translated {
                match self.write.try_write_one(out_byte) {
                    Ok(()) => {}
                    Err((_, e)) => {
                        first_err = Some(e);
                        break 'outer;
                    }
                }
            }
            n += 1;
        }
        if n > 0 {
            return Ok(n);
        }
        match first_err {
            Some(Errno::EAGAIN) | None => Err(TryOpError::TryAgain),
            Some(e) => Err(TryOpError::Other(e)),
        }
    }

    fn write(
        &self,
        cx: &WaitContext<'_, Platform>,
        buf: &[u8],
        onlcr: bool,
    ) -> Result<usize, Errno> {
        self.pollee
            .wait(
                cx,
                self.get_status().contains(OFlags::NONBLOCK),
                Events::OUT,
                || self.try_write_from(buf, onlcr),
            )
            .map_err(Errno::from)
    }

    fn maybe_reply_to_dsr(&self, buf: &[u8]) {
        let Some(reply_write) = &self.dsr_reply_write else {
            return;
        };
        if !buf
            .windows(DSR_QUERY.len())
            .any(|window| window == DSR_QUERY)
        {
            return;
        }
        for &out_byte in DSR_REPLY {
            if reply_write.try_write_one(out_byte).is_err() {
                return;
            }
        }
    }
}

impl<Platform: ShimPlatform> PtyHalf<Platform> {
    fn shutdown_channel(&self) {
        self.read.shutdown();
        self.write.shutdown();
    }
}

impl<Platform: ShimPlatform> Drop for PtyHalf<Platform> {
    fn drop(&mut self) {
        self.shutdown_channel();
    }
}

impl<Platform: ShimPlatform> IOPollable for PtyHalf<Platform> {
    fn register_observer(&self, observer: alloc::sync::Weak<dyn Observer<Events>>, filter: Events) {
        self.pollee.register_observer(observer, filter);
    }

    fn check_io_events(&self) -> Events {
        let mut events = Events::empty();
        if self.read.is_shutdown() || self.read.is_peer_shutdown() {
            events |= Events::HUP;
        }
        if !self.read.is_empty()
            || (self.echo_write.is_none() && self.pair.eof_pending.load(Ordering::Acquire) > 0)
        {
            events |= Events::IN;
        }
        if !self.write.is_full() {
            events |= Events::OUT;
        }
        events
    }
}

const SHARED_PTY_SLOT_EMPTY: u32 = 0;
const SHARED_PTY_SLOT_OCCUPIED: u32 = 1;

pub(crate) const SHARED_PTY_CAPACITY: usize = 8;

pub(crate) const SHARED_PTY_POLL_INTERVAL: Duration = Duration::from_millis(15);

struct SharedPtySlot<Platform: ShimPlatform> {
    state: AtomicU32,
    id: AtomicU32,
    termios: Mutex<Platform, Termios>,
    winsize: Mutex<Platform, Winsize>,
    fg_pgid: AtomicI32,
    locked: AtomicBool,
    packet_mode: AtomicBool,
    master_to_slave: PtyRing<Platform>,
    slave_to_master: PtyRing<Platform>,
    master_hosts: [AtomicU32; PTY_MASTER_HOLDER_SLOTS],
    master_counts: [AtomicU32; PTY_MASTER_HOLDER_SLOTS],
    slave_hosts: [AtomicU32; PTY_SLAVE_HOLDER_SLOTS],
    slave_counts: [AtomicU32; PTY_SLAVE_HOLDER_SLOTS],
    slave_ever_opened: AtomicBool,
    eof_pending: AtomicU32,
}

const PTY_SLAVE_HOLDER_SLOTS: usize = 16;

const PTY_MASTER_HOLDER_SLOTS: usize = 4;

impl<Platform: ShimPlatform> SharedPtySlot<Platform> {
    fn slave_opened(&self, host: u32) {
        self.slave_ever_opened.store(true, Ordering::Release);
        for (h, c) in self.slave_hosts.iter().zip(&self.slave_counts) {
            if h.load(Ordering::Acquire) == host && c.load(Ordering::Acquire) > 0 {
                c.fetch_add(1, Ordering::AcqRel);
                return;
            }
        }
        for (h, c) in self.slave_hosts.iter().zip(&self.slave_counts) {
            if c.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                h.store(host, Ordering::Release);
                return;
            }
        }
    }

    fn slave_closed(&self, host: u32) {
        for (h, c) in self.slave_hosts.iter().zip(&self.slave_counts) {
            if h.load(Ordering::Acquire) == host
                && c.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                    .is_ok()
            {
                return;
            }
        }
    }

    fn slaves_gone(&self, io: &PtyIo<'_, Platform>) -> bool {
        if !self.slave_ever_opened.load(Ordering::Acquire) {
            return false;
        }
        let mut any = false;
        for (h, c) in self.slave_hosts.iter().zip(&self.slave_counts) {
            if c.load(Ordering::Acquire) == 0 {
                continue;
            }
            if io.host_alive(h.load(Ordering::Acquire)) {
                any = true;
            } else {
                c.store(0, Ordering::Release);
            }
        }
        !any
    }

    fn master_held(&self, host: u32) {
        for (h, c) in self.master_hosts.iter().zip(&self.master_counts) {
            if h.load(Ordering::Acquire) == host && c.load(Ordering::Acquire) > 0 {
                c.fetch_add(1, Ordering::AcqRel);
                return;
            }
        }
        for (h, c) in self.master_hosts.iter().zip(&self.master_counts) {
            if c.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                h.store(host, Ordering::Release);
                return;
            }
        }
    }

    fn master_released(&self, host: u32) {
        for (h, c) in self.master_hosts.iter().zip(&self.master_counts) {
            if h.load(Ordering::Acquire) == host
                && c.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                    .is_ok()
            {
                return;
            }
        }
    }

    fn master_gone(&self, io: &PtyIo<'_, Platform>) -> bool {
        let mut any = false;
        for (h, c) in self.master_hosts.iter().zip(&self.master_counts) {
            if c.load(Ordering::Acquire) == 0 {
                continue;
            }
            if io.host_alive(h.load(Ordering::Acquire)) {
                any = true;
            } else {
                c.store(0, Ordering::Release);
            }
        }
        !any
    }

    fn new_empty() -> Self {
        Self {
            state: AtomicU32::new(SHARED_PTY_SLOT_EMPTY),
            id: AtomicU32::new(0),
            termios: Mutex::new(Termios::default()),
            winsize: Mutex::new(Winsize::default()),
            fg_pgid: AtomicI32::new(0),
            locked: AtomicBool::new(true),
            packet_mode: AtomicBool::new(false),
            master_to_slave: crate::syscalls::unix::SharedByteRing::new_empty(),
            slave_to_master: crate::syscalls::unix::SharedByteRing::new_empty(),
            master_hosts: core::array::from_fn(|_| AtomicU32::new(0)),
            master_counts: core::array::from_fn(|_| AtomicU32::new(0)),
            slave_hosts: core::array::from_fn(|_| AtomicU32::new(0)),
            slave_counts: core::array::from_fn(|_| AtomicU32::new(0)),
            slave_ever_opened: AtomicBool::new(false),
            eof_pending: AtomicU32::new(0),
        }
    }
}

pub(crate) struct PtyIo<'a, Platform: ShimPlatform> {
    pub(crate) table: &'a SharedPtyTable<Platform>,
    pub(crate) platform: &'a Platform,
}

impl<Platform: ShimPlatform> PtyIo<'_, Platform> {
    fn me(&self) -> u32 {
        self.platform.current_host_pid()
    }

    fn host_alive(&self, host: u32) -> bool {
        host == self.me() || self.platform.is_process_alive(host)
    }
}

pub(crate) struct SharedPtyTable<Platform: ShimPlatform> {
    slots: [SharedPtySlot<Platform>; SHARED_PTY_CAPACITY],
}

impl<Platform: ShimPlatform> SharedPtyTable<Platform> {
    pub(crate) fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| SharedPtySlot::new_empty()),
        }
    }

    fn find(&self, id: u32) -> Option<&SharedPtySlot<Platform>> {
        self.slots.iter().find(|s| {
            s.state.load(Ordering::Acquire) == SHARED_PTY_SLOT_OCCUPIED
                && s.id.load(Ordering::Relaxed) == id
        })
    }

    pub(crate) fn publish(&self, id: u32, locked: bool, io: &PtyIo<'_, Platform>) -> bool {
        if self.try_publish(id, locked, io.me()) {
            return true;
        }
        for slot in &self.slots {
            if slot.state.load(Ordering::Acquire) == SHARED_PTY_SLOT_OCCUPIED
                && slot.master_gone(io)
            {
                slot.state.store(SHARED_PTY_SLOT_EMPTY, Ordering::Release);
            }
        }
        self.try_publish(id, locked, io.me())
    }

    fn try_publish(&self, id: u32, locked: bool, master_host: u32) -> bool {
        for slot in &self.slots {
            if slot
                .state
                .compare_exchange(
                    SHARED_PTY_SLOT_EMPTY,
                    SHARED_PTY_SLOT_OCCUPIED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                slot.id.store(id, Ordering::Relaxed);
                *slot.termios.lock() = super::pty_ldisc::default_termios();
                slot.eof_pending.store(0, Ordering::Release);
                *slot.winsize.lock() = Winsize::default();
                slot.fg_pgid.store(0, Ordering::Relaxed);
                slot.locked.store(locked, Ordering::Relaxed);
                slot.packet_mode.store(false, Ordering::Relaxed);
                slot.master_to_slave.reset();
                slot.slave_to_master.reset();
                for c in &slot.master_counts {
                    c.store(0, Ordering::Release);
                }
                slot.master_hosts[0].store(master_host, Ordering::Release);
                slot.master_counts[0].store(1, Ordering::Release);
                for c in &slot.slave_counts {
                    c.store(0, Ordering::Release);
                }
                slot.slave_ever_opened.store(false, Ordering::Release);
                return true;
            }
        }
        false
    }

    pub(crate) fn slave_opened(&self, id: u32, io: &PtyIo<'_, Platform>) {
        if let Some(slot) = self.find(id) {
            slot.slave_opened(io.me());
        }
    }

    pub(crate) fn slave_closed(&self, id: u32, io: &PtyIo<'_, Platform>) {
        if let Some(slot) = self.find(id) {
            slot.slave_closed(io.me());
        }
    }

    pub(crate) fn exists(&self, id: u32) -> bool {
        self.find(id).is_some()
    }

    pub(crate) fn live_ids(&self) -> alloc::vec::Vec<u32> {
        self.slots
            .iter()
            .filter(|s| s.state.load(Ordering::Acquire) == SHARED_PTY_SLOT_OCCUPIED)
            .map(|s| s.id.load(Ordering::Relaxed))
            .collect()
    }

    pub(crate) fn master_acquire(&self, id: u32, io: &PtyIo<'_, Platform>) -> bool {
        match self.find(id) {
            Some(slot) => {
                slot.master_held(io.me());
                true
            }
            None => false,
        }
    }

    pub(crate) fn master_closed(&self, id: u32, io: &PtyIo<'_, Platform>) {
        if let Some(slot) = self.find(id) {
            slot.master_released(io.me());
            if slot.master_gone(io) {
                slot.master_to_slave.shutdown();
                slot.slave_to_master.shutdown();
                slot.state.store(SHARED_PTY_SLOT_EMPTY, Ordering::Release);
            }
        }
    }

    pub(crate) fn get_termios(&self, id: u32) -> Termios {
        self.find(id)
            .map(|s| s.termios.lock().clone())
            .unwrap_or_default()
    }

    pub(crate) fn set_termios(&self, id: u32, v: Termios) {
        if let Some(s) = self.find(id) {
            *s.termios.lock() = v;
        }
    }

    pub(crate) fn get_winsize(&self, id: u32) -> Winsize {
        self.find(id)
            .map(|s| s.winsize.lock().clone())
            .unwrap_or_default()
    }

    pub(crate) fn set_winsize(&self, id: u32, v: Winsize) {
        if let Some(s) = self.find(id) {
            *s.winsize.lock() = v;
        }
    }

    pub(crate) fn get_fg_pgid(&self, id: u32) -> i32 {
        self.find(id)
            .map_or(0, |s| s.fg_pgid.load(Ordering::Relaxed))
    }

    pub(crate) fn set_fg_pgid(&self, id: u32, v: i32) {
        if let Some(s) = self.find(id) {
            s.fg_pgid.store(v, Ordering::Relaxed);
        }
    }

    pub(crate) fn is_locked(&self, id: u32) -> bool {
        self.find(id)
            .is_some_and(|s| s.locked.load(Ordering::Acquire))
    }

    pub(crate) fn set_locked(&self, id: u32, v: bool) {
        if let Some(s) = self.find(id) {
            s.locked.store(v, Ordering::Release);
        }
    }

    pub(crate) fn packet_mode(&self, id: u32) -> bool {
        self.find(id)
            .is_some_and(|s| s.packet_mode.load(Ordering::Relaxed))
    }

    pub(crate) fn set_packet_mode(&self, id: u32, v: bool) {
        if let Some(s) = self.find(id) {
            s.packet_mode.store(v, Ordering::Relaxed);
        }
    }

    pub(crate) fn try_read_side(
        &self,
        id: u32,
        for_master: bool,
        buf: &mut [u8],
        io: &PtyIo<'_, Platform>,
    ) -> Result<usize, Errno> {
        let Some(slot) = self.find(id) else {
            return if for_master { Err(Errno::EIO) } else { Ok(0) };
        };
        let ring = if for_master {
            &slot.slave_to_master
        } else {
            &slot.master_to_slave
        };
        let n = ring.try_read(buf);
        if n > 0 {
            Ok(n)
        } else if !for_master
            && slot
                .eof_pending
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| v.checked_sub(1))
                .is_ok()
        {
            Ok(0)
        } else if for_master && slot.slaves_gone(io) {
            Err(Errno::EIO)
        } else if !for_master && slot.master_gone(io) {
            Ok(0)
        } else {
            Err(Errno::EAGAIN)
        }
    }

    pub(crate) fn events(&self, id: u32, for_master: bool, io: &PtyIo<'_, Platform>) -> Events {
        let Some(slot) = self.find(id) else {
            return Events::IN | Events::HUP;
        };
        let (incoming, outgoing) = if for_master {
            (&slot.slave_to_master, &slot.master_to_slave)
        } else {
            (&slot.master_to_slave, &slot.slave_to_master)
        };
        let mut events = Events::empty();
        if !incoming.is_empty() || (!for_master && slot.eof_pending.load(Ordering::Acquire) > 0) {
            events |= Events::IN;
        }
        let peer_gone = if for_master {
            slot.slaves_gone(io)
        } else {
            slot.master_gone(io)
        };
        if peer_gone {
            events |= Events::IN | Events::HUP;
        }
        if !outgoing.is_full() {
            events |= Events::OUT;
        }
        events
    }

    pub(crate) fn try_write_side(
        &self,
        id: u32,
        for_master: bool,
        buf: &[u8],
        onlcr: bool,
        io: &PtyIo<'_, Platform>,
    ) -> Result<usize, Errno> {
        let slot = self.find(id).ok_or(Errno::EIO)?;
        if !for_master && slot.master_gone(io) {
            return Err(Errno::EIO);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let ring = if for_master {
            &slot.master_to_slave
        } else {
            &slot.slave_to_master
        };
        if ring.is_shutdown() {
            return Err(Errno::EPIPE);
        }
        let n = write_translated(ring, buf, onlcr);
        if n > 0 { Ok(n) } else { Err(Errno::EAGAIN) }
    }

    fn inject(&self, id: u32, to_master: bool, bytes: &[u8], onlcr: bool) {
        if let Some(slot) = self.find(id) {
            let ring = if to_master {
                &slot.slave_to_master
            } else {
                &slot.master_to_slave
            };
            let _ = write_translated(ring, bytes, onlcr);
        }
    }

    fn master_input_full(&self, id: u32) -> bool {
        self.find(id).is_some_and(|s| s.master_to_slave.is_full())
    }

    fn push_eof(&self, id: u32) {
        if let Some(slot) = self.find(id) {
            slot.eof_pending.fetch_add(1, Ordering::AcqRel);
        }
    }
}

fn write_translated<Platform: ShimPlatform>(
    ring: &PtyRing<Platform>,
    buf: &[u8],
    onlcr: bool,
) -> usize {
    if !onlcr {
        return ring.try_write(buf);
    }
    let mut done = 0;
    while done < buf.len() {
        let rest = &buf[done..];
        let run = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
        if run > 0 {
            let n = ring.try_write(&rest[..run]);
            done += n;
            if n < run {
                break;
            }
            continue;
        }
        if !ring.try_write_all(b"\r\n") {
            break;
        }
        done += 1;
    }
    done
}

pub(crate) enum PtyStateRef<'a, Platform: ShimPlatform> {
    Local(&'a Arc<PtyPair<Platform>>),
    Shared(u32, &'a SharedPtyTable<Platform>),
}

impl<Platform: ShimPlatform> PtyStateRef<'_, Platform> {
    pub(crate) fn id(&self) -> u32 {
        match self {
            Self::Local(p) => p.id,
            Self::Shared(id, _) => *id,
        }
    }

    pub(crate) fn get_termios(&self) -> Termios {
        match self {
            Self::Local(p) => p.get_termios(),
            Self::Shared(id, t) => t.get_termios(*id),
        }
    }

    pub(crate) fn set_termios(&self, v: Termios) {
        match self {
            Self::Local(p) => p.set_termios(v),
            Self::Shared(id, t) => t.set_termios(*id, v),
        }
    }

    pub(crate) fn get_winsize(&self) -> Winsize {
        match self {
            Self::Local(p) => p.get_winsize(),
            Self::Shared(id, t) => t.get_winsize(*id),
        }
    }

    pub(crate) fn set_winsize(&self, v: Winsize) {
        match self {
            Self::Local(p) => p.set_winsize(v),
            Self::Shared(id, t) => t.set_winsize(*id, v),
        }
    }

    pub(crate) fn get_fg_pgid(&self) -> i32 {
        match self {
            Self::Local(p) => p.get_fg_pgid(),
            Self::Shared(id, t) => t.get_fg_pgid(*id),
        }
    }

    pub(crate) fn set_fg_pgid(&self, v: i32) {
        match self {
            Self::Local(p) => p.set_fg_pgid(v),
            Self::Shared(id, t) => t.set_fg_pgid(*id, v),
        }
    }

    pub(crate) fn is_locked(&self) -> bool {
        match self {
            Self::Local(p) => p.is_locked(),
            Self::Shared(id, t) => t.is_locked(*id),
        }
    }

    pub(crate) fn set_locked(&self, v: bool) {
        match self {
            Self::Local(p) => p.set_locked(v),
            Self::Shared(id, t) => t.set_locked(*id, v),
        }
    }

    pub(crate) fn set_packet_mode(&self, v: bool) {
        match self {
            Self::Local(p) => p.set_packet_mode(v),
            Self::Shared(id, t) => t.set_packet_mode(*id, v),
        }
    }
}

pub(crate) fn poll_shared<Platform: ShimPlatform, R>(
    cx: &WaitContext<'_, Platform>,
    nonblock: bool,
    mut try_op: impl FnMut() -> Result<R, Errno>,
) -> Result<R, Errno> {
    let has_real_deadline = cx.deadline().is_some();
    loop {
        match try_op() {
            Ok(v) => return Ok(v),
            Err(Errno::EAGAIN) if nonblock => return Err(Errno::EAGAIN),
            Err(Errno::EAGAIN) => {}
            Err(e) => return Err(e),
        }
        let remaining = cx.remaining_timeout();
        if has_real_deadline && remaining.is_none() {
            return Err(Errno::EAGAIN);
        }
        let this_iter = remaining.map_or(SHARED_PTY_POLL_INTERVAL, |d| {
            d.min(SHARED_PTY_POLL_INTERVAL)
        });
        match cx.with_timeout(this_iter).sleep() {
            line::event::wait::WaitError::Interrupted => return Err(Errno::EINTR),
            line::event::wait::WaitError::TimedOut => {}
        }
    }
}

pub(crate) struct PtySharedHalf<Platform: ShimPlatform> {
    id: u32,
    is_master: bool,
    status: AtomicU32,
    ldisc: Mutex<Platform, super::pty_ldisc::LineDiscipline>,
    _platform: core::marker::PhantomData<fn() -> Platform>,
}

impl<Platform: ShimPlatform> PtySharedHalf<Platform> {
    fn new(id: u32, is_master: bool) -> Self {
        Self {
            id,
            is_master,
            status: AtomicU32::new((OFlags::RDWR).bits()),
            ldisc: Mutex::new(super::pty_ldisc::LineDiscipline::new()),
            _platform: core::marker::PhantomData,
        }
    }

    super::common_functions_for_file_status!();

    fn write_ldisc(
        &self,
        cx: &WaitContext<'_, Platform>,
        buf: &[u8],
        io: &PtyIo<'_, Platform>,
        termios: &Termios,
        signals: &mut alloc::vec::Vec<i32>,
    ) -> Result<usize, Errno> {
        use super::pty_ldisc::Action;
        if buf.is_empty() {
            return Ok(0);
        }
        let nonblock = self.get_status().contains(OFlags::NONBLOCK);
        poll_shared(cx, nonblock, || {
            if !io.table.exists(self.id) {
                return Err(Errno::EIO);
            }
            let mut n = 0;
            while n < buf.len() {
                if io.table.master_input_full(self.id) {
                    break;
                }
                let actions = self.ldisc.lock().input(buf[n], termios);
                for action in actions {
                    match action {
                        Action::Deliver(bytes) => {
                            let _ = io.table.try_write_side(self.id, true, &bytes, false, io);
                        }
                        Action::Echo(bytes) => io.table.inject(self.id, true, &bytes, false),
                        Action::Signal(sig) => signals.push(sig),
                        Action::Eof => io.table.push_eof(self.id),
                    }
                }
                n += 1;
            }
            if n == 0 { Err(Errno::EAGAIN) } else { Ok(n) }
        })
    }

    fn read(
        &self,
        cx: &WaitContext<'_, Platform>,
        buf: &mut [u8],
        io: &PtyIo<'_, Platform>,
    ) -> Result<usize, Errno> {
        let nonblock = self.get_status().contains(OFlags::NONBLOCK);
        poll_shared(cx, nonblock, || {
            io.table.try_read_side(self.id, self.is_master, buf, io)
        })
    }

    fn write_slave(
        &self,
        cx: &WaitContext<'_, Platform>,
        buf: &[u8],
        io: &PtyIo<'_, Platform>,
        termios: &Termios,
    ) -> Result<usize, Errno> {
        let onlcr = line_common_linux::OFlagBits::from_bits_retain(termios.c_oflag)
            .contains(line_common_linux::OFlagBits::OPOST | line_common_linux::OFlagBits::ONLCR);
        let nonblock = self.get_status().contains(OFlags::NONBLOCK);
        let n = poll_shared(cx, nonblock, || {
            io.table
                .try_write_side(self.id, self.is_master, buf, onlcr, io)
        })?;
        if buf[..n].windows(DSR_QUERY.len()).any(|w| w == DSR_QUERY) {
            io.table.inject(self.id, false, DSR_REPLY, false);
        }
        Ok(n)
    }

    fn events(&self, io: &PtyIo<'_, Platform>) -> Events {
        io.table.events(self.id, self.is_master, io)
    }
}

const DSR_QUERY: &[u8] = b"\x1b[6n";
const DSR_REPLY: &[u8] = b"\x1b[1;1R";

pub(crate) enum PtyEnd<Platform: ShimPlatform> {
    Master(PtyHalf<Platform>),
    Slave(PtyHalf<Platform>),
    SharedMaster(PtySharedHalf<Platform>),
    SharedSlave(PtySharedHalf<Platform>),
}

impl<Platform: ShimPlatform> PtyEnd<Platform> {
    fn half(&self) -> &PtyHalf<Platform> {
        match self {
            PtyEnd::Master(h) | PtyEnd::Slave(h) => h,
            PtyEnd::SharedMaster(_) | PtyEnd::SharedSlave(_) => unreachable!(
                "half() is only reached via hangup_slave, which resolves entries through the \
                 local pty_registry -- that registry never contains a Shared* variant"
            ),
        }
    }

    pub(crate) fn pty_state<'a>(
        &'a self,
        shared: &'a SharedPtyTable<Platform>,
    ) -> PtyStateRef<'a, Platform> {
        match self {
            PtyEnd::Master(h) | PtyEnd::Slave(h) => PtyStateRef::Local(&h.pair),
            PtyEnd::SharedMaster(h) | PtyEnd::SharedSlave(h) => PtyStateRef::Shared(h.id, shared),
        }
    }

    pub(crate) fn local_pair(&self) -> Option<&Arc<PtyPair<Platform>>> {
        match self {
            PtyEnd::Master(h) | PtyEnd::Slave(h) => Some(&h.pair),
            PtyEnd::SharedMaster(_) | PtyEnd::SharedSlave(_) => None,
        }
    }

    pub(crate) fn local_id(&self) -> Option<u32> {
        self.local_pair().map(|p| p.id)
    }

    pub(crate) fn is_master(&self) -> bool {
        matches!(self, PtyEnd::Master(_) | PtyEnd::SharedMaster(_))
    }

    pub(crate) fn is_slave(&self) -> bool {
        matches!(self, PtyEnd::Slave(_) | PtyEnd::SharedSlave(_))
    }

    pub(crate) fn get_status(&self) -> OFlags {
        match self {
            PtyEnd::Master(h) | PtyEnd::Slave(h) => h.get_status(),
            PtyEnd::SharedMaster(h) | PtyEnd::SharedSlave(h) => h.get_status(),
        }
    }

    pub(crate) fn set_status(&self, flag: OFlags, on: bool) {
        match self {
            PtyEnd::Master(h) | PtyEnd::Slave(h) => h.set_status(flag, on),
            PtyEnd::SharedMaster(h) | PtyEnd::SharedSlave(h) => h.set_status(flag, on),
        }
    }

    pub(crate) fn read(
        &self,
        cx: &WaitContext<'_, Platform>,
        buf: &mut [u8],
        io: &PtyIo<'_, Platform>,
    ) -> Result<usize, Errno> {
        let packet_mode = match self {
            PtyEnd::Master(h) => h.pair.packet_mode(),
            PtyEnd::SharedMaster(h) => io.table.packet_mode(h.id),
            PtyEnd::Slave(_) | PtyEnd::SharedSlave(_) => false,
        };
        if packet_mode && buf.len() >= 2 {
            let n = self.read_data(cx, &mut buf[1..], io)?;
            buf[0] = 0;
            return Ok(n + 1);
        }
        self.read_data(cx, buf, io)
    }

    fn read_data(
        &self,
        cx: &WaitContext<'_, Platform>,
        buf: &mut [u8],
        io: &PtyIo<'_, Platform>,
    ) -> Result<usize, Errno> {
        match self {
            PtyEnd::Master(h) | PtyEnd::Slave(h) => h.read(cx, buf),
            PtyEnd::SharedMaster(h) | PtyEnd::SharedSlave(h) => h.read(cx, buf, io),
        }
    }

    pub(crate) fn pty_id(&self) -> u32 {
        match self {
            PtyEnd::Master(h) | PtyEnd::Slave(h) => h.pair.id,
            PtyEnd::SharedMaster(h) | PtyEnd::SharedSlave(h) => h.id,
        }
    }

    pub(crate) fn shared_id(&self) -> Option<u32> {
        match self {
            PtyEnd::SharedMaster(h) | PtyEnd::SharedSlave(h) => Some(h.id),
            PtyEnd::Master(_) | PtyEnd::Slave(_) => None,
        }
    }

    pub(crate) fn poll_events(
        &self,
        io: &PtyIo<'_, Platform>,
        observer: Option<alloc::sync::Weak<dyn Observer<Events>>>,
        mask: Events,
    ) -> Events {
        match self {
            PtyEnd::Master(h) | PtyEnd::Slave(h) => {
                if let Some(observer) = observer {
                    h.register_observer(observer, mask);
                }
                h.check_io_events()
            }
            PtyEnd::SharedMaster(h) | PtyEnd::SharedSlave(h) => h.events(io),
        }
    }

    pub(crate) fn needs_repoll(&self) -> bool {
        matches!(self, PtyEnd::SharedMaster(_) | PtyEnd::SharedSlave(_))
    }

    pub(crate) fn write(
        &self,
        cx: &WaitContext<'_, Platform>,
        buf: &[u8],
        io: &PtyIo<'_, Platform>,
        signal_group: &dyn Fn(i32, line_common_linux::signal::Signal) -> bool,
    ) -> Result<usize, Errno> {
        use line_common_linux::signal::Signal;
        let state = self.pty_state(io.table);
        let termios = state.get_termios();
        if !self.is_master() {
            return self.write_slave(cx, buf, io, &termios);
        }
        let mut signals = alloc::vec::Vec::new();
        let n = match self {
            PtyEnd::Master(h) => h.write_ldisc(cx, buf, &termios, &mut signals),
            PtyEnd::SharedMaster(h) => h.write_ldisc(cx, buf, io, &termios, &mut signals),
            PtyEnd::Slave(_) | PtyEnd::SharedSlave(_) => unreachable!(),
        };
        if !signals.is_empty() {
            let fg_pgid = state.get_fg_pgid();
            line_util_log::debug!(
                pty:% = state.id(), fg_pgid:% = fg_pgid, count:% = signals.len();
                "pty master write: ISIG character signals the foreground process group"
            );
            if fg_pgid > 0 {
                for sig in signals {
                    let signal = match sig {
                        super::pty_ldisc::SIGINT => Signal::SIGINT,
                        super::pty_ldisc::SIGQUIT => Signal::SIGQUIT,
                        _ => Signal::SIGTSTP,
                    };
                    let _ = signal_group(fg_pgid, signal);
                }
            }
        }
        n
    }

    fn write_slave(
        &self,
        cx: &WaitContext<'_, Platform>,
        buf: &[u8],
        io: &PtyIo<'_, Platform>,
        termios: &Termios,
    ) -> Result<usize, Errno> {
        let h = match self {
            PtyEnd::SharedSlave(h) | PtyEnd::SharedMaster(h) => {
                return h.write_slave(cx, buf, io, termios);
            }
            PtyEnd::Master(h) | PtyEnd::Slave(h) => h,
        };
        let onlcr = line_common_linux::OFlagBits::from_bits_retain(termios.c_oflag)
            .contains(line_common_linux::OFlagBits::OPOST | line_common_linux::OFlagBits::ONLCR);
        let n = h.write(cx, buf, onlcr)?;
        h.maybe_reply_to_dsr(&buf[..n]);
        Ok(n)
    }
}

fn session_daemon_termios() -> Termios {
    Termios {
        c_iflag: 0,
        c_lflag: line_common_linux::LFlagBits::ISIG.bits(),
        ..super::pty_ldisc::default_termios()
    }
}

pub(crate) fn new_pty_pair<Platform: ShimPlatform>(
    line: &line::Line<Platform>,
    id: u32,
) -> (PtyFd<Platform>, PtyFd<Platform>) {
    let pair = Arc::new(PtyPair {
        id,
        termios: Mutex::new(super::pty_ldisc::default_termios()),
        winsize: Mutex::new(Winsize::default()),
        fg_pgid: AtomicI32::new(0),
        locked: AtomicBool::new(true),
        packet_mode: AtomicBool::new(false),
        eof_pending: AtomicU32::new(0),
    });
    let master_pollee = Arc::new(Pollee::new());
    let slave_pollee = Arc::new(Pollee::new());
    let (m2s_write, m2s_read) =
        Channel::new(PTY_BUF_SIZE, master_pollee.clone(), slave_pollee.clone()).split();
    let (s2m_write, s2m_read) =
        Channel::new(PTY_BUF_SIZE, slave_pollee.clone(), master_pollee.clone()).split();

    let master = PtyEnd::Master(PtyHalf {
        read: s2m_read,
        write: m2s_write.clone(),
        pollee: master_pollee,
        status: AtomicU32::new((OFlags::RDWR).bits()),
        pair: pair.clone(),
        echo_write: Some(s2m_write.clone()),
        dsr_reply_write: None,
        ldisc: Mutex::new(super::pty_ldisc::LineDiscipline::new()),
        peer_pollee: Some(slave_pollee.clone()),
    });
    let slave = PtyEnd::Slave(PtyHalf {
        read: m2s_read,
        write: s2m_write,
        pollee: slave_pollee,
        status: AtomicU32::new((OFlags::RDWR).bits()),
        pair,
        echo_write: None,
        dsr_reply_write: Some(m2s_write),
        ldisc: Mutex::new(super::pty_ldisc::LineDiscipline::new()),
        peer_pollee: None,
    });

    let mut dt = line.descriptor_table_mut();
    let master = dt.insert(master);
    let slave = dt.insert(slave);
    (master, slave)
}

impl<Platform: ShimPlatform, FS: crate::ShimFS> crate::GlobalStateHandle<Platform, FS> {
    pub(crate) fn ptmx_open(&self) -> (PtyFd<Platform>, u32) {
        let id = self.next_pty_id.fetch_add(1, Ordering::Relaxed);
        self.pts_registry.write().insert(id);
        if self.shared_pty.publish(id, true, &self.pty_io()) {
            let master = PtyEnd::SharedMaster(PtySharedHalf::new(id, true));
            return (self.line.descriptor_table_mut().insert(master), id);
        }
        let (master, slave) = new_pty_pair(&self.line, id);
        self.pty_registry.write().insert(id, slave);
        (master, id)
    }

    pub(crate) fn pty_io(&self) -> PtyIo<'_, Platform> {
        PtyIo {
            table: &self.shared_pty,
            platform: self.platform,
        }
    }

    fn open_shared_slave(&self, id: u32) -> Result<PtyFd<Platform>, Errno> {
        if self.shared_pty.is_locked(id) {
            return Err(Errno::EIO);
        }
        self.shared_pty.slave_opened(id, &self.pty_io());
        let end = PtyEnd::SharedSlave(PtySharedHalf::new(id, false));
        Ok(self.line.descriptor_table_mut().insert(end))
    }

    pub(crate) fn pty_description_closed(&self, end: &PtyEnd<Platform>) {
        match (end.is_master(), end.shared_id(), end.local_id()) {
            (true, Some(id), _) | (true, None, Some(id)) => self.ptmx_closed(id),
            (false, Some(id), _) => self.shared_pty.slave_closed(id, &self.pty_io()),
            _ => {}
        }
    }

    pub(crate) fn pty_exists(&self, id: u32) -> bool {
        self.pty_registry.read().contains_key(&id) || self.shared_pty.exists(id)
    }

    pub(crate) fn live_pty_ids(&self) -> alloc::vec::Vec<u32> {
        let mut ids: alloc::vec::Vec<u32> = self.pty_registry.read().keys().copied().collect();
        for shared_id in self.shared_pty.live_ids() {
            if !ids.contains(&shared_id) {
                ids.push(shared_id);
            }
        }
        ids
    }

    pub(crate) fn sync_pts_registry(&self) {
        let ids = self.live_pty_ids();
        let mut registry = self.pts_registry.write();
        registry.clear();
        for id in ids {
            registry.insert(id);
        }
    }

    pub(crate) fn pts_open(&self, id: u32) -> Result<PtyFd<Platform>, Errno> {
        {
            let registry = self.pty_registry.read();
            if let Some(slave) = registry.get(&id) {
                let locked = self
                    .line
                    .descriptor_table()
                    .entry_handle(slave)
                    .ok_or(Errno::ENXIO)?
                    .with_entry(|end: &PtyEnd<Platform>| {
                        end.pty_state(&self.shared_pty).is_locked()
                    });
                if locked {
                    return Err(Errno::EIO);
                }
                return self
                    .line
                    .descriptor_table_mut()
                    .duplicate(slave)
                    .ok_or(Errno::ENXIO);
            }
        }
        if self.shared_pty.exists(id) {
            return self.open_shared_slave(id);
        }
        Err(Errno::ENXIO)
    }

    pub(crate) fn ptmx_closed(&self, id: u32) {
        if let Some(slave) = self.pty_registry.write().remove(&id) {
            drop(self.line.descriptor_table_mut().remove(&slave));
        }
        self.pts_registry.write().remove(&id);
        self.shared_pty.master_closed(id, &self.pty_io());
    }

    pub(crate) fn pty_master_attach(&self, id: u32) -> Option<PtyFd<Platform>> {
        if !self.shared_pty.master_acquire(id, &self.pty_io()) {
            return None;
        }
        Some(
            self.line
                .descriptor_table_mut()
                .insert(PtyEnd::SharedMaster(PtySharedHalf::new(id, true))),
        )
    }

    pub(crate) fn hangup_slave(&self, pair: &Arc<PtyPair<Platform>>) {
        let registry = self.pty_registry.read();
        if let Some(slave) = registry.get(&pair.id)
            && let Some(h) = self.line.descriptor_table().entry_handle(slave)
        {
            h.with_entry(|end: &PtyEnd<Platform>| end.half().shutdown_channel());
        }
    }
}

impl<Platform: ShimPlatform, FS: crate::ShimFS> Task<Platform, FS> {
    pub(crate) fn attach_pty_stdio(
        &self,
        global: &GlobalStateHandle<Platform, FS>,
    ) -> Result<u32, Errno> {
        let id = global.next_pty_id.fetch_add(1, Ordering::Relaxed);
        let winsize = line_common_linux::Winsize {
            row: 24,
            col: 80,
            xpixel: 0,
            ypixel: 0,
        };
        global.pts_registry.write().insert(id);
        if global.shared_pty.publish(id, false, &global.pty_io()) {
            global.shared_pty.set_winsize(id, winsize);
            global.shared_pty.set_termios(id, session_daemon_termios());
            let master = global
                .line
                .descriptor_table_mut()
                .insert(PtyEnd::SharedMaster(PtySharedHalf::new(id, true)));
            global.daemon_pty_masters.write().insert(id, master);
            let slave = global.pts_open(id)?;
            let scratch_fd = {
                let files = self.files.borrow();
                files
                    .raw_descriptor_store
                    .write()
                    .fd_into_raw_integer(slave)
            };
            return self.install_pty_stdio(scratch_fd, id);
        }
        let (master, slave) = new_pty_pair(&global.line, id);

        global
            .line
            .descriptor_table()
            .entry_handle(&master)
            .expect("just-inserted master fd must still be present")
            .with_entry(|end: &PtyEnd<Platform>| {
                let state = end.pty_state(&global.shared_pty);
                state.set_locked(false);
                state.set_winsize(winsize);
                state.set_termios(session_daemon_termios());
            });

        global.daemon_pty_masters.write().insert(id, master);
        global.pty_registry.write().insert(id, slave);

        let scratch_fd = {
            let dup = global
                .line
                .descriptor_table_mut()
                .duplicate(
                    global
                        .pty_registry
                        .read()
                        .get(&id)
                        .expect("just-inserted slave must still be present"),
                )
                .expect("just-inserted slave must still be duplicable");
            let files = self.files.borrow();
            files.raw_descriptor_store.write().fd_into_raw_integer(dup)
        };
        self.install_pty_stdio(scratch_fd, id)
    }

    fn install_pty_stdio(&self, scratch_fd: usize, id: u32) -> Result<u32, Errno> {
        let scratch_fd = i32::try_from(scratch_fd).map_err(|_| Errno::EMFILE)?;
        self.sys_dup(scratch_fd, Some(0), None)?;
        self.sys_dup(scratch_fd, Some(1), None)?;
        self.sys_dup(scratch_fd, Some(2), None)?;
        self.do_close(usize::try_from(scratch_fd).unwrap())?;

        self.sys_setsid()?;
        self.sys_ioctl(0, line_common_linux::IoctlArg::TIOCSCTTY(0))?;

        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use line::fs::{Mode, OFlags};
    use line_common_linux::{IoctlArg, Winsize, errno::Errno};

    use crate::{UserPtr, UserPtrMut};

    fn open_unlocked_pty_pair(
        task: &crate::Task<
            crate::syscalls::tests::TestPlatform,
            crate::DefaultFS<crate::syscalls::tests::TestPlatform>,
        >,
    ) -> (i32, i32) {
        let master = task
            .sys_open("/dev/ptmx", OFlags::RDWR, Mode::empty())
            .expect("open /dev/ptmx failed")
            .cast_signed();

        let mut unlock: i32 = 0;
        let unlock_ptr = UserPtr::from_usize((&raw mut unlock).expose_provenance());
        task.sys_ioctl(master, IoctlArg::TIOCSPTLCK(unlock_ptr))
            .expect("TIOCSPTLCK failed");

        let mut id: u32 = u32::MAX;
        let id_ptr = UserPtrMut::from_usize((&raw mut id).expose_provenance());
        task.sys_ioctl(master, IoctlArg::TIOCGPTN(id_ptr))
            .expect("TIOCGPTN failed");
        assert_ne!(id, u32::MAX, "TIOCGPTN must write a real pty id");

        let pts_path = alloc::format!("/dev/pts/{id}");
        let slave = task
            .sys_open(&pts_path, OFlags::RDWR, Mode::empty())
            .expect("open /dev/pts/<id> failed after unlocking")
            .cast_signed();

        (master, slave)
    }

    #[test]
    fn pts_open_fails_eio_until_master_unlocks_it() {
        let task = crate::syscalls::tests::init_platform(None);

        let master = task
            .sys_open("/dev/ptmx", OFlags::RDWR, Mode::empty())
            .unwrap()
            .cast_signed();

        let mut id: u32 = u32::MAX;
        let id_ptr = UserPtrMut::from_usize((&raw mut id).expose_provenance());
        task.sys_ioctl(master, IoctlArg::TIOCGPTN(id_ptr)).unwrap();

        let pts_path = alloc::format!("/dev/pts/{id}");
        assert_eq!(
            task.sys_open(&pts_path, OFlags::RDWR, Mode::empty())
                .unwrap_err(),
            Errno::EIO,
            "a freshly allocated pty's slave must stay locked until TIOCSPTLCK(0)"
        );

        assert_eq!(
            task.sys_open("/dev/pts/999999", OFlags::RDWR, Mode::empty())
                .unwrap_err(),
            Errno::ENXIO
        );

        let mut unlock: i32 = 0;
        let unlock_ptr = UserPtr::from_usize((&raw mut unlock).expose_provenance());
        task.sys_ioctl(master, IoctlArg::TIOCSPTLCK(unlock_ptr))
            .unwrap();
        assert!(
            task.sys_open(&pts_path, OFlags::RDWR, Mode::empty())
                .is_ok(),
            "TIOCSPTLCK(0) must unlock the slave for opening"
        );
    }

    #[test]
    fn slave_writes_get_onlcr_translated_by_default() {
        let task = crate::syscalls::tests::init_platform(None);
        let (master, slave) = open_unlocked_pty_pair(&task);

        let n = task
            .sys_write(slave, b"line1\nline2\n", None)
            .expect("write to slave failed");
        assert_eq!(
            n,
            b"line1\nline2\n".len(),
            "return value counts original bytes, not translated ones"
        );

        let mut buf = [0u8; 64];
        let n = task
            .sys_read(master, &mut buf, None)
            .expect("read from master failed");
        assert_eq!(&buf[..n], b"line1\r\nline2\r\n");
    }

    #[test]
    fn master_writes_are_not_onlcr_translated() {
        let task = crate::syscalls::tests::init_platform(None);
        let (master, slave) = open_unlocked_pty_pair(&task);

        task.sys_write(master, b"typed\n", None)
            .expect("write to master failed");
        let mut buf = [0u8; 64];
        let n = task
            .sys_read(slave, &mut buf, None)
            .expect("read from slave failed");
        assert_eq!(&buf[..n], b"typed\n");
    }

    #[test]
    fn onlcr_is_not_applied_once_opost_is_cleared() {
        let task = crate::syscalls::tests::init_platform(None);
        let (master, slave) = open_unlocked_pty_pair(&task);

        let mut raw_termios = line_common_linux::Termios::default();
        let set_ptr = UserPtr::from_usize((&raw mut raw_termios).expose_provenance());
        task.sys_ioctl(slave, IoctlArg::TCSETS(set_ptr))
            .expect("TCSETS failed");

        task.sys_write(slave, b"raw\n", None)
            .expect("write to slave failed");
        let mut buf = [0u8; 64];
        let n = task
            .sys_read(master, &mut buf, None)
            .expect("read from master failed");
        assert_eq!(&buf[..n], b"raw\n");
    }

    #[test]
    fn tiocgptn_is_master_only() {
        let task = crate::syscalls::tests::init_platform(None);
        let (_master, slave) = open_unlocked_pty_pair(&task);

        let mut id: u32 = 0;
        let id_ptr = UserPtrMut::from_usize((&raw mut id).expose_provenance());
        assert_eq!(
            task.sys_ioctl(slave, IoctlArg::TIOCGPTN(id_ptr)),
            Err(Errno::ENOTTY),
            "TIOCGPTN on the slave side must fail, matching real Linux"
        );
    }

    fn set_raw(
        task: &crate::Task<
            crate::syscalls::tests::TestPlatform,
            crate::DefaultFS<crate::syscalls::tests::TestPlatform>,
        >,
        master: i32,
    ) {
        let mut termios = line_common_linux::Termios::default();
        let set_ptr = UserPtr::from_usize((&raw mut termios).expose_provenance());
        task.sys_ioctl(master, IoctlArg::TCSETS(set_ptr))
            .expect("TCSETS failed");
    }

    #[test]
    fn master_and_slave_are_independently_readable_and_writable() {
        let task = crate::syscalls::tests::init_platform(None);
        let (master, slave) = open_unlocked_pty_pair(&task);
        set_raw(&task, master);

        let n = task
            .sys_write(master, b"hello from master", None)
            .expect("write to master failed");
        assert_eq!(n, b"hello from master".len());
        let mut buf = [0u8; 64];
        let n = task
            .sys_read(slave, &mut buf, None)
            .expect("read from slave failed");
        assert_eq!(&buf[..n], b"hello from master");

        let n = task
            .sys_write(slave, b"hi master", None)
            .expect("write to slave failed");
        assert_eq!(n, b"hi master".len());
        let mut buf2 = [0u8; 64];
        let n = task
            .sys_read(master, &mut buf2, None)
            .expect("read from master failed");
        assert_eq!(&buf2[..n], b"hi master");
    }

    #[test]
    fn tiocsctty_on_slave_makes_own_pgrp_the_foreground_group() {
        let task = crate::syscalls::tests::init_platform(None);
        let (_master, slave) = open_unlocked_pty_pair(&task);

        let pid = task.sys_setsid().expect("setsid must succeed");

        assert_eq!(task.sys_ioctl(slave, IoctlArg::TIOCSCTTY(0)), Ok(0));

        let mut got_pgrp: i32 = -1;
        let got_ptr = UserPtrMut::from_usize((&raw mut got_pgrp).expose_provenance());
        assert_eq!(task.sys_ioctl(slave, IoctlArg::TIOCGPGRP(got_ptr)), Ok(0));
        assert_eq!(got_pgrp, pid);
    }

    #[test]
    fn winsize_is_shared_between_master_and_slave() {
        let task = crate::syscalls::tests::init_platform(None);
        let (master, slave) = open_unlocked_pty_pair(&task);

        let mut ws = Winsize {
            row: 40,
            col: 120,
            xpixel: 0,
            ypixel: 0,
        };
        let ws_ptr = UserPtr::from_usize((&raw mut ws).expose_provenance());
        assert_eq!(task.sys_ioctl(master, IoctlArg::TIOCSWINSZ(ws_ptr)), Ok(0));

        let mut got = Winsize::default();
        let got_ptr = UserPtrMut::from_usize((&raw mut got).expose_provenance());
        assert_eq!(task.sys_ioctl(slave, IoctlArg::TIOCGWINSZ(got_ptr)), Ok(0));
        assert_eq!((got.row, got.col), (40, 120));
    }

    #[test]
    fn pts_can_be_reopened_after_all_slave_fds_close() {
        let task = crate::syscalls::tests::init_platform(None);
        let (master, slave1) = open_unlocked_pty_pair(&task);
        set_raw(&task, master);
        task.sys_close(slave1)
            .expect("closing first slave open failed");

        let mut id: u32 = 0;
        let id_ptr = UserPtrMut::from_usize((&raw mut id).expose_provenance());
        task.sys_ioctl(master, IoctlArg::TIOCGPTN(id_ptr)).unwrap();
        let pts_path = alloc::format!("/dev/pts/{id}");
        let slave2 = task
            .sys_open(&pts_path, OFlags::RDWR, Mode::empty())
            .expect("re-opening /dev/pts/<id> after the only slave fd closed must still work")
            .cast_signed();

        let n = task.sys_write(master, b"still alive", None).unwrap();
        assert_eq!(n, b"still alive".len());
        let mut buf = [0u8; 32];
        let n = task.sys_read(slave2, &mut buf, None).unwrap();
        assert_eq!(&buf[..n], b"still alive");
    }

    #[test]
    fn echo_is_on_by_default() {
        let task = crate::syscalls::tests::init_platform(None);
        let (master, _slave) = open_unlocked_pty_pair(&task);

        task.sys_fcntl(master, line_common_linux::FcntlArg::SETFL(OFlags::NONBLOCK))
            .expect("fcntl(F_SETFL, O_NONBLOCK) failed");

        task.sys_write(master, b"typed", None)
            .expect("write to master failed");

        let mut buf = [0u8; 64];
        let n = task
            .sys_read(master, &mut buf, None)
            .expect("echo expected");
        assert_eq!(&buf[..n], b"typed");
    }

    #[test]
    fn echo_reflects_master_writes_back_while_still_delivering_them_to_the_slave() {
        let task = crate::syscalls::tests::init_platform(None);
        let (master, slave) = open_unlocked_pty_pair(&task);

        let mut termios = line_common_linux::Termios {
            c_lflag: line_common_linux::ECHO,
            ..line_common_linux::Termios::default()
        };
        let set_ptr = UserPtr::from_usize((&raw mut termios).expose_provenance());
        task.sys_ioctl(master, IoctlArg::TCSETS(set_ptr))
            .expect("TCSETS failed");

        let n = task
            .sys_write(master, b"hi", None)
            .expect("write to master failed");
        assert_eq!(n, 2);

        let mut slave_buf = [0u8; 64];
        let n = task
            .sys_read(slave, &mut slave_buf, None)
            .expect("read from slave failed");
        assert_eq!(
            &slave_buf[..n],
            b"hi",
            "ECHO must not change what the slave (the real input path) receives"
        );

        let mut master_buf = [0u8; 64];
        let n = task
            .sys_read(master, &mut master_buf, None)
            .expect("read from master failed");
        assert_eq!(
            &master_buf[..n],
            b"hi",
            "ECHO must reflect the typed bytes back to the master's own read side"
        );
    }

    #[test]
    fn echo_applies_onlcr_but_does_not_affect_what_the_slave_receives() {
        let task = crate::syscalls::tests::init_platform(None);
        let (master, slave) = open_unlocked_pty_pair(&task);

        let mut termios = line_common_linux::Termios {
            c_lflag: line_common_linux::ECHO,
            c_oflag: line_common_linux::OPOST | line_common_linux::ONLCR,
            ..line_common_linux::Termios::default()
        };
        let set_ptr = UserPtr::from_usize((&raw mut termios).expose_provenance());
        task.sys_ioctl(master, IoctlArg::TCSETS(set_ptr))
            .expect("TCSETS failed");

        task.sys_write(master, b"hi\n", None)
            .expect("write to master failed");

        let mut slave_buf = [0u8; 64];
        let n = task
            .sys_read(slave, &mut slave_buf, None)
            .expect("read from slave failed");
        assert_eq!(
            &slave_buf[..n],
            b"hi\n",
            "the input path itself is never ONLCR-translated"
        );

        let mut master_buf = [0u8; 64];
        let n = task
            .sys_read(master, &mut master_buf, None)
            .expect("read from master failed");
        assert_eq!(
            &master_buf[..n],
            b"hi\r\n",
            "the echoed copy goes through the same ONLCR output processing as an ordinary write"
        );
    }

    #[test]
    fn echo_does_not_error_when_the_slave_is_already_closed() {
        let task = crate::syscalls::tests::init_platform(None);
        let (master, slave) = open_unlocked_pty_pair(&task);

        let mut termios = line_common_linux::Termios {
            c_lflag: line_common_linux::ECHO,
            ..line_common_linux::Termios::default()
        };
        let set_ptr = UserPtr::from_usize((&raw mut termios).expose_provenance());
        task.sys_ioctl(master, IoctlArg::TCSETS(set_ptr))
            .expect("TCSETS failed");

        task.sys_close(slave).expect("closing slave failed");

        let n = task
            .sys_write(master, b"typed", None)
            .expect("write to master must still succeed once the slave is closed");
        assert_eq!(n, b"typed".len());
    }

    #[test]
    fn master_close_surfaces_eio_on_slave_write() {
        let task = crate::syscalls::tests::init_platform(None);
        let (master, slave) = open_unlocked_pty_pair(&task);

        task.sys_close(master).expect("closing master failed");

        assert_eq!(
            task.sys_write(slave, b"anyone listening?", None),
            Err(Errno::EIO)
        );
    }
}
