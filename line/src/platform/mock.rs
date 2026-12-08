#![expect(
    unused_variables,
    reason = "mock platform might ignore some parts / not yet implement them"
)]

extern crate std;

use core::sync::atomic::AtomicU32;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};
use std::vec::Vec;

use super::*;

pub(crate) struct MockPlatform {
    current_time: AtomicU64,
    ip_packets: RwLock<VecDeque<Vec<u8>>>,
    random: Mutex<crate::utils::rng::FastRng>,
    pub(crate) stdin_queue: RwLock<VecDeque<Vec<u8>>>,
    pub(crate) stdout_queue: RwLock<VecDeque<Vec<u8>>>,
    pub(crate) stderr_queue: RwLock<VecDeque<Vec<u8>>>,
    dead_pids: RwLock<Vec<u32>>,
}

impl MockPlatform {
    pub(crate) fn new() -> &'static Self {
        alloc::boxed::Box::leak(alloc::boxed::Box::new(MockPlatform {
            current_time: AtomicU64::new(0),
            ip_packets: RwLock::new(VecDeque::new()),
            random: Mutex::new(crate::utils::rng::FastRng::new_from_seed(
                core::num::NonZeroU64::new(0x4d595df4d0f33173).unwrap(),
            )),
            stdin_queue: RwLock::new(VecDeque::new()),
            stdout_queue: RwLock::new(VecDeque::new()),
            stderr_queue: RwLock::new(VecDeque::new()),
            dead_pids: RwLock::new(Vec::new()),
        }))
    }

    pub(crate) fn mark_dead(&self, pid: u32) {
        self.dead_pids.write().unwrap().push(pid);
    }
}

impl Provider for MockPlatform {}

pub(crate) struct MockRawMutex {
    inner: AtomicU32,
    internal_state: std::sync::RwLock<MockRawMutexInternalState>,
}

struct MockRawMutexInternalState {
    number_to_wake_up: usize,
    number_blocked: usize,
}

impl MockRawMutex {
    const fn new() -> Self {
        Self {
            inner: AtomicU32::new(0),
            internal_state: std::sync::RwLock::new(MockRawMutexInternalState {
                number_to_wake_up: 0,
                number_blocked: 0,
            }),
        }
    }

    fn block_or_maybe_timeout(
        &self,
        val: u32,
        timeout: Option<core::time::Duration>,
    ) -> Result<UnblockedOrTimedOut, ImmediatelyWokenUp> {
        self.internal_state.write().unwrap().number_blocked += 1;

        if self.inner.load(core::sync::atomic::Ordering::SeqCst) != val {
            let mut internal_state = self.internal_state.write().unwrap();
            internal_state.number_blocked -= 1;
            if internal_state.number_to_wake_up > 0 {
                internal_state.number_to_wake_up -= 1;
            }
            return Err(ImmediatelyWokenUp);
        }

        let start = std::time::Instant::now();

        loop {
            core::hint::spin_loop();

            let remaining_time = match timeout {
                None => None,
                Some(timeout) => match timeout.checked_sub(start.elapsed()) {
                    None => {
                        self.internal_state.write().unwrap().number_blocked -= 1;
                        break Ok(UnblockedOrTimedOut::TimedOut);
                    }
                    Some(remaining_time) => Some(remaining_time),
                },
            };

            if self.internal_state.read().unwrap().number_to_wake_up == 0 {
                continue;
            }

            let mut internal_state = self.internal_state.write().unwrap();

            if internal_state.number_to_wake_up == 0 {
                continue;
            }

            internal_state.number_to_wake_up -= 1;
            internal_state.number_blocked -= 1;
            return Ok(UnblockedOrTimedOut::Unblocked);
        }
    }
}

impl RawMutex for MockRawMutex {
    const INIT: Self = Self::new();

    fn underlying_atomic(&self) -> &AtomicU32 {
        &self.inner
    }

    fn wake_many(&self, n: usize) -> usize {
        let mut internal_state = loop {
            let internal_state = self.internal_state.write().unwrap();
            if internal_state.number_to_wake_up > 0 {
                drop(internal_state);
                continue;
            }
            break internal_state;
        };
        let num_to_wake_up = internal_state.number_blocked.min(n);
        internal_state.number_to_wake_up = num_to_wake_up;
        drop(internal_state);

        num_to_wake_up
    }

    fn block(&self, val: u32) -> Result<(), ImmediatelyWokenUp> {
        match self.block_or_maybe_timeout(val, None) {
            Ok(UnblockedOrTimedOut::Unblocked) => Ok(()),
            Ok(UnblockedOrTimedOut::TimedOut) => unreachable!(),
            Err(ImmediatelyWokenUp) => Err(ImmediatelyWokenUp),
        }
    }

    fn block_or_timeout(
        &self,
        val: u32,
        timeout: core::time::Duration,
    ) -> Result<UnblockedOrTimedOut, ImmediatelyWokenUp> {
        self.block_or_maybe_timeout(val, Some(timeout))
    }
}

impl RawMutexProvider for MockPlatform {
    type RawMutex = MockRawMutex;
}

impl crate::platform::SharedKernelStateProvider for MockPlatform {
    type Handle<T: Send + Sync + 'static> = alloc::sync::Arc<T>;

    fn create_shared_kernel_state<T: Send + Sync + 'static>(
        &self,
        _slot: crate::platform::SharedKernelStateSlot,
        value: T,
    ) -> Self::Handle<T> {
        alloc::sync::Arc::new(value)
    }
}

impl IPInterfaceProvider for MockPlatform {
    fn send_ip_packet(&self, packet: &[u8]) -> Result<(), SendError> {
        self.ip_packets.write().unwrap().push_back(packet.into());
        Ok(())
    }

    fn receive_ip_packet(&self, packet: &mut [u8]) -> Result<usize, ReceiveError> {
        if self.ip_packets.read().unwrap().is_empty() {
            Err(ReceiveError::WouldBlock)
        } else {
            let mut ipp = self.ip_packets.write().unwrap();
            let v = ipp.pop_front().unwrap();
            assert!(v.len() <= packet.len());
            packet[..v.len()].copy_from_slice(&v);
            Ok(v.len())
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct MockInstant {
    time: u64,
}

impl Instant for MockInstant {
    fn checked_duration_since(&self, earlier: &Self) -> Option<core::time::Duration> {
        if earlier.time <= self.time {
            Some(core::time::Duration::from_millis(self.time - earlier.time))
        } else {
            None
        }
    }
    fn checked_add(&self, duration: core::time::Duration) -> Option<Self> {
        let duration_millis: u64 = duration.as_millis().try_into().ok()?;
        Some(MockInstant {
            time: self.time.checked_add(duration_millis)?,
        })
    }
}

pub(crate) struct MockSystemTime {
    time: u64,
}

impl SystemTime for MockSystemTime {
    const UNIX_EPOCH: Self = MockSystemTime { time: 0 };

    fn duration_since(&self, earlier: &Self) -> Result<core::time::Duration, core::time::Duration> {
        match self.time.cmp(&earlier.time) {
            core::cmp::Ordering::Less => {
                Err(core::time::Duration::from_millis(earlier.time - self.time))
            }
            core::cmp::Ordering::Equal => Ok(core::time::Duration::from_millis(0)),
            core::cmp::Ordering::Greater => {
                Ok(core::time::Duration::from_millis(self.time - earlier.time))
            }
        }
    }
}

impl TimeProvider for MockPlatform {
    type Instant = MockInstant;
    type SystemTime = MockSystemTime;

    fn now(&self) -> Self::Instant {
        MockInstant {
            time: self.current_time.fetch_add(1, Ordering::SeqCst),
        }
    }

    fn current_time(&self) -> Self::SystemTime {
        MockSystemTime {
            time: self.current_time.load(Ordering::SeqCst),
        }
    }
}

impl ArchSpecificProvider for MockPlatform {
    fn get_arch_specific_register(
        &self,
        _reg: &ArchSpecificRegister,
    ) -> Result<usize, ArchSpecificError> {
        Err(ArchSpecificError::RegisterUnsupported)
    }
    fn set_arch_specific_register(
        &self,
        _reg: &ArchSpecificRegister,
        _val: usize,
    ) -> Result<(), ArchSpecificError> {
        Err(ArchSpecificError::RegisterUnsupported)
    }
}

impl SystemInfoProvider for MockPlatform {
    fn get_syscall_entry_point(&self) -> usize {
        0
    }

    fn get_vdso_address(&self) -> Option<usize> {
        None
    }

    fn is_process_alive(&self, pid: u32) -> bool {
        !self.dead_pids.read().unwrap().contains(&pid)
    }
}

impl RawPointerProvider for MockPlatform {
    type RawConstPointer<T: zerocopy::FromBytes> = super::trivial_providers::TransparentConstPtr<T>;
    type RawMutPointer<T: zerocopy::FromBytes + zerocopy::IntoBytes> =
        super::trivial_providers::TransparentMutPtr<T>;
}

impl StdioProvider for MockPlatform {
    fn read_from_stdin(&self, buf: &mut [u8]) -> Result<usize, StdioReadError> {
        let Some(front) = self.stdin_queue.write().unwrap().pop_front() else {
            return Err(StdioReadError::Closed);
        };
        let len = front.len().min(buf.len());
        buf[..len].copy_from_slice(&front[..len]);
        if front.len() > len {
            self.stdin_queue
                .write()
                .unwrap()
                .push_front(front.into_iter().skip(len).collect());
        }
        Ok(len)
    }

    fn write_to(&self, stream: StdioOutStream, buf: &[u8]) -> Result<usize, StdioWriteError> {
        match stream {
            StdioOutStream::Stdout => &self.stdout_queue,
            StdioOutStream::Stderr => &self.stderr_queue,
        }
        .write()
        .unwrap()
        .push_back(buf.to_vec());
        Ok(buf.len())
    }

    fn is_a_tty(&self, _stream: StdioStream) -> bool {
        false
    }

    fn stdin_ready(&self) -> bool {
        true
    }
}

impl CrngProvider for MockPlatform {
    fn fill_bytes_crng(&self, buf: &mut [u8]) {
        let mut random = self.random.lock().unwrap();
        let mut off = 0;
        while off < buf.len() {
            let bytes = random.next_u64();
            let max = core::cmp::min(buf.len() - off, 8);
            buf[off..off + max].copy_from_slice(&bytes.to_ne_bytes()[..max]);
            off += max;
        }
    }
}

std::thread_local! {
    static MOCK_TLS: core::cell::Cell<*mut()>  = const { core::cell::Cell::new(core::ptr::null_mut()) };
}

unsafe impl ThreadLocalStorageProvider for MockPlatform {
    fn get_thread_local_storage() -> *mut () {
        MOCK_TLS.get()
    }

    unsafe fn replace_thread_local_storage(value: *mut ()) -> *mut () {
        MOCK_TLS.replace(value)
    }
}
