use core::sync::atomic::AtomicU32;

use line::{
    event::{Events, IOPollable, observer::Observer, polling::Pollee},
    fd::{FdEnabledSubsystem, FdEnabledSubsystemEntry},
    fs::OFlags,
    platform::TimeProvider,
    sync::{Mutex, RawSyncPrimitivesProvider},
};
use line_common_linux::{TfdFlags, errno::Errno};

use crate::ShimPlatform;

pub(crate) struct TimerfdSubsystem<Platform: ShimPlatform>(core::marker::PhantomData<Platform>);
impl<Platform: ShimPlatform> FdEnabledSubsystem for TimerfdSubsystem<Platform> {
    type Entry = TimerfdFile<Platform>;
}
impl<Platform: ShimPlatform> FdEnabledSubsystemEntry for TimerfdFile<Platform> {}

struct TimerState<Instant> {
    deadline: Option<Instant>,
    interval: core::time::Duration,
    accrued: u64,
}

impl<Instant> Default for TimerState<Instant> {
    fn default() -> Self {
        Self {
            deadline: None,
            interval: core::time::Duration::ZERO,
            accrued: 0,
        }
    }
}

impl<Instant: line::platform::Instant> TimerState<Instant> {
    fn resync(&mut self, now: Instant) {
        let Some(deadline) = self.deadline else {
            return;
        };
        let Some(overdue) = now.checked_duration_since(&deadline) else {
            return;
        };
        if self.interval.is_zero() {
            self.accrued = self.accrued.saturating_add(1);
            self.deadline = None;
            return;
        }
        let interval_nanos = self.interval.as_nanos().max(1);
        let elapsed_nanos = overdue.as_nanos() + interval_nanos;
        let missed = elapsed_nanos / interval_nanos;
        self.accrued = self
            .accrued
            .saturating_add(u64::try_from(missed).unwrap_or(u64::MAX));
        let advance = self
            .interval
            .saturating_mul(u32::try_from(missed).unwrap_or(u32::MAX));
        self.deadline = deadline.checked_add(advance);
    }

    fn remaining(&self, now: Instant) -> core::time::Duration {
        self.deadline
            .as_ref()
            .and_then(|d| d.checked_duration_since(&now))
            .unwrap_or(core::time::Duration::ZERO)
    }
}

pub(crate) struct TimerfdFile<Platform: RawSyncPrimitivesProvider + TimeProvider + 'static> {
    platform: &'static Platform,
    state: Mutex<Platform, TimerState<Platform::Instant>>,
    status: AtomicU32,
    pollee: Pollee<Platform>,
    is_realtime: bool,
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider + 'static> TimerfdFile<Platform> {
    pub(crate) fn new(platform: &'static Platform, flags: TfdFlags, is_realtime: bool) -> Self {
        let mut status = OFlags::RDONLY;
        status.set(OFlags::NONBLOCK, flags.contains(TfdFlags::NONBLOCK));

        Self {
            platform,
            state: Mutex::new(TimerState::default()),
            status: AtomicU32::new(status.bits()),
            pollee: Pollee::new(),
            is_realtime,
        }
    }

    pub(crate) fn is_realtime(&self) -> bool {
        self.is_realtime
    }

    pub(crate) fn set_time(
        &self,
        deadline: Option<Platform::Instant>,
        interval: core::time::Duration,
    ) -> (core::time::Duration, core::time::Duration) {
        let now = self.platform.now();
        let mut state = self.state.lock();
        state.resync(now);
        let prev = (state.interval, state.remaining(now));

        state.deadline = deadline;
        state.interval = interval;
        state.accrued = 0;
        state.resync(now);
        let already_due = state.accrued > 0;
        drop(state);
        if already_due {
            self.pollee.notify_observers(Events::IN);
        }
        prev
    }

    pub(crate) fn get_time(&self) -> (core::time::Duration, core::time::Duration) {
        let now = self.platform.now();
        let mut state = self.state.lock();
        state.resync(now);
        (state.interval, state.remaining(now))
    }

    fn try_read(&self) -> Result<u64, Errno> {
        let now = self.platform.now();
        let mut state = self.state.lock();
        state.resync(now);
        if state.accrued == 0 {
            return Err(Errno::EAGAIN);
        }
        let n = state.accrued;
        state.accrued = 0;
        Ok(n)
    }

    pub(crate) fn read(&self) -> Result<u64, Errno> {
        if !self.get_status().contains(OFlags::NONBLOCK) {
            return Err(Errno::EOPNOTSUPP);
        }
        self.try_read()
    }

    super::common_functions_for_file_status!();
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider + 'static> IOPollable
    for TimerfdFile<Platform>
{
    fn check_io_events(&self) -> Events {
        let now = self.platform.now();
        let mut state = self.state.lock();
        state.resync(now);
        if state.accrued > 0 {
            Events::IN
        } else {
            Events::empty()
        }
    }

    fn register_observer(&self, observer: alloc::sync::Weak<dyn Observer<Events>>, mask: Events) {
        self.pollee.register_observer(observer, mask);
    }
}

#[cfg(test)]
mod tests {
    use line::{
        event::{Events, IOPollable as _},
        platform::{Instant as _, TimeProvider as _},
    };
    use line_common_linux::{TfdFlags, errno::Errno};

    extern crate std;

    fn platform() -> &'static crate::syscalls::tests::TestPlatform {
        crate::syscalls::tests::test_platform(None)
    }

    #[test]
    fn disarmed_timerfd_is_never_ready_and_read_returns_eagain() {
        let _task = crate::syscalls::tests::init_platform(None);
        let tfd = super::TimerfdFile::new(platform(), TfdFlags::NONBLOCK, false);
        assert_eq!(tfd.check_io_events(), Events::empty());
        assert_eq!(tfd.read(), Err(Errno::EAGAIN));
    }

    #[test]
    fn single_shot_timer_becomes_ready_and_reports_one_expiration() {
        let _task = crate::syscalls::tests::init_platform(None);
        let tfd = super::TimerfdFile::new(platform(), TfdFlags::NONBLOCK, false);
        let now = platform().now();
        let deadline = now.checked_add(core::time::Duration::from_millis(20));
        tfd.set_time(deadline, core::time::Duration::ZERO);

        assert_eq!(tfd.check_io_events(), Events::empty());
        assert_eq!(tfd.read(), Err(Errno::EAGAIN));

        std::thread::sleep(core::time::Duration::from_millis(60));

        assert_eq!(tfd.check_io_events(), Events::IN);
        assert_eq!(tfd.read(), Ok(1));
        assert_eq!(tfd.check_io_events(), Events::empty());
        assert_eq!(tfd.read(), Err(Errno::EAGAIN));
    }

    #[test]
    fn periodic_timer_accrues_multiple_missed_expirations() {
        let _task = crate::syscalls::tests::init_platform(None);
        let tfd = super::TimerfdFile::new(platform(), TfdFlags::NONBLOCK, false);
        let now = platform().now();
        let interval = core::time::Duration::from_millis(10);
        let deadline = now.checked_add(interval);
        tfd.set_time(deadline, interval);

        std::thread::sleep(core::time::Duration::from_millis(55));

        let n = tfd.read().unwrap();
        assert!(n >= 4, "expected at least 4 missed intervals, got {n}");
        let (interval_out, _remaining) = tfd.get_time();
        assert_eq!(interval_out, interval);
    }

    #[test]
    fn set_time_with_zero_value_disarms() {
        let _task = crate::syscalls::tests::init_platform(None);
        let tfd = super::TimerfdFile::new(platform(), TfdFlags::NONBLOCK, false);
        let now = platform().now();
        tfd.set_time(
            now.checked_add(core::time::Duration::from_millis(5)),
            core::time::Duration::ZERO,
        );
        tfd.set_time(None, core::time::Duration::ZERO);
        std::thread::sleep(core::time::Duration::from_millis(30));
        assert_eq!(tfd.check_io_events(), Events::empty());
        assert_eq!(tfd.read(), Err(Errno::EAGAIN));
    }

    #[test]
    fn blocking_read_without_nonblock_is_a_documented_narrow_gap() {
        let _task = crate::syscalls::tests::init_platform(None);
        let tfd = super::TimerfdFile::new(platform(), TfdFlags::empty(), false);
        assert_eq!(tfd.read(), Err(Errno::EOPNOTSUPP));
    }
}
