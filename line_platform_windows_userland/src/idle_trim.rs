use std::sync::Once;
use std::time::Duration;

use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::ProcessStatus::{
    EmptyWorkingSet, GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

const CHECK_INTERVAL: Duration = Duration::from_secs(4);
const IDLE_CPU_PERCENT_TENTHS: u64 = 60;
const MIN_WORKING_SET_BYTES: usize = 6 << 20;
const FILETIME_UNITS_PER_SECOND: u64 = 10_000_000;

static START: Once = Once::new();

fn cpu_units() -> u64 {
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
    unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &raw mut created,
            &raw mut exited,
            &raw mut kernel,
            &raw mut user,
        )
    };
    let join =
        |time: FILETIME| (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime);
    join(kernel) + join(user)
}

fn working_set_bytes() -> usize {
    let mut counters: PROCESS_MEMORY_COUNTERS = unsafe { core::mem::zeroed() };
    #[allow(
        clippy::cast_possible_truncation,
        reason = "PROCESS_MEMORY_COUNTERS is a fixed Win32 struct of a few dozen bytes"
    )]
    {
        counters.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    }
    unsafe { GetProcessMemoryInfo(GetCurrentProcess(), &raw mut counters, counters.cb) };
    counters.WorkingSetSize
}

pub(crate) fn start() {
    START.call_once(|| {
        let _ = std::thread::Builder::new()
            .name("line-idle-trim".to_owned())
            .spawn(|| {
                let mut last = cpu_units();
                loop {
                    std::thread::sleep(CHECK_INTERVAL);
                    let now = cpu_units();
                    let used = now.saturating_sub(last);
                    last = now;
                    let budget = CHECK_INTERVAL.as_secs()
                        * FILETIME_UNITS_PER_SECOND
                        * IDLE_CPU_PERCENT_TENTHS
                        / 1000;
                    if used <= budget && working_set_bytes() >= MIN_WORKING_SET_BYTES {
                        unsafe { EmptyWorkingSet(GetCurrentProcess()) };
                        last = cpu_units();
                    }
                }
            });
    });
}
