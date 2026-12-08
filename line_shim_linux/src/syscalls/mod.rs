// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Syscalls Handlers

pub(crate) mod drm;
/// Re-exported so the runner (which can read the environment, unlike this
/// `no_std` crate) can turn DRM ioctl tracing on without widening the module.
pub use drm::{set_dirty_fb_enabled, set_drm_trace};
pub(crate) mod epoll;
pub(crate) mod evdev;
pub(crate) mod eventfd;
pub(crate) mod inotify;
/// Re-exported so the runner (which can read the environment, unlike this
/// `no_std` crate) can turn evdev `SYN_REPORT` tracing on without widening the module.
pub use evdev::set_input_trace;
pub mod file;
pub(crate) mod file_spill;
pub(crate) mod misc;
pub(crate) mod mm;
pub(crate) mod net;
pub(crate) mod netlink;
pub(crate) mod pidns;
pub(crate) mod pipe;
pub mod process;
pub(crate) mod pty;
mod pty_ldisc;
pub(crate) mod seccomp;
pub(crate) mod signalfd;
pub(crate) mod timerfd;
pub(crate) mod unix;
pub(crate) mod vt;

pub(crate) mod signal;
#[cfg(test)]
pub(crate) mod tests;

macro_rules! common_functions_for_file_status {
    () => {
        pub(crate) fn get_status(&self) -> line::fs::OFlags {
            // `status` is only ever written through `set_status` (and masked at open time), so
            // every value reachable today is a valid `OFlags` -- but `get_status` runs on EVERY
            // read of this fd, so `from_bits(..).unwrap()` here is one unvalidated `fetch_or`
            // away from killing the whole guest session over a single unknown bit. Fall back to
            // the recognized flags instead: identical to the old result for every valid value.
            let raw = self.status.load(core::sync::atomic::Ordering::Relaxed);
            let flags = match line::fs::OFlags::from_bits(raw) {
                Some(flags) => flags,
                None => {
                    line_util_log::warn!(
                        raw:% = raw;
                        "fd status flags carry bits outside OFlags; reporting the recognized ones"
                    );
                    line::fs::OFlags::from_bits_truncate(raw)
                }
            };
            flags & line::fs::OFlags::STATUS_FLAGS_MASK
        }

        pub(crate) fn set_status(&self, flag: line::fs::OFlags, on: bool) {
            if on {
                self.status
                    .fetch_or(flag.bits(), core::sync::atomic::Ordering::Relaxed);
            } else {
                self.status.fetch_and(
                    flag.complement().bits(),
                    core::sync::atomic::Ordering::Relaxed,
                );
            }
        }
    };
}

use crate::{UserPtr, UserPtrMut};
pub(crate) use common_functions_for_file_status;
use zerocopy::{FromBytes, Immutable, IntoBytes};

/// Helper function to write a value of type T to user memory.
/// If the buffer size (i.e., provided `len`) is smaller than `size_of::<T>()`, only write up to `len` bytes.
fn write_to_user<T: FromBytes + IntoBytes + Immutable, Platform: crate::ShimPlatform>(
    val: T,
    optval: UserPtrMut<u8>,
    len: u32,
) -> Result<usize, line_common_linux::errno::Errno> {
    let length = core::mem::size_of::<T>().min(len as usize);
    let data = &val.as_bytes()[..length];
    optval
        .write_slice_at_offset::<Platform>(0, data)
        .ok_or(line_common_linux::errno::Errno::EFAULT)?;
    Ok(length)
}
/// Helper function to read a value of type T from user memory.
/// If the buffer size (i.e., provided `optlen`) is smaller than `size_of::<T>()`, return EINVAL.
fn read_from_user<T: FromBytes, Platform: crate::ShimPlatform>(
    optval: UserPtr<u8>,
    optlen: usize,
) -> Result<T, line_common_linux::errno::Errno> {
    if optlen < size_of::<T>() {
        return Err(line_common_linux::errno::Errno::EINVAL);
    }
    let optval: UserPtr<T> = UserPtr::from_usize(optval.as_usize());
    optval
        .read_at_offset::<Platform>(0)
        .ok_or(line_common_linux::errno::Errno::EFAULT)
}
