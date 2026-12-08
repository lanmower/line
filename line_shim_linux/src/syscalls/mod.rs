pub(crate) mod drm;
pub(crate) mod epoll;
pub(crate) mod evdev;
pub(crate) mod eventfd;
pub mod file;
pub(crate) mod file_spill;
pub(crate) mod inotify;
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
