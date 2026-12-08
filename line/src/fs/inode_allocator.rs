use core::sync::atomic::{AtomicU64, Ordering};

use super::NodeInfo;

#[derive(Debug)]
pub struct InodeAllocator {
    device_id: u64,
    counter: AtomicU64,
}

impl InodeAllocator {
    #[must_use]
    pub fn for_device(device_id: u64) -> Self {
        Self {
            device_id,
            counter: AtomicU64::new(1),
        }
    }

    #[must_use]
    pub fn standalone() -> Self {
        const STANDALONE_DEVICE_ID: u64 = 0x53746e64;
        Self::for_device(STANDALONE_DEVICE_ID)
    }

    #[must_use]
    pub fn reserve(&self, count: u64) -> (usize, usize) {
        let first = self.counter.fetch_add(count, Ordering::Relaxed);
        (
            self.device_id.try_into().unwrap(),
            first.try_into().unwrap(),
        )
    }

    #[must_use]
    pub fn next(&self) -> NodeInfo {
        let ino = self.counter.fetch_add(1, Ordering::Relaxed);
        NodeInfo {
            dev: self.device_id.try_into().unwrap(),
            ino: ino.try_into().unwrap(),
            rdev: None,
        }
    }
}
