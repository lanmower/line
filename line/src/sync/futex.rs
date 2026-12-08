use core::hash::BuildHasher as _;
use core::num::NonZeroU32;
use core::pin::pin;
use core::sync::atomic::{AtomicBool, Ordering};

use super::RawSyncPrimitivesProvider;
use crate::event::wait::{WaitContext, WaitError, Waker};
use crate::platform::RawPointerProvider;
use crate::platform::{RawConstPointer as _, TimeProvider};
use crate::utilities::loan_list::{LoanList, LoanListEntry};
use crate::utils::TruncateExt as _;
use thiserror::Error;

pub struct FutexManager<Platform: RawSyncPrimitivesProvider> {
    table: alloc::boxed::Box<[LoanList<Platform, FutexEntry<Platform>>; HASH_TABLE_ENTRIES]>,
    hash_builder: hashbrown::DefaultHashBuilder,
}

const HASH_TABLE_ENTRIES: usize = 256;

const FUTEX_WORD_CHECK_SLICE: core::time::Duration = core::time::Duration::from_secs(2);

struct FutexEntry<Platform: RawSyncPrimitivesProvider> {
    addr: usize,
    waker: Waker<Platform>,
    bitset: u32,
    done: AtomicBool,
}

const ALL_BITS: NonZeroU32 = NonZeroU32::new(u32::MAX).unwrap();

impl<Platform: RawSyncPrimitivesProvider + RawPointerProvider + TimeProvider>
    FutexManager<Platform>
{
    #[expect(clippy::new_without_default)]
    pub fn new() -> Self {
        Self {
            table: alloc::boxed::Box::new(core::array::from_fn(|_| LoanList::new())),
            hash_builder: hashbrown::DefaultHashBuilder::default(),
        }
    }

    fn bucket(&self, addr: usize) -> &LoanList<Platform, FutexEntry<Platform>> {
        let hash: usize = self.hash_builder.hash_one(addr).trunc();
        &self.table[hash % HASH_TABLE_ENTRIES]
    }

    pub fn wait(
        &self,
        cx: &WaitContext<'_, Platform>,
        futex_addr: Platform::RawMutPointer<u32>,
        expected_value: u32,
        bitset: Option<NonZeroU32>,
    ) -> Result<(), FutexError> {
        let bitset = bitset.unwrap_or(ALL_BITS).get();
        let addr = futex_addr.as_usize();
        if !addr.is_multiple_of(align_of::<u32>()) {
            return Err(FutexError::NotAligned);
        }

        let bucket = self.bucket(addr);
        let mut entry = pin!(LoanListEntry::new(FutexEntry {
            addr,
            waker: cx.waker().clone(),
            bitset,
            done: AtomicBool::new(false),
        },));

        entry.as_mut().insert(bucket);

        let value = futex_addr.read_at_offset(0).ok_or(FutexError::Fault)?;
        if value != expected_value {
            if entry.get().done.load(Ordering::Acquire) {
                let _ = self.wake(
                    futex_addr,
                    NonZeroU32::MIN,
                    Some(NonZeroU32::new(bitset).unwrap_or(ALL_BITS)),
                );
            }
            return Err(FutexError::ImmediatelyWokenBecauseValueMismatch);
        }
        let mut ready = || entry.get().done.load(Ordering::Acquire);
        let waited = loop {
            match cx
                .with_timeout(FUTEX_WORD_CHECK_SLICE)
                .wait_until(&mut ready)
            {
                Err(WaitError::TimedOut)
                    if !(cx.deadline().is_some() && cx.remaining_timeout().is_none()) => {}
                result => break result,
            }
        };
        match waited {
            Ok(()) => Ok(()),
            Err(_) if entry.get().done.load(Ordering::Acquire) => Ok(()),
            Err(e) => Err(FutexError::WaitError(e)),
        }
    }

    pub fn wake(
        &self,
        futex_addr: Platform::RawMutPointer<u32>,
        num_to_wake_up: NonZeroU32,
        bitset: Option<NonZeroU32>,
    ) -> Result<u32, FutexError> {
        let addr = futex_addr.as_usize();
        if !addr.is_multiple_of(align_of::<u32>()) {
            return Err(FutexError::NotAligned);
        }
        let bitset = bitset.unwrap_or(ALL_BITS).get();
        let mut woken = 0;
        let bucket = self.bucket(addr);
        let entries = bucket.extract_if(|entry| {
            if entry.addr != addr || entry.bitset & bitset == 0 {
                return core::ops::ControlFlow::Continue(false);
            }
            woken += 1;
            if woken >= num_to_wake_up.get() {
                core::ops::ControlFlow::Break(true)
            } else {
                core::ops::ControlFlow::Continue(true)
            }
        });
        if woken == 0 {
            line_util_log::debug!(
                addr:% = addr,
                requested:% = num_to_wake_up.get();
                "futex: WAKE matched nothing"
            );
        }

        for entry in entries {
            entry.done.store(true, Ordering::Release);
            entry.waker.wake();
        }
        Ok(woken)
    }

    pub fn requeue(
        &self,
        futex_addr: Platform::RawMutPointer<u32>,
        wake_count: u32,
        requeue_count: u32,
        _requeue_addr: Platform::RawMutPointer<u32>,
        expected_value: Option<u32>,
    ) -> Result<u32, FutexError> {
        let addr = futex_addr.as_usize();
        if !addr.is_multiple_of(align_of::<u32>()) {
            return Err(FutexError::NotAligned);
        }
        if let Some(expected_value) = expected_value {
            let value = futex_addr.read_at_offset(0).ok_or(FutexError::Fault)?;
            if value != expected_value {
                return Err(FutexError::ImmediatelyWokenBecauseValueMismatch);
            }
        }

        let total_to_wake = wake_count.saturating_add(requeue_count);
        let Some(total_to_wake) = NonZeroU32::new(total_to_wake) else {
            return Ok(0);
        };
        let mut woken = 0;
        let bucket = self.bucket(addr);
        let entries = bucket.extract_if(|entry| {
            if entry.addr != addr {
                return core::ops::ControlFlow::Continue(false);
            }
            woken += 1;
            if woken >= total_to_wake.get() {
                core::ops::ControlFlow::Break(true)
            } else {
                core::ops::ControlFlow::Continue(true)
            }
        });
        for entry in entries {
            entry.done.store(true, Ordering::Release);
            entry.waker.wake();
        }
        Ok(woken)
    }
}

#[derive(Debug, Error)]
pub enum FutexError {
    #[error("address not correctly aligned to 4-bytes")]
    NotAligned,
    #[error("immediately woken: value did not match expected")]
    ImmediatelyWokenBecauseValueMismatch,
    #[error("wait error")]
    WaitError(WaitError),
    #[error("fault reading futex word")]
    Fault,
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::Line;
    use crate::event::wait::WaitState;
    use crate::platform::mock::MockPlatform;
    use alloc::sync::Arc;
    use core::num::NonZeroU32;
    use core::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Barrier;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn test_futex_wait_wake_single_thread() {
        let platform = MockPlatform::new();
        let _line = Line::new(platform);
        let futex_manager = Arc::new(FutexManager::new());

        let futex_word = Arc::new(AtomicU32::new(0));
        let barrier = Arc::new(Barrier::new(2));

        let futex_manager_clone = Arc::clone(&futex_manager);
        let futex_word_clone = Arc::clone(&futex_word);
        let barrier_clone = Arc::clone(&barrier);

        let waiter = thread::spawn(move || {
            let futex_addr =
                <MockPlatform as crate::platform::RawPointerProvider>::RawMutPointer::from_usize(
                    futex_word_clone.as_ptr() as usize,
                );

            barrier_clone.wait();

            futex_manager_clone.wait(&WaitState::new(platform).context(), futex_addr, 0, None)
        });

        barrier.wait();
        thread::sleep(Duration::from_millis(10));

        futex_word.store(1, Ordering::SeqCst);
        let futex_addr =
            <MockPlatform as crate::platform::RawPointerProvider>::RawMutPointer::from_usize(
                futex_word.as_ptr() as usize,
            );
        let woken = futex_manager
            .wake(futex_addr, NonZeroU32::new(1).unwrap(), None)
            .unwrap();

        let result = waiter.join().unwrap();
        assert!(result.is_ok());
        assert_eq!(woken, 1);
    }

    #[test]
    fn test_futex_wait_wake_single_thread_with_timeout() {
        let platform = MockPlatform::new();
        let _line = Line::new(platform);
        let futex_manager = Arc::new(FutexManager::new());

        let futex_word = Arc::new(AtomicU32::new(0));
        let barrier = Arc::new(Barrier::new(2));

        let futex_manager_clone = Arc::clone(&futex_manager);
        let futex_word_clone = Arc::clone(&futex_word);
        let barrier_clone = Arc::clone(&barrier);

        let waiter_thread = thread::spawn(move || {
            let futex_addr =
                <MockPlatform as crate::platform::RawPointerProvider>::RawMutPointer::from_usize(
                    futex_word_clone.as_ptr() as usize,
                );

            barrier_clone.wait();

            futex_manager_clone.wait(
                &WaitState::new(platform)
                    .context()
                    .with_timeout(Duration::from_millis(300)),
                futex_addr,
                0,
                None,
            )
        });

        barrier.wait();
        thread::sleep(Duration::from_millis(30));

        futex_word.store(1, Ordering::SeqCst);
        let futex_addr =
            <MockPlatform as crate::platform::RawPointerProvider>::RawMutPointer::from_usize(
                futex_word.as_ptr() as usize,
            );
        let woken = futex_manager
            .wake(futex_addr, NonZeroU32::new(1).unwrap(), None)
            .unwrap();

        let result = waiter_thread.join().unwrap();
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(woken, 1);
    }

    #[test]
    fn test_futex_multiple_waiters_with_timeout() {
        let platform = MockPlatform::new();
        let _line = Line::new(platform);
        let futex_manager = Arc::new(FutexManager::new());

        let futex_word = Arc::new(AtomicU32::new(0));
        let barrier = Arc::new(Barrier::new(4));

        let mut waiters = std::vec::Vec::new();

        for _ in 0..3 {
            let futex_manager_clone = Arc::clone(&futex_manager);
            let futex_word_clone = Arc::clone(&futex_word);
            let barrier_clone = Arc::clone(&barrier);

            let waiter = thread::spawn(move || {
                let futex_addr = <MockPlatform as crate::platform::RawPointerProvider>::RawMutPointer::from_usize(
                    futex_word_clone.as_ptr() as usize
                );

                barrier_clone.wait();

                futex_manager_clone.wait(
                    &WaitState::new(platform)
                        .context()
                        .with_timeout(Duration::from_millis(300)),
                    futex_addr,
                    0,
                    None,
                )
            });
            waiters.push(waiter);
        }

        barrier.wait();
        thread::sleep(Duration::from_millis(10));

        futex_word.store(1, Ordering::SeqCst);
        let futex_addr =
            <MockPlatform as crate::platform::RawPointerProvider>::RawMutPointer::from_usize(
                futex_word.as_ptr() as usize,
            );
        let woken = futex_manager
            .wake(futex_addr, NonZeroU32::new(u32::MAX).unwrap(), None)
            .unwrap();

        for waiter in waiters {
            let result = waiter.join().unwrap();
            match result {
                Ok(())
                | Err(
                    FutexError::WaitError(_) | FutexError::ImmediatelyWokenBecauseValueMismatch,
                ) => {}
                Err(FutexError::NotAligned | FutexError::Fault) => {
                    unreachable!()
                }
            }
        }

        assert!((1..=3).contains(&woken));
    }

    #[test]
    fn test_futex_requeue_wakes_all_requeued_waiters() {
        let platform = MockPlatform::new();
        let _line = Line::new(platform);
        let futex_manager = Arc::new(FutexManager::new());

        let futex_word = Arc::new(AtomicU32::new(0));
        let other_word = Arc::new(AtomicU32::new(0));
        let barrier = Arc::new(Barrier::new(4));

        let mut waiters = std::vec::Vec::new();
        for _ in 0..3 {
            let futex_manager_clone = Arc::clone(&futex_manager);
            let futex_word_clone = Arc::clone(&futex_word);
            let barrier_clone = Arc::clone(&barrier);
            let waiter = thread::spawn(move || {
                let futex_addr =
                    <MockPlatform as crate::platform::RawPointerProvider>::RawMutPointer::from_usize(
                        futex_word_clone.as_ptr() as usize,
                    );
                barrier_clone.wait();
                futex_manager_clone.wait(
                    &WaitState::new(platform)
                        .context()
                        .with_timeout(Duration::from_secs(5)),
                    futex_addr,
                    0,
                    None,
                )
            });
            waiters.push(waiter);
        }

        barrier.wait();
        thread::sleep(Duration::from_millis(10));

        let futex_addr =
            <MockPlatform as crate::platform::RawPointerProvider>::RawMutPointer::from_usize(
                futex_word.as_ptr() as usize,
            );
        let other_addr =
            <MockPlatform as crate::platform::RawPointerProvider>::RawMutPointer::from_usize(
                other_word.as_ptr() as usize,
            );
        let woken = futex_manager
            .requeue(futex_addr, 1, u32::MAX, other_addr, None)
            .unwrap();
        assert_eq!(woken, 3, "requeue should account for every waiter");

        for waiter in waiters {
            let result = waiter.join().unwrap();
            assert!(
                result.is_ok(),
                "every waiter should have been woken by requeue, not left blocked: {result:?}"
            );
        }
    }

    #[test]
    fn test_futex_cmp_requeue_rejects_stale_value() {
        let platform = MockPlatform::new();
        let _line = Line::new(platform);
        let futex_manager = FutexManager::<MockPlatform>::new();

        let futex_word = AtomicU32::new(5);
        let other_word = AtomicU32::new(0);
        let futex_addr =
            <MockPlatform as crate::platform::RawPointerProvider>::RawMutPointer::from_usize(
                futex_word.as_ptr() as usize,
            );
        let other_addr =
            <MockPlatform as crate::platform::RawPointerProvider>::RawMutPointer::from_usize(
                other_word.as_ptr() as usize,
            );

        let result = futex_manager.requeue(futex_addr, 1, 1, other_addr, Some(999));
        assert!(matches!(
            result,
            Err(FutexError::ImmediatelyWokenBecauseValueMismatch)
        ));
    }
}
