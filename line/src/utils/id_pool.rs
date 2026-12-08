use alloc::vec;
use alloc::vec::Vec;

pub struct IdPool {
    bitmap: Vec<u64>,
    hint: u32,
    max_ids: u32,
    max_cap: u32,
}

impl Default for IdPool {
    fn default() -> Self {
        Self::new()
    }
}

const DEFAULT_MAX_CAP: u32 = 65536;

impl IdPool {
    #[must_use]
    pub const fn new() -> Self {
        Self::with_max_capacity(DEFAULT_MAX_CAP)
    }

    #[must_use]
    pub const fn with_max_capacity(max_cap: u32) -> Self {
        assert!(
            max_cap.is_multiple_of(64),
            "max_cap must be a multiple of 64"
        );
        Self {
            bitmap: Vec::new(),
            hint: u32::MAX,
            max_ids: 0,
            max_cap,
        }
    }

    #[must_use]
    pub fn with_capacity(num_ids: u32) -> Self {
        let words = (num_ids as usize).div_ceil(64);
        Self {
            bitmap: vec![0u64; words],
            hint: u32::MAX,
            max_ids: num_ids,
            max_cap: num_ids,
        }
    }

    pub fn allocate(&mut self) -> Option<u32> {
        let cap = self.max_ids;
        if cap > 0 {
            let start = if self.hint >= cap - 1 {
                0
            } else {
                self.hint + 1
            };
            if let Some(id) = self.find_free(start, cap) {
                return Some(id);
            }
        }

        if self.max_ids < self.max_cap {
            self.grow()
        } else {
            None
        }
    }

    pub fn recycle(&mut self, id: u32) {
        debug_assert!(
            id < self.max_ids,
            "recycled ID {id} is out of range (max_ids = {})",
            self.max_ids
        );
        if id >= self.max_ids {
            return;
        }
        let word = id as usize / 64;
        let bit = id % 64;
        self.bitmap[word] &= !(1u64 << bit);
    }

    fn find_free(&mut self, start: u32, cap: u32) -> Option<u32> {
        debug_assert!(cap > 0 && start < cap);

        let n = self.bitmap.len();
        let s_word = start as usize / 64;
        let s_bit = start % 64;

        for i in 0..=n {
            let wi = (s_word + i) % n;

            let occupied_mask = if i == 0 && s_bit > 0 {
                (1u64 << s_bit) - 1
            } else if i == n {
                if s_bit == 0 {
                    continue;
                }
                !((1u64 << s_bit) - 1)
            } else {
                0
            };

            let masked = self.bitmap[wi] | occupied_mask;
            if masked == u64::MAX {
                continue;
            }

            let bit = (!masked).trailing_zeros();
            #[allow(clippy::cast_possible_truncation)]
            let id = wi as u32 * 64 + bit;
            if id < cap {
                self.bitmap[wi] |= 1u64 << bit;
                self.hint = id;
                return Some(id);
            }
        }

        None
    }

    fn grow(&mut self) -> Option<u32> {
        let new_id = self.max_ids;
        let new_max = self.max_ids.checked_add(64)?.min(self.max_cap);
        if new_max == self.max_ids {
            return None;
        }
        self.bitmap.push(1);
        self.max_ids = new_max;
        self.hint = new_id;
        Some(new_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_capacity_exhaustion() {
        let mut pool = IdPool::with_capacity(3);
        assert_eq!(pool.allocate(), Some(0));
        assert_eq!(pool.allocate(), Some(1));
        assert_eq!(pool.allocate(), Some(2));
        assert_eq!(pool.allocate(), None);
        pool.recycle(0);
        assert_eq!(pool.allocate(), Some(0));
    }

    #[test]
    fn wrap_around_within_single_word() {
        let mut pool = IdPool::with_capacity(64);
        for i in 0..64 {
            assert_eq!(pool.allocate(), Some(i));
        }
        assert_eq!(pool.allocate(), None);

        pool.recycle(10);
        pool.recycle(50);
        assert_eq!(pool.allocate(), Some(10));
        assert_eq!(pool.allocate(), Some(50));
        assert_eq!(pool.allocate(), None);
    }

    #[test]
    fn wrap_around_across_words() {
        let mut pool = IdPool::with_capacity(128);
        for i in 0..128 {
            assert_eq!(pool.allocate(), Some(i));
        }
        assert_eq!(pool.allocate(), None);

        pool.recycle(10);
        pool.recycle(70);
        assert_eq!(pool.allocate(), Some(10));
        assert_eq!(pool.allocate(), Some(70));
        assert_eq!(pool.allocate(), None);
    }

    #[test]
    fn growable_pool_growth() {
        let mut pool = IdPool::new();
        for i in 0..200 {
            assert_eq!(pool.allocate(), Some(i));
        }
        pool.recycle(42);
        pool.recycle(150);
        let a = pool.allocate().unwrap();
        assert_eq!(a, 200);
        for expected in 201..256 {
            assert_eq!(pool.allocate(), Some(expected));
        }
        assert_eq!(pool.allocate(), Some(42));
        assert_eq!(pool.allocate(), Some(150));
        assert_eq!(pool.allocate(), Some(256));
    }

    #[test]
    fn recycle_idempotent() {
        let mut pool = IdPool::with_capacity(2);
        assert_eq!(pool.allocate(), Some(0));
        assert_eq!(pool.allocate(), Some(1));
        pool.recycle(0);
        pool.recycle(0);
        assert_eq!(pool.allocate(), Some(0));
        assert_eq!(pool.allocate(), None);
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "out of range")]
    fn recycle_out_of_range_panics_in_debug() {
        let mut pool = IdPool::with_capacity(10);
        pool.recycle(100);
    }

    #[test]
    fn growable_with_cap() {
        let mut pool = IdPool::with_max_capacity(128);
        for i in 0..128 {
            assert_eq!(pool.allocate(), Some(i));
        }
        assert_eq!(pool.allocate(), None);
        pool.recycle(42);
        assert_eq!(pool.allocate(), Some(42));
        assert_eq!(pool.allocate(), None);
    }

    #[test]
    fn single_id_pool() {
        let mut pool = IdPool::with_capacity(1);
        assert_eq!(pool.allocate(), Some(0));
        assert_eq!(pool.allocate(), None);
        pool.recycle(0);
        assert_eq!(pool.allocate(), Some(0));
        assert_eq!(pool.allocate(), None);
    }

    #[test]
    fn fixed_capacity_not_word_aligned() {
        let mut pool = IdPool::with_capacity(65);
        for i in 0..65 {
            assert_eq!(pool.allocate(), Some(i));
        }
        assert_eq!(pool.allocate(), None);

        pool.recycle(10);
        pool.recycle(64);
        assert_eq!(pool.allocate(), Some(10));
        assert_eq!(pool.allocate(), Some(64));
        assert_eq!(pool.allocate(), None);
    }
}
