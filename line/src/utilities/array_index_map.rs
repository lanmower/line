#![expect(
    dead_code,
    reason = "this was previously used by the events (Waitable) implementation; it is not needed anymore, but this as a utility might be useful in the future, so we're keeping it around"
)]

use core::num::NonZeroU32;

pub(crate) struct ArrayIndexMap<T, const CAPACITY: usize> {
    storage: [Slot<T>; CAPACITY],
    next_free_slot: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Index {
    generation: NonZeroU32,
    idx: u32,
}

impl Index {
    fn index(self) -> usize {
        self.idx.try_into().unwrap()
    }
}

enum Slot<T> {
    Filled { generation: NonZeroU32, data: T },
    Unfilled { generation: NonZeroU32 },
}

impl<T, const CAPACITY: usize> ArrayIndexMap<T, CAPACITY> {
    pub(crate) const fn new() -> Self {
        Self {
            storage: [const {
                Slot::Unfilled {
                    generation: NonZeroU32::new(1).unwrap(),
                }
            }; CAPACITY],
            next_free_slot: 0,
        }
    }
}
impl<T, const CAPACITY: usize> Default for ArrayIndexMap<T, CAPACITY> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T, const CAPACITY: usize> ArrayIndexMap<T, CAPACITY> {
    pub(crate) fn insert(&mut self, v: T) -> Index {
        let (generation, idx) = loop {
            let idx = self.next_free_slot;
            self.next_free_slot = (self.next_free_slot + 1) % CAPACITY;
            match self.storage[idx] {
                Slot::Filled { .. } => {}
                Slot::Unfilled { generation } if generation == NonZeroU32::MAX => {}
                Slot::Unfilled { generation } => {
                    break (generation, idx);
                }
            }
        };
        self.storage[idx] = Slot::Filled {
            generation,
            data: v,
        };
        Index {
            generation,
            idx: idx.try_into().unwrap(),
        }
    }

    pub(crate) fn remove(&mut self, idx: Index) -> Option<T> {
        let _ = self.get(idx)?;
        let Slot::Filled {
            generation: _,
            data,
        } = core::mem::replace(
            &mut self.storage[idx.index()],
            Slot::Unfilled {
                generation: idx.generation.checked_add(1).unwrap(),
            },
        )
        else {
            unreachable!()
        };
        Some(data)
    }

    pub(crate) fn get(&self, idx: Index) -> Option<&T> {
        match &self.storage[idx.index()] {
            Slot::Unfilled { .. } => None,
            Slot::Filled { generation, .. } if *generation != idx.generation => None,
            Slot::Filled {
                generation: _,
                data,
            } => Some(data),
        }
    }

    pub(crate) fn get_mut(&mut self, idx: Index) -> Option<&mut T> {
        match &mut self.storage[idx.index()] {
            Slot::Unfilled { .. } => None,
            Slot::Filled { generation, .. } if *generation != idx.generation => None,
            Slot::Filled {
                generation: _,
                data,
            } => Some(data),
        }
    }
}

impl<T, const CAPACITY: usize> core::ops::Index<Index> for ArrayIndexMap<T, CAPACITY> {
    type Output = T;
    fn index(&self, index: Index) -> &Self::Output {
        match self.get(index) {
            Some(v) => v,
            None => panic!("Attempted to index into ArrayIndexMap at a freed location"),
        }
    }
}
impl<T, const CAPACITY: usize> core::ops::IndexMut<Index> for ArrayIndexMap<T, CAPACITY> {
    fn index_mut(&mut self, index: Index) -> &mut Self::Output {
        match self.get_mut(index) {
            Some(v) => v,
            None => panic!("Attempted to index into ArrayIndexMap at a freed location"),
        }
    }
}
