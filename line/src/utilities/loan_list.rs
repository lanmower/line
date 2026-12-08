use core::cell::UnsafeCell;
use core::ops::ControlFlow;
use core::ops::Deref;
use core::pin::Pin;
use core::ptr;
use core::sync::atomic::Ordering;

use crate::platform::RawMutex;
use crate::sync::Mutex;
use crate::sync::RawSyncPrimitivesProvider;

pub struct LoanList<Platform: RawSyncPrimitivesProvider, T>(
    Mutex<Platform, LinkedList<EntryData<Platform, T>>>,
);

pub struct LoanListEntry<'a, Platform: RawSyncPrimitivesProvider, T> {
    node: Node<EntryData<Platform, T>>,
    list: Option<&'a LoanList<Platform, T>>,
    _pin: core::marker::PhantomPinned,
}

impl<'a, Platform: RawSyncPrimitivesProvider, T> LoanListEntry<'a, Platform, T> {
    pub fn new(value: T) -> Self {
        Self {
            node: Node {
                ptrs: UnsafeCell::new(ListPointers::new()),
                data: EntryData {
                    state: <Platform::RawMutex as RawMutex>::INIT,
                    value,
                },
            },
            list: None,
            _pin: core::marker::PhantomPinned,
        }
    }

    pub fn insert(self: Pin<&mut Self>, list: &'a LoanList<Platform, T>) {
        assert!(self.as_ref().list.is_none(), "self is already inserted");

        let this = unsafe { self.get_unchecked_mut() };
        list.insert_node(&this.node);
        this.list = Some(list);
    }

    #[cfg_attr(not(test), expect(dead_code))]
    pub fn remove(self: Pin<&mut Self>) {
        if let Some(list) = self.list {
            list.remove_node(&self.node);
            unsafe { self.get_unchecked_mut().list = None };
        }
    }

    pub fn get(&self) -> &T {
        &self.node.data.value
    }
}

impl<Platform: RawSyncPrimitivesProvider, T> Drop for LoanListEntry<'_, Platform, T> {
    fn drop(&mut self) {
        if let Some(list) = self.list {
            list.remove_node(&self.node);
        }
    }
}

impl<Platform: RawSyncPrimitivesProvider, T> LoanList<Platform, T> {
    pub fn new() -> Self {
        Self(Mutex::new(LinkedList::new()))
    }

    fn insert_node(&self, node: &Node<EntryData<Platform, T>>) {
        node.data
            .state
            .underlying_atomic()
            .store(EntryState::INSERTED.0, Ordering::Relaxed);

        unsafe { self.0.lock().push_back(node) };
    }

    fn remove_node(&self, node: &Node<EntryData<Platform, T>>) {
        loop {
            let v = node
                .data
                .state
                .underlying_atomic()
                .fetch_update(
                    Ordering::SeqCst,
                    Ordering::Acquire,
                    |state| match EntryState(state) {
                        EntryState::LOANED => Some(EntryState::LOANED_OWNER_WAITING.0),
                        EntryState::INSERTED | EntryState::REMOVED | EntryState::REMOVED_WAKING => {
                            None
                        }
                        _ => panic!("invalid state in entry removal: {state}"),
                    },
                )
                .map(EntryState)
                .map_err(EntryState);
            match v {
                Err(EntryState::REMOVED) => {
                    return;
                }
                Err(EntryState::INSERTED) => {
                    let mut list = self.0.lock();
                    if EntryState(node.data.state.underlying_atomic().load(Ordering::Relaxed))
                        != EntryState::INSERTED
                    {
                        continue;
                    }
                    unsafe { list.remove(node) };
                    return;
                }
                Ok(EntryState::LOANED) | Err(EntryState::REMOVED_WAKING) => break,
                r => unreachable!("unexpected {r:?}"),
            }
        }

        loop {
            match EntryState(node.data.state.underlying_atomic().load(Ordering::Acquire)) {
                EntryState::REMOVED => break,
                s @ EntryState::LOANED_OWNER_WAITING => {
                    let _ = node.data.state.block(s.0);
                }
                EntryState::REMOVED_WAKING => {
                    core::hint::spin_loop();
                }
                state => panic!("invalid state waiting for entry removal: {state:?}"),
            }
        }
    }

    pub fn extract_if(
        &self,
        mut f: impl FnMut(&T) -> ControlFlow<bool, bool>,
    ) -> ExtractIf<Platform, T> {
        let mut this = self.0.lock();
        let mut removed = LinkedList::new();
        let mut current = this.head;
        while !current.is_null() {
            let entry = unsafe { &*current };
            current = unsafe { (*entry.ptrs.get()).next };
            if current == this.head {
                current = ptr::null();
            }
            assert_eq!(
                EntryState(entry.data.state.underlying_atomic().load(Ordering::Relaxed)),
                EntryState::INSERTED
            );
            let r = f(&entry.data.value);
            let (ControlFlow::Continue(remove) | ControlFlow::Break(remove)) = r;
            if remove {
                entry
                    .data
                    .state
                    .underlying_atomic()
                    .store(EntryState::LOANED.0, Ordering::Relaxed);
                unsafe {
                    this.remove(entry);
                    removed.push_back(entry);
                }
            }
            if r.is_break() {
                break;
            }
        }
        ExtractIf {
            head: unsafe { removed.into_head() },
        }
    }
}

struct EntryData<Platform: RawSyncPrimitivesProvider, T> {
    state: Platform::RawMutex,
    value: T,
}

#[derive(Copy, Clone, PartialEq, Eq)]
struct EntryState(u32);

impl core::fmt::Debug for EntryState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = match *self {
            Self::INSERTED => "INSERTED",
            Self::LOANED => "LOANED",
            Self::LOANED_OWNER_WAITING => "LOANED_OWNER_WAITING",
            Self::REMOVED_WAKING => "REMOVED_WAKING",
            Self::REMOVED => "REMOVED",
            _ => return write!(f, "UNKNOWN({})", self.0),
        };
        f.write_str(s)
    }
}

impl EntryState {
    const INSERTED: Self = Self(0);
    const LOANED: Self = Self(1);
    const LOANED_OWNER_WAITING: Self = Self(2);
    const REMOVED_WAKING: Self = Self(3);
    const REMOVED: Self = Self(4);
}

pub struct ExtractIf<Platform: RawSyncPrimitivesProvider, T> {
    head: *const Node<EntryData<Platform, T>>,
}

impl<Platform: RawSyncPrimitivesProvider, T> Iterator for ExtractIf<Platform, T> {
    type Item = LoanedEntry<Platform, T>;

    fn next(&mut self) -> Option<Self::Item> {
        let current = self.head;
        if current.is_null() {
            None
        } else {
            self.head = unsafe { (*(*current).ptrs.get()).next };
            Some(LoanedEntry { entry: current })
        }
    }
}

impl<Platform: RawSyncPrimitivesProvider, T> Drop for ExtractIf<Platform, T> {
    fn drop(&mut self) {
        for _ in self {}
    }
}

pub struct LoanedEntry<Platform: RawSyncPrimitivesProvider, T> {
    entry: *const Node<EntryData<Platform, T>>,
}

impl<Platform: RawSyncPrimitivesProvider, T> Deref for LoanedEntry<Platform, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        unsafe { &(*self.entry).data.value }
    }
}

impl<Platform: RawSyncPrimitivesProvider, T> Drop for LoanedEntry<Platform, T> {
    fn drop(&mut self) {
        let entry = unsafe { &*self.entry };
        let state = entry.data.state.underlying_atomic();
        let v = state.fetch_update(
            Ordering::Release,
            Ordering::Acquire,
            |state| match EntryState(state) {
                EntryState::LOANED => Some(EntryState::REMOVED.0),
                EntryState::LOANED_OWNER_WAITING => None,
                _ => panic!("invalid state in removed entry drop: {state}"),
            },
        );
        match v.map(EntryState).map_err(EntryState) {
            Ok(EntryState::LOANED) => {}
            Err(EntryState::LOANED_OWNER_WAITING) => {
                entry
                    .data
                    .state
                    .underlying_atomic()
                    .store(EntryState::REMOVED_WAKING.0, Ordering::Relaxed);
                entry.data.state.wake_one();
                entry
                    .data
                    .state
                    .underlying_atomic()
                    .store(EntryState::REMOVED.0, Ordering::Release);
            }
            s => panic!("invalid state in entry drop: {s:?}"),
        }
    }
}

struct LinkedList<T> {
    head: *const Node<T>,
}

unsafe impl<T: Sync> Send for LinkedList<T> {}
unsafe impl<T: Sync> Sync for LinkedList<T> {}

struct Node<T> {
    ptrs: UnsafeCell<ListPointers<T>>,
    data: T,
}

struct ListPointers<T> {
    next: *const Node<T>,
    prev: *const Node<T>,
}

impl<T> ListPointers<T> {
    fn new() -> Self {
        Self {
            next: core::ptr::null(),
            prev: core::ptr::null(),
        }
    }
}

impl<T> LinkedList<T> {
    fn new() -> Self {
        Self {
            head: core::ptr::null(),
        }
    }

    fn is_empty(&self) -> bool {
        self.head.is_null()
    }

    unsafe fn push_back(&mut self, new: &Node<T>) {
        unsafe {
            if self.is_empty() {
                let ptrs = new.ptrs.get();
                (*ptrs).next = new;
                (*ptrs).prev = new;
                self.head = new;
            } else {
                let cur_inner = (*self.head).ptrs.get();
                let new_inner = new.ptrs.get();
                let old_prev = (*cur_inner).prev;
                (*new_inner).next = self.head;
                (*new_inner).prev = old_prev;
                (*cur_inner).prev = new;
                (*(*old_prev).ptrs.get()).next = new;
            }
        }
    }

    unsafe fn remove(&mut self, node: &Node<T>) {
        unsafe {
            let ptrs = node.ptrs.get();
            let next = (*ptrs).next;
            let prev = (*ptrs).prev;
            if next == node {
                self.head = core::ptr::null();
            } else {
                (*(*next).ptrs.get()).prev = prev;
                (*(*prev).ptrs.get()).next = next;
                if self.head == node {
                    self.head = next;
                }
            }
        }
    }

    unsafe fn into_head(self) -> *const Node<T> {
        if self.is_empty() {
            ptr::null()
        } else {
            let head = self.head;
            unsafe {
                let tail = (*(*head).ptrs.get()).prev;
                (*(*tail).ptrs.get()).next = core::ptr::null();
            }
            head
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use core::{
        ops::ControlFlow,
        pin::pin,
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    use alloc::string::String;

    use super::LoanList;
    use crate::{platform::mock::MockPlatform, utilities::loan_list::LoanListEntry};

    #[test]
    fn test_loan_list_basic() {
        let platform = MockPlatform::new();
        let _line = crate::Line::new(platform);
        let list = LoanList::<MockPlatform, _>::new();

        let mut entry1 = pin!(LoanListEntry::new(42));
        let mut entry2 = pin!(LoanListEntry::new(84));

        entry1.as_mut().insert(&list);
        entry2.as_mut().insert(&list);

        let mut removed = list.extract_if(|&v| ControlFlow::Continue(v == 42));
        let item = removed.next().expect("expected removed item");
        assert_eq!(*item, 42);
        assert!(removed.next().is_none());

        drop(item);
        entry1.remove();

        let mut removed = list.extract_if(|&v| ControlFlow::Continue(v == 84));
        let item = removed.next().expect("expected removed item");
        assert_eq!(*item, 84);
        assert!(removed.next().is_none());
    }

    #[test]
    fn test_loan_list() {
        let platform = MockPlatform::new();
        let _line = crate::Line::new(platform);
        let list = LoanList::<MockPlatform, _>::new();
        let inserted = AtomicUsize::new(0);
        let mut removed = 0;
        let observed_removed = AtomicUsize::new(0);
        let done = AtomicBool::new(false);
        let entries_per_key = 8;
        let n = 8;
        std::thread::scope(|scope| {
            struct Value {
                key: usize,
                str: String,
                removed: AtomicBool,
            }
            for i in 0..n {
                scope.spawn({
                    let list = &list;
                    let inserted = &inserted;
                    let done = &done;
                    let observed_removed = &observed_removed;
                    move || {
                        let mut v = pin!(LoanListEntry::new(Value {
                            key: i / entries_per_key,
                            str: String::from("one"),
                            removed: AtomicBool::new(false),
                        },));
                        v.as_mut().insert(list);
                        if i % 2 == 0 {
                            v.remove();
                            inserted.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                        inserted.fetch_add(1, Ordering::SeqCst);
                        assert_eq!(v.get().str, "one");
                        while !done.load(Ordering::SeqCst) {
                            std::thread::yield_now();
                        }
                        if v.get().removed.load(Ordering::SeqCst) {
                            observed_removed.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                });
            }
            while inserted.load(Ordering::SeqCst) < n {
                std::thread::yield_now();
            }
            let items = list.extract_if(|v| ControlFlow::Continue(v.key == 0));
            for item in items {
                item.removed.store(true, Ordering::SeqCst);
                removed += 1;
            }
            done.store(true, Ordering::SeqCst);
        });
        let observed_removed = observed_removed.into_inner();
        assert_eq!(removed, observed_removed);
        assert_eq!(removed, entries_per_key / 2);
    }
}
