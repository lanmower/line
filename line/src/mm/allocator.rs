use core::{
    alloc::{GlobalAlloc, Layout},
    ptr::NonNull,
};

use buddy_system_allocator::LockedHeapWithRescue;
use slabmalloc::{AllocationError, Allocator, LargeObjectPage, ObjectPage, ZoneAllocator};
use spin::mutex::SpinMutex;

pub trait MemoryProvider {
    fn alloc(layout: &Layout) -> Option<(usize, usize)>;

    unsafe fn free(addr: usize);

    unsafe fn release_pages(_addr: usize, _len: usize) {}
}

pub struct SafeZoneAllocator<'a, const ORDER: usize, M: MemoryProvider> {
    buddy_allocator: LockedHeapWithRescue<ORDER>,
    slab_allocator: SpinMutex<ZoneAllocator<'a>>,
    memory_provider: core::marker::PhantomData<M>,
}

impl<const ORDER: usize, M: MemoryProvider> Default for SafeZoneAllocator<'_, ORDER, M> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const ORDER: usize, M: MemoryProvider> SafeZoneAllocator<'_, ORDER, M> {
    const PAGE_SIZE: usize = 4096;
    const BASE_PAGE_SIZE: usize = 4096;
    const LARGE_PAGE_SIZE: usize = 2 * 1024 * 1024;
    const RELEASE_MIN_SIZE: usize = 256 * 1024;
    const BASE_PAGE_SIZE_ORDER: u32 = (Self::BASE_PAGE_SIZE / Self::PAGE_SIZE).trailing_zeros();
    const LARGE_PAGE_SIZE_ORDER: u32 = (Self::LARGE_PAGE_SIZE / Self::PAGE_SIZE).trailing_zeros();

    pub const fn new() -> Self {
        Self {
            buddy_allocator: LockedHeapWithRescue::new(|heap, layout| {
                let page_aligned_size = layout.size().next_power_of_two();
                if page_aligned_size.trailing_zeros() as usize >= ORDER {
                    return;
                }
                let Ok(layout) = Layout::from_size_align(page_aligned_size, page_aligned_size)
                else {
                    unreachable!();
                };
                if let Some((start, size)) = M::alloc(&layout) {
                    unsafe { heap.add_to_heap(start, start + size) };
                }
            }),
            slab_allocator: SpinMutex::new(ZoneAllocator::new()),
            memory_provider: core::marker::PhantomData,
        }
    }

    pub unsafe fn fill_pages(&self, addr: usize, size: usize) {
        unsafe { self.buddy_allocator.lock().add_to_heap(addr, addr + size) };
    }

    fn alloc_page(&self) -> Option<&'static mut ObjectPage<'static>> {
        self.allocate_pages(Self::BASE_PAGE_SIZE_ORDER).map(|r| {
            if (r as usize).is_multiple_of(core::mem::align_of::<ObjectPage<'static>>()) {
                unsafe { &mut *r.cast() }
            } else {
                unreachable!()
            }
        })
    }

    fn alloc_large_page(&self) -> Option<&'static mut LargeObjectPage<'static>> {
        self.allocate_pages(Self::LARGE_PAGE_SIZE_ORDER).map(|r| {
            if (r as usize).is_multiple_of(core::mem::align_of::<LargeObjectPage<'static>>()) {
                unsafe { &mut *r.cast() }
            } else {
                unreachable!()
            }
        })
    }

    pub fn allocate_pages(&self, order: u32) -> Option<*mut u8> {
        let ptr = unsafe {
            self.buddy_allocator.alloc(
                Layout::from_size_align(
                    Self::BASE_PAGE_SIZE << order,
                    Self::BASE_PAGE_SIZE << order,
                )
                .ok()?,
            )
        };
        if ptr.is_null() { None } else { Some(ptr) }
    }

    pub unsafe fn free_pages(&self, ptr: *mut u8, order: u32) {
        assert!(order as usize <= ORDER);
        unsafe {
            self.buddy_allocator.dealloc(
                ptr,
                Layout::from_size_align(
                    Self::BASE_PAGE_SIZE << order,
                    Self::BASE_PAGE_SIZE << order,
                )
                .unwrap(),
            );
        };
    }
}

#[doc(hidden)]
pub fn slab_allocator_code_addrs() -> [usize; 4] {
    [
        <ZoneAllocator<'static> as Allocator<'static>>::allocate as *const () as usize,
        <ZoneAllocator<'static> as Allocator<'static>>::deallocate as *const () as usize,
        <ZoneAllocator<'static> as Allocator<'static>>::refill as *const () as usize,
        <ZoneAllocator<'static> as Allocator<'static>>::refill_large as *const () as usize,
    ]
}

#[doc(hidden)]
pub fn buddy_allocator_code_addrs<const ORDER: usize>() -> [usize; 4] {
    [
        buddy_system_allocator::Heap::<ORDER>::alloc as *const () as usize,
        buddy_system_allocator::Heap::<ORDER>::dealloc as *const () as usize,
        <buddy_system_allocator::LockedHeapWithRescue<ORDER> as GlobalAlloc>::alloc as *const ()
            as usize,
        <buddy_system_allocator::LockedHeapWithRescue<ORDER> as GlobalAlloc>::dealloc as *const ()
            as usize,
    ]
}

unsafe impl<const ORDER: usize, M: MemoryProvider> GlobalAlloc
    for SafeZoneAllocator<'static, ORDER, M>
{
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        match layout.size() {
            Self::BASE_PAGE_SIZE => self
                .allocate_pages(Self::BASE_PAGE_SIZE_ORDER)
                .expect("allocate page"),
            Self::LARGE_PAGE_SIZE => self
                .allocate_pages(Self::LARGE_PAGE_SIZE_ORDER)
                .expect("allocate large page"),
            0..=ZoneAllocator::MAX_ALLOC_SIZE => {
                let mut zone_allocator = self.slab_allocator.lock();
                match zone_allocator.allocate(layout) {
                    Ok(ptr) => ptr.as_ptr(),
                    Err(AllocationError::OutOfMemory) => {
                        if layout.size() <= ZoneAllocator::MAX_BASE_ALLOC_SIZE {
                            self.alloc_page().map_or(core::ptr::null_mut(), |page| {
                                assert!(
                                    unsafe { zone_allocator.refill(layout, page) }.is_ok(),
                                    "SafeZoneAllocator: refill failed"
                                );
                                let Ok(ptr) = zone_allocator.allocate(layout) else {
                                    panic!("SafeZoneAllocator: allocate failed right after refill");
                                };
                                ptr.as_ptr()
                            })
                        } else {
                            self.alloc_large_page()
                                .map_or(core::ptr::null_mut(), |large_page| {
                                    if unsafe { zone_allocator.refill_large(layout, large_page) }
                                        .is_err()
                                    {
                                        panic!("SafeZoneAllocator: refill_large failed");
                                    }
                                    let Ok(ptr) = zone_allocator.allocate(layout) else {
                                        panic!(
                                            "SafeZoneAllocator: allocate failed right after refill_large"
                                        );
                                    };
                                    ptr.as_ptr()
                                })
                        }
                    }
                    Err(AllocationError::InvalidLayout) => {
                        panic!("SafeZoneAllocator: invalid layout");
                    }
                }
            }
            _ => unsafe { self.buddy_allocator.alloc(layout) },
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: core::alloc::Layout) {
        match layout.size() {
            Self::BASE_PAGE_SIZE | Self::LARGE_PAGE_SIZE => unsafe {
                self.buddy_allocator.dealloc(ptr, layout);
            },

            0..=ZoneAllocator::MAX_ALLOC_SIZE => {
                if let Some(ptr) = NonNull::new(ptr) {
                    assert!(
                        self.slab_allocator.lock().deallocate(ptr, layout).is_ok(),
                        "SafeZoneAllocator: failed to deallocate"
                    );
                }
            }
            size => unsafe {
                if size >= Self::RELEASE_MIN_SIZE {
                    let block = size.next_power_of_two();
                    M::release_pages(ptr as usize + Self::PAGE_SIZE, block - Self::PAGE_SIZE);
                }
                self.buddy_allocator.dealloc(ptr, layout);
            },
        }
    }
}
