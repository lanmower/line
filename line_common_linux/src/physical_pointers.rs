use crate::vmap::{
    GlobalVmapManager, PhysPageAddr, PhysPageMapInfo, PhysPageMapPermissions, PhysPointerError,
    VmapManager,
};
use core::marker::PhantomData;
use zerocopy::{FromBytes, IntoBytes};

type MapInfoOf<V, const ALIGN: usize> =
    <<V as GlobalVmapManager<ALIGN>>::Manager as VmapManager<ALIGN>>::MapInfo;

fn box_new_zeroed<T: FromBytes>() -> alloc::boxed::Box<T> {
    assert!(
        core::mem::size_of::<T>() > 0,
        "box_new_zeroed does not support zero-sized types"
    );
    let layout = core::alloc::Layout::new::<T>();
    let ptr = unsafe { alloc::alloc::alloc_zeroed(layout) }.cast::<T>();
    if ptr.is_null() {
        alloc::alloc::handle_alloc_error(layout);
    }
    unsafe { alloc::boxed::Box::from_raw(ptr) }
}

#[inline]
fn align_down(address: usize, align: usize) -> usize {
    address & !(align - 1)
}

#[repr(C)]
pub struct PhysMutPtr<T, const ALIGN: usize, V: GlobalVmapManager<ALIGN>> {
    pages: alloc::boxed::Box<[PhysPageAddr<ALIGN>]>,
    offset: usize,
    count: usize,
    _type: PhantomData<T>,
    _vmap: PhantomData<V>,
}

impl<T, const ALIGN: usize, V> PhysMutPtr<T, ALIGN, V>
where
    V: GlobalVmapManager<ALIGN>,
{
    const ASSERT_NON_ZST: () = assert!(
        core::mem::size_of::<T>() != 0,
        "PhysMutPtr does not support zero-sized types"
    );

    pub fn new(pages: &[PhysPageAddr<ALIGN>], offset: usize) -> Result<Self, PhysPointerError> {
        Self::from_boxed(pages.into(), offset)
    }

    fn from_boxed(
        pages: alloc::boxed::Box<[PhysPageAddr<ALIGN>]>,
        offset: usize,
    ) -> Result<Self, PhysPointerError> {
        let () = Self::ASSERT_NON_ZST;
        if offset >= ALIGN {
            return Err(PhysPointerError::InvalidBaseOffset(offset, ALIGN));
        }
        let size = if pages.is_empty() {
            0
        } else {
            pages
                .len()
                .checked_mul(ALIGN)
                .ok_or(PhysPointerError::Overflow)?
                - offset
        };
        if size < core::mem::size_of::<T>() {
            return Err(PhysPointerError::InsufficientPhysicalPages(
                size,
                core::mem::size_of::<T>(),
            ));
        }
        V::manager().validate_unowned(&pages)?;
        Ok(Self {
            offset,
            count: size / core::mem::size_of::<T>(),
            pages,
            _type: PhantomData,
            _vmap: PhantomData,
        })
    }

    pub fn with_contiguous_pages(pa: usize, bytes: usize) -> Result<Self, PhysPointerError> {
        if bytes < core::mem::size_of::<T>() {
            return Err(PhysPointerError::InsufficientPhysicalPages(
                bytes,
                core::mem::size_of::<T>(),
            ));
        }
        let start_page = align_down(pa, ALIGN);
        let end_page = pa
            .checked_add(bytes)
            .and_then(|end| end.checked_next_multiple_of(ALIGN))
            .ok_or(PhysPointerError::Overflow)?;
        let span = end_page
            .checked_sub(start_page)
            .ok_or(PhysPointerError::Overflow)?;
        let mut pages = alloc::vec::Vec::with_capacity(span / ALIGN);
        let mut current_page = start_page;
        while current_page < end_page {
            pages.push(
                PhysPageAddr::<ALIGN>::new(current_page)
                    .ok_or(PhysPointerError::InvalidPhysicalAddress(current_page))?,
            );
            current_page = current_page
                .checked_add(ALIGN)
                .ok_or(PhysPointerError::Overflow)?;
        }
        Self::from_boxed(pages.into_boxed_slice(), pa - start_page)
    }

    pub fn with_usize(pa: usize) -> Result<Self, PhysPointerError> {
        Self::with_contiguous_pages(pa, core::mem::size_of::<T>())
    }

    pub fn read_at_offset(&self, count: usize) -> Result<alloc::boxed::Box<T>, PhysPointerError>
    where
        T: FromBytes,
    {
        if count >= self.count {
            return Err(PhysPointerError::IndexOutOfBounds(count, self.count));
        }
        let guard = self.map_and_get_ptr_guard(
            count,
            core::mem::size_of::<T>(),
            PhysPageMapPermissions::READ,
        )?;
        let mut boxed = box_new_zeroed::<T>();
        unsafe { guard.copy_out(core::ptr::from_mut::<T>(boxed.as_mut()).cast::<u8>())? };
        Ok(boxed)
    }

    pub fn read_slice_at_offset(
        &self,
        count: usize,
        values: &mut [T],
    ) -> Result<(), PhysPointerError>
    where
        T: FromBytes,
    {
        if count
            .checked_add(values.len())
            .is_none_or(|end| end > self.count)
        {
            return Err(PhysPointerError::IndexOutOfBounds(count, self.count));
        }
        if values.is_empty() {
            if count >= self.count {
                return Err(PhysPointerError::IndexOutOfBounds(count, self.count));
            }
            return Ok(());
        }
        let guard = self.map_and_get_ptr_guard(
            count,
            core::mem::size_of_val(values),
            PhysPageMapPermissions::READ,
        )?;
        unsafe { guard.copy_out(values.as_mut_ptr().cast::<u8>())? };
        Ok(())
    }

    pub fn write_at_offset(&self, count: usize, value: T) -> Result<(), PhysPointerError>
    where
        T: IntoBytes,
    {
        if count >= self.count {
            return Err(PhysPointerError::IndexOutOfBounds(count, self.count));
        }
        let guard = self.map_and_get_ptr_guard(
            count,
            core::mem::size_of::<T>(),
            PhysPageMapPermissions::READ | PhysPageMapPermissions::WRITE,
        )?;
        unsafe { guard.copy_in(core::ptr::from_ref(&value).cast::<u8>())? };
        Ok(())
    }

    pub fn write_slice_at_offset(&self, count: usize, values: &[T]) -> Result<(), PhysPointerError>
    where
        T: IntoBytes,
    {
        if count
            .checked_add(values.len())
            .is_none_or(|end| end > self.count)
        {
            return Err(PhysPointerError::IndexOutOfBounds(count, self.count));
        }
        if values.is_empty() {
            if count >= self.count {
                return Err(PhysPointerError::IndexOutOfBounds(count, self.count));
            }
            return Ok(());
        }
        let guard = self.map_and_get_ptr_guard(
            count,
            core::mem::size_of_val(values),
            PhysPageMapPermissions::READ | PhysPageMapPermissions::WRITE,
        )?;
        unsafe { guard.copy_in(values.as_ptr().cast::<u8>())? };
        Ok(())
    }

    fn map_and_get_ptr_guard(
        &self,
        count: usize,
        size: usize,
        perms: PhysPageMapPermissions,
    ) -> Result<MappedGuard<'_, T, ALIGN, V>, PhysPointerError> {
        let skip = self
            .offset
            .checked_add(
                count
                    .checked_mul(core::mem::size_of::<T>())
                    .ok_or(PhysPointerError::Overflow)?,
            )
            .ok_or(PhysPointerError::Overflow)?;
        let start = skip / ALIGN;
        let end = skip
            .checked_add(size)
            .ok_or(PhysPointerError::Overflow)?
            .div_ceil(ALIGN);
        let map_info = self.map_range(start, end, perms)?;
        let ptr = map_info.base().wrapping_add(skip % ALIGN).cast::<T>();
        Ok(MappedGuard {
            map_info: Some(map_info),
            ptr,
            size,
            _owner: PhantomData,
        })
    }

    fn map_range(
        &self,
        start: usize,
        end: usize,
        perms: PhysPageMapPermissions,
    ) -> Result<MapInfoOf<V, ALIGN>, PhysPointerError> {
        if start >= end || end > self.pages.len() {
            return Err(PhysPointerError::IndexOutOfBounds(end, self.pages.len()));
        }
        let accept_perms = PhysPageMapPermissions::READ | PhysPageMapPermissions::WRITE;
        if perms.bits() & !accept_perms.bits() != 0 {
            return Err(PhysPointerError::UnsupportedPermissions(perms.bits()));
        }
        let sub_pages = &self.pages[start..end];
        unsafe { V::manager().vmap(sub_pages, perms) }
    }
}

struct MappedGuard<'a, T, const ALIGN: usize, V: GlobalVmapManager<ALIGN>> {
    map_info: Option<MapInfoOf<V, ALIGN>>,
    ptr: *mut T,
    size: usize,
    _owner: PhantomData<&'a PhysMutPtr<T, ALIGN, V>>,
}

impl<T, const ALIGN: usize, V: GlobalVmapManager<ALIGN>> MappedGuard<'_, T, ALIGN, V> {
    unsafe fn copy_out(&self, dst: *mut u8) -> Result<(), PhysPointerError> {
        let result = unsafe {
            line::mm::exception_table::memcpy_fallible(dst, self.ptr.cast::<u8>(), self.size)
        };
        debug_assert!(result.is_ok(), "fault reading from mapped physical page");
        result.map_err(|_| PhysPointerError::CopyFailed)
    }

    unsafe fn copy_in(&self, src: *const u8) -> Result<(), PhysPointerError> {
        let result = unsafe {
            line::mm::exception_table::memcpy_fallible(self.ptr.cast::<u8>(), src, self.size)
        };
        debug_assert!(result.is_ok(), "fault writing to mapped physical page");
        result.map_err(|_| PhysPointerError::CopyFailed)
    }
}

impl<T, const ALIGN: usize, V: GlobalVmapManager<ALIGN>> Drop for MappedGuard<'_, T, ALIGN, V> {
    fn drop(&mut self) {
        if let Some(map_info) = self.map_info.take() {
            let _ = unsafe { V::manager().vunmap(map_info) };
        }
    }
}

impl<T, const ALIGN: usize, V: GlobalVmapManager<ALIGN>> core::fmt::Debug
    for PhysMutPtr<T, ALIGN, V>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PhysMutPtr")
            .field("pages[0]", &self.pages.first().map_or(0, |p| p.as_usize()))
            .field("offset", &self.offset)
            .finish_non_exhaustive()
    }
}

#[repr(C)]
pub struct PhysConstPtr<T, const ALIGN: usize, V: GlobalVmapManager<ALIGN>> {
    inner: PhysMutPtr<T, ALIGN, V>,
}

impl<T: FromBytes, const ALIGN: usize, V> PhysConstPtr<T, ALIGN, V>
where
    V: GlobalVmapManager<ALIGN>,
{
    pub fn new(pages: &[PhysPageAddr<ALIGN>], offset: usize) -> Result<Self, PhysPointerError> {
        Ok(Self {
            inner: PhysMutPtr::new(pages, offset)?,
        })
    }

    pub fn with_contiguous_pages(pa: usize, bytes: usize) -> Result<Self, PhysPointerError> {
        Ok(Self {
            inner: PhysMutPtr::with_contiguous_pages(pa, bytes)?,
        })
    }

    pub fn with_usize(pa: usize) -> Result<Self, PhysPointerError> {
        Ok(Self {
            inner: PhysMutPtr::with_usize(pa)?,
        })
    }

    pub fn read_at_offset(&self, count: usize) -> Result<alloc::boxed::Box<T>, PhysPointerError>
    where
        T: FromBytes,
    {
        self.inner.read_at_offset(count)
    }

    pub fn read_slice_at_offset(
        &self,
        count: usize,
        values: &mut [T],
    ) -> Result<(), PhysPointerError>
    where
        T: FromBytes,
    {
        self.inner.read_slice_at_offset(count, values)
    }
}

impl<T, const ALIGN: usize, V: GlobalVmapManager<ALIGN>> core::fmt::Debug
    for PhysConstPtr<T, ALIGN, V>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PhysConstPtr")
            .field(
                "pages[0]",
                &self.inner.pages.first().map_or(0, |p| p.as_usize()),
            )
            .field("offset", &self.inner.offset)
            .finish_non_exhaustive()
    }
}
