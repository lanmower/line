use crate::mm::exception_table::memcpy_fallible;
use crate::platform::{RawConstPointer, RawMutPointer};
use zerocopy::{FromBytes, IntoBytes};

pub trait ValidateAccess {
    fn validate<T>(ptr: *mut T) -> Option<*mut T>;
    fn validate_slice<T>(ptr: *mut [T]) -> Option<*mut T>;

    #[inline]
    fn with_user_memory_access<R>(f: impl FnOnce() -> R) -> R {
        f()
    }
}

pub struct NoValidation;

impl ValidateAccess for NoValidation {
    fn validate<T>(ptr: *mut T) -> Option<*mut T> {
        Some(ptr)
    }
    fn validate_slice<T>(ptr: *mut [T]) -> Option<*mut T> {
        Some(ptr.cast())
    }
}

#[derive(FromBytes, IntoBytes)]
#[repr(transparent)]
pub struct UserConstPtr<V, T: Sized> {
    inner: usize,
    _phantom_ptr: core::marker::PhantomData<*const T>,
    _validator: core::marker::PhantomData<V>,
}

impl<V: ValidateAccess, T> UserConstPtr<V, T> {
    pub fn from_ptr(ptr: *const T) -> Self {
        Self {
            inner: ptr.expose_provenance(),
            _phantom_ptr: core::marker::PhantomData,
            _validator: core::marker::PhantomData,
        }
    }

    fn as_ptr(&self) -> *const T {
        core::ptr::with_exposed_provenance(self.inner)
    }
}

impl<V, T> Clone for UserConstPtr<V, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<V, T> Copy for UserConstPtr<V, T> {}

impl<V, T> core::fmt::Debug for UserConstPtr<V, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("UserConstPtr").field(&self.inner).finish()
    }
}

fn read_at_offset<V: ValidateAccess, T: FromBytes>(ptr: *const T, count: isize) -> Option<T> {
    let src = ptr.wrapping_add(usize::try_from(count).ok()?);
    let src = V::validate(src.cast_mut())?.cast_const();
    V::with_user_memory_access(|| {
        let val = unsafe {
            match size_of::<T>() {
                1 => core::mem::transmute_copy(
                    &crate::mm::exception_table::read_u8_fallible(src.cast()).ok()?,
                ),
                2 => core::mem::transmute_copy(
                    &crate::mm::exception_table::read_u16_fallible(src.cast()).ok()?,
                ),
                4 => core::mem::transmute_copy(
                    &crate::mm::exception_table::read_u32_fallible(src.cast()).ok()?,
                ),
                #[cfg(target_pointer_width = "64")]
                8 => core::mem::transmute_copy(
                    &crate::mm::exception_table::read_u64_fallible(src.cast()).ok()?,
                ),
                _ => {
                    let mut data = core::mem::MaybeUninit::<T>::uninit();
                    memcpy_fallible(
                        data.as_mut_ptr().cast(),
                        src.cast(),
                        core::mem::size_of::<T>(),
                    )
                    .ok()?;

                    data.assume_init()
                }
            }
        };
        Some(val)
    })
}

fn to_owned_slice<V: ValidateAccess, T: FromBytes>(
    ptr: *const T,
    len: usize,
) -> Option<alloc::boxed::Box<[T]>> {
    if len == 0 {
        return Some(alloc::boxed::Box::new([]));
    }
    let ptr = V::validate_slice(core::ptr::slice_from_raw_parts(ptr, len).cast_mut())?.cast_const();
    let mut data = alloc::boxed::Box::<[T]>::new_uninit_slice(len);
    V::with_user_memory_access(|| unsafe {
        memcpy_fallible(
            data.as_mut_ptr().cast(),
            ptr.cast(),
            len * core::mem::size_of::<T>(),
        )
    })
    .ok()?;
    Some(unsafe { data.assume_init() })
}

impl<V: ValidateAccess, T: FromBytes> RawConstPointer<T> for UserConstPtr<V, T> {
    fn read_at_offset(self, count: isize) -> Option<T> {
        read_at_offset::<V, T>(self.as_ptr(), count)
    }

    fn to_owned_slice(self, len: usize) -> Option<alloc::boxed::Box<[T]>> {
        to_owned_slice::<V, T>(self.as_ptr(), len)
    }

    fn as_usize(&self) -> usize {
        self.inner
    }
    fn from_usize(addr: usize) -> Self {
        Self {
            inner: addr,
            _phantom_ptr: core::marker::PhantomData,
            _validator: core::marker::PhantomData,
        }
    }
}

#[derive(FromBytes, IntoBytes)]
#[repr(transparent)]
pub struct UserMutPtr<V, T: Sized> {
    inner: usize,
    _phantom_ptr: core::marker::PhantomData<*mut T>,
    _validator: core::marker::PhantomData<V>,
}

impl<V: ValidateAccess, T> UserMutPtr<V, T> {
    pub fn from_ptr(ptr: *mut T) -> Self {
        Self {
            inner: ptr.expose_provenance(),
            _phantom_ptr: core::marker::PhantomData,
            _validator: core::marker::PhantomData,
        }
    }

    fn as_ptr(&self) -> *mut T {
        core::ptr::with_exposed_provenance_mut(self.inner)
    }
}

impl<V, T> core::fmt::Debug for UserMutPtr<V, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("UserMutPtr").field(&self.inner).finish()
    }
}

impl<V, T> Clone for UserMutPtr<V, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<V, T> Copy for UserMutPtr<V, T> {}

impl<V: ValidateAccess, T: FromBytes> RawConstPointer<T> for UserMutPtr<V, T> {
    fn read_at_offset(self, count: isize) -> Option<T> {
        read_at_offset::<V, T>(self.as_ptr().cast_const(), count)
    }

    fn to_owned_slice(self, len: usize) -> Option<alloc::boxed::Box<[T]>> {
        to_owned_slice::<V, T>(self.as_ptr().cast_const(), len)
    }

    fn as_usize(&self) -> usize {
        self.inner
    }
    fn from_usize(addr: usize) -> Self {
        Self {
            inner: addr,
            _phantom_ptr: core::marker::PhantomData,
            _validator: core::marker::PhantomData,
        }
    }
}

impl<V: ValidateAccess, T: FromBytes + IntoBytes> RawMutPointer<T> for UserMutPtr<V, T> {
    fn write_at_offset(self, count: isize, value: T) -> Option<()> {
        let dst = self.as_ptr().wrapping_add(usize::try_from(count).ok()?);
        let dst = V::validate(dst)?;
        V::with_user_memory_access(|| unsafe {
            match size_of::<T>() {
                1 => crate::mm::exception_table::write_u8_fallible(
                    dst.cast(),
                    core::mem::transmute_copy(&value),
                ),
                2 => crate::mm::exception_table::write_u16_fallible(
                    dst.cast(),
                    core::mem::transmute_copy(&value),
                ),
                4 => crate::mm::exception_table::write_u32_fallible(
                    dst.cast(),
                    core::mem::transmute_copy(&value),
                ),
                #[cfg(target_pointer_width = "64")]
                8 => crate::mm::exception_table::write_u64_fallible(
                    dst.cast(),
                    core::mem::transmute_copy(&value),
                ),
                _ => memcpy_fallible(
                    dst.cast(),
                    (&raw const value).cast(),
                    core::mem::size_of::<T>(),
                ),
            }
        })
        .ok()
    }

    fn compare_exchange_at_offset(self, count: isize, current: T, new: T) -> Option<Result<T, T>> {
        if size_of::<T>() != 4 {
            return None;
        }
        let dst = self.as_ptr().wrapping_add(usize::try_from(count).ok()?);
        let dst = V::validate(dst)?;
        if !(dst as usize).is_multiple_of(align_of::<u32>()) {
            return None;
        }
        V::with_user_memory_access(|| unsafe {
            let cur: u32 = core::mem::transmute_copy(&current);
            let nxt: u32 = core::mem::transmute_copy(&new);
            let atomic = &*dst.cast::<core::sync::atomic::AtomicU32>();
            match atomic.compare_exchange(
                cur,
                nxt,
                core::sync::atomic::Ordering::SeqCst,
                core::sync::atomic::Ordering::SeqCst,
            ) {
                Ok(v) => Ok(core::mem::transmute_copy::<u32, T>(&v)),
                Err(v) => Err(core::mem::transmute_copy::<u32, T>(&v)),
            }
        })
        .into()
    }

    fn mutate_subslice_with<R>(
        self,
        _range: impl core::ops::RangeBounds<isize>,
        _f: impl FnOnce(&mut [T]) -> R,
    ) -> Option<R> {
        unimplemented!("use write_slice_at_offset instead")
    }

    fn write_slice_at_offset(self, count: isize, values: &[T]) -> Option<()>
    where
        T: Clone,
    {
        if values.is_empty() {
            return Some(());
        }
        let dst = self.as_ptr().wrapping_add(usize::try_from(count).ok()?);
        let dst = V::validate_slice(core::ptr::slice_from_raw_parts_mut(dst, values.len()))?;
        V::with_user_memory_access(|| unsafe {
            memcpy_fallible(dst.cast(), values.as_ptr().cast(), size_of_val(values))
        })
        .ok()
    }

    fn copy_from_slice(self, start_offset: usize, buf: &[T]) -> Option<()>
    where
        T: Copy,
    {
        if buf.is_empty() {
            return Some(());
        }
        let dst = self.as_ptr().wrapping_add(start_offset);
        let dst = V::validate_slice(core::ptr::slice_from_raw_parts_mut(dst, buf.len()))?;
        V::with_user_memory_access(|| unsafe {
            memcpy_fallible(dst.cast(), buf.as_ptr().cast(), size_of_val(buf))
        })
        .ok()
    }

    fn fill_at_offset(self, count: isize, len: usize, value: T) -> Option<()>
    where
        T: Clone,
    {
        if len == 0 {
            return Some(());
        }
        if size_of::<T>() == 1 {
            let value_byte = unsafe { *(&raw const value).cast::<u8>() };
            if value_byte == 0 {
                let dst = self.as_ptr().wrapping_add(usize::try_from(count).ok()?);
                let dst = V::validate_slice(core::ptr::slice_from_raw_parts_mut(dst, len))?;
                return V::with_user_memory_access(|| unsafe {
                    crate::mm::exception_table::memset_fallible(dst.cast(), len)
                })
                .ok();
            }
        }
        for offset in count..count.checked_add_unsigned(len)? {
            self.write_at_offset(offset, value.clone())?;
        }
        Some(())
    }
}
