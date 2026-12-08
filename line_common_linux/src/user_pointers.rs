use line::platform::{RawConstPointer, RawMutPointer, RawPointerProvider};
use zerocopy::{FromBytes, IntoBytes};

#[derive(FromBytes, IntoBytes)]
#[repr(transparent)]
pub struct UserPtr<T: Sized> {
    addr: usize,
    _phantom: core::marker::PhantomData<*const T>,
}

impl<T> UserPtr<T> {
    pub fn from_usize(addr: usize) -> Self {
        Self {
            addr,
            _phantom: core::marker::PhantomData,
        }
    }

    pub fn from_ptr(ptr: *const T) -> Self {
        Self::from_usize(ptr.expose_provenance())
    }

    pub fn as_usize(&self) -> usize {
        self.addr
    }

    pub fn is_null(&self) -> bool {
        self.addr == 0
    }

    pub fn cast<U>(self) -> UserPtr<U> {
        UserPtr::from_usize(self.addr)
    }
}

impl<T> Clone for UserPtr<T> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<T> Copy for UserPtr<T> {}
impl<T> core::fmt::Debug for UserPtr<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("UserPtr").field(&self.addr).finish()
    }
}

impl<T: FromBytes> UserPtr<T> {
    pub fn from_platform_ptr<P: RawPointerProvider>(ptr: P::RawConstPointer<T>) -> Self {
        Self::from_usize(ptr.as_usize())
    }

    pub fn to_platform_ptr<P: RawPointerProvider>(self) -> P::RawConstPointer<T> {
        <P::RawConstPointer<T> as RawConstPointer<T>>::from_usize(self.addr)
    }

    pub fn read_at_offset<P: RawPointerProvider>(self, count: isize) -> Option<T> {
        self.to_platform_ptr::<P>().read_at_offset(count)
    }

    pub fn to_owned_slice<P: RawPointerProvider>(
        self,
        len: usize,
    ) -> Option<alloc::boxed::Box<[T]>> {
        self.to_platform_ptr::<P>().to_owned_slice(len)
    }
}

impl UserPtr<core::ffi::c_char> {
    pub fn to_cstring<P: RawPointerProvider>(self) -> Option<alloc::ffi::CString> {
        self.to_platform_ptr::<P>().to_cstring()
    }
}

#[derive(FromBytes, IntoBytes)]
#[repr(transparent)]
pub struct UserPtrMut<T: Sized> {
    addr: usize,
    _phantom: core::marker::PhantomData<*mut T>,
}

impl<T> UserPtrMut<T> {
    pub fn from_usize(addr: usize) -> Self {
        Self {
            addr,
            _phantom: core::marker::PhantomData,
        }
    }

    pub fn from_ptr(ptr: *mut T) -> Self {
        Self::from_usize(ptr.expose_provenance())
    }

    pub fn as_usize(&self) -> usize {
        self.addr
    }

    pub fn is_null(&self) -> bool {
        self.addr == 0
    }

    pub fn cast<U>(self) -> UserPtrMut<U> {
        UserPtrMut::from_usize(self.addr)
    }
}

impl<T> Clone for UserPtrMut<T> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<T> Copy for UserPtrMut<T> {}
impl<T> core::fmt::Debug for UserPtrMut<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("UserPtrMut").field(&self.addr).finish()
    }
}

impl<T: FromBytes + IntoBytes> UserPtrMut<T> {
    pub fn from_platform_ptr<P: RawPointerProvider>(ptr: P::RawMutPointer<T>) -> Self {
        Self::from_usize(ptr.as_usize())
    }

    pub fn to_platform_ptr<P: RawPointerProvider>(self) -> P::RawMutPointer<T> {
        <P::RawMutPointer<T> as RawConstPointer<T>>::from_usize(self.addr)
    }

    pub fn read_at_offset<P: RawPointerProvider>(self, count: isize) -> Option<T> {
        self.to_platform_ptr::<P>().read_at_offset(count)
    }

    pub fn to_owned_slice<P: RawPointerProvider>(
        self,
        len: usize,
    ) -> Option<alloc::boxed::Box<[T]>> {
        self.to_platform_ptr::<P>().to_owned_slice(len)
    }

    #[must_use]
    pub fn write_at_offset<P: RawPointerProvider>(self, count: isize, value: T) -> Option<()> {
        self.to_platform_ptr::<P>().write_at_offset(count, value)
    }

    #[must_use]
    pub fn write_slice_at_offset<P: RawPointerProvider>(
        self,
        count: isize,
        values: &[T],
    ) -> Option<()>
    where
        T: Clone,
    {
        self.to_platform_ptr::<P>()
            .write_slice_at_offset(count, values)
    }

    #[must_use]
    pub fn copy_from_slice<P: RawPointerProvider>(
        self,
        start_offset: usize,
        buf: &[T],
    ) -> Option<()>
    where
        T: Copy,
    {
        self.to_platform_ptr::<P>()
            .copy_from_slice(start_offset, buf)
    }
}
