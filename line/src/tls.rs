use crate::platform::ThreadLocalStorageProvider;
use alloc::boxed::Box;
use core::cell::Cell;
use core::marker::PhantomData;
use core::ptr;
use core::sync::atomic::AtomicU8;

#[macro_export]
macro_rules! shim_thread_local {
    (#[platform = $platform:ty] static $name:ident: $ty:ty;) => {
        static $name: $crate::tls::TlsKey<$ty, $platform> =
            unsafe { $crate::tls::TlsKey::new_unchecked() };
    };
}

pub struct TlsKey<T, Platform> {
    _dummy: AtomicU8,
    _phantom: PhantomData<fn(T, &Platform) -> T>,
}

#[repr(C)]
struct Tls<T: 'static, Platform: 'static> {
    key: &'static TlsKey<T, Platform>,
    users: Cell<usize>,
    data: T,
}

impl<T: 'static, Platform: ThreadLocalStorageProvider> TlsKey<T, Platform> {
    #[doc(hidden)]
    pub const unsafe fn new_unchecked() -> Self {
        Self {
            _dummy: AtomicU8::new(0),
            _phantom: PhantomData,
        }
    }

    pub fn init(&'static self, value: T) {
        let tls = Box::new(Tls {
            key: self,
            users: 0.into(),
            data: value,
        });
        unsafe {
            let old_tls = Platform::replace_thread_local_storage(Box::into_raw(tls).cast());
            if !old_tls.is_null() {
                let _value = Box::from_raw(
                    Platform::replace_thread_local_storage(old_tls).cast::<Tls<T, Platform>>(),
                );
                panic!("tls is already in use on this thread");
            }
        }
    }

    pub fn deinit(&'static self) -> T {
        let _ = self.get_ptr();
        let tls = unsafe {
            let ptr =
                Platform::replace_thread_local_storage(ptr::null_mut()).cast::<Tls<T, Platform>>();
            Box::from_raw(ptr)
        };
        let users = tls.users.get();
        if users != 0 {
            unsafe { Platform::replace_thread_local_storage(Box::into_raw(tls).cast()) };
            panic!("tls is still in use on this thread");
        }
        tls.data
    }

    fn get_ptr(&'static self) -> *const Tls<T, Platform> {
        let ptr = Platform::get_thread_local_storage();
        assert!(!ptr.is_null(), "tls is not set");
        let key = unsafe {
            *ptr.wrapping_byte_add(core::mem::offset_of!(Tls<T, Platform>, key))
                .cast::<*const TlsKey<T, Platform>>()
        };
        assert!(ptr::addr_eq(key, self), "tls type mismatch");
        ptr.cast()
    }

    pub fn with<R>(&'static self, f: impl FnOnce(&T) -> R) -> R {
        let tls = unsafe { &*self.get_ptr() };
        tls.users.set(tls.users.get().checked_add(1).unwrap());
        let _guard = crate::utils::defer(|| {
            tls.users.set(tls.users.get().checked_sub(1).unwrap());
        });
        f(&tls.data)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use crate::platform::mock::MockPlatform;
    use core::cell::Cell;

    shim_thread_local! {
        #[platform = MockPlatform]
        static SHIM_TLS: Cell<u32>;
    }

    shim_thread_local! {
        #[platform = MockPlatform]
        static OTHER_TLS: Cell<u32>;
    }

    #[test]
    fn test_tls() {
        SHIM_TLS.init(42.into());
        SHIM_TLS.with(|tls| {
            assert_eq!(tls.get(), 42);
        });
        let v = SHIM_TLS.deinit();
        assert_eq!(v.into_inner(), 42);
    }

    #[test]
    #[should_panic(expected = "tls is not set")]
    fn test_no_tls() {
        SHIM_TLS.with(|tls| {
            tls.set(42);
        });
    }

    #[test]
    #[should_panic(expected = "tls is not set")]
    fn test_tls_gone() {
        SHIM_TLS.init(42.into());
        SHIM_TLS.deinit();
        SHIM_TLS.with(|tls| {
            tls.set(42);
        });
    }

    #[test]
    #[should_panic(expected = "tls is not set")]
    fn test_no_tls_deinit() {
        SHIM_TLS.deinit();
    }

    #[test]
    #[should_panic(expected = "tls type mismatch")]
    fn test_foreign_tls() {
        SHIM_TLS.init(42.into());
        OTHER_TLS.with(|tls| {
            tls.set(43);
        });
    }

    #[test]
    #[should_panic(expected = "tls is still in use on this thread")]
    fn test_in_use_tls() {
        SHIM_TLS.init(42.into());
        SHIM_TLS.with(|_tls| {
            SHIM_TLS.deinit();
        });
    }
}
