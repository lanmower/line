pub mod id_pool;
pub mod rng;

pub trait TruncateExt<To> {
    fn trunc(self) -> To;
}

macro_rules! impl_truncate {
    ($from:ty, $to:ty) => {
        impl TruncateExt<$to> for $from {
            #[inline(always)]
            fn trunc(self) -> $to {
                <$to>::from_le_bytes(
                    self.to_le_bytes()[..const { core::mem::size_of::<$to>() }]
                        .try_into()
                        .expect("guaranteed to be optimized out"),
                )
            }
        }
    };
}

impl_truncate! { usize, u32 }
impl_truncate! { usize, u16 }
impl_truncate! { usize, u8 }
impl_truncate! { u128, u64 }
impl_truncate! { u128, u32 }
impl_truncate! { u128, u16 }
impl_truncate! { u128, u8 }
impl_truncate! { u64, usize }
impl_truncate! { u64, u32 }
impl_truncate! { u64, u16 }
impl_truncate! { u64, u8 }
impl_truncate! { u32, u16 }
impl_truncate! { u32, u8 }
impl_truncate! { u16, u8 }

impl_truncate! { isize, i32 }
impl_truncate! { isize, i16 }
impl_truncate! { isize, i8 }
impl_truncate! { i128, i64 }
impl_truncate! { i128, i32 }
impl_truncate! { i128, i16 }
impl_truncate! { i128, i8 }
impl_truncate! { i64, isize }
impl_truncate! { i64, i32 }
impl_truncate! { i64, i16 }
impl_truncate! { i64, i8 }
impl_truncate! { i32, i16 }
impl_truncate! { i32, i8 }
impl_truncate! { i16, i8 }

impl_truncate! { usize, usize }
impl_truncate! { u64, u64 }
impl_truncate! { u32, u32 }
impl_truncate! { isize, isize }
impl_truncate! { i64, i64 }
impl_truncate! { i32, i32 }

pub trait ReinterpretSignedExt {
    type Signed;
    fn reinterpret_as_signed(self) -> Self::Signed;
}

pub trait ReinterpretUnsignedExt {
    type Unsigned;
    fn reinterpret_as_unsigned(self) -> Self::Unsigned;
}

macro_rules! impl_reinterpret {
    ($unsigned:ty, $signed:ty) => {
        impl ReinterpretSignedExt for $unsigned {
            type Signed = $signed;
            #[inline(always)]
            fn reinterpret_as_signed(self) -> $signed {
                <$signed>::from_ne_bytes(self.to_ne_bytes())
            }
        }
        impl ReinterpretUnsignedExt for $signed {
            type Unsigned = $unsigned;
            #[inline(always)]
            fn reinterpret_as_unsigned(self) -> $unsigned {
                <$unsigned>::from_ne_bytes(self.to_ne_bytes())
            }
        }
    };
}

impl_reinterpret! { usize, isize }
impl_reinterpret! { u128, i128 }
impl_reinterpret! { u64, i64 }
impl_reinterpret! { u32, i32 }
impl_reinterpret! { u16, i16 }
impl_reinterpret! { u8, i8 }

pub struct Defer<F: FnOnce()>(Option<F>);

impl<F: FnOnce()> Drop for Defer<F> {
    fn drop(&mut self) {
        if let Some(f) = self.0.take() {
            f();
        }
    }
}

#[must_use = "Must be bound to a variable to defer until scope end; variable name cannot be just '_' (but '_foo' is fine)."]
pub fn defer(f: impl FnOnce()) -> Defer<impl FnOnce()> {
    Defer(Some(f))
}
