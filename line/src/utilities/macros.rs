macro_rules! repr_enum {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident : $int_ty:ty, $from_fn:ident {
            $(
                $(#[$vmeta:meta])*
                $variant:ident = $value:expr
            ),* $(,)?
        }
    ) => {
        $(#[$meta])*
        #[repr($int_ty)]
        $vis enum $name {
            $(
                $(#[$vmeta])*
                $variant = $value,
            )*
        }

        impl $name {
            $vis fn $from_fn(v: $int_ty) -> Option<Self> {
                match v {
                    $( $value => Some(Self::$variant), )*
                    _ => None,
                }
            }
        }
    };
}
pub(crate) use repr_enum;
