#![no_std]

#[cfg(not(any(feature = "backend_log", feature = "backend_tracing")))]
compile_error!("Either `backend_log` or `backend_tracing` feature must be enabled.");

#[macro_use]
mod macros;

#[cfg(all(feature = "backend_log", not(feature = "backend_tracing")))]
#[macro_use]
mod backend_log;

#[cfg(feature = "backend_tracing")]
#[macro_use]
mod backend_tracing;

pub use line_util_log_macros::instrument;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

#[cfg(all(feature = "backend_log", not(feature = "backend_tracing")))]
pub use backend_log::SpanGuard;

#[cfg(feature = "backend_tracing")]
pub use backend_tracing::SpanGuard;

#[cfg(feature = "tracing_subscriber_init")]
pub use backend_tracing::init_env_filtered_subscriber;

#[cfg(feature = "backend_log")]
pub fn format_record<W: core::fmt::Write>(
    writer: &mut W,
    record: &log::Record<'_>,
) -> core::fmt::Result {
    struct FieldVisitor<'a, W>(&'a mut W);

    impl<W: core::fmt::Write> log::kv::VisitSource<'_> for FieldVisitor<'_, W> {
        fn visit_pair(
            &mut self,
            key: log::kv::Key<'_>,
            value: log::kv::Value<'_>,
        ) -> Result<(), log::kv::Error> {
            write!(self.0, " {key}={value}")?;
            Ok(())
        }
    }

    write!(writer, "[{}] {}", record.level(), record.args())?;
    record
        .key_values()
        .visit(&mut FieldVisitor(writer))
        .map_err(|_| core::fmt::Error)?;
    writeln!(writer)
}

#[doc(hidden)]
pub mod __private {
    #[cfg(all(feature = "backend_log", not(feature = "backend_tracing")))]
    pub use log;
    #[cfg(all(feature = "backend_log", not(feature = "backend_tracing")))]
    pub use log::Level;

    #[cfg(feature = "backend_tracing")]
    pub use tracing;
    #[cfg(feature = "backend_tracing")]
    pub use tracing::Level;

    #[cfg(not(feature = "backend_tracing"))]
    pub mod tracing {
        #[derive(Clone, Copy)]
        #[allow(dead_code, non_camel_case_types, clippy::upper_case_acronyms)]
        pub enum Level {
            ERROR,
            WARN,
            INFO,
            DEBUG,
            TRACE,
        }
        pub use crate::__discard_tracing_event as event;
    }
}

#[doc(hidden)]
#[macro_export]
macro_rules! __discard_tracing_event {
    ($($tokens:tt)*) => {{}};
}

pub fn set_private_alloc_hook(hook: fn(bool)) {
    PRIVATE_ALLOC_HOOK.store(hook as usize, core::sync::atomic::Ordering::Release);
}

static PRIVATE_ALLOC_HOOK: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

pub struct PrivateAllocGuard(());

impl PrivateAllocGuard {
    #[must_use]
    pub fn new() -> Self {
        let f = PRIVATE_ALLOC_HOOK.load(core::sync::atomic::Ordering::Acquire);
        if f != 0 {
            let hook: fn(bool) = unsafe { core::mem::transmute::<usize, fn(bool)>(f) };
            hook(true);
        }
        Self(())
    }
}

impl Default for PrivateAllocGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for PrivateAllocGuard {
    fn drop(&mut self) {
        let f = PRIVATE_ALLOC_HOOK.load(core::sync::atomic::Ordering::Acquire);
        if f != 0 {
            let hook: fn(bool) = unsafe { core::mem::transmute::<usize, fn(bool)>(f) };
            hook(false);
        }
    }
}
