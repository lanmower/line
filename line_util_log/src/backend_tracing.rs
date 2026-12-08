#[cfg(feature = "tracing_subscriber_init")]
extern crate std;

#[cfg(feature = "tracing_subscriber_init")]
pub fn init_env_filtered_subscriber(env_var_name: &str) {
    use std::io::IsTerminal as _;
    let inner = tracing_subscriber::fmt()
        .with_timer(tracing_subscriber::fmt::time::uptime())
        .with_level(true)
        .with_ansi(std::io::stderr().is_terminal())
        .with_writer(EventStderr::default)
        .with_env_filter(
            tracing_subscriber::EnvFilter::builder()
                .with_env_var(env_var_name)
                .from_env_lossy(),
        )
        .finish();
    tracing::subscriber::set_global_default(PrivateAlloc(inner))
        .expect("a global tracing subscriber was already installed");
}

#[cfg(feature = "tracing_subscriber_init")]
struct PrivateAlloc<S>(S);

#[cfg(feature = "tracing_subscriber_init")]
impl<S: tracing::Subscriber + 'static> tracing::Subscriber for PrivateAlloc<S> {
    fn register_callsite(
        &self,
        m: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        let _g = crate::PrivateAllocGuard::new();
        self.0.register_callsite(m)
    }
    fn enabled(&self, m: &tracing::Metadata<'_>) -> bool {
        let _g = crate::PrivateAllocGuard::new();
        self.0.enabled(m)
    }
    fn max_level_hint(&self) -> Option<tracing::metadata::LevelFilter> {
        self.0.max_level_hint()
    }
    fn new_span(&self, a: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        let _g = crate::PrivateAllocGuard::new();
        self.0.new_span(a)
    }
    fn record(&self, s: &tracing::span::Id, v: &tracing::span::Record<'_>) {
        let _g = crate::PrivateAllocGuard::new();
        self.0.record(s, v);
    }
    fn record_follows_from(&self, s: &tracing::span::Id, f: &tracing::span::Id) {
        self.0.record_follows_from(s, f);
    }
    fn event(&self, e: &tracing::Event<'_>) {
        let _g = crate::PrivateAllocGuard::new();
        self.0.event(e);
    }
    fn enter(&self, s: &tracing::span::Id) {
        let _g = crate::PrivateAllocGuard::new();
        self.0.enter(s);
    }
    fn exit(&self, s: &tracing::span::Id) {
        let _g = crate::PrivateAllocGuard::new();
        self.0.exit(s);
    }
    fn clone_span(&self, s: &tracing::span::Id) -> tracing::span::Id {
        self.0.clone_span(s)
    }
    fn try_close(&self, s: tracing::span::Id) -> bool {
        let _g = crate::PrivateAllocGuard::new();
        self.0.try_close(s)
    }
    unsafe fn downcast_raw(&self, id: core::any::TypeId) -> Option<*const ()> {
        unsafe { self.0.downcast_raw(id) }
    }
}

#[cfg(feature = "tracing_subscriber_init")]
#[derive(Default)]
struct EventStderr(std::vec::Vec<u8>);

#[cfg(feature = "tracing_subscriber_init")]
impl std::io::Write for EventStderr {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(feature = "tracing_subscriber_init")]
impl Drop for EventStderr {
    fn drop(&mut self) {
        if !self.0.is_empty() {
            use std::io::Write as _;
            use std::os::fd::FromRawFd as _;
            let mut fd2 = core::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(2) });
            let _ = fd2.write_all(&self.0);
        }
    }
}

impl crate::Level {
    #[doc(hidden)]
    pub const fn to_tracing_level(self) -> tracing::Level {
        match self {
            crate::Level::Error => tracing::Level::ERROR,
            crate::Level::Warn => tracing::Level::WARN,
            crate::Level::Info => tracing::Level::INFO,
            crate::Level::Debug => tracing::Level::DEBUG,
            crate::Level::Trace => tracing::Level::TRACE,
        }
    }
}

pub struct SpanGuard {
    #[doc(hidden)]
    #[allow(dead_code)]
    pub inner: tracing::span::EnteredSpan,
}

#[doc(hidden)]
#[macro_export]
macro_rules! __log_impl {
    ($level:expr, $($key:ident $(:$cap:tt)? $(= $value:expr)?),+ ; $msg:literal) => {{
        $crate::__tracing_dispatch!(
            [event]
            [$level]
            [$msg]
            []
            [$($key $(:$cap)? $(= $value)?),+]
        )
    }};
    ($level:expr, $msg:literal) => {
        $crate::__private::tracing::event!($crate::Level::to_tracing_level($level), $msg)
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __tracing_dispatch {
    ([$mode:ident] [$level:expr] [$target:tt] [$($acc:tt)*] [$key:ident :? = $value:expr $(, $($rest:tt)*)?]) => {
        $crate::__tracing_dispatch!(
            [$mode] [$level] [$target]
            [$($acc)* $key = ?$value,]
            [$($($rest)*)?]
        )
    };

    ([$mode:ident] [$level:expr] [$target:tt] [$($acc:tt)*] [$key:ident :debug = $value:expr $(, $($rest:tt)*)?]) => {
        $crate::__tracing_dispatch!(
            [$mode] [$level] [$target]
            [$($acc)* $key = ?$value,]
            [$($($rest)*)?]
        )
    };

    ([$mode:ident] [$level:expr] [$target:tt] [$($acc:tt)*] [$key:ident :% = $value:expr $(, $($rest:tt)*)?]) => {
        $crate::__tracing_dispatch!(
            [$mode] [$level] [$target]
            [$($acc)* $key = %$value,]
            [$($($rest)*)?]
        )
    };

    ([$mode:ident] [$level:expr] [$target:tt] [$($acc:tt)*] [$key:ident :display = $value:expr $(, $($rest:tt)*)?]) => {
        $crate::__tracing_dispatch!(
            [$mode] [$level] [$target]
            [$($acc)* $key = %$value,]
            [$($($rest)*)?]
        )
    };

    ([$mode:ident] [$level:expr] [$target:tt] [$($acc:tt)*] [$key:ident :err = $value:expr $(, $($rest:tt)*)?]) => {
        $crate::__tracing_dispatch!(
            [$mode] [$level] [$target]
            [$($acc)* $key = %$value,]
            [$($($rest)*)?]
        )
    };

    ([$mode:ident] [$level:expr] [$target:tt] [$($acc:tt)*] [$key:ident :sval = $value:expr $(, $($rest:tt)*)?]) => {
        $crate::__tracing_dispatch!(
            [$mode] [$level] [$target]
            [$($acc)* $key = ?$value,]
            [$($($rest)*)?]
        )
    };

    ([$mode:ident] [$level:expr] [$target:tt] [$($acc:tt)*] [$key:ident :serde = $value:expr $(, $($rest:tt)*)?]) => {
        $crate::__tracing_dispatch!(
            [$mode] [$level] [$target]
            [$($acc)* $key = ?$value,]
            [$($($rest)*)?]
        )
    };

    ([$mode:ident] [$level:expr] [$target:tt] [$($acc:tt)*] [$key:ident = $value:expr $(, $($rest:tt)*)?]) => {
        $crate::__tracing_dispatch!(
            [$mode] [$level] [$target]
            [$($acc)* $key = $value,]
            [$($($rest)*)?]
        )
    };

    ([$mode:ident] [$level:expr] [$target:tt] [$($acc:tt)*] [$key:ident :$cap:tt $(, $($rest:tt)*)?]) => {
        $crate::__tracing_dispatch!(
            [$mode] [$level] [$target]
            [$($acc)*]
            [$key :$cap = $key $(, $($rest)*)?]
        )
    };

    ([$mode:ident] [$level:expr] [$target:tt] [$($acc:tt)*] [$key:ident $(, $($rest:tt)*)?]) => {
        $crate::__tracing_dispatch!(
            [$mode] [$level] [$target]
            [$($acc)*]
            [$key = $key $(, $($rest)*)?]
        )
    };

    ([event] [$level:expr] [$msg:literal] [$($acc:tt)*] []) => {
        $crate::__private::tracing::event!($crate::Level::to_tracing_level($level), $($acc)* $msg)
    };
    ([span] [$level:expr] [$name:expr] [$($acc:tt)*] []) => {{
        let span = $crate::__private::tracing::span!($crate::Level::to_tracing_level($level), $name, $($acc)*);
        $crate::SpanGuard { inner: span.entered() }
    }};
}

#[doc(hidden)]
#[macro_export]
macro_rules! __span_impl {
    ($level:expr, $name:expr, $($key:ident $(:$cap:tt)? $(= $value:expr)?),+) => {{
        $crate::__tracing_dispatch!(
            [span]
            [$level]
            [$name]
            []
            [$($key $(:$cap)? $(= $value)?),+]
        )
    }};
    ($level:expr, $name:expr) => {{
        let span = $crate::__private::tracing::span!($crate::Level::to_tracing_level($level), $name,);
        $crate::SpanGuard { inner: span.entered() }
    }};
}
