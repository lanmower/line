impl crate::Level {
    #[doc(hidden)]
    pub const fn to_log_level(self) -> log::Level {
        match self {
            crate::Level::Error => log::Level::Error,
            crate::Level::Warn => log::Level::Warn,
            crate::Level::Info => log::Level::Info,
            crate::Level::Debug => log::Level::Debug,
            crate::Level::Trace => log::Level::Trace,
        }
    }
}

pub struct SpanGuard {
    #[doc(hidden)]
    pub name: &'static str,
    #[doc(hidden)]
    pub level: crate::Level,
    #[doc(hidden)]
    pub module_path: &'static str,
}

impl Drop for SpanGuard {
    fn drop(&mut self) {
        log::log!(target: self.module_path, self.level.to_log_level(), span = self.name; "[SPAN EXIT]");
    }
}

#[doc(hidden)]
#[macro_export]
macro_rules! __log_impl {
    ($level:expr, $($key:tt $(:$cap:tt)? $(= $value:expr)?),+ ; $msg:literal) => {{
        $crate::__private::log::log!(
            $crate::Level::to_log_level($level),
            $($key $(:$cap)? $(= $value)?),+;
            $msg
        )
    }};
    ($level:expr, $msg:literal) => {
        $crate::__private::log::log!($crate::Level::to_log_level($level), $msg)
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __span_impl {
    ($level:expr, $name:expr, $($key:tt $(:$cap:tt)? $(= $value:expr)?),+) => {{
        let __level = $level;
        $crate::__private::log::log!(
            $crate::Level::to_log_level(__level),
            span = $name, $($key $(:$cap)? $(= $value)?),+;
            "[SPAN ENTER]"
        );
        $crate::SpanGuard { name: $name, level: __level, module_path: module_path!() }
    }};
    ($level:expr, $name:expr) => {{
        let __level = $level;
        $crate::__private::log::log!($crate::Level::to_log_level(__level), span = $name; "[SPAN ENTER]");
        $crate::SpanGuard { name: $name, level: __level, module_path: module_path!() }
    }};
}
