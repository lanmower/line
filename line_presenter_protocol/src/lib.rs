#![cfg(all(target_os = "windows", target_arch = "x86_64"))]

pub mod pipe;
pub mod reply;
pub mod request;

pub use pipe::pipe_name;
pub use reply::{ErrorCode, PresenterState, Reply, ReplyHeader, ScanoutReply};
pub use request::{ParseError, Request};
