#![allow(
    deprecated,
    reason = "fetch_update: try_update is nightly-only on the toolchains that build the no_std and LVBS jobs, and fetch_update is what the rest accept"
)]
#![no_std]

extern crate alloc;

pub mod event;
pub mod fd;
pub mod fs;
pub mod mm;
pub mod net;
pub mod path;
pub mod pipes;
pub mod platform;
pub mod shim;
pub mod sync;
pub mod tls;

mod line;
pub use line::Line;

mod utilities;

pub mod utils;
