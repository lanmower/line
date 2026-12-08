// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! A module to house all the code for the top-level [`Line`] object.

use alloc::sync::Arc;

use crate::{
    fd::Descriptors,
    sync::{RawSyncPrimitivesProvider, RwLock},
};

/// A full Line system.
///
/// This manages most of the "global" state within Line, and is often a necessary component to
/// initialize many of Line's subsystems.
///
/// For now, we assume that synchronization support (and the ability to exit) is a hard requirement
/// in every Line based system. In the future, this may be relaxed. Other requirements from the
/// platform are dependent on the particular subsystems.
///
/// **2026-09-17 create-vs-attach note**: `x` stays a plain `Arc` here, deliberately NOT threaded
/// through `line::platform::SharedKernelStateProvider` the way
/// `line_shim_linux::GlobalState` now is. This crate is the shared, platform-generic base for
/// EVERY runner (Linux native, macOS, optee, snp, lvbs, and the Windows userland cross-process
/// fork target), and adding that bound to `Line<Platform>` itself forces `Platform:
/// SharedKernelStateProvider` onto every generic `Platform: RawSyncPrimitivesProvider` bound
/// throughout this crate that touches `Line` (confirmed live: over 200 downstream
/// `cargo check` errors across `fs/`, `mm/`, `net/`, `pipes.rs`, ...) -- a correctness-neutral
/// (every real platform already implements the trivial default) but very wide mechanical
/// propagation, out of scope for this pass. `LineX::descriptors` (the shim-wide open-file-
/// description table) therefore stays a per-process-fresh `Arc` even for a
/// `LINE_PROCESS_FORK=1` cross-process fork child; `line_shim_linux::GlobalState` (its own,
/// far more contained crate) is where the real create-vs-attach wiring landed instead -- see that
/// crate's `GlobalStateHandle`/`LinuxShimBuilder::build` for the live mechanism and
/// `docs/AGENTS_ARCHIVE_2026-09-17.md` for the full scoping rationale. The
/// `SharedKernelStateProvider`/`SharedKernelStateSlot::LineX` trait/slot already exist in
/// `crate::platform` for a follow-up pass that wants to take on this wider propagation.
pub struct Line<Platform: RawSyncPrimitivesProvider> {
    pub(crate) x: Arc<LineX<Platform>>,
}

impl<Platform: RawSyncPrimitivesProvider> Line<Platform> {
    /// Create a new (empty) [`Line`] instance for the given `platform`.
    ///
    /// # Panics
    ///
    /// If the `enforce_singleton_line_instance` compilation feature has been enabled, and more
    /// than one instance is made, will panic.
    pub fn new(platform: &'static Platform) -> Self {
        // This check ensures that there is exactly one `Line` instance in the process.
        //
        // Line itself supports having multiple instances (and subsystems correctly make any
        // necessary references to each other correctly, as long as you don't initialize them from
        // _different_ `Line` instances and expect them to automatically work together).
        //
        // However, to ensure that the above nicety is maintained (and due to necessity for some
        // shims), it is helpful to check that there is exactly one singleton `Line` instance.
        //
        // You can choose simply not use this feature if you wish to have multiple `Line`
        // instances, but then you might need to be a little bit more careful as to tracking the
        // instances that are made, rather than being able to maintain a convenient global `Line`
        // instance.
        //
        // Related: #24 would allow for things to become cleaner _internal_ to Line, which
        // reduces the potential footguns for users who do not enable this feature.
        #[cfg(feature = "enforce_singleton_line_instance")]
        {
            static LINE_SINGLETON_INITIALIZED: core::sync::atomic::AtomicBool =
                core::sync::atomic::AtomicBool::new(false);

            let previously_initialized =
                LINE_SINGLETON_INITIALIZED.fetch_or(true, core::sync::atomic::Ordering::SeqCst);
            assert!(
                !previously_initialized,
                "In this configuration, there should be only one Line instance ever made.  Failing to make second instance.",
            );
        }

        // Enable lock tracing, using this platform for time keeping and debug
        // prints, if the feature is enabled.
        #[cfg(feature = "lock_tracing")]
        crate::sync::lock_tracing::LockTracker::init(platform);

        let descriptors = RwLock::new(Descriptors::new_from_line_creation());

        line_util_log::trace!("Line instance initialized");

        Self {
            x: Arc::new(LineX {
                platform,
                descriptors,
            }),
        }
    }
}

impl<Platform: RawSyncPrimitivesProvider> Line<Platform> {
    /// Clones the handle (a cheap `Arc::clone`, same underlying `LineX`) -- deliberately not
    /// the ordinary `Clone` trait, to keep this call site-visible/greppable rather than an
    /// implicit `.clone()` a reader could mistake for a real duplication. `pub`, not
    /// `pub(crate)`: `line_shim_linux::GlobalStateHandle` legitimately needs its OWN clone of
    /// THIS process's `Line` handle alongside the (possibly cross-process-shared)
    /// `GlobalState` it wraps -- see that struct's doc comment and this struct's own
    /// "2026-09-17 create-vs-attach note" above for why `Line` itself must stay a plain,
    /// per-process `Arc`, never routed through `SharedKernelStateProvider`. Still deliberately
    /// not a blanket `#[derive(Clone)]`: external users outside this trust boundary should keep
    /// constructing a `Line` only via [`Self::new`].
    // Deliberately not `Clone`, per the doc comment above: a bare `clone` must not be reachable through the trait.
    #[allow(clippy::should_implement_trait)]
    #[must_use]
    pub fn clone(&self) -> Self {
        Self {
            x: Arc::clone(&self.x),
        }
    }

    /// Returns the platform this instance was created with -- e.g. so a caller holding only a
    /// [`Line`] (not a `Platform` reference directly, as `line_shim_linux::GlobalStateHandle`
    /// callers into `syscalls::unix`'s `SharedUnixConnTable` are) can still reach
    /// platform-specific instance methods such as `SystemInfoProvider::is_process_alive`.
    pub fn platform(&self) -> &'static Platform {
        self.x.platform
    }

    /// Access to the file descriptor table.
    ///
    /// Note: this takes a lock, and thus should ideally not be held on to for too long to prevent
    /// potential deadlocks.
    pub fn descriptor_table(
        &self,
    ) -> impl core::ops::Deref<Target = Descriptors<Platform>> + use<'_, Platform> {
        self.x.descriptors.read()
    }

    /// Mutable access to the file descriptor table.
    ///
    /// Note: this takes a lock, and thus should ideally not be held on to for too long to prevent
    /// potential deadlocks.
    pub fn descriptor_table_mut(
        &self,
    ) -> impl core::ops::DerefMut<Target = Descriptors<Platform>> + use<'_, Platform> {
        self.x.descriptors.write()
    }

    /// Like [`Self::descriptor_table`], but yields `None` instead of waiting when another thread
    /// already holds the table for writing.
    ///
    /// Same reason as [`Self::try_descriptor_table_mut`]: a caller that is itself holding a lock
    /// other threads need cannot park here without risking a cycle.
    pub fn try_descriptor_table(
        &self,
    ) -> Option<impl core::ops::Deref<Target = Descriptors<Platform>> + use<'_, Platform>> {
        self.x.descriptors.try_read()
    }

    /// Like [`Self::descriptor_table_mut`], but yields `None` instead of waiting when another
    /// thread already holds the table.
    ///
    /// For a caller that cannot afford to park because it is itself holding a lock other threads
    /// need -- `crate::net::Network::attempt_to_close_queued` runs with the cross-process
    /// `net_lock` held, so blocking here would freeze every process in the fork family behind a
    /// guest thread that holds the table and then asks for `net_lock`. Skipping the pass and
    /// retrying on the next tick is always safe: this is maintenance work, not a request.
    pub fn try_descriptor_table_mut(
        &self,
    ) -> Option<impl core::ops::DerefMut<Target = Descriptors<Platform>> + use<'_, Platform>> {
        self.x.descriptors.try_write()
    }
}

/// The actual body of [`Line`], containing any components that might be shared.
pub(crate) struct LineX<Platform: RawSyncPrimitivesProvider> {
    pub(crate) platform: &'static Platform,
    descriptors: RwLock<Platform, Descriptors<Platform>>,
}
