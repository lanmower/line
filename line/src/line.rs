use alloc::sync::Arc;

use crate::{
    fd::Descriptors,
    sync::{RawSyncPrimitivesProvider, RwLock},
};

pub struct Line<Platform: RawSyncPrimitivesProvider> {
    pub(crate) x: Arc<LineX<Platform>>,
}

impl<Platform: RawSyncPrimitivesProvider> Line<Platform> {
    pub fn new(platform: &'static Platform) -> Self {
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
    #[allow(clippy::should_implement_trait)]
    #[must_use]
    pub fn clone(&self) -> Self {
        Self {
            x: Arc::clone(&self.x),
        }
    }

    pub fn platform(&self) -> &'static Platform {
        self.x.platform
    }

    pub fn descriptor_table(
        &self,
    ) -> impl core::ops::Deref<Target = Descriptors<Platform>> + use<'_, Platform> {
        self.x.descriptors.read()
    }

    pub fn descriptor_table_mut(
        &self,
    ) -> impl core::ops::DerefMut<Target = Descriptors<Platform>> + use<'_, Platform> {
        self.x.descriptors.write()
    }

    pub fn try_descriptor_table(
        &self,
    ) -> Option<impl core::ops::Deref<Target = Descriptors<Platform>> + use<'_, Platform>> {
        self.x.descriptors.try_read()
    }

    pub fn try_descriptor_table_mut(
        &self,
    ) -> Option<impl core::ops::DerefMut<Target = Descriptors<Platform>> + use<'_, Platform>> {
        self.x.descriptors.try_write()
    }
}

pub(crate) struct LineX<Platform: RawSyncPrimitivesProvider> {
    pub(crate) platform: &'static Platform,
    descriptors: RwLock<Platform, Descriptors<Platform>>,
}
