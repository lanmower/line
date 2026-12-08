use core::num::{NonZeroU16, NonZeroU64};

use thiserror::Error;

use crate::utils::rng::FastRng;

pub(crate) struct LocalPortAllocator {
    refcount: [u16; Self::PORT_COUNT],
    rng: FastRng,
}

impl Default for LocalPortAllocator {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalPortAllocator {
    const PORT_COUNT: usize = u16::MAX as usize;

    #[allow(
        clippy::large_stack_arrays,
        reason = "the port refcount table is a fixed inline array of PORT_COUNT entries by design"
    )]
    pub(crate) fn new() -> Self {
        Self {
            refcount: [0; Self::PORT_COUNT],
            rng: FastRng::new_from_seed(NonZeroU64::new(0x13374a4159421337).unwrap()),
        }
    }

    fn index(port: NonZeroU16) -> usize {
        (port.get() - 1) as usize
    }

    pub(crate) fn ephemeral_port(&mut self) -> Result<LocalPort, LocalPortAllocationError> {
        for _ in 0..100 {
            let port =
                NonZeroU16::new(u16::try_from(self.rng.next_in_range_u32(49152..65536)).unwrap())
                    .unwrap();
            if let Ok(local_port) = self.specific_port(port) {
                return Ok(local_port);
            }
        }
        for port in 49152..=65535 {
            let port = NonZeroU16::new(port).unwrap();
            if let Ok(local_port) = self.specific_port(port) {
                return Ok(local_port);
            }
        }
        Err(LocalPortAllocationError::NoAvailableFreePorts)
    }

    pub(crate) fn specific_port(
        &mut self,
        port: NonZeroU16,
    ) -> Result<LocalPort, LocalPortAllocationError> {
        let slot = &mut self.refcount[Self::index(port)];
        if *slot != 0 {
            Err(LocalPortAllocationError::AlreadyInUse(port.get()))
        } else {
            *slot = 1;
            Ok(LocalPort { port })
        }
    }

    pub(crate) fn allocate_local_port(
        &mut self,
        port: u16,
    ) -> Result<LocalPort, LocalPortAllocationError> {
        let Some(port) = NonZeroU16::new(port) else {
            return self.ephemeral_port();
        };
        self.specific_port(port)
    }

    #[must_use]
    pub(crate) fn allocate_same_local_port(&mut self, port: &LocalPort) -> LocalPort {
        let slot = &mut self.refcount[Self::index(port.port)];
        *slot = if *slot == 0 {
            1
        } else {
            slot.checked_add(1).unwrap()
        };
        LocalPort { port: port.port }
    }

    pub(crate) fn deallocate(&mut self, port: LocalPort) {
        let slot = &mut self.refcount[Self::index(port.port)];
        match *slot {
            0 => {}
            1 => *slot = 0,
            n => *slot = n - 1,
        }
    }

    pub(crate) fn deallocate_port(&mut self, port: u16) {
        if let Some(port) = NonZeroU16::new(port) {
            self.deallocate(LocalPort { port });
        }
    }

    #[allow(
        clippy::large_stack_arrays,
        reason = "the port refcount table is a fixed inline array of PORT_COUNT entries by design"
    )]
    pub(crate) fn reset_after_poisoning(&mut self) {
        self.refcount = [0; Self::PORT_COUNT];
    }
}

pub(crate) struct LocalPort {
    port: NonZeroU16,
}

impl LocalPort {
    pub(crate) fn port(&self) -> u16 {
        self.port.get()
    }
}

#[derive(Debug, Clone, Copy, Error)]
pub enum LocalPortAllocationError {
    #[error("Port {0} is already in use")]
    AlreadyInUse(u16),
    #[error("No free ports are available")]
    NoAvailableFreePorts,
}
