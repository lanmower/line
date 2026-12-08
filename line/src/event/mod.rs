pub mod observer;
pub mod polling;
pub mod wait;

bitflags::bitflags! {
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct Events: u32 {
        const IN    = 0x0001;
        const PRI   = 0x0002;
        const OUT   = 0x0004;
        const ERR   = 0x0008;
        const HUP   = 0x0010;
        const NVAL  = 0x0020;
        const RDHUP = 0x2000;

        const ALWAYS_POLLED = Self::ERR.bits() | Self::HUP.bits() | Self::NVAL.bits();

        const _ = !0;
    }
}

pub trait IOPollable {
    fn register_observer(
        &self,
        observer: alloc::sync::Weak<dyn observer::Observer<Events>>,
        mask: Events,
    );

    fn check_io_events(&self) -> Events;
}

impl<T: IOPollable> IOPollable for alloc::sync::Arc<T> {
    fn register_observer(
        &self,
        observer: alloc::sync::Weak<dyn observer::Observer<Events>>,
        mask: Events,
    ) {
        self.as_ref().register_observer(observer, mask);
    }
    fn check_io_events(&self) -> Events {
        self.as_ref().check_io_events()
    }
}
