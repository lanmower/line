use crate::{ShimFS, ShimPlatform, Task};

pub(crate) struct WaitState<Platform: ShimPlatform>(line::event::wait::WaitState<Platform>);

impl<Platform: ShimPlatform> WaitState<Platform> {
    pub(crate) fn new(platform: &'static Platform) -> Self {
        WaitState(line::event::wait::WaitState::new(platform))
    }

    pub(crate) fn thread_handle(&self) -> line::event::wait::ThreadHandle<Platform> {
        self.0.thread_handle()
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    pub(crate) fn wait_cx(&self) -> line::event::wait::WaitContext<'_, Platform> {
        (*self.wait_state)
            .0
            .context()
            .with_check_for_interrupt(self)
    }

    pub(crate) fn enter_from_guest(&self) {
        (*self.wait_state).0.finish_running_guest();
    }

    #[must_use]
    pub(crate) fn prepare_to_run_guest(&self, ctx: &mut line_common_linux::PtRegs) -> bool {
        (*self.wait_state).0.prepare_to_run_guest(|| {
            self.global.platform.take_pending_signals(|signal| {
                self.queue_signals(signal);
            });
            #[cfg(feature = "alarm_fallback")]
            self.check_alarm_deadline();
            self.process_signals(ctx);
            !self.is_exiting()
        })
    }
}

impl<Platform: ShimPlatform, FS: ShimFS> line::event::wait::CheckForInterrupt
    for Task<Platform, FS>
{
    fn check_for_interrupt(&self) -> bool {
        self.global.platform.take_pending_signals(|sig| {
            self.queue_signals(sig);
        });
        #[cfg(feature = "alarm_fallback")]
        self.check_alarm_deadline();
        self.is_exiting() || self.has_pending_signals()
    }
}
