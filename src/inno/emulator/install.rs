//! `InnoSetupEmulator.emulate_installation`: the calls into the script that Setup makes during an
//! installation in which the user clicks Next on every page.

use crate::inno::archive::records::TSetup;
use crate::inno::emulation::{Event, InnoResult};
use crate::inno::installation::Installation;

use super::core::IFPSEmulator;

impl IFPSEmulator {
    /// Emulates an installation as `InnoSetupEmulator.emulate_installation` does: the script starts
    /// over, the given password is typed into the box on the password page, the events go to the
    /// sink (which returns `false` to stop the emulation), and the time limit counts for the whole
    /// installation; `max_seconds` replaces the one of the configuration. `setup_info` is the setup
    /// header of the installer (`None` for a bare script); the entries were read when the emulator
    /// was built.
    pub fn emulate_installation(
        &mut self,
        setup_info: Option<&TSetup>,
        password: &str,
        max_seconds: Option<f64>,
        password_test: Option<&dyn Fn(&str) -> bool>,
        sink: &mut dyn FnMut(&Event) -> bool,
    ) -> InnoResult<()> {
        self.reset(true)?;
        self.stop_requested = false;
        let always_restart = self.setup.always_restart;
        self.wizard_form.borrow_mut().needs_restart = always_restart;
        let entries = self.entries.clone();
        self.with_sink(sink, |e| {
            e.with_setup_info(setup_info, |e| {
                e.timed(max_seconds, |e| Installation::new(e, entries, password, password_test).run())
            })
        })
    }
}
