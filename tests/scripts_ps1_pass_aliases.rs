//! The pass `aliases` against the reference: see `tests/scripts_ps1_pass_deobcore/mod.rs`.
#![cfg(feature = "scripting-ps1")]

mod scripts_ps1_pass_deobcore;

use rustfinery::scripts::ps1::deobfuscation::aliases;

#[test]
fn pass_aliases() {
    scripts_ps1_pass_deobcore::compare("aliases", aliases::spec);
}

#[test]
fn pass_aliases_calibration() {
    scripts_ps1_pass_deobcore::compare_calibration("aliases", aliases::spec);
}
