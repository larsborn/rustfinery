//! The pass `simplify` against the reference: see `tests/scripts_ps1_pass_deobcore/mod.rs`.
#![cfg(feature = "scripting-ps1")]

mod scripts_ps1_pass_deobcore;

use rustfinery::scripts::ps1::deobfuscation::simplify;

#[test]
fn pass_simplify() {
    scripts_ps1_pass_deobcore::compare("simplify", simplify::spec);
}

#[test]
fn pass_simplify_calibration() {
    scripts_ps1_pass_deobcore::compare_calibration("simplify", simplify::spec);
}
