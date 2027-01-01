//! The pass `expandable` against the reference: see `tests/scripts_ps1_pass_deobcore/mod.rs`.
#![cfg(feature = "scripting-ps1")]

mod scripts_ps1_pass_deobcore;

use rustfinery::scripts::ps1::deobfuscation::expandable;

#[test]
fn pass_expandable() {
    scripts_ps1_pass_deobcore::compare("expandable", expandable::spec);
}

#[test]
fn pass_expandable_calibration() {
    scripts_ps1_pass_deobcore::compare_calibration("expandable", expandable::spec);
}
