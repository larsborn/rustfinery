//! The pass `rename` against the reference: see `tests/scripts_ps1_pass_deobcore/mod.rs`.
#![cfg(feature = "scripting-ps1")]

mod scripts_ps1_pass_deobcore;

use rustfinery::scripts::ps1::deobfuscation::rename;

#[test]
fn pass_rename() {
    scripts_ps1_pass_deobcore::compare("rename", rename::spec);
}

#[test]
fn pass_rename_calibration() {
    scripts_ps1_pass_deobcore::compare_calibration("rename", rename::spec);
}
