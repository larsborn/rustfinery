//! The pass `typecast` against the reference: see `tests/scripts_ps1_pass_deobcore/mod.rs`.
#![cfg(feature = "scripting-ps1")]

mod scripts_ps1_pass_deobcore;

use rustfinery::scripts::ps1::deobfuscation::typecast;

#[test]
fn pass_typecast() {
    scripts_ps1_pass_deobcore::compare("typecast", typecast::spec);
}

#[test]
fn pass_typecast_calibration() {
    scripts_ps1_pass_deobcore::compare_calibration("typecast", typecast::spec);
}
