//! Per-pass differential test of `Ps1WildcardResolution` (`src/scripts/ps1/deobfuscation/wildcards.rs`)
//! against `conformance/core/scripts_ps1_pass_wildcards.jsonl`, recorded by
//! `conformance/tools/scripts_ps1_pass_wildcards_vectors.py`.
//!
//! Environment variables: `RF_VERBOSE` prints every difference instead of the first few,
//! `RF_FILTER` restricts the run to rows whose source contains the given text.
#![cfg(feature = "scripting-ps1")]

#[path = "ps1_iex/common.rs"]
mod common;

#[test]
fn wildcards() {
    common::run("scripts_ps1_pass_wildcards.jsonl", rustfinery::scripts::ps1::deobfuscation::wildcards::spec());
}
