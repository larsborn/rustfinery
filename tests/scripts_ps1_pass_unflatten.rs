//! Per-pass differential test of `Ps1ControlFlowDeflattening`
//! (`src/scripts/ps1/deobfuscation/unflatten.rs`) against
//! `conformance/core/scripts_ps1_pass_unflatten.jsonl`, recorded by
//! `conformance/tools/scripts_ps1_pass_unflatten_vectors.py`.
//!
//! Environment variables: `RF_VERBOSE` prints every difference instead of the first few,
//! `RF_FILTER` restricts the run to rows whose source contains the given text.
#![cfg(feature = "scripting-ps1")]

#[path = "ps1_iex/common.rs"]
mod common;

#[test]
fn unflatten() {
    common::run("scripts_ps1_pass_unflatten.jsonl", rustfinery::scripts::ps1::deobfuscation::unflatten::spec());
}
