//! Replays `conformance/core/scripts_djs_cff.jsonl` (generator `temp/djs/gen/cff_vectors.py`): the
//! reference runs `JsStateMachineUnflattening` and `JsControlFlowUnflattening` alone on each
//! snippet, and the synthesized result must agree.

use crate::scripts::js::deobfuscation::cff::tests_support::replay;

#[test]
fn statemachine_alone_agrees_with_the_reference() {
    replay("sm");
}
