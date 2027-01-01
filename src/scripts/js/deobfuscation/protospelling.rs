//! A port of `refinery.lib.scripts.js.deobfuscation.protospelling`: rewrite the spellings that
//! reach an intrinsic prototype without naming it to `Owner.prototype`.
//!
//! A prototype pollution gadget writes `Object.prototype` through a literal rather than through the
//! name: `({}).__proto__.z = 9`, `Object.getPrototypeOf({}).z = 9`,
//! `({}).constructor.prototype.z = 9`. Spelling it as `Object.prototype` is what lets the rest of
//! the pipeline trust the write. Each gate below is asked of the effect model per key.

use crate::scripts::base::modelcache::Shared;
use crate::scripts::base::unitpass::{unit_visit, Due, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{NodeId, Transformer, TransformerState};
use crate::scripts::js::analysis::cache::{model_cache, ModelCache};
use crate::scripts::js::analysis::intrinsics::spelled_owners;
use crate::scripts::js::analysis::model::{reference_role, Role};
use crate::scripts::js::analysis::reads::{KindSet, ReadKind};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::deobfuscation::helpers::{
    access_key, apply_replacement, batched_look_at_each, batched_looking, batched_submit, fail_on, BatchedTransformer, BatchedUnitTransformer,
    PlanBatch, PlanState, Replacement,
};
use crate::scripts::js::deobfuscation::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::js::keys::no_is_stricter;
use crate::scripts::js::frames;
use crate::scripts::js::model::{strip_parens, Js, JsTree};

/// `_PROTO_KEY`.
const PROTO_KEY: &str = "__proto__";

/// `_GET_PROTOTYPE_OF`.
const GET_PROTOTYPE_OF: &str = "getPrototypeOf";

/// `_CONSTRUCTOR_KEY`.
const CONSTRUCTOR_KEY: &str = "constructor";

/// Whether the owner `owner` is among the owners the write scan attributes to the spelling `node`.
fn spelled_by(tree: &JsTree, node: NodeId, owner: &str) -> bool {
    spelled_owners(tree, node, &no_is_stricter()).contains(owner)
}

fn global_key_written(tree: &mut JsTree, cache: &Shared<ModelCache>, name: &str, key: &str) -> Option<bool> {
    let effects = { let answer = cache.with(|c| c.effects(tree)); fail_on(tree, answer) }?;
    Some(effects.global_key_written(name, key))
}

fn bare_name_reaches_the_host(tree: &mut JsTree, cache: &Shared<ModelCache>, name: &str, at: NodeId) -> Option<bool> {
    let model = { let answer = cache.with(|c| c.model(tree)); fail_on(tree, answer) }?;
    let answer = model.borrow().bare_name_reaches_the_host(tree, name, at);
    Some(answer)
}

/// `_owner_of_literal`: the intrinsic whose prototype a literal receiver inherits, or `None` for
/// a receiver whose prototype is not knowable from the syntax alone or whose evaluation the
/// rewrite may not drop.
fn owner_of_literal(tree: &mut JsTree, node: Option<NodeId>, cache: &Shared<ModelCache>) -> Option<&'static str> {
    let node = strip_parens(tree, node)?;
    match tree.kind(node) {
        Js::ArrayExpression { elements, .. } => {
            let elements: Vec<NodeId> = elements.iter().flatten().copied().collect();
            if elements.iter().any(|&e| matches!(tree.kind(e), Js::SpreadElement { .. })) {
                return None;
            }
            if !elements.is_empty() {
                let effects = { let answer = cache.with(|c| c.effects(tree)); fail_on(tree, answer) }?;
                for element in elements {
                    if !effects.is_side_effect_free(tree, element, None, None, None, true, true, None, false) {
                        return None;
                    }
                }
            }
            Some("Array")
        }
        Js::ObjectExpression { properties, .. } if properties.is_empty() => Some("Object"),
        _ => None,
    }
}

/// `_a_prototype_of`.
fn a_prototype_of(tree: &mut JsTree, owner: &str) -> NodeId {
    let object = tree.add(Js::identifier(owner));
    let property = tree.add(Js::identifier("prototype"));
    tree.add(Js::MemberExpression { object: Some(object), property: Some(property), computed: false, optional: false })
}

/// `JsPrototypeSpellingNormalization`: replace each expression that reaches an intrinsic prototype
/// through a literal with the `Owner.prototype` that names it.
#[derive(Default)]
pub struct JsPrototypeSpellingNormalization {
    state: TransformerState,
    units: UnitState<Js>,
    plans: PlanState<Replacement>,
}

impl JsPrototypeSpellingNormalization {
    pub fn new() -> Self {
        Self::default()
    }

    /// `_owner_whose_prototype_is_named`.
    fn owner_whose_prototype_is_named(tree: &mut JsTree, node: NodeId, cache: &Shared<ModelCache>) -> Option<&'static str> {
        if matches!(tree.kind(node), Js::CallExpression { .. }) {
            return Self::owner_read_through_get_prototype_of(tree, node, cache);
        }
        let key = access_key(tree, node);
        let key = key.as_deref();
        if key != Some(PROTO_KEY) && key != Some("prototype") {
            return None;
        }
        if reference_role(tree, node) != Role::Read {
            return None;
        }
        if key == Some(PROTO_KEY) {
            return Self::owner_read_through_proto(tree, node, cache);
        }
        Self::owner_read_through_constructor(tree, node, cache)
    }

    /// `_owner_read_through_proto`: the owner of `<literal>.__proto__`.
    fn owner_read_through_proto(tree: &mut JsTree, node: NodeId, cache: &Shared<ModelCache>) -> Option<&'static str> {
        let Js::MemberExpression { object, .. } = tree.kind(node) else { return None };
        let object = *object;
        let owner = owner_of_literal(tree, object, cache)?;
        if !spelled_by(tree, node, owner) {
            return None;
        }
        if global_key_written(tree, cache, "Object", PROTO_KEY)? {
            return None;
        }
        if global_key_written(tree, cache, owner, PROTO_KEY)? {
            return None;
        }
        bare_name_reaches_the_host(tree, cache, owner, node)?.then_some(owner)
    }

    /// `_owner_read_through_constructor`: the owner of `<literal>.constructor.prototype`.
    fn owner_read_through_constructor(tree: &mut JsTree, node: NodeId, cache: &Shared<ModelCache>) -> Option<&'static str> {
        let Js::MemberExpression { object, .. } = tree.kind(node) else { return None };
        let inner = strip_parens(tree, *object)?;
        let Js::MemberExpression { object: inner_object, .. } = tree.kind(inner) else { return None };
        let inner_object = *inner_object;
        if access_key(tree, inner).as_deref() != Some(CONSTRUCTOR_KEY) {
            return None;
        }
        let owner = owner_of_literal(tree, inner_object, cache)?;
        if !spelled_by(tree, inner, owner) {
            return None;
        }
        if global_key_written(tree, cache, owner, CONSTRUCTOR_KEY)? {
            return None;
        }
        bare_name_reaches_the_host(tree, cache, owner, node)?.then_some(owner)
    }

    /// `_owner_read_through_get_prototype_of`: the owner of `Object.getPrototypeOf(<literal>)`.
    fn owner_read_through_get_prototype_of(tree: &mut JsTree, node: NodeId, cache: &Shared<ModelCache>) -> Option<&'static str> {
        let Js::CallExpression { callee, arguments, .. } = tree.kind(node) else { return None };
        let arguments = arguments.clone();
        let callee = strip_parens(tree, *callee)?;
        let Js::MemberExpression { object, .. } = tree.kind(callee) else { return None };
        let object = *object;
        if access_key(tree, callee).as_deref() != Some(GET_PROTOTYPE_OF) {
            return None;
        }
        let base = strip_parens(tree, object)?;
        if !matches!(tree.kind(base), Js::Identifier { name, .. } if name == "Object") {
            return None;
        }
        if arguments.len() != 1 {
            return None;
        }
        let owner = owner_of_literal(tree, Some(arguments[0]), cache)?;
        if !spelled_by(tree, node, owner) {
            return None;
        }
        if global_key_written(tree, cache, "Object", GET_PROTOTYPE_OF)? {
            return None;
        }
        if !bare_name_reaches_the_host(tree, cache, "Object", node)? {
            return None;
        }
        bare_name_reaches_the_host(tree, cache, owner, node)?.then_some(owner)
    }
}

impl Transformer<Js> for JsPrototypeSpellingNormalization {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        unit_visit(self, tree, node)
    }
}

impl BatchedTransformer for JsPrototypeSpellingNormalization {}

impl PlanBatch<Replacement> for JsPrototypeSpellingNormalization {
    fn plan_state(&mut self) -> &mut PlanState<Replacement> {
        &mut self.plans
    }

    fn submit(&mut self, plan: Replacement) {
        batched_submit(self, plan);
    }

    fn apply_plan(&mut self, tree: &mut JsTree, plan: Replacement) {
        apply_replacement(self, tree, plan);
    }
}

impl UnitTransformer<Js> for JsPrototypeSpellingNormalization {
    fn unit_state(&self) -> &UnitState<Js> {
        &self.units
    }

    fn unit_state_mut(&mut self) -> &mut UnitState<Js> {
        &mut self.units
    }

    fn units(&self) -> UnitRule<Js> {
        MODEL_UNITS
    }

    fn pass_name(&self) -> &'static str {
        "JsPrototypeSpellingNormalization"
    }

    fn handle(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        visit_script(self, tree, node)
    }

    fn look_at_each(&mut self, tree: &mut JsTree, program: NodeId, due: &Due) {
        batched_look_at_each(self, tree, program, due);
    }

    fn looking<R>(&mut self, tree: &mut JsTree, unit: NodeId, block: impl FnOnce(&mut Self, &mut JsTree) -> R) -> R {
        batched_looking(self, tree, unit, block)
    }

    /// `look`: decide about every recognized spelling in the code of `unit`, each after the
    /// spellings below it.
    fn look(&mut self, tree: &mut JsTree, program: NodeId, unit: NodeId) {
        if !tree.enter(1) {
            return;
        }
        if matches!(tree.kind(program), Js::Script { .. }) {
            let cache = model_cache(&mut self.state, tree, program);
            let mut code = self.code_of(tree, unit);
            code.reverse();
            for candidate in code {
                if frames::failed(tree) {
                    break;
                }
                if !matches!(tree.kind(candidate), Js::MemberExpression { .. } | Js::CallExpression { .. }) {
                    continue;
                }
                if let Some(owner) = Self::owner_whose_prototype_is_named(tree, candidate, &cache) {
                    let replacement = a_prototype_of(tree, owner);
                    self.submit(Replacement { node: candidate, replacement });
                }
            }
        }
        frames::settle(tree);
        tree.leave(1);
    }
}

impl BatchedUnitTransformer<Replacement> for JsPrototypeSpellingNormalization {}

impl JsUnitTransformer for JsPrototypeSpellingNormalization {
    fn asks(&self) -> bool {
        true
    }

    fn kinds(&self) -> KindSet {
        KindSet::of(&[ReadKind::Resolution])
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn replays_the_reference() {
        crate::scripts::js::deobfuscation::sequences::replay::replay("proto");
    }
}
