//! A port of `refinery.lib.scripts.js.deobfuscation.unitpass`: the JavaScript passes that look at
//! one unit of the semantic model at a time ([`crate::scripts::base::unitpass`]). Their units are
//! those of the semantic model ([`MODEL_UNITS`]), and the run of one starts in the handler of the
//! script ([`visit_script`]).
//!
//! The class attributes of the reference are methods: a pass implements the base
//! [`UnitTransformer`] (whose `units` answers [`MODEL_UNITS`]) and [`JsUnitTransformer`] (`asks`,
//! `kinds`). The checks of `__init_subclass__` are [`JsUnitTransformer::check_js_declaration`],
//! which a pipeline or a test asks where it builds the pass. The check that every kind of nested
//! unit left to its own look is one a nested unit can be (`issubclass(kind, nested_kinds)`) is not
//! made: `nested_stops` is a predicate here, which names no kinds to compare.

use std::rc::Rc;

use crate::error::{Error, Result};
use crate::scripts::base::unitpass::{Reach, UnitTransformer};
use crate::scripts::base::{generic_visit, NodeId};
use crate::scripts::js::analysis::model::SemanticModel;
use crate::scripts::js::analysis::reach::referenced_kinds;
use crate::scripts::js::analysis::reads::KindSet;
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::model::{Js, JsTree};

/// `Look`: what a look of a unit pass is computed as: a look under the semantic model `model`
/// that reads beyond the code of its unit what the pass declares (`reach`), the units nested in
/// it of the kinds `stops` left to their own looks.
#[derive(Clone)]
pub struct Look {
    pub model: Rc<std::cell::RefCell<SemanticModel>>,
    pub reach: Reach,
    pub stops: Option<fn(&Js) -> bool>,
}

/// `UnitTransformer` of the JavaScript library: besides what a look reads beyond the code of its
/// unit (`reach`), a pass declares whether a look asks an analysis at all ([`asks`]), and the
/// kinds of fact a look reads of every binding the code of its unit names ([`kinds`]), which have
/// to be kinds the library finds units by (`REFERENCED_KINDS`).
///
/// [`asks`]: JsUnitTransformer::asks
/// [`kinds`]: JsUnitTransformer::kinds
pub trait JsUnitTransformer: UnitTransformer<Js> {
    /// `asks`.
    fn asks(&self) -> bool {
        false
    }

    /// `kinds`.
    fn kinds(&self) -> KindSet {
        KindSet::EMPTY
    }

    /// `__init_subclass__`: the declaration is refused (`TypeError`) where it names units of
    /// another rule than those of the semantic model, kinds no unit is found by, kinds while the
    /// pass asks nothing, or kinds of nested unit left to their own looks while a look reads no
    /// nested unit. The check of the base comes first, as `super().__init_subclass__` does.
    fn check_js_declaration(&self) -> Result<()> {
        self.check_declaration()?;
        let name = self.pass_name();
        let units = self.units();
        if units.is_unit as usize != MODEL_UNITS.is_unit as usize
            || units.covers as usize != MODEL_UNITS.covers as usize
            || units.nested_kind as usize != MODEL_UNITS.nested_kind as usize
        {
            return Err(Error::Type(format!("{} declares units of another rule than those of the semantic model", name)));
        }
        let kinds = self.kinds();
        let unknown = kinds.minus(referenced_kinds());
        if !unknown.is_empty() {
            let mut names: Vec<&str> = unknown.kinds().into_iter().map(|k| k.value()).collect();
            names.sort();
            let listed: Vec<String> = names.iter().map(|n| format!("'{}'", n)).collect();
            return Err(Error::Type(format!("{} declares kinds of fact no unit is found by: [{}]", name, listed.join(", "))));
        }
        if !kinds.is_empty() && !self.asks() {
            return Err(Error::Type(format!("{} declares kinds of fact it reads and that it asks no analysis", name)));
        }
        if self.nested_stops().is_some() && !self.reach().contains(Reach::NESTED) {
            return Err(Error::Type(format!("{} leaves nested units to their own looks and reads none", name)));
        }
        Ok(())
    }
}

/// `visit_JsScript`: the handler of the script starts the run of the pass; a pass's
/// [`UnitTransformer::handle`] calls this for every node and handles the kinds it has handlers
/// for before. Any other node is visited by `generic_visit`.
pub fn visit_script<T: UnitTransformer<Js>>(pass: &mut T, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
    if !matches!(tree.kind(node), Js::Script { .. }) {
        return generic_visit(pass, tree, node);
    }
    if !tree.enter(1) {
        return None;
    }
    pass.run(tree, node);
    tree.leave(1);
    None
}

#[cfg(test)]
mod tests {
    //! The refusals of `__init_subclass__`, with the messages the reference gives (asked of the
    //! oracle by defining the classes; see the report of W4a).
    use super::*;
    use crate::scripts::base::unitpass::UnitState;
    use crate::scripts::base::units::UnitRule;
    use crate::scripts::base::{Transformer, TransformerState};
    use crate::scripts::js::analysis::reads::ReadKind;

    struct P {
        state: TransformerState,
        units: UnitState<Js>,
        kinds: KindSet,
        asks: bool,
        stops: bool,
        walks: bool,
        looks_at: bool,
    }

    fn pass() -> P {
        P { state: TransformerState::new(), units: UnitState::new(), kinds: KindSet::EMPTY, asks: false, stops: false, walks: false, looks_at: false }
    }

    impl Transformer<Js> for P {
        fn state(&self) -> &TransformerState {
            &self.state
        }
        fn state_mut(&mut self) -> &mut TransformerState {
            &mut self.state
        }
        fn visit(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
            crate::scripts::base::unitpass::unit_visit(self, tree, node)
        }
    }

    impl UnitTransformer<Js> for P {
        fn unit_state(&self) -> &UnitState<Js> {
            &self.units
        }
        fn unit_state_mut(&mut self) -> &mut UnitState<Js> {
            &mut self.units
        }
        fn units(&self) -> UnitRule<Js> {
            MODEL_UNITS
        }
        fn nested_stops(&self) -> Option<fn(&Js) -> bool> {
            self.stops.then_some(Js::is_function as fn(&Js) -> bool)
        }
        fn walks(&self) -> bool {
            self.walks
        }
        fn looks_at(&self) -> Option<fn(&Js) -> bool> {
            self.looks_at.then_some(Js::is_function as fn(&Js) -> bool)
        }
        fn pass_name(&self) -> &'static str {
            "P"
        }
    }

    impl JsUnitTransformer for P {
        fn asks(&self) -> bool {
            self.asks
        }
        fn kinds(&self) -> KindSet {
            self.kinds
        }
    }

    fn message(p: &P) -> String {
        match p.check_js_declaration() {
            Ok(()) => "ok".to_string(),
            Err(Error::Type(text)) => text,
            Err(other) => format!("{:?}", other),
        }
    }

    #[test]
    fn declarations() {
        let mut names: Vec<&str> = referenced_kinds().kinds().into_iter().map(|k| k.value()).collect();
        names.sort();
        assert_eq!(names, ["names", "one_function", "owned", "resolution", "unattributed", "values"]);
        let p = P { kinds: KindSet::of(&[ReadKind::Graph, ReadKind::Whole]), ..pass() };
        assert_eq!(message(&p), "P declares kinds of fact no unit is found by: ['graph', 'whole']");
        let p = P { kinds: KindSet::of(&[ReadKind::Values]), ..pass() };
        assert_eq!(message(&p), "P declares kinds of fact it reads and that it asks no analysis");
        let p = P { kinds: KindSet::of(&[ReadKind::Values]), asks: true, ..pass() };
        assert_eq!(message(&p), "ok");
        let p = P { stops: true, ..pass() };
        assert_eq!(message(&p), "P leaves nested units to their own looks and reads none");
        let p = P { walks: true, looks_at: true, ..pass() };
        assert_eq!(message(&p), "P walks and names the kinds of unit it looks at");
    }
}
