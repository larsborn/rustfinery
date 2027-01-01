//! Which calls of named functions the interpreter may run, and the interpreter a run of one gets:
//! a port of `refinery.lib.scripts.js.deobfuscation.admission`. The function evaluator folds the
//! calls this admits, and the recovery of state machines runs them on the values a machine
//! computes.
//!
//! # Port notes
//!
//! - [`KeptPurity`] is shared as `Rc<KeptPurity>` ([`SharedPurity`]); its state lives behind
//!   `RefCell`s and no borrow is held across a computation, since working out a constant may run
//!   the interpreter, which asks the admission for constants again.
//! - The `with model.reading_*(...)` blocks of the reference note their read path
//!   (`binding::noted` / `noted_node`) and run the block, as those methods do.
//! - A Python exception out of the cache is noted on the tree (`tree.fail_with`) where the
//!   reference lets it propagate through a method that answers a value; the caller reads
//!   `tree.failed()`. [`CallAdmission::new`] answers the error of the cache.
//! - `KeptPurity.changes` holds the functions as ids: no node is ever freed here, so the weak sets
//!   of the reference are plain sets; a function nothing holds is one no reader asks about.
//! - The frames of the recursion through constants and method chains are counted
//!   (`binding_constant`, `KeptPurity.constant`, `_binding_constant`, `method_chain_value`,
//!   `KeptPurity.chain`, `_method_chain_value`, `constant_at`), to be calibrated with the djs
//!   vectors.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use indexmap::{IndexMap, IndexSet};

use crate::error::{Error, Result};
use crate::scripts::base::analysis::components::strongly_connected_components;
use crate::scripts::base::{ModelCache as ModelCacheTrait, NodeId, Shared};
use crate::scripts::js::analysis::cache::{ModelCache, SharedModel};
use crate::scripts::js::analysis::changes::{Fact, ModelChange, ReportKind, RunFact, Standing, ASKED_OF_THE_RUN, TOLD_THE_RUN};
use crate::scripts::js::analysis::effects::{AnchoredTrust, EffectModel};
use crate::scripts::js::analysis::evaluation::walk_scope;
use crate::scripts::js::analysis::judgments::answer_in;
use crate::scripts::js::analysis::model::binding::{noted, noted_node};
use crate::scripts::js::analysis::model::{call_supplies_an_arguments_object, declared_once, Arena, BindingId, JsModel, ScopeId, SemanticModel};
use crate::scripts::js::analysis::reach::{holders, reached, Holder, KeptAnswers, NoteIndex, SubjectKey};
use crate::scripts::js::analysis::reads::{self, every_fact, new_notes, KindSet, NotedAnswers, Notes, ReadKind};
use crate::scripts::js::deobfuscation::helpers::{
    binding_constant as spelled_binding_constant, held_constant, is_reference, names_global_value, references_receiver_this,
};
use crate::scripts::js::deobfuscation::interpreter::{
    is_runtime_name, named_parameters, names_runtime_builtin, JsInterpreter, Setup, Stop as InterpreterStop,
};
use crate::scripts::js::model::{strip_parens, Js, JsTree};
use crate::scripts::js::values::{Value, GLOBAL_VALUE_NAMES};

/// The answers the tree keeps for every function, shared.
pub type SharedPurity = Rc<KeptPurity>;

/// A constant as the admission answers it: whether it is known, and its value.
pub type Constant = (bool, Value);

fn unknown() -> Constant {
    (false, Value::Undefined)
}

fn is_function(tree: &JsTree, node: NodeId) -> bool {
    tree.kind(node).is_function()
}

fn identifier(tree: &JsTree, node: Option<NodeId>) -> Option<&str> {
    match node.map(|n| tree.kind(n)) {
        Some(Js::Identifier { name, .. }) => Some(name.as_str()),
        _ => None,
    }
}

/// The name of a function declaration or expression (`func.id.name`).
fn function_id_name(tree: &JsTree, func: NodeId) -> Option<String> {
    match tree.kind(func) {
        Js::FunctionDeclaration { id, .. } | Js::FunctionExpression { id, .. } => identifier(tree, *id).map(str::to_string),
        _ => None,
    }
}

/// `_bindings_read_by`: the bindings `expression` reads where it is evaluated.
fn bindings_read_by(tree: &JsTree, model: &SemanticModel, expression: NodeId) -> Vec<BindingId> {
    walk_scope(tree, expression, false)
        .into_iter()
        .filter(|node| matches!(tree.kind(*node), Js::Identifier { .. }))
        .filter_map(|node| model.resolve(tree, node))
        .collect()
}

/// `_bindings_its_value_reads`.
fn bindings_its_value_reads(tree: &JsTree, model: &SemanticModel, binding: BindingId) -> Vec<BindingId> {
    match model.singular_value(tree, Some(binding)) {
        None => Vec::new(),
        Some(value) => bindings_read_by(tree, model, value).into_iter().filter(|read| *read != binding).collect(),
    }
}

/// `_is_value_closed`: whether every part of the function a call computes references only its
/// own parameters, names declared within its body, the names in `known`, registry built-ins and
/// well-known globals.
fn is_value_closed(tree: &JsTree, func: NodeId, known: &HashSet<String>, model: &SemanticModel) -> bool {
    let Some(parameters) = named_parameters(tree, func) else { return false };
    let Some(body) = tree.kind(func).function_body() else { return true };
    let mut local_names = parameters.names();
    collect_declared_names(tree, body, &mut local_names);
    for (position, (_, default)) in parameters.named.iter().enumerate() {
        let Some(default) = default else { continue };
        let earlier: HashSet<String> = parameters.named[..position].iter().map(|(name, _)| name.clone()).collect();
        if !default_is_value_closed(tree, *default, &earlier, &local_names, known, model) {
            return false;
        }
    }
    if let Some(name) = function_id_name(tree, func) {
        local_names.insert(name);
    }
    if references_receiver_this(tree, body) {
        return false;
    }
    for part in computed_parts(tree, body) {
        for node in walk_scope(tree, part, false) {
            let Js::Identifier { name, .. } = tree.kind(node) else { continue };
            if !is_reference(tree, node) || local_names.contains(name) {
                continue;
            }
            if known.contains(name) {
                continue;
            }
            if names_runtime_builtin(tree, node, model) || names_global_value(tree, node, model) {
                continue;
            }
            if name == "arguments" && call_supplies_an_arguments_object(tree, model, func) {
                continue;
            }
            return false;
        }
    }
    true
}

/// `_default_is_value_closed`.
fn default_is_value_closed(
    tree: &JsTree,
    default: NodeId,
    earlier: &HashSet<String>,
    local_names: &HashSet<String>,
    known: &HashSet<String>,
    model: &SemanticModel,
) -> bool {
    if references_receiver_this(tree, default) {
        return false;
    }
    for node in tree.walk(default) {
        let kind = tree.kind(node);
        if kind.is_function() || matches!(kind, Js::ClassDeclaration { .. } | Js::ClassExpression { .. }) {
            return false;
        }
        let Js::Identifier { name, .. } = kind else { continue };
        if !is_reference(tree, node) {
            continue;
        }
        if earlier.contains(name) {
            continue;
        }
        if local_names.contains(name) {
            return false;
        }
        if known.contains(name) || names_runtime_builtin(tree, node, model) || names_global_value(tree, node, model) {
            continue;
        }
        return false;
    }
    true
}

/// `_computed_parts`: the parts of a function's body a call computes.
pub(crate) fn computed_parts(tree: &JsTree, body: NodeId) -> Vec<NodeId> {
    let Js::BlockStatement { body: statements, .. } = tree.kind(body) else { return vec![body] };
    let Some((&switch, after)) = statements.split_first() else { return vec![body] };
    let Js::SwitchStatement { discriminant: Some(discriminant), cases, .. } = tree.kind(switch) else { return vec![body] };
    if cases.is_empty() {
        return vec![body];
    }
    let mut tests = Vec::new();
    for &case in cases {
        let Js::SwitchCase { test, body: case_body } = tree.kind(case) else { return vec![body] };
        let Some((&returned, evaluated)) = case_body.split_last() else { return vec![body] };
        if !evaluated.iter().all(|s| matches!(tree.kind(*s), Js::ExpressionStatement { .. })) {
            return vec![body];
        }
        if !matches!(tree.kind(returned), Js::ReturnStatement { argument: Some(_) }) {
            return vec![body];
        }
        if let Some(test) = test {
            tests.push(*test);
        }
    }
    let mut parts = vec![*discriminant];
    parts.extend(tests);
    parts.extend(after.iter().copied());
    parts
}

/// `_collect_declared_names`.
fn collect_declared_names(tree: &JsTree, body: NodeId, names: &mut HashSet<String>) {
    if !matches!(tree.kind(body), Js::BlockStatement { .. }) {
        return;
    }
    for node in walk_scope(tree, body, false) {
        match tree.kind(node) {
            Js::VariableDeclaration { declarations, .. } => {
                for &declaration in declarations {
                    if let Js::VariableDeclarator { id, .. } = tree.kind(declaration) {
                        if let Some(name) = identifier(tree, *id) {
                            names.insert(name.to_string());
                        }
                    }
                }
            }
            Js::FunctionDeclaration { id, .. } => {
                if let Some(name) = identifier(tree, *id) {
                    names.insert(name.to_string());
                }
            }
            Js::CatchClause { param, .. } => {
                if let Some(name) = identifier(tree, *param) {
                    names.insert(name.to_string());
                }
            }
            _ => {}
        }
    }
}

/// `_unresolved_names`: the external names `func` reads that are not locally declared, not in
/// `known`, and not well-known globals or runtime names.
pub(crate) fn unresolved_names(tree: &JsTree, func: NodeId, known: &HashSet<String>, model: &SemanticModel) -> HashSet<String> {
    let Some(body) = tree.kind(func).function_body() else { return HashSet::new() };
    let mut local_names: HashSet<String> =
        tree.kind(func).function_params().unwrap_or(&[]).iter().filter_map(|p| identifier(tree, Some(*p)).map(str::to_string)).collect();
    collect_declared_names(tree, body, &mut local_names);
    if let Some(name) = function_id_name(tree, func) {
        local_names.insert(name);
    }
    let mut read: IndexSet<String> = IndexSet::new();
    let mut host_supplied: HashSet<String> = HashSet::new();
    let mut claimed: HashSet<String> = HashSet::new();
    for node in walk_scope(tree, body, true) {
        let Js::Identifier { name, .. } = tree.kind(node) else { continue };
        if !is_reference(tree, node) || local_names.contains(name) {
            continue;
        }
        let assigned = match tree.parent(node).map(|p| tree.kind(p)) {
            Some(Js::AssignmentExpression { left, operator, .. }) if *left == Some(node) => Some(operator.as_str()),
            _ => None,
        };
        match assigned {
            Some(operator) => {
                if operator != "=" {
                    read.insert(name.clone());
                }
            }
            None => {
                read.insert(name.clone());
                if names_runtime_builtin(tree, node, model) || names_global_value(tree, node, model) {
                    host_supplied.insert(name.clone());
                } else if name == "arguments" && call_supplies_an_arguments_object(tree, model, func) {
                    host_supplied.insert(name.clone());
                } else if GLOBAL_VALUE_NAMES.contains(&name.as_str()) || is_runtime_name(name) {
                    claimed.insert(name.clone());
                }
            }
        }
    }
    let mut external = HashSet::new();
    for name in read {
        if known.contains(&name) {
            continue;
        }
        if host_supplied.contains(&name) && !claimed.contains(&name) {
            continue;
        }
        external.insert(name);
    }
    external
}

/// `is_evaluable`: whether every name a call to `func` reads has an answer, given the `known`
/// names.
pub fn is_evaluable(tree: &JsTree, func: NodeId, known: &HashSet<String>, model: &SemanticModel) -> bool {
    if is_value_closed(tree, func, known, model) {
        return true;
    }
    let Some(body) = tree.kind(func).function_body() else { return false };
    !matches!(tree.kind(func), Js::FunctionDeclaration { .. }) && !references_receiver_this(tree, body) && unresolved_names(tree, func, known, model).is_empty()
}

/// `_stands_in`: whether a scope of the code of `func` holds `node`.
fn stands_in(model: &SemanticModel, node: NodeId, func: NodeId) -> bool {
    match model.scope_of(node) {
        Some(scope) => model.arena.introduced_within(scope, func),
        None => false,
    }
}

/// `_established_outside`: whether no write establishing the value of `binding` stands in
/// `function`, read as a question of the values of the binding.
fn established_outside(tree: &JsTree, model: &SemanticModel, binding: BindingId, function: NodeId) -> bool {
    noted(ReadKind::Values, binding);
    match model.binding_establishment_sites(tree, Some(binding), false) {
        None => false,
        Some(sites) => !sites.iter().any(|site| *site == function || stands_in(model, *site, function)),
    }
}

/// `_the_same`: whether two answers of the admission are the same value: numbers by their bits,
/// lists and objects element by element.
pub fn the_same(mine: &Value, theirs: &Value) -> bool {
    match (mine, theirs) {
        (Value::Number(a), Value::Number(b)) => {
            if a.is_nan() || b.is_nan() {
                return a.is_nan() && b.is_nan();
            }
            a == b && a.is_sign_negative() == b.is_sign_negative()
        }
        (Value::Array(a), Value::Array(b)) | (Value::Buffer(a), Value::Buffer(b)) => {
            let (a, b) = (a.borrow(), b.borrow());
            a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| the_same(x, y))
        }
        (Value::Object(a), Value::Object(b)) => {
            let (a, b) = (a.borrow(), b.borrow());
            a.len() == b.len() && a.keys().all(|k| b.contains_key(k)) && a.iter().all(|(k, v)| the_same(v, &b[k]))
        }
        (Value::Undefined, Value::Undefined) | (Value::Null, Value::Null) | (Value::Hole, Value::Hole) => true,
        (Value::Bool(a), Value::Bool(b)) => a == b,
        (Value::Str(a), Value::Str(b)) => a == b,
        (Value::Function(a), Value::Function(b)) => a == b,
        (Value::Builtin(a), Value::Builtin(b)) => std::ptr::eq(*a, *b) || a.name == b.name && a.is_constructor == b.is_constructor,
        (Value::ArrayIterator(a), Value::ArrayIterator(b)) => Rc::ptr_eq(a, b),
        (Value::RegExp(a), Value::RegExp(b)) => Rc::ptr_eq(a, b),
        _ => false,
    }
}

fn the_same_constant(mine: &Constant, theirs: &Constant) -> bool {
    mine.0 == theirs.0 && the_same(&mine.1, &theirs.1)
}

/// `_resolved`: the binding `name` resolves to from `scope` outward.
fn resolved(arena: &Arena, scope: Option<ScopeId>, name: &str) -> Option<BindingId> {
    let mut current = scope;
    while let Some(s) = current {
        if let Some(binding) = arena[s].bindings.get(name) {
            return Some(*binding);
        }
        current = arena[s].parent;
    }
    None
}

/// `_READ`: the states whose reports name a change of what deciding whether a call of a function
/// may be run reads.
const READ: &[ReportKind] =
    &[ReportKind::ModelChange, ReportKind::RecordChange, ReportKind::ScanChange, ReportKind::EffectChange, ReportKind::FlowChange, ReportKind::TamperingChange];

/// `_Answer`: what `KeptPurity` holds for one function.
#[derive(Clone)]
pub struct Answer {
    pub pure: bool,
    pub read: Rc<HashSet<NodeId>>,
    pub run: Notes<JsModel>,
}

/// `_Reading`: what deciding whether a call of a function may be run reads of it once.
pub struct Reading {
    pub notes: Notes<JsModel>,
    pub held: bool,
    pub names: IndexMap<String, (Option<NodeId>, bool)>,
}

impl Reading {
    /// `functions`.
    pub fn functions(&self) -> HashSet<NodeId> {
        self.names.values().filter_map(|(function, _)| *function).collect()
    }
}

/// `KeptPurity`: for every function of one tree, whether a call of it may be run where it is in
/// place, kept with the tree under the options of the models and brought up to the tree the
/// models describe by every admission built over it.
pub struct KeptPurity {
    pub model: SharedModel,
    pub index: Rc<RefCell<NoteIndex>>,
    pub answers: KeptAnswers<Answer>,
    pub standing: RefCell<Option<Standing<JsModel>>>,
    pub version: Cell<Option<u64>>,
    pub changes: RefCell<Vec<HashSet<NodeId>>>,
    pub declared: KeptAnswers<Constant>,
    pub constants: RefCell<NotedAnswers<BindingId, Constant, JsModel>>,
    pub chains: RefCell<NotedAnswers<NodeId, Constant, JsModel>>,
    asked: RefCell<HashSet<BindingId>>,
    telling: RefCell<HashMap<usize, (Notes<JsModel>, BTreeSet<Fact>)>>,
    run: RefCell<Option<Vec<bool>>>,
}

const KEPT_PURITY: &str = "js.admission.KeptPurity";

impl KeptPurity {
    pub fn new(model: SharedModel) -> KeptPurity {
        let index = Rc::new(RefCell::new(NoteIndex::new()));
        KeptPurity {
            model,
            answers: KeptAnswers::new(index.clone(), Holder::Answer),
            declared: KeptAnswers::new(index.clone(), Holder::Answer),
            index,
            standing: RefCell::new(None),
            version: Cell::new(None),
            changes: RefCell::new(Vec::new()),
            constants: RefCell::new(NotedAnswers::new()),
            chains: RefCell::new(NotedAnswers::new()),
            asked: RefCell::new(HashSet::new()),
            telling: RefCell::new(HashMap::new()),
            run: RefCell::new(None),
        }
    }

    /// `_key`, and the root of the tree of the models.
    fn key(models: &Shared<ModelCache>) -> (NodeId, String) {
        models.with(|cache| {
            let options = ModelCacheTrait::model_options(cache).unwrap_or_default();
            (ModelCacheTrait::root(cache), format!("{}\0{}", KEPT_PURITY, options))
        })
    }

    /// `kept`: the answers the tree of `models` keeps under their options, as they stand.
    pub fn kept(tree: &mut JsTree, models: &Shared<ModelCache>) -> Option<SharedPurity> {
        let (root, key) = KeptPurity::key(models);
        tree.kept_results(root).get(&key).and_then(|held| held.clone().downcast::<KeptPurity>().ok())
    }

    /// `forget`.
    pub fn forget(tree: &mut JsTree, models: &Shared<ModelCache>) {
        let (root, key) = KeptPurity::key(models);
        tree.kept_results(root).remove(&key);
    }

    /// `brought_up_to_date`: the answers the tree of `models` keeps, brought up to the tree as it
    /// stands, as building an admission over it does.
    pub fn brought_up_to_date(tree: &mut JsTree, models: &Shared<ModelCache>) -> Result<SharedPurity> {
        let root = models.with(|cache| ModelCacheTrait::root(cache));
        let admission = CallAdmission::new(tree, models.clone(), root)?;
        Ok(admission.purity())
    }

    /// `current`: the answers the tree of the models of `admission` keeps, brought up to the tree
    /// those models describe, apart from every computation in progress; new answers where the tree
    /// keeps none, keeps them for another semantic model, or where what changed since they stood
    /// is not known. An update that raises leaves no answers with the tree.
    pub fn current(tree: &mut JsTree, admission: &CallAdmission) -> Result<SharedPurity> {
        let models = admission.cache.clone();
        let model = admission.effects.model_rc().clone();
        let (root, key) = KeptPurity::key(&models);
        let _apart = reads::apart::<JsModel>();
        let result = (|| -> Result<SharedPurity> {
            let kept = tree.kept_results(root).get(&key).and_then(|held| held.clone().downcast::<KeptPurity>().ok());
            if let Some(kept) = kept {
                if Rc::ptr_eq(&kept.model, &model) {
                    admission.set_purity(kept.clone());
                    if kept.update(tree, admission, &kept, true)? {
                        return Ok(kept);
                    }
                }
            }
            let kept = Rc::new(KeptPurity::new(model.clone()));
            tree.kept_results(root).insert(key.clone(), kept.clone());
            admission.set_purity(kept.clone());
            kept.update(tree, admission, &kept, true)?;
            Ok(kept)
        })();
        if result.is_err() || tree.failed() {
            KeptPurity::forget(tree, &models);
        }
        result
    }

    /// `position`: where a reader of the answers stands in the list of what each update changed.
    pub fn position(&self) -> usize {
        self.changes.borrow().len()
    }

    /// `changed_since`: the functions whose answer an update after `position` changed or
    /// dropped.
    pub fn changed_since(&self, position: usize) -> HashSet<NodeId> {
        let mut found = HashSet::new();
        for changed in self.changes.borrow().iter().skip(position) {
            found.extend(changed.iter().copied());
        }
        found
    }

    /// `answer`: the answer held for `function`.
    pub fn answer(&self, function: NodeId) -> Option<Answer> {
        self.answers.kept(function).map(|(answer, _)| answer)
    }

    fn unit_as_read(&self) -> impl Fn(&JsTree, NodeId) -> Option<NodeId> + '_ {
        move |tree, node| self.model.borrow().unit_as_read(tree, node)
    }

    /// `constant`: the constant `binding` holds, worked out once, and what working it out told
    /// the run.
    pub fn constant(&self, tree: &mut JsTree, admission: &CallAdmission, binding: BindingId) -> (Constant, BTreeSet<Fact>) {
        let declared = declared_once(&self.model.borrow().arena[binding]);
        if self.asked.borrow().contains(&binding) && !self.answered(binding) {
            return (unknown(), BTreeSet::new());
        }
        self.asked.borrow_mut().insert(binding);
        if !tree.enter(3) {
            if !self.answered(binding) {
                self.asked.borrow_mut().remove(&binding);
            }
            return (unknown(), BTreeSet::new());
        }
        let result = match declared {
            None => {
                let answer = answer_in(&self.constants, binding, |_| admission.binding_constant_inner(tree, binding));
                let kept = self.constants.borrow().kept(&binding);
                (answer, self.told(kept))
            }
            Some(declared) => {
                let answer = self.declared.answer_unsettled(tree, declared, &mut |tree, _| admission.binding_constant_inner(tree, binding));
                let kept = self.declared.kept(declared);
                (answer, self.told(kept))
            }
        };
        tree.leave(3);
        if tree.failed() && !self.answered(binding) {
            self.asked.borrow_mut().remove(&binding);
        }
        result
    }

    /// `_answered`: whether the constant of `binding` is kept.
    fn answered(&self, binding: BindingId) -> bool {
        let declared = declared_once(&self.model.borrow().arena[binding]);
        match declared {
            None => self.constants.borrow().contains(&binding),
            Some(declared) => self.declared.contains(declared),
        }
    }

    /// `work_out_the_names_read_by`: work out the constants of the names `chain` reads, and of
    /// the names their values read in turn, deepest first and each once.
    pub fn work_out_the_names_read_by(&self, tree: &mut JsTree, admission: &CallAdmission, chain: NodeId) {
        let names_read_by = |tree: &JsTree, binding: BindingId| -> Vec<BindingId> {
            noted(ReadKind::Values, binding);
            bindings_its_value_reads(tree, &self.model.borrow(), binding)
        };
        let mut early: HashMap<BindingId, bool> = HashMap::new();
        let mut order: Vec<BindingId> = Vec::new();
        let roots = bindings_read_by(tree, &self.model.borrow(), chain);
        for root in roots {
            if early.contains_key(&root) || self.asked.borrow().contains(&root) {
                continue;
            }
            early.insert(root, true);
            let mut stack: Vec<(BindingId, Vec<BindingId>, usize)> = vec![(root, names_read_by(tree, root), 0)];
            let mut open: HashSet<BindingId> = HashSet::from([root]);
            while let Some(top) = stack.last_mut() {
                let current = top.0;
                let mut pushed = None;
                while top.2 < top.1.len() {
                    let name = top.1[top.2];
                    top.2 += 1;
                    if self.asked.borrow().contains(&name) {
                        if !self.answered(name) {
                            early.insert(current, false);
                        }
                    } else if open.contains(&name) {
                        early.insert(current, false);
                    } else if let Some(&known) = early.get(&name) {
                        if !known {
                            early.insert(current, false);
                        }
                    } else {
                        early.insert(name, true);
                        open.insert(name);
                        pushed = Some(name);
                        break;
                    }
                }
                if let Some(name) = pushed {
                    let names = names_read_by(tree, name);
                    stack.push((name, names, 0));
                    continue;
                }
                stack.pop();
                open.remove(&current);
                if early[&current] {
                    order.push(current);
                } else if let Some(top) = stack.last() {
                    early.insert(top.0, false);
                }
            }
        }
        for name in order {
            if tree.failed() {
                break;
            }
            self.constant(tree, admission, name);
        }
    }

    /// `chain`: the value the method call `call` computes where it stands, worked out once, read
    /// as the code of the unit holding `call`, and what working it out told the run.
    pub fn chain(&self, tree: &mut JsTree, admission: &CallAdmission, call: NodeId) -> (Constant, BTreeSet<Fact>) {
        if !tree.enter(5) {
            return (unknown(), BTreeSet::new());
        }
        let answer = answer_in(&self.chains, call, |_| {
            noted_node(ReadKind::Standing, call);
            admission.method_chain_value_inner(tree, call)
        });
        tree.leave(5);
        let kept = self.chains.borrow().kept(&call);
        (answer, self.told(kept))
    }

    /// `_told`: what working out the answer `held` holds told the run.
    fn told(&self, held: Option<(Constant, Notes<JsModel>)>) -> BTreeSet<Fact> {
        let Some((_, notes)) = held else { return BTreeSet::new() };
        let id = reads::notes_id(&notes);
        if let Some((_, told)) = self.telling.borrow().get(&id) {
            return told.clone();
        }
        let told: BTreeSet<Fact> = every_fact(&notes).into_iter().filter(|fact| TOLD_THE_RUN.iter().any(|t| Fact::Run(*t) == *fact)).collect();
        self.telling.borrow_mut().insert(id, (notes, told.clone()));
        told
    }

    /// `_update`: bring the answers up to the tree the models of `admission` describe, where it is
    /// known what changed since they stood; whether it is. `this` is the shared answers this is.
    fn update(&self, tree: &mut JsTree, admission: &CallAdmission, this: &SharedPurity, checked: bool) -> Result<bool> {
        let models = admission.cache.clone();
        let version = models.with(|cache| cache.described());
        let mut pending: IndexSet<NodeId> = IndexSet::new();
        let mut dropped: HashSet<NodeId> = HashSet::new();
        let standing = self.standing.borrow().clone();
        match &standing {
            None => {
                let units = self.model.borrow().units.as_ref().map(|units| units.units()).unwrap_or_default();
                pending.extend(units.into_iter().filter(|unit| is_function(tree, *unit)));
            }
            Some(standing) if Some(version) != self.version.get() => {
                {
                    let unit_of = self.unit_as_read();
                    self.declared.settle(tree, &unit_of);
                }
                let named = states_named(&self.index.borrow());
                let now = models.with(|cache| cache.standing(tree, READ, &named))?;
                let changed = standing.until(&now)?;
                if !changed.knows(&[ReportKind::ModelChange, ReportKind::RecordChange])? {
                    return Ok(false);
                }
                let report = changed.known::<ModelChange<JsModel>>()?;
                for &unit in report.dropped_units.iter() {
                    if self.answers.forget(unit).is_some() {
                        dropped.insert(unit);
                    }
                }
                for &unit in report.new_units.iter().chain(report.rebuilt_units.iter()) {
                    if is_function(tree, unit) {
                        pending.insert(unit);
                    }
                }
                let owners = {
                    let index = self.index.borrow();
                    let model = self.model.borrow();
                    reached(&index, tree, &model, &changed, KindSet::EMPTY)?
                };
                let nodes: Vec<NodeId> = owners.into_iter().map(|(_, node)| node).collect();
                pending.extend(self.forgotten(tree, nodes));
            }
            Some(_) => {}
        }
        let mut run = Vec::new();
        for &(yes, _) in ASKED_OF_THE_RUN {
            run.push(models.with(|cache| cache.answers_yes(tree, yes))?);
        }
        if Some(version) != self.version.get() || Some(&run) != self.run.borrow().as_ref() {
            *self.constants.borrow_mut() = NotedAnswers::new();
            *self.chains.borrow_mut() = NotedAnswers::new();
            self.asked.borrow_mut().clear();
            self.telling.borrow_mut().clear();
        }
        *self.run.borrow_mut() = Some(run);
        let otherwise = self.answered_otherwise(tree, &models)?;
        pending.extend(self.forgotten(tree, otherwise));
        let pending: IndexSet<NodeId> = {
            let model = self.model.borrow();
            pending.into_iter().filter(|f| model.units.as_ref().is_some_and(|units| units.knows(*f))).collect()
        };
        let mut changes = self.decide(tree, admission, pending)?;
        changes.extend(dropped);
        if !changes.is_empty() || standing.is_none() {
            self.changes.borrow_mut().push(changes);
        }
        let named = states_named(&self.index.borrow());
        let now = models.with(|cache| cache.standing(tree, READ, &named))?;
        *self.standing.borrow_mut() = Some(now);
        self.version.set(Some(version));
        if checked && models.with(|cache| cache.base().check_reuse) {
            self.check(tree, admission, this)?;
        }
        Ok(true)
    }

    /// `_forgotten`: forget the constant kept for every declaring name among `nodes`, and give back
    /// the functions among them.
    fn forgotten(&self, tree: &JsTree, nodes: impl IntoIterator<Item = NodeId>) -> Vec<NodeId> {
        let mut functions = Vec::new();
        for node in nodes {
            if is_function(tree, node) {
                functions.push(node);
            } else if self.declared.contains(node) {
                self.declared.forget(node);
            }
        }
        functions
    }

    /// `_answered_otherwise`.
    fn answered_otherwise(&self, tree: &mut JsTree, models: &Shared<ModelCache>) -> Result<Vec<NodeId>> {
        let mut found: IndexSet<NodeId> = IndexSet::new();
        let unsettled = self.declared.unsettled();
        for &(yes, no) in ASKED_OF_THE_RUN {
            let other = if models.with(|cache| cache.answers_yes(tree, yes))? { no } else { yes };
            for (node, notes) in &unsettled {
                if every_fact(notes).contains(&Fact::Run(other)) {
                    found.insert(*node);
                }
            }
            let index = self.index.borrow();
            if !index.facts.contains_key(&Fact::Run(yes)) && !index.facts.contains_key(&Fact::Run(no)) {
                continue;
            }
            found.extend(index.owners_of(holders(index.facts.get(&Fact::Run(other)))).into_iter().map(|(_, node)| node));
        }
        Ok(found.into_iter().collect())
    }

    /// `_readers_of`: the functions whose answer read the answer of one of `functions`.
    fn readers_of(&self, functions: &HashSet<NodeId>) -> HashSet<NodeId> {
        let index = self.index.borrow();
        let mut found = HashSet::new();
        let Some(admitted) = index.subjects.get(&ReadKind::Admitted) else { return found };
        for function in functions {
            found.extend(index.owners_of(holders(admitted.get(&SubjectKey::Node(*function)))).into_iter().map(|(_, node)| node));
        }
        found
    }

    /// `_decide`: decide again the answers of `pending`, and of every function in a strongly
    /// connected group with one of them; then every group reading an answer that changed, until
    /// no answer changes. Answers the functions whose answer changed.
    fn decide(&self, tree: &mut JsTree, admission: &CallAdmission, pending: IndexSet<NodeId>) -> Result<HashSet<NodeId>> {
        let mut changes: HashSet<NodeId> = HashSet::new();
        let mut done: HashSet<NodeId> = HashSet::new();
        let mut frontier: HashSet<NodeId> = pending.into_iter().collect();
        while !frontier.is_empty() {
            let readings: RefCell<HashMap<NodeId, Rc<Reading>>> = RefCell::new(HashMap::new());
            let reading = |tree: &mut JsTree, function: NodeId| -> Rc<Reading> {
                if let Some(found) = readings.borrow().get(&function) {
                    return found.clone();
                }
                let found = Rc::new(self.read(tree, admission, function));
                readings.borrow_mut().insert(function, found.clone());
                found
            };
            let mut sorted: Vec<NodeId> = frontier.iter().copied().collect();
            sorted.sort_by_key(|n| (tree.offset(*n), n.index()));
            let groups = {
                let tree = &mut *tree;
                strongly_connected_components(sorted, |function: &NodeId| -> Vec<NodeId> {
                    if done.contains(function) {
                        return Vec::new();
                    }
                    match self.answer(*function) {
                        Some(held) if !frontier.contains(function) => held.read.iter().copied().collect(),
                        _ => reading(tree, *function).functions().into_iter().collect(),
                    }
                })
            };
            if tree.failed() {
                return Ok(changes);
            }
            for group in groups {
                if group.iter().all(|member| done.contains(member)) {
                    continue;
                }
                let due = group.iter().any(|member| {
                    frontier.contains(member)
                        || match self.answer(*member) {
                            None => true,
                            Some(held) => !held.read.is_disjoint(&changes),
                        }
                });
                if !due {
                    done.extend(group.iter().copied());
                    continue;
                }
                let answers = self.fixpoint(tree, &group, &reading);
                if tree.failed() {
                    return Ok(changes);
                }
                for (member, answer) in answers {
                    let held = self.answer(member);
                    let differs = match &held {
                        None => true,
                        Some(held) => held.pure != answer.pure || held.run.borrow().facts != answer.run.borrow().facts,
                    };
                    if differs {
                        changes.insert(member);
                    }
                    let notes = reading(tree, member).notes.clone();
                    let unit_of = self.unit_as_read();
                    self.answers.keep(tree, member, answer, notes, &unit_of);
                }
                done.extend(group.iter().copied());
            }
            frontier = self.readers_of(&changes).into_iter().filter(|f| !done.contains(f)).collect();
        }
        Ok(changes)
    }

    /// `_fixpoint`: the least fixpoint of the answers of `group`, a strongly connected group of
    /// functions reading each other's answers.
    fn fixpoint(&self, tree: &mut JsTree, group: &[NodeId], reading: &dyn Fn(&mut JsTree, NodeId) -> Rc<Reading>) -> Vec<(NodeId, Answer)> {
        let mut admitted: IndexMap<NodeId, bool> = group.iter().map(|m| (*m, false)).collect();
        let mut readers: HashMap<NodeId, Vec<NodeId>> = group.iter().map(|m| (*m, Vec::new())).collect();
        for &member in group {
            for function in reading(tree, member).functions() {
                if let Some(list) = readers.get_mut(&function) {
                    list.push(member);
                }
            }
        }
        let mut work: Vec<NodeId> = group.to_vec();
        while let Some(member) = work.pop() {
            if tree.failed() {
                break;
            }
            if admitted[&member] {
                continue;
            }
            let found = reading(tree, member);
            if !self.evaluable(tree, member, &found, &admitted) {
                continue;
            }
            admitted.insert(member, true);
            work.extend(readers[&member].iter().copied());
        }
        let mut answers = Vec::new();
        for &member in group {
            let found = reading(tree, member);
            let run = new_notes::<JsModel>();
            let facts: Vec<Fact> = every_fact(&found.notes).into_iter().filter(|fact| matches!(fact, Fact::Run(_))).collect();
            if !facts.is_empty() {
                run.borrow_mut().read_facts(facts);
            }
            answers.push((member, Answer { pure: admitted[&member], read: Rc::new(found.functions()), run }));
        }
        answers
    }

    /// `_read`: what deciding whether a call of `function` may be run reads of it once, read as the
    /// computation of its unit with notes of its own.
    fn read(&self, tree: &mut JsTree, admission: &CallAdmission, function: NodeId) -> Reading {
        let effects = &admission.effects;
        let notes = new_notes::<JsModel>();
        let (held, names) = {
            let _frame = reads::computing(&self.model as &dyn std::any::Any, Some(function), &notes, KindSet::EMPTY);
            let around = self.model.borrow().units.as_ref().and_then(|units| units.holding(function));
            if let Some(around) = around {
                noted_node(ReadKind::Standing, around);
            }
            let names = self.model.borrow().function_names(tree, function);
            let held = match names {
                Some(names) => {
                    effects.unambiguous_function(tree, Some(names.own)) == Some(function) && effects.summary_of(function).is_literal_replaceable()
                }
                None => false,
            };
            let read = if held {
                noted_node(ReadKind::Callee, function);
                self.names(tree, admission, function)
            } else {
                IndexMap::new()
            };
            (held, read)
        };
        Reading { notes, held, names }
    }

    /// `_names`: for every name the body of `function` reads that resolves to a binding, the
    /// function the binding holds unambiguously, if any, and whether the binding holds a constant
    /// that no write inside `function` establishes.
    fn names(&self, tree: &mut JsTree, admission: &CallAdmission, function: NodeId) -> IndexMap<String, (Option<NodeId>, bool)> {
        let Some(body) = tree.kind(function).function_body() else { return IndexMap::new() };
        let effects = &admission.effects;
        let scope = self.model.borrow().function_scope(tree, function);
        let read: IndexSet<String> = walk_scope(tree, body, true)
            .into_iter()
            .filter(|node| is_reference(tree, *node))
            .filter_map(|node| identifier(tree, Some(node)).map(str::to_string))
            .collect();
        let mut found = IndexMap::new();
        for name in read {
            if tree.failed() {
                break;
            }
            let binding = resolved(&self.model.borrow().arena, scope, &name);
            let Some(binding) = binding else { continue };
            let held = effects.unambiguous_function(tree, Some(binding));
            let ((constant, _), _) = self.constant(tree, admission, binding);
            let outside = constant && established_outside(tree, &self.model.borrow(), binding, function);
            found.insert(name, (held, outside));
        }
        found
    }

    /// `_evaluable`: whether the body of `function` is evaluable with the names `reading` finds
    /// known.
    fn evaluable(&self, tree: &mut JsTree, function: NodeId, reading: &Reading, admitted: &IndexMap<NodeId, bool>) -> bool {
        if !reading.held {
            return false;
        }
        let answered = |other: NodeId| -> bool {
            if let Some(&answer) = admitted.get(&other) {
                return answer;
            }
            self.answer(other).is_some_and(|held| held.pure)
        };
        let _frame = reads::computing(&self.model as &dyn std::any::Any, Some(function), &reading.notes, KindSet::EMPTY);
        let mut known = HashSet::new();
        for (name, (held, constant)) in &reading.names {
            let admits = match held {
                Some(held) => {
                    noted_node(ReadKind::Admitted, *held);
                    answered(*held)
                }
                None => false,
            };
            if admits || *constant {
                known.insert(name.clone());
            }
        }
        noted_node(ReadKind::Callee, function);
        let model = self.model.borrow();
        is_evaluable(tree, function, &known, &model)
    }

    /// `_check`: raise where an answer held differs from the one deciding every function of the
    /// tree from scratch gives.
    fn check(&self, tree: &mut JsTree, admission: &CallAdmission, this: &SharedPurity) -> Result<()> {
        let fresh = Rc::new(KeptPurity::new(self.model.clone()));
        admission.set_purity(fresh.clone());
        let updated = fresh.update(tree, admission, &fresh, false);
        admission.set_purity(this.clone());
        updated?;
        let collect = |purity: &KeptPurity| -> HashMap<NodeId, bool> {
            purity.answers.nodes().into_iter().filter_map(|f| purity.answer(f).map(|held| (f, held.pure))).collect()
        };
        if collect(self) != collect(&fresh) {
            return Err(Error::Value("the kept answers of which calls may be run differ from those decided from scratch".into()));
        }
        for name in self.declared.nodes() {
            let Some((theirs, _)) = fresh.declared.kept(name) else { continue };
            if let Some((mine, _)) = self.declared.kept(name) {
                if !the_same_constant(&mine, &theirs) {
                    return Err(Error::Value("a kept constant differs from the one worked out from scratch".into()));
                }
            }
        }
        Ok(())
    }
}

/// The names of the states the notes held in `index` name, in a fixed order.
fn states_named(index: &NoteIndex) -> Vec<ReportKind> {
    let mut named: Vec<ReportKind> = index.states_named().into_iter().collect();
    named.sort_by_key(|kind| crate::scripts::js::analysis::changes::EVERY_REPORT_CHAIN.iter().position(|k| k == kind));
    named
}

/// `CallAdmission`: which calls of named functions the interpreter may run, for the tree one
/// effect model was built over.
pub struct CallAdmission {
    pub cache: Shared<ModelCache>,
    pub script: NodeId,
    pub effects: Rc<EffectModel>,
    purity: RefCell<Option<SharedPurity>>,
}

impl CallAdmission {
    /// `CallAdmission(cache, script)`: builds the effect model and brings the answers the tree
    /// keeps up to the tree the models describe.
    pub fn new(tree: &mut JsTree, cache: Shared<ModelCache>, script: NodeId) -> Result<CallAdmission> {
        let effects = cache.with(|c| c.effects(tree))?;
        let admission = CallAdmission { cache, script, effects, purity: RefCell::new(None) };
        let purity = KeptPurity::current(tree, &admission)?;
        admission.set_purity(purity);
        Ok(admission)
    }

    fn set_purity(&self, purity: SharedPurity) {
        *self.purity.borrow_mut() = Some(purity);
    }

    /// `_purity`.
    pub fn purity(&self) -> SharedPurity {
        self.purity.borrow().clone().expect("the answers of the admission")
    }

    fn model(&self) -> std::cell::Ref<'_, SemanticModel> {
        self.effects.model()
    }

    fn note(tree: &mut JsTree, error: Error) {
        tree.fail_with(error);
    }

    /// `is_pure`: whether a call of `func` may be run where it is in place, as the answers kept
    /// for every function decide it, read as that answer.
    pub fn is_pure(&self, tree: &mut JsTree, func: NodeId) -> bool {
        noted_node(ReadKind::Admitted, func);
        self.admitted(tree, func)
    }

    /// `_admitted`.
    fn admitted(&self, tree: &mut JsTree, func: NodeId) -> bool {
        let Some(answer) = self.purity().answer(func) else { return false };
        let facts = answer.run.borrow().facts.clone();
        if !facts.is_empty() {
            reads::take(&answer.run);
            self.tell_again(tree, &facts);
        }
        answer.pure
    }

    /// `_tell_again`: tell the run again what working out an answer kept told it, where the
    /// computation in progress notes what it tells the run.
    fn tell_again(&self, _tree: &mut JsTree, facts: &BTreeSet<Fact>) {
        if !reads::notes_the_run() {
            return;
        }
        let (records, described) = self.cache.with(|cache| (cache.records.clone(), cache.described()));
        if facts.contains(&Fact::Run(RunFact::Refused)) {
            records.refuse();
        }
        if facts.contains(&Fact::Run(RunFact::Deferred)) {
            records.defer(described);
        }
    }

    /// `holds`: whether `node` is part of the tree the admission answers for.
    pub fn holds(&self, tree: &JsTree, node: NodeId) -> bool {
        tree.tree_root(node) == self.script
    }

    /// `trust_at`: the trust questions at `node`, or `None` for a node outside the tree.
    pub fn trust_at(&self, tree: &mut JsTree, node: NodeId) -> Option<AnchoredTrust> {
        if !self.holds(tree, node) {
            return None;
        }
        match self.cache.with(|cache| cache.trust_at(tree, node)) {
            Ok(trust) => Some(trust),
            Err(error) => {
                CallAdmission::note(tree, error);
                None
            }
        }
    }

    /// `callee`: the function `call` runs, where the call is admitted.
    pub fn callee(&self, tree: &mut JsTree, call: NodeId) -> Option<NodeId> {
        let func = self.effects.static_callee(tree, call)?;
        if !self.is_pure(tree, func) {
            return None;
        }
        let callee = match tree.kind(call) {
            Js::CallExpression { callee, .. } => *callee,
            _ => None,
        };
        let name = strip_parens(tree, callee);
        if let Some(name) = name.filter(|n| matches!(tree.kind(*n), Js::Identifier { .. })) {
            let trust = match self.trust_at(tree, call) {
                Some(trust) => trust,
                None => self.effects.program_trust(),
            };
            if tree.failed() {
                return None;
            }
            let binding = self.model().resolve(tree, name);
            if trust.function(tree, binding) != Some(func) {
                return None;
            }
        }
        noted_node(ReadKind::Standing, call);
        if stands_in(&self.model(), call, func) {
            return None;
        }
        let dominance = match self.cache.with(|cache| cache.dominance(tree)) {
            Ok(dominance) => dominance,
            Err(error) => {
                CallAdmission::note(tree, error);
                return None;
            }
        };
        if !dominance.callee_established_before(tree, call) {
            return None;
        }
        Some(func)
    }

    /// `known_names`: the names `func`'s body reads that resolve, from `scope` outward, to
    /// something a call to `func` can be evaluated with.
    pub fn known_names(&self, tree: &mut JsTree, scope: Option<ScopeId>, func: NodeId) -> HashSet<String> {
        let Some(body) = tree.kind(func).function_body() else { return HashSet::new() };
        let mut names = HashSet::new();
        let read: IndexSet<String> = walk_scope(tree, body, true)
            .into_iter()
            .filter(|node| is_reference(tree, *node))
            .filter_map(|node| identifier(tree, Some(node)).map(str::to_string))
            .collect();
        for name in read {
            if tree.failed() {
                break;
            }
            let binding = resolved(&self.model().arena, scope, &name);
            let Some(binding) = binding else { continue };
            let function = self.effects.unambiguous_function(tree, Some(binding));
            if let Some(function) = function {
                if self.is_pure(tree, function) {
                    names.insert(name);
                    continue;
                }
            }
            if !self.binding_constant(tree, binding).0 {
                continue;
            }
            let outside = established_outside(tree, &self.model(), binding, func);
            if outside {
                names.insert(name);
            }
        }
        names
    }

    /// `binding_constant`: the constant `binding` holds once established.
    pub fn binding_constant(&self, tree: &mut JsTree, binding: BindingId) -> Constant {
        if !tree.enter(1) {
            return unknown();
        }
        let (answer, told) = self.purity().constant(tree, self, binding);
        self.tell_again(tree, &told);
        tree.leave(1);
        answer
    }

    /// `_binding_constant`: the constant `binding` holds, read as a question of its values.
    fn binding_constant_inner(&self, tree: &mut JsTree, binding: BindingId) -> Constant {
        if !tree.enter(3) {
            return unknown();
        }
        noted(ReadKind::Values, binding);
        let result = (|| {
            if let Some(value) = spelled_binding_constant(tree, &self.effects, binding) {
                return (true, value);
            }
            let singular = self.model().singular_value(tree, Some(binding));
            let chain = strip_parens(tree, singular);
            let Some(chain) = chain.filter(|c| matches!(tree.kind(*c), Js::CallExpression { .. })) else { return unknown() };
            let (known, value) = self.method_chain_value(tree, chain);
            if !known {
                return unknown();
            }
            match held_constant(tree, &self.effects, binding, value) {
                Some(value) => (true, value),
                None => unknown(),
            }
        })();
        tree.leave(3);
        result
    }

    /// `method_chain_value`: the value `call`, a method call, computes where it stands, kept for
    /// the version of the tree.
    pub fn method_chain_value(&self, tree: &mut JsTree, call: NodeId) -> Constant {
        if !tree.enter(1) {
            return unknown();
        }
        let (answer, told) = self.purity().chain(tree, self, call);
        self.tell_again(tree, &told);
        tree.leave(1);
        answer
    }

    /// `_method_chain_value`.
    fn method_chain_value_inner(&self, tree: &mut JsTree, call: NodeId) -> Constant {
        if !tree.enter(1) {
            return unknown();
        }
        let result = (|| {
            let callee = match tree.kind(call) {
                Js::CallExpression { callee, .. } => *callee,
                _ => None,
            };
            let member = strip_parens(tree, callee).is_some_and(|c| matches!(tree.kind(c), Js::MemberExpression { .. }));
            if !self.holds(tree, call) || !member {
                return unknown();
            }
            let trust = self.trust_at(tree, call);
            if tree.failed() || !self.effects.call_is_foldable(tree, call, None, trust.as_ref()) {
                return unknown();
            }
            self.purity().work_out_the_names_read_by(tree, self, call);
            if tree.failed() {
                return unknown();
            }
            match self.with_interpreter_at(tree, call, |tree, interpreter| interpreter.eval_expression(tree, Some(call))) {
                Some(Ok(value)) => (true, value),
                // `InterpreterError`, `IrreducibleExpression`, `_ThrowSignal`; a failure the tree
                // holds is raised in the reference and stays on the tree.
                Some(Err(InterpreterStop::Interpreter | InterpreterStop::Irreducible(_) | InterpreterStop::Throw(_))) => unknown(),
                Some(Err(InterpreterStop::Failed)) | None => unknown(),
            }
        })();
        tree.leave(1);
        result
    }

    /// `constant_at`: the constant `binding` holds while `call` runs.
    pub fn constant_at(&self, tree: &mut JsTree, binding: Option<BindingId>, call: NodeId) -> Constant {
        let Some(binding) = binding else { return unknown() };
        if !tree.enter(1) {
            return unknown();
        }
        let result = (|| {
            let (known, value) = self.binding_constant(tree, binding);
            if !known {
                return unknown();
            }
            if !self.holds(tree, call) || !self.binding_established_before(tree, binding, call) {
                return unknown();
            }
            (true, value)
        })();
        tree.leave(1);
        result
    }

    /// `interpreter_at`: the interpreter every fold of `call` runs in, handed to `run`. It is
    /// anchored at `call` and handed the tampering oracle; it asks this admission whether a name
    /// holds its value at a point (`binding_established_before`) and knows a name declared outside
    /// the function it runs only as the constant `constant_at` finds. `None` where building a
    /// model it needs raised (noted on the tree).
    pub fn with_interpreter_at<R>(&self, tree: &mut JsTree, call: NodeId, run: impl FnOnce(&mut JsTree, &mut JsInterpreter<'_>) -> R) -> Option<R> {
        let tampering = if self.holds(tree, call) {
            match self.cache.with(|cache| cache.tampering(tree)) {
                Ok(tampering) => Some(tampering),
                Err(error) => {
                    CallAdmission::note(tree, error);
                    return None;
                }
            }
        } else {
            None
        };
        let established = |tree: &mut JsTree, binding: BindingId, reference: NodeId| self.binding_established_before(tree, binding, reference);
        let constant = |tree: &mut JsTree, binding: BindingId| self.constant_at(tree, Some(binding), call);
        let model = self.model();
        let setup = Setup {
            effects: Some(&self.effects),
            model: Some(&*model),
            anchor: Some(call),
            tampering: tampering.as_ref(),
            established: Some(&established),
            constant: Some(&constant),
            ..Setup::default()
        };
        let mut interpreter = JsInterpreter::new(tree, setup);
        Some(run(tree, &mut interpreter))
    }

    /// `binding_established_before`: whether the one value `binding` holds is in place before
    /// `reference` runs.
    pub fn binding_established_before(&self, tree: &mut JsTree, binding: BindingId, reference: NodeId) -> bool {
        match self.cache.with(|cache| cache.dominance(tree)) {
            Ok(dominance) => dominance.binding_established_before(tree, Some(binding), reference),
            Err(error) => {
                CallAdmission::note(tree, error);
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_reads_numbers_by_their_bits() {
        assert!(the_same(&Value::Number(f64::NAN), &Value::Number(f64::NAN)));
        assert!(!the_same(&Value::Number(0.0), &Value::Number(-0.0)));
        assert!(the_same(&Value::Number(1.5), &Value::Number(1.5)));
        assert!(!the_same(&Value::Number(1.0), &Value::Str("1".into())));
        let a = Value::new_array(vec![Value::Number(f64::NAN), Value::str("x")]);
        let b = Value::new_array(vec![Value::Number(f64::NAN), Value::str("x")]);
        assert!(the_same(&a, &b));
        let c = Value::new_buffer(vec![Value::Number(f64::NAN), Value::str("x")]);
        assert!(!the_same(&a, &c));
    }
}
