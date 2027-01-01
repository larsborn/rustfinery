//! Inline constant variable references in PowerShell scripts: a port of
//! `refinery.lib.scripts.ps1.deobfuscation.constants` (`Ps1ConstantInlining` is
//! [`ConstantInlining`], `Ps1NullVariableInlining` is [`NullVariableInlining`],
//! `Ps1SuccessFlagInlining` is [`SuccessFlagInlining`]).
//!
//! What other modules import from here keeps its Python name: [`PS1_ENGINE_VARIABLES`],
//! [`PS1_ENV_CONSTANTS`], [`PS1_SKIP_VARIABLES`] (`_PS1_SKIP_VARIABLES`, with
//! [`is_ps1_skip_variable`]), [`PS1_DEFAULT_VARIABLES`] (`_PS1_DEFAULT_VARIABLES`),
//! [`ps1_default_facts`] (`_PS1_DEFAULT_FACTS`, a function because a [`Fact`] is not `Sync`) and
//! [`find_removable_statement`] (`_find_removable_statement`).
//!
//! `refinery.lib.scripts.win32const.INSTALLATION_ENVIRONMENT` lives in `src/scripts/bat/win32const.rs`,
//! which is compiled only with the feature `scripting-bat`; the sixteen rows this module reads are
//! copied here ([`INSTALLATION_ENVIRONMENT`]).
//!
//! The constant table holds value *nodes*, as the reference does; a node made here (a rendered
//! default, a string literal, a converted `$env:` value) is added to the tree detached. The
//! failures of the reference that are visible here — a `RecursionError` in the synthesizer or in
//! `_clone_node` — are noted on the tree by those, and every step checks `tree.failed()`.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::LazyLock;

use indexmap::{IndexMap, IndexSet};
use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive};

use crate::scripts::base::{pystr, NodeId, Transformer, TransformerSpec, TransformerState};
use crate::scripts::ps1::analysis::cache::{model_cache, Objects, Variables};
use crate::scripts::ps1::analysis::dataflow::ObservedWrite;
use crate::scripts::ps1::analysis::environment::as_the_env_drive_holds;
use crate::scripts::ps1::analysis::model::{
    is_assignment_write_target, is_mutated_in_place, is_narrower_qualifier, is_substitutable_position, is_variable_qualifier,
    is_write_occurrence, BindingId, NameSet,
};
use crate::scripts::ps1::analysis::naming::unreadable_name_target;
use crate::scripts::ps1::analysis::separator::coerced_text_at;
use crate::scripts::ps1::analysis::values::{
    char_fact, convert, elements_of, folded_binary, folded_increment, integer_of, make_string_literal, read, render,
    survives_being_written, unwrap_to_array_literal, Fact,
};

use crate::scripts::ps1::analysis::mutation::value_after;
use crate::scripts::ps1::analysis::variable_types::{constraint_converts, value_under_declared_constraint};
use crate::scripts::ps1::analysis::world::runs_code_supplied_as_data;
use crate::scripts::ps1::ast::{assignment_of, binding_key, encoding_property, get_member_name, stored_value, unwrap_assignment_target, unwrap_parens};
use crate::scripts::ps1::data::{is_enum, resolve_type, ALL_SCOPE_VARIABLES, PS1_AUTOMATIC_VARIABLES, PS1_KNOWN_VARIABLES, SHAPE_MEMBERS, VARIABLE_TYPES};
use crate::scripts::ps1::deobfuscation::removal::RemovalPlans;
use crate::scripts::ps1::deobfuscation::substitution::{substitute, substitute_field};
use crate::scripts::ps1::model::{Ps1, Ps1Tree, ScopeModifier};
use crate::scripts::ps1::options::environment_is_preserved;
use crate::scripts::ps1::synth::Synthesizer;

/// `refinery.lib.scripts.win32const.INSTALLATION_ENVIRONMENT`, copied from
/// `src/scripts/bat/win32const.rs` (not compiled under `scripting-ps1`).
pub static INSTALLATION_ENVIRONMENT: &[(&str, &str)] = &[
    ("AllUsersProfile", r"C:\ProgramData"),
    ("CommonProgramFiles", r"C:\Program Files\Common Files"),
    ("CommonProgramFiles(x86)", r"C:\Program Files (x86)\Common Files"),
    ("CommonProgramW6432", r"C:\Program Files\Common Files"),
    ("ComSpec", r"C:\WINDOWS\system32\cmd.exe"),
    ("DriverData", r"C:\Windows\System32\Drivers\DriverData"),
    ("HomeDrive", r"C:"),
    ("OS", r"Windows_NT"),
    ("ProgramData", r"C:\ProgramData"),
    ("ProgramFiles", r"C:\Program Files"),
    ("ProgramFiles(x86)", r"C:\Program Files (x86)"),
    ("ProgramW6432", r"C:\Program Files"),
    ("Public", r"C:\Users\Public"),
    ("SystemDrive", r"C:"),
    ("SystemRoot", r"C:\WINDOWS"),
    ("WinDir", r"C:\WINDOWS"),
];

/// `_PS1_DEFAULT_VARIABLES`: lowercased name -> the value an engine variable holds when the script
/// never writes it, in the order of the reference dict.
pub static PS1_DEFAULT_VARIABLES: LazyLock<IndexMap<String, &'static str>> = LazyLock::new(|| {
    [
        ("ConfirmPreference", r"High"),
        ("ConsoleFileName", r""),
        ("DebugPreference", r"SilentlyContinue"),
        ("ErrorActionPreference", r"Continue"),
        ("ErrorView", r"NormalView"),
        ("InformationPreference", r"SilentlyContinue"),
        ("ProgressPreference", r"Continue"),
        ("PSCulture", r"en-US"),
        ("PSEdition", r"Desktop"),
        ("PSEmailServer", r""),
        ("PSHome", r"C:\Windows\System32\WindowsPowerShell\v1.0"),
        ("PSSessionApplicationName", r"wsman"),
        ("PSSessionConfigurationName", r"http://schemas.microsoft.com/powershell/Microsoft.PowerShell"),
        ("PSUICulture", r"en-US"),
        ("ShellID", r"Microsoft.PowerShell"),
        ("VerbosePreference", r"SilentlyContinue"),
        ("WarningPreference", r"Continue"),
    ]
    .into_iter()
    .map(|(k, v)| (pystr::lower(k), v))
    .collect()
});

/// `PS1_ENV_CONSTANTS`: lowercased name -> value of [`INSTALLATION_ENVIRONMENT`].
pub static PS1_ENV_CONSTANTS: LazyLock<IndexMap<String, &'static str>> =
    LazyLock::new(|| INSTALLATION_ENVIRONMENT.iter().map(|(k, v)| (pystr::lower(k), *v)).collect());

/// `_ambient_default_fact`.
fn ambient_default_fact(key: &str, value: &str) -> Fact {
    // `read(make_string_literal(value))`: a literal without a spelling reads as its String.
    let fact = Fact::string(value);
    let Some(declared) = VARIABLE_TYPES.get(key) else {
        return fact;
    };
    let Some(holder) = resolve_type(declared.as_str()) else {
        return fact;
    };
    if !is_enum(&holder) {
        return fact;
    }
    let outcome = convert(&fact, &holder);
    if outcome.may_throw() {
        Fact::Unknown
    } else {
        outcome.value
    }
}

/// `_PS1_DEFAULT_FACTS`: the value each engine default names, in the order of
/// [`PS1_DEFAULT_VARIABLES`].
pub fn ps1_default_facts() -> IndexMap<String, Fact> {
    PS1_DEFAULT_VARIABLES.iter().map(|(k, v)| (k.clone(), ambient_default_fact(k, v))).collect()
}

/// `_PS1_SKIP_VARIABLES`.
pub static PS1_SKIP_VARIABLES: LazyLock<IndexSet<String>> = LazyLock::new(|| {
    let mut set: IndexSet<String> = PS1_AUTOMATIC_VARIABLES.iter().map(|s| s.to_string()).collect();
    set.extend(PS1_KNOWN_VARIABLES.keys().cloned());
    set.extend(PS1_DEFAULT_VARIABLES.keys().cloned());
    set
});

/// `key in _PS1_SKIP_VARIABLES`.
pub fn is_ps1_skip_variable(key: &str) -> bool {
    PS1_SKIP_VARIABLES.contains(key)
}

/// `PS1_ENGINE_VARIABLES`: the names the engine maintains between statements.
pub static PS1_ENGINE_VARIABLES: LazyLock<IndexSet<String>> = LazyLock::new(|| {
    let mut set: IndexSet<String> = PS1_AUTOMATIC_VARIABLES.iter().map(|s| s.to_string()).collect();
    set.extend(PS1_DEFAULT_VARIABLES.keys().cloned());
    set
});

/// `key in PS1_ENGINE_VARIABLES`.
pub fn is_ps1_engine_variable(key: &str) -> bool {
    PS1_ENGINE_VARIABLES.contains(key)
}

/// `_MIN_EXPANSION_BUDGET`.
const MIN_EXPANSION_BUDGET: i64 = 256;

/// `_collect_mutated_variables`.
fn collect_mutated_variables(tree: &Ps1Tree, root: NodeId) -> HashSet<String> {
    let mut mutated = HashSet::new();
    for node in tree.walk(root) {
        if matches!(tree.kind(node), Ps1::Variable { .. }) && is_write_occurrence(tree, node) {
            mutated.insert(binding_key(tree, node));
        }
    }
    mutated
}

/// `scope in _INLINED_SCOPES`.
fn is_inlined_scope(scope: ScopeModifier) -> bool {
    scope == ScopeModifier::None || scope == ScopeModifier::Env || is_variable_qualifier(scope)
}

/// `_candidate_key`.
fn candidate_key(tree: &Ps1Tree, var: NodeId) -> Option<String> {
    match tree.kind(var) {
        Ps1::Variable { scope, .. } if is_inlined_scope(*scope) => Some(binding_key(tree, var)),
        _ => None,
    }
}

/// The scope modifier of a variable node.
fn scope_of_var(tree: &Ps1Tree, var: NodeId) -> ScopeModifier {
    match tree.kind(var) {
        Ps1::Variable { scope, .. } => *scope,
        _ => ScopeModifier::None,
    }
}

/// The name of a variable node.
fn name_of_var(tree: &Ps1Tree, var: NodeId) -> String {
    match tree.kind(var) {
        Ps1::Variable { name, .. } => name.clone(),
        _ => String::new(),
    }
}

/// `len(str)` in code points.
fn text_len(text: &str) -> i64 {
    text.chars().count() as i64
}

/// `_survives_this_position`.
fn survives_this_position(tree: &Ps1Tree, value: NodeId, occurrence: NodeId) -> bool {
    if survives_being_written(&read(tree, Some(value))) {
        return true;
    }
    !matches!(
        ancestor_past_parens(tree, occurrence).map(|a| tree.kind(a)),
        Some(Ps1::BinaryExpression { .. } | Ps1::UnaryExpression { .. })
    )
}

/// `_ancestor_past_parens`.
fn ancestor_past_parens(tree: &Ps1Tree, node: NodeId) -> Option<NodeId> {
    let mut parent = tree.parent(node);
    while let Some(p) = parent {
        if !matches!(tree.kind(p), Ps1::ParenExpression { .. }) {
            break;
        }
        parent = tree.parent(p);
    }
    parent
}

/// `_shape_member_of`.
fn shape_member_of(tree: &Ps1Tree, var: NodeId) -> Option<String> {
    let ancestor = ancestor_past_parens(tree, var)?;
    if !matches!(tree.kind(ancestor), Ps1::MemberAccess { .. }) {
        return None;
    }
    let name = get_member_name(tree, ancestor)?;
    let lowered = pystr::lower(&name);
    if SHAPE_MEMBERS.contains(&lowered.as_str()) {
        Some(lowered)
    } else {
        None
    }
}

/// `_accumulation_terms`.
fn accumulation_terms(tree: &Ps1Tree, node: NodeId) -> Option<(String, NodeId)> {
    if !matches!(tree.kind(node), Ps1::Variable { .. }) {
        return None;
    }
    let assignment = assignment_of(tree, node)?;
    let Ps1::AssignmentExpression { operator, value, .. } = tree.kind(assignment) else {
        return None;
    };
    let parent_is_statement = tree.parent(assignment).is_some_and(|p| matches!(tree.kind(p), Ps1::ExpressionStatement { .. }));
    if operator == "=" || !parent_is_statement {
        return None;
    }
    let value = (*value)?;
    if !tree.kind(value).is_expression() {
        return None;
    }
    let mut chars: Vec<char> = operator.chars().collect();
    chars.pop();
    Some((chars.into_iter().collect(), value))
}

/// `_increment_delta`.
fn increment_delta(tree: &Ps1Tree, node: NodeId) -> Option<i64> {
    if !matches!(tree.kind(node), Ps1::Variable { .. }) {
        return None;
    }
    let parent = tree.parent(node)?;
    let Ps1::UnaryExpression { operator, operand, .. } = tree.kind(parent) else {
        return None;
    };
    if *operand != Some(node) {
        return None;
    }
    if !tree.parent(parent).is_some_and(|p| matches!(tree.kind(p), Ps1::ExpressionStatement { .. })) {
        return None;
    }
    match operator.as_str() {
        "++" => Some(1),
        "--" => Some(-1),
        _ => None,
    }
}

/// `_constant_value_key(node) is not None`: whether the node names a value the inliner may carry.
fn has_constant_value_key(tree: &Ps1Tree, node: NodeId) -> bool {
    let node = unwrap_parens(tree, node);
    if matches!(tree.kind(node), Ps1::TypeExpression { .. }) {
        return true;
    }
    if encoding_property(tree, Some(node)).is_some() {
        return true;
    }
    !read(tree, Some(node)).is_unknown()
}

/// `_element_spellings`.
fn element_spellings(tree: &mut Ps1Tree, value: NodeId) -> Option<Vec<NodeId>> {
    if tree.kind(value).is_expression() {
        if let Some(array) = unwrap_to_array_literal(tree, value) {
            if let Ps1::ArrayLiteral { elements } = tree.kind(array) {
                return Some(elements.clone());
            }
        }
    }
    let elements = elements_of(&read(tree, Some(value)))?;
    let mut spelled = Vec::new();
    for element in elements {
        spelled.push(render(tree, &element)?);
    }
    Some(spelled)
}

/// `_clone_constant`.
fn clone_constant(tree: &mut Ps1Tree, node: NodeId) -> NodeId {
    let mut unwrapped = unwrap_parens(tree, node);
    if matches!(tree.kind(unwrapped), Ps1::ArrayExpression { .. }) {
        unwrapped = unwrap_to_array_literal(tree, unwrapped).unwrap_or(unwrapped);
    }
    let clone = tree.clone_node(unwrapped);
    if let Ps1::ArrayLiteral { elements } = tree.kind(clone) {
        if elements.len() > 1 {
            return tree.add(Ps1::ParenExpression { expression: Some(clone) });
        }
    }
    clone
}

/// `_interpolated`.
fn interpolated(tree: &mut Ps1Tree, value: NodeId, site: NodeId, flow: &Variables) -> Option<NodeId> {
    let text = coerced_text_at(tree, Some(value), site, flow)?;
    Some(make_string_literal(tree, &text))
}

/// `_walk_outer_scope`: walk like `root.walk()` but skip the bodies of function, class, and enum
/// definitions.
fn walk_outer_scope(tree: &Ps1Tree, root: NodeId) -> Vec<NodeId> {
    let mut out = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        out.push(node);
        if matches!(tree.kind(node), Ps1::FunctionDefinition { .. } | Ps1::ClassDefinition { .. } | Ps1::EnumDefinition { .. }) {
            continue;
        }
        stack.extend(tree.children(node));
    }
    out
}

/// `_find_removable_statement`: walk upward from an expression node to the statement-level node
/// that can be removed from its parent's body list.
pub fn find_removable_statement(tree: &Ps1Tree, node: NodeId) -> Option<NodeId> {
    let mut cursor = node;
    while let Some(parent) = tree.parent(cursor) {
        match tree.kind(parent) {
            Ps1::ExpressionStatement { .. } | Ps1::PipelineElement { .. } => {
                cursor = parent;
                continue;
            }
            Ps1::Pipeline { elements } if elements.len() == 1 => {
                cursor = parent;
                continue;
            }
            _ => {}
        }
        return Some(cursor);
    }
    None
}

/// `_ConstantTable`.
struct ConstantTable {
    by_write: HashMap<NodeId, NodeId>,
    ambient: IndexMap<String, NodeId>,
    values: IndexMap<String, Vec<NodeId>>,
}

impl ConstantTable {
    fn new(tree: &mut Ps1Tree, root: NodeId, options: Option<&dyn std::any::Any>) -> ConstantTable {
        let mut table = ConstantTable { by_write: HashMap::new(), ambient: IndexMap::new(), values: IndexMap::new() };
        table.collect_writes(tree, root, options);
        table.collect_ambient(tree, root);
        table
    }

    /// `_collect_writes`.
    fn collect_writes(&mut self, tree: &mut Ps1Tree, root: NodeId, options: Option<&dyn std::any::Any>) {
        for node in tree.walk(root) {
            let Ps1::AssignmentExpression { target, .. } = tree.kind(node) else {
                continue;
            };
            let Some(target) = unwrap_assignment_target(tree, *target) else {
                continue;
            };
            if !matches!(tree.kind(target), Ps1::Variable { .. }) {
                continue;
            }
            let Some(stored) = stored_value(tree, target) else {
                continue;
            };
            let Some(stored_node) = stored.value else {
                continue;
            };
            let key = binding_key(tree, target);
            if is_ps1_engine_variable(&key) {
                continue;
            }
            if !has_constant_value_key(tree, stored_node) {
                continue;
            }
            let mut value = unwrap_parens(tree, stored_node);
            if scope_of_var(tree, target) == ScopeModifier::Env {
                if environment_is_preserved(options) {
                    continue;
                }
                if stored.constraint.is_some() {
                    continue;
                }
                match as_the_env_drive_holds(tree, value) {
                    Some(v) => value = v,
                    None => continue,
                }
            }
            self.by_write.insert(target, value);
            self.values.entry(key).or_default().push(value);
        }
    }

    /// `_collect_ambient`.
    fn collect_ambient(&mut self, tree: &mut Ps1Tree, root: NodeId) {
        let touched = collect_mutated_variables(tree, root);
        for (key, fact) in ps1_default_facts() {
            if touched.contains(&key) {
                continue;
            }
            if let Some(spelled) = render(tree, &fact) {
                self.add_ambient(key, spelled);
            }
        }
        for (name, value) in PS1_ENV_CONSTANTS.iter() {
            let key = format!("env:{name}");
            if !touched.contains(&key) {
                let literal = make_string_literal(tree, value);
                self.add_ambient(key, literal);
            }
        }
    }

    fn add_ambient(&mut self, key: String, value: NodeId) {
        self.ambient.insert(key.clone(), value);
        self.values.entry(key).or_default().push(value);
    }

    fn is_empty(&self) -> bool {
        self.by_write.is_empty() && self.ambient.is_empty()
    }
}

/// `_InlineRecord`: the read occurrences one substitution walk replaced, per binding.
#[derive(Default)]
struct InlineRecord {
    replacements: IndexMap<BindingId, Vec<NodeId>>,
}

impl InlineRecord {
    fn add(&mut self, binding: BindingId, replacement: NodeId) {
        self.replacements.entry(binding).or_default().push(replacement);
    }
}

/// `_Inlining`.
struct Inlining {
    table: ConstantTable,
    objects: Rc<Objects>,
    flow: Rc<Variables>,
    blocked: HashSet<String>,
    handled: HashSet<NodeId>,
    record: InlineRecord,
}

impl Inlining {
    /// `value_at`.
    fn value_at(&self, tree: &mut Ps1Tree, var: NodeId, key: &str) -> Option<NodeId> {
        self.value_at_chasing(tree, var, key, &HashSet::new())
    }

    /// `_value_at`.
    fn value_at_chasing(&self, tree: &mut Ps1Tree, var: NodeId, key: &str, chased: &HashSet<NodeId>) -> Option<NodeId> {
        let binding = self.binding_of(var);
        if binding.is_none() || self.stands_above_every_write(tree, var, key) {
            let value = *self.table.ambient.get(key)?;
            if !self.reaches_the_default(tree, var, key) {
                return None;
            }
            return Some(value);
        }
        let binding = binding.unwrap();
        let write = self.flow.reaching_definition(tree, var)?;
        let value = self.value_from(tree, write, key, binding, chased)?;
        if !self.objects.still_holds(tree, write, var, value) {
            return None;
        }
        Some(value)
    }

    /// `_value_from`.
    fn value_from(&self, tree: &mut Ps1Tree, write: NodeId, key: &str, binding: BindingId, chased: &HashSet<NodeId>) -> Option<NodeId> {
        let accumulation = accumulation_terms(tree, write);
        let delta = increment_delta(tree, write);
        let through = matches!(tree.kind(write), Ps1::Variable { .. }) && is_mutated_in_place(tree, write);
        let semantic = self.flow.semantic.clone();
        let binding_ref = semantic.binding(binding);
        if !through && accumulation.is_none() && delta.is_none() {
            let value = *self.table.by_write.get(&write)?;
            if !constraint_converts(tree, Some(binding_ref), value) {
                return Some(value);
            }
            return value_under_declared_constraint(tree, write, value);
        }
        if chased.contains(&write) {
            return None;
        }
        let mut chased = chased.clone();
        chased.insert(write);
        let previous = self.value_at_chasing(tree, write, key, &chased)?;
        let folded = if let Some((operator, right)) = accumulation {
            folded_binary(tree, previous, &operator, right)
        } else if let Some(delta) = delta {
            folded_increment(tree, previous, delta)
        } else {
            value_after(tree, write, previous)
        };
        let mut folded = folded?;
        if scope_of_var(tree, write) == ScopeModifier::Env {
            folded = as_the_env_drive_holds(tree, folded)?;
        }
        if constraint_converts(tree, Some(binding_ref), folded) {
            return None;
        }
        Some(folded)
    }

    /// `_stands_above_every_write`.
    fn stands_above_every_write(&self, tree: &Ps1Tree, var: NodeId, key: &str) -> bool {
        scope_of_var(tree, var) == ScopeModifier::Env
            && self.table.ambient.contains_key(key)
            && self.flow.write_observed_at(tree, key, var) == ObservedWrite::Nothing
    }

    /// `_reaches_the_default`.
    fn reaches_the_default(&self, tree: &Ps1Tree, var: NodeId, key: &str) -> bool {
        if is_narrower_qualifier(scope_of_var(tree, var)) && !ALL_SCOPE_VARIABLES.contains(key) {
            return false;
        }
        self.flow.ambient_value_survives(tree, var)
    }

    fn binding_of(&self, var: NodeId) -> Option<BindingId> {
        self.flow.semantic.binding_of(var)
    }

    fn installed(&mut self, var: NodeId, replacement: NodeId) {
        if let Some(binding) = self.binding_of(var) {
            self.record.add(binding, replacement);
        }
    }
}

/// One edit `_substitute` collects: `substitute(node, replacement)` or
/// `substitute_field(node, 'object', replacement)`.
enum PendingEdit {
    Substitute { node: NodeId },
    Field { node: NodeId },
}

/// `Ps1ConstantInlining`.
pub struct ConstantInlining {
    state: TransformerState,
    pub max_expansion_ratio: f64,
    pub min_inlines_to_prune: Option<usize>,
}

impl Default for ConstantInlining {
    fn default() -> Self {
        ConstantInlining { state: TransformerState::default(), max_expansion_ratio: 0.2, min_inlines_to_prune: Some(1) }
    }
}

impl ConstantInlining {
    pub fn new() -> Self {
        Self::default()
    }

    fn run(&mut self, tree: &mut Ps1Tree, node: NodeId) {
        let cache = model_cache(&mut self.state, tree, node);
        let objects = cache.with(|c| c.object_flow(tree));
        if tree.failed() {
            return;
        }
        let table = ConstantTable::new(tree, node, self.state.options.as_deref());
        if table.is_empty() {
            return;
        }
        let (unseen, read_at_the_end) = cache.with(|c| (c.names_may_be_read_unseen(tree), c.caller_reads_the_script_scope(tree)));
        if tree.failed() {
            return;
        }
        let blocked = self.blocked_by_expansion(tree, node, &table);
        if tree.failed() {
            return;
        }
        let flow = objects.variables.clone();
        let mut state = Inlining { table, objects, flow, blocked, handled: HashSet::new(), record: InlineRecord::default() };
        self.substitute_all(tree, node, &mut state);
        if tree.failed() {
            return;
        }
        self.remove_dead_assignments(tree, node, &state, &unseen, read_at_the_end);
    }

    /// `_blocked_by_expansion`.
    fn blocked_by_expansion(&self, tree: &mut Ps1Tree, root: NodeId, table: &ConstantTable) -> HashSet<String> {
        // `_blocked_by_expansion` is one frame.
        if !tree.enter(1) {
            return HashSet::new();
        }
        let blocked = self.blocked_by_expansion_framed(tree, root, table);
        tree.leave(1);
        blocked
    }

    fn blocked_by_expansion_framed(&self, tree: &mut Ps1Tree, root: NodeId, table: &ConstantTable) -> HashSet<String> {
        let mut synth = Synthesizer::new();
        let script_size = text_len(&synth.convert(tree, root));
        if tree.failed() {
            return HashSet::new();
        }
        let max_budget = MIN_EXPANSION_BUDGET.max((script_size as f64 * self.max_expansion_ratio) as i64);
        let budgeted: IndexMap<String, Vec<NodeId>> =
            table.values.iter().filter(|(k, _)| !table.ambient.contains_key(*k)).map(|(k, v)| (k.clone(), v.clone())).collect();
        let mut value_lengths: HashMap<String, i64> = HashMap::new();
        for (key, values) in &budgeted {
            let mut longest = 0;
            for &value in values {
                longest = longest.max(text_len(&synth.convert(tree, value)));
                if tree.failed() {
                    return HashSet::new();
                }
            }
            value_lengths.insert(key.clone(), longest);
        }
        let mut collections: HashMap<String, Option<Vec<NodeId>>> = HashMap::new();
        let mut elem_lengths: HashMap<(String, usize), i64> = HashMap::new();
        let mut expansion: HashMap<String, i64> = HashMap::new();
        let mut elements_of_key = |tree: &mut Ps1Tree, key: &str| -> Option<Vec<NodeId>> {
            if !collections.contains_key(key) {
                let spelled = element_spellings(tree, budgeted[key][0]);
                collections.insert(key.to_string(), spelled);
            }
            collections[key].clone()
        };
        for node in walk_outer_scope(tree, root) {
            if tree.failed() {
                return HashSet::new();
            }
            match tree.kind(node) {
                Ps1::IndexExpression { object, index } => {
                    let (object, index) = (*object, *index);
                    let Some(var) = object.filter(|o| matches!(tree.kind(*o), Ps1::Variable { .. })) else {
                        continue;
                    };
                    let Some(key) = candidate_key(tree, var) else { continue };
                    if !budgeted.contains_key(&key) {
                        continue;
                    }
                    let Some(index) = index else { continue };
                    let idx = integer_of(&read(tree, Some(index)));
                    if let Some(idx) = idx {
                        let Some(elements) = elements_of_key(tree, &key) else { continue };
                        if idx.is_negative() || idx >= BigInt::from(elements.len()) {
                            continue;
                        }
                        let idx = idx.to_usize().unwrap();
                        let index_text = synth.convert(tree, index);
                        let ref_len = 1 + text_len(&name_of_var(tree, var)) + 1 + text_len(&index_text) + 1;
                        let cache_key = (key.clone(), idx);
                        if !elem_lengths.contains_key(&cache_key) {
                            let length = text_len(&synth.convert(tree, elements[idx]));
                            elem_lengths.insert(cache_key.clone(), length);
                        }
                        *expansion.entry(key).or_default() += 0.max(elem_lengths[&cache_key] - ref_len);
                    } else if matches!(tree.kind(budgeted[&key][0]), Ps1::StringLiteral { .. } | Ps1::HereString { .. }) {
                        let grown = value_lengths[&key] - (1 + text_len(&name_of_var(tree, var)));
                        *expansion.entry(key).or_default() += 0.max(grown);
                    }
                }
                Ps1::Variable { name, .. } => {
                    let name = name.clone();
                    let Some(key) = candidate_key(tree, node) else { continue };
                    if !budgeted.contains_key(&key) || is_write_occurrence(tree, node) {
                        continue;
                    }
                    let shape = shape_member_of(tree, node);
                    let elements = if shape.is_some() { elements_of_key(tree, &key) } else { None };
                    if let Some(elements) = elements {
                        let count = if shape.as_deref() == Some("rank") { 1 } else { elements.len() };
                        let grown = text_len(&count.to_string()) - (1 + text_len(&name));
                        *expansion.entry(key).or_default() += 0.max(grown);
                        continue;
                    }
                    let grown = value_lengths[&key] - (1 + text_len(&name));
                    *expansion.entry(key).or_default() += 0.max(grown);
                }
                _ => {}
            }
        }
        budgeted
            .keys()
            .filter(|key| expansion.get(*key).copied().unwrap_or(0) - value_lengths[*key] > max_budget)
            .cloned()
            .collect()
    }

    /// `_substitute`.
    fn substitute_all(&mut self, tree: &mut Ps1Tree, root: NodeId, state: &mut Inlining) {
        let mut pending: Vec<(PendingEdit, NodeId, NodeId)> = Vec::new();
        for node in walk_outer_scope(tree, root) {
            if tree.failed() {
                return;
            }
            let edit = match tree.kind(node) {
                Ps1::IndexExpression { object, .. } => {
                    let Some(var) = object.filter(|o| matches!(tree.kind(*o), Ps1::Variable { .. })) else {
                        continue;
                    };
                    state.handled.insert(var);
                    match candidate_key(tree, var) {
                        Some(key) if is_substitutable_position(tree, var) => self.substitute_index_reference(tree, node, var, &key, state),
                        _ => None,
                    }
                }
                Ps1::Variable { .. } => {
                    if state.handled.contains(&node) || !is_substitutable_position(tree, node) {
                        continue;
                    }
                    match candidate_key(tree, node) {
                        Some(key) if !state.blocked.contains(&key) => self.substitute_variable_reference(tree, node, &key, state),
                        _ => None,
                    }
                }
                _ => None,
            };
            if let Some(edit) = edit {
                pending.push(edit);
            }
        }
        if tree.failed() {
            return;
        }
        for (edit, var, replacement) in pending {
            let applied = match edit {
                PendingEdit::Substitute { node } => substitute(tree, node, replacement, &[]),
                PendingEdit::Field { node } => substitute_field(tree, node, "object", Some(replacement)),
            };
            if applied {
                self.mark_changed(tree);
                state.installed(var, replacement);
            }
        }
    }

    /// `_substitute_index_reference`.
    fn substitute_index_reference(
        &mut self,
        tree: &mut Ps1Tree,
        node: NodeId,
        var: NodeId,
        key: &str,
        state: &Inlining,
    ) -> Option<(PendingEdit, NodeId, NodeId)> {
        let const_value = state.value_at(tree, var, key)?;
        if !state.objects.a_copy_may_stand_for(tree, var, const_value) {
            return None;
        }
        let index = match tree.kind(node) {
            Ps1::IndexExpression { index, .. } => *index,
            _ => None,
        };
        let idx = integer_of(&read(tree, index));
        let Some(idx) = idx else {
            if state.blocked.contains(key) || !matches!(tree.kind(const_value), Ps1::StringLiteral { .. }) {
                return None;
            }
            let whole = clone_constant(tree, const_value);
            return Some((PendingEdit::Field { node }, var, whole));
        };
        let replacement = if let Ps1::StringLiteral { value, .. } = tree.kind(const_value) {
            let text: Vec<char> = value.chars().collect();
            if idx.is_negative() || idx >= BigInt::from(text.len()) {
                return None;
            }
            let c = text[idx.to_usize().unwrap()].to_string();
            render(tree, &char_fact(&c))?
        } else {
            let elements = element_spellings(tree, const_value)?;
            if idx.is_negative() || idx >= BigInt::from(elements.len()) {
                return None;
            }
            clone_constant(tree, elements[idx.to_usize().unwrap()])
        };
        Some((PendingEdit::Substitute { node }, var, replacement))
    }

    /// `_substitute_variable_reference`.
    fn substitute_variable_reference(
        &mut self,
        tree: &mut Ps1Tree,
        node: NodeId,
        key: &str,
        state: &Inlining,
    ) -> Option<(PendingEdit, NodeId, NodeId)> {
        let const_value = state.value_at(tree, node, key)?;
        if !survives_this_position(tree, const_value, node) {
            return None;
        }
        if !state.objects.a_copy_may_stand_for(tree, node, const_value) {
            return None;
        }
        let in_expandable = tree.parent(node).is_some_and(|p| matches!(tree.kind(p), Ps1::ExpandableString { .. }));
        let replacement =
            if in_expandable { interpolated(tree, const_value, node, &state.flow)? } else { clone_constant(tree, const_value) };
        Some((PendingEdit::Substitute { node }, node, replacement))
    }

    /// `_remove_dead_assignments`.
    fn remove_dead_assignments(&mut self, tree: &mut Ps1Tree, root: NodeId, state: &Inlining, unseen: &NameSet, read_at_the_end: bool) {
        let semantic = state.flow.semantic.clone();
        let mut removable = Vec::new();
        for (&binding_id, replacements) in &state.record.replacements {
            let binding = semantic.binding(binding_id);
            if unseen.contains(&binding.name) {
                continue;
            }
            if replacements.len() < binding.reads.len() {
                continue;
            }
            if Self::writes_leave_the_body(tree, &state.flow, binding_id, read_at_the_end) {
                continue;
            }
            if binding.writes.iter().any(|w| w.role.observes()) {
                continue;
            }
            if let Some(min) = self.min_inlines_to_prune {
                if replacements.len() < min {
                    continue;
                }
            }
            for write in &binding.writes {
                let Some(assignment) = assignment_of(tree, write.node) else { continue };
                if !state.table.by_write.contains_key(&write.node) {
                    continue;
                }
                if let Some(statement) = find_removable_statement(tree, assignment) {
                    removable.push(statement);
                }
            }
        }
        if removable.is_empty() {
            return;
        }
        let cache = model_cache(&mut self.state, tree, root);
        let (handlers, error_state) = cache.with(|c| (c.handlers(tree), c.error_state(tree)));
        if tree.failed() {
            return;
        }
        let mut plans = RemovalPlans::new(handlers, false, error_state, true);
        for statement in removable {
            plans.propose(tree, statement, Vec::new(), false);
        }
        if tree.failed() {
            return;
        }
        if plans.commit(tree) {
            self.mark_changed(tree);
        }
    }

    /// `_writes_leave_the_body`.
    fn writes_leave_the_body(tree: &Ps1Tree, flow: &Variables, binding: BindingId, read_at_the_end: bool) -> bool {
        let scope = flow.semantic.binding(binding).scope;
        let node = flow.semantic.scope(scope).node;
        match tree.kind(node) {
            Ps1::Script { .. } => read_at_the_end,
            Ps1::ScriptBlock { .. } => flow.blocks.may_write_caller_scope(tree, node),
            _ => false,
        }
    }
}

impl Transformer<Ps1> for ConstantInlining {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        // `Ps1ConstantInlining.visit` is one frame.
        if tree.enter(1) {
            self.run(tree, node);
            tree.leave(1);
        }
        None
    }
}

/// `Ps1NullVariableInlining`.
#[derive(Default)]
pub struct NullVariableInlining {
    state: TransformerState,
}

impl NullVariableInlining {
    pub fn new() -> Self {
        Self::default()
    }

    /// `_is_null_eligible`.
    fn is_null_eligible(tree: &Ps1Tree, reference: NodeId) -> bool {
        let mut cursor = reference;
        while let Some(parent) = tree.parent(cursor) {
            match tree.kind(parent) {
                Ps1::BinaryExpression { .. } | Ps1::UnaryExpression { .. } => return true,
                Ps1::CastExpression { .. } => {
                    cursor = parent;
                    continue;
                }
                Ps1::AssignmentExpression { value, .. } if *value == Some(cursor) => return true,
                Ps1::ParenExpression { .. } | Ps1::ArrayLiteral { .. } => {
                    cursor = parent;
                    continue;
                }
                Ps1::WhileLoop { condition, .. } | Ps1::DoLoop { condition, .. } | Ps1::ForLoop { condition, .. }
                    if *condition == Some(cursor) =>
                {
                    return true
                }
                Ps1::IfStatement { clauses, .. } | Ps1::SwitchStatement { clauses, .. } => {
                    return clauses.iter().any(|c| c.condition == Some(cursor));
                }
                _ => return false,
            }
        }
        false
    }

    fn run(&mut self, tree: &mut Ps1Tree, node: NodeId) {
        let cache = model_cache(&mut self.state, tree, node);
        let faults = cache.with(|c| c.faults(tree));
        if tree.failed() || faults.strict_mode_may_be_in_force(tree) {
            return;
        }
        let measurement = cache.with(|c| c.world_measurement(tree));
        if tree.failed() || runs_code_supplied_as_data(tree, &measurement) {
            return;
        }
        let model = cache.with(|c| c.model(tree));
        if tree.failed() {
            return;
        }
        if model.writes_unreadable_names() || tree.walk(node).into_iter().any(|command| unreadable_name_target(tree, command).is_some()) {
            return;
        }
        let mut mutated = collect_mutated_variables(tree, node);
        mutated.extend(model.write_sites().into_keys());
        for reference in tree.walk(node) {
            let Ps1::Variable { scope, .. } = tree.kind(reference) else {
                continue;
            };
            if is_variable_qualifier(*scope) {
                continue;
            }
            let Some(key) = candidate_key(tree, reference) else { continue };
            if mutated.contains(&key) {
                continue;
            }
            if PS1_KNOWN_VARIABLES.contains_key(&key) {
                continue;
            }
            if PS1_DEFAULT_VARIABLES.contains_key(&key) {
                continue;
            }
            if PS1_AUTOMATIC_VARIABLES.contains(&key.as_str()) {
                continue;
            }
            if key.starts_with("env:") {
                continue;
            }
            if is_assignment_write_target(tree, reference) {
                continue;
            }
            if !Self::is_null_eligible(tree, reference) {
                continue;
            }
            let null = tree.add(Ps1::variable("Null"));
            if !substitute(tree, reference, null, &[]) {
                continue;
            }
            self.mark_changed(tree);
        }
    }
}

impl Transformer<Ps1> for NullVariableInlining {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        self.run(tree, node);
        None
    }
}

/// `Ps1SuccessFlagInlining`.
#[derive(Default)]
pub struct SuccessFlagInlining {
    state: TransformerState,
}

impl SuccessFlagInlining {
    pub fn new() -> Self {
        Self::default()
    }

    /// `_SUCCESS_FLAG_KEY`.
    const SUCCESS_FLAG_KEY: &'static str = "?";

    fn run(&mut self, tree: &mut Ps1Tree, node: NodeId) {
        let mut error_state = None;
        for reference in tree.walk(node) {
            let Ps1::Variable { scope, name, .. } = tree.kind(reference) else {
                continue;
            };
            if *scope != ScopeModifier::None || name != Self::SUCCESS_FLAG_KEY {
                continue;
            }
            if is_assignment_write_target(tree, reference) {
                continue;
            }
            if tree.parent(reference).is_some_and(|p| matches!(tree.kind(p), Ps1::ExpandableString { .. } | Ps1::ExpandableHereString { .. })) {
                continue;
            }
            if error_state.is_none() {
                let cache = model_cache(&mut self.state, tree, node);
                let model = cache.with(|c| c.error_state(tree));
                if tree.failed() {
                    return;
                }
                error_state = Some(model);
            }
            let Some(decided) = error_state.as_ref().unwrap().success_flag_at(tree, reference) else {
                continue;
            };
            let flag = tree.add(Ps1::variable(if decided { "True" } else { "False" }));
            if substitute(tree, reference, flag, &[]) {
                self.mark_changed(tree);
            }
        }
    }
}

impl Transformer<Ps1> for SuccessFlagInlining {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        self.run(tree, node);
        None
    }
}

/// The transformer class `Ps1ConstantInlining`.
pub fn spec() -> TransformerSpec<Ps1> {
    TransformerSpec::new("Ps1ConstantInlining", || Box::new(ConstantInlining::new()))
}

/// The transformer class `Ps1NullVariableInlining`.
pub fn spec_null_variable_inlining() -> TransformerSpec<Ps1> {
    TransformerSpec::new("Ps1NullVariableInlining", || Box::new(NullVariableInlining::new()))
}

/// The transformer class `Ps1SuccessFlagInlining`.
pub fn spec_success_flag_inlining() -> TransformerSpec<Ps1> {
    TransformerSpec::new("Ps1SuccessFlagInlining", || Box::new(SuccessFlagInlining::new()))
}
