//! A port of `refinery.lib.scripts.js.deobfuscation.templates`: recognize a helper an obfuscator
//! inserts by what it is. A function is the helper when its normal form equals the normal form of
//! the helper's template, the text the obfuscator writes it from. The normal form undoes the
//! changes minifying and the other transforms of the obfuscator make to a function.
//!
//! Port notes:
//! - `canonical` of the reference (`refinery.lib.scripts.canonical`) is [`canonical`] here, for
//!   JavaScript only: a string that spells the class name, every value field that is no spelling
//!   field, and the canonical form of every child field in declaration order. Two nodes have the
//!   same string exactly where the reference's canonical tuples are equal (a negated zero is a
//!   zero, as `-0.0 == 0.0`). It descends recursively without counting frames: the reference runs
//!   it under `TREE_RECURSION_DEPTH`, not the interpreter's limit.
//! - `_rename_free` renames the strings `#free:X` of a canonical form; here the identifiers of the
//!   template's normalized copy that carry such a name are renamed before the form is taken, which
//!   yields the same form for every string field that is a name.
//! - `template_form` is memoized per thread by the template.
//! - Bindings are `BindingId`s of the model handed in; the dictionaries the reference keys by
//!   `id(binding)` and `id(node)` are keyed by the ids.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::rc::Rc;

use crate::scripts::base::tree::{Kind as _, Slot, SlotMut};
use crate::scripts::base::NodeId;
use crate::scripts::js::analysis::assembly::build_default;
use crate::scripts::js::analysis::model::{statement_list_of, BindingId, JsModel, SemanticModel};
use crate::scripts::js::analysis::reads;
use crate::scripts::js::deobfuscation::helpers::{names_global_value, self_disabling_wrapper_calls};
use crate::scripts::js::deobfuscation::sequences::statement_parts;
use crate::scripts::js::model::{static_property_key, Js, JsTree, VarKind};
use crate::scripts::js::parser::JsParser;
use crate::scripts::js::strict::{declares_use_strict, is_prologue_host};

/// `Shuffle`: the statements of a template's body the obfuscator writes in an order of its
/// choosing: those from `start` on in its normal form. It always writes the first `kept` of them
/// and leaves out any of the others.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Shuffle {
    pub start: usize,
    pub kept: usize,
}

/// `Template`: a helper as the obfuscator writes it, and the free names in its text that stand
/// for a part the function compared to it supplies.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Template {
    pub text: String,
    pub placeholders: Vec<String>,
    pub shuffled: Option<Shuffle>,
}

impl Template {
    /// `Template(text)`.
    pub fn new(text: impl Into<String>) -> Template {
        Template { text: text.into(), placeholders: Vec::new(), shuffled: None }
    }

    /// `Template(text, placeholders)`; the placeholders are a set (kept sorted).
    pub fn with(text: impl Into<String>, placeholders: &[&str]) -> Template {
        let mut names: Vec<String> = placeholders.iter().map(|s| s.to_string()).collect();
        names.sort();
        names.dedup();
        Template { text: text.into(), placeholders: names, shuffled: None }
    }

    /// `Template(text, placeholders, shuffled)`.
    pub fn shuffled(text: impl Into<String>, placeholders: &[&str], shuffled: Shuffle) -> Template {
        let mut template = Template::with(text, placeholders);
        template.shuffled = Some(shuffled);
        template
    }

    fn is_placeholder(&self, name: &str) -> bool {
        self.placeholders.iter().any(|p| p == name)
    }
}

/// A canonical form ([`canonical`]).
pub type Canon = Rc<str>;

/// `Shape`: the normal form of a function: whether it is a generator, whether it is `async`, the
/// canonical forms of its parameters, and the canonical form of each statement of its body, or
/// of the expression that is its body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shape {
    pub generator: bool,
    pub is_async: bool,
    pub params: Vec<Canon>,
    pub statements: Option<Vec<Canon>>,
    pub expression: Option<Canon>,
}

impl Shape {
    /// `fit`: which statement of `template` each statement of the body is, by its position in
    /// the template, or `None` where this is not the form of `template`.
    pub fn fit(&self, template: &Template) -> Option<Vec<usize>> {
        let form = template_form(template);
        if self.generator != form.generator || self.is_async != form.is_async || self.params != form.params || self.expression != form.expression {
            return None;
        }
        let (written, allowed) = match (&self.statements, &form.statements) {
            (Some(written), Some(allowed)) => (written, allowed),
            (None, None) => return Some(Vec::new()),
            _ => return None,
        };
        let Some(shuffled) = template.shuffled else {
            return if written == allowed { Some((0..allowed.len()).collect()) } else { None };
        };
        let start = shuffled.start;
        let head = |list: &Vec<Canon>| list.iter().take(start).cloned().collect::<Vec<_>>();
        if head(written) != head(allowed) {
            return None;
        }
        let mut positions: HashMap<Canon, Vec<usize>> = HashMap::new();
        for (position, statement) in allowed.iter().enumerate().skip(start) {
            positions.entry(statement.clone()).or_default().push(position);
        }
        let mut fit: Vec<usize> = (0..start).collect();
        for statement in written.iter().skip(start) {
            let free = positions.get_mut(statement)?;
            if free.is_empty() {
                return None;
            }
            fit.push(free.remove(0));
        }
        if (0..shuffled.kept).any(|index| !fit.contains(&(start + index))) {
            return None;
        }
        Some(fit)
    }
}

// ------------------------------------------------------------------------------------------------
// canonical
// ------------------------------------------------------------------------------------------------

/// The kind of `node` with its children taken out and its spelling fields cleared: what the
/// value fields contribute to its canonical form.
fn value_head(kind: &Js) -> String {
    let mut kind = kind.clone();
    kind.fields_mut(&mut |_, slot| match slot {
        SlotMut::Node(target) => *target = None,
        SlotMut::List(items) => items.clear(),
        SlotMut::Sparse(items) => items.clear(),
        SlotMut::Tuples(_) => {}
    });
    match &mut kind {
        Js::Identifier { raw, .. }
        | Js::PrivateIdentifier { raw, .. }
        | Js::BigIntLiteral { raw }
        | Js::StringLiteral { raw, .. }
        | Js::RegExpLiteral { raw, .. }
        | Js::TemplateElement { raw, .. } => raw.clear(),
        Js::NumericLiteral { value, raw } => {
            raw.clear();
            if *value == 0.0 {
                *value = 0.0;
            }
        }
        Js::FunctionExpression { source_text, source_name, .. }
        | Js::ArrowFunctionExpression { source_text, source_name, .. }
        | Js::FunctionDeclaration { source_text, source_name, .. } => {
            *source_text = None;
            *source_name = None;
        }
        Js::ExpressionStatement { directive, .. } => *directive = false,
        Js::Script { module, recovered, html_comment, .. } => {
            *module = false;
            *recovered = false;
            *html_comment = None;
        }
        _ => {}
    }
    format!("{:?}", kind)
}

fn write_canonical(tree: &JsTree, node: NodeId, out: &mut String) {
    let kind = tree.kind(node);
    out.push_str(tree.name(node));
    out.push('[');
    out.push_str(&value_head(kind));
    let mut fields: Vec<(&'static str, Vec<Option<NodeId>>, bool)> = Vec::new();
    kind.fields(&mut |name, slot| match slot {
        Slot::Node(child) => fields.push((name, vec![child], false)),
        Slot::List(items) => fields.push((name, items.iter().map(|n| Some(*n)).collect(), true)),
        Slot::Sparse(items) => fields.push((name, items.to_vec(), true)),
        Slot::Tuples(_) => {}
    });
    for (name, items, list) in fields {
        let _ = write!(out, ";{}=", name);
        if list {
            out.push('(');
        }
        for item in items {
            match item {
                Some(child) => write_canonical(tree, child, out),
                None => out.push_str("None"),
            }
            out.push(',');
        }
        if list {
            out.push(')');
        }
    }
    out.push(']');
}

/// `canonical`: a value that identifies the program `node` spells (see the module notes).
pub fn canonical(tree: &JsTree, node: NodeId) -> Canon {
    let mut out = String::new();
    write_canonical(tree, node, &mut out);
    Rc::from(out)
}

// ------------------------------------------------------------------------------------------------
// NormalForm
// ------------------------------------------------------------------------------------------------

/// `NormalForm`: the form a function is compared to a template in.
pub struct NormalForm<'m> {
    pub model: &'m SemanticModel,
    pub placeholders: &'m HashMap<BindingId, String>,
    pub empty: &'m HashSet<BindingId>,
    pub nodes: &'m HashMap<NodeId, String>,
    pub left_out: &'m [NodeId],
}

impl NormalForm<'_> {
    /// `of`: the normal form of `function`, or `None` where a statement `left_out` holds cannot
    /// be left out.
    pub fn of(&self, tree: &mut JsTree, function: NodeId) -> Option<Shape> {
        let clone = self.normalized(tree, function)?;
        let _apart = reads::apart::<JsModel>();
        Some(shape_of(tree, clone))
    }

    /// `normalized`: a copy of `function` written in its normal form, its own names spelled
    /// `#v0`, `#v1` and so on in the order they first appear, or `None` as for `of`.
    pub fn normalized(&self, tree: &mut JsTree, function: NodeId) -> Option<NodeId> {
        let model = self.model;
        let mut renames: HashMap<NodeId, String> = HashMap::new();
        let mut own: HashMap<BindingId, String> = HashMap::new();
        let mut undefined: HashSet<NodeId> = HashSet::new();
        let left_out: HashSet<NodeId> = self.left_out.iter().copied().collect();
        let unread: HashSet<NodeId> = self.left_out.iter().flat_map(|s| tree.walk(*s)).collect();
        let written = tree.walk(function);
        let inside: HashSet<NodeId> = written.iter().copied().collect();
        for &node in &written {
            let Js::Identifier { name, .. } = tree.kind(node) else { continue };
            if unread.contains(&node) {
                continue;
            }
            let name = name.clone();
            let binding = model.resolve(tree, node).or_else(|| model.binding_of(tree, node));
            let Some(binding) = binding else {
                if !model.is_reference(tree, node) {
                    continue;
                }
                if name == "undefined" && names_global_value(tree, node, model) {
                    undefined.insert(node);
                } else {
                    renames.insert(node, format!("#free:{}", name));
                }
                continue;
            };
            let renamed = if let Some(placeholder) = self.placeholders.get(&binding) {
                placeholder.clone()
            } else if self.empty.contains(&binding) {
                "#empty".to_string()
            } else if model.arena[binding].declared_among(&model.arena, &inside) {
                let next = own.len();
                own.entry(binding).or_insert_with(|| format!("#own:{}", next)).clone()
            } else {
                "#outer".to_string()
            };
            renames.insert(node, renamed);
        }
        let _apart = reads::apart::<JsModel>();
        self.copied(tree, function, &renames, &undefined, &left_out)
    }

    fn copied(
        &self,
        tree: &mut JsTree,
        function: NodeId,
        renames: &HashMap<NodeId, String>,
        undefined: &HashSet<NodeId>,
        left_out: &HashSet<NodeId>,
    ) -> Option<NodeId> {
        let clone = tree.clone_node(function);
        if tree.failed() {
            return None;
        }
        let strict: HashSet<NodeId> =
            tree.walk(clone).into_iter().filter(|n| is_prologue_host(tree, Some(*n)) && declares_use_strict(tree, Some(*n))).collect();
        let mut swaps: Vec<(NodeId, String)> = Vec::new();
        let mut voided: Vec<NodeId> = Vec::new();
        let mut dropped: Vec<NodeId> = Vec::new();
        let originals = tree.walk(function);
        let copies = tree.walk(clone);
        for (original, copy) in originals.into_iter().zip(copies) {
            if tree.name(original) != tree.name(copy) {
                return None;
            }
            if let Some(name) = renames.get(&original) {
                let name = name.clone();
                tree.edit(copy, |kind| {
                    if let Js::Identifier { name: held, .. } = kind {
                        *held = name;
                    }
                });
            }
            if undefined.contains(&original) {
                voided.push(copy);
            }
            if let Some(placeholder) = self.nodes.get(&original) {
                swaps.push((copy, placeholder.clone()));
            }
            if left_out.contains(&original) {
                dropped.push(copy);
            }
        }
        for (copy, placeholder) in swaps {
            let identifier = tree.add(Js::identifier(placeholder));
            tree.replace_in_parent(copy, identifier);
        }
        for copy in voided {
            let zero = tree.add(Js::NumericLiteral { value: 0.0, raw: String::new() });
            let void = tree.add(Js::UnaryExpression { operator: "void".into(), operand: Some(zero), prefix: true });
            tree.replace_in_parent(copy, void);
        }
        for copy in dropped {
            if !tree.remove_from_parent(copy) {
                return None;
            }
        }
        normalize(tree, clone, &strict);
        let mut numbers: HashMap<String, String> = HashMap::new();
        for node in tree.walk_in_order(clone) {
            let Js::Identifier { name, .. } = tree.kind(node) else { continue };
            if !name.starts_with("#own:") {
                continue;
            }
            let next = numbers.len();
            let number = numbers.entry(name.clone()).or_insert_with(|| format!("#v{}", next)).clone();
            tree.edit(node, |kind| {
                if let Js::Identifier { name, .. } = kind {
                    *name = number;
                }
            });
        }
        Some(clone)
    }
}

/// `NormalForm._normalize`.
fn normalize(tree: &mut JsTree, root: NodeId, strict: &HashSet<NodeId>) {
    for node in tree.walk(root) {
        if let Js::ParenthesizedExpression { expression: Some(expression), .. } = tree.kind(node) {
            let expression = *expression;
            tree.replace_in_parent(node, expression);
        }
    }
    for node in tree.walk(root) {
        if let Js::UnaryExpression { operator, operand: Some(operand), .. } = tree.kind(node) {
            if let Js::NumericLiteral { value, .. } = tree.kind(*operand) {
                let value = *value;
                if operator == "-" && value != 0.0 {
                    let negated = tree.add(Js::NumericLiteral { value: -value, raw: String::new() });
                    tree.replace_in_parent(node, negated);
                } else if operator == "!" && (value == 0.0 || value == 1.0) {
                    let literal = tree.add(Js::BooleanLiteral { value: value == 0.0 });
                    tree.replace_in_parent(node, literal);
                }
            }
        }
        if let Js::MemberExpression { computed: true, .. } = tree.kind(node) {
            if let Some(key) = static_property_key(tree, node) {
                if crate::dotnet::codepath::is_identifier(&key) {
                    tree.edit(node, |kind| {
                        if let Js::MemberExpression { computed, .. } = kind {
                            *computed = false;
                        }
                    });
                    let property = tree.add(Js::identifier(key));
                    tree.set_child(node, "property", Some(property));
                }
            }
        }
        let kind = tree.kind(node);
        if matches!(kind, Js::IfStatement { .. }) || kind.is_loop() {
            for field in ["consequent", "alternate", "body"] {
                if !tree.child_fields(node).iter().any(|(name, _)| *name == field) {
                    continue;
                }
                let Some(child) = tree.child(node, field) else { continue };
                if matches!(tree.kind(child), Js::BlockStatement { .. }) {
                    continue;
                }
                let block = tree.add(Js::BlockStatement { body: Vec::new(), terminated: true });
                tree.set_child(node, field, Some(block));
                tree.set_child_list(block, "body", vec![child]);
            }
        }
    }
    for node in tree.walk(root) {
        let Js::ForStatement { init: Some(init), .. } = tree.kind(node) else { continue };
        let init = *init;
        if !matches!(tree.kind(init), Js::VariableDeclaration { .. }) {
            continue;
        }
        let Some(assignments) = assignments_of(tree, init) else { continue };
        match assignments.len() {
            0 => tree.set_child(node, "init", None),
            1 => tree.set_child(node, "init", Some(assignments[0])),
            _ => {
                let sequence = tree.add(Js::SequenceExpression { expressions: assignments });
                tree.set_child(node, "init", Some(sequence));
            }
        }
    }
    for node in tree.walk(root) {
        let kind = tree.kind(node);
        if matches!(kind, Js::SwitchStatement { .. }) || kind.is_function() {
            continue;
        }
        let Some(statements) = statement_list_of(tree, node) else { continue };
        let mut body: Vec<NodeId> = Vec::new();
        if strict.contains(&node) {
            let marker = tree.add(Js::identifier("#strict"));
            body.push(tree.add(Js::ExpressionStatement { expression: Some(marker), directive: false }));
        }
        for statement in statements {
            if matches!(tree.kind(statement), Js::EmptyStatement {}) {
                continue;
            }
            let assignments =
                if matches!(tree.kind(statement), Js::VariableDeclaration { .. }) { assignments_of(tree, statement) } else { None };
            match assignments {
                None => body.extend(split(tree, statement)),
                Some(assignments) => {
                    for assignment in assignments {
                        let statement = tree.add(Js::ExpressionStatement { expression: Some(assignment), directive: false });
                        body.extend(split(tree, statement));
                    }
                }
            }
        }
        tree.set_child_list(node, "body", body);
    }
}

/// `NormalForm._assignments`.
fn assignments_of(tree: &mut JsTree, declaration: NodeId) -> Option<Vec<NodeId>> {
    let Js::VariableDeclaration { declarations, kind } = tree.kind(declaration) else { return None };
    if !matches!(kind, VarKind::Var | VarKind::Let) {
        return None;
    }
    let declarations = declarations.clone();
    let mut pairs = Vec::new();
    for declarator in declarations {
        let Js::VariableDeclarator { id, init } = tree.kind(declarator) else { return None };
        let (id, init) = (*id, *init);
        if !matches!(id.map(|i| tree.kind(i)), Some(Js::Identifier { .. })) {
            return None;
        }
        if let Some(init) = init {
            pairs.push((id, init));
        }
    }
    Some(
        pairs
            .into_iter()
            .map(|(id, init)| tree.add(Js::AssignmentExpression { left: id, operator: "=".into(), right: Some(init) }))
            .collect(),
    )
}

/// `NormalForm._split`.
fn split(tree: &mut JsTree, statement: NodeId) -> Vec<NodeId> {
    if !tree.enter(1) {
        return vec![statement];
    }
    let parts = match statement_parts(tree, statement) {
        Some(parts) => parts,
        None => {
            let empty_call = match tree.kind(statement) {
                Js::ExpressionStatement { expression: Some(call), .. } => match tree.kind(*call) {
                    Js::CallExpression { callee: Some(callee), arguments, .. }
                        if matches!(tree.kind(*callee), Js::Identifier { name, .. } if name == "#empty") =>
                    {
                        Some(arguments.clone())
                    }
                    _ => None,
                },
                _ => None,
            };
            match empty_call {
                None => {
                    tree.leave(1);
                    return vec![statement];
                }
                Some(arguments) => {
                    arguments.into_iter().map(|a| tree.add(Js::ExpressionStatement { expression: Some(a), directive: false })).collect()
                }
            }
        }
    };
    let mut out = Vec::new();
    for part in parts {
        out.extend(split(tree, part));
    }
    tree.leave(1);
    out
}

/// `_shape_of`: the form of `clone`, a function written in its normal form.
fn shape_of(tree: &JsTree, clone: NodeId) -> Shape {
    let kind = tree.kind(clone);
    let body = kind.function_body();
    let mut statements = None;
    let mut expression = None;
    if let Some(body) = body {
        if let Js::BlockStatement { body: list, .. } = tree.kind(body) {
            statements = Some(list.iter().map(|s| canonical(tree, *s)).collect());
        } else {
            expression = Some(canonical(tree, body));
        }
    }
    Shape {
        generator: kind.function_is_generator(),
        is_async: kind.function_is_async(),
        params: kind.function_params().unwrap_or(&[]).iter().map(|p| canonical(tree, *p)).collect(),
        statements,
        expression,
    }
}

/// `_first_appears_in_the_shuffle`.
fn first_appears_in_the_shuffle(tree: &JsTree, clone: NodeId, shuffled: Shuffle) -> bool {
    let statements = statement_list_of(tree, clone).unwrap_or_default();
    let mut before: Vec<NodeId> = tree.kind(clone).function_params().unwrap_or(&[]).to_vec();
    before.extend(statements.iter().take(shuffled.start));
    let seen: HashSet<String> = before
        .iter()
        .flat_map(|part| tree.walk(*part))
        .filter_map(|n| match tree.kind(n) {
            Js::Identifier { name, .. } => Some(name.clone()),
            _ => None,
        })
        .collect();
    statements.iter().skip(shuffled.start).flat_map(|s| tree.walk(*s)).any(|n| match tree.kind(n) {
        Js::Identifier { name, .. } => name.starts_with("#v") && !seen.contains(name),
        _ => false,
    })
}

thread_local! {
    static TEMPLATE_FORMS: RefCell<HashMap<Template, Rc<Shape>>> = RefCell::new(HashMap::new());
}

/// `template_form`: the normal form of `template`, computed in a program of its own and apart
/// from every computation in progress.
pub fn template_form(template: &Template) -> Rc<Shape> {
    if let Some(form) = TEMPLATE_FORMS.with(|forms| forms.borrow().get(template).cloned()) {
        return form;
    }
    let form = {
        let _apart = reads::apart::<JsModel>();
        Rc::new(form_of_its_own_program(template))
    };
    TEMPLATE_FORMS.with(|forms| forms.borrow_mut().insert(template.clone(), form.clone()));
    form
}

/// `_form_of_its_own_program`.
fn form_of_its_own_program(template: &Template) -> Shape {
    let mut tree = JsTree::new();
    let script = JsParser::new(&template.text, &mut tree).parse().expect("a template parses");
    let Js::Script { body, .. } = tree.kind(script) else { unreachable!() };
    let function = body[0];
    assert!(matches!(tree.kind(function), Js::FunctionDeclaration { .. }), "a template is a function declaration");
    let model = build_default(&mut tree, script);
    assert!(!tree.failed(), "the model of a template builds");
    let mut written: HashMap<BindingId, String> = HashMap::new();
    for node in tree.walk(function) {
        let Js::Identifier { name, .. } = tree.kind(node) else { continue };
        if !template.is_placeholder(name) {
            continue;
        }
        if let Some(binding) = model.resolve(&tree, node) {
            written.insert(binding, model.arena[binding].name.clone());
        }
    }
    let empty = HashSet::new();
    let nodes = HashMap::new();
    let normal = NormalForm { model: &model, placeholders: &written, empty: &empty, nodes: &nodes, left_out: &[] };
    let clone = normal.normalized(&mut tree, function).expect("a template has a normal form");
    if let Some(shuffled) = template.shuffled {
        if first_appears_in_the_shuffle(&tree, clone, shuffled) {
            panic!("an own name first appears in a shuffled statement of the template: {}", template.text);
        }
    }
    // `_rename_free`, made on the names of the copy.
    for node in tree.walk(clone) {
        let Js::Identifier { name, .. } = tree.kind(node) else { continue };
        if let Some(free) = name.strip_prefix("#free:") {
            if template.is_placeholder(free) {
                let free = free.to_string();
                tree.edit(node, |kind| {
                    if let Js::Identifier { name, .. } = kind {
                        *name = free;
                    }
                });
            }
        }
    }
    shape_of(&tree, clone)
}

/// `empty_functions_called`: the names `function` calls whose calls do nothing but evaluate
/// their arguments, by their binding.
pub fn empty_functions_called(tree: &JsTree, model: &SemanticModel, function: NodeId) -> HashSet<BindingId> {
    let written = tree.walk(function);
    let inside: HashSet<NodeId> = written.iter().copied().collect();
    let mut empty = HashSet::new();
    let mut asked = HashSet::new();
    for node in written {
        let Js::CallExpression { callee: Some(callee), .. } = tree.kind(node) else { continue };
        if !matches!(tree.kind(*callee), Js::Identifier { .. }) {
            continue;
        }
        let Some(binding) = model.resolve(tree, *callee) else { continue };
        if !asked.insert(binding) {
            continue;
        }
        let only_evaluates = || calls_only_evaluate_their_arguments(tree, model, binding);
        let answer = if model.arena[binding].declared_among(&model.arena, &inside) {
            only_evaluates()
        } else {
            model.reading_the_whole_program(only_evaluates)
        };
        if answer {
            empty.insert(binding);
        }
    }
    empty
}

/// `_calls_only_evaluate_their_arguments`.
fn calls_only_evaluate_their_arguments(tree: &JsTree, model: &SemanticModel, binding: BindingId) -> bool {
    if let Some(value) = model.singular_value(tree, Some(binding)) {
        let kind = tree.kind(value);
        if kind.is_function() && kind.function_params().is_some_and(|p| p.is_empty()) && statement_list_of(tree, value).is_some_and(|s| s.is_empty())
        {
            return true;
        }
    }
    self_disabling_wrapper_calls(tree, model, binding).is_some()
}

/// `match`: the first of `templates` whose normal form `function` has, and which statement of
/// the template each statement of the body of `function` is.
pub fn match_template<'t>(
    tree: &mut JsTree,
    model: &SemanticModel,
    function: NodeId,
    templates: &'t [Template],
    placeholders: &HashMap<BindingId, String>,
    nodes: &HashMap<NodeId, String>,
    left_out: &[NodeId],
) -> Option<(&'t Template, Vec<usize>)> {
    let count = tree.kind(function).function_params().map_or(0, |p| p.len());
    if templates.iter().all(|t| count != template_form(t).params.len()) {
        return None;
    }
    let empty = empty_functions_called(tree, model, function);
    let normal = NormalForm { model, placeholders, empty: &empty, nodes, left_out };
    let form = normal.of(tree, function)?;
    for template in templates {
        if let Some(fit) = form.fit(template) {
            return Some((template, fit));
        }
    }
    None
}

/// `matches`: whether `function` has the normal form of one of `templates`.
pub fn matches(
    tree: &mut JsTree,
    model: &SemanticModel,
    function: NodeId,
    templates: &[Template],
    placeholders: &HashMap<BindingId, String>,
    nodes: &HashMap<NodeId, String>,
    left_out: &[NodeId],
) -> bool {
    match_template(tree, model, function, templates, placeholders, nodes, left_out).is_some()
}

/// Reading the vectors of `temp/djs/gen/decoders_vectors.py`, shared by the tests of the group.
#[cfg(test)]
pub(crate) mod test_rows {
    use std::rc::Rc;

    use serde_json::Value as J;

    pub use crate::scripts::js::values::test_vectors::s;
    use crate::scripts::js::deobfuscation::pipeline::{js_pipeline_of, Call, JsSpec};
    use crate::scripts::js::options::DeobfuscationOptions;
    use crate::scripts::js::parser::parse;
    use crate::scripts::js::synth::JsSynthesizer;

    /// The rows of `conformance/core/<file>`, empty where it is missing.
    pub fn rows(file: &str) -> Vec<J> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core").join(file);
        let Ok(text) = std::fs::read_to_string(&path) else { return Vec::new() };
        text.lines().filter(|l| !l.is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
    }

    /// The rows of `scripts_djs_decoders.jsonl` of kind `k`.
    pub fn pure(k: &str) -> Vec<J> {
        rows("scripts_djs_decoders.jsonl").into_iter().filter(|r| r["k"] == k).collect()
    }

    /// A string or `None`.
    pub fn opt_s(j: &J) -> Option<String> {
        if j.is_null() {
            None
        } else {
            Some(s(j))
        }
    }

    /// Runs the pass of `spec` alone over `source` as `deobfuscate_with_only` of the reference
    /// tests does, under the trusting options: the printed program, or `None` where it raises.
    pub fn run_alone(spec: JsSpec, source: &str) -> Option<String> {
        let (mut tree, script) = parse(source).ok()?;
        tree.set_frame_limit(10000, 40);
        let pipeline = js_pipeline_of(vec![("probe", vec![spec])], &[]);
        let options = DeobfuscationOptions { trust_eval: true, ..Default::default() };
        let call = Call { ast: script, options: Rc::new(options), max_steps: 5000, pipeline: &pipeline };
        if call.deobfuscated(&mut tree, None).is_err() || tree.failed() {
            return None;
        }
        let text = JsSynthesizer::default().convert(&mut tree, script);
        if tree.failed() {
            return None;
        }
        Some(text)
    }

    /// Replays the rows of `scripts_djs_decoders_passes.jsonl` of the pass `name`.
    pub fn check_passes(name: &'static str, spec: JsSpec) {
        let rows: Vec<J> = rows("scripts_djs_decoders_passes.jsonl").into_iter().filter(|r| r["pass"] == name).collect();
        assert!(!rows.is_empty(), "no rows of {}", name);
        let mut failures = Vec::new();
        for row in &rows {
            let source = s(&row["src"]);
            let got = run_alone(spec, &source);
            // A row the pass leaves as it is carries no output: it prints what the input prints.
            let expected = if row["same"].as_bool() == Some(true) {
                let (mut tree, script) = parse(&source).expect("parses");
                Some(JsSynthesizer::default().convert(&mut tree, script))
            } else {
                opt_s(&row["out"])
            };
            if got != expected {
                failures.push(format!("{}\n  expected {:?}\n  got      {:?}", source, expected, got));
            }
        }
        assert!(failures.is_empty(), "{} of {} rows of {} differ:\n{}", failures.len(), rows.len(), name, failures.iter().take(5).cloned().collect::<Vec<_>>().join("\n"));
    }
}

#[cfg(test)]
mod tests {
    use super::test_rows::{opt_s, rows, s};
    use super::*;
    use crate::scripts::js::deobfuscation::{b91strings, lzstrings, selfchecks, wordcodes};
    use crate::scripts::js::parser::parse;

    /// The forms of the templates of the group build (`template_form`) and refuse no template.
    #[test]
    fn template_forms_build() {
        for template in lzstrings::TEMPLATES.iter().chain(wordcodes::TEMPLATES.iter()) {
            let form = template_form(template);
            assert!(form.statements.is_some(), "{}", template.text);
        }
        assert_eq!(template_form(&lzstrings::TEMPLATES[0]).params.len(), 0);
        assert_eq!(template_form(&wordcodes::TEMPLATES[0]).params.len(), 6);
        let _ = (b91strings::is_base91_alphabet(""), selfchecks::stripped(""));
    }

    /// Which template of the group each function of a snippet matches, and what the readers of
    /// b91strings recognize, against the reference.
    #[test]
    fn match_vectors() {
        let rows = rows("scripts_djs_decoders_match.jsonl");
        assert!(!rows.is_empty());
        let groups: Vec<(&str, Vec<Template>)> = vec![
            ("lz", lzstrings::TEMPLATES.clone()),
            ("wc", wordcodes::TEMPLATES.clone()),
            ("text", vec![selfchecks::text_template()]),
            ("polyfill", vec![selfchecks::polyfill_template()]),
        ];
        let mut failures = Vec::new();
        for row in &rows {
            let source = s(&row["src"]);
            let (mut tree, script) = parse(&source).expect("parses");
            tree.set_frame_limit(10000, 40);
            let model = build_default(&mut tree, script);
            let order = tree.walk_in_order(script);
            for entry in row["functions"].as_array().unwrap() {
                if entry.get("error").is_some() {
                    continue;
                }
                let node = order[entry["node"].as_u64().unwrap() as usize];
                for (name, group) in &groups {
                    let got = match_template(&mut tree, &model, node, group, &HashMap::new(), &HashMap::new(), &[])
                        .map(|(t, fit)| (group.iter().position(|g| g == t).unwrap(), fit));
                    let expected = entry.get(*name).map(|e| {
                        let pair = e.as_array().unwrap();
                        (pair[0].as_u64().unwrap() as usize, pair[1].as_array().unwrap().iter().map(|v| v.as_u64().unwrap() as usize).collect::<Vec<_>>())
                    });
                    if got != expected {
                        failures.push(format!("{} at {}: {} expected {:?} got {:?}", source, entry["node"], name, expected, got));
                    }
                }
                let held = b91strings::held_function_for_tests(&tree, &model, node);
                if held.is_some() != entry["held"].as_bool().unwrap() {
                    failures.push(format!("{} at {}: held", source, entry["node"]));
                }
                if let Some(held) = held {
                    let decoder = b91strings::decoder_for_tests(&mut tree, &model, &held);
                    if decoder != opt_s(&entry["decoder"]) {
                        failures.push(format!("{} at {}: decoder {:?}", source, entry["node"], decoder));
                    }
                }
                let parts = b91strings::parts_for_tests(&mut tree, &model, node);
                let expected = entry.get("kind").map(|k| (k.as_u64().unwrap() as usize, entry["accessor"].as_bool().unwrap()));
                if parts != expected {
                    failures.push(format!("{} at {}: parts {:?} expected {:?}", source, entry["node"], parts, expected));
                }
            }
        }
        assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.iter().take(10).cloned().collect::<Vec<_>>().join("\n"));
    }
}
