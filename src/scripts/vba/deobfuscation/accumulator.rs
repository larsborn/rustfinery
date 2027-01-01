//! VBA string accumulator folding: a port of
//! `refinery.lib.scripts.vba.deobfuscation.accumulator`. Collapses chains of consecutive
//! assignments that build a string via concatenation and builtin transforms into a single
//! assignment.

use super::helpers::*;
use super::names::{dispatch_builtin, CompareMode, Raised, Value};
use crate::error::Error;
use crate::scripts::base::{pystr, NodeId, Transformer, TransformerState};
use crate::scripts::vba::model::*;

fn combine_surrogates_at_boundary(left: &str, right: &str) -> String {
    if let (Some(last), Some(first)) = (left.chars().next_back(), right.chars().next()) {
        let (hi, lo) = (pystr::ord(last), pystr::ord(first));
        if (0xD800..=0xDBFF).contains(&hi) && (0xDC00..=0xDFFF).contains(&lo) {
            let combined = char::from_u32(0x10000 + (hi - 0xD800) * 0x400 + (lo - 0xDC00)).unwrap();
            let mut out = left[..left.len() - last.len_utf8()].to_string();
            out.push(combined);
            out.push_str(&right[first.len_utf8()..]);
            return out;
        }
    }
    format!("{}{}", left, right)
}

fn is_concat(operator: &str) -> bool {
    operator == "&" || operator == "+"
}

fn names(tree: &VbaTree, node: Option<NodeId>, key: &str) -> bool {
    node.and_then(|n| tree.kind(n).identifier()).is_some_and(|name| pystr::lower(name) == key)
}

fn try_concat_step(tree: &VbaTree, expr: Option<NodeId>, var_key: &str, accumulator: &str) -> Option<(String, usize)> {
    let expr = expr?;
    let Vba::BinaryExpression { left: expr_left, operator, right: expr_right } = tree.kind(expr) else { return None };
    if !is_concat(operator) {
        return None;
    }
    let mut parts: Vec<String> = Vec::new();
    let mut node = Some(expr);
    while let Some(Vba::BinaryExpression { left, operator, right }) = node.map(|n| tree.kind(n)) {
        if !is_concat(operator) {
            break;
        }
        let Some(rhs) = string_value(tree, *right) else { break };
        parts.push(rhs);
        node = *left;
    }
    if names(tree, node, var_key) && !parts.is_empty() {
        parts.reverse();
        let literal = parts.concat();
        return Some((combine_surrogates_at_boundary(accumulator, &literal), pystr::len(&literal)));
    }
    if names(tree, *expr_right, var_key) {
        if let Some(lhs) = string_value(tree, *expr_left) {
            return Some((combine_surrogates_at_boundary(&lhs, accumulator), pystr::len(&lhs)));
        }
    }
    None
}

fn try_builtin_step(
    tree: &VbaTree,
    expr: Option<NodeId>,
    var_key: &str,
    accumulator: &str,
    compare_mode: CompareMode,
) -> Result<Option<String>, Error> {
    let Some(expr) = expr else { return Ok(None) };
    let Vba::CallExpression { callee, arguments } = tree.kind(expr) else { return Ok(None) };
    let Some(name) = callee.and_then(|c| tree.kind(c).identifier()) else { return Ok(None) };
    let Some(first) = arguments.first() else { return Ok(None) };
    if !names(tree, *first, var_key) {
        return Ok(None);
    }
    let Some(rest) = constant_args(tree, &arguments[1..]) else { return Ok(None) };
    let mut literal_args = vec![Value::Str(accumulator.to_string())];
    literal_args.extend(rest);
    match dispatch_builtin(&pystr::lower(name), &literal_args, compare_mode) {
        Ok(Some(Value::Str(result))) => Ok(Some(result)),
        Ok(_) | Err(Raised::Caught) => Ok(None),
        Err(Raised::Crash(error)) => Err(error),
    }
}

/// `_try_apply_step`: folds one step of a chain. Returns the new accumulator and the size of
/// the input the step consumed.
fn try_apply_step(
    tree: &VbaTree,
    statement: NodeId,
    var_key: &str,
    accumulator: &str,
    compare_mode: CompareMode,
) -> Result<Option<(String, usize)>, Error> {
    let Vba::LetStatement { value: expr, .. } = tree.kind(statement) else { return Ok(None) };
    if let Some(result) = try_concat_step(tree, *expr, var_key, accumulator) {
        return Ok(Some(result));
    }
    if let Some(result) = try_builtin_step(tree, *expr, var_key, accumulator, compare_mode)? {
        let input: usize = match expr {
            Some(expr) => tree.walk(*expr).into_iter().filter_map(|n| string_value(tree, Some(n))).map(|s| pystr::len(&s)).sum(),
            None => 0,
        };
        return Ok(Some((result, input)));
    }
    Ok(None)
}

/// `VbaStringAccumulatorFolding`.
pub struct VbaStringAccumulatorFolding {
    state: TransformerState,
    pub max_growth: f64,
}

impl Default for VbaStringAccumulatorFolding {
    fn default() -> Self {
        VbaStringAccumulatorFolding { state: TransformerState::new(), max_growth: 0.2 }
    }
}

impl VbaStringAccumulatorFolding {
    pub fn new() -> VbaStringAccumulatorFolding {
        VbaStringAccumulatorFolding::default()
    }

    /// The name of the variable a statement assigns, when it is `name = ...`.
    fn assigned(tree: &VbaTree, statement: Option<NodeId>) -> Option<(NodeId, String)> {
        let statement = statement?;
        match tree.kind(statement) {
            Vba::LetStatement { target, .. } => {
                let name = target.and_then(|t| tree.kind(t).identifier())?;
                Some((statement, pystr::lower(name)))
            }
            _ => None,
        }
    }

    fn fold_accumulators(&mut self, tree: &mut VbaTree, module: NodeId) -> Result<bool, Error> {
        let compare_mode = module_compare_mode(tree, module);
        let total: usize = tree.walk(module).into_iter().filter_map(|n| string_value(tree, Some(n))).map(|s| pystr::len(&s)).sum();
        let budget = (total as f64 * self.max_growth) as i64;
        let mut net_growth: i64 = 0;
        let mut removals: Vec<(usize, Body)> = Vec::new();
        let mut changed = false;
        let mut lists = BodyLists::new(module);
        while let Some(body) = lists.next(tree) {
            // The statements of the body stay where they are until the removals are applied.
            let items = body_items(tree, body);
            let mut i = 0;
            while i < items.len() {
                let Some((statement, var_key)) = Self::assigned(tree, items[i]) else {
                    i += 1;
                    continue;
                };
                let Vba::LetStatement { value, .. } = tree.kind(statement) else { unreachable!() };
                let Some(initial) = string_value(tree, *value) else {
                    i += 1;
                    continue;
                };
                let mut accumulator = initial;
                let mut input_size = pystr::len(&accumulator) as i64;
                let chain_start = i;
                let mut chain_end = i;
                let mut j = i + 1;
                while j < items.len() {
                    let Some((next, key)) = Self::assigned(tree, items[j]) else { break };
                    if key != var_key {
                        break;
                    }
                    let Some((folded, step_input)) = try_apply_step(tree, next, &var_key, &accumulator, compare_mode)? else { break };
                    accumulator = folded;
                    input_size += step_input as i64;
                    chain_end = j;
                    j += 1;
                }
                if chain_end > chain_start {
                    let growth = pystr::len(&accumulator) as i64 - input_size;
                    if net_growth + growth <= budget {
                        net_growth += growth;
                        let literal = make_string_literal(tree, &accumulator);
                        if let Some(last) = items[chain_end] {
                            tree.set_child(last, "value", Some(literal));
                        }
                        for k in chain_start..chain_end {
                            removals.push((k, body));
                        }
                        changed = true;
                    }
                    i = chain_end + 1;
                } else {
                    i += 1;
                }
            }
        }
        if apply_removals(tree, removals)? {
            changed = true;
        }
        Ok(changed)
    }
}

impl Transformer<Vba> for VbaStringAccumulatorFolding {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut VbaTree, node: NodeId) -> Option<NodeId> {
        if matches!(tree.kind(node), Vba::Module { .. }) {
            match self.fold_accumulators(tree, node) {
                Ok(true) => self.mark_changed(tree),
                Ok(false) => {}
                Err(error) => tree.fail_with(error),
            }
        }
        None
    }
}
