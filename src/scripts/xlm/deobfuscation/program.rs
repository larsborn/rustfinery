//! Port of `deobfuscation/program.py`: every node of a formula and of the formulas its string
//! literals spell.

use std::collections::HashMap;

use crate::excel::formula::{parse_formula, Xl};
use crate::scripts::base::{NodeId, Tree};

/// `program_nodes`: the nodes in walk order, each with whether a string literal spelled it.
pub fn program_nodes(tree: &mut Tree<Xl>, formula: Option<NodeId>, parsed: &mut HashMap<String, NodeId>) -> Vec<(NodeId, bool)> {
    let mut out = Vec::new();
    collect(tree, formula, parsed, false, &mut out, 0);
    out
}

fn collect(
    tree: &mut Tree<Xl>,
    formula: Option<NodeId>,
    parsed: &mut HashMap<String, NodeId>,
    spelled: bool,
    out: &mut Vec<(NodeId, bool)>,
    depth: usize,
) {
    let Some(formula) = formula else { return };
    if depth > 200 {
        return;
    }
    for node in tree.walk(formula) {
        out.push((node, spelled));
        let text = match tree.kind(node) {
            Xl::String { value } if !value.is_empty() => value.clone(),
            _ => continue,
        };
        let parsed_node = match parsed.get(&text) {
            Some(n) => *n,
            None => {
                let n = parse_formula(tree, &text, None);
                parsed.insert(text, n);
                n
            }
        };
        collect(tree, Some(parsed_node), parsed, true, out, depth + 1);
    }
}
