//! Port of `blocks.py`: which `ELSE`, `ELSE.IF`, `END.IF` belong to which block `IF`.

use std::collections::HashMap;
use std::rc::Rc;

use crate::excel::formula::Xl;
use crate::scripts::base::{NodeId, Tree};

/// `XlmBlock`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XlmBlock {
    pub if_row: i64,
    pub markers: Vec<i64>,
    pub end_row: Option<i64>,
}

/// `marker_of`.
pub fn marker_of(tree: &Tree<Xl>, formula: NodeId) -> Option<&'static str> {
    let Xl::FunctionCall { name, callee: None, arguments } = tree.kind(formula) else {
        return None;
    };
    let name = name.trim_matches('"');
    match name {
        "ELSE" => Some("ELSE"),
        "ELSE.IF" => Some("ELSE.IF"),
        "END.IF" => Some("END.IF"),
        "IF" if arguments.len() == 1 => Some("IF"),
        _ => None,
    }
}

/// `pair_blocks`.
pub fn pair_blocks(markers: &[(i64, &'static str)]) -> HashMap<i64, Rc<XlmBlock>> {
    let mut opens: Vec<i64> = Vec::new();
    let mut members: Vec<Vec<i64>> = Vec::new();
    let mut pairs: HashMap<i64, Rc<XlmBlock>> = HashMap::new();
    for (row, marker) in markers {
        match *marker {
            "IF" => {
                opens.push(*row);
                members.push(vec![*row]);
            }
            "END.IF" => {
                if opens.is_empty() {
                    continue;
                }
                let rows = members.pop().unwrap();
                let block = Rc::new(XlmBlock { if_row: opens.pop().unwrap(), markers: rows[1..].to_vec(), end_row: Some(*row) });
                for member in rows {
                    pairs.insert(member, block.clone());
                }
                pairs.insert(*row, block);
            }
            _ => {
                if let Some(last) = members.last_mut() {
                    last.push(*row);
                }
            }
        }
    }
    pairs
}
