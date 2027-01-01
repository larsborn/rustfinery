//! A port of `refinery.lib.nsis.controlflow`: the structural analysis that recovers If/Else and
//! loop constructs from the instructions of a function, and their rendering.
//!
//! The control flow graph that the Python module builds before it linearizes a function is not
//! used by the linearization, so it is not built here.

use std::collections::{HashMap, HashSet};

use crate::error::Result;

use super::archive::{op, NsHeader};
use super::decompiler::{self, Writer, CMD_REF_GOTO};

#[derive(Clone, Copy, Debug)]
pub struct Branch {
    pub address: usize,
    pub opcode: u8,
}

#[derive(Clone, Debug)]
pub enum Node {
    Instruction { address: usize, opcode: u8 },
    Branch(Branch),
    Goto { address: usize, target: u32 },
    Label { address: usize },
    Return { address: usize },
    If { condition: Branch, then_body: Vec<Node>, else_body: Option<Vec<Node>>, negated: bool },
    While { condition: Branch, body: Vec<Node>, negated: bool },
    DoWhile { body: Vec<Node>, condition: Branch, negated: bool },
}

/// `_resolve_param`.
fn resolve_param(param: u32) -> Option<i64> {
    if (param as i32) > 0 {
        Some(param as i64 - 1)
    } else {
        None
    }
}

/// `linearize`.
pub fn linearize(header: &NsHeader, labels: &[u32], start: usize, end: usize) -> Vec<Node> {
    let mut nodes = Vec::new();
    for addr in start..end {
        if labels[addr] & CMD_REF_GOTO != 0 {
            nodes.push(Node::Label { address: addr });
        }
        let insn = &header.instructions[addr];
        let opcode = header.opcode(insn);
        if opcode == op::RET {
            nodes.push(Node::Return { address: addr });
        } else if opcode == op::NOP && insn.args[0] != 0 {
            nodes.push(Node::Goto { address: addr, target: insn.args[0] });
        } else if decompiler::goto_mask(opcode).is_some() && opcode != op::NOP {
            nodes.push(Node::Branch(Branch { address: addr, opcode }));
        } else {
            nodes.push(Node::Instruction { address: addr, opcode });
        }
    }
    nodes
}

/// `_decode_branch_targets`.
fn decode_branch_targets(header: &NsHeader, address: usize) -> (Option<i64>, Option<i64>) {
    let insn = &header.instructions[address];
    let args = &insn.args;
    match header.opcode(insn) {
        op::STR_CMP => (resolve_param(args[2]), resolve_param(args[3])),
        op::IF_FILE_EXISTS => (resolve_param(args[1]), resolve_param(args[2])),
        op::IF_FLAG => (resolve_param(args[0]), resolve_param(args[1])),
        op::IS_WINDOW => (resolve_param(args[1]), resolve_param(args[2])),
        op::INT_CMP => {
            let equal = resolve_param(args[2]);
            let less = resolve_param(args[3]);
            let greater = resolve_param(args[4]);
            if equal.is_some() {
                let other = if less.is_some() { less } else { greater };
                return (equal, other);
            }
            (less, greater)
        }
        _ => (None, None),
    }
}

/// `_build_addr_index`.
fn build_addr_index(body: &[Node]) -> HashMap<i64, usize> {
    let mut index = HashMap::new();
    for (i, node) in body.iter().enumerate() {
        let address = match node {
            Node::Instruction { address, .. }
            | Node::Goto { address, .. }
            | Node::Label { address }
            | Node::Return { address } => *address,
            Node::Branch(b) => b.address,
            Node::If { condition, .. } | Node::While { condition, .. } | Node::DoWhile { condition, .. } => {
                condition.address
            }
        };
        index.entry(address as i64).or_insert(i);
    }
    index
}

fn slice(body: &[Node], start: usize, end: usize) -> Vec<Node> {
    let end = end.min(body.len());
    if start >= end {
        return Vec::new();
    }
    body[start..end].to_vec()
}

/// `reduce_loops`.
pub fn reduce_loops(root: Vec<Node>, header: &NsHeader) -> Vec<Node> {
    let mut body = root;
    let mut addr_to_idx = build_addr_index(&body);
    let mut changed = true;
    while changed {
        changed = false;
        let mut new_body: Vec<Node> = Vec::new();
        let mut body_idx_to_new: HashMap<usize, usize> = HashMap::new();
        let mut consumed: HashSet<usize> = HashSet::new();
        let mut i = 0usize;
        while i < body.len() {
            if let Node::Goto { address, target } = &body[i] {
                let address = *address as i64;
                if let Some(target_addr) = resolve_param(*target) {
                    if target_addr < address {
                        if let Some(&header_idx) = addr_to_idx.get(&target_addr) {
                            if !consumed.contains(&header_idx) {
                                let new_idx = *body_idx_to_new.get(&header_idx).unwrap_or(&header_idx);
                                let mut cond: Option<(usize, Branch, bool)> = None;
                                for scan in header_idx..i {
                                    if let Node::Branch(candidate) = &body[scan] {
                                        if candidate.opcode == op::MESSAGE_BOX {
                                            continue;
                                        }
                                        let (t, f) = decode_branch_targets(header, candidate.address);
                                        let fall = candidate.address as i64 + 1;
                                        let t = t.unwrap_or(fall);
                                        let f = f.unwrap_or(fall);
                                        let found = if t > address {
                                            Some(true)
                                        } else if f > address {
                                            Some(false)
                                        } else {
                                            None
                                        };
                                        if let Some(negated) = found {
                                            cond = Some((scan, *candidate, negated));
                                            break;
                                        }
                                    }
                                }
                                if let Some((cond_idx, condition, negated)) = cond {
                                    let preamble = slice(&body, header_idx, cond_idx);
                                    let loop_body = slice(&body, cond_idx + 1, i);
                                    let node = Node::While { condition, body: reduce_loops(loop_body, header), negated };
                                    consumed.extend(header_idx..=i);
                                    if new_idx < new_body.len() {
                                        new_body.truncate(new_idx);
                                    }
                                    new_body.extend(preamble);
                                    new_body.push(node);
                                    i += 1;
                                    changed = true;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
            if let Node::Branch(branch) = &body[i] {
                if branch.opcode != op::MESSAGE_BOX {
                    let address = branch.address as i64;
                    let (t, f) = decode_branch_targets(header, branch.address);
                    let fall = address + 1;
                    let t = t.unwrap_or(fall);
                    let f = f.unwrap_or(fall);
                    let back = if t < address && addr_to_idx.contains_key(&t) {
                        Some((t, false))
                    } else if f < address && addr_to_idx.contains_key(&f) {
                        Some((f, true))
                    } else {
                        None
                    };
                    if let Some((back_target, negated)) = back {
                        let header_idx = addr_to_idx[&back_target];
                        if !consumed.contains(&header_idx) {
                            let new_idx = *body_idx_to_new.get(&header_idx).unwrap_or(&header_idx);
                            let loop_body = slice(&body, header_idx, i);
                            if !loop_body.is_empty() {
                                let node = Node::DoWhile {
                                    body: reduce_loops(loop_body, header),
                                    condition: *branch,
                                    negated,
                                };
                                consumed.extend(header_idx..=i);
                                if new_idx < new_body.len() {
                                    new_body.truncate(new_idx);
                                }
                                new_body.push(node);
                                i += 1;
                                changed = true;
                                continue;
                            }
                        }
                    }
                }
            }
            body_idx_to_new.insert(i, new_body.len());
            new_body.push(body[i].clone());
            i += 1;
        }
        body = new_body;
        addr_to_idx = build_addr_index(&body);
    }
    body
}

/// `reduce_if_else`.
pub fn reduce_if_else(root: Vec<Node>, header: &NsHeader) -> Vec<Node> {
    let mut body = root;
    let mut addr_to_idx = build_addr_index(&body);
    let mut changed = true;
    while changed {
        changed = false;
        let mut new_body: Vec<Node> = Vec::new();
        let mut i = 0usize;
        while i < body.len() {
            let Node::Branch(branch) = &body[i] else {
                new_body.push(body[i].clone());
                i += 1;
                continue;
            };
            let branch = *branch;
            let (t, f) = decode_branch_targets(header, branch.address);
            if branch.opcode == op::MESSAGE_BOX {
                new_body.push(body[i].clone());
                i += 1;
                continue;
            }
            let address = branch.address as i64;
            let fall = address + 1;
            let t = t.unwrap_or(fall);
            let f = f.unwrap_or(fall);
            let true_fwd = t > address && t != fall;
            let false_fwd = f > address && f != fall;
            let (forward, negated) = if true_fwd && false_fwd {
                if t <= f {
                    (t, true)
                } else {
                    (f, false)
                }
            } else if false_fwd {
                (f, false)
            } else if true_fwd {
                (t, true)
            } else {
                new_body.push(body[i].clone());
                i += 1;
                continue;
            };
            let Some(&merge_idx) = addr_to_idx.get(&forward) else {
                new_body.push(body[i].clone());
                i += 1;
                continue;
            };
            let then_nodes = slice(&body, i + 1, merge_idx);
            if then_nodes.is_empty() {
                new_body.push(body[i].clone());
                i += 1;
                continue;
            }
            let has_instruction = then_nodes
                .iter()
                .any(|n| matches!(n, Node::Instruction { .. } | Node::Goto { .. } | Node::Return { .. }));
            if !has_instruction {
                new_body.push(body[i].clone());
                i += 1;
                continue;
            }
            let mut last = then_nodes.len() as i64 - 1;
            while last >= 0 && matches!(then_nodes[last as usize], Node::Label { .. }) {
                last -= 1;
            }
            if last >= 0 {
                if let Node::Goto { address: goto_address, .. } = &then_nodes[last as usize] {
                    let goto_target = resolve_param(header.instructions[*goto_address].args[0]);
                    if let Some(goto_target) = goto_target {
                        if goto_target > forward {
                            if let Some(&else_end_idx) = addr_to_idx.get(&goto_target) {
                                let last = last as usize;
                                let mut else_nodes = then_nodes[last + 1..].to_vec();
                                else_nodes.extend(slice(&body, merge_idx, else_end_idx));
                                let then_inner = then_nodes[..last].to_vec();
                                new_body.push(Node::If {
                                    condition: branch,
                                    then_body: reduce_if_else(then_inner, header),
                                    else_body: Some(reduce_if_else(else_nodes, header)),
                                    negated,
                                });
                                i = if else_end_idx > i { else_end_idx } else { i + 1 };
                                changed = true;
                                continue;
                            }
                        }
                    }
                }
            }
            new_body.push(Node::If {
                condition: branch,
                then_body: reduce_if_else(then_nodes, header),
                else_body: None,
                negated,
            });
            i = if merge_idx > i { merge_idx } else { i + 1 };
            changed = true;
        }
        body = new_body;
        addr_to_idx = build_addr_index(&body);
    }
    body
}

/// `eliminate_dead_code`.
pub fn eliminate_dead_code(root: &[Node]) -> Vec<Node> {
    let mut new_body = Vec::new();
    let mut dead = false;
    for node in root {
        if dead {
            match node {
                Node::Label { .. } => {
                    dead = false;
                    new_body.push(node.clone());
                }
                Node::If { .. } | Node::While { .. } | Node::DoWhile { .. } => {
                    dead = false;
                    new_body.push(eliminate_in_node(node));
                }
                _ => {}
            }
            continue;
        }
        let node = eliminate_in_node(node);
        let terminal = matches!(node, Node::Goto { .. } | Node::Return { .. });
        new_body.push(node);
        if terminal {
            dead = true;
        }
    }
    new_body
}

fn eliminate_in_node(node: &Node) -> Node {
    match node {
        Node::If { condition, then_body, else_body, negated } => Node::If {
            condition: *condition,
            then_body: eliminate_dead_code(then_body),
            else_body: else_body.as_ref().map(|b| eliminate_dead_code(b)),
            negated: *negated,
        },
        Node::While { condition, body, negated } => {
            Node::While { condition: *condition, body: eliminate_dead_code(body), negated: *negated }
        }
        Node::DoWhile { body, condition, negated } => {
            Node::DoWhile { body: eliminate_dead_code(body), condition: *condition, negated: *negated }
        }
        other => other.clone(),
    }
}

/// `_render_param`.
fn render_param(header: &NsHeader, param: u32) -> Result<String> {
    Ok(match header.read_string(param)? {
        Some(s) => {
            let s = decompiler::nsis_escape(&s);
            if decompiler::is_bare_identifier(&s) || decompiler::is_numeric(&s) {
                s
            } else {
                format!("\"{}\"", s)
            }
        }
        None => param.to_string(),
    })
}

/// `_render_condition_comment`.
fn render_condition_comment(header: &NsHeader, branch: &Branch, negated: bool) -> Result<String> {
    let args = &header.instructions[branch.address].args;
    Ok(match branch.opcode {
        op::STR_CMP => {
            let left = render_param(header, args[0])?;
            let right = render_param(header, args[1])?;
            let cs = args[4] != 0;
            let o = match (negated, cs) {
                (true, true) => "S!=",
                (true, false) => "!=",
                (false, true) => "S==",
                (false, false) => "==",
            };
            format!("{} {} {}", left, o, right)
        }
        op::INT_CMP => {
            let left = render_param(header, args[0])?;
            let right = render_param(header, args[1])?;
            let fall = branch.address as i64 + 1;
            let stays = |p: Option<i64>| p.is_none() || p == Some(fall);
            let mut eq = stays(resolve_param(args[2]));
            let mut lt = stays(resolve_param(args[3]));
            let mut gt = stays(resolve_param(args[4]));
            if negated {
                eq = !eq;
                lt = !lt;
                gt = !gt;
            }
            let o = match (eq, lt, gt) {
                (true, true, false) => "<=",
                (true, false, true) => ">=",
                (true, false, false) => "=",
                (false, true, true) => "!=",
                (false, true, false) => "<",
                (false, false, true) => ">",
                _ => "=",
            };
            format!("{} {} {}", left, o, right)
        }
        op::IF_FILE_EXISTS => {
            let path = render_param(header, args[0])?;
            if negated {
                format!("not FileExists {}", path)
            } else {
                format!("FileExists {}", path)
            }
        }
        op::IF_FLAG => {
            let flag = decompiler::decode_exec_flags(args[2]);
            if negated {
                format!("not {}", flag)
            } else {
                flag
            }
        }
        op::IS_WINDOW => {
            let handle = render_param(header, args[0])?;
            if negated {
                format!("not IsWindow {}", handle)
            } else {
                format!("IsWindow {}", handle)
            }
        }
        _ => String::new(),
    })
}

fn render_branch(
    writer: &mut Writer,
    header: &NsHeader,
    branch: &Branch,
    labels: &[u32],
    raw: &[u8],
    overwrite_state: &mut u32,
    commented: bool,
) -> Result<()> {
    let insn = &header.instructions[branch.address];
    writer.tab(commented);
    decompiler::render_opcode(writer, header, insn, branch.opcode, labels, raw, overwrite_state, commented)
}

/// `render_node` for a list of nodes.
pub fn render_node(
    nodes: &[Node],
    writer: &mut Writer,
    header: &NsHeader,
    labels: &[u32],
    raw: &[u8],
    overwrite_state: &mut u32,
    end_comment_index: usize,
) -> Result<()> {
    for node in nodes {
        render_one(node, writer, header, labels, raw, overwrite_state, end_comment_index)?;
    }
    Ok(())
}

fn render_one(
    node: &Node,
    writer: &mut Writer,
    header: &NsHeader,
    labels: &[u32],
    raw: &[u8],
    overwrite_state: &mut u32,
    end_comment_index: usize,
) -> Result<()> {
    match node {
        Node::If { condition, then_body, else_body, negated } => {
            let commented = condition.address < end_comment_index;
            let comment = render_condition_comment(header, condition, *negated)?;
            render_branch(writer, header, condition, labels, raw, overwrite_state, commented)?;
            writer.small_space_comment();
            writer.write(&format!("If: {}", comment));
            writer.newline();
            writer.indent();
            render_node(then_body, writer, header, labels, raw, overwrite_state, end_comment_index)?;
            writer.dedent();
            if let Some(else_body) = else_body {
                if !else_body.is_empty() {
                    writer.tab(false);
                    writer.write("; Else");
                    writer.newline();
                    writer.indent();
                    render_node(else_body, writer, header, labels, raw, overwrite_state, end_comment_index)?;
                    writer.dedent();
                }
            }
            writer.tab(false);
            writer.write("; EndIf");
            writer.newline();
        }
        Node::While { condition, body, negated } => {
            let commented = condition.address < end_comment_index;
            let comment = render_condition_comment(header, condition, *negated)?;
            render_branch(writer, header, condition, labels, raw, overwrite_state, commented)?;
            writer.small_space_comment();
            writer.write(&format!("While: {}", comment));
            writer.newline();
            writer.indent();
            render_node(body, writer, header, labels, raw, overwrite_state, end_comment_index)?;
            writer.dedent();
            writer.tab(false);
            writer.write("; EndWhile");
            writer.newline();
        }
        Node::DoWhile { body, condition, negated } => {
            writer.tab(false);
            writer.write("; Do");
            writer.newline();
            writer.indent();
            render_node(body, writer, header, labels, raw, overwrite_state, end_comment_index)?;
            writer.dedent();
            let commented = condition.address < end_comment_index;
            let comment = render_condition_comment(header, condition, *negated)?;
            render_branch(writer, header, condition, labels, raw, overwrite_state, commented)?;
            writer.small_space_comment();
            if *negated {
                writer.write(&format!("LoopUntil: {}", comment));
            } else {
                writer.write(&format!("LoopWhile: {}", comment));
            }
            writer.newline();
        }
        Node::Label { address } => {
            if labels[*address] & CMD_REF_GOTO != 0 {
                writer.write(&format!("label_{}:", address));
                writer.newline();
            }
        }
        Node::Return { .. } => {
            writer.tab_string("Return");
            writer.newline();
        }
        Node::Goto { address, .. } => {
            let insn = &header.instructions[*address];
            let commented = *address < end_comment_index;
            writer.tab(commented);
            writer.write("Goto");
            decompiler::add_goto_var(writer, header, insn.args[0]);
            writer.newline();
        }
        Node::Instruction { address, opcode } | Node::Branch(Branch { address, opcode }) => {
            let insn = &header.instructions[*address];
            let commented = *address < end_comment_index;
            writer.tab(commented);
            if *opcode == op::INVALID_OPCODE {
                writer.write(&format!("Command{}", insn.opcode));
            } else {
                decompiler::render_opcode(writer, header, insn, *opcode, labels, raw, overwrite_state, commented)?;
            }
            writer.newline();
        }
    }
    Ok(())
}
