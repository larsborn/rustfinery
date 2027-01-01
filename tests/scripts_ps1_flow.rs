//! A differential test of the PowerShell analyses `blocks`, `dispatch` and `dataflow` against the
//! Python reference (`conformance/core/scripts_ps1_flow_*.jsonl`, written by
//! `conformance/tools/scripts_ps1_flow_vectors.py`). A node is named by its index in
//! `walk_in_order` of the parsed root; each row is recomputed and compared as JSON.
//!
//! Environment variables: `RF_VERBOSE` prints every difference instead of the first few.
#![cfg(feature = "scripting-ps1")]

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::rc::Rc;

use indexmap::IndexMap;
use rustfinery::scripts::base::NodeId;
use rustfinery::scripts::ps1::analysis::blocks::{self as B, Shadowed};
use rustfinery::scripts::ps1::analysis::dispatch::{self as D, CallSites, ErrorKind, Fate, Level, Preference, Preferences};
use rustfinery::scripts::ps1::analysis::handlers::TrapDisposition;
use rustfinery::scripts::ps1::model::{Ps1, Ps1Tree};
use rustfinery::scripts::ps1::parser::Parser;
use serde_json::{json, Value as Json};

fn parse(source: &str) -> Option<(Ps1Tree, NodeId)> {
    let mut tree = Ps1Tree::new();
    tree.set_frame_limit(1 << 20, 0);
    let root = Parser::new(source, &mut tree).parse();
    if tree.take_failure().is_some() {
        return None;
    }
    Some((tree, root?))
}

struct Index {
    nodes: Vec<NodeId>,
    ids: HashMap<NodeId, usize>,
}

impl Index {
    fn new(tree: &Ps1Tree, root: NodeId) -> Index {
        let nodes = tree.walk_in_order(root);
        let ids = nodes.iter().enumerate().map(|(k, &n)| (n, k)).collect();
        Index { nodes, ids }
    }

    fn of(&self, node: Option<NodeId>) -> Json {
        match node {
            None => Json::Null,
            Some(n) => json!(self.ids.get(&n).map(|&k| k as i64).unwrap_or(-1)),
        }
    }

    fn many(&self, nodes: impl IntoIterator<Item = NodeId>) -> Json {
        let mut found: Vec<i64> = nodes.into_iter().map(|n| self.ids.get(&n).map(|&k| k as i64).unwrap_or(-1)).collect();
        found.sort();
        json!(found)
    }
}

fn rows(name: &str) -> Vec<Json> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core").join(name);
    let text = fs::read_to_string(&path).expect("the vectors exist");
    text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
}

/// Compares every row of `file` with what `compute` makes of it, on a thread with a large stack.
fn compare(file: &'static str, compute: fn(&Json) -> Option<Json>) {
    let verbose = std::env::var("RF_VERBOSE").is_ok();
    let failures = std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(move || {
            let rows = rows(file);
            let mut failures = 0;
            let mut skipped = 0;
            for row in &rows {
                if row.get("err").is_some() {
                    skipped += 1;
                    continue;
                }
                let Some(got) = compute(row) else {
                    failures += 1;
                    if verbose || failures <= 5 {
                        eprintln!("--- {}: does not parse: {:?}", file, row["src"]);
                    }
                    continue;
                };
                if &got != row {
                    failures += 1;
                    if verbose || failures <= 5 {
                        let object = row.as_object().unwrap();
                        for (key, expected) in object {
                            if got.get(key) != Some(expected) {
                                eprintln!(
                                    "--- {} {:?} [{}]\n    expected {}\n    got      {}",
                                    file,
                                    row["src"],
                                    key,
                                    expected,
                                    got.get(key).unwrap_or(&Json::Null)
                                );
                            }
                        }
                    }
                }
            }
            eprintln!("{}: {} of {} rows fail ({} reference errors skipped)", file, failures, rows.len(), skipped);
            failures
        })
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(failures, 0);
}

// ---------------------------------------------------------------------------------------- blocks

fn occurrences(ix: &Index, items: &[rustfinery::scripts::ps1::analysis::model::Occurrence]) -> Json {
    Json::Array(items.iter().map(|o| json!([ix.of(Some(o.node)), o.role.name(), o.key])).collect())
}

const INVOCATION: [&str; 7] = ["myinvocation", "pscommandpath", "psscriptroot", "args", "input", "psboundparameters", "pscmdlet"];

fn blocks_row(row: &Json) -> Option<Json> {
    let src = row["src"].as_str().unwrap();
    let (mut tree, root) = parse(src)?;
    let ix = Index::new(&tree, root);
    let shadowed: Shadowed = row["shadowed"].as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect();
    let model = B::build_block_model(root, shadowed.clone());
    let mut facts = Vec::new();
    for &node in &ix.nodes {
        if !matches!(tree.kind(node), Ps1::ScriptBlock { .. }) {
            continue;
        }
        let f = model.facts(&tree, node);
        let site = model.body_site(&tree, node);
        facts.push(json!([
            ix.of(Some(node)),
            f.reach.name(),
            f.scope.name(),
            f.iteration.name(),
            ix.of(f.site),
            model.may_write_caller_scope(&tree, node),
            occurrences(&ix, &model.writes_reaching_caller(&tree, node)),
            model.unattributable_writes_reaching_caller(&tree, node),
            match site {
                None => Json::Null,
                Some((s, r)) => json!([ix.of(Some(s)), r]),
            },
            ix.of(B::binds_the_pipeline_variable(&tree, node, &shadowed)),
        ]));
    }
    let mut commands = Vec::new();
    for &node in &ix.nodes {
        if !matches!(tree.kind(node), Ps1::CommandInvocation { .. }) {
            continue;
        }
        let icm = B::block_invoke_command_runs(&tree, node, &shadowed);
        commands.push(json!([
            ix.of(Some(node)),
            B::names_an_intact_iterating_command(&tree, node, &shadowed),
            match icm {
                None => Json::Null,
                Some((b, own)) => json!([ix.of(Some(b)), own]),
            },
        ]));
    }
    let reads: Vec<usize> =
        ix.nodes.iter().enumerate().filter(|(_, &n)| B::reads_one_of(&tree, n, &INVOCATION)).map(|(k, _)| k).collect();
    let alias_maps: Vec<IndexMap<String, Option<String>>> = vec![
        IndexMap::new(),
        [
            ("foo".to_string(), Some("set-variable".to_string())),
            ("bar".to_string(), None),
            ("sv".to_string(), Some("write-host".to_string())),
        ]
        .into_iter()
        .collect(),
    ];
    let mut alike = Vec::new();
    for &node in &ix.nodes.clone() {
        if !tree.kind(node).is_code() {
            continue;
        }
        let mut bits = Vec::new();
        for aliases in &alias_maps {
            for own in [true, false] {
                bits.push(B::runs_alike_in_the_scope_around_it(&mut tree, node, aliases, own));
            }
        }
        alike.push(json!([ix.of(Some(node)), bits]));
    }
    Some(json!({
        "src": src,
        "shadowed": row["shadowed"],
        "blocks": facts,
        "commands": commands,
        "reads": reads,
        "alike": alike,
    }))
}

#[test]
fn blocks() {
    compare("scripts_ps1_flow_blocks.jsonl", blocks_row);
}

// -------------------------------------------------------------------------------------- dispatch

fn prefs(name: &str) -> Preferences {
    let mut found = Preferences::default();
    for c in name.chars() {
        found = found.with(match c {
            'C' => Preference::Continue,
            'S' => Preference::Stop,
            'I' => Preference::Silent,
            _ => unreachable!(),
        });
    }
    found
}

const DISPOSITIONS: [TrapDisposition; 6] = [
    TrapDisposition::RESUMES,
    TrapDisposition::FALLS_THROUGH,
    TrapDisposition::RETHROWS,
    TrapDisposition(1 | 4),
    TrapDisposition::NONE,
    TrapDisposition(2 | 4),
];

/// The synthetic call sites of the generator (`Sites`).
struct Sites {
    blocks: Vec<NodeId>,
    commands: Vec<NodeId>,
}

impl CallSites for Sites {
    fn bodies(&self, _tree: &Ps1Tree) -> Vec<NodeId> {
        self.blocks.clone()
    }

    fn sites_running(&self, tree: &Ps1Tree, body: NodeId) -> Option<Vec<NodeId>> {
        if let Some(parent) = tree.parent(body) {
            if let Ps1::FunctionDefinition { name, .. } = tree.kind(parent) {
                let name = name.to_lowercase();
                if name == "g" {
                    return None;
                }
                return Some(
                    self.commands
                        .iter()
                        .copied()
                        .filter(|&c| match tree.kind(c) {
                            Ps1::CommandInvocation { name: Some(n), .. } => match tree.kind(*n) {
                                Ps1::StringLiteral { value, .. } => value.to_lowercase() == name,
                                _ => false,
                            },
                            _ => false,
                        })
                        .collect(),
                );
            }
        }
        match B::classify_block(tree, body).site {
            None => Some(Vec::new()),
            Some(site) => Some(vec![site]),
        }
    }

    fn unattributed_sites(&self, tree: &Ps1Tree) -> Vec<NodeId> {
        self.commands
            .iter()
            .copied()
            .filter(|&c| match tree.kind(c) {
                Ps1::CommandInvocation { name: Some(n), .. } => {
                    !matches!(tree.kind(*n), Ps1::StringLiteral { .. } | Ps1::ScriptBlock { .. })
                }
                _ => true,
            })
            .collect()
    }
}

fn fate_row(ix: &Index, fate: Option<Fate>) -> Json {
    let Some(fate) = fate else { return Json::Null };
    json!([
        ix.many(fate.carried.iter().copied()),
        ix.many(fate.caught.iter().copied()),
        ix.many(fate.swallowed.iter().copied()),
        ix.many(fate.trapped.iter().copied()),
        fate.acts,
        fate.offered_to_traps,
        fate.ends_run,
        fate.to_caller.value(),
        ix.many(fate.replaces.iter().copied()),
        if fate.outermost == D::INFINITE_DEPTH { Json::Null } else { json!(fate.outermost) },
    ])
}

fn level_row(tree: &Ps1Tree, ix: &Index, level: Option<&Rc<Level>>) -> Json {
    let Some(level) = level else { return Json::Null };
    let mut names: Vec<&str> = level.preferences.iter().map(|p| p.name()).collect();
    names.sort();
    json!([
        level.kind.name(),
        ix.of(Some(level.owner)),
        ix.of(level.parent.as_ref().map(|p| p.owner)),
        ix.of(level.holder),
        match &level.traps {
            None => Json::Null,
            Some(t) => Json::Array(t.selectable.iter().map(|&n| ix.of(Some(n))).collect()),
        },
        level.passes_on,
        level.called,
        names,
        level.guards(tree),
    ])
}

fn list_owner(tree: &Ps1Tree, node: NodeId) -> bool {
    let kind = tree.kind(node);
    matches!(kind, Ps1::Block { .. } | Ps1::SubExpression { .. } | Ps1::ArrayExpression { .. }) || kind.is_code()
}

fn dispatch_row(row: &Json) -> Option<Json> {
    let src = row["src"].as_str().unwrap();
    let config = row["config"].as_array().unwrap();
    let (tree, root) = parse(src)?;
    let tree = &tree;
    let ix = Index::new(tree, root);
    let offset = config[2].as_u64().unwrap() as usize;
    let positions: Rc<HashMap<NodeId, usize>> = Rc::new(ix.ids.clone());
    let dispositions: D::Dispositions = Rc::new(move |_tree: &Ps1Tree, trap: NodeId| {
        let at = positions.get(&trap).copied().unwrap_or(usize::MAX);
        DISPOSITIONS[(at + offset) % DISPOSITIONS.len()]
    });
    let sites: Option<Rc<dyn CallSites>> = if config[3].as_bool().unwrap() {
        Some(Rc::new(Sites {
            blocks: ix.nodes.iter().copied().filter(|&n| matches!(tree.kind(n), Ps1::ScriptBlock { .. })).collect(),
            commands: ix.nodes.iter().copied().filter(|&n| matches!(tree.kind(n), Ps1::CommandInvocation { .. })).collect(),
        }))
    } else {
        None
    };
    let dispatch = D::Dispatch::new(prefs(config[0].as_str().unwrap()), prefs(config[1].as_str().unwrap()), dispositions, sites);
    let mut members = Vec::new();
    let mut statements = Vec::new();
    for &node in &ix.nodes {
        let member = D::member_of(tree, node);
        members.push(ix.of(member));
        if member == Some(node) {
            statements.push(node);
        }
    }
    let jumps: Vec<u8> = ix
        .nodes
        .iter()
        .map(|&n| dispatch.may_jump_out_of(tree, n) as u8 | 2 * dispatch.lets_out_a_loop_jump(tree, n) as u8)
        .collect();
    let mut st = Vec::new();
    for &node in &statements {
        let level = dispatch.level_of(tree, node);
        let per_kind: Vec<Json> = D::ERROR_KINDS.iter().map(|&k| fate_row(&ix, dispatch.fate(tree, node, k))).collect();
        let disposed = match &level {
            Some(l) => Json::Array(D::ERROR_KINDS.iter().map(|&k| fate_row(&ix, Some(dispatch.disposed(tree, l, node, k)))).collect()),
            None => Json::Null,
        };
        st.push(json!([
            ix.of(Some(node)),
            level_row(tree, &ix, level.as_ref()),
            per_kind,
            fate_row(&ix, dispatch.fate(tree, node, D::EVERY_KIND)),
            fate_row(&ix, dispatch.fate_under_any_caller(tree, node, D::EVERY_KIND)),
            ix.many(dispatch.tail_of(tree, node)),
            disposed,
        ]));
    }
    let mut owners = Vec::new();
    for &node in &ix.nodes {
        if !list_owner(tree, node) {
            continue;
        }
        let level = dispatch.level(tree, node);
        owners.push(json!([
            ix.of(Some(node)),
            level_row(tree, &ix, Some(&level)),
            dispatch.lets_past(tree, node),
            dispatch.traps_run_inside_a_try(tree, node),
        ]));
    }
    let tries: Vec<Json> = ix
        .nodes
        .iter()
        .filter(|&&n| matches!(tree.kind(n), Ps1::TryCatchFinally { .. }))
        .map(|&n| json!([ix.of(Some(n)), dispatch.jumps_through(tree, n)]))
        .collect();
    let traps: Vec<Json> = ix
        .nodes
        .iter()
        .filter(|&&n| matches!(tree.kind(n), Ps1::TrapStatement { .. }))
        .map(|&n| json!([ix.of(Some(n)), dispatch.disposition(tree, n).0]))
        .collect();
    let readings = dispatch.readings();
    let mut rr = Vec::new();
    if readings.len() > 1 {
        for reading in &readings {
            rr.push(Json::Array(
                statements.iter().map(|&n| fate_row(&ix, reading.fate(tree, n, D::EVERY_KIND, None))).collect(),
            ));
        }
    }
    let mut lifts = Vec::new();
    for &node in &ix.nodes {
        let Ps1::CatchClause { body, .. } = tree.kind(node) else { continue };
        let Some(lift) = dispatch.lifted(tree, node) else {
            lifts.push(json!([ix.of(Some(node)), Json::Null]));
            continue;
        };
        let inner: Vec<NodeId> = match body {
            Some(b) => tree.walk_in_order(*b).into_iter().filter(|&n| D::member_of(tree, n) == Some(n)).collect(),
            None => Vec::new(),
        };
        let member = if lift.keeps_the_flag {
            let body_statements: Vec<NodeId> = body.and_then(|b| tree.kind(b).body_list().map(|l| l.to_vec())).unwrap_or_default();
            Json::Array(
                body_statements
                    .iter()
                    .map(|&n| json!(D::ERROR_KINDS.iter().map(|&k| lift.member_alike(tree, n, k).unwrap()).collect::<Vec<_>>()))
                    .collect(),
            )
        } else {
            Json::Null
        };
        let points: Vec<Json> = inner
            .iter()
            .map(|&n| json!([ix.of(Some(n)), lift.point_alike(tree, n, D::EVERY_KIND), lift.point_alike(tree, n, ErrorKind::THROWN)]))
            .collect();
        lifts.push(json!([ix.of(Some(node)), lift.keeps_the_flag, member, points]));
    }
    let mut removals = Vec::new();
    for &node in &ix.nodes {
        if !list_owner(tree, node) {
            continue;
        }
        let traps: Vec<NodeId> = tree
            .kind(node)
            .body_list()
            .unwrap_or(&[])
            .iter()
            .copied()
            .filter(|&s| matches!(tree.kind(s), Ps1::TrapStatement { .. }))
            .collect();
        if traps.is_empty() {
            continue;
        }
        let first: HashSet<NodeId> = [traps[0]].into_iter().collect();
        let all: HashSet<NodeId> = traps.iter().copied().collect();
        for removed in [first, all] {
            let reading = dispatch.without(tree, &dispatch.evaluation(), node, &removed);
            removals.push(json!([
                ix.of(Some(node)),
                removed.len(),
                statements.iter().map(|&s| fate_row(&ix, reading.fate(tree, s, D::EVERY_KIND, None))).collect::<Vec<_>>(),
            ]));
        }
    }
    Some(json!({
        "src": src,
        "config": row["config"],
        "members": members,
        "jumps": jumps,
        "statements": st,
        "owners": owners,
        "tries": tries,
        "traps": traps,
        "readings": [readings.len(), rr],
        "lifts": lifts,
        "removals": removals,
    }))
}

#[test]
fn dispatch() {
    compare("scripts_ps1_flow_dispatch.jsonl", dispatch_row);
}

#[test]
fn dispatch_generated() {
    compare("scripts_ps1_flow_dispatch_gen.jsonl", dispatch_row);
}
