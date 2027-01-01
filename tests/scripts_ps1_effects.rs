//! A differential test of the PowerShell analyses `effects`, `objects` and `cache`
//! (`src/scripts/ps1/analysis/`) against the reference, recorded by
//! `conformance/tools/scripts_ps1_effects_vectors.py` into
//! `conformance/core/scripts_ps1_effects_*.jsonl`. Every row is rebuilt from the Rust port in the
//! shape the generator writes and compared whole.
//!
//! A cell the generator wrote as `X` is a query on which the reference raises; the port answers
//! it, and the cell is counted as a known divergence instead of compared (see
//! `temp/bugs/scripting-ps1.md`, effects-1).
//!
//! Environment variables: `RF_VERBOSE` prints every difference instead of the first few.
#![cfg(feature = "scripting-ps1")]

use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::rc::Rc;

use rustfinery::scripts::base::NodeId;
use rustfinery::scripts::ps1::analysis::cache::Ps1ModelCache;
use rustfinery::scripts::ps1::analysis::effects as e;
use rustfinery::scripts::ps1::analysis::faults::RaiseVerdicts;
use rustfinery::scripts::ps1::analysis::model::{is_write_occurrence, NameSet};
use rustfinery::scripts::ps1::analysis::world::TypeWorld;
use rustfinery::scripts::ps1::analysis::worldflow::WorldReach;
use rustfinery::scripts::ps1::ast::get_body;
use rustfinery::scripts::ps1::data;
use rustfinery::scripts::ps1::model::{Ps1, Ps1Tree};
use rustfinery::scripts::ps1::options::DeobfuscationOptions;
use rustfinery::scripts::ps1::parser::Parser;
use serde_json::{json, Value as Json};

fn rows(name: &str) -> Vec<Json> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core").join(name);
    let text = fs::read_to_string(&path).unwrap_or_else(|_| panic!("{} exists", name));
    text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
}

/// Whether `got` is what `expected` records, where an `X` (a whole cell, or one character of a
/// string of flags) is a query the reference raises on and matches anything.
fn agrees(expected: &Json, got: &Json, raised: &mut usize) -> bool {
    match (expected, got) {
        (Json::String(x), _) if x == "X" => {
            *raised += 1;
            true
        }
        (Json::String(x), Json::String(y))
            if x.chars().count() == y.chars().count() && x.contains('X') && x.chars().all(|c| "01XEOD-HCP".contains(c)) =>
        {
            let mut all = true;
            for (a, b) in x.chars().zip(y.chars()) {
                if a == 'X' {
                    *raised += 1;
                } else if a != b {
                    all = false;
                }
            }
            all
        }
        (Json::Array(x), Json::Array(y)) => x.len() == y.len() && x.iter().zip(y).all(|(a, b)| agrees(a, b, raised)),
        (Json::Object(x), Json::Object(y)) => {
            x.len() == y.len() && x.iter().all(|(k, a)| y.get(k).is_some_and(|b| agrees(a, b, raised)))
        }
        _ => expected == got,
    }
}

struct Report {
    failures: usize,
    total: usize,
    raised: usize,
    verbose: bool,
}

impl Report {
    fn new() -> Report {
        Report { failures: 0, total: 0, raised: 0, verbose: std::env::var("RF_VERBOSE").is_ok() }
    }

    fn compare(&mut self, src: &str, expected: &Json, got: &Json) {
        self.total += 1;
        if !agrees(expected, got, &mut self.raised) {
            self.failures += 1;
            if self.verbose || self.failures <= 5 {
                eprintln!("MISMATCH for {:?}", src);
                if let (Some(e), Some(g)) = (expected.as_object(), got.as_object()) {
                    for (key, value) in e {
                        let other = g.get(key).unwrap_or(&Json::Null);
                        if !agrees(value, other, &mut 0) {
                            eprintln!("  {}: expected {}", key, value);
                            eprintln!("  {}:      got {}", key, other);
                        }
                    }
                } else {
                    eprintln!("  expected {}\n  got      {}", expected, got);
                }
            }
        }
    }

    fn finish(self, name: &str) {
        eprintln!("{}: {} of {} rows fail, {} cells on which the reference raises", name, self.failures, self.total, self.raised);
        assert_eq!(self.failures, 0);
    }
}

fn parse(text: &str) -> Option<(Ps1Tree, NodeId)> {
    let mut tree = Ps1Tree::new();
    let root = Parser::new(text, &mut tree).parse()?;
    Some((tree, root))
}

struct Index {
    nodes: Vec<NodeId>,
}

impl Index {
    fn new(tree: &Ps1Tree, root: NodeId) -> Index {
        Index { nodes: tree.walk_in_order(root) }
    }

    fn of(&self, node: NodeId) -> i64 {
        self.nodes.iter().position(|&n| n == node).map_or(-1, |k| k as i64)
    }

    fn opt(&self, node: Option<NodeId>) -> Json {
        match node {
            None => Json::Null,
            Some(node) => json!(self.of(node)),
        }
    }
}

fn closed() -> WorldReach {
    WorldReach::new(TypeWorld::new(true, HashSet::new(), None, None))
}

fn open() -> WorldReach {
    WorldReach::new(TypeWorld::new(false, HashSet::new(), None, None))
}

fn bit(value: bool) -> char {
    if value {
        '1'
    } else {
        '0'
    }
}

fn effect_char(effect: e::StatementEffect) -> char {
    match effect {
        e::StatementEffect::Effect => 'E',
        e::StatementEffect::Output => 'O',
        e::StatementEffect::Discard => 'D',
    }
}

fn sink_char(sink: Option<e::OutputSink>) -> char {
    match sink {
        Some(e::OutputSink::Host) => 'H',
        Some(e::OutputSink::Caller) => 'C',
        Some(e::OutputSink::Captured) => 'P',
        None => '-',
    }
}

fn script_row(tree: &Ps1Tree, root: NodeId, world: &WorldReach) -> Json {
    let top: Vec<u8> = get_body(tree, root).unwrap_or(&[]).iter().map(|&s| e::contribution(tree, s, world).value()).collect();
    json!([e::script_contribution(tree, root, world).value(), e::runs_something(tree, root, world), e::is_a_library(tree, root, world), top])
}

fn dump_pure(src: &str, tree: &Ps1Tree, root: NodeId) -> Json {
    let ix = Index::new(tree, root);
    let (c, o) = (closed(), open());
    let mut nodes = Vec::new();
    for &node in &ix.nodes {
        let kind = tree.kind(node);
        let mut flags = String::new();
        flags.push(bit(e::is_side_effect_free(tree, node, &c)));
        flags.push(bit(e::is_side_effect_free(tree, node, &o)));
        flags.push(effect_char(e::statement_effect(tree, node, &c)));
        flags.push(effect_char(e::statement_effect(tree, node, &o)));
        flags.push(if kind.is_expression() { bit(e::may_be_dropped(tree, node, &c)) } else { '-' });
        flags.push(bit(e::body_is_inert(tree, node, &c)));
        flags.push(bit(e::body_is_inert(tree, node, &o)));
        flags.push(bit(e::takes_output_away(tree, node)));
        flags.push(bit(e::opens_a_redirection_target(tree, node)));
        flags.push(if matches!(kind, Ps1::InvokeMember { .. }) { bit(e::may_write_what_it_is_handed(tree, node)) } else { '-' });
        flags.push(bit(e::emptying_unhooks_a_handler(tree, node)));
        flags.push(sink_char(e::output_sink(tree, node)));
        let path = e::output_path(tree, node);
        let path = json!([sink_char(Some(path.sink)).to_string(), ix.opt(path.function), path.guarded]);
        nodes.push(json!([flags, path, ix.opt(e::unconsumed_statement(tree, node))]));
    }
    json!({
        "src": src,
        "nodes": nodes,
        "closed": script_row(tree, root, &c),
        "open": script_row(tree, root, &o),
    })
}

fn name_set(names: &NameSet) -> Json {
    let mut sorted: Vec<&String> = names.names.iter().collect();
    sorted.sort();
    json!([names.every_name, sorted])
}

fn options(trust: bool) -> Option<Rc<dyn std::any::Any>> {
    if trust {
        Some(DeobfuscationOptions { trust_eval: true, ..DeobfuscationOptions::default() }.shared())
    } else {
        None
    }
}

fn slots_row(tree: &mut Ps1Tree, root: NodeId, cache: &mut Ps1ModelCache) -> Json {
    let ix = Index::new(tree, root);
    let w = cache.closed_world(tree);
    let mut shadowed: Vec<&String> = w.shadowed_names().iter().collect();
    shadowed.sort();
    let mut ubd: Vec<String> = cache.used_before_defined(tree).iter().cloned().collect();
    ubd.sort();
    let cad = cache.calls_after_a_definition(tree);
    let mut cad: Vec<i64> = ix.nodes.iter().filter(|n| cad.contains(n)).map(|&n| ix.of(n)).collect();
    cad.sort();
    let mut defined = cache.call_graph(tree).defined_names();
    defined.sort();
    json!({
        "world": [w.type_system_closed(), w.command_table_closed(), w.closed_but_for_alias_bindings(), w.closed_for_the_whole_run(), shadowed],
        "ubd": ubd,
        "cad": cad,
        "unseen": name_set(&cache.names_may_be_read_unseen(tree)),
        "caller": cache.caller_reads_the_script_scope(tree),
        "removed": name_set(&cache.names_may_be_removed(tree)),
        "constrained": name_set(&cache.names_may_be_constrained(tree)),
        "defined": defined,
        "readable": cache.call_graph(tree).is_readable(),
    })
}

fn dump_cache(src: &str) -> Json {
    let (mut tree, root) = parse(src).unwrap();
    let mut cache = Ps1ModelCache::new(&tree, root, None);
    let slots = slots_row(&mut tree, root, &mut cache);
    let (mut trusting_tree, trusting_root) = parse(src).unwrap();
    let mut trusting = Ps1ModelCache::new(&trusting_tree, trusting_root, options(true));
    let trusted = slots_row(&mut trusting_tree, trusting_root, &mut trusting);
    let flow = cache.output_flow(&mut tree);
    let world = cache.world_reach(&mut tree);
    let tree = &tree;
    let ix = Index::new(tree, root);
    let mut nodes = Vec::new();
    for &node in &ix.nodes {
        let resolved = sink_char(Some(flow.resolved(&e::output_path(tree, node)))).to_string();
        let mut flags = String::new();
        flags.push(bit(e::is_side_effect_free(tree, node, &world)));
        flags.push(effect_char(e::statement_effect(tree, node, &world)));
        flags.push(bit(e::body_is_inert(tree, node, &world)));
        nodes.push(json!([resolved, flags]));
    }
    json!({
        "src": src,
        "slots": slots,
        "trusting": trusted,
        "nodes": nodes,
        "script": script_row(tree, root, &world),
    })
}

fn dump_verdicts(src: &str) -> Json {
    let (mut tree, root) = parse(src).unwrap();
    let mut cache = Ps1ModelCache::new(&tree, root, None);
    let handlers = cache.handlers(&mut tree);
    let error_state = cache.error_state(&mut tree);
    let raises = [cache.raises(&mut tree, true), cache.raises(&mut tree, false)];
    let tree = &tree;
    let ix = Index::new(tree, root);
    let mut statements = Vec::new();
    for &node in &ix.nodes {
        let kind = tree.kind(node);
        if !kind.is_statement() || matches!(kind, Ps1::Script { .. }) {
            continue;
        }
        let mut row = vec![json!(ix.of(node))];
        for model in &raises {
            row.push(json!(bit(e::fault_is_observed(tree, node, model)).to_string()));
            row.push(json!(bit(e::deletion_is_observable(tree, node, model, &error_state)).to_string()));
        }
        row.push(json!(bit(handlers.raises_past(tree, node)).to_string()));
        row.push(json!(bit(handlers.raises_out_of_the_body(tree, node)).to_string()));
        statements.push(Json::Array(row));
    }
    let mut handled = Vec::new();
    for &node in &ix.nodes {
        let mut facts = Vec::new();
        if let Some(certain) = handlers.certain_handler(tree, node) {
            facts.push(json!(["certain", ix.of(certain)]));
        }
        if matches!(tree.kind(node), Ps1::CatchClause { .. }) {
            facts.push(json!(["lifts", bit(handlers.lifts_unchanged(tree, node)).to_string()]));
        }
        if matches!(tree.kind(node), Ps1::Variable { .. }) && is_write_occurrence(tree, node) {
            facts.push(json!(["fails", bit(handlers.fails_and_carries_on(tree, node)).to_string()]));
        }
        if !facts.is_empty() {
            handled.push(json!([ix.of(node), facts]));
        }
    }
    let mut traps = Vec::new();
    let found: Vec<NodeId> = ix.nodes.iter().copied().filter(|&n| matches!(tree.kind(n), Ps1::TrapStatement { .. })).collect();
    let skips = handlers.skip_verdicts();
    for &trap in &found {
        let mut row = vec![json!(ix.of(trap))];
        for model in &raises {
            let verdicts: Rc<dyn RaiseVerdicts> = model.clone();
            let observed = handlers.faults.removing_traps_is_observed(tree, &[trap], &verdicts, &skips);
            row.push(match observed {
                Ok(observed) => json!(bit(observed).to_string()),
                Err(_) => json!("X"),
            });
        }
        traps.push(Json::Array(row));
    }
    if !found.is_empty() {
        let verdicts: Rc<dyn RaiseVerdicts> = raises[0].clone();
        let mut removable: Vec<i64> = handlers.faults.removable_traps(tree, &found, &verdicts, &skips).into_iter().map(|t| ix.of(t)).collect();
        removable.sort();
        traps.push(json!(removable));
    }
    json!({"src": src, "statements": statements, "handled": handled, "traps": traps})
}

#[test]
fn effects_pure() {
    let mut report = Report::new();
    for row in rows("scripts_ps1_effects_pure.jsonl") {
        let src = row["src"].as_str().unwrap();
        let (tree, root) = parse(src).unwrap();
        report.compare(src, &row, &dump_pure(src, &tree, root));
    }
    report.finish("pure");
}

#[test]
fn effects_reads() {
    const MEMBERS: [&str; 28] = [
        "Length", "Count", "Rank", "Ticks", "ProcessName", "ExitCode", "Path", "UserName", "PI", "E", "MaxValue", "Empty", "UTF8",
        "CurrentThread", "ManagedThreadId", "Status", "Address", "ScopeId", "Frobnicate", "PSObject", "pstypenames", "Keys", "Name",
        "Major", "Days", "MachineName", "Id", "Result",
    ];
    let mut report = Report::new();
    for row in rows("scripts_ps1_effects_reads.jsonl") {
        let spelled = row["type"].as_str().unwrap();
        let resolved = data::resolve_type(spelled).expect("the type resolves");
        let pure: String = MEMBERS.iter().map(|m| bit(e::reflection_read_is_pure(&resolved, m))).collect();
        let cannot: String = MEMBERS.iter().map(|m| bit(e::reflection_read_cannot_throw(&resolved, m))).collect();
        report.compare(spelled, &row, &json!({"type": spelled, "pure": pure, "cannot": cannot}));
    }
    report.finish("reads");
}

#[test]
fn effects_cache() {
    let mut report = Report::new();
    for row in rows("scripts_ps1_effects_cache.jsonl") {
        let src = row["src"].as_str().unwrap();
        report.compare(src, &row, &dump_cache(src));
    }
    report.finish("cache");
}

/// `test_cache.py`: a model is memoized while the tree is unchanged, rebuilt after an edit or an
/// invalidation, and `model_cache` hands every transformer of a run the one shared cache.
#[test]
fn cache_memoizes_until_the_tree_changes() {
    use rustfinery::scripts::base::modelcache::ModelCache;
    use rustfinery::scripts::base::{AnalysisCache, TransformerState};
    use rustfinery::scripts::ps1::analysis::cache::{model_cache, new_cache};

    let (mut tree, root) = parse("$a = 1\n$b = 2\nfunction f { 1 }\nf").unwrap();
    let mut cache = Ps1ModelCache::new(&tree, root, None);
    let first = cache.model(&mut tree);
    assert!(Rc::ptr_eq(&first, &cache.model(&mut tree)));
    let graph = cache.call_graph(&mut tree);
    assert!(Rc::ptr_eq(&graph, &cache.call_graph(&mut tree)));
    let statement = get_body(&tree, root).unwrap()[0];
    assert!(tree.remove_from_parent(statement));
    let second = cache.model(&mut tree);
    assert!(!Rc::ptr_eq(&first, &second));
    assert!(!Rc::ptr_eq(&graph, &cache.call_graph(&mut tree)));
    cache.invalidate();
    assert!(!Rc::ptr_eq(&second, &cache.model(&mut tree)));
    assert!(cache.slot_filled("model"));
    assert!(!cache.slot_filled("faults"));
    cache.build_slot(&mut tree, "caller_reads_the_script_scope").unwrap();
    assert!(cache.slot_filled("caller_reads_the_script_scope"));
    assert!(cache.build_slot(&mut tree, "nothing").is_err());

    let shared = new_cache(&tree, root, None);
    let mut state = TransformerState::new();
    state.models = Some(shared.shared());
    let inner = tree.walk(root)[3];
    let found = model_cache(&mut state, &tree, inner);
    let a = found.with(|cache| cache.model(&mut tree));
    let b = shared.with(|cache| cache.model(&mut tree));
    assert!(Rc::ptr_eq(&a, &b));
    let mut alone = TransformerState::new();
    let fresh = model_cache(&mut alone, &tree, root);
    assert!(alone.models.is_some());
    let c = fresh.with(|cache| cache.model(&mut tree));
    assert!(!Rc::ptr_eq(&a, &c));
}

/// A pinned cache serves the models it held across an edit, and the world reach it serves reads
/// the version the pin holds rather than the edited one.
#[test]
fn cache_pins_hold_the_world_reach() {
    use rustfinery::scripts::ps1::analysis::cache::new_cache;

    let src = "[Math]::Abs(1); iex $c; Write-Host 2";
    let (mut tree, root) = parse(src).unwrap();
    let shared = new_cache(&tree, root, None);
    let abs = tree.walk_in_order(root).into_iter().find(|&n| matches!(tree.kind(n), Ps1::InvokeMember { .. })).unwrap();
    let before = shared.with(|cache| cache.world_reach(&mut tree)).closed_at(&tree, abs);
    assert!(before);
    let held = shared
        .pinned(&mut tree, |tree| {
            let reach = shared.with(|cache| cache.world_reach(tree));
            let last = *get_body(tree, root).unwrap().last().unwrap();
            assert!(tree.remove_from_parent(last));
            let again = shared.with(|cache| cache.world_reach(tree));
            assert!(Rc::ptr_eq(&reach, &again));
            assert!(reach.closed_at(tree, abs));
            Ok(reach)
        })
        .unwrap();
    // Outside the pin the held reach is stale; the cache serves one of the edited tree.
    assert!(!held.closed_at(&tree, abs));
    let after = shared.with(|cache| cache.world_reach(&mut tree));
    assert!(after.closed_at(&tree, abs));
}

#[test]
fn effects_verdicts() {
    let mut report = Report::new();
    for row in rows("scripts_ps1_effects_verdicts.jsonl") {
        let src = row["src"].as_str().unwrap();
        report.compare(src, &row, &dump_verdicts(src));
    }
    report.finish("verdicts");
}

fn dump_objects(src: &str) -> Json {
    use rustfinery::scripts::ps1::analysis::cache::Objects;
    let (mut tree, root) = parse(src).unwrap();
    let mut cache = Ps1ModelCache::new(&tree, root, None);
    let objects: Rc<Objects> = cache.object_flow(&mut tree);
    let tree = &tree;
    let ix = Index::new(tree, root);
    let allocations = |found: Option<Rc<HashSet<NodeId>>>| -> Json {
        match found {
            None => Json::Null,
            Some(found) => {
                let mut sorted: Vec<i64> = found.iter().map(|&n| ix.of(n)).collect();
                sorted.sort();
                json!(sorted)
            }
        }
    };
    let mut reads = Vec::new();
    for &node in &ix.nodes {
        if !matches!(tree.kind(node), Ps1::Variable { .. }) {
            continue;
        }
        let mut row = vec![json!(ix.of(node))];
        row.push(json!(objects.handoff(tree, node).name()));
        row.push(allocations(objects.allocations_at(tree, node)));
        row.push(json!(bit(objects.change_may_follow(tree, node)).to_string()));
        match objects.variables.writes_reaching(tree, node) {
            None => row.push(Json::Null),
            Some(writes) => {
                let mut pairs = Vec::new();
                for write in writes {
                    let mut pair = vec![json!(ix.of(write)), json!(objects.unseen_change(tree, write, node).name())];
                    let stored = if matches!(tree.kind(write), Ps1::Variable { .. }) {
                        rustfinery::scripts::ps1::ast::stored_value(tree, write)
                    } else {
                        None
                    };
                    if let Some(value) = stored.and_then(|s| s.value) {
                        pair.push(json!(bit(objects.still_holds(tree, write, node, value)).to_string()));
                        pair.push(json!(bit(objects.a_copy_may_stand_for(tree, node, value)).to_string()));
                    }
                    pairs.push(Json::Array(pair));
                }
                row.push(Json::Array(pairs));
            }
        }
        reads.push(Json::Array(row));
    }
    let unreadable: Vec<i64> = objects.unreadable_code(tree).iter().map(|&n| ix.of(n)).collect();
    let mut every: Vec<NodeId> = objects.semantic.object_change_sites(tree).to_vec();
    every.extend(objects.unreadable_code(tree).iter().copied());
    let changes: Vec<Json> = every.iter().map(|&c| json!([ix.of(c), allocations(objects.changes_of(tree, c))])).collect();
    json!({"src": src, "unreadable": unreadable, "reads": reads, "changes": changes})
}

#[test]
fn effects_objects() {
    let mut report = Report::new();
    for row in rows("scripts_ps1_effects_objects.jsonl") {
        let src = row["src"].as_str().unwrap();
        report.compare(src, &row, &dump_objects(src));
    }
    report.finish("objects");
}
