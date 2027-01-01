//! Replays the report chains and standings of `conformance/core/scripts_djs_keys_changes.jsonl`
//! (`temp/djs/gen/keys_vectors.py`): random chains of reports of every kind, `since` and `until`
//! of every pair, and standings with `Changed.of`, `knows` and `including`, errors included.

use serde_json::{json, Value as Json};

use super::testtypes::T;
use super::*;
use crate::scripts::js::keys::testkit::{rows, Tally};
use crate::scripts::js::model::{Js, JsTree};

struct Nodes {
    ids: Vec<NodeId>,
}

impl Nodes {
    fn new(tree: &mut JsTree, n: usize) -> Nodes {
        Nodes { ids: (0..n).map(|_| tree.add(Js::identifier("x"))).collect() }
    }

    fn set(&self, value: &Json) -> IndexSet<NodeId> {
        value.as_array().unwrap().iter().map(|v| self.ids[v.as_u64().unwrap() as usize]).collect()
    }

    fn out(&self, set: &IndexSet<NodeId>) -> Json {
        let mut items: Vec<usize> = set.iter().map(|n| self.ids.iter().position(|m| m == n).unwrap()).collect();
        items.sort();
        json!(items)
    }
}

fn u32s(value: &Json) -> IndexSet<u32> {
    value.as_array().unwrap().iter().map(|v| v.as_u64().unwrap() as u32).collect()
}

fn sorted_u32(set: &IndexSet<u32>) -> Json {
    let mut items: Vec<u32> = set.iter().copied().collect();
    items.sort();
    json!(items)
}

fn values<E: Copy + Ord>(value: &Json, from: impl Fn(&str) -> Option<E>) -> BTreeSet<E> {
    value.as_array().unwrap().iter().map(|v| from(v.as_str().unwrap()).unwrap()).collect()
}

fn values_out<E>(set: &BTreeSet<E>, value: impl Fn(&E) -> &'static str) -> Json {
    let mut items: Vec<&str> = set.iter().map(value).collect();
    items.sort();
    json!(items)
}

fn model_change(nodes: &Nodes, spec: &Json) -> ModelChange<T> {
    ModelChange {
        rebuilt_units: nodes.set(&spec["rebuilt_units"]),
        new_units: nodes.set(&spec["new_units"]),
        dropped_units: nodes.set(&spec["dropped_units"]),
        relooked_units: nodes.set(&spec["relooked_units"]),
        relisted_units: nodes.set(&spec["relisted_units"]),
        reheld_units: nodes.set(&spec["reheld_units"]),
        published_bindings: spec["published_bindings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| (p[0].as_u64().unwrap() as u32, Published(p[1].as_u64().unwrap() as u16)))
            .collect(),
        new_bindings: u32s(&spec["new_bindings"]),
        dropped_bindings: u32s(&spec["dropped_bindings"]),
        moved_units: spec["moved_units"].as_array().unwrap().iter().map(|p| (p[0].as_u64().unwrap() as u32, nodes.set(&p[1]))).collect(),
        rejudged_bindings: u32s(&spec["rejudged_bindings"]),
        renamed_scopes: u32s(&spec["renamed_scopes"]),
        facts: values(&spec["facts"], ProgramFact::from_value),
        later: RefCell::new(None),
    }
}

fn mc_out(nodes: &Nodes, r: &ModelChange<T>) -> Json {
    let mut published: Vec<(u32, u16)> = r.published_bindings.iter().map(|(b, v)| (*b, v.0)).collect();
    published.sort();
    let mut moved: Vec<(u32, Json)> = r.moved_units.iter().map(|(b, u)| (*b, nodes.out(u))).collect();
    moved.sort_by_key(|(b, _)| *b);
    json!({
        "rebuilt_units": nodes.out(&r.rebuilt_units),
        "new_units": nodes.out(&r.new_units),
        "dropped_units": nodes.out(&r.dropped_units),
        "relooked_units": nodes.out(&r.relooked_units),
        "relisted_units": nodes.out(&r.relisted_units),
        "reheld_units": nodes.out(&r.reheld_units),
        "published_bindings": published.iter().map(|(b, v)| json!([b, v])).collect::<Vec<_>>(),
        "new_bindings": sorted_u32(&r.new_bindings),
        "dropped_bindings": sorted_u32(&r.dropped_bindings),
        "moved_units": moved.iter().map(|(b, u)| json!([b, u])).collect::<Vec<_>>(),
        "rejudged_bindings": sorted_u32(&r.rejudged_bindings),
        "renamed_scopes": sorted_u32(&r.renamed_scopes),
        "facts": values_out(&r.facts, |f| f.value()),
    })
}

fn link<R: ReportChain>(chain: &[Rc<R>]) {
    for pair in chain.windows(2) {
        pair[0].set_later(Some(pair[1].clone()));
    }
}

fn effect_out(nodes: &Nodes, x: &EffectChange<T>) -> Json {
    json!([nodes.out(&x.runs), values_out(&x.facts, |f| f.value()), sorted_u32(&x.writers)])
}

fn scan_out(x: &ScanChange) -> Json {
    json!([x.names.iter().collect::<Vec<_>>(), x.followable])
}

fn record_out(x: &RecordChange<T>) -> Json {
    let mut groups: Vec<(u32, u16)> = x.groups.iter().map(|(b, g)| (*b, g.0)).collect();
    groups.sort();
    json!([groups.iter().map(|(b, g)| json!([b, g])).collect::<Vec<_>>(), values_out(&x.facts, |f| f.value())])
}

fn tamper_out(x: &TamperingChange) -> Json {
    values_out(&x.facts, |f| f.value())
}

fn check_model(row: &Json, tally: &mut Tally) {
    let mut tree = JsTree::new();
    let nodes = Nodes::new(&mut tree, 10);
    let reports: Vec<Rc<ModelChange<T>>> = row["specs"].as_array().unwrap().iter().map(|s| Rc::new(model_change(&nodes, s))).collect();
    link(&reports);
    let since: Vec<Json> = reports.iter().map(|r| mc_out(&nodes, &r.since())).collect();
    tally.check("since", &row["specs"], &row["since"], &Json::Array(since));
    let mut until = vec![];
    for a in &reports {
        for b in &reports {
            until.push(ReportChain::until(a, b).map_or(Json::Null, |u| mc_out(&nodes, &u)));
        }
    }
    tally.check("until", &row["specs"], &row["until"], &Json::Array(until));
}

fn check_chains(row: &Json, tally: &mut Tally) {
    let mut tree = JsTree::new();
    let nodes = Nodes::new(&mut tree, 10);
    let e: Vec<Rc<EffectChange<T>>> = row["effect"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            Rc::new(EffectChange {
                runs: nodes.set(&s["runs"]),
                facts: values(&s["facts"], EffectFact::from_value),
                writers: u32s(&s["writers"]),
                later: RefCell::new(None),
            })
        })
        .collect();
    let sc: Vec<Rc<ScanChange>> = row["scan"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            Rc::new(ScanChange {
                names: s["names"].as_array().unwrap().iter().map(|n| n.as_str().unwrap().to_string()).collect(),
                followable: s["followable"].as_bool().unwrap(),
                later: RefCell::new(None),
            })
        })
        .collect();
    let r: Vec<Rc<RecordChange<T>>> = row["record"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            Rc::new(RecordChange {
                groups: s["groups"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| (p[0].as_u64().unwrap() as u32, RecordGroup(p[1].as_u64().unwrap() as u16)))
                    .collect(),
                facts: values(&s["facts"], ProgramFact::from_value),
                later: RefCell::new(None),
            })
        })
        .collect();
    let f: Vec<Rc<FlowChange>> = row["flow"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| Rc::new(FlowChange { graphs: nodes.set(&s["graphs"]), later: RefCell::new(None) }))
        .collect();
    let t: Vec<Rc<TamperingChange>> = row["tamper"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| Rc::new(TamperingChange { facts: values(&s["facts"], TamperingFact::from_value), later: RefCell::new(None) }))
        .collect();
    link(&e);
    link(&sc);
    link(&r);
    link(&f);
    link(&t);
    let since = json!([
        e.iter().map(|x| effect_out(&nodes, &x.since())).collect::<Vec<_>>(),
        sc.iter().map(|x| scan_out(&x.since())).collect::<Vec<_>>(),
        r.iter().map(|x| record_out(&x.since())).collect::<Vec<_>>(),
        f.iter().map(|x| nodes.out(&x.since().graphs)).collect::<Vec<_>>(),
        t.iter().map(|x| tamper_out(&x.since())).collect::<Vec<_>>(),
    ]);
    tally.check("chains.since", &row["effect"], &row["since"], &since);
    let report_at = |name: &str, k: usize| -> AnyReport<T> {
        match name {
            "EffectChange" => AnyReport::Effect(e[k].clone()),
            "ScanChange" => AnyReport::Scan(sc[k].clone()),
            "RecordChange" => AnyReport::Record(r[k].clone()),
            "FlowChange" => AnyReport::Flow(f[k].clone()),
            _ => AnyReport::Tampering(t[k].clone()),
        }
    };
    let names = ["EffectChange", "FlowChange", "RecordChange", "ScanChange", "TamperingChange"];
    for step in row["steps"].as_array().unwrap() {
        let reads: Vec<ReportKind> =
            step["reads"].as_array().unwrap().iter().map(|v| ReportKind::from_name(v.as_str().unwrap()).unwrap()).collect();
        let mut pos_a = IndexMap::new();
        let mut pos_b = IndexMap::new();
        for (name, choice) in step["a"].as_object().unwrap() {
            let k = choice.as_i64().unwrap();
            pos_a.insert(ReportKind::from_name(name).unwrap(), if k < 0 { Position::Nowhere } else { Position::at(report_at(name, k as usize)) });
        }
        for (name, choice) in step["b"].as_object().unwrap() {
            let k = choice[0].as_i64().unwrap();
            let current = choice[1].as_bool().unwrap();
            pos_b.insert(
                ReportKind::from_name(name).unwrap(),
                if k < 0 { Position::Nowhere } else { Position::At { report: report_at(name, k as usize), current } },
            );
        }
        let mut got = serde_json::Map::new();
        got.insert("reads".into(), step["reads"].clone());
        got.insert("a".into(), step["a"].clone());
        got.insert("b".into(), step["b"].clone());
        let outcome = (|| -> Result<()> {
            let sa = Standing::<T>::new(&reads, pos_a)?;
            let sb = Standing::<T>::new(&reads, pos_b)?;
            let changed = sa.until(&sb)?;
            let mut res = serde_json::Map::new();
            for name in names {
                let kind = ReportKind::from_name(name).unwrap();
                let value = match changed.of_kind(kind) {
                    Err(x) => json!({ "x": x.message() }),
                    Ok(None) => json!("unknown"),
                    Ok(Some(AnyReport::Effect(x))) => effect_out(&nodes, &x),
                    Ok(Some(AnyReport::Scan(x))) => scan_out(&x),
                    Ok(Some(AnyReport::Record(x))) => record_out(&x),
                    Ok(Some(AnyReport::Flow(x))) => nodes.out(&x.graphs),
                    Ok(Some(AnyReport::Tampering(x))) => tamper_out(&x),
                    Ok(Some(AnyReport::Model(_))) => json!("model"),
                };
                res.insert(name.into(), value);
            }
            got.insert("changed".into(), Json::Object(res));
            got.insert(
                "knows".into(),
                match changed.knows(&reads) {
                    Ok(b) => json!(b),
                    Err(x) => json!({ "x": x.message() }),
                },
            );
            let mut extra = JsTree::new();
            let marker = extra.add(Js::identifier("m"));
            let flow = FlowChange { graphs: [marker].into_iter().collect(), later: RefCell::new(None) };
            got.insert(
                "including".into(),
                match changed.including(AnyReport::Flow(Rc::new(flow))) {
                    Ok(inc) => {
                        let g = inc.of::<FlowChange>()?.unwrap();
                        json!(g.graphs.iter().map(|n| if *n == marker { 99 } else { n.index() }).collect::<Vec<_>>())
                    }
                    Err(x) => json!({ "x": x.message() }),
                },
            );
            Ok(())
        })();
        if let Err(x) = outcome {
            got.insert("error".into(), json!(x.message()));
        }
        tally.check("standing", step, step, &Json::Object(got));
    }
}

#[test]
fn changes_vectors() {
    let mut tally = Tally::new("changes");
    for row in rows("scripts_djs_keys_changes") {
        match row["kind"].as_str().unwrap() {
            "model" => {
                tally.total += 1;
                check_model(&row, &mut tally);
            }
            "chains" => {
                tally.total += 1;
                check_chains(&row, &mut tally);
            }
            _ => {}
        }
    }
    tally.finish();
}
