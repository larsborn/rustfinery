//! Replays the read notes and frames of `conformance/core/scripts_djs_keys_changes.jsonl`
//! (`temp/djs/gen/keys_vectors.py`): the tables, random operations on a pool of notes with every
//! question asked of them afterwards, and random nests of computations with read paths, `take`,
//! `share`, the code around a node and noted answers.

use serde_json::{json, Value as Json};

use super::super::changes::testtypes::T;
use super::super::changes::{EffectFact, ProgramFact, RunFact, TamperingFact};
use super::*;
use crate::scripts::js::keys::testkit::{parse, rows, Index, Tally};

fn fact(value: &Json) -> Fact {
    let class = value[0].as_str().unwrap();
    let v = value[1].as_str().unwrap();
    match class {
        "ProgramFact" => Fact::Program(ProgramFact::from_value(v).unwrap()),
        "EffectFact" => Fact::Effect(EffectFact::from_value(v).unwrap()),
        "RunFact" => Fact::Run(RunFact::from_value(v).unwrap()),
        _ => Fact::Tampering(TamperingFact::from_value(v).unwrap()),
    }
}


fn facts(value: &Json) -> Vec<Fact> {
    value.as_array().unwrap().iter().map(fact).collect()
}

struct World {
    index: Index,
}

impl World {
    fn subject(&self, value: &Json) -> Subject<T> {
        if let Some(b) = value.get("b") {
            Subject::Binding(b.as_u64().unwrap() as u32)
        } else if let Some(n) = value.get("n") {
            Subject::Name(n.as_str().unwrap().to_string())
        } else {
            Subject::Node(self.index.nodes[value.as_u64().unwrap() as usize])
        }
    }

    fn at(&self, node: NodeId) -> usize {
        self.index.get(node).unwrap()
    }

    fn subject_key(&self, subject: &Subject<T>) -> String {
        match subject {
            Subject::Binding(b) => format!("{{\"b\": {}}}", b),
            Subject::Name(s) => format!("{{\"n\": \"{}\"}}", s),
            Subject::Node(n) => format!("{}", self.at(*n)),
            Subject::Fact(f) => format!("{{\"f\": [\"{}\", \"{}\"]}}", f.class_name(), f.value()),
        }
    }

    fn sorted_nodes(&self, set: &IndexSet<NodeId>) -> Json {
        let mut items: Vec<usize> = set.iter().map(|n| self.at(*n)).collect();
        items.sort();
        json!(items)
    }

    fn notes_out(&self, notes: &ReadNotes<T>) -> Json {
        let kinds = |k: &KindSet| {
            let mut v: Vec<&str> = k.kinds().iter().map(|k| k.value()).collect();
            v.sort();
            v
        };
        let mut bindings: Vec<(u32, Vec<&str>)> = notes.bindings.iter().map(|(b, k)| (*b, kinds(k))).collect();
        bindings.sort();
        let mut functions: Vec<(usize, Vec<&str>)> = notes.functions.iter().map(|(f, k)| (self.at(*f), kinds(k))).collect();
        functions.sort();
        let mut names: Vec<&String> = notes.names.iter().collect();
        names.sort();
        let mut fs: Vec<(&str, &str)> = notes.facts.iter().map(|f| (f.class_name(), f.value())).collect();
        fs.sort();
        json!({
            "bindings": bindings.iter().map(|(b, k)| json!([b, k])).collect::<Vec<_>>(),
            "functions": functions.iter().map(|(f, k)| json!([f, k])).collect::<Vec<_>>(),
            "bodies": self.sorted_nodes(&notes.bodies),
            "units": self.sorted_nodes(&notes.units),
            "standing": self.sorted_nodes(&notes.standing),
            "names": names,
            "facts": fs.iter().map(|(c, v)| json!([c, v])).collect::<Vec<_>>(),
            "whole": notes.whole,
        })
    }
}

fn world(row: &Json) -> (crate::scripts::js::model::JsTree, World, Vec<NodeId>) {
    let (tree, script) = parse(row["src"].as_str().unwrap()).expect("the notes source parses");
    let index = Index::new(&tree, script);
    let scopes: Vec<NodeId> = row["scopes"].as_array().unwrap().iter().map(|v| index.nodes[v.as_u64().unwrap() as usize]).collect();
    (tree, World { index }, scopes)
}

fn check_table(row: &Json, tally: &mut Tally) {
    let table: Vec<Json> = ReadKind::ALL
        .iter()
        .map(|kind| {
            let noted = noted(*kind);
            json!([
                kind.value(),
                noted.kept.map(|p| p.name()),
                noted.reported.iter().map(|r| r.state.name()).collect::<Vec<_>>(),
                noted.body,
                noted.stands.map(|s| match s {
                    Stands::ScopeOf => "_scope_of",
                    Stands::Itself => "_itself",
                }),
                noted.around,
            ])
        })
        .collect();
    tally.check("noted", &json!("table"), &row["noted"], &Json::Array(table));
    let parts: Vec<Json> =
        ReadKind::ALL.iter().filter_map(|k| parts_read(*k).map(|p| json!([k.value(), p.value()]))).collect();
    tally.check("parts", &json!("table"), &row["parts"], &Json::Array(parts));
    let groups: Vec<Json> = KINDS_OF_GROUPS.iter().map(|(g, k)| json!([g.value(), k.value()])).collect();
    tally.check("groups", &json!("table"), &row["groups"], &Json::Array(groups));
}

fn check_notes(row: &Json, tally: &mut Tally) {
    let (tree, w, scopes) = world(row);
    let pool: Vec<Notes<T>> = (0..4).map(|_| new_notes::<T>()).collect();
    let nodes = w.index.nodes.clone();
    for step in row["log"].as_array().unwrap() {
        let notes = &pool[step[0].as_u64().unwrap() as usize];
        match step[1].as_str().unwrap() {
            "read" => notes.borrow_mut().read(w.subject(&step[2]), ReadKind::from_value(step[3].as_str().unwrap()).unwrap()),
            "name" => notes.borrow_mut().read_name(&(step[2].as_u64().unwrap() as u32)),
            "facts" => notes.borrow_mut().read_facts(facts(&step[2])),
            "look" => notes.borrow_mut().looked_at(nodes[step[2].as_u64().unwrap() as usize]),
            "took" => {
                let other = pool[step[2].as_u64().unwrap() as usize].clone();
                notes.borrow_mut().took(&other);
            }
            "leave" => {
                let bindings: Vec<u32> = step[2].as_array().unwrap().iter().map(|b| b.as_u64().unwrap() as u32).collect();
                let kinds: Vec<ReadKind> = step[3].as_array().unwrap().iter().map(|k| ReadKind::from_value(k.as_str().unwrap()).unwrap()).collect();
                notes.borrow_mut().leave_out(bindings.iter(), KindSet::of(&kinds));
            }
            "settle" => {
                let at = |n: NodeId| w.at(n);
                notes.borrow_mut().settle_standing(&mut |n| {
                    let i = at(n);
                    if i % 3 == 0 {
                        None
                    } else {
                        Some(nodes[i / 2])
                    }
                });
            }
            other => panic!("unknown step {}", other),
        }
    }
    let scope_node = |b: &u32| scopes[*b as usize];
    let mut result = vec![];
    for notes in &pool {
        let mut reads: Vec<(String, &str)> = notes.borrow().reads().iter().map(|(s, k)| (w.subject_key(s), k.value())).collect();
        reads.sort();
        let mut every: Vec<(&str, &str)> = every_fact(notes).iter().map(|f| (f.class_name(), f.value())).collect();
        every.sort();
        let closure_out: Vec<i64> = closure(notes)
            .iter()
            .map(|c| pool.iter().position(|p| notes_equal(p, c)).map_or(-1, |k| k as i64))
            .collect();
        result.push(json!({
            "own": w.notes_out(&notes.borrow()),
            "bool": notes.borrow().is_nonempty(),
            "only_facts": notes.borrow().only_facts(),
            "flat": w.notes_out(&flattened(notes)),
            "uncovered": w.notes_out(&uncovered(&tree, notes, &scope_node)),
            "every_fact": every.iter().map(|(c, v)| json!([c, v])).collect::<Vec<_>>(),
            "reads": reads.iter().map(|(s, k)| json!([s, k])).collect::<Vec<_>>(),
            "closure": closure_out,
            "eq": pool.iter().map(|other| notes_equal(notes, other)).collect::<Vec<_>>(),
        }));
    }
    tally.check("notes", &row["log"], &row["result"], &Json::Array(result));
}

fn check_frames(row: &Json, tally: &mut Tally) {
    let (_tree, w, _scopes) = world(row);
    let pool: Vec<Notes<T>> = (0..3).map(|_| new_notes::<T>()).collect();
    let mut answers: NotedAnswers<u64, u64, T> = NotedAnswers::new();
    let mut frames: Vec<Frame> = vec![];
    let nodes = w.index.nodes.clone();
    let mut differs = None;
    for (k, step) in row["log"].as_array().unwrap().iter().enumerate() {
        match step[0].as_str().unwrap() {
            "enter" => {
                let notes = &pool[step[2].as_u64().unwrap() as usize];
                frames.push(match step[1].as_str().unwrap() {
                    "noting" => noting(notes),
                    "run" => noting_the_run(notes),
                    "outside" => noting_outside_the_looks(notes),
                    "apart" => apart::<T>(),
                    _ => computing(&(), None, notes, KindSet::EMPTY),
                });
            }
            "exit" => {
                drop(frames.pop());
            }
            "path" => {
                let kind = ReadKind::from_value(step[1].as_str().unwrap()).unwrap();
                let subject = if step[2].is_null() { None } else { Some(w.subject(&step[2])) };
                read_path::<T, _>(kind, subject, &facts(&step[3]), || 1);
            }
            "answered" => {
                let value = step[3].as_bool().unwrap();
                read_path_answered::<T>(ReadKind::Run, None, &[], &facts(&step[1]), &facts(&step[2]), || value);
            }
            "whole" => {
                read_path::<T, _>(ReadKind::Whole, None, &[], || 0);
            }
            "take" => take(&pool[step[1].as_u64().unwrap() as usize]),
            "share" => share(&pool[step[1].as_u64().unwrap() as usize]),
            "code_of" => read_the_code_of::<T>(Some(nodes[step[1].as_u64().unwrap() as usize])),
            "name" => read_the_name::<T>(&(step[1].as_u64().unwrap() as u32)),
            "code_in" => read_the_code_in(Some(&pool[step[1].as_u64().unwrap() as usize])),
            "answer" => {
                let key = step[1].as_u64().unwrap();
                let kind = ReadKind::from_value(step[2].as_str().unwrap()).unwrap();
                let node = nodes[step[3].as_u64().unwrap() as usize];
                let value = answers.answer(key, |notes| {
                    notes.borrow_mut().read(Subject::Node(node), kind);
                    key * 10
                });
                if json!(value) != step[4] && differs.is_none() {
                    differs = Some((k, json!(value)));
                }
            }
            "flags" => {
                let got = json!([notes_the_run(), notes_the_code_around()]);
                if got != json!([step[1], step[2]]) && differs.is_none() {
                    differs = Some((k, got));
                }
            }
            other => panic!("unknown step {}", other),
        }
    }
    drop(frames);
    assert_eq!(depth(), 0);
    if let Some((k, got)) = differs {
        tally.fail("frames.step", &row["log"][k], &row["log"][k], &got);
    }
    let result: Vec<Json> = pool.iter().map(|n| w.notes_out(&flattened(n))).collect();
    tally.check("frames", &row["log"], &row["result"], &Json::Array(result));
    let mut keys: Vec<u64> = answers.keys().copied().collect();
    keys.sort();
    tally.check("answers", &row["log"], &row["answers"], &json!(keys));
}

#[test]
fn reads_vectors() {
    let mut tally = Tally::new("reads");
    for row in rows("scripts_djs_keys_changes") {
        match row["kind"].as_str().unwrap() {
            "table" => {
                tally.total += 1;
                check_table(&row, &mut tally);
            }
            "notes" => {
                tally.total += 1;
                check_notes(&row, &mut tally);
            }
            "frames" => {
                tally.total += 1;
                check_frames(&row, &mut tally);
            }
            _ => {}
        }
    }
    tally.finish();
}
