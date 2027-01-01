//! `rustfinery::asn1` against `refinery.lib.asn1` (conformance/core/asn1_*.jsonl, written by
//! conformance/tools/asn1_vectors.py).

use std::rc::Rc;

use num_bigint::BigInt;
use num_traits::Signed;
use rustfinery::asn1::cms::parse_content_info;
use rustfinery::asn1::defs::defs;
use rustfinery::asn1::describe::parse_signature;
use rustfinery::asn1::reader::{decode_element, plain, Decoding, Value};
use rustfinery::asn1::signatures::{SignedMessage, Timestamp, Verdict};
use rustfinery::asn1::tree::{Buf, NodeId, Tree};
use rustfinery::asn1::values::{decode, Time};
use rustfinery::json::Json;
use sha2::Digest;

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|k| u8::from_str_radix(&text[k..k + 2], 16).unwrap()).collect()
}

fn int_hex(i: &BigInt) -> String {
    if i.is_negative() {
        format!("-{}", (-i).to_str_radix(16))
    } else {
        i.to_str_radix(16)
    }
}

fn canon(x: &Json) -> String {
    match x {
        Json::Null => "N".into(),
        Json::Bool(true) => "T".into(),
        Json::Bool(false) => "F".into(),
        Json::Int(i) => format!("i{}", int_hex(i)),
        Json::Float(f) => format!("f{:016x}", f.to_bits()),
        Json::Str(s) => format!("s{}", hex(s.as_bytes())),
        Json::Bytes(b) => format!("b{}", hex(b)),
        Json::Array(a) => format!("[{}]", a.iter().map(canon).collect::<Vec<_>>().join(",")),
        Json::Object(o) => format!(
            "{{{}}}",
            o.iter().map(|(k, v)| format!("{}:{}", canon(&Json::Str(k.clone())), canon(v))).collect::<Vec<_>>().join(",")
        ),
    }
}

fn same(expected: &serde_json::Value, got: &str) -> bool {
    let Some(want) = expected.as_str() else { return false };
    if let Some(digest) = want.strip_prefix("sha256:") {
        if got.len() <= 200 {
            return false;
        }
        return hex(&sha2::Sha256::digest(got.as_bytes())) == digest;
    }
    want == got
}

fn s(text: &str) -> Json {
    Json::Str(text.to_string())
}

fn tree_dump(tree: &Tree, node: NodeId) -> Json {
    let mut out = Vec::new();
    let mut stack = vec![node];
    while let Some(id) = stack.pop() {
        let n = tree.node(id);
        out.push(Json::Array(vec![
            Json::int(n.tag),
            Json::int(n.start as u64),
            Json::int(n.head as u64),
            Json::int(n.size as u64),
            Json::int(n.tail as u64),
            n.problem.map_or(Json::Null, |p| s(p.value())),
            Json::Bool(n.conflict),
            Json::int(n.children.as_ref().map_or(-1i64, |c| c.len() as i64)),
        ]));
        if let Some(children) = &n.children {
            stack.extend(children.iter().rev());
        }
    }
    Json::Array(out)
}

fn problems(decoding: &Decoding) -> Json {
    Json::Array(
        decoding
            .problems()
            .iter()
            .map(|i| Json::Array(vec![Json::int(i.offset as u64), s(i.problem.value()), s(&i.detail)]))
            .collect(),
    )
}

fn vsum(tree: &Tree, v: Option<&Verdict>) -> Json {
    let Some(v) = v else { return Json::Null };
    let cert = v.certificate.as_ref().map_or(Json::Null, |c| {
        let n = tree.node(c.node);
        s(&hex(&sha1::Sha1::digest(&c.view[n.start..n.end()])))
    });
    Json::Object(vec![
        ("role".into(), s(v.role.name())),
        (
            "out".into(),
            Json::Array(v.outcomes.iter().map(|(c, f)| Json::Array(vec![s(c.name()), f.map_or(Json::Null, |f| s(f.name()))])).collect()),
        ),
        ("time".into(), plain(&v.time)),
        ("cert".into(), cert),
        ("ts".into(), tsum(tree, v.timestamp.as_ref())),
    ])
}

fn tsum(tree: &Tree, t: Option<&Timestamp>) -> Json {
    let Some(t) = t else { return Json::Null };
    Json::Object(vec![("role".into(), s(t.role.name())), ("bound".into(), Json::Bool(t.bound)), ("v".into(), vsum(tree, t.verdict.as_deref()))])
}

/// Compares one line; returns the names of the fields that differ.
fn check_line(line: &serde_json::Value) -> Vec<String> {
    let mut bad: Vec<String> = Vec::new();
    macro_rules! expect {
        ($field:expr, $got:expr) => {{
            let got: String = $got;
            if !same(&line[$field], &got) {
                bad.push($field.to_string());
            }
        }};
    }
    match line["kind"].as_str() {
        Some("value") => {
            let number = line["number"].as_u64().unwrap();
            let contents = unhex(line["contents"].as_str().unwrap());
            let v = decode(number, &contents);
            expect!("value", canon(&plain(&Value::Prim(v.clone()))));
            let problem = v.problem().map(|p| p.value().to_string());
            if line["problem"].as_str().map(str::to_string) != problem && number != 9 {
                bad.push("problem".into());
            }
            return bad;
        }
        Some("time") => {
            let t = Time::new(line["text"].as_str().unwrap().to_string(), line["tag"].as_u64().unwrap());
            let iso = t.moment.map(|_| t.isoformat());
            if line["iso"].as_str().map(str::to_string) != iso {
                bad.push("iso".into());
            }
            let aware = t.moment.map_or(false, |m| m.offset.is_some());
            if line["aware"].as_bool() != Some(aware) {
                bad.push("aware".into());
            }
            let utc = t.moment.filter(|m| m.offset.is_some()).map(|m| m.utc_micros() as i64);
            if line["utc"].as_i64() != utc {
                bad.push("utc".into());
            }
            return bad;
        }
        _ => {}
    }
    let data = unhex(line["data"].as_str().unwrap());
    let view: Buf = Rc::from(&data[..]);
    let mut tree = Tree::new();
    let d = defs();
    match tree.parse(&view, 0, None, 0) {
        None => {
            if !line["tree"].is_null() {
                bad.push("tree".into());
            }
        }
        Some(node) => {
            expect!("tree", canon(&tree_dump(&tree, node)));
            let raw = decode_element(&mut tree, &view, node, d.any, false).unwrap();
            expect!("raw", canon(&plain(&raw.value)));
            expect!("rawp", canon(&problems(&raw)));
            let mut bits = String::new();
            let mut pick: Option<Json> = None;
            let size = tree.node(node).end() - tree.node(node).start;
            for (name, schema, floor) in &d.roots {
                match decode_element(&mut tree, &view, node, *schema, true) {
                    Err(_) => bits.push('0'),
                    Ok(decoding) => {
                        bits.push('1');
                        if pick.is_none() && size >= *floor {
                            pick = Some(Json::Array(vec![s(name), s(&canon(&plain(&decoding.value))), s(&canon(&problems(&decoding)))]));
                        }
                    }
                }
            }
            if line["strict"].as_str() != Some(&bits) {
                bad.push("strict".into());
            }
            match (&pick, line["pick"].as_array()) {
                (None, None) => {}
                (Some(Json::Array(p)), Some(want)) => {
                    let name = match &p[0] {
                        Json::Str(n) => n.clone(),
                        _ => unreachable!(),
                    };
                    let value = match &p[1] {
                        Json::Str(v) => v.clone(),
                        _ => unreachable!(),
                    };
                    let probs = match &p[2] {
                        Json::Str(v) => v.clone(),
                        _ => unreachable!(),
                    };
                    if want[0].as_str() != Some(&name) || !same(&want[1], &value) || !same(&want[2], &probs) {
                        bad.push("pick".into());
                    }
                }
                _ => bad.push("pick".into()),
            }
            if let Some(tol) = line["tol"].as_object() {
                for (name, schema, _) in &d.roots {
                    let t = decode_element(&mut tree, &view, node, *schema, false).unwrap();
                    let want = &tol[*name];
                    if !same(&want[0], &canon(&plain(&t.value))) || !same(&want[1], &canon(&problems(&t))) {
                        bad.push(format!("tol.{}", name));
                    }
                }
            }
        }
    }
    if line.get("cms").is_some() {
        for (field, signed) in [("cms", false), ("cmss", true)] {
            let got = match parse_content_info(&data, signed) {
                Ok(json) => canon(&json),
                Err(_) => "E:RuntimeError".to_string(),
            };
            expect!(field, got);
        }
        let got = match parse_signature(&data) {
            Ok(info) => canon(&Json::Object(info)),
            Err(e) => format!("E:{}", e.python_name()),
        };
        expect!("sig", got);
        let message = SignedMessage::read(&data);
        let verdicts: Vec<Json> = (0..message.signers.len()).map(|k| vsum(message.tree(), Some(&message.check(k)))).collect();
        expect!("ver", canon(&Json::Array(verdicts)));
    }
    bad
}

#[test]
fn asn1_matches_reference() {
    rustfinery::json::on_deep_stack(|| {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/conformance/core");
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("asn1_"))
            .collect();
        files.sort();
        let filter = std::env::var("RF_ASN1").ok();
        let mut total = 0;
        let mut failures = Vec::new();
        for path in files {
            let text = std::fs::read_to_string(&path).unwrap();
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                let v: serde_json::Value = serde_json::from_str(line).unwrap();
                let name = v["name"].as_str().map(str::to_string).unwrap_or_else(|| {
                    format!("{}:{}", v["kind"].as_str().unwrap_or("?"), v.get("contents").or(v.get("text")).and_then(|c| c.as_str()).unwrap_or(""))
                });
                if let Some(f) = &filter {
                    if !name.contains(f.as_str()) {
                        continue;
                    }
                }
                total += 1;
                let bad = check_line(&v);
                if !bad.is_empty() {
                    failures.push(format!("{}: {}", name, bad.join(", ")));
                }
            }
        }
        for f in failures.iter().take(60) {
            println!("{f}");
        }
        println!("asn1: {} of {} lines match", total - failures.len(), total);
        assert!(failures.is_empty(), "{} of {} asn1 lines differ", failures.len(), total);
    });
}
