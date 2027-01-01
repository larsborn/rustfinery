//! Test helpers: reading the stage dumps of `conformance/tools/decompile_stage_dump.py`
//! (`conformance/core/decompile_stage_<name>*.jsonl`) into tokens, trees and values of the port,
//! and writing them back in the same format for comparisons.

use std::rc::Rc;
use std::str::FromStr;

use num_bigint::BigInt;
use serde_json::{json, Value as Json};

use crate::pylib::obj::Obj;

use super::tree::{Node, Offset, Token};

/// All lines of the stage dump files of a name, in file order.
pub fn load(name: &str) -> Vec<Json> {
    // the dumps were made with stdout redirected to a StringIO, not to refinery's latin-1 sink
    super::engine::LATIN1_STDOUT.with(|f| f.set(false));
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance").join("core");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            let f = p.file_name().unwrap().to_string_lossy().to_string();
            let stem = f.trim_end_matches(".jsonl");
            let base = format!("decompile_stage_{}", name);
            stem == base
                || (stem.starts_with(&format!("{}_", base))
                    && stem[base.len() + 1..].chars().all(|c| c.is_ascii_digit()))
        })
        .collect();
    files.sort();
    let mut out = Vec::new();
    for f in files {
        for line in std::fs::read_to_string(f).unwrap().lines() {
            if !line.trim().is_empty() {
                out.push(serde_json::from_str(line).unwrap());
            }
        }
    }
    out
}

pub fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// The top level code object of the pyc file of a dump line.
pub fn root_code(line: &Json) -> Obj {
    let data = hex(line["input"].as_str().unwrap());
    let codes = crate::pylib::decompile::extract_code_from_buffer(&data, None).unwrap();
    codes[0].container.clone()
}

/// The code object at a path of indices into `co_consts`.
pub fn code_at(root: &Obj, path: &Json) -> Obj {
    let mut o = root.clone();
    for k in path.as_array().unwrap() {
        let k = k.as_u64().unwrap() as usize;
        o = match &o {
            Obj::Code(c) => c.consts.seq_items().unwrap()[k].clone(),
            _ => panic!("not a code object"),
        };
    }
    o
}

pub fn decode_obj(j: &Json, root: &Obj) -> Obj {
    if j.is_null() {
        return Obj::None;
    }
    let (key, v) = j.as_object().unwrap().iter().next().unwrap();
    let items = |v: &Json| v.as_array().unwrap().iter().map(|x| decode_obj(x, root)).collect::<Vec<_>>();
    match key.as_str() {
        "ellipsis" => Obj::Ellipsis,
        "b" => Obj::Bool(v.as_bool().unwrap()),
        "i" => Obj::Int(BigInt::from_str(v.as_str().unwrap()).unwrap()),
        "f" => Obj::Float(parse_float(v.as_str().unwrap())),
        "c" => Obj::Complex(parse_float(v[0].as_str().unwrap()), parse_float(v[1].as_str().unwrap())),
        "s" => Obj::str(v.as_str().unwrap()),
        "y" => Obj::bytes(&hex(v.as_str().unwrap())),
        "t" => Obj::tuple(items(v)),
        "l" => Obj::List(Rc::new(std::cell::RefCell::new(items(v)))),
        "fs" => Obj::FrozenSet(Rc::new(items(v))),
        "set" => Obj::Set(Rc::new(items(v))),
        "d" => Obj::Dict(Rc::new(std::cell::RefCell::new(
            v.as_array().unwrap().iter().map(|kv| (decode_obj(&kv[0], root), decode_obj(&kv[1], root))).collect(),
        ))),
        "code" => code_at(root, v),
        "repr" => Obj::str(&format!("<repr {}>", v.as_str().unwrap())),
        other => panic!("unknown encoding {}", other),
    }
}

fn parse_float(s: &str) -> f64 {
    match s {
        "inf" => f64::INFINITY,
        "-inf" => f64::NEG_INFINITY,
        "nan" => f64::NAN,
        _ => s.parse().unwrap(),
    }
}

/// The paths of all code objects below a root, by address.
pub fn code_paths(root: &Obj) -> Vec<(*const (), Vec<usize>)> {
    let mut out = Vec::new();
    fn walk(o: &Obj, path: Vec<usize>, out: &mut Vec<(*const (), Vec<usize>)>) {
        if let Obj::Code(c) = o {
            out.push((Rc::as_ptr(c) as *const (), path.clone()));
            for (k, x) in c.consts.seq_items().unwrap_or_default().iter().enumerate() {
                let mut p = path.clone();
                p.push(k);
                walk(x, p, out);
            }
        }
    }
    walk(root, Vec::new(), &mut out);
    out
}

pub fn encode_obj(o: &Obj, paths: &[(*const (), Vec<usize>)]) -> Json {
    let items = |v: &[Obj]| Json::Array(v.iter().map(|x| encode_obj(x, paths)).collect());
    match o {
        Obj::None => Json::Null,
        Obj::Ellipsis => json!({"ellipsis": true}),
        Obj::Bool(b) => json!({ "b": b }),
        Obj::Int(i) | Obj::Long(i) => json!({"i": i.to_string()}),
        Obj::Float(f) => json!({"f": crate::pylib::obj::repr(&Obj::Float(*f))}),
        Obj::Complex(a, b) => json!({"c": [crate::pylib::obj::repr(&Obj::Float(*a)), crate::pylib::obj::repr(&Obj::Float(*b))]}),
        Obj::Str(s) => json!({"s": s.to_string()}),
        Obj::Unicode2(_) => json!({"s": o.str_data().unwrap()}),
        Obj::Bytes(b) => json!({"y": b.iter().map(|x| format!("{:02x}", x)).collect::<String>()}),
        Obj::Tuple(t) => json!({"t": items(t)}),
        Obj::List(l) => json!({"l": items(&l.borrow())}),
        Obj::FrozenSet(s) => json!({"fs": items(s)}),
        Obj::Set(s) => json!({"set": items(s)}),
        Obj::Dict(d) => {
            json!({"d": d.borrow().iter().map(|(k, v)| json!([encode_obj(k, paths), encode_obj(v, paths)])).collect::<Vec<_>>()})
        }
        Obj::Code(c) => {
            let p = Rc::as_ptr(c) as *const ();
            match paths.iter().find(|(q, _)| *q == p) {
                Some((_, path)) => json!({ "code": path }),
                None => json!({ "code": null }),
            }
        }
        other => json!({"repr": crate::pylib::obj::repr(other), "type": other.type_name()}),
    }
}

pub fn decode_token(j: &Json, root: &Obj) -> Token {
    let mut t = Token::new(j["kind"].as_str().unwrap());
    t.attr = decode_obj(&j["attr"], root);
    t.pattr = decode_obj(&j["pattr"], root);
    t.offset = match &j["offset"] {
        Json::Number(n) => Offset::Int(n.as_i64().unwrap()),
        Json::String(s) => Offset::Str(s.clone()),
        _ => Offset::Int(-1),
    };
    t.linestart = j["linestart"].as_i64();
    t.op = j["op"].as_u64().map(|x| x as u32);
    t.has_arg = j["has_arg"].as_bool().unwrap_or(false);
    t.optype = j["optype"].as_str().map(Rc::from);
    t.tos_str = j["tos_str"].as_str().map(|s| s.to_string());
    t.start_offset = j["start_offset"].as_i64();
    t
}

pub fn decode_node(j: &Json, root: &Obj) -> Node {
    if let Some(t) = j.get("token") {
        return Node::token(decode_token(t, root));
    }
    let children = j["children"].as_array().unwrap().iter().map(|c| decode_node(c, root)).collect();
    Node::tree(j["kind"].as_str().unwrap(), children)
}

/// A token as the dump writes it, without `format` (which the comparisons leave out) and
/// with `has_arg` as a boolean.
pub fn encode_token(t: &Token, paths: &[(*const (), Vec<usize>)]) -> Json {
    json!({
        "kind": t.kind.to_string(),
        "attr": encode_obj(&t.attr, paths),
        "pattr": encode_obj(&t.pattr, paths),
        "offset": match &t.offset { Offset::Int(i) => json!(i), Offset::Str(s) => json!(s) },
        "linestart": t.linestart,
        "op": t.op,
        "has_arg": t.has_arg,
        "optype": t.optype.as_ref().map(|s| s.to_string()),
        "tos_str": t.tos_str,
        "start_offset": t.start_offset,
    })
}

pub fn encode_node(n: &Node, paths: &[(*const (), Vec<usize>)]) -> Json {
    if let Some(t) = n.tok() {
        return json!({ "token": encode_token(&t, paths) });
    }
    json!({
        "kind": n.kind().to_string(),
        "children": n.children().iter().map(|c| encode_node(c, paths)).collect::<Vec<_>>(),
    })
}

/// A dumped token or tree with the fields that `encode_*` leaves out removed, and `has_arg`
/// of `null` turned into `false`, for comparisons.
pub fn normalize(j: &Json) -> Json {
    match j {
        Json::Object(m) => {
            let mut out = serde_json::Map::new();
            for (k, v) in m {
                if k == "format" {
                    continue;
                }
                if k == "has_arg" && v.is_null() {
                    out.insert(k.clone(), json!(false));
                    continue;
                }
                out.insert(k.clone(), normalize(v));
            }
            Json::Object(out)
        }
        Json::Array(a) => Json::Array(a.iter().map(normalize).collect()),
        other => other.clone(),
    }
}
