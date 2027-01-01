//! A port of `refinery.lib.asn1.cms`: converts a PKCS#7/CMS ContentInfo to data that
//! serializes as JSON.

use num_bigint::BigInt;
use num_traits::{One, Signed};
use sha1::{Digest, Sha1};

use super::defs::defs;
use super::reader::{decode, Value};
use super::tree::Tree;
use super::values::{oid_display, Prim};
use crate::json::{dict_set, Json};

fn hex_upper(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02X}", b)).collect()
}

/// `_unsign` of an integer.
pub fn unsign(data: &BigInt) -> Json {
    let mut data = data.clone();
    if data.is_negative() {
        let inverted = -&data - BigInt::one();
        let nbytes = (inverted.bits() + 8) / 8;
        data += BigInt::one() << (8 * nbytes);
    }
    if data > BigInt::from(u64::MAX) {
        let (_, bytes) = data.to_bytes_be();
        return Json::Str(hex_upper(&bytes));
    }
    Json::Int(data)
}

fn name(tree: &Tree, item: &Value) -> Json {
    let mut result: Vec<(String, Json)> = Vec::new();
    let mut kept = Vec::new();
    if let Value::Items(items) = item {
        for attribute in &items.items {
            match attribute {
                Value::Record(r) if r.get("type").and_then(Value::as_oid).is_some() => {
                    let oid = r.get("type").and_then(Value::as_oid).unwrap();
                    let value = r.get("value").cloned().unwrap_or_else(Value::none);
                    dict_set(&mut result, oid_display(oid), json_data(tree, &value));
                    if let Some(Value::List(extra)) = r.get("...") {
                        kept.extend(extra.iter().map(|e| json_data(tree, e)));
                    }
                }
                other => kept.push(json_data(tree, other)),
            }
        }
    }
    if !kept.is_empty() {
        dict_set(&mut result, "...".to_string(), Json::Array(kept));
    }
    Json::Object(result)
}

fn attributes(tree: &Tree, item: &Value) -> Json {
    let Some(list) = item.as_list() else { return json_data(tree, item) };
    let mut result = Vec::new();
    for attribute in list {
        let Value::Record(r) = attribute else {
            result.push(json_data(tree, attribute));
            continue;
        };
        let oid = r.get("attrType").cloned().unwrap_or_else(Value::none);
        let values: Vec<Json> = match r.get("attrValues") {
            None => Vec::new(),
            Some(v) => match v.as_list() {
                Some(list) => list.iter().map(|e| json_data(tree, e)).collect(),
                None => vec![json_data(tree, v)],
            },
        };
        let mut entry = vec![("type".to_string(), json_data(tree, &oid))];
        if values.len() == 1 {
            entry.push(("value".to_string(), values.into_iter().next().unwrap()));
        } else {
            entry.push(("values".to_string(), Json::Array(values)));
        }
        if let Some(Value::List(extra)) = r.get("...") {
            entry.push(("...".to_string(), Json::Array(extra.iter().map(|e| json_data(tree, e)).collect())));
        }
        result.push(Json::Object(entry));
    }
    Json::Array(result)
}

/// `json_data`: a decoded value as data ready for JSON serialization.
pub fn json_data(tree: &Tree, item: &Value) -> Json {
    let d = defs();
    match item {
        Value::Record(r) => {
            let fields = if d.s.is_record(r.schema) { d.s.fields_of(r.schema) } else { &[] };
            let mut result: Vec<(String, Json)> = Vec::new();
            for (key, entry) in &r.entries {
                let transform = fields.iter().map(|f| d.s.field(*f)).find(|f| f.name == *key).and_then(|f| f.transform);
                let converted = match transform {
                    Some("name") => name(tree, entry),
                    Some("attributes") => attributes(tree, entry),
                    _ => json_data(tree, entry),
                };
                result.push((key.clone(), converted));
            }
            if r.schema == d.certificate && !tree.damaged(r.node) {
                let node = tree.node(r.node);
                let digest = Sha1::digest(&r.view[node.start..node.end()]);
                dict_set(&mut result, "fingerprint".to_string(), Json::Str(digest.iter().map(|b| format!("{:02x}", b)).collect()));
            }
            Json::Object(result)
        }
        Value::Items(i) => Json::Array(i.items.iter().map(|e| json_data(tree, e)).collect()),
        Value::List(l) => Json::Array(l.iter().map(|e| json_data(tree, e)).collect()),
        Value::Element(e) => Json::Object(vec![("tag".into(), Json::Str(e.tag.clone())), ("value".into(), json_data(tree, &e.value))]),
        Value::Prim(p) => match p {
            Prim::Int(i) => unsign(i),
            Prim::Oid(o) => Json::Str(oid_display(o)),
            Prim::Bytes(b) => Json::Str(hex_upper(b)),
            Prim::Time(t) => Json::Str(t.isoformat()),
            Prim::Bits(b) => Json::Str(if b.unused != 0 { b.bits() } else { hex_upper(&b.data) }),
            Prim::Invalid(i) => Json::Str(hex_upper(&i.data)),
            Prim::Null => Json::Null,
            Prim::Bool(b) => Json::Bool(*b),
            Prim::Float(f) => Json::Float(*f),
            Prim::Str(s) => Json::Str(s.clone()),
        },
    }
}

/// `parse_content_info`: decodes a ContentInfo and returns it as data ready for JSON.
pub fn parse_content_info(data: &[u8], signed: bool) -> crate::error::Result<Json> {
    let d = defs();
    let schema = if signed { d.signed_content_info } else { d.content_info };
    let decoded = decode(data, schema, false).map_err(|e| crate::error::Error::Value(e.0))?;
    if !matches!(decoded.decoding.value, Value::Record(_)) {
        // A RuntimeError in the reference; the error type has no such kind.
        return Err(crate::error::Error::Value("The ContentInfo data did not parse as a dictionary.".into()));
    }
    Ok(json_data(&decoded.tree, &decoded.decoding.value))
}
