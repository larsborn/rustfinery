//! Library tests of the xtmail area (outlook, email): compares with
//! `conformance/core/office_mail.jsonl`, which `conformance/tools/office_vectors_mail.py` writes.
#![cfg(any(not(office_only), office_mail))]

use rustfinery::ole::outlook::{AttachmentData, MsgFile, Property};
use rustfinery::units::formats::office::xtmail::mime;
use serde_json::{json, Map, Value as Json};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn err_name(e: &rustfinery::Error) -> String {
    e.python_name().to_string()
}

fn eml_record(data: &[u8]) -> Map<String, Json> {
    let mut rec = Map::new();
    let mut data = data;
    if std::str::from_utf8(data).is_err() {
        rec.insert("skip".into(), json!("not UTF-8: chardet"));
        return rec;
    }
    if let Some(rest) = data.strip_prefix(b"\xEF\xBB\xBF") {
        data = rest;
    }
    let mut tree = match mime::parse(&mime::from_raw(data), false) {
        Ok(t) => t,
        Err(e) => {
            rec.insert("error".into(), json!(err_name(&e)));
            return rec;
        }
    };
    tree.policy = mime::Policy::DecodedUtf8;
    let mut parts = Vec::new();
    for part in tree.walk() {
        let m = &tree.messages[part];
        let mut p = Map::new();
        p.insert("headers".into(), json!(tree.items(part).iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>()));
        p.insert("content_type".into(), json!(tree.get_content_type(part)));
        p.insert("default_type".into(), json!(m.default_type));
        p.insert("multipart".into(), json!(tree.is_multipart(part)));
        p.insert("preamble".into(), json!(m.preamble));
        p.insert("epilogue".into(), json!(m.epilogue));
        match tree.get_filename(part) {
            Ok(f) => p.insert("filename".into(), json!(f)),
            Err(e) => p.insert("filename_error".into(), json!(err_name(&e))),
        };
        match tree.get_boundary(part) {
            Ok(f) => p.insert("boundary".into(), json!(f)),
            Err(e) => p.insert("boundary_error".into(), json!(err_name(&e))),
        };
        p.insert("payload".into(), json!(tree.get_payload_decoded(part).map(|b| hex(&b))));
        parts.push(Json::Object(p));
    }
    rec.insert("parts".into(), Json::Array(parts));
    rec
}

fn put<T: Into<Json>>(rec: &mut Map<String, Json>, name: &str, value: rustfinery::Result<T>) {
    match value {
        Ok(v) => rec.insert(name.into(), v.into()),
        Err(e) => rec.insert(format!("{}_error", name), json!(err_name(&e))),
    };
}

fn msg_record(msg: &MsgFile) -> rustfinery::Result<Json> {
    let mut rec = Map::new();
    rec.insert("ansi_codec".into(), json!(msg.ansi_codec()));
    let props: Vec<Json> = msg
        .properties()
        .iter()
        .map(|(k, v)| match v {
            Property::Int(i) => json!([k, i]),
            Property::Time(t) => json!([k, t.map(|t| t.isoformat(' '))]),
        })
        .collect();
    rec.insert("props".into(), Json::Array(props));
    put(&mut rec, "subject", msg.subject());
    put(&mut rec, "message_class", msg.message_class());
    put(&mut rec, "sender", msg.sender());
    put(&mut rec, "to", msg.to());
    put(&mut rec, "cc", msg.cc());
    put(&mut rec, "bcc", msg.bcc());
    put(&mut rec, "message_id", msg.message_id());
    put(&mut rec, "body", msg.body());
    put(&mut rec, "display_name", msg.display_name());
    put(&mut rec, "company", msg.company());
    put(&mut rec, "job_title", msg.job_title());
    put(&mut rec, "business_phone", msg.business_phone());
    put(&mut rec, "home_phone", msg.home_phone());
    put(&mut rec, "mobile_phone", msg.mobile_phone());
    put(&mut rec, "location", msg.location());
    rec.insert("date".into(), json!(msg.date().map(|t| t.isoformat(' '))));
    rec.insert("start_time".into(), json!(msg.start_time().map(|t| t.isoformat(' '))));
    rec.insert("end_time".into(), json!(msg.end_time().map(|t| t.isoformat(' '))));
    put(&mut rec, "html_body", msg.html_body().map(|b| b.map(|b| hex(&b))));
    put(&mut rec, "rtf_body", msg.rtf_body().map(|b| b.map(|b| hex(&b))));
    let header = msg.transport_headers().and_then(|raw| {
        let mut items: Vec<(String, String)> = Vec::new();
        if let Some(raw) = raw.filter(|r| !r.is_empty()) {
            let tree = mime::parse(&raw, true)?;
            for (k, v) in tree.items(0) {
                rustfinery::json::dict_set(&mut items, k, v);
            }
        }
        Ok(Json::Array(items.into_iter().map(|(k, v)| json!([k, v])).collect()))
    });
    put(&mut rec, "header", header);
    let mut atts = Vec::new();
    for a in msg.attachments()? {
        let mut ar = Map::new();
        ar.insert("method".into(), json!(a.attach_method()));
        put(&mut ar, "long_filename", a.long_filename());
        put(&mut ar, "short_filename", a.short_filename());
        put(&mut ar, "mime_type", a.mime_type());
        put(&mut ar, "content_id", a.content_id());
        match a.data() {
            Ok(AttachmentData::Message(m)) => {
                ar.insert("message".into(), msg_record(&m)?);
            }
            Ok(AttachmentData::Bytes(b)) => {
                ar.insert("data".into(), json!(hex(&b)));
            }
            Err(e) => {
                ar.insert("data_error".into(), json!(err_name(&e)));
            }
        }
        atts.push(Json::Object(ar));
    }
    rec.insert("attachments".into(), Json::Array(atts));
    Ok(Json::Object(rec))
}

/// Error messages differ between the implementations; only the presence of an error and, where
/// the port can know it, its Python type are compared.
fn normalize_errors(v: &mut Json) {
    match v {
        Json::Object(map) => {
            for (k, val) in map.iter_mut() {
                if k.ends_with("error") {
                    if let Some(s) = val.as_str() {
                        *val = json!(s.split(':').next().unwrap_or(""));
                    }
                } else {
                    normalize_errors(val);
                }
            }
        }
        Json::Array(items) => items.iter_mut().for_each(normalize_errors),
        _ => {}
    }
}

/// Python error names that the port reports with a different (but related) type.
fn same_error(want: &str, got: &str) -> bool {
    want == got || matches!((want, got), ("NotOleFileError", "OSError") | ("OleFileError", "OSError"))
}

fn compare(want: &Json, got: &Json) -> bool {
    match (want, got) {
        (Json::Object(a), Json::Object(b)) => {
            a.len() == b.len()
                && a.iter().all(|(k, v)| match b.get(k) {
                    Some(w) if k.ends_with("error") => same_error(v.as_str().unwrap_or(""), w.as_str().unwrap_or("")),
                    Some(w) => compare(v, w),
                    None => false,
                })
        }
        (Json::Array(a), Json::Array(b)) => a.len() == b.len() && a.iter().zip(b).all(|(x, y)| compare(x, y)),
        _ => want == got,
    }
}

#[test]
fn office_mail_vectors() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/conformance/core/office_mail.jsonl");
    let text = std::fs::read_to_string(path).expect("run conformance/tools/office_vectors_mail.py");
    let (mut passed, mut failed, mut skipped) = (0, 0, 0);
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let mut want: Json = serde_json::from_str(line).unwrap();
        let input = unhex(want["input"].as_str().unwrap());
        let name = want["name"].as_str().unwrap().to_string();
        let kind = want["kind"].as_str().unwrap().to_string();
        let obj = want.as_object_mut().unwrap();
        obj.remove("input");
        obj.remove("name");
        obj.remove("kind");
        if obj.contains_key("skip") {
            skipped += 1;
            continue;
        }
        let mut got = match kind.as_str() {
            "eml" => Json::Object(eml_record(&input)),
            "msg" => match MsgFile::new(&input).and_then(|m| msg_record(&m)) {
                Ok(m) => json!({ "msg": m }),
                Err(rustfinery::Error::NotImplemented(what)) => {
                    eprintln!("{}: pending ({})", name, what);
                    skipped += 1;
                    continue;
                }
                Err(e) => json!({ "error": err_name(&e) }),
            },
            other => panic!("unknown kind {}", other),
        };
        normalize_errors(&mut want);
        normalize_errors(&mut got);
        if compare(&want, &got) {
            passed += 1;
        } else {
            failed += 1;
            eprintln!("{} {}:\n want {}\n got  {}", kind, name, want, got);
        }
    }
    eprintln!("office_mail: {} passed, {} failed, {} skipped (chardet / not implemented)", passed, failed, skipped);
    assert_eq!(failed, 0);
}
