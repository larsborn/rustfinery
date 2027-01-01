//! Library tests of rtf and rtfc: compares with `conformance/core/office_rtf.jsonl`, which
//! `conformance/tools/office_vectors_rtf.py` writes.
#![cfg(any(not(office_only), office_rtf))]

use rustfinery::ole::rtf::{InfoValue, RtfInfoParser, RtfObjParser, RtfObject};
use rustfinery::ole::rtfc;
use serde_json::{json, Value as Json};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn opt_hex(b: &Option<Vec<u8>>) -> Json {
    b.as_ref().map_or(Json::Null, |b| json!(hex(b)))
}

fn obj_record(o: &RtfObject) -> Json {
    json!({
        "start": o.start,
        "end": o.end,
        "hexdata": hex(&o.hexdata),
        "rawdata": hex(&o.rawdata),
        "is_ole": o.is_ole,
        "oledata": opt_hex(&o.oledata),
        "oledata_size": o.oledata_size,
        "format_id": o.format_id.map(|f| f.name()),
        "class_name": opt_hex(&o.class_name),
        "is_package": o.is_package,
        "olepkgdata": opt_hex(&o.olepkgdata),
        "filename": o.filename,
        "src_path": o.src_path,
        "temp_path": o.temp_path,
        "clsid": o.clsid,
        "clsid_desc": o.clsid_desc,
    })
}

fn info_record(info: &[(String, InfoValue)]) -> Json {
    Json::Array(
        info.iter()
            .map(|(k, v)| {
                let v = match v {
                    InfoValue::Text(t) => json!({ "text": t }),
                    InfoValue::Date(d) => json!({ "date": d.isoformat() }),
                    InfoValue::Int(i) => json!({ "int": i.to_string() }),
                };
                json!([k, v])
            })
            .collect(),
    )
}

#[test]
fn office_rtf_vectors() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/conformance/core/office_rtf.jsonl");
    let text = std::fs::read_to_string(path).expect("run conformance/tools/office_vectors_rtf.py");
    let (mut passed, mut failed, mut crashed) = (0, 0, 0);
    let mut failures = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let v: Json = serde_json::from_str(line).unwrap();
        let input = unhex(v["input"].as_str().unwrap());
        let mut errors: Vec<String> = Vec::new();
        match v["kind"].as_str().unwrap() {
            "rtf" => {
                let name = v["name"].as_str().unwrap();
                if let Some(want) = v.get("objects") {
                    let mut got = Json::Array(RtfObjParser::new(&input).objects.iter().map(obj_record).collect());
                    // After `\bin` with a parameter beyond 64 bits, Python's index is a big
                    // integer; the port saturates it. Only the `end` offset can show this.
                    if let (Json::Array(g), Json::Array(w)) = (&mut got, want) {
                        for (g, w) in g.iter_mut().zip(w) {
                            if w["end"].is_f64() {
                                g["end"] = w["end"].clone();
                            }
                        }
                    }
                    if &got != want {
                        errors.push(format!("{}: objects differ\n want {}\n got  {}", name, want, got));
                    }
                } else {
                    crashed += 1;
                }
                if let Some(want) = v.get("info") {
                    let got = info_record(&RtfInfoParser::new(&input).info);
                    if &got != want {
                        errors.push(format!("{}: info differs\n want {}\n got  {}", name, want, got));
                    }
                } else {
                    // Python crashes here (temp/bugs/office-rtf.md); the port must not.
                    crashed += 1;
                    let _ = RtfInfoParser::new(&input);
                }
            }
            "compress" => {
                let got = hex(&rtfc::compress(&input, v["compressed"].as_bool().unwrap()));
                if got != v["output"].as_str().unwrap() {
                    errors.push(format!("line {}: compress differs", n + 1));
                }
            }
            "decompress" => match (rtfc::decompress(&input), v.get("output")) {
                (Ok(got), Some(want)) if hex(&got) == want.as_str().unwrap() => {}
                (Err(_), None) => {}
                (got, _) => errors.push(format!("line {}: decompress: {:?} vs {}", n + 1, got.map(|g| hex(&g)), v)),
            },
            "crc32" => {
                if rtfc::crc32(&input) as u64 != v["output"].as_u64().unwrap() {
                    errors.push(format!("line {}: crc32 differs", n + 1));
                }
            }
            other => panic!("unknown kind {}", other),
        }
        if errors.is_empty() {
            passed += 1;
        } else {
            failed += 1;
            failures.extend(errors);
        }
    }
    for f in failures.iter().take(20) {
        eprintln!("{}", f);
    }
    eprintln!("office_rtf: {} passed, {} failed, {} Python crashes skipped", passed, failed, crashed);
    assert_eq!(failed, 0);
}
