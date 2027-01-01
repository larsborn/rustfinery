//! Library tests of the xtmsi area (cab).
#![cfg(any(not(office_only), office_msi))]
//!
//! Compares `rustfinery::ole::cab` with what `refinery.lib.cab` computes for the corpus in
//! `conformance/core/office_msi_cab.jsonl` (written by `conformance/tools/office_vectors_msi.py`,
//! which documents the format). Exception classes are not compared, only whether there is an
//! error; the messages of `Cabinet.check` and `CabDisk.check` are compared.
//!
//!     RUSTFLAGS="--cfg office_only --cfg office_msi --cfg office_doc --cfg office_olefile" cargo test \
//!       --no-default-features --features formats-office,formats-archive,compression,formats \
//!       --target-dir temp/office/doc/target --test office msi

use std::fs;
use std::path::Path;
use std::rc::Rc;

use rustfinery::ole::cab::{checksum, Cabinet, CheckError};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const MAX_HEX: usize = 512;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2).map(|k| u8::from_str_radix(&text[2 * k..2 * k + 2], 16).unwrap()).collect()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn blob(data: &[u8]) -> Value {
    if data.len() <= MAX_HEX {
        json!(hex(data))
    } else {
        json!(["sha256", hex(&Sha256::digest(data)), data.len()])
    }
}

/// An error is compared by its presence only: `["error"]`.
fn normalize(value: &Value) -> Value {
    match value {
        Value::Array(items) if items.first() == Some(&json!("error")) => json!(["error"]),
        other => other.clone(),
    }
}

fn analyze(data: &[u8]) -> Value {
    let mut result = json!({"parse": null, "disk": null, "check": null, "process": null, "files": [], "reverse": []});
    let mut cabinet = Cabinet::default();
    if cabinet.append(Rc::new(data.to_vec())).is_err() {
        result["parse"] = json!(["error"]);
        return result;
    }
    let disk = cabinet.disks().next().unwrap();
    let reference = |r: &Option<rustfinery::ole::cab::CabRef>| match r {
        Some(r) => json!([r.name, r.disk]),
        None => Value::Null,
    };
    result["disk"] = json!({
        "signature": hex(&disk.signature),
        "size": disk.size,
        "file_offset": disk.file_offset,
        "version": [disk.version.0, disk.version.1],
        "flags": disk.flags,
        "id": disk.id,
        "index": disk.index,
        "prev": reference(&disk.prev),
        "next": reference(&disk.next),
        "check": match disk.check() {
            Ok(()) => Value::Null,
            Err(e) => json!(["ValueError", e.to_string()]),
        },
    });
    if let Err(e) = cabinet.check() {
        let class = match e {
            CheckError::Missing(_) => "CabVolumeMissing",
            CheckError::Mismatch(_) => "CabSequenceMismatch",
        };
        result["check"] = json!([class, e.message()]);
    }
    let sets = match cabinet.process() {
        Ok(sets) if sets.len() == 1 => sets,
        _ => {
            result["process"] = json!(["error"]);
            return result;
        }
    };
    let read = |r: rustfinery::error::Result<Vec<u8>>| match r {
        Ok(data) => blob(&data),
        Err(_) => json!(["error"]),
    };
    let mut files = Vec::new();
    for entry in &sets[0].1 {
        let mut extract = entry.extractor();
        files.push(json!({
            "name": entry.name,
            "repr": entry.repr(),
            "timestamp": entry.timestamp.map(|t| t.isoformat()),
            "offset": entry.offset,
            "size": entry.size,
            "data": read(extract()),
        }));
    }
    result["files"] = Value::Array(files);
    let mut fresh = Cabinet::default();
    fresh.append(Rc::new(data.to_vec())).unwrap();
    let sets = fresh.process().unwrap();
    let mut extractors: Vec<_> = sets[0].1.iter().map(|e| e.extractor()).collect();
    let mut reverse: Vec<Value> = extractors.iter_mut().rev().map(|x| read(x())).collect();
    reverse.reverse();
    result["reverse"] = Value::Array(reverse);
    result
}

fn normalize_result(mut result: Value) -> Value {
    for key in ["parse", "process"] {
        if !result[key].is_null() {
            result[key] = json!(["error"]);
        }
    }
    if let Some(files) = result["files"].as_array_mut() {
        for file in files {
            file["data"] = normalize(&file["data"]);
        }
    }
    if let Some(items) = result["reverse"].as_array_mut() {
        for item in items.iter_mut() {
            *item = normalize(item);
        }
    }
    result
}

#[test]
fn cab_vectors() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core/office_msi_cab.jsonl");
    let text = fs::read_to_string(&path).expect("run conformance/tools/office_vectors_msi.py");
    let (mut passed, mut failed) = (0, 0);
    for line in text.lines() {
        let vector: Value = serde_json::from_str(line).unwrap();
        match vector["kind"].as_str().unwrap() {
            "checksum" => {
                let data = unhex(vector["data"].as_str().unwrap());
                let seed = vector["seed"].as_u64().unwrap() as u32;
                let want = vector["value"].as_u64().unwrap() as u32;
                let got = checksum(&data, seed);
                if got == want {
                    passed += 1;
                } else {
                    failed += 1;
                    eprintln!("checksum of {} bytes: want {:08X}, got {:08X}", data.len(), want, got);
                }
            }
            _ => {
                let name = vector["name"].as_str().unwrap();
                let data = unhex(vector["input"].as_str().unwrap());
                let want = normalize_result(vector["result"].clone());
                let got = normalize_result(analyze(&data));
                if want == got {
                    passed += 1;
                } else {
                    failed += 1;
                    eprintln!("cab {}:\n  want {}\n  got  {}", name, want, got);
                }
            }
        }
    }
    eprintln!("office msi (cab): {} passed, {} failed", passed, failed);
    assert_eq!(failed, 0);
}
