//! The act vectors of the image units (`imgdb`, `imgto`, `imgtp`, `stego`, `qr`), run without
//! the full conformance harness: output data, the meta variables of `qr`, and error or not.
//! `RF_IMAGE_UNIT=<unit>` restricts the run to one unit.

use super::common::{root, unhex};
use rustfinery::chunk::Chunk;
use rustfinery::unit::Instance;
use rustfinery::value::Value;

fn decode(text: &str) -> Vec<u8> {
    match text.strip_prefix("t:") {
        Some(t) => t.as_bytes().to_vec(),
        None => unhex(text.strip_prefix("h:").unwrap()),
    }
}

fn check(vector: &serde_json::Value) -> Result<bool, String> {
    let name = vector["unit"].as_str().unwrap();
    let argv: Vec<String> = vector["argv"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
    let expects_error = vector.get("error").is_some();
    let mut instance = match Instance::assemble(name, &argv) {
        Ok(i) => i,
        Err(rustfinery::Error::NotImplemented(_)) => return Ok(false),
        Err(_) if expects_error => return Ok(true),
        Err(e) => return Err(format!("assemble: {:?}", e)),
    };
    let mut chunk = Chunk::new(decode(vector["input"].as_str().unwrap()));
    let acted = instance.act_on(&mut chunk);
    if let Some(rustfinery::Error::NotImplemented(_)) = &acted.error {
        return Ok(false);
    }
    match (&acted.error, expects_error) {
        (Some(e), false) => return Err(format!("unexpected error {:?}", e)),
        (None, true) => return Err(format!("expected error {}", vector["error"])),
        (Some(_), true) => return Ok(true),
        _ => {}
    }
    let expected = vector["outputs"].as_array().unwrap();
    if expected.len() != acted.outputs.len() {
        return Err(format!("expected {} outputs, got {}", expected.len(), acted.outputs.len()));
    }
    for (k, (got, want)) in acted.outputs.iter().zip(expected).enumerate() {
        if got.data != decode(want["data"].as_str().unwrap()) {
            return Err(format!("output {} differs", k));
        }
        if let Some(meta) = want["meta"].as_object() {
            for (key, value) in meta {
                let want_int = value.get("i").and_then(|v| v.as_str()).and_then(|v| v.parse::<i64>().ok());
                match (got.meta.stored(key), want_int) {
                    (Some(Value::Int(i)), Some(w)) if *i == w.into() => {}
                    (_, None) => {}
                    (other, _) => return Err(format!("output {} meta {} = {:?}, expected {}", k, key, other, value)),
                }
            }
        }
    }
    Ok(true)
}

#[test]
fn image_unit_vectors() {
    let only = std::env::var("RF_IMAGE_UNIT").unwrap_or_default();
    let files = [
        "extra/imgdb.jsonl",
        "extra/stego.jsonl",
        "extra/imgto.jsonl",
        "extra/imgto-2.jsonl",
        "extra/imgtp.jsonl",
        "extra/qr.jsonl",
        "act/qr.jsonl",
    ];
    let (mut pass, mut fail, mut pending) = (0, 0, 0);
    for f in files {
        let path = root().join("conformance").join("vectors").join(f);
        let Ok(text) = std::fs::read_to_string(&path) else { continue };
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            if !only.is_empty() && v["unit"].as_str() != Some(only.as_str()) {
                continue;
            }
            match std::panic::catch_unwind(|| check(&v)) {
                Ok(Ok(true)) => pass += 1,
                Ok(Ok(false)) => pending += 1,
                Ok(Err(m)) => {
                    fail += 1;
                    if fail <= 20 {
                        eprintln!("FAIL {} {}: {}", v["id"], v["unit"], m);
                    }
                }
                Err(_) => {
                    fail += 1;
                    eprintln!("PANIC {}", v["id"]);
                }
            }
        }
    }
    eprintln!("image units: {} passed, {} failed, {} pending", pass, fail, pending);
    assert_eq!(fail, 0);
}
