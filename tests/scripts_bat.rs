//! A differential test of the batch units against the vectors that were asked from the Python
//! reference implementation. It is stricter than the general conformance test in two ways:
//!
//! - When the reference fails, this implementation has to fail with the same message.
//! - The vectors of `batev` contain the random name of the emulated host, so the general test
//!   cannot compare them. Here the name that the reference chose is replaced by the name that
//!   this implementation chose before the outputs are compared.
//!
//! Environment variables:
//! - `RF_VERBOSE`: print every difference instead of the first few.
//! - `RF_BAT_VECTORS`: a further file of vectors to compare, for example one that
//!   `temp/bat/fuzz.py` or `temp/bat/fuzz2.py` asked the reference for.
//! - `RF_BAT_UNORDERED`: ignore the order of the outputs of `batfs`. The reference emits the
//!   files that a script leaves behind in an order that differs from run to run; the vectors
//!   in `conformance/vectors/extra` avoid such scripts, random ones do not.
#![cfg(feature = "scripting-bat")]

use std::fs;
use std::path::Path;

use rustfinery::chunk::Chunk;
use rustfinery::unit::Instance;
use rustfinery::value::Value;
use serde_json::Value as Json;

fn decode(text: &str) -> Vec<u8> {
    if let Some(rest) = text.strip_prefix("t:") {
        return rest.as_bytes().to_vec();
    }
    let digits = text.strip_prefix("h:").expect("data is prefixed with t: or h:");
    (0..digits.len()).step_by(2).map(|k| u8::from_str_radix(&digits[k..k + 2], 16).unwrap()).collect()
}

fn label(value: Option<&Value>) -> Option<Vec<u8>> {
    match value? {
        Value::Bytes(b) => Some(b.clone()),
        Value::Str(s) => Some(s.as_bytes().to_vec()),
        _ => None,
    }
}

fn replace(data: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    if old.is_empty() {
        return data.to_vec();
    }
    let mut out = Vec::with_capacity(data.len());
    let mut k = 0;
    while k < data.len() {
        if data[k..].starts_with(old) {
            out.extend_from_slice(new);
            k += old.len();
        } else {
            out.push(data[k]);
            k += 1;
        }
    }
    out
}

fn check(vector: &Json, key: &'static str) -> Result<(), String> {
    let name = vector["unit"].as_str().unwrap();
    let argv: Vec<String> = vector["argv"].as_array().unwrap().iter().map(|a| a.as_str().unwrap().to_string()).collect();
    let expects_error = vector.get("error").is_some();
    let mut instance = match Instance::assemble(name, &argv) {
        Ok(instance) => instance,
        Err(_) if expects_error => return Ok(()),
        Err(e) => return Err(format!("the unit could not be assembled: {}", e)),
    };
    let mut chunk = Chunk::new(decode(vector["input"].as_str().unwrap()));
    let acted = instance.act_on(&mut chunk);
    let message = vector["message"].as_str().unwrap_or("");
    match (&acted.error, expects_error) {
        (Some(e), false) => return Err(format!("unexpected error: {}", e)),
        (None, true) => return Err(format!("expected the error {}: {}", vector["error"], message)),
        // the command line of the unit was refused, which is not what is tested here
        (Some(_), true) if vector["error"].as_str().is_some_and(|e| e.starts_with("Parser")) => {}
        (Some(e), true) => {
            let mine: String = e.to_string().chars().take(300).collect();
            if mine != message {
                return Err(format!("the error differs:\n      want {}: {}\n      got  {}", vector["error"], message, mine));
            }
        }
        (None, false) => {}
    }
    let expected = vector["outputs"].as_array().unwrap();
    let want: Vec<(Vec<u8>, Option<Vec<u8>>)> = expected
        .iter()
        .map(|o| {
            let meta = o["meta"].get(key).and_then(|m| m.get("b").or_else(|| m.get("s"))).and_then(Json::as_str);
            let meta = meta.map(|m| if o["meta"][key].get("b").is_some() { decode(m) } else { m.as_bytes().to_vec() });
            (decode(o["data"].as_str().unwrap()), meta)
        })
        .collect();
    let got: Vec<(Vec<u8>, Option<Vec<u8>>)> =
        acted.outputs.iter().map(|c| (c.data.clone(), label(c.meta.stored(key)))).collect();
    // the random name of the emulated host
    let host = |list: &[(Vec<u8>, Option<Vec<u8>>)]| {
        list.iter().find(|(_, m)| m.as_deref() == Some(b"COMPUTERNAME")).map(|(d, _)| d.clone()).unwrap_or_default()
    };
    let (theirs, mine) = (host(&want), host(&got));
    if got.len() != want.len() {
        return Err(format!("expected {} outputs, got {}", want.len(), got.len()));
    }
    // The reference emits the files that a script leaves behind in an order that differs from
    // run to run. For vectors that were not selected to avoid this, the order can be ignored.
    if name == "batfs" && std::env::var("RF_BAT_UNORDERED").is_ok() {
        let (mut a, mut b) = (got.clone(), want.clone());
        a.sort();
        b.sort();
        if a == b {
            return Ok(());
        }
    }
    for (k, (g, w)) in got.iter().zip(&want).enumerate() {
        let data = if name == "batev" { replace(&w.0, &theirs, &mine) } else { w.0.clone() };
        if g.0 != data {
            return Err(format!(
                "output {} differs:\n      want {:?}\n      got  {:?}",
                k,
                String::from_utf8_lossy(&data),
                String::from_utf8_lossy(&g.0)
            ));
        }
        if g.1 != w.1 {
            return Err(format!(
                "output {} is labelled {:?}, expected {:?}",
                k,
                g.1.as_deref().map(String::from_utf8_lossy),
                w.1.as_deref().map(String::from_utf8_lossy)
            ));
        }
    }
    Ok(())
}

#[test]
fn batch_units_agree_with_the_reference() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance").join("vectors");
    let verbose = std::env::var("RF_VERBOSE").is_ok();
    let mut failures = 0;
    let mut passed = 0;
    for (unit, key) in [("bat", ""), ("batfs", "path"), ("batev", "name"), ("cmdarg", "")] {
        for folder in ["extra", "act"] {
            let path = root.join(folder).join(format!("{}.jsonl", unit));
            let Ok(text) = fs::read_to_string(&path) else { continue };
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                let vector: Json = serde_json::from_str(line).unwrap();
                // these four recorded vectors show the random name of a script without a name
                let id = vector["id"].as_str().unwrap_or("");
                if folder == "act" && (id == "b007ded37b35" || id == "ded96da0b874") {
                    continue;
                }
                match check(&vector, key) {
                    Ok(()) => passed += 1,
                    Err(reason) => {
                        failures += 1;
                        if verbose || failures <= 12 {
                            let input: String = vector["input"].as_str().unwrap_or("").chars().take(400).collect();
                            println!("  - {} `{} {}` on {:?}\n      {}", id, unit, vector["argv"], input, reason);
                        }
                    }
                }
            }
        }
    }
    // further vectors of the same form, for example from temp/bat/fuzz.py
    if let Ok(path) = std::env::var("RF_BAT_VECTORS") {
        let text = fs::read_to_string(&path).expect("the file of vectors can be read");
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let vector: Json = serde_json::from_str(line).unwrap();
            let key = match vector["unit"].as_str() {
                Some("batfs") => "path",
                Some("batev") => "name",
                _ => "",
            };
            match check(&vector, key) {
                Ok(()) => passed += 1,
                Err(reason) => {
                    failures += 1;
                    if verbose || failures <= 12 {
                        println!("  - `{} {}` on {}
      {}", vector["unit"], vector["argv"], vector["input"], reason);
                    }
                }
            }
        }
    }
    println!("batch units: {} vectors agree with the reference, {} differ", passed, failures);
    assert_eq!(failures, 0, "{} vectors differ from the reference", failures);
}
