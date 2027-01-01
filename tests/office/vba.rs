//! Library tests of ole::vba and ole::forms.
#![cfg(any(not(office_only), office_vba))]
//!
//! Compares the port with what `refinery.lib.ole.vba` and `refinery.lib.ole.forms` compute for
//! the vectors in `conformance/core/office_vba.jsonl` (written by
//! `conformance/tools/office_vectors_vba.py`, which documents the format). The Rust side builds
//! the same JSON structure as the generator's `analyze` and compares it as a whole.
//!
//!     RUSTFLAGS="--cfg office_only --cfg office_vba --cfg office_olefile" cargo test --no-default-features \
//!       --features formats-office,formats-archive,compression --target-dir temp/office/vba/target --test office vba
//!
//! `VBA_VERBOSE=1` prints every mismatch instead of the first twenty.

use std::fs;
use std::path::Path;

use rustfinery::ole::forms::{extract_ole_form_variables, FormError, FormValue};
use rustfinery::ole::vba::{
    codepage_to_codec, decompress_stream, is_vba_container, vba_compound_files, vba_form_storages, vba_form_strings,
};
use serde_json::{json, Value};

/// Vectors whose difference is known and not a defect of this module: the names of the CJK
/// codecs, which `rustfinery::ole::text` does not port (the port keeps `cp<number>`), and
/// documents whose text is in such a code page (the port fails with `NotImplemented`).
const KNOWN: &[&str] = &["codepage 932", "codepage 936", "codepage 949", "codepage 950", "codepage 1361", "file cp932.doc"];

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2).map(|k| u8::from_str_radix(&text[2 * k..2 * k + 2], 16).unwrap()).collect()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn value(v: &FormValue) -> Value {
    match v {
        FormValue::None => Value::Null,
        FormValue::Str(s) => json!({ "s": s }),
        FormValue::Bytes(b) => json!({ "b": hex(b) }),
    }
}

fn opt_bytes(v: &Option<Vec<u8>>) -> Value {
    match v {
        None => Value::Null,
        Some(b) => json!({ "b": hex(b) }),
    }
}

fn analyze(data: &[u8]) -> Value {
    let mut reports: Vec<String> = Vec::new();
    let mut report = |location: &str, _error: rustfinery::Error| -> rustfinery::Result<()> {
        reports.push(location.to_string());
        Ok(())
    };
    let container = is_vba_container(data);
    let (files, error) = match vba_compound_files(data, &mut report) {
        Ok(files) => (files, false),
        Err(_) => (Vec::new(), true),
    };
    let mut out_files = Vec::new();
    for file in &files {
        let mut projects = Vec::new();
        for project in &file.projects {
            let (modules, modules_error) = project.modules();
            let mut out_modules = Vec::new();
            for module in &modules {
                let r = &module.record;
                let mut m = json!({
                    "name": module.name,
                    "path": module.path,
                    "location": module.location,
                    "record": [r.name, r.name_unicode, r.stream_name, r.stream_name_unicode, r.text_offset],
                });
                match module.source() {
                    Ok(source) => m["source"] = json!(source),
                    Err(_) => m["source_error"] = json!(true),
                }
                out_modules.push(m);
            }
            projects.push(json!({
                "storage": project.storage,
                "name": project.name(),
                "codec": project.codec(),
                "syskind": project.directory.syskind,
                "is_64bit": project.is_64bit(),
                "module_count": project.directory.module_count,
                "modules": out_modules,
                "modules_error": modules_error.is_some(),
            }));
        }
        let mut forms = Vec::new();
        for form in vba_form_storages(file.ole.as_ref()) {
            let mut f = json!({ "storage": form });
            match extract_ole_form_variables(file.ole.as_ref(), &form) {
                Ok(variables) => {
                    f["variables"] = variables
                        .iter()
                        .map(|v| {
                            json!({
                                "name": v.name.as_ref().map(|n| json!({ "s": n })).unwrap_or(Value::Null),
                                "tag": opt_bytes(&v.tag),
                                "id": v.id,
                                "tabindex": v.tabindex,
                                "cci": v.clsid_cache_index,
                                "value": value(&v.value),
                                "caption": value(&v.caption),
                                "tip": opt_bytes(&v.control_tip_text),
                                "group_name": v.group_name.as_ref().map(value).unwrap_or(json!("absent")),
                            })
                        })
                        .collect();
                }
                Err(FormError::Parsing(_)) => f["form_error"] = json!("parsing"),
                Err(FormError::Other(_)) => f["form_error"] = json!("other"),
            }
            f["strings"] = match vba_form_strings(file.ole.as_ref(), &form) {
                Ok(strings) => strings.iter().map(|s| json!(hex(s))).collect(),
                Err(_) => Value::Null,
            };
            forms.push(f);
        }
        out_files.push(json!({ "part": file.part, "projects": projects, "forms": forms }));
    }
    json!({ "container": container, "files": out_files, "error": error, "reports": reports })
}

#[test]
fn vba_library_vectors() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core/office_vba.jsonl");
    let text = fs::read_to_string(&path).expect("conformance/core/office_vba.jsonl");
    let verbose = std::env::var("VBA_VERBOSE").is_ok();
    let (mut passed, mut failed, mut known) = (0usize, 0usize, 0usize);
    let mut shown = 0usize;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let vector: Value = serde_json::from_str(line).unwrap();
        let kind = vector["kind"].as_str().unwrap();
        let (label, want, got) = match kind {
            "decompress" => {
                let input = unhex(vector["input"].as_str().unwrap());
                let got = match decompress_stream(&input) {
                    Ok(out) => json!({ "output": hex(&out) }),
                    Err(_) => json!({ "error": true }),
                };
                let want = match vector.get("output") {
                    Some(out) => json!({ "output": out }),
                    None => json!({ "error": true }),
                };
                (format!("decompress {}", &vector["input"].as_str().unwrap()[..vector["input"].as_str().unwrap().len().min(40)]), want, got)
            }
            "codepage" => {
                let cp = vector["cp"].as_u64().unwrap() as u32;
                (format!("codepage {}", cp), vector["codec"].clone(), json!(codepage_to_codec(cp)))
            }
            "file" => {
                let input = unhex(vector["input"].as_str().unwrap());
                (format!("file {}", vector["name"].as_str().unwrap()), vector["result"].clone(), analyze(&input))
            }
            other => panic!("unknown vector kind {}", other),
        };
        if want == got {
            passed += 1;
            continue;
        }
        if KNOWN.contains(&label.as_str()) {
            known += 1;
            continue;
        }
        failed += 1;
        if verbose || shown < 20 {
            shown += 1;
            let w = want.to_string();
            let g = got.to_string();
            let start = w.bytes().zip(g.bytes()).position(|(a, b)| a != b).unwrap_or(0).saturating_sub(80);
            eprintln!(
                "MISMATCH {}\n  want ...{}\n  got  ...{}",
                label,
                &w[start.min(w.len())..(start + 400).min(w.len())],
                &g[start.min(g.len())..(start + 400).min(g.len())]
            );
        }
    }
    eprintln!("office_vba: {} passed, {} failed, {} known differences", passed, failed, known);
    assert_eq!(failed, 0, "{} library vectors of office_vba differ", failed);
}
