//! Differential tests of the file type identification against `refinery.lib.id`,
//! `refinery.lib.mime` and `refinery.lib.magic`.
//!
//! The vectors in `conformance/core/id.jsonl` are produced by `conformance/tools/id_vectors.py`,
//! which documents their format. Every expected result in them was computed by the reference.
//!
//!     cargo test --no-default-features --test id --target-dir target/id -- --nocapture
//!
//! Set `ID_VECTORS` to another vector file to run that one, and `ID_VERBOSE=1` to see every
//! mismatch instead of the first few per function.
//!
//! `magicparse` and `FileMagicInfo` of the reference ask the magic database of `pure_magic_rs`,
//! which is not reproduced; their vectors are compared and counted, but a difference in them
//! does not fail the test. `FileMagicInfo_fallback` is `FileMagicInfo` of the reference with a
//! database that has no answer, and has to agree exactly.

use std::collections::BTreeMap;
use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;

use rustfinery::error::Error;
use rustfinery::id::{self, FileMagicInfo, Fmt, TextEncoding};
use serde_json::{json, Value};

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2).map(|k| u8::from_str_radix(&text[2 * k..2 * k + 2], 16).unwrap()).collect()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn show(data: &[u8]) -> String {
    let mut out = String::new();
    for b in data.iter().take(48) {
        match b {
            b'\n' => out.push_str("\\n"),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7E => out.push(*b as char),
            _ => out.push_str(&format!("\\x{:02x}", b)),
        }
    }
    if data.len() > 48 {
        out.push_str(&format!("... ({} bytes)", data.len()));
    }
    out
}

fn fmt(value: Option<Fmt>) -> Value {
    value.map_or(Value::Null, |f| json!(f.name()))
}

fn try_fmt(value: Result<Option<Fmt>, Error>) -> Value {
    match value {
        Ok(value) => fmt(value),
        Err(error) => json!({"error": error.python_name()}),
    }
}

fn try_bool(value: Result<bool, Error>) -> Value {
    match value {
        Ok(value) => json!(value),
        Err(error) => json!({"error": error.python_name()}),
    }
}

fn encoding(value: Option<TextEncoding>) -> Value {
    value.map_or(Value::Null, |e| json!([e.codec, e.bom, e.lsb, e.step]))
}

fn view(value: Option<Vec<u8>>) -> Value {
    value.map_or(Value::Null, |v| {
        json!([v.len(), hex(&v[..v.len().min(24)]), hex(&v[v.len().saturating_sub(8)..])])
    })
}

fn info(value: Result<FileMagicInfo, Error>) -> Value {
    match value {
        Ok(i) => json!([i.mime, i.extension, i.description, i.blob]),
        Err(error) => json!({"error": error.python_name()}),
    }
}

/// The result of the function of the reference with the given name, as the vectors encode it,
/// and the result of the variant that does not fail where the reference raises.
fn compute(name: &str, d: &[u8]) -> (Value, Option<Value>) {
    match name {
        "get_pe_type" => (try_fmt(id::try_get_pe_type(d)), Some(fmt(id::get_pe_type(d)))),
        "get_elf_type" => (fmt(id::get_elf_type(d)), None),
        "get_macho_type" => (fmt(id::get_macho_type(d)), None),
        "get_executable_type" => (try_fmt(id::try_get_executable_type(d)), Some(fmt(id::get_executable_type(d)))),
        "is_likely_pe" => (try_bool(id::try_is_likely_pe(d)), Some(json!(id::is_likely_pe(d)))),
        "is_likely_pe_dotnet" => (try_bool(id::try_is_likely_pe_dotnet(d)), Some(json!(id::is_likely_pe_dotnet(d)))),
        "get_reg_export_type" => (fmt(id::get_reg_export_type(d)), None),
        "guess_text_encoding" => (encoding(id::guess_text_encoding(d)), None),
        "guess_text_encoding_small" => (encoding(id::guess_text_encoding_with(d, 0x100, 4, 0.9).unwrap()), None),
        "guess_text_encoding_tiny" => (encoding(id::guess_text_encoding_with(d, 7, 0, 0.5).unwrap()), None),
        "xml_or_html" => (fmt(id::xml_or_html(d)), None),
        "ascii_view" => (view(id::ascii_view(d)), None),
        "is_likely_eml" => (json!(id::is_likely_eml(d)), None),
        "is_likely_eml_checked" => (json!(id::is_likely_eml_with(d, 0x200, true)), None),
        "is_likely_vbe" => (json!(id::is_likely_vbe(d)), None),
        "is_likely_json" => (json!(id::is_likely_json(d)), None),
        "get_microsoft_format" => (fmt(id::get_microsoft_format(d)), None),
        "get_office_xml_type" => (fmt(id::get_office_xml_type(d)), None),
        "get_compression_type" => (fmt(id::get_compression_type(d)), None),
        "get_compression_type_params" => (fmt(id::get_compression_type_with(d, 0.9, 0x100)), None),
        "get_image_format" => (try_fmt(id::try_get_image_format(d)), Some(fmt(id::get_image_format(d)))),
        "get_media_format" => (fmt(id::get_media_format(d)), None),
        "get_serialization_format" => {
            (try_fmt(id::try_get_serialization_format(d)), Some(fmt(id::get_serialization_format(d))))
        }
        "get_quarantine_format" => (fmt(id::get_quarantine_format(d)), None),
        "get_misc_binary_formats" => (fmt(id::get_misc_binary_formats(d)), None),
        "get_text_format" => (fmt(id::get_text_format(d)), None),
        "get_structured_data_type" => {
            (try_fmt(id::try_get_structured_data_type(d)), Some(fmt(id::get_structured_data_type(d))))
        }
        "is_likely_xml" => (try_bool(id::try_is_likely_xml(d)), Some(json!(id::is_likely_xml(d)))),
        "is_likely_htm" => (try_bool(id::try_is_likely_htm(d)), Some(json!(id::is_likely_htm(d)))),
        "is_likely_msi" => (json!(id::is_likely_msi(d)), None),
        "is_likely_email" => (json!(id::is_likely_email(d)), None),
        "is_likely_doc" => (json!(id::is_likely_doc(d)), None),
        "is_likely_plist" => (try_bool(id::try_is_likely_plist(d)), Some(json!(id::is_likely_plist(d)))),
        "magicparse" => {
            let m = id::magicparse(d);
            (json!([m.mime, m.description]), None)
        }
        "FileMagicInfo" => (info(FileMagicInfo::try_with(d, "bin", true)), Some(info(Ok(FileMagicInfo::new(d))))),
        "FileMagicInfo_fallback" => (
            info(FileMagicInfo::try_with_database(d, "bin", true, &id::magicparse_fallback)),
            Some(info(Ok(FileMagicInfo::with_database(d, "bin", true, &id::magicparse_fallback)))),
        ),
        "FileMagicInfo_fallback_nodecompress" => (
            info(FileMagicInfo::try_with_database(d, "dat", false, &id::magicparse_fallback)),
            Some(info(Ok(FileMagicInfo::with_database(d, "dat", false, &id::magicparse_fallback)))),
        ),
        other => panic!("the vectors have a function that the test does not know: {other}"),
    }
}

/// The functions whose results come from the magic database of the reference.
const DATABASE: [&str; 2] = ["magicparse", "FileMagicInfo"];

#[derive(Default)]
struct Tally {
    total: usize,
    mismatches: Vec<String>,
    /// Vectors for which the reference raised an exception.
    raised: usize,
    /// Of those, the ones for which the lenient variant agrees with the result that the
    /// reference would have without the failing check; not known, so only counted.
    lenient: usize,
    panics: usize,
}

fn vectors() -> PathBuf {
    match std::env::var("ID_VECTORS") {
        Ok(path) => PathBuf::from(path),
        Err(_) => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("conformance").join("core").join("id.jsonl"),
    }
}

#[test]
fn identification_matches_reference() {
    let path = vectors();
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {}", path.display(), e));
    let verbose = std::env::var("ID_VERBOSE").is_ok();
    let mut names: Vec<String> = Vec::new();
    let mut results: BTreeMap<u64, Vec<Value>> = BTreeMap::new();
    let mut tally: BTreeMap<String, Tally> = BTreeMap::new();
    let mut buffers = 0usize;
    // per field of FileMagicInfo: how often the port agrees with the magic database
    let mut database = [0usize; 4];
    let mut database_total = 0usize;
    let mut database_differences: BTreeMap<String, usize> = BTreeMap::new();

    let mut check = |tally: &mut BTreeMap<String, Tally>, name: &str, what: String, expect: &Value, got: Value| {
        let entry = tally.entry(name.to_string()).or_default();
        entry.total += 1;
        if *expect != got {
            entry.mismatches.push(format!("{what}\n      expected {expect}\n      got      {got}"));
        }
    };

    for line in text.lines() {
        let record: Value = serde_json::from_str(line).unwrap();
        match record["kind"].as_str().unwrap() {
            "functions" => {
                names = record["names"].as_array().unwrap().iter().map(|n| n.as_str().unwrap().to_string()).collect();
            }
            "results" => {
                results.insert(record["id"].as_u64().unwrap(), record["r"].as_array().unwrap().clone());
            }
            "formats" => {
                let formats = record["formats"].as_array().unwrap();
                let name = "Fmt";
                check(&mut tally, name, "number of formats".into(), &json!(formats.len()), json!(id::FORMATS.len()));
                for (index, expect) in formats.iter().enumerate() {
                    let Some(f) = id::FORMATS.get(index).copied() else { continue };
                    let got = json!({
                        "name": f.name(),
                        "category": f.category() as u8,
                        "category_name": f.category().name(),
                        "extension": f.extension(),
                        "mnemonic": f.mnemonic(),
                        "details": f.details(),
                        "mime": f.mime(),
                        "str": f.to_string(),
                    });
                    check(&mut tally, name, format!("format {index}"), expect, got);
                    let le: String = id::FORMATS.iter().map(|g| if f.le(*g) { '1' } else { '0' }).collect();
                    check(&mut tally, "Fmt.__le__", format!("{} <= ...", f.name()), &record["le"][index], json!(le));
                    let ge: String = id::FORMATS.iter().map(|g| if g.ge(f) { '1' } else { '0' }).collect();
                    check(&mut tally, "Fmt.__ge__", format!("... >= {}", f.name()), &record["le"][index], json!(ge));
                    let eq: String = id::FORMATS.iter().map(|g| if f == *g { '1' } else { '0' }).collect();
                    check(&mut tally, "Fmt.__eq__", format!("{} == ...", f.name()), &record["eq"][index], json!(eq));
                    check(&mut tally, "Fmt", format!("from_name {}", f.name()), &json!(true), json!(Fmt::from_name(f.name()) == Some(f)));
                }
                for (mnemonic, member) in record["details"].as_object().unwrap() {
                    let got = Fmt::from_mnemonic(mnemonic).map_or(Value::Null, |f| json!(f.name()));
                    check(&mut tally, "FormatDetails", mnemonic.clone(), member, got);
                }
            }
            "maps" => {
                let expect = record["MimeByExtension"].as_object().unwrap();
                check(&mut tally, "MimeByExtension", "size".into(), &json!(expect.len()), json!(id::MIME_BY_EXTENSION.len()));
                for (extension, mime) in expect {
                    let got = id::mime_by_extension(extension).map_or(Value::Null, |m| json!(m));
                    check(&mut tally, "MimeByExtension", extension.clone(), mime, got);
                }
                let expect = record["FileTypeMap"].as_object().unwrap();
                check(&mut tally, "FileTypeMap", "size".into(), &json!(expect.len()), json!(id::FILE_TYPE_MAP.len()));
                for (mime, extension) in expect {
                    check(&mut tally, "FileTypeMap", mime.clone(), extension, json!(id::file_extension(mime, "?")));
                }
                check(&mut tally, "ENCODINGS", "list".into(), &record["ENCODINGS"], json!(id::ENCODINGS));
                for case in record["file_extension"].as_array().unwrap() {
                    let (mime, default) = (case[0].as_str().unwrap(), case[1].as_str().unwrap());
                    check(&mut tally, "file_extension", format!("{mime} {default}"), &case[2], json!(id::file_extension(mime, default)));
                }
            }
            "offset" => {
                let hay = unhex(record["hay"].as_str().unwrap());
                let needle = unhex(record["needle"].as_str().unwrap());
                let start = record["start"].as_u64().unwrap() as usize;
                let end = record["end"].as_u64().map(|e| e as usize);
                let back = record["back"].as_bool().unwrap();
                let got = id::buffer_offset(&hay, &needle, start, end, back).map_or(-1, |k| k as i64);
                let what = format!("needle {} in {} [{}:{:?}] back={}", show(&needle), show(&hay), start, end, back);
                check(&mut tally, "buffer_offset", what.clone(), &record["expect"], json!(got));
                check(&mut tally, "buffer_contains", what, &record["contains"], json!(id::buffer_contains(&hay, &needle)));
            }
            "slice_offset" => {
                let part = |v: &Value| (v[0].as_i64(), v[1].as_i64(), v[2].as_i64());
                let (h, n) = (part(&record["h"]), part(&record["n"]));
                check(&mut tally, "slice_offset", format!("{h:?} {n:?}"), &record["expect"], json!(id::slice_offset(h, n)));
            }
            "pyc" => {
                let magics = unhex(record["magics"].as_str().unwrap());
                let mut found = Vec::new();
                for a in 0..=255u8 {
                    for b in 0..=255u8 {
                        for tail in [[0x0D, 0x0A], [0x99, 0x00]] {
                            let magic = [a, b, tail[0], tail[1]];
                            if id::is_pyc_magic(&magic) {
                                found.extend_from_slice(&magic);
                            }
                        }
                    }
                }
                check(&mut tally, "PycMagicPattern", "all magic numbers".into(), &json!(hex(&magics)), json!(hex(&found)));
                for case in record["negative"].as_array().unwrap() {
                    let value = unhex(case[0].as_str().unwrap());
                    check(&mut tally, "PycMagicPattern", show(&value), &case[1], json!(id::is_pyc_magic(&value)));
                }
            }
            "buf" => {
                buffers += 1;
                let data = unhex(record["data"].as_str().unwrap());
                let src = record["src"].as_str().unwrap();
                let expected = &results[&record["r"].as_u64().unwrap()];
                for (name, expect) in names.iter().zip(expected) {
                    let outcome = catch_unwind(AssertUnwindSafe(|| compute(name, &data)));
                    let what = format!("{} | {}", show(&data), src);
                    let entry = tally.entry(name.clone()).or_default();
                    let Ok((strict, lenient)) = outcome else {
                        entry.total += 1;
                        entry.panics += 1;
                        entry.mismatches.push(format!("{what}\n      PANIC"));
                        continue;
                    };
                    if !cfg!(feature = "magic") && DATABASE.contains(&name.as_str()) {
                        // not reproducible; counted below
                        if name == "FileMagicInfo" {
                            if let (Some(e), Some(g)) = (expect.as_array(), strict.as_array()) {
                                database_total += 1;
                                for k in 0..4 {
                                    if e[k] == g[k] {
                                        database[k] += 1;
                                    }
                                }
                                if e[1] != g[1] {
                                    *database_differences.entry(format!("ext {} -> {}", e[1], g[1])).or_default() += 1;
                                }
                                if e[0] != g[0] {
                                    *database_differences.entry(format!("mime {} -> {}", e[0], g[0])).or_default() += 1;
                                }
                            }
                        }
                        continue;
                    }
                    entry.total += 1;
                    if expect.get("error").is_some() {
                        entry.raised += 1;
                        if lenient.is_some() {
                            entry.lenient += 1;
                        }
                    }
                    if *expect != strict {
                        entry.mismatches.push(format!("{what}\n      expected {expect}\n      got      {strict}"));
                    } else if let Some(lenient) = lenient {
                        // where the reference does not raise, the lenient variant is the same
                        if expect.get("error").is_none() && lenient != strict {
                            entry.mismatches.push(format!("{what}\n      expected {expect}\n      lenient  {lenient}"));
                        }
                    }
                    if name == if cfg!(feature = "magic") { "FileMagicInfo" } else { "FileMagicInfo_fallback" } {
                        // the meta variables that are derived from the same information
                        if let Some(e) = expect.as_array() {
                            let derived: Vec<Value> = ["mime", "ext", "magic"]
                                .iter()
                                .map(|key| match rustfinery::meta::derive(key, &data) {
                                    Some(rustfinery::Value::Str(s)) => json!(s),
                                    other => json!(format!("{other:?}")),
                                })
                                .collect();
                            let entry = tally.entry("meta::derive(mime, ext, magic)".into()).or_default();
                            entry.total += 1;
                            if derived[..] != e[..3] {
                                entry.mismatches.push(format!("{what}\n      expected {expect}\n      got      {derived:?}"));
                            }
                        }
                    }
                }
            }
            other => panic!("unknown kind of vector: {other}"),
        }
    }

    let mut failed = 0usize;
    let mut total = 0usize;
    println!();
    println!("{:<40} {:>8} {:>10} {:>8}", "function", "vectors", "mismatches", "raised");
    for (name, entry) in &tally {
        total += entry.total;
        failed += entry.mismatches.len();
        println!("{:<40} {:>8} {:>10} {:>8}", name, entry.total, entry.mismatches.len(), entry.raised);
    }
    for (name, entry) in &tally {
        if entry.mismatches.is_empty() {
            continue;
        }
        println!("\n{}: {} mismatches of {}", name, entry.mismatches.len(), entry.total);
        let limit = if verbose { usize::MAX } else { 6 };
        for mismatch in entry.mismatches.iter().take(limit) {
            println!("    {mismatch}");
        }
        if entry.mismatches.len() > limit {
            println!("    ... and {} more", entry.mismatches.len() - limit);
        }
    }
    println!();
    println!(
        "magic database (not reproduced): of {} buffers, the port agrees with FileMagicInfo of the reference in \
         mime {} ({:.1}%), extension {} ({:.1}%), description {} ({:.1}%), blob {} ({:.1}%)",
        database_total,
        database[0],
        100.0 * database[0] as f64 / database_total.max(1) as f64,
        database[1],
        100.0 * database[1] as f64 / database_total.max(1) as f64,
        database[2],
        100.0 * database[2] as f64 / database_total.max(1) as f64,
        database[3],
        100.0 * database[3] as f64 / database_total.max(1) as f64,
    );
    if verbose || std::env::var("ID_DATABASE").is_ok() {
        let mut differences: Vec<_> = database_differences.iter().collect();
        differences.sort_by(|a, b| b.1.cmp(a.1));
        for (difference, count) in differences.iter().take(80) {
            println!("    {count:>6}  {difference}");
        }
    }
    let panics: usize = tally.values().map(|t| t.panics).sum();
    println!(
        "id: {} buffers, {} comparisons, {} mismatches, {} panics",
        buffers, total, failed, panics
    );
    assert!(buffers > 0, "no vectors in {}", path.display());
    assert_eq!(failed, 0, "the identification differs from the reference");
}

/// Large buffers: the checks that run regular expressions over the whole input must neither
/// exhaust the stack nor take long. Nothing is compared here but the time.
#[test]
fn large_buffers_are_handled() {
    let path = vectors();
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {}", path.display(), e));
    let mut picked: BTreeMap<&str, Vec<u8>> = BTreeMap::new();
    for line in text.lines() {
        let record: Value = serde_json::from_str(line).unwrap();
        if record["kind"] != "buf" {
            continue;
        }
        let data = unhex(record["data"].as_str().unwrap());
        if data.len() < 0x400 {
            continue;
        }
        let kind = match id::get_structured_data_type(&data) {
            Some(Fmt::JSON) => "json",
            Some(Fmt::XML) => "xml",
            Some(Fmt::UTF08) => "text",
            Some(Fmt::UTF16) => "utf16",
            Some(Fmt::CFF) => "ole",
            None => "blob",
            _ => continue,
        };
        picked.entry(kind).or_insert(data);
    }
    for (kind, data) in &picked {
        // the buffer, repeated to sixteen megabytes
        let mut large = Vec::with_capacity(16 << 20);
        while large.len() < 16 << 20 {
            large.extend_from_slice(data);
        }
        let start = std::time::Instant::now();
        let format = id::get_structured_data_type(&large);
        let json = id::is_likely_json(&large);
        let info = FileMagicInfo::new(&large);
        let elapsed = start.elapsed();
        println!(
            "large {kind}: {} bytes, {:?}, json {}, ext {}, {:.2}s",
            large.len(),
            format.map(|f| f.name()),
            json,
            info.extension,
            elapsed.as_secs_f64()
        );
        assert!(elapsed.as_secs() < 60, "the identification of a large buffer takes too long");
    }
}
