//! Library tests of ole::crypto.
#![cfg(any(not(office_only), office_crypt))]
//!
//! Compares the port with what `refinery.lib.ole.crypto` computes, as dumped into
//! `conformance/core/office_crypt*.jsonl` by `conformance/tools/office_vectors_crypt.py`
//! (which documents the rows). Errors are compared by the name of the Python exception class;
//! the messages of the module's own exceptions (`DecryptionError`, `InvalidKeyError`,
//! `FileFormatError`) are compared as well.
//!
//!     RUSTFLAGS="--cfg office_only --cfg office_crypt --cfg office_olefile" cargo test \
//!       --no-default-features --features formats-office --target-dir temp/office/crypt/target \
//!       --test office crypt
//!
//! `CRYPT_VERBOSE=1` prints every mismatch instead of the first twenty.

use std::fs;
use std::path::Path;

use rustfinery::ole::crypto::primitives::{self, HashAlgorithm};
use rustfinery::ole::crypto::{is_zipfile, CryptoError, EncryptionInfo, OfficeFile};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2).map(|k| u8::from_str_radix(&text[2 * k..2 * k + 2], 16).unwrap()).collect()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn load(name: &str) -> Vec<Value> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core").join(name);
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {}", path.display(), e));
    text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
}

/// An error as the generator writes it; only the class and, for the module's own exceptions,
/// the message are compared.
fn err(e: &CryptoError) -> Value {
    json!({"error": e.kind, "message": e.message})
}

fn normalize(v: &Value) -> Value {
    match v {
        Value::Object(map) if map.contains_key("error") => {
            let kind = map["error"].as_str().unwrap_or("").to_string();
            let own = matches!(kind.as_str(), "DecryptionError" | "InvalidKeyError" | "FileFormatError");
            if own {
                json!({"error": kind, "message": map.get("message").cloned().unwrap_or(Value::Null)})
            } else {
                json!({"error": kind})
            }
        }
        Value::Object(map) => Value::Object(map.iter().map(|(k, v)| (k.clone(), normalize(v))).collect()),
        Value::Array(items) => Value::Array(items.iter().map(normalize).collect()),
        // Python integers that do not fit are floats after JSON parsing; the port saturates.
        Value::Number(n) if n.is_f64() => json!("big"),
        other => other.clone(),
    }
}

fn int(v: i128) -> Value {
    if v >= i64::MIN as i128 && v <= u64::MAX as i128 {
        if v < 0 {
            json!(v as i64)
        } else {
            json!(v as u64)
        }
    } else {
        json!("big")
    }
}

struct Report {
    total: usize,
    failures: Vec<String>,
}

impl Report {
    fn check(&mut self, what: &str, expected: &Value, actual: &Value) {
        self.total += 1;
        let expected = normalize(expected);
        let actual = normalize(actual);
        if expected != actual {
            self.failures.push(format!("{}\n  expected: {}\n  actual:   {}", what, expected, actual));
        }
    }

    fn finish(self, name: &str) {
        let verbose = std::env::var("CRYPT_VERBOSE").is_ok();
        for (k, f) in self.failures.iter().enumerate() {
            if verbose || k < 20 {
                eprintln!("{}", f);
            }
        }
        eprintln!("{}: {} checks, {} failures", name, self.total, self.failures.len());
        assert!(self.failures.is_empty(), "{} mismatches in {}", self.failures.len(), name);
    }
}

#[test]
fn crypt_primitives() {
    let mut report = Report { total: 0, failures: Vec::new() };
    for row in load("office_crypt_primitives.jsonl") {
        let kind = row["kind"].as_str().unwrap();
        let s = |k: &str| row[k].as_str().unwrap().to_string();
        let what = format!("{} {}", kind, row);
        let what = &what[..what.len().min(300)];
        match kind {
            "rc4_makekey" => {
                let actual = primitives::rc4_makekey(&s("password"), &unhex(&s("salt")), row["block"].as_u64().unwrap() as u32);
                report.check(what, &row["result"], &json!(hex(&actual)));
            }
            "rc4api_makekey" => {
                let actual = primitives::rc4api_makekey(
                    &s("password"),
                    &unhex(&s("salt")),
                    row["bits"].as_i64().unwrap() as i128,
                    row["block"].as_u64().unwrap() as u32,
                );
                report.check(what, &row["result"], &json!(hex(&actual)));
            }
            "xor" => {
                let pw = s("password");
                let key = match primitives::xor_create_key(&pw) {
                    Ok(k) => json!(k),
                    Err(e) => err(&e),
                };
                let array = match primitives::xor_create_array(&pw) {
                    Ok(a) => json!(a.to_vec()),
                    Err(e) => err(&e),
                };
                let vr = row["verify_random"][0].as_u64().unwrap() as u32;
                let vm = row["verify_match"][0].as_u64().unwrap() as u32;
                let actual = json!({
                    "key": key,
                    "array": array,
                    "verify_random": [vr, primitives::xor_verifypw(&pw, vr)],
                    "verify_match": [vm, primitives::xor_verifypw(&pw, vm)],
                });
                let expected = json!({
                    "key": row["key"], "array": row["array"],
                    "verify_random": row["verify_random"], "verify_match": row["verify_match"],
                });
                report.check(what, &expected, &actual);
            }
            "standard_makekey" => {
                let actual = primitives::standard_makekey_from_password(
                    &s("password"),
                    row["bits"].as_u64().unwrap() as u32,
                    &unhex(&s("salt")),
                );
                report.check(what, &row["result"], &json!(hex(&actual)));
            }
            "agile_hash" => {
                let actual = match primitives::agile_iterated_hash(
                    &s("password"),
                    &unhex(&s("salt")),
                    HashAlgorithm::from_name(&s("alg")),
                    row["spin"].as_i64().unwrap() as i128,
                ) {
                    Ok(h) => json!(hex(&h)),
                    Err(e) => err(&e),
                };
                report.check(what, &row["result"], &actual);
            }
            "is_zipfile" => {
                let data = unhex(&s("data"));
                let result = match is_zipfile(&data) {
                    Ok(b) => json!(b),
                    Err(e) => err(&e),
                };
                let actual = json!({"memoryfile": result, "bytesio": result});
                let expected = json!({"memoryfile": row["memoryfile"], "bytesio": row["bytesio"]});
                report.check(what, &expected, &actual);
            }
            other => panic!("unknown row kind {}", other),
        }
    }
    report.finish("office_crypt_primitives");
}

fn info_map(info: &EncryptionInfo) -> Value {
    let mut m = Map::new();
    match info {
        EncryptionInfo::Agile(a) => {
            m.insert("key_data_salt".into(), json!(hex(&a.key_data_salt)));
            m.insert("key_data_hash_algorithm".into(), json!(a.key_data_hash_algorithm));
            m.insert("key_data_block_size".into(), int(a.key_data_block_size));
            m.insert("encrypted_hmac_key".into(), json!(hex(&a.encrypted_hmac_key)));
            m.insert("encrypted_hmac_value".into(), json!(hex(&a.encrypted_hmac_value)));
            m.insert("encrypted_verifier_hash_input".into(), json!(hex(&a.encrypted_verifier_hash_input)));
            m.insert("encrypted_verifier_hash_value".into(), json!(hex(&a.encrypted_verifier_hash_value)));
            m.insert("encrypted_key_value".into(), json!(hex(&a.encrypted_key_value)));
            m.insert("spin_value".into(), int(a.spin_value));
            m.insert("password_salt".into(), json!(hex(&a.password_salt)));
            m.insert("password_hash_algorithm".into(), json!(a.password_hash_algorithm));
            m.insert("password_key_bits".into(), int(a.password_key_bits));
        }
        EncryptionInfo::Standard(s) => {
            let h = &s.header;
            m.insert("header.flags".into(), json!(h.flags));
            m.insert("header.size_extra".into(), json!(h.size_extra));
            m.insert("header.alg_id".into(), json!(h.alg_id));
            m.insert("header.alg_id_hash".into(), json!(h.alg_id_hash));
            m.insert("header.key_size".into(), json!(h.key_size));
            m.insert("header.provider_type".into(), json!(h.provider_type));
            m.insert("header.csp_name".into(), json!(h.csp_name));
            let v = &s.verifier;
            m.insert("verifier.salt_size".into(), json!(v.salt_size));
            m.insert("verifier.salt".into(), json!(hex(&v.salt)));
            m.insert("verifier.encrypted_verifier".into(), json!(hex(&v.encrypted_verifier)));
            m.insert("verifier.verifier_hash_size".into(), json!(v.verifier_hash_size));
            m.insert("verifier.encrypted_verifier_hash".into(), json!(hex(&v.encrypted_verifier_hash)));
        }
    }
    Value::Object(m)
}

fn digest(data: &[u8]) -> Value {
    json!({"sha256": hex(&Sha256::digest(data)), "size": data.len()})
}

#[test]
fn crypt_files() {
    let mut report = Report { total: 0, failures: Vec::new() };
    for row in load("office_crypt_files.jsonl") {
        let name = row["name"].as_str().unwrap();
        let data = unhex(row["data"].as_str().unwrap());
        let mut actual = Map::new();
        match OfficeFile::open(&data) {
            Err(e) => {
                actual.insert("open".into(), err(&e));
            }
            Ok(doc) => {
                actual.insert("open".into(), json!(doc.class_name()));
                if let OfficeFile::Ooxml(f) = &doc {
                    actual.insert("type".into(), json!(f.kind.name()));
                    actual.insert("info".into(), f.info.as_ref().map_or(Value::Null, info_map));
                }
                actual.insert(
                    "encrypted".into(),
                    match doc.is_encrypted() {
                        Ok(b) => json!(b),
                        Err(e) => err(&e),
                    },
                );
                let mut attempts = Vec::new();
                for expected in row["attempts"].as_array().unwrap() {
                    let password = expected["password"].as_str().unwrap();
                    let mut attempt = Map::new();
                    attempt.insert("password".into(), json!(password));
                    let mut doc = OfficeFile::open(&data).unwrap();
                    match doc.load_key(password) {
                        Ok(()) => {
                            attempt.insert("load_key".into(), Value::Null);
                            attempt.insert("type".into(), doc.encryption_type().map_or(Value::Null, |t| json!(t.name())));
                            if let OfficeFile::Ooxml(f) = &doc {
                                if let Some(key) = f.key() {
                                    attempt.insert("key".into(), json!(hex(key)));
                                }
                            }
                        }
                        Err(e) => {
                            attempt.insert("load_key".into(), err(&e));
                        }
                    }
                    match doc.decrypt() {
                        Ok(result) => {
                            attempt.insert("decrypt".into(), digest(&result));
                        }
                        Err((e, partial)) => {
                            attempt.insert("decrypt".into(), err(&e));
                            if let Some(p) = partial.filter(|p| !p.is_empty()) {
                                attempt.insert("partial".into(), digest(&p));
                            }
                        }
                    }
                    attempts.push(Value::Object(attempt));
                }
                actual.insert("attempts".into(), Value::Array(attempts));
            }
        }
        let mut expected = row.as_object().unwrap().clone();
        expected.remove("kind");
        expected.remove("name");
        expected.remove("data");
        if !actual.contains_key("attempts") {
            expected.remove("attempts");
        }
        report.check(name, &Value::Object(expected), &Value::Object(actual));
    }
    report.finish("office_crypt_files");
}
