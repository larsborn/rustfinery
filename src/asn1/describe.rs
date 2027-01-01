//! The description of a signature that `pemeta.parse_signature` gives, which the unit
//! `pkcs7sig` shows and `pemeta` uses for the signatures of PE files: `describe_signature` and
//! its helpers in `refinery.units.formats.pe.pemeta`.

use num_bigint::BigInt;
use num_traits::{One, Signed};

use super::cms::json_data;
use super::reader::{Record, Value};
use super::signatures::{Check, SignedMessage, Verdict};
use super::tree::Tree;
use crate::error::{Error, Result};
use crate::json::{dict_set, Json};

const SPC_ALTERNATIVES: [&str; 5] = ["unicode", "ascii", "url", "moniker", "file"];
const SPC_SP_OPUS_INFO: &str = "1.3.6.1.4.1.311.2.1.12";

/// `_spc_value`
fn spc_value(mut value: Json) -> Json {
    loop {
        match &value {
            Json::Object(items) if items.len() == 1 && SPC_ALTERNATIVES.contains(&items[0].0.as_str()) => {
                let Json::Object(mut items) = value else { unreachable!() };
                value = items.pop().unwrap().1;
            }
            _ => return value,
        }
    }
}

fn get<'a>(object: &'a Json, key: &str) -> Option<&'a Json> {
    object.as_object()?.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
}

/// `dict.get(key)` that is not `None`.
fn get_some<'a>(object: &'a Json, key: &str) -> Option<&'a Json> {
    get(object, key).filter(|v| !matches!(v, Json::Null))
}

/// `_issuer_name`
fn issuer_name(tree: &Tree, verdict: &Verdict) -> Option<Json> {
    let named = if let Some(certificate) = &verdict.certificate {
        certificate.get("tbsCertificate").cloned()
    } else if let Value::Record(signer) = &verdict.signer {
        signer.get("sid").cloned()
    } else {
        return None;
    };
    let data = match &named {
        Some(v @ Value::Record(_)) => json_data(tree, v),
        _ => return None,
    };
    let issuer = get_some(&data, "issuer")?;
    if !matches!(issuer, Json::Object(_)) {
        return None;
    }
    get_some(issuer, "commonName").cloned()
}

/// `_signature_flags`
fn signature_flags(verdict: &Verdict) -> Vec<String> {
    let mut flags: Vec<String> =
        verdict.failures().into_iter().filter(|(c, _)| *c != Check::Timestamp).map(|(_, f)| format!("SIGNER_{}", f.name())).collect();
    let failed = verdict.outcomes.iter().any(|(c, f)| *c == Check::Timestamp && f.is_some());
    if let (Some(stamp), true) = (&verdict.timestamp, failed) {
        match &stamp.verdict {
            None => flags.push("TIMESTAMP_MALFORMED".into()),
            Some(v) => {
                if !stamp.bound {
                    flags.push("TIMESTAMP_NOT_BOUND".into());
                }
                flags.extend(v.failures().into_iter().map(|(_, f)| format!("TIMESTAMP_{}", f.name())));
                if v.time.is_none() {
                    flags.push("TIMESTAMP_TIME_MISSING".into());
                }
            }
        }
    }
    let mut unique: Vec<String> = Vec::new();
    for flag in flags {
        if !unique.contains(&flag) {
            unique.push(flag);
        }
    }
    unique
}

/// `_signing_time_info`
fn signing_time_info(tree: &Tree, verdict: &Verdict) -> Vec<(String, Json)> {
    let (time, _) = verdict.signing_time();
    if time.is_none() {
        return Vec::new();
    }
    let mut info = vec![("Timestamp".to_string(), json_data(tree, &time))];
    let mut shown = verdict;
    if let Some(stamp) = verdict.timestamp.as_ref().and_then(|t| t.verdict.as_deref()) {
        if !stamp.time.is_none() {
            shown = stamp;
        }
    }
    if let Some(issuer) = issuer_name(tree, shown) {
        info.push(("TimestampIssuer".into(), issuer));
    }
    if !std::ptr::eq(shown, verdict) && !verdict.time.is_none() {
        info.push(("SigningTime".into(), json_data(tree, &verdict.time)));
    }
    info.push(("TimestampVerified".into(), Json::Bool(verdict.verified())));
    let flags = signature_flags(verdict);
    if !flags.is_empty() {
        info.push(("TimestampFlags".into(), Json::Array(flags.into_iter().map(Json::Str).collect())));
    }
    info
}

/// `_serial`
fn serial(number: &BigInt) -> String {
    let mut number = number.clone();
    if number.is_negative() {
        let inverted = -&number - BigInt::one();
        number += BigInt::one() << (8 * ((inverted.bits() + 8) / 8));
    }
    if number.bits() == 0 {
        return String::new();
    }
    number.to_bytes_be().1.iter().map(|b| format!("{:02x}", b)).collect()
}

/// `_program_info`
fn program_info(tree: &Tree, signer: &Value) -> Vec<(String, Json)> {
    let mut info = Vec::new();
    let attributes = match signer {
        Value::Record(r) => r.get("signedAttrs").and_then(Value::as_items).cloned(),
        _ => None,
    };
    for attribute in attributes.as_ref().map(|a| &a.items[..]).unwrap_or(&[]) {
        let Value::Record(attribute) = attribute else { continue };
        if !attribute.get("attrType").is_some_and(|v| v.eq_text(SPC_SP_OPUS_INFO)) {
            continue;
        }
        let Some(values) = attribute.get("attrValues").and_then(Value::as_items) else { continue };
        let Some(first) = values.items.first() else { continue };
        let opus = json_data(tree, first);
        if !matches!(opus, Json::Object(_)) {
            continue;
        }
        if let Some(name) = get(&opus, "programName") {
            dict_set(&mut info, "ProgramName".to_string(), spc_value(name.clone()));
        }
        if let Some(more) = get(&opus, "moreInfo") {
            dict_set(&mut info, "MoreInfo".to_string(), spc_value(more.clone()));
        }
    }
    info
}

fn type_name(value: &Json) -> &'static str {
    match value {
        Json::Null => "NoneType",
        Json::Bool(_) => "bool",
        Json::Int(_) => "int",
        Json::Float(_) => "float",
        Json::Str(_) => "str",
        Json::Bytes(_) => "bytes",
        Json::Array(_) => "list",
        Json::Object(_) => "dict",
    }
}

/// `_certificate_info`
fn certificate_info(tree: &Tree, certificate: &Record, signer: &Value) -> Result<Vec<(String, Json)>> {
    let mut info: Vec<(String, Json)> = Vec::new();
    let data = json_data(tree, &Value::Record(std::rc::Rc::new(certificate.clone())));
    let Some(tbs) = get(&data, "tbsCertificate").filter(|t| matches!(t, Json::Object(_))) else { return Ok(info) };
    if let Some(subject @ Json::Object(_)) = get(tbs, "subject") {
        if let Some(name) = get(subject, "commonName") {
            dict_set(&mut info, "Subject".into(), name.clone());
        }
        if let Some(email) = get(subject, "emailAddress") {
            dict_set(&mut info, "SubjectEmail".into(), email.clone());
        }
        let location: Vec<Json> = ["localityName", "stateOrProvinceName", "countryName"]
            .iter()
            .map(|t| get(subject, t).cloned().unwrap_or_else(|| Json::Str(String::new())))
            .collect();
        if location.iter().any(Json::truthy) {
            let mut parts = Vec::new();
            for (k, part) in location.iter().filter(|p| p.truthy()).enumerate() {
                match part {
                    Json::Str(s) => parts.push(s.clone()),
                    other => {
                        return Err(Error::Type(format!("sequence item {}: expected str instance, {} found", k, type_name(other))));
                    }
                }
            }
            dict_set(&mut info, "SubjectLocation".into(), Json::Str(parts.join(", ")));
        }
        if let Some(org) = get(subject, "organizationName") {
            dict_set(&mut info, "SubjectOrg".into(), org.clone());
        }
    }
    for (k, v) in program_info(tree, signer) {
        dict_set(&mut info, k, v);
    }
    if let Some(validity @ Json::Object(_)) = get(tbs, "validity") {
        if let (Some(since), Some(until)) = (get(validity, "notBefore"), get(validity, "notAfter")) {
            dict_set(&mut info, "ValidSince".into(), since.clone());
            dict_set(&mut info, "ValidUntil".into(), until.clone());
        }
    }
    if let Some(Value::Record(record)) = certificate.get("tbsCertificate") {
        if let Some(number) = record.get("serialNumber").and_then(Value::as_int) {
            dict_set(&mut info, "Serial".into(), Json::Str(serial(number)));
        }
    }
    if let Some(issuer @ Json::Object(_)) = get(tbs, "issuer") {
        if let Some(name) = get(issuer, "commonName") {
            dict_set(&mut info, "Issuer".into(), name.clone());
        }
        if let Some(org) = get(issuer, "organizationName") {
            dict_set(&mut info, "IssuerOrg".into(), org.clone());
        }
    }
    if let Some(fingerprint) = get(&data, "fingerprint") {
        dict_set(&mut info, "Fingerprint".into(), fingerprint.clone());
    }
    Ok(info)
}

/// `describe_signature`
pub fn describe_signature(message: &SignedMessage) -> Result<Vec<(String, Json)>> {
    let tree = message.tree();
    let mut info: Vec<(String, Json)> = Vec::new();
    if !message.signers.is_empty() {
        for (k, v) in signing_time_info(tree, &message.check(0)) {
            dict_set(&mut info, k, v);
        }
    }
    let mut certificates = Vec::new();
    let mut shown: Vec<*const Record> = Vec::new();
    for (index, signer) in message.signers.iter().enumerate() {
        let Some(certificate) = message.certificate(index) else { continue };
        let id = std::rc::Rc::as_ptr(&certificate);
        if shown.contains(&id) {
            continue;
        }
        shown.push(id);
        certificates.push(certificate_info(tree, &certificate, signer)?);
    }
    if certificates.len() == 1 {
        for (k, v) in certificates.pop().unwrap() {
            dict_set(&mut info, k, v);
        }
    } else if !certificates.is_empty() {
        dict_set(&mut info, "Signer".into(), Json::Array(certificates.into_iter().map(Json::Object).collect()));
    }
    Ok(info)
}

/// `pemeta.parse_signature`
pub fn parse_signature(data: &[u8]) -> Result<Vec<(String, Json)>> {
    let message = SignedMessage::read(data);
    if message.record.is_none() {
        return Err(Error::Value("The data is not a PKCS#7 ContentInfo.".into()));
    }
    describe_signature(&message)
}
