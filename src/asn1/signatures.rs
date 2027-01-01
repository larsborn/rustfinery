//! A port of `refinery.lib.asn1.signatures`: verifies the signers of a CMS SignedData from the
//! bytes of the message alone.

use std::collections::HashMap;
use std::rc::Rc;

use num_bigint::{BigInt, BigUint, Sign};
use num_traits::Zero;

use super::crypto::{self, Digest};
use super::defs::defs;
use super::reader::{decode, is_damaged, Decoded, Octets, Record, Value};
use super::tree::Tree;
use super::values::{Moment, Prim};

pub const MAX_RSA_MODULUS_BITS: u64 = 16384;
pub const MAX_RSA_EXPONENT_BITS: u64 = 64;
pub const MAX_RSA_SMALL_MODULUS_BITS: u64 = 3072;
pub const MAX_DSA_PRIME_BITS: u64 = 10000;
pub const DSA_SUBPRIME_BITS: [u64; 3] = [160, 224, 256];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    ContentType,
    ContentDigest,
    Signature,
    Timestamp,
    Validity,
}

impl Check {
    /// The name of the member of the enumeration.
    pub fn name(self) -> &'static str {
        match self {
            Check::ContentType => "CONTENT_TYPE",
            Check::ContentDigest => "CONTENT_DIGEST",
            Check::Signature => "SIGNATURE",
            Check::Timestamp => "TIMESTAMP",
            Check::Validity => "VALIDITY",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Malformed,
    AlgorithmUnsupported,
    AlgorithmsInconsistent,
    KeyTooLarge,
    ContentTypeMismatch,
    ContentDigestMissing,
    ContentDigestMismatch,
    ContentMissing,
    CertificateMissing,
    SignatureInvalid,
    TimestampInvalid,
    OutsideValidity,
    TimeMalformed,
}

impl Failure {
    /// The name of the member of the enumeration.
    pub fn name(self) -> &'static str {
        match self {
            Failure::Malformed => "MALFORMED",
            Failure::AlgorithmUnsupported => "ALGORITHM_UNSUPPORTED",
            Failure::AlgorithmsInconsistent => "ALGORITHMS_INCONSISTENT",
            Failure::KeyTooLarge => "KEY_TOO_LARGE",
            Failure::ContentTypeMismatch => "CONTENT_TYPE_MISMATCH",
            Failure::ContentDigestMissing => "CONTENT_DIGEST_MISSING",
            Failure::ContentDigestMismatch => "CONTENT_DIGEST_MISMATCH",
            Failure::ContentMissing => "CONTENT_MISSING",
            Failure::CertificateMissing => "CERTIFICATE_MISSING",
            Failure::SignatureInvalid => "SIGNATURE_INVALID",
            Failure::TimestampInvalid => "TIMESTAMP_INVALID",
            Failure::OutsideValidity => "OUTSIDE_VALIDITY",
            Failure::TimeMalformed => "TIME_MALFORMED",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Signer,
    CounterSignature,
    Token,
}

impl Role {
    /// The name of the member of the enumeration.
    pub fn name(self) -> &'static str {
        match self {
            Role::Signer => "SIGNER",
            Role::CounterSignature => "COUNTER_SIGNATURE",
            Role::Token => "TOKEN",
        }
    }
}

/// The outcomes of the checks, in the order in which they were first made.
pub type Outcomes = Vec<(Check, Option<Failure>)>;

fn set(outcomes: &mut Outcomes, check: Check, failure: Option<Failure>) {
    crate::json::dict_set(outcomes, check, failure);
}

fn get(outcomes: &Outcomes, check: Check) -> Option<Option<Failure>> {
    outcomes.iter().find(|(c, _)| *c == check).map(|(_, f)| *f)
}

#[derive(Clone, Debug)]
pub struct Timestamp {
    pub role: Role,
    pub verdict: Option<Box<Verdict>>,
    pub bound: bool,
}

#[derive(Clone, Debug)]
pub struct Verdict {
    pub role: Role,
    pub signer: Value,
    pub certificate: Option<Rc<Record>>,
    pub outcomes: Outcomes,
    /// The time that the signer names; `Prim::Null` stands for `None`.
    pub time: Value,
    pub timestamp: Option<Timestamp>,
}

impl Verdict {
    /// Whether the signature was checked and every check that applies passed.
    pub fn verified(&self) -> bool {
        get(&self.outcomes, Check::Signature).is_some() && self.outcomes.iter().all(|(_, f)| f.is_none())
    }

    /// The checks that failed and why.
    pub fn failures(&self) -> Vec<(Check, Failure)> {
        self.outcomes.iter().filter_map(|(c, f)| f.map(|f| (*c, f))).collect()
    }

    /// When the signer signed, and whether that is its own time rather than the time of its
    /// timestamp.
    pub fn signing_time(&self) -> (Value, bool) {
        signing_time(&self.time, self.timestamp.as_ref())
    }
}

/// `_signing_time`; the flag tells whether the result is the given time itself.
fn signing_time(time: &Value, timestamp: Option<&Timestamp>) -> (Value, bool) {
    if let Some(stamp) = timestamp.and_then(|t| t.verdict.as_ref()) {
        if !stamp.time.is_none() {
            return (stamp.time.clone(), false);
        }
    }
    (time.clone(), true)
}

const CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
const MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const SIGNING_TIME: &str = "1.2.840.113549.1.9.5";
const COUNTER_SIGNATURE: &str = "1.2.840.113549.1.9.6";
const TOKEN: &str = "1.2.840.113549.1.9.16.2.14";
const MICROSOFT_TOKEN: &str = "1.3.6.1.4.1.311.3.3.1";
const TST_INFO: &str = "1.2.840.113549.1.9.16.1.4";
const MGF1: &str = "1.2.840.113549.1.1.8";
const SHA1: &str = "1.3.14.3.2.26";
const SUBJECT_KEY_IDENTIFIER: &str = "2.5.29.14";
const RSA: &str = "1.2.840.113549.1.1.1";
const RSA_PSS: &str = "1.2.840.113549.1.1.10";
const EC: &str = "1.2.840.10045.2.1";
const DSA: &str = "1.2.840.10040.4.1";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scheme {
    Pkcs1,
    Pss,
    Ecdsa,
    Dsa,
}

/// `_SIGNATURE_ALGORITHMS`
fn signature_algorithm(oid: &str) -> Option<(Scheme, Option<&'static str>)> {
    Some(match oid {
        "1.2.840.113549.1.1.1" => (Scheme::Pkcs1, None),
        "1.2.840.113549.1.1.4" => (Scheme::Pkcs1, Some("1.2.840.113549.2.5")),
        "1.2.840.113549.1.1.5" => (Scheme::Pkcs1, Some("1.3.14.3.2.26")),
        "1.3.14.3.2.29" => (Scheme::Pkcs1, Some("1.3.14.3.2.26")),
        "1.2.840.113549.1.1.14" => (Scheme::Pkcs1, Some("2.16.840.1.101.3.4.2.4")),
        "1.2.840.113549.1.1.11" => (Scheme::Pkcs1, Some("2.16.840.1.101.3.4.2.1")),
        "1.2.840.113549.1.1.12" => (Scheme::Pkcs1, Some("2.16.840.1.101.3.4.2.2")),
        "1.2.840.113549.1.1.13" => (Scheme::Pkcs1, Some("2.16.840.1.101.3.4.2.3")),
        "1.2.840.113549.1.1.10" => (Scheme::Pss, None),
        "1.2.840.10045.2.1" => (Scheme::Ecdsa, None),
        "1.2.840.10045.4.1" => (Scheme::Ecdsa, Some("1.3.14.3.2.26")),
        "1.2.840.10045.4.3.1" => (Scheme::Ecdsa, Some("2.16.840.1.101.3.4.2.4")),
        "1.2.840.10045.4.3.2" => (Scheme::Ecdsa, Some("2.16.840.1.101.3.4.2.1")),
        "1.2.840.10045.4.3.3" => (Scheme::Ecdsa, Some("2.16.840.1.101.3.4.2.2")),
        "1.2.840.10045.4.3.4" => (Scheme::Ecdsa, Some("2.16.840.1.101.3.4.2.3")),
        "1.2.840.10040.4.1" => (Scheme::Dsa, None),
        "1.2.840.10040.4.3" => (Scheme::Dsa, Some("1.3.14.3.2.26")),
        "2.16.840.1.101.3.4.3.1" => (Scheme::Dsa, Some("2.16.840.1.101.3.4.2.4")),
        "2.16.840.1.101.3.4.3.2" => (Scheme::Dsa, Some("2.16.840.1.101.3.4.2.1")),
        _ => return None,
    })
}

/// `_KEY_ALGORITHMS`
fn key_algorithm_fits(scheme: Scheme, oid: &str) -> bool {
    match scheme {
        Scheme::Pkcs1 => oid == RSA,
        Scheme::Pss => oid == RSA || oid == RSA_PSS,
        Scheme::Ecdsa => oid == EC,
        Scheme::Dsa => oid == DSA,
    }
}

const SIGNED_FIELDS: [&str; 5] = ["sid", "digestAlgorithm", "signedAttrs", "signatureAlgorithm", "signature"];

struct Refused(Failure);

type R<T> = Result<T, Refused>;

/// `_Certificates`
#[derive(Clone, Default)]
struct Certificates {
    records: Vec<Rc<Record>>,
    by_issuer: HashMap<(Vec<u8>, BigInt), Rc<Record>>,
    by_key: HashMap<Vec<u8>, Rc<Record>>,
    enclosing: Option<Rc<Certificates>>,
}

/// `_Content`
#[derive(Clone)]
struct Content {
    kind: Option<String>,
    octets: Option<Rc<[u8]>>,
    failure: Option<Failure>,
}

/// A decoded message and the tree that its values refer to.
pub struct SignedMessage {
    pub decoded: Rc<Decoded>,
    pub record: Option<Rc<Record>>,
    pub content_type: Option<String>,
    pub content: Option<Rc<[u8]>>,
    pub encapsulated: Value,
    pub signers: Vec<Value>,
    content_info: Content,
    certificates: Certificates,
}

struct Ctx<'t> {
    tree: &'t Tree,
}

impl Ctx<'_> {
    /// `_encoding`
    fn encoding(&self, item: Option<&Value>) -> Option<Vec<u8>> {
        let (node, view, damaged) = match item? {
            Value::Record(r) => (r.node, &r.view, r.damaged),
            Value::Items(i) => (i.node, &i.view, i.damaged),
            _ => return None,
        };
        if damaged || self.tree.damaged(node) {
            return None;
        }
        let n = self.tree.node(node);
        Some(view[n.start..n.end()].to_vec())
    }

    /// `_octets`
    fn octets(&self, record: &Record, name: &str) -> Option<Rc<[u8]>> {
        match record.octets(self.tree, name)? {
            Octets::Bytes(b) => Some(b),
            Octets::Invalid(_) => None,
        }
    }

    /// `_sound`
    fn sound(&self, record: &Record, name: &str) -> bool {
        let d = defs();
        let Some(value) = record.get(name) else {
            return d.s.fields_of(record.schema).iter().map(|f| d.s.field(*f)).any(|f| f.name == name && f.optional);
        };
        if is_damaged(value) {
            return false;
        }
        match record.element(name) {
            None => true,
            Some(node) => !self.tree.damaged(node),
        }
    }

    fn certificates(&self, signed_data: Option<&Rc<Record>>) -> Certificates {
        let mut result = Certificates::default();
        let items = signed_data.and_then(|s| s.get("certificates")).and_then(Value::as_items);
        for item in items.map(|i| &i.items[..]).unwrap_or(&[]) {
            let Value::Record(item) = item else { continue };
            let Some(Value::Record(tbs)) = item.get("tbsCertificate") else { continue };
            result.records.push(item.clone());
            let serial = tbs.get("serialNumber").and_then(Value::as_int);
            if let (Some(issuer), Some(serial)) = (self.encoding(tbs.get("issuer")), serial) {
                result.by_issuer.entry((issuer, serial.clone())).or_insert_with(|| item.clone());
            }
            if let Some(key) = key_identifier(tbs) {
                result.by_key.entry(key.to_vec()).or_insert_with(|| item.clone());
            }
        }
        result
    }

    /// `_signer_certificate`
    fn signer_certificate(&self, certificates: &Certificates, signer: Option<&Rc<Record>>) -> Option<Rc<Record>> {
        let Some(Value::Record(sid)) = signer.and_then(|s| s.get("sid")) else { return None };
        if sid.contains("subjectKeyIdentifier") {
            let wanted = sid.get("subjectKeyIdentifier").and_then(Value::as_bytes)?;
            let mut table = Some(certificates);
            while let Some(t) = table {
                if let Some(found) = t.by_key.get(&wanted[..]) {
                    return Some(found.clone());
                }
                table = t.enclosing.as_deref();
            }
            return None;
        }
        let issuer = self.encoding(sid.get("issuer"))?;
        let serial = sid.get("serialNumber").and_then(Value::as_int)?;
        let named = (issuer, serial.clone());
        let mut table = Some(certificates);
        while let Some(t) = table {
            if let Some(found) = t.by_issuer.get(&named) {
                return Some(found.clone());
            }
            table = t.enclosing.as_deref();
        }
        None
    }

    /// `_check_signature`
    fn check_signature(&self, signer: Option<&Rc<Record>>, role: Role, certificate: Option<&Rc<Record>>, content: &Content, outcomes: &mut Outcomes) {
        let Some(signer) = signer.filter(|s| SIGNED_FIELDS.iter().all(|n| self.sound(s, n))) else {
            set(outcomes, Check::Signature, Some(Failure::Malformed));
            return;
        };
        let result: R<Option<Failure>> = (|| {
            let (digest_name, _) = algorithm(signer.get("digestAlgorithm"))?;
            let digest = Digest::from_oid(&digest_name).ok_or(Refused(Failure::AlgorithmUnsupported))?;
            let message: Vec<Vec<u8>> = match signer.get("signedAttrs") {
                None | Some(Value::Prim(Prim::Null)) => {
                    let Some(octets) = &content.octets else {
                        return Err(Refused(content.failure.unwrap_or(Failure::ContentMissing)));
                    };
                    vec![octets.to_vec()]
                }
                Some(Value::Items(attributes)) => {
                    let signed = signed_attributes(&attributes.items)?;
                    if role != Role::CounterSignature {
                        let outcome = match &content.kind {
                            None => Some(Failure::Malformed),
                            Some(kind) => match single(&signed, CONTENT_TYPE) {
                                Some(v) if v.eq_text(kind) => None,
                                _ => Some(Failure::ContentTypeMismatch),
                            },
                        };
                        set(outcomes, Check::ContentType, outcome);
                    }
                    match single(&signed, MESSAGE_DIGEST).and_then(|v| v.as_bytes().cloned()) {
                        None => set(outcomes, Check::ContentDigest, Some(Failure::ContentDigestMissing)),
                        Some(named) => {
                            if let Some(failure) = content.failure {
                                set(outcomes, Check::ContentDigest, Some(failure));
                            } else if let Some(octets) = &content.octets {
                                let matches = digest.hash(&[octets]) == named[..];
                                set(outcomes, Check::ContentDigest, if matches { None } else { Some(Failure::ContentDigestMismatch) });
                            }
                        }
                    }
                    let n = self.tree.node(attributes.node);
                    vec![vec![0x31], attributes.view[n.start + 1..n.end()].to_vec()]
                }
                Some(_) => return Err(Refused(Failure::Malformed)),
            };
            let Some(certificate) = certificate else { return Err(Refused(Failure::CertificateMissing)) };
            let parts: Vec<&[u8]> = message.iter().map(|m| &m[..]).collect();
            self.verify(signer, certificate, &digest_name, &parts, role == Role::CounterSignature)
        })();
        let outcome = match result {
            Ok(outcome) => outcome,
            Err(Refused(failure)) => Some(failure),
        };
        set(outcomes, Check::Signature, outcome);
    }

    /// `_verify`
    fn verify(&self, signer: &Record, certificate: &Record, digest_name: &str, message: &[&[u8]], bare: bool) -> R<Option<Failure>> {
        let (algorithm_oid, parameters) = algorithm(signer.get("signatureAlgorithm"))?;
        let (scheme, implied) = signature_algorithm(&algorithm_oid).ok_or(Refused(Failure::AlgorithmUnsupported))?;
        if let Some(implied) = implied {
            if implied != digest_name {
                return Err(Refused(Failure::AlgorithmsInconsistent));
            }
        }
        let spki = match certificate.get("tbsCertificate") {
            Some(Value::Record(tbs)) => tbs.get("subjectPublicKeyInfo").cloned(),
            _ => None,
        };
        let spki = match spki {
            Some(Value::Record(s)) if !s.damaged && !self.tree.damaged(s.node) => s,
            _ => return Err(Refused(Failure::Malformed)),
        };
        let (key_algorithm, key_parameters) = algorithm(spki.get("algorithm"))?;
        if !key_algorithm_fits(scheme, &key_algorithm) {
            return Err(Refused(Failure::AlgorithmsInconsistent));
        }
        let signature = self.octets(signer, "signature").ok_or(Refused(Failure::Malformed))?;
        let key = spki.get("subjectPublicKey").cloned().unwrap_or_else(Value::none);
        let digest = Digest::from_oid(digest_name).unwrap();
        let hashed = digest.hash(message);
        match scheme {
            Scheme::Pkcs1 => {
                let (n, e) = rsa_numbers(&key)?;
                Ok((!crypto::pkcs1(&n, &e, digest, &hashed, &signature, bare)).then_some(Failure::SignatureInvalid))
            }
            Scheme::Pss => {
                let (hashing, masking, salt) = pss_digests(&parameters)?;
                if hashing != digest_name {
                    return Err(Refused(Failure::AlgorithmsInconsistent));
                }
                let (n, e) = rsa_numbers(&key)?;
                let mask = Digest::from_oid(&masking).unwrap();
                Ok((!crypto::pss(&n, &e, digest, mask, &salt, &hashed, &signature)).then_some(Failure::SignatureInvalid))
            }
            Scheme::Dsa => {
                let (y, g, p, q) = dsa_key(&key, &key_parameters)?;
                Ok((!crypto::dsa(&y, &g, &p, &q, &hashed, &signature)).then_some(Failure::SignatureInvalid))
            }
            Scheme::Ecdsa => {
                let curve = key_parameters.as_oid().and_then(crypto::curve).ok_or(Refused(Failure::AlgorithmUnsupported))?;
                let point = match &key {
                    Value::Prim(Prim::Bits(b)) if b.unused == 0 => b.data.clone(),
                    _ => return Err(Refused(Failure::Malformed)),
                };
                match crypto::ecdsa(&curve, &point, &hashed, &signature) {
                    Err(()) => Err(Refused(Failure::Malformed)),
                    Ok(valid) => Ok((!valid).then_some(Failure::SignatureInvalid)),
                }
            }
        }
    }

    /// `_verdict`
    fn verdict(&self, signer: &Value, role: Role, certificates: &Certificates, content: &Content, time: Value, sole: bool) -> Verdict {
        let record = signer.as_record();
        let mut outcomes = Outcomes::new();
        let time = if role != Role::Token { own_time(record) } else { time };
        let mut timestamp = None;
        if role == Role::Signer {
            if let Some(record) = record {
                timestamp = self.timestamp(record, certificates);
                if let Some(t) = &timestamp {
                    set(&mut outcomes, Check::Timestamp, if stamps(t) { None } else { Some(Failure::TimestampInvalid) });
                }
            }
        }
        let certificate = self.signer_certificate(certificates, record);
        if sole {
            self.check_signature(record, role, certificate.as_ref(), content, &mut outcomes);
        } else {
            set(&mut outcomes, Check::Signature, Some(Failure::Malformed));
        }
        let (signing, own) = signing_time(&time, timestamp.as_ref());
        if !signing.is_none() {
            match moment(&signing) {
                None => {
                    if own {
                        set(&mut outcomes, Check::Validity, Some(Failure::TimeMalformed));
                    }
                }
                Some(moment) => {
                    if let Some(certificate) = &certificate {
                        set(&mut outcomes, Check::Validity, validity(certificate, &moment));
                    }
                }
            }
        }
        Verdict { role, signer: signer.clone(), certificate, outcomes, time, timestamp }
    }

    fn counter_signature(&self, value: &Value, signature: Option<Rc<[u8]>>, certificates: &Certificates) -> Timestamp {
        let bound = signature.is_some();
        let failure = if bound { None } else { Some(Failure::Malformed) };
        let content = Content { kind: None, octets: signature, failure };
        let verdict = self.verdict(value, Role::CounterSignature, certificates, &content, Value::none(), true);
        Timestamp { role: Role::CounterSignature, verdict: Some(Box::new(verdict)), bound }
    }

    fn token(&self, value: &Value, signature: Option<Rc<[u8]>>, certificates: &Certificates) -> Timestamp {
        let token = Parts::of(self, value);
        let info = match (&token.content_type, &token.encapsulated) {
            (Some(t), Value::Record(info)) if t == TST_INFO => info.clone(),
            _ => return Timestamp { role: Role::Token, verdict: None, bound: false },
        };
        let signer = token.signers.first().cloned().unwrap_or_else(Value::none);
        let mut certs = token.certificates.clone();
        certs.enclosing = Some(Rc::new(certificates.clone()));
        let time = info.get("genTime").cloned().unwrap_or_else(Value::none);
        let verdict = self.verdict(&signer, Role::Token, &certs, &token.content, time, token.signers.len() == 1);
        let mut bound = false;
        if let (Some(signature), Some(Value::Record(imprint))) = (&signature, info.get("messageImprint")) {
            if !imprint.damaged {
                let name = algorithm(imprint.get("hashAlgorithm")).ok().map(|(n, _)| n);
                let digest = name.as_deref().and_then(Digest::from_oid);
                if let (Some(digest), Some(digested)) = (digest, imprint.get("hashedMessage").and_then(Value::as_bytes)) {
                    bound = digest.hash(&[signature]) == digested[..];
                }
            }
        }
        Timestamp { role: Role::Token, verdict: Some(Box::new(verdict)), bound }
    }

    /// `_timestamp`
    fn timestamp(&self, signer: &Rc<Record>, certificates: &Certificates) -> Option<Timestamp> {
        let unsigned = signer.get("unsignedAttrs").and_then(Value::as_items)?;
        for attribute in &unsigned.items {
            let Value::Record(attribute) = attribute else { continue };
            let Some(kind) = attribute.get("attrType").and_then(Value::as_oid) else { continue };
            let role = if kind == COUNTER_SIGNATURE {
                Role::CounterSignature
            } else if kind == TOKEN || kind == MICROSOFT_TOKEN {
                Role::Token
            } else {
                continue;
            };
            let values = match attribute.get("attrValues").and_then(Value::as_items) {
                Some(v) if !v.items.is_empty() => v,
                _ => return Some(Timestamp { role, verdict: None, bound: false }),
            };
            let signature = self.octets(signer, "signature");
            return Some(if role == Role::CounterSignature {
                self.counter_signature(&values.items[0], signature, certificates)
            } else {
                self.token(&values.items[0], signature, certificates)
            });
        }
        None
    }
}

/// What `SignedMessage.__init__` reads from a record.
struct Parts {
    record: Option<Rc<Record>>,
    content_type: Option<String>,
    content_octets: Option<Rc<[u8]>>,
    encapsulated: Value,
    signers: Vec<Value>,
    content: Content,
    certificates: Certificates,
}

impl Parts {
    fn of(ctx: &Ctx, record: &Value) -> Parts {
        let record = record.as_record().cloned();
        let signed_data = match record.as_ref().and_then(|r| r.get("content")) {
            Some(Value::Record(s)) => Some(s.clone()),
            _ => None,
        };
        let info = match signed_data.as_ref().and_then(|s| s.get("encapContentInfo")) {
            Some(Value::Record(i)) => Some(i.clone()),
            _ => None,
        };
        let content_type = info.as_ref().and_then(|i| i.get("eContentType")).and_then(Value::as_oid).map(str::to_string);
        let mut content_octets = None;
        let mut encapsulated = Value::none();
        let mut failure = None;
        if let Some(info) = &info {
            if let Some(e) = info.get("eContent") {
                encapsulated = e.clone();
                content_octets = ctx.octets(info, "eContent");
                if content_octets.is_none() {
                    failure = Some(Failure::Malformed);
                }
            } else if info.contains("...") {
                failure = Some(Failure::Malformed);
            }
        }
        let signers = signed_data.as_ref().and_then(|s| s.get("signerInfos")).and_then(Value::as_items).map(|i| i.items.clone()).unwrap_or_default();
        let content = Content { kind: content_type.clone(), octets: content_octets.clone(), failure };
        let certificates = ctx.certificates(signed_data.as_ref());
        Parts { record, content_type, content_octets, encapsulated, signers, content, certificates }
    }
}

/// `_algorithm`
fn algorithm(item: Option<&Value>) -> R<(String, Value)> {
    let Some(Value::Record(r)) = item else { return Err(Refused(Failure::Malformed)) };
    let Some(oid) = r.get("algorithm").and_then(Value::as_oid) else { return Err(Refused(Failure::Malformed)) };
    Ok((oid.to_string(), r.get("parameters").cloned().unwrap_or_else(Value::none)))
}

/// `_moment`: the moment of a well-formed time that names its time zone.
fn moment(time: &Value) -> Option<Moment> {
    match time {
        Value::Prim(Prim::Time(t)) => t.moment.filter(|m| m.offset.is_some()),
        _ => None,
    }
}

fn key_identifier(tbs: &Record) -> Option<Rc<[u8]>> {
    let extensions = tbs.get("extensions").and_then(Value::as_items)?;
    for extension in &extensions.items {
        let Value::Record(extension) = extension else { continue };
        if extension.get("extnID").is_some_and(|v| v.eq_text(SUBJECT_KEY_IDENTIFIER)) {
            if let Some(value) = extension.get("extnValue").and_then(Value::as_bytes) {
                return Some(value.clone());
            }
        }
    }
    None
}

/// `_validity`
fn validity(certificate: &Record, moment: &Moment) -> Option<Failure> {
    let validity = match certificate.get("tbsCertificate") {
        Some(Value::Record(tbs)) => tbs.get("validity").cloned(),
        _ => None,
    };
    let Some(Value::Record(validity)) = validity else { return Some(Failure::Malformed) };
    let start = validity.get("notBefore").and_then(self::moment);
    let end = validity.get("notAfter").and_then(self::moment);
    let (Some(start), Some(end)) = (start, end) else { return Some(Failure::Malformed) };
    let m = moment.utc_micros();
    if start.utc_micros() <= m && m <= end.utc_micros() {
        None
    } else {
        Some(Failure::OutsideValidity)
    }
}

/// `_own_time`
fn own_time(signer: Option<&Rc<Record>>) -> Value {
    let attributes = signer.and_then(|s| s.get("signedAttrs")).and_then(Value::as_items);
    for attribute in attributes.map(|a| &a.items[..]).unwrap_or(&[]) {
        let Value::Record(attribute) = attribute else { continue };
        if !attribute.get("attrType").is_some_and(|v| v.eq_text(SIGNING_TIME)) {
            continue;
        }
        let values = attribute.get("attrValues").and_then(Value::as_items);
        for value in values.map(|v| &v.items[..]).unwrap_or(&[]) {
            if !value.is_none() {
                return value.clone();
            }
        }
    }
    Value::none()
}

/// `_attributes`
fn signed_attributes(items: &[Value]) -> R<Vec<(String, Rc<super::reader::Items>)>> {
    let mut result = Vec::new();
    for attribute in items {
        let Value::Record(attribute) = attribute else { return Err(Refused(Failure::Malformed)) };
        let kind = attribute.get("attrType").and_then(Value::as_oid);
        let values = attribute.get("attrValues").and_then(Value::as_items);
        let (Some(kind), Some(values)) = (kind, values) else { return Err(Refused(Failure::Malformed)) };
        result.push((kind.to_string(), values.clone()));
    }
    Ok(result)
}

/// `_single`
fn single(attributes: &[(String, Rc<super::reader::Items>)], kind: &str) -> Option<Value> {
    let found: Vec<_> = attributes.iter().filter(|(k, _)| k == kind).collect();
    if found.len() != 1 || found[0].1.items.len() != 1 {
        return None;
    }
    Some(found[0].1.items[0].clone())
}

fn unsigned(value: &BigInt) -> BigUint {
    value.magnitude().clone()
}

/// `_rsa_numbers`
fn rsa_numbers(key: &Value) -> R<(BigUint, BigUint)> {
    let Value::Items(items) = key else { return Err(Refused(Failure::Malformed)) };
    if items.items.len() != 2 {
        return Err(Refused(Failure::Malformed));
    }
    let (Some(n), Some(e)) = (items.items[0].as_int(), items.items[1].as_int()) else { return Err(Refused(Failure::Malformed)) };
    let size = n.bits();
    if size > MAX_RSA_MODULUS_BITS || (size > MAX_RSA_SMALL_MODULUS_BITS && e.bits() > MAX_RSA_EXPONENT_BITS) {
        return Err(Refused(Failure::KeyTooLarge));
    }
    if *n < BigInt::from(3) || !(BigInt::from(1) < *e && e < n) {
        return Err(Refused(Failure::Malformed));
    }
    Ok((unsigned(n), unsigned(e)))
}

/// `_dsa_key`: the numbers y, g, p and q.
fn dsa_key(key: &Value, parameters: &Value) -> R<(BigUint, BigUint, BigUint, BigUint)> {
    let (Some(key), Value::Record(parameters)) = (key.as_int(), parameters) else { return Err(Refused(Failure::Malformed)) };
    let p = parameters.get("p").and_then(Value::as_int);
    let q = parameters.get("q").and_then(Value::as_int);
    let g = parameters.get("g").and_then(Value::as_int);
    let (Some(p), Some(q), Some(g)) = (p, q, g) else { return Err(Refused(Failure::Malformed)) };
    if p.bits() > MAX_DSA_PRIME_BITS || q.bits() > 256 {
        return Err(Refused(Failure::KeyTooLarge));
    }
    if !DSA_SUBPRIME_BITS.contains(&q.bits()) {
        return Err(Refused(Failure::AlgorithmUnsupported));
    }
    let one = BigInt::from(1);
    if !(one < *g && g < p && one < *key && key < p) {
        return Err(Refused(Failure::Malformed));
    }
    // `DSS.new` refuses a negative order: it has no size in bits.
    if q.sign() == Sign::Minus || q.is_zero() {
        return Err(Refused(Failure::Malformed));
    }
    Ok((unsigned(key), unsigned(g), unsigned(p), unsigned(q)))
}

/// `_pss_digests`: the digest, the digest of the mask generation and the length of the salt.
fn pss_digests(parameters: &Value) -> R<(String, String, BigUint)> {
    if parameters.is_none() {
        return Ok((SHA1.into(), SHA1.into(), BigUint::from(20u32)));
    }
    let Value::Record(parameters) = parameters else { return Err(Refused(Failure::Malformed)) };
    let mut digest = SHA1.to_string();
    let mut mask = SHA1.to_string();
    if let Some(h) = parameters.get("hashAlgorithm") {
        digest = algorithm(Some(h))?.0;
    }
    if let Some(m) = parameters.get("maskGenAlgorithm") {
        let (generator, inner) = algorithm(Some(m))?;
        if generator != MGF1 {
            return Err(Refused(Failure::AlgorithmUnsupported));
        }
        mask = algorithm(Some(&inner))?.0;
    }
    let salt = match parameters.get("saltLength").and_then(Value::as_int) {
        Some(s) if s.sign() != Sign::Minus => s.magnitude().clone(),
        _ => return Err(Refused(Failure::Malformed)),
    };
    let trailer = parameters.get("trailerField").is_some_and(|t| t.eq_int(1));
    if !trailer || Digest::from_oid(&digest).is_none() || Digest::from_oid(&mask).is_none() {
        return Err(Refused(Failure::AlgorithmUnsupported));
    }
    Ok((digest, mask, salt))
}

/// `_stamps`
fn stamps(timestamp: &Timestamp) -> bool {
    timestamp.bound && timestamp.verdict.as_ref().is_some_and(|v| v.verified() && !v.time.is_none())
}

impl SignedMessage {
    /// `SignedMessage.read`: decodes a ContentInfo with its content read as SignedData.
    pub fn read(data: &[u8]) -> SignedMessage {
        let decoded = decode(data, defs().signed_content_info, false).expect("tolerant decoding does not fail");
        let decoded = Rc::new(decoded);
        let ctx = Ctx { tree: &decoded.tree };
        let parts = Parts::of(&ctx, &decoded.decoding.value);
        SignedMessage {
            decoded: decoded.clone(),
            record: parts.record,
            content_type: parts.content_type,
            content: parts.content_octets,
            encapsulated: parts.encapsulated,
            signers: parts.signers,
            content_info: parts.content,
            certificates: parts.certificates,
        }
    }

    pub fn tree(&self) -> &Tree {
        &self.decoded.tree
    }

    /// The certificates of the message.
    pub fn certificates(&self) -> Vec<Rc<Record>> {
        self.certificates.records.clone()
    }

    /// The certificate of the signer with the given index, if the message holds it.
    pub fn certificate(&self, index: usize) -> Option<Rc<Record>> {
        let ctx = Ctx { tree: self.tree() };
        ctx.signer_certificate(&self.certificates, self.signers[index].as_record())
    }

    /// Verifies the signer with the given index.
    pub fn check(&self, index: usize) -> Verdict {
        let ctx = Ctx { tree: self.tree() };
        ctx.verdict(&self.signers[index], Role::Signer, &self.certificates, &self.content_info, Value::none(), true)
    }
}
