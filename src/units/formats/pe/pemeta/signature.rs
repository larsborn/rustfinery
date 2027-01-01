//! The digital signature part of `pemeta`: `describe_signature` of the reference on the first
//! signature that `pesig` extracts (with the checks of `refinery.lib.asn1.signatures`), and
//! LIEF's `Binary.verify_signature` (with the Authenticode hash of LIEF 0.17.6).
//!
//! Limits of this port, see the report of agent `pemeta`: the signature is read with a strict
//! DER reader. Where the reference's lenient ASN.1 decoder still extracts something from a
//! damaged signature, this port reports no signature at all. ECDSA and DSA keys are not
//! supported; a signature that needs one is not reported either. LIEF's own PKCS#7 and X.509
//! parsers (`SignatureParser`, mbed TLS) are modelled for well-formed signatures only.

use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive, Zero};

use super::crypto::{self, Digest, RsaKey};
use super::der::{self, Time, Tlv};
use crate::executable::pe::{self, Binary, DirectoryType, ParserConfig};
use crate::executable::py_slice;
use crate::json::{dict_set, Json};

type Dict = Vec<(String, Json)>;

// ---------------------------------------------------------------------------------------------
// The decoded message.

/// A failure to decode something that the reference would decode leniently: the port gives up.
#[derive(Debug)]
struct Unsupported;

type R<T> = Result<T, Unsupported>;

fn need<T>(value: Option<T>) -> R<T> {
    value.ok_or(Unsupported)
}

/// An attribute value of a name, as `json_data` shows it.
fn any_json(tlv: &Tlv) -> Json {
    if tlv.class == 0 && !tlv.constructed {
        if let Some(text) = der::string(tlv.number, tlv.body) {
            return match text {
                Ok(text) => {
                    if tlv.number == der::UTC_TIME || tlv.number == der::GEN_TIME {
                        match der::time(tlv) {
                            Some(time) => Json::Str(time.isoformat()),
                            None => Json::Str(text),
                        }
                    } else {
                        Json::Str(text)
                    }
                }
                Err(bytes) => Json::Str(hex_upper(&bytes)),
            };
        }
        match tlv.number {
            der::INTEGER if !tlv.body.is_empty() => return unsign(&BigInt::from_signed_bytes_be(tlv.body)),
            der::NULL if tlv.body.is_empty() => return Json::Null,
            1 if tlv.body.len() == 1 => return Json::Bool(tlv.body[0] != 0),
            der::OID => {
                if let Some(oid) = der::oid_text(tlv.body) {
                    return Json::Str(oid_name(&oid).to_string());
                }
            }
            _ => {}
        }
    }
    Json::Str(hex_upper(tlv.body))
}

fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02X}", b)).collect()
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// `_unsign` of `refinery.lib.asn1.cms`.
fn unsign(value: &BigInt) -> Json {
    let mut v = value.clone();
    if v.is_negative() {
        let bits = (!v.clone()).bits() as usize;
        let nbytes = (bits + 8) / 8;
        v += BigInt::from(1) << (8 * nbytes);
    }
    if v > BigInt::from(u64::MAX) {
        let bytes = v.magnitude().to_bytes_be();
        return Json::Str(hex_upper(&bytes));
    }
    Json::Int(v)
}

/// `ObjectId.name` for the attribute types of names.
fn oid_name(oid: &str) -> &str {
    match oid {
        "2.5.4.3" => "commonName",
        "2.5.4.4" => "surname",
        "2.5.4.5" => "serialNumber",
        "2.5.4.6" => "countryName",
        "2.5.4.7" => "localityName",
        "2.5.4.8" => "stateOrProvinceName",
        "2.5.4.9" => "streetAddress",
        "2.5.4.10" => "organizationName",
        "2.5.4.11" => "organizationalUnitName",
        "2.5.4.12" => "title",
        "2.5.4.17" => "postalCode",
        "2.5.4.42" => "givenName",
        "2.5.4.43" => "initials",
        "2.5.4.46" => "dnQualifier",
        "2.5.4.65" => "pseudonym",
        "1.2.840.113549.1.9.1" => "emailAddress",
        "1.2.840.113549.1.9.2" => "unstructuredName",
        "0.9.2342.19200300.100.1.1" => "uid",
        "0.9.2342.19200300.100.1.25" => "domainComponent",
        "1.3.6.1.4.1.311.60.2.1.3" => "jurisdictionCountry",
        other => other,
    }
}

/// A `Name`, flattened as `_name` of `refinery.lib.asn1.cms` does it.
#[derive(Clone, Debug)]
struct Name<'a> {
    raw: &'a [u8],
    attributes: Vec<(String, Json)>,
}

impl Name<'_> {
    fn get(&self, key: &str) -> Option<&Json> {
        self.attributes.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
}

fn name<'a>(tlv: &Tlv<'a>) -> R<Name<'a>> {
    if !tlv.is(0, true, der::SEQUENCE) {
        return Err(Unsupported);
    }
    let mut attributes: Vec<(String, Json)> = Vec::new();
    for rdn in need(tlv.children())? {
        if !rdn.is(0, true, der::SET) {
            return Err(Unsupported);
        }
        for atv in need(rdn.children())? {
            let parts = need(atv.children())?;
            if !atv.is(0, true, der::SEQUENCE) || parts.len() != 2 {
                return Err(Unsupported);
            }
            let oid = need(der::oid(&parts[0]))?;
            dict_set(&mut attributes, oid_name(&oid).to_string(), any_json(&parts[1]));
        }
    }
    Ok(Name { raw: tlv.raw, attributes })
}

/// An AlgorithmIdentifier: the object identifier and the parameters.
fn algorithm<'a>(tlv: &Tlv<'a>) -> R<(String, Option<Tlv<'a>>)> {
    let parts = need(tlv.children())?;
    if !tlv.is(0, true, der::SEQUENCE) || parts.is_empty() || parts.len() > 2 {
        return Err(Unsupported);
    }
    Ok((need(der::oid(&parts[0]))?, parts.get(1).copied()))
}

/// `mbedtls_asn1_get_alg_null`: an AlgorithmIdentifier without parameters or with NULL.
fn null_parameters(tlv: &Tlv) -> bool {
    match tlv.children().as_deref() {
        Some([_]) => true,
        Some([_, p]) => p.is(0, false, der::NULL) && p.body.is_empty(),
        _ => false,
    }
}

fn time_of(tlv: &Tlv) -> R<Time> {
    need(der::time(tlv))
}

/// A certificate, as far as the reference reads it.
#[derive(Debug)]
struct Certificate<'a> {
    raw: &'a [u8],
    serial: BigInt,
    serial_raw: &'a [u8],
    issuer: Name<'a>,
    subject: Name<'a>,
    not_before: Time,
    not_after: Time,
    key_algorithm: String,
    key_parameters: Option<Tlv<'a>>,
    key: (u8, &'a [u8]),
    key_identifier: Option<&'a [u8]>,
    /// Whether a part of the certificate is not well-formed.
    damaged: bool,
    /// Whether mbed TLS would accept the certificate, as far as this port checks it.
    mbedtls: bool,
}

impl Certificate<'_> {
    /// The RSA key `(n, e)` of the certificate, `None` if the key is not two integers.
    fn rsa_numbers(&self) -> Option<(BigInt, BigInt)> {
        if self.key.0 != 0 {
            return None;
        }
        let seq = der::read_all(self.key.1)?;
        let parts = seq.children()?;
        if !seq.is(0, true, der::SEQUENCE) || parts.len() != 2 {
            return None;
        }
        Some((der::integer(&parts[0])?, der::integer(&parts[1])?))
    }
}

fn certificate<'a>(tlv: &Tlv<'a>) -> R<Certificate<'a>> {
    let parts = need(tlv.children())?;
    if parts.len() != 3 {
        return Err(Unsupported);
    }
    let tbs = need(parts[0].children())?;
    let mut k = 0;
    if tbs.first().is_some_and(|t| t.is(2, true, 0)) {
        k += 1;
    }
    let field = |k: usize| -> R<Tlv<'a>> { need(tbs.get(k).copied()) };
    let serial_tlv = field(k)?;
    let serial = need(der::integer(&serial_tlv))?;
    let (signature_oid, _) = algorithm(&field(k + 1)?)?;
    // The checks of `mbedtls_x509_crt_parse_der` that matter here: a version from 1 to 3, a
    // known signature algorithm that is the same inside and outside of the signed part, and a
    // key of a known algorithm.
    let version = match tbs.first().filter(|t| t.is(2, true, 0)) {
        Some(v) => v.explicit().and_then(|i| der::integer(&i)).and_then(|i| i.to_i64()),
        None => Some(0),
    };
    let mut mbedtls = version.is_some_and(|v| (0..=2).contains(&v))
        && parts[1].raw == field(k + 1)?.raw
        && matches!(
            signature_oid.as_str(),
            "1.2.840.113549.1.1.4"
                | "1.2.840.113549.1.1.5"
                | "1.3.14.3.2.29"
                | "1.2.840.113549.1.1.14"
                | "1.2.840.113549.1.1.11"
                | "1.2.840.113549.1.1.12"
                | "1.2.840.113549.1.1.13"
                | "1.2.840.10045.4.1"
                | "1.2.840.10045.4.3.1"
                | "1.2.840.10045.4.3.2"
                | "1.2.840.10045.4.3.3"
                | "1.2.840.10045.4.3.4"
                | "1.2.840.113549.1.1.10"
        );
    let issuer = name(&field(k + 2)?)?;
    let validity = need(field(k + 3)?.children())?;
    if validity.len() != 2 {
        return Err(Unsupported);
    }
    let not_before = time_of(&validity[0])?;
    let not_after = time_of(&validity[1])?;
    let subject = name(&field(k + 4)?)?;
    let spki = need(field(k + 5)?.children())?;
    if spki.len() != 2 {
        return Err(Unsupported);
    }
    let (key_algorithm, key_parameters) = algorithm(&spki[0])?;
    let key = need(der::bit_string(&spki[1]))?;
    // A damaged extension leaves the certificate damaged: the reference decodes the rest of it
    // but shows no fingerprint, and LIEF (mbed TLS) rejects it.
    let extensions = || -> R<Option<&'a [u8]>> {
        let mut key_identifier = None;
        for item in &tbs[k + 6..] {
            if item.is(2, true, 3) {
                let extensions = need(item.explicit())?;
                for extension in need(extensions.children())? {
                    let fields = need(extension.children())?;
                    if fields.len() < 2 {
                        return Err(Unsupported);
                    }
                    let id = need(der::oid(&fields[0]))?;
                    let value = need(fields.last().copied())?;
                    if id == "2.5.29.14" && key_identifier.is_none() && value.is(0, false, der::OCTET_STRING) {
                        // `extnValue` is decoded as ANY: an OCTET STRING inside is its contents.
                        match der::read_all(value.body) {
                            Some(inner) if inner.is(0, false, der::OCTET_STRING) => key_identifier = Some(inner.body),
                            Some(_) => {}
                            None => key_identifier = Some(value.body),
                        }
                    }
                }
            }
        }
        Ok(key_identifier)
    };
    let (key_identifier, damaged) = match extensions() {
        Ok(key) => (key, false),
        Err(_) => (None, true),
    };
    mbedtls &= matches!(key_algorithm.as_str(), "1.2.840.113549.1.1.1" | "1.2.840.10045.2.1");
    Ok(Certificate {
        raw: tlv.raw,
        serial,
        serial_raw: serial_tlv.body,
        issuer,
        subject,
        not_before,
        not_after,
        key_algorithm,
        key_parameters,
        key,
        key_identifier,
        damaged,
        mbedtls,
    })
}

/// `SignerIdentifier`.
#[derive(Debug)]
enum Sid<'a> {
    IssuerSerial { issuer: Name<'a>, serial: BigInt, serial_raw: &'a [u8] },
    KeyIdentifier(&'a [u8]),
}

/// An attribute: its type and its values.
#[derive(Debug, Clone)]
struct Attribute<'a> {
    kind: String,
    values: Vec<Tlv<'a>>,
}

fn attributes<'a>(tlv: &Tlv<'a>) -> R<Vec<Attribute<'a>>> {
    let mut out = Vec::new();
    for item in need(tlv.children())? {
        let parts = need(item.children())?;
        if !item.is(0, true, der::SEQUENCE) || parts.len() != 2 || !parts[1].is(0, true, der::SET) {
            return Err(Unsupported);
        }
        out.push(Attribute { kind: need(der::oid(&parts[0]))?, values: need(parts[1].children())? });
    }
    Ok(out)
}

/// A `SignerInfo`.
#[derive(Debug)]
struct Signer<'a> {
    version: BigInt,
    sid: Sid<'a>,
    digest_algorithm: String,
    /// Whether the digest algorithm and the signature algorithm have no parameters or NULL
    /// ones, which `mbedtls_asn1_get_alg_null` requires.
    digest_null: bool,
    signature_null: bool,
    signed: Option<(Tlv<'a>, Vec<Attribute<'a>>)>,
    signature_algorithm: (String, Option<Tlv<'a>>),
    signature: &'a [u8],
    unsigned: Option<(Tlv<'a>, Vec<Attribute<'a>>)>,
    /// The first counter-signature or token among the unsigned attributes, decoded.
    stamp: Option<Stamp<'a>>,
}

/// The source of the timestamp of a signer (`_timestamp`).
#[derive(Debug)]
enum Stamp<'a> {
    /// The attribute has no values.
    Empty,
    Counter(Box<Signer<'a>>),
    Token(Box<Message<'a>>),
}

fn signer<'a>(tlv: &Tlv<'a>) -> R<Signer<'a>> {
    let parts = need(tlv.children())?;
    if !tlv.is(0, true, der::SEQUENCE) || parts.len() < 5 {
        return Err(Unsupported);
    }
    let version = need(der::integer(&parts[0]))?;
    let sid = if parts[1].is(0, true, der::SEQUENCE) {
        let fields = need(parts[1].children())?;
        if fields.len() != 2 {
            return Err(Unsupported);
        }
        Sid::IssuerSerial {
            issuer: name(&fields[0])?,
            serial: need(der::integer(&fields[1]))?,
            serial_raw: fields[1].body,
        }
    } else if parts[1].is(2, false, 0) {
        Sid::KeyIdentifier(parts[1].body)
    } else {
        return Err(Unsupported);
    };
    let (digest_algorithm, _) = algorithm(&parts[2])?;
    let digest_null = null_parameters(&parts[2]);
    let mut k = 3;
    let mut signed = None;
    if parts[k].is(2, true, 0) {
        signed = Some((parts[k], attributes(&parts[k])?));
        k += 1;
    }
    let signature_algorithm = algorithm(&need(parts.get(k).copied())?)?;
    let signature_null = null_parameters(&parts[k]);
    let signature = need(parts.get(k + 1).copied())?;
    if !signature.is(0, false, der::OCTET_STRING) {
        return Err(Unsupported);
    }
    let mut unsigned = None;
    if let Some(u) = parts.get(k + 2) {
        if !u.is(2, true, 1) || parts.len() > k + 3 {
            return Err(Unsupported);
        }
        unsigned = Some((*u, attributes(u)?));
    }
    let mut stamp = None;
    for attribute in unsigned.iter().flat_map(|(_, a)| a.iter()) {
        let token = match attribute.kind.as_str() {
            "1.2.840.113549.1.9.6" => false,
            "1.2.840.113549.1.9.16.2.14" | "1.3.6.1.4.1.311.3.3.1" => true,
            _ => continue,
        };
        stamp = Some(match attribute.values.first() {
            None => Stamp::Empty,
            Some(value) if token => Stamp::Token(Box::new(message(value.raw)?)),
            Some(value) => Stamp::Counter(Box::new(signer(value)?)),
        });
        break;
    }
    Ok(Signer {
        version,
        sid,
        digest_algorithm,
        digest_null,
        signature_null,
        signed,
        signature_algorithm,
        signature: signature.body,
        unsigned,
        stamp,
    })
}

/// A decoded ContentInfo whose content is read as SignedData (`SignedMessage`).
#[derive(Debug)]
struct Message<'a> {
    raw: &'a [u8],
    /// The type that the ContentInfo names.
    outer_type: String,
    content_type: Option<String>,
    /// The bytes of the encapsulated content, `None` if there are none.
    content: Option<&'a [u8]>,
    /// The element inside `[0]` of the encapsulated content.
    encapsulated: Option<Tlv<'a>>,
    signers: Vec<Signer<'a>>,
    certificates: Vec<Certificate<'a>>,
    /// The number of certificates that LIEF reads.
    lief_certificates: usize,
    version: BigInt,
    digest_algorithms: Vec<String>,
    /// For each digest algorithm, whether LIEF reads it (see [`null_parameters`]).
    digest_nulls: Vec<bool>,
    encap: Tlv<'a>,
}

fn message<'a>(data: &'a [u8]) -> R<Message<'a>> {
    let (info, _) = need(der::read(data))?;
    let parts = need(info.children())?;
    if !info.is(0, true, der::SEQUENCE) || parts.len() != 2 {
        return Err(Unsupported);
    }
    let outer_type = need(der::oid(&parts[0]))?;
    if !parts[1].is(2, true, 0) {
        return Err(Unsupported);
    }
    let signed_data = need(parts[1].explicit())?;
    let fields = need(signed_data.children())?;
    if !signed_data.is(0, true, der::SEQUENCE) || fields.len() < 4 {
        return Err(Unsupported);
    }
    let version = need(der::integer(&fields[0]))?;
    if !fields[1].is(0, true, der::SET) {
        return Err(Unsupported);
    }
    let mut digest_algorithms = Vec::new();
    let mut digest_nulls = Vec::new();
    for alg in need(fields[1].children())? {
        digest_algorithms.push(algorithm(&alg)?.0);
        digest_nulls.push(null_parameters(&alg));
    }
    let encap = fields[2];
    let encap_fields = need(encap.children())?;
    if !encap.is(0, true, der::SEQUENCE) || encap_fields.is_empty() || encap_fields.len() > 2 {
        return Err(Unsupported);
    }
    let content_type = Some(need(der::oid(&encap_fields[0]))?);
    let mut content = None;
    let mut encapsulated = None;
    if let Some(e) = encap_fields.get(1) {
        if !e.is(2, true, 0) {
            return Err(Unsupported);
        }
        let inner = need(e.explicit())?;
        if inner.constructed && inner.is_universal(der::OCTET_STRING) {
            return Err(Unsupported);
        }
        content = Some(inner.body);
        encapsulated = Some(inner);
    }
    let mut k = 3;
    let mut certificates = Vec::new();
    let mut lief_certificates = None;
    if fields[k].is(2, true, 0) {
        for item in need(fields[k].children())? {
            // A certificate that is not well-formed is left out; LIEF (mbed TLS) stops reading
            // certificates at the first one that it cannot parse.
            match certificate(&item) {
                Ok(c) => {
                    if c.damaged || !c.mbedtls {
                        lief_certificates.get_or_insert(certificates.len());
                    }
                    certificates.push(c);
                }
                Err(_) => {
                    lief_certificates.get_or_insert(certificates.len());
                }
            }
        }
        k += 1;
    }
    let lief_certificates = lief_certificates.unwrap_or(certificates.len());
    if fields.get(k).is_some_and(|f| f.is(2, true, 1)) {
        k += 1;
    }
    let set = need(fields.get(k).copied())?;
    if !set.is(0, true, der::SET) || fields.len() != k + 1 {
        return Err(Unsupported);
    }
    let mut signers = Vec::new();
    for item in need(set.children())? {
        signers.push(signer(&item)?);
    }
    Ok(Message {
        raw: info.raw,
        outer_type,
        content_type,
        content,
        encapsulated,
        signers,
        certificates,
        lief_certificates,
        version,
        digest_algorithms,
        digest_nulls,
        encap,
    })
}

// ---------------------------------------------------------------------------------------------
// The checks of `refinery.lib.asn1.signatures`.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Check {
    ContentType,
    ContentDigest,
    Signature,
    Timestamp,
    Validity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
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
    fn name(self) -> &'static str {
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
enum Role {
    Signer,
    CounterSignature,
    Token,
}

/// The certificates of a message and of the messages that enclose it.
struct Certificates<'m, 'a> {
    chain: Vec<&'m [Certificate<'a>]>,
}

impl<'m, 'a> Certificates<'m, 'a> {
    /// `_signer_certificate`.
    fn lookup(&self, sid: &Sid) -> Option<&'m Certificate<'a>> {
        for table in &self.chain {
            let found = match sid {
                Sid::KeyIdentifier(key) => table.iter().find(|c| c.key_identifier == Some(*key)),
                Sid::IssuerSerial { issuer, serial, .. } => {
                    table.iter().find(|c| c.issuer.raw == issuer.raw && &c.serial == serial)
                }
            };
            if found.is_some() {
                return found;
            }
        }
        None
    }
}

/// What a signer signs.
struct Content<'a> {
    kind: Option<String>,
    octets: Option<&'a [u8]>,
    failure: Option<Failure>,
}

struct Timestamp<'m, 'a> {
    verdict: Option<Verdict<'m, 'a>>,
    bound: bool,
}

struct Verdict<'m, 'a> {
    signer: Option<&'m Signer<'a>>,
    certificate: Option<&'m Certificate<'a>>,
    outcomes: Vec<(Check, Option<Failure>)>,
    time: Option<Time>,
    timestamp: Option<Box<Timestamp<'m, 'a>>>,
}

impl Verdict<'_, '_> {
    fn verified(&self) -> bool {
        self.outcomes.iter().any(|(c, _)| *c == Check::Signature) && self.outcomes.iter().all(|(_, f)| f.is_none())
    }

    fn failures(&self) -> impl Iterator<Item = (Check, Failure)> + '_ {
        self.outcomes.iter().filter_map(|(c, f)| f.map(|f| (*c, f)))
    }

    fn outcome(&self, check: Check) -> Option<Option<Failure>> {
        self.outcomes.iter().find(|(c, _)| *c == check).map(|(_, f)| *f)
    }

    /// `signing_time`.
    fn signing_time(&self) -> Option<&Time> {
        if let Some(stamp) = &self.timestamp {
            if let Some(v) = &stamp.verdict {
                if v.time.is_some() {
                    return v.time.as_ref();
                }
            }
        }
        self.time.as_ref()
    }
}

fn set(outcomes: &mut Vec<(Check, Option<Failure>)>, check: Check, failure: Option<Failure>) {
    dict_set(outcomes, check, failure);
}

/// `_single`: the value of the only attribute of the type, if it has exactly one value.
fn single<'x, 'a>(attributes: &'x [Attribute<'a>], kind: &str) -> Option<&'x Tlv<'a>> {
    let found: Vec<&Attribute> = attributes.iter().filter(|a| a.kind == kind).collect();
    match found.as_slice() {
        [one] if one.values.len() == 1 => Some(&one.values[0]),
        _ => None,
    }
}

/// `_own_time`.
fn own_time(signer: &Signer) -> R<Option<Time>> {
    let Some((_, attributes)) = &signer.signed else { return Ok(None) };
    for attribute in attributes {
        if attribute.kind == "1.2.840.113549.1.9.5" {
            if let Some(value) = attribute.values.first() {
                return Ok(Some(need(der::time(value))?));
            }
        }
    }
    Ok(None)
}

const MAX_RSA_MODULUS_BITS: u64 = 16384;
const MAX_RSA_EXPONENT_BITS: u64 = 64;
const MAX_RSA_SMALL_MODULUS_BITS: u64 = 3072;

/// The scheme of a signature algorithm and the digest that it implies.
fn signature_scheme(oid: &str) -> Option<(&'static str, Option<&'static str>)> {
    Some(match oid {
        "1.2.840.113549.1.1.1" => ("PKCS1", None),
        "1.2.840.113549.1.1.4" => ("PKCS1", Some("1.2.840.113549.2.5")),
        "1.2.840.113549.1.1.5" => ("PKCS1", Some("1.3.14.3.2.26")),
        "1.3.14.3.2.29" => ("PKCS1", Some("1.3.14.3.2.26")),
        "1.2.840.113549.1.1.14" => ("PKCS1", Some("2.16.840.1.101.3.4.2.4")),
        "1.2.840.113549.1.1.11" => ("PKCS1", Some("2.16.840.1.101.3.4.2.1")),
        "1.2.840.113549.1.1.12" => ("PKCS1", Some("2.16.840.1.101.3.4.2.2")),
        "1.2.840.113549.1.1.13" => ("PKCS1", Some("2.16.840.1.101.3.4.2.3")),
        "1.2.840.113549.1.1.10" => ("PSS", None),
        "1.2.840.10045.2.1" => ("ECDSA", None),
        "1.2.840.10045.4.1" => ("ECDSA", Some("1.3.14.3.2.26")),
        "1.2.840.10045.4.3.1" => ("ECDSA", Some("2.16.840.1.101.3.4.2.4")),
        "1.2.840.10045.4.3.2" => ("ECDSA", Some("2.16.840.1.101.3.4.2.1")),
        "1.2.840.10045.4.3.3" => ("ECDSA", Some("2.16.840.1.101.3.4.2.2")),
        "1.2.840.10045.4.3.4" => ("ECDSA", Some("2.16.840.1.101.3.4.2.3")),
        "1.2.840.10040.4.1" => ("DSA", None),
        "1.2.840.10040.4.3" => ("DSA", Some("1.3.14.3.2.26")),
        "2.16.840.1.101.3.4.3.1" => ("DSA", Some("2.16.840.1.101.3.4.2.4")),
        "2.16.840.1.101.3.4.3.2" => ("DSA", Some("2.16.840.1.101.3.4.2.1")),
        _ => return None,
    })
}

/// The outcome of `_verify`: `Ok(None)` if valid, `Ok(Some(failure))` for a failure (raised or
/// returned), `Err` if this port cannot tell.
fn verify(signer: &Signer, certificate: &Certificate, digest_name: &str, message: &[&[u8]], bare: bool) -> R<Option<Failure>> {
    let (algorithm, parameters) = &signer.signature_algorithm;
    let Some((scheme, implied)) = signature_scheme(algorithm) else { return Ok(Some(Failure::AlgorithmUnsupported)) };
    if let Some(implied) = implied {
        if implied != digest_name {
            return Ok(Some(Failure::AlgorithmsInconsistent));
        }
    }
    let allowed: &[&str] = match scheme {
        "PKCS1" => &["1.2.840.113549.1.1.1"],
        "PSS" => &["1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10"],
        "ECDSA" => &["1.2.840.10045.2.1"],
        _ => &["1.2.840.10040.4.1"],
    };
    if !allowed.contains(&certificate.key_algorithm.as_str()) {
        return Ok(Some(Failure::AlgorithmsInconsistent));
    }
    let _ = &certificate.key_parameters;
    let digest = need(Digest::from_oid(digest_name))?;
    let hashed = digest.hash_parts(message);
    if scheme != "PKCS1" && scheme != "PSS" {
        // ECDSA and DSA are not ported.
        return Err(Unsupported);
    }
    let key = match rsa_numbers(certificate) {
        Ok(key) => key,
        Err(failure) => return Ok(Some(failure)),
    };
    if scheme == "PKCS1" {
        let valid = crypto::pkcs1_refinery(&key, digest, &hashed, signer.signature, bare);
        return Ok((!valid).then_some(Failure::SignatureInvalid));
    }
    let (hashing, masking, salt) = match pss_digests(parameters.as_ref()) {
        Ok(v) => v,
        Err(failure) => return Ok(Some(failure)),
    };
    if hashing != digest_name {
        return Ok(Some(Failure::AlgorithmsInconsistent));
    }
    let mask = need(Digest::from_oid(&masking))?;
    let valid = crypto::pss_verify(&key, digest, mask, salt, &hashed, signer.signature);
    Ok((!valid).then_some(Failure::SignatureInvalid))
}

/// `_rsa_numbers`.
fn rsa_numbers(certificate: &Certificate) -> Result<RsaKey, Failure> {
    let (n, e) = certificate.rsa_numbers().ok_or(Failure::Malformed)?;
    let size = if n.is_negative() { (-n.clone()).bits() } else { n.bits() };
    let e_bits = if e.is_negative() { (-e.clone()).bits() } else { e.bits() };
    if size > MAX_RSA_MODULUS_BITS || (size > MAX_RSA_SMALL_MODULUS_BITS && e_bits > MAX_RSA_EXPONENT_BITS) {
        return Err(Failure::KeyTooLarge);
    }
    if n < BigInt::from(3) || !(BigInt::from(1) < e && e < n) {
        return Err(Failure::Malformed);
    }
    Ok(RsaKey { n: crypto::unsigned(&n).ok_or(Failure::Malformed)?, e: crypto::unsigned(&e).ok_or(Failure::Malformed)? })
}

/// `_pss_digests`.
fn pss_digests(parameters: Option<&Tlv>) -> Result<(String, String, usize), Failure> {
    const SHA1: &str = "1.3.14.3.2.26";
    let Some(parameters) = parameters else { return Ok((SHA1.into(), SHA1.into(), 20)) };
    if parameters.is_universal(der::NULL) {
        return Err(Failure::Malformed);
    }
    let fields = parameters.children().ok_or(Failure::Malformed)?;
    if !parameters.is(0, true, der::SEQUENCE) {
        return Err(Failure::Malformed);
    }
    let mut digest = SHA1.to_string();
    let mut mask = SHA1.to_string();
    let mut salt: Option<BigInt> = Some(BigInt::from(20));
    let mut trailer = BigInt::from(1);
    for field in fields {
        let inner = field.explicit().ok_or(Failure::Malformed)?;
        match (field.class, field.number) {
            (2, 0) => digest = algorithm(&inner).map_err(|_| Failure::Malformed)?.0,
            (2, 1) => {
                let (generator, params) = algorithm(&inner).map_err(|_| Failure::Malformed)?;
                if generator != "1.2.840.113549.1.1.8" {
                    return Err(Failure::AlgorithmUnsupported);
                }
                mask = algorithm(&params.ok_or(Failure::Malformed)?).map_err(|_| Failure::Malformed)?.0;
            }
            (2, 2) => salt = der::integer(&inner),
            (2, 3) => trailer = der::integer(&inner).ok_or(Failure::Malformed)?,
            _ => return Err(Failure::Malformed),
        }
    }
    let salt = salt.filter(|s| !s.is_negative()).ok_or(Failure::Malformed)?;
    if trailer != BigInt::from(1) || Digest::from_oid(&digest).is_none() || Digest::from_oid(&mask).is_none() {
        return Err(Failure::AlgorithmUnsupported);
    }
    Ok((digest, mask, salt.to_usize().ok_or(Failure::Malformed)?))
}

/// `_check_signature`.
fn check_signature(
    signer: &Signer,
    role: Role,
    certificate: Option<&Certificate>,
    content: &Content,
    outcomes: &mut Vec<(Check, Option<Failure>)>,
) -> R<()> {
    let refuse = |outcomes: &mut Vec<(Check, Option<Failure>)>, failure: Failure| set(outcomes, Check::Signature, Some(failure));
    let digest_name = signer.digest_algorithm.as_str();
    let Some(digest) = Digest::from_oid(digest_name) else {
        refuse(outcomes, Failure::AlgorithmUnsupported);
        return Ok(());
    };
    let mut prefix_and_body: Vec<&[u8]> = Vec::new();
    let mut owned = Vec::new();
    match &signer.signed {
        None => match content.octets {
            None => {
                refuse(outcomes, content.failure.unwrap_or(Failure::ContentMissing));
                return Ok(());
            }
            Some(octets) => prefix_and_body.push(octets),
        },
        Some((element, signed)) => {
            if role != Role::CounterSignature {
                let failure = match &content.kind {
                    None => Some(Failure::Malformed),
                    Some(kind) => {
                        let named = single(signed, "1.2.840.113549.1.9.3").and_then(der::oid);
                        if named.as_deref() != Some(kind.as_str()) {
                            Some(Failure::ContentTypeMismatch)
                        } else {
                            None
                        }
                    }
                };
                set(outcomes, Check::ContentType, failure);
            }
            match single(signed, "1.2.840.113549.1.9.4").filter(|t| t.is(0, false, der::OCTET_STRING)) {
                None => set(outcomes, Check::ContentDigest, Some(Failure::ContentDigestMissing)),
                Some(named) => {
                    if let Some(failure) = content.failure {
                        set(outcomes, Check::ContentDigest, Some(failure));
                    } else if let Some(octets) = content.octets {
                        let matches = digest.hash(octets) == named.body;
                        set(outcomes, Check::ContentDigest, (!matches).then_some(Failure::ContentDigestMismatch));
                    }
                }
            }
            owned.push(0x31u8);
            prefix_and_body.push(&owned);
            prefix_and_body.push(&element.raw[1..]);
        }
    }
    let Some(certificate) = certificate else {
        refuse(outcomes, Failure::CertificateMissing);
        return Ok(());
    };
    let outcome = verify(signer, certificate, digest_name, &prefix_and_body, role == Role::CounterSignature)?;
    set(outcomes, Check::Signature, outcome);
    Ok(())
}

/// `_validity`.
fn validity(certificate: &Certificate, moment: &der::Moment) -> Option<Failure> {
    let (Some(start), Some(end)) = (certificate.not_before.zoned(), certificate.not_after.zoned()) else {
        return Some(Failure::Malformed);
    };
    let m = moment.utc_micros();
    if start.utc_micros() <= m && m <= end.utc_micros() {
        None
    } else {
        Some(Failure::OutsideValidity)
    }
}

/// `_verdict`.
fn verdict<'m, 'a>(
    signer: Option<&'m Signer<'a>>,
    role: Role,
    certificates: &Certificates<'m, 'a>,
    content: &Content<'a>,
    token_time: Option<Time>,
    sole: bool,
) -> R<Verdict<'m, 'a>> {
    let mut outcomes = Vec::new();
    let time = if role != Role::Token {
        match signer {
            Some(s) => own_time(s)?,
            None => None,
        }
    } else {
        token_time
    };
    let mut timestamp = None;
    if role == Role::Signer {
        if let Some(s) = signer {
            if let Some(stamp) = find_timestamp(s, certificates)? {
                set(&mut outcomes, Check::Timestamp, if stamps(&stamp) { None } else { Some(Failure::TimestampInvalid) });
                timestamp = Some(Box::new(stamp));
            }
        }
    }
    let certificate = signer.and_then(|s| certificates.lookup(&s.sid));
    match signer {
        None => set(&mut outcomes, Check::Signature, Some(Failure::Malformed)),
        Some(_) if !sole => set(&mut outcomes, Check::Signature, Some(Failure::Malformed)),
        Some(s) => check_signature(s, role, certificate, content, &mut outcomes)?,
    }
    let mut result = Verdict { signer, certificate, outcomes, time, timestamp };
    let signing_time = result.signing_time().cloned();
    let own_is_signing =
        result.timestamp.as_ref().is_none_or(|stamp| stamp.verdict.as_ref().is_none_or(|v| v.time.is_none()));
    if let Some(signing_time) = signing_time {
        match signing_time.zoned() {
            None => {
                if own_is_signing {
                    set(&mut result.outcomes, Check::Validity, Some(Failure::TimeMalformed));
                }
            }
            Some(moment) => {
                if let Some(c) = certificate {
                    set(&mut result.outcomes, Check::Validity, validity(c, &moment));
                }
            }
        }
    }
    Ok(result)
}

/// `_stamps`.
fn stamps(stamp: &Timestamp) -> bool {
    stamp.bound && stamp.verdict.as_ref().is_some_and(|v| v.verified() && v.time.is_some())
}

/// `_timestamp`.
fn find_timestamp<'m, 'a>(signer: &'m Signer<'a>, certificates: &Certificates<'m, 'a>) -> R<Option<Timestamp<'m, 'a>>> {
    let signature = signer.signature;
    Ok(match &signer.stamp {
        None => None,
        Some(Stamp::Empty) => Some(Timestamp { verdict: None, bound: false }),
        Some(Stamp::Counter(cs)) => {
            let content = Content { kind: None, octets: Some(signature), failure: None };
            let v = verdict(Some(cs), Role::CounterSignature, certificates, &content, None, true)?;
            Some(Timestamp { verdict: Some(v), bound: true })
        }
        Some(Stamp::Token(token)) => Some(token_timestamp(token, signature, certificates)?),
    })
}

/// `_token`.
fn token_timestamp<'m, 'a>(
    token: &'m Message<'a>,
    signature: &[u8],
    certificates: &Certificates<'m, 'a>,
) -> R<Timestamp<'m, 'a>> {
    let tst = token.content_type.as_deref() == Some("1.2.840.113549.1.9.16.1.4");
    let info = match (tst, token.encapsulated) {
        (true, Some(inner)) if inner.is(0, false, der::OCTET_STRING) => der::read_all(inner.body),
        _ => None,
    };
    let Some(info) = info.filter(|i| i.is(0, true, der::SEQUENCE)) else {
        return Ok(Timestamp { verdict: None, bound: false });
    };
    let fields = need(info.children())?;
    // TSTInfo ::= SEQUENCE { version, policy, messageImprint, serialNumber, genTime, ... }
    if fields.len() < 5 {
        return Err(Unsupported);
    }
    let imprint = fields[2];
    let gen_time = time_of(&fields[4])?;
    let mut chain = vec![token.certificates.as_slice()];
    chain.extend(certificates.chain.iter().copied());
    let inner = Certificates { chain };
    let content = Content { kind: token.content_type.clone(), octets: token.content, failure: None };
    let signer = token.signers.first();
    let v = verdict(signer, Role::Token, &inner, &content, Some(gen_time), token.signers.len() == 1)?;
    let mut bound = false;
    if let Some(parts) = imprint.children().filter(|p| p.len() == 2 && imprint.is(0, true, der::SEQUENCE)) {
        if let Ok((name, _)) = algorithm(&parts[0]) {
            if let Some(digest) = Digest::from_oid(&name) {
                if parts[1].is(0, false, der::OCTET_STRING) {
                    bound = digest.hash(signature) == parts[1].body;
                }
            }
        }
    }
    Ok(Timestamp { verdict: Some(v), bound })
}

// ---------------------------------------------------------------------------------------------
// `describe_signature`.

/// `_issuer_name`.
fn issuer_name(v: &Verdict) -> Option<Json> {
    if let Some(c) = v.certificate {
        return c.issuer.get("commonName").cloned();
    }
    match v.signer.map(|s| &s.sid) {
        Some(Sid::IssuerSerial { issuer, .. }) => issuer.get("commonName").cloned(),
        _ => None,
    }
}

fn failure_names<'x>(v: &'x Verdict, skip_timestamp: bool) -> impl Iterator<Item = &'static str> + 'x {
    v.failures().filter(move |(c, _)| !(skip_timestamp && *c == Check::Timestamp)).map(|(_, f)| f.name())
}

/// `_signature_flags`.
fn signature_flags(v: &Verdict) -> Vec<String> {
    let mut flags: Vec<String> = failure_names(v, true).map(|f| format!("SIGNER_{}", f)).collect();
    if let Some(stamp) = &v.timestamp {
        if matches!(v.outcome(Check::Timestamp), Some(Some(_))) {
            match &stamp.verdict {
                None => flags.push("TIMESTAMP_MALFORMED".into()),
                Some(sv) => {
                    if !stamp.bound {
                        flags.push("TIMESTAMP_NOT_BOUND".into());
                    }
                    flags.extend(failure_names(sv, false).map(|f| format!("TIMESTAMP_{}", f)));
                    if sv.time.is_none() {
                        flags.push("TIMESTAMP_TIME_MISSING".into());
                    }
                }
            }
        }
    }
    let mut seen: Vec<String> = Vec::new();
    for flag in flags {
        if !seen.contains(&flag) {
            seen.push(flag);
        }
    }
    seen
}

/// `_signing_time_info`.
fn signing_time_info(v: &Verdict) -> Dict {
    let mut info: Dict = Vec::new();
    let Some(time) = v.signing_time() else { return info };
    info.push(("Timestamp".into(), Json::Str(time.isoformat())));
    let mut shown = v;
    let mut stamped = false;
    if let Some(stamp) = &v.timestamp {
        if let Some(sv) = &stamp.verdict {
            if sv.time.is_some() {
                shown = sv;
                stamped = true;
            }
        }
    }
    if let Some(issuer) = issuer_name(shown) {
        info.push(("TimestampIssuer".into(), issuer));
    }
    if stamped {
        if let Some(own) = &v.time {
            info.push(("SigningTime".into(), Json::Str(own.isoformat())));
        }
    }
    info.push(("TimestampVerified".into(), Json::Bool(v.verified())));
    let flags = signature_flags(v);
    if !flags.is_empty() {
        info.push(("TimestampFlags".into(), Json::Array(flags.into_iter().map(Json::Str).collect())));
    }
    info
}

/// `_serial`.
fn serial_text(number: &BigInt) -> String {
    let mut n = number.clone();
    if n.is_negative() {
        let bits = (!n.clone()).bits() as usize;
        n += BigInt::from(1) << (8 * ((bits + 8) / 8));
    }
    if n.is_zero() {
        return String::new();
    }
    hex_lower(&n.magnitude().to_bytes_be())
}

/// `_spc_value` of a decoded SpcString.
fn spc_string(tlv: &Tlv) -> R<Json> {
    // unicode [0] IMPLICIT BMPString, ascii [1] IMPLICIT IA5String
    let number = match (tlv.class, tlv.constructed, tlv.number) {
        (2, false, 0) => 30,
        (2, false, 1) => 22,
        _ => return Err(Unsupported),
    };
    Ok(match need(der::string(number, tlv.body))? {
        Ok(text) => Json::Str(text),
        Err(bytes) => Json::Str(hex_upper(&bytes)),
    })
}

/// `_spc_value` of a decoded SpcLink; monikers are not supported.
fn spc_link(tlv: &Tlv) -> R<Json> {
    match (tlv.class, tlv.constructed, tlv.number) {
        (2, false, 0) => Ok(match need(der::string(22, tlv.body))? {
            Ok(text) => Json::Str(text),
            Err(bytes) => Json::Str(hex_upper(&bytes)),
        }),
        (2, true, 2) => spc_string(&need(tlv.explicit())?),
        _ => Err(Unsupported),
    }
}

/// `_program_info`.
fn program_info(signer: &Signer) -> R<Dict> {
    let mut info: Dict = Vec::new();
    let Some((_, attributes)) = &signer.signed else { return Ok(info) };
    for attribute in attributes {
        if attribute.kind != "1.3.6.1.4.1.311.2.1.12" {
            continue;
        }
        let Some(value) = attribute.values.first() else { continue };
        let fields = need(value.children())?;
        if !value.is(0, true, der::SEQUENCE) {
            return Err(Unsupported);
        }
        for field in fields {
            match (field.class, field.constructed, field.number) {
                (2, true, 0) => dict_set(&mut info, "ProgramName".into(), spc_string(&need(field.explicit())?)?),
                (2, true, 1) => dict_set(&mut info, "MoreInfo".into(), spc_link(&need(field.explicit())?)?),
                _ => return Err(Unsupported),
            }
        }
    }
    Ok(info)
}

/// `_certificate_info`.
fn certificate_info(certificate: &Certificate, signer: &Signer) -> R<Dict> {
    let mut info: Dict = Vec::new();
    let subject = &certificate.subject;
    if let Some(v) = subject.get("commonName") {
        info.push(("Subject".into(), v.clone()));
    }
    if let Some(v) = subject.get("emailAddress") {
        info.push(("SubjectEmail".into(), v.clone()));
    }
    let mut location: Vec<String> = Vec::new();
    for key in ["localityName", "stateOrProvinceName", "countryName"] {
        match subject.get(key) {
            None => {}
            Some(v) if !v.truthy() => {}
            Some(Json::Str(s)) => location.push(s.clone()),
            Some(_) => return Err(Unsupported),
        }
    }
    if !location.is_empty() {
        info.push(("SubjectLocation".into(), Json::Str(location.join(", "))));
    }
    if let Some(v) = subject.get("organizationName") {
        info.push(("SubjectOrg".into(), v.clone()));
    }
    for (k, v) in program_info(signer)? {
        dict_set(&mut info, k, v);
    }
    info.push(("ValidSince".into(), Json::Str(certificate.not_before.isoformat())));
    info.push(("ValidUntil".into(), Json::Str(certificate.not_after.isoformat())));
    info.push(("Serial".into(), Json::Str(serial_text(&certificate.serial))));
    if let Some(v) = certificate.issuer.get("commonName") {
        info.push(("Issuer".into(), v.clone()));
    }
    if let Some(v) = certificate.issuer.get("organizationName") {
        info.push(("IssuerOrg".into(), v.clone()));
    }
    if !certificate.damaged {
        use sha1::Digest as _;
        info.push(("Fingerprint".into(), Json::Str(hex_lower(&sha1::Sha1::digest(certificate.raw)))));
    }
    Ok(info)
}

/// `describe_signature`.
fn describe(m: &Message) -> R<Dict> {
    let mut info: Dict = Vec::new();
    let certificates = Certificates { chain: vec![m.certificates.as_slice()] };
    if let Some(first) = m.signers.first() {
        let content = Content { kind: m.content_type.clone(), octets: m.content, failure: None };
        let v = verdict(Some(first), Role::Signer, &certificates, &content, None, true)?;
        for (k, value) in signing_time_info(&v) {
            dict_set(&mut info, k, value);
        }
    }
    let mut shown: Vec<*const Certificate> = Vec::new();
    let mut list: Vec<Dict> = Vec::new();
    for s in &m.signers {
        let Some(c) = certificates.lookup(&s.sid) else { continue };
        if shown.contains(&(c as *const Certificate)) {
            continue;
        }
        shown.push(c);
        list.push(certificate_info(c, s)?);
    }
    if list.len() == 1 {
        for (k, v) in list.pop().unwrap_or_default() {
            dict_set(&mut info, k, v);
        }
    } else if !list.is_empty() {
        dict_set(&mut info, "Signer".into(), Json::Array(list.into_iter().map(Json::Object).collect()));
    }
    Ok(info)
}

/// What `data | pesig` yields first: `None` where it raises or yields nothing.
fn pesig(data: &[u8]) -> Option<&[u8]> {
    let binary = pe::parse(data, &ParserConfig::FAST)?;
    let security = binary.data_directory(DirectoryType::CertificateTable)?;
    let (rva, size) = (security.rva as i128, security.size as i128);
    if rva == 0 || size == 0 {
        return None;
    }
    let header = py_slice(data, rva, rva + 8);
    if header.len() < 8 {
        return None;
    }
    let length = u32::from_le_bytes([header[0], header[1], header[2], header[3]]) as i128;
    let signature = py_slice(data, rva + 8, rva + 8 + size);
    if signature.len() as i128 + 8 != length {
        return None;
    }
    Some(signature)
}

// ---------------------------------------------------------------------------------------------
// LIEF: `SignatureParser` for well-formed signatures, `Signature::check` and
// `Binary::verify_signature`.

/// `LIEF::PE::ALGORITHMS` as far as the checks distinguish them.
fn lief_algorithm(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "2.16.840.1.101.3.4.2.3" => "SHA_512",
        "2.16.840.1.101.3.4.2.2" => "SHA_384",
        "2.16.840.1.101.3.4.2.1" => "SHA_256",
        "1.3.14.3.2.26" => "SHA_1",
        "1.2.840.113549.2.5" => "MD5",
        "1.2.840.113549.2.4" => "MD4",
        "1.2.840.113549.2.2" => "MD2",
        "1.2.840.113549.1.1.1" => "RSA",
        "1.2.840.10045.2.1" => "EC",
        "1.2.840.113549.1.1.4" => "MD5_RSA",
        "1.2.840.10040.4.3" => "SHA1_DSA",
        "1.2.840.113549.1.1.5" => "SHA1_RSA",
        "1.2.840.113549.1.1.11" => "SHA_256_RSA",
        "1.2.840.113549.1.1.12" => "SHA_384_RSA",
        "1.2.840.113549.1.1.13" => "SHA_512_RSA",
        "1.2.840.10045.4.1" => "SHA1_ECDSA",
        "1.2.840.10045.4.3.2" => "SHA_256_ECDSA",
        "1.2.840.10045.4.3.3" => "SHA_384_ECDSA",
        "1.2.840.10045.4.3.4" => "SHA_512_ECDSA",
        _ => return None,
    })
}

/// The digest that `Signature::hash` and `authentihash` compute for a LIEF algorithm.
fn lief_digest(algorithm: Option<&str>) -> Option<Digest> {
    match algorithm? {
        "SHA_512" => Some(Digest::Sha512),
        "SHA_384" => Some(Digest::Sha384),
        "SHA_256" => Some(Digest::Sha256),
        "SHA_1" => Some(Digest::Sha1),
        "MD5" => Some(Digest::Md5),
        _ => None,
    }
}

fn lief_hash(algorithm: Option<&str>, data: &[u8]) -> Vec<u8> {
    lief_digest(algorithm).map(|d| d.hash(data)).unwrap_or_default()
}

/// A date as mbed TLS keeps it: year, month, day, hour, minute, second.
type Date = [i64; 6];

fn lief_date(time: &Time) -> R<Date> {
    let m = need(time.moment)?;
    Ok([m.year, m.month as i64, m.day as i64, m.hour as i64, m.minute as i64, m.second as i64])
}

/// A signer as LIEF parses it.
struct LiefSigner<'m, 'a> {
    signer: &'m Signer<'a>,
    digest: Option<&'static str>,
    auth: Option<(&'a [u8], &'m [Attribute<'a>])>,
}

impl<'m, 'a> LiefSigner<'m, 'a> {
    /// `parse_signer_infos` for one signer: `Err(false)` where it stops before the signer,
    /// `Err(true)` where it fails altogether.
    fn new(signer: &'m Signer<'a>) -> Result<Self, bool> {
        if signer.version != BigInt::from(1) || !matches!(signer.sid, Sid::IssuerSerial { .. }) || !signer.digest_null {
            return Err(false);
        }
        if !signer.signature_null {
            return Err(true);
        }
        Ok(LiefSigner {
            signer,
            digest: lief_algorithm(&signer.digest_algorithm),
            auth: signer.signed.as_ref().map(|(t, a)| (t.raw, a.as_slice())),
        })
    }

    fn auth_attribute(&self, kind: &str) -> Option<&'m Attribute<'a>> {
        self.auth.and_then(|(_, a)| a.iter().find(|x| x.kind == kind))
    }

    fn unauth_attribute(&self, kind: &str) -> Option<&'m Attribute<'a>> {
        self.signer.unsigned.as_ref().and_then(|(_, a)| a.iter().find(|x| x.kind == kind))
    }

    fn cert<'c>(&self, certificates: &'c [Certificate<'a>]) -> Option<&'c Certificate<'a>> {
        let Sid::IssuerSerial { issuer, serial_raw, .. } = &self.signer.sid else { return None };
        certificates.iter().find(|c| c.issuer.raw == issuer.raw && c.serial_raw == *serial_raw)
    }
}

/// `x509::check_signature`; `Err` for keys that are not RSA.
fn lief_check_signature(certificate: &Certificate, hash: &[u8], signature: &[u8], algorithm: Option<&str>) -> R<bool> {
    let Some(digest) = lief_digest(algorithm) else { return Ok(false) };
    if certificate.key_algorithm != "1.2.840.113549.1.1.1" {
        return Err(Unsupported);
    }
    let Some((n, e)) = certificate.rsa_numbers() else { return Err(Unsupported) };
    let (Some(n), Some(e)) = (crypto::unsigned(&n), crypto::unsigned(&e)) else { return Err(Unsupported) };
    if n.is_zero() || e.is_zero() {
        return Err(Unsupported);
    }
    Ok(crypto::pkcs1_lief(&RsaKey { n, e }, digest, hash, signature))
}

const INVALID_SIGNER: u32 = 0x1;
const UNSUPPORTED_ALGORITHM: u32 = 0x2;
const INCONSISTENT_DIGEST_ALGORITHM: u32 = 0x4;
const CERT_NOT_FOUND: u32 = 0x8;
const CORRUPTED_CONTENT_INFO: u32 = 0x10;
const MISSING_PKCS9_MESSAGE_DIGEST: u32 = 0x40;
const BAD_DIGEST: u32 = 0x80;
const BAD_SIGNATURE: u32 = 0x100;
const NO_SIGNATURE: u32 = 0x200;
const CERT_EXPIRED: u32 = 0x400;
const CERT_FUTURE: u32 = 0x800;

const FLAG_NAMES: [(u32, &str); 12] = [
    (0x1, "INVALID_SIGNER"),
    (0x2, "UNSUPPORTED_ALGORITHM"),
    (0x4, "INCONSISTENT_DIGEST_ALGORITHM"),
    (0x8, "CERT_NOT_FOUND"),
    (0x10, "CORRUPTED_CONTENT_INFO"),
    (0x20, "CORRUPTED_AUTH_DATA"),
    (0x40, "MISSING_PKCS9_MESSAGE_DIGEST"),
    (0x80, "BAD_DIGEST"),
    (0x100, "BAD_SIGNATURE"),
    (0x200, "NO_SIGNATURE"),
    (0x400, "CERT_EXPIRED"),
    (0x800, "CERT_FUTURE"),
];

/// A signature that LIEF's parser accepts, with what its checks read.
struct LiefSignature<'m, 'a> {
    message: &'m Message<'a>,
    digest: Option<&'static str>,
    spc_digest_algorithm: Option<&'static str>,
    spc_digest: &'a [u8],
    raw_content_info: &'a [u8],
    signers: Vec<LiefSigner<'m, 'a>>,
}

/// `SignatureParser::parse` for a decoded message: `Ok(None)` where LIEF rejects it.
fn lief_signature<'m, 'a>(m: &'m Message<'a>) -> R<Option<LiefSignature<'m, 'a>>> {
    // The digest algorithms are read up to the first one with parameters; exactly one must
    // be left.
    let readable = m.digest_nulls.iter().take_while(|n| **n).count();
    if m.version != BigInt::from(1) || readable != 1 {
        return Ok(None);
    }
    if m.content_type.as_deref() != Some("1.3.6.1.4.1.311.2.1.4") {
        return Ok(None);
    }
    let Some(inner) = m.encapsulated.filter(|i| i.is(0, true, der::SEQUENCE)) else { return Ok(None) };
    let parts = need(inner.children())?;
    if parts.len() != 2 {
        return Ok(None);
    }
    let attribute = need(parts[0].children())?;
    let Some(kind) = attribute.first().and_then(der::oid) else { return Ok(None) };
    if !matches!(kind.as_str(), "1.3.6.1.4.1.311.2.1.15" | "1.3.6.1.4.1.311.2.1.25" | "1.3.6.1.4.1.311.2.1.28") {
        return Ok(None);
    }
    let digest_info = need(parts[1].children())?;
    if digest_info.len() != 2 || !digest_info[1].is(0, false, der::OCTET_STRING) {
        return Ok(None);
    }
    let (spc_alg, _) = algorithm(&digest_info[0])?;
    if !null_parameters(&digest_info[0]) {
        return Ok(None);
    }
    // The content info range: from the contents of SpcIndirectDataContent to the end of the
    // contents of the ContentInfo.
    let base = m.raw.as_ptr() as usize;
    let start = inner.body.as_ptr() as usize - base;
    let end = m.encap.body.as_ptr() as usize - base + m.encap.body.len();
    let mut signers = Vec::new();
    for s in &m.signers {
        // `parse_signer_infos` stops at a signer that it cannot read.
        match LiefSigner::new(s) {
            Ok(s) => signers.push(s),
            Err(false) => break,
            Err(true) => {
                signers.clear();
                break;
            }
        }
    }
    Ok(Some(LiefSignature {
        message: m,
        digest: lief_algorithm(&m.digest_algorithms[0]),
        spc_digest_algorithm: lief_algorithm(&spc_alg),
        spc_digest: digest_info[1].body,
        raw_content_info: &m.raw[start..end],
        signers,
    }))
}

/// `verify_ts_counter_signature`.
fn lief_counter_signature(signer: &LiefSigner, cs: &Signer, certificates: &[Certificate]) -> R<u32> {
    let Ok(cs) = LiefSigner::new(cs) else { return Err(Unsupported) };
    let Some(cert) = cs.cert(certificates) else { return Ok(CERT_NOT_FOUND) };
    let Some((raw, _)) = cs.auth else { return Err(Unsupported) };
    let mut data = raw.to_vec();
    data[0] = 0x31;
    let hash = lief_hash(cs.digest, &data);
    // A wrong signature of the counter-signer is only logged by LIEF.
    let _ = lief_check_signature(cert, &hash, cs.signer.signature, cs.digest)?;
    let Some(content_type) = cs.auth_attribute("1.2.840.113549.1.9.3") else { return Ok(INVALID_SIGNER) };
    if content_type.values.first().and_then(der::oid).as_deref() != Some("1.2.840.113549.1.7.1") {
        return Ok(INVALID_SIGNER);
    }
    let Some(digest) = cs.auth_attribute("1.2.840.113549.1.9.4") else { return Ok(INVALID_SIGNER) };
    let value = digest.values.first().filter(|v| v.is(0, false, der::OCTET_STRING)).map(|v| v.body);
    if value != Some(lief_hash(cs.digest, signer.signer.signature).as_slice()) {
        return Ok(INVALID_SIGNER);
    }
    if let Some(time) = cs.auth_attribute("1.2.840.113549.1.9.5") {
        let time = lief_date(&need(time.values.first().and_then(der::time))?)?;
        if time > lief_date(&cert.not_after)? {
            return Ok(CERT_EXPIRED);
        }
        if lief_date(&cert.not_before)? > time {
            return Ok(CERT_FUTURE);
        }
    }
    Ok(0)
}

/// The current time in UTC as mbed TLS reads it.
fn now() -> Date {
    use chrono::{Datelike, Timelike};
    let t = chrono::Utc::now();
    [t.year() as i64, t.month() as i64, t.day() as i64, t.hour() as i64, t.minute() as i64, t.second() as i64]
}

/// `Signature::check`.
fn lief_check(sig: &LiefSignature) -> R<u32> {
    if sig.signers.len() != 1 {
        return Ok(INVALID_SIGNER);
    }
    let signer = &sig.signers[0];
    if sig.digest.is_none() {
        return Ok(UNSUPPORTED_ALGORITHM);
    }
    if sig.digest != sig.spc_digest_algorithm || sig.digest != signer.digest {
        return Ok(INCONSISTENT_DIGEST_ALGORITHM);
    }
    let certificates = &sig.message.certificates[..sig.message.lief_certificates];
    let Some(cert) = signer.cert(certificates) else { return Ok(CERT_NOT_FOUND) };
    if sig.raw_content_info.is_empty() {
        return Ok(CORRUPTED_CONTENT_INFO);
    }
    let content_hash = lief_hash(sig.spc_digest_algorithm, sig.raw_content_info);
    match signer.auth {
        Some((raw, attributes)) if !attributes.is_empty() => {
            let mut data = raw.to_vec();
            data[0] = 0x31;
            let hash = lief_hash(sig.spc_digest_algorithm, &data);
            if !lief_check_signature(cert, &hash, signer.signer.signature, sig.spc_digest_algorithm)? {
                return Ok(BAD_SIGNATURE);
            }
            let Some(digest) = signer.auth_attribute("1.2.840.113549.1.9.4") else {
                return Ok(MISSING_PKCS9_MESSAGE_DIGEST);
            };
            let value = digest.values.first().filter(|v| v.is(0, false, der::OCTET_STRING)).map(|v| v.body);
            if value != Some(content_hash.as_slice()) {
                return Ok(BAD_DIGEST);
            }
        }
        _ => {
            if !lief_check_signature(cert, &content_hash, signer.signer.signature, sig.spc_digest_algorithm)? {
                return Ok(BAD_SIGNATURE);
            }
        }
    }
    let mut timeless = false;
    // The counter-signature attribute only exists for LIEF if it holds one signer that
    // `parse_signer_infos` reads; the Microsoft counter-signature if its outer structure parses.
    let counter = signer.unauth_attribute("1.2.840.113549.1.9.6").and_then(|a| match a.values.as_slice() {
        [one] => signer_from(one).ok().filter(|cs| LiefSigner::new(cs).is_ok()),
        _ => None,
    });
    if let Some(cs) = counter {
        if lief_counter_signature(signer, &cs, certificates)? == 0 {
            timeless = true;
        }
    } else if let Some(ms) = signer.unauth_attribute("1.3.6.1.4.1.311.3.3.1") {
        timeless = ms.values.iter().any(|v| {
            message(v.raw).is_ok_and(|m| {
                m.outer_type == "1.2.840.113549.1.7.2"
                    && m.digest_algorithms.len() == 1
                    && m.version.to_i32().is_some_and(|v| v >= 0)
            })
        });
    }
    if !timeless {
        let now = now();
        if now > lief_date(&cert.not_after)? {
            return Ok(CERT_EXPIRED);
        }
        if lief_date(&cert.not_before)? > now {
            return Ok(CERT_FUTURE);
        }
    }
    Ok(0)
}

fn signer_from<'a>(tlv: &Tlv<'a>) -> R<Signer<'a>> {
    signer(tlv)
}

/// `Binary::verify_signature(sig)`.
fn lief_verify_one(pe: &Binary, data: &[u8], sig: &LiefSignature) -> R<u32> {
    let mut flags = lief_check(sig)?;
    let hash = authentihash(pe, data, sig.digest);
    if hash.as_slice() != sig.spc_digest {
        flags |= BAD_DIGEST;
    }
    if flags != 0 {
        flags |= BAD_SIGNATURE;
    }
    Ok(flags)
}

/// `Binary::authentihash`.
fn authentihash(pe: &Binary, data: &[u8], algorithm: Option<&str>) -> Vec<u8> {
    let Some(digest) = lief_digest(algorithm) else { return Vec::new() };
    let mut out: Vec<u8> = Vec::new();
    let pe32 = pe.pe_type == pe::PeType::Pe32;
    let d = &pe.dos_header;
    for v in [
        d.magic,
        d.used_bytes_in_last_page,
        d.file_size_in_pages,
        d.numberof_relocation,
        d.header_size_in_paragraphs,
        d.minimum_extra_paragraphs,
        d.maximum_extra_paragraphs,
        d.initial_relative_ss,
        d.initial_sp,
        d.checksum,
        d.initial_ip,
        d.initial_relative_cs,
        d.addressof_relocation_table,
        d.overlay_number,
    ] {
        out.extend(v.to_le_bytes());
    }
    for v in d.reserved {
        out.extend(v.to_le_bytes());
    }
    out.extend(d.oem_id.to_le_bytes());
    out.extend(d.oem_info.to_le_bytes());
    for v in d.reserved2 {
        out.extend(v.to_le_bytes());
    }
    out.extend(d.addressof_new_exeheader.to_le_bytes());
    let (stub_offset, stub_size) = pe.dos_stub;
    out.extend_from_slice(&data[stub_offset as usize..(stub_offset + stub_size) as usize]);
    let h = &pe.header;
    out.extend_from_slice(b"PE\0\0");
    out.extend(h.machine.to_le_bytes());
    out.extend(h.numberof_sections.to_le_bytes());
    out.extend(h.time_date_stamps.to_le_bytes());
    out.extend(h.pointerto_symbol_table.to_le_bytes());
    out.extend(h.numberof_symbols.to_le_bytes());
    out.extend(h.sizeof_optional_header.to_le_bytes());
    out.extend(h.characteristics.to_le_bytes());
    let o = &pe.optional_header;
    let sized = |out: &mut Vec<u8>, v: u64| {
        if pe32 {
            out.extend((v as u32).to_le_bytes());
        } else {
            out.extend(v.to_le_bytes());
        }
    };
    out.extend(o.magic.to_le_bytes());
    out.push(o.major_linker_version);
    out.push(o.minor_linker_version);
    out.extend(o.sizeof_code.to_le_bytes());
    out.extend(o.sizeof_initialized_data.to_le_bytes());
    out.extend(o.sizeof_uninitialized_data.to_le_bytes());
    out.extend(o.addressof_entrypoint.to_le_bytes());
    out.extend(o.baseof_code.to_le_bytes());
    if pe32 {
        out.extend(o.baseof_data.to_le_bytes());
    }
    sized(&mut out, o.imagebase);
    out.extend(o.section_alignment.to_le_bytes());
    out.extend(o.file_alignment.to_le_bytes());
    out.extend(o.major_operating_system_version.to_le_bytes());
    out.extend(o.minor_operating_system_version.to_le_bytes());
    out.extend(o.major_image_version.to_le_bytes());
    out.extend(o.minor_image_version.to_le_bytes());
    out.extend(o.major_subsystem_version.to_le_bytes());
    out.extend(o.minor_subsystem_version.to_le_bytes());
    out.extend(o.win32_version_value.to_le_bytes());
    out.extend(o.sizeof_image.to_le_bytes());
    out.extend(o.sizeof_headers.to_le_bytes());
    out.extend(o.subsystem.to_le_bytes());
    out.extend(o.dll_characteristics.to_le_bytes());
    sized(&mut out, o.sizeof_stack_reserve);
    sized(&mut out, o.sizeof_stack_commit);
    sized(&mut out, o.sizeof_heap_reserve);
    sized(&mut out, o.sizeof_heap_commit);
    out.extend(o.loader_flags.to_le_bytes());
    out.extend(o.numberof_rva_and_size.to_le_bytes());
    for dir in &pe.data_directories {
        if dir.kind == DirectoryType::CertificateTable {
            continue;
        }
        out.extend(dir.rva.to_le_bytes());
        out.extend(dir.size.to_le_bytes());
    }
    for s in &pe.sections {
        let mut name = [0u8; 8];
        for (k, b) in s.raw_name.iter().take(8).enumerate() {
            name[k] = *b;
        }
        out.extend_from_slice(&name);
        out.extend(s.virtual_size.to_le_bytes());
        out.extend(s.virtual_address.to_le_bytes());
        out.extend(s.sizeof_raw_data.to_le_bytes());
        out.extend(s.pointerto_raw_data.to_le_bytes());
        out.extend(s.pointerto_relocation.to_le_bytes());
        out.extend(s.pointerto_line_numbers.to_le_bytes());
        out.extend(s.numberof_relocations.to_le_bytes());
        out.extend(s.numberof_line_numbers.to_le_bytes());
        out.extend(s.characteristics.to_le_bytes());
    }
    let layout = section_layout(pe, data);
    out.extend_from_slice(layout.header_padding);
    let mut order: Vec<usize> = (0..pe.sections.len()).collect();
    order.sort_by_key(|k| pe.sections[*k].pointerto_raw_data);
    let mut position: u64 = 0;
    for k in order {
        let s = &pe.sections[k];
        if s.sizeof_raw_data == 0 {
            continue;
        }
        let content = s.content(data);
        let pad = layout.padding.get(k).copied().unwrap_or(&[]);
        let offset = s.pointerto_raw_data as u64;
        if offset < position {
            if position <= offset + content.len() as u64 {
                let start = (position - offset) as usize;
                out.extend_from_slice(&content[start..]);
                out.extend_from_slice(pad);
            }
        } else {
            out.extend_from_slice(content);
            out.extend_from_slice(pad);
        }
        position = offset + content.len() as u64 + pad.len() as u64;
    }
    let (overlay_offset, overlay_size) = pe.overlay;
    if overlay_size > 0 {
        let overlay = &data[overlay_offset as usize..(overlay_offset + overlay_size) as usize];
        let Some(cert) = pe.data_directory(DirectoryType::CertificateTable) else { return Vec::new() };
        let (rva, size) = (cert.rva as u64, cert.size as u64);
        if rva > 0 && size > 0 && rva >= pe.overlay_offset {
            let start = rva - pe.overlay_offset;
            let end = start + size;
            if end <= overlay.len() as u64 {
                out.extend_from_slice(&overlay[..start as usize]);
                out.extend_from_slice(&overlay[end as usize..]);
            } else {
                out.extend_from_slice(overlay);
            }
        } else {
            out.extend_from_slice(overlay);
        }
    }
    digest.hash(&out)
}

/// The padding of the sections and behind the section headers as LIEF's `parse_sections`
/// reads it.
struct Layout<'a> {
    header_padding: &'a [u8],
    padding: Vec<&'a [u8]>,
}

fn peek(data: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    if size == 0 {
        return Some(&[]);
    }
    let end = offset.checked_add(size)?;
    if offset > data.len() as u64 || end > data.len() as u64 || (offset as i64) < 0 || (size as i64) < 0 || (end as i64) < 0 {
        return None;
    }
    Some(&data[offset as usize..end as usize])
}

fn section_layout<'a>(pe: &Binary, data: &'a [u8]) -> Layout<'a> {
    const MAX_DATA_SIZE: u64 = 3 << 30;
    const MAX_PADDING_SIZE: u64 = 1 << 30;
    let lfanew = pe.dos_header.addressof_new_exeheader;
    let sections_offset = lfanew.wrapping_add(24).wrapping_add(pe.header.sizeof_optional_header as u32);
    let count = (pe.header.numberof_sections as u32).min(1000);
    let size = data.len() as u64;
    let mut first = u32::MAX;
    let mut padding = Vec::new();
    for (i, s) in pe.sections.iter().enumerate() {
        let offset = s.pointerto_raw_data;
        if offset > 0 {
            first = first.min(offset);
        }
        let mut to_read = if s.virtual_size > 0 { s.virtual_size.min(s.sizeof_raw_data) } else { s.sizeof_raw_data };
        let end = offset.wrapping_add(to_read);
        if end as u64 > size {
            let delta = (end as u64).wrapping_sub(size) as u32;
            to_read = to_read.wrapping_sub(delta);
        }
        if to_read as u64 > MAX_DATA_SIZE {
            padding.push(&data[0..0]);
            continue;
        }
        let pad_size = (s.sizeof_raw_data as u64).wrapping_sub(to_read as u64);
        let mut hole = 0u64;
        if (i as u32) + 1 < count {
            let next = sections_offset as u64 + 40 * (i as u64 + 1);
            if let Some(raw) = peek(data, next, 40) {
                let next_offset = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]) as u64;
                let reach = (offset as u64).wrapping_add(to_read as u64).wrapping_add(pad_size);
                if reach < next_offset {
                    hole = next_offset - reach;
                }
            }
        }
        let read = pad_size.wrapping_add(hole).min(MAX_PADDING_SIZE);
        padding.push(peek(data, (offset as u64).wrapping_add(to_read as u64), read).unwrap_or(&[]));
    }
    let last = sections_offset.wrapping_add(count.wrapping_mul(40));
    let header_padding = peek(data, last as u64, (first as u64).wrapping_sub(last as u64)).unwrap_or(&[]);
    Layout { header_padding, padding }
}

/// The signature information that `pemeta` reports: `describe_signature` of the first
/// signature that `pesig` extracts, followed by the outcome of LIEF's verification. `None`
/// where the reference reports nothing, and where this port cannot tell (see the module
/// documentation).
pub fn signature(pe: &Binary, data: &[u8]) -> Option<Dict> {
    let raw = pesig(data)?;
    let m = message(raw).ok()?;
    let mut info = describe(&m).ok()?;
    if info.is_empty() {
        return None;
    }
    let mut parsed = Vec::new();
    for entry in &pe.certificates {
        if entry.raw.len() < 10 {
            continue;
        }
        match message(&entry.raw) {
            Ok(m) => parsed.push(m),
            Err(_) => return None,
        }
    }
    let mut accepted = Vec::new();
    for m in &parsed {
        if let Some(s) = lief_signature(m).ok()? {
            accepted.push(s);
        }
    }
    let mut flags = 0u32;
    if accepted.is_empty() {
        flags = NO_SIGNATURE;
    }
    for s in &accepted {
        flags |= lief_verify_one(pe, data, s).ok()?;
        if flags != 0 {
            break;
        }
    }
    if flags == 0 {
        info.push(("IsValid".into(), Json::Bool(true)));
    } else {
        let names = FLAG_NAMES.iter().filter(|(bit, _)| flags & bit != 0).map(|(_, n)| Json::str(*n)).collect();
        info.push(("Flags".into(), Json::Array(names)));
        info.push(("IsValid".into(), Json::Bool(false)));
    }
    Some(info)
}
