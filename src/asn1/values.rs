//! A port of `refinery.lib.asn1.values`: the values of primitive ASN.1 elements.

use std::rc::Rc;
use std::sync::OnceLock;

use num_bigint::{BigInt, BigUint, Sign};
use num_traits::{ToPrimitive, Zero};

use super::schema::{BIT_STRING, GEN_TIME, OCTET_STRING, UTC_TIME};
use super::tree::{Node, NodeId, Problem, Tree};
use crate::pyre::{Flags, Regex};

/// The most bytes that one arc of an OBJECT IDENTIFIER may have.
pub const MAX_ARC_BYTES: usize = 20;
/// The number of leading bits of the mantissa of a binary REAL that its value is computed from.
pub const REAL_MANTISSA_BITS: u64 = 64;

/// `STRING_TYPES`: the universal types that BER may encode as constructed strings.
pub fn is_string_type(number: u64) -> bool {
    matches!(number, 3 | 4 | 7 | 12 | 18 | 19 | 20 | 21 | 22 | 23 | 24 | 25 | 26 | 27 | 28 | 30)
}

/// `OID_NAMES`
pub fn oid_name(dotted: &str) -> Option<&'static str> {
    Some(match dotted {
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
        "2.5.29.14" => "subjectKeyIdentifier",
        "2.5.29.15" => "keyUsage",
        "2.5.29.17" => "subjectAltName",
        "2.5.29.18" => "issuerAltName",
        "2.5.29.19" => "basicConstraints",
        "2.5.29.20" => "cRLNumber",
        "2.5.29.21" => "cRLReason",
        "2.5.29.31" => "cRLDistributionPoints",
        "2.5.29.32" => "certificatePolicies",
        "2.5.29.33" => "policyMappings",
        "2.5.29.35" => "authorityKeyIdentifier",
        "2.5.29.36" => "policyConstraints",
        "2.5.29.37" => "extKeyUsage",
        "2.5.29.46" => "freshestCRL",
        "2.5.29.54" => "inhibitAnyPolicy",
        "1.3.6.1.5.5.7.1.1" => "authorityInfoAccess",
        "1.3.6.1.5.5.7.1.11" => "subjectInfoAccess",
        "1.3.6.1.5.5.7.48.1" => "ocsp",
        "1.3.6.1.5.5.7.48.2" => "caIssuers",
        "1.3.6.1.5.5.7.3.1" => "serverAuth",
        "1.3.6.1.5.5.7.3.2" => "clientAuth",
        "1.3.6.1.5.5.7.3.3" => "codeSigning",
        "1.3.6.1.5.5.7.3.4" => "emailProtection",
        "1.3.6.1.5.5.7.3.8" => "timeStamping",
        "1.3.6.1.5.5.7.3.9" => "ocspSigning",
        "1.2.840.113549.1.1.1" => "rsaEncryption",
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption",
        "1.2.840.113549.1.1.7" => "rsaOAEP",
        "1.2.840.113549.1.1.8" => "mgf1",
        "1.2.840.113549.1.1.10" => "rsaPSS",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.113549.1.1.14" => "sha224WithRSAEncryption",
        "1.2.840.10045.2.1" => "ecPublicKey",
        "1.2.840.10045.4.3.1" => "ecdsaWithSHA224",
        "1.2.840.10045.4.3.2" => "ecdsaWithSHA256",
        "1.2.840.10045.4.3.3" => "ecdsaWithSHA384",
        "1.2.840.10045.4.3.4" => "ecdsaWithSHA512",
        "1.3.101.110" => "x25519",
        "1.3.101.111" => "x448",
        "1.3.101.112" => "ed25519",
        "1.3.101.113" => "ed448",
        "1.2.840.10045.3.1.7" => "secp256r1",
        "1.3.132.0.34" => "secp384r1",
        "1.3.132.0.35" => "secp521r1",
        "1.3.132.0.10" => "secp256k1",
        "1.3.14.3.2.26" => "sha1",
        "2.16.840.1.101.3.4.2.1" => "sha256",
        "2.16.840.1.101.3.4.2.2" => "sha384",
        "2.16.840.1.101.3.4.2.3" => "sha512",
        "2.16.840.1.101.3.4.2.4" => "sha224",
        "2.16.840.1.101.3.4.2.6" => "sha512-256",
        "2.16.840.1.101.3.4.2.8" => "sha3-256",
        "2.16.840.1.101.3.4.2.9" => "sha3-384",
        "2.16.840.1.101.3.4.2.10" => "sha3-512",
        "1.2.840.113549.1.7.1" => "data",
        "1.2.840.113549.1.7.2" => "signedData",
        "1.2.840.113549.1.7.3" => "envelopedData",
        "1.2.840.113549.1.7.5" => "digestedData",
        "1.2.840.113549.1.7.6" => "encryptedData",
        "1.2.840.113549.1.9.1" => "emailAddress",
        "1.2.840.113549.1.9.2" => "unstructuredName",
        "1.2.840.113549.1.9.3" => "contentType",
        "1.2.840.113549.1.9.4" => "messageDigest",
        "1.2.840.113549.1.9.5" => "signingTime",
        "1.2.840.113549.1.9.6" => "counterSignature",
        "1.2.840.113549.1.9.14" => "extensionRequest",
        "1.2.840.113549.1.9.15" => "smimeCapabilities",
        "1.2.840.113549.1.9.20" => "friendlyName",
        "1.2.840.113549.1.9.21" => "localKeyId",
        "1.2.840.113549.1.9.22.1" => "x509Certificate",
        "1.2.840.113549.1.9.22.2" => "sdsiCertificate",
        "1.2.840.113549.1.9.23.1" => "x509CRL",
        "1.2.840.113549.1.5.12" => "PBKDF2",
        "1.2.840.113549.1.5.13" => "PBES2",
        "1.2.840.113549.1.12.1.3" => "pbeWithSHAAnd3KeyTripleDES",
        "1.2.840.113549.1.12.1.6" => "pbeWithSHAAnd40BitRC2",
        "1.2.840.113549.1.12.10.1.1" => "keyBag",
        "1.2.840.113549.1.12.10.1.2" => "pkcs8ShroudedKeyBag",
        "1.2.840.113549.1.12.10.1.3" => "certBag",
        "1.2.840.113549.1.12.10.1.4" => "crlBag",
        "1.2.840.113549.1.12.10.1.5" => "secretBag",
        "1.2.840.113549.1.12.10.1.6" => "safeContentsBag",
        "2.16.840.1.101.3.4.1.2" => "aes128-CBC",
        "2.16.840.1.101.3.4.1.6" => "aes128-GCM",
        "2.16.840.1.101.3.4.1.22" => "aes192-CBC",
        "2.16.840.1.101.3.4.1.26" => "aes192-GCM",
        "2.16.840.1.101.3.4.1.42" => "aes256-CBC",
        "2.16.840.1.101.3.4.1.46" => "aes256-GCM",
        "1.2.840.113549.1.9.16.1.4" => "tstInfo",
        "1.2.840.113549.1.9.16.2.12" => "signingCertificate",
        "1.2.840.113549.1.9.16.2.14" => "timeStampToken",
        "0.9.2342.19200300.100.1.1" => "uid",
        "0.9.2342.19200300.100.1.25" => "domainComponent",
        "1.3.6.1.4.1.311.20.2.3" => "userPrincipalName",
        "1.3.6.1.4.1.311.60.2.1.3" => "jurisdictionCountry",
        "1.3.6.1.4.1.311.2.1.12" => "spcSpOpusInfo",
        "1.3.6.1.4.1.311.2.4.1" => "microsoftNestedSignature",
        "1.3.6.1.5.5.7.48.1.1" => "ocspBasic",
        "1.3.6.1.5.5.7.48.1.2" => "ocspNonce",
        "1.2.840.113549.2.7" => "hmacWithSHA1",
        "1.2.840.113549.2.9" => "hmacWithSHA256",
        "1.2.840.113549.2.10" => "hmacWithSHA384",
        "1.2.840.113549.2.11" => "hmacWithSHA512",
        _ => return None,
    })
}

/// `ObjectId.name`
pub fn oid_display(dotted: &str) -> String {
    oid_name(dotted).map(str::to_string).unwrap_or_else(|| dotted.to_string())
}

/// A point in time with an optional offset from UTC in minutes, as a Python `datetime`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Moment {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    pub micro: u32,
    pub offset: Option<i32>,
}

/// Days since 1970-01-01.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = m as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) {
                29
            } else {
                28
            }
        }
    }
}

impl Moment {
    /// Microseconds since 1970-01-01 in UTC, for comparing aware moments.
    pub fn utc_micros(&self) -> i128 {
        let days = days_from_civil(self.year, self.month, self.day) as i128;
        let seconds = days * 86400 + (self.hour * 3600 + self.minute * 60 + self.second) as i128
            - self.offset.unwrap_or(0) as i128 * 60;
        seconds * 1_000_000 + self.micro as i128
    }

    /// `datetime.isoformat(sep=' ')`
    pub fn isoformat(&self) -> String {
        let mut s = format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        );
        if self.micro != 0 {
            s.push_str(&format!(".{:06}", self.micro));
        }
        if let Some(offset) = self.offset {
            let sign = if offset < 0 { '-' } else { '+' };
            let a = offset.unsigned_abs();
            s.push_str(&format!("{}{:02}:{:02}", sign, a / 60, a % 60));
        }
        s
    }

    fn make(year: i64, month: u32, day: u32, hour: u32, minute: u32, second: u32, offset: Option<i32>) -> Option<Moment> {
        if !(1..=9999).contains(&year) || !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
            return None;
        }
        if hour > 23 || minute > 59 || second > 59 {
            return None;
        }
        Some(Moment { year, month, day, hour, minute, second, micro: 0, offset })
    }

    /// `moment + timedelta(microseconds=micros)`; `None` on overflow.
    fn add_micros(self, micros: i128) -> Option<Moment> {
        let total = (self.hour as i128 * 3600 + self.minute as i128 * 60 + self.second as i128) * 1_000_000
            + self.micro as i128
            + micros;
        let day_us = 86_400_000_000i128;
        let extra = total.div_euclid(day_us);
        let rem = total.rem_euclid(day_us);
        let days = days_from_civil(self.year, self.month, self.day) as i128 + extra;
        if days.abs() > 10_000_000 {
            return None;
        }
        let (year, month, day) = civil_from_days(days as i64);
        if !(1..=9999).contains(&year) {
            return None;
        }
        let secs = (rem / 1_000_000) as u32;
        Some(Moment {
            year,
            month,
            day,
            hour: secs / 3600,
            minute: secs / 60 % 60,
            second: secs % 60,
            micro: (rem % 1_000_000) as u32,
            offset: self.offset,
        })
    }
}

/// A UTCTime or GeneralizedTime: the text as encoded, the tag, and the moment it names.
#[derive(Clone, Debug, PartialEq)]
pub struct Time {
    pub text: String,
    pub tag: u64,
    pub moment: Option<Moment>,
}

impl Time {
    pub fn new(text: String, tag: u64) -> Time {
        let moment = moment(&text, tag);
        Time { text, tag, moment }
    }

    /// The moment in ISO 8601 form, or the text if it names no moment.
    pub fn isoformat(&self) -> String {
        match &self.moment {
            Some(m) => m.isoformat(),
            None => self.text.clone(),
        }
    }
}

fn utc_time_pattern() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(br"(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?(Z|[+-]\d{4})", Flags::ASCII).unwrap())
}

fn gen_time_pattern() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(br"(\d{4})(\d\d)(\d\d)(\d\d)(?:(\d\d)(\d\d)?)?(?:[.,](\d+))?(Z|[+-]\d\d(?:\d\d)?)?", Flags::ASCII).unwrap()
    })
}

fn number(digits: &[u8]) -> i64 {
    digits.iter().fold(0i64, |a, c| a.saturating_mul(10).saturating_add((c - b'0') as i64))
}

/// `_zone`; `Err` where the reference raises.
fn zone(zone: Option<&[u8]>) -> Result<Option<i32>, ()> {
    let Some(z) = zone else { return Ok(None) };
    if z == b"Z" {
        return Ok(Some(0));
    }
    let minutes = if z.len() >= 5 { number(&z[3..5]) } else { 0 };
    if minutes >= 60 {
        return Err(());
    }
    let offset = number(&z[1..3]) * 60 + minutes;
    // `timezone` accepts offsets strictly below one day only.
    if offset >= 24 * 60 {
        return Err(());
    }
    Ok(Some(if z[0] == b'-' { -(offset as i32) } else { offset as i32 }))
}

/// `_moment`
fn moment(text: &str, tag: u64) -> Option<Moment> {
    let t = text.as_bytes();
    if tag == UTC_TIME {
        let m = utc_time_pattern().fullmatch(t, 0, usize::MAX)?;
        let g = |k: usize| m.group(k).map(number).unwrap_or(0);
        let mut year = g(1);
        year += if year < 50 { 2000 } else { 1900 };
        let offset = zone(m.group(7)).ok()?;
        return Moment::make(year, g(2) as u32, g(3) as u32, g(4) as u32, g(5) as u32, g(6) as u32, offset);
    }
    let m = gen_time_pattern().fullmatch(t, 0, usize::MAX)?;
    let g = |k: usize| m.group(k).map(number).unwrap_or(0);
    let offset = zone(m.group(8)).ok()?;
    let hour = g(4);
    let (minute, second) = (g(5), g(6));
    if minute > 99 || second > 99 || hour > 99 {
        return None;
    }
    let mut result = Moment::make(g(1), g(2) as u32, g(3) as u32, hour as u32, minute as u32, second as u32, offset)?;
    if let Some(fraction) = m.group(7).filter(|f| !f.is_empty()) {
        let unit: i128 = if m.group(6).is_some() {
            1
        } else if m.group(5).is_some() {
            60
        } else {
            3600
        };
        let mut digits: Vec<u8> = fraction.iter().take(12).copied().collect();
        digits.resize(12, b'0');
        let value = digits.iter().fold(0i128, |a, c| a * 10 + (c - b'0') as i128);
        result = result.add_micros(value * unit / 1_000_000)?;
    }
    Some(result)
}

/// A BIT STRING: its bytes and the number of unused bits at the end of the last one.
#[derive(Clone, Debug, PartialEq)]
pub struct BitString {
    pub data: Rc<[u8]>,
    pub unused: u8,
}

impl BitString {
    /// Each bit of the string as the character 0 or 1.
    pub fn bits(&self) -> String {
        let mut text: String = self.data.iter().map(|b| format!("{:08b}", b)).collect();
        let keep = text.len().saturating_sub(self.unused as usize);
        text.truncate(keep);
        text
    }
}

/// A value whose encoding is malformed: its bytes and what is wrong with them.
#[derive(Clone, Debug, PartialEq)]
pub struct Invalid {
    pub data: Rc<[u8]>,
    pub problem: Problem,
}

/// The value of a primitive element; `Prim::Bytes` stands for a memoryview.
#[derive(Clone, Debug, PartialEq)]
pub enum Prim {
    Null,
    Bool(bool),
    Int(BigInt),
    Float(f64),
    Str(String),
    Oid(String),
    Time(Rc<Time>),
    Bits(BitString),
    Bytes(Rc<[u8]>),
    Invalid(Invalid),
}

impl Prim {
    /// `problem_of`
    pub fn problem(&self) -> Option<Problem> {
        match self {
            Prim::Invalid(i) => Some(i.problem),
            Prim::Time(t) if t.moment.is_none() => Some(Problem::MalformedTime),
            _ => None,
        }
    }
}

fn invalid(contents: &[u8], problem: Problem) -> Prim {
    Prim::Invalid(Invalid { data: Rc::from(contents), problem })
}

/// `_arcs`
fn arcs(contents: &[u8]) -> Option<Vec<BigUint>> {
    let mut arcs = Vec::new();
    let mut arc = BigUint::zero();
    let mut run = 0usize;
    for &byte in contents {
        if run == 0 && byte == 0x80 {
            return None;
        }
        run += 1;
        if run > MAX_ARC_BYTES {
            return None;
        }
        arc = (arc << 7u32) | BigUint::from(byte & 0x7F);
        if byte & 0x80 == 0 {
            arcs.push(std::mem::take(&mut arc));
            run = 0;
        }
    }
    if run != 0 || arcs.is_empty() {
        return None;
    }
    Some(arcs)
}

/// Python's `float(text)` for ASCII text; `None` where it raises.
pub fn py_float(text: &str) -> Option<f64> {
    let is_space = |c: char| matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c');
    let t = text.trim_matches(is_space);
    if t.is_empty() {
        return None;
    }
    let b = t.as_bytes();
    for (k, &c) in b.iter().enumerate() {
        if c == b'_' {
            let before = k > 0 && b[k - 1].is_ascii_digit();
            let after = k + 1 < b.len() && b[k + 1].is_ascii_digit();
            if !before || !after {
                return None;
            }
        }
    }
    let cleaned: String = t.chars().filter(|c| *c != '_').collect();
    let body = cleaned.trim_start_matches(['+', '-']);
    if cleaned.len() - body.len() > 1 {
        return None;
    }
    let lower = body.to_ascii_lowercase();
    if lower == "inf" || lower == "infinity" || lower == "nan" {
        return cleaned.parse::<f64>().ok();
    }
    // Rust accepts nothing that Python refuses among digits, points and exponents.
    if !body.bytes().all(|c| c.is_ascii_digit() || matches!(c, b'.' | b'e' | b'E' | b'+' | b'-')) {
        return None;
    }
    cleaned.parse::<f64>().ok()
}

/// The value `mantissa * 2**shift`, rounded to the nearest float as Python rounds `float(int)`
/// and the true division of integers; infinity where it overflows.
fn scaled(mantissa: u64, shift: i64) -> f64 {
    if mantissa == 0 {
        return 0.0;
    }
    let bits = 64 - mantissa.leading_zeros() as i64;
    let exponent = bits - 1 + shift;
    if exponent > 1023 {
        return f64::INFINITY;
    }
    let lowest = std::cmp::max(exponent - 52, -1074);
    let drop = lowest - shift;
    let (q, scale) = if drop <= 0 {
        (mantissa as u128, shift)
    } else if drop >= 128 {
        (0u128, lowest)
    } else {
        let m = mantissa as u128;
        let q = m >> drop;
        let r = m & ((1u128 << drop) - 1);
        let half = 1u128 << (drop - 1);
        let q = if r > half || (r == half && q & 1 == 1) { q + 1 } else { q };
        (q, lowest)
    };
    if q == 0 {
        return 0.0;
    }
    let mut value = q as f64;
    let mut e = scale;
    // q has at most 54 bits; exact powers of two keep the product exact.
    while e > 0 {
        let step = e.min(1000);
        value *= f64::powi(2.0, step as i32);
        e -= step;
    }
    while e < 0 {
        let step = (-e).min(1000);
        value /= f64::powi(2.0, step as i32);
        e += step;
    }
    value
}

/// `_real`
fn real(contents: &[u8]) -> f64 {
    if contents.is_empty() {
        return 0.0;
    }
    let first = contents[0];
    match first {
        0x40 => return f64::INFINITY,
        0x41 => return f64::NEG_INFINITY,
        0x42 => return f64::NAN,
        0x43 => return -0.0,
        _ => {}
    }
    if first & 0x80 != 0 {
        let sign = if first & 0x40 != 0 { -1.0 } else { 1.0 };
        let base_bits: i64 = [1, 3, 4, 1][(first >> 4 & 3) as usize];
        let scale = (first >> 2 & 3) as i64;
        let form = first & 3;
        let mut index = 1usize;
        let size;
        if form < 3 {
            size = form as usize + 1;
        } else if index < contents.len() {
            size = contents[index] as usize;
            index += 1;
        } else {
            return 0.0;
        }
        let lo = index.min(contents.len());
        let hi = (index + size).min(contents.len());
        let exponent = BigInt::from_signed_bytes_be(&contents[lo..hi]);
        index += size;
        let rest = if index < contents.len() { &contents[index..] } else { &[][..] };
        let mantissa = BigUint::from_bytes_be(rest);
        if mantissa.is_zero() {
            return sign * 0.0;
        }
        let shift = BigInt::from(scale) + exponent * BigInt::from(base_bits);
        let mut shift = match shift.to_i64() {
            Some(s) if s.abs() < 1 << 40 => s,
            _ => {
                return if shift.sign() == Sign::Plus { sign * f64::INFINITY } else { sign * 0.0 };
            }
        };
        let length = mantissa.bits();
        let m: u64 = if length > REAL_MANTISSA_BITS {
            let excess = length - REAL_MANTISSA_BITS;
            let rest_nonzero = mantissa.trailing_zeros().is_some_and(|t| t < excess);
            let top = (&mantissa >> excess).to_u64().unwrap();
            shift += excess as i64;
            top | rest_nonzero as u64
        } else {
            mantissa.to_u64().unwrap()
        };
        if shift > 1100 {
            return sign * f64::INFINITY;
        }
        if shift < -1100 - REAL_MANTISSA_BITS as i64 {
            return sign * 0.0;
        }
        return sign * scaled(m, shift);
    }
    if !contents[1..].is_ascii() {
        return 0.0;
    }
    let text: String = contents[1..].iter().map(|b| *b as char).collect::<String>().replace(',', ".");
    py_float(&text).unwrap_or(0.0)
}

fn utf16_be(contents: &[u8]) -> Option<String> {
    if !contents.len().is_multiple_of(2) {
        return None;
    }
    let units: Vec<u16> = contents.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
    String::from_utf16(&units).ok()
}

fn utf32_be(contents: &[u8]) -> Option<String> {
    if !contents.len().is_multiple_of(4) {
        return None;
    }
    contents.chunks(4).map(|c| char::from_u32(u32::from_be_bytes([c[0], c[1], c[2], c[3]]))).collect()
}

/// `decode`: the value of primitive contents read as the universal type with the given number.
pub fn decode(number: u64, contents: &[u8]) -> Prim {
    let size = contents.len();
    match number {
        1 => {
            if size != 1 {
                return invalid(contents, Problem::BooleanSize);
            }
            Prim::Bool(contents[0] != 0)
        }
        2 | 10 => {
            if size == 0 {
                return invalid(contents, Problem::EmptyInteger);
            }
            Prim::Int(BigInt::from_signed_bytes_be(contents))
        }
        3 => {
            if size == 0 || contents[0] > 7 || (contents[0] != 0 && size == 1) {
                return invalid(contents, Problem::BadBitString);
            }
            Prim::Bits(BitString { data: Rc::from(&contents[1..]), unused: contents[0] })
        }
        4 => Prim::Bytes(Rc::from(contents)),
        5 => {
            if size == 0 {
                Prim::Null
            } else {
                invalid(contents, Problem::NullContents)
            }
        }
        6 => {
            let Some(arcs) = arcs(contents) else { return invalid(contents, Problem::BadOid) };
            let first = &arcs[0];
            let forty = BigUint::from(40u32);
            let eighty = BigUint::from(80u32);
            let mut parts: Vec<String> = Vec::with_capacity(arcs.len() + 1);
            if *first < forty {
                parts.push("0".into());
                parts.push(first.to_string());
            } else if *first < eighty {
                parts.push("1".into());
                parts.push((first - &forty).to_string());
            } else {
                parts.push("2".into());
                parts.push((first - &eighty).to_string());
            }
            parts.extend(arcs[1..].iter().map(|a| a.to_string()));
            Prim::Oid(parts.join("."))
        }
        9 => Prim::Float(real(contents)),
        13 => {
            let Some(arcs) = arcs(contents) else { return invalid(contents, Problem::BadOid) };
            Prim::Str(arcs.iter().map(|a| a.to_string()).collect::<Vec<_>>().join("."))
        }
        _ => {
            let text = match number {
                12 => std::str::from_utf8(contents).ok().map(str::to_string),
                18 | 19 | 22 | 23 | 24 | 26 => contents.is_ascii().then(|| contents.iter().map(|b| *b as char).collect()),
                20 | 25 | 27 => Some(contents.iter().map(|b| *b as char).collect()),
                28 => utf32_be(contents),
                30 => utf16_be(contents),
                _ => return Prim::Bytes(Rc::from(contents)),
            };
            let Some(text) = text else { return invalid(contents, Problem::Undecodable) };
            if number == UTC_TIME || number == GEN_TIME {
                return Prim::Time(Rc::new(Time::new(text, number)));
            }
            Prim::Str(text)
        }
    }
}

/// `pieces`: the pieces of a constructed string in the order of their contents, a
/// constructed piece before its own pieces.
pub fn pieces(tree: &Tree, node: NodeId) -> Vec<NodeId> {
    let mut out = Vec::new();
    let mut stack: Vec<NodeId> = tree.node(node).children.as_deref().unwrap_or(&[]).iter().rev().copied().collect();
    while let Some(piece) = stack.pop() {
        out.push(piece);
        if let Some(children) = &tree.node(piece).children {
            stack.extend(children.iter().rev());
        }
    }
    out
}

/// The joined contents of a constructed string, or `Err` with the `Invalid` value.
pub enum Joined {
    Ok(Vec<u8>),
    Bad(Invalid),
}

/// `joined`
pub fn joined(tree: &Tree, view: &[u8], node: NodeId, number: u64) -> Joined {
    let piece_number = if number == BIT_STRING { BIT_STRING } else { OCTET_STRING };
    let n = tree.node(node);
    let whole: Rc<[u8]> = Rc::from(&view[n.body()..n.stop()]);
    let bad = |problem| Joined::Bad(Invalid { data: whole.clone(), problem });
    let mut result = Vec::new();
    let mut unused = 0u8;
    for piece in pieces(tree, node) {
        let p: &Node = tree.node(piece);
        if let Some(problem) = p.problem {
            return bad(problem);
        }
        if p.tag_class() != 0 || p.number() != piece_number {
            return bad(Problem::BadPiece);
        }
        if p.children.is_some() {
            continue;
        }
        let mut contents = &view[p.body()..p.stop()];
        if piece_number == BIT_STRING {
            if unused != 0 || contents.is_empty() {
                return bad(Problem::BadBitString);
            }
            unused = contents[0];
            contents = &contents[1..];
        }
        result.extend_from_slice(contents);
    }
    if piece_number == BIT_STRING {
        result.insert(0, unused);
    }
    Joined::Ok(result)
}

/// `value`: the value of an element read as the universal type with the given number or its
/// own.
pub fn value(tree: &Tree, view: &[u8], node: NodeId, number: Option<u64>) -> Prim {
    let n = tree.node(node);
    let kind = number.unwrap_or(n.number());
    if let Some(problem) = n.problem {
        return invalid(&view[n.body()..n.stop()], problem);
    }
    if n.children.is_none() {
        return decode(kind, &view[n.body()..n.stop()]);
    }
    if !is_string_type(kind) {
        return invalid(&view[n.body()..n.stop()], Problem::ConstructedPrimitive);
    }
    match joined(tree, view, node, kind) {
        Joined::Bad(i) => Prim::Invalid(i),
        Joined::Ok(contents) => decode(kind, &contents),
    }
}
