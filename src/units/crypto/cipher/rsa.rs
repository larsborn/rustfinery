//! RSA: the units `rsa` and `rsakey`, and the key formats that both of them read.
//!
//! The key formats are those of `normalize_rsa_key` in the reference implementation, tried in
//! its order: `hexmod:hexexp` text, XKMS (XML), Microsoft CryptoAPI and CNG key blobs, and
//! everything that `Cryptodome.PublicKey.RSA.import_key` reads without a pass phrase (PEM, DER,
//! OpenSSH). The functions below keep apart the two ways in which the reference fails while it
//! looks at a format: a `ValueError` means "not this format" and makes it try the next one, any
//! other exception ends the unit.

use num_bigint::{BigInt, Sign};
use num_integer::Integer;
use num_traits::{One, Signed, Zero};

use crate::args::Args;
use crate::chunk::Chunk;
use crate::digest::sha1;
use crate::error::{Error, Result};
use crate::random::secure_bytes;
use crate::unit::{Out, Unit};
use crate::value::int_to_bytes;

use super::util::{b16decode, b64decode, b64encode};

// ------------------------------------------------------------------------------------ errors

/// Why a key format could not be read.
enum Fail {
    /// A `ValueError` of the reference: the data is not in this format.
    Soft(String),
    /// Any other exception of the reference: it ends the search for a format.
    Hard(Error),
}

type Try<T> = std::result::Result<T, Fail>;

fn soft<T>(message: &str) -> Try<T> {
    Err(Fail::Soft(message.to_string()))
}

fn hard<T>(error: Error) -> Try<T> {
    Err(Fail::Hard(error))
}

impl From<Fail> for Error {
    fn from(fail: Fail) -> Error {
        match fail {
            Fail::Soft(message) => Error::Value(message),
            Fail::Hard(error) => error,
        }
    }
}

/// Makes every failure final, for the places where the reference does not catch anything.
fn fatal<T>(result: Try<T>) -> Try<T> {
    result.map_err(|fail| Fail::Hard(fail.into()))
}

fn zero_division() -> Error {
    Error::ZeroDivision("integer division or modulo by zero".into())
}

// ------------------------------------------------------------------------------- arithmetic

fn int(value: u32) -> BigInt {
    BigInt::from(value)
}

fn unsigned_be(data: &[u8]) -> BigInt {
    BigInt::from_bytes_be(Sign::Plus, data)
}

fn unsigned_le(data: &[u8]) -> BigInt {
    BigInt::from_bytes_le(Sign::Plus, data)
}

/// Python's `a % m`.
fn pymod(a: &BigInt, m: &BigInt) -> Result<BigInt> {
    if m.is_zero() {
        return Err(zero_division());
    }
    Ok(a.mod_floor(m))
}

/// `pow(a, -1, m)` behind the checks of `Cryptodome.Util.number.inverse`.
fn inverse(a: &BigInt, m: &BigInt) -> Try<BigInt> {
    if m.is_zero() {
        return hard(Error::ZeroDivision("Modulus cannot be zero".into()));
    }
    if m.is_negative() {
        return soft("Modulus cannot be negative");
    }
    let egcd = a.mod_floor(m).extended_gcd(m);
    if !egcd.gcd.is_one() {
        return soft("base is not invertible for the given modulus");
    }
    Ok(egcd.x.mod_floor(m))
}

const SMALL_PRIMES: [u32; 46] = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107,
    109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199,
];

/// What `Cryptodome.Math.Primality.test_probable_prime` decides. The reference draws random
/// bases for its Miller-Rabin rounds and adds a Lucas test; here the bases are fixed, which
/// gives the same answer for everything but numbers that were built to deceive the test.
fn probably_prime(candidate: &BigInt) -> bool {
    let one = BigInt::one();
    if [1u32, 2, 3, 5].iter().any(|v| *candidate == int(*v)) {
        return true;
    }
    if candidate.is_negative() || candidate.is_even() {
        return false;
    }
    for prime in SMALL_PRIMES {
        let prime = int(prime);
        if *candidate == prime {
            return true;
        }
        if (candidate % &prime).is_zero() {
            return false;
        }
    }
    let root = candidate.sqrt();
    if &root * &root == *candidate {
        return false;
    }
    let minus_one = candidate - &one;
    let mut odd = minus_one.clone();
    let mut twos = 0u64;
    while odd.is_even() {
        odd >>= 1;
        twos += 1;
    }
    let bits = candidate.bits();
    let ranges: [(u64, usize); 10] =
        [(220, 30), (280, 20), (390, 15), (512, 10), (620, 7), (740, 6), (890, 5), (1200, 4), (1700, 3), (3700, 2)];
    let rounds = ranges.iter().find(|(limit, _)| bits < *limit).map_or(1, |(_, count)| *count).max(12);
    'bases: for base in SMALL_PRIMES.iter().take(rounds) {
        let mut z = int(*base).modpow(&odd, candidate);
        if z == one || z == minus_one {
            continue;
        }
        for _ in 1..twos {
            z = (&z * &z) % candidate;
            if z == minus_one {
                continue 'bases;
            }
            if z == one {
                return false;
            }
        }
        return false;
    }
    true
}

// ---------------------------------------------------------------------------------- the key

#[derive(Clone)]
struct Private {
    d: BigInt,
    p: BigInt,
    q: BigInt,
    /// The CRT coefficient as PyCryptodome understands it: the inverse of `p` modulo `q`.
    u: BigInt,
    dp: BigInt,
    dq: BigInt,
}

#[derive(Clone)]
struct Key {
    n: BigInt,
    e: BigInt,
    private: Option<Private>,
}

impl Key {
    /// `RsaKey(n=, e=, d=, p=, q=, u=)`, which checks nothing.
    fn raw(n: BigInt, e: BigInt, d: BigInt, p: BigInt, q: BigInt, u: BigInt) -> Result<Key> {
        let dp = pymod(&d, &(&p - 1))?;
        let dq = pymod(&d, &(&q - 1))?;
        Ok(Key { n, e, private: Some(Private { d, p, q, u, dp, dq }) })
    }

    fn public(&self) -> Key {
        Key { n: self.n.clone(), e: self.e.clone(), private: None }
    }

    fn size_in_bytes(&self) -> usize {
        match self.n.bits() {
            0 => 0,
            bits => ((bits - 1) / 8 + 1) as usize,
        }
    }

    fn d(&self) -> Result<&BigInt> {
        match &self.private {
            Some(private) => Ok(&private.d),
            None => Err(Error::Value("No private exponent available for public keys".into())),
        }
    }

    /// The integers of the PKCS#1 structure `RSAPrivateKey` after the modulus and the public
    /// exponent: d, p, q, d mod (p-1), d mod (q-1), and the inverse of q modulo p.
    fn private_numbers(&self, private: &Private) -> Result<Vec<BigInt>> {
        Ok(vec![
            private.d.clone(),
            private.p.clone(),
            private.q.clone(),
            pymod(&private.d, &(&private.p - 1))?,
            pymod(&private.d, &(&private.q - 1))?,
            inverse(&private.q, &private.p)?,
        ])
    }

    /// `export_key('DER')`: PKCS#1 for a private key, a SubjectPublicKeyInfo for a public one.
    fn export_der(&self) -> Result<Vec<u8>> {
        match &self.private {
            Some(private) => {
                let mut body = der_integer(&BigInt::zero());
                body.extend(der_integer(&self.n));
                body.extend(der_integer(&self.e));
                for number in self.private_numbers(private)? {
                    body.extend(der_integer(&number));
                }
                Ok(der_wrap(0x30, &body))
            }
            None => {
                let mut numbers = der_integer(&self.n);
                numbers.extend(der_integer(&self.e));
                let mut bits = vec![0u8];
                bits.extend(der_wrap(0x30, &numbers));
                let mut algorithm = der_wrap(0x06, &OID_RSA_DER);
                algorithm.extend(der_wrap(0x05, &[]));
                let mut body = der_wrap(0x30, &algorithm);
                body.extend(der_wrap(0x03, &bits));
                Ok(der_wrap(0x30, &body))
            }
        }
    }

    /// `export_key('PEM')`, without a line break at the end.
    fn export_pem(&self) -> Result<Vec<u8>> {
        let marker = if self.private.is_some() { "RSA PRIVATE KEY" } else { "PUBLIC KEY" };
        let der = self.export_der()?;
        let mut out = format!("-----BEGIN {}-----\n", marker).into_bytes();
        for line in der.chunks(48) {
            out.extend(b64encode(line));
            out.push(b'\n');
        }
        out.extend(format!("-----END {}-----", marker).into_bytes());
        Ok(out)
    }
}

/// `Cryptodome.PublicKey.RSA.construct` with its consistency checks. The factors are computed
/// from the private exponent when they are not given, and the CRT coefficient from the factors.
fn construct(n: BigInt, e: BigInt, d: Option<BigInt>, factors: Option<(BigInt, BigInt)>, u: Option<BigInt>) -> Try<Key> {
    let one = BigInt::one();
    let key = match d {
        None => Key { n, e, private: None },
        Some(d) => {
            let (p, q) = match factors {
                Some(factors) => factors,
                None => recover_factors(&n, &e, &d)?,
            };
            let u = match u {
                Some(u) => u,
                None => inverse(&p, &q)?,
            };
            Key::raw(n, e, d, p, q, u).map_err(Fail::Hard)?
        }
    };
    let (n, e) = (&key.n, &key.e);
    if *e <= one || e >= n {
        return soft("Invalid RSA public exponent");
    }
    if !n.gcd(e).is_one() {
        return soft("RSA public exponent is not coprime to modulus");
    }
    if n.is_even() {
        return soft("RSA modulus is not odd");
    }
    if let Some(Private { d, p, q, u, .. }) = &key.private {
        if *d <= one || d >= n {
            return soft("Invalid RSA private exponent");
        }
        if !n.gcd(d).is_one() {
            return soft("RSA private exponent is not coprime to modulus");
        }
        if p * q != *n {
            return soft("RSA factors do not match modulus");
        }
        if !probably_prime(p) {
            return soft("RSA factor p is composite");
        }
        if !probably_prime(q) {
            return soft("RSA factor q is composite");
        }
        let (a, b): (BigInt, BigInt) = (p - &one, q - &one);
        let phi = &a * &b;
        let gcd = a.gcd(&b);
        if gcd.is_zero() {
            return hard(zero_division());
        }
        let lcm = phi.div_floor(&gcd);
        if !pymod(&(e * d), &lcm).map_err(Fail::Hard)?.is_one() {
            return soft("Invalid RSA condition");
        }
        if *u <= one || u >= q {
            return soft("Invalid RSA component u");
        }
        if !pymod(&(p * u), q).map_err(Fail::Hard)?.is_one() {
            return soft("Invalid RSA component u with p");
        }
    }
    Ok(key)
}

/// The factors of the modulus from both exponents, see 8.2.2(i) in the Handbook of Applied
/// Cryptography. The candidates are tried in the order of the reference, because it decides
/// which of the two factors becomes `p`.
fn recover_factors(n: &BigInt, e: &BigInt, d: &BigInt) -> Try<(BigInt, BigInt)> {
    let one = BigInt::one();
    let ktot: BigInt = d * e - &one;
    if ktot.is_zero() {
        // The reference never returns from its loop that halves zero until it is odd, see
        // temp/bugs/crypto-cipher.md, section 17.
        return hard(Error::Value("Unable to compute factors p and q from exponent d.".into()));
    }
    let mut t = ktot.clone();
    while t.is_even() {
        t = t.div_floor(&int(2));
    }
    let mut a = int(2);
    while a < int(100) {
        let mut k = t.clone();
        while k < ktot {
            if n.is_zero() {
                return hard(zero_division());
            }
            if n.is_negative() || k.is_negative() {
                return hard(Error::Value("Unable to compute factors p and q from exponent d.".into()));
            }
            let cand = a.modpow(&k, n);
            if cand != one && cand != n - 1 && cand.modpow(&int(2), n) == one {
                let p = n.gcd(&(cand + 1));
                if p.is_zero() || !(n % &p).is_zero() {
                    return hard(Error::Value("the computed factor does not divide the modulus".into()));
                }
                let q = n.div_floor(&p);
                return Ok((p, q));
            }
            k *= 2;
        }
        a += 2;
    }
    soft("Unable to compute factors p and q from exponent d.")
}

// --------------------------------------------------------------------------------------- DER

/// The content octets of the object identifier 1.2.840.113549.1.1.1 (rsaEncryption).
const OID_RSA_DER: [u8; 9] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
const OID_RSA: &str = "1.2.840.113549.1.1.1";
const OID_RSA_PSS: &str = "1.2.840.113549.1.1.10";

fn der_wrap(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if payload.len() > 127 {
        let length = payload.len().to_be_bytes();
        let skip = length.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (length.len() - skip) as u8);
        out.extend_from_slice(&length[skip..]);
    } else {
        out.push(payload.len() as u8);
    }
    out.extend_from_slice(payload);
    out
}

fn der_integer(value: &BigInt) -> Vec<u8> {
    der_wrap(0x02, &value.to_signed_bytes_be())
}

/// A member of a DER sequence as PyCryptodome keeps it: integers are decoded, everything else
/// stays the encoded element.
enum Item<'a> {
    Int(BigInt),
    Raw(&'a [u8]),
}

impl<'a> Item<'a> {
    fn raw(&self) -> Try<&'a [u8]> {
        match self {
            Item::Raw(data) => Ok(data),
            Item::Int(_) => soft("Input is not a byte string"),
        }
    }

    fn is_int(&self, value: u32) -> bool {
        matches!(self, Item::Int(v) if *v == int(value))
    }
}

/// Reads one element from the start of the data: its tag, its content, and its whole size.
fn der_element(data: &[u8], expected: Option<u8>) -> Try<(u8, &[u8], usize)> {
    const SHORT: &str = "Not enough data for DER decoding";
    let Some(tag) = data.first().copied() else { return soft(SHORT) };
    if expected.is_some_and(|e| e != tag) {
        return soft("Unexpected DER tag");
    }
    let Some(first) = data.get(1).copied() else { return soft(SHORT) };
    let mut start = 2usize;
    let mut length = first as usize;
    if first > 127 {
        let count = (first & 0x7F) as usize;
        let Some(encoded) = data.get(start..start + count) else { return soft(SHORT) };
        start += count;
        if count == 0 {
            // PyCryptodome looks at the first of zero length octets here.
            return hard(Error::Index("index out of range".into()));
        }
        if encoded[0] == 0 {
            return soft("Invalid DER: length has leading zero");
        }
        if count > 8 {
            return soft(SHORT);
        }
        length = encoded.iter().fold(0u64, |acc, b| (acc << 8) | *b as u64).try_into().unwrap_or(usize::MAX);
        if length <= 127 {
            return soft("Invalid DER: length in long form but smaller than 128");
        }
    }
    let Some(end) = start.checked_add(length) else { return soft(SHORT) };
    let Some(payload) = data.get(start..end) else { return soft(SHORT) };
    Ok((tag, payload, end))
}

/// Decodes data that has to be exactly one element with the given tag; gives its content.
fn der_object(data: &[u8], tag: u8) -> Try<&[u8]> {
    let (_, payload, size) = der_element(data, Some(tag))?;
    if size < data.len() {
        return soft("Unexpected extra data after the DER structure");
    }
    Ok(payload)
}

/// `DerSequence().decode(data, nr_elements=...)`
fn der_sequence(data: &[u8], counts: std::ops::RangeInclusive<usize>) -> Try<Vec<Item<'_>>> {
    let (_, payload, size) = der_element(data, Some(0x30))?;
    let mut items = Vec::new();
    let mut rest = payload;
    while !rest.is_empty() {
        let (tag, content, size) = der_element(rest, None)?;
        if tag == 0x02 {
            items.push(Item::Int(BigInt::from_signed_bytes_be(content)));
        } else {
            items.push(Item::Raw(&rest[..size]));
        }
        rest = &rest[size..];
    }
    if !counts.contains(&items.len()) {
        return soft("Unexpected number of members in the sequence");
    }
    if size < data.len() {
        return soft("Unexpected extra data after the DER structure");
    }
    Ok(items)
}

/// A sequence of the given size that consists of integers which are not negative.
fn der_integers(data: &[u8], count: usize) -> Try<Vec<BigInt>> {
    let mut numbers = Vec::new();
    for item in der_sequence(data, count..=count)? {
        match item {
            Item::Int(value) if !value.is_negative() => numbers.push(value),
            _ => return soft("Some members are not INTEGERs"),
        }
    }
    Ok(numbers)
}

/// `DerObjectId().decode(data).value`
fn der_oid(data: &[u8]) -> Try<String> {
    let payload = der_object(data, 0x06)?;
    let mut parts: Vec<BigInt> = Vec::new();
    let mut value = BigInt::zero();
    for byte in payload {
        value = (value << 7) + int((*byte & 0x7F) as u32);
        if byte & 0x80 == 0 {
            parts.push(std::mem::take(&mut value));
        }
    }
    let Some(first) = parts.first().cloned() else { return soft("Empty payload") };
    let (arc, second) = if first < int(40) {
        (0, first)
    } else if first < int(80) {
        (1, first - 40)
    } else {
        (2, first - 80)
    };
    let mut text = format!("{}.{}", arc, second);
    for part in &parts[1..] {
        text.push_str(&format!(".{}", part));
    }
    Ok(text)
}

/// The algorithm identifier that the public and private key containers share: the object
/// identifier and whether there are parameters other than NULL.
fn der_algorithm(data: &[u8]) -> Try<(String, bool)> {
    let algorithm = der_sequence(data, 1..=2)?;
    let oid = der_oid(algorithm[0].raw()?)?;
    let parameters = match algorithm.get(1) {
        None => false,
        Some(Item::Int(_)) => true,
        Some(Item::Raw(data)) => match der_object(data, 0x05) {
            Ok(_) => false,
            Err(Fail::Soft(_)) => true,
            // The reference swallows every exception at this point.
            Err(Fail::Hard(_)) => true,
        },
    };
    Ok((oid, parameters))
}

fn import_pkcs1_private(data: &[u8]) -> Try<Key> {
    let mut der = der_integers(data, 9)?;
    if !der[0].is_zero() {
        return soft("No PKCS#1 encoding of an RSA private key");
    }
    let u = inverse(&der[4], &der[5])?;
    let q = der.swap_remove(5);
    let p = der.swap_remove(4);
    let d = der.swap_remove(3);
    let e = der.swap_remove(2);
    let n = der.swap_remove(1);
    construct(n, e, Some(d), Some((p, q)), Some(u))
}

fn import_pkcs1_public(data: &[u8]) -> Try<Key> {
    let mut der = der_integers(data, 2)?;
    let e = der.pop().unwrap_or_default();
    let n = der.pop().unwrap_or_default();
    construct(n, e, None, None, None)
}

fn import_subject_public_key_info(data: &[u8]) -> Try<Key> {
    let spki = der_sequence(data, 2..=2)?;
    let algorithm = spki[0].raw()?;
    let members = der_sequence(algorithm, 1..=2)?;
    let oid = der_oid(members[0].raw()?)?;
    let bits = der_object(spki[1].raw()?, 0x03)?;
    if bits.first().is_some_and(|b| *b != 0) {
        return soft("Not a valid BIT STRING");
    }
    let (_, parameters) = der_algorithm(algorithm)?;
    if (oid != OID_RSA && oid != OID_RSA_PSS) || parameters {
        return soft("No RSA subjectPublicKeyInfo");
    }
    import_pkcs1_public(bits.get(1..).unwrap_or_default())
}

fn import_x509_certificate(data: &[u8]) -> Try<Key> {
    let certificate = der_sequence(data, 3..=3)?;
    let tbs = der_sequence(certificate[0].raw()?, 6..=10)?;
    let index = match &tbs[0] {
        Item::Int(_) => 5,
        Item::Raw(version) => {
            // an INTEGER inside the explicit tag 0
            let inner = der_object(version, 0xA0)?;
            let number = BigInt::from_signed_bytes_be(der_object(inner, 0x02)?);
            if number != int(2) && number != int(3) {
                return soft("Incorrect X.509 certificate version");
            }
            6
        }
    };
    match tbs.get(index) {
        Some(item) => import_subject_public_key_info(item.raw()?),
        None => hard(Error::Index("list index out of range".into())),
    }
}

fn import_pkcs8(data: &[u8]) -> Try<Key> {
    let info = der_sequence(data, 2..=5)?;
    if info.len() == 2 {
        return soft("Not a valid clear PKCS#8 structure (maybe it is encrypted?)");
    }
    let valid = (info[0].is_int(0) && info.len() <= 4) || info[0].is_int(1);
    if !valid {
        return soft("Not a valid PrivateKeyInfo SEQUENCE");
    }
    let (oid, _) = der_algorithm(info[1].raw()?)?;
    let private = der_object(info[2].raw()?, 0x04)?;
    if oid != OID_RSA && oid != OID_RSA_PSS {
        return soft("No PKCS#8 encoded RSA key");
    }
    import_key_der(private)
}

/// `_import_keyDER`: the first structure that fits is taken.
fn import_key_der(data: &[u8]) -> Try<Key> {
    let decoders: [fn(&[u8]) -> Try<Key>; 5] = [
        import_pkcs1_private,
        import_pkcs1_public,
        import_subject_public_key_info,
        import_x509_certificate,
        import_pkcs8,
    ];
    for decode in decoders {
        match decode(data) {
            Err(Fail::Soft(_)) => continue,
            other => return other,
        }
    }
    soft("RSA key format is not supported")
}

// --------------------------------------------------------------------------------------- PEM

/// White space as Python sees it in text that was decoded as Latin-1.
fn is_space(byte: u8) -> bool {
    matches!(byte, 0x09..=0x0D | 0x1C..=0x20 | 0x85 | 0xA0)
}

fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from > haystack.len() {
        return None;
    }
    haystack[from..].windows(needle.len()).position(|w| w == needle).map(|k| k + from)
}

/// `Cryptodome.IO.PEM.decode` without a pass phrase: the armoured data.
fn pem_decode(text: &[u8]) -> Result<Vec<u8>> {
    let bad = |message: &str| Error::Value(message.to_string());
    // \s*-----BEGIN (.*)-----\s+
    let start = text.iter().position(|b| !is_space(*b)).unwrap_or(text.len());
    let head = &text[start..];
    if !head.starts_with(b"-----BEGIN ") {
        return Err(bad("Not a valid PEM pre boundary"));
    }
    let head = &head[11..];
    let line = &head[..head.iter().position(|b| *b == b'\n').unwrap_or(head.len())];
    let mut marker = None;
    for k in (0..line.len()).rev() {
        if line[k..].starts_with(b"-----") && head.get(k + 5).is_some_and(|b| is_space(*b)) {
            marker = Some(&line[..k]);
            break;
        }
    }
    let Some(marker) = marker else { return Err(bad("Not a valid PEM pre boundary")) };
    // -----END (.*)-----\s*$
    let end = text.len() - text.iter().rev().take_while(|b| is_space(**b)).count();
    let trimmed = &text[..end];
    let mut found = None;
    let mut from = 0;
    while let Some(at) = find(trimmed, b"-----END ", from) {
        let tail = &trimmed[at + 9..];
        if tail.len() >= 5 && tail.ends_with(b"-----") && !tail[..tail.len() - 5].contains(&b'\n') {
            found = Some(&tail[..tail.len() - 5]);
            break;
        }
        from = at + 1;
    }
    if found != Some(marker) {
        return Err(bad("Not a valid PEM post boundary"));
    }
    let lines: Vec<Vec<u8>> = text
        .split(|b| is_space(*b) && *b != b' ')
        .map(|line| line.iter().copied().filter(|b| *b != b' ').collect::<Vec<u8>>())
        .filter(|line| !line.is_empty())
        .collect();
    if lines.len() < 3 {
        return Err(bad("A PEM file must have at least 3 lines"));
    }
    if lines[1].starts_with(b"Proc-Type:4,ENCRYPTED") {
        return Err(bad("PEM is encrypted, but no passphrase available"));
    }
    let body = lines[1..lines.len() - 1].concat();
    if !body.is_ascii() {
        return Err(bad("string argument should contain only ASCII characters"));
    }
    b64decode(&body, false, false)
}

/// Reads length-prefixed fields of the OpenSSH formats.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn number(&mut self) -> Result<u32> {
        if self.0.len() < 4 {
            return Err(Error::Value("Insufficient data".into()));
        }
        let (head, rest) = self.0.split_at(4);
        self.0 = rest;
        Ok(u32::from_be_bytes([head[0], head[1], head[2], head[3]]))
    }

    fn bytes(&mut self) -> Result<&'a [u8]> {
        let size = self.number()? as usize;
        if self.0.len() < size {
            return Err(Error::Value("Insufficient data (V)".into()));
        }
        let (head, rest) = self.0.split_at(size);
        self.0 = rest;
        Ok(head)
    }
}

/// `_import_openssh_private_rsa` for keys that are not encrypted.
fn import_openssh_private(data: &[u8]) -> Result<Key> {
    let bad = |message: &str| Error::Value(message.to_string());
    let Some(data) = data.strip_prefix(b"openssh-key-v1\0") else { return Err(bad("Incorrect magic value")) };
    let mut fields = Fields(data);
    let cipher = fields.bytes()?;
    let _kdf = fields.bytes()?;
    let _options = fields.bytes()?;
    if fields.number()? != 1 {
        return Err(bad("We only handle 1 key at a time"));
    }
    let _public = fields.bytes()?;
    let encrypted = fields.bytes()?;
    if !fields.0.is_empty() {
        return Err(bad("Too much data"));
    }
    if encrypted.len() % 8 != 0 {
        return Err(bad("Incorrect payload length"));
    }
    if cipher != b"none" {
        return Err(bad("The OpenSSH private key is encrypted, but no passphrase is available"));
    }
    let mut fields = Fields(encrypted);
    if fields.number()? != fields.number()? {
        return Err(bad("Incorrect checksum"));
    }
    if fields.bytes()? != b"ssh-rsa" {
        return Err(bad("This SSH key is not RSA"));
    }
    let n = unsigned_be(fields.bytes()?);
    let e = unsigned_be(fields.bytes()?);
    let d = unsigned_be(fields.bytes()?);
    let iqmp = unsigned_be(fields.bytes()?);
    let p = unsigned_be(fields.bytes()?);
    let q = unsigned_be(fields.bytes()?);
    let _comment = fields.bytes()?;
    if fields.0.iter().enumerate().any(|(k, byte)| *byte != ((k + 1) & 0xFF) as u8) {
        return Err(bad("Incorrect padding"));
    }
    // The factors change places, so that the stored coefficient is the one PyCryptodome keeps.
    Ok(construct(n, e, Some(d), Some((q, p)), Some(iqmp))?)
}

/// `Cryptodome.PublicKey.RSA.import_key` without a pass phrase.
fn import_key(data: &[u8]) -> Result<Key> {
    if data.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY") {
        return import_openssh_private(&pem_decode(data)?);
    }
    if data.starts_with(b"-----") {
        return Ok(import_key_der(&pem_decode(data)?)?);
    }
    if data.starts_with(b"ssh-rsa ") {
        let encoded = data.split(|b| *b == b' ').nth(1).unwrap_or_default();
        let mut rest = &b64decode(encoded, false, false)?[..];
        let mut parts = Vec::new();
        while rest.len() > 4 {
            let length = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
            rest = &rest[4..];
            let size = length.min(rest.len());
            parts.push(&rest[..size]);
            rest = &rest[size..];
        }
        if parts.len() < 3 {
            return Err(Error::Index("list index out of range".into()));
        }
        return Ok(construct(unsigned_be(parts[2]), unsigned_be(parts[1]), None, None, None)?);
    }
    if data.first() == Some(&0x30) {
        return Ok(import_key_der(data)?);
    }
    Err(Error::Value("RSA key format is not supported".into()))
}

// --------------------------------------------------------------------------------------- XML

struct XmlNode {
    tag: Vec<u8>,
    text: Vec<u8>,
    tail: Vec<u8>,
    children: Vec<XmlNode>,
}

enum XmlFail {
    /// The data is not a well-formed document.
    Malformed,
    /// The document uses something that this reader does not know.
    Unsupported(&'static str),
}

type Xml<T> = std::result::Result<T, XmlFail>;

/// A reader for the small part of XML that key files use. It is as strict as expat about what
/// a document is, because data that is not XML has to reach the other key formats.
struct XmlReader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> XmlReader<'a> {
    fn rest(&self) -> &'a [u8] {
        &self.data[self.at..]
    }

    fn peek(&self) -> Option<u8> {
        self.data.get(self.at).copied()
    }

    fn skip_space(&mut self) -> bool {
        let start = self.at;
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.at += 1;
        }
        self.at > start
    }

    fn expect(&mut self, byte: u8) -> Xml<()> {
        if self.peek() != Some(byte) {
            return Err(XmlFail::Malformed);
        }
        self.at += 1;
        Ok(())
    }

    fn skip_past(&mut self, needle: &[u8]) -> Xml<&'a [u8]> {
        let end = find(self.data, needle, self.at).ok_or(XmlFail::Malformed)?;
        let skipped = &self.data[self.at..end];
        self.at = end + needle.len();
        Ok(skipped)
    }

    fn name(&mut self) -> Xml<&'a [u8]> {
        let start = self.at;
        match self.peek() {
            Some(b) if b.is_ascii_alphabetic() || b == b'_' || b == b':' || b >= 0x80 => self.at += 1,
            _ => return Err(XmlFail::Malformed),
        }
        while matches!(self.peek(), Some(b) if b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'-' | b'.') || b >= 0x80) {
            self.at += 1;
        }
        Ok(&self.data[start..self.at])
    }

    fn comment(&mut self) -> Xml<()> {
        self.at += 4;
        self.skip_past(b"--")?;
        self.expect(b'>')
    }

    fn instruction(&mut self) -> Xml<()> {
        self.at += 2;
        if self.name()?.eq_ignore_ascii_case(b"xml") {
            return Err(XmlFail::Malformed);
        }
        self.skip_past(b"?>").map(|_| ())
    }

    /// Comments, processing instructions and white space between the parts of a document.
    fn misc(&mut self) -> Xml<()> {
        loop {
            self.skip_space();
            if self.rest().starts_with(b"<!--") {
                self.comment()?;
            } else if self.rest().starts_with(b"<?") {
                self.instruction()?;
            } else {
                return Ok(());
            }
        }
    }

    fn doctype(&mut self) -> Xml<()> {
        self.at += 9;
        if !self.skip_space() {
            return Err(XmlFail::Malformed);
        }
        self.name()?;
        loop {
            match self.peek() {
                None => return Err(XmlFail::Malformed),
                Some(b'>') => {
                    self.at += 1;
                    return Ok(());
                }
                Some(b'[') => return Err(XmlFail::Unsupported("XML keys with a document type definition")),
                Some(quote @ (b'"' | b'\'')) => {
                    self.at += 1;
                    self.skip_past(&[quote])?;
                }
                Some(_) => self.at += 1,
            }
        }
    }

    /// A character or entity reference; the reader is behind the ampersand.
    fn reference(&mut self, out: &mut Vec<u8>) -> Xml<()> {
        let body = self.skip_past(b";")?;
        let character = match body {
            b"lt" => '<',
            b"gt" => '>',
            b"amp" => '&',
            b"quot" => '"',
            b"apos" => '\'',
            _ => {
                let Some(number) = body.strip_prefix(b"#") else {
                    let mut probe = XmlReader { data: body, at: 0 };
                    return match probe.name() {
                        Ok(name) if name.len() == body.len() => {
                            Err(XmlFail::Unsupported("XML keys with entities that are not defined"))
                        }
                        _ => Err(XmlFail::Malformed),
                    };
                };
                let text = std::str::from_utf8(number).map_err(|_| XmlFail::Malformed)?;
                let code = match text.strip_prefix('x') {
                    Some(hex) if !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()) => {
                        u32::from_str_radix(hex, 16).ok()
                    }
                    None if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) => text.parse().ok(),
                    _ => None,
                };
                let allowed = |c: u32| matches!(c, 0x9 | 0xA | 0xD | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF);
                code.filter(|c| allowed(*c)).and_then(char::from_u32).ok_or(XmlFail::Malformed)?
            }
        };
        let mut buffer = [0u8; 4];
        out.extend_from_slice(character.encode_utf8(&mut buffer).as_bytes());
        Ok(())
    }

    fn element(&mut self, depth: usize) -> Xml<XmlNode> {
        if depth > 200 {
            return Err(XmlFail::Unsupported("XML keys that are nested this deep"));
        }
        self.expect(b'<')?;
        let tag = self.name()?;
        let mut node = XmlNode { tag: tag.to_vec(), text: Vec::new(), tail: Vec::new(), children: Vec::new() };
        let mut attributes: Vec<&[u8]> = Vec::new();
        loop {
            let spaced = self.skip_space();
            if self.rest().starts_with(b"/>") {
                self.at += 2;
                return Ok(node);
            }
            if self.peek() == Some(b'>') {
                self.at += 1;
                break;
            }
            if !spaced {
                return Err(XmlFail::Malformed);
            }
            let name = self.name()?;
            if attributes.contains(&name) {
                return Err(XmlFail::Malformed);
            }
            attributes.push(name);
            self.skip_space();
            self.expect(b'=')?;
            self.skip_space();
            let quote = match self.peek() {
                Some(quote @ (b'"' | b'\'')) => quote,
                _ => return Err(XmlFail::Malformed),
            };
            self.at += 1;
            let mut value = Vec::new();
            loop {
                match self.peek() {
                    None | Some(b'<') => return Err(XmlFail::Malformed),
                    Some(b) if b == quote => break,
                    Some(b'&') => {
                        self.at += 1;
                        self.reference(&mut value)?;
                    }
                    Some(_) => self.at += 1,
                }
            }
            self.at += 1;
        }
        loop {
            let rest = self.rest();
            if rest.is_empty() {
                return Err(XmlFail::Malformed);
            }
            if rest.starts_with(b"</") {
                self.at += 2;
                if self.name()? != tag {
                    return Err(XmlFail::Malformed);
                }
                self.skip_space();
                self.expect(b'>')?;
                return Ok(node);
            }
            if rest.starts_with(b"<!--") {
                self.comment()?;
                continue;
            }
            if rest.starts_with(b"<?") {
                self.instruction()?;
                continue;
            }
            if rest.starts_with(b"<") && !rest.starts_with(b"<![CDATA[") {
                let child = self.element(depth + 1)?;
                node.children.push(child);
                continue;
            }
            let target = match node.children.last_mut() {
                Some(child) => &mut child.tail,
                None => &mut node.text,
            };
            if rest.starts_with(b"<![CDATA[") {
                self.at += 9;
                let end = find(self.data, b"]]>", self.at).ok_or(XmlFail::Malformed)?;
                target.extend_from_slice(&self.data[self.at..end]);
                self.at = end + 3;
            } else if rest.starts_with(b"&") {
                self.at += 1;
                let mut text = Vec::new();
                self.reference(&mut text)?;
                let target = match node.children.last_mut() {
                    Some(child) => &mut child.tail,
                    None => &mut node.text,
                };
                target.extend(text);
            } else if rest.starts_with(b"]]>") || (rest[0] < 0x20 && !matches!(rest[0], b'\t' | b'\r' | b'\n')) {
                return Err(XmlFail::Malformed);
            } else {
                target.push(rest[0]);
                self.at += 1;
            }
        }
    }

    fn document(&mut self) -> Xml<XmlNode> {
        let data = self.data;
        if data.starts_with(&[0xFF, 0xFE]) || data.starts_with(&[0xFE, 0xFF]) || data.starts_with(b"<\0") || data.starts_with(b"\0<") {
            return Err(XmlFail::Unsupported("XML keys that are encoded as UTF-16"));
        }
        if data.starts_with(&[0xEF, 0xBB, 0xBF]) {
            self.at = 3;
        }
        let mut utf8 = true;
        let rest = self.rest();
        if rest.starts_with(b"<?xml") && rest.get(5).is_some_and(|b| b" \t\r\n".contains(b)) {
            self.at += 5;
            let declaration = self.skip_past(b"?>")?;
            if let Some(at) = find(declaration, b"encoding", 0) {
                let value: Vec<u8> = declaration[at + 8..]
                    .iter()
                    .copied()
                    .skip_while(|b| b" \t\r\n=".contains(b))
                    .skip(1)
                    .take_while(|b| *b != b'"' && *b != b'\'')
                    .map(|b| b.to_ascii_lowercase())
                    .collect();
                match &value[..] {
                    b"utf-8" | b"utf8" => {}
                    b"iso-8859-1" | b"latin-1" | b"latin1" => utf8 = false,
                    _ if data.is_ascii() && !value.starts_with(b"utf-16") && !value.starts_with(b"utf16") => {}
                    _ => return Err(XmlFail::Unsupported("XML keys in this encoding")),
                }
            }
        }
        if utf8 && std::str::from_utf8(data).is_err() {
            return Err(XmlFail::Malformed);
        }
        self.misc()?;
        if self.rest().starts_with(b"<!DOCTYPE") {
            self.doctype()?;
            self.misc()?;
        }
        let root = self.element(0)?;
        self.misc()?;
        if self.at < data.len() {
            return Err(XmlFail::Malformed);
        }
        Ok(root)
    }
}

/// `refinery.lib.xml.parse`: the root of the document, or nothing if the data is not XML.
fn xml_parse(data: &[u8]) -> Result<Option<XmlNode>> {
    match (XmlReader { data, at: 0 }).document() {
        Ok(root) => Ok(Some(root)),
        Err(XmlFail::Malformed) => Ok(None),
        Err(XmlFail::Unsupported(what)) => Err(Error::NotImplemented(what.to_string())),
    }
}

/// The numbers of an XKMS key pair: modulus, exponent, and what there is of the private key.
/// Nothing is returned when the document is no such key.
#[allow(clippy::type_complexity)]
fn xml_components(root: &XmlNode, force_public: bool) -> Option<(BigInt, BigInt, Option<BigInt>, Option<(BigInt, BigInt)>)> {
    let mut numbers: Vec<(Vec<u8>, BigInt)> = Vec::new();
    for child in &root.children {
        let content = if !child.text.is_empty() { &child.text } else { &child.tail };
        if !content.is_ascii() {
            return None;
        }
        let value = unsigned_be(&b64decode(content, false, false).ok()?);
        let tag = child.tag.to_ascii_uppercase();
        numbers.retain(|(known, _)| *known != tag);
        numbers.push((tag, value));
    }
    let get = |tag: &[u8]| numbers.iter().find(|(known, _)| known == tag).map(|(_, value)| value.clone());
    let modulus = get(b"MODULUS")?;
    let exponent = get(b"EXPONENT")?;
    if force_public {
        return Some((modulus, exponent, None, None));
    }
    match get(b"D").filter(|d| !d.is_zero()) {
        None => Some((modulus, exponent, None, None)),
        Some(d) => {
            let p = get(b"P").filter(|p| !p.is_zero());
            let q = get(b"Q").filter(|q| !q.is_zero());
            Some((modulus, exponent, Some(d), p.zip(q)))
        }
    }
}

// --------------------------------------------------------------------- Microsoft key blobs

/// A reader like `refinery.lib.structures.StructReader`: reading over the end is an `EOF`
/// exception, which is not a `ValueError` and therefore ends the search for a key format
/// (temp/bugs/crypto-cipher.md, section 15).
struct Blob<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Blob<'a> {
    fn take(&mut self, count: u64) -> Try<&'a [u8]> {
        let left = self.data.len() - self.at;
        if count > left as u64 {
            return hard(Error::Value(format!(
                "Unexpected end of buffer; attempted to read {} bytes, but got only {}.",
                count, left
            )));
        }
        let start = self.at;
        self.at += count as usize;
        Ok(&self.data[start..self.at])
    }

    fn u32(&mut self) -> Try<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// `read_integer` with a size in bits.
    fn integer(&mut self, bits: u64, big_endian: bool) -> Try<BigInt> {
        if bits % 8 != 0 {
            return soft("only multiples of 8 bits can be read");
        }
        let data = self.take(bits / 8)?;
        Ok(if big_endian { unsigned_be(data) } else { unsigned_le(data) })
    }
}

const BLOB_TYPES: [u8; 8] = [0x1, 0x6, 0x7, 0x8, 0x9, 0xA, 0xB, 0xC];
const CALG_RSA_KEYX: u32 = 0xA400;
const CALG_RSA_SIGN: u32 = 0x2400;
const ALGORITHMS: [u32; 49] = [
    0x6603, 0x6609, 0x6611, 0x660E, 0x660F, 0x6610, 0xAA03, 0x660C, 0x6601, 0x6604, 0xAA02, 0xAA01, 0x2200, 0xAA05,
    0xAE06, 0x2203, 0xA001, 0x800B, 0xA003, 0x8009, 0xAA04, 0x8005, 0x8001, 0x8002, 0x8003, 0x2000, 0xFFFFFFFF,
    0xFFFFFFFE, 0x4C04, 0x6602, 0x6801, 0x660D, CALG_RSA_KEYX, CALG_RSA_SIGN, 0x4C07, 0x4C03, 0x4C02, 0x6802, 0x8004,
    0x800C, 0x800D, 0x800E, 0x660A, 0x4C05, 0x4C01, 0x8008, 0x660B, 0x4C06, 0x800A,
];

/// `RSAPUBKEY`: the size in bits, the public exponent and the modulus.
fn blob_public(blob: &mut Blob) -> Try<(u64, BigInt, BigInt)> {
    let magic = &blob.data[blob.at..(blob.at + 4).min(blob.data.len())];
    blob.at += magic.len();
    if magic != b"RSA1" && magic != b"RSA2" {
        return soft("Invalid signature");
    }
    let size = blob.u32()? as u64;
    let exponent = int(blob.u32()?);
    if size % 8 != 0 {
        return soft("The bitlength is not a multiple of 8.");
    }
    let modulus = blob.integer(size, false)?;
    Ok((size, exponent, modulus))
}

/// `CRYPTOKEY.Parse(key)` and the conversion of what it found into a key.
fn import_cryptokey(data: &[u8], force_public: bool) -> Try<Key> {
    let mut blob = Blob { data, at: 0 };
    let header = blob.take(8)?;
    let kind = header[0];
    let algorithm = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    if !BLOB_TYPES.contains(&kind) {
        return soft("not a key blob type");
    }
    if !ALGORITHMS.contains(&algorithm) {
        return soft("not a key blob algorithm");
    }
    let other = |name: &str| -> Try<Key> {
        hard(Error::Value(format!("The provided key is of invalid type {}.", name)))
    };
    match kind {
        0x9 | 0xB | 0xC => return soft("Unsupported type"),
        0x8 => {
            blob.u32()?;
            return other("PLAINTEXTKEYBLOB");
        }
        0x1 => {
            if !blob.data[8..].starts_with(&[0, 0xA4, 0, 0]) {
                return soft("Invalid magic bytes");
            }
            return other("SIMPLEBLOB");
        }
        _ => {}
    }
    if algorithm != CALG_RSA_KEYX && algorithm != CALG_RSA_SIGN {
        return soft("Unknown algorithm");
    }
    if kind == 0xA {
        let head = blob.take(8)?;
        if &head[..4] != b"\0DH1" && &head[..4] != b"\0DH2" {
            return soft("Invalid magic bytes");
        }
        let size = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) as u64;
        if size % 8 != 0 {
            return soft("Bit length is not a multiple of 8.");
        }
        for _ in 0..3 {
            blob.integer(size, false)?;
        }
        return other("PUBLICKEYBLOBEX");
    }
    let (size, e, n) = blob_public(&mut blob)?;
    if kind == 0x6 {
        return fatal(construct(n, e, None, None, None));
    }
    let half = size / 2;
    let p = blob.integer(half, false)?;
    let q = blob.integer(half, false)?;
    let _exp1 = blob.integer(half, false)?;
    let _exp2 = blob.integer(half, false)?;
    let coefficient = blob.integer(half, false)?;
    let d = blob.integer(size, false)?;
    // PRIVATEKEYBLOB._check
    if p.is_zero() {
        return hard(zero_division());
    }
    if n.div_floor(&p) != q {
        return soft("Product of primes does not equal the modulus.");
    }
    let (a, b): (BigInt, BigInt) = (&p - 1, &q - 1);
    let gcd = a.gcd(&b);
    if gcd.is_zero() {
        return hard(zero_division());
    }
    let totient = (a * b).div_floor(&gcd);
    if !pymod(&(&e * &d), &totient).map_err(Fail::Hard)?.is_one() {
        return soft("Public exponent is not a modular inverse of private exponent.");
    }
    if force_public {
        return fatal(construct(n, e, None, None, None));
    }
    // The reference first asks PyCryptodome to check the key and builds it unchecked when that
    // fails, with the coefficient of the blob in either case. That coefficient is the inverse
    // of q modulo p, which is not the one PyCryptodome calculates with: see `oaep_decrypt`.
    Key::raw(n, e, d, p, q, coefficient).map_err(Fail::Hard)
}

/// `BCRYPT_RSAKEY_BLOB.Parse(key).convert(force_public)`
fn import_bcrypt(data: &[u8], force_public: bool) -> Try<Key> {
    let mut blob = Blob { data, at: 0 };
    let magic = blob.u32()?;
    let _bits = blob.u32()?;
    let e_size = blob.u32()? as u64 * 8;
    let n_size = blob.u32()? as u64 * 8;
    let p_size = blob.u32()? as u64 * 8;
    let q_size = blob.u32()? as u64 * 8;
    let (private, full) = match magic {
        0x31415352 => (false, false),
        0x32415352 => (true, false),
        0x33415352 => (true, true),
        _ => return soft("not a BCrypt RSA key blob"),
    };
    let e = blob.integer(e_size, true)?;
    let n = blob.integer(n_size, true)?;
    let mut secret = None;
    if private {
        let p = blob.integer(p_size, true)?;
        let q = blob.integer(q_size, true)?;
        if full {
            let _exp1 = blob.integer(p_size, true)?;
            let _exp2 = blob.integer(q_size, true)?;
            let _coefficient = blob.integer(p_size, true)?;
            let d = blob.integer(n_size, true)?;
            secret = Some((d, p, q));
        }
    }
    if force_public || !private {
        return fatal(construct(n, e, None, None, None));
    }
    match secret {
        Some((d, p, q)) => fatal(construct(n, e, Some(d), Some((p, q)), None)),
        // See temp/bugs/crypto-cipher.md: the reference fails with a TypeError for these blobs,
        // because they do not contain the private exponent and it does not compute it.
        None => hard(Error::Type("unsupported operand type(s) for %: 'NoneType' and 'int'".into())),
    }
}

/// `normalize_rsa_key` of the reference implementation.
fn normalize_rsa_key(key: &[u8], force_public: bool) -> Result<Key> {
    if let Some(colon) = key.iter().position(|b| *b == b':') {
        if let (Ok(modulus), Ok(exponent)) = (b16decode(&key[..colon]), b16decode(&key[colon + 1..])) {
            if let Ok(key) = construct(unsigned_be(&modulus), unsigned_be(&exponent), None, None, None) {
                return Ok(key);
            }
        }
    }
    let decoded = b64decode(key, false, true).ok();
    let key = decoded.as_deref().unwrap_or(key);
    if let Some(root) = xml_parse(key)? {
        if let Some((n, e, d, factors)) = xml_components(&root, force_public) {
            return Ok(construct(n, e, d, factors, None)?);
        }
    }
    match import_cryptokey(key, force_public) {
        Err(Fail::Soft(_)) => {}
        other => return Ok(other?),
    }
    match import_bcrypt(key, force_public) {
        Err(Fail::Soft(_)) => {}
        other => return Ok(other?),
    }
    let key = import_key(key)?;
    Ok(if force_public { key.public() } else { key })
}

// ---------------------------------------------------------------------------------- padding

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
enum Pad {
    #[default]
    Auto,
    None,
    Oaep,
    Pkcs15,
    Pkcs10,
}

const SHA1_SIZE: usize = 20;

/// MGF1 with SHA-1.
fn mgf1(seed: &[u8], length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(length + SHA1_SIZE);
    let mut counter = 0u32;
    while out.len() < length {
        let mut block = seed.to_vec();
        block.extend_from_slice(&counter.to_be_bytes());
        out.extend(sha1(&block));
        counter += 1;
    }
    out.truncate(length);
    out
}

fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(x, y)| x ^ y).collect()
}

/// `PKCS1_OAEP.new(key).encrypt(message)`: SHA-1, MGF1 with SHA-1, and an empty label.
fn oaep_encrypt(key: &Key, message: &[u8]) -> Result<Vec<u8>> {
    let k = key.size_in_bytes();
    if k < message.len() + 2 * SHA1_SIZE + 2 {
        return Err(Error::Value("Plaintext is too long.".into()));
    }
    let mut db = sha1(b"");
    db.resize(k - message.len() - SHA1_SIZE - 2, 0);
    db.push(1);
    db.extend_from_slice(message);
    let seed = secure_bytes(SHA1_SIZE);
    let masked_db = xor(&db, &mgf1(&seed, k - SHA1_SIZE - 1));
    let masked_seed = xor(&seed, &mgf1(&masked_db, SHA1_SIZE));
    let mut em = vec![0u8];
    em.extend(masked_seed);
    em.extend(masked_db);
    let em = unsigned_be(&em);
    if em >= key.n {
        return Err(Error::Value("Plaintext too large".into()));
    }
    int_to_bytes(&em.modpow(&key.e, &key.n), k, true, false)
}

/// `PKCS1_OAEP.new(key).decrypt(ciphertext)`
fn oaep_decrypt(key: &Key, private: &Private, ciphertext: &[u8]) -> Result<Vec<u8>> {
    let k = key.size_in_bytes();
    if ciphertext.len() != k || k < SHA1_SIZE + 2 {
        return Err(Error::Value("Ciphertext with incorrect length.".into()));
    }
    let c = unsigned_be(ciphertext);
    if c >= key.n {
        return Err(Error::Value("Ciphertext too large".into()));
    }
    // PyCryptodome decrypts with the Chinese remainder theorem and trusts the coefficient of
    // the key. When that is not the inverse of p modulo q, as for Microsoft key blobs, the
    // result is not the plain text and the padding check below fails, here like there.
    let Private { p, q, u, dp, dq, .. } = private;
    if !p.is_positive() || !q.is_positive() {
        return Err(Error::Value("Incorrect decryption.".into()));
    }
    let m1 = c.modpow(dp, p);
    let m2 = c.modpow(dq, q);
    let h = ((m2 - &m1) * u).mod_floor(q);
    let m = (h * p + m1).mod_floor(&key.n);
    let em = int_to_bytes(&m, k, true, false)?;
    let label = sha1(b"");
    let (masked_seed, masked_db) = em[1..].split_at(SHA1_SIZE);
    let seed = xor(masked_seed, &mgf1(masked_db, SHA1_SIZE));
    let db = xor(masked_db, &mgf1(&seed, k - SHA1_SIZE - 1));
    let rest = &db[SHA1_SIZE..];
    let mark = rest.iter().position(|b| *b != 0);
    match mark {
        Some(at) if em[0] == 0 && db[..SHA1_SIZE] == label[..] && rest[at] == 1 => Ok(rest[at + 1..].to_vec()),
        _ => Err(Error::Value("Incorrect decryption.".into())),
    }
}

/// `refinery.lib.tools.splitchunks`, also for the sizes that are not positive: the unit gets
/// there with keys of less than 12 bytes (temp/bugs/crypto-cipher.md, section 14).
fn splitchunks(data: &[u8], size: i64) -> Result<Vec<&[u8]>> {
    if data.len() as i64 <= size {
        return Ok(vec![data]);
    }
    match size {
        0 => Err(Error::Value("range() arg 3 must not be zero".into())),
        size if size < 0 => Ok(Vec::new()),
        size => Ok(data.chunks(size as usize).collect()),
    }
}

// ------------------------------------------------------------------------------ the unit rsa

/// Implements single block RSA encryption and decryption.
#[derive(Default)]
pub struct Rsa {
    padding: Pad,
    swapkeys: bool,
    /// The key that was parsed last, with the bytes it was parsed from.
    cache: Option<(Vec<u8>, Key)>,
}

/// One use of the unit on a chunk: the reference keeps the padding that it detected, and
/// whether OAEP is still worth a try, for all blocks of the chunk.
struct Session<'a> {
    key: &'a Key,
    swapkeys: bool,
    oaep: bool,
    pads: Pad,
}

impl Session<'_> {
    fn blocksize(&self) -> usize {
        self.key.size_in_bytes()
    }

    fn too_long(&self) -> Error {
        Error::Value(format!("This key can only handle messages of size {}.", self.blocksize()))
    }

    fn raw(&self, data: &[u8], public: bool) -> Result<Vec<u8>> {
        let message = unsigned_be(data);
        if message > self.key.n {
            return Err(self.too_long());
        }
        // With swapped keys this asks a public key for its private exponent, as the reference
        // does (temp/bugs/crypto-cipher.md, section 12).
        let exponent = if public != self.swapkeys { &self.key.e } else { self.key.d()? };
        if !self.key.n.is_positive() || exponent.is_negative() {
            return Err(Error::Value("the key cannot be used for a modular exponentiation".into()));
        }
        int_to_bytes(&message.modpow(exponent, &self.key.n), self.blocksize(), true, false)
    }

    fn unpad(&self, data: &[u8], head: &[u8], padbyte: Option<u8>) -> Result<Vec<u8>> {
        if data.len() > self.blocksize() {
            return Err(self.too_long());
        }
        if data.starts_with(head) {
            if let Some(end) = data.iter().skip(2).position(|b| *b == 0).map(|k| k + 2) {
                if padbyte.map_or(true, |byte| data[2..end].iter().all(|b| *b == byte)) {
                    return Ok(data[end + 1..].to_vec());
                }
            }
        }
        Err(Error::Value("Incorrect padding".into()))
    }

    fn pad(&self, data: &[u8], head: &[u8], padbyte: Option<u8>) -> Result<Vec<u8>> {
        let limit = self.blocksize() as i64 - 11;
        if data.len() as i64 > limit {
            return Err(Error::Value(format!("This key can only encrypt messages of size at most {}.", limit)));
        }
        let count = (self.blocksize() as i64 - data.len() as i64 - head.len() as i64 - 1).max(0) as usize;
        let padding = match padbyte {
            Some(byte) => vec![byte; count],
            None => {
                let mut padding = Vec::with_capacity(count);
                while padding.len() < count {
                    padding.extend(secure_bytes(count - padding.len()).into_iter().filter(|b| *b != 0));
                }
                padding
            }
        };
        Ok([head, &padding[..], &[0], data].concat())
    }

    fn unpad_per_argument(&mut self, data: Vec<u8>) -> Result<Vec<u8>> {
        match self.pads {
            Pad::None => Ok(data),
            Pad::Pkcs10 => self.unpad(&data, &[0, 1], Some(0xFF)),
            Pad::Pkcs15 => self.unpad(&data, &[0, 2], None),
            Pad::Auto => {
                if let Ok(result) = self.unpad(&data, &[0, 1], Some(0xFF)) {
                    self.pads = Pad::Pkcs10;
                    return Ok(result);
                }
                if let Ok(result) = self.unpad(&data, &[0, 2], None) {
                    self.pads = Pad::Pkcs15;
                    return Ok(result);
                }
                Err(Error::Partial {
                    message: "No padding worked, returning raw decrypted blocks.".into(),
                    partial: data,
                })
            }
            Pad::Oaep => Err(Error::Value("Invalid padding value: <PAD.OAEP: 2>".into())),
        }
    }

    fn decrypt_block(&mut self, private: &Private, data: &[u8]) -> Result<Vec<u8>> {
        if self.oaep && matches!(self.pads, Pad::Auto | Pad::Oaep) {
            match oaep_decrypt(self.key, private, data) {
                Ok(result) => return Ok(result),
                Err(error) if self.pads != Pad::Auto => return Err(error),
                Err(_) => self.oaep = false,
            }
        }
        let data = self.raw(data, false)?;
        self.unpad_per_argument(data)
    }

    fn encrypt_block(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        if matches!(self.pads, Pad::Auto | Pad::Oaep) {
            match oaep_encrypt(self.key, data) {
                Ok(result) => return Ok(result),
                Err(error) if self.pads != Pad::Auto => return Err(error),
                Err(_) => self.pads = Pad::Pkcs15,
            }
        }
        match self.pads {
            Pad::Pkcs15 => self.raw(&self.pad(data, &[0, 2], None)?, true),
            Pad::Pkcs10 => self.raw(&self.pad(data, &[0, 1], Some(0xFF))?, true),
            _ => self.raw(data, true),
        }
    }
}

impl Rsa {
    fn key(&mut self, args: &Args) -> Result<Key> {
        let blob = args.bytes("key")?;
        match &self.cache {
            Some((known, key)) if known == blob => Ok(key.clone()),
            _ => {
                let key = normalize_rsa_key(blob, false)?;
                self.cache = Some((blob.to_vec(), key.clone()));
                Ok(key)
            }
        }
    }
}

impl Unit for Rsa {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        let name = args.opt_str("padding")?.unwrap_or("AUTO").to_ascii_uppercase();
        let mut padding = match name.as_str() {
            "AUTO" => Pad::Auto,
            "NONE" => Pad::None,
            "OAEP" => Pad::Oaep,
            "PKCS15" => Pad::Pkcs15,
            "PKCS10" => Pad::Pkcs10,
            _ => {
                return Err(Error::Value(format!(
                    "Could not transform {} into PAD; the choices are: AUTO, NONE, OAEP, PKCS15, PKCS10",
                    name
                )))
            }
        };
        let mut swapkeys = args.flag("swapkeys");
        if args.flag("textbook") {
            if padding != Pad::Auto {
                return Err(Error::Value("Conflicting padding options!".into()));
            }
            padding = Pad::None;
        }
        if args.flag("rsautl") {
            if padding != Pad::Auto && padding != Pad::Pkcs10 {
                return Err(Error::Value("Conflicting padding options!".into()));
            }
            swapkeys = true;
            padding = Pad::Pkcs10;
        }
        self.padding = padding;
        self.swapkeys = swapkeys;
        Ok(())
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let key = self.key(args)?;
        let mut session = Session { key: &key, swapkeys: self.swapkeys, oaep: true, pads: self.padding };
        let Some(private) = &key.private else {
            let result = session.raw(&data.data, true).and_then(|raw| session.unpad_per_argument(raw));
            return match result {
                Ok(result) => {
                    out.emit(result);
                    Ok(())
                }
                Err(partial @ Error::Partial { .. }) => Err(partial),
                Err(error) => Err(Error::Value(format!(
                    "A public key was given for decryption and rsautl mode resulted in an error: {}",
                    error
                ))),
            };
        };
        let mut result = Vec::new();
        for block in splitchunks(&data.data, session.blocksize() as i64)? {
            result.extend(session.decrypt_block(private, block)?);
        }
        out.emit(result);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let key = self.key(args)?;
        let mut session = Session { key: &key, swapkeys: self.swapkeys, oaep: true, pads: self.padding };
        let mut result = Vec::new();
        // The blocks have the size for PKCS#1 v1.5 whatever the padding is, as in the reference
        // (temp/bugs/crypto-cipher.md, section 13).
        for block in splitchunks(&data.data, session.blocksize() as i64 - 11)? {
            result.extend(session.encrypt_block(block)?);
        }
        out.emit(result);
        Ok(())
    }
}

// --------------------------------------------------------------------------- the unit rsakey

/// Parse RSA keys in various formats; PEM, DER, Microsoft BLOB, and W3C-XKMS (XML) format are
/// supported.
#[derive(Default)]
pub struct RsaKey;

/// A number as the JSON and the text output show it: in hexadecimal when it has more than 32
/// bits, which the reference then keeps as a string.
fn display(value: &BigInt) -> (String, bool) {
    if value.bits() > 32 {
        (format!("{:X}", value), true)
    } else {
        (value.to_string(), false)
    }
}

/// `value.to_bytes(size, 'little')`
fn little(value: &BigInt, size: usize) -> Result<Vec<u8>> {
    int_to_bytes(value, size, false, false)
}

fn export_blob(key: &Key) -> Result<Vec<u8>> {
    let mut buffer = vec![if key.private.is_some() { 0x07 } else { 0x06 }, 2, 0, 0];
    buffer.extend(CALG_RSA_KEYX.to_le_bytes());
    buffer.extend(if key.private.is_some() { b"RSA2" } else { b"RSA1" });
    let mut size = 2u64;
    while size < key.n.bits() {
        size <<= 1;
    }
    buffer.extend(little(&BigInt::from(size), 4)?);
    let size = (size / 8) as usize;
    buffer.extend(little(&key.e, 4)?);
    buffer.extend(little(&key.n, size)?);
    if let Some(private) = &key.private {
        let Private { d, p, q, .. } = private;
        let exp1 = pymod(d, &(p - 1))?;
        let exp2 = pymod(d, &(q - 1))?;
        if p.is_zero() {
            return Err(Error::Value("pow() 3rd argument cannot be 0".into()));
        }
        let coefficient = inverse(q, &p.abs())?;
        let half = size / 2;
        for number in [p, q, &exp1, &exp2, &coefficient] {
            buffer.extend(little(number, half)?);
        }
        buffer.extend(little(d, size)?);
    }
    Ok(buffer)
}

impl Unit for RsaKey {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let key = normalize_rsa_key(&data.data, args.flag("public"))?;
        let format = args.opt_str("output")?.unwrap_or("PEM").to_ascii_uppercase();
        match format.as_str() {
            "PEM" => {
                out.emit(key.export_pem()?);
                return Ok(());
            }
            "DER" => {
                out.emit(key.export_der()?);
                return Ok(());
            }
            "BLOB" => {
                out.emit(export_blob(&key)?);
                return Ok(());
            }
            _ => {}
        }
        let mut components = vec![("Modulus", key.n.clone()), ("Exponent", key.e.clone())];
        if let Some(private) = &key.private {
            let names = ["D", "P", "Q", "DP", "DQ", "InverseQ"];
            components.extend(names.into_iter().zip(key.private_numbers(private)?));
        }
        if format == "XKMS" {
            let mut text = String::from("<RSAKeyPair>\n");
            for (tag, value) in &components {
                if value.is_negative() {
                    return Err(Error::Value("Values must be non-negative".into()));
                }
                let encoded = b64encode(&value.to_bytes_be().1);
                text.push_str(&format!("\t<{}>{}</{}>\n", tag, String::from_utf8_lossy(&encoded), tag));
            }
            text.push_str("</RSAKeyPair>");
            out.emit(text.into_bytes());
            return Ok(());
        }
        components.push(("BitSize", BigInt::from(key.n.bits())));
        match format.as_str() {
            "JSON" => {
                let rows: Vec<String> = components
                    .iter()
                    .map(|(tag, value)| match display(value) {
                        (text, true) => format!("  \"{}\": \"{}\"", tag, text),
                        (text, false) => format!("  \"{}\": {}", tag, text),
                    })
                    .collect();
                out.emit(format!("{{\n{}\n}}", rows.join(",\n")).into_bytes());
            }
            "TEXT" => {
                for (tag, value) in &components {
                    let text = match display(value) {
                        (text, true) => format!("0x{}", text),
                        (text, false) => text,
                    };
                    let lines: Vec<&str> = (0..text.len()).step_by(80).map(|k| &text[k..(k + 80).min(text.len())]).collect();
                    out.emit(format!("-- {:-<77}\n{}", format!("{} ", tag), lines.join("\n")).into_bytes());
                }
            }
            other => return Err(Error::Value(format!("unknown output format {}", other))),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primality() {
        for prime in [1u32, 2, 3, 5, 7, 61, 53, 199, 211, 65537, 2147483647] {
            assert!(probably_prime(&int(prime)), "{}", prime);
        }
        for composite in [0u32, 4, 9, 15, 561, 3233, 44521, 65535, 4294967295] {
            assert!(!probably_prime(&int(composite)), "{}", composite);
        }
    }

    #[test]
    fn oaep_roundtrip() {
        let (p, q) = (BigInt::parse_bytes(b"EE9473C70C1728810B3120E19BBC07D2168913B4CDCFCA5E00FE38C31EBC2C5D", 16), BigInt::parse_bytes(b"981478D477E1DC6671DFEBB5DC246191E80D929D245A34A87391C74E787BBE67", 16));
        let (p, q) = (p.unwrap(), q.unwrap());
        let e = int(65537);
        let phi = (&p - 1) * (&q - 1);
        let d = inverse(&e, &phi).ok().unwrap();
        let key = construct(&p * &q, e, Some(d), Some((p, q)), None).ok().unwrap();
        let message = b"attack at dawn";
        let cipher = oaep_encrypt(&key, message).unwrap();
        assert_eq!(cipher.len(), 64);
        let plain = oaep_decrypt(&key, key.private.as_ref().unwrap(), &cipher).unwrap();
        assert_eq!(plain, message);
    }
}
