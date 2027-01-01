//! A port of `refinery.lib.wallets`: the integrity checks that are built into the address
//! formats of crypto currency wallets. The patterns in `crate::patterns::wallets` recognize the
//! shape of an address; the functions here verify its checksum.

use blake2::digest::{Update, VariableOutput};
use blake2::{Blake2b512, Blake2bVar};
use num_bigint::{BigInt, BigUint};
use num_traits::{ToPrimitive, Zero};
use sha2::{Digest, Sha256, Sha512_256};
use sha3::Keccak256;

const BASE58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const RIPPLE: &[u8; 58] = b"rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";
const BECH32: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_CONST: u32 = 1;
const BECH32M_CONST: u32 = 0x2BC8_30A3;
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const NANO: &[u8; 32] = b"13456789abcdefghijkmnopqrstuwxyz";

/// The value of every character of an alphabet; `0xFF` for the others.
fn inverse(alphabet: &[u8]) -> [u8; 256] {
    let mut table = [0xFFu8; 256];
    for (value, character) in alphabet.iter().enumerate() {
        table[*character as usize] = value as u8;
    }
    table
}

fn keccak256(data: &[u8]) -> Vec<u8> {
    Keccak256::digest(data).to_vec()
}

fn base58_decode(data: &[u8], alphabet: &[u8; 58]) -> Option<Vec<u8>> {
    let inverse = inverse(alphabet);
    let zero = alphabet[0];
    let mut number = BigUint::zero();
    let mut leading_zeros = 0;
    let mut counting = true;
    for character in data {
        let value = inverse[*character as usize];
        if value == 0xFF {
            return None;
        }
        number = number * 58u32 + value as u32;
        if counting && *character == zero {
            leading_zeros += 1;
        } else {
            counting = false;
        }
    }
    let mut raw = vec![0u8; leading_zeros];
    if !number.is_zero() {
        raw.extend_from_slice(&number.to_bytes_be());
    }
    Some(raw)
}

/// Decodes a Base58Check string and verifies its trailing four byte double SHA-256 checksum.
/// The payload, including its version prefix, is returned if the checksum is valid.
pub fn base58check_with(data: &[u8], alphabet: &[u8; 58]) -> Option<Vec<u8>> {
    let raw = base58_decode(data, alphabet)?;
    if raw.len() < 5 {
        return None;
    }
    let (payload, checksum) = raw.split_at(raw.len() - 4);
    if Sha256::digest(Sha256::digest(payload))[..4] != *checksum {
        return None;
    }
    Some(payload.to_vec())
}

pub fn base58check(data: &[u8]) -> Option<Vec<u8>> {
    base58check_with(data, BASE58)
}

/// Decodes the Base58 dialect of Monero: the payload is encoded in blocks of eight bytes, each
/// of which is eleven characters long; a shorter last block has a fixed length, too.
fn monero_base58_decode(data: &[u8]) -> Option<Vec<u8>> {
    let inverse = inverse(BASE58);
    let mut out = Vec::new();
    for block in data.chunks(11) {
        let size = match block.len() {
            2 => 1,
            3 => 2,
            5 => 3,
            6 => 4,
            7 => 5,
            9 => 6,
            10 => 7,
            11 => 8,
            _ => return None,
        };
        let mut number = 0u128;
        for character in block {
            let value = inverse[*character as usize];
            if value == 0xFF {
                return None;
            }
            number = number * 58 + value as u128;
        }
        if number >> (8 * size) != 0 {
            return None;
        }
        out.extend_from_slice(&number.to_be_bytes()[16 - size..]);
    }
    Some(out)
}

fn bech32_polymod(values: impl IntoIterator<Item = u32>) -> u32 {
    const GENERATOR: [u32; 5] = [0x3B6A_57B2, 0x2650_8E6D, 0x1EA1_19FA, 0x3D42_33DD, 0x2A14_62B3];
    let mut checksum = 1u32;
    for value in values {
        let top = checksum >> 25;
        checksum = (checksum & 0x1FF_FFFF) << 5 ^ value;
        for (bit, term) in GENERATOR.iter().enumerate() {
            if (top >> bit) & 1 != 0 {
                checksum ^= term;
            }
        }
    }
    checksum
}

/// Whether the input is a Bech32 or Bech32m string with the given human readable part. Either
/// checksum constant is accepted.
pub fn bech32_valid(data: &[u8], hrp: &[u8]) -> bool {
    // An address in mixed case passes, as in the reference; see PYTHON_BUGS.md.
    let address = data.to_ascii_lowercase();
    let Some(body) = address.strip_prefix(hrp).and_then(|rest| rest.strip_prefix(b"1")) else {
        return false;
    };
    let inverse = inverse(BECH32);
    let mut values: Vec<u32> = hrp.iter().map(|c| (*c >> 5) as u32).collect();
    values.push(0);
    values.extend(hrp.iter().map(|c| (*c & 31) as u32));
    for character in body {
        let value = inverse[*character as usize];
        if value == 0xFF {
            return false;
        }
        values.push(value as u32);
    }
    let checksum = bech32_polymod(values);
    checksum == BECH32_CONST || checksum == BECH32M_CONST
}

fn cashaddr_polymod(values: impl IntoIterator<Item = u64>) -> u64 {
    const GENERATOR: [u64; 5] = [0x98_F2BC_8E61, 0x79_B76D_99E2, 0xF3_3E5F_B3C4, 0xAE_2EAB_E2A8, 0x1E_4F43_E470];
    let mut checksum = 1u64;
    for value in values {
        let top = checksum >> 35;
        checksum = ((checksum & 0x07_FFFF_FFFF) << 5) ^ value;
        for (bit, term) in GENERATOR.iter().enumerate() {
            if (top >> bit) & 1 != 0 {
                checksum ^= term;
            }
        }
    }
    checksum ^ 1
}

/// Verifies a CashAddr string against its 40 bit checksum. A `prefix:` component is optional
/// and has to be the given prefix.
pub fn cashaddr_valid(data: &[u8], prefix: &[u8]) -> bool {
    let address = data.to_ascii_lowercase();
    let mut payload: &[u8] = &address;
    if let Some(colon) = address.iter().position(|b| *b == b':') {
        if &address[..colon] != prefix {
            return false;
        }
        payload = &address[colon + 1..];
    }
    let inverse = inverse(BECH32);
    let mut values: Vec<u64> = prefix.iter().map(|c| (*c & 31) as u64).collect();
    values.push(0);
    for character in payload {
        let value = inverse[*character as usize];
        if value == 0xFF {
            return false;
        }
        values.push(value as u64);
    }
    cashaddr_polymod(values) == 0
}

fn crc16_xmodem(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for byte in data {
        crc ^= (*byte as u16) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 { (crc << 1) ^ 0x1021 } else { crc << 1 };
        }
    }
    crc
}

fn eip55_body_valid(body: &[u8]) -> bool {
    if body.len() != 40 || !body.iter().all(u8::is_ascii_hexdigit) {
        return false;
    }
    let lower = body.to_ascii_lowercase();
    if body == lower || body == body.to_ascii_uppercase() {
        return true;
    }
    let digest = keccak256(&lower);
    for (k, character) in body.iter().enumerate() {
        if character.is_ascii_digit() {
            continue;
        }
        let nibble = if k % 2 == 0 { digest[k / 2] >> 4 } else { digest[k / 2] & 15 };
        let upper = *character < 0x61;
        if upper != (nibble >= 8) {
            return false;
        }
    }
    true
}

/// Validates an EVM address. An address in one case carries no checksum and is accepted; one
/// in mixed case is verified against the EIP-55 checksum.
pub fn eip55_valid(address: &[u8]) -> bool {
    if !address.starts_with(b"0x") || address.len() != 42 {
        return false;
    }
    eip55_body_valid(&address[2..])
}

/// A Solana address is a public key of 32 bytes.
pub fn solana_valid(data: &[u8]) -> bool {
    base58_decode(data, BASE58).is_some_and(|raw| raw.len() == 32)
}

fn base58check_valid(data: &[u8]) -> bool {
    base58check(data).is_some()
}

fn head(data: &[u8], length: usize) -> &[u8] {
    &data[..length.min(data.len())]
}

fn bitcoin_valid(data: &[u8]) -> bool {
    if head(data, 3).eq_ignore_ascii_case(b"bc1") {
        return bech32_valid(data, b"bc");
    }
    base58check_valid(data)
}

fn litecoin_valid(data: &[u8]) -> bool {
    if head(data, 4).eq_ignore_ascii_case(b"ltc1") {
        return bech32_valid(data, b"ltc");
    }
    base58check_valid(data)
}

fn zcash_valid(body: &[u8]) -> bool {
    if body.starts_with(b"zs1") {
        return bech32_valid(body, b"zs");
    }
    if body.starts_with(b"u1") {
        return bech32_valid(body, b"u");
    }
    base58check_valid(body)
}

fn harmony_valid(data: &[u8]) -> bool {
    bech32_valid(data, b"one") || bech32_valid(data, b"bnb")
}

fn avalanche_valid(body: &[u8]) -> bool {
    if body.starts_with(b"X-") || body.starts_with(b"P-") {
        return bech32_valid(&body[2..], b"avax");
    }
    false
}

fn ripple_valid(body: &[u8]) -> bool {
    // The reference does not check an X-address at all; see PYTHON_BUGS.md.
    if body.starts_with(b"X") {
        return true;
    }
    base58check_with(body, RIPPLE).is_some()
}

/// `base64.b32decode` with its default options.
fn b32decode(data: &[u8]) -> Option<Vec<u8>> {
    let inverse = inverse(BASE32);
    let total = data.len();
    let stripped = data.iter().rposition(|b| *b != b'=').map_or(0, |k| k + 1);
    let padchars = total - stripped;
    let mut out = Vec::with_capacity(total / 8 * 5);
    let mut acc = 0u64;
    for quanta in data[..stripped].chunks(8) {
        acc = 0;
        for character in quanta {
            let value = inverse[*character as usize];
            if value == 0xFF {
                return None;
            }
            acc = (acc << 5) + value as u64;
        }
        out.extend_from_slice(&acc.to_be_bytes()[3..]);
    }
    if total % 8 != 0 || !matches!(padchars, 0 | 1 | 3 | 4 | 6) {
        return None;
    }
    if padchars > 0 && !out.is_empty() {
        acc <<= 5 * padchars;
        let last = acc.to_be_bytes();
        let leftover = (43 - 5 * padchars) / 8;
        out.truncate(out.len() - 5);
        out.extend_from_slice(&last[3..3 + leftover]);
    }
    Some(out)
}

/// `base64.b64decode(data, validate=True)` for data without padding characters; the address
/// patterns do not admit any.
fn b64decode_strict(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() % 4 != 0 {
        return None;
    }
    let inverse = inverse(BASE64);
    let mut out = Vec::with_capacity(data.len() / 4 * 3);
    for quad in data.chunks(4) {
        let mut acc = 0u32;
        for character in quad {
            let value = inverse[*character as usize];
            if value == 0xFF {
                return None;
            }
            acc = acc << 6 | value as u32;
        }
        out.extend_from_slice(&acc.to_be_bytes()[1..]);
    }
    Some(out)
}

fn stellar_valid(data: &[u8]) -> bool {
    let Some(raw) = b32decode(data) else { return false };
    if raw.len() < 3 {
        return false;
    }
    let (body, checksum) = raw.split_at(raw.len() - 2);
    crc16_xmodem(body).to_le_bytes() == *checksum
}

fn polkadot_valid(data: &[u8]) -> bool {
    let Some(raw) = base58_decode(data, BASE58) else { return false };
    if raw.len() < 3 {
        return false;
    }
    let (body, checksum) = raw.split_at(raw.len() - 2);
    let mut hasher = Blake2b512::new();
    Digest::update(&mut hasher, b"SS58PRE");
    Digest::update(&mut hasher, body);
    hasher.finalize()[..2] == *checksum
}

/// An item of CBOR data as `refinery.lib.cbor.CBORReader.read_item` returns it.
#[derive(Debug)]
enum Cbor {
    Int(BigInt),
    Float(f64),
    Bool(bool),
    Null,
    Bytes(Vec<u8>),
    Str(String),
    List(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    /// The stop code of an item of indefinite length.
    Break,
}

impl Cbor {
    /// The number that Python compares with when the item is compared to an integer.
    fn equals_int(&self, value: u32) -> bool {
        match self {
            Cbor::Int(n) => *n == BigInt::from(value),
            Cbor::Float(f) => *f == value as f64,
            Cbor::Bool(b) => *b as u32 == value,
            _ => false,
        }
    }

    /// Whether Python can use the item as the key of a dictionary.
    fn hashable(&self) -> bool {
        !matches!(self, Cbor::List(_) | Cbor::Map(_))
    }

    /// `dict.get` for a key that is a string; later entries replace earlier ones.
    fn get(&self, key: &str) -> Option<&Cbor> {
        match self {
            Cbor::Map(pairs) => pairs.iter().rev().find(|(k, _)| matches!(k, Cbor::Str(s) if s == key)).map(|(_, v)| v),
            _ => None,
        }
    }
}

/// A port of `CBORReader`, as far as the validation of an address needs it. Every error of the
/// reference is `None` here.
struct CborReader<'a> {
    data: &'a [u8],
    depth: usize,
}

impl<'a> CborReader<'a> {
    fn read(&mut self, size: u64) -> Option<&'a [u8]> {
        if size > self.data.len() as u64 {
            return None;
        }
        let (head, rest) = self.data.split_at(size as usize);
        self.data = rest;
        Some(head)
    }

    fn uint(&mut self, size: u64) -> Option<u64> {
        Some(self.read(size)?.iter().fold(0u64, |a, b| a << 8 | *b as u64))
    }

    fn argument(&mut self, additional: u8) -> Option<u64> {
        match additional {
            0..=23 => Some(additional as u64),
            24 => self.uint(1),
            25 => self.uint(2),
            26 => self.uint(4),
            27 => self.uint(8),
            _ => None,
        }
    }

    fn float(value: f64) -> Cbor {
        if value.is_nan() {
            Cbor::Str("NaN".into())
        } else if value.is_infinite() {
            Cbor::Str(if value < 0.0 { "-Infinity" } else { "Infinity" }.into())
        } else {
            Cbor::Float(value)
        }
    }

    fn simple(value: u64) -> Cbor {
        match value {
            20 => Cbor::Bool(false),
            21 => Cbor::Bool(true),
            22 | 23 => Cbor::Null,
            _ => Cbor::Str(format!("simple({})", value)),
        }
    }

    /// The items up to the stop code.
    fn indefinite(&mut self) -> Option<Vec<Cbor>> {
        let mut items = Vec::new();
        loop {
            match self.item()? {
                Cbor::Break => return Some(items),
                item => items.push(item),
            }
        }
    }

    fn map(pairs: Vec<(Cbor, Cbor)>) -> Option<Cbor> {
        pairs.iter().all(|(key, _)| key.hashable()).then_some(Cbor::Map(pairs))
    }

    fn item(&mut self) -> Option<Cbor> {
        // The data is as long as an address, so that the reference cannot exceed its recursion
        // limit; the bound here only keeps the function total.
        if self.depth > 500 {
            return None;
        }
        self.depth += 1;
        let item = self.item_inner();
        self.depth -= 1;
        item
    }

    fn item_inner(&mut self) -> Option<Cbor> {
        let initial = self.read(1)?[0];
        let major = initial >> 5;
        let additional = initial & 0x1F;
        match major {
            0 => Some(Cbor::Int(BigInt::from(self.argument(additional)?))),
            1 => Some(Cbor::Int(-BigInt::from(1) - BigInt::from(self.argument(additional)?))),
            2 => {
                if additional == 31 {
                    let mut joined = Vec::new();
                    for chunk in self.indefinite()? {
                        match chunk {
                            Cbor::Bytes(bytes) => joined.extend_from_slice(&bytes),
                            _ => return None,
                        }
                    }
                    return Some(Cbor::Bytes(joined));
                }
                let length = self.argument(additional)?;
                Some(Cbor::Bytes(self.read(length)?.to_vec()))
            }
            3 => {
                if additional == 31 {
                    let mut joined = String::new();
                    for chunk in self.indefinite()? {
                        match chunk {
                            Cbor::Str(text) => joined.push_str(&text),
                            _ => return None,
                        }
                    }
                    return Some(Cbor::Str(joined));
                }
                let length = self.argument(additional)?;
                Some(Cbor::Str(std::str::from_utf8(self.read(length)?).ok()?.to_string()))
            }
            4 => {
                if additional == 31 {
                    return Some(Cbor::List(self.indefinite()?));
                }
                let count = self.argument(additional)?;
                let mut items = Vec::new();
                for _ in 0..count {
                    items.push(self.item()?);
                }
                Some(Cbor::List(items))
            }
            5 => {
                let mut pairs = Vec::new();
                if additional == 31 {
                    loop {
                        let key = self.item()?;
                        if matches!(key, Cbor::Break) {
                            break;
                        }
                        let value = self.item()?;
                        // The reference fails right here for a key that cannot be hashed.
                        if !key.hashable() {
                            return None;
                        }
                        pairs.push((key, value));
                    }
                } else {
                    let count = self.argument(additional)?;
                    for _ in 0..count {
                        let key = self.item()?;
                        let value = self.item()?;
                        pairs.push((key, value));
                    }
                }
                CborReader::map(pairs)
            }
            6 => {
                let tag = self.argument(additional)?;
                let content = self.item()?;
                Some(match (tag, content) {
                    (2, Cbor::Bytes(bytes)) => Cbor::Int(BigInt::from(BigUint::from_bytes_be(&bytes))),
                    (3, Cbor::Bytes(bytes)) => Cbor::Int(-BigInt::from(1) - BigInt::from(BigUint::from_bytes_be(&bytes))),
                    (tag, content) => Cbor::Map(vec![
                        (Cbor::Str("tag".into()), Cbor::Int(BigInt::from(tag))),
                        (Cbor::Str("value".into()), content),
                    ]),
                })
            }
            _ => match additional {
                31 => Some(Cbor::Break),
                0..=23 => Some(CborReader::simple(additional as u64)),
                24 => Some(CborReader::simple(self.uint(1)?)),
                25 => {
                    let bits = self.uint(2)? as u16;
                    Some(CborReader::float(half_to_f64(bits)))
                }
                26 => Some(CborReader::float(f32::from_bits(self.uint(4)? as u32) as f64)),
                27 => Some(CborReader::float(f64::from_bits(self.uint(8)?))),
                _ => None,
            },
        }
    }
}

/// The value of an IEEE 754 number of half precision.
fn half_to_f64(bits: u16) -> f64 {
    let sign = if bits & 0x8000 != 0 { -1.0 } else { 1.0 };
    let exponent = ((bits >> 10) & 0x1F) as i32;
    let fraction = (bits & 0x3FF) as f64;
    let magnitude = match exponent {
        0 => fraction * 2f64.powi(-24),
        31 => {
            if fraction == 0.0 {
                f64::INFINITY
            } else {
                f64::NAN
            }
        }
        _ => (1024.0 + fraction) * 2f64.powi(exponent - 25),
    };
    sign * magnitude
}

fn cardano_valid(body: &[u8]) -> bool {
    if head(body, 9).eq_ignore_ascii_case(b"addr_test") {
        return bech32_valid(body, b"addr_test");
    }
    if head(body, 4).eq_ignore_ascii_case(b"addr") {
        return bech32_valid(body, b"addr");
    }
    // A Byron address: an array of data with the tag 24 and the CRC32 of that data.
    let Some(raw) = base58_decode(body, BASE58) else { return false };
    let Some(Cbor::List(item)) = (CborReader { data: &raw, depth: 0 }).item() else { return false };
    let [tagged, checksum] = item.as_slice() else { return false };
    if !matches!(tagged, Cbor::Map(_)) || !tagged.get("tag").is_some_and(|tag| tag.equals_int(24)) {
        return false;
    }
    let Some(Cbor::Bytes(inner)) = tagged.get("value") else { return false };
    checksum.equals_int(crc32fast::hash(inner))
}

fn ronin_valid(body: &[u8]) -> bool {
    if !head(body, 6).eq_ignore_ascii_case(b"ronin:") {
        return false;
    }
    eip55_body_valid(&body[6..])
}

fn wif_valid(data: &[u8]) -> bool {
    base58check(data).is_some_and(|payload| payload[..1] == [0x80] && payload.len() == 33)
}

fn ton_valid(data: &[u8]) -> bool {
    let body: Vec<u8> = data
        .iter()
        .map(|b| match b {
            b'-' => b'+',
            b'_' => b'/',
            other => *other,
        })
        .collect();
    let Some(raw) = b64decode_strict(&body) else { return false };
    if raw.len() != 36 {
        return false;
    }
    crc16_xmodem(&raw[..34]).to_be_bytes() == raw[34..]
}

fn monero_valid(data: &[u8]) -> bool {
    let Some(raw) = monero_base58_decode(data) else { return false };
    if raw.len() <= 4 {
        return false;
    }
    let (body, checksum) = raw.split_at(raw.len() - 4);
    keccak256(body)[..4] == *checksum
}

fn nem_valid(data: &[u8]) -> bool {
    let body: Vec<u8> = data.iter().copied().filter(|b| *b != b'-').collect();
    let Some(raw) = b32decode(&body) else { return false };
    if raw.len() != 25 {
        return false;
    }
    keccak256(&raw[..21])[..4] == raw[21..]
}

const TEZOS_PREFIXES: [[u8; 3]; 4] = [[6, 161, 159], [6, 161, 161], [6, 161, 164], [2, 90, 121]];

fn tezos_valid(data: &[u8]) -> bool {
    let Some(payload) = base58check(data) else { return false };
    payload.len() == 23 && TEZOS_PREFIXES.iter().any(|prefix| payload.starts_with(prefix))
}

fn nano_valid(data: &[u8]) -> bool {
    let (prefix, body) = match data.iter().position(|b| *b == b'_') {
        Some(k) => (&data[..k], &data[k + 1..]),
        None => (data, &data[data.len()..]),
    };
    if (prefix != b"nano" && prefix != b"xrb") || body.len() != 60 {
        return false;
    }
    let inverse = inverse(NANO);
    let mut number = BigUint::zero();
    for character in body {
        let value = inverse[*character as usize];
        if value == 0xFF {
            return false;
        }
        number = (number << 5u32) | BigUint::from(value);
    }
    if !(&number >> 296u32).is_zero() {
        return false;
    }
    let key_bytes = (&number >> 40u32).to_bytes_be();
    let mut key = [0u8; 32];
    key[32 - key_bytes.len()..].copy_from_slice(&key_bytes);
    let low = (number & BigUint::from(0xFF_FFFF_FFFFu64)).to_u64().unwrap_or(0);
    let mut hasher = Blake2bVar::new(5).expect("the digest size is between 1 and 64");
    hasher.update(&key);
    let mut digest = [0u8; 5];
    hasher.finalize_variable(&mut digest).expect("the buffer has the size of the digest");
    digest == low.to_le_bytes()[..5]
}

fn algorand_valid(body: &[u8]) -> bool {
    if body.len() != 58 {
        return false;
    }
    let mut padded = body.to_vec();
    padded.extend_from_slice(b"======");
    let Some(raw) = b32decode(&padded) else { return false };
    if raw.len() != 36 {
        return false;
    }
    Sha512_256::digest(&raw[..32])[28..] == raw[32..]
}

/// Whether the address is valid for the kind of wallet with the given name, which is the name
/// of a member of `crate::patterns::wallets`. An address of a kind that has no validator is
/// considered valid.
pub fn validate(kind: &str, address: &[u8]) -> bool {
    match kind {
        "BTC" => bitcoin_valid(address),
        "LTC" => litecoin_valid(address),
        "DOGE" | "DASH" | "RVN" | "TRON" | "NEO" | "ONT" => base58check_valid(address),
        "ZCASH" => zcash_valid(address),
        "ATOM" => bech32_valid(address, b"cosmos"),
        "TERRA" => bech32_valid(address, b"terra"),
        "ONE" => harmony_valid(address),
        "ETH" => eip55_valid(address),
        "AVAX" => avalanche_valid(address),
        "RONIN" => ronin_valid(address),
        "SOLANA" => solana_valid(address),
        "XRP" => ripple_valid(address),
        "BCH" => cashaddr_valid(address, b"bitcoincash"),
        "XLM" => stellar_valid(address),
        "DOT" => polkadot_valid(address),
        "ADA" => cardano_valid(address),
        "IOTA" => bech32_valid(address, b"iota"),
        "TON" => ton_valid(address),
        "XMR" => monero_valid(address),
        "XEM" => nem_valid(address),
        "WIF" => wif_valid(address),
        "XTZ" => tezos_valid(address),
        "ALGO" => algorand_valid(address),
        "XNO" => nano_valid(address),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_addresses() {
        assert!(validate("BTC", b"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"));
        assert!(!validate("BTC", b"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"));
        assert!(validate("ETH", b"0xd038B95D09831Fe264F0e357Ff9B4B745C0daa1C"));
        assert!(validate("XNO", b"xrb_1111111111111111111111111111111111111111111111111111hifc8npp"));
        assert!(validate("LSK", b"anything"));
        assert_eq!(half_to_f64(0x4E00), 24.0);
    }
}
