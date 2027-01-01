//! The encryption headers of Inno Setup: ARC4 with an MD5 or SHA-1 key before 6.4.0, XChaCha20
//! with a PBKDF2 key since. The primitives are small and written here, because the cipher units
//! of the crate are behind other features and offer no function for them.

use md5::{Digest as _, Md5};
use sha1::Sha1;
use sha2::Sha256;

use super::reader::Reader;
use super::records::{PASSWORD_TYPE, SETUP_ENCRYPTION_SCOPE};
use super::value::{Rec, V};
use super::version::InnoVersion;
use crate::error::{Error, Result};

/// `SetupEncryptionNonce`.
#[derive(Clone, Debug)]
pub struct Nonce {
    pub random_xor_chunk_start: u64,
    pub random_xor_first_slice: u32,
    pub remaining: [u8; 12],
    pub remaining_words: [u32; 3],
}

impl Nonce {
    fn parse(reader: &mut Reader) -> Result<Nonce> {
        let random_xor_chunk_start = reader.u64()?;
        let random_xor_first_slice = reader.u32()? as u32;
        let peek = reader.peek(12);
        let mut remaining = [0u8; 12];
        remaining[..peek.len()].copy_from_slice(peek);
        let mut remaining_words = [0u32; 3];
        for w in remaining_words.iter_mut() {
            *w = reader.u32()? as u32;
        }
        Ok(Nonce { random_xor_chunk_start, random_xor_first_slice, remaining, remaining_words })
    }

    /// `compile`: the 24 bytes of the XChaCha20 nonce.
    pub fn compile(&self, chunk_start: u64, first_slice: u32) -> [u8; 24] {
        let mut out = [0u8; 24];
        out[..8].copy_from_slice(&(self.random_xor_chunk_start ^ chunk_start).to_le_bytes());
        out[8..12].copy_from_slice(&(self.random_xor_first_slice ^ first_slice).to_le_bytes());
        for (k, w) in self.remaining_words.iter().enumerate() {
            out[12 + 4 * k..16 + 4 * k].copy_from_slice(&w.to_le_bytes());
        }
        out
    }

    fn to_value(&self) -> V {
        let mut r = Rec::new();
        r.set("RandomXorChunkStart", V::Int(self.random_xor_chunk_start as i128));
        r.set("RandomXorFirstSlice", V::Int(self.random_xor_first_slice as i128));
        r.set("RemainignBytes", V::Bytes(self.remaining.to_vec()));
        r.set("RemainingWords", V::List(self.remaining_words.iter().map(|w| V::Int(*w as i128)).collect()));
        V::Rec(r)
    }

    pub fn repr(&self) -> String {
        format!(
            "{:016X}-{:08X}-{}",
            self.random_xor_chunk_start,
            self.random_xor_first_slice,
            self.remaining.iter().map(|b| format!("{:02X}", b)).collect::<String>()
        )
    }
}

/// `XChaChaParams`.
#[derive(Clone, Debug)]
pub struct XChaChaParams {
    pub kdf_salt: [u8; 16],
    pub kdf_iterations: u32,
    pub base_nonce: Nonce,
}

impl XChaChaParams {
    fn parse(reader: &mut Reader) -> Result<XChaChaParams> {
        let salt = reader.read_exactly(16)?;
        let mut kdf_salt = [0u8; 16];
        kdf_salt.copy_from_slice(salt);
        let kdf_iterations = reader.u32()? as u32;
        let base_nonce = Nonce::parse(reader)?;
        Ok(XChaChaParams { kdf_salt, kdf_iterations, base_nonce })
    }

    fn to_value(&self) -> V {
        let mut r = Rec::new();
        r.set("KDFSalt", V::Bytes(self.kdf_salt.to_vec()));
        r.set("KDFIterations", V::Int(self.kdf_iterations as i128));
        r.set("BaseNonce", self.base_nonce.to_value());
        V::Rec(r)
    }

    pub fn repr(&self) -> String {
        format!(
            "PBKDF2[salt:{}/iter:{}/nonce:{}]",
            self.kdf_salt.iter().map(|b| format!("{:02X}", b)).collect::<String>(),
            self.kdf_iterations,
            self.base_nonce.repr()
        )
    }
}

/// The context of the password test of XChaCha20: `SpecialCryptContext.PasswordTest`.
pub const PASSWORD_TEST_CONTEXT: u32 = 0xFFFF_FFFF;

#[derive(Clone, Debug)]
pub enum Kind {
    V1 { salt: Vec<u8> },
    V2 { params: XChaChaParams },
    V3 { params: XChaChaParams },
}

/// `SetupEncryptionHeaderV1`, `V2` and `V3`.
#[derive(Clone, Debug)]
pub struct EncryptionHeader {
    /// `SetupEncryptionScope`.
    pub scope: i64,
    /// `PasswordType`.
    pub password_type: i64,
    pub password_test: Vec<u8>,
    pub kind: Kind,
    /// The bytes of the record, for the CRC of the V3 header.
    pub raw: Vec<u8>,
}

impl EncryptionHeader {
    pub fn parse_v1(reader: &mut Reader, v: &InnoVersion) -> Result<EncryptionHeader> {
        let start = reader.tell();
        if v.ge(6, 4, 0) {
            return Err(Error::Value(format!("Invalid version {} for V1 encryption header!", v)));
        }
        let (password_type, size) = if v.ge(5, 3, 9) {
            (2, 20)
        } else if v.ge(4, 2, 0) {
            (1, 16)
        } else {
            (0, 4)
        };
        let password_test = reader.read(size).to_vec();
        let salt = if v.ge(4, 2, 2) { reader.read(8).to_vec() } else { Vec::new() };
        let raw = reader.data[start..reader.tell()].to_vec();
        Ok(EncryptionHeader { scope: 1, password_type, password_test, kind: Kind::V1 { salt }, raw })
    }

    pub fn parse_v2(reader: &mut Reader) -> Result<EncryptionHeader> {
        let start = reader.tell();
        let password_test = reader.read(4).to_vec();
        let params = XChaChaParams::parse(reader)?;
        let raw = reader.data[start..reader.tell()].to_vec();
        Ok(EncryptionHeader { scope: 1, password_type: 3, password_test, kind: Kind::V2 { params }, raw })
    }

    pub fn parse_v3(reader: &mut Reader) -> Result<EncryptionHeader> {
        let start = reader.tell();
        let scope = reader.u8()? as i64;
        SETUP_ENCRYPTION_SCOPE.make(scope)?;
        let params = XChaChaParams::parse(reader)?;
        let password_test = reader.read(4).to_vec();
        let raw = reader.data[start..reader.tell()].to_vec();
        Ok(EncryptionHeader { scope, password_type: 3, password_test, kind: Kind::V3 { params }, raw })
    }

    /// The JSON record of the reference: the attributes in their order of assignment.
    pub fn to_value(&self) -> V {
        let mut r = Rec::new();
        let scope = SETUP_ENCRYPTION_SCOPE.make(self.scope).unwrap_or(V::Int(self.scope as i128));
        let ptype = PASSWORD_TYPE.make(self.password_type).unwrap_or(V::Int(self.password_type as i128));
        match &self.kind {
            Kind::V1 { salt } => {
                r.set("Scope", scope);
                r.set("PasswordType", ptype);
                r.set("PasswordTest", V::Bytes(self.password_test.clone()));
                r.set("PasswordSalt", V::Bytes(salt.clone()));
                r.set("PasswordSeed", V::Bytes(salt.clone()));
            }
            Kind::V2 { params } => {
                r.set("Scope", scope);
                r.set("PasswordType", ptype);
                r.set("PasswordTest", V::Bytes(self.password_test.clone()));
                r.set("PasswordSeed", params.to_value());
                r.set("Derivation", params.to_value());
            }
            Kind::V3 { params } => {
                r.set("Scope", scope);
                r.set("PasswordType", ptype);
                r.set("PasswordSeed", params.to_value());
                r.set("Derivation", params.to_value());
                r.set("PasswordTest", V::Bytes(self.password_test.clone()));
            }
        }
        V::Rec(r)
    }

    pub fn salt_length(&self) -> usize {
        match self.kind {
            Kind::V1 { .. } => 8,
            _ => 0,
        }
    }

    pub fn password_type_name(&self) -> &'static str {
        PASSWORD_TYPE.name_of(self.password_type).unwrap_or("?")
    }

    /// The text of `PasswordSeed` as the reference logs it.
    pub fn seed_repr(&self) -> String {
        match &self.kind {
            Kind::V1 { salt } => crate::value::bytes_repr(salt),
            Kind::V2 { params } | Kind::V3 { params } => params.repr(),
        }
    }

    fn v1_hash(&self, parts: &[&[u8]]) -> Result<Vec<u8>> {
        match self.password_type {
            1 => {
                let mut h = Md5::new();
                for p in parts {
                    h.update(p);
                }
                Ok(h.finalize().to_vec())
            }
            2 => {
                let mut h = Sha1::new();
                for p in parts {
                    h.update(p);
                }
                Ok(h.finalize().to_vec())
            }
            t => Err(Error::Value(format!(
                "Password type {} is not implemented.",
                PASSWORD_TYPE.name_of(t).unwrap_or("?")
            ))),
        }
    }

    fn derive(params: &XChaChaParams, password: &[u8]) -> [u8; 32] {
        pbkdf2_sha256(password, &params.kdf_salt, params.kdf_iterations)
    }

    /// `test`: whether the password is correct.
    pub fn test(&self, password: &[u8]) -> Result<bool> {
        match &self.kind {
            Kind::V1 { salt } => Ok(self.password_test == self.v1_hash(&[b"PasswordCheckHash", salt, password])?),
            Kind::V2 { .. } | Kind::V3 { .. } => {
                let check = self.decrypt(password, &[0u8; 4], 0, PASSWORD_TEST_CONTEXT)?;
                Ok(self.password_test == check)
            }
        }
    }

    /// `decrypt`.
    pub fn decrypt(&self, password: &[u8], data: &[u8], chunk_start: u64, first_slice: u32) -> Result<Vec<u8>> {
        match &self.kind {
            Kind::V1 { .. } => {
                let slen = 8.min(data.len());
                let key = self.v1_hash(&[&data[..slen], password])?;
                let mut out = data[slen..].to_vec();
                rc4(&key, 1000, &mut out);
                Ok(out)
            }
            Kind::V2 { params } | Kind::V3 { params } => {
                let key = Self::derive(params, password);
                let nonce = params.base_nonce.compile(chunk_start, first_slice);
                let mut out = data.to_vec();
                xchacha20(&key, &nonce, &mut out);
                Ok(out)
            }
        }
    }
}

fn rc4(key: &[u8], discard: usize, data: &mut [u8]) {
    let mut s: [u8; 256] = std::array::from_fn(|k| k as u8);
    let mut j = 0u8;
    if !key.is_empty() {
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, j as usize);
        }
    }
    let (mut i, mut j) = (0u8, 0u8);
    let mut next = || {
        i = i.wrapping_add(1);
        j = j.wrapping_add(s[i as usize]);
        s.swap(i as usize, j as usize);
        s[(s[i as usize].wrapping_add(s[j as usize])) as usize]
    };
    for _ in 0..discard {
        next();
    }
    for b in data.iter_mut() {
        *b ^= next();
    }
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(block.map(|b| b ^ 0x36));
    inner.update(message);
    let mut outer = Sha256::new();
    outer.update(block.map(|b| b ^ 0x5C));
    outer.update(inner.finalize());
    outer.finalize().into()
}

/// `hashlib.pbkdf2_hmac('sha256', password, salt, iterations, dklen=32)`.
pub fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut message = salt.to_vec();
    message.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &message);
    let mut block = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for (b, x) in block.iter_mut().zip(u.iter()) {
            *b ^= *x;
        }
    }
    block
}

fn quarter(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn rounds(s: &mut [u32; 16]) {
    for _ in 0..10 {
        quarter(s, 0, 4, 8, 12);
        quarter(s, 1, 5, 9, 13);
        quarter(s, 2, 6, 10, 14);
        quarter(s, 3, 7, 11, 15);
        quarter(s, 0, 5, 10, 15);
        quarter(s, 1, 6, 11, 12);
        quarter(s, 2, 7, 8, 13);
        quarter(s, 3, 4, 9, 14);
    }
}

fn words(bytes: &[u8]) -> impl Iterator<Item = u32> + '_ {
    bytes.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
}

const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// XChaCha20 as PyCryptodome's `ChaCha20.new(key=key, nonce=nonce)` with a 24-byte nonce does it.
fn xchacha20(key: &[u8; 32], nonce: &[u8; 24], data: &mut [u8]) {
    let mut s = [0u32; 16];
    s[..4].copy_from_slice(&SIGMA);
    for (k, w) in words(key).enumerate() {
        s[4 + k] = w;
    }
    for (k, w) in words(&nonce[..16]).enumerate() {
        s[12 + k] = w;
    }
    rounds(&mut s);
    let mut subkey = [0u32; 8];
    subkey[..4].copy_from_slice(&s[..4]);
    subkey[4..].copy_from_slice(&s[12..16]);
    let n: Vec<u32> = words(&nonce[16..24]).collect();
    let mut counter = 0u32;
    for block in data.chunks_mut(64) {
        let mut init = [0u32; 16];
        init[..4].copy_from_slice(&SIGMA);
        init[4..12].copy_from_slice(&subkey);
        init[12] = counter;
        init[13] = 0;
        init[14] = n[0];
        init[15] = n[1];
        let mut x = init;
        rounds(&mut x);
        let mut stream = [0u8; 64];
        for k in 0..16 {
            stream[4 * k..4 * k + 4].copy_from_slice(&x[k].wrapping_add(init[k]).to_le_bytes());
        }
        for (b, k) in block.iter_mut().zip(stream.iter()) {
            *b ^= *k;
        }
        counter = counter.wrapping_add(1);
    }
}
