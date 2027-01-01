//! The digests and the RSA signature checks that the signature part of `pemeta` needs: those of
//! `refinery.lib.asn1.signatures` (PKCS#1 v1.5 with one exponentiation, RSASSA-PSS as
//! PyCryptodome verifies it) and that of LIEF (`x509::check_signature` with mbed TLS).

use num_bigint::{BigInt, BigUint, Sign};

/// The digests that the reference knows, by object identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Digest {
    Md5,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl Digest {
    /// `_DIGESTS` of `refinery.lib.asn1.signatures`.
    pub fn from_oid(oid: &str) -> Option<Digest> {
        Some(match oid {
            "1.2.840.113549.2.5" => Digest::Md5,
            "1.3.14.3.2.26" => Digest::Sha1,
            "2.16.840.1.101.3.4.2.4" => Digest::Sha224,
            "2.16.840.1.101.3.4.2.1" => Digest::Sha256,
            "2.16.840.1.101.3.4.2.2" => Digest::Sha384,
            "2.16.840.1.101.3.4.2.3" => Digest::Sha512,
            _ => return None,
        })
    }

    pub fn size(self) -> usize {
        match self {
            Digest::Md5 => 16,
            Digest::Sha1 => 20,
            Digest::Sha224 => 28,
            Digest::Sha256 => 32,
            Digest::Sha384 => 48,
            Digest::Sha512 => 64,
        }
    }

    /// The DER encoding of the object identifier (contents only).
    fn oid_der(self) -> &'static [u8] {
        match self {
            Digest::Md5 => &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05],
            Digest::Sha1 => &[0x2b, 0x0e, 0x03, 0x02, 0x1a],
            Digest::Sha224 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04],
            Digest::Sha256 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
            Digest::Sha384 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02],
            Digest::Sha512 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03],
        }
    }

    pub fn hash_parts(self, parts: &[&[u8]]) -> Vec<u8> {
        use digest::Digest as _;
        fn run<D: digest::Digest>(parts: &[&[u8]]) -> Vec<u8> {
            let mut h = D::new();
            for p in parts {
                h.update(p);
            }
            h.finalize().to_vec()
        }
        let _ = sha1::Sha1::new;
        match self {
            Digest::Md5 => run::<md5::Md5>(parts),
            Digest::Sha1 => run::<sha1::Sha1>(parts),
            Digest::Sha224 => run::<sha2::Sha224>(parts),
            Digest::Sha256 => run::<sha2::Sha256>(parts),
            Digest::Sha384 => run::<sha2::Sha384>(parts),
            Digest::Sha512 => run::<sha2::Sha512>(parts),
        }
    }

    pub fn hash(self, data: &[u8]) -> Vec<u8> {
        self.hash_parts(&[data])
    }

    /// `_digest(...).prefixes`: the start of a DER DigestInfo before the value, with NULL
    /// parameters and without parameters.
    pub fn prefixes(self) -> [Vec<u8>; 2] {
        let oid = self.oid_der();
        let size = self.size();
        let make = |parameters: &[u8]| -> Vec<u8> {
            let mut algorithm = vec![0x06, oid.len() as u8];
            algorithm.extend_from_slice(oid);
            algorithm.extend_from_slice(parameters);
            let mut prefix = vec![0x30, (4 + algorithm.len() + size) as u8, 0x30, algorithm.len() as u8];
            prefix.extend_from_slice(&algorithm);
            prefix.extend_from_slice(&[0x04, size as u8]);
            prefix
        };
        [make(&[0x05, 0x00]), make(&[])]
    }
}

/// An RSA public key.
#[derive(Clone, Debug)]
pub struct RsaKey {
    pub n: BigUint,
    pub e: BigUint,
}

impl RsaKey {
    pub fn bits(&self) -> u64 {
        self.n.bits()
    }

    pub fn size(&self) -> usize {
        self.n.bits().div_ceil(8) as usize
    }

    /// `pow(number, e, n)` as a big-endian string of `size` bytes; `None` if the number is not
    /// below the modulus.
    fn public(&self, signature: &[u8]) -> Option<Vec<u8>> {
        let number = BigUint::from_bytes_be(signature);
        if number >= self.n {
            return None;
        }
        let m = number.modpow(&self.e, &self.n).to_bytes_be();
        let size = self.size();
        if m.len() > size {
            return None;
        }
        let mut out = vec![0u8; size - m.len()];
        out.extend_from_slice(&m);
        Some(out)
    }
}

/// `_padded`.
fn padded(encoded: &[u8], prefix: &[u8], value: &[u8]) -> bool {
    let Some(start) = encoded.len().checked_sub(prefix.len() + value.len()) else { return false };
    start >= 11
        && encoded[0] == 0
        && encoded[1] == 1
        && encoded[2..start - 1].iter().filter(|b| **b == 0xFF).count() == start - 3
        && encoded[start - 1] == 0
        && &encoded[start..start + prefix.len()] == prefix
        && &encoded[start + prefix.len()..] == value
}

/// `_pkcs1` of the reference: whether the signature is valid.
pub fn pkcs1_refinery(key: &RsaKey, digest: Digest, value: &[u8], signature: &[u8], bare: bool) -> bool {
    if signature.len() != key.size() {
        return false;
    }
    let Some(encoded) = key.public(signature) else { return false };
    let [with_null, without] = digest.prefixes();
    if padded(&encoded, &with_null, value) || padded(&encoded, &without, value) {
        return true;
    }
    bare && padded(&encoded, &[], value)
}

/// MGF1.
fn mgf1(digest: Digest, seed: &[u8], length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(length + digest.size());
    let mut counter: u32 = 0;
    while out.len() < length {
        out.extend(digest.hash_parts(&[seed, &counter.to_be_bytes()]));
        counter += 1;
    }
    out.truncate(length);
    out
}

/// RSASSA-PSS verification as PyCryptodome's `pss.PSS_SigScheme.verify` does it.
pub fn pss_verify(key: &RsaKey, digest: Digest, mask: Digest, salt: usize, m_hash: &[u8], signature: &[u8]) -> bool {
    let mod_bits = key.bits() as usize;
    let k = mod_bits.div_ceil(8);
    if signature.len() != k {
        return false;
    }
    let number = BigUint::from_bytes_be(signature);
    if number >= key.n {
        return false;
    }
    let em_len = (mod_bits - 1).div_ceil(8);
    let m = number.modpow(&key.e, &key.n).to_bytes_be();
    if m.len() > em_len {
        return false;
    }
    let mut em = vec![0u8; em_len - m.len()];
    em.extend_from_slice(&m);
    // EMSA-PSS-VERIFY
    let h_len = digest.size();
    let em_bits = mod_bits - 1;
    if em_len < h_len + salt + 2 {
        return false;
    }
    if em.last() != Some(&0xBC) {
        return false;
    }
    let masked_db = &em[..em_len - h_len - 1];
    let h = &em[em_len - h_len - 1..em_len - 1];
    let lmask = 0xFFu8.checked_shr((8 * em_len - em_bits) as u32).map(|v| !v).unwrap_or(0xFF);
    let lmask = if 8 * em_len == em_bits { 0 } else { lmask };
    if masked_db[0] & lmask != 0 {
        return false;
    }
    let db_mask = mgf1(mask, h, em_len - h_len - 1);
    let mut db: Vec<u8> = masked_db.iter().zip(db_mask.iter()).map(|(a, b)| a ^ b).collect();
    db[0] &= !lmask;
    let zeros = em_len - h_len - salt - 2;
    if !db[..zeros].iter().all(|b| *b == 0) || db[zeros] != 1 {
        return false;
    }
    let salt_bytes = &db[db.len() - salt..];
    let h2 = digest.hash_parts(&[&[0u8; 8], m_hash, salt_bytes]);
    h2 == h
}

/// `pkcs1_15_unpad` of LIEF's `x509.cpp`.
fn lief_unpad(input: &[u8]) -> Vec<u8> {
    use super::der;
    if input.len() < 10 || input[0] != 0 || input[1] != 1 {
        return Vec::new();
    }
    let Some(end) = input[2..].iter().position(|b| *b != 0xFF).map(|k| k + 2) else { return Vec::new() };
    let start = end + 1;
    if start >= input.len() {
        return Vec::new();
    }
    let content = &input[start..];
    // read_tag(SEQUENCE), read_alg(), read_octet_string(); the content itself where one fails.
    let Some((seq, _)) = der::read(content) else { return content.to_vec() };
    if !seq.is(0, true, der::SEQUENCE) {
        return content.to_vec();
    }
    let body = seq.body;
    let Some((alg, used)) = der::read(body) else { return content.to_vec() };
    // `mbedtls_asn1_get_alg_null`: no parameters or NULL ones.
    let null = match alg.children().as_deref() {
        Some([_]) => true,
        Some([_, p]) => p.is(0, false, der::NULL) && p.body.is_empty(),
        _ => false,
    };
    if !alg.is(0, true, der::SEQUENCE) || !null {
        return content.to_vec();
    }
    match der::read(&body[used..]) {
        Some((octets, _)) if octets.is(0, false, der::OCTET_STRING) => octets.body.to_vec(),
        _ => content.to_vec(),
    }
}

/// `x509::check_signature` of LIEF for an RSA key: `mbedtls_pk_verify` (PKCS#1 v1.5 with a
/// DigestInfo that has NULL parameters), then LIEF's own unpadding.
pub fn pkcs1_lief(key: &RsaKey, digest: Digest, hash: &[u8], signature: &[u8]) -> bool {
    let size = key.size();
    if signature.len() == size {
        if let Some(encoded) = key.public(signature) {
            let [with_null, _] = digest.prefixes();
            if hash.len() == digest.size() && padded(&encoded, &with_null, hash) {
                return true;
            }
        }
    }
    let bits = size * 8;
    if !(100..=2048 * 10).contains(&bits) {
        return false;
    }
    if signature.len() < size {
        return false;
    }
    let Some(decrypted) = key.public(&signature[..size]) else { return false };
    lief_unpad(&decrypted) == hash
}

/// Converts a DER INTEGER value to an unsigned number, `None` if it is negative.
pub fn unsigned(value: &BigInt) -> Option<BigUint> {
    match value.sign() {
        Sign::Minus => None,
        _ => Some(value.magnitude().clone()),
    }
}
