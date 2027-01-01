//! The digests and public key algorithms that `refinery.lib.asn1.signatures` verifies with:
//! RSA PKCS#1 v1.5 with one exponentiation as the reference does it, and RSASSA-PSS, DSA and
//! ECDSA on the NIST prime curves as PyCryptodome verifies them.

use num_bigint::{BigInt, BigUint, Sign};
use num_integer::Integer;
use num_traits::{One, Zero};

/// A digest that signatures name.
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
    /// `_DIGESTS`: the digest that an OBJECT IDENTIFIER names.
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

    fn oid_bytes(self) -> &'static [u8] {
        match self {
            Digest::Md5 => &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05],
            Digest::Sha1 => &[0x2b, 0x0e, 0x03, 0x02, 0x1a],
            Digest::Sha224 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04],
            Digest::Sha256 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
            Digest::Sha384 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02],
            Digest::Sha512 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03],
        }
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

    /// The digest of the concatenated parts.
    pub fn hash(self, parts: &[&[u8]]) -> Vec<u8> {
        fn run<D: sha2::Digest>(parts: &[&[u8]]) -> Vec<u8> {
            let mut h = D::new();
            for p in parts {
                h.update(p);
            }
            h.finalize().to_vec()
        }
        match self {
            Digest::Md5 => run::<md5::Md5>(parts),
            Digest::Sha1 => run::<sha1::Sha1>(parts),
            Digest::Sha224 => run::<sha2::Sha224>(parts),
            Digest::Sha256 => run::<sha2::Sha256>(parts),
            Digest::Sha384 => run::<sha2::Sha384>(parts),
            Digest::Sha512 => run::<sha2::Sha512>(parts),
        }
    }

    /// `_digest`: the starts of the DER encodings of a DigestInfo, with NULL parameters and
    /// without parameters.
    pub fn prefixes(self) -> [Vec<u8>; 2] {
        let oid = self.oid_bytes();
        let size = self.size();
        let make = |parameters: &[u8]| {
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

fn to_bytes(number: &BigUint, size: usize) -> Option<Vec<u8>> {
    let bytes = number.to_bytes_be();
    let bytes = if number.is_zero() { Vec::new() } else { bytes };
    if bytes.len() > size {
        return None;
    }
    let mut out = vec![0u8; size - bytes.len()];
    out.extend_from_slice(&bytes);
    Some(out)
}

/// `_padded`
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

/// `_pkcs1`: verifies an RSA PKCS#1 v1.5 signature with one exponentiation.
pub fn pkcs1(n: &BigUint, e: &BigUint, digest: Digest, value: &[u8], signature: &[u8], bare: bool) -> bool {
    let size = (n.bits() as usize).div_ceil(8);
    if signature.len() != size {
        return false;
    }
    let number = BigUint::from_bytes_be(signature);
    if &number >= n {
        return false;
    }
    let Some(encoded) = to_bytes(&number.modpow(e, n), size) else { return false };
    let [a, b] = digest.prefixes();
    let mut candidates = vec![a, b];
    if bare {
        candidates.push(Vec::new());
    }
    candidates.iter().any(|prefix| padded(&encoded, prefix, value))
}

fn mgf1(digest: Digest, seed: &[u8], length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(length + digest.size());
    let mut counter: u32 = 0;
    while out.len() < length {
        out.extend(digest.hash(&[seed, &counter.to_be_bytes()]));
        counter += 1;
    }
    out.truncate(length);
    out
}

/// `pss.new(key, mask_func=MGF1 with mask, salt_bytes=salt).verify(hash, signature)`; true
/// where PyCryptodome accepts the signature.
pub fn pss(n: &BigUint, e: &BigUint, digest: Digest, mask: Digest, salt: &BigUint, m_hash: &[u8], signature: &[u8]) -> bool {
    let mod_bits = n.bits() as usize;
    let k = mod_bits.div_ceil(8);
    if signature.len() != k {
        return false;
    }
    let s = BigUint::from_bytes_be(signature);
    if &s >= n {
        return false;
    }
    let em_bits = mod_bits - 1;
    let em_len = em_bits.div_ceil(8);
    // A longer encoding comes out padded to twice its length and never verifies.
    let Some(em) = to_bytes(&s.modpow(e, n), em_len) else { return false };
    let h_len = digest.size();
    let Some(s_len) = usize::try_from(salt).ok().filter(|s| *s < 1 << 40) else { return false };
    let mut lmask: u8 = 0;
    for _ in 0..(8 * em_len - em_bits) {
        lmask = lmask >> 1 | 0x80;
    }
    if em_len < h_len + s_len + 2 {
        return false;
    }
    if em[em_len - 1] != 0xBC {
        return false;
    }
    let masked = &em[..em_len - h_len - 1];
    let h = &em[em_len - h_len - 1..em_len - 1];
    if lmask & em[0] != 0 {
        return false;
    }
    let db_mask = mgf1(mask, h, em_len - h_len - 1);
    let mut db: Vec<u8> = masked.iter().zip(db_mask.iter()).map(|(a, b)| a ^ b).collect();
    db[0] &= !lmask;
    let zeros = em_len - h_len - s_len - 2;
    if db[..zeros].iter().any(|b| *b != 0) || db[zeros] != 1 {
        return false;
    }
    let salt = if s_len > 0 { &db[db.len() - s_len..] } else { &[][..] };
    let hp = digest.hash(&[&[0u8; 8], m_hash, salt]);
    h == &hp[..]
}

/// `DerSequence().decode(signature, strict=True)` with two non-negative INTEGERs, as the
/// verifier of PyCryptodome reads an (EC)DSA signature.
fn der_pair(signature: &[u8]) -> Option<(BigUint, BigUint)> {
    fn length(data: &[u8], pos: &mut usize) -> Option<usize> {
        let first = *data.get(*pos)?;
        *pos += 1;
        if first <= 127 {
            return Some(first as usize);
        }
        let count = (first & 0x7F) as usize;
        let bytes = data.get(*pos..*pos + count)?;
        *pos += count;
        if bytes.first().copied()? == 0 {
            return None;
        }
        if count > 8 {
            return None;
        }
        let value = bytes.iter().fold(0u64, |a, b| a << 8 | *b as u64);
        if value <= 127 {
            return None;
        }
        usize::try_from(value).ok()
    }
    let mut pos = 0;
    if *signature.first()? != 0x30 {
        return None;
    }
    pos += 1;
    let size = length(signature, &mut pos)?;
    let payload = signature.get(pos..pos.checked_add(size)?)?;
    if pos + size != signature.len() {
        return None;
    }
    let mut items: Vec<Option<BigInt>> = Vec::new();
    let mut p = 0;
    while p < payload.len() {
        let tag = payload[p];
        p += 1;
        let size = length(payload, &mut p)?;
        let body = payload.get(p..p.checked_add(size)?)?;
        p += size;
        if tag != 0x02 {
            items.push(None);
            continue;
        }
        if body.is_empty() || (body.len() >= 2 && body[0] == 0 && body[1] < 0x80) {
            return None;
        }
        items.push(Some(BigInt::from_signed_bytes_be(body)));
    }
    if items.len() != 2 {
        return None;
    }
    let mut out = Vec::new();
    for item in items {
        let value = item?;
        if value.sign() == Sign::Minus {
            return None;
        }
        out.push(value.to_biguint().unwrap());
    }
    let s = out.pop().unwrap();
    let r = out.pop().unwrap();
    Some((r, s))
}

fn inverse(a: &BigUint, m: &BigUint) -> Option<BigUint> {
    let a = BigInt::from(a.clone());
    let m = BigInt::from(m.clone());
    let e = a.extended_gcd(&m);
    if !e.gcd.is_one() {
        return None;
    }
    Some(e.x.mod_floor(&m).to_biguint().unwrap())
}

fn truncated(order: &BigUint, digest: &[u8]) -> BigUint {
    let order_bytes = (order.bits() as usize).saturating_sub(1) / 8 + 1;
    BigUint::from_bytes_be(&digest[..digest.len().min(order_bytes)])
}

/// `DSS.new(DSA.construct((y, g, p, q)), 'deterministic-rfc6979', 'der').verify`
pub fn dsa(y: &BigUint, g: &BigUint, p: &BigUint, q: &BigUint, digest: &[u8], signature: &[u8]) -> bool {
    let Some((r, s)) = der_pair(signature) else { return false };
    if r.is_zero() || &r >= q || s.is_zero() || &s >= q {
        return false;
    }
    let z = truncated(q, digest);
    let Some(w) = inverse(&s, q) else { return false };
    let u1 = (&w * &z) % q;
    let u2 = (&w * &r) % q;
    let v = (g.modpow(&u1, p) * y.modpow(&u2, p) % p) % q;
    v == r
}

/// A NIST prime curve with a = -3.
pub struct Curve {
    pub p: BigUint,
    pub b: BigUint,
    pub n: BigUint,
    pub g: (BigUint, BigUint),
}

fn hex(s: &str) -> BigUint {
    BigUint::parse_bytes(s.as_bytes(), 16).unwrap()
}

/// `_CURVES`: the curve that an OBJECT IDENTIFIER names.
pub fn curve(oid: &str) -> Option<Curve> {
    let (p, b, n, gx, gy) = match oid {
        "1.2.840.10045.3.1.1" => (
            "fffffffffffffffffffffffffffffffeffffffffffffffff",
            "64210519e59c80e70fa7e9ab72243049feb8deecc146b9b1",
            "ffffffffffffffffffffffff99def836146bc9b1b4d22831",
            "188da80eb03090f67cbf20eb43a18800f4ff0afd82ff1012",
            "07192b95ffc8da78631011ed6b24cdd573f977a11e794811",
        ),
        "1.3.132.0.33" => (
            "ffffffffffffffffffffffffffffffff000000000000000000000001",
            "b4050a850c04b3abf54132565044b0b7d7bfd8ba270b39432355ffb4",
            "ffffffffffffffffffffffffffff16a2e0b8f03e13dd29455c5c2a3d",
            "b70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6115c1d21",
            "bd376388b5f723fb4c22dfe6cd4375a05a07476444d5819985007e34",
        ),
        "1.2.840.10045.3.1.7" => (
            "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
            "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
        ),
        "1.3.132.0.34" => (
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
            "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
            "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
            "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
        ),
        "1.3.132.0.35" => (
            "1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "51953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
            "1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
            "c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
            "11839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650",
        ),
        _ => return None,
    };
    Some(Curve { p: hex(p), b: hex(b), n: hex(n), g: (hex(gx), hex(gy)) })
}

type Point = Option<(BigUint, BigUint)>;

impl Curve {
    fn modulus_bytes(&self) -> usize {
        (self.p.bits() as usize).div_ceil(8)
    }

    fn sub(&self, a: &BigUint, b: &BigUint) -> BigUint {
        ((a + &self.p) - (b % &self.p)) % &self.p
    }

    fn on_curve(&self, x: &BigUint, y: &BigUint) -> bool {
        let p = &self.p;
        let lhs = (y * y) % p;
        let rhs = self.sub(&((x * x % p * x + &self.b) % p), &(BigUint::from(3u32) * x % p));
        lhs == rhs
    }

    fn add(&self, a: &Point, b: &Point) -> Point {
        let p = &self.p;
        let (Some((x1, y1)), Some((x2, y2))) = (a, b) else {
            return if a.is_none() { b.clone() } else { a.clone() };
        };
        let lambda = if x1 == x2 {
            if (y1 + y2) % p == BigUint::zero() {
                return None;
            }
            let num = self.sub(&(BigUint::from(3u32) * x1 * x1 % p), &BigUint::from(3u32));
            let den = BigUint::from(2u32) * y1 % p;
            num * inverse(&den, p)? % p
        } else {
            let num = self.sub(y2, y1);
            let den = self.sub(x2, x1);
            num * inverse(&den, p)? % p
        };
        let x3 = self.sub(&self.sub(&(&lambda * &lambda % p), x1), x2);
        let y3 = self.sub(&(&lambda * self.sub(x1, &x3) % p), y1);
        Some((x3, y3))
    }

    fn mul(&self, point: &Point, k: &BigUint) -> Point {
        let mut result: Point = None;
        let bits = k.bits();
        for i in (0..bits).rev() {
            result = self.add(&result, &result);
            if k.bit(i) {
                result = self.add(&result, point);
            }
        }
        result
    }

    fn sqrt(&self, a: &BigUint) -> Option<BigUint> {
        let p = &self.p;
        let a = a % p;
        if a.is_zero() {
            return Some(a);
        }
        let one = BigUint::one();
        let pm1 = p - &one;
        if a.modpow(&(&pm1 >> 1u32), p) != one {
            return None;
        }
        if p % 4u32 == BigUint::from(3u32) {
            return Some(a.modpow(&((p + &one) >> 2u32), p));
        }
        let mut q = pm1.clone();
        let mut s = 0u32;
        while q.is_even() {
            q >>= 1u32;
            s += 1;
        }
        let mut z = BigUint::from(2u32);
        while z.modpow(&(&pm1 >> 1u32), p) != pm1 {
            z += 1u32;
        }
        let mut m = s;
        let mut c = z.modpow(&q, p);
        let mut t = a.modpow(&q, p);
        let mut r = a.modpow(&((&q + &one) >> 1u32), p);
        while t != one {
            let mut i = 0u32;
            let mut t2 = t.clone();
            while t2 != one {
                t2 = &t2 * &t2 % p;
                i += 1;
            }
            let b = c.modpow(&(BigUint::one() << (m - i - 1)), p);
            m = i;
            c = &b * &b % p;
            t = t * &c % p;
            r = r * b % p;
        }
        Some(r)
    }

    /// `ECC.import_key(point, curve_name=...)`: the public point, `None` for the point at
    /// infinity, `Err` where the import fails.
    fn import(&self, encoded: &[u8]) -> Result<Point, ()> {
        let size = self.modulus_bytes();
        let p = &self.p;
        let (x, y) = match encoded.first() {
            Some(0x04) => {
                if encoded.len() != 1 + 2 * size {
                    return Err(());
                }
                (BigUint::from_bytes_be(&encoded[1..1 + size]), BigUint::from_bytes_be(&encoded[1 + size..]))
            }
            Some(&kind @ (0x02 | 0x03)) => {
                if encoded.len() != 1 + size {
                    return Err(());
                }
                let x = BigUint::from_bytes_be(&encoded[1..]);
                let rhs = (&x * &x * &x + &self.b + p * BigUint::from(3u32) - (BigUint::from(3u32) * &x) % p) % p;
                let mut y = self.sqrt(&rhs).ok_or(())?;
                if (kind == 0x02 && y.is_odd()) || (kind == 0x03 && y.is_even()) {
                    y = p - &y;
                }
                (x, y)
            }
            // Keys in other encodings (DER, PEM, OpenSSH) are refused; see bugs/formats2.md (2).
            _ => return Err(()),
        };
        if x.bits() as usize > 8 * size || y.bits() as usize > 8 * size {
            return Err(());
        }
        let (x, y) = (x % p, y % p);
        if x.is_zero() && y.is_zero() {
            return Ok(None);
        }
        if !self.on_curve(&x, &y) {
            return Err(());
        }
        Ok(Some((x, y)))
    }
}

/// The outcome of an ECDSA verification: `Err` where the key cannot be imported.
#[allow(clippy::result_unit_err)]
pub fn ecdsa(curve: &Curve, key: &[u8], digest: &[u8], signature: &[u8]) -> Result<bool, ()> {
    let q = curve.import(key)?;
    let Some((r, s)) = der_pair(signature) else { return Ok(false) };
    let n = &curve.n;
    if r.is_zero() || &r >= n || s.is_zero() || &s >= n {
        return Ok(false);
    }
    let z = truncated(n, digest);
    let Some(sinv) = inverse(&s, n) else { return Ok(false) };
    let g = Some(curve.g.clone());
    let point1 = curve.mul(&g, &((&sinv * &z) % n));
    let point2 = curve.mul(&q, &((&sinv * &r) % n));
    let x = match curve.add(&point1, &point2) {
        Some((x, _)) => x,
        None => BigUint::zero(),
    };
    Ok(x % n == r)
}
