//! The primitives of the standard security handler of PDF (ISO 32000-2, section 7.6.4): RC4,
//! AES, the key derivation of revisions 2 to 6 and the password checks. Both document models
//! use them; what each library does around them (which strings are decrypted, how short values
//! are padded, what a wrong password does) lives with the model.

use cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use md5::{Digest, Md5};
use sha2::{Sha256, Sha384, Sha512};

/// The padding string of algorithm 2, step a.
pub const PADDING: [u8; 32] = [
    0x28, 0xbf, 0x4e, 0x5e, 0x4e, 0x75, 0x8a, 0x41, 0x64, 0x00, 0x4e, 0x56, 0xff, 0xfa, 0x01, 0x08, 0x2e, 0x2e,
    0x00, 0xb6, 0xd0, 0x68, 0x3e, 0x80, 0x2f, 0x0c, 0xa9, 0xfe, 0x64, 0x53, 0x69, 0x7a,
];

/// RC4 applied to the data with the given key.
pub fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    rc4_in_place(key, &mut out);
    out
}

pub fn rc4_in_place(key: &[u8], data: &mut [u8]) {
    let mut s: [u8; 256] = std::array::from_fn(|i| i as u8);
    if !key.is_empty() {
        let mut j = 0u8;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, j as usize);
        }
    }
    let (mut i, mut j) = (0u8, 0u8);
    for byte in data.iter_mut() {
        i = i.wrapping_add(1);
        j = j.wrapping_add(s[i as usize]);
        s.swap(i as usize, j as usize);
        *byte ^= s[s[i as usize].wrapping_add(s[j as usize]) as usize];
    }
}

/// AES with a key of 16 or 32 bytes; other key lengths are cut or padded with zeros to the next
/// of these sizes, which never happens with keys that the handler computes.
pub enum Aes {
    A128(aes::Aes128),
    A256(aes::Aes256),
}

impl Aes {
    pub fn new(key: &[u8]) -> Aes {
        if key.len() > 16 {
            let mut k = [0u8; 32];
            let n = key.len().min(32);
            k[..n].copy_from_slice(&key[..n]);
            Aes::A256(aes::Aes256::new_from_slice(&k).expect("32 byte key"))
        } else {
            let mut k = [0u8; 16];
            k[..key.len()].copy_from_slice(key);
            Aes::A128(aes::Aes128::new_from_slice(&k).expect("16 byte key"))
        }
    }

    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        match self {
            Aes::A128(c) => c.encrypt_block(block.into()),
            Aes::A256(c) => c.encrypt_block(block.into()),
        }
    }

    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        match self {
            Aes::A128(c) => c.decrypt_block(block.into()),
            Aes::A256(c) => c.decrypt_block(block.into()),
        }
    }

    /// CBC encryption of data whose length is a multiple of 16, without padding.
    pub fn cbc_encrypt(&self, iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        let mut previous = *iv;
        for chunk in data.chunks(16) {
            let mut block = [0u8; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            for (b, p) in block.iter_mut().zip(previous.iter()) {
                *b ^= p;
            }
            self.encrypt_block(&mut block);
            out.extend_from_slice(&block);
            previous = block;
        }
        out
    }

    /// CBC decryption of data whose length is a multiple of 16, without removing padding. A
    /// final partial block is padded with zeros.
    pub fn cbc_decrypt(&self, iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        let mut previous = *iv;
        for chunk in data.chunks(16) {
            let mut block = [0u8; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            let cipher = block;
            self.decrypt_block(&mut block);
            for (b, p) in block.iter_mut().zip(previous.iter()) {
                *b ^= p;
            }
            out.extend_from_slice(&block);
            previous = cipher;
        }
        out
    }

    /// ECB decryption of a single block.
    pub fn ecb_decrypt_block(&self, data: &[u8]) -> [u8; 16] {
        let mut block = [0u8; 16];
        let n = data.len().min(16);
        block[..n].copy_from_slice(&data[..n]);
        self.decrypt_block(&mut block);
        block
    }
}

pub fn md5(parts: &[&[u8]]) -> [u8; 16] {
    let mut h = Md5::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub fn sha256(parts: &[&[u8]]) -> Vec<u8> {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().to_vec()
}

pub fn sha384(data: &[u8]) -> Vec<u8> {
    Sha384::digest(data).to_vec()
}

pub fn sha512(data: &[u8]) -> Vec<u8> {
    Sha512::digest(data).to_vec()
}

/// Algorithm 2, step a: the password padded or cut to 32 bytes.
pub fn pad_password(password: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let n = password.len().min(32);
    out[..n].copy_from_slice(&password[..n]);
    out[n..].copy_from_slice(&PADDING[..32 - n]);
    out
}

/// The parameters of a standard security handler of revision 2 to 4 that the key derivation
/// needs.
pub struct V4Params<'a> {
    pub r: i64,
    /// The key length in bytes.
    pub length: usize,
    pub o: &'a [u8],
    pub u: &'a [u8],
    pub p: i32,
    pub id1: &'a [u8],
    pub encrypt_metadata: bool,
}

/// Algorithm 2: the file encryption key from the (user) password, for revisions 2 to 4.
pub fn compute_key_v4(password: &[u8], params: &V4Params) -> Vec<u8> {
    let mut h = Md5::new();
    h.update(pad_password(password));
    let mut o = params.o.to_vec();
    o.resize(32, 0);
    h.update(&o[..32]);
    h.update(params.p.to_le_bytes());
    h.update(params.id1);
    if params.r >= 4 && !params.encrypt_metadata {
        h.update([0xff; 4]);
    }
    let mut digest: [u8; 16] = h.finalize().into();
    let n = params.length.min(16);
    if params.r >= 3 {
        for _ in 0..50 {
            digest = md5(&[&digest[..n]]);
        }
    }
    digest[..n].to_vec()
}

/// RC4 applied with the key XOR the round number, for rounds `0..rounds` or in reverse.
pub fn iterate_rc4(data: &mut [u8], key: &[u8], rounds: u8, reverse: bool) {
    for i in 0..rounds {
        let x = if reverse { rounds - 1 - i } else { i };
        let k: Vec<u8> = key.iter().map(|b| b ^ x).collect();
        rc4_in_place(&k, data);
    }
}

/// Algorithm 4 and 5: the value of /U for the given file key; for revision 3 and later only
/// the first 16 bytes are significant.
pub fn compute_u_v4(key: &[u8], params: &V4Params) -> Vec<u8> {
    if params.r >= 3 {
        let mut digest = md5(&[&PADDING, params.id1]).to_vec();
        iterate_rc4(&mut digest, key, 20, false);
        digest
    } else {
        rc4(key, &PADDING)
    }
}

/// Algorithm 3, steps a to d: the RC4 key that encrypts /O, from the owner password.
pub fn owner_rc4_key(owner_password: &[u8], params: &V4Params) -> Vec<u8> {
    let mut digest = md5(&[&pad_password(owner_password)]);
    let n = params.length.min(16);
    if params.r >= 3 {
        for _ in 0..50 {
            digest = md5(&[&digest[..n]]);
        }
    }
    digest[..n].to_vec()
}

/// Algorithm 3: the value of /O.
pub fn compute_o_v4(owner_password: &[u8], user_password: &[u8], params: &V4Params) -> Vec<u8> {
    let key = owner_rc4_key(owner_password, params);
    let mut data = pad_password(user_password).to_vec();
    iterate_rc4(&mut data, &key, if params.r >= 3 { 20 } else { 1 }, false);
    data
}

/// Algorithm 7, steps a and b: the padded user password that the owner password unlocks.
pub fn user_password_from_owner(owner_password: &[u8], params: &V4Params) -> Vec<u8> {
    let key = owner_rc4_key(owner_password, params);
    let mut data = params.o.to_vec();
    data.resize(32, 0);
    data.truncate(32);
    iterate_rc4(&mut data, &key, if params.r >= 3 { 20 } else { 1 }, true);
    data
}

/// Algorithm 2.A/2.B: the hash of revision 5 (SHA-256) and revision 6.
pub fn hash_v5(r: i64, password: &[u8], salt: &[u8], udata: &[u8]) -> Vec<u8> {
    let mut k = sha256(&[password, salt, udata]);
    if r < 6 {
        return k;
    }
    let mut round = 0u32;
    loop {
        round += 1;
        let mut k1 = Vec::with_capacity(64 * (password.len() + k.len() + udata.len()));
        for _ in 0..64 {
            k1.extend_from_slice(password);
            k1.extend_from_slice(&k);
            k1.extend_from_slice(udata);
        }
        let aes = Aes::new(&k[..16]);
        let iv: [u8; 16] = k[16..32].try_into().unwrap();
        let e = aes.cbc_encrypt(&iv, &k1);
        let modulo: u32 = e[..16].iter().map(|b| *b as u32).sum::<u32>() % 3;
        k = match modulo {
            0 => sha256(&[&e]),
            1 => sha384(&e),
            _ => sha512(&e),
        };
        if round >= 64 {
            let last = *e.last().unwrap() as u32;
            if last <= round - 32 {
                break;
            }
        }
    }
    k.truncate(32);
    k
}

/// The 16 bytes that /Perms decrypts to, without the four random bytes at the end.
pub fn perms_clear(p: i32, encrypt_metadata: bool) -> [u8; 12] {
    let extended = 0xffff_ffff_0000_0000u64 | (p as u32 as u64);
    let mut k = [0u8; 12];
    k[..8].copy_from_slice(&extended.to_le_bytes());
    k[8] = if encrypt_metadata { b'T' } else { b'F' };
    k[9..12].copy_from_slice(b"adb");
    k
}

/// Algorithm 1: the key of an object for revisions 2 to 4. The key is cut to the length of the
/// hashed data (including the AES salt) or 16 bytes, as qpdf does.
pub fn object_key(file_key: &[u8], num: i64, gen: i64, aes: bool) -> Vec<u8> {
    let mut data = file_key.to_vec();
    data.push(num as u8);
    data.push((num >> 8) as u8);
    data.push((num >> 16) as u8);
    data.push(gen as u8);
    data.push((gen >> 8) as u8);
    if aes {
        data.extend_from_slice(b"sAlT");
    }
    let n = data.len().min(16);
    md5(&[&data])[..n].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rc4_known_answer() {
        assert_eq!(rc4(b"Key", b"Plaintext"), vec![0xBB, 0xF3, 0x16, 0xE8, 0xD9, 0x40, 0xAF, 0x0A, 0xD3]);
    }
}

#[cfg(test)]
mod debug_tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|k| u8::from_str_radix(&s[k..k + 2], 16).unwrap()).collect()
    }

    #[test]
    fn r4_user_key() {
        let o = hex("0ba3835f88f90388e74e54584125ce142be0de24c6b0d37746e075b891756671");
        let u = hex("d2318f120b5756f561e37a6611cef3b30122456a91bae5134273a6db134c87c4");
        let id = hex("31415926535897932384626433832795");
        let params = V4Params { r: 4, length: 16, o: &o, u: &u, p: -1028, id1: &id, encrypt_metadata: true };
        let key = compute_key_v4(b"user", &params);
        let uu = compute_u_v4(&key, &params);
        assert_eq!(uu[..16], u[..16]);
    }
}
