//! The ciphers, hashes and key derivations of `refinery.lib.ole.crypto`: RC4 with the key
//! derivations of the Office 97 formats, the XOR obfuscation of Excel, and the key derivations
//! of ECMA-376 Standard and Agile encryption.
//!
//! The hashes and AES come from the crates that the crate already depends on (`md-5`, `sha1`,
//! `sha2`, `aes`); RC4 and Base64 decoding are small enough to be written here, so that this
//! module does not depend on the features `crypto-cipher` / `crypto-hash`.

use cipher::{BlockCipherDecrypt, KeyInit};
use sha2::Digest;

use super::CryptoError;

pub fn md5(data: &[u8]) -> Vec<u8> {
    md5::Md5::digest(data).to_vec()
}

pub fn sha1(data: &[u8]) -> Vec<u8> {
    sha1::Sha1::digest(data).to_vec()
}

/// A hash algorithm by the name that Agile encryption uses; unknown names are SHA1 as in
/// `_get_hash_func`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlgorithm {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlgorithm {
    pub fn from_name(name: &str) -> HashAlgorithm {
        match name {
            "SHA256" => HashAlgorithm::Sha256,
            "SHA384" => HashAlgorithm::Sha384,
            "SHA512" => HashAlgorithm::Sha512,
            _ => HashAlgorithm::Sha1,
        }
    }

    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            HashAlgorithm::Sha1 => sha1(data),
            HashAlgorithm::Sha256 => sha2::Sha256::digest(data).to_vec(),
            HashAlgorithm::Sha384 => sha2::Sha384::digest(data).to_vec(),
            HashAlgorithm::Sha512 => sha2::Sha512::digest(data).to_vec(),
        }
    }
}

/// `data[:n]` for a Python integer `n`, which may be negative.
pub fn py_prefix(data: &[u8], n: i128) -> &[u8] {
    let len = data.len() as i128;
    let end = if n < 0 { (len + n).max(0) } else { n.min(len) };
    &data[..end as usize]
}

/// `n // 8` with the rounding of Python.
pub fn floor_div(n: i128, d: i128) -> i128 {
    n.div_euclid(d)
}

/// An RC4 key stream: `Cryptodome.Cipher.ARC4`, which continues the key stream over several
/// calls of `decrypt`.
pub struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    pub fn new(key: &[u8]) -> Result<Rc4, CryptoError> {
        if key.is_empty() || key.len() > 256 {
            return Err(CryptoError::value(format!("Incorrect ARC4 key length ({} bytes)", key.len())));
        }
        let mut s = [0u8; 256];
        for (k, v) in s.iter_mut().enumerate() {
            *v = k as u8;
        }
        let mut j = 0u8;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, j as usize);
        }
        Ok(Rc4 { s, i: 0, j: 0 })
    }

    pub fn apply(&mut self, data: &[u8]) -> Vec<u8> {
        data.iter()
            .map(|b| {
                self.i = self.i.wrapping_add(1);
                self.j = self.j.wrapping_add(self.s[self.i as usize]);
                self.s.swap(self.i as usize, self.j as usize);
                let k = self.s[self.s[self.i as usize].wrapping_add(self.s[self.j as usize]) as usize];
                b ^ k
            })
            .collect()
    }
}

/// AES with a key of 16, 24 or 32 bytes: `Cryptodome.Cipher.AES` in ECB and CBC mode.
pub enum Aes {
    A128(aes::Aes128),
    A192(aes::Aes192),
    A256(aes::Aes256),
}

impl Aes {
    pub fn new(key: &[u8]) -> Result<Aes, CryptoError> {
        let bad = || CryptoError::value(format!("Incorrect AES key length ({} bytes)", key.len()));
        Ok(match key.len() {
            16 => Aes::A128(aes::Aes128::new_from_slice(key).map_err(|_| bad())?),
            24 => Aes::A192(aes::Aes192::new_from_slice(key).map_err(|_| bad())?),
            32 => Aes::A256(aes::Aes256::new_from_slice(key).map_err(|_| bad())?),
            _ => return Err(bad()),
        })
    }

    fn decrypt_block(&self, block: &mut [u8; 16]) {
        match self {
            Aes::A128(c) => c.decrypt_block(block.into()),
            Aes::A192(c) => c.decrypt_block(block.into()),
            Aes::A256(c) => c.decrypt_block(block.into()),
        }
    }

    pub fn ecb_decrypt(&self, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if data.len() % 16 != 0 {
            return Err(CryptoError::value("Data must be aligned to block boundary in ECB mode"));
        }
        let mut out = Vec::with_capacity(data.len());
        for chunk in data.chunks_exact(16) {
            let mut block: [u8; 16] = chunk.try_into().unwrap();
            self.decrypt_block(&mut block);
            out.extend_from_slice(&block);
        }
        Ok(out)
    }

    pub fn cbc_decrypt(&self, iv: &[u8], data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let Ok(iv) = <[u8; 16]>::try_from(iv) else {
            return Err(CryptoError::value("Incorrect IV length (it must be 16 bytes long)"));
        };
        if data.len() % 16 != 0 {
            return Err(CryptoError::value("Data must be padded to 16 byte boundary in CBC mode"));
        }
        let mut out = Vec::with_capacity(data.len());
        let mut previous = iv;
        for chunk in data.chunks_exact(16) {
            let mut block: [u8; 16] = chunk.try_into().unwrap();
            self.decrypt_block(&mut block);
            for (b, p) in block.iter_mut().zip(previous.iter()) {
                *b ^= p;
            }
            out.extend_from_slice(&block);
            previous = chunk.try_into().unwrap();
        }
        Ok(out)
    }
}

/// `_decrypt_aes_cbc`: the IV is cut to 16 bytes.
pub fn decrypt_aes_cbc(data: &[u8], key: &[u8], iv: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes::new(key)?;
    cipher.cbc_decrypt(&iv[..iv.len().min(16)], data)
}

/// `password.encode('UTF-16LE')`.
pub fn utf16le(password: &str) -> Vec<u8> {
    password.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

/// `_rc4_makekey`: the key of a block for Office 97 RC4 encryption.
pub fn rc4_makekey(password: &str, salt: &[u8], block: u32) -> Vec<u8> {
    let h0 = md5(&utf16le(password));
    let mut unit = h0[..5].to_vec();
    unit.extend_from_slice(salt);
    let h1 = md5(&unit.repeat(16));
    let mut last = h1[..5].to_vec();
    last.extend_from_slice(&block.to_le_bytes());
    md5(&last)
}

/// `_rc4api_makekey`: the key of a block for RC4 CryptoAPI encryption; the key length is in
/// bits.
pub fn rc4api_makekey(password: &str, salt: &[u8], key_length: i128, block: u32) -> Vec<u8> {
    let mut first = salt.to_vec();
    first.extend(utf16le(password));
    let mut second = sha1(&first);
    second.extend_from_slice(&block.to_le_bytes());
    let hfinal = sha1(&second);
    if key_length == 40 {
        let mut key = hfinal[..5].to_vec();
        key.extend_from_slice(&[0; 11]);
        return key;
    }
    py_prefix(&hfinal, floor_div(key_length, 8)).to_vec()
}

/// `DocumentRC4.verifypw`
pub fn rc4_verifypw(
    password: &str,
    salt: &[u8],
    encrypted_verifier: &[u8],
    encrypted_verifier_hash: &[u8],
) -> Result<bool, CryptoError> {
    let key = rc4_makekey(password, salt, 0);
    let mut dec = Rc4::new(&key)?;
    let verifier = dec.apply(encrypted_verifier);
    let verifier_hash = dec.apply(encrypted_verifier_hash);
    Ok(md5(&verifier) == verifier_hash)
}

/// `DocumentRC4.decrypt`: every block of the given size has its own key.
pub fn rc4_decrypt(password: &str, salt: &[u8], data: &[u8], blocksize: usize) -> Result<Vec<u8>, CryptoError> {
    let mut out = Vec::with_capacity(data.len());
    for (block, chunk) in data.chunks(blocksize.max(1)).enumerate() {
        let key = rc4_makekey(password, salt, block as u32);
        out.extend(Rc4::new(&key)?.apply(chunk));
    }
    Ok(out)
}

/// `DocumentRC4CryptoAPI.verifypw`
pub fn rc4api_verifypw(
    password: &str,
    salt: &[u8],
    key_size: i128,
    encrypted_verifier: &[u8],
    encrypted_verifier_hash: &[u8],
) -> Result<bool, CryptoError> {
    let key = rc4api_makekey(password, salt, key_size, 0);
    let mut dec = Rc4::new(&key)?;
    let verifier = dec.apply(encrypted_verifier);
    let verifier_hash = dec.apply(encrypted_verifier_hash);
    Ok(sha1(&verifier) == verifier_hash)
}

/// `DocumentRC4CryptoAPI.decrypt`. Python reads blocks with `read(blocksize)`: a block size of
/// zero reads nothing and a negative one reads everything at once.
pub fn rc4api_decrypt(
    password: &str,
    salt: &[u8],
    key_size: i128,
    data: &[u8],
    blocksize: i128,
    first_block: u32,
) -> Result<Vec<u8>, CryptoError> {
    let mut out = Vec::with_capacity(data.len());
    if blocksize == 0 || data.is_empty() {
        return Ok(out);
    }
    let size = if blocksize < 0 || blocksize >= data.len() as i128 { data.len() } else { blocksize as usize };
    let mut block = first_block;
    for chunk in data.chunks(size) {
        let key = rc4api_makekey(password, salt, key_size, block);
        out.extend(Rc4::new(&key)?.apply(chunk));
        block = block.wrapping_add(1);
    }
    Ok(out)
}

const XOR_PAD: [u32; 15] = [0xBB, 0xFF, 0xFF, 0xBA, 0xFF, 0xFF, 0xB9, 0x80, 0x00, 0xBE, 0x0F, 0x00, 0xBF, 0x0F, 0x00];

const XOR_INITIAL_CODE: [u32; 15] = [
    0xE1F0, 0x1D0F, 0xCC9C, 0x84C0, 0x110C, 0x0E10, 0xF1CE, 0x313E, 0x1872, 0xE139, 0xD40F, 0x84F9, 0x280C, 0xA96A,
    0x4EC3,
];

const XOR_MATRIX: [u32; 105] = [
    0xAEFC, 0x4DD9, 0x9BB2, 0x2745, 0x4E8A, 0x9D14, 0x2A09, 0x7B61, 0xF6C2, 0xFDA5, 0xEB6B, 0xC6F7, 0x9DCF, 0x2BBF,
    0x4563, 0x8AC6, 0x05AD, 0x0B5A, 0x16B4, 0x2D68, 0x5AD0, 0x0375, 0x06EA, 0x0DD4, 0x1BA8, 0x3750, 0x6EA0, 0xDD40,
    0xD849, 0xA0B3, 0x5147, 0xA28E, 0x553D, 0xAA7A, 0x44D5, 0x6F45, 0xDE8A, 0xAD35, 0x4A4B, 0x9496, 0x390D, 0x721A,
    0xEB23, 0xC667, 0x9CEF, 0x29FF, 0x53FE, 0xA7FC, 0x5FD9, 0x47D3, 0x8FA6, 0x0F6D, 0x1EDA, 0x3DB4, 0x7B68, 0xF6D0,
    0xB861, 0x60E3, 0xC1C6, 0x93AD, 0x377B, 0x6EF6, 0xDDEC, 0x45A0, 0x8B40, 0x06A1, 0x0D42, 0x1A84, 0x3508, 0x6A10,
    0xAA51, 0x4483, 0x8906, 0x022D, 0x045A, 0x08B4, 0x1168, 0x76B4, 0xED68, 0xCAF1, 0x85C3, 0x1BA7, 0x374E, 0x6E9C,
    0x3730, 0x6E60, 0xDCC0, 0xA9A1, 0x4363, 0x86C6, 0x1DAD, 0x3331, 0x6662, 0xCCC4, 0x89A9, 0x0373, 0x06E6, 0x0DCC,
    0x1021, 0x2042, 0x4084, 0x8108, 0x1231, 0x2462, 0x48C4,
];

fn ror8(n: u32, rotations: u32) -> u32 {
    0xFF & ((n >> rotations) | (n << (8 - rotations)))
}

fn xor_ror(a: u32, b: u32) -> u32 {
    ror8(a ^ b, 1)
}

fn index_error() -> CryptoError {
    CryptoError::new("IndexError", "list index out of range")
}

/// `DocumentXOR.verifypw`
pub fn xor_verifypw(password: &str, verification_bytes: u32) -> bool {
    let chars: Vec<u64> = password.chars().map(|c| c as u64).collect();
    let mut array = vec![chars.len() as u64];
    array.extend(&chars);
    array.reverse();
    let mut verifier: u64 = 0;
    for b in array {
        let intermediate = if verifier & 0x4000 != 0 { 1 } else { 0 };
        verifier = (intermediate ^ ((verifier * 2) & 0x7FFF)) ^ b;
    }
    (verifier ^ 0xCE4B) == verification_bytes as u64
}

/// `DocumentXOR._create_xor_key`; passwords of more than 15 characters fail with an
/// `IndexError` as in Python.
pub fn xor_create_key(password: &str) -> Result<u32, CryptoError> {
    let chars: Vec<u32> = password.chars().map(|c| c as u32).collect();
    let n = chars.len();
    let mut xor_key = match n {
        0 => XOR_INITIAL_CODE[14],
        1..=15 => XOR_INITIAL_CODE[n - 1],
        _ => return Err(index_error()),
    };
    let mut element: i64 = 0x68;
    for &ch in chars.iter().rev() {
        let mut c = ch;
        for _ in 0..7 {
            if c & 0x40 != 0 {
                let index = if element < 0 { element + XOR_MATRIX.len() as i64 } else { element };
                if !(0..XOR_MATRIX.len() as i64).contains(&index) {
                    return Err(index_error());
                }
                xor_key = (xor_key ^ XOR_MATRIX[index as usize]) % 65536;
            }
            c = (c << 1) % 256;
            element -= 1;
        }
    }
    Ok(xor_key)
}

/// `DocumentXOR._create_xor_array`
pub fn xor_create_array(password: &str) -> Result<[u32; 16], CryptoError> {
    let xor_key = xor_create_key(password)?;
    let chars: Vec<u32> = password.chars().map(|c| c as u32).collect();
    let mut index = chars.len();
    let mut obfuscation = [0u32; 16];
    let high = (xor_key & 0xFF00) >> 8;
    let low = xor_key & 0x00FF;
    if index > 15 {
        return Err(index_error());
    }
    if index % 2 == 1 {
        obfuscation[index] = xor_ror(XOR_PAD[0], high);
        index -= 1;
        obfuscation[index] = xor_ror(*chars.last().unwrap(), low);
    }
    while index > 0 {
        index -= 1;
        obfuscation[index] = xor_ror(chars[index], high);
        index -= 1;
        obfuscation[index] = xor_ror(chars[index], low);
    }
    let mut idx = 15usize;
    let mut pad_idx = 15 - chars.len() as i64;
    while pad_idx > 0 {
        obfuscation[idx] = xor_ror(*XOR_PAD.get(pad_idx as usize).ok_or_else(index_error)?, high);
        idx -= 1;
        pad_idx -= 1;
        obfuscation[idx] = xor_ror(*XOR_PAD.get(pad_idx as usize).ok_or_else(index_error)?, low);
        idx = idx.wrapping_sub(1);
        pad_idx -= 1;
    }
    Ok(obfuscation)
}

/// One entry of the plain text map of `Xls97File`: a byte that is not encrypted, or a byte that
/// is (`-1`), or a byte of a BOUNDSHEET8 record that is (`-2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plain {
    Byte(u8),
    Encrypted,
    Sheet,
}

/// `DocumentXOR.decrypt`
pub fn xor_decrypt(password: &str, data: &[u8], plaintext: &[Plain]) -> Result<Vec<u8>, CryptoError> {
    let xor_array = xor_create_array(password)?;
    let mut out = Vec::with_capacity(data.len());
    let mut pos = 0usize;
    let mut data_index = 0usize;
    while data_index < plaintext.len() {
        let mut count = 1usize;
        let current = plaintext[data_index];
        if current != Plain::Encrypted && current != Plain::Sheet {
            if pos < data.len() {
                out.push(data[pos]);
                pos += 1;
            }
            data_index += 1;
            continue;
        }
        for p in &plaintext[data_index + 1..] {
            if matches!(p, Plain::Byte(_)) {
                break;
            }
            count += 1;
        }
        let mut xor_idx = if current == Plain::Sheet { (data_index + count + 4) % 16 } else { (data_index + count) % 16 };
        for _ in 0..count {
            if pos >= data.len() {
                break;
            }
            let b = data[pos] as u32;
            pos += 1;
            out.push(ror8(b ^ xor_array[xor_idx], 5) as u8);
            xor_idx = (xor_idx + 1) % 16;
        }
        data_index += count;
    }
    Ok(out)
}

/// The maximum spin count of Agile encryption that the reference accepts.
pub const AGILE_SPIN_COUNT_MAX: i128 = 10_000_000;

const BLK_KEY_ENCRYPTED_KEY_VALUE: [u8; 8] = [0x14, 0x6E, 0x0B, 0xE7, 0xAB, 0xAC, 0xD0, 0xD6];

/// `ECMA376Agile._derive_iterated_hash`
pub fn agile_iterated_hash(password: &str, salt: &[u8], algorithm: HashAlgorithm, spin: i128) -> Result<Vec<u8>, CryptoError> {
    if spin > AGILE_SPIN_COUNT_MAX {
        return Err(CryptoError::decryption(format!(
            "The spin count {} is above the limit of {}.",
            spin, AGILE_SPIN_COUNT_MAX
        )));
    }
    let mut first = salt.to_vec();
    first.extend(utf16le(password));
    let mut h = algorithm.digest(&first);
    let mut buffer = Vec::with_capacity(4 + h.len());
    for i in 0..spin.max(0) as u32 {
        buffer.clear();
        buffer.extend_from_slice(&i.to_le_bytes());
        buffer.extend_from_slice(&h);
        h = algorithm.digest(&buffer);
    }
    Ok(h)
}

/// `ECMA376Agile.makekey_from_password`: the intermediate key decrypts the package key.
pub fn agile_makekey_from_password(
    password: &str,
    salt: &[u8],
    algorithm: HashAlgorithm,
    encrypted_key_value: &[u8],
    spin_value: i128,
    key_bits: i128,
) -> Result<Vec<u8>, CryptoError> {
    let mut h = agile_iterated_hash(password, salt, algorithm, spin_value)?;
    h.extend_from_slice(&BLK_KEY_ENCRYPTED_KEY_VALUE);
    let hfinal = algorithm.digest(&h);
    let enc_key = py_prefix(&hfinal, floor_div(key_bits, 8));
    decrypt_aes_cbc(encrypted_key_value, enc_key, salt)
}

/// `ECMA376Agile.decrypt`: the package in segments of 4096 bytes, each with its own IV.
pub fn agile_decrypt(key: &[u8], key_data_salt: &[u8], algorithm: HashAlgorithm, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if data.len() < 8 {
        return Err(CryptoError::unpack(8));
    }
    let total_size = u64::from_le_bytes(data[..8].try_into().unwrap()) as u128;
    let mut remaining = total_size as i128;
    let mut out = Vec::new();
    for (i, segment) in data[8..].chunks(4096).enumerate() {
        let mut ivsrc = key_data_salt.to_vec();
        ivsrc.extend_from_slice(&(i as u32).to_le_bytes());
        let iv = algorithm.digest(&ivsrc);
        let mut dec = decrypt_aes_cbc(segment, key, &iv[..16])?;
        if remaining < dec.len() as i128 {
            dec.truncate(remaining as usize);
        }
        remaining -= dec.len() as i128;
        out.extend(dec);
        if remaining <= 0 {
            break;
        }
    }
    Ok(out)
}

/// `ECMA376Standard.makekey_from_password`
pub fn standard_makekey_from_password(password: &str, key_size: u32, salt: &[u8]) -> Vec<u8> {
    const ITER_COUNT: u32 = 50000;
    let mut first = salt.to_vec();
    first.extend(utf16le(password));
    let mut h = sha1(&first);
    let mut buffer = Vec::with_capacity(24);
    for i in 0..ITER_COUNT {
        buffer.clear();
        buffer.extend_from_slice(&i.to_le_bytes());
        buffer.extend_from_slice(&h);
        h = sha1(&buffer);
    }
    h.extend_from_slice(&0u32.to_le_bytes());
    let hfinal = sha1(&h);
    let mut buf1 = [0x36u8; 64];
    let mut buf2 = [0x5Cu8; 64];
    for i in 0..20 {
        buf1[i] ^= hfinal[i];
        buf2[i] ^= hfinal[i];
    }
    let mut x3 = sha1(&buf1);
    x3.extend(sha1(&buf2));
    x3.truncate((key_size / 8) as usize);
    x3
}

/// `ECMA376Standard.decrypt`: AES-ECB over the package after the size field, padded with zero
/// bytes.
pub fn standard_decrypt(key: &[u8], data: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if data.len() < 4 {
        return Err(CryptoError::unpack(4));
    }
    let total_size = u32::from_le_bytes(data[..4].try_into().unwrap()) as usize;
    let body = data[data.len().min(8)..].to_vec();
    if body.len() % 16 != 0 {
        // bugs/office-crypt.md: Python adds bytes to a memoryview here and fails.
        return Err(CryptoError::new("TypeError", "unsupported operand type(s) for +: 'memoryview' and 'bytes'"));
    }
    let cipher = Aes::new(key)?;
    let mut dec = cipher.ecb_decrypt(&body)?;
    dec.truncate(total_size);
    Ok(dec)
}

fn b64value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Python's `base64.b64decode` of a string without validation. Copied from
/// `units::crypto::cipher::util::b64decode` (non-strict path) so that this module does not need
/// the feature `crypto-cipher`.
pub fn b64decode(text: &str) -> Result<Vec<u8>, CryptoError> {
    if !text.is_ascii() {
        return Err(CryptoError::value("string argument should contain only ASCII characters"));
    }
    let data = text.as_bytes();
    let mut out = Vec::with_capacity(data.len() / 4 * 3 + 3);
    let mut quad = 0u8;
    let mut left = 0u8;
    let mut pads = 0u8;
    for byte in data {
        if *byte == b'=' {
            if quad >= 2 {
                pads += 1;
                if quad + pads >= 4 {
                    return Ok(out);
                }
            }
            continue;
        }
        let Some(value) = b64value(*byte) else { continue };
        pads = 0;
        match quad {
            0 => {
                quad = 1;
                left = value;
            }
            1 => {
                quad = 2;
                out.push((left << 2) | (value >> 4));
                left = value & 0x0F;
            }
            2 => {
                quad = 3;
                out.push((left << 4) | (value >> 2));
                left = value & 0x03;
            }
            _ => {
                quad = 0;
                out.push((left << 6) | value);
                left = 0;
            }
        }
    }
    match quad {
        0 => Ok(out),
        1 => Err(CryptoError::new(
            "Error",
            "Invalid base64-encoded string: number of data characters cannot be 1 more than a multiple of 4",
        )),
        _ => Err(CryptoError::new("Error", "Incorrect padding")),
    }
}
