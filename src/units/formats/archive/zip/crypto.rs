//! The cryptographic primitives of ZIP archives: the classic PKWARE stream cipher, the key
//! derivation and the block cipher modes of the WinZip AES and the strong encryption formats.

use cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use sha1::{Digest, Sha1};

fn crc32_table() -> &'static [u32; 256] {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = [0u32; 256];
        for (index, entry) in table.iter_mut().enumerate() {
            let mut c = index as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
            }
            *entry = c;
        }
        table
    })
}

/// The three keys of the classic ZIP encryption: `refinery.lib.fast.zipcrypto`.
#[derive(Clone, Copy)]
pub struct ZipCryptoState {
    x: u32,
    y: u32,
    z: u32,
}

impl ZipCryptoState {
    pub fn new() -> ZipCryptoState {
        ZipCryptoState { x: 0x1234_5678, y: 0x2345_6789, z: 0x3456_7890 }
    }

    fn update(&mut self, byte: u8) {
        let table = crc32_table();
        self.x = (self.x >> 8) ^ table[((self.x ^ byte as u32) & 0xFF) as usize];
        self.y = self.y.wrapping_add(self.x & 0xFF).wrapping_mul(134_775_813).wrapping_add(1);
        self.z = (self.z >> 8) ^ table[((self.z ^ (self.y >> 24)) & 0xFF) as usize];
    }

    /// Updates the keys with the password and then decrypts the data.
    pub fn decrypt(&mut self, password: &[u8], data: &[u8]) -> Vec<u8> {
        for byte in password {
            self.update(*byte);
        }
        let mut output = Vec::with_capacity(data.len());
        for byte in data {
            let k = self.z | 2;
            let plain = byte ^ (k.wrapping_mul(k ^ 1) >> 8) as u8;
            self.update(plain);
            output.push(plain);
        }
        output
    }
}

pub fn sha1(data: &[u8]) -> [u8; 20] {
    Sha1::digest(data).into()
}

pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..20].copy_from_slice(&sha1(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha1::new();
    inner.update(block.map(|b| b ^ 0x36));
    inner.update(data);
    let mut outer = Sha1::new();
    outer.update(block.map(|b| b ^ 0x5C));
    outer.update(inner.finalize());
    outer.finalize().into()
}

/// PBKDF2 with HMAC-SHA1.
pub fn pbkdf2_sha1(password: &[u8], salt: &[u8], length: usize, count: u32) -> Vec<u8> {
    let mut derived = Vec::with_capacity(length + 20);
    let mut index = 1u32;
    while derived.len() < length {
        let mut message = salt.to_vec();
        message.extend_from_slice(&index.to_be_bytes());
        let mut u = hmac_sha1(password, &message);
        let mut t = u;
        for _ in 1..count {
            u = hmac_sha1(password, &u);
            for (a, b) in t.iter_mut().zip(u.iter()) {
                *a ^= b;
            }
        }
        derived.extend_from_slice(&t);
        index += 1;
    }
    derived.truncate(length);
    derived
}

/// AES with a key of 16, 24 or 32 bytes.
pub enum Aes {
    A128(aes::Aes128),
    A192(aes::Aes192),
    A256(aes::Aes256),
}

impl Aes {
    pub fn new(key: &[u8]) -> Option<Aes> {
        Some(match key.len() {
            16 => Aes::A128(aes::Aes128::new_from_slice(key).ok()?),
            24 => Aes::A192(aes::Aes192::new_from_slice(key).ok()?),
            32 => Aes::A256(aes::Aes256::new_from_slice(key).ok()?),
            _ => return None,
        })
    }

    pub fn encrypt(&self, block: &mut [u8; 16]) {
        match self {
            Aes::A128(c) => c.encrypt_block(block.into()),
            Aes::A192(c) => c.encrypt_block(block.into()),
            Aes::A256(c) => c.encrypt_block(block.into()),
        }
    }

    pub fn decrypt(&self, block: &mut [u8; 16]) {
        match self {
            Aes::A128(c) => c.decrypt_block(block.into()),
            Aes::A192(c) => c.decrypt_block(block.into()),
            Aes::A256(c) => c.decrypt_block(block.into()),
        }
    }

    /// The counter mode of WinZip: a little-endian counter of 128 bits that starts at one.
    pub fn ctr_little_endian(&self, data: &[u8]) -> Vec<u8> {
        let mut output = Vec::with_capacity(data.len());
        let mut counter = 1u128;
        for chunk in data.chunks(16) {
            let mut block = counter.to_le_bytes();
            self.encrypt(&mut block);
            output.extend(chunk.iter().zip(block.iter()).map(|(a, b)| a ^ b));
            counter = counter.wrapping_add(1);
        }
        output
    }

    /// Decrypts in CBC mode; the length of the data has to be a multiple of the block size.
    pub fn cbc_decrypt(&self, iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
        let mut output = Vec::with_capacity(data.len());
        let mut previous = *iv;
        for chunk in data.chunks_exact(16) {
            let mut block = [0u8; 16];
            block.copy_from_slice(chunk);
            let cipher = block;
            self.decrypt(&mut block);
            output.extend(block.iter().zip(previous.iter()).map(|(a, b)| a ^ b));
            previous = cipher;
        }
        output
    }

    /// Decrypts in GCM mode with a nonce of 12 bytes and returns the plain text with the
    /// authentication tag that the cipher text should have.
    pub fn gcm_decrypt(&self, nonce: &[u8; 12], data: &[u8]) -> (Vec<u8>, [u8; 16]) {
        let mut h = [0u8; 16];
        self.encrypt(&mut h);
        let h = u128::from_be_bytes(h);
        let multiply = |x: u128| -> u128 {
            let mut z = 0u128;
            let mut v = h;
            for k in 0..128 {
                if x >> (127 - k) & 1 != 0 {
                    z ^= v;
                }
                v = if v & 1 != 0 { (v >> 1) ^ (0xE1u128 << 120) } else { v >> 1 };
            }
            z
        };
        let mut tag = 0u128;
        for chunk in data.chunks(16) {
            let mut block = [0u8; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            tag = multiply(tag ^ u128::from_be_bytes(block));
        }
        tag = multiply(tag ^ (data.len() as u128 * 8));
        let counter_block = |counter: u32| -> [u8; 16] {
            let mut block = [0u8; 16];
            block[..12].copy_from_slice(nonce);
            block[12..].copy_from_slice(&counter.to_be_bytes());
            self.encrypt(&mut block);
            block
        };
        let tag = tag ^ u128::from_be_bytes(counter_block(1));
        let mut output = Vec::with_capacity(data.len());
        let mut counter = 2u32;
        for chunk in data.chunks(16) {
            let block = counter_block(counter);
            output.extend(chunk.iter().zip(block.iter()).map(|(a, b)| a ^ b));
            counter = counter.wrapping_add(1);
        }
        (output, tag.to_be_bytes())
    }
}

/// The block ciphers with blocks of eight bytes that the strong encryption format can use.
pub enum Block8 {
    Des(des::Des),
    Tdes2(des::TdesEde2),
    Tdes3(des::TdesEde3),
    Blowfish(blowfish::Blowfish),
    Rc2(rc2::Rc2),
}

impl Block8 {
    /// The cipher for an algorithm identifier of the strong encryption header, with the checks
    /// that PyCryptodome makes for the key.
    pub fn new(algorithm: u16, key: &[u8]) -> Result<Block8, &'static str> {
        let bad = |_| "Incorrect key length";
        let triple = |key: &[u8]| -> Result<Vec<u8>, &'static str> {
            let adjusted: Vec<u8> = key
                .iter()
                .map(|byte| {
                    let high = byte & 0xFE;
                    high | ((high.count_ones() as u8 + 1) & 1)
                })
                .collect();
            let n = adjusted.len();
            if adjusted[..8] == adjusted[8..16] || adjusted[n - 16..n - 8] == adjusted[n - 8..] {
                return Err("Triple DES key degenerates to single DES");
            }
            Ok(adjusted)
        };
        Ok(match algorithm {
            0x6601 => Block8::Des(des::Des::new_from_slice(key).map_err(bad)?),
            0x6609 => Block8::Tdes2(des::TdesEde2::new_from_slice(&triple(key)?).map_err(bad)?),
            0x6603 => Block8::Tdes3(des::TdesEde3::new_from_slice(&triple(key)?).map_err(bad)?),
            0x6720 => Block8::Blowfish(<blowfish::Blowfish as KeyInit>::new_from_slice(key).map_err(bad)?),
            0x6702 => Block8::Rc2(rc2::Rc2::new_with_eff_key_len(key, 1024)),
            _ => return Err("Unsupported encryption algorithm"),
        })
    }

    fn decrypt(&self, block: &mut [u8; 8]) {
        match self {
            Block8::Des(c) => c.decrypt_block(block.into()),
            Block8::Tdes2(c) => c.decrypt_block(block.into()),
            Block8::Tdes3(c) => c.decrypt_block(block.into()),
            Block8::Blowfish(c) => c.decrypt_block(block.into()),
            Block8::Rc2(c) => c.decrypt_block(block.into()),
        }
    }

    /// Decrypts in CBC mode; the length of the data has to be a multiple of the block size.
    pub fn cbc_decrypt(&self, iv: &[u8; 8], data: &[u8]) -> Vec<u8> {
        let mut output = Vec::with_capacity(data.len());
        let mut previous = *iv;
        for chunk in data.chunks_exact(8) {
            let mut block = [0u8; 8];
            block.copy_from_slice(chunk);
            let cipher = block;
            self.decrypt(&mut block);
            output.extend(block.iter().zip(previous.iter()).map(|(a, b)| a ^ b));
            previous = cipher;
        }
        output
    }
}

/// RC4, which the strong encryption format can use.
pub fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s: [u8; 256] = std::array::from_fn(|k| k as u8);
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }
    let (mut i, mut j) = (0u8, 0u8);
    data.iter()
        .map(|byte| {
            i = i.wrapping_add(1);
            j = j.wrapping_add(s[i as usize]);
            s.swap(i as usize, j as usize);
            byte ^ s[s[i as usize].wrapping_add(s[j as usize]) as usize]
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbkdf2_vector() {
        // RFC 6070, test case 2.
        let derived = pbkdf2_sha1(b"password", b"salt", 20, 2);
        assert_eq!(derived, [
            0xea, 0x6c, 0x01, 0x4d, 0xc7, 0x2d, 0x6f, 0x8c, 0xcd, 0x1e, 0xd9, 0x2a, 0xce, 0x1d, 0x41, 0xf0, 0xd8, 0xde,
            0x89, 0x57
        ]);
    }

    #[test]
    fn gcm_vector() {
        // Test case 2 of the GCM specification.
        let aes = Aes::new(&[0u8; 16]).unwrap();
        let cipher = [0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92, 0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2, 0xfe, 0x78];
        let (plain, tag) = aes.gcm_decrypt(&[0u8; 12], &cipher);
        assert_eq!(plain, [0u8; 16]);
        assert_eq!(tag, [0xab, 0x6e, 0x47, 0xd4, 0x2c, 0xec, 0x13, 0xbd, 0xf5, 0x3a, 0x67, 0xb2, 0x12, 0x57, 0xbd, 0xdf]);
    }
}
