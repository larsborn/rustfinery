//! Encryption of all RAR versions: a port of `refinery.lib.unrar.crypt`.

use cipher::{BlockCipherDecrypt, KeyInit};
use sha1::Sha1;
use sha2::{Digest, Sha256};

use super::crc::crc_table;
use super::headers::{CryptMethod, CRYPT5_KDF_LG2_COUNT_MAX, CRYPT_BLOCK_SIZE, SIZE_PSWCHECK};
use super::{RarError, R};

/// `password.encode('latin-1', errors='replace')`.
fn latin1_replace(password: &str) -> Vec<u8> {
    password.chars().map(|c| if (c as u32) < 0x100 { c as u32 as u8 } else { b'?' }).collect()
}

/// AES in CBC mode with a key of 16 or 32 bytes; the data is a multiple of the block size.
pub fn aes_cbc_decrypt(key: &[u8], iv: &[u8], data: &[u8]) -> R<Vec<u8>> {
    if iv.len() != 16 {
        return Err(RarError::Other("Incorrect IV length (it must be 16 bytes long)".into()));
    }
    enum Aes {
        A128(aes::Aes128),
        A256(aes::Aes256),
    }
    let cipher = match key.len() {
        16 => Aes::A128(aes::Aes128::new_from_slice(key).map_err(|_| RarError::Other("Incorrect AES key length".into()))?),
        32 => Aes::A256(aes::Aes256::new_from_slice(key).map_err(|_| RarError::Other("Incorrect AES key length".into()))?),
        n => return Err(RarError::Other(format!("Incorrect AES key length ({} bytes)", n))),
    };
    let mut output = Vec::with_capacity(data.len());
    let mut previous = [0u8; 16];
    previous.copy_from_slice(iv);
    for chunk in data.chunks_exact(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        match &cipher {
            Aes::A128(c) => c.decrypt_block((&mut block).into()),
            Aes::A256(c) => c.decrypt_block((&mut block).into()),
        }
        for (b, p) in block.iter_mut().zip(previous.iter()) {
            *b ^= p;
        }
        output.extend_from_slice(&block);
        previous.copy_from_slice(chunk);
    }
    Ok(output)
}

fn padded(data: &[u8]) -> Vec<u8> {
    let mut data = data.to_vec();
    let pad = (CRYPT_BLOCK_SIZE - data.len() % CRYPT_BLOCK_SIZE) % CRYPT_BLOCK_SIZE;
    data.resize(data.len() + pad, 0);
    data
}

pub struct CryptRar13 {
    key: [u8; 3],
}

impl CryptRar13 {
    pub fn new(password: &str) -> CryptRar13 {
        let mut key = [0u8; 3];
        for ch in password.chars() {
            let b = (ch as u32 & 0xFF) as u8;
            key[0] = key[0].wrapping_add(b);
            key[1] ^= b;
            key[2] = key[2].wrapping_add(b);
            key[2] = key[2].rotate_left(1);
        }
        CryptRar13 { key }
    }

    pub fn decrypt(&self, data: &[u8]) -> Vec<u8> {
        let mut key = self.key;
        data.iter()
            .map(|b| {
                key[1] = key[1].wrapping_add(key[2]);
                key[0] = key[0].wrapping_add(key[1]);
                b.wrapping_sub(key[0])
            })
            .collect()
    }
}

pub struct CryptRar15 {
    key: [u32; 4],
}

impl CryptRar15 {
    pub fn new(password: &str) -> CryptRar15 {
        let crc_tab = crc_table();
        let pw = latin1_replace(password);
        let mut psw_crc: u32 = 0xFFFFFFFF;
        for b in &pw {
            psw_crc = (psw_crc >> 8) ^ crc_tab[((psw_crc ^ *b as u32) & 0xFF) as usize];
        }
        let mut key = [psw_crc & 0xFFFF, (psw_crc >> 16) & 0xFFFF, 0, 0];
        for b in &pw {
            let t = crc_tab[*b as usize];
            key[2] = (key[2] ^ (*b as u32 ^ t)) & 0xFFFF;
            key[3] = (key[3] + *b as u32 + (t >> 16)) & 0xFFFF;
        }
        CryptRar15 { key }
    }

    pub fn decrypt(&self, data: &[u8]) -> Vec<u8> {
        let crc_tab = crc_table();
        let mut key = self.key;
        data.iter()
            .map(|b| {
                key[0] = (key[0] + 0x1234) & 0xFFFF;
                let crc_val = crc_tab[((key[0] & 0x1FE) >> 1) as usize];
                key[1] = (key[1] ^ crc_val) & 0xFFFF;
                key[2] = key[2].wrapping_sub(crc_val >> 16) & 0xFFFF;
                key[0] = (key[0] ^ key[2]) & 0xFFFF;
                key[3] = (((key[3] >> 1) | (key[3] << 15)) & 0xFFFF) ^ key[1];
                key[3] = ((key[3] >> 1) | (key[3] << 15)) & 0xFFFF;
                key[0] = (key[0] ^ key[3]) & 0xFFFF;
                b ^ ((key[0] >> 8) & 0xFF) as u8
            })
            .collect()
    }
}

const INIT_SUBST_TABLE_20: [u8; 256] = [
    215, 19, 149, 35, 73, 197, 192, 205, 249, 28, 16, 119, 48, 221, 2, 42, 232, 1, 177, 233, 14, 88, 219, 25, 223, 195,
    244, 90, 87, 239, 153, 137, 255, 199, 147, 70, 92, 66, 246, 13, 216, 40, 62, 29, 217, 230, 86, 6, 71, 24, 171, 196,
    101, 113, 218, 123, 93, 91, 163, 178, 202, 67, 44, 235, 107, 250, 75, 234, 49, 167, 125, 211, 83, 114, 157, 144, 32,
    193, 143, 36, 158, 124, 247, 187, 89, 214, 141, 47, 121, 228, 61, 130, 213, 194, 174, 251, 97, 110, 54, 229, 115,
    57, 152, 94, 105, 243, 212, 55, 209, 245, 63, 11, 164, 200, 31, 156, 81, 176, 227, 21, 76, 99, 139, 188, 127, 17,
    248, 51, 207, 120, 189, 210, 8, 226, 41, 72, 183, 203, 135, 165, 166, 60, 98, 7, 122, 38, 155, 170, 69, 172, 252,
    238, 39, 134, 59, 128, 236, 27, 240, 80, 131, 3, 85, 206, 145, 79, 154, 142, 159, 220, 201, 133, 74, 64, 20, 129,
    224, 185, 138, 103, 173, 182, 43, 34, 254, 82, 198, 151, 231, 180, 58, 10, 118, 26, 102, 12, 50, 132, 22, 191, 136,
    111, 162, 179, 45, 4, 148, 108, 161, 56, 78, 126, 242, 222, 15, 175, 146, 23, 33, 241, 181, 190, 77, 225, 0, 46,
    169, 186, 68, 95, 237, 65, 53, 208, 253, 168, 9, 18, 100, 52, 116, 184, 160, 96, 109, 37, 30, 106, 140, 104, 150,
    5, 204, 117, 112, 84,
];

pub struct CryptRar20 {
    subst: [u8; 256],
    key: [u32; 4],
}

impl CryptRar20 {
    pub fn new(password: &str) -> CryptRar20 {
        let mut this = CryptRar20 { subst: INIT_SUBST_TABLE_20, key: [0xD3A3B879, 0x3F6D12F7, 0x7515A235, 0xA4E7F123] };
        let crc_tab = crc_table();
        let mut pw = latin1_replace(password);
        pw.truncate(127);
        let pw_len = pw.len();
        let mut psw = [0u8; 128];
        psw[..pw_len].copy_from_slice(&pw);
        for j in 0..256u32 {
            for i in (0..pw_len).step_by(2) {
                let mut n1 = (crc_tab[((psw[i] as u32).wrapping_sub(j) & 0xFF) as usize] & 0xFF) as usize;
                let n2 = (crc_tab[((psw[i + 1] as u32 + j) & 0xFF) as usize] & 0xFF) as usize;
                let mut k = 1usize;
                while n1 != n2 {
                    this.subst.swap(n1, (n1 + i + k) & 0xFF);
                    n1 = (n1 + 1) & 0xFF;
                    k += 1;
                }
            }
        }
        for i in (0..pw_len).step_by(CRYPT_BLOCK_SIZE) {
            this.encrypt_block(&mut psw, i);
        }
        this
    }

    fn subst_long(&self, val: u32) -> u32 {
        let t = &self.subst;
        t[(val & 0xFF) as usize] as u32
            | (t[((val >> 8) & 0xFF) as usize] as u32) << 8
            | (t[((val >> 16) & 0xFF) as usize] as u32) << 16
            | (t[((val >> 24) & 0xFF) as usize] as u32) << 24
    }

    fn words(data: &[u8], offset: usize) -> [u32; 4] {
        let w = |k: usize| u32::from_le_bytes(data[offset + k..offset + k + 4].try_into().unwrap());
        [w(0), w(4), w(8), w(12)]
    }

    fn rounds(&self, words: [u32; 4], order: impl Iterator<Item = usize>) -> [u32; 4] {
        let key = self.key;
        let (mut a, mut b, mut c, mut d) = (words[0] ^ key[0], words[1] ^ key[1], words[2] ^ key[2], words[3] ^ key[3]);
        for i in order {
            let t = c.wrapping_add(d.rotate_left(11)) ^ key[i & 3];
            let ta = a ^ self.subst_long(t);
            let t = (d ^ c.rotate_left(17)).wrapping_add(key[i & 3]);
            let tb = b ^ self.subst_long(t);
            a = c;
            b = d;
            c = ta;
            d = tb;
        }
        [c ^ key[0], d ^ key[1], a ^ key[2], b ^ key[3]]
    }

    fn store(data: &mut [u8], offset: usize, words: [u32; 4]) {
        for (k, w) in words.iter().enumerate() {
            data[offset + 4 * k..offset + 4 * k + 4].copy_from_slice(&w.to_le_bytes());
        }
    }

    fn encrypt_block(&mut self, data: &mut [u8], offset: usize) {
        let out = self.rounds(Self::words(data, offset), 0..32);
        Self::store(data, offset, out);
        let mut block = [0u8; 16];
        block.copy_from_slice(&data[offset..offset + 16]);
        self.upd_keys(&block);
    }

    fn decrypt_block(&mut self, data: &mut [u8], offset: usize) {
        let mut in_buf = [0u8; 16];
        in_buf.copy_from_slice(&data[offset..offset + 16]);
        let out = self.rounds(Self::words(data, offset), (0..32).rev());
        Self::store(data, offset, out);
        self.upd_keys(&in_buf);
    }

    fn upd_keys(&mut self, block: &[u8; 16]) {
        let crc_tab = crc_table();
        for i in (0..16).step_by(4) {
            self.key[0] ^= crc_tab[block[i] as usize];
            self.key[1] ^= crc_tab[block[i + 1] as usize];
            self.key[2] ^= crc_tab[block[i + 2] as usize];
            self.key[3] ^= crc_tab[block[i + 3] as usize];
        }
    }

    pub fn decrypt(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = data.to_vec();
        let mut i = 0;
        while i + 16 <= out.len() {
            self.decrypt_block(&mut out, i);
            i += 16;
        }
        out
    }
}

/// RAR's rewrite of the password and salt buffer that its SHA-1 performs when the hashed data
/// crosses a block boundary.
fn update_psw_data_sha1(data: &mut [u8], offset: usize) {
    let mut w = [0u32; 80];
    for i in 0..16 {
        w[i] = u32::from_be_bytes(data[offset + i * 4..offset + i * 4 + 4].try_into().unwrap());
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }
    for i in 0..16 {
        data[offset + i * 4..offset + i * 4 + 4].copy_from_slice(&w[64 + i].to_le_bytes());
    }
}

/// `rar3_kdf`: the key and the initialization vector of RAR 3.
pub fn rar3_kdf(password: &str, salt: &[u8]) -> ([u8; 16], [u8; 16]) {
    const ROUNDS: usize = 0x40000;
    let mut raw_data: Vec<u8> = password.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    raw_data.extend_from_slice(salt);
    let raw_size = raw_data.len();
    let mut iv = [0u8; 16];
    let mut sha1 = Sha1::new();
    let mut pos: usize = 0;
    for i in 0..ROUNDS {
        sha1.update(&raw_data);
        let end_pos = (pos + raw_size) & !0x3F;
        if end_pos > pos + 64 {
            let mut cur_pos = (pos & !0x3F) + 64;
            loop {
                update_psw_data_sha1(&mut raw_data, cur_pos - pos);
                cur_pos += 64;
                if cur_pos == end_pos {
                    break;
                }
            }
        }
        pos += raw_size;
        sha1.update(&(i as u32).to_le_bytes()[..3]);
        pos += 3;
        if i % (ROUNDS / 16) == 0 {
            let index = i / (ROUNDS / 16);
            if index < 16 {
                let digest = sha1.clone().finalize();
                iv[index] = digest[19];
            }
        }
    }
    let digest = sha1.finalize();
    let mut key = [0u8; 16];
    for i in 0..4 {
        for j in 0..4 {
            key[i * 4 + j] = digest[i * 4 + 3 - j];
        }
    }
    (key, iv)
}

/// HMAC with SHA-256, with the padded key states computed once.
#[derive(Clone)]
pub struct HmacSha256 {
    inner: Sha256,
    outer: Sha256,
}

impl HmacSha256 {
    pub fn new(key: &[u8]) -> HmacSha256 {
        let mut block = [0u8; 64];
        if key.len() > 64 {
            block[..32].copy_from_slice(&Sha256::digest(key));
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        let mut inner = Sha256::new();
        let mut outer = Sha256::new();
        inner.update(block.map(|b| b ^ 0x36));
        outer.update(block.map(|b| b ^ 0x5C));
        HmacSha256 { inner, outer }
    }

    pub fn mac(&self, message: &[u8]) -> [u8; 32] {
        let mut inner = self.inner.clone();
        inner.update(message);
        let mut outer = self.outer.clone();
        outer.update(inner.finalize());
        outer.finalize().into()
    }
}

/// `rar5_pbkdf2`: the key, the hash key and the password check value.
pub fn rar5_pbkdf2(password: &str, salt: &[u8], lg2_count: u32) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let lg2_count = lg2_count.min(CRYPT5_KDF_LG2_COUNT_MAX);
    let hmac = HmacSha256::new(password.as_bytes());
    let count: u64 = 1 << lg2_count;
    let mut salt_data = salt.to_vec();
    salt_data.extend_from_slice(&[0, 0, 0, 1]);
    let mut u = hmac.mac(&salt_data);
    let mut f = u;
    let counts = [count - 1, 16, 16];
    let mut results = Vec::with_capacity(3);
    for count in counts {
        for _ in 0..count {
            u = hmac.mac(&u);
            for k in 0..32 {
                f[k] ^= u[k];
            }
        }
        results.push(f.to_vec());
    }
    let psw = results.pop().unwrap();
    let hash = results.pop().unwrap();
    let key = results.pop().unwrap();
    (key, hash, psw)
}

/// `rar5_psw_check`.
pub fn rar5_psw_check(value: &[u8]) -> Vec<u8> {
    let mut result = vec![0u8; SIZE_PSWCHECK];
    for (i, b) in value.iter().enumerate() {
        result[i % SIZE_PSWCHECK] ^= b;
    }
    result
}

pub struct CryptRar50 {
    key: Vec<u8>,
    iv: Vec<u8>,
    pub hash_key: Vec<u8>,
}

impl CryptRar50 {
    pub fn new(password: &str, salt: &[u8], lg2_count: u32, iv: &[u8], use_psw_check: bool, expected: &[u8]) -> R<CryptRar50> {
        let (key, hash_key, psw_check_value) = rar5_pbkdf2(password, salt, lg2_count);
        if use_psw_check && !expected.is_empty() && rar5_psw_check(&psw_check_value) != expected {
            return Err(RarError::InvalidPassword);
        }
        Ok(CryptRar50 { key, iv: iv.to_vec(), hash_key })
    }
}

/// The parameters of `make_decryptor`.
pub struct CryptParams<'a> {
    pub salt: &'a [u8],
    pub iv: &'a [u8],
    pub lg2_count: u32,
    pub use_psw_check: bool,
    pub psw_check: &'a [u8],
}

/// `make_decryptor(...).decrypt(data)`; `None` for an entry without encryption.
pub fn decrypt(method: CryptMethod, password: &str, params: &CryptParams, data: &[u8]) -> R<Option<Vec<u8>>> {
    Ok(Some(match method {
        CryptMethod::None => return Ok(None),
        CryptMethod::Rar13 => CryptRar13::new(password).decrypt(data),
        CryptMethod::Rar15 => CryptRar15::new(password).decrypt(data),
        CryptMethod::Rar20 => CryptRar20::new(password).decrypt(data),
        CryptMethod::Rar30 => {
            let (key, iv) = rar3_kdf(password, params.salt);
            aes_cbc_decrypt(&key, &iv, &padded(data))?
        }
        CryptMethod::Rar50 => {
            let crypt = CryptRar50::new(
                password,
                params.salt,
                params.lg2_count,
                params.iv,
                params.use_psw_check,
                params.psw_check,
            )?;
            aes_cbc_decrypt(&crypt.key, &crypt.iv, &padded(data))?
        }
    }))
}
