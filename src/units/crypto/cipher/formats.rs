//! Units for message formats that are built on AES: `fernet`, `rncrypt` and `secstr`.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};
use crate::value::Value;

use super::core::{finish_decryption, opt_bytes, pad};
use super::pycrypto::aes_cipher;
use super::util::{
    b16decode, b64decode, b64encode, hex_lower, hmac_sha256, local_time, pbkdf2_sha1, unpad_pkcs7,
};

/// AES in CBC mode as PyCryptodome applies it: the IV has to be a block and the data aligned.
pub fn aes_cbc(key: &[u8], iv: &[u8], data: &[u8], encrypt: bool) -> Result<Vec<u8>> {
    let algo = aes_cipher(key)?;
    if iv.len() != 16 {
        return Err(Error::Value(format!("Incorrect IV length (it must be 16 bytes long), got {}", iv.len())));
    }
    if data.len() % 16 != 0 {
        return Err(Error::Value("Data must be padded to 16 byte boundary in CBC mode".into()));
    }
    let mut out = data.to_vec();
    let mut state = iv.to_vec();
    for block in out.chunks_mut(16) {
        if encrypt {
            for (b, s) in block.iter_mut().zip(&state) {
                *b ^= *s;
            }
            algo.encrypt_block(block);
            state.copy_from_slice(block);
        } else {
            let saved = block.to_vec();
            algo.decrypt_block(block);
            for (b, s) in block.iter_mut().zip(&state) {
                *b ^= *s;
            }
            state = saved;
        }
    }
    Ok(out)
}

/// Decrypts Fernet messages.
#[derive(Default)]
pub struct Fernet;

/// What `data | b64(urlsafe=True) | bytearray` gives, or the data itself when that fails.
fn fernet_b64(data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    if data.len() == 1 {
        return data.to_vec();
    }
    let mut padded = data.to_vec();
    padded.extend_from_slice(b"===");
    b64decode(&padded, true, false).unwrap_or_else(|_| data.to_vec())
}

impl Unit for Fernet {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let fk = fernet_b64(args.bytes("key")?);
        if fk.len() != 32 {
            return Err(Error::Value(format!("The given Fernet key has length {}, expected 32 bytes.", fk.len())));
        }
        let (signing_key, encryption_key) = fk.split_at(16);
        let decoded = fernet_b64(&data.data);
        if decoded.len() < 1 + 8 + 16 + 32 {
            return Err(Error::Value("The data is too short to be a Fernet message.".into()));
        }
        let timestamp = u64::from_be_bytes(decoded[1..9].try_into().unwrap());
        let time = i64::try_from(timestamp)
            .ok()
            .and_then(local_time)
            .filter(|t| t.0 <= 9999)
            .ok_or_else(|| Error::Overflow("timestamp out of range for platform time_t".into()))?;
        let iv = &decoded[9..25];
        let ciphertext = &decoded[25..decoded.len() - 32];
        if ciphertext.len() % 16 != 0 {
            return Err(Error::Value("The encoded ciphertext is not 16-byte block aligned.".into()));
        }
        // A wrong signature is only reported as a warning by the reference.
        let _signature = hmac_sha256(signing_key, &decoded[..decoded.len() - 32]);
        // The reference runs the unit `aes` in a pipeline, where an error leaves no output.
        let plaintext = aes_cbc(encryption_key, iv, ciphertext, false)
            .and_then(|plain| finish_decryption(plain, 16, Some("pkcs7".into())))
            .unwrap_or_default();
        let stamp = format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", time.0, time.1, time.2, time.3, time.4, time.5);
        out.emit_labelled(plaintext, [("timestamp", Value::Str(stamp))]);
        Ok(())
    }
}

/// Encryption and decryption using the RNCryptor specification.
#[derive(Default)]
pub struct RnCrypt;

fn span(data: &[u8], start: usize, end: usize) -> &[u8] {
    let end = end.min(data.len());
    if start >= end {
        &[]
    } else {
        &data[start..end]
    }
}

impl Unit for RnCrypt {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let password = args.bytes("password")?;
        let data = &data.data;
        let n = data.len();
        let tail = n.saturating_sub(32);
        let encryption_salt = span(data, 2, 10);
        let hmac_salt = span(data, 10, 18);
        let iv = span(data, 18, 34);
        let cipher_text = span(data, 34, tail);
        let signature = &data[tail..];
        let encryption_key = pbkdf2_sha1(password, encryption_salt, 10000, 32);
        let hmac_key = pbkdf2_sha1(password, hmac_salt, 10000, 32);
        if hmac_sha256(&hmac_key, &data[..tail]) != signature {
            return Err(Error::Value("Failed to verify signature.".into()));
        }
        let plain = aes_cbc(&encryption_key, iv, cipher_text, false)?;
        out.emit(unpad_pkcs7(&plain, 16)?.to_vec());
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let password = args.bytes("password")?;
        let mut plain = data.data.clone();
        pad(&mut plain, 16, "pkcs7")?;
        let encryption_salt = crate::random::secure_bytes(8);
        let encryption_key = pbkdf2_sha1(password, &encryption_salt, 10000, 32);
        let hmac_salt = crate::random::secure_bytes(8);
        let hmac_key = pbkdf2_sha1(password, &hmac_salt, 10000, 32);
        let iv = crate::random::secure_bytes(16);
        let cipher_text = aes_cbc(&encryption_key, &iv, &plain, true)?;
        let mut message = vec![0x03, 0x01];
        message.extend_from_slice(&encryption_salt);
        message.extend_from_slice(&hmac_salt);
        message.extend_from_slice(&iv);
        message.extend_from_slice(&cipher_text);
        let signature = hmac_sha256(&hmac_key, &message);
        message.extend_from_slice(&signature);
        out.emit(message);
        Ok(())
    }
}

/// The AES-based encryption scheme of the PowerShell commands `ConvertFrom-SecureString` and
/// `ConvertTo-SecureString`.
#[derive(Default)]
pub struct SecStr;

/// The hexadecimal digits that `ConvertFrom-SecureString` writes first, read as the Base64 that
/// they also are.
fn secstr_header() -> Vec<u8> {
    b64decode(b"76492d1116743f0423413b16050a5345", false, false).unwrap_or_default()
}

fn utf16_units(data: &[u8]) -> Result<Vec<u16>> {
    if data.len() % 2 != 0 {
        return Err(Error::Value("'utf-16-le' codec can't decode the last byte: truncated data".into()));
    }
    Ok(data.chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect())
}

/// Decodes UTF-16LE text that has to consist of ASCII characters.
fn utf16_ascii(data: &[u8]) -> Result<Vec<u8>> {
    utf16_units(data)?
        .into_iter()
        .map(|u| {
            if u < 0x80 {
                Ok(u as u8)
            } else {
                Err(Error::Value("string argument should contain only ASCII characters".into()))
            }
        })
        .collect()
}

/// `data.decode('utf-16LE', 'surrogatepass').encode('utf8', 'surrogateescape')`, or nothing if
/// one of the two conversions fails.
fn secstr_text(data: &[u8]) -> Option<Vec<u8>> {
    let units = utf16_units(data).ok()?;
    let mut out = Vec::with_capacity(data.len());
    for item in char::decode_utf16(units) {
        match item {
            Ok(c) => {
                let mut buffer = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buffer).as_bytes());
            }
            Err(error) => {
                let unit = error.unpaired_surrogate();
                if (0xDC80..=0xDCFF).contains(&unit) {
                    out.push((unit - 0xDC00) as u8);
                } else {
                    return None;
                }
            }
        }
    }
    Some(out)
}

/// `data.decode('utf8', 'surrogateescape').encode('utf-16LE', 'surrogatepass')`
fn secstr_units(data: &[u8]) -> Vec<u8> {
    let mut units: Vec<u16> = Vec::with_capacity(data.len());
    let mut rest = data;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(text) => {
                units.extend(text.encode_utf16());
                break;
            }
            Err(error) => {
                let valid = error.valid_up_to();
                units.extend(std::str::from_utf8(&rest[..valid]).unwrap_or("").encode_utf16());
                let end = valid + error.error_len().unwrap_or(rest.len() - valid);
                units.extend(rest[valid..end].iter().map(|b| 0xDC00 + *b as u16));
                rest = &rest[end..];
            }
        }
    }
    units.into_iter().flat_map(|u| u.to_le_bytes()).collect()
}

impl SecStr {
    fn key<'a>(&self, args: &'a Args) -> Result<&'a [u8]> {
        let key = args.bytes("key")?;
        if !matches!(key.len(), 0x10 | 0x18 | 0x20) {
            return Err(Error::Value("The encryption key has to be 16 bytes long.".into()));
        }
        Ok(key)
    }
}

impl Unit for SecStr {
    fn handles(&self, data: &[u8]) -> Option<bool> {
        let raw = b64decode(&data[..data.len().min(64)], false, false).ok()?;
        if raw.starts_with(&secstr_header()) {
            Some(true)
        } else {
            None
        }
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let decoded = b64decode(&data.data, false, false)?;
        let mut fields: Vec<&[u8]> = Vec::new();
        let mut start = 0;
        let mut k = 0;
        while k + 1 < decoded.len() {
            if decoded[k] == b'|' && decoded[k + 1] == 0 {
                fields.push(&decoded[start..k]);
                k += 2;
                start = k;
            } else {
                k += 1;
            }
        }
        fields.push(&decoded[start..]);
        let [_head, iv, ciphertext] = fields[..] else {
            return Err(Error::Value(format!("expected 3 fields, got {}", fields.len())));
        };
        let ivec = b64decode(&utf16_ascii(iv)?, false, false)?;
        let mut data = b16decode(&utf16_ascii(ciphertext)?)?;
        if data.len() % 0x10 != 0 {
            data.resize(data.len() + 0x10 - data.len() % 0x10, 0);
        }
        let mut data = aes_cbc(self.key(args)?, &ivec, &data, false)?;
        if let Ok(plain) = unpad_pkcs7(&data, 0x10) {
            data = plain.to_vec();
        }
        match secstr_text(&data) {
            Some(text) => out.emit(text),
            None => out.emit(data),
        }
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let given = opt_bytes(args, "iv");
        if !given.is_empty() && given.len() != 0x10 {
            return Err(Error::Value("The IV has to be 16 bytes long.".into()));
        }
        let ivec = if given.is_empty() { crate::random::secure_bytes(0x10) } else { given.to_vec() };
        let key = self.key(args)?;
        let mut plain = secstr_units(&data.data);
        pad(&mut plain, 0x10, "pkcs7")?;
        let encrypted = aes_cbc(key, &ivec, &plain, true)?;
        let mut text = String::from("2|");
        text.push_str(&String::from_utf8_lossy(&b64encode(&ivec)));
        text.push('|');
        text.push_str(&hex_lower(&encrypted));
        let mut message = secstr_header();
        message.extend(text.encode_utf16().flat_map(|u| u.to_le_bytes()));
        out.emit(b64encode(&message));
        Ok(())
    }
}
