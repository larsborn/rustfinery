//! Structures for unpacking ZIP archives: a port of `refinery.lib.zip`.
//!
//! The parser starts at the end of central directory record, which it searches from the back,
//! reads the central directory and then the local record of each entry. It keeps track of the
//! parts of the input that it has seen (`coverage`), looks for further archives in front of the
//! last one, and parses records that no directory entry refers to. All of this is ported as it
//! is, including the order of the steps and which failures are fatal: both decide what the unit
//! `xtzip` extracts from a damaged or unusual archive.

pub mod crypto;
pub mod deflate64;
pub mod intervals;
pub mod legacy;
pub mod lzma1;
pub mod ppmd8;

use std::borrow::Cow;
use std::collections::HashMap;
use std::rc::Rc;

use indexmap::IndexMap;

use crate::extract::date::DateTime;
use crate::structures::{decode_latin1, decode_utf8, ReadError, StructReader};

use super::codecs;
use intervals::IntIntervalUnion;

pub const SIG_RECORD: &[u8] = b"PK\x03\x04";
pub const SIG_DIR_ENTRY: &[u8] = b"PK\x01\x02";
pub const SIG_EOCD: &[u8] = b"PK\x05\x06";
pub const SIG_EOCD64: &[u8] = b"PK\x06\x06";
pub const SIG_DESCRIPTOR: &[u8] = b"PK\x07\x08";
const SIG_LOCATOR64: &[u8] = b"PK\x06\x07";
const SIG_EXTRA_DATA: &[u8] = b"PK\x06\x08";
const SIG_DIGITAL: &[u8] = b"PK\x05\x05";

const FLAG_ENCRYPTED: u16 = 0x0001;
const FLAG_OPTION1: u16 = 0x0002;
const FLAG_OPTION2: u16 = 0x0004;
const FLAG_DESCRIPTOR: u16 = 0x0008;
const FLAG_STRONG: u16 = 0x0040;
const FLAG_UTF8: u16 = 0x0800;

const METHOD_STORE: u16 = 0;
const METHOD_AEX: u16 = 0x63;

/// The failures of the parser, by the class of the Python exception: what happens to a failure
/// depends on its class.
#[derive(Debug, Clone)]
pub enum ZipError {
    /// `EOFError`.
    Eof(String),
    /// `ValueError`, including `DataIntegrityError` and `UnicodeDecodeError`.
    Value(String),
    PasswordRequired,
    /// A `ValueError`.
    InvalidPassword,
    /// A `ValueError`; contains the data that was unpacked.
    InvalidChecksum { message: String, data: Vec<u8> },
    /// `UnsupportedCompressionMethod`, a `NotImplementedError`; contains the name of the method
    /// and the data, which is decrypted but still compressed.
    Unsupported { method: String, data: Vec<u8> },
    /// `NotImplementedError` of the reference, or a part that is not ported.
    NotImplemented(String),
    /// Any other exception.
    Other(String),
}

impl ZipError {
    /// Whether `except (ValueError, EOFError)` catches the failure.
    fn is_value_or_eof(&self) -> bool {
        matches!(
            self,
            ZipError::Eof(_) | ZipError::Value(_) | ZipError::InvalidPassword | ZipError::InvalidChecksum { .. }
        )
    }
}

impl std::fmt::Display for ZipError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ZipError::Eof(m) | ZipError::Value(m) | ZipError::NotImplemented(m) | ZipError::Other(m) => f.write_str(m),
            ZipError::PasswordRequired => f.write_str("a password is required"),
            ZipError::InvalidPassword => f.write_str("invalid password"),
            ZipError::InvalidChecksum { message, .. } => f.write_str(message),
            ZipError::Unsupported { method, .. } => write!(f, "Compression method {} is not implemented.", method),
        }
    }
}

impl From<ReadError> for ZipError {
    fn from(error: ReadError) -> ZipError {
        let message = error.to_string();
        match error {
            ReadError::Eof { .. } | ReadError::Limit { .. } => ZipError::Eof(message),
            ReadError::Value(_) | ReadError::Decode(_) => ZipError::Value(message),
            ReadError::Overflow(_) | ReadError::Unaligned => ZipError::Other(message),
        }
    }
}

impl From<ZipError> for crate::error::Error {
    fn from(error: ZipError) -> crate::error::Error {
        match error {
            ZipError::NotImplemented(message) => crate::error::Error::NotImplemented(message),
            other => crate::error::Error::Value(other.to_string()),
        }
    }
}

type Result<T> = std::result::Result<T, ZipError>;

fn value<T>(message: impl Into<String>) -> Result<T> {
    Err(ZipError::Value(message.into()))
}

/// `reader.read_exactly(size)` for any Python integer: a negative size reads everything that
/// is left.
fn read_exactly<'a>(reader: &mut StructReader<'a>, size: i128) -> Result<&'a [u8]> {
    if size < 0 {
        return Ok(reader.read_rest());
    }
    match usize::try_from(size) {
        Ok(size) => Ok(reader.read_exactly(size)?),
        Err(_) => {
            let rest = reader.read_rest();
            Err(ZipError::Eof(format!(
                "Unexpected end of buffer; attempted to read {} bytes, but got only {}.",
                size,
                rest.len()
            )))
        }
    }
}

/// `reader.seekset(offset)` for any Python integer.
fn seekset(reader: &mut StructReader, offset: i128) {
    reader.seekset(offset.clamp(i64::MIN as i128, i64::MAX as i128) as i64);
}

fn method_name(method: u16) -> Option<&'static str> {
    Some(match method {
        0x00 => "STORE",
        0x01 => "SHRINK",
        0x02 => "REDUCED1",
        0x03 => "REDUCED2",
        0x04 => "REDUCED3",
        0x05 => "REDUCED4",
        0x06 => "IMPLODE",
        0x07 => "TOKENIZE",
        0x08 => "DEFLATE",
        0x09 => "DEFLATE64",
        0x0A => "PKWARE_IMPLODE",
        0x0B => "RESERVED11",
        0x0C => "BZIP2",
        0x0D => "RESERVED13",
        0x0E => "LZMA",
        0x0F => "RESERVED15",
        0x10 => "IBM_CMPSC",
        0x11 => "RESERVED17",
        0x12 => "IBM_TERSE",
        0x13 => "IBM_LZ77",
        0x14 => "ZSTD_DEPRECATED",
        0x5D => "ZSTD",
        0x5E => "MP3",
        0x5F => "XZ",
        0x60 => "JPEG",
        0x61 => "WAVPACK",
        0x62 => "PPMD",
        0x63 => "AExENCRYPTION",
        _ => return None,
    })
}

/// The method if `ZipCompressionMethod` has a member for it.
fn known_method(value: u16) -> Option<u16> {
    method_name(value).map(|_| value)
}

// ---------------------------------------------------------------------------------------------
// extra fields
// ---------------------------------------------------------------------------------------------

struct ExtraField<'a> {
    header_id: u16,
    data: &'a [u8],
}

/// `ZipExtraField.ParseBuffer`.
fn parse_extras(data: &[u8]) -> Vec<ExtraField<'_>> {
    let mut reader = StructReader::new(data);
    let mut extras = Vec::new();
    while !reader.eof() {
        let field = (|| -> std::result::Result<ExtraField, ReadError> {
            let header_id = reader.u16()?;
            let size = reader.u16()?;
            Ok(ExtraField { header_id, data: reader.read_exactly(size as usize)? })
        })();
        match field {
            Ok(field) => extras.push(field),
            Err(_) => break,
        }
    }
    extras
}

/// `ZipExtAES`.
#[derive(Clone, Debug)]
pub struct ExtAes {
    pub version: u16,
    pub strength: u8,
    pub method_value: u16,
    pub method: Option<u16>,
}

impl ExtAes {
    fn parse(data: &[u8]) -> Result<ExtAes> {
        let mut reader = StructReader::new(data);
        let version = reader.u16()?;
        let _vendor = reader.u16()?;
        let strength = reader.u8()?;
        if !(1..=3).contains(&strength) {
            return value(format!("Invalid AES strength {}.", strength));
        }
        let method_value = reader.u16()?;
        Ok(ExtAes { version, strength, method_value, method: known_method(method_value) })
    }
}

/// The values of a `ZipExtInfo64` and how many bytes it read.
struct ExtInfo64 {
    usize_: u64,
    csize: u64,
    header_offset: u64,
    disk_nr_start: u32,
    consumed: usize,
}

impl ExtInfo64 {
    fn parse(data: &[u8], usize_: u64, csize: u64, header_offset: u64, disk_nr_start: u32) -> Result<ExtInfo64> {
        let mut reader = StructReader::new(data);
        let mut info = ExtInfo64 { usize_, csize, header_offset, disk_nr_start, consumed: 0 };
        if usize_ == 0xFFFF_FFFF {
            info.usize_ = reader.u64()?;
        }
        if csize == 0xFFFF_FFFF {
            info.csize = reader.u64()?;
        }
        if header_offset == 0xFFFF_FFFF {
            info.header_offset = reader.u64()?;
        }
        if disk_nr_start == 0xFFFF {
            info.disk_nr_start = reader.u32()?;
        }
        info.consumed = reader.tell();
        Ok(info)
    }
}

/// `ZipExtUnicodePath`: the checksum of the name that it replaces, and the name.
fn parse_unicode_path(data: &[u8]) -> Result<(u32, String)> {
    let mut reader = StructReader::new(data);
    let _version = reader.u8()?;
    let crc = reader.u32()?;
    Ok((crc, decode_utf8(reader.read_rest())?))
}

/// `ZipExtUnixIDs`; only whether it can be parsed matters.
fn parse_unix_ids(data: &[u8]) -> Result<()> {
    let mut reader = StructReader::new(data);
    let _version = reader.u8()?;
    for _ in 0..2 {
        let size = reader.u8()?;
        reader.read_exactly(size as usize)?;
    }
    Ok(())
}

/// `ZipExtTimestamp`; only whether it can be parsed matters.
fn parse_timestamp(data: &[u8]) -> Result<()> {
    StructReader::new(data).u8()?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// encryption
// ---------------------------------------------------------------------------------------------

/// `password.encode('latin1')`.
fn latin1(password: &str) -> Result<Vec<u8>> {
    password
        .chars()
        .map(|c| u8::try_from(c as u32))
        .collect::<std::result::Result<Vec<u8>, _>>()
        .map_err(|_| ZipError::Value("'latin-1' codec can't encode characters: ordinal not in range(256)".into()))
}

/// `ZipEncryptionHeader`: the header of the strong encryption format.
#[derive(Clone, Debug)]
pub struct StrongHeader {
    iv: Vec<u8>,
    algorithm: u16,
    erd: Vec<u8>,
    validation: Vec<u8>,
    size: usize,
    /// Whether the passwords that were tried are valid: `_derivations`.
    derivations: std::cell::RefCell<HashMap<String, bool>>,
}

impl StrongHeader {
    fn parse(reader: &mut StructReader) -> Result<StrongHeader> {
        let start = reader.tell();
        let iv_size = reader.u16()?;
        let iv = reader.read_exactly(iv_size as usize)?.to_vec();
        let _header_size = reader.u32()?;
        let format = reader.u16()?;
        if format != 3 {
            return value(format!("Invalid format {:#x} in ZipEncryptionHeader.", format));
        }
        let algorithm = reader.u16()?;
        if !matches!(
            algorithm,
            0x6601 | 0x6602 | 0x6603 | 0x6609 | 0x660E | 0x660F | 0x6610 | 0x6702 | 0x6720 | 0x6721 | 0x6801 | 0xFFFF
        ) {
            return value(format!("{} is not a valid ZipEncryptionAlgorithm", algorithm));
        }
        let _bitlen = reader.u16()?;
        let _flags = reader.u16()?;
        let erd_size = reader.u16()?;
        let erd = reader.read_exactly(erd_size as usize)?.to_vec();
        let reserved1 = reader.u32()?;
        if reserved1 != 0 {
            let size = reader.u16()?;
            reader.read_exactly(size as usize)?;
        }
        let vn = reader.u16()?;
        if vn <= 4 {
            return value(format!("Invalid size {} for validation data in ZipEncryptionHeader.", vn));
        }
        let validation = reader.read_exactly(vn as usize - 4)?.to_vec();
        let _crc32 = reader.u32()?;
        Ok(StrongHeader {
            iv,
            algorithm,
            erd,
            validation,
            size: reader.tell().saturating_sub(start),
            derivations: Default::default(),
        })
    }

    fn cipher(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        if self.algorithm == 0x6801 {
            return Ok(crypto::rc4(key, data));
        }
        let size = if matches!(self.algorithm, 0x660E | 0x660F | 0x6610) { 16 } else { 8 };
        let Some(iv) = self.iv.get(..size) else {
            return value(format!("Incorrect IV length (it must be {} bytes long)", size));
        };
        let padded = |data: &[u8]| -> Result<()> {
            if data.len() % size != 0 {
                return value(format!("Data must be padded to {} byte boundary in CBC mode", size));
            }
            Ok(())
        };
        if size == 16 {
            let aes = crypto::Aes::new(key).ok_or_else(|| ZipError::Value("Incorrect AES key length".into()))?;
            padded(data)?;
            let mut block = [0u8; 16];
            block.copy_from_slice(iv);
            Ok(aes.cbc_decrypt(&block, data))
        } else {
            let cipher = crypto::Block8::new(self.algorithm, key).map_err(|message| ZipError::Value(message.into()))?;
            padded(data)?;
            let mut block = [0u8; 8];
            block.copy_from_slice(iv);
            Ok(cipher.cbc_decrypt(&block, data))
        }
    }

    /// `derive_key`: the key for the data and the key for its authentication code.
    fn derive_key(&self, password: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let key_size = match self.algorithm {
            0x660E | 0x6609 | 0x6702 | 0x6801 | 0x6720 => 16,
            0x660F | 0x6603 => 24,
            0x6610 => 32,
            0x6601 => 8,
            0x6602 => {
                return Err(ZipError::Other(
                    "This ZIP uses a buggy and unsupported RC2 implementation, indicated by the legacy identifier 0x6602."
                        .into(),
                ))
            }
            0x6721 => return Err(ZipError::Other("This ZIP uses the unsupported Twofish encryption mode.".into())),
            other => return value(format!("Unsupported encryption algorithm {:#x}.", other)),
        };
        match self.derivations.borrow().get(password) {
            Some(false) => return Err(ZipError::InvalidPassword),
            // The reference keeps the result of a derivation, and when it uses a kept one for
            // RC4, it fails for a name that is not defined, see PYTHON_BUGS.md.
            Some(true) if self.algorithm == 0x6801 => {
                return Err(ZipError::Other("cannot access free variable 'ARC4'".into()));
            }
            _ => {}
        }
        let password_hash = crypto::sha1(password.as_bytes());
        let master = crypto::pbkdf2_sha1(&password_hash, &password_hash, key_size * 2 + 2, 1000);
        let rd = self.cipher(&master[..key_size], &self.erd)?;
        let mut seed = self.iv.clone();
        seed.extend_from_slice(&rd);
        let iv = crypto::sha1(&seed);
        let material = crypto::pbkdf2_sha1(&iv, &iv, key_size * 2 + 2, 1000);
        let verify = &material[key_size * 2..];
        let valid = verify == &self.validation[..self.validation.len().min(2)];
        self.derivations.borrow_mut().insert(password.to_string(), valid);
        if !valid {
            return Err(ZipError::InvalidPassword);
        }
        Ok((material[..key_size].to_vec(), material[key_size..key_size * 2].to_vec()))
    }

    fn checkpwd(&self, password: Option<&str>) -> Result<bool> {
        let Some(password) = password else { return Ok(false) };
        match self.derive_key(password) {
            Ok(_) => Ok(true),
            Err(ZipError::InvalidPassword) => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn decrypt(&self, password: &str, data: &[u8]) -> Result<Vec<u8>> {
        let (key, auth) = self.derive_key(password)?;
        if self.validation.len() > 2 {
            let computed = crypto::hmac_sha1(&auth, data);
            let expected = &self.validation[2..self.validation.len().min(12)];
            if &computed[..expected.len()] != expected {
                return value("DataIntegrityError");
            }
        }
        self.cipher(&key, data)
    }
}

/// `AExCrypto`: the WinZip AES format.
#[derive(Clone, Debug)]
pub struct AexCrypto<'a> {
    version: u16,
    pub salt: &'a [u8],
    pub pvv: &'a [u8],
    nonce: Option<&'a [u8]>,
    pub auth_size: usize,
    keylen: usize,
    size: usize,
    /// The AES strength level (1, 2 or 3) of the WinZip AES extra field.
    pub strength: u8,
}

impl<'a> AexCrypto<'a> {
    fn parse(reader: &mut StructReader<'a>, ae: &ExtAes) -> AexCrypto<'a> {
        let start = reader.tell();
        let salt = reader.read(Some((ae.strength as usize + 1) << 2));
        let pvv = reader.read(Some(2));
        let (nonce, auth_size) = if ae.version == 3 { (Some(reader.read(Some(12))), 16) } else { (None, 10) };
        AexCrypto {
            version: ae.version,
            salt,
            pvv,
            nonce,
            auth_size,
            keylen: (ae.strength as usize + 1) << 3,
            size: reader.tell().saturating_sub(start),
            strength: ae.strength,
        }
    }

    /// The key for the data, the key for its authentication code and the verification value.
    fn derive(&self, password: &str) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        let ks = self.keylen;
        let wide = self.version < 3;
        let derived = crypto::pbkdf2_sha1(&latin1(password)?, self.salt, ks + 2 + if wide { ks } else { 0 }, 1000);
        let key = derived[..ks].to_vec();
        let mac = if wide { derived[ks..2 * ks].to_vec() } else { Vec::new() };
        let pvv = derived[if wide { 2 * ks } else { ks }..].to_vec();
        Ok((key, mac, pvv))
    }

    fn checkpwd(&self, password: Option<&str>) -> Result<bool> {
        let Some(password) = password else { return Ok(false) };
        Ok(self.derive(password)?.2 == self.pvv)
    }

    fn decrypt(&self, password: &str, data: &[u8]) -> Result<Vec<u8>> {
        let (key, mac, pvv) = self.derive(password)?;
        if pvv != self.pvv {
            return Err(ZipError::InvalidPassword);
        }
        let split = data.len().saturating_sub(self.auth_size);
        let (ciphertext, auth) = data.split_at(split);
        let aes = crypto::Aes::new(&key).ok_or_else(|| ZipError::Value("Incorrect AES key length".into()))?;
        if self.version < 3 {
            if &crypto::hmac_sha1(&mac, ciphertext)[..10] != auth {
                return value("DataIntegrityError");
            }
            return Ok(aes.ctr_little_endian(ciphertext));
        }
        // Without a nonce in the archive, the reference decrypts with a random one.
        let nonce: Option<[u8; 12]> = self.nonce.and_then(|nonce| nonce.try_into().ok());
        let Some(nonce) = nonce else { return value("DataIntegrityError") };
        let (plain, tag) = aes.gcm_decrypt(&nonce, ciphertext);
        if tag != auth {
            return value("DataIntegrityError");
        }
        Ok(plain)
    }
}

/// How the data of a record is encrypted.
#[derive(Clone, Debug)]
pub enum Encryption<'a> {
    /// `NoCrypto`.
    None,
    /// `ZipCrypto`: the header of up to twelve bytes, the checksum and the time of the record.
    Classic { header: &'a [u8], crc: u32, mtime: u16 },
    Aex(AexCrypto<'a>),
    Strong(StrongHeader),
}

impl Encryption<'_> {
    /// `len(encryption)`: the size of the header in front of the data.
    fn size(&self) -> usize {
        match self {
            Encryption::None => 0,
            Encryption::Classic { header, .. } => header.len(),
            Encryption::Aex(aex) => aex.size,
            Encryption::Strong(header) => header.size,
        }
    }

    fn classic_check(header: &[u8], crc: u32, mtime: u16, password: &str) -> Result<Option<crypto::ZipCryptoState>> {
        let mut state = crypto::ZipCryptoState::new();
        let head = state.decrypt(&latin1(password)?, header);
        let Some(check) = head.get(11) else {
            return Err(ZipError::Other("index out of range".into()));
        };
        let ok = *check == (crc >> 24) as u8 || *check == (mtime >> 8) as u8;
        Ok(ok.then_some(state))
    }

    pub fn checkpwd(&self, password: Option<&str>) -> Result<bool> {
        match self {
            Encryption::None => Ok(password.is_none_or(str::is_empty)),
            Encryption::Classic { header, crc, mtime } => match password {
                None => Ok(false),
                Some(password) => Ok(Self::classic_check(header, *crc, *mtime, password)?.is_some()),
            },
            Encryption::Aex(aex) => aex.checkpwd(password),
            Encryption::Strong(header) => header.checkpwd(password),
        }
    }

    fn decrypt(&self, password: &str, data: &[u8]) -> Result<Vec<u8>> {
        match self {
            Encryption::None => Ok(data.to_vec()),
            Encryption::Classic { header, crc, mtime } => {
                match Self::classic_check(header, *crc, *mtime, password)? {
                    Some(mut state) => Ok(state.decrypt(b"", data)),
                    None => Err(ZipError::InvalidPassword),
                }
            }
            Encryption::Aex(aex) => aex.decrypt(password, data),
            Encryption::Strong(header) => header.decrypt(password, data),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// central directory
// ---------------------------------------------------------------------------------------------

/// `ZipDirEntry`: an entry of the central directory.
#[derive(Clone, Debug)]
pub struct DirEntry {
    pub flags: u16,
    pub method_value: u16,
    /// The DOS time of the entry, if it is a valid date.
    pub date: Option<DateTime>,
    pub crc32: u32,
    pub csize: u64,
    pub usize_: u64,
    pub disk_nr_start: u32,
    pub header_offset: u64,
    pub name: String,
    pub ae: Option<ExtAes>,
    /// The size of the entry in the directory.
    pub size: usize,
}

fn decode_name(name: &[u8], flags: u16) -> Result<String> {
    if flags & FLAG_UTF8 != 0 {
        Ok(decode_utf8(name)?)
    } else {
        Ok(decode_latin1(name))
    }
}

fn is_dir_name(name: &str) -> bool {
    name.ends_with('/') || name.ends_with('\\')
}

impl DirEntry {
    pub fn is_dir(&self) -> bool {
        is_dir_name(&self.name)
    }

    fn parse(reader: &mut StructReader) -> Result<DirEntry> {
        let start = reader.tell();
        if reader.read(Some(4)) != SIG_DIR_ENTRY {
            return value("invalid signature of a central directory entry");
        }
        let _version_made_by = reader.u16()?;
        let _version_to_extract = reader.u16()?;
        let flags = reader.u16()?;
        let method_value = reader.u16()?;
        let date = reader.peek_u32().ok().and_then(DateTime::from_dos);
        let _mtime = reader.u16()?;
        let _mdate = reader.u16()?;
        let crc32 = reader.u32()?;
        let mut csize = reader.u32()? as u64;
        let mut usize_ = reader.u32()? as u64;
        let nl = reader.u16()?;
        let xl = reader.u16()?;
        let cl = reader.u16()?;
        let mut disk_nr_start = reader.u16()? as u32;
        let _internal_attributes = reader.u16()?;
        let _external_attributes = reader.u32()?;
        let mut header_offset = reader.u32()? as u64;
        let name_bytes = reader.read_exactly(nl as usize)?;
        let extras = reader.read_exactly(xl as usize)?;
        let _comment = reader.read_exactly(cl as usize)?;
        let mut name = decode_name(name_bytes, flags)?;
        let mut ae = None;
        for x in parse_extras(extras) {
            match x.header_id {
                0x0001 => {
                    let z64 = ExtInfo64::parse(x.data, usize_, csize, header_offset, disk_nr_start)?;
                    // A structure that read nothing is false in Python and is ignored.
                    if z64.consumed > 0 {
                        usize_ = z64.usize_;
                        csize = z64.csize;
                        header_offset = z64.header_offset;
                        disk_nr_start = z64.disk_nr_start;
                    }
                }
                0x9901 => ae = Some(ExtAes::parse(x.data)?),
                0x7075 => {
                    let (crc, unicode) = parse_unicode_path(x.data)?;
                    if crc == codecs::crc32(name_bytes) {
                        name = unicode;
                    }
                }
                0x7875 => parse_unix_ids(x.data)?,
                0x5455 => parse_timestamp(x.data)?,
                _ => {}
            }
        }
        Ok(DirEntry {
            flags,
            method_value,
            date,
            crc32,
            csize,
            usize_,
            disk_nr_start,
            header_offset,
            name,
            ae,
            size: reader.tell().saturating_sub(start),
        })
    }
}

// ---------------------------------------------------------------------------------------------
// local records
// ---------------------------------------------------------------------------------------------

/// `ZipDataDescriptor`.
struct DataDescriptor {
    crc32: u32,
    csize: u64,
    usize_: u64,
    is64bit: bool,
}

impl DataDescriptor {
    fn parse(reader: &mut StructReader, mut is64bit: bool, expected_size: Option<u64>) -> Result<DataDescriptor> {
        if reader.read(Some(4)) != SIG_DESCRIPTOR {
            return value("invalid signature of a data descriptor");
        }
        let crc32 = reader.u32()?;
        if let Some(expected) = expected_size {
            let wide = reader.peek_u64()?;
            let narrow = reader.peek_u32()? as u64;
            if expected == narrow {
                if expected != wide {
                    is64bit = false;
                }
            } else if expected == wide {
                is64bit = true;
            }
        }
        let (csize, mut usize_) = if is64bit {
            (reader.u64()?, reader.u64()?)
        } else {
            (reader.u32()? as u64, reader.u32()? as u64)
        };
        if !is64bit && usize_ == 0 && csize > 0x100 {
            // This is likely a 64-bit descriptor despite what we thought.
            usize_ = reader.u64()?;
            is64bit = true;
        }
        Ok(DataDescriptor { crc32, csize, usize_, is64bit })
    }
}

/// `ZipFileRecord`: a local file record.
#[derive(Clone, Debug)]
pub struct Record<'a> {
    pub offset: usize,
    /// The version needed to extract, from the local file header.
    pub version: u16,
    /// The raw DOS modification time word of the local file header.
    pub mtime: u16,
    /// The raw file name bytes of the local file header.
    pub name_bytes: &'a [u8],
    /// The raw extra field bytes of the local file header.
    pub xtra_data: &'a [u8],
    pub flags: u16,
    pub method_value: u16,
    /// The method if it is a known one; the method of the AES extension if there is one.
    pub method: Option<u16>,
    pub crc32: u32,
    pub csize: u64,
    pub usize_: u64,
    pub name: String,
    pub ae: Option<ExtAes>,
    pub encryption: Encryption<'a>,
    /// The data behind the encryption header; `None` if it was not read.
    pub data: Option<&'a [u8]>,
    pub crc32_ignored: bool,
    pub is64bit: bool,
    /// The size of the record with its data and descriptor: `len(record)`.
    pub size: usize,
    /// The name and the checksum of the directory entry that the record was read for.
    dir: Option<(String, u32)>,
}

impl<'a> Record<'a> {
    pub fn get_name(&self) -> &str {
        match &self.dir {
            Some((name, _)) if !name.is_empty() => name,
            _ => &self.name,
        }
    }

    pub fn is_dir(&self) -> bool {
        is_dir_name(self.get_name())
    }

    pub fn is_password_ok(&self, password: Option<&str>) -> Result<bool> {
        self.encryption.checkpwd(password)
    }

    /// Whether the checksum of the data is the one of the local header or of the directory;
    /// also true when neither is set.
    fn crc_matches(&self, data: &[u8]) -> bool {
        let dir = self.dir.as_ref().map_or(0, |dir| dir.1);
        if self.crc32 == 0 && dir == 0 {
            return true;
        }
        let computed = codecs::crc32(data);
        computed == self.crc32 || computed == dir
    }

    fn parse(
        reader: &mut StructReader<'a>,
        mut is64bit: bool,
        ddirs: &[usize],
        read_data: bool,
        dir: Option<&DirEntry>,
    ) -> Result<Record<'a>> {
        let offset = reader.tell();
        if reader.read(Some(4)) != SIG_RECORD {
            return value("invalid signature of a local file record");
        }
        let version = reader.u16()?;
        let flags = reader.u16()?;
        let method_value = reader.u16()?;
        let mtime = reader.u16()?;
        let _mdate = reader.u16()?;
        let descriptor = reader.peek(Some(12));
        let crc32 = reader.u32()?;
        let csize = reader.u32()? as u64;
        let usize_ = reader.u32()? as u64;
        let nl = reader.u16()?;
        let xl = reader.u16()?;
        let name_bytes = reader.read_exactly(nl as usize)?;
        let xtra_data = reader.read_exactly(xl as usize)?;
        let mut record = Record {
            offset,
            version,
            mtime,
            name_bytes,
            xtra_data,
            flags,
            method_value,
            method: known_method(method_value),
            crc32,
            csize,
            usize_,
            name: decode_name(name_bytes, flags)?,
            ae: None,
            encryption: Encryption::None,
            data: None,
            crc32_ignored: false,
            is64bit,
            size: 0,
            dir: dir.map(|dir| (dir.name.clone(), dir.crc32)),
        };
        for x in parse_extras(xtra_data) {
            match x.header_id {
                0x0001 => {
                    let z64 = ExtInfo64::parse(x.data, record.usize_, record.csize, 0, 0)?;
                    if z64.consumed > 0 {
                        record.usize_ = z64.usize_;
                        record.csize = z64.csize;
                        is64bit = true;
                    }
                }
                0x9901 => {
                    let ae = ExtAes::parse(x.data)?;
                    if record.method != Some(METHOD_AEX) {
                        let name = record.method.and_then(method_name).unwrap_or("None");
                        return value(format!("AES extension found, but compression method was {}.", name));
                    }
                    record.method = ae.method;
                    record.ae = Some(ae);
                }
                0x7075 => {
                    let (crc, unicode) = parse_unicode_path(x.data)?;
                    if crc == codecs::crc32(name_bytes) {
                        record.name = unicode;
                    }
                }
                0x7875 => parse_unix_ids(x.data)?,
                0x5455 => parse_timestamp(x.data)?,
                _ => {}
            }
        }
        let data_offset = reader.tell();
        if flags & FLAG_ENCRYPTED == 0 {
            record.encryption = Encryption::None;
        } else if flags & FLAG_STRONG != 0 {
            record.encryption = Encryption::Strong(StrongHeader::parse(reader)?);
        } else if let Some(ae) = dir.and_then(|dir| dir.ae.as_ref()).or(record.ae.as_ref()) {
            record.encryption = Encryption::Aex(AexCrypto::parse(reader, ae));
        } else {
            record.encryption = Encryption::Classic { header: reader.read(Some(12)), crc: crc32, mtime };
        }
        let skipped = record.encryption.size() as i128;
        let finish = |mut record: Record<'a>, reader: &StructReader<'a>, is64bit: bool| {
            record.is64bit = is64bit;
            record.size = reader.tell().saturating_sub(offset);
            record
        };
        if !read_data {
            return Ok(finish(record, reader, is64bit));
        }
        if record.csize > 0 {
            let rest = record.csize as i128 - skipped;
            if rest < 0 {
                return value("DataIntegrityError");
            }
            record.data = Some(read_exactly(reader, rest)?);
        } else {
            record.data = Some(b"");
        }
        if !ddirs.is_empty() && record.csize == 0 {
            let first = ddirs.partition_point(|position| *position < data_offset);
            for ddpos in &ddirs[first..] {
                let csize = (*ddpos - data_offset) as u64;
                record.data = Some(read_exactly(reader, csize as i128 - skipped)?);
                let info = DataDescriptor::parse(reader, is64bit, Some(csize))?;
                if info.csize == csize {
                    record.crc32 = info.crc32;
                    record.csize = info.csize;
                    record.usize_ = info.usize_;
                    is64bit = info.is64bit;
                    break;
                }
                if let Ok(unpacked) = record.unpack(None, true) {
                    record.csize = csize;
                    record.usize_ = unpacked.len() as u64;
                    break;
                }
                // The next attempt reads from the start of the encryption header and not from
                // the start of the data, as in the reference.
                reader.seekset(data_offset as i64);
            }
        } else if flags & FLAG_DESCRIPTOR != 0 || reader.peek(Some(4)) == SIG_DESCRIPTOR {
            let info = DataDescriptor::parse(reader, is64bit, None)?;
            is64bit = info.is64bit;
            if record.crc32 == 0 {
                record.crc32 = info.crc32;
            }
            if record.csize == 0 {
                record.csize = info.csize;
            }
            if record.usize_ == 0 {
                record.usize_ = info.usize_;
            }
        } else if reader.peek(Some(12)) == descriptor {
            // A data descriptor without a signature.
            reader.skip(12);
        }
        if record.name == "AndroidManifest.xml" {
            let checkpoint = reader.tell();
            reader.seekset(data_offset as i64);
            let size = record.usize_;
            if reader.peek(Some(4)) == b"\x03\x00\x08\x00" && size != 0 && reader.remaining_bytes() as i128 >= size as i128
            {
                record.data = Some(read_exactly(reader, size as i128)?);
                record.method = Some(METHOD_STORE);
                record.crc32_ignored = true;
                record.encryption = Encryption::None;
            } else {
                reader.seekset(checkpoint as i64);
            }
        }
        Ok(finish(record, reader, is64bit))
    }

    /// Decrypts and decompresses the data of the record.
    pub fn unpack(&self, password: Option<&str>, check: bool) -> Result<Vec<u8>> {
        let Some(data) = self.data else {
            return value("The data for this ZipFileRecord was not read.");
        };
        let compressed: Cow<[u8]> = if self.encryption.size() > 0 {
            let Some(password) = password else { return Err(ZipError::PasswordRequired) };
            Cow::Owned(self.encryption.decrypt(password, data)?)
        } else {
            Cow::Borrowed(data)
        };
        let Some(method) = self.method else {
            let number = self.ae.as_ref().map_or(self.method_value, |ae| ae.method_value);
            return Err(ZipError::Unsupported { method: number.to_string(), data: compressed.into_owned() });
        };
        let other = |error: crate::error::Error| ZipError::Other(error.to_string());
        let legacy = |error: legacy::LegacyError| match error {
            legacy::LegacyError::Truncated(message) => ZipError::Eof(message),
            legacy::LegacyError::Invalid(message) => ZipError::Value(message),
        };
        let size = usize::try_from(self.usize_).unwrap_or(usize::MAX);
        let unpacked = match method {
            0x00 => compressed.into_owned(),
            0x01 => legacy::unshrink(&compressed, size).map_err(legacy)?,
            0x02..=0x05 => legacy::unreduce(&compressed, size, method as u32 - 1).map_err(legacy)?,
            0x06 => self.implode(&compressed, size).map_err(legacy)?,
            0x08 => codecs::inflate_raw(&compressed).map_err(other)?.0,
            0x09 => deflate64::deflate64(&compressed)
                .map_err(|_| ZipError::Other("While building Huffman table: The start position exceeded the maximum value.".into()))?,
            0x0C => codecs::bzip2(&compressed).map_err(other)?,
            0x0E => unlzma(&compressed)?,
            0x5D => codecs::zstd(&compressed).map_err(other)?,
            0x5F => unxz(&compressed)?,
            0x62 => ppmd8::decompress(&compressed).map_err(ZipError::Other)?,
            _ => {
                let name = method_name(method).unwrap_or("?").to_string();
                return Err(ZipError::Unsupported { method: name, data: compressed.into_owned() });
            }
        };
        if !check || self.crc32_ignored || self.crc_matches(&unpacked) {
            return Ok(unpacked);
        }
        let expected = match &self.dir {
            Some((_, crc)) if *crc != 0 => *crc,
            _ => self.crc32,
        };
        Err(ZipError::InvalidChecksum {
            message: format!(
                "Invalid checksum for {}; computed {:08X}, expected {:08X}.",
                self.name,
                codecs::crc32(&unpacked),
                expected
            ),
            data: unpacked,
        })
    }

    /// `_implode`: PKZIP 1.01 derived the minimum length of a match from another flag, which
    /// is tried when the data does not decode or does not have the expected checksum.
    fn implode(&self, data: &[u8], size: usize) -> std::result::Result<Vec<u8>, legacy::LegacyError> {
        use legacy::LegacyError::Truncated;
        let large_window = self.flags & FLAG_OPTION1 != 0;
        let literal_tree = self.flags & FLAG_OPTION2 != 0;
        let decode = |pkzip101: bool| legacy::explode(data, size, large_window, literal_tree, pkzip101);
        if large_window == literal_tree {
            return decode(false);
        }
        let output = match decode(false) {
            Ok(output) => output,
            Err(Truncated(_)) => return decode(true),
            Err(error) => return Err(error),
        };
        if self.crc_matches(&output) {
            return Ok(output);
        }
        match decode(true) {
            Ok(pkzip101) if self.crc_matches(&pkzip101) => Ok(pkzip101),
            Ok(_) | Err(Truncated(_)) => Ok(output),
            Err(error) => Err(error),
        }
    }
}

/// `_lzma`: the LZMA method of ZIP, a raw LZMA1 stream behind a header with its properties.
fn unlzma(data: &[u8]) -> Result<Vec<u8>> {
    let mut reader = StructReader::new(data);
    let _major = reader.u8()?;
    let _minor = reader.u8()?;
    let size = reader.u16()?;
    let properties = reader.read_exactly(size as usize)?;
    let compressed = reader.read_rest();
    let Some(first) = properties.first() else {
        return Err(ZipError::Other("index out of range".into()));
    };
    let mut dict_size = [0u8; 4];
    let given = &properties[1..properties.len().min(5)];
    dict_size[..given.len()].copy_from_slice(given);
    let (rest, lc) = (*first as u32 / 9, *first as u32 % 9);
    let (pb, lp) = (rest / 5, rest % 5);
    if lc > 8 || lp > 4 || pb > 4 {
        return value(format!("Invalid LZMA1 properties lc={} lp={} pb={}.", lc, lp, pb));
    }
    if lc + lp > 4 {
        return Err(ZipError::Other("Invalid or unsupported options".into()));
    }
    lzma1::decode(lc, lp, pb, u32::from_le_bytes(dict_size) as u64, compressed)
        .ok_or_else(|| ZipError::Other("Corrupt input data".into()))
}

/// `lzma.decompress(data, format=lzma.FORMAT_XZ)`: all streams of the data; what follows the
/// last stream is ignored unless it could be the start of another one.
fn unxz(data: &[u8]) -> Result<Vec<u8>> {
    use std::io::Read;
    let incomplete = || ZipError::Other("Compressed data ended before the end-of-stream marker was reached".into());
    let mut output = Vec::new();
    let mut rest = data;
    let mut first = true;
    loop {
        let mut cursor = std::io::Cursor::new(rest);
        let mut piece = Vec::new();
        let outcome = lzma_rust2::XzReader::new(&mut cursor, false).read_to_end(&mut piece);
        match outcome {
            Ok(_) => {}
            Err(error) if first || error.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(if error.kind() == std::io::ErrorKind::UnexpectedEof {
                    incomplete()
                } else {
                    ZipError::Other(error.to_string())
                });
            }
            Err(_) => break,
        }
        first = false;
        output.extend_from_slice(&piece);
        rest = &rest[(cursor.position() as usize).min(rest.len())..];
        if rest.is_empty() {
            break;
        }
        if rest.len() < 12 {
            // The decoder of liblzma waits for a complete stream header before it checks it.
            return Err(incomplete());
        }
    }
    Ok(output)
}

// ---------------------------------------------------------------------------------------------
// the archive
// ---------------------------------------------------------------------------------------------

/// `ZipEndOfCentralDirectory` and `ZipEndOfCentralDirectory64`.
struct Eocd {
    entries_in_directory: u64,
    directory_size: u64,
    directory_offset: u64,
    size: usize,
}

impl Eocd {
    fn parse32(reader: &mut StructReader) -> Result<Eocd> {
        let start = reader.tell();
        if reader.read(Some(4)) != SIG_EOCD {
            return value("invalid signature of the end of central directory record");
        }
        let _disk_number = reader.u16()?;
        let _start_disk_number = reader.u16()?;
        let _entries_on_disk = reader.u16()?;
        let entries_in_directory = reader.u16()? as u64;
        let directory_size = reader.u32()? as u64;
        let directory_offset = reader.u32()? as u64;
        let _comment_length = reader.u16()?;
        Ok(Eocd { entries_in_directory, directory_size, directory_offset, size: reader.tell() - start })
    }

    fn parse64(reader: &mut StructReader) -> Result<Eocd> {
        let start = reader.tell();
        if reader.read(Some(4)) != SIG_EOCD64 {
            return value("invalid signature of the zip64 end of central directory record");
        }
        let _eocd64_size = reader.u64()?;
        let _version_made_by = reader.u16()?;
        let _version_to_extract = reader.u16()?;
        let _disk_number = reader.u32()?;
        let _start_disk_number = reader.u32()?;
        let _entries_on_disk = reader.u64()?;
        let entries_in_directory = reader.u64()?;
        let directory_size = reader.u64()?;
        let directory_offset = reader.u64()?;
        if reader.read(Some(4)) != SIG_LOCATOR64 {
            return value("invalid signature of the zip64 end of central directory locator");
        }
        let _disk_with_eocd64 = reader.u32()?;
        let _offset = reader.u64()?;
        let _total_disks = reader.u32()?;
        Eocd::parse32(reader)?;
        Ok(Eocd { entries_in_directory, directory_size, directory_offset, size: reader.tell() - start })
    }
}

/// `ChromeCr24.Parse(data)`: the size of the header of a Chrome extension, `None` if there is
/// none. A header that is cut off is an error.
fn chrome_header(data: &[u8]) -> Result<Option<usize>> {
    let mut reader = StructReader::new(data);
    if reader.read(Some(4)) != b"Cr24" {
        return Ok(None);
    }
    let version = reader.u32()?;
    let key_len = match version {
        2 => reader.u32()?,
        3 => 0,
        _ => return Ok(None),
    };
    let sig_len = reader.u32()?;
    reader.read_exactly(key_len as usize)?;
    reader.read_exactly(sig_len as usize)?;
    Ok(Some(reader.tell()))
}

/// The kinds of signing blocks in front of the central directory.
#[derive(Clone, Copy)]
enum SigningBlock {
    /// `ApkSigningBlock42` and its variants, with their signature.
    Apk(&'static [u8]),
    /// `UnknownSigningBlockPK57`.
    Pk57,
}

impl SigningBlock {
    fn signature(&self) -> &'static [u8] {
        match self {
            SigningBlock::Apk(signature) => signature,
            SigningBlock::Pk57 => b"PK\x05\x07",
        }
    }

    fn seek_delta(&self) -> i128 {
        match self {
            SigningBlock::Apk(_) => 8,
            SigningBlock::Pk57 => 12,
        }
    }

    /// Parses the block at the cursor and returns its size.
    fn parse(&self, reader: &mut StructReader, size: u64) -> Result<usize> {
        let start = reader.tell();
        match self {
            SigningBlock::Apk(signature) => {
                let n = reader.u64()?;
                if n != size || n < 0x18 {
                    return value(format!("Invalid length {} for ApkSigningBlock42.", n));
                }
                read_exactly(reader, n as i128 - 0x18)?;
                let m = reader.u64()?;
                if m != n {
                    return value(format!("Size mismatch: {} != {}.", m, n));
                }
                if reader.read(Some(0x10)) != *signature {
                    return value("Invalid signature.");
                }
            }
            SigningBlock::Pk57 => {
                let _unknown = reader.u32()?;
                // A lenient read; a negative size reads everything.
                match usize::try_from(size as i128 - 4) {
                    Ok(size) => reader.read(Some(size)),
                    Err(_) => reader.read_rest(),
                };
                if reader.u64()? != size {
                    return value("invalid size of a signing block");
                }
                if reader.read(Some(4)) != self.signature() {
                    return value("invalid signature of a signing block");
                }
            }
        }
        Ok(reader.tell().saturating_sub(start))
    }

    /// `PkgSigningBlock.FromCentralDir`: the offset and the size of a block that ends where the
    /// central directory starts.
    fn from_central_dir(&self, reader: &mut StructReader) -> Result<Option<(usize, usize)>> {
        let cd = reader.tell();
        let signature = self.signature();
        let delta = self.seek_delta();
        let Some(seek) = cd.checked_sub(signature.len() + 8) else { return Ok(None) };
        reader.seekset(seek as i64);
        let size = reader.u64()?;
        if reader.read(Some(signature.len())) != signature {
            return Ok(None);
        }
        let seek = reader.tell() as i128 - size as i128 - delta;
        if seek < 0 {
            return Ok(None);
        }
        seekset(reader, seek);
        match self.parse(reader, size) {
            Ok(length) => {
                if length as i128 != size as i128 + delta {
                    return value(format!("Size mismatch: {} != {}.", length, size as i128 + delta));
                }
                Ok(Some((seek as usize, length)))
            }
            Err(error) if error.is_value_or_eof() => {
                reader.seekset(cd as i64);
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
}

/// What the parser of an archive needs to know about an archive in front of it.
pub struct SubArchive {
    eocd_offset: usize,
    coverage: Vec<(i128, i128)>,
    /// The number of archives in front of this one.
    count: usize,
}

/// The archives that were found in the prefixes of the input, by the length of the prefix.
/// Parsing a prefix always gives the same result, and without this cache, the time to parse
/// an input would double with each end of central directory record that it contains.
pub type SubArchives = HashMap<usize, Option<Rc<SubArchive>>>;

/// `Zip`: a parsed archive.
pub struct Zip<'a> {
    data: &'a [u8],
    pub is64bit: bool,
    pub coverage: IntIntervalUnion,
    pub password: Option<String>,
    pub eocd_offset: usize,
    pub shift: i128,
    pub directory: Vec<DirEntry>,
    /// The local records by their offset, in the order in which they were read.
    pub records: IndexMap<usize, Rc<Record<'a>>>,
    ddirs: Vec<usize>,
    sub_archive_count: usize,
}

impl<'a> Zip<'a> {
    /// The number of archives in front of this one.
    pub fn sub_archive_count(&self) -> usize {
        self.sub_archive_count
    }

    /// `Zip.read` for an entry of the directory: the local record of the entry.
    pub fn read(&mut self, index: usize) -> Result<Rc<Record<'a>>> {
        let entry = &self.directory[index];
        let start = entry.header_offset as i128 + self.shift;
        if start < 0 {
            return Err(ZipError::Eof(format!("Record referenced at {} bytes before start of file.", -start)));
        }
        if start >= self.data.len() as i128 {
            let x = start - self.data.len() as i128;
            return Err(ZipError::Eof(format!("Record referenced at offset {} from EOF.", x)));
        }
        let start = start as usize;
        if let Some(record) = self.records.get(&start) {
            return Ok(record.clone());
        }
        let mut reader = StructReader::new(self.data);
        reader.seekset(start as i64);
        let record = Rc::new(Record::parse(&mut reader, self.is64bit, &self.ddirs, true, Some(entry))?);
        self.records.insert(start, record.clone());
        self.coverage.addi(start as i128, record.size as i128);
        Ok(record)
    }

    /// Parses the archive at the end of the data.
    pub fn new(data: &'a [u8], password: Option<&str>, subs: &mut SubArchives) -> Result<Zip<'a>> {
        Zip::build(data, password, true, subs)
    }

    fn build(data: &'a [u8], password: Option<&str>, top: bool, subs: &mut SubArchives) -> Result<Zip<'a>> {
        let mut reader = StructReader::new(data);
        let mut coverage = IntIntervalUnion::new();
        let mut is64bit = true;
        if data.starts_with(b"PK00") {
            coverage.addi(0, 4);
        }
        if let Some(size) = chrome_header(data)? {
            coverage.addi(0, size as i128);
        }
        let mut found = None;
        for wide in [true, false] {
            let signature = if wide { SIG_EOCD64 } else { SIG_EOCD };
            match crate::structures::rfind(data, signature).filter(|_| !data.is_empty()) {
                Some(end) => {
                    reader.seekset(end as i64);
                    let eocd = if wide { Eocd::parse64(&mut reader)? } else { Eocd::parse32(&mut reader)? };
                    coverage.addi(end as i128, eocd.size as i128);
                    found = Some((end, eocd));
                    break;
                }
                None => is64bit = false,
            }
        }
        let Some((end, eocd)) = found else { return value("No EOCD.") };
        let mut start = eocd.directory_offset as i128;
        let shift = end as i128 - eocd.directory_size as i128 - start;
        if shift != 0 {
            start = end as i128 - eocd.directory_size as i128;
        }
        if start < 0 {
            return value("Invalid end of central directory size");
        }
        let offset_directory = start;
        seekset(&mut reader, start);
        let mut apksig = None;
        for block in [
            SigningBlock::Apk(b"APK Sig Block 42"),
            SigningBlock::Apk(b"RPK Sig Block 42"),
            SigningBlock::Apk(b"@PK Sig Block 42"),
            SigningBlock::Pk57,
        ] {
            apksig = block.from_central_dir(&mut reader)?;
            if let Some((offset, size)) = apksig {
                coverage.addi(offset as i128, size as i128);
                break;
            }
        }
        if reader.peek(Some(4)) == SIG_EXTRA_DATA {
            let begin = reader.tell();
            reader.skip(4);
            let size = reader.u32()?;
            reader.read_exactly(size as usize)?;
            coverage.addi(start, (reader.tell() - begin) as i128);
            start = reader.tell() as i128;
        }
        let mut directory = Vec::new();
        if reader.peek(Some(4)) != SIG_DIR_ENTRY {
            // Whatever is here instead of a directory entry is read as the header of an
            // encrypted directory.
            let header = StrongHeader::parse(&mut reader)?;
            coverage.addi(start, header.size as i128);
            start = reader.tell() as i128;
            let size = eocd.directory_size as i128 - (start - offset_directory);
            let encrypted = read_exactly(&mut reader, size)?;
            coverage.addi(start, size);
            let Some(password) = password else { return Err(ZipError::PasswordRequired) };
            let decrypted = header.decrypt(password, encrypted)?;
            let mut cd = StructReader::new(&decrypted);
            for _ in 0..eocd.entries_in_directory {
                directory.push(DirEntry::parse(&mut cd)?);
            }
        } else {
            for _ in 0..eocd.entries_in_directory {
                directory.push(DirEntry::parse(&mut reader)?);
            }
            coverage.addi(start, directory.iter().map(|entry| entry.size as i128).sum());
        }
        if reader.peek(Some(4)) == SIG_DIGITAL {
            let begin = reader.tell();
            reader.skip(4);
            let size = reader.u16()?;
            reader.read_exactly(size as usize)?;
            coverage.addi(begin as i128, (reader.tell() - begin) as i128);
        }
        let mut ddirs = Vec::new();
        let mut position = 0;
        while let Some(found) = crate::structures::find(data, SIG_DESCRIPTOR, position) {
            ddirs.push(found);
            position = found + SIG_DESCRIPTOR.len();
        }
        let mut zip = Zip {
            data,
            is64bit,
            coverage,
            password: password.map(str::to_string),
            eocd_offset: end,
            shift,
            directory,
            records: IndexMap::new(),
            ddirs,
            sub_archive_count: 0,
        };
        let mut verdicts = vec![zip.is64bit];
        for index in 0..zip.directory.len() {
            if let Ok(record) = zip.read(index) {
                if !verdicts.contains(&record.is64bit) {
                    verdicts.push(record.is64bit);
                }
            }
        }
        if verdicts.len() == 2 {
            // For at least one record, a data descriptor indicated that the assumption about
            // the width of its fields was incorrect, and the records are read again with the
            // opposite assumption. The reference means to keep whichever attempt parsed more
            // records, but it always keeps the second one, see PYTHON_BUGS.md.
            zip.records.clear();
            zip.is64bit = !zip.is64bit;
            for index in 0..zip.directory.len() {
                let _ = zip.read(index);
            }
            zip.is64bit = !zip.is64bit;
        }
        let mut end = zip.eocd_offset;
        loop {
            let sub = match subs.get(&end) {
                Some(sub) => sub.clone(),
                None => {
                    let sub = Zip::build(&data[..end], None, false, subs).ok().map(|sub| {
                        Rc::new(SubArchive {
                            eocd_offset: sub.eocd_offset,
                            coverage: sub.coverage.intervals(),
                            count: sub.sub_archive_count,
                        })
                    });
                    subs.insert(end, sub.clone());
                    sub
                }
            };
            let Some(sub) = sub else { break };
            end = sub.eocd_offset;
            if zip.coverage.contains(end as i128) {
                continue;
            }
            zip.sub_archive_count += sub.count + 1;
            for (start, length) in &sub.coverage {
                zip.coverage.addi(*start, *length);
            }
        }
        if !top {
            return Ok(zip);
        }
        for (start, end) in zip.coverage.gaps(0, Some(data.len() as i128)) {
            let (mut start, end) = (start as usize, end as usize);
            let mut gap = &data[start..end];
            if apksig.is_some_and(|(offset, _)| offset == end) && gap.iter().all(|byte| *byte == 0) {
                zip.coverage.addi(start as i128, gap.len() as i128);
                continue;
            }
            while gap.starts_with(b"PK") {
                reader.seekset(start as i64);
                let n;
                if gap.starts_with(SIG_DIR_ENTRY) {
                    match DirEntry::parse(&mut reader) {
                        Ok(entry) => n = entry.size,
                        Err(_) => break,
                    }
                } else if gap.starts_with(SIG_RECORD) {
                    let record = match Record::parse(&mut reader, zip.is64bit, &zip.ddirs, false, None) {
                        Ok(record) => record,
                        Err(_) => break,
                    };
                    let mut size = record.size;
                    let next = gap.get(size..).map_or(&b""[..], |rest| &rest[..rest.len().min(4)]);
                    if next != SIG_RECORD && gap.len() as u128 >= size as u128 + record.csize as u128 {
                        reader.seekset(start as i64);
                        if let Ok(record) = Record::parse(&mut reader, zip.is64bit, &zip.ddirs, true, None) {
                            size = record.size;
                        }
                    }
                    n = size;
                } else {
                    break;
                }
                gap = gap.get(n..).unwrap_or(b"");
                zip.coverage.addi(start as i128, n as i128);
                start += n;
            }
        }
        Ok(zip)
    }
}
