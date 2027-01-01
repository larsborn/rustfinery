//! The encryption headers: `EncryptionInfo` of ECMA-376 (Standard and Agile) and the RC4 and
//! RC4 CryptoAPI headers of the Office 97 binary formats.

use crate::xml::Element;

use super::primitives::{b64decode, HashAlgorithm};
use super::CryptoError;

/// A read cursor with the semantics of `MemoryFile`: reads past the end return less data, and
/// seeking is clamped to the data.
#[derive(Clone)]
pub struct Reader<'a> {
    pub data: &'a [u8],
    pub pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Reader<'a> {
        Reader { data, pos: 0 }
    }

    pub fn read(&mut self, n: usize) -> &'a [u8] {
        let start = self.pos.min(self.data.len());
        let end = start.saturating_add(n).min(self.data.len());
        self.pos = end;
        &self.data[start..end]
    }

    pub fn read_all(&mut self) -> &'a [u8] {
        self.read(usize::MAX)
    }

    pub fn seek(&mut self, pos: u64) {
        self.pos = pos.min(self.data.len() as u64) as usize;
    }

    pub fn u8(&mut self) -> Result<u8, CryptoError> {
        let b = self.read(1);
        if b.len() < 1 {
            return Err(CryptoError::unpack(1));
        }
        Ok(b[0])
    }

    pub fn u16(&mut self) -> Result<u16, CryptoError> {
        let b = self.read(2);
        if b.len() < 2 {
            return Err(CryptoError::unpack(2));
        }
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    pub fn u32(&mut self) -> Result<u32, CryptoError> {
        let b = self.read(4);
        if b.len() < 4 {
            return Err(CryptoError::unpack(4));
        }
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
}

/// `EncryptionHeader`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptionHeader {
    pub flags: u32,
    pub size_extra: u32,
    pub alg_id: u32,
    pub alg_id_hash: u32,
    pub key_size: u32,
    pub provider_type: u32,
    pub csp_name: String,
}

/// `EncryptionVerifier`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptionVerifier {
    pub salt_size: u32,
    pub salt: Vec<u8>,
    pub encrypted_verifier: Vec<u8>,
    pub verifier_hash_size: u32,
    pub encrypted_verifier_hash: Vec<u8>,
}

/// `RC4CryptoAPIInfo`; the key size is in bits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rc4CryptoApiInfo {
    pub salt: Vec<u8>,
    pub key_size: u32,
    pub encrypted_verifier: Vec<u8>,
    pub encrypted_verifier_hash: Vec<u8>,
}

/// `RC4Info`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rc4Info {
    pub salt: Vec<u8>,
    pub encrypted_verifier: Vec<u8>,
    pub encrypted_verifier_hash: Vec<u8>,
}

/// `StandardEncryptionInfo`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StandardEncryptionInfo {
    pub header: EncryptionHeader,
    pub verifier: EncryptionVerifier,
}

/// `AgileEncryptionInfo`. The integers are Python integers parsed from attribute text; they
/// are kept in an `i128`, which saturates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgileEncryptionInfo {
    pub key_data_salt: Vec<u8>,
    pub key_data_hash_algorithm: String,
    pub key_data_block_size: i128,
    pub encrypted_hmac_key: Vec<u8>,
    pub encrypted_hmac_value: Vec<u8>,
    pub encrypted_verifier_hash_input: Vec<u8>,
    pub encrypted_verifier_hash_value: Vec<u8>,
    pub encrypted_key_value: Vec<u8>,
    pub spin_value: i128,
    pub password_salt: Vec<u8>,
    pub password_hash_algorithm: String,
    pub password_key_bits: i128,
}

impl AgileEncryptionInfo {
    pub fn key_data_hash(&self) -> HashAlgorithm {
        HashAlgorithm::from_name(&self.key_data_hash_algorithm)
    }

    pub fn password_hash(&self) -> HashAlgorithm {
        HashAlgorithm::from_name(&self.password_hash_algorithm)
    }
}

/// The parsed `EncryptionInfo` stream of an encrypted OOXML package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EncryptionInfo {
    Standard(StandardEncryptionInfo),
    Agile(AgileEncryptionInfo),
}

/// Python's strict `codecs.decode(data, 'utf-16le')`.
pub fn decode_utf16le_strict(data: &[u8]) -> Result<String, CryptoError> {
    if data.len() % 2 != 0 {
        return Err(CryptoError::new(
            "UnicodeDecodeError",
            format!("'utf-16-le' codec can't decode byte {:#04x} in position {}: truncated data", data[data.len() - 1], data.len() - 1),
        ));
    }
    let units: Vec<u16> = data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16(&units).map_err(|_| CryptoError::new("UnicodeDecodeError", "'utf-16-le' codec can't decode bytes: illegal UTF-16 surrogate"))
}

/// `_parse_encryption_header`
pub fn parse_encryption_header(blob: &[u8]) -> Result<EncryptionHeader, CryptoError> {
    let mut r = Reader::new(blob);
    let flags = r.u32()?;
    let size_extra = r.u32()?;
    let alg_id = r.u32()?;
    let alg_id_hash = r.u32()?;
    let key_size = r.u32()?;
    let provider_type = r.u32()?;
    r.read(4);
    r.read(4);
    let csp_name = decode_utf16le_strict(r.read_all())?;
    Ok(EncryptionHeader { flags, size_extra, alg_id, alg_id_hash, key_size, provider_type, csp_name })
}

/// `_parse_encryption_verifier`; the algorithm is `AES` or `RC4`.
pub fn parse_encryption_verifier(blob: &[u8], aes: bool) -> Result<EncryptionVerifier, CryptoError> {
    let mut r = Reader::new(blob);
    let salt_size = r.u32()?;
    let salt = r.read(16).to_vec();
    let encrypted_verifier = r.read(16).to_vec();
    let verifier_hash_size = r.u32()?;
    let encrypted_verifier_hash = r.read(if aes { 32 } else { 20 }).to_vec();
    Ok(EncryptionVerifier { salt_size, salt, encrypted_verifier, verifier_hash_size, encrypted_verifier_hash })
}

/// `_parse_header_rc4_cryptoapi`: the stream is positioned after the version.
pub fn parse_header_rc4_cryptoapi(stream: &mut Reader) -> Result<Rc4CryptoApiInfo, CryptoError> {
    stream.read(4);
    let header_size = stream.u32()?;
    let header = parse_encryption_header(stream.read(header_size as usize))?;
    let key_size = if header.key_size == 0 { 0x28 } else { header.key_size };
    let verifier = parse_encryption_verifier(stream.read_all(), false)?;
    Ok(Rc4CryptoApiInfo {
        salt: verifier.salt,
        key_size,
        encrypted_verifier: verifier.encrypted_verifier,
        encrypted_verifier_hash: verifier.encrypted_verifier_hash,
    })
}

/// `_parse_header_rc4`
pub fn parse_header_rc4(stream: &mut Reader) -> Rc4Info {
    Rc4Info {
        salt: stream.read(16).to_vec(),
        encrypted_verifier: stream.read(16).to_vec(),
        encrypted_verifier_hash: stream.read(16).to_vec(),
    }
}

/// `_parseinfo_standard`: the stream is positioned after the version.
fn parseinfo_standard(stream: &mut Reader) -> Result<StandardEncryptionInfo, CryptoError> {
    stream.read(4);
    let size = stream.u32()?;
    let header = parse_encryption_header(stream.read(size as usize))?;
    let aes = header.alg_id & 0xFF00 == 0x6600;
    let verifier = parse_encryption_verifier(stream.read_all(), aes)?;
    Ok(StandardEncryptionInfo { header, verifier })
}

/// Python's `int(text)` for a string; values beyond the range of `i128` saturate.
pub fn py_int(text: &str) -> Result<i128, CryptoError> {
    let bad = || CryptoError::value(format!("invalid literal for int() with base 10: {}", py_repr(text)));
    let s = text.trim_matches(|c: char| c.is_whitespace());
    let (negative, digits) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() || digits.starts_with('_') || digits.ends_with('_') || digits.contains("__") {
        return Err(bad());
    }
    let mut value: i128 = 0;
    for c in digits.chars() {
        if c == '_' {
            continue;
        }
        let Some(d) = c.to_digit(10).or_else(|| unicode_decimal(c)) else { return Err(bad()) };
        value = value.saturating_mul(10).saturating_add(d as i128);
    }
    Ok(if negative { -value } else { value })
}

/// The value of a Unicode decimal digit outside of ASCII, for the common digit blocks.
fn unicode_decimal(c: char) -> Option<u32> {
    const ZEROS: [u32; 24] = [
        0x0660, 0x06F0, 0x07C0, 0x0966, 0x09E6, 0x0A66, 0x0AE6, 0x0B66, 0x0BE6, 0x0C66, 0x0CE6, 0x0D66, 0x0DE6, 0x0E50,
        0x0ED0, 0x0F20, 0x1040, 0x1090, 0x17E0, 0x1810, 0x1946, 0x19D0, 0xFF10, 0x1D7CE,
    ];
    let c = c as u32;
    ZEROS.iter().find(|&&z| (z..z + 10).contains(&c)).map(|z| c - z)
}

fn py_repr(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') { '"' } else { '\'' };
    format!("{q}{}{q}", text.replace('\\', "\\\\"), q = quote)
}

/// An element of the document with its tag resolved like expat does in namespace mode.
struct NsElement<'a> {
    element: &'a Element,
    namespace: Option<String>,
    local: String,
}

/// Resolves the prefixes of all elements and attributes; an unbound prefix is an error as it
/// is for expat with namespace processing. Elements are listed in document order.
fn resolve_namespaces<'a>(
    element: &'a Element,
    scope: &[(String, String)],
    out: &mut Vec<NsElement<'a>>,
) -> Result<(), CryptoError> {
    let mut scope = scope.to_vec();
    for (key, value) in &element.attrib {
        if key == "xmlns" {
            scope.push((String::new(), value.clone()));
        } else if let Some(prefix) = key.strip_prefix("xmlns:") {
            if value.is_empty() {
                return Err(CryptoError::new("ExpatError", "unbound prefix"));
            }
            scope.push((prefix.to_string(), value.clone()));
        }
    }
    let lookup = |prefix: &str| scope.iter().rev().find(|(p, _)| p == prefix).map(|(_, u)| u.clone());
    let (namespace, local) = match element.tag.split_once(':') {
        Some((prefix, local)) => match lookup(prefix) {
            Some(uri) => (Some(uri), local.to_string()),
            None => return Err(CryptoError::new("ExpatError", "unbound prefix")),
        },
        None => (lookup("").filter(|u| !u.is_empty()), element.tag.clone()),
    };
    for (key, _) in &element.attrib {
        if key == "xmlns" || key.starts_with("xmlns:") {
            continue;
        }
        if let Some((prefix, _)) = key.split_once(':') {
            if prefix != "xml" && lookup(prefix).is_none() {
                return Err(CryptoError::new("ExpatError", "unbound prefix"));
            }
        }
    }
    out.push(NsElement { element, namespace, local });
    for child in &element.children {
        resolve_namespaces(child, &scope, out)?;
    }
    Ok(())
}

/// Checks the pseudo-attributes of an XML declaration at the start of the document as expat does
/// (`version`, then optionally `encoding` and `standalone`, values of letters, digits, `.`, `-`
/// and `_`, `standalone` either `yes` or `no`). `crate::xml` only checks that the declaration
/// starts with `version`.
fn check_xml_declaration(data: &[u8]) -> Result<(), CryptoError> {
    let text: String = if data.starts_with(b"\xFF\xFE") || data.starts_with(b"<\0?\0") {
        let units: Vec<u16> = data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&units)
    } else if data.starts_with(b"\xFE\xFF") || data.starts_with(b"\0<\0?") {
        let units: Vec<u16> = data.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data)).into_owned()
    };
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(&text);
    let Some(rest) = text.strip_prefix("<?xml") else { return Ok(()) };
    let space = |c: char| matches!(c, ' ' | '\t' | '\r' | '\n');
    if !rest.starts_with(space) {
        return Ok(());
    }
    let Some(end) = rest.find("?>") else { return Ok(()) };
    let bad = || CryptoError::new("ExpatError", "XML declaration not well-formed");
    let mut s = &rest[..end];
    let mut expected: &[&str] = &["version", "encoding", "standalone"];
    let mut first = true;
    loop {
        let trimmed = s.trim_start_matches(space);
        let had_space = trimmed.len() < s.len();
        s = trimmed;
        if s.is_empty() {
            break;
        }
        if !had_space {
            return Err(bad());
        }
        let name_end = s.find(|c: char| space(c) || c == '=').unwrap_or(s.len());
        let name = &s[..name_end];
        let Some(k) = expected.iter().position(|n| *n == name) else { return Err(bad()) };
        if first && k != 0 {
            return Err(bad());
        }
        first = false;
        expected = &expected[k + 1..];
        s = s[name_end..].trim_start_matches(space);
        let Some(after) = s.strip_prefix('=') else { return Err(bad()) };
        s = after.trim_start_matches(space);
        let Some(quote) = s.chars().next().filter(|c| *c == '"' || *c == '\'') else { return Err(bad()) };
        s = &s[1..];
        let Some(close) = s.find(quote) else { return Err(bad()) };
        let value = &s[..close];
        if !value.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')) {
            return Err(bad());
        }
        if name == "standalone" && value != "yes" && value != "no" {
            return Err(bad());
        }
        s = &s[close + 1..];
    }
    if first {
        return Err(bad());
    }
    Ok(())
}

const PASSWORD_KEY_ENCRYPTOR_NS: &str = "http://schemas.microsoft.com/office/2006/keyEncryptor/password";

/// `_parseinfo_agile`: the XML descriptor after the eight bytes of version and flags.
pub fn parseinfo_agile(xml: &[u8]) -> Result<AgileEncryptionInfo, CryptoError> {
    check_xml_declaration(xml)?;
    let root = crate::xml::strict_parse(xml).map_err(|e| {
        let message = e.to_string();
        let kind = if message.contains("EntitiesForbidden") { "EntitiesForbidden" } else { "ExpatError" };
        CryptoError::new(kind, message)
    })?;
    let mut elements = Vec::new();
    resolve_namespaces(&root, &[("xml".to_string(), "http://www.w3.org/XML/1998/namespace".to_string())], &mut elements)?;
    let missing = || CryptoError::new("IndexError", "list index out of range");
    let kd = elements.iter().find(|e| e.element.tag == "keyData").ok_or_else(missing)?.element;
    let di = elements.iter().find(|e| e.element.tag == "dataIntegrity").ok_or_else(missing)?.element;
    let pw = elements
        .iter()
        .find(|e| e.local == "encryptedKey" && e.namespace.as_deref() == Some(PASSWORD_KEY_ENCRYPTOR_NS))
        .ok_or_else(missing)?
        .element;
    let get = |e: &Element, name: &str| crate::xml::resolve_entities(e.attribute(name).unwrap_or(""));
    Ok(AgileEncryptionInfo {
        key_data_salt: b64decode(&get(kd, "saltValue"))?,
        key_data_hash_algorithm: get(kd, "hashAlgorithm"),
        key_data_block_size: py_int(&get(kd, "blockSize"))?,
        encrypted_hmac_key: b64decode(&get(di, "encryptedHmacKey"))?,
        encrypted_hmac_value: b64decode(&get(di, "encryptedHmacValue"))?,
        encrypted_verifier_hash_input: b64decode(&get(pw, "encryptedVerifierHashInput"))?,
        encrypted_verifier_hash_value: b64decode(&get(pw, "encryptedVerifierHashValue"))?,
        encrypted_key_value: b64decode(&get(pw, "encryptedKeyValue"))?,
        spin_value: py_int(&get(pw, "spinCount"))?,
        password_salt: b64decode(&get(pw, "saltValue"))?,
        password_hash_algorithm: get(pw, "hashAlgorithm"),
        password_key_bits: py_int(&get(pw, "keyBits"))?,
    })
}

/// `_parseinfo`: the `EncryptionInfo` stream of an encrypted OOXML package.
pub fn parseinfo(stream: &[u8]) -> Result<EncryptionInfo, CryptoError> {
    let mut r = Reader::new(stream);
    let v_major = r.u16().map_err(|_| CryptoError::unpack(4))?;
    let v_minor = r.u16().map_err(|_| CryptoError::unpack(4))?;
    if v_major == 4 && v_minor == 4 {
        r.seek(8);
        return Ok(EncryptionInfo::Agile(parseinfo_agile(r.read_all())?));
    }
    if (2..=4).contains(&v_major) && v_minor == 2 {
        return Ok(EncryptionInfo::Standard(parseinfo_standard(&mut r)?));
    }
    if (3..=4).contains(&v_major) && v_minor == 3 {
        return Err(CryptoError::decryption("Unsupported EncryptionInfo version (Extensible Encryption)"));
    }
    Err(CryptoError::decryption(format!("Unsupported EncryptionInfo version ({}:{})", v_major, v_minor)))
}
