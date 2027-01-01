//! The binary formats of Office 97-2003: `Doc97File`, `Xls97File` and `Ppt97File`.

use indexmap::IndexMap;

use crate::ole::file::{OleFile, OleFileLike};

use super::info::{parse_header_rc4, parse_header_rc4_cryptoapi, Reader};
use super::primitives::{self, Plain};
use super::{CryptoError, CryptoResult, EncryptionType};

fn no_password() -> CryptoError {
    CryptoError::decryption("No password specified")
}

fn no_key() -> CryptoError {
    CryptoError::decryption("load_key() must be called before decrypt()")
}

fn failed_verify() -> CryptoError {
    CryptoError::invalid_key("Failed to verify password")
}

/// `struct.unpack_from` of a value of `size` bytes at `offset`.
fn unpack_from(data: &[u8], offset: usize, size: usize) -> CryptoResult<u64> {
    if data.len() < offset + size {
        return Err(CryptoError::new(
            "error",
            format!(
                "unpack_from requires a buffer of at least {} bytes for unpacking {} bytes at offset {} (actual buffer size is {})",
                offset + size,
                size,
                offset,
                data.len()
            ),
        ));
    }
    let mut value = 0u64;
    for k in (0..size).rev() {
        value = (value << 8) | data[offset + k] as u64;
    }
    Ok(value)
}

/// `bytearray[start:stop] = data`
fn slice_assign(target: &mut Vec<u8>, start: usize, stop: usize, data: &[u8]) {
    let len = target.len();
    let a = start.min(len);
    let b = stop.min(len).max(a);
    target.splice(a..b, data.iter().copied());
}

/// The version of an encryption header in a table stream or record.
fn read_version(r: &mut Reader) -> CryptoResult<(u16, u16)> {
    let raw = r.read(4);
    if raw.len() < 4 {
        return Err(CryptoError::unpack(4));
    }
    Ok((u16::from_le_bytes([raw[0], raw[1]]), u16::from_le_bytes([raw[2], raw[3]])))
}

/// The result of verifying a password against an RC4 or RC4 CryptoAPI header.
struct Verified {
    kind: EncryptionType,
    salt: Vec<u8>,
    key_size: u32,
}

/// The RC4 and RC4 CryptoAPI branch that `Doc97File` and `Xls97File` share.
fn verify_rc4_header(password: &str, r: &mut Reader) -> CryptoResult<Verified> {
    let (v_major, v_minor) = read_version(r)?;
    if v_major == 1 && v_minor == 1 {
        let info = parse_header_rc4(r);
        if primitives::rc4_verifypw(password, &info.salt, &info.encrypted_verifier, &info.encrypted_verifier_hash)? {
            return Ok(Verified { kind: EncryptionType::Rc4, salt: info.salt, key_size: 0 });
        }
        return Err(failed_verify());
    }
    if (2..=4).contains(&v_major) && v_minor == 2 {
        let info = parse_header_rc4_cryptoapi(r)?;
        if primitives::rc4api_verifypw(
            password,
            &info.salt,
            info.key_size as i128,
            &info.encrypted_verifier,
            &info.encrypted_verifier_hash,
        )? {
            return Ok(Verified { kind: EncryptionType::Rc4CryptoApi, salt: info.salt, key_size: info.key_size });
        }
        return Err(failed_verify());
    }
    Err(CryptoError::decryption("Unsupported encryption method"))
}

/// `FibBase`: the fields of the file information block that encryption uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FibBase {
    pub w_ident: u16,
    pub n_fib: u16,
    pub f_encrypted: bool,
    pub f_which_tbl_stm: bool,
    pub f_obfuscation: bool,
    pub i_key: u32,
}

/// `_parse_fib_base`
pub fn parse_fib_base(data: &[u8]) -> CryptoResult<FibBase> {
    let w_ident = unpack_from(data, 0, 2)? as u16;
    let n_fib = unpack_from(data, 2, 2)? as u16;
    let bits = unpack_from(data, 10, 2)? as u16;
    let i_key = unpack_from(data, 14, 4)? as u32;
    Ok(FibBase {
        w_ident,
        n_fib,
        f_encrypted: (bits >> 8) & 1 == 1,
        f_which_tbl_stm: (bits >> 9) & 1 == 1,
        f_obfuscation: (bits >> 15) & 1 == 1,
        i_key,
    })
}

/// `Doc97File`: a Word 97 document.
pub struct Doc97File {
    ole: OleFile,
    pub fib: FibBase,
    pub kind: Option<EncryptionType>,
    key: Option<String>,
    salt: Option<Vec<u8>>,
    key_size: u32,
}

impl Doc97File {
    pub fn new(ole: OleFile) -> CryptoResult<Doc97File> {
        let stream = ole.openstream("wordDocument")?;
        let fib = parse_fib_base(&stream[..stream.len().min(32)])?;
        Ok(Doc97File { ole, fib, kind: None, key: None, salt: None, key_size: 0 })
    }

    fn table_name(&self) -> &'static str {
        if self.fib.f_which_tbl_stm {
            "1Table"
        } else {
            "0Table"
        }
    }

    pub fn load_key(&mut self, password: &str) -> CryptoResult<()> {
        if password.is_empty() {
            return Err(no_password());
        }
        if !self.fib.f_encrypted {
            return Err(CryptoError::decryption("File is not encrypted"));
        }
        if self.fib.f_obfuscation {
            return Err(CryptoError::decryption("XOR obfuscation in DOC is not supported"));
        }
        let table = self.ole.openstream(self.table_name())?;
        let verified = verify_rc4_header(password, &mut Reader::new(&table))?;
        self.kind = Some(verified.kind);
        self.key = Some(password.to_string());
        self.salt = Some(verified.salt);
        if verified.kind == EncryptionType::Rc4CryptoApi {
            self.key_size = verified.key_size;
        }
        Ok(())
    }

    fn decrypt_stream(&self, name: &str) -> CryptoResult<Vec<u8>> {
        let (Some(key), Some(salt)) = (&self.key, &self.salt) else {
            return Err(no_key());
        };
        let stream = self.ole.openstream(name)?;
        if self.kind == Some(EncryptionType::Rc4) {
            primitives::rc4_decrypt(key, salt, &stream, 0x200)
        } else {
            primitives::rc4api_decrypt(key, salt, self.key_size as i128, &stream, 0x200, 0)
        }
    }

    pub fn decrypt(&self) -> CryptoResult<Vec<u8>> {
        const FIB_LENGTH: usize = 0x44;
        let word = self.ole.openstream("wordDocument")?;
        let fib_raw = &word[..word.len().min(FIB_LENGTH)];
        let mut word_doc = fib_raw.to_vec();
        let bits = unpack_from(&word_doc, 10, 2)? as u16 & !(1 << 8) & !(1 << 15);
        word_doc[10..12].copy_from_slice(&bits.to_le_bytes());
        word_doc[14..18].copy_from_slice(&[0; 4]);
        let dec_wd = self.decrypt_stream("wordDocument")?;
        word_doc.extend_from_slice(&dec_wd[dec_wd.len().min(FIB_LENGTH)..]);
        let table = self.decrypt_stream(self.table_name())?;
        let data = if self.ole.exists("Data") { Some(self.decrypt_stream("Data")?) } else { None };
        let mut out = self.ole.clone();
        out.write_stream("wordDocument", &word_doc)?;
        out.write_stream(self.table_name(), &table)?;
        if let Some(data) = data {
            out.write_stream("Data", &data)?;
        }
        Ok(out.into_data())
    }

    pub fn is_encrypted(&self) -> bool {
        self.fib.f_encrypted
    }
}

const BIFF_BOF: u16 = 2057;
const BIFF_FILEPASS: u16 = 47;
const BIFF_BOUNDSHEET8: u16 = 133;
const NOT_OBFUSCATED: [u16; 7] = [BIFF_BOF, BIFF_FILEPASS, 404, 405, 225, 406, 312];

/// The first record of a workbook stream must be a BOF record; returns whether it is, after
/// skipping it.
fn skip_bof(r: &mut Reader) -> CryptoResult<bool> {
    let num = r.u16()?;
    if num != BIFF_BOF {
        return Ok(false);
    }
    let size = r.u16()?;
    r.read(size as usize);
    Ok(true)
}

/// `Xls97File`: an Excel 97 workbook.
pub struct Xls97File {
    ole: OleFile,
    pub kind: Option<EncryptionType>,
    key: Option<String>,
    salt: Option<Vec<u8>>,
    key_size: u32,
}

impl Xls97File {
    pub fn new(ole: OleFile) -> Xls97File {
        Xls97File { ole, kind: None, key: None, salt: None, key_size: 0 }
    }

    pub fn load_key(&mut self, password: &str) -> CryptoResult<()> {
        if password.is_empty() {
            return Err(no_password());
        }
        let workbook = self.ole.openstream("Workbook")?;
        let mut r = Reader::new(&workbook);
        if !skip_bof(&mut r)? {
            return Err(CryptoError::file_format("Invalid Workbook stream"));
        }
        let size = loop {
            let h = r.read(4);
            if h.len() < 4 {
                return Err(CryptoError::decryption("Record not found"));
            }
            let num = u16::from_le_bytes([h[0], h[1]]);
            let size = u16::from_le_bytes([h[2], h[3]]);
            if num == BIFF_FILEPASS {
                break size;
            }
            r.read(size as usize);
        };
        let enc_type = r.u16()?;
        let enc_info = r.read((size as usize).saturating_sub(2));
        let mut info = Reader::new(enc_info);
        match enc_type {
            0 => {
                let raw = info.read(4);
                if raw.len() < 4 {
                    return Err(CryptoError::unpack(4));
                }
                let verification_bytes = u16::from_le_bytes([raw[2], raw[3]]);
                if primitives::xor_verifypw(password, verification_bytes as u32) {
                    self.kind = Some(EncryptionType::Xor);
                    self.key = Some(password.to_string());
                } else {
                    return Err(failed_verify());
                }
            }
            1 => {
                let verified = verify_rc4_header(password, &mut info)?;
                self.kind = Some(verified.kind);
                self.key = Some(password.to_string());
                self.salt = Some(verified.salt);
                if verified.kind == EncryptionType::Rc4CryptoApi {
                    self.key_size = verified.key_size;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// `_read_workbook_records`: the map of plain bytes and the bytes to decrypt.
    fn read_workbook_records(&self) -> CryptoResult<(Vec<Plain>, Vec<u8>)> {
        let workbook = self.ole.openstream("Workbook")?;
        let mut r = Reader::new(&workbook);
        let mut plain = Vec::new();
        let mut encrypted = Vec::new();
        loop {
            let h = r.read(4);
            if h.len() < 4 {
                break;
            }
            let num = u16::from_le_bytes([h[0], h[1]]);
            let size = u16::from_le_bytes([h[2], h[3]]) as usize;
            let record = r.read(size);
            if num == BIFF_FILEPASS {
                plain.extend([0, 0].iter().chain(&(size as u16).to_le_bytes()).map(|b| Plain::Byte(*b)));
                plain.extend(std::iter::repeat(Plain::Byte(0)).take(size));
                encrypted.extend(std::iter::repeat(0).take(4 + size));
            } else if NOT_OBFUSCATED.contains(&num) {
                plain.extend(h.iter().map(|b| Plain::Byte(*b)));
                plain.extend(record.iter().map(|b| Plain::Byte(*b)));
                encrypted.extend(std::iter::repeat(0).take(4 + size));
            } else if num == BIFF_BOUNDSHEET8 {
                plain.extend(h.iter().map(|b| Plain::Byte(*b)));
                plain.extend(record[..record.len().min(4)].iter().map(|b| Plain::Byte(*b)));
                plain.extend(std::iter::repeat(Plain::Sheet).take(size.saturating_sub(4)));
                encrypted.extend([0; 8]);
                encrypted.extend_from_slice(&record[record.len().min(4)..]);
            } else {
                plain.extend(h.iter().map(|b| Plain::Byte(*b)));
                plain.extend(std::iter::repeat(Plain::Encrypted).take(size));
                encrypted.extend([0; 4]);
                encrypted.extend_from_slice(record);
            }
        }
        Ok((plain, encrypted))
    }

    pub fn decrypt(&self) -> CryptoResult<Vec<u8>> {
        let Some(key) = &self.key else {
            return Err(no_key());
        };
        let (plain, encrypted) = self.read_workbook_records()?;
        let mut dec = match self.kind {
            Some(EncryptionType::Rc4) => {
                let salt = self.salt.as_ref().ok_or_else(no_key)?;
                primitives::rc4_decrypt(key, salt, &encrypted, 1024)?
            }
            Some(EncryptionType::Rc4CryptoApi) => {
                let salt = self.salt.as_ref().ok_or_else(no_key)?;
                primitives::rc4api_decrypt(key, salt, self.key_size as i128, &encrypted, 1024, 0)?
            }
            Some(EncryptionType::Xor) => primitives::xor_decrypt(key, &encrypted, &plain)?,
            other => {
                let name = match other {
                    Some(kind) => format!("EncryptionType.{}", kind.name().to_uppercase()),
                    None => "None".to_string(),
                };
                return Err(CryptoError::decryption(format!("Unsupported encryption type: {}", name)));
            }
        };
        let mut cursor = 0usize;
        for p in &plain {
            match p {
                Plain::Byte(b) => {
                    if cursor < dec.len() {
                        dec[cursor] = *b;
                    } else {
                        dec.push(*b);
                    }
                    cursor += 1;
                }
                _ => cursor = (cursor + 1).min(dec.len()),
            }
        }
        let mut out = self.ole.clone();
        out.write_stream("Workbook", &dec)?;
        Ok(out.into_data())
    }

    pub fn is_encrypted(&self) -> CryptoResult<bool> {
        let workbook = self.ole.openstream("Workbook")?;
        let mut r = Reader::new(&workbook);
        if !skip_bof(&mut r)? {
            return Ok(false);
        }
        loop {
            let h = r.read(4);
            if h.len() < 4 {
                return Ok(false);
            }
            let num = u16::from_le_bytes([h[0], h[1]]);
            let size = u16::from_le_bytes([h[2], h[3]]);
            if num == BIFF_FILEPASS {
                return Ok(true);
            }
            r.read(size as usize);
        }
    }
}

/// `RecordHeader` of a PowerPoint record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordHeader {
    pub rec_ver: u16,
    pub rec_instance: u16,
    pub rec_type: u16,
    pub rec_len: u32,
}

impl RecordHeader {
    pub fn parse(data: &[u8]) -> CryptoResult<RecordHeader> {
        let buf = unpack_from(data, 0, 2)? as u16;
        let rec_type = unpack_from(data, 2, 2)? as u16;
        let rec_len = unpack_from(data, 4, 4)? as u32;
        Ok(RecordHeader { rec_ver: buf & 0xF, rec_instance: (buf >> 4) & 0xFFF, rec_type, rec_len })
    }

    /// `_pack_record_header`; a negative length cannot be packed.
    fn pack(&self, rec_len: i64) -> CryptoResult<Vec<u8>> {
        if !(0..=u32::MAX as i64).contains(&rec_len) {
            return Err(CryptoError::new("error", "argument out of range"));
        }
        let buf = (self.rec_ver & 0xF) | ((self.rec_instance & 0xFFF) << 4);
        let mut out = buf.to_le_bytes().to_vec();
        out.extend(self.rec_type.to_le_bytes());
        out.extend((rec_len as u32).to_le_bytes());
        Ok(out)
    }
}

/// `CurrentUserAtom`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CurrentUserAtom {
    pub rh: RecordHeader,
    pub size: u32,
    pub header_token: u32,
    pub offset_to_current_edit: u32,
    pub len_user_name: u16,
    pub doc_file_version: u16,
    pub major_version: u8,
    pub minor_version: u8,
    pub unused: Vec<u8>,
    pub ansi_user_name: Vec<u8>,
    pub rel_version: u32,
    pub unicode_user_name: Vec<u8>,
}

impl CurrentUserAtom {
    pub fn parse(data: &[u8]) -> CryptoResult<CurrentUserAtom> {
        let mut r = Reader::new(data);
        let rh = RecordHeader::parse(r.read(8))?;
        let size = r.u32()?;
        let header_token = r.u32()?;
        let offset_to_current_edit = r.u32()?;
        let len_user_name = r.u16()?;
        let doc_file_version = r.u16()?;
        let versions = r.read(2);
        if versions.len() < 2 {
            return Err(CryptoError::unpack(2));
        }
        let unused = r.read(2).to_vec();
        let ansi_user_name = r.read(len_user_name as usize).to_vec();
        let rel = r.read(4);
        let rel_version = if rel.len() == 4 { u32::from_le_bytes(rel.try_into().unwrap()) } else { 0 };
        let unicode_user_name = r.read(2 * len_user_name as usize).to_vec();
        Ok(CurrentUserAtom {
            rh,
            size,
            header_token,
            offset_to_current_edit,
            len_user_name,
            doc_file_version,
            major_version: versions[0],
            minor_version: versions[1],
            unused,
            ansi_user_name,
            rel_version,
            unicode_user_name,
        })
    }

    pub fn pack(&self) -> CryptoResult<Vec<u8>> {
        let mut out = self.rh.pack(self.rh.rec_len as i64)?;
        out.extend(self.size.to_le_bytes());
        out.extend(self.header_token.to_le_bytes());
        out.extend(self.offset_to_current_edit.to_le_bytes());
        out.extend(self.len_user_name.to_le_bytes());
        out.extend(self.doc_file_version.to_le_bytes());
        out.push(self.major_version);
        out.push(self.minor_version);
        out.extend(&self.unused);
        out.extend(&self.ansi_user_name);
        out.extend(self.rel_version.to_le_bytes());
        out.extend(&self.unicode_user_name);
        Ok(out)
    }
}

/// `UserEditAtom`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserEditAtom {
    pub rh: RecordHeader,
    pub last_slide_id_ref: u32,
    pub version: u16,
    pub minor_version: u8,
    pub major_version: u8,
    pub offset_last_edit: u32,
    pub offset_persist_directory: u32,
    pub doc_persist_id_ref: u32,
    pub persist_id_seed: u32,
    pub last_view: u16,
    pub unused: Vec<u8>,
    pub encrypt_session_persist_id_ref: Option<u32>,
}

impl UserEditAtom {
    pub fn parse(r: &mut Reader) -> CryptoResult<UserEditAtom> {
        let rh = RecordHeader::parse(r.read(8))?;
        let last_slide_id_ref = r.u32()?;
        let version = r.u16()?;
        let versions = r.read(2);
        if versions.len() < 2 {
            return Err(CryptoError::unpack(2));
        }
        let offset_last_edit = r.u32()?;
        let offset_persist_directory = r.u32()?;
        let doc_persist_id_ref = r.u32()?;
        let persist_id_seed = r.u32()?;
        let last_view = r.u16()?;
        let unused = r.read(2).to_vec();
        let buf = r.read(4);
        let encrypt_session_persist_id_ref =
            if buf.len() == 4 { Some(u32::from_le_bytes(buf.try_into().unwrap())) } else { None };
        Ok(UserEditAtom {
            rh,
            last_slide_id_ref,
            version,
            minor_version: versions[0],
            major_version: versions[1],
            offset_last_edit,
            offset_persist_directory,
            doc_persist_id_ref,
            persist_id_seed,
            last_view,
            unused,
            encrypt_session_persist_id_ref,
        })
    }

    fn pack(&self, rec_len: i64) -> CryptoResult<Vec<u8>> {
        let mut out = self.rh.pack(rec_len)?;
        out.extend(self.last_slide_id_ref.to_le_bytes());
        out.extend(self.version.to_le_bytes());
        out.push(self.minor_version);
        out.push(self.major_version);
        out.extend(self.offset_last_edit.to_le_bytes());
        out.extend(self.offset_persist_directory.to_le_bytes());
        out.extend(self.doc_persist_id_ref.to_le_bytes());
        out.extend(self.persist_id_seed.to_le_bytes());
        out.extend(self.last_view.to_le_bytes());
        out.extend(&self.unused);
        if let Some(r) = self.encrypt_session_persist_id_ref {
            out.extend(r.to_le_bytes());
        }
        Ok(out)
    }
}

/// `PersistDirectoryEntry`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistDirectoryEntry {
    pub persist_id: u32,
    pub c_persist: i64,
    pub rg_persist_offset: Vec<u32>,
}

/// `PersistDirectoryAtom`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistDirectoryAtom {
    pub rh: RecordHeader,
    pub entries: Vec<PersistDirectoryEntry>,
}

impl PersistDirectoryAtom {
    pub fn parse(r: &mut Reader) -> CryptoResult<PersistDirectoryAtom> {
        let rh = RecordHeader::parse(r.read(8))?;
        let raw = r.read(rh.rec_len as usize);
        let mut blob = Reader::new(raw);
        let mut entries = Vec::new();
        let mut pos = 0u64;
        while pos < rh.rec_len as u64 {
            let buf = blob.u32()?;
            let persist_id = buf & 0xFFFFF;
            let c_persist = (buf >> 20) & 0xFFF;
            let mut offsets = Vec::with_capacity(c_persist as usize);
            for _ in 0..c_persist {
                offsets.push(blob.u32()?);
            }
            pos += 4 + 4 * offsets.len() as u64;
            entries.push(PersistDirectoryEntry { persist_id, c_persist: c_persist as i64, rg_persist_offset: offsets });
        }
        Ok(PersistDirectoryAtom { rh, entries })
    }

    fn pack(&self) -> CryptoResult<Vec<u8>> {
        let mut out = self.rh.pack(self.rh.rec_len as i64)?;
        for entry in &self.entries {
            let buf = (entry.persist_id & 0xFFFFF) | (((entry.c_persist & 0xFFF) as u32) << 20);
            out.extend(buf.to_le_bytes());
            for v in &entry.rg_persist_offset {
                out.extend(v.to_le_bytes());
            }
        }
        Ok(out)
    }
}

/// `_construct_persist_object_directory`: persist id to stream offset, in the order of Python's
/// dictionary.
pub fn construct_persist_object_directory(cu: &[u8], ppt: &[u8]) -> CryptoResult<IndexMap<u64, u32>> {
    let cu = CurrentUserAtom::parse(cu)?;
    let mut r = Reader::new(ppt);
    r.seek(cu.offset_to_current_edit as u64);
    let uea = UserEditAtom::parse(&mut r)?;
    r.seek(uea.offset_persist_directory as u64);
    let pda = PersistDirectoryAtom::parse(&mut r)?;
    let mut directory = IndexMap::new();
    for entry in &pda.entries {
        for (i, offset) in entry.rg_persist_offset.iter().enumerate() {
            directory.insert(entry.persist_id as u64 + i as u64, *offset);
        }
    }
    Ok(directory)
}

/// `Ppt97File`: a PowerPoint 97 presentation.
pub struct Ppt97File {
    ole: OleFile,
    pub kind: Option<EncryptionType>,
    key: Option<String>,
    salt: Option<Vec<u8>>,
    key_size: u32,
}

impl Ppt97File {
    pub fn new(ole: OleFile) -> Ppt97File {
        Ppt97File { ole, kind: None, key: None, salt: None, key_size: 0 }
    }

    pub fn load_key(&mut self, password: &str) -> CryptoResult<()> {
        if password.is_empty() {
            return Err(no_password());
        }
        let cu_stream = self.ole.openstream("Current User")?;
        let ppt_stream = self.ole.openstream("PowerPoint Document")?;
        let pod = construct_persist_object_directory(&cu_stream, &ppt_stream)?;
        let cu = CurrentUserAtom::parse(&cu_stream)?;
        let mut r = Reader::new(&ppt_stream);
        r.seek(cu.offset_to_current_edit as u64);
        let uea = UserEditAtom::parse(&mut r)?;
        let Some(reference) = uea.encrypt_session_persist_id_ref else {
            return Err(CryptoError::decryption("PowerPoint file has no encryption session reference"));
        };
        let Some(&crypt_offset) = pod.get(&(reference as u64)) else {
            return Err(CryptoError::new("KeyError", reference.to_string()));
        };
        r.seek(crypt_offset as u64);
        let rh = RecordHeader::parse(r.read(8))?;
        let crypt_data = r.read(rh.rec_len as usize);
        let mut enc_info = Reader::new(crypt_data);
        let (v_major, v_minor) = read_version(&mut enc_info)?;
        if !((2..=4).contains(&v_major) && v_minor == 2) {
            return Err(CryptoError::decryption("Unsupported PPT encryption version"));
        }
        let info = parse_header_rc4_cryptoapi(&mut enc_info)?;
        if primitives::rc4api_verifypw(
            password,
            &info.salt,
            info.key_size as i128,
            &info.encrypted_verifier,
            &info.encrypted_verifier_hash,
        )? {
            self.kind = Some(EncryptionType::Rc4CryptoApi);
            self.key = Some(password.to_string());
            self.salt = Some(info.salt);
            self.key_size = info.key_size;
            Ok(())
        } else {
            Err(failed_verify())
        }
    }

    pub fn decrypt(&self) -> CryptoResult<Vec<u8>> {
        let (Some(key), Some(salt)) = (&self.key, &self.salt) else {
            return Err(no_key());
        };
        let cu_stream = self.ole.openstream("Current User")?;
        let ppt_stream = self.ole.openstream("PowerPoint Document")?;
        let cu_atom = CurrentUserAtom::parse(&cu_stream)?;
        let mut cu_new = cu_atom.clone();
        cu_new.header_token = 0xE391C05F;
        let cu_buf = cu_new.pack()?;

        let mut dec = ppt_stream.clone();
        let mut r = Reader::new(&ppt_stream);
        r.seek(cu_atom.offset_to_current_edit as u64);
        let uea = UserEditAtom::parse(&mut r)?;
        let mut uea_new = uea.clone();
        uea_new.encrypt_session_persist_id_ref = Some(0);
        let uea_bytes = uea_new.pack(uea.rh.rec_len as i64 - 4)?;
        let offset = cu_atom.offset_to_current_edit as usize;
        slice_assign(&mut dec, offset, offset + uea_bytes.len(), &uea_bytes);

        r.seek(uea.offset_persist_directory as u64);
        let pda = PersistDirectoryAtom::parse(&mut r)?;
        let Some(first) = pda.entries.first() else {
            return Err(CryptoError::new("IndexError", "list index out of range"));
        };
        let mut first = first.clone();
        first.c_persist -= 1;
        let pda_new = PersistDirectoryAtom { rh: pda.rh, entries: vec![first] };
        let pda_bytes = pda_new.pack()?;
        let offset = uea.offset_persist_directory as usize;
        slice_assign(&mut dec, offset, offset + pda_bytes.len(), &pda_bytes);

        let pod = construct_persist_object_directory(&cu_buf, &ppt_stream)?;
        let items: Vec<(u64, u32)> = pod.into_iter().collect();
        let key_size = self.key_size as i128;
        for (i, &(persist_id, offset)) in items.iter().enumerate() {
            let offset = offset as usize;
            let header = &dec[offset.min(dec.len())..offset.saturating_add(8).min(dec.len())];
            let rh = RecordHeader::parse(header)?;
            if rh.rec_type == 0x2F14 {
                let end = offset as u64 + 8 + rh.rec_len as u64;
                if end > dec.len() as u64 {
                    return Err(CryptoError::new("BufferError", "Existing exports of data: object cannot be re-sized"));
                }
                dec[offset..end as usize].fill(0);
                continue;
            }
            if rh.rec_type == 0x0FF5 || rh.rec_type == 0x1772 {
                continue;
            }
            let stop: i128 = match items.get(i + 1) {
                Some(&(_, next)) => next as i128,
                None => dec.len() as i128,
            };
            let rec_len = stop - offset as i128 - 8;
            let end = (stop.max(0) as usize).min(dec.len()).max(offset);
            let blocksize = key_size * ((8 + rec_len).div_euclid(key_size) + 1);
            let decrypted =
                primitives::rc4api_decrypt(key, salt, key_size, &dec[offset..end], blocksize, persist_id as u32)?;
            dec[offset..offset + decrypted.len()].copy_from_slice(&decrypted);
        }

        let mut out = self.ole.clone();
        let cu_size = out.get_size("Current User")?;
        let mut cu_padded = cu_buf;
        if (cu_padded.len() as u64) < cu_size {
            cu_padded.resize(cu_size as usize, 0);
        }
        out.write_stream("Current User", &cu_padded)?;
        out.write_stream("PowerPoint Document", &dec)?;
        Ok(out.into_data())
    }

    pub fn is_encrypted(&self) -> CryptoResult<bool> {
        let cu_stream = self.ole.openstream("Current User")?;
        let cu = CurrentUserAtom::parse(&cu_stream)?;
        let ppt_stream = self.ole.openstream("PowerPoint Document")?;
        let mut r = Reader::new(&ppt_stream);
        r.seek(cu.offset_to_current_edit as u64);
        let uea = UserEditAtom::parse(&mut r)?;
        Ok(uea.rh.rec_len == 0x20)
    }
}
