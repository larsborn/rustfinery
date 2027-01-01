//! Port of `refinery.lib.ole.crypto`: MS-OFFCRYPTO.
//!
//! Decrypts encrypted Microsoft Office documents: ECMA-376 Agile and Standard encryption of
//! OOXML packages (an OLE file with the streams `EncryptionInfo` and `EncryptedPackage`), RC4 and
//! RC4 CryptoAPI encryption of Word 97 documents, RC4, RC4 CryptoAPI and XOR obfuscation of
//! Excel 97 workbooks, and RC4 CryptoAPI encryption of PowerPoint 97 presentations.
//!
//! [`OfficeFile::open`] is the function `OfficeFile` of the reference: it detects the format and
//! returns a handler with `is_encrypted`, `load_key` and `decrypt`. Errors carry the name of the
//! Python exception that the reference raises ([`CryptoError::kind`]).
#![cfg(any(not(office_only), office_crypt))]

pub mod info;
pub mod office97;
pub mod primitives;
pub mod zip;

use std::fmt;

use crate::ole::file::{is_ole_file, OleError, OleFile, OleFileLike};

pub use info::{
    AgileEncryptionInfo, EncryptionHeader, EncryptionInfo, EncryptionVerifier, Rc4CryptoApiInfo, Rc4Info,
    StandardEncryptionInfo,
};
pub use office97::{Doc97File, Ppt97File, Xls97File};
pub use zip::is_zipfile;

/// An exception of the reference: the name of its Python class and its message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CryptoError {
    pub kind: &'static str,
    pub message: String,
}

impl CryptoError {
    pub fn new(kind: &'static str, message: impl Into<String>) -> CryptoError {
        CryptoError { kind, message: message.into() }
    }

    /// `ValueError`
    pub fn value(message: impl Into<String>) -> CryptoError {
        CryptoError::new("ValueError", message)
    }

    /// `DecryptionError`
    pub fn decryption(message: impl Into<String>) -> CryptoError {
        CryptoError::new("DecryptionError", message)
    }

    /// `InvalidKeyError`, a subclass of `DecryptionError`.
    pub fn invalid_key(message: impl Into<String>) -> CryptoError {
        CryptoError::new("InvalidKeyError", message)
    }

    /// `FileFormatError`
    pub fn file_format(message: impl Into<String>) -> CryptoError {
        CryptoError::new("FileFormatError", message)
    }

    /// The `struct.error` of an unpack from too little data.
    pub fn unpack(size: usize) -> CryptoError {
        CryptoError::new("error", format!("unpack requires a buffer of {} bytes", size))
    }

    /// Whether `except DecryptionError` catches the error.
    pub fn is_decryption_error(&self) -> bool {
        matches!(self.kind, "DecryptionError" | "InvalidKeyError")
    }
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CryptoError {}

impl From<OleError> for CryptoError {
    fn from(e: OleError) -> CryptoError {
        let kind = match &e {
            OleError::NotOle(_) => "NotOleFileError",
            OleError::Ole(_) => "OleFileError",
            OleError::Eof(_) => "EOFError",
            OleError::Index(_) => "IndexError",
            OleError::Struct(_) => "error",
            #[allow(unreachable_patterns)]
            _ => "ValueError",
        };
        CryptoError::new(kind, e.message())
    }
}

impl From<CryptoError> for crate::Error {
    fn from(e: CryptoError) -> crate::Error {
        match e.kind {
            "IndexError" => crate::Error::Index(e.message),
            "KeyError" => crate::Error::Key(e.message),
            "NotOleFileError" | "OleFileError" => crate::Error::Io(e.message),
            _ => crate::Error::Value(e.message),
        }
    }
}

pub type CryptoResult<T> = Result<T, CryptoError>;

/// `EncryptionType`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncryptionType {
    Plain,
    Agile,
    Standard,
    Rc4,
    Rc4CryptoApi,
    Xor,
}

impl EncryptionType {
    /// The value of the Python enumeration member.
    pub fn name(self) -> &'static str {
        match self {
            EncryptionType::Plain => "plain",
            EncryptionType::Agile => "agile",
            EncryptionType::Standard => "standard",
            EncryptionType::Rc4 => "rc4",
            EncryptionType::Rc4CryptoApi => "rc4_cryptoapi",
            EncryptionType::Xor => "xor",
        }
    }
}

/// `OOXMLFile`: an encrypted OOXML package, or a plain one (a zip archive).
pub struct OoxmlFile {
    ole: Option<OleFile>,
    pub kind: EncryptionType,
    pub info: Option<EncryptionInfo>,
    key: Option<Vec<u8>>,
}

impl OoxmlFile {
    pub fn new(data: &[u8]) -> CryptoResult<OoxmlFile> {
        if is_ole_file(data) {
            let ole = OleFile::new(data)?;
            if !ole.exists("EncryptionInfo") {
                return Err(CryptoError::file_format("No EncryptionInfo stream found"));
            }
            let stream = ole.openstream("EncryptionInfo")?;
            let info = info::parseinfo(&stream)?;
            let kind = match info {
                EncryptionInfo::Agile(_) => EncryptionType::Agile,
                EncryptionInfo::Standard(_) => EncryptionType::Standard,
            };
            Ok(OoxmlFile { ole: Some(ole), kind, info: Some(info), key: None })
        } else if is_zipfile(data)? {
            Ok(OoxmlFile { ole: None, kind: EncryptionType::Plain, info: None, key: None })
        } else {
            Err(CryptoError::file_format("Unsupported file format"))
        }
    }

    /// The package key after `load_key`.
    pub fn key(&self) -> Option<&[u8]> {
        self.key.as_deref()
    }

    pub fn load_key(&mut self, password: &str) -> CryptoResult<()> {
        if password.is_empty() {
            return Err(CryptoError::decryption("No password specified"));
        }
        match &self.info {
            Some(EncryptionInfo::Agile(info)) => {
                self.key = Some(primitives::agile_makekey_from_password(
                    password,
                    &info.password_salt,
                    info.password_hash(),
                    &info.encrypted_key_value,
                    info.spin_value,
                    info.password_key_bits,
                )?);
            }
            Some(EncryptionInfo::Standard(info)) => {
                self.key = Some(primitives::standard_makekey_from_password(
                    password,
                    info.header.key_size,
                    &info.verifier.salt,
                ));
            }
            None => {}
        }
        Ok(())
    }

    fn decrypt_package(&self) -> CryptoResult<Vec<u8>> {
        let Some(key) = &self.key else {
            return Err(CryptoError::decryption("load_key() must be called before decrypt()"));
        };
        let ole = self.ole.as_ref().expect("an encrypted package is an OLE file");
        match &self.info {
            Some(EncryptionInfo::Agile(info)) => {
                let stream = ole.openstream("EncryptedPackage")?;
                primitives::agile_decrypt(key, &info.key_data_salt, info.key_data_hash(), &stream)
            }
            Some(EncryptionInfo::Standard(_)) => {
                let stream = ole.openstream("EncryptedPackage")?;
                primitives::standard_decrypt(key, &stream)
            }
            None => Err(CryptoError::decryption(format!("Unsupported encryption type: {:?}", self.kind))),
        }
    }

    /// Decrypts the package. Python writes the result to the output before it checks that it
    /// is a zip archive; the partial result of an `InvalidKeyError` is returned with it.
    pub fn decrypt(&self) -> Result<Vec<u8>, (CryptoError, Option<Vec<u8>>)> {
        if self.kind == EncryptionType::Plain {
            return Err((CryptoError::decryption("Document is not encrypted"), None));
        }
        let output = self.decrypt_package().map_err(|e| (e, None))?;
        match is_zipfile(&output) {
            Ok(true) => Ok(output),
            Ok(false) => Err((CryptoError::invalid_key("The file could not be decrypted with this password"), Some(output))),
            Err(e) => Err((e, Some(output))),
        }
    }

    pub fn is_encrypted(&self) -> bool {
        self.kind != EncryptionType::Plain
    }
}

/// The handler that `OfficeFile` returns for a document.
pub enum OfficeFile {
    Ooxml(OoxmlFile),
    Doc97(Doc97File),
    Xls97(Xls97File),
    Ppt97(Ppt97File),
}

impl OfficeFile {
    /// `OfficeFile(file)`: detects the format of an Office document.
    pub fn open(data: &[u8]) -> CryptoResult<OfficeFile> {
        if is_ole_file(data) {
            let ole = OleFile::new(data)?;
            if ole.exists("EncryptionInfo") {
                return Ok(OfficeFile::Ooxml(OoxmlFile::new(data)?));
            }
            if ole.exists("wordDocument") {
                return Ok(OfficeFile::Doc97(Doc97File::new(ole)?));
            }
            if ole.exists("Workbook") {
                return Ok(OfficeFile::Xls97(Xls97File::new(ole)));
            }
            if ole.exists("PowerPoint Document") {
                return Ok(OfficeFile::Ppt97(Ppt97File::new(ole)));
            }
            Err(CryptoError::file_format("Unrecognized OLE file format"))
        } else if is_zipfile(data)? {
            Ok(OfficeFile::Ooxml(OoxmlFile::new(data)?))
        } else {
            Err(CryptoError::file_format("Unsupported file format"))
        }
    }

    /// The name of the Python handler class.
    pub fn class_name(&self) -> &'static str {
        match self {
            OfficeFile::Ooxml(_) => "OOXMLFile",
            OfficeFile::Doc97(_) => "Doc97File",
            OfficeFile::Xls97(_) => "Xls97File",
            OfficeFile::Ppt97(_) => "Ppt97File",
        }
    }

    pub fn is_encrypted(&self) -> CryptoResult<bool> {
        match self {
            OfficeFile::Ooxml(f) => Ok(f.is_encrypted()),
            OfficeFile::Doc97(f) => Ok(f.is_encrypted()),
            OfficeFile::Xls97(f) => f.is_encrypted(),
            OfficeFile::Ppt97(f) => f.is_encrypted(),
        }
    }

    pub fn load_key(&mut self, password: &str) -> CryptoResult<()> {
        match self {
            OfficeFile::Ooxml(f) => f.load_key(password),
            OfficeFile::Doc97(f) => f.load_key(password),
            OfficeFile::Xls97(f) => f.load_key(password),
            OfficeFile::Ppt97(f) => f.load_key(password),
        }
    }

    /// The encryption type that `load_key` found; `None` where Python has `None`.
    pub fn encryption_type(&self) -> Option<EncryptionType> {
        match self {
            OfficeFile::Ooxml(f) => Some(f.kind),
            OfficeFile::Doc97(f) => f.kind,
            OfficeFile::Xls97(f) => f.kind,
            OfficeFile::Ppt97(f) => f.kind,
        }
    }

    /// `decrypt(outfile)`: the decrypted document. For an error that Python raises after it
    /// wrote to the output, the second member of the error is what it wrote.
    pub fn decrypt(&self) -> Result<Vec<u8>, (CryptoError, Option<Vec<u8>>)> {
        match self {
            OfficeFile::Ooxml(f) => f.decrypt(),
            OfficeFile::Doc97(f) => f.decrypt().map_err(|e| (e, None)),
            OfficeFile::Xls97(f) => f.decrypt().map_err(|e| (e, None)),
            OfficeFile::Ppt97(f) => f.decrypt().map_err(|e| (e, None)),
        }
    }
}
