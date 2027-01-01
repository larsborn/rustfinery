//! File type information of a buffer: mime type, file extension and a description. A port of
//! `refinery.lib.mime` and `refinery.lib.magic`.

use super::bz2::bz2_peek;
use super::inflate::gzip_peek;
use super::{get_pe_type, get_structured_data_type, try_get_pe_type, try_get_structured_data_type, FILE_TYPE_MAP};
use crate::error::{Error, Result};

/// What the magic database knows about a buffer: `MagicType` of `refinery.lib.magic`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MagicType {
    pub mime: String,
    pub description: String,
}

/// The answer of the magic database for a buffer: `magicparse` of `refinery.lib.magic`.
///
/// The reference asks the database of `pure_magic_rs`, a re-implementation of libmagic with
/// several thousand rules. That database is not part of this crate; the function returns what
/// the reference returns when the database has no answer: the mime type of arbitrary binary
/// data and the description `data`. `FileMagicInfo` then relies on the format detection of this
/// module alone.
///
/// `pure_magic_rs` is the Python binding of the Rust crates `pure-magic` and `magic-db`. With
/// them as dependencies (versions 0.5.2 and 0.7.2 are the ones of the reference), this body
/// returns exactly what the reference returns (see `temp/id/magicprobe`):
///
/// ```text
/// static DB: OnceLock<pure_magic::MagicDb> = OnceLock::new();
/// let db = DB.get_or_init(|| magic_db::load().expect("the embedded database loads"));
/// match db.best_magic_slice(data, None) {
///     Ok(magic) => MagicType { mime: magic.mime_type().into(), description: magic.message() },
///     Err(_) => fallback,
/// }
/// ```
///
/// That is what happens with the Cargo feature `magic`; without it, this is `magicparse_fallback`.
pub fn magicparse(data: &[u8]) -> MagicType {
    #[cfg(feature = "magic")]
    {
        static DB: std::sync::OnceLock<Option<pure_magic::MagicDb>> = std::sync::OnceLock::new();
        if let Some(db) = DB.get_or_init(|| magic_db::load().ok()) {
            if let Ok(magic) = db.best_magic_slice(data, None) {
                return MagicType { mime: magic.mime_type().into(), description: magic.message() };
            }
        }
    }
    magicparse_fallback(data)
}

/// What the reference makes of a buffer for which the magic database has no answer.
pub fn magicparse_fallback(_data: &[u8]) -> MagicType {
    MagicType { mime: "application/octet-stream".into(), description: "data".into() }
}

/// The file extension of a mime type according to `FileTypeMap`, or the default.
pub fn file_extension<'a>(mime: &str, default: &'a str) -> &'a str {
    FILE_TYPE_MAP.iter().find(|(m, _)| *m == mime).map_or(default, |(_, e)| *e)
}

/// File type information of a buffer: `FileMagicInfo` of the reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileMagicInfo {
    /// The file extension without a dot; `bin` for unknown data. The content of a gzip or
    /// bzip2 stream adds its own extension in front, like `tar.gz`.
    pub extension: String,
    /// A human-readable description; the meta variable `magic`.
    pub description: String,
    pub mime: String,
    /// Whether the buffer is data without a known format.
    pub blob: bool,
}

const GZIP_PEEK_MAXIMUM: usize = 1024;
const GZIP_PEEK_MINIMUM: usize = 64;
const GZIP_DC_CHUNK_LEN: usize = 16;
const MAXIMUM_NESTING: usize = 100;

impl FileMagicInfo {
    /// The file type information of a buffer, with the extension `bin` for unknown data, and
    /// with a look into compressed streams.
    pub fn new(data: &[u8]) -> FileMagicInfo {
        FileMagicInfo::with(data, "bin", true)
    }

    /// The file type information of a buffer. Unknown data gets the extension `default`. With
    /// `decompress`, the start of a gzip or bzip2 stream is decompressed and the extension of
    /// its content is put in front of the extension.
    pub fn with(data: &[u8], default: &str, decompress: bool) -> FileMagicInfo {
        // PYTHON_BUGS.md: the reference raises for some truncated headers; here they are data
        // of no known format, or whatever a later check makes of them.
        match FileMagicInfo::build(data, default, decompress, false, 0, &magicparse) {
            Ok(info) => info,
            Err(_) => unreachable!("the lenient checks do not fail"),
        }
    }

    /// `with`, with the failures of the reference: the error of the format check that fails on
    /// a truncated header, see `try_get_structured_data_type`.
    pub fn try_with(data: &[u8], default: &str, decompress: bool) -> Result<FileMagicInfo> {
        FileMagicInfo::build(data, default, decompress, true, 0, &magicparse)
    }

    /// `with`, asking the given magic database instead of `magicparse`; the database is also
    /// asked for the content of compressed streams.
    pub fn with_database(
        data: &[u8],
        default: &str,
        decompress: bool,
        magic: &dyn Fn(&[u8]) -> MagicType,
    ) -> FileMagicInfo {
        match FileMagicInfo::build(data, default, decompress, false, 0, magic) {
            Ok(info) => info,
            Err(_) => unreachable!("the lenient checks do not fail"),
        }
    }

    /// `try_with`, asking the given magic database instead of `magicparse`.
    pub fn try_with_database(
        data: &[u8],
        default: &str,
        decompress: bool,
        magic: &dyn Fn(&[u8]) -> MagicType,
    ) -> Result<FileMagicInfo> {
        FileMagicInfo::build(data, default, decompress, true, 0, magic)
    }

    fn build(
        data: &[u8],
        default: &str,
        decompress: bool,
        strict: bool,
        depth: usize,
        magic: &dyn Fn(&[u8]) -> MagicType,
    ) -> Result<FileMagicInfo> {
        if depth > MAXIMUM_NESTING {
            // a stream that decompresses to itself; the reference runs into its recursion limit
            return Err(Error::Value("maximum recursion depth exceeded".into()));
        }
        let pe = |data: &[u8]| if strict { try_get_pe_type(data) } else { Ok(get_pe_type(data)) };
        let structured = |data: &[u8]| {
            if strict {
                try_get_structured_data_type(data)
            } else {
                Ok(get_structured_data_type(data))
            }
        };
        let MagicType { mime, description } = magic(data);
        let space = |c: char| c.is_whitespace() || matches!(c, '\x1c'..='\x1f');
        let mut mime = mime.split(';').next().unwrap_or("").to_lowercase();
        let mut extension = file_extension(&mime, default).to_string();
        let mut description = description.trim_matches(space).to_string();
        if description == "Microsoft OOXML" {
            extension = "docx".into();
        } else if extension == "exe" {
            if let Some(t) = pe(data)? {
                extension = t.extension().into();
            }
        }
        let mut blob = description.to_lowercase() == "data";

        if let Some(check) = structured(data)? {
            if extension != check.extension() {
                extension = check.extension().into();
                description = check.details().into();
                mime = check.mime().into();
                blob = false;
            }
        }

        if decompress && matches!(extension.as_str(), "gz" | "gzip" | "bz2") {
            let buffer = if extension == "bz2" {
                bz2_peek(data, GZIP_DC_CHUNK_LEN, GZIP_PEEK_MAXIMUM)
            } else {
                gzip_peek(data, GZIP_DC_CHUNK_LEN, GZIP_PEEK_MAXIMUM)
            };
            if buffer.len() > GZIP_PEEK_MINIMUM {
                // The reference ignores a failure to identify the content, which is one of the
                // failures on truncated headers; the extension then stays as it is.
                if let Ok(inner) = FileMagicInfo::build(&buffer, default, true, true, depth + 1, magic) {
                    extension = format!("{}.{}", inner.extension, extension);
                }
            }
        }

        // only printable ASCII and white space remain in the description
        description.retain(|c| space(c) || ('!'..='~').contains(&c));

        Ok(FileMagicInfo { extension, description, mime, blob })
    }
}
