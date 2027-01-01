//! PDF documents, as the units `xtpdf` and `pdfcrypt` see them.
//!
//! The Python units delegate to two third-party libraries that read a document differently, so
//! there are two document models here, each a port of what the units use of one library:
//!
//! - [`qpdf`]: pikepdf, that is, qpdf 11.9: the tokenizer and object parser, cross-reference
//!   tables and streams, object streams, incremental updates, the reconstruction of a damaged
//!   cross-reference table, the stream filters up to the decode level "generalized", the
//!   standard security handler, and the JSON form of objects (`Object.to_json`). `xtpdf` walks
//!   the objects of a document with it.
//! - [`mupdf`]: pymupdf, that is, MuPDF 1.28: opening and authenticating a document, its
//!   metadata, its pages and the images that they use, and writing a document decrypted or
//!   encrypted (`pdfcrypt`).
//!
//! [`crypt`] has the primitives of the standard security handler that both use, and [`text`]
//! the text encodings of PDF strings.

#![cfg(feature = "formats")]

pub mod crypt;
pub mod mupdf;
pub mod qpdf;
pub mod text;

/// The inflater of the unit `zl` (a port of zlib's inflate), included here so that the PDF
/// code does not need the feature `compression`.
#[allow(dead_code, unused_imports)]
#[path = "../units/compression/zl.rs"]
pub(crate) mod zl;
