//! `pdfcrypt`: removes or adds the password protection of a PDF document, as pymupdf saves it.
//!
//! The output of MuPDF is not deterministic: it replaces the second element of the /ID array
//! with random bytes on every save, and encryption uses a random key, salts and IVs.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::pdf::mupdf::{self, write};
use crate::unit::{Out, Unit};

/// Remove password protection from PDF documents.
#[derive(Default)]
pub struct PdfCrypt;

/// `_password`: the password argument as text.
fn password(args: &Args) -> Result<String> {
    let pwd = args.bytes("password")?;
    String::from_utf8(pwd.to_vec()).map_err(|_| Error::Value("'utf-8' codec can't decode the password".into()))
}

fn ingest(data: &[u8], args: &Args) -> Result<mupdf::Document> {
    let mut pdf = mupdf::Document::open(data)?;
    if pdf.needs_password() {
        let pwd = password(args)?;
        if !pwd.is_empty() {
            pdf.authenticate(&pwd);
        }
    }
    if pdf.needs_password() {
        return Err(Error::Value("The given password was incorrect.".into()));
    }
    Ok(pdf)
}

/// The checks of `Document.save` in pymupdf before it writes.
fn check_save(pdf: &mut mupdf::Document) -> Result<()> {
    if pdf.page_count()? < 1 {
        return Err(Error::Value("cannot save with zero pages".into()));
    }
    Ok(())
}

impl Unit for PdfCrypt {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let mut pdf = ingest(&data.data, args)?;
        check_save(&mut pdf)?;
        write::embedded_clean(&mut pdf.doc);
        write::ensure_identity(&mut pdf.doc);
        let output = write::save(&mut pdf.doc, write::Encrypt::None)?;
        out.emit(output);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let mut pdf = ingest(&data.data, args)?;
        let user = password(args)?;
        // With -u, pymupdf still uses the user password as the owner password.
        let owner = user.clone();
        check_save(&mut pdf)?;
        if user.chars().count() > 40 {
            return Err(Error::Value("password length must not exceed 40".into()));
        }
        write::embedded_clean(&mut pdf.doc);
        write::ensure_identity(&mut pdf.doc);
        let encrypt = write::Encrypt::Aes256 { owner, user, permissions: 4095 };
        let output = write::save(&mut pdf.doc, encrypt)?;
        out.emit(output);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(data.starts_with(b"%PDF-"))
    }
}
