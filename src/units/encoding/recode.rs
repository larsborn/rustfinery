use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

use super::codecs::{self, Handler};

/// Expects input string data encoded in the `from` encoding and encodes it in
/// the `to` encoding, then outputs the result.
#[derive(Default)]
pub struct Recode;

/// The error handlers for decoding and for encoding.
fn handlers(args: &Args) -> Result<(Handler, Handler)> {
    let errors = args.opt_str("errors")?;
    let pick = |name: &str| -> Result<Handler> {
        match args.opt_str(name)?.or(errors) {
            Some(handler) => Handler::from_option(handler),
            None => Ok(Handler::Strict),
        }
    };
    Ok((pick("decerr")?, pick("encerr")?))
}

/// The encoding that the data seems to have.
fn detect(data: &[u8]) -> Result<&'static str> {
    if !data.iter().skip(1).step_by(2).any(|b| *b != 0) {
        return Ok("utf-16le");
    }
    if !data.iter().step_by(2).any(|b| *b != 0) {
        return Ok("utf-16be");
    }
    // The reference asks the library chardet at this point. What that library concludes from
    // statistics is out of reach here, but not what it concludes from the structure of the data.
    if data.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Ok("utf-8-sig");
    }
    if data.starts_with(&[0xFF, 0xFE, 0, 0]) || data.starts_with(&[0, 0, 0xFE, 0xFF]) {
        return Ok("utf-32");
    }
    if data.starts_with(&[0xFF, 0xFE]) || data.starts_with(&[0xFE, 0xFF]) {
        return Ok("utf-16");
    }
    let printable = |b: &u8| matches!(b, 0x20..=0x7E | b'\t' | b'\n' | b'\r');
    if data.iter().all(printable) {
        return Ok("ascii");
    }
    if data.iter().all(|b| printable(b) || *b >= 0x80) && std::str::from_utf8(data).is_ok() {
        return Ok("utf-8");
    }
    Err(Error::NotImplemented("detecting the encoding of text that is neither ASCII nor UTF-8".into()))
}

fn recode(data: &[u8], decode: Option<&str>, encode: Option<&str>, decerr: Handler, encerr: Handler) -> Result<Vec<u8>> {
    let decode = match decode {
        Some(name) if !name.is_empty() => name,
        _ => detect(data)?,
    };
    let text = codecs::decode(codecs::lookup(decode)?, data, decerr)?;
    let encode = encode.ok_or_else(|| Error::Type("encode() argument 'encoding' must be str, not None".into()))?;
    codecs::encode(codecs::lookup(encode)?, &text, encerr)
}

impl Unit for Recode {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        handlers(args).map(|_| ())
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let (decerr, encerr) = handlers(args)?;
        out.emit(recode(&data.data, args.opt_str("decode")?, args.opt_str("encode")?, decerr, encerr)?);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        // In reverse, the two encodings and the two error handlers change their roles.
        let (decerr, encerr) = handlers(args)?;
        out.emit(recode(&data.data, args.opt_str("encode")?, args.opt_str("decode")?, encerr, decerr)?);
        Ok(())
    }
}
