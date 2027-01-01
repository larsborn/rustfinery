use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

use super::common;

/// Base64 encoding and decoding.
#[derive(Default)]
pub struct B64;

impl Unit for B64 {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        if data.data.is_empty() {
            out.pass(data);
            return Ok(());
        }
        if data.data.len() == 1 {
            return Err(Error::Value("single byte can not be base64-decoded.".into()));
        }
        let has = |c: u8| data.data.contains(&c);
        let urlsafe = (has(b'-') || has(b'_')) && !has(b'+') && !has(b'/') || args.flag("urlsafe");
        let mut padded = data.data.clone();
        padded.extend_from_slice(b"===");
        out.emit(common::b64decode(&padded, urlsafe.then_some(b"-_"), false)?);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        out.emit(common::b64encode(&data.data, args.flag("urlsafe").then_some(b"-_")));
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        // The pattern b64s: letters of either alphabet and whitespace, then up to three "=".
        let body = data.len() - data.iter().rev().take(3).take_while(|b| **b == b'=').count();
        let letter = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'/') || common::is_space(*b);
        if !data[..body].iter().all(letter) {
            return Some(false);
        }
        // PYTHON_BUGS.md: the reference fails here when numpy is missing, and the variant without
        // numpy that it never reaches would decide differently; this follows the one with numpy.
        let count = |test: fn(u8) -> bool| data.iter().filter(|b| test(**b)).count();
        let lcase = count(|b| b.is_ascii_lowercase());
        let ucase = count(|b| b.is_ascii_uppercase());
        let digit = count(|b| (0x30..0x40).contains(&b));
        let total = data.len() - count(common::is_space);
        let other = total - (lcase + ucase + digit);
        if [lcase, ucase, digit].iter().any(|c| *c < total / 64) {
            return Some(false);
        }
        Some(other * 2 <= total)
    }
}
