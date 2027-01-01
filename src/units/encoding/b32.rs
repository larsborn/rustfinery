use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::{Out, Unit};

use super::common;

/// Base32 encoding and decoding.
#[derive(Default)]
pub struct B32;

pub(super) fn is_b32(data: &[u8]) -> bool {
    let digit = |b: &u8| (b'2'..=b'7').contains(b);
    !data.is_empty()
        && (data.iter().all(|b| b.is_ascii_uppercase() || digit(b)) || data.iter().all(|b| b.is_ascii_lowercase() || digit(b)))
}

pub(super) fn is_hex(data: &[u8]) -> bool {
    !data.is_empty() && data.len() % 2 == 0 && data.iter().all(u8::is_ascii_hexdigit)
}

impl Unit for B32 {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let mut text = data.data.clone();
        // The reference looks for the last character that is not padding, but stops at the
        // second character: data that consists only of padding counts as one character.
        let mut before_padding = 0;
        for k in (1..=text.len()).rev() {
            before_padding = k;
            if text[k - 1] != b'=' {
                break;
            }
        }
        let padding_size = (8 - before_padding % 8) % 8;
        text.resize(before_padding + padding_size, b'=');
        out.emit(common::b32decode(&text, true)?);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(common::b32encode(&data.data));
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(is_b32(data) && !is_hex(data))
    }
}
