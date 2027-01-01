//! The units that are built on the Base85 routines of Python's `base64` module: `a85`, `b85`
//! and `z85`.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::{Out, Unit};

use super::common;

/// Ascii85 encoding and decoding, the predecessor variant of Base85 with a different alphabet.
#[derive(Default)]
pub struct A85;

impl Unit for A85 {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(common::a85decode(&common::strip_spaces(&data.data))?);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(common::a85encode(&data.data));
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(!data.is_empty() && data.iter().all(|b| (b'!'..=b'u').contains(b) || common::is_space(*b)))
    }
}

/// Base85 encoding and decoding.
#[derive(Default)]
pub struct B85;

impl Unit for B85 {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(common::b85decode(&common::strip_spaces(&data.data))?);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(common::b85encode(&data.data));
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        // The pattern b85s is the class [-!+*()#-&^-~0-9;-Z\s].
        let letter = |b: &u8| {
            matches!(b, b'-' | b'!' | b'+' | b'*' | b'(' | b')' | b'#'..=b'&' | b'^'..=b'~' | b'0'..=b'9' | b';'..=b'Z')
                || common::is_space(*b)
        };
        Some(!data.is_empty() && data.iter().all(letter))
    }
}

const Z85_ALPHABET: &[u8; 85] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#";

/// Z85 encoding and decoding, an alternative variant of Base85 with a different alphabet.
/// This variant derives its name from the developer, ZeroMQ.
#[derive(Default)]
pub struct Z85;

impl Unit for Z85 {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        // The Base85 letters that Z85 does not have are mapped to a byte that cannot be decoded.
        let mut from = Z85_ALPHABET.to_vec();
        from.extend_from_slice(b";_`|~");
        let mut to = common::B85_ALPHABET.to_vec();
        to.extend_from_slice(&[0; 5]);
        out.emit(common::b85decode(&common::translate(&data.data, &from, &to))?);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(common::translate(&common::b85encode(&data.data), common::B85_ALPHABET, Z85_ALPHABET));
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(!data.is_empty() && data.iter().all(|b| Z85_ALPHABET.contains(b) || common::is_space(*b)))
    }
}
