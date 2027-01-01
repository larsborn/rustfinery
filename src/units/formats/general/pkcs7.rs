//! `pkcs7`: converts PKCS7 encoded data to a JSON representation.

use crate::args::Args;
use crate::asn1::cms::parse_content_info;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::{Out, Unit};

/// Converts PKCS7 encoded data to a JSON representation.
#[derive(Default)]
pub struct Pkcs7;

impl Unit for Pkcs7 {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let input = &data.data;
        let output = crate::json::on_deep_stack(|| parse_content_info(input, false).map(|json| crate::json::dumps(&json, false)))?;
        out.emit(output);
        Ok(())
    }
}
