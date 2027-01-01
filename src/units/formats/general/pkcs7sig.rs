//! `pkcs7sig`: converts PKCS7 signatures to the human-readable JSON that `pemeta` shows.

use crate::args::Args;
use crate::asn1::describe::parse_signature;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::extract::table;
use crate::json::Json;
use crate::unit::{Out, Unit};

/// Convert PKCS7 signatures to a human-readable JSON representation.
#[derive(Default)]
pub struct Pkcs7Sig;

impl Unit for Pkcs7Sig {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let input = &data.data;
        let parsed = crate::json::on_deep_stack(|| parse_signature(input))?;
        table::emit(args, Some(&Json::Object(parsed)), out);
        Ok(())
    }
}
