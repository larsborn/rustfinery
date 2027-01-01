//! `xtw`: extracts anything that looks like the address of a crypto currency wallet.

use std::sync::OnceLock;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::patterns;
use crate::pyre::{Flags, Regex};
use crate::unit::{Out, Unit};
use crate::value::Value;

use super::base::{self, Options, Refined};
use super::wallets::validate;

/// The name of the meta variable that receives the kind of wallet (`MV.TYPE`).
const TYPE: &str = "type";

/// One named group for each kind of wallet.
fn pattern() -> &'static Result<Regex> {
    static PATTERN: OnceLock<Result<Regex>> = OnceLock::new();
    PATTERN.get_or_init(|| {
        let alternatives: Vec<String> =
            patterns::wallets().members().map(|p| format!("(?P<{}>\\b{}\\b)", p.name, p.str_pattern())).collect();
        let pattern = format!("\\b{}\\b", alternatives.join("|"));
        Regex::new(pattern.as_bytes(), Flags::NONE)
    })
}

/// Extract Wallets: Extracts anything that looks like a cryptocurrency wallet address. Each
/// candidate is verified against the checksum of its address format and discarded when the
/// check fails.
#[derive(Default)]
pub struct Xtw;

impl Unit for Xtw {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let mut options = Options::read(args)?;
        options.ascii = true;
        options.utf16 = true;
        let regex = pattern().as_ref().map_err(Error::clone)?;
        let refined = Refined::new(regex);
        let matches = base::matches_filtered(&options, &data.data, regex)?;
        for (k, found) in matches.found.iter().enumerate() {
            let named = refined.groupdict(found, &matches.data);
            let Some((name, value)) = named.iter().find_map(|(name, value)| value.map(|value| (*name, value))) else {
                return Err(Error::Critical("Received empty match.".into()));
            };
            if !validate(name, value) {
                continue;
            }
            let mut chunk = base::output(value, found, k);
            chunk.set_var(TYPE, Value::Bytes(name.as_bytes().to_vec()));
            out.emit_chunk(chunk);
        }
        Ok(())
    }
}
