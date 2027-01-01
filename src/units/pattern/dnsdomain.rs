//! `dnsdomain`: domain names as they appear in DNS requests.

use std::sync::OnceLock;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::pyre::{Flags, Regex};
use crate::unit::{Out, Unit};

use super::base::{self, Options, Refined};

/// Brute force regular expression pattern for a length prefixed domain name component.
fn lps(maxlen: usize) -> String {
    (1..=maxlen).map(|d| format!("\\x{:02x}[a-z0-9\\-\\_]{{{}}}", d, d)).collect::<Vec<_>>().join("|")
}

fn pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        let pattern = format!("(?:{}){{1,20}}(?:{})\\b", lps(0xFF), lps(25));
        Regex::new(pattern.as_bytes(), Flags::NONE).expect("valid pattern")
    })
}

/// Replaces the length prefixes by dots; `None` if the lengths do not add up.
fn transform(hit: &[u8]) -> Option<Vec<u8>> {
    let domain_character = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
    let mut name = hit.to_vec();
    let mut pos = 0;
    while pos < name.len() {
        let length = name[pos] as usize;
        name[pos] = b'.';
        if name.len() < length + pos {
            return None;
        }
        // The last character of each label is not checked, as in the reference.
        if !name.get(pos + 1..pos + length).unwrap_or(&[]).iter().all(domain_character) {
            return None;
        }
        pos += 1 + length;
    }
    Some(name[1..].to_vec())
}

/// Extracts domain names in the format as they appear in DNS requests.
#[derive(Default)]
pub struct DnsDomain;

impl Unit for DnsDomain {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let options = Options::read(args)?;
        let regex = pattern();
        let refined = Refined::new(regex);
        let matches = base::matches_filtered(&options, &data.data, regex)?;
        for (k, found) in matches.found.iter().enumerate() {
            let Some(hit) = refined.group(found, &matches.data, 0)? else { continue };
            if let Some(name) = transform(hit) {
                out.emit_chunk(base::output(name, found, k));
            }
        }
        Ok(())
    }
}
