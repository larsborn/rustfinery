//! The unit `bruteforce`.

use num_traits::ToPrimitive;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};
use crate::value::Value;

use super::bounds::Bounds;
use super::format::{Formatter, Positional};
use super::pf::check_label;

/// Generates all possible combinations of letters in a given alphabet.
#[derive(Default)]
pub struct Bruteforce;

const CLASSES: [&str; 4] = ["printable", "digits", "identifier", "letters"];

fn alphabet(args: &Args) -> Result<Vec<u8>> {
    if let Some(alphabet) = args.opt_bytes("alphabet")?.filter(|a| !a.is_empty()) {
        return Ok(alphabet.to_vec());
    }
    let every = 0..=0xFFu8;
    // The classes are what their patterns match among all bytes: [\s\x20-\x7E], \d, \w and
    // [a-zA-Z].
    if args.flag("printable") {
        return Ok(every.filter(|b| (9..=13).contains(b) || (0x20..=0x7E).contains(b)).collect());
    }
    if args.flag("digits") {
        return Ok(every.filter(u8::is_ascii_digit).collect());
    }
    if args.flag("identifier") {
        return Ok(every.filter(|b| b.is_ascii_alphanumeric() || *b == b'_').collect());
    }
    if args.flag("letters") {
        return Ok(every.filter(u8::is_ascii_alphabetic).collect());
    }
    let every: Vec<u8> = every.collect();
    let Some(pattern) = args.opt_bytes("pattern")?.filter(|p| !p.is_empty()) else {
        return Ok(every);
    };
    // `B''.join(regex.findall(alphabet))` with the pattern compiled under DOTALL.
    let regex = crate::pyre::Regex::new(pattern, crate::pyre::Flags::DOTALL)?;
    let mut joined = Vec::new();
    for m in regex.find_iter(&every, 0, every.len()) {
        match regex.groups() {
            0 => joined.extend_from_slice(m.as_bytes()),
            1 => joined.extend_from_slice(m.group(1).unwrap_or_default()),
            _ => return Err(Error::Type("sequence item 0: expected a bytes-like object, tuple found".into())),
        }
    }
    if joined.is_empty() {
        return Err(Error::Value(format!("Invalid regular expression: {}", String::from_utf8_lossy(pattern))));
    }
    Ok(joined)
}

impl Unit for Bruteforce {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        let options = CLASSES.iter().filter(|name| args.flag(name)).count();
        if options > 1 || (options > 0 && !args.get("pattern").is_empty()) {
            return Err(Error::Value("Invalid selection.".into()));
        }
        Ok(())
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let name = args.str("name")?;
        let format = args.opt_str("format")?.filter(|f| !f.is_empty());
        let length = args.opt_slice("length")?.ok_or_else(|| Error::Type("the length is missing".into()))?;
        let bounds = Bounds::new(length)?;
        if bounds.max.is_none() {
            // The outputs of a unit are collected before they are passed on, which an endless
            // sequence of them does not survive.
            return Err(Error::NotImplemented("brute forcing without an upper bound for the length".into()));
        }
        for length in bounds.iter() {
            let Some(length) = length.to_usize() else {
                return Err(Error::Value(format!("Unable to brute force {} characters.", length)));
            };
            let alphabet = alphabet(args)?;
            let mut indices = vec![0usize; length];
            if alphabet.is_empty() && length > 0 {
                continue;
            }
            'product: loop {
                let mut string: Vec<u8> = indices.iter().map(|k| alphabet[*k]).collect();
                if let Some(spec) = format {
                    let formatter =
                        Formatter::new(data, vec![Positional::Bytes(&string), Positional::Chunk(data)], false);
                    string = formatter.format(spec, false)?;
                }
                check_label(name)?;
                data.meta.set(name, Value::Bytes(string));
                out.pass(data);
                // Advance like an odometer; the last letter changes fastest.
                let mut position = length;
                loop {
                    if position == 0 {
                        break 'product;
                    }
                    position -= 1;
                    indices[position] += 1;
                    if indices[position] < alphabet.len() {
                        break;
                    }
                    indices[position] = 0;
                }
            }
        }
        Ok(())
    }
}
