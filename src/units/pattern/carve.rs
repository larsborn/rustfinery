//! `carve`, `csd` and `csb`: extraction of data in named formats.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::patterns::{self, Pattern};
use crate::pipeline::Pipeline;
use crate::unit::{Out, Unit};

use super::base::{self, Options, Refined};

/// How a carved buffer is decoded.
enum Decoder {
    /// Another unit, with its arguments.
    Unit(&'static str, &'static [&'static str]),
    /// The string literals of the buffer, decoded and packed as a list.
    StringArray,
}

fn decoder_for(format: &str) -> Option<Decoder> {
    Some(match format {
        "string" => Decoder::Unit("esc", &["-u", "-q"]),
        "integer" => Decoder::Unit("base", &[]),
        "base16" | "base16s" | "hex" => Decoder::Unit("hex", &[]),
        "hexdump" => Decoder::Unit("hexload", &[]),
        "intarray" => Decoder::Unit("pack", &[]),
        "strarray" => Decoder::StringArray,
        "base64" | "base64s" => Decoder::Unit("b64", &[]),
        "base85" | "base85s" => Decoder::Unit("b85", &[]),
        "base64u" => Decoder::Unit("b64", &["-u"]),
        "base32" => Decoder::Unit("b32", &[]),
        "ps1str" => Decoder::Unit("escps", &[]),
        "htmlesc" => Decoder::Unit("htmlesc", &[]),
        "vbastr" => Decoder::Unit("escvb", &[]),
        "hexarray" => Decoder::Unit("pack", &["0x10"]),
        "wshenc" => Decoder::Unit("wshenc", &[]),
        "uuenc" => Decoder::Unit("uuenc", &[]),
        "urlquote" | "urlhex" => Decoder::Unit("url", &[]),
        _ => return None,
    })
}

/// Runs a unit on data like a call of the unit in Python does: the outputs are joined.
fn call(unit: &str, argv: &[&str], data: &[u8]) -> Result<Vec<u8>> {
    let mut stage = vec![unit.to_string()];
    stage.extend(argv.iter().map(|a| a.to_string()));
    Ok(Pipeline::from_stages(&[stage])?.run(data)?.to_bytes())
}

/// msgpack for a list of byte strings.
fn pack_list(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    let n = items.len();
    if n < 16 {
        out.push(0x90 | n as u8);
    } else if n < 0x10000 {
        out.push(0xDC);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        out.push(0xDD);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    }
    for item in items {
        let n = item.len();
        if n < 0x100 {
            out.push(0xC4);
            out.push(n as u8);
        } else if n < 0x10000 {
            out.push(0xC5);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        } else {
            out.push(0xC6);
            out.extend_from_slice(&(n as u32).to_be_bytes());
        }
        out.extend_from_slice(item);
    }
    out
}

fn decode(decoder: &Decoder, data: &[u8]) -> Result<Vec<u8>> {
    match decoder {
        Decoder::Unit(unit, argv) => call(unit, argv, data),
        Decoder::StringArray => {
            let string = patterns::formats().get("string").expect("the format exists").bin()?;
            let mut items = Vec::new();
            for m in string.find_iter(data, 0, usize::MAX) {
                items.push(call("esc", &[], m.as_bytes())?);
            }
            Ok(pack_list(&items))
        }
    }
}

/// What the three units have in common; they differ in the options that they have.
fn carve(data: &Chunk, args: &Args, out: &mut Out, single: bool, decode_matches: bool) -> Result<()> {
    let name = args.str("format")?;
    let format: &Pattern =
        patterns::format_from_dashname(name).ok_or_else(|| Error::Value(format!("{} is not a valid format", name)))?;
    let mut options = Options::read(args)?;
    options.duplicates = !args.flag("unique");
    if single {
        options.take = Some(1);
        options.longest = true;
        options.duplicates = false;
    }
    let decoder = if decode_matches { decoder_for(format.name) } else { None };

    let (min, max) = if options.len > 0 {
        (options.len, Some(options.len))
    } else {
        if let Some(max) = options.max {
            if max < options.min {
                return Err(Error::Value(format!("The maximum {} is lesser than the minimum {}.", max, options.min)));
            }
        }
        (options.min, options.max)
    };
    let pattern = patterns::pattern_with_size_limits(format, Some(min.max(1)), Some(max.unwrap_or(0).abs()));
    let regex = pattern.bin()?;
    let refined = Refined::new(regex);
    let matches = base::matches_filtered(&options, &data.data, regex)?;
    for (k, found) in matches.found.iter().enumerate() {
        let Some(value) = refined.group(found, &matches.data, 0)? else { continue };
        match &decoder {
            None => out.emit_chunk(base::output(value, found, k)),
            Some(decoder) => match decode(decoder, value) {
                Ok(decoded) => out.emit(decoded),
                Err(Error::NotImplemented(what)) => return Err(Error::NotImplemented(what)),
                // A buffer that cannot be decoded is skipped.
                Err(_) => {}
            },
        }
    }
    Ok(())
}

fn check_format(args: &Args) -> Result<()> {
    let name = args.str("format")?;
    match patterns::format_from_dashname(name) {
        Some(_) => Ok(()),
        None => Err(Error::Value(format!("{} is not a valid format", name))),
    }
}

/// Extracts and optionally decodes data in named formats from the input: base64, hex, string
/// literals.
#[derive(Default)]
pub struct Carve;

impl Unit for Carve {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        check_format(args)
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        carve(data, args, out, args.flag("single"), args.flag("decode"))
    }
}

/// Short for carve & decode; carves the single largest buffer of a given format from the input
/// and decodes it with the appropriate decoder.
#[derive(Default)]
pub struct Csd;

impl Unit for Csd {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        check_format(args)
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        carve(data, args, out, true, true)
    }
}

/// Short for carve single buffer; carves the single largest buffer of a given format from the
/// input data and returns it.
#[derive(Default)]
pub struct Csb;

impl Unit for Csb {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        check_format(args)
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        carve(data, args, out, true, false)
    }
}
