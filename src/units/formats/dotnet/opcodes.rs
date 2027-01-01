//! `dnopc` and `dnasm`: disassembly of CIL.

use std::collections::HashMap;

use num_bigint::BigInt;
use num_traits::ToPrimitive;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::dotnet::disassembler::{disasm, Instruction, OutputFactory};
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};
use crate::value::Value;

use super::fail;

/// The argument `count`: the number of bytes after which the disassembly stops.
fn max_byte_count(args: &Args) -> Result<Option<i64>> {
    Ok(args.opt_int("count")?.map(|c| c.to_i64().unwrap_or(if c.sign() == num_bigint::Sign::Minus { i64::MIN } else { i64::MAX })))
}

fn until(args: &Args) -> Result<String> {
    Ok(args.opt_str("until")?.unwrap_or("").to_lowercase())
}

/// Disassemble MSIL bytecode and output opcodes with metadata.
#[derive(Default)]
pub struct DnOpc;

impl Unit for DnOpc {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let until = until(args)?;
        let nvar = args.str("nvar")?.to_string();
        let avar = args.str("avar")?.to_string();
        let ovar = args.str("ovar")?.to_string();
        let factory = OutputFactory::default();
        for instruction in disasm(&data.data, max_byte_count(args)?) {
            let instruction = instruction.map_err(fail)?;
            let mut meta: Vec<(String, Value)> = Vec::new();
            crate::json::dict_set(&mut meta, avar.clone(), Value::int(instruction.offset as u64));
            crate::json::dict_set(&mut meta, nvar.clone(), Value::Str(instruction.op.mnemonic.to_string()));
            for (k, argument) in instruction.arguments.iter().enumerate() {
                let value = argument.value().map_err(fail)?;
                crate::json::dict_set(&mut meta, format!("{}{}", ovar, k + 1), Value::int(value));
            }
            let mut chunk = Chunk::new(instruction.data.to_vec());
            for (key, value) in meta {
                chunk.meta.set(&key, value);
            }
            out.emit_chunk(chunk);
            if !until.is_empty() && factory.instruction(&instruction).map_err(fail)?.to_lowercase().contains(&until) {
                break;
            }
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if crate::id::is_likely_pe_dotnet(data) {
            Some(true)
        } else {
            None
        }
    }
}

/// `int(text, 16)`.
fn parse_hex(text: &str) -> Result<BigInt> {
    let invalid = || Error::Value(format!("invalid literal for int() with base 16: {}", Value::Str(text.to_string()).repr()));
    let trimmed = text.trim();
    let (negative, body) = match trimmed.as_bytes().first() {
        Some(b'-') => (true, &trimmed[1..]),
        Some(b'+') => (false, &trimmed[1..]),
        _ => (false, trimmed),
    };
    let (body, prefixed) = match body.get(..2) {
        Some("0x") | Some("0X") => (&body[2..], true),
        _ => (body, false),
    };
    let mut digits = String::new();
    let mut last_underscore = !prefixed;
    for c in body.chars() {
        if c == '_' {
            if last_underscore {
                return Err(invalid());
            }
            last_underscore = true;
        } else if c.is_ascii_hexdigit() {
            digits.push(c);
            last_underscore = false;
        } else {
            return Err(invalid());
        }
    }
    if digits.is_empty() || last_underscore {
        return Err(invalid());
    }
    let value = BigInt::parse_bytes(digits.as_bytes(), 16).ok_or_else(invalid)?;
    Ok(if negative { -value } else { value })
}

/// Whether `re.match(r't[0-9a-f]+', key, re.IGNORECASE)` matches.
fn is_token_label(key: &str) -> bool {
    let bytes = key.as_bytes();
    matches!(bytes.first(), Some(b't' | b'T')) && bytes.get(1).is_some_and(|b| b.is_ascii_hexdigit())
}

/// Disassembles the input data as MSIL (.NET/C# bytecode) and produces a human-readable
/// disassembly listing.
#[derive(Default)]
pub struct DnAsm {
    /// The output factory keeps the token labels of all chunks, as in Python.
    factory: OutputFactory,
}

impl Unit for DnAsm {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        self.factory = OutputFactory {
            il_refs: !args.flag("no_il_refs"),
            address: !args.flag("no_address"),
            hexdump: !args.flag("no_hexdump"),
            arguments: !args.flag("no_args"),
            token_labels: HashMap::new(),
        };
        Ok(())
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let mut labels = Vec::new();
        for key in data.meta.keys() {
            if !is_token_label(&key) {
                continue;
            }
            let token = parse_hex(&key[1..])?;
            if let Some(value) = data.meta.get(&key, &data.data) {
                labels.push((token, value.to_py_str()));
            }
        }
        for (token, label) in labels {
            if let Some(token) = token.to_i64() {
                self.factory.token_labels.insert(token, label);
            }
        }
        let until = until(args)?;
        let description = args.flag("description");
        let count = max_byte_count(args)?;
        let emit = |instruction: &Instruction, width: usize, out: &mut Out| -> Result<bool> {
            let mut line = self.factory.instruction(instruction).map_err(fail)?;
            if description {
                let length = line.chars().count();
                line.push_str(&" ".repeat(width + 2 - length));
                line.push_str(&format!("-- {}", instruction.op.description));
            }
            let stop = !until.is_empty() && line.to_lowercase().contains(&until);
            out.emit(line.into_bytes());
            Ok(stop)
        };
        if description {
            let mut listing = Vec::new();
            let mut width = 0;
            for instruction in disasm(&data.data, count) {
                let instruction = instruction.map_err(fail)?;
                let line = self.factory.instruction(&instruction).map_err(fail)?;
                width = width.max(line.chars().count());
                listing.push(instruction);
            }
            for instruction in &listing {
                if emit(instruction, width, out)? {
                    break;
                }
            }
        } else {
            for instruction in disasm(&data.data, count) {
                let instruction = instruction.map_err(fail)?;
                if emit(&instruction, 0, out)? {
                    break;
                }
            }
        }
        Ok(())
    }
}
