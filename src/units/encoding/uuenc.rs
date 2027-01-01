use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};
use crate::value::Value;

use super::common;

/// The file name in the first line of the form `begin 644 name`, as the pattern
/// `^begin ([0-7]{3}) (.*?)$` finds it in multiline mode.
fn header(data: &[u8]) -> Option<&[u8]> {
    let mut start = 0;
    loop {
        let line = &data[start..];
        let end = line.iter().position(|b| *b == b'\n').unwrap_or(line.len());
        let line = &line[..end];
        if line.len() >= 10 && line.starts_with(b"begin ") && line[6..9].iter().all(|b| (b'0'..=b'7').contains(b)) && line[9] == b' ' {
            return Some(&line[10..]);
        }
        start += end + 1;
        if start > data.len() {
            return None;
        }
    }
}

/// `pathlib.Path(path).name` on the platform of the reference recording, which is Windows.
fn file_name(path: &str) -> &str {
    let path = match path.as_bytes() {
        [drive, b':', ..] if drive.is_ascii_alphabetic() => &path[2..],
        _ => path,
    };
    path.split(['/', '\\']).filter(|part| !part.is_empty() && *part != ".").last().unwrap_or("")
}

/// Uuencode encoding and decoding. A legacy Unix-to-Unix encoding used for transferring binary data
/// over text channels, predating MIME.
#[derive(Default)]
pub struct Uuenc;

impl Unit for Uuenc {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let view = &data.data[..];
        let path = header(view).ok_or_else(|| Error::Value("invalid uu header".into()))?;
        let mut output: Vec<u8> = Vec::with_capacity(view.len() * 3 / 4);
        // Every line but the first one is taken for encoded data, wherever the header is.
        let breaks = view.iter().enumerate().filter(|(_, b)| **b == b'\n').map(|(k, _)| k + 1);
        let index = || Error::Index("index out of range".into());
        let mut eol = false;
        let mut lines = 0;
        for (k, br) in breaks.enumerate() {
            lines = k + 1;
            if eol && view[br..].starts_with(b"end") {
                if path == b"-" {
                    out.emit(output);
                } else {
                    out.emit_labelled(output, [("path", Value::Bytes(path.to_vec()))]);
                }
                return Ok(());
            }
            let first = *view.get(br).ok_or_else(index)?;
            if !(0x20..=0x60).contains(&first) {
                return Err(Error::Value(format!("Invalid length encoding 0x{:02X} in line {}.", first, k)));
            }
            let count = ((first - 0x20) % 0x40) as usize;
            let cursor = output.len();
            for group in 0..count.div_ceil(3) {
                let mut chunk = 0u32;
                for j in 0..4 {
                    let character = *view.get(br + 1 + group * 4 + j).ok_or_else(index)?;
                    if !(0x21..0x61).contains(&character) {
                        return Err(Error::Value(format!("Invalid character 0x{:02X} in line {}.", character, k)));
                    }
                    chunk = ((character - 0x20) % 0x40) as u32 | chunk << 6;
                }
                output.extend_from_slice(&chunk.to_be_bytes()[1..]);
            }
            output.truncate(cursor + count);
            eol = count == 0;
        }
        if lines == 0 {
            return Err(Error::Value("the data ends after the header".into()));
        }
        Err(Error::Partial { message: format!("Data truncated in line {}", lines - 1), partial: output })
    }

    fn reverse(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let path = match data.var("path") {
            Some(Value::Str(path)) => path,
            Some(Value::Bytes(path)) => common::utf8(&path)?.to_string(),
            Some(other) if other.truthy() => {
                return Err(Error::Type(format!("the path cannot be of type {}", other.type_name())));
            }
            _ => String::new(),
        };
        let name = match file_name(&path) {
            "" => "-",
            name => name,
        };
        let view = &data.data[..];
        let mut stream = Vec::with_capacity(view.len() * 4 / 3 + view.len() / 20 + 32);
        stream.extend_from_slice(b"begin 666 ");
        stream.extend_from_slice(name.as_bytes());
        for line in view.chunks(45) {
            stream.push(0x0A);
            stream.push(0x20 + line.len() as u8);
            for group in line.chunks(3) {
                let mut padded = [0u8; 4];
                padded[1..1 + group.len()].copy_from_slice(group);
                let chunk = u32::from_be_bytes(padded);
                for j in (0..4).rev() {
                    let sextet = (chunk >> (j * 6) & 0x3F) as u8;
                    stream.push(0x20 + if sextet == 0 { 0x40 } else { sextet });
                }
            }
        }
        stream.extend_from_slice(b"\n`\nend\n");
        out.emit(stream);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if data.len() < 16 {
            return Some(false);
        }
        if data.starts_with(b"begin ") {
            return Some(data[6..9].iter().all(|b| (b'0'..=b'7').contains(b)));
        }
        None
    }
}
