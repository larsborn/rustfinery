use super::common_a::{BitBuffered, Output, Reader};
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

/// JCALG decompression.
#[derive(Default)]
pub struct Jcalg;

fn decompress(writer: &mut Output, reader: Reader, size: Option<usize>) -> Result<()> {
    let mut index: u128 = 1;
    let mut base: u32 = 8;
    let mut literal: Option<(u32, u64)> = None;
    let mut flags = BitBuffered::new(reader, 32);
    loop {
        if let Some(size) = size {
            if size != 0 && writer.data.len() >= size {
                break;
            }
        }
        if flags.next()? != 0 {
            let Some((literal_bits, literal_offset)) = literal else {
                return Err(Error::Type("'NoneType' object cannot be interpreted as an integer".into()));
            };
            let b = flags.read(literal_bits)? + literal_offset;
            writer.write_byte(b as u8)?;
            continue;
        }
        if flags.next()? != 0 {
            let high = flags.variable_length_integer()?;
            let mut match_length;
            if high == 2 {
                match_length = flags.variable_length_integer()?;
            } else {
                index = (((high - 3) as u128) << base) + flags.read(base)? as u128;
                match_length = flags.variable_length_integer()?;
                if index >= 0x10000 {
                    match_length += 3;
                } else if index >= 0x37FF {
                    match_length += 2;
                } else if index >= 0x27F {
                    match_length += 1;
                } else if index <= 127 {
                    match_length += 4;
                }
            }
            writer.replay(index, match_length)?;
            continue;
        }
        if flags.next()? == 0 {
            let new_index = flags.read(7)?;
            let match_length = 2 + flags.read(2)?;
            if new_index == 0 {
                if match_length == 2 {
                    break;
                }
                base = flags.read(match_length as u32 + 1)? as u32;
            } else {
                index = new_index as u128;
                writer.replay(index, match_length)?;
            }
            continue;
        }
        let one_byte_phrase_value = flags.read(4)? as usize;
        if one_byte_phrase_value == 1 {
            writer.write_byte(0)?;
        } else if one_byte_phrase_value > 1 {
            let back = one_byte_phrase_value - 1;
            if back > writer.data.len() {
                return Err(Error::Index("bytearray index out of range".into()));
            }
            let b = writer.data[writer.data.len() - back];
            writer.write_byte(b)?;
        } else {
            if flags.next()? == 0 {
                let literal_bits = 7 + flags.next()? as u32;
                let mut literal_offset = 0;
                if literal_bits != 8 {
                    literal_offset = flags.read(8)?;
                }
                literal = Some((literal_bits, literal_offset));
                continue;
            }
            loop {
                for _ in 0..0x100 {
                    let b = flags.read(8)?;
                    writer.write_byte(b as u8)?;
                }
                if flags.next()? == 0 {
                    break;
                }
            }
        }
    }
    Ok(())
}

impl Unit for Jcalg {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let mut reader = Reader::new(&data.data);
        let mut size = None;
        if data.data.starts_with(b"JC") {
            reader.pos = 2;
            size = Some(reader.u32()? as usize);
            // The checksum is only compared to print a warning.
            let _checksum = reader.u32()?;
        }
        if args.flag("ignore_header") {
            size = None;
        }
        let mut output = Output::new(0);
        decompress(&mut output, reader, size)?;
        let mut result = output.data;
        if let Some(size) = size {
            if result.len() > size {
                result.truncate(size);
            }
        }
        out.emit(result);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if data.starts_with(b"JC") {
            Some(true)
        } else {
            None
        }
    }
}
