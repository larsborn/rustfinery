//! `dexstr`: extracts the strings of a DEX file. Includes a port of `refinery.lib.dex`.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::structures::StructReader;
use crate::unit::{Out, Unit};

/// Extract strings from DEX (Dalvik Executable) files.
#[derive(Default)]
pub struct DexStr;

/// Decodes modified UTF-8: a port of `JvClassFile.decode_utf8m`, which `refinery.lib.dex` uses.
/// (The same function exists privately in `formats/exe/javalib.rs`, which is another feature.)
fn decode_utf8m(string: &[u8]) -> Result<String> {
    let truncated = || Error::Index("index out of range".to_string());
    let at = |k: usize| string.get(k).copied().ok_or_else(truncated);
    let mut out = Vec::with_capacity(string.len());
    let length = string.len();
    let mut i = 0;
    while i < length {
        let byte1 = string[i];
        if byte1 & 0x80 == 0 {
            out.push(byte1);
        } else if byte1 & 0xE0 == 0xC0 {
            i += 1;
            let byte2 = at(i)?;
            if byte1 != 0xC0 || byte2 != 0x80 {
                out.push(byte1);
                out.push(byte2);
            } else {
                out.push(0);
            }
        } else if byte1 & 0xF0 == 0xE0 {
            i += 1;
            let byte2 = at(i)?;
            i += 1;
            let byte3 = at(i)?;
            if i + 3 < length && byte1 == 0xED && byte2 & 0xF0 == 0xA0 {
                let (byte4, byte5, byte6) = (string[i + 1], string[i + 2], string[i + 3]);
                if byte4 == 0xED && byte5 & 0xF0 == 0xB0 {
                    i += 3;
                    let mut u21 = ((byte2 as u32 & 0x0F) + 1) << 16;
                    u21 += (byte3 as u32 & 0x3F) << 10;
                    u21 += (byte5 as u32 & 0x0F) << 6;
                    u21 += byte6 as u32 & 0x3F;
                    out.push(0xF0 + ((u21 >> 18) & 0x07) as u8);
                    out.push(0x80 + ((u21 >> 12) & 0x3F) as u8);
                    out.push(0x80 + ((u21 >> 6) & 0x3F) as u8);
                    out.push(0x80 + (u21 & 0x3F) as u8);
                    // The reference continues without moving past the last byte of the pair,
                    // which is then read once more as a byte of its own; see
                    // bugs/formats1.md.
                    continue;
                }
            }
            out.push(byte1);
            out.push(byte2);
            out.push(byte3);
        }
        // A byte of the form 10xxxxxx or 1111xxxx is dropped, as in the reference.
        i += 1;
    }
    String::from_utf8(out).map_err(|_| Error::Value("the string is not valid UTF-8".into()))
}

/// The header of a DEX file, as far as `DexFile` reads it.
struct DexFile<'a> {
    reader: StructReader<'a>,
    strings_size: u32,
    strings_offset: u32,
}

impl<'a> DexFile<'a> {
    fn parse(data: &'a [u8]) -> Result<DexFile<'a>> {
        let mut reader = StructReader::new(data);
        if reader.read(Some(4)) != b"dex\n" {
            return Err(Error::Value("Invalid Signature".into()));
        }
        let position = reader.tell();
        reader.seek(0x28, crate::structures::Whence::Set)?;
        let endian_test_data = reader.u32();
        reader.seek(position as i64, crate::structures::Whence::Set)?;
        if endian_test_data? == 0x78563412 {
            reader.bigendian = true;
        }
        let _version = reader.read(Some(4));
        let _checksum = reader.u32()?;
        let _signature = reader.read(Some(20));
        let _size_of_file = reader.u32()?;
        let _size_of_header = reader.u32()?;
        if reader.u32()? != 0x12345678 {
            return Err(Error::Value("Invalid Endian Tag".into()));
        }
        let _link_size = reader.u32()?;
        let _link_offset = reader.u32()?;
        let _map_offset = reader.u32()?;
        let strings_size = reader.u32()?;
        let strings_offset = reader.u32()?;
        Ok(DexFile { reader, strings_size, strings_offset })
    }

    /// Reads an unsigned LEB128 number of at most five bytes. The reference reads seven bits
    /// and then one bit with a bit reader, which for a big-endian file takes the high bits of
    /// a byte first.
    fn uleb128(&mut self) -> Result<u64> {
        let mut value = 0u64;
        let mut more = true;
        for k in (0..35).step_by(7) {
            let byte = self.reader.u8()?;
            let (limb, flag) =
                if self.reader.bigendian { (byte >> 1, byte & 1 != 0) } else { (byte & 0x7F, byte & 0x80 != 0) };
            more = flag;
            value |= (limb as u64) << k;
            if !more {
                break;
            }
        }
        if more {
            return Err(Error::Value("AssertionError".into()));
        }
        Ok(value)
    }

    fn read_strings(&mut self, out: &mut Out) -> Result<()> {
        self.reader.seek(self.strings_offset as i64, crate::structures::Whence::Set)?;
        let mut offsets = Vec::new();
        for _ in 0..self.strings_size {
            offsets.push(self.reader.u32()?);
        }
        for offset in offsets {
            self.reader.seek(offset as i64, crate::structures::Whence::Set)?;
            let size = self.uleb128()?;
            if size == 0 {
                continue;
            }
            let data = self.reader.read_c_string()?;
            out.emit(decode_utf8m(data)?.into_bytes());
        }
        Ok(())
    }
}

impl Unit for DexStr {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let mut dex = DexFile::parse(&data.data)?;
        dex.read_strings(out)
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(data.len() >= 8 && &data[..8] == b"dex\n035\0")
    }
}
