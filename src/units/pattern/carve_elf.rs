//! `carve_elf`: ELF executables inside other data.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::structures::find;
use crate::unit::{Out, Unit};

use super::carve_pdf::carved;

/// Reads integers of the ELF header in its byte order. A read behind the end of the data is
/// the `EOFError` of the reference.
struct Reader<'a> {
    data: &'a [u8],
    big: bool,
    is64: bool,
}

impl Reader<'_> {
    fn int(&self, pos: u128, size: usize) -> Option<u128> {
        let pos = usize::try_from(pos).ok()?;
        let bytes = self.data.get(pos..pos.checked_add(size)?)?;
        let mut value = 0u128;
        for k in 0..size {
            let byte = if self.big { bytes[k] } else { bytes[size - 1 - k] };
            value = value << 8 | byte as u128;
        }
        Some(value)
    }

    /// An integer of the word size of the file.
    fn word(&self, pos: u128) -> Option<u128> {
        self.int(pos, if self.is64 { 8 } else { 4 })
    }
}

/// The size of the ELF file that starts the data: `carve_elf._get_elf_size`. `None` if the
/// header cannot be read.
fn elf_size(data: &[u8]) -> Option<usize> {
    // PYTHON_BUGS.md: the reference asks for 64 bytes even when the header has 52.
    if data.len() < 64 {
        return None;
    }
    let is64 = match data[4] {
        1 => false,
        2 => true,
        _ => return None,
    };
    let big = match data[5] {
        1 => false,
        2 => true,
        _ => return None,
    };
    let reader = Reader { data, big, is64 };
    let word: u128 = if is64 { 8 } else { 4 };
    let base: u128 = if is64 { 32 } else { 28 };
    let e_phoff = reader.word(base)?;
    let e_shoff = reader.word(base + word)?;
    let tail = base + 2 * word + 6;
    let e_phentsize = reader.int(tail, 2)?;
    let e_phnum = reader.int(tail + 2, 2)?;
    let e_shentsize = reader.int(tail + 4, 2)?;
    let e_shnum = reader.int(tail + 6, 2)?;
    let length = data.len() as u128;
    let mut size = 0u128;

    if e_shoff != 0 && e_shnum != 0 {
        size = size.max(e_shoff + e_shnum * e_shentsize);
    }
    if e_phoff != 0 && e_phnum != 0 {
        size = size.max(e_phoff + e_phnum * e_phentsize);
        for i in 0..e_phnum {
            let ph_start = e_phoff + i * e_phentsize;
            if ph_start + e_phentsize > length {
                break;
            }
            let p_offset = reader.word(ph_start + word)?;
            let p_filesz = reader.word(ph_start + 4 * word)?;
            size = size.max(p_offset + p_filesz);
        }
    }
    if e_shoff != 0 && e_shnum != 0 {
        for i in 0..e_shnum {
            let sh_start = e_shoff + i * e_shentsize;
            if sh_start + e_shentsize > length {
                break;
            }
            let sh_type = reader.int(sh_start + 4, 4)?;
            let at = sh_start + 16 + if is64 { 8 } else { 0 };
            let sh_offset = reader.word(at)?;
            let sh_size = reader.word(at + word)?;
            // SHT_NOBITS sections do not occupy file space
            if sh_type != 8 {
                size = size.max(sh_offset + sh_size);
            }
        }
    }
    if size == 0 {
        size = if is64 { 64 } else { 52 };
    }
    Some(size.min(length) as usize)
}

/// Extracts anything from the input data that looks like an ELF (Executable and Linkable
/// Format) file.
#[derive(Default)]
pub struct CarveElf;

impl Unit for CarveElf {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let data = &data.data;
        let mut cursor = 0;
        while let Some(offset) = find(data, b"\x7fELF", cursor) {
            cursor = offset + 4;
            let Some(size) = elf_size(&data[offset..]) else { continue };
            if size < 16 {
                continue;
            }
            out.emit_chunk(carved(&data[offset..offset + size], offset, offset + size));
            args.log_info(format!("extracted ELF file of size 0x{:08X} from 0x{:08X}", size, offset));
            cursor = offset + size;
        }
        Ok(())
    }
}
