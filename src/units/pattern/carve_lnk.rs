//! `carve_lnk`: Windows shortcuts inside other data.
//!
//! The size of a shortcut is where the parser of `refinery.lib.lnk` stops reading; this file
//! follows that parser as far as it moves its cursor.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::structures::{find, ReadError, StructReader};
use crate::unit::{Out, Unit};

use super::carve_pdf::carved;

const SIGNATURE: &[u8] = b"\x4C\x00\x00\x00\x01\x14\x02\x00";
/// 00021401-0000-0000-C000-000000000046 as it is stored.
const CLSID: &[u8] = b"\x01\x14\x02\x00\x00\x00\x00\x00\xC0\x00\x00\x00\x00\x00\x00\x46";

const HAS_TARGET_ID_LIST: u32 = 0x01;
const HAS_LINK_INFO: u32 = 0x02;
const IS_UNICODE: u32 = 0x80;
/// HasName, HasRelativePath, HasWorkingDir, HasArguments, HasIconLocation
const STRING_FLAGS: [u32; 5] = [0x04, 0x08, 0x10, 0x20, 0x40];

type Read<T> = std::result::Result<T, ReadError>;

/// `ShellLinkHeader`: returns the link flags.
fn shell_link_header(reader: &mut StructReader) -> Option<u32> {
    if reader.u32().ok()? != 0x4C {
        return None;
    }
    if reader.read_bytes(16).ok()? != CLSID {
        return None;
    }
    let flags = reader.u32().ok()?;
    // file attributes; creation, access and write time; file size, icon index, show command
    reader.u32().ok()?;
    for _ in 0..3 {
        reader.u64().ok()?;
    }
    for _ in 0..3 {
        reader.u32().ok()?;
    }
    // the hot key
    reader.u8().ok()?;
    reader.u8().ok()?;
    // PYTHON_BUGS.md: the reserved bytes are skipped without a check, so a header that is cut
    // off within them is accepted and ends behind the input.
    reader.skip(10);
    Some(flags)
}

/// `LinkTargetIDList`
fn link_target_id_list(reader: &mut StructReader) -> Read<()> {
    let id_list_size = reader.u16()? as usize;
    let end_position = reader.tell() + id_list_size;
    while reader.remaining_bytes() >= 2 && reader.tell() + 2 <= end_position {
        let item_size = reader.u16()? as usize;
        if item_size < 2 {
            break;
        }
        let available = end_position - reader.tell();
        reader.read(Some(available.min(item_size - 2)));
    }
    reader.seekset(end_position as i64);
    Ok(())
}

/// `VolumeID`; the label is read and the cursor then set, so reading it has no effect here.
fn volume_id(reader: &mut StructReader) -> Read<()> {
    let start = reader.tell() as i64;
    let size = reader.u32()? as i64;
    reader.u32()?;
    reader.u32()?;
    let volume_label_offset = reader.u32()?;
    if volume_label_offset == 0x14 {
        reader.u32()?;
    }
    reader.seekset(start + size);
    Ok(())
}

/// `CommonNetworkRelativeLink`
fn common_network_relative_link(reader: &mut StructReader) -> Read<()> {
    let start = reader.tell() as i64;
    let size = reader.u32()? as i64;
    reader.u32()?;
    let net_name_offset = reader.u32()?;
    reader.u32()?;
    reader.u32()?;
    if net_name_offset > 0x14 {
        reader.u32()?;
        reader.u32()?;
    }
    reader.seekset(start + size);
    Ok(())
}

/// `LinkInfo`
fn link_info(reader: &mut StructReader) -> Read<()> {
    let start = reader.tell() as i64;
    let size = reader.u32()? as i64;
    let header_size = reader.u32()?;
    let flags = reader.u32()?;
    let volume_id_offset = reader.u32()? as i64;
    reader.u32()?;
    let cnrl_offset = reader.u32()? as i64;
    reader.u32()?;
    if header_size >= 0x24 {
        reader.u32()?;
        reader.u32()?;
    }
    if flags & 1 != 0 {
        reader.seekset(start + volume_id_offset);
        volume_id(reader)?;
    }
    if flags & 2 != 0 {
        reader.seekset(start + cnrl_offset);
        common_network_relative_link(reader)?;
    }
    reader.seekset(start + size);
    Ok(())
}

/// `StringData.parse`
fn string_data(reader: &mut StructReader, flags: u32) -> Read<()> {
    for flag in STRING_FLAGS {
        if flags & flag == 0 {
            continue;
        }
        if reader.remaining_bytes() < 2 {
            break;
        }
        let count = reader.u16()? as usize;
        reader.read(Some(if flags & IS_UNICODE != 0 { count * 2 } else { count }));
    }
    Ok(())
}

/// `ExtraData.parse`; whatever a block holds, the cursor is set behind it.
fn extra_data(reader: &mut StructReader) -> Read<()> {
    while reader.remaining_bytes() >= 4 {
        let block_size = reader.u32()?;
        if block_size < 8 {
            break;
        }
        if reader.remaining_bytes() < 4 {
            break;
        }
        reader.u32()?;
        let block_start = reader.tell() as i64;
        reader.seekset(block_start + block_size as i64 - 8);
    }
    Ok(())
}

fn sections(reader: &mut StructReader, flags: u32) -> Read<()> {
    if flags & HAS_TARGET_ID_LIST != 0 {
        link_target_id_list(reader)?;
    }
    if flags & HAS_LINK_INFO != 0 {
        link_info(reader)?;
    }
    string_data(reader, flags)?;
    extra_data(reader)
}

/// The size of the shortcut that starts the data: `LnkFile(data).size`. `None` if the header
/// is not the one of a shortcut.
fn lnk_size(data: &[u8]) -> Option<usize> {
    let mut reader = StructReader::new(data);
    let flags = shell_link_header(&mut reader)?;
    // The end of the data ends the shortcut where the parser is.
    let _ = sections(&mut reader, flags);
    Some(reader.tell())
}

/// Extracts anything from the input data that looks like a Windows shortcut (i.e. an LNK file)
#[derive(Default)]
pub struct CarveLnk;

impl Unit for CarveLnk {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let data = &data.data;
        let mut pos = 0;
        while let Some(start) = find(data, SIGNATURE, pos) {
            let Some(size) = lnk_size(&data[start..]) else {
                pos = start + 1;
                continue;
            };
            let end = start + size;
            out.emit_chunk(carved(&data[start..end.min(data.len())], start, end));
            pos = end;
        }
        Ok(())
    }
}
