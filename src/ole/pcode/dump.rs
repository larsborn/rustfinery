//! The layout of a VBA module stream (`_pcode_dump`) and of the `_VBA_PROJECT` stream
//! (`_get_identifiers`).

use std::collections::HashMap;

use super::context::{byte, dword, get_id, slice, word, DisassemblyContext, Fault, R};
use super::{decode, PCodeLine};

const OFFSET_DW_LENGTH: usize = 0x0005;
const OFFSET_VBA6_INDIRECT_START: usize = 0x0011;
const OFFSET_VBA6_32_DECL_LENGTH: usize = 0x003F;
const OFFSET_VBA6_32_DECL_DATA: usize = 0x0043;
const OFFSET_VBA6_64_DECL_LENGTH: usize = 0x0043;
const OFFSET_VBA6_64_DECL_DATA: usize = 0x0047;
const OFFSET_VBA6_64_LINE_START: usize = 0x0019;
const OFFSET_OBJECT_TABLE: usize = 0x008A;
const OFFSET_PCODE_LINES: usize = 0x003C;
const PCODE_MAGIC: u16 = 0xCAFE;

const VALID_INTERNAL_TYPE_NAMES: &[&str] = &["Boolean", "Name"];

fn skip_structure(buf: &[u8], offset: usize, be: bool, is_dword: bool, element_size: usize, check_minus_one: bool) -> R<usize> {
    let (length, offset, skip) = if is_dword {
        let l = dword(buf, offset, be)?;
        (l as usize, offset + 4, check_minus_one && l == 0xFFFFFFFF)
    } else {
        let l = word(buf, offset, be)?;
        (l as usize, offset + 2, check_minus_one && l == 0xFFFF)
    };
    Ok(if skip { offset } else { offset + length * element_size })
}

fn parse_external_type_table(
    module: &[u8],
    object_table: &[u8],
    ot_start: usize,
    be: bool,
    identifiers: &[String],
    vba_ver: u32,
    is_64bit: bool,
) -> HashMap<usize, String> {
    let mut result = HashMap::new();
    let ot_len = object_table.len();
    if ot_len == 0 {
        return result;
    }
    let mut external = Vec::new();
    let mut extra = Vec::new();
    for idx in 0..ot_len / 10 {
        let offs = idx * 10;
        let Ok(hl) = word(object_table, offs + 6, be) else {
            // Python: struct.error outside of any handler; cannot happen for a whole entry.
            break;
        };
        if hl == 0 {
            external.push(offs);
        } else if (hl >> 1) < 0x100 {
            let name = get_id(hl as u32, identifiers, vba_ver, is_64bit);
            if !VALID_INTERNAL_TYPE_NAMES.contains(&name.as_str()) {
                extra.push(offs);
            }
        }
    }
    external.extend(extra);
    if external.is_empty() {
        return result;
    }
    let mut pos = ot_start + ot_len;
    let mut ot_iter = external.into_iter();
    let mut run = || -> R<()> {
        while pos + 8 <= module.len() {
            let marker = word(module, pos, be)?;
            if marker != 0xFFFF {
                break;
            }
            pos += 4;
            let payload_size = dword(module, pos, be)? as usize;
            pos += 4;
            if payload_size < 6 || pos + payload_size > module.len() {
                break;
            }
            let payload_end = pos + payload_size;
            while pos + 8 <= payload_end {
                let lib_id = word(module, pos + 2, be)?;
                let type_id = word(module, pos + 4, be)?;
                pos += 8;
                let Some(offs) = ot_iter.next() else {
                    break;
                };
                let lib = get_id(lib_id as u32, identifiers, vba_ver, is_64bit);
                let typ = get_id(type_id as u32, identifiers, vba_ver, is_64bit);
                if !lib.is_empty() && !typ.is_empty() {
                    result.insert(offs, format!("{}.{}", lib, typ));
                }
            }
            pos = payload_end;
        }
        Ok(())
    };
    let _ = run();
    result
}

/// `_pcode_dump`: disassemble the p-code of a module stream. The only error is the one that
/// Python raises before its handler, when the stream has less than four bytes; every later
/// error ends the disassembly with the lines read so far (Python logs it as a warning).
pub fn pcode_dump(
    module: &[u8],
    vba_project: &[u8],
    identifiers: &[String],
    is_64bit: bool,
    codec: &str,
) -> Result<Vec<PCodeLine>, Fault> {
    let be = word(module, 2, false)? > 0xFF;
    let mut lines = Vec::new();
    let _ = dump_lines(module, vba_project, identifiers, is_64bit, codec, be, &mut lines);
    Ok(lines)
}

fn dump_lines(
    module: &[u8],
    vba_project: &[u8],
    identifiers: &[String],
    is_64bit: bool,
    codec: &str,
    be: bool,
    lines: &mut Vec<PCodeLine>,
) -> R<()> {
    let vba_ver;
    let version = word(vba_project, 2, be)? as u32;
    let declaration_table;
    let indirect_table;
    let object_table;
    let ot_module_start;
    let mut offset;
    if version >= 0x6B {
        vba_ver = if version >= 0x97 { 7 } else { 6 };
        let table_start;
        if is_64bit {
            let len = dword(module, OFFSET_VBA6_64_DECL_LENGTH, be)? as usize;
            declaration_table = slice(module, OFFSET_VBA6_64_DECL_DATA, OFFSET_VBA6_64_DECL_DATA + len);
            table_start = dword(module, OFFSET_VBA6_INDIRECT_START, be)? as usize + 12;
        } else {
            let len = dword(module, OFFSET_VBA6_32_DECL_LENGTH, be)? as usize;
            declaration_table = slice(module, OFFSET_VBA6_32_DECL_DATA, OFFSET_VBA6_32_DECL_DATA + len);
            table_start = dword(module, OFFSET_VBA6_INDIRECT_START, be)? as usize + 10;
        }
        let len = dword(module, table_start, be)? as usize;
        indirect_table = slice(module, table_start + 4, table_start + 4 + len);
        let len = dword(module, OFFSET_DW_LENGTH, be)? as usize;
        let start = len + OFFSET_OBJECT_TABLE;
        let len = dword(module, start, be)? as usize;
        object_table = slice(module, start + 4, start + 4 + len);
        ot_module_start = start + 4;
        offset = OFFSET_VBA6_64_LINE_START;
    } else {
        vba_ver = 5;
        offset = 11;
        let len = dword(module, offset, be)? as usize;
        declaration_table = slice(module, offset + 4, offset + 4 + len);
        offset = skip_structure(module, offset, be, true, 1, false)?;
        offset += 64;
        offset = skip_structure(module, offset, be, false, 16, false)?;
        offset = skip_structure(module, offset, be, true, 1, false)?;
        offset += 6;
        offset = skip_structure(module, offset, be, true, 1, false)?;
        let len = dword(module, offset + 8, be)? as usize;
        let table_start = len + 14;
        let len = dword(module, len + 10, be)? as usize;
        indirect_table = slice(module, table_start, table_start + len);
        let len = dword(module, offset, be)? as usize;
        let start = len + OFFSET_OBJECT_TABLE;
        let len = dword(module, start, be)? as usize;
        object_table = slice(module, start + 4, start + 4 + len);
        ot_module_start = start + 4;
        offset += 77;
    }
    let external = parse_external_type_table(module, object_table, ot_module_start, be, identifiers, vba_ver, is_64bit);
    let mut ctx = DisassemblyContext::new(
        indirect_table,
        object_table,
        declaration_table,
        identifiers,
        be,
        vba_ver,
        is_64bit,
        codec,
        version,
        Some(module),
        external,
    );
    let len = dword(module, offset, be)? as usize;
    offset = len + OFFSET_PCODE_LINES;
    let magic = word(module, offset, be)?;
    offset += 2;
    if magic != PCODE_MAGIC {
        return Ok(());
    }
    offset += 2;
    let num_lines = word(module, offset, be)? as usize;
    offset += 2;
    let pcode_start = offset + num_lines * 12 + 10;
    let mut bytes_left = module.len() as i64;
    for _ in 0..num_lines {
        offset += 4;
        let line_length = word(module, offset, be)? as usize;
        offset += 4;
        let line_offset = dword(module, offset, be)? as usize;
        offset += 4;
        bytes_left -= line_length as i64;
        if bytes_left < 0 {
            break;
        }
        let opcodes = ctx.dump_line(module, pcode_start + line_offset, line_length)?;
        lines.push(PCodeLine { opcodes });
    }
    Ok(())
}

fn type_and_length(buf: &[u8], offset: usize, be: bool) -> R<(u8, u8)> {
    if be {
        Ok((byte(buf, offset)?, byte(buf, offset + 1)?))
    } else {
        Ok((byte(buf, offset + 1)?, byte(buf, offset)?))
    }
}

/// `_get_identifiers`: the identifier names of the `_VBA_PROJECT` stream. An error ends the list
/// with the names read so far.
pub fn get_identifiers(data: &[u8], codec: &str) -> Vec<String> {
    let mut ids = Vec::new();
    let _ = read_identifiers(data, codec, &mut ids);
    ids
}

fn read_identifiers(data: &[u8], codec: &str, ids: &mut Vec<String>) -> R<()> {
    let magic = word(data, 0, false)?;
    if magic != 0x61CC {
        return Ok(());
    }
    let version = word(data, 2, false)?;
    let excluded = matches!(version, 0x60 | 0x62 | 0x63);
    let unicode_ref = (version >= 0x5B && !excluded) || version == 0x4E;
    let unicode_name = (version >= 0x59 && !excluded) || version == 0x4E;
    let non_unicode_name = (version <= 0x59 && version != 0x4E) || (0x5F < version && version < 0x6B);
    let w = word(data, 5, false)?;
    let be = w == 0x000E;
    let mut offset = 0x1E;
    let num_refs = word(data, offset, be)?;
    offset += 2;
    offset += 2;
    for _ in 0..num_refs {
        let ref_length = word(data, offset, be)? as usize;
        offset += 2;
        if ref_length == 0 {
            offset += 6;
        } else if ref_length < 3 + 2 * unicode_ref as usize {
            offset += ref_length;
        } else {
            let c = if unicode_ref { byte(data, offset + 4)? } else { byte(data, offset + 2)? };
            offset += ref_length;
            if c == b'C' || c == b'D' {
                offset = skip_structure(data, offset, be, false, 1, false)?;
            }
        }
        offset += 10;
        let w = word(data, offset, be)?;
        offset += 2;
        if w != 0 {
            offset = skip_structure(data, offset, be, false, 1, false)?;
            let w_length = word(data, offset, be)? as usize;
            offset += 2;
            if w_length != 0 {
                offset += 2;
            }
            offset += w_length + 30;
        }
    }
    offset = skip_structure(data, offset, be, false, 2, false)?;
    offset = skip_structure(data, offset, be, false, 4, false)?;
    offset += 2;
    offset = skip_structure(data, offset, be, false, 1, true)?;
    offset = skip_structure(data, offset, be, false, 1, true)?;
    offset = skip_structure(data, offset, be, false, 1, true)?;
    offset += 0x64;
    let num_projects = word(data, offset, be)?;
    offset += 2;
    for _ in 0..num_projects {
        let mut w_length = word(data, offset, be)? as usize;
        offset += 2;
        if unicode_name {
            offset += w_length;
        }
        if non_unicode_name {
            if w_length != 0 {
                w_length = word(data, offset, be)? as usize;
                offset += 2;
            }
            offset += w_length;
        }
        offset = skip_structure(data, offset, be, false, 1, false)?;
        offset = skip_structure(data, offset, be, false, 1, true)?;
        word(data, offset, be)?;
        offset += 2;
        if version >= 0x6B {
            offset = skip_structure(data, offset, be, false, 1, true)?;
        }
        offset = skip_structure(data, offset, be, false, 1, true)?;
        offset += 2;
        if version != 0x51 {
            offset += 4;
        }
        offset = skip_structure(data, offset, be, false, 8, false)?;
        offset += 11;
    }
    offset += 6;
    offset = skip_structure(data, offset, be, true, 1, false)?;
    offset += 6;
    let w0 = word(data, offset, be)? as i64;
    offset += 2;
    let num_ids = word(data, offset, be)? as i64;
    offset += 2;
    let w1 = word(data, offset, be)? as i64;
    offset += 2;
    offset += 4;
    let num_junk = num_ids + w1 - w0;
    let num_ids = w0 - w1;
    for _ in 0..num_junk.max(0) {
        offset += 4;
        let (id_type, id_length) = type_and_length(data, offset, be)?;
        offset += 2;
        if id_type > 0x7F {
            offset += 6;
        }
        offset += id_length as usize;
    }
    for _ in 0..num_ids.max(0) {
        let mut is_kwd = false;
        let mut ident = String::new();
        let (mut id_type, mut id_length) = type_and_length(data, offset, be)?;
        offset += 2;
        if id_length == 0 && id_type == 0 {
            offset += 2;
            (id_type, id_length) = type_and_length(data, offset, be)?;
            offset += 2;
            is_kwd = true;
        }
        if id_type & 0x80 != 0 {
            offset += 6;
        }
        if id_length != 0 {
            ident = decode(slice(data, offset, offset + id_length as usize), codec);
            offset += id_length as usize;
        }
        ids.push(ident);
        if !is_kwd {
            offset += 4;
        }
    }
    Ok(())
}
