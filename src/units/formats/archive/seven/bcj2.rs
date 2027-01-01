//! The BCJ2 decoder of 7z archives: a port of `refinery.lib.un7z.bcj2`.

use super::{SzError, SzResult};

const TOP_VALUE: u32 = 1 << 24;
const NUM_MODEL_BITS: u32 = 11;
const BIT_MODEL_TOTAL: u32 = 1 << NUM_MODEL_BITS;
const NUM_MOVE_BITS: u32 = 5;
const NUM_PROBS: usize = 2 + 256;

/// The position of the last byte of the first match of `[\xE8\xE9]|\x0F[\x80-\x8F]` in
/// `main[start..end]`.
fn find_opcode(main: &[u8], start: usize, end: usize) -> Option<usize> {
    let mut p = start;
    while p < end {
        let b = main[p];
        if b == 0xE8 || b == 0xE9 {
            return Some(p);
        }
        if b == 0x0F && p + 1 < end && main[p + 1] & 0xF0 == 0x80 {
            return Some(p + 1);
        }
        p += 1;
    }
    None
}

/// Decodes the four BCJ2 streams. The output is shorter than `output_size` when the main stream
/// ends early.
pub fn decode_bcj2(main: &[u8], call: &[u8], jump: &[u8], rc: &[u8], output_size: u64) -> SzResult<Vec<u8>> {
    if rc.len() < 5 {
        return Err(SzError::Corrupt("BCJ2: range coder stream too short.".into()));
    }
    if rc[0] != 0 {
        return Err(SzError::Corrupt("BCJ2: range coder stream must start with 0x00.".into()));
    }
    let mut code = u32::from_be_bytes([rc[1], rc[2], rc[3], rc[4]]);
    if code == 0xFFFF_FFFF {
        return Err(SzError::Corrupt("BCJ2: range coder stream starts with an invalid code.".into()));
    }
    let output_size = output_size as u128;
    let mut range: u32 = 0xFFFF_FFFF;
    let mut rc_pos = 5usize;
    let mut call_pos = 0usize;
    let mut jump_pos = 0usize;
    let mut main_pos = 0usize;
    let mut prev_byte: u32 = 0;
    let mut probs = [(BIT_MODEL_TOTAL >> 1) as u16; NUM_PROBS];
    let mut output: Vec<u8> = Vec::new();

    loop {
        if range < TOP_VALUE {
            if rc_pos >= rc.len() {
                return Err(SzError::Corrupt("BCJ2: unexpected end of range coder stream.".into()));
            }
            range <<= 8;
            code = code << 8 | rc[rc_pos] as u32;
            rc_pos += 1;
        }
        let want = (main_pos as u128 + output_size).saturating_sub(output.len() as u128);
        let end = (main.len() as u128).min(want) as usize;
        let opcode_pos;
        if prev_byte == 0x0F && main_pos < end && main[main_pos] & 0xF0 == 0x80 {
            opcode_pos = main_pos;
        } else if let Some(p) = find_opcode(main, main_pos, end) {
            opcode_pos = p;
        } else {
            if main_pos < end {
                output.extend_from_slice(&main[main_pos..end]);
            }
            break;
        }
        let opcode = main[opcode_pos];
        if opcode_pos > main_pos {
            prev_byte = main[opcode_pos - 1] as u32;
        }
        output.extend_from_slice(&main[main_pos..opcode_pos + 1]);
        main_pos = opcode_pos + 1;

        let prob_index = match opcode {
            0xE8 => 2 + prev_byte as usize,
            0xE9 => 1,
            _ => 0,
        };
        let ttt = probs[prob_index] as u32;
        let bound = (range >> NUM_MODEL_BITS) * ttt;
        if code < bound {
            range = bound;
            probs[prob_index] = (ttt + ((BIT_MODEL_TOTAL - ttt) >> NUM_MOVE_BITS)) as u16;
            prev_byte = opcode as u32;
            continue;
        }
        range -= bound;
        code -= bound;
        probs[prob_index] = (ttt - (ttt >> NUM_MOVE_BITS)) as u16;

        let val = if opcode == 0xE8 {
            if call_pos + 4 > call.len() {
                return Err(SzError::Corrupt("BCJ2: unexpected end of CALL stream.".into()));
            }
            let v = u32::from_be_bytes([call[call_pos], call[call_pos + 1], call[call_pos + 2], call[call_pos + 3]]);
            call_pos += 4;
            v
        } else {
            if jump_pos + 4 > jump.len() {
                return Err(SzError::Corrupt("BCJ2: unexpected end of JUMP stream.".into()));
            }
            let v = u32::from_be_bytes([jump[jump_pos], jump[jump_pos + 1], jump[jump_pos + 2], jump[jump_pos + 3]]);
            jump_pos += 4;
            v
        };
        let val = val.wrapping_sub(output.len() as u32).wrapping_sub(4);
        output.extend_from_slice(&val.to_le_bytes());
        prev_byte = val >> 24;
    }
    if output.len() as u128 > output_size {
        output.truncate(output_size as usize);
    }
    Ok(output)
}
