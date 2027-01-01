//! Filters of RAR 5 and the standard filters of the RAR 3 virtual machine: a port of the
//! Cython module `refinery.lib.unrar.filters` (`filters.pyx`), which is what the reference loads.

use super::{RarError, R};

pub const FILTER_DELTA: u32 = 0;
pub const FILTER_E8: u32 = 1;
pub const FILTER_E8E9: u32 = 2;
pub const FILTER_ARM: u32 = 3;
pub const FILTER_NONE: u32 = 8;

/// `apply_filter` for RAR 5.
pub fn apply_filter(data: Vec<u8>, filter_type: u32, channels: u32, file_offset: u64) -> Vec<u8> {
    match filter_type {
        FILTER_E8 | FILTER_E8E9 => filter_e8(data, filter_type == FILTER_E8E9, file_offset),
        FILTER_ARM => filter_arm(data, file_offset),
        FILTER_DELTA => filter_delta(data, channels as i64),
        _ => data,
    }
}

fn read32(data: &[u8], pos: usize) -> u32 {
    u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap())
}

fn e8_transform(data: &mut [u8], data_size: usize, include_e9: bool, offset_of: impl Fn(usize) -> u32) {
    const FILE_SIZE: u32 = 0x1000000;
    let mut cur_pos = 0usize;
    while cur_pos + 4 < data_size {
        let b = data[cur_pos];
        cur_pos += 1;
        if b == 0xE8 || (include_e9 && b == 0xE9) {
            let offset = offset_of(cur_pos);
            let addr = read32(data, cur_pos);
            if addr & 0x80000000 != 0 {
                if addr.wrapping_add(offset) & 0x80000000 == 0 {
                    let val = addr.wrapping_add(FILE_SIZE);
                    data[cur_pos..cur_pos + 4].copy_from_slice(&val.to_le_bytes());
                }
            } else if addr.wrapping_sub(FILE_SIZE) & 0x80000000 != 0 {
                let val = addr.wrapping_sub(offset);
                data[cur_pos..cur_pos + 4].copy_from_slice(&val.to_le_bytes());
            }
            cur_pos += 4;
        }
    }
}

fn filter_e8(mut data: Vec<u8>, include_e9: bool, file_offset: u64) -> Vec<u8> {
    let size = data.len();
    e8_transform(&mut data, size, include_e9, |cur_pos| ((cur_pos as u64).wrapping_add(file_offset) % 0x1000000) as u32);
    data
}

fn filter_arm(mut data: Vec<u8>, file_offset: u64) -> Vec<u8> {
    let size = data.len();
    let mut cur_pos = 0usize;
    while cur_pos + 3 < size {
        if data[cur_pos + 3] == 0xEB {
            let mut offset = data[cur_pos] as u32 + data[cur_pos + 1] as u32 * 0x100 + data[cur_pos + 2] as u32 * 0x10000;
            offset = offset.wrapping_sub((file_offset.wrapping_add(cur_pos as u64) / 4) as u32);
            data[cur_pos] = offset as u8;
            data[cur_pos + 1] = (offset >> 8) as u8;
            data[cur_pos + 2] = (offset >> 16) as u8;
        }
        cur_pos += 4;
    }
    data
}

fn filter_delta(data: Vec<u8>, channels: i64) -> Vec<u8> {
    if channels < 1 {
        return data;
    }
    let size = data.len();
    let mut dst = vec![0u8; size];
    let mut src_pos = 0usize;
    let channels = channels as u64;
    let mut cur_channel: u64 = 0;
    // Channels at or beyond the size of the data write nothing.
    while cur_channel < channels && cur_channel < size as u64 {
        let mut prev_byte = 0u8;
        let mut dest_pos = cur_channel as usize;
        while dest_pos < size {
            prev_byte = prev_byte.wrapping_sub(data[src_pos]);
            dst[dest_pos] = prev_byte;
            src_pos += 1;
            dest_pos += channels as usize;
        }
        cur_channel += 1;
    }
    dst
}

pub const VMSF_NONE: u32 = 0;
pub const VMSF_E8: u32 = 1;
pub const VMSF_E8E9: u32 = 2;
pub const VMSF_ITANIUM: u32 = 3;
pub const VMSF_RGB: u32 = 4;
pub const VMSF_AUDIO: u32 = 5;
pub const VMSF_DELTA: u32 = 6;

/// `identify_v3_filter`.
pub fn identify_v3_filter(code_crc: u32) -> u32 {
    match code_crc {
        0xAD576887 => VMSF_E8,
        0x3CD7E57E => VMSF_E8E9,
        0x3769893F => VMSF_ITANIUM,
        0x0E06077D => VMSF_DELTA,
        0x1C2C5DC8 => VMSF_RGB,
        0xBC85E701 => VMSF_AUDIO,
        _ => VMSF_NONE,
    }
}

/// Cython's conversion of a Python integer to a C `int`.
fn as_int(value: u64) -> R<i32> {
    i32::try_from(value).map_err(|_| RarError::Other("value too large to convert to int".into()))
}

/// `execute_v3_filter`.
pub fn execute_v3_filter(filter_type: u32, data: Vec<u8>, block_length: usize, init_r: &[u64; 8]) -> R<Vec<u8>> {
    match filter_type {
        VMSF_E8 | VMSF_E8E9 => Ok(v3_filter_e8(data, block_length, filter_type == VMSF_E8E9, init_r)),
        VMSF_ITANIUM => Ok(v3_filter_itanium(data, block_length, init_r)),
        VMSF_DELTA => {
            let channels = as_int(init_r[0])?;
            let mut data = data;
            data.truncate(block_length);
            Ok(filter_delta(data, channels as i64))
        }
        VMSF_RGB => v3_filter_rgb(data, block_length, init_r),
        VMSF_AUDIO => v3_filter_audio(data, block_length, init_r),
        _ => Err(RarError::Other(format!("Non-standard RAR3 VM filter type: {}", filter_type))),
    }
}

fn v3_filter_e8(mut data: Vec<u8>, data_size: usize, include_e9: bool, init_r: &[u64; 8]) -> Vec<u8> {
    let file_offset = init_r[6] as u32;
    let size = data_size.min(data.len());
    e8_transform(&mut data, size, include_e9, |cur_pos| (cur_pos as u32).wrapping_add(file_offset));
    data
}

fn v3_filter_itanium(mut data: Vec<u8>, data_size: usize, init_r: &[u64; 8]) -> Vec<u8> {
    let mut file_offset = init_r[6] as u32;
    if data_size <= 21 {
        return data;
    }
    file_offset >>= 4;
    let end = ((data_size as u32 - 21 + 15) >> 4).wrapping_add(file_offset);
    let mut pos = 0usize;
    loop {
        let mut m = (0x334B0000u32 >> (data[pos] & 0x1E)) & 3;
        if m != 0 {
            m += 1;
            loop {
                let p = pos + m as usize * 5 - 8;
                if (data[p + 3] >> m) & 0xF == 5 {
                    let mut raw = read32(&data, p);
                    let v = ((raw >> m).wrapping_sub(file_offset)) & 0xFFFFF;
                    raw &= !(0xFFFFFu32 << m);
                    raw |= v << m;
                    data[p..p + 4].copy_from_slice(&raw.to_le_bytes());
                }
                m += 1;
                if m > 4 {
                    break;
                }
            }
        }
        pos += 16;
        file_offset = file_offset.wrapping_add(1);
        if file_offset == end {
            break;
        }
    }
    data
}

fn v3_filter_rgb(data: Vec<u8>, data_size: usize, init_r: &[u64; 8]) -> R<Vec<u8>> {
    let width = as_int(init_r[0])? as i64 - 3;
    let pos_r = as_int(init_r[1])? as i64;
    let channels: i64 = 3;
    let size = data_size as i64;
    let mut dst = vec![0u8; data_size];
    let mut src_pos = 0usize;
    for cur_channel in 0..channels {
        let mut prev_byte: u8 = 0;
        let mut i = cur_channel;
        while i < size {
            let mut predicted = prev_byte as i64;
            let upper_pos = i - width;
            if channels <= upper_pos && upper_pos < size {
                let upper_left = dst[(upper_pos - channels) as usize] as i64;
                let upper = dst[upper_pos as usize] as i64;
                predicted = prev_byte as i64 + upper - upper_left;
                let pa = (predicted - prev_byte as i64).abs();
                let pb = (predicted - upper).abs();
                let pc = (predicted - upper_left).abs();
                predicted = if pa <= pb && pa <= pc {
                    prev_byte as i64
                } else if pb <= pc {
                    upper
                } else {
                    upper_left
                };
            }
            if (src_pos as i64) < size {
                prev_byte = (predicted - data[src_pos] as i64) as u8;
                dst[i as usize] = prev_byte;
                src_pos += 1;
            }
            i += channels;
        }
    }
    if size >= 3 {
        let border = size - 2;
        let mut i = pos_r;
        while i < border {
            // A negative start writes outside the buffer in the reference; these bytes are
            // skipped here.
            if i >= 0 {
                let g = dst[i as usize + 1];
                dst[i as usize] = dst[i as usize].wrapping_add(g);
                dst[i as usize + 2] = dst[i as usize + 2].wrapping_add(g);
            }
            i += 3;
        }
    }
    Ok(dst)
}

fn v3_filter_audio(data: Vec<u8>, data_size: usize, init_r: &[u64; 8]) -> R<Vec<u8>> {
    let mut channels = as_int(init_r[0])? as i64;
    if channels == 0 {
        channels = 1;
    }
    let size = data_size as i64;
    let mut dst = vec![0u8; data_size];
    let mut src_pos = 0usize;
    let mut cur_channel = 0i64;
    while cur_channel < channels {
        let mut prev_byte: u32 = 0;
        let mut prev_delta: u32 = 0;
        let (mut d1, mut d2): (i32, i32) = (0, 0);
        let (mut k1, mut k2, mut k3): (i32, i32, i32) = (0, 0, 0);
        let mut dif = [0u32; 7];
        let mut byte_count = 0u32;
        let mut i = cur_channel;
        while i < size {
            if src_pos as i64 >= size {
                break;
            }
            let d3 = d2;
            d2 = prev_delta.wrapping_sub(d1 as u32) as i32;
            d1 = prev_delta as i32;
            let mut predicted = (8u32.wrapping_mul(prev_byte))
                .wrapping_add((k1 as u32).wrapping_mul(d1 as u32))
                .wrapping_add((k2 as u32).wrapping_mul(d2 as u32))
                .wrapping_add((k3 as u32).wrapping_mul(d3 as u32));
            predicted = (predicted >> 3) & 0xFF;
            let cur_byte = data[src_pos] as u32;
            src_pos += 1;
            predicted = predicted.wrapping_sub(cur_byte) & 0xFF;
            dst[i as usize] = predicted as u8;
            let delta = predicted.wrapping_sub(prev_byte) & 0xFF;
            prev_delta = if delta >= 128 { delta.wrapping_sub(256) } else { delta };
            prev_byte = predicted;
            let d = if cur_byte < 128 { cur_byte as i32 } else { cur_byte as i32 - 256 };
            let d = ((d as u32) << 3) as i32;
            dif[0] = dif[0].wrapping_add(d.unsigned_abs());
            dif[1] = dif[1].wrapping_add(d.wrapping_sub(d1).unsigned_abs());
            dif[2] = dif[2].wrapping_add(d.wrapping_add(d1).unsigned_abs());
            dif[3] = dif[3].wrapping_add(d.wrapping_sub(d2).unsigned_abs());
            dif[4] = dif[4].wrapping_add(d.wrapping_add(d2).unsigned_abs());
            dif[5] = dif[5].wrapping_add(d.wrapping_sub(d3).unsigned_abs());
            dif[6] = dif[6].wrapping_add(d.wrapping_add(d3).unsigned_abs());
            if byte_count & 0x1F == 0 {
                let mut min_dif = dif[0];
                let mut num_min_dif = 0;
                dif[0] = 0;
                for j in 1..7 {
                    if dif[j] < min_dif {
                        min_dif = dif[j];
                        num_min_dif = j;
                    }
                    dif[j] = 0;
                }
                match num_min_dif {
                    1 if k1 >= -16 => k1 -= 1,
                    2 if k1 < 16 => k1 += 1,
                    3 if k2 >= -16 => k2 -= 1,
                    4 if k2 < 16 => k2 += 1,
                    5 if k3 >= -16 => k3 -= 1,
                    6 if k3 < 16 => k3 += 1,
                    _ => {}
                }
            }
            byte_count += 1;
            i += channels;
        }
        cur_channel += 1;
        if cur_channel >= size {
            // Channels beyond the data write nothing.
            break;
        }
    }
    Ok(dst)
}
