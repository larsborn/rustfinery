//! The decoders of 7z folders: a port of `refinery.lib.un7z.coders`.

use std::collections::HashSet;

use super::headers::Folder;
use super::{SzError, SzResult};

pub const CODEC_COPY: &[u8] = b"\x00";
pub const CODEC_DELTA: &[u8] = b"\x03";
pub const CODEC_LZMA2: &[u8] = b"\x21";
pub const CODEC_LZMA: &[u8] = b"\x03\x01\x01";
pub const CODEC_PPMD: &[u8] = b"\x03\x04\x01";
pub const CODEC_BCJ_X86: &[u8] = b"\x03\x03\x01\x03";
pub const CODEC_BCJ2: &[u8] = b"\x03\x03\x01\x1B";
pub const CODEC_PPC: &[u8] = b"\x03\x03\x02\x05";
pub const CODEC_IA64: &[u8] = b"\x03\x03\x04\x01";
pub const CODEC_ARM: &[u8] = b"\x03\x03\x05\x01";
pub const CODEC_ARMT: &[u8] = b"\x03\x03\x07\x01";
pub const CODEC_ARM64: &[u8] = b"\x0a";
pub const CODEC_RISCV: &[u8] = b"\x0b";
pub const CODEC_SPARC: &[u8] = b"\x03\x03\x08\x05";
pub const CODEC_DEFLATE: &[u8] = b"\x04\x01\x08";
pub const CODEC_DEFLATE64: &[u8] = b"\x04\x01\x09";
pub const CODEC_BZIP2: &[u8] = b"\x04\x02\x02";
pub const CODEC_AES256SHA256: &[u8] = b"\x06\xF1\x07\x01";

const M32: u64 = 0xFFFF_FFFF;

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn other(message: impl Into<String>) -> SzError {
    SzError::Other(message.into())
}

fn le_int(data: &[u8]) -> u64 {
    data.iter().rev().fold(0u64, |acc, b| acc << 8 | *b as u64)
}

// ---------------------------------------------------------------------------------------------
// decompressors

/// `parse_lzma_properties` followed by the raw decoder of liblzma.
fn decompress_lzma(data: &[u8], props: &[u8], size: u64, version: u32) -> SzResult<Vec<u8>> {
    let Some(&pv) = props.first() else {
        return Err(other("index out of range"));
    };
    let limit = usize::try_from(size).unwrap_or(usize::MAX);
    if version == 1 {
        let ds = le_int(&props[1..props.len().min(5)]);
        let lc = pv % 9;
        let rest = pv / 9;
        let lp = rest % 5;
        let pb = rest / 5;
        if !(lc <= 8 && lp <= 4 && pb <= 4) {
            return Err(other(format!("Invalid LZMA1 properties lc={} lp={} pb={}.", lc, lp, pb)));
        }
        super::lzma::decode_lzma1(lc as u32, lp as u32, pb as u32, ds, data, limit)
            .map_err(|e| other(e.message()))
    } else {
        if pv > 40 {
            return Err(other(format!("Invalid LZMA2 encoded dictionary size pv={}", pv)));
        }
        let (ph, pl) = (pv / 2, pv % 2);
        let ds: u64 = if pv == 40 { 0xFFFF_FFFF } else { ((pl as u64) + 2) << (ph as u64 + 11) };
        super::lzma::decode_lzma2(ds, data, limit).map_err(|e| other(e.message()))
    }
}

fn decompress_ppmd(data: &[u8], props: &[u8], size: u64) -> SzResult<Vec<u8>> {
    if props.len() < 5 {
        return Err(SzError::Corrupt("PPMd properties too short.".into()));
    }
    let order = props[0] as u32;
    let mem_size = le_int(&props[1..5]);
    super::ppmd7::decode(order, mem_size, data, size).map_err(other)
}

/// `zlib.decompressobj(-15).decompress(data, max_length=size)`.
#[cfg(not(feature = "compression"))]
fn decompress_deflate(_data: &[u8], _size: u64) -> SzResult<Vec<u8>> {
    Err(SzError::NotImplemented("deflate (the feature `compression` is not enabled)".into()))
}

/// `zlib.decompressobj(-15).decompress(data, max_length=size)`.
#[cfg(feature = "compression")]
fn decompress_deflate(data: &[u8], size: u64) -> SzResult<Vec<u8>> {
    use crate::units::compression::zl::{Inflater, Outcome};
    // A maximum length of zero means no limit for zlib.
    let limit = match usize::try_from(size).unwrap_or(usize::MAX) {
        0 => usize::MAX,
        n => n,
    };
    let mut inflater = Inflater::new(data, -15);
    let mut fed = 0usize;
    const STEP: usize = 64;
    loop {
        fed = (fed + STEP).min(data.len());
        match inflater.feed(fed) {
            Err(message) => return Err(other(format!("Error -3 while decompressing data: {}", message))),
            Ok(Outcome::Eof) => break,
            Ok(Outcome::More) => {
                if inflater.out.len() >= limit || fed >= data.len() {
                    break;
                }
            }
        }
        if inflater.out.len() >= limit {
            break;
        }
    }
    let mut out = std::mem::take(&mut inflater.out);
    out.truncate(limit);
    Ok(out)
}

fn decompress_deflate64(data: &[u8]) -> SzResult<Vec<u8>> {
    crate::units::formats::archive::zip::deflate64::deflate64(data)
        .map_err(|_| other("While building Huffman table: The start position exceeded the maximum value."))
}

fn decompress_bzip2(data: &[u8]) -> SzResult<Vec<u8>> {
    crate::units::formats::archive::codecs::bzip2(data).map_err(|e| match e {
        crate::error::Error::NotImplemented(m) => SzError::NotImplemented(m),
        e => other(e.to_string()),
    })
}

// ---------------------------------------------------------------------------------------------
// filters

fn fixed_start_offset(props: &[u8]) -> SzResult<u64> {
    if !props.is_empty() {
        return Err(SzError::Unsupported(format!("The filter takes no properties; got {} bytes.", props.len())));
    }
    Ok(0)
}

fn aligned_start_offset(props: &[u8], alignment: u64) -> SzResult<u64> {
    if props.is_empty() {
        return Ok(0);
    }
    if props.len() != 4 {
        return Err(SzError::Unsupported(format!("The filter takes 0 or 4 property bytes; got {}.", props.len())));
    }
    let offset = le_int(props);
    if offset % alignment != 0 {
        return Err(SzError::Unsupported(format!(
            "The start offset {:#x} is not a multiple of {}.",
            offset, alignment
        )));
    }
    Ok(offset)
}

fn filter_delta(data: &[u8], props: &[u8]) -> SzResult<Vec<u8>> {
    if props.len() != 1 {
        return Err(SzError::Unsupported(format!("The delta filter takes 1 property byte; got {}.", props.len())));
    }
    let distance = props[0] as usize + 1;
    let mut state = vec![0u8; distance];
    let mut output = vec![0u8; data.len()];
    let mut j = 0;
    for i in 0..data.len() {
        let b = data[i].wrapping_add(state[j]);
        state[j] = b;
        output[i] = b;
        j += 1;
        if j == distance {
            j = 0;
        }
    }
    Ok(output)
}

const BCJ_ALLOWED_MASKS: [u64; 8] = [0, 1, 2, 4, 8, 9, 10, 12];
const BCJ_MASK_TO_BIT_NUMBER: [u64; 8] = [0, 1, 2, 2, 3, 3, 3, 3];

fn test86(b: u8) -> bool {
    b == 0x00 || b == 0xFF
}

fn filter_bcj_x86(data: &[u8], props: &[u8]) -> SzResult<Vec<u8>> {
    let ip = fixed_start_offset(props)?;
    let mut buf = data.to_vec();
    let size = buf.len();
    if size < 5 {
        return Ok(buf);
    }
    let mut prev_mask: u64 = 0;
    let mut prev_pos: i128 = ip as i128 - 5;
    let mut pos = 0usize;
    let limit = size - 5;
    while pos <= limit {
        let b = buf[pos];
        if b != 0xE8 && b != 0xE9 {
            pos += 1;
            continue;
        }
        let offset = ip as i128 + pos as i128 - prev_pos;
        prev_pos = ip as i128 + pos as i128;
        if offset > 5 {
            prev_mask = 0;
        } else {
            for _ in 0..offset {
                prev_mask &= 0x77;
                prev_mask <<= 1;
            }
        }
        if !test86(buf[pos + 4]) || !BCJ_ALLOWED_MASKS.contains(&(prev_mask >> 1)) {
            pos += 1;
            prev_mask |= 1;
            if test86(buf[pos + 3]) {
                prev_mask |= 0x10;
            }
            continue;
        }
        let mut src = le_int(&buf[pos + 1..pos + 5]);
        let distance = (ip + pos as u64 + 5) & M32;
        let idx = *BCJ_MASK_TO_BIT_NUMBER
            .get((prev_mask >> 1) as usize)
            .ok_or_else(|| other("list index out of range"))?;
        let mut dest;
        loop {
            dest = src.wrapping_sub(distance) & M32;
            if prev_mask == 0 {
                break;
            }
            let check = (dest >> (24 - idx * 8)) & 0xFF;
            if check != 0x00 && check != 0xFF {
                break;
            }
            src = dest ^ (((1u64 << (32 - idx * 8)) - 1) & M32);
        }
        buf[pos + 1] = dest as u8;
        buf[pos + 2] = (dest >> 8) as u8;
        buf[pos + 3] = (dest >> 16) as u8;
        buf[pos + 4] = if (dest >> 24) & 1 != 0 { 0xFF } else { 0x00 };
        pos += 5;
        prev_mask = 0;
    }
    Ok(buf)
}

fn filter_arm(data: &[u8], props: &[u8]) -> SzResult<Vec<u8>> {
    let ip = fixed_start_offset(props)?;
    let mut buf = data.to_vec();
    let mut pos = 0usize;
    while pos + 3 < buf.len() {
        if buf[pos + 3] == 0xEB {
            let mut val = buf[pos] as u64 | (buf[pos + 1] as u64) << 8 | (buf[pos + 2] as u64) << 16;
            val <<= 2;
            let mut target = val.wrapping_sub(ip + pos as u64 + 8) & 0x03FF_FFFF;
            target >>= 2;
            buf[pos] = target as u8;
            buf[pos + 1] = (target >> 8) as u8;
            buf[pos + 2] = (target >> 16) as u8;
        }
        pos += 4;
    }
    Ok(buf)
}

fn filter_armt(data: &[u8], props: &[u8]) -> SzResult<Vec<u8>> {
    let ip = fixed_start_offset(props)?;
    let mut buf = data.to_vec();
    let mut pos = 0usize;
    while pos + 3 < buf.len() {
        let b1 = buf[pos + 1];
        if (b1 & 0xF8) == 0xF0 && (buf[pos + 3] & 0xF8) == 0xF8 {
            let val = ((b1 as u64 & 7) << 19)
                | (buf[pos] as u64) << 11
                | ((buf[pos + 3] as u64 & 7) << 8)
                | buf[pos + 2] as u64;
            let cur = (ip + pos as u64 + 4) >> 1;
            let target = val.wrapping_sub(cur) & 0x003F_FFFF;
            buf[pos] = (target >> 11) as u8;
            buf[pos + 1] = 0xF0 | ((target >> 19) & 7) as u8;
            buf[pos + 2] = target as u8;
            buf[pos + 3] = 0xF8 | ((target >> 8) & 7) as u8;
            pos += 4;
        } else {
            pos += 2;
        }
    }
    Ok(buf)
}

fn filter_ppc(data: &[u8], props: &[u8]) -> SzResult<Vec<u8>> {
    let ip = fixed_start_offset(props)?;
    let mut buf = data.to_vec();
    let mut pos = 0usize;
    while pos + 3 < buf.len() {
        if buf[pos] == 0x48 && (buf[pos + 3] & 3) == 1 {
            let val = ((buf[pos] as u64 & 3) << 24)
                | (buf[pos + 1] as u64) << 16
                | (buf[pos + 2] as u64) << 8
                | (buf[pos + 3] as u64 & 0xFC);
            let target = val.wrapping_sub(ip + pos as u64) & 0x03FF_FFFF;
            buf[pos] = 0x48 | ((target >> 24) & 3) as u8;
            buf[pos + 1] = (target >> 16) as u8;
            buf[pos + 2] = (target >> 8) as u8;
            buf[pos + 3] = (target & 0xFC) as u8 | 1;
        }
        pos += 4;
    }
    Ok(buf)
}

fn ia64_mask(template: u8) -> u8 {
    match template {
        0x10 | 0x11 | 0x18 | 0x19 | 0x1C | 0x1D => 4,
        0x12 | 0x13 => 6,
        0x16 | 0x17 => 7,
        _ => 0,
    }
}

fn filter_ia64(data: &[u8], props: &[u8]) -> SzResult<Vec<u8>> {
    let ip = fixed_start_offset(props)?;
    let mut buf = data.to_vec();
    let mut pos = 0usize;
    while pos + 15 < buf.len() {
        let mask = ia64_mask(buf[pos] & 0x1F);
        if mask != 0 {
            for bit_pos in 0..3u32 {
                if mask & (1 << bit_pos) == 0 {
                    continue;
                }
                let bit_offset = bit_pos as usize * 41 + 5;
                let byte_start = bit_offset >> 3;
                let bit_start = bit_offset & 7;
                let mut raw = 0u64;
                for k in 0..6 {
                    raw |= (buf[pos + byte_start + k] as u64) << (8 * k);
                }
                let mut inst = (raw >> bit_start) & 0x1FF_FFFF_FFFF;
                if ((inst >> 37) & 0x0F) == 5 && ((inst >> 9) & 7) == 0 {
                    let mut src = ((inst >> 13) & 0x0F_FFFF) | (((inst >> 36) & 1) << 20);
                    src = (src << 4) & M32;
                    src = src.wrapping_sub(ip + pos as u64) & M32;
                    src >>= 4;
                    inst &= !(0x1F_FFFFu64 << 13);
                    inst |= (src & 0x0F_FFFF) << 13;
                    inst |= ((src >> 20) & 1) << 36;
                    raw &= !(0x1FF_FFFF_FFFFu64 << bit_start);
                    raw |= inst << bit_start;
                    for k in 0..6 {
                        buf[pos + byte_start + k] = (raw >> (8 * k)) as u8;
                    }
                }
            }
        }
        pos += 16;
    }
    Ok(buf)
}

fn filter_sparc(data: &[u8], props: &[u8]) -> SzResult<Vec<u8>> {
    let ip = fixed_start_offset(props)?;
    let mut buf = data.to_vec();
    let mut pos = 0usize;
    while pos + 3 < buf.len() {
        let b0 = buf[pos];
        let b1 = buf[pos + 1];
        if (b0 == 0x40 && (b1 & 0xC0) == 0) || (b0 == 0x7F && b1 >= 0xC0) {
            let mut val = (b0 as u64) << 24 | (b1 as u64) << 16 | (buf[pos + 2] as u64) << 8 | buf[pos + 3] as u64;
            val = (val << 2) & M32;
            val = val.wrapping_sub(ip + pos as u64) & M32;
            val &= 0x01FF_FFFF;
            val = val.wrapping_sub(1 << 24) & M32;
            val ^= 0xFF00_0000;
            val >>= 2;
            val |= 0x4000_0000;
            buf[pos] = (val >> 24) as u8;
            buf[pos + 1] = (val >> 16) as u8;
            buf[pos + 2] = (val >> 8) as u8;
            buf[pos + 3] = val as u8;
        }
        pos += 4;
    }
    Ok(buf)
}

fn filter_arm64(data: &[u8], props: &[u8]) -> SzResult<Vec<u8>> {
    let ip = aligned_start_offset(props, 4)?;
    let mut buf = data.to_vec();
    let mut pos = 0usize;
    let size = buf.len() & !3;
    let flag: u64 = 1 << 20;
    let mask: u64 = (1 << 24) - (flag << 1);
    while pos < size {
        let mut v = le_int(&buf[pos..pos + 4]);
        let pc = ip + pos as u64;
        pos += 4;
        if v.wrapping_sub(0x9400_0000) & 0xFC00_0000 == 0 {
            let c = pc >> 2;
            v = v.wrapping_sub(c) & M32;
            v &= 0x03FF_FFFF;
            v |= 0x9400_0000;
            buf[pos - 4..pos].copy_from_slice(&(v as u32).to_le_bytes());
            continue;
        }
        if v.wrapping_sub(0x9000_0000) & 0x9F00_0000 == 0 {
            v = v.wrapping_sub(0x9000_0000).wrapping_add(flag) & M32;
            if v & mask != 0 {
                continue;
            }
            let mut z = (v & 0xFFFF_FFE0) | (v >> 26);
            let c = (pc >> (12 - 3)) & (M32 ^ 7);
            z = z.wrapping_sub(c) & M32;
            v = 0x9000_0000 | (v & 0x1F);
            v |= z << 26;
            v |= (z & ((flag << 1) - 1)).wrapping_sub(flag) & 0x00FF_FFE0;
            v &= M32;
            buf[pos - 4..pos].copy_from_slice(&(v as u32).to_le_bytes());
        }
    }
    Ok(buf)
}

fn filter_riscv(data: &[u8], props: &[u8]) -> SzResult<Vec<u8>> {
    let ip = aligned_start_offset(props, 2)?;
    let mut buf = data.to_vec();
    let size = buf.len() & !1;
    if size <= 6 {
        return Ok(buf);
    }
    let limit = size - 6;
    let mut pos = 0usize;
    let le16 = |buf: &[u8], p: usize| buf[p] as u64 | (buf[p + 1] as u64) << 8;
    let le32 = |buf: &[u8], p: usize| le_int(&buf[p..p + 4]);
    let put32 = |buf: &mut [u8], p: usize, v: u64| buf[p..p + 4].copy_from_slice(&(v as u32).to_le_bytes());
    while pos < limit {
        let mut b = buf[pos] as u64;
        let mut a = ((b ^ 0x10) + 1) & 0xFF;
        if a & 0x77 != 0 {
            let b2 = buf[pos + 2] as u64;
            let a2 = ((b2 ^ 0x10) + 1) & 0xFF;
            pos += 4;
            if a2 & 0x77 != 0 {
                continue;
            }
            pos -= 2;
            if pos >= limit {
                break;
            }
            a = a2;
            b = b2;
        }
        let _ = b;
        let pc = ip + pos as u64;
        if a & 8 == 0 {
            a = ((le16(&buf, pos) ^ 0x10) + 1) & 0xFFFF;
            a = a.wrapping_sub(0x100 - 0x7F) & 0xFFFF;
            if a & 0xD80 != 0 {
                pos += 4;
                continue;
            }
            let a_old = (a + (0xEF - 0x7F)) & 0xFFF;
            let mut v = (buf[pos + 3] as u64) << 1 | (buf[pos + 2] as u64) << 9 | (a & 0xF000) << 5;
            v = v.wrapping_sub(pc) & M32;
            a = a_old;
            a |= (v << 11) & (1 << 31);
            a |= (v << 20) & (0x3FF << 21);
            a |= (v << 9) & (1 << 20);
            a |= v & (0xFF << 12);
            a &= M32;
            put32(&mut buf, pos, a);
            pos += 4;
        } else {
            let v = ((le16(&buf, pos) ^ 0x10) + 1) & 0xFFFF;
            let a = le32(&buf, pos);
            if v & 0xE80 == 0 {
                let r = a >> 27;
                let check = (v.wrapping_sub(3 << 12).wrapping_sub(2 << 7).wrapping_sub(8) << 18) & M32;
                if check < (r & 0x1D) {
                    let mut b32 = (buf[pos + 4] as u64) << 24
                        | (buf[pos + 5] as u64) << 16
                        | (buf[pos + 6] as u64) << 8
                        | buf[pos + 7] as u64;
                    b32 = b32.wrapping_sub(pc) & M32;
                    let v2 = a >> 12;
                    let mut inst = (r << 7) + 0x17;
                    inst = inst.wrapping_add((b32 + 0x800) & 0xFFFF_F000) & M32;
                    let fup = (v2 | ((b32 << 20) & M32)) & M32;
                    put32(&mut buf, pos, inst);
                    put32(&mut buf, pos + 4, fup);
                    pos += 8;
                } else {
                    pos += 4;
                }
            } else {
                let b32 = le32(&buf, pos + 4);
                let check = (b32.wrapping_sub(3) ^ (v << 8)) & 0xF8003 == 0;
                if !check {
                    pos += 6;
                } else {
                    let fup = (a & 0xFFFF_F000) | ((b32 >> 20) & 0xFFF);
                    let inst = ((b32 << 12) & M32) | (0x17 + (2 << 7));
                    put32(&mut buf, pos, inst & M32);
                    put32(&mut buf, pos + 4, fup);
                    pos += 8;
                }
            }
        }
    }
    Ok(buf)
}

// ---------------------------------------------------------------------------------------------
// AES-256 with the key derivation of 7-Zip

const AES_CYCLES_POWER_MAX: u32 = 24;
const AES_CYCLES_POWER_NO_HASHING: u32 = 0x3F;

fn derive_aes256sha256_key(cycles_power: u32, salt: &[u8], password: &[u8]) -> SzResult<[u8; 32]> {
    use sha2::{Digest, Sha256};
    let mut material = salt.to_vec();
    material.extend_from_slice(password);
    let mut key = [0u8; 32];
    if cycles_power == AES_CYCLES_POWER_NO_HASHING {
        let n = material.len().min(32);
        key[..n].copy_from_slice(&material[..n]);
        return Ok(key);
    }
    if cycles_power > AES_CYCLES_POWER_MAX {
        return Err(SzError::Unsupported(format!(
            "AES-256-SHA-256 key derivation with 2^{} rounds is not supported.",
            cycles_power
        )));
    }
    let mut h = Sha256::new();
    let mut block = material.clone();
    let n = material.len();
    block.extend_from_slice(&[0u8; 8]);
    for i in 0u64..(1u64 << cycles_power) {
        block[n..].copy_from_slice(&i.to_le_bytes());
        h.update(&block);
    }
    key.copy_from_slice(&h.finalize());
    Ok(key)
}

fn decrypt_aes256sha256(data: &[u8], props: &[u8], password: &str) -> SzResult<Vec<u8>> {
    use cipher::{BlockCipherDecrypt, KeyInit};
    let mut cycles_power = 0u32;
    let mut salt: Vec<u8> = Vec::new();
    let mut iv: Vec<u8> = Vec::new();
    if let Some(&first) = props.first() {
        cycles_power = (first & 0x3F) as u32;
        if first & 0xC0 != 0 {
            if props.len() < 2 {
                return Err(SzError::Corrupt("AES-256-SHA-256 properties too short.".into()));
            }
            let salt_size = ((first >> 7) & 1) as usize + (props[1] >> 4) as usize;
            let iv_size = ((first >> 6) & 1) as usize + (props[1] & 0x0F) as usize;
            let prop_data = &props[2..];
            let s = salt_size.min(prop_data.len());
            salt = prop_data[..s].to_vec();
            let e = (salt_size + iv_size).min(prop_data.len());
            iv = prop_data[s.min(e)..e].to_vec();
        }
    }
    if iv.len() < 16 {
        iv.resize(16, 0);
    }
    let password: Vec<u8> = password.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let key = derive_aes256sha256_key(cycles_power, &salt, &password)?;
    if iv.len() != 16 {
        return Err(other("Incorrect IV length (it must be 16 bytes long)"));
    }
    if data.len() % 16 != 0 {
        return Err(other("Data must be padded to 16 byte boundary in CBC mode"));
    }
    let aes = aes::Aes256::new_from_slice(&key).map_err(|_| other("Incorrect AES key length"))?;
    let mut previous = [0u8; 16];
    previous.copy_from_slice(&iv);
    let mut output = Vec::with_capacity(data.len());
    for chunk in data.chunks_exact(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        aes.decrypt_block((&mut block).into());
        for k in 0..16 {
            block[k] ^= previous[k];
        }
        previous.copy_from_slice(chunk);
        output.extend_from_slice(&block);
    }
    Ok(output)
}

// ---------------------------------------------------------------------------------------------
// the folder decoder

type Filter = fn(&[u8], &[u8]) -> SzResult<Vec<u8>>;

fn simple_filter(cid: &[u8]) -> Option<Filter> {
    Some(match cid {
        CODEC_BCJ_X86 => filter_bcj_x86,
        CODEC_ARM => filter_arm,
        CODEC_ARMT => filter_armt,
        CODEC_ARM64 => filter_arm64,
        CODEC_RISCV => filter_riscv,
        CODEC_PPC => filter_ppc,
        CODEC_IA64 => filter_ia64,
        CODEC_SPARC => filter_sparc,
        CODEC_DELTA => filter_delta,
        _ => return None,
    })
}

fn is_simple_decompressor(cid: &[u8]) -> bool {
    matches!(cid, CODEC_COPY | CODEC_LZMA | CODEC_LZMA2 | CODEC_DEFLATE | CODEC_DEFLATE64 | CODEC_BZIP2 | CODEC_PPMD)
}

fn simple_decompress(cid: &[u8], data: &[u8], props: &[u8], size: u64) -> SzResult<Vec<u8>> {
    match cid {
        CODEC_COPY => Ok(data.to_vec()),
        CODEC_LZMA => decompress_lzma(data, props, size, 1),
        CODEC_LZMA2 => decompress_lzma(data, props, size, 2),
        CODEC_DEFLATE => decompress_deflate(data, size),
        CODEC_DEFLATE64 => decompress_deflate64(data),
        CODEC_BZIP2 => decompress_bzip2(data),
        _ => decompress_ppmd(data, props, size),
    }
}

/// Decodes the main output stream of the folder. The packed streams of the folder are given in
/// the order of the archive, which is the order of `Folder.packed_indices`.
pub fn decompress_folder(folder: &Folder, packed: &[&[u8]], password: Option<&str>) -> SzResult<Vec<u8>> {
    let mut decoder = FolderDecoder { folder, packed, password, decoded: HashSet::new(), depth: 0 };
    decoder.out_stream(folder.main_out_stream())
}

/// Python gives up on coders that are bound deeper than its recursion limit.
const MAX_DEPTH: usize = 300;

struct FolderDecoder<'f> {
    folder: &'f Folder,
    packed: &'f [&'f [u8]],
    password: Option<&'f str>,
    decoded: HashSet<u64>,
    depth: usize,
}

impl FolderDecoder<'_> {
    fn out_stream(&mut self, out_index: u64) -> SzResult<Vec<u8>> {
        if self.decoded.contains(&out_index) {
            return Err(SzError::Corrupt(format!("Output stream {} is read more than once.", out_index)));
        }
        self.decoded.insert(out_index);
        if self.depth > MAX_DEPTH {
            return Err(other("maximum recursion depth exceeded"));
        }
        self.depth += 1;
        let result = self.decode_out_stream(out_index);
        self.depth -= 1;
        result
    }

    fn decode_out_stream(&mut self, out_index: u64) -> SzResult<Vec<u8>> {
        let folder = self.folder;
        let coder_index = folder.coder_of_out_stream(out_index)?;
        let coder = &folder.coders[coder_index];
        let cid = coder.codec_id.as_slice();
        let size = usize::try_from(out_index)
            .ok()
            .and_then(|i| folder.unpack_sizes.get(i))
            .copied()
            .ok_or_else(|| other("list index out of range"))?;
        if coder.num_out_streams != 1 {
            return Err(SzError::Unsupported(format!(
                "Codec {} has {} output streams.",
                hex(cid),
                coder.num_out_streams
            )));
        }
        let mut output = if cid == CODEC_BCJ2 {
            let streams = self.in_streams(coder_index, 4)?;
            super::bcj2::decode_bcj2(&streams[0], &streams[1], &streams[2], &streams[3], size)?
        } else if cid == CODEC_AES256SHA256 {
            let Some(password) = self.password else {
                return Err(SzError::PasswordRequired("Password required for AES-encrypted archive.".into()));
            };
            let streams = self.in_streams(coder_index, 1)?;
            decrypt_aes256sha256(&streams[0], &coder.properties, password)?
        } else if is_simple_decompressor(cid) {
            let streams = self.in_streams(coder_index, 1)?;
            simple_decompress(cid, &streams[0], &coder.properties, size)?
        } else if let Some(filter) = simple_filter(cid) {
            let streams = self.in_streams(coder_index, 1)?;
            filter(&streams[0], &coder.properties)?
        } else {
            return Err(SzError::Unsupported(format!("Unsupported codec: {}", hex(cid))));
        };
        if output.len() as u128 > size as u128 {
            output.truncate(size as usize);
        }
        Ok(output)
    }

    fn in_streams(&mut self, coder_index: usize, count: u64) -> SzResult<Vec<Vec<u8>>> {
        let range = self.folder.in_streams_of(coder_index);
        let n = range.end - range.start;
        if n != count {
            return Err(SzError::Corrupt(format!(
                "Coder {} has {} input streams, expected {}.",
                coder_index, n, count
            )));
        }
        let mut streams = Vec::with_capacity(count as usize);
        for in_index in range {
            streams.push(self.in_stream(in_index)?);
        }
        Ok(streams)
    }

    fn in_stream(&mut self, in_index: u64) -> SzResult<Vec<u8>> {
        if let Some(out_index) = self.folder.bound_out_stream(in_index) {
            return self.out_stream(out_index);
        }
        let k = self.folder.packed_stream(in_index)?;
        Ok(self.packed.get(k).map(|s| s.to_vec()).unwrap_or_default())
    }
}
