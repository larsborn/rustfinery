//! Extraction of files from anti-virus quarantine containers: a port of the unit `unq` and of
//! `refinery.lib.unquarantine`.
//!
//! Every decoder returns `Ok(None)` where the reference returns `None` and an error where the
//! reference raises: without a vendor, an error of a decoder for a format with a magic number
//! ends the unit, while an error of one of the other decoders only skips it.

use blowfish::Blowfish;
use cipher::{BlockCipherDecrypt, KeyInit};

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};
use crate::value::Value;

#[path = "unq_ole.rs"]
mod ole;
#[path = "unq_tables.rs"]
mod tables;
#[path = "unq_zip.rs"]
mod zip;

use tables::{KEY_AVAST, KEY_MSDEF_PC, TABLE_FPROT};
use zip::{inflate, Exc, ZipFile};

type Res<T> = std::result::Result<T, Exc>;

struct Quarantined {
    data: Vec<u8>,
    vendor: &'static str,
    filename: Option<String>,
    threat: Option<String>,
}

type Handled = Res<Option<Quarantined>>;
type Handler = fn(&[u8]) -> Handled;

fn found(data: Vec<u8>, vendor: &'static str) -> Handled {
    Ok(Some(Quarantined { data, vendor, filename: None, threat: None }))
}

const KEY_KLQ: [u8; 8] = [0xE2, 0x45, 0x48, 0xEC, 0x69, 0x0E, 0x5C, 0xAC];
const KEY_KSW: [u8; 10] = [0x39, 0x7B, 0x4D, 0x58, 0xC9, 0x39, 0x7B, 0x4D, 0x58, 0xC9];
const KEY_GDATA: [u8; 16] = [0xA7, 0xBF, 0x73, 0xA0, 0x9F, 0x03, 0xD3, 0x11, 0x85, 0x6F, 0x00, 0x80, 0xAD, 0xA9, 0x6E, 0x9B];
const KEY_PANDA: [u8; 16] = [0x3D, 0xD8, 0x22, 0x66, 0x65, 0x16, 0xE3, 0xB8, 0xC5, 0xD6, 0x18, 0x71, 0xE7, 0x19, 0xE0, 0x5A];
const KEY_BAIDU: [u8; 16] = [0xD9, 0xA7, 0xA3, 0xBF, 0x85, 0xFF, 0x43, 0x77, 0xAD, 0x06, 0xCF, 0xFD, 0x1F, 0x94, 0xE9, 0xCC];
const KEY_ZEMANA: &[u8] = b"A8147B3ABF8533AB27FA9551B1FAA385";
const KEY_AMITI: &[u8] = b"AA79e10d15l6o2t8";
const KEY_V3B: &[u8] = b"v3backup!@#$%^&)";
const GUID_ASQUARED_LC: &str = "{A4A1BFF9-301A-40d3-86D3-D1F29E413B28}";
const PHRASE_MB_V1: &[u8] = b"XBXM8362QIXD9+637HCB02/VN0JF6Z3)cB9UFZMdF3I.*c.,c5SbO7)WNZ8CY1(XMUDb";
const PHRASE_MB_V2: &[u8] = b"Go9r%8hhAl7Ari;vnQ8wwkmeostfETkzLEf5*+6u8MF.CbsYKbTt9w.cVJbJ+pzyvrsT";

fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s: [u8; 256] = std::array::from_fn(|k| k as u8);
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, usize::from(j));
    }
    let (mut i, mut j) = (0u8, 0u8);
    data.iter()
        .map(|&byte| {
            i = i.wrapping_add(1);
            j = j.wrapping_add(s[usize::from(i)]);
            s.swap(usize::from(i), usize::from(j));
            byte ^ s[usize::from(s[usize::from(i)].wrapping_add(s[usize::from(j)]))]
        })
        .collect()
}

/// Decrypts with Blowfish in ECB mode; an incomplete last block is completed with zeros and the
/// output has the length of the input. With `swap`, the two halves of each block are read and
/// written as little endian integers.
fn blowfish_ecb(key: &[u8], data: &[u8], swap: bool) -> Res<Vec<u8>> {
    let cipher = <Blowfish as KeyInit>::new_from_slice(key)
        .map_err(|_| Exc::Other(format!("Incorrect Blowfish key length ({} bytes)", key.len())))?;
    let mut raw = data.to_vec();
    raw.resize(data.len().div_ceil(8) * 8, 0);
    for block in raw.chunks_exact_mut(8) {
        if swap {
            block[..4].reverse();
            block[4..].reverse();
        }
        if let Ok(block) = <&mut cipher::Block<Blowfish>>::try_from(&mut *block) {
            cipher.decrypt_block(block);
        }
        if swap {
            block[..4].reverse();
            block[4..].reverse();
        }
    }
    raw.truncate(data.len());
    Ok(raw)
}

fn u16le(data: &[u8], offset: usize) -> usize {
    usize::from(u16::from_le_bytes([data[offset], data[offset + 1]]))
}

fn u32le(data: &[u8], offset: usize) -> usize {
    u32::from_le_bytes([data[offset], data[offset + 1], data[offset + 2], data[offset + 3]]) as usize
}

fn u64le(data: &[u8], offset: usize) -> u64 {
    (u32le(data, offset) as u64) | (u32le(data, offset + 4) as u64) << 32
}

fn xor_byte(data: &[u8], key: u8) -> Vec<u8> {
    data.iter().map(|b| b ^ key).collect()
}

fn xor_cyclic(data: &[u8], key: &[u8]) -> Vec<u8> {
    data.iter().zip(key.iter().cycle()).map(|(b, k)| b ^ k).collect()
}

/// A slice like Python makes it: bounds beyond the end are moved to the end.
fn part(data: &[u8], start: usize, length: usize) -> &[u8] {
    let start = start.min(data.len());
    &data[start..start.saturating_add(length).min(data.len())]
}

fn is_valid_output(data: &[u8]) -> Res<bool> {
    if data.len() < 2 {
        return Ok(false);
    }
    match crate::id::try_get_structured_data_type(data) {
        Ok(format) => Ok(format.is_some()),
        Err(error) => Err(Exc::Other(error.to_string())),
    }
}

fn rstrip_nul(data: &[u8]) -> &[u8] {
    let end = data.iter().rposition(|&b| b != 0).map_or(0, |k| k + 1);
    &data[..end]
}

fn latin1(data: &[u8]) -> String {
    data.iter().map(|&b| b as char).collect()
}

/// Decodes UTF-16 like Python does without an error handler, and removes trailing nulls.
fn utf16(data: &[u8]) -> Option<String> {
    if data.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = data.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
    let text = String::from_utf16(&units).ok()?;
    Some(text.trim_end_matches('\0').to_string())
}

/// `zlib.decompress(data)`
fn zlib_decompress(data: &[u8]) -> Option<Vec<u8>> {
    miniz_oxide::inflate::decompress_to_vec_zlib(data).ok()
}

/// `zlib.decompress(data, 16 + zlib.MAX_WBITS)`: one gzip member, whatever follows is ignored.
fn gzip_decompress(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 10 || data[0] != 0x1F || data[1] != 0x8B || data[2] != 8 {
        return None;
    }
    let flags = data[3];
    if flags & 0xE0 != 0 {
        return None;
    }
    let mut position = 10;
    if flags & 4 != 0 {
        let length = u16::from_le_bytes([*data.get(position)?, *data.get(position + 1)?]);
        position += 2 + usize::from(length);
    }
    for flag in [8, 16] {
        if flags & flag != 0 {
            position += data.get(position..)?.iter().position(|&b| b == 0)? + 1;
        }
    }
    if flags & 2 != 0 {
        let stored = u16::from_le_bytes([*data.get(position)?, *data.get(position + 1)?]);
        if stored != crc32fast::hash(&data[..position]) as u16 {
            return None;
        }
        position += 2;
    }
    let inflated = inflate(data.get(position..)?);
    if !inflated.done {
        return None;
    }
    let trailer = data.get(position + inflated.consumed..position + inflated.consumed + 8)?;
    if u32le(trailer, 0) as u32 != crc32fast::hash(&inflated.output) || u32le(trailer, 4) as u32 != inflated.output.len() as u32 {
        return None;
    }
    Some(inflated.output)
}

/// `binascii.a2b_base64` as `base64.b64decode` calls it: characters outside of the alphabet
/// are skipped, and nothing is read after a complete padding.
fn b64decode(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() / 4 * 3);
    let mut quad = 0u32;
    let mut pads = 0u32;
    let mut left = 0u8;
    for &byte in data {
        if byte == b'=' {
            if quad >= 2 {
                pads += 1;
                if quad + pads >= 4 {
                    return Some(out);
                }
            }
            continue;
        }
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        pads = 0;
        match quad {
            0 => left = value,
            1 => {
                out.push(left << 2 | value >> 4);
                left = value & 0x0F;
            }
            2 => {
                out.push(left << 4 | value >> 2);
                left = value & 0x03;
            }
            _ => out.push(left << 6 | value),
        }
        quad = (quad + 1) % 4;
    }
    (quad == 0).then_some(out)
}

/// The first member of a zip archive that is not a directory, read without a password.
fn handle_cmc(view: &[u8]) -> Handled {
    if !view.starts_with(b"CMC Quarantined Malware") || view.len() < 0x200 {
        return Ok(None);
    }
    let fn_len = u16le(view, 0x50);
    let filename = latin1(rstrip_nul(part(view, 0x200, fn_len)));
    let tn_len = u16le(view, 0x6C);
    let tn_off = 0x200 + fn_len;
    let threat = latin1(rstrip_nul(part(view, tn_off, tn_len)));
    let hdr_end = tn_off + tn_len;
    if view.len() < hdr_end + 4 {
        return Ok(None);
    }
    let buf_len = u32le(view, hdr_end);
    let payload_raw = part(view, hdr_end + 4, buf_len);
    for payload in [xor_byte(payload_raw, 30), payload_raw.to_vec()] {
        let read = || -> Res<Option<Vec<u8>>> {
            let archive = ZipFile::new(&payload)?;
            match archive.infos.iter().position(|info| !info.is_dir()) {
                Some(index) => archive.read_named(index, None).map(Some),
                None => Ok(None),
            }
        };
        match read() {
            Ok(Some(data)) => {
                return Ok(Some(Quarantined { data, vendor: "CMC", filename: Some(filename), threat: Some(threat) }))
            }
            Ok(None) | Err(Exc::BadZip(_)) => {}
            Err(other) => return Err(other),
        }
    }
    Ok(None)
}

fn handle_v3b(view: &[u8]) -> Handled {
    if !view.starts_with(b"AhnLab Inc. 2006") || view.len() < 0x5C {
        return Ok(None);
    }
    let payload_off = u32le(view, 0x58) + 0x58;
    if payload_off >= view.len() {
        return Ok(None);
    }
    let payload = &view[payload_off..];
    let inverted: Vec<u8> = KEY_V3B.iter().map(|b| b ^ 0xFF).collect();
    for key in [&inverted[..], KEY_V3B] {
        let out = xor_cyclic(payload, key);
        if is_valid_output(&out)? {
            return found(out, "AhnLab");
        }
    }
    Ok(None)
}

fn handle_avira(view: &[u8]) -> Handled {
    if !view.starts_with(b"AntiVir Qua") || view.len() < 20 {
        return Ok(None);
    }
    let payload_off = u32le(view, 16);
    if payload_off >= view.len() {
        return Ok(None);
    }
    found(xor_byte(&view[payload_off..], 0xAA), "Avira")
}

fn handle_avast(view: &[u8]) -> Handled {
    if !view.starts_with(b"-chest- ") {
        return Ok(None);
    }
    let mut ki = 0;
    let mut out = Vec::with_capacity(view.len() - 8);
    for (i, &byte) in view[8..].iter().enumerate() {
        out.push(byte ^ KEY_AVAST[ki]);
        ki += 1;
        if ki >= KEY_AVAST.len() || i % 0x10000 == 0xFFFF {
            ki = 0;
        }
    }
    found(out, "Avast")
}

fn handle_forticlient(view: &[u8]) -> Handled {
    if !view.starts_with(b"QUARF") || view.len() < 0x60 {
        return Ok(None);
    }
    let mal_len = u32le(view, 0x34);
    let fn_len = u32le(view, 0x58);
    let tn_len = u32le(view, 0x5C);
    let tn_off = 0x60 + fn_len;
    let payload_off = tn_off + tn_len;
    let filename = utf16(part(view, 0x60, fn_len));
    let threat = utf16(part(view, tn_off, tn_len));
    if payload_off >= view.len() || mal_len == 0 {
        return Ok(None);
    }
    let data = xor_byte(part(view, payload_off, mal_len), 0xAB);
    Ok(Some(Quarantined { data, vendor: "FortiClient", filename, threat }))
}

fn parse_klq_metadata(view: &[u8], meta_off: usize, meta_len: usize) -> Option<String> {
    let mut pos = meta_off;
    let end = meta_off + meta_len;
    let mut filename = None;
    while pos + 4 < end {
        let chunk_len = u32le(view, pos);
        if chunk_len == 0 {
            break;
        }
        pos += 4;
        if pos + chunk_len > end {
            break;
        }
        let chunk = xor_cyclic(&view[pos..pos + chunk_len], &KEY_KLQ);
        if chunk.len() >= 4 {
            let id_len = u32le(&chunk, 0);
            if 4 + id_len <= chunk.len() {
                let id_val = &chunk[4 + id_len..];
                if rstrip_nul(&chunk[4..4 + id_len]) == b"cNP_QB_FULLNAME" && !id_val.is_empty() {
                    let fallback = || latin1(&id_val.iter().copied().filter(|&b| b != 0).collect::<Vec<u8>>());
                    filename = Some(utf16(id_val).unwrap_or_else(fallback));
                }
            }
        }
        pos += chunk_len;
    }
    filename
}

fn handle_klq(view: &[u8]) -> Handled {
    if !view.starts_with(b"KLQB") || view.len() < 0x34 {
        return Ok(None);
    }
    let header_len = u32le(view, 0x08);
    let orig_len = u32le(view, 0x30);
    if header_len + orig_len > view.len() {
        return Ok(None);
    }
    let data = xor_cyclic(&view[header_len..header_len + orig_len], &KEY_KLQ);
    let meta_off = u32le(view, 0x10);
    let meta_len = u32le(view, 0x20);
    let filename = if meta_off + meta_len <= view.len() { parse_klq_metadata(view, meta_off, meta_len) } else { None };
    Ok(Some(Quarantined { data, vendor: "Kaspersky", filename, threat: None }))
}

fn vsbx_crc32_decrypt(payload: &mut [u8], base_key: u32, data_off_raw: usize) {
    let mut unaligned = data_off_raw % 4;
    let mut off = (data_off_raw - unaligned) as u32;
    let mut i = 0;
    while i < payload.len() {
        let key = crc32fast::hash(&base_key.wrapping_add(off).to_le_bytes()).to_le_bytes();
        for &byte in &key[unaligned..] {
            if i >= payload.len() {
                break;
            }
            payload[i] ^= byte;
            i += 1;
        }
        unaligned = 0;
        off = off.wrapping_add(4);
    }
}

fn handle_vsbx(view: &[u8]) -> Handled {
    if view.len() < 10 || view[..4] != [0xA9, 0xAC, 0xBD, 0xA7] {
        return Ok(None);
    }
    let decoded = xor_byte(view, 0xFF);
    let data_off_raw = u32le(&decoded, 4) + 10;
    let num_tags = u16le(&decoded, 8);
    if num_tags > 15 {
        return Ok(None);
    }
    let mut base_key = 0;
    let mut enc_method = 0;
    let mut pos = 10;
    for _ in 0..num_tags {
        if pos + 3 > decoded.len() {
            break;
        }
        let code = decoded[pos];
        let tag_len = u16le(&decoded, pos + 1);
        pos += 3;
        if pos + tag_len > decoded.len() {
            break;
        }
        if code == 6 && tag_len >= 4 {
            base_key = u32le(&decoded, pos);
        } else if code == 7 && tag_len >= 4 {
            enc_method = u32le(&decoded, pos);
        }
        pos += tag_len;
    }
    if data_off_raw >= decoded.len() {
        return Ok(None);
    }
    let mut payload = decoded[data_off_raw..].to_vec();
    if enc_method == 2 {
        vsbx_crc32_decrypt(&mut payload, base_key as u32, data_off_raw);
    }
    found(payload, "TrendMicro")
}

fn handle_gdata(view: &[u8]) -> Handled {
    if view.len() < 16 || u32le(view, 0) != 0xCAFE_BABE {
        return Ok(None);
    }
    let body_start = 8 + u32le(view, 4);
    if body_start + 8 > view.len() || u32le(view, body_start) != 0xBAAD_F00D {
        return Ok(None);
    }
    let payload_start = body_start + 8 + u32le(view, body_start + 4);
    if payload_start >= view.len() {
        return Ok(None);
    }
    found(rc4(&KEY_GDATA, &view[payload_start..]), "G-Data")
}

fn handle_msdef_pc(view: &[u8]) -> Handled {
    if view.len() < 0x3C {
        return Ok(None);
    }
    // temp/bugs/leftovers.md: the magic numbers are read in the wrong byte order.
    match u16le(view, 0) {
        0x0BAD => {
            let decrypted = rc4(&KEY_MSDEF_PC, view);
            let payload_off = 0x28 + u32le(&decrypted, 8);
            if payload_off >= decrypted.len() {
                return Ok(None);
            }
            found(decrypted[payload_off..].to_vec(), "Microsoft Defender")
        }
        0xD345 => {
            let mut out = rc4(&KEY_MSDEF_PC, &view[..0x3C]);
            if u32le(&out, 0) != 0x01C5_E8DB {
                return Ok(None);
            }
            let len1 = u32le(&out, 0x28);
            let len2 = u32le(&out, 0x2C);
            out.extend(rc4(&KEY_MSDEF_PC, part(view, 0x3C, len1)));
            out.extend(rc4(&KEY_MSDEF_PC, part(view, 0x3C + len1, len2)));
            found(out, "Microsoft Defender")
        }
        _ => Ok(None),
    }
}

fn handle_fprot(view: &[u8]) -> Handled {
    if !view.starts_with(b"KSS") || view.len() < 8 {
        return Ok(None);
    }
    let data_off = u32le(view, 4) + 0xDC;
    if data_off >= view.len() {
        return Ok(None);
    }
    found(view[data_off..].iter().map(|&b| TABLE_FPROT[usize::from(b)]).collect(), "F-Prot")
}

fn handle_mcafee_bup(view: &[u8]) -> Handled {
    if !view.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        return Ok(None);
    }
    // Every exception is caught in the reference implementation, also those of the check.
    let Some(mut file) = ole::OleFile::new(view) else { return Ok(None) };
    for stream in file.streams() {
        let Some(content) = file.read(stream) else { return Ok(None) };
        let content = xor_byte(&content, 0x6A);
        match is_valid_output(&content) {
            Ok(true) => return found(content, "McAfee"),
            Ok(false) => {}
            Err(_) => return Ok(None),
        }
    }
    Ok(None)
}

fn handle_bitdefender(view: &[u8]) -> Handled {
    if view.len() < 16 {
        return Ok(None);
    }
    let (mut cl, mut dl) = (25u8, 43u8);
    let mut out = Vec::with_capacity(view.len());
    for &byte in view {
        out.push(byte.wrapping_sub(dl) ^ cl);
        cl = cl.wrapping_add(3);
        dl = dl.wrapping_add(20);
    }
    found(out, "BitDefender")
}

fn handle_eset(view: &[u8]) -> Handled {
    if view.len() < 16 {
        return Ok(None);
    }
    found(view.iter().map(|b| b.wrapping_sub(84) ^ 0xA5).collect(), "ESET")
}

fn handle_k7(view: &[u8]) -> Handled {
    if view.len() < 0x17C {
        return Ok(None);
    }
    let payload_len = u32le(view, 0x128);
    if payload_len == 0 {
        return Ok(None);
    }
    found(xor_byte(part(view, 0x178, payload_len), 0xFF), "K7")
}

fn handle_malwarebytes(view: &[u8]) -> Handled {
    if view.len() < 16 {
        return Ok(None);
    }
    for phrase in [PHRASE_MB_V1, PHRASE_MB_V2] {
        let out = rc4(&crate::digest::md5(phrase), view);
        if is_valid_output(&out)? {
            return found(out, "MalwareBytes");
        }
    }
    Ok(None)
}

fn handle_symantec_vbn(view: &[u8]) -> Handled {
    if view.len() < 0x12B8 + 16 || u32le(view, 0) != 0x1290 {
        return Ok(None);
    }
    let decrypted = xor_byte(view, 0x5A);
    let size = decrypted.len() as u64;
    // Offsets are sums of up to 20000 values of 32 bits each.
    let mut offset: u64 = 0x1290 + 0x28;
    let mut xor_next = false;
    let mut has_header = true;
    for _ in 0..20000 {
        if offset + 1 >= size {
            break;
        }
        let code = decrypted[offset as usize];
        offset += 1;
        match code {
            1 | 10 => offset += 2,
            3 | 6 => {
                if offset + 4 > size {
                    break;
                }
                offset += 5;
            }
            4 => {
                if offset + 8 > size {
                    break;
                }
                offset += 8;
                if xor_next {
                    has_header = false;
                }
            }
            _ => {
                if offset + 4 > size {
                    break;
                }
                let codeval = u32le(&decrypted, offset as usize) as u64;
                offset += 4;
                if code == 9 {
                    if codeval == 0x08 || codeval == 0x10 {
                        xor_next = codeval == 0x08;
                        offset += codeval;
                        continue;
                    }
                    if xor_next && offset + codeval <= size {
                        let container = xor_byte(&decrypted[offset as usize..(offset + codeval) as usize], 0xFF);
                        if has_header && container.len() > 12 {
                            let hdr_len = u32le(&container, 8);
                            if hdr_len < container.len() {
                                return found(container[hdr_len..].to_vec(), "Symantec");
                            }
                        } else if !has_header {
                            return found(container, "Symantec");
                        }
                    }
                }
                offset += codeval;
            }
        }
    }
    Ok(None)
}

fn handle_symantec_qfm(view: &[u8]) -> Handled {
    if view.len() < 0x30 {
        return Ok(None);
    }
    let qfm_offset = u32le(view, 0);
    if qfm_offset == 0 || qfm_offset >= view.len() || view[qfm_offset] != 0x5A {
        return Ok(None);
    }
    let decrypted = xor_byte(&view[qfm_offset..], 0x5A);
    let size = decrypted.len();
    if size < 0x20 {
        return Ok(None);
    }
    let total_size = u64le(&decrypted, 0x18);
    if total_size.saturating_add(0x5A) >= size as u64 {
        return Ok(None);
    }
    let struct1_offset = total_size as usize;
    let s1 = &decrypted[struct1_offset..];
    if s1[0] != 0x03 || s1[1] != 0x03 || u32le(s1, 8) != 0x52 {
        return Ok(None);
    }
    let s2_start = struct1_offset + 12 + 0x52;
    if s2_start + 23 > size {
        return Ok(None);
    }
    let original_file_size = u64le(&decrypted, s2_start + 15);
    let part3_start = s2_start + 23;
    if part3_start >= size {
        return Ok(None);
    }
    let chunk_start = match decrypted[part3_start] {
        8 => {
            if part3_start + 5 >= size {
                return Ok(None);
            }
            part3_start + 1 + 4 + u32le(&decrypted, part3_start + 1) + 5 + 1 + 8
        }
        9 => part3_start,
        _ => return Ok(None),
    };
    if chunk_start >= size {
        return Ok(None);
    }
    let mut pos = chunk_start;
    let mut plain: Vec<u8> = Vec::new();
    while (plain.len() as u64) < original_file_size {
        if pos >= size || decrypted[pos] != 9 {
            break;
        }
        pos += 1;
        if pos + 4 > size {
            break;
        }
        let length = u32le(&decrypted, pos);
        pos += 4;
        if pos + length > size {
            break;
        }
        plain.extend(decrypted[pos..pos + length].iter().map(|b| b ^ 0xFF));
        pos += length;
    }
    if plain.is_empty() {
        return Ok(None);
    }
    if plain.len() as u64 > original_file_size {
        plain.truncate(original_file_size as usize);
    }
    found(plain, "Symantec")
}

fn handle_symantec_cc(view: &[u8]) -> Handled {
    if view.len() < 33 {
        return Ok(None);
    }
    found(blowfish_ecb(&view[16..32], &view[32..], true)?, "Symantec")
}

fn handle_symantec_qbd(view: &[u8]) -> Handled {
    if view.len() < 16 {
        return Ok(None);
    }
    found(xor_byte(view, 0xB3), "Symantec")
}

/// The decoders for password protected archives: the first member that can be read.
fn handle_archive(view: &[u8], vendor: &'static str, password: &[u8]) -> Handled {
    if !view.starts_with(b"PK") {
        return Ok(None);
    }
    let archive = match ZipFile::new(view) {
        Ok(archive) => archive,
        Err(Exc::BadZip(_)) => return Ok(None),
        Err(other) => return Err(other),
    };
    for (index, info) in archive.infos.iter().enumerate() {
        if info.is_dir() {
            continue;
        }
        match archive.read_named(index, Some(password)) {
            Ok(data) => return Ok(Some(Quarantined { data, vendor, filename: Some(info.filename.clone()), threat: None })),
            Err(Exc::BadZip(_) | Exc::Runtime(_)) => continue,
            Err(other) => return Err(other),
        }
    }
    Ok(None)
}

fn handle_totalav(view: &[u8]) -> Handled {
    handle_archive(view, "TotalAV", b"infected")
}

fn handle_spybot(view: &[u8]) -> Handled {
    handle_archive(view, "Spybot", b"recovery")
}

fn handle_panda(view: &[u8]) -> Handled {
    if view.len() < 4 || !view.starts_with(b"PK") {
        return Ok(None);
    }
    let archive = match ZipFile::new(view) {
        Ok(archive) => archive,
        Err(Exc::BadZip(_)) => return Ok(None),
        Err(other) => return Err(other),
    };
    for (index, info) in archive.infos.iter().enumerate() {
        if info.is_dir() {
            continue;
        }
        let raw = match archive.read_named(index, None) {
            Ok(raw) => raw,
            Err(Exc::BadZip(_)) => return Ok(None),
            Err(other) => return Err(other),
        };
        let dec = blowfish_ecb(&KEY_PANDA, &raw, false)?;
        let Some(out) = gzip_decompress(&dec).or_else(|| zlib_decompress(&dec)) else { continue };
        if is_valid_output(&out)? {
            return found(out, "Panda");
        }
    }
    Ok(None)
}

fn handle_baidu(view: &[u8]) -> Handled {
    if view.len() < 0x58 {
        return Ok(None);
    }
    let size = view.len() as u64;
    let mut pos: u64 = 0x52;
    for _ in 0..7 {
        if pos + 4 > size {
            return Ok(None);
        }
        pos += 4 + u32le(view, pos as usize) as u64;
    }
    if pos + 4 > size {
        return Ok(None);
    }
    let mut pos = pos as usize + 4;
    let mut out = Vec::new();
    while pos + 2 <= view.len() {
        let chunk_len = u16le(view, pos);
        pos += 2;
        if chunk_len == 0 || pos + chunk_len > view.len() {
            break;
        }
        let Some(mut decompressed) = zlib_decompress(&view[pos..pos + chunk_len]) else { return Ok(None) };
        if decompressed.is_empty() {
            return Err(Exc::Other("bytearray index out of range".into()));
        }
        // temp/bugs/leftovers.md: the key only ever changes the first byte of each chunk.
        for i in 0..decompressed.len() {
            decompressed[0] ^= KEY_BAIDU[i % 16];
        }
        out.extend(decompressed);
        pos += chunk_len;
    }
    if out.is_empty() {
        return Ok(None);
    }
    found(out, "Baidu")
}

fn handle_amiti(view: &[u8]) -> Handled {
    if view.len() < 16 {
        return Ok(None);
    }
    let key: Vec<u8> = KEY_AMITI.iter().map(|b| b ^ 0xA4).collect();
    found(rc4(&key, view), "Amiti")
}

fn handle_asquared(view: &[u8]) -> Handled {
    if view.len() < 0x42 {
        return Ok(None);
    }
    let mut payload_off = 0x1A + u32le(view, 0x1A + 0x24);
    if payload_off >= view.len() {
        payload_off = 0x1A;
    }
    let wide: Vec<u8> = GUID_ASQUARED_LC.bytes().flat_map(|b| [b, 0]).collect();
    found(rc4(&crate::digest::md5(&wide), &view[payload_off..]), "ASquared")
}

fn handle_zemana(view: &[u8]) -> Handled {
    if view.len() < 16 {
        return Ok(None);
    }
    found(rc4(KEY_ZEMANA, view), "Zemana")
}

fn handle_kserver(view: &[u8]) -> Handled {
    if view.len() < 16 || u16le(view, 0) != 0xAF1F {
        return Ok(None);
    }
    found(xor_cyclic(view, &KEY_KLQ), "Kaspersky Server")
}

fn handle_ksw(view: &[u8]) -> Handled {
    if view.len() < 16 {
        return Ok(None);
    }
    found(xor_cyclic(view, &KEY_KSW), "Kaspersky")
}

fn handle_quickheal(view: &[u8]) -> Handled {
    if view.len() < 16 {
        return Ok(None);
    }
    found(view.iter().map(|b| b.rotate_left(4)).collect(), "QuickHeal")
}

fn xor_handler(view: &[u8], minimum: usize, key: u8, vendor: &'static str) -> Handled {
    if view.len() < minimum {
        return Ok(None);
    }
    found(xor_byte(view, key), vendor)
}

fn handle_cisco_amp(view: &[u8]) -> Handled {
    xor_handler(view, 16, 0x77, "Cisco AMP")
}

fn handle_sentinelone(view: &[u8]) -> Handled {
    xor_handler(view, 16, 0xFF, "SentinelOne")
}

fn handle_ms_antimalware(view: &[u8]) -> Handled {
    xor_handler(view, 16, 0xFF, "MS Antimalware")
}

fn handle_ms_def_mac(view: &[u8]) -> Handled {
    xor_handler(view, 4, 0x25, "MS Defender Mac")
}

fn handle_superantispyware(view: &[u8]) -> Handled {
    xor_handler(view, 16, 0xED, "SUPERAntiSpyware")
}

fn handle_vipre(view: &[u8]) -> Handled {
    xor_handler(view, 16, 0x33, "Vipre")
}

fn handle_bullguard(view: &[u8]) -> Handled {
    if view.len() < 16 {
        return Ok(None);
    }
    found(view.iter().enumerate().map(|(i, &b)| if i % 2 == 0 { b ^ 0x3F } else { b }).collect(), "BullGuard")
}

fn handle_esafe(view: &[u8]) -> Handled {
    if view.len() < 4 {
        return Ok(None);
    }
    match b64decode(view) {
        Some(out) => found(out, "eSafe"),
        None => Ok(None),
    }
}

fn handle_lumension(view: &[u8]) -> Handled {
    if view.len() < 36 {
        return Ok(None);
    }
    match gzip_decompress(&view[32..]).or_else(|| zlib_decompress(&view[32..])) {
        Some(out) => found(out, "Lumension"),
        None => Ok(None),
    }
}

const MAGIC_HANDLERS: [Handler; 11] = [
    handle_cmc,
    handle_v3b,
    handle_avira,
    handle_avast,
    handle_forticlient,
    handle_klq,
    handle_vsbx,
    handle_gdata,
    handle_msdef_pc,
    handle_fprot,
    handle_mcafee_bup,
];

const BLIND_HANDLERS: [Handler; 27] = [
    handle_kserver,
    handle_ms_def_mac,
    handle_symantec_vbn,
    handle_symantec_qfm,
    handle_k7,
    handle_totalav,
    handle_spybot,
    handle_panda,
    handle_malwarebytes,
    handle_symantec_cc,
    handle_bitdefender,
    handle_eset,
    handle_baidu,
    handle_amiti,
    handle_asquared,
    handle_zemana,
    handle_symantec_qbd,
    handle_quickheal,
    handle_cisco_amp,
    handle_sentinelone,
    handle_ms_antimalware,
    handle_superantispyware,
    handle_vipre,
    handle_bullguard,
    handle_esafe,
    handle_lumension,
    handle_ksw,
];

/// The decoders by the name of the vendor on the command line, which is the name of the member
/// of the enumeration `Vendor` in lower case; the second column is that name as it is.
const VENDORS: [(&str, &str, Handler); 38] = [
    ("ahnlab", "AhnLab", handle_v3b),
    ("amiti", "Amiti", handle_amiti),
    ("asquared", "ASquared", handle_asquared),
    ("avast", "Avast", handle_avast),
    ("avira", "Avira", handle_avira),
    ("baidu", "Baidu", handle_baidu),
    ("bitdefender", "BitDefender", handle_bitdefender),
    ("bullguard", "BullGuard", handle_bullguard),
    ("ciscoamp", "CiscoAMP", handle_cisco_amp),
    ("cmc", "CMC", handle_cmc),
    ("esafe", "ESafe", handle_esafe),
    ("eset", "ESET", handle_eset),
    ("forticlient", "FortiClient", handle_forticlient),
    ("fprot", "FProt", handle_fprot),
    ("gdata", "GData", handle_gdata),
    ("k7", "K7", handle_k7),
    ("kaspersky", "Kaspersky", handle_klq),
    ("kasperskyserver", "KasperskyServer", handle_kserver),
    ("kasperskysw", "KasperskySW", handle_ksw),
    ("lumension", "Lumension", handle_lumension),
    ("malwarebytes", "MalwareBytes", handle_malwarebytes),
    ("mcafee", "McAfee", handle_mcafee_bup),
    ("msdefender", "MSDefender", handle_msdef_pc),
    ("msdefendermac", "MSDefenderMac", handle_ms_def_mac),
    ("msantimalware", "MSAntimalware", handle_ms_antimalware),
    ("panda", "Panda", handle_panda),
    ("quickheal", "QuickHeal", handle_quickheal),
    ("sentinelone", "SentinelOne", handle_sentinelone),
    ("spybot", "Spybot", handle_spybot),
    ("superantispyware", "SUPERAntiSpyware", handle_superantispyware),
    ("symantecvbn", "SymantecVBN", handle_symantec_vbn),
    ("symanteccc", "SymantecCC", handle_symantec_cc),
    ("symantecqbd", "SymantecQBD", handle_symantec_qbd),
    ("symantecqfm", "SymantecQFM", handle_symantec_qfm),
    ("totalav", "TotalAV", handle_totalav),
    ("trendmicro", "TrendMicro", handle_vsbx),
    ("vipre", "Vipre", handle_vipre),
    ("zemana", "Zemana", handle_zemana),
];

fn raised(exception: Exc) -> Error {
    match exception {
        Exc::BadZip(message) | Exc::Runtime(message) | Exc::Other(message) => Error::Value(message),
    }
}

fn unquarantine(data: &[u8], vendor: Option<(&str, Handler)>) -> Result<Quarantined> {
    if let Some((name, handler)) = vendor {
        return match handler(data).map_err(raised)? {
            Some(result) => Ok(result),
            None => Err(Error::Value(format!("the specified vendor format (Vendor.{}) could not decode this data", name))),
        };
    }
    for handler in MAGIC_HANDLERS {
        if let Some(result) = handler(data).map_err(raised)? {
            return Ok(result);
        }
    }
    for handler in BLIND_HANDLERS {
        if let Ok(Some(result)) = handler(data) {
            if is_valid_output(&result.data).map_err(raised)? {
                return Ok(result);
            }
        }
    }
    Err(Error::Value("no quarantine format matched this data".into()))
}

/// Attempts to extract the original file from an antivirus quarantine container.
#[derive(Default)]
pub struct Unq {
    vendor: Option<(&'static str, Handler)>,
}

impl Unit for Unq {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        if let Some(name) = args.opt_str("vendor")? {
            let name = name.to_lowercase();
            match VENDORS.iter().find(|(vendor, _, _)| *vendor == name) {
                Some((_, member, handler)) => self.vendor = Some((*member, *handler)),
                None => return Err(Error::Value(format!("Could not transform {} into Vendor", name))),
            }
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        crate::id::get_quarantine_format(data).map(|_| true)
    }

    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let result = unquarantine(&data.data, self.vendor)?;
        let mut meta = vec![("type", Value::Str(result.vendor.to_string()))];
        if let Some(filename) = result.filename.filter(|name| !name.is_empty()) {
            meta.push(("file", Value::Str(filename)));
        }
        if let Some(threat) = result.threat.filter(|name| !name.is_empty()) {
            meta.push(("name", Value::Str(threat)));
        }
        out.emit_labelled(result.data, meta);
        Ok(())
    }
}
