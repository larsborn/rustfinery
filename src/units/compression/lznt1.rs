use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

/// LZNT1 compression and decompression, as expected by `RtlDecompressBuffer`.
#[derive(Default)]
pub struct Lznt1;

fn decompress_chunk(mut chunk: &[u8]) -> Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    while !chunk.is_empty() {
        let flags = chunk[0];
        chunk = &chunk[1..];
        for i in 0..8 {
            if flags >> i & 1 == 0 {
                let Some(&b) = chunk.first() else {
                    return Err(Error::Index("bytearray index out of range".into()));
                };
                out.push(b);
                chunk = &chunk[1..];
            } else {
                if chunk.len() < 2 {
                    return Err(Error::Value("unpack requires a buffer of 2 bytes".into()));
                }
                let flag = chunk[0] as usize | (chunk[1] as usize) << 8;
                let mut pos = out.len() as i64 - 1;
                let mut l_mask = 0xFFFusize;
                let mut o_shift = 12;
                while pos >= 0x10 {
                    l_mask >>= 1;
                    o_shift -= 1;
                    pos >>= 1;
                }
                let length = (flag & l_mask) + 3;
                let offset = (flag >> o_shift) + 1;
                let n = out.len();
                if length >= offset {
                    let start = n.saturating_sub(offset);
                    let unit = n - start;
                    if unit == 0 {
                        return Err(Error::ZeroDivision("integer division or modulo by zero".into()));
                    }
                    let available = unit * (0xFFF / unit + 1);
                    for k in 0..length.min(available) {
                        let b = out[start + k % unit];
                        out.push(b);
                    }
                } else {
                    let start = n.saturating_sub(offset);
                    let end = (n + length).saturating_sub(offset);
                    if end > start {
                        out.extend_from_within(start..end);
                    }
                }
                chunk = &chunk[2..];
            }
            if chunk.is_empty() {
                break;
            }
        }
    }
    Ok(out)
}

fn rfind(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.len() > haystack.len() {
        return None;
    }
    if needle.is_empty() {
        return Some(haystack.len());
    }
    let last = needle[needle.len() - 1];
    let mut k = haystack.len() - needle.len();
    loop {
        if haystack[k + needle.len() - 1] == last && &haystack[k..k + needle.len()] == needle {
            return Some(k);
        }
        if k == 0 {
            return None;
        }
        k -= 1;
    }
}

fn prefix(data: &[u8], n: usize) -> &[u8] {
    &data[..n.min(data.len())]
}

fn find(src: &[u8], target: &[u8], max_len: usize) -> (usize, usize) {
    let mut result_offset = 0;
    let mut result_length = 0;
    for i in 1..max_len {
        let Some(offset) = rfind(src, prefix(target, i)) else { break };
        let tmp_offset = src.len() - offset;
        let mut tmp_length = i;
        if tmp_offset == tmp_length {
            let unit = &src[offset..];
            let tmp = unit.repeat(0xFFF / unit.len() + 1);
            for j in i..=max_len {
                if rfind(&tmp, prefix(target, j)).is_none() {
                    break;
                }
                tmp_length = j;
            }
        }
        if tmp_length > result_length {
            result_offset = tmp_offset;
            result_length = tmp_length;
        }
    }
    if result_length < 3 {
        (0, 0)
    } else {
        (result_offset, result_length)
    }
}

fn compress_chunk(chunk: &[u8]) -> Result<Vec<u8>> {
    let total = chunk.len();
    let mut done = 0usize;
    let mut out = Vec::new();
    let mut pow2 = 0x10usize;
    let mut l_mask3 = 0x1002usize;
    let mut o_shift: i32 = 12;
    while done < total {
        let mut bits = 0u32;
        let mut tmp: Vec<u8> = Vec::new();
        let mut last = 0;
        for i in 0..8 {
            last = i;
            bits >>= 1;
            while pow2 < done {
                pow2 <<= 1;
                l_mask3 = (l_mask3 >> 1) + 1;
                o_shift -= 1;
            }
            let blob = &chunk[done..];
            let max_len = blob.len().min(l_mask3);
            let (offset1, mut length1) = find(&chunk[..done], blob, max_len);
            let (_, length2) = find(&chunk[..done + 1], &blob[1..], max_len);
            if length1 < length2 {
                length1 = 0;
            }
            if length1 > 0 {
                if o_shift < 0 {
                    return Err(Error::Value("negative shift count".into()));
                }
                let symbol = (offset1 - 1) << o_shift | (length1 - 3);
                if symbol > 0xFFFF {
                    return Err(Error::Value("'H' format requires 0 <= number <= 65535".into()));
                }
                tmp.push(symbol as u8);
                tmp.push((symbol >> 8) as u8);
                bits |= 0x80;
                done += length1.min(blob.len());
            } else {
                tmp.push(blob[0]);
                done += 1;
            }
            if done >= total {
                break;
            }
        }
        out.push((bits >> (7 - last)) as u8);
        out.extend_from_slice(&tmp);
    }
    Ok(out)
}

impl Unit for Lznt1 {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let data = &data.data;
        let mut result: Vec<u8> = Vec::new();
        let mut offset = 0;
        while offset < data.len() {
            if data.len() - offset < 2 {
                return Err(Error::Partial { message: "unpack requires a buffer of 2 bytes".into(), partial: result });
            }
            let header = data[offset] as usize | (data[offset + 1] as usize) << 8;
            offset += 2;
            let size = (header & 0xFFF) + 1;
            if size + 1 >= data.len() {
                return Err(Error::Partial {
                    message: format!("chunk header indicates size {}, but only {} bytes remain.", size, data.len()),
                    partial: result,
                });
            }
            let end = (offset + size).min(data.len());
            let chunk = &data[offset.min(data.len())..end];
            offset += size;
            if header & 0x8000 != 0 {
                result.extend_from_slice(&decompress_chunk(chunk)?);
            } else {
                result.extend_from_slice(chunk);
            }
        }
        out.emit(result);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let chunk_size = args.i64("chunk_size")?;
        if chunk_size <= 0 {
            return Err(Error::Value("the chunk size has to be positive".into()));
        }
        let mut result = Vec::new();
        for chunk in data.data.chunks(chunk_size as usize) {
            let compressed = compress_chunk(chunk)?;
            let (flags, body) = if compressed.len() < chunk.len() { (0xB000usize, &compressed[..]) } else { (0x3000, chunk) };
            let header = flags | (body.len() - 1);
            if header > 0xFFFF {
                return Err(Error::Value("'H' format requires 0 <= number <= 65535".into()));
            }
            result.push(header as u8);
            result.push((header >> 8) as u8);
            result.extend_from_slice(body);
        }
        out.emit(result);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if data.len() < 2 {
            return Some(false);
        }
        let header = data[0] as usize | (data[1] as usize) << 8;
        if header == 0 {
            return Some(false);
        }
        if (header >> 12) & 7 != 3 {
            return Some(false);
        }
        let size = (header & 0xFFF) + 1;
        if size > data.len() - 2 {
            return Some(false);
        }
        None
    }
}
