//! The stream filters of qpdf that decode at the level "generalized": `Pl_Flate`,
//! `Pl_LZWDecoder`, `Pl_ASCII85Decoder`, `Pl_ASCIIHexDecoder`, and the predictors
//! `Pl_PNGFilter` and `Pl_TIFFPredictor`. Every function decodes a whole buffer; qpdf feeds its
//! pipelines in pieces, which gives the same result for all of them.

use crate::pdf::zl::Inflater;

pub type FilterResult = Result<Vec<u8>, String>;

/// `Pl_Flate` in inflate mode: a zlib stream; truncated data gives what could be decoded, and
/// a wrong checksum is accepted.
pub fn flate(data: &[u8]) -> FilterResult {
    let mut zl = Inflater::new(data, 15);
    match zl.feed(data.len()) {
        Ok(_) => Ok(std::mem::take(&mut zl.out)),
        Err("incorrect data check") => {
            // qpdf treats a wrong checksum as the end of the stream; the output is everything
            // that the raw deflate stream decodes to.
            let mut raw = Inflater::new(&data[2..], -15);
            match raw.feed(data.len() - 2) {
                Ok(_) => Ok(std::mem::take(&mut raw.out)),
                Err(message) => Err(format!("stream inflate: inflate: data: {}", message)),
            }
        }
        Err(message) => Err(format!("stream inflate: inflate: data: {}", message)),
    }
}

/// `Pl_LZWDecoder`.
pub fn lzw(data: &[u8], early_change: bool) -> FilterResult {
    let mut out = Vec::new();
    let mut table: Vec<Vec<u8>> = Vec::new();
    let mut code_size: u32 = 9;
    let mut last_code: u32 = 256;
    let mut eod = false;
    let delta: u32 = early_change as u32;
    let mut buffer: u64 = 0;
    let mut bits: u32 = 0;
    for &byte in data {
        buffer = (buffer << 8) | byte as u64;
        bits += 8;
        if bits < code_size {
            continue;
        }
        bits -= code_size;
        let code = ((buffer >> bits) & ((1u64 << code_size) - 1)) as u32;
        buffer &= (1u64 << bits) - 1;
        if eod {
            continue;
        }
        if code == 256 {
            table.clear();
            code_size = 9;
        } else if code == 257 {
            eod = true;
        } else {
            if last_code != 256 {
                let table_size = table.len() as u32;
                let first_char = |code: u32, table: &Vec<Vec<u8>>| -> Result<u8, String> {
                    if code < 256 {
                        Ok(code as u8)
                    } else if code > 257 {
                        let idx = (code - 258) as usize;
                        match table.get(idx) {
                            Some(entry) => Ok(entry[0]),
                            None => Err("Pl_LZWDecoder::getFirstChar: table overflow".into()),
                        }
                    } else {
                        Err(format!("Pl_LZWDecoder::getFirstChar called with invalid code ({})", code))
                    }
                };
                let next = if code < 256 {
                    code as u8
                } else if code > 257 {
                    let idx = code - 258;
                    if idx > table_size {
                        return Err("LZWDecoder: bad code received".into());
                    } else if idx == table_size {
                        first_char(last_code, &table)?
                    } else {
                        first_char(code, &table)?
                    }
                } else {
                    0
                };
                let new_idx = 258 + table_size;
                if new_idx == 4096 {
                    return Err("LZWDecoder: table full".into());
                }
                // addToTable
                let mut entry = if last_code < 256 {
                    vec![last_code as u8]
                } else if last_code > 257 {
                    match table.get((last_code - 258) as usize) {
                        Some(e) => e.clone(),
                        None => return Err("Pl_LZWDecoder::addToTable: table overflow".into()),
                    }
                } else {
                    return Err(format!("Pl_LZWDecoder::addToTable called with invalid code ({})", last_code));
                };
                entry.push(next);
                table.push(entry);
                let change_idx = new_idx + delta;
                if change_idx == 511 || change_idx == 1023 || change_idx == 2047 {
                    code_size += 1;
                }
            }
            if code < 256 {
                out.push(code as u8);
            } else {
                match table.get((code - 258) as usize) {
                    Some(entry) => out.extend_from_slice(entry),
                    None => return Err("Pl_LZWDecoder::handleCode: table overflow".into()),
                }
            }
        }
        last_code = code;
    }
    Ok(out)
}

/// `Pl_ASCII85Decoder`.
pub fn ascii85(data: &[u8]) -> FilterResult {
    let mut out = Vec::new();
    let mut inbuf = [117u8; 5];
    let mut pos = 0usize;
    let mut eod = 0;
    let flush = |inbuf: &mut [u8; 5], pos: &mut usize, out: &mut Vec<u8>| {
        if *pos == 0 {
            return;
        }
        let mut lval: u32 = 0;
        for b in inbuf.iter() {
            lval = lval.wrapping_mul(85).wrapping_add((*b as u32).wrapping_sub(33));
        }
        let bytes = lval.to_be_bytes();
        let t = *pos - 1;
        *pos = 0;
        *inbuf = [117u8; 5];
        out.extend_from_slice(&bytes[..t]);
    };
    for &ch in data {
        if matches!(ch, b' ' | 0x0c | 0x0b | b'\t' | b'\r' | b'\n') {
            continue;
        }
        if eod > 1 {
            break;
        } else if eod == 1 {
            if ch == b'>' {
                flush(&mut inbuf, &mut pos, &mut out);
                eod = 2;
            } else {
                return Err("broken end-of-data sequence in base 85 data".into());
            }
        } else {
            match ch {
                b'~' => eod = 1,
                b'z' => {
                    if pos != 0 {
                        return Err("unexpected z during base 85 decode".into());
                    }
                    out.extend_from_slice(&[0, 0, 0, 0]);
                }
                _ => {
                    if !(33..=117).contains(&ch) {
                        return Err("character out of range during base 85 decode".into());
                    }
                    inbuf[pos] = ch;
                    pos += 1;
                    if pos == 5 {
                        flush(&mut inbuf, &mut pos, &mut out);
                    }
                }
            }
        }
    }
    flush(&mut inbuf, &mut pos, &mut out);
    Ok(out)
}

/// `Pl_ASCIIHexDecoder`.
pub fn ascii_hex(data: &[u8]) -> FilterResult {
    let mut out = Vec::new();
    let mut inbuf = [b'0'; 2];
    let mut pos = 0usize;
    let flush = |inbuf: &mut [u8; 2], pos: &mut usize, out: &mut Vec<u8>| {
        if *pos == 0 {
            return;
        }
        let value = |c: u8| if c >= b'A' { c - b'A' + 10 } else { c - b'0' };
        out.push((value(inbuf[0]) << 4) + value(inbuf[1]));
        *pos = 0;
        *inbuf = [b'0'; 2];
    };
    for &byte in data {
        let ch = byte.to_ascii_uppercase();
        match ch {
            b' ' | 0x0c | 0x0b | b'\t' | b'\r' | b'\n' => {}
            b'>' => {
                flush(&mut inbuf, &mut pos, &mut out);
                return Ok(out);
            }
            b'0'..=b'9' | b'A'..=b'F' => {
                inbuf[pos] = ch;
                pos += 1;
                if pos == 2 {
                    flush(&mut inbuf, &mut pos, &mut out);
                }
            }
            _ => return Err(format!("character out of range during base Hex decode: {}", ch as char)),
        }
    }
    flush(&mut inbuf, &mut pos, &mut out);
    Ok(out)
}

/// The row size of a predictor: `((columns * bits * samples) + 7) / 8` in unsigned 32-bit
/// arithmetic, as qpdf computes it.
fn bytes_per_row(columns: u32, samples: u32, bits: u32) -> Result<usize, String> {
    let bpr = (columns.wrapping_mul(bits).wrapping_mul(samples).wrapping_add(7) / 8) as u64;
    if bpr == 0 || bpr > (u32::MAX as u64 - 1) {
        return Err("created with invalid columns value".into());
    }
    Ok(bpr as usize)
}

/// Checks the parameters of a PNG predictor as the constructor of `Pl_PNGFilter` does.
pub fn png_check(columns: i64, colors: i64, bits: i64) -> Result<(), String> {
    let (columns, samples, bits) = (columns as u32, colors as u32, bits as u32);
    if samples < 1 {
        return Err("PNGFilter created with invalid samples_per_pixel".into());
    }
    if !matches!(bits, 1 | 2 | 4 | 8 | 16) {
        return Err("PNGFilter created with invalid bits_per_sample not 1, 2, 4, 8, or 16".into());
    }
    bytes_per_row(columns, samples, bits)?;
    Ok(())
}

/// `Pl_PNGFilter` in decode mode.
pub fn png(data: &[u8], columns: i64, colors: i64, bits: i64) -> FilterResult {
    png_check(columns, colors, bits)?;
    let (columns, samples, bits) = (columns as u32, colors as u32, bits as u32);
    let bpp = ((bits * samples + 7) / 8) as usize;
    let bpr = bytes_per_row(columns, samples, bits)?;
    let incoming = bpr + 1;
    let mut out = Vec::with_capacity(data.len());
    let mut prev = vec![0u8; bpr + 1];
    let mut cur = vec![0u8; bpr + 1];
    let process = |row: &mut Vec<u8>, prev: &Vec<u8>, out: &mut Vec<u8>| {
        let filter = row[0];
        let (head, buffer) = row.split_at_mut(1);
        let _ = head;
        let above = &prev[1..];
        match filter {
            1 => {
                for i in 0..bpr {
                    let left = if i >= bpp { buffer[i - bpp] } else { 0 };
                    buffer[i] = buffer[i].wrapping_add(left);
                }
            }
            2 => {
                for i in 0..bpr {
                    buffer[i] = buffer[i].wrapping_add(above[i]);
                }
            }
            3 => {
                for i in 0..bpr {
                    let left = if i >= bpp { buffer[i - bpp] as i32 } else { 0 };
                    let up = above[i] as i32;
                    buffer[i] = buffer[i].wrapping_add(((left + up) / 2) as u8);
                }
            }
            4 => {
                for i in 0..bpr {
                    let up = above[i] as i32;
                    let (left, upper_left) =
                        if i >= bpp { (buffer[i - bpp] as i32, above[i - bpp] as i32) } else { (0, 0) };
                    let p = left + up - upper_left;
                    let pa = (p - left).abs();
                    let pb = (p - up).abs();
                    let pc = (p - upper_left).abs();
                    let predicted = if pa <= pb && pa <= pc {
                        left
                    } else if pb <= pc {
                        up
                    } else {
                        upper_left
                    };
                    buffer[i] = buffer[i].wrapping_add(predicted as u8);
                }
            }
            _ => {}
        }
        out.extend_from_slice(&row[1..]);
    };
    let mut pos = 0usize;
    for chunk in data.chunks(incoming) {
        cur[..chunk.len()].copy_from_slice(chunk);
        pos = chunk.len();
        if chunk.len() == incoming {
            process(&mut cur, &prev, &mut out);
            std::mem::swap(&mut prev, &mut cur);
            cur.iter_mut().for_each(|b| *b = 0);
            pos = 0;
        }
    }
    if pos > 0 {
        process(&mut cur, &prev, &mut out);
    }
    Ok(out)
}

/// Checks the parameters of a TIFF predictor as the constructor of `Pl_TIFFPredictor` does.
pub fn tiff_check(columns: i64, colors: i64, bits: i64) -> Result<(), String> {
    let (columns, samples, bits) = (columns as u32, colors as u32, bits as u32);
    if samples < 1 {
        return Err("TIFFPredictor created with invalid samples_per_pixel".into());
    }
    if bits < 1 || bits > 64 {
        return Err("TIFFPredictor created with invalid bits_per_sample".into());
    }
    bytes_per_row(columns, samples, bits)?;
    Ok(())
}

/// `Pl_TIFFPredictor` in decode mode.
pub fn tiff(data: &[u8], columns: i64, colors: i64, bits: i64) -> FilterResult {
    tiff_check(columns, colors, bits)?;
    let (columns, samples, bits) = (columns as u32, colors as u32, bits as u32);
    let bpr = bytes_per_row(columns, samples, bits)?;
    let mut out = Vec::with_capacity(data.len());
    let process = |row: &[u8], out: &mut Vec<u8>| -> Result<(), String> {
        let mut previous = vec![0i64; samples as usize];
        if bits != 8 {
            if bits > 32 {
                return Err("read_bits: too many bits requested".into());
            }
            let total_bits = row.len() * 8;
            let mut cursor = 0usize;
            let mut acc: u8 = 0;
            let mut acc_bits: u32 = 0;
            for _ in 0..columns {
                for prev in previous.iter_mut() {
                    if cursor + bits as usize > total_bits {
                        return Err("overflow reading bit stream".into());
                    }
                    let mut raw: u64 = 0;
                    for _ in 0..bits {
                        let bit = (row[cursor >> 3] >> (7 - (cursor & 7))) & 1;
                        raw = (raw << 1) | bit as u64;
                        cursor += 1;
                    }
                    // `BitStream::getBitsSigned` treats only values above 2^(bits-1) as negative.
                    let sample = if raw > (1u64 << (bits - 1)) {
                        raw as i64 - (1i64 << bits)
                    } else {
                        raw as i64
                    };
                    let new_sample = sample.wrapping_add(*prev);
                    *prev = new_sample;
                    let value = new_sample as u64;
                    for k in (0..bits).rev() {
                        acc = (acc << 1) | ((value >> k) & 1) as u8;
                        acc_bits += 1;
                        if acc_bits == 8 {
                            out.push(acc);
                            acc = 0;
                            acc_bits = 0;
                        }
                    }
                }
            }
            if acc_bits > 0 {
                out.push(acc << (8 - acc_bits));
            }
        } else {
            let mut k = 0usize;
            while k < row.len() {
                for prev in previous.iter_mut() {
                    if k >= row.len() {
                        break;
                    }
                    let new_sample = (row[k] as i64).wrapping_add(*prev);
                    *prev = new_sample;
                    out.push((new_sample & 0xff) as u8);
                    k += 1;
                }
            }
        }
        Ok(())
    };
    let mut chunks = data.chunks_exact(bpr);
    for row in &mut chunks {
        process(row, &mut out)?;
    }
    let rest = chunks.remainder();
    if !rest.is_empty() {
        let mut row = rest.to_vec();
        row.resize(bpr, 0);
        process(&row, &mut out)?;
    }
    Ok(out)
}
