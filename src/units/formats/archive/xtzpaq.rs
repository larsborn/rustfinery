//! `xtzpaq`: extracts files from a ZPAQ archive, in the streaming or in the journaling format.
//!
//! The decompressor (ZPAQL machine, predictor, arithmetic decoder, post-processor) lives in
//! `super::zpaq`; this file reads the segments and implements the journaling format.

use std::collections::HashMap;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::date::DateTime;
use crate::extract::{archive, Item, PathExtractor};

use super::zpaq::{Decompressor, Sink};

const MAGIC: &[u8] = b"7kSt\xA01\x83\xD3\x8C\xB2\x28\xB0\xD3zPQ";

/// Extract files from a ZPAQ archive.
#[derive(Default)]
pub struct XtZpaq;

fn fail(message: impl Into<String>) -> Error {
    Error::Value(message.into())
}

/// Python's `str.isspace` for the characters that `int()` strips.
fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

/// Python's `int(text)` for a string. Digits other than ASCII digits are not supported.
fn py_int(text: &str) -> Option<i128> {
    let t = text.trim_matches(py_space);
    let (negative, digits) = match t.chars().next() {
        Some('-') => (true, &t[1..]),
        Some('+') => (false, &t[1..]),
        _ => (false, t),
    };
    if digits.is_empty() || digits.starts_with('_') || digits.ends_with('_') || digits.contains("__") {
        return None;
    }
    let mut value: i128 = 0;
    for c in digits.chars() {
        if c == '_' {
            continue;
        }
        let d = c.to_digit(10).filter(|_| c.is_ascii_digit())?;
        value = value.checked_mul(10)?.checked_add(d as i128)?;
    }
    Some(if negative { -value } else { value })
}

/// `_mkdate`: a date in the decimal format YYYYMMDDHHMMSS.
fn mkdate(date: i128) -> Option<DateTime> {
    if date < 0 {
        return None;
    }
    let year = date / 10_000_000_000;
    let field = |div: i128| (date / div % 100) as u32;
    DateTime::new(
        i64::try_from(year).ok()?,
        field(100_000_000),
        field(1_000_000),
        field(10_000),
        field(100),
        field(1),
    )
}

/// `_JournalEntry`.
struct Entry {
    date: u64,
    frag: Vec<u32>,
}

fn u32le(data: &[u8], at: usize) -> Result<u32> {
    data.get(at..at + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| fail("unexpected end of data"))
}

/// A reader over the data of a segment.
struct Seg<'s> {
    data: &'s [u8],
    pos: usize,
}

impl<'s> Seg<'s> {
    fn eof(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn take(&mut self, n: usize) -> Result<&'s [u8]> {
        let end = self.pos.saturating_add(n);
        if end > self.data.len() {
            self.pos = self.data.len();
            return Err(fail("unexpected end of data"));
        }
        let chunk = &self.data[self.pos..end];
        self.pos = end;
        Ok(chunk)
    }

    fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes(b.try_into().unwrap()))
    }

    fn c_string(&mut self) -> Result<String> {
        let rest = &self.data[self.pos..];
        let end = rest.iter().position(|&b| b == 0).ok_or_else(|| fail("unexpected end of data"))?;
        let text = std::str::from_utf8(&rest[..end])
            .map_err(|e| fail(format!("UnicodeDecodeError: {}", e)))?
            .to_string();
        self.pos += end + 1;
        Ok(text)
    }
}

/// The fragment list of the Python code, `frag: list[bytes]`, where every fragment that was not
/// stored is empty. Only stored fragments are kept, and the length of the list is tracked.
#[derive(Default)]
struct Frags {
    stored: HashMap<u64, Vec<u8>>,
    len: u64,
}

impl Frags {
    fn get(&self, k: u64) -> &[u8] {
        self.stored.get(&k).map(|v| v.as_slice()).unwrap_or(&[])
    }

    /// `while len(frag) <= k: frag.append(b'')`.
    fn extend_to(&mut self, k: u64) {
        if self.len <= k {
            self.len = k + 1;
        }
    }
}

impl PathExtractor for XtZpaq {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let index = args.flag("index");
        let mut dt: Vec<(String, Entry)> = Vec::new();
        let mut dt_pos: HashMap<String, usize> = HashMap::new();
        let mut frag = Frags::default();
        let mut csize: u128 = 0;
        let mut streaming = false;
        let mut journaling = false;
        let mut done = false;
        let mut dc = Decompressor::new(&data.data)?;
        let mut offset: usize = 0;

        while !done && dc.read_block()? {
            while !done {
                let Some(filename) = dc.read_filename()? else {
                    break;
                };
                args.log_info(format!("reading file {}", filename));
                let comment = dc.read_comment()?;
                let mut jsize: u128 = 0;
                let is_journal = match &comment {
                    Some(c) => {
                        let chars: Vec<char> = c.chars().collect();
                        chars.len() >= 4 && chars[chars.len() - 4..] == ['j', 'D', 'C', '\x01']
                    }
                    None => false,
                };
                if is_journal {
                    let comment = comment.as_deref().unwrap_or("");
                    let digits: String = comment.chars().take_while(|c| c.is_ascii_digit()).collect();
                    if digits.is_empty() {
                        return Err(fail("missing size in comment"));
                    }
                    jsize = digits
                        .bytes()
                        .try_fold(0u128, |v, d| v.checked_mul(10)?.checked_add((d - b'0') as u128))
                        .unwrap_or(u128::MAX);
                    if streaming {
                        return Err(fail("journaling block after streaming one"));
                    }
                    journaling = true;
                    args.log_info("archive type is journaling");
                } else {
                    if journaling {
                        return Err(fail("streaming block after journaling one"));
                    }
                    if index {
                        return Err(fail("streaming block in index"));
                    }
                    streaming = true;
                    args.log_info("archive type is streaming");
                }

                let mut frag_id: u64 = 0;
                let mut block_type: Option<char> = None;

                if journaling {
                    let chars: Vec<char> = filename.chars().collect();
                    if chars.len() != 28 {
                        return Err(fail("filename size not 28"));
                    }
                    if chars[..3] != ['j', 'D', 'C'] {
                        return Err(fail("filename not jDC"));
                    }
                    let bt = chars[17];
                    if !"cdhi".contains(bt) {
                        return Err(fail("type not c,d,h,i"));
                    }
                    block_type = Some(bt);
                    let date: String = chars[3..17].iter().collect();
                    if py_int(&date).and_then(mkdate).is_none() {
                        return Err(fail("invalid date"));
                    }
                    let id: String = chars[18..28].iter().collect();
                    let id = py_int(&id).ok_or_else(|| {
                        fail(format!("invalid literal for int() with base 10: '{}'", id))
                    })?;
                    if !(1..=4294967295).contains(&id) {
                        return Err(fail("fragment ID out of range"));
                    }
                    frag_id = id as u64;
                }

                let mut sink = Sink::new(if jsize == 0 { None } else { Some(jsize) });
                dc.decompress_data(&mut sink)?;

                if journaling && sink.data.len() as u128 != jsize {
                    return Err(fail("incomplete output"));
                }

                match dc.read_segment_end()? {
                    None => {
                        args.log_debug("no checksum");
                    }
                    Some(checksum) => {
                        if checksum[..] != sink.sha1()[..] {
                            return Err(fail("SHA1 mismatch"));
                        }
                    }
                }

                let seg = sink.data;
                let seglen = seg.len();

                // check csize at first non-d block
                if csize != 0 && matches!(block_type, Some('c' | 'h' | 'i')) {
                    if csize != offset as u128 {
                        return Err(fail(format!("csize={} does not point to offset={}", csize, offset)));
                    }
                    csize = 0;
                }

                if block_type == Some('c') {
                    if seglen < 8 {
                        return Err(fail("c block too small"));
                    }
                    let value = u64::from_le_bytes(seg[..8].try_into().unwrap());
                    offset = dc.src.tell() + 1;
                    args.log_debug(format!("csize={} at offset={}", value, offset));
                    if value >> 63 != 0 {
                        args.log_warn("incomplete transaction at end of archive");
                        done = true;
                    } else if index && value != 0 {
                        return Err(fail("nonzero csize in index"));
                    }
                    csize = value as u128 + offset as u128;
                }

                if block_type == Some('d') {
                    if index {
                        return Err(fail("d block in index"));
                    }
                    args.log_debug(format!(" {} -> {}", dc.src.tell() + 1 - offset, seglen));
                    if seglen < 8 {
                        return Err(fail("d block too small"));
                    }
                    let fid = match u32le(&seg, seglen - 8)? {
                        0 => frag_id,
                        fid => fid as u64,
                    };
                    let n = u32le(&seg, seglen - 4)? as usize;
                    if fid != frag_id {
                        return Err(fail("missing ID"));
                    }
                    if n > (seglen - 8) / 4 {
                        return Err(fail("frag list too big"));
                    }
                    let list = seglen - 4 * (n + 2);
                    let mut fragsum: usize = 0;
                    for i in 0..n {
                        fragsum += u32le(&seg, list + 4 * i)? as usize;
                    }
                    if fragsum + n * 4 + 8 != seglen {
                        return Err(fail("bad frag size list"));
                    }
                    let mut start = 0usize;
                    for i in 0..n {
                        let k = frag_id + i as u64;
                        frag.extend_to(k);
                        if !frag.get(k).is_empty() {
                            return Err(fail("duplicate frag ID"));
                        }
                        let f = u32le(&seg, fragsum + 4 * i)?;
                        let fragment = &seg[start..start + f as usize];
                        start += f as usize;
                        let mut stored = crate::digest::sha1(fragment);
                        stored.extend_from_slice(&f.to_le_bytes());
                        stored.extend_from_slice(fragment);
                        frag.stored.insert(k, stored);
                    }
                }

                if block_type == Some('h') {
                    if seglen % 24 != 4 {
                        return Err(fail("bad h block size"));
                    }
                    let b = u32le(&seg, 0)?;
                    args.log_debug(format!("[{}..{}[ {}", frag_id, frag_id + (seglen / 24) as u64, b));
                    for i in 0..seglen / 24 {
                        let fd = &seg[4 + 24 * i..28 + 24 * i];
                        let k = frag_id + i as u64;
                        if index {
                            frag.extend_to(k);
                            if !frag.get(k).is_empty() {
                                return Err(fail("data in index"));
                            }
                            frag.stored.insert(k, fd.to_vec());
                        } else if k >= frag.len || frag.get(k).len() < 24 {
                            return Err(fail("no matching d block"));
                        } else if &frag.get(k)[..24] != fd {
                            return Err(fail("frag size or hash mismatch"));
                        }
                    }
                }

                if block_type == Some('i') {
                    let mut reader = Seg { data: &seg, pos: 0 };
                    while !reader.eof() {
                        let date = reader.u64()?;
                        let name = reader.c_string()?;
                        let mut entry = Entry { date, frag: Vec::new() };
                        if date > 0 {
                            let na = reader.u32()?;
                            if na > 65535 {
                                return Err(fail("attr size > 65535"));
                            }
                            reader.take(na as usize)?;
                            let ni = reader.u32()?;
                            for _ in 0..ni {
                                let a = reader.u32()?;
                                entry.frag.push(a);
                                if index {
                                    continue;
                                }
                                let a = a as u64;
                                if !(1 <= a && a < frag.len) {
                                    return Err(fail("frag ID out of range"));
                                }
                                if frag.get(a).is_empty() {
                                    return Err(Error::Key("missing frag data".into()));
                                }
                            }
                        }
                        match dt_pos.get(&name) {
                            Some(&k) => dt[k].1 = entry,
                            None => {
                                dt_pos.insert(name.clone(), dt.len());
                                dt.push((name, entry));
                            }
                        }
                    }
                }

                if streaming {
                    items.push(archive::pack(args, filename, None, seg)?);
                }
            }
            offset = dc.src.tell();
        }

        args.log_debug(format!("{} bytes of archive tested", offset));

        if !journaling {
            return Ok(());
        }

        for (name, f) in dt {
            if f.date == 0 {
                continue;
            }
            let mut size: u64 = 0;
            let mut out = Vec::new();
            for &fp in &f.frag {
                let fp = fp as u64;
                let stored = frag.get(fp);
                if 0 < fp && fp < frag.len && stored.len() >= 24 {
                    size += u32le(stored, 20)? as u64;
                }
                if fp < frag.len && stored.len() > 24 {
                    out.extend_from_slice(&stored[24..]);
                }
            }
            if out.len() as u64 != size {
                args.log_warn("invalid size during unpacking");
            }
            let date = mkdate(f.date as i128).ok_or_else(|| fail("invalid date"))?;
            items.push(archive::pack(args, name, Some(date), out)?);
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(data.starts_with(MAGIC))
    }
}
