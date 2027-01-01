//! Reading the SQLite 3 file format: the header, b-tree pages, overflow chains and records.

use super::value::Val;
use super::SqlError;

pub fn malformed() -> SqlError {
    SqlError::new("database disk image is malformed".into())
}

pub fn not_a_database() -> SqlError {
    SqlError::new("file is not a database".into())
}

pub struct Db<'a> {
    pub data: &'a [u8],
    pub page_size: usize,
    pub usable: usize,
    pub pages: usize,
    pub encoding: u32,
}

/// Whether a walk over a b-tree continues.
pub type Visit<'v> = dyn FnMut(Option<i64>, Vec<u8>) -> Result<bool, SqlError> + 'v;

fn varint(data: &[u8], pos: &mut usize) -> Result<i64, SqlError> {
    let mut value: u64 = 0;
    for k in 0..9 {
        let b = *data.get(*pos).ok_or_else(malformed)?;
        *pos += 1;
        if k == 8 {
            value = value << 8 | b as u64;
            return Ok(value as i64);
        }
        value = value << 7 | (b & 0x7F) as u64;
        if b & 0x80 == 0 {
            return Ok(value as i64);
        }
    }
    Ok(value as i64)
}

pub fn be(data: &[u8], at: usize, n: usize) -> Result<u64, SqlError> {
    let bytes = data.get(at..at + n).ok_or_else(malformed)?;
    Ok(bytes.iter().fold(0u64, |a, b| a << 8 | *b as u64))
}

impl<'a> Db<'a> {
    pub fn open(data: &'a [u8]) -> Result<Db<'a>, SqlError> {
        if data.len() < 100 || &data[..16] != b"SQLite format 3\0" {
            return Err(not_a_database());
        }
        let raw = u16::from_be_bytes([data[16], data[17]]) as usize;
        let page_size = if raw == 1 { 65536 } else { raw };
        if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
            return Err(not_a_database());
        }
        let reserved = data[20] as usize;
        let usable = page_size - reserved;
        if usable < 480 {
            return Err(not_a_database());
        }
        let in_header = be(data, 28, 4)? as usize;
        let change = be(data, 24, 4)?;
        let valid_for = be(data, 92, 4)?;
        let from_size = data.len().div_ceil(page_size);
        let pages = if in_header > 0 && change == valid_for { in_header } else { from_size };
        // SQLite refuses a database whose header claims more pages than the file has.
        if pages > from_size {
            return Err(malformed());
        }
        let encoding = be(data, 56, 4)? as u32;
        let encoding = if encoding == 0 { 1 } else { encoding };
        if !(1..=3).contains(&encoding) {
            return Err(malformed());
        }
        Ok(Db { data, page_size, usable, pages, encoding })
    }

    pub fn header_u32(&self, at: usize) -> u32 {
        be(self.data, at, 4).unwrap_or(0) as u32
    }

    fn page(&self, number: usize) -> Result<Vec<u8>, SqlError> {
        if number == 0 || number > self.pages {
            return Err(malformed());
        }
        let start = (number - 1) * self.page_size;
        let mut page = vec![0u8; self.page_size];
        if start < self.data.len() {
            let end = (start + self.page_size).min(self.data.len());
            page[..end - start].copy_from_slice(&self.data[start..end]);
        }
        Ok(page)
    }

    /// The payload of a cell: the local part and the overflow chain.
    fn payload(&self, page: &[u8], pos: usize, size: usize, index: bool) -> Result<Vec<u8>, SqlError> {
        let u = self.usable;
        let x = if index { (u - 12) * 64 / 255 - 23 } else { u - 35 };
        let m = (u - 12) * 32 / 255 - 23;
        let local = if size <= x {
            size
        } else {
            let k = m + (size - m) % (u - 4);
            if k <= x {
                k
            } else {
                m
            }
        };
        let mut out = page.get(pos..pos + local).ok_or_else(malformed)?.to_vec();
        if local < size {
            let mut next = be(page, pos + local, 4)? as usize;
            let mut guard = 0;
            while out.len() < size {
                guard += 1;
                if next == 0 || guard > self.pages {
                    return Err(malformed());
                }
                let overflow = self.page(next)?;
                next = be(&overflow, 0, 4)? as usize;
                let take = (size - out.len()).min(u - 4);
                out.extend_from_slice(&overflow[4..4 + take]);
            }
        }
        Ok(out)
    }

    /// Calls `visit` with the payload (and the rowid) of every cell of a b-tree, in order, until
    /// it returns false. Returns false if the walk was stopped.
    pub fn walk(&self, root: usize, visit: &mut Visit, depth: usize) -> Result<bool, SqlError> {
        if depth > 40 {
            return Err(malformed());
        }
        let page = self.page(root)?;
        let base = if root == 1 { 100 } else { 0 };
        let kind = page[base];
        let interior = matches!(kind, 0x02 | 0x05);
        if !matches!(kind, 0x02 | 0x05 | 0x0A | 0x0D) {
            return Err(malformed());
        }
        let index = matches!(kind, 0x02 | 0x0A);
        let count = be(&page, base + 3, 2)? as usize;
        let header = if interior { 12 } else { 8 };
        if base + header + 2 * count > self.usable {
            return Err(malformed());
        }
        for k in 0..count {
            let mut pos = be(&page, base + header + 2 * k, 2)? as usize;
            if pos < base + header + 2 * count || pos >= self.page_size {
                return Err(malformed());
            }
            if interior {
                let child = be(&page, pos, 4)? as usize;
                pos += 4;
                if !self.walk(child, visit, depth + 1)? {
                    return Ok(false);
                }
                if index {
                    let size = varint(&page, &mut pos)? as usize;
                    let payload = self.payload(&page, pos, size, true)?;
                    if !visit(None, payload)? {
                        return Ok(false);
                    }
                } else {
                    varint(&page, &mut pos)?;
                }
            } else {
                let size = varint(&page, &mut pos)?;
                if size < 0 {
                    return Err(malformed());
                }
                let rowid = if index { None } else { Some(varint(&page, &mut pos)?) };
                let payload = self.payload(&page, pos, size as usize, index)?;
                if !visit(rowid, payload)? {
                    return Ok(false);
                }
            }
        }
        if interior {
            let right = be(&page, base + 8, 4)? as usize;
            return self.walk(right, visit, depth + 1);
        }
        Ok(true)
    }

    fn text(&self, raw: &[u8]) -> Vec<u8> {
        match self.encoding {
            1 => raw.to_vec(),
            enc => {
                let units: Vec<u16> =
                    raw.chunks_exact(2).map(|c| if enc == 2 { u16::from_le_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], c[1]]) }).collect();
                let s: String = char::decode_utf16(units).map(|c| c.unwrap_or('\u{FFFD}')).collect();
                s.into_bytes()
            }
        }
    }

    /// Decodes a record into its values.
    pub fn record(&self, payload: &[u8]) -> Result<Vec<Val>, SqlError> {
        let mut pos = 0;
        let header_size = varint(payload, &mut pos)? as usize;
        if header_size > payload.len() || header_size < pos {
            return Err(malformed());
        }
        let mut types = Vec::new();
        while pos < header_size {
            types.push(varint(payload, &mut pos)?);
        }
        let mut body = header_size;
        let mut values = Vec::new();
        for t in types {
            let (value, size) = match t {
                0 => (Val::Null, 0),
                1..=6 => {
                    let n = [0, 1, 2, 3, 4, 6, 8][t as usize];
                    let raw = be(payload, body, n)?;
                    let shift = 64 - 8 * n as u32;
                    (Val::Int(((raw << shift) as i64) >> shift), n)
                }
                7 => {
                    let r = f64::from_bits(be(payload, body, 8)?);
                    (if r.is_nan() { Val::Null } else { Val::Real(r) }, 8)
                }
                8 => (Val::Int(0), 0),
                9 => (Val::Int(1), 0),
                10 | 11 => return Err(malformed()),
                n => {
                    let size = ((n - 12) / 2) as usize;
                    let raw = payload.get(body..body + size).ok_or_else(malformed)?;
                    if n % 2 == 0 {
                        (Val::Blob(raw.to_vec()), size)
                    } else {
                        (Val::Text(self.text(raw)), size)
                    }
                }
            };
            body += size;
            values.push(value);
        }
        Ok(values)
    }
}
