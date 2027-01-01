//! `ImageFileDirectory_v2` of `PIL.TiffImagePlugin`: reading a directory with the checks and
//! warnings-instead-of-errors of Pillow, and the Python values that `__getitem__` produces.

use super::tags::TAGS_V2;

/// A Python value inside a tag value.
#[derive(Clone, Debug, PartialEq)]
pub enum V {
    Int(i128),
    Float(f64),
    /// `IFDRational(numerator, denominator)`.
    Rat(i64, i64),
    Bytes(Vec<u8>),
    Str(String),
}

impl V {
    /// The value as a Python number, if it is one (`IFDRational` with denominator 0 is NaN).
    pub fn num(&self) -> Option<f64> {
        match self {
            V::Int(i) => Some(*i as f64),
            V::Float(f) => Some(*f),
            V::Rat(n, d) => Some(if *d == 0 { f64::NAN } else { *n as f64 / *d as f64 }),
            _ => None,
        }
    }

    /// Python `value == k` for an integer `k`.
    pub fn eq_int(&self, k: i128) -> bool {
        match self {
            V::Int(i) => *i == k,
            V::Float(f) => *f == k as f64,
            V::Rat(n, d) => *d != 0 && (*n as i128) == k * (*d as i128),
            _ => false,
        }
    }

    /// `isinstance(value, int)`.
    pub fn as_int(&self) -> Option<i128> {
        match self {
            V::Int(i) => Some(*i),
            _ => None,
        }
    }

    /// Python truthiness.
    pub fn truthy(&self) -> bool {
        match self {
            V::Int(i) => *i != 0,
            V::Float(f) => *f != 0.0,
            V::Rat(n, d) => *d == 0 || *n != 0,
            V::Bytes(b) => !b.is_empty(),
            V::Str(s) => !s.is_empty(),
        }
    }
}

/// A decoded tag as stored in `_tags_v2`: a single value or a tuple.
#[derive(Clone, Debug, PartialEq)]
pub enum TagVal {
    One(V),
    Many(Vec<V>),
}

impl TagVal {
    /// The values as a tuple (`(value,)` for a single one), as code that indexes it sees it.
    pub fn items(&self) -> Vec<V> {
        match self {
            TagVal::One(v) => vec![v.clone()],
            TagVal::Many(v) => v.clone(),
        }
    }

    pub fn one(&self) -> Option<&V> {
        match self {
            TagVal::One(v) => Some(v),
            _ => None,
        }
    }

    /// `isinstance(value, int)` for the stored value.
    pub fn as_int(&self) -> Option<i128> {
        self.one().and_then(V::as_int)
    }
}

/// `TiffTags.lookup(tag)`: type (0 for none), length (-1 for none), enum.
pub fn lookup(tag: u16) -> (u16, i32, &'static [(&'static str, i64)]) {
    match TAGS_V2.binary_search_by_key(&tag, |e| e.0) {
        Ok(i) => (TAGS_V2[i].1, TAGS_V2[i].2, TAGS_V2[i].3),
        Err(_) => (0, -1, &[]),
    }
}

/// `_load_dispatch`: the unit size of a TIFF field type.
pub fn unit_size(typ: u16) -> Option<usize> {
    Some(match typ {
        1 | 2 | 6 | 7 => 1,
        3 | 8 => 2,
        4 | 9 | 11 | 13 => 4,
        5 | 10 | 12 | 16 => 8,
        _ => return None,
    })
}

pub const PREFIXES: [&[u8]; 6] =
    [b"MM\x00\x2a", b"II\x2a\x00", b"MM\x2a\x00", b"II\x00\x2a", b"MM\x00\x2b", b"II\x2b\x00"];

pub fn accept(prefix: &[u8]) -> bool {
    PREFIXES.iter().any(|p| prefix.starts_with(p))
}

/// One directory.
#[derive(Clone, Debug)]
pub struct Ifd {
    pub le: bool,
    pub big: bool,
    /// `self.next`: kept across loads, as in Pillow (a failed load does not reset it).
    pub next: u64,
    /// `self._offset`: where the directory was read.
    pub offset: u64,
    /// `_tagdata` in insertion order: tag, type, raw bytes.
    pub tagdata: Vec<(u16, u16, Vec<u8>)>,
    /// `_tags_v2` entries that were set or deleted explicitly (after `__setitem__`/`__delitem__`).
    pub deleted: Vec<u16>,
    pub tag_data_size: u64,
    /// Warnings that Pillow issued (for diagnostics only).
    pub warnings: Vec<String>,
}

impl Ifd {
    /// `ImageFileDirectory_v2(ifh)`; `None` where Pillow raises `SyntaxError`.
    pub fn new(ifh: &[u8]) -> Option<Ifd> {
        if !accept(ifh) {
            return None;
        }
        let le = &ifh[..2] == b"II";
        let big = ifh[2] == 43;
        let mut ifd = Ifd { le, big, next: 0, offset: 0, tagdata: Vec::new(), deleted: Vec::new(), tag_data_size: 0, warnings: Vec::new() };
        // struct.unpack of a short header raises struct.error, which ImageFile turns into SyntaxError
        ifd.next = if big {
            let b = ifh.get(8..16)?;
            ifd.u64(b)
        } else {
            let b = ifh.get(4..8)?;
            ifd.u32(b) as u64
        };
        Some(ifd)
    }

    /// An empty directory with the given byte order (`ImageFileDirectory_v2(prefix=...)`).
    pub fn empty(le: bool) -> Ifd {
        Ifd { le, big: false, next: 0, offset: 0, tagdata: Vec::new(), deleted: Vec::new(), tag_data_size: 0, warnings: Vec::new() }
    }

    pub fn u16(&self, b: &[u8]) -> u16 {
        if self.le {
            u16::from_le_bytes([b[0], b[1]])
        } else {
            u16::from_be_bytes([b[0], b[1]])
        }
    }

    pub fn u32(&self, b: &[u8]) -> u32 {
        let a = [b[0], b[1], b[2], b[3]];
        if self.le {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        }
    }

    pub fn u64(&self, b: &[u8]) -> u64 {
        let a: [u8; 8] = b[..8].try_into().unwrap();
        if self.le {
            u64::from_le_bytes(a)
        } else {
            u64::from_be_bytes(a)
        }
    }

    /// `load(fp)` with the stream positioned at `pos` (already clamped like `MemoryFile.seek`).
    pub fn load(&mut self, data: &[u8], pos: usize, tag_data_limit: Option<u64>) {
        self.tagdata.clear();
        self.deleted.clear();
        self.offset = pos as u64;
        let mut limit = data.len() as u64;
        if let Some(l) = tag_data_limit {
            limit = limit.min(l);
        }
        self.tag_data_size = 0;
        let mut fp = pos;
        let read = |fp: &mut usize, n: usize| -> Option<Vec<u8>> {
            let s = (*fp).min(data.len());
            let e = s.saturating_add(n).min(data.len());
            *fp = e;
            if e - s != n {
                None
            } else {
                Some(data[s..e].to_vec())
            }
        };
        let count = if self.big {
            match read(&mut fp, 8) {
                Some(b) => self.u64(&b),
                None => return self.warn_corrupt(),
            }
        } else {
            match read(&mut fp, 2) {
                Some(b) => self.u16(&b) as u64,
                None => return self.warn_corrupt(),
            }
        };
        let mut total_size: u64 = 0;
        for _ in 0..count {
            let entry = match read(&mut fp, if self.big { 20 } else { 12 }) {
                Some(b) => b,
                None => return self.warn_corrupt(),
            };
            let tag = self.u16(&entry[0..2]);
            let typ = self.u16(&entry[2..4]);
            let (cnt, value) = if self.big {
                (self.u64(&entry[4..12]), entry[12..20].to_vec())
            } else {
                (self.u32(&entry[4..8]) as u64, entry[8..12].to_vec())
            };
            if self.tagdata.iter().any(|t| t.0 == tag) {
                continue;
            }
            let Some(unit) = unit_size(typ) else { continue };
            let size = (cnt as u128) * unit as u128;
            let inline = if self.big { 8 } else { 4 };
            let raw = if size > inline {
                let offset = if self.big { self.u64(&value) } else { self.u32(&value) as u64 };
                if offset >= 1 << 63 {
                    self.warnings.push("Tag offset too large".into());
                    continue;
                }
                total_size = total_size.saturating_add(size.min(u64::MAX as u128) as u64);
                if total_size as u128 > limit as u128 || size > u64::MAX as u128 {
                    self.warnings.push(format!("Tag data larger than file. Skipping tag {}", tag));
                    continue;
                }
                self.tag_data_size += size as u64;
                let size = size as usize;
                // ImageFile._safe_read: a short read raises OSError, which ends the load
                let s = (offset as usize).min(data.len());
                if data.len() - s < size {
                    self.warnings.push("Truncated File Read".into());
                    return;
                }
                data[s..s + size].to_vec()
            } else {
                value[..size as usize].to_vec()
            };
            if raw.is_empty() {
                continue;
            }
            self.tagdata.push((tag, typ, raw));
        }
        let next = if self.big {
            read(&mut fp, 8).map(|b| self.u64(&b))
        } else {
            read(&mut fp, 4).map(|b| self.u32(&b) as u64)
        };
        match next {
            Some(n) => self.next = n,
            None => self.warn_corrupt(),
        }
    }

    fn warn_corrupt(&mut self) {
        self.warnings.push("Corrupt EXIF data".into());
    }

    pub fn contains(&self, tag: u16) -> bool {
        self.tagdata.iter().any(|t| t.0 == tag)
    }

    pub fn tagtype(&self, tag: u16) -> Option<u16> {
        self.tagdata.iter().find(|t| t.0 == tag).map(|t| t.1)
    }

    pub fn raw(&self, tag: u16) -> Option<&[u8]> {
        self.tagdata.iter().find(|t| t.0 == tag).map(|t| &t.2[..])
    }

    pub fn remove(&mut self, tag: u16) {
        self.tagdata.retain(|t| t.0 != tag);
    }

    /// The values that the load handler of the type produces.
    pub fn handler(&self, typ: u16, data: &[u8]) -> Vec<V> {
        let n = |k: usize| data.len() / k;
        match typ {
            1 | 7 => vec![V::Bytes(data.to_vec())],
            2 => {
                let d = data.strip_suffix(b"\0").unwrap_or(data);
                vec![V::Str(d.iter().map(|&b| b as char).collect())]
            }
            3 => (0..n(2)).map(|i| V::Int(self.u16(&data[2 * i..]) as i128)).collect(),
            4 | 13 => (0..n(4)).map(|i| V::Int(self.u32(&data[4 * i..]) as i128)).collect(),
            6 => data.iter().map(|&b| V::Int(b as i8 as i128)).collect(),
            8 => (0..n(2)).map(|i| V::Int(self.u16(&data[2 * i..]) as i16 as i128)).collect(),
            9 => (0..n(4)).map(|i| V::Int(self.u32(&data[4 * i..]) as i32 as i128)).collect(),
            11 => (0..n(4)).map(|i| V::Float(f32::from_bits(self.u32(&data[4 * i..])) as f64)).collect(),
            12 => (0..n(8)).map(|i| V::Float(f64::from_bits(self.u64(&data[8 * i..])))).collect(),
            16 => (0..n(8)).map(|i| V::Int(self.u64(&data[8 * i..]) as i128)).collect(),
            5 => {
                let vals: Vec<u32> = (0..n(4)).map(|i| self.u32(&data[4 * i..])).collect();
                vals.chunks_exact(2).map(|p| V::Rat(p[0] as i64, p[1] as i64)).collect()
            }
            10 => {
                let vals: Vec<i32> = (0..n(4)).map(|i| self.u32(&data[4 * i..]) as i32).collect();
                vals.chunks_exact(2).map(|p| V::Rat(p[0] as i64, p[1] as i64)).collect()
            }
            _ => vec![],
        }
    }

    /// `__getitem__` (through `_setitem` with `legacy_api=False`): `None` where Pillow raises
    /// `KeyError` (missing tag, or a PhotometricInterpretation with several values).
    pub fn get(&self, tag: u16) -> Option<TagVal> {
        let (_, typ, data) = self.tagdata.iter().find(|t| t.0 == tag)?;
        let values = self.handler(*typ, data);
        setitem(tag, *typ, values)
    }

    /// Several values of a tag as a tuple, for code that treats the value as a sequence.
    pub fn get_items(&self, tag: u16) -> Option<Vec<V>> {
        self.get(tag).map(|v| v.items())
    }
}

/// The value that `_setitem` stores for decoded values of a tag with a known type.
pub fn setitem(tag: u16, typ: u16, values: Vec<V>) -> Option<TagVal> {
    let (_, length, enumeration) = lookup(tag);
    let values: Vec<V> = values
        .into_iter()
        .map(|v| match v {
            V::Str(s) if !enumeration.is_empty() => match enumeration.iter().find(|e| e.0 == s) {
                Some(e) => V::Int(e.1 as i128),
                None => V::Str(s),
            },
            v => v,
        })
        .collect();
    if length == 1 || typ == 1 || (length == -1 && values.len() == 1) {
        if values.len() == 1 {
            return Some(TagVal::One(values.into_iter().next().unwrap()));
        }
        if values.is_empty() {
            // `(dest[tag],) = ()` raises ValueError and `values[0]` then raises IndexError
            return None;
        }
        if tag == 262 {
            return None;
        }
        return Some(TagVal::One(values.into_iter().next().unwrap()));
    }
    Some(TagVal::Many(values))
}
