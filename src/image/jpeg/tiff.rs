//! The parts of Pillow's `TiffImagePlugin.ImageFileDirectory_v2` that `JpegImagePlugin` uses
//! for the MPF index (`_getmp`) and for the EXIF resolution (`_read_dpi_from_exif`).

/// A tag value after `ImageFileDirectory_v2.__getitem__` for tags whose spec'd length is 1
/// (all tags read here): the first value of the tuple, or the whole bytes/str.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Int(i64),
    Float(f64),
    /// `IFDRational(num, denom)`.
    Rational(i64, i64),
    Bytes(Vec<u8>),
    Str(String),
}

/// Why constructing the directory failed (`SyntaxError` in Pillow).
#[derive(Debug)]
pub struct NotTiff;

pub struct Ifd {
    big: bool,
    pub next: u64,
    tags: Vec<(u16, u16, Vec<u8>)>,
}

const PREFIXES: [&[u8]; 6] =
    [b"MM\x00\x2a", b"II\x2a\x00", b"MM\x2a\x00", b"II\x00\x2a", b"MM\x00\x2b", b"II\x2b\x00"];

fn unit_size(typ: u16) -> Option<usize> {
    Some(match typ {
        1 | 2 | 6 | 7 => 1,
        3 | 8 => 2,
        4 | 9 | 11 | 13 => 4,
        5 | 10 | 12 | 16 => 8,
        _ => return None,
    })
}

impl Ifd {
    /// `ImageFileDirectory_v2(ifh)`.
    pub fn new(ifh: &[u8]) -> Result<Ifd, NotTiff> {
        if !PREFIXES.iter().any(|p| ifh.starts_with(p)) {
            return Err(NotTiff);
        }
        let big = &ifh[..2] == b"MM";
        // BigTIFF needs `ifh[8:16]`, a classic header exactly `ifh[4:8]` (struct.error otherwise)
        if ifh[2] == 43 || ifh.len() != 8 {
            return Err(NotTiff);
        }
        let mut ifd = Ifd { big, next: 0, tags: Vec::new() };
        ifd.next = ifd.u32(&ifh[4..8]) as u64;
        Ok(ifd)
    }

    fn u16(&self, b: &[u8]) -> u16 {
        if self.big {
            u16::from_be_bytes([b[0], b[1]])
        } else {
            u16::from_le_bytes([b[0], b[1]])
        }
    }

    fn u32(&self, b: &[u8]) -> u32 {
        if self.big {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        }
    }

    /// `load(fp)` with `fp` positioned at `offset` in `data`.
    pub fn load(&mut self, data: &[u8], offset: u64) {
        self.tags.clear();
        let limit = data.len() as u64;
        let mut pos = offset;
        let read = |pos: &mut u64, n: usize| -> Option<&[u8]> {
            let start = (*pos).min(limit) as usize;
            let end = (start + n).min(data.len());
            *pos = pos.saturating_add(n as u64).max(*pos);
            if end - start != n {
                return None;
            }
            Some(&data[start..end])
        };
        let count = match read(&mut pos, 2) {
            Some(b) => self.u16(b),
            None => return,
        };
        let mut total: u64 = 0;
        for _ in 0..count {
            let e = match read(&mut pos, 12) {
                Some(b) => b.to_vec(),
                None => return,
            };
            let tag = self.u16(&e[0..2]);
            let typ = self.u16(&e[2..4]);
            let cnt = self.u32(&e[4..8]) as u64;
            if self.tags.iter().any(|t| t.0 == tag) {
                continue;
            }
            let us = match unit_size(typ) {
                Some(u) => u as u64,
                None => continue,
            };
            let size = cnt * us;
            let value = if size > 4 {
                let off = self.u32(&e[8..12]) as u64;
                total += size;
                if total > limit {
                    continue;
                }
                // _safe_read raises OSError on a short read, which ends `load`
                if off + size > limit {
                    return;
                }
                data[off as usize..(off + size) as usize].to_vec()
            } else {
                e[8..8 + size as usize].to_vec()
            };
            if value.is_empty() {
                continue;
            }
            self.tags.push((tag, typ, value));
        }
        if let Some(b) = read(&mut pos, 4) {
            self.next = self.u32(b) as u64;
        }
    }

    /// `ifd[tag]` for a tag with spec'd length 1.
    pub fn get(&self, tag: u16) -> Option<Value> {
        let (_, typ, data) = self.tags.iter().find(|t| t.0 == tag)?;
        let typ = *typ;
        let us = unit_size(typ)?;
        let n = data.len() / us;
        let item = |i: usize| -> Value {
            let b = &data[i * us..i * us + us];
            match typ {
                3 => Value::Int(self.u16(b) as i64),
                4 | 13 => Value::Int(self.u32(b) as i64),
                6 => Value::Int(b[0] as i8 as i64),
                8 => Value::Int(self.u16(b) as i16 as i64),
                9 => Value::Int(self.u32(b) as i32 as i64),
                11 => Value::Float(f32::from_bits(self.u32(b)) as f64),
                12 => {
                    let v = if self.big {
                        u64::from_be_bytes(b.try_into().unwrap())
                    } else {
                        u64::from_le_bytes(b.try_into().unwrap())
                    };
                    Value::Float(f64::from_bits(v))
                }
                16 => {
                    let v = if self.big {
                        u64::from_be_bytes(b.try_into().unwrap())
                    } else {
                        u64::from_le_bytes(b.try_into().unwrap())
                    };
                    Value::Int(v as i64)
                }
                5 => Value::Rational(self.u32(&b[0..4]) as i64, self.u32(&b[4..8]) as i64),
                10 => Value::Rational(self.u32(&b[0..4]) as i32 as i64, self.u32(&b[4..8]) as i32 as i64),
                _ => unreachable!(),
            }
        };
        match typ {
            1 | 7 => Some(Value::Bytes(data.clone())),
            2 => {
                let mut d: &[u8] = data;
                if d.ends_with(b"\0") {
                    d = &d[..d.len() - 1];
                }
                Some(Value::Str(d.iter().map(|&c| c as char).collect()))
            }
            _ => {
                if n == 0 {
                    return None;
                }
                Some(item(0))
            }
        }
    }
}
