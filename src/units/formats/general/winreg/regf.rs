//! Reading Windows registry hive files (regf): a port of the parts of the third-party package
//! `python-registry` (`Registry.Registry` and `Registry.RegistryParse`) that `winreg` uses.
//!
//! The port keeps the access pattern of the package, because it decides which malformed inputs
//! fail: every offset is read with the semantics of `struct.unpack_from` (which fails when the
//! buffer is too short and counts negative offsets from the end) and every byte range with the
//! semantics of a Python slice (which never fails). Offsets are kept as `i64`, so that they can
//! be negative as in Python.

/// A failure of the package: `struct.error`, its `ParseException`, a `UnicodeDecodeError` of a
/// name, the `AttributeError` of an unexpected subkey list, or a `RecursionError`. The unit does
/// not distinguish them.
#[derive(Clone, Debug)]
pub struct HiveError(pub String);

pub type HiveResult<T> = std::result::Result<T, HiveError>;

fn fail<T>(message: impl Into<String>) -> HiveResult<T> {
    Err(HiveError(message.into()))
}

const RECORD_HBIN: u32 = 0x6E69_6268;
const RECORD_REGF: u32 = 0x6667_6572;

/// How many generators the recursive walk of the reference may nest, counting one for every
/// key on the path and one for every list of subkey lists (`ri`) above a list of keys, before
/// Python's recursion limit is hit; measured with `conformance/tools/ask.py`.
pub const MAX_NESTING: usize = 984;

/// The same limit for a list of keys: reading the keys of a list nests one frame deeper than
/// reading the values of a key, so a list may nest one level less.
const MAX_LIST_NESTING: usize = MAX_NESTING - 1;

/// The cp1252 characters for the bytes 0x80 to 0x9F; zero marks a byte that Python's codec does
/// not define.
const CP1252_HIGH: [u16; 32] = [
    0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039,
    0x0152, 0, 0x017D, 0, 0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC,
    0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178,
];

/// `bytes.decode("windows-1252")`.
pub fn decode_cp1252(data: &[u8]) -> HiveResult<String> {
    let mut text = String::with_capacity(data.len());
    for (k, b) in data.iter().enumerate() {
        match b {
            0x80..=0x9F => match CP1252_HIGH[(*b - 0x80) as usize] {
                0 => {
                    return fail(format!(
                        "'charmap' codec can't decode byte 0x{:02x} in position {}: character maps to <undefined>",
                        b, k
                    ))
                }
                c => text.push(char::from_u32(c as u32).unwrap_or('\u{FFFD}')),
            },
            _ => text.push(*b as char),
        }
    }
    Ok(text)
}

/// `bytes.decode("utf-16le")` in strict mode.
pub fn decode_utf16le(data: &[u8]) -> Option<String> {
    if !data.len().is_multiple_of(2) {
        return None;
    }
    let units = data
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]));
    char::decode_utf16(units)
        .collect::<Result<String, _>>()
        .ok()
}

/// A hive in memory with the offset of its first hbin as python-registry computes it.
#[derive(Clone)]
pub struct Hive<'a> {
    buf: &'a [u8],
    /// The result of `HBINBlock.first_hbin().offset()` for the first hbin: every relative offset
    /// in a cell is added to it. Computing it can fail, but only when it is used.
    base: HiveResult<i64>,
}

impl<'a> Hive<'a> {
    /// Python's `struct.unpack_from` offset check for `size` bytes at `offset`.
    fn at(&self, offset: i64, size: usize) -> HiveResult<usize> {
        let n = self.buf.len() as i64;
        let mut start = offset;
        if start < 0 {
            if start + n < 0 {
                return fail(format!(
                    "offset {} out of range for {}-byte buffer",
                    offset, n
                ));
            }
            start += n;
        }
        if start + size as i64 > n {
            return fail(format!(
                "not enough data to unpack {} bytes at offset {}",
                size, offset
            ));
        }
        Ok(start as usize)
    }

    fn u16(&self, offset: i64) -> HiveResult<u16> {
        let k = self.at(offset, 2)?;
        Ok(u16::from_le_bytes([self.buf[k], self.buf[k + 1]]))
    }

    fn u32(&self, offset: i64) -> HiveResult<u32> {
        let k = self.at(offset, 4)?;
        Ok(u32::from_le_bytes(self.buf[k..k + 4].try_into().unwrap()))
    }

    fn i32(&self, offset: i64) -> HiveResult<i32> {
        Ok(self.u32(offset)? as i32)
    }

    /// `struct.unpack_from("<%ds")`.
    fn string(&self, offset: i64, length: usize) -> HiveResult<&'a [u8]> {
        let k = self.at(offset, length)?;
        Ok(&self.buf[k..k + length])
    }

    /// The Python slice `buf[start:end]`.
    fn slice(&self, start: i64, end: i64) -> &'a [u8] {
        let n = self.buf.len() as i64;
        let clamp = |x: i64| -> i64 {
            if x < 0 {
                (x + n).max(0)
            } else {
                x.min(n)
            }
        };
        let (start, end) = (clamp(start), clamp(end));
        if start >= end {
            return &[];
        }
        &self.buf[start as usize..end as usize]
    }

    /// The `HBINBlock` constructor.
    fn hbin(&self, offset: i64) -> HiveResult<()> {
        if self.u32(offset)? != RECORD_HBIN {
            return fail("Registry Parse Exception (Invalid HBIN ID)");
        }
        self.u32(offset + 8)?;
        Ok(())
    }

    /// `Registry(stream)`: checks the base block.
    pub fn new(buf: &'a [u8]) -> HiveResult<Hive<'a>> {
        let mut hive = Hive { buf, base: Ok(0) };
        if hive.u32(0)? != RECORD_REGF {
            return fail("Registry Parse Exception (Invalid REGF ID)");
        }
        hive.base = (|| {
            let first = 0x1000 - hive.u32(0x1004)? as i64;
            hive.hbin(first)?;
            Ok(first)
        })();
        Ok(hive)
    }

    fn base(&self) -> HiveResult<i64> {
        self.base.clone()
    }

    /// `abs_offset_from_hbin_offset`.
    fn absolute(&self, relative: u32) -> HiveResult<i64> {
        Ok(self.base()? + relative as i64)
    }

    /// The `HBINCell` constructor: returns the raw size field.
    fn cell(&self, offset: i64) -> HiveResult<i64> {
        Ok(self.i32(offset)? as i64)
    }

    fn cell_size(raw: i64) -> i64 {
        if raw > 0 {
            raw
        } else {
            -raw
        }
    }

    fn check_id(&self, offset: i64, id: &[u8], what: &str) -> HiveResult<()> {
        if self.string(offset, 2)? != id {
            return fail(format!(
                "Registry Parse Exception (Invalid {} Record ID)",
                what
            ));
        }
        Ok(())
    }

    /// `Registry.root()`: the offset of the record of the root key.
    pub fn root(&self) -> HiveResult<i64> {
        self.hbin(0x1000)?;
        let offset = 0x1000 + self.u32(0x24)? as i64;
        self.cell(offset)?;
        let record = offset + 4;
        self.check_id(record, b"nk", "NK")?;
        Ok(record)
    }

    /// The `NKRecord` constructor for the cell at the given offset.
    fn nk_in_cell(&self, cell: i64) -> HiveResult<i64> {
        self.cell(cell)?;
        self.check_id(cell + 4, b"nk", "NK")?;
        Ok(cell + 4)
    }

    /// `NKRecord.name()`.
    pub fn key_name(&self, nk: i64) -> HiveResult<String> {
        let length = self.u16(nk + 0x48)? as usize;
        let raw = self.string(nk + 0x4C, length)?;
        if self.u16(nk + 0x2)? & 0x20 != 0 {
            return decode_cp1252(raw);
        }
        match decode_utf16le(raw) {
            Some(name) => Ok(name),
            None => fail("'utf-16-le' codec can't decode the key name"),
        }
    }

    /// `RegistryKey.values()`: the offsets of the value records.
    pub fn values(&self, nk: i64) -> HiveResult<Vec<i64>> {
        let mut number = self.u32(nk + 0x24)?;
        if number == 0xFFFF_FFFF {
            number = 0;
        }
        if number == 0 {
            return Ok(Vec::new());
        }
        let list = self.absolute(self.u32(nk + 0x28)?)?;
        self.cell(list)?;
        // The `ValuesList` is an `HBINCell` itself and reads a size field of its own.
        let list = list + 4;
        self.cell(list)?;
        let mut values = Vec::new();
        for k in 0..number as i64 {
            let offset = self.absolute(self.u32(list + 4 * k)?)?;
            self.cell(offset)?;
            self.check_id(offset + 4, b"vk", "VK")?;
            values.push(offset + 4);
        }
        Ok(values)
    }

    /// `RegistryKey.subkeys()`: the offsets of the key records.
    pub fn subkeys(&self, nk: i64, nesting: usize) -> HiveResult<Vec<i64>> {
        let mut number = self.u32(nk + 0x14)?;
        if number == 0xFFFF_FFFF {
            number = 0;
        }
        if number == 0 {
            return Ok(Vec::new());
        }
        let list = self.absolute(self.u32(nk + 0x1C)?)?;
        self.cell(list)?;
        let id = self.string(list + 4, 2)?;
        let mut keys = Vec::new();
        match id {
            b"lf" | b"lh" | b"li" | b"ri" => self.list_keys(list + 4, id, &mut keys, nesting)?,
            _ => {
                let hex: String = id.iter().map(|b| format!("{:02x}", b)).collect();
                return fail(format!(
                    "Registry Parse Exception (Subkey list with type 0x{} encountered, but not yet supported.)",
                    hex
                ));
            }
        }
        Ok(keys)
    }

    /// `keys()` of the subkey list record at the given offset.
    fn list_keys(
        &self,
        record: i64,
        id: &[u8],
        keys: &mut Vec<i64>,
        depth: usize,
    ) -> HiveResult<()> {
        if depth > MAX_LIST_NESTING {
            return fail("maximum recursion depth exceeded");
        }
        let count = self.u16(record + 2)? as i64;
        match id {
            b"lf" | b"lh" => {
                for k in 0..count {
                    let cell = self.absolute(self.u32(record + 4 + 8 * k)?)?;
                    keys.push(self.nk_in_cell(cell)?);
                }
            }
            b"li" => {
                for k in 0..count {
                    let cell = self.absolute(self.u32(record + 4 + 4 * k)?)?;
                    keys.push(self.nk_in_cell(cell)?);
                }
            }
            b"ri" => {
                for k in 0..count {
                    let cell = self.absolute(self.u32(record + 4 + 4 * k)?)?;
                    let size = self.cell(cell)?;
                    // `HBINCell.child()`
                    if size > 0 {
                        return fail(
                            "Registry Parse Exception (Unsupported subkey list encountered.)",
                        );
                    }
                    let child = cell + 4;
                    let child_id = self.string(cell + 4, 2)?;
                    match child_id {
                        b"lf" | b"lh" | b"li" | b"ri" => {
                            self.list_keys(child, child_id, keys, depth + 1)?
                        }
                        b"sk" => {
                            self.u32(child + 4)?;
                            self.u32(child + 8)?;
                            return fail("'SKRecord' object has no attribute 'keys'");
                        }
                        _ => return fail("the record has no attribute 'keys'"),
                    }
                }
            }
            _ => unreachable!(),
        }
        Ok(())
    }

    /// `RegistryValue.name()`.
    pub fn value_name(&self, vk: i64) -> HiveResult<String> {
        let length = self.u16(vk + 0x2)? as usize;
        if length == 0 {
            return Ok("(default)".to_string());
        }
        let length = self.u16(vk + 0x2)? as usize;
        let raw = self.string(vk + 0x14, length)?;
        if self.u16(vk + 0x10)? & 1 == 1 {
            return decode_cp1252(raw);
        }
        match decode_utf16le(raw) {
            Some(name) => Ok(name),
            None => fail("'utf-16-le' codec can't decode the value name"),
        }
    }

    /// `DBRecord.large_data(length)` for the db record at the given offset.
    fn large_data(&self, db: i64, length: i64) -> HiveResult<Vec<u8>> {
        let list_cell = self.absolute(self.u32(db + 4)?)?;
        self.cell(list_cell)?;
        let list = list_cell + 4;
        let mut data = Vec::new();
        let mut remaining = length;
        let mut count = 0i64;
        while remaining > 0 {
            let offset = self.absolute(self.u32(list + 4 * count)?)?;
            let size = remaining.min(0x3FD8);
            let raw = Self::cell_size(self.cell(offset)?);
            let segment = self.slice(offset + 4, offset + 4 + raw);
            data.extend_from_slice(&segment[..segment.len().min(size as usize)]);
            count += 1;
            remaining -= size;
        }
        Ok(data)
    }

    /// The branch of `VKRecord.raw_data` for data that is larger than a segment: a db record or
    /// the raw data of a cell.
    fn large(&self, offset: i64, length: i64) -> HiveResult<Vec<u8>> {
        let raw = self.cell(offset)?;
        if self.string(offset + 4, 2)? == b"db" {
            if raw > 0 {
                return fail("Registry Structure Does Not Exist Exception: HBINCell is free");
            }
            return self.large_data(offset + 4, length);
        }
        let size = Self::cell_size(raw);
        let data = self.slice(offset + 4, offset + 4 + size);
        Ok(data[..data.len().min(length.max(0) as usize)].to_vec())
    }

    /// `RegistryValue.raw_data()`.
    pub fn raw_data(&self, vk: i64) -> HiveResult<Vec<u8>> {
        let data_type = self.u32(vk + 0xC)? & 0xFFF;
        let length = self.u32(vk + 0x4)? as i64;
        let resident = !(5..0x8000_0000).contains(&length);
        let offset = if resident {
            vk + 8
        } else {
            self.absolute(self.u32(vk + 8)?)?
        };
        let big = 0x3FD8 < length && length < 0x8000_0000;
        let data = match data_type {
            0x1 | 0x2 => {
                if length >= 0x8000_0000 {
                    self.slice(offset, offset + 4).to_vec()
                } else if big {
                    self.large(offset, length)?
                } else {
                    self.cell(offset)?;
                    self.slice(offset + 4, offset + 4 + length).to_vec()
                }
            }
            0x0 | 0x3 | 0x101..=0x11F | 0x6 | 0x8 | 0x9 | 0xA => {
                if length >= 0x8000_0000 {
                    let length = length - 0x8000_0000;
                    self.slice(offset, offset + length).to_vec()
                } else if big {
                    self.large(offset, length)?
                } else {
                    self.slice(offset + 4, offset + 4 + length).to_vec()
                }
            }
            0x4 => self.slice(vk + 8, vk + 12).to_vec(),
            0x7 => {
                if length >= 0x8000_0000 {
                    Vec::new()
                } else if big {
                    self.large(offset, length)?
                } else {
                    self.slice(offset + 4, offset + 4 + length).to_vec()
                }
            }
            0xB => {
                self.cell(offset)?;
                self.slice(offset + 4, offset + 12).to_vec()
            }
            0x5 => {
                self.cell(offset)?;
                self.slice(offset + 4, offset + 8).to_vec()
            }
            0x10 => self.slice(offset + 4, offset + 4 + length).to_vec(),
            _ => {
                if resident {
                    self.slice(vk + 8, vk + 12).to_vec()
                } else if big {
                    self.large(offset, length)?
                } else {
                    self.slice(offset + 4, offset + 4 + length).to_vec()
                }
            }
        };
        Ok(data)
    }
}
