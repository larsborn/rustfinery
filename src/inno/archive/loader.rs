//! `TSetupLdrOffsetTable`: where the setup loader finds the setup data in the executable.

use super::reader::Reader;
use super::version::InnoVersion;
use crate::error::{Error, Result};

/// `SetupMagicToVersion`.
pub static SETUP_MAGIC_TO_VERSION: &[(&[u8; 12], InnoVersion)] = &[
    (b"rDlPtS\x30\x32\x87\x65\x56\x78", InnoVersion::new(1, 2, 10, 0, 0)),
    (b"rDlPtS\x30\x34\x87\x65\x56\x78", InnoVersion::new(4, 0, 0, 0, 0)),
    (b"rDlPtS\x30\x35\x87\x65\x56\x78", InnoVersion::new(4, 0, 3, 0, 0)),
    (b"rDlPtS\x30\x36\x87\x65\x56\x78", InnoVersion::new(4, 0, 10, 0, 0)),
    (b"rDlPtS\x30\x37\x87\x65\x56\x78", InnoVersion::new(4, 1, 6, 0, 0)),
    (b"rDlPtS\xcd\xe6\xd7\x7b\x0b\x2a", InnoVersion::new(5, 1, 5, 0, 0)),
    (b"nS5W7d\x54\x83\xaa\x1b\x0f\x6a", InnoVersion::new(5, 1, 5, 0, 0)),
];

pub const ISSD: &[u8] = b"Inno Setup Setup Data";
pub const CHUNK_PREFIX: &[u8] = b"zlb\x1a";

#[derive(Clone, Debug)]
pub struct OffsetTable {
    pub id: Vec<u8>,
    /// The version that the magic tells, `iv` in the reference.
    pub iv: Option<InnoVersion>,
    pub revision: u64,
    pub total_size: u64,
    pub exe_offset: u64,
    pub exe_compressed_size: Option<u64>,
    pub exe_uncompressed_size: u64,
    pub exe_checksum: Vec<u8>,
    pub messages: Option<u64>,
    pub info_abs_offset: u64,
    pub data_abs_offset: u64,
    pub computed_checksum: u32,
    pub expected_checksum: u32,
    pub base: u64,
    pub info_offset: i128,
    pub data_offset: i128,
}

impl OffsetTable {
    /// `TSetupLdrOffsetTable(reader)` with the default version of the smallest magic.
    pub fn parse(data: &[u8]) -> Result<OffsetTable> {
        let default = InnoVersion::new(1, 2, 10, 0, 0);
        let mut reader = Reader::new(data);
        let reader = &mut reader;
        let check = data;
        let id = reader.read(12).to_vec();
        let mut iv = SETUP_MAGIC_TO_VERSION.iter().find(|(m, _)| m.as_slice() == id.as_slice()).map(|(_, v)| *v);
        let mut version = iv.unwrap_or(default);
        let revision = if version.ge(5, 1, 5) { reader.u32()? } else { 0 };
        let wide = revision >= 2;
        if wide {
            version = InnoVersion::new(6, 5, 0, 0, 0);
            iv = Some(version);
        }
        let integer = |reader: &mut Reader| -> Result<u64> { if wide { reader.u64() } else { reader.u32() } };
        let total_size = integer(reader)?;
        let exe_offset = integer(reader)?;
        let exe_compressed_size = if version.ge(4, 1, 6) { None } else { Some(reader.u32()?) };
        let exe_uncompressed_size = reader.u32()?;
        let exe_checksum = reader.read(4).to_vec();
        let messages = if version.lt(4, 0, 0) { Some(reader.u32()?) } else { None };
        let info_abs_offset = integer(reader)?;
        let data_abs_offset = integer(reader)?;
        reader.read(if wide { 4 } else { 0 });
        let computed_checksum = crc32fast::hash(&check[..reader.tell()]);
        let expected_checksum = if version.ge(4, 0, 10) { reader.u32()? as u32 } else { computed_checksum };
        let base = exe_offset.min(info_abs_offset).min(data_abs_offset);
        Ok(OffsetTable {
            id,
            iv,
            revision,
            total_size,
            exe_offset,
            exe_compressed_size,
            exe_uncompressed_size,
            exe_checksum,
            messages,
            info_abs_offset,
            data_abs_offset,
            computed_checksum,
            expected_checksum,
            base,
            info_offset: info_abs_offset as i128 - base as i128,
            data_offset: data_abs_offset as i128 - base as i128,
        })
    }

    /// `Checked`.
    pub fn checked(self) -> Result<OffsetTable> {
        if self.computed_checksum != self.expected_checksum {
            return Err(Error::Value(format!(
                "Invalid checksum; computed {:08X}, header value is {:08X}.",
                self.computed_checksum, self.expected_checksum
            )));
        }
        if self.exe_uncompressed_size < 0x100 {
            return Err(Error::Value("The EXE uncompressed size value is too low.".into()));
        }
        if self.info_offset < self.data_offset {
            return Err(Error::Value("TData offset is beyond TSetup offset.".into()));
        }
        Ok(self)
    }

    /// `Try`: a reading error is not a `ValueError` and passes through.
    fn try_at(view: &[u8]) -> Result<Option<OffsetTable>> {
        Ok(OffsetTable::parse(view)?.checked().ok())
    }

    fn points_to_data(&self, view: &[u8]) -> bool {
        let ip = self.base as i128 + self.info_offset;
        if ip < 0 {
            return false;
        }
        let ip = ip as usize;
        ip <= view.len() && view[ip..].starts_with(ISSD)
    }

    /// `FindInBinary`.
    pub fn find_in_binary(view: &[u8]) -> Result<Option<OffsetTable>> {
        if view.len() < 0x1000 {
            return Ok(None);
        }
        for (magic, _) in SETUP_MAGIC_TO_VERSION {
            for start in find_all(view, magic.as_slice()) {
                if let Some(table) = Self::try_at(&view[start..])? {
                    if table.points_to_data(view) {
                        return Ok(Some(table));
                    }
                }
            }
        }
        // `re.finditer(B'%s.{20}' % issd, view)`: the dot does not match a line feed.
        let mut at = 0usize;
        while let Some(found) = crate::structures::find(view, ISSD, at) {
            let window = &view[found..];
            let end = found + ISSD.len() + 20;
            if end > view.len() || window[ISSD.len()..ISSD.len() + 20].contains(&b'\n') {
                at = found + 1;
                continue;
            }
            at = end;
            // The reference does not catch this error.
            let iv = InnoVersion::parse(&view[found..end])?;
            let delta: i64 = if iv.ge(6, 5, 0) {
                0x38
            } else if iv.ge(5, 1, 5) {
                0x28
            } else if iv.ge(4, 1, 6) {
                0x24
            } else if iv.ge(4, 0, 0) {
                0x28
            } else {
                0x2C
            };
            for dp in find_all(view, CHUNK_PREFIX) {
                let needle = (dp as u32).to_le_bytes();
                for m in find_all(view, &needle) {
                    let offset = m as i64 - delta;
                    // A negative start slices from the end in Python.
                    let start = if offset < 0 { (view.len() as i64 + offset).max(0) as usize } else { offset as usize };
                    if start > view.len() {
                        continue;
                    }
                    if let Some(table) = Self::try_at(&view[start..])? {
                        if table.points_to_data(view) {
                            return Ok(Some(table));
                        }
                    }
                }
            }
        }
        Ok(None)
    }
}

/// The starts of all non-overlapping occurrences, like `re.finditer(re.escape(needle))`.
pub fn find_all(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut at = 0usize;
    if needle.is_empty() {
        return out;
    }
    while let Some(k) = crate::structures::find(haystack, needle, at) {
        out.push(k);
        at = k + needle.len();
    }
    out
}
