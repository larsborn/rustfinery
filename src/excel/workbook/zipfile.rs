//! What the Excel readers need of Python's `zipfile` module: `ZipFile(data)`, the member list,
//! and reading a member with `ZipFile.open(info).read()`.
//!
//! A copy of `src/ole/vba/zipfile.rs` (itself a copy of the private `src/units/misc/unq_zip.rs`)
//! with these changes: no passwords; the exceptions are told apart as far as `_PACKAGE_DEFECTS`
//! of `refinery.lib.excel.workbook` needs it (`BadZipFile`, `zlib.error`, `EOFError`,
//! `RuntimeError`); a read returns the data it produced before it failed. Members compressed
//! with bzip2 or LZMA, which Python reads, are not supported (`Exc::Other`).

use miniz_oxide::inflate::core::inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
use miniz_oxide::inflate::core::{decompress, DecompressorOxide};
use miniz_oxide::inflate::TINFLStatus;

/// The exception classes of Python that the readers distinguish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Exc {
    /// `zipfile.BadZipFile`
    BadZip(String),
    /// `RuntimeError`
    Runtime(String),
    /// `zlib.error`
    Zlib(String),
    /// `EOFError`
    Eof(String),
    /// Anything else (`NotImplementedError`, `ValueError`, `UnicodeDecodeError`).
    Other(String),
}

impl Exc {
    /// Whether the exception is one of `_PACKAGE_DEFECTS`.
    pub fn is_package_defect(&self) -> bool {
        !matches!(self, Exc::Other(_))
    }

    pub fn message(&self) -> &str {
        match self {
            Exc::BadZip(m) | Exc::Runtime(m) | Exc::Zlib(m) | Exc::Eof(m) | Exc::Other(m) => m,
        }
    }
}

type Res<T> = std::result::Result<T, Exc>;

fn bad<T>(message: &str) -> Res<T> {
    Err(Exc::BadZip(message.to_string()))
}

#[derive(Clone, Debug)]
pub struct Info {
    /// The name after `ZipInfo` cleaned it.
    pub filename: String,
    orig_filename: String,
    flag_bits: u16,
    compress_type: u16,
    crc: u32,
    compress_size: u64,
    file_size: u64,
    header_offset: i128,
    end_offset: i128,
}

impl Info {
    pub fn is_dir(&self) -> bool {
        self.filename.ends_with('/')
    }
}


fn u16le(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([data[offset], data[offset + 1]])
}

fn u32le(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([data[offset], data[offset + 1], data[offset + 2], data[offset + 3]])
}

fn u64le(data: &[u8], offset: usize) -> u64 {
    u64::from(u32le(data, offset)) | u64::from(u32le(data, offset + 4)) << 32
}

/// Reads like a file object does: at most `size` bytes from the given position.
fn read(data: &[u8], position: i128, size: u64) -> &[u8] {
    if position < 0 || position >= data.len() as i128 {
        return &[];
    }
    let start = position as usize;
    let end = start.saturating_add(usize::try_from(size).unwrap_or(usize::MAX)).min(data.len());
    &data[start..end]
}

fn decode_name(raw: &[u8], utf8: bool) -> Res<String> {
    if utf8 {
        return match std::str::from_utf8(raw) {
            Ok(s) => Ok(s.to_string()),
            Err(_) => Err(Exc::Other("'utf-8' codec can't decode the file name".into())),
        };
    }
    Ok(raw
        .iter()
        .map(|&b| match b {
            0..=0x7F => b as char,
            _ => char::from_u32(u32::from(CP437_HIGH[usize::from(b) - 0x80])).unwrap_or('\u{FFFD}'),
        })
        .collect())
}

/// `ZipInfo.__init__` on Windows: the name ends at a null character and uses forward slashes.
fn sanitize(name: &str) -> String {
    let name = match name.find('\0') {
        Some(k) => &name[..k],
        None => name,
    };
    name.replace('\\', "/")
}

struct EndRecord {
    zip64: bool,
    size: u64,
    offset: u64,
    location: u64,
}

fn end_record_64(data: &[u8], offset: i128, mut record: EndRecord) -> Res<EndRecord> {
    let size = data.len() as i128;
    let locator = read(data, (size + offset - 20).max(0), 20);
    if locator.len() != 20 || &locator[..4] != b"PK\x06\x07" {
        return Ok(record);
    }
    if u32le(locator, 4) != 0 || u32le(locator, 16) > 1 {
        return bad("zipfiles that span multiple disks are not supported");
    }
    let end = read(data, (size + offset - 20 - 56).max(0), 56);
    if end.len() != 56 || &end[..4] != b"PK\x06\x06" {
        return Ok(record);
    }
    record.zip64 = true;
    record.size = u64le(end, 40);
    record.offset = u64le(end, 48);
    Ok(record)
}

fn end_record(data: &[u8]) -> Res<Option<EndRecord>> {
    let size = data.len();
    let tail = &data[size.saturating_sub(22)..];
    if tail.len() == 22 && &tail[..4] == b"PK\x05\x06" && tail[20..] == [0, 0] {
        let record =
            EndRecord { zip64: false, size: u32le(tail, 12).into(), offset: u32le(tail, 16).into(), location: (size - 22) as u64 };
        return end_record_64(data, -22, record).map(Some);
    }
    let start = size.saturating_sub((1 << 16) + 22);
    let window = &data[start..(start + (1 << 16) - 1 + 22).min(size)];
    let Some(found) = window.windows(4).rposition(|w| w == b"PK\x05\x06") else { return Ok(None) };
    let record = &window[found..];
    if record.len() < 22 {
        return Ok(None);
    }
    let location = start + found;
    let record =
        EndRecord { zip64: false, size: u32le(record, 12).into(), offset: u32le(record, 16).into(), location: location as u64 };
    end_record_64(data, location as i128 - size as i128, record).map(Some)
}

impl Info {
    /// A port of `ZipInfo._decodeExtra`.
    fn decode_extra(&mut self, extra: &[u8], filename_crc: u32) -> Res<()> {
        let mut extra = extra;
        while extra.len() >= 4 {
            let tp = u16le(extra, 0);
            let ln = usize::from(u16le(extra, 2));
            if ln + 4 > extra.len() {
                return bad(&format!("Corrupt extra field {:04x} (size={})", tp, ln));
            }
            let mut data = &extra[4..ln + 4];
            if tp == 0x0001 {
                let mut next = |field: &str| -> Res<u64> {
                    if data.len() < 8 {
                        return bad(&format!("Corrupt zip64 extra field. {} not found.", field));
                    }
                    let value = u64le(data, 0);
                    data = &data[8..];
                    Ok(value)
                };
                if self.file_size == 0xFFFF_FFFF {
                    self.file_size = next("File size")?;
                }
                if self.compress_size == 0xFFFF_FFFF {
                    self.compress_size = next("Compress size")?;
                }
                if self.header_offset == 0xFFFF_FFFF {
                    self.header_offset = next("Header offset")?.into();
                }
            } else if tp == 0x7075 {
                if data.len() < 5 {
                    return bad("Corrupt unicode path extra field (0x7075)");
                }
                if data[0] == 1 && u32le(data, 1) == filename_crc {
                    match std::str::from_utf8(&data[5..]) {
                        Ok("") => {}
                        Ok(name) => self.filename = sanitize(name),
                        Err(_) => return bad("Corrupt unicode path extra field (0x7075): invalid utf-8 bytes"),
                    }
                }
            }
            extra = &extra[ln + 4..];
        }
        Ok(())
    }
}

/// Inflates a raw deflate stream as far as the input goes.
struct Inflated {
    output: Vec<u8>,
    /// The stream ended properly.
    done: bool,
    /// The stream is invalid; an incomplete stream is not.
    failed: bool,
}

fn inflate(input: &[u8]) -> Inflated {
    let mut output = vec![0u8; input.len().saturating_mul(2).max(1024)];
    let mut decompressor = Box::<DecompressorOxide>::default();
    let mut consumed = 0;
    let mut written = 0;
    loop {
        let (status, n_in, n_out) =
            decompress(&mut decompressor, &input[consumed..], &mut output, written, TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF);
        consumed = (consumed + n_in).min(input.len());
        written += n_out;
        match status {
            TINFLStatus::HasMoreOutput => {
                let size = output.len().saturating_mul(2);
                output.resize(size, 0);
            }
            status => {
                output.truncate(written);
                let done = status == TINFLStatus::Done;
                let failed = !done && !matches!(status, TINFLStatus::NeedsMoreInput | TINFLStatus::FailedCannotMakeProgress);
                return Inflated { output, done, failed };
            }
        }
    }
}

/// A port of `ZipFile._RealGetContents`: the members of the archive.
pub fn infolist(data: &[u8]) -> Res<Vec<Info>> {
        let Some(end) = end_record(data)? else { return bad("File is not a zip file") };
        let mut concat = i128::from(end.location) - i128::from(end.size) - i128::from(end.offset);
        if end.zip64 {
            concat -= 56 + 20;
        }
        let start_dir = i128::from(end.offset) + concat;
        if start_dir < 0 {
            return bad("Bad offset for central directory");
        }
        let directory = read(data, start_dir, end.size);
        let mut infos = Vec::new();
        let mut total: u64 = 0;
        let mut position = 0usize;
        while total < end.size {
            let Some(entry) = directory.get(position..position + 46) else { return bad("Truncated central directory") };
            if &entry[..4] != b"PK\x01\x02" {
                return bad("Bad magic number for central directory");
            }
            position += 46;
            let mut take = |length: usize| -> &[u8] {
                let part = &directory[position.min(directory.len())..(position + length).min(directory.len())];
                position += length;
                part
            };
            let lengths = [usize::from(u16le(entry, 28)), usize::from(u16le(entry, 30)), usize::from(u16le(entry, 32))];
            let raw_name = take(lengths[0]);
            let extra = take(lengths[1]);
            let _comment = take(lengths[2]);
            let flag_bits = u16le(entry, 8);
            let name = decode_name(raw_name, flag_bits & 0x800 != 0)?;
            if entry[6] > 63 {
                return Err(Exc::Other(format!("zip file version {:.1}", f64::from(entry[6]) / 10.0)));
            }
            let mut info = Info {
                filename: sanitize(&name),
                orig_filename: name,
                flag_bits,
                compress_type: u16le(entry, 10),
                crc: u32le(entry, 16),
                compress_size: u32le(entry, 20).into(),
                file_size: u32le(entry, 24).into(),
                header_offset: u32le(entry, 42).into(),
                end_offset: 0,
            };
            info.decode_extra(extra, crc32fast::hash(raw_name))?;
            info.header_offset += concat;
            infos.push(info);
            total += 46 + lengths.iter().sum::<usize>() as u64;
        }
        // No member may reach into the next one or into the central directory.
        let mut order: Vec<usize> = (0..infos.len()).collect();
        order.sort_by_key(|&k| infos[k].header_offset);
        let mut end_offset = start_dir;
        for &k in order.iter().rev() {
            infos[k].end_offset = end_offset;
            end_offset = infos[k].header_offset;
        }
        Ok(infos)
}

    /// The checks of `ZipFile.open(info)`; returns the position of the member data.
pub fn open(data: &[u8], info: &Info) -> Res<i128> {
        if info.header_offset < 0 {
            return Err(Exc::Other("negative seek value".into()));
        }
        let header = read(data, info.header_offset, 30);
        if header.len() != 30 {
            return bad("Truncated file header");
        }
        if &header[..4] != b"PK\x03\x04" {
            return bad("Bad magic number for file header");
        }
        let name_length = u64::from(u16le(header, 26));
        let raw_name = read(data, info.header_offset + 30, name_length);
        let position = info.header_offset + 30 + raw_name.len() as i128 + i128::from(u16le(header, 28));
        if info.flag_bits & 0x20 != 0 {
            return Err(Exc::Runtime("compressed patched data (flag bit 5)".into()));
        }
        if info.flag_bits & 0x40 != 0 {
            return Err(Exc::Runtime("strong encryption (flag bit 6)".into()));
        }
        let name = decode_name(raw_name, u16le(header, 6) & 0x800 != 0)?;
        if name != info.orig_filename {
            return bad(&format!("File name in directory {:?} and header {:?} differ.", info.orig_filename, name));
        }
        if position + i128::from(info.compress_size) > info.end_offset {
            return bad(&format!("Overlapped entries: {:?} (possible zip bomb)", info.orig_filename));
        }
        if info.flag_bits & 1 != 0 {
            return Err(Exc::Runtime(format!("File {:?} is encrypted, password required for extraction", info.filename)));
        }
        if !matches!(info.compress_type, 0 | 8) {
            // NotImplementedError is a RuntimeError
        return Err(Exc::Runtime("That compression method is not supported".into()));
        }
        Ok(position)
    }

    /// `ZipExtFile.read()` of a member that `open` accepted at the given position: the data and,
    /// when reading fails, the data that was produced before together with the exception.
pub fn read_open(data: &[u8], info: &Info, position: i128) -> (Vec<u8>, Option<Exc>) {
        let mut position = position;
        let mut compress_left = i128::from(info.compress_size);
        let mut left = i128::from(info.file_size);
        let mut result = Vec::new();
        let mut eof = false;
        while !eof {
            let mut chunk = Vec::new();
            if compress_left > 0 {
                let raw = read(data, position, compress_left as u64);
                position += raw.len() as i128;
                compress_left -= raw.len() as i128;
                if raw.is_empty() {
                    return (result, Some(Exc::Eof(String::new())));
                }
                chunk = raw.to_vec();
            }
            if info.compress_type == 0 {
                eof = compress_left <= 0;
            } else {
                let inflated = inflate(&chunk);
                if inflated.failed {
                    result.extend_from_slice(&inflated.output);
                    return (result, Some(Exc::Zlib("Error -3 while decompressing data".into())));
                }
                eof = inflated.done || compress_left <= 0;
                chunk = inflated.output;
            }
            if (chunk.len() as i128) > left {
                chunk.truncate(left.max(0) as usize);
            }
            left -= chunk.len() as i128;
            if left <= 0 {
                eof = true;
            }
            result.extend_from_slice(&chunk);
            if eof && crc32fast::hash(&result) != info.crc {
                return (result, Some(Exc::BadZip(format!("Bad CRC-32 for file {:?}", info.filename))));
            }
        }
        (result, None)
}

pub static CP437_HIGH: [u16; 128] = [
    0x00C7, 0x00FC, 0x00E9, 0x00E2, 0x00E4, 0x00E0, 0x00E5, 0x00E7,
    0x00EA, 0x00EB, 0x00E8, 0x00EF, 0x00EE, 0x00EC, 0x00C4, 0x00C5,
    0x00C9, 0x00E6, 0x00C6, 0x00F4, 0x00F6, 0x00F2, 0x00FB, 0x00F9,
    0x00FF, 0x00D6, 0x00DC, 0x00A2, 0x00A3, 0x00A5, 0x20A7, 0x0192,
    0x00E1, 0x00ED, 0x00F3, 0x00FA, 0x00F1, 0x00D1, 0x00AA, 0x00BA,
    0x00BF, 0x2310, 0x00AC, 0x00BD, 0x00BC, 0x00A1, 0x00AB, 0x00BB,
    0x2591, 0x2592, 0x2593, 0x2502, 0x2524, 0x2561, 0x2562, 0x2556,
    0x2555, 0x2563, 0x2551, 0x2557, 0x255D, 0x255C, 0x255B, 0x2510,
    0x2514, 0x2534, 0x252C, 0x251C, 0x2500, 0x253C, 0x255E, 0x255F,
    0x255A, 0x2554, 0x2569, 0x2566, 0x2560, 0x2550, 0x256C, 0x2567,
    0x2568, 0x2564, 0x2565, 0x2559, 0x2558, 0x2552, 0x2553, 0x256B,
    0x256A, 0x2518, 0x250C, 0x2588, 0x2584, 0x258C, 0x2590, 0x2580,
    0x03B1, 0x00DF, 0x0393, 0x03C0, 0x03A3, 0x03C3, 0x00B5, 0x03C4,
    0x03A6, 0x0398, 0x03A9, 0x03B4, 0x221E, 0x03C6, 0x03B5, 0x2229,
    0x2261, 0x00B1, 0x2265, 0x2264, 0x2320, 0x2321, 0x00F7, 0x2248,
    0x00B0, 0x2219, 0x00B7, 0x221A, 0x207F, 0x00B2, 0x25A0, 0x00A0,
];
