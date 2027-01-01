//! What the quarantine decoders need of Python's `zipfile` module: the central directory, and
//! reading stored and deflated members with or without the traditional PKWARE encryption. The
//! decoders tell the exceptions of `zipfile` apart, so the errors are classified like there.

use miniz_oxide::inflate::core::inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
use miniz_oxide::inflate::core::{decompress, DecompressorOxide};
use miniz_oxide::inflate::TINFLStatus;

use super::tables::CP437_HIGH;

/// The exception classes of Python that a handler distinguishes.
#[derive(Debug, Clone)]
pub enum Exc {
    /// `zipfile.BadZipFile`
    BadZip(String),
    /// `RuntimeError`
    Runtime(String),
    /// Anything else.
    Other(String),
}

type Res<T> = std::result::Result<T, Exc>;

fn bad<T>(message: &str) -> Res<T> {
    Err(Exc::BadZip(message.to_string()))
}

pub struct Info {
    /// The name after `ZipInfo` cleaned it.
    pub filename: String,
    orig_filename: String,
    flag_bits: u16,
    compress_type: u16,
    raw_time: u16,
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

pub struct ZipFile<'a> {
    data: &'a [u8],
    pub infos: Vec<Info>,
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
pub struct Inflated {
    pub output: Vec<u8>,
    /// The stream ended properly.
    pub done: bool,
    /// The stream is invalid; an incomplete stream is not.
    pub failed: bool,
    /// The number of input bytes that belong to the stream.
    pub consumed: usize,
}

pub fn inflate(input: &[u8]) -> Inflated {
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
                return Inflated { output, done, failed, consumed };
            }
        }
    }
}

struct Keys(u32, u32, u32);

fn crc_step(crc: u32, byte: u8) -> u32 {
    let mut value = (crc ^ u32::from(byte)) & 0xFF;
    for _ in 0..8 {
        value = if value & 1 != 0 { (value >> 1) ^ 0xEDB8_8320 } else { value >> 1 };
    }
    (crc >> 8) ^ value
}

impl Keys {
    fn new(password: &[u8]) -> Keys {
        let mut keys = Keys(0x1234_5678, 0x2345_6789, 0x3456_7890);
        for &byte in password {
            keys.update(byte);
        }
        keys
    }

    fn update(&mut self, byte: u8) {
        self.0 = crc_step(self.0, byte);
        self.1 = self.1.wrapping_add(self.0 & 0xFF).wrapping_mul(134_775_813).wrapping_add(1);
        self.2 = crc_step(self.2, (self.1 >> 24) as u8);
    }

    fn decrypt(&mut self, data: &[u8]) -> Vec<u8> {
        data.iter()
            .map(|&byte| {
                let k = self.2 | 2;
                let plain = byte ^ ((k.wrapping_mul(k ^ 1) >> 8) & 0xFF) as u8;
                self.update(plain);
                plain
            })
            .collect()
    }
}

impl<'a> ZipFile<'a> {
    /// A port of `ZipFile._RealGetContents`.
    pub fn new(data: &'a [u8]) -> Res<ZipFile<'a>> {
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
                raw_time: u16le(entry, 12),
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
        Ok(ZipFile { data, infos })
    }

    /// `ZipFile.read` with the name of the given member: when several members have the same name,
    /// this reads the last one of them.
    pub fn read_named(&self, index: usize, password: Option<&[u8]>) -> Res<Vec<u8>> {
        let name = &self.infos[index].filename;
        let index = self.infos.iter().rposition(|info| &info.filename == name).unwrap_or(index);
        self.read_member(&self.infos[index], password)
    }

    fn read_member(&self, info: &Info, password: Option<&[u8]>) -> Res<Vec<u8>> {
        if info.header_offset < 0 {
            return Err(Exc::Other("negative seek value".into()));
        }
        let header = read(self.data, info.header_offset, 30);
        if header.len() != 30 {
            return bad("Truncated file header");
        }
        if &header[..4] != b"PK\x03\x04" {
            return bad("Bad magic number for file header");
        }
        let name_length = u64::from(u16le(header, 26));
        let raw_name = read(self.data, info.header_offset + 30, name_length);
        let mut position = info.header_offset + 30 + raw_name.len() as i128 + i128::from(u16le(header, 28));
        if info.flag_bits & 0x20 != 0 {
            return Err(Exc::Other("compressed patched data (flag bit 5)".into()));
        }
        if info.flag_bits & 0x40 != 0 {
            return Err(Exc::Other("strong encryption (flag bit 6)".into()));
        }
        let name = decode_name(raw_name, u16le(header, 6) & 0x800 != 0)?;
        if name != info.orig_filename {
            return bad(&format!("File name in directory {:?} and header {:?} differ.", info.orig_filename, name));
        }
        if position + i128::from(info.compress_size) > info.end_offset {
            return bad(&format!("Overlapped entries: {:?} (possible zip bomb)", info.orig_filename));
        }
        let password = if info.flag_bits & 1 != 0 {
            match password {
                Some(password) if !password.is_empty() => Some(password),
                _ => {
                    return Err(Exc::Runtime(format!(
                        "File {:?} is encrypted, password required for extraction",
                        info.filename
                    )))
                }
            }
        } else {
            None
        };
        if !matches!(info.compress_type, 0 | 8) {
            // Not ported: bzip2 and LZMA members, which zipfile of Python supports; see temp/bugs/leftovers.md.
            return Err(Exc::Other("That compression method is not supported".into()));
        }
        let mut compress_left = i128::from(info.compress_size);
        let mut keys = None;
        if let Some(password) = password {
            let check = if info.flag_bits & 0x08 != 0 { (info.raw_time >> 8) as u8 } else { (info.crc >> 24) as u8 };
            let mut state = Keys::new(password);
            let header = read(self.data, position, 12);
            position += header.len() as i128;
            compress_left -= 12;
            let header = state.decrypt(header);
            match header.get(11) {
                None => return Err(Exc::Other("index out of range".into())),
                Some(&byte) if byte != check => {
                    return Err(Exc::Runtime(format!("Bad password for file {:?}", info.orig_filename)))
                }
                Some(_) => {}
            }
            keys = Some(state);
        }
        // What follows is `ZipExtFile.read`, which reads everything that is left at once.
        let mut left = i128::from(info.file_size);
        let mut result = Vec::new();
        let mut eof = false;
        while !eof {
            let mut data = Vec::new();
            if compress_left > 0 {
                let raw = read(self.data, position, compress_left as u64);
                position += raw.len() as i128;
                compress_left -= raw.len() as i128;
                if raw.is_empty() {
                    return Err(Exc::Other("EOFError".into()));
                }
                data = match keys.as_mut() {
                    Some(keys) => keys.decrypt(raw),
                    None => raw.to_vec(),
                };
            }
            if info.compress_type == 0 {
                eof = compress_left <= 0;
            } else {
                let inflated = inflate(&data);
                if inflated.failed {
                    return Err(Exc::Other("Error -3 while decompressing data".into()));
                }
                eof = inflated.done || compress_left <= 0;
                data = inflated.output;
            }
            if (data.len() as i128) > left {
                data.truncate(left as usize);
            }
            left -= data.len() as i128;
            if left <= 0 {
                eof = true;
            }
            result.extend_from_slice(&data);
            if eof && crc32fast::hash(&result) != info.crc {
                return bad(&format!("Bad CRC-32 for file {:?}", info.filename));
            }
        }
        Ok(result)
    }
}
