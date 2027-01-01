//! Header structures of RAR archives: a port of `refinery.lib.unrar.headers`.

use sha2::{Digest, Sha256};

use super::{crypt, RarError, R};

pub const RAR_HEADER_V15: &[u8] = b"Rar!\x1a\x07\x00";
pub const RAR_HEADER_V50: &[u8] = b"Rar!\x1a\x07\x01\x00";
pub const RAR_HEADER_V14: &[u8] = b"RE~^";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RarFormat {
    Rar14,
    Rar15,
    Rar50,
}

const SIZEOF_MARKHEAD3: usize = 7;
const SIZEOF_MARKHEAD5: usize = 8;
const SIZEOF_MAINHEAD14: usize = 7;
const SIZEOF_FILEHEAD14: usize = 21;
const SIZEOF_SHORTBLOCKHEAD: u128 = 7;

pub const HEAD_MAIN: u32 = 0x01;
pub const HEAD_FILE: u32 = 0x02;
pub const HEAD_SERVICE: u32 = 0x03;
pub const HEAD_CRYPT: u32 = 0x04;
pub const HEAD_ENDARC: u32 = 0x05;
pub const HEAD_UNKNOWN: u32 = 0xFF;

/// `HeaderType(value)`, where unknown values become `HEAD_UNKNOWN`.
fn header_type(value: u128) -> u32 {
    match value {
        0x00..=0x05 | 0x72..=0x7B => value as u32,
        _ => HEAD_UNKNOWN,
    }
}

/// `_HEAD3_TO_5`.
fn head3_to_5(value: u32) -> u32 {
    match value {
        0x73 => HEAD_MAIN,
        0x74 => HEAD_FILE,
        0x7A => HEAD_SERVICE,
        0x7B => HEAD_ENDARC,
        other => other,
    }
}

const MHD_VOLUME: u32 = 0x0001;
const MHD_COMMENT: u32 = 0x0002;
const MHD_LOCK: u32 = 0x0004;
const MHD_SOLID: u32 = 0x0008;
const MHD_NEWNUMBERING: u32 = 0x0010;
const MHD_PROTECT: u32 = 0x0040;
const MHD_PASSWORD: u32 = 0x0080;
const MHD_FIRSTVOLUME: u32 = 0x0100;

const LHD_SPLIT_BEFORE: u32 = 0x0001;
const LHD_SPLIT_AFTER: u32 = 0x0002;
const LHD_PASSWORD: u32 = 0x0004;
const LHD_SOLID: u32 = 0x0010;
const LHD_WINDOWMASK: u32 = 0x00E0;
const LHD_DIRECTORY: u32 = 0x00E0;
const LHD_LARGE: u32 = 0x0100;
const LHD_UNICODE: u32 = 0x0200;
const LHD_SALT: u32 = 0x0400;
const LHD_EXTTIME: u32 = 0x1000;
const LHD_LONG_BLOCK: u32 = 0x8000;

const EARC_NEXT_VOLUME: u32 = 0x0001;
const EARC_DATACRC: u32 = 0x0002;
const EARC_VOLNUMBER: u32 = 0x0008;

const HFL_EXTRA: u128 = 0x0001;
const HFL_DATA: u128 = 0x0002;
const HFL_SPLITBEFORE: u128 = 0x0008;
const HFL_SPLITAFTER: u128 = 0x0010;

const MHFL_VOLUME: u128 = 0x0001;
const MHFL_VOLNUMBER: u128 = 0x0002;
const MHFL_SOLID: u128 = 0x0004;
const MHFL_PROTECT: u128 = 0x0008;
const MHFL_LOCK: u128 = 0x0010;

const FHFL_DIRECTORY: u128 = 0x0001;
const FHFL_UTIME: u128 = 0x0002;
const FHFL_CRC32: u128 = 0x0004;
const FHFL_UNPUNKNOWN: u128 = 0x0008;

const EHFL_NEXTVOLUME: u128 = 0x0001;
const CHFL_CRYPT_PSWCHECK: u128 = 0x0001;

const FCI_ALGO_MASK: u128 = 0x003F;
const FCI_SOLID: u128 = 0x0040;
const FCI_METHOD_SHIFT: u32 = 7;
const FCI_DICT_SHIFT: u32 = 10;
const FCI_DICT_MASK_V0: u128 = 0x3C00;
const FCI_DICT_MASK_V1: u128 = 0x7C00;
const FCI_FRACTION_SHIFT: u32 = 15;
const FCI_FRACTION_MASK: u128 = 0xF8000;
const FCI_RAR5_COMPAT: u128 = 0x100000;

const FHEXTRA_CRYPT: u128 = 0x01;
const FHEXTRA_HASH: u128 = 0x02;
const FHEXTRA_HTIME: u128 = 0x03;
const FHEXTRA_REDIR: u128 = 0x05;
const FHEXTRA_HASH_BLAKE2: u128 = 0x00;
const FHEXTRA_HTIME_UNIXTIME: u128 = 0x01;
const FHEXTRA_HTIME_MTIME: u128 = 0x02;
const FHEXTRA_HTIME_CTIME: u128 = 0x04;
const FHEXTRA_HTIME_ATIME: u128 = 0x08;
const FHEXTRA_CRYPT_PSWCHECK: u128 = 0x01;
const FHEXTRA_CRYPT_HASHMAC: u128 = 0x02;

pub const SIZE_SALT50: usize = 16;
pub const SIZE_SALT30: usize = 8;
pub const SIZE_INITV: usize = 16;
pub const SIZE_PSWCHECK: usize = 8;
const SIZE_PSWCHECK_CSUM: usize = 4;
pub const CRYPT_BLOCK_SIZE: usize = 16;
pub const CRYPT5_KDF_LG2_COUNT_MAX: u32 = 24;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum CryptMethod {
    #[default]
    None,
    Rar13,
    Rar15,
    Rar20,
    Rar30,
    Rar50,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum HashType {
    #[default]
    None,
    Rar14,
    Crc32,
    Blake2,
}

/// A date of an entry: naive, or in UTC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Date {
    /// Microseconds since 0001-01-01 00:00:00.
    pub micros: i128,
    pub utc: bool,
}

const MICROS_PER_DAY: i128 = 86_400_000_000;

/// Days from 0001-01-01 to the given date, which must be valid.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (month as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    // days since 1970-01-01, then shifted to 0001-01-01
    era * 146097 + doe - 719468 + 719162
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days - 719162 + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    (year, month, day)
}

/// The largest value of a Python `datetime`, exclusive.
const MAX_MICROS: i128 = 3_652_059 * MICROS_PER_DAY;

impl Date {
    fn civil(year: i64, month: u32, day: u32, hour: u32, minute: u32, second: u32, utc: bool) -> Option<Date> {
        let valid = (1..=9999).contains(&year)
            && (1..=12).contains(&month)
            && day >= 1
            && day <= crate::extract::date::days_in_month(year, month)
            && hour < 24
            && minute < 60
            && second < 60;
        if !valid {
            return None;
        }
        let days = days_from_civil(year, month, day) as i128;
        let seconds = hour as i128 * 3600 + minute as i128 * 60 + second as i128;
        Some(Date { micros: days * MICROS_PER_DAY + seconds * 1_000_000, utc })
    }

    /// `datetime + timedelta(microseconds=...)`, `None` on overflow.
    fn add_micros(self, micros: i128) -> Option<Date> {
        let total = self.micros + micros;
        if !(0..MAX_MICROS).contains(&total) {
            return None;
        }
        Some(Date { micros: total, utc: self.utc })
    }

    /// `datetime.fromtimestamp(ts, tz=timezone.utc)`.
    pub fn from_unix(timestamp: i64) -> Option<Date> {
        let epoch = Date::civil(1970, 1, 1, 0, 0, 0, true)?;
        epoch.add_micros(timestamp as i128 * 1_000_000)
    }

    /// `refinery.lib.dt.filetime`.
    pub fn from_filetime(value: u64) -> Option<Date> {
        if value == 0 {
            return None;
        }
        let start = Date::civil(1601, 1, 1, 0, 0, 0, true)?;
        start.add_micros((value / 10) as i128)
    }

    /// `datetime.isoformat(' ', 'seconds')`.
    pub fn isoformat(&self) -> String {
        let days = self.micros.div_euclid(MICROS_PER_DAY);
        let rest = self.micros.rem_euclid(MICROS_PER_DAY) / 1_000_000;
        let (year, month, day) = civil_from_days(days as i64);
        let (h, m, s) = (rest / 3600, rest / 60 % 60, rest % 60);
        let mut text = format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", year, month, day, h, m, s);
        if self.utc {
            text.push_str("+00:00");
        }
        text
    }
}

/// `dos_datetime`.
pub fn dos_datetime(dostime: u32) -> Option<Date> {
    let date_part = (dostime >> 16) & 0xFFFF;
    let time_part = dostime & 0xFFFF;
    let year = ((date_part >> 9) & 0x7F) as i64 + 1980;
    let month = (date_part >> 5) & 0x0F;
    let day = date_part & 0x1F;
    let hour = (time_part >> 11) & 0x1F;
    let minute = (time_part >> 5) & 0x3F;
    let second = (time_part & 0x1F) * 2;
    Date::civil(year, if month == 0 { 1 } else { month }, if day == 0 { 1 } else { day }, hour, minute, second.min(59), false)
}

/// Python's `chr` for a value below 0x10000; a lone surrogate, which a Rust string cannot
/// hold, becomes the replacement character.
fn chr(value: u32) -> char {
    char::from_u32(value).unwrap_or('\u{FFFD}')
}

fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|b| *b as char).collect()
}

fn rstrip_nul(bytes: &[u8]) -> &[u8] {
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == 0 {
        end -= 1;
    }
    &bytes[..end]
}

/// `decode_rar4_filename`.
pub fn decode_rar4_filename(name_bytes: &[u8], enc_data: &[u8]) -> String {
    if enc_data.is_empty() {
        return latin1(name_bytes);
    }
    let mut enc_pos = 0usize;
    let mut dec_pos = 0usize;
    let name_size = name_bytes.len();
    let mut result = String::new();
    let high_byte = enc_data[0] as u32;
    enc_pos += 1;
    let mut flags: u32 = 0;
    let mut flag_bits = 0;
    while enc_pos < enc_data.len() {
        if flag_bits == 0 {
            flags = enc_data[enc_pos] as u32;
            enc_pos += 1;
            flag_bits = 8;
        }
        match flags >> 6 {
            0 => {
                if enc_pos >= enc_data.len() {
                    break;
                }
                result.push(chr(enc_data[enc_pos] as u32));
                enc_pos += 1;
                dec_pos += 1;
            }
            1 => {
                if enc_pos >= enc_data.len() {
                    break;
                }
                result.push(chr(enc_data[enc_pos] as u32 + (high_byte << 8)));
                enc_pos += 1;
                dec_pos += 1;
            }
            2 => {
                if enc_pos + 1 >= enc_data.len() {
                    break;
                }
                result.push(chr(enc_data[enc_pos] as u32 + ((enc_data[enc_pos + 1] as u32) << 8)));
                enc_pos += 2;
                dec_pos += 1;
            }
            _ => {
                if enc_pos >= enc_data.len() {
                    break;
                }
                let length = enc_data[enc_pos] as u32;
                enc_pos += 1;
                if length & 0x80 != 0 {
                    if enc_pos >= enc_data.len() {
                        break;
                    }
                    let correction = enc_data[enc_pos] as u32;
                    enc_pos += 1;
                    for _ in 0..(length & 0x7F) + 2 {
                        if dec_pos >= name_size {
                            break;
                        }
                        result.push(chr(((name_bytes[dec_pos] as u32 + correction) & 0xFF) + (high_byte << 8)));
                        dec_pos += 1;
                    }
                } else {
                    for _ in 0..length + 2 {
                        if dec_pos >= name_size {
                            break;
                        }
                        result.push(chr(name_bytes[dec_pos] as u32));
                        dec_pos += 1;
                    }
                }
            }
        }
        flags = (flags << 2) & 0xFF;
        flag_bits -= 2;
    }
    result
}

#[derive(Clone, Debug, Default)]
pub struct MainHeader {
    pub is_volume: bool,
    pub is_solid: bool,
    pub is_locked: bool,
    pub is_protected: bool,
    pub is_encrypted: bool,
}


#[derive(Clone, Debug, Default)]
pub struct FileEntry {
    pub name: String,
    pub size: Option<u128>,
    pub packed_size: u128,
    pub date: Option<Date>,
    pub method: i64,
    pub is_dir: bool,
    pub is_encrypted: bool,
    pub crc32: u32,
    pub hash_type: HashType,
    pub hash_digest: Vec<u8>,
    pub unp_ver: u128,
    pub win_size: u128,
    pub solid: bool,
    pub split_before: bool,
    pub split_after: bool,
    pub crypt_method: CryptMethod,
    pub salt: Vec<u8>,
    pub init_v: Vec<u8>,
    pub lg2_count: u32,
    pub psw_check: Vec<u8>,
    pub use_psw_check: bool,
    pub use_hash_key: bool,
    pub is_service: bool,
    pub data_offset: u128,
    pub data_size: u128,
}

#[derive(Clone, Debug)]
pub struct CryptHeader {
    pub lg2_count: u32,
    pub salt: Vec<u8>,
    pub use_psw_check: bool,
    pub psw_check: Vec<u8>,
    /// The initialization vector that follows the encryption header block, or empty when the
    /// data does not reach it (`RarCryptHeader.header_iv`, set by `parse_headers`).
    pub header_iv: Vec<u8>,
}

/// `RawHeaderReader`: reads past the end return zero without advancing.
pub struct RawReader<'a> {
    data: &'a [u8],
    pub pos: usize,
}

impl<'a> RawReader<'a> {
    pub fn new(data: &'a [u8]) -> RawReader<'a> {
        RawReader { data, pos: 0 }
    }

    fn len(&self) -> usize {
        self.data.len()
    }

    pub fn get1(&mut self) -> u32 {
        if self.pos < self.len() {
            let v = self.data[self.pos];
            self.pos += 1;
            return v as u32;
        }
        0
    }

    pub fn get2(&mut self) -> u32 {
        if self.pos + 1 < self.len() {
            let v = u16::from_le_bytes([self.data[self.pos], self.data[self.pos + 1]]);
            self.pos += 2;
            return v as u32;
        }
        0
    }

    pub fn get4(&mut self) -> u32 {
        if self.pos + 3 < self.len() {
            let v = u32::from_le_bytes(self.data[self.pos..self.pos + 4].try_into().unwrap());
            self.pos += 4;
            return v;
        }
        0
    }

    pub fn get8(&mut self) -> u64 {
        if self.pos + 7 < self.len() {
            let v = u64::from_le_bytes(self.data[self.pos..self.pos + 8].try_into().unwrap());
            self.pos += 8;
            return v;
        }
        0
    }

    pub fn getv(&mut self) -> u128 {
        let mut result: u128 = 0;
        let mut shift = 0;
        while self.pos < self.len() && shift < 64 {
            let b = self.data[self.pos];
            self.pos += 1;
            result += ((b & 0x7F) as u128) << shift;
            if b & 0x80 == 0 {
                return result;
            }
            shift += 7;
        }
        0
    }

    pub fn getv_size(&self, pos: usize) -> usize {
        for i in pos..self.len() {
            if self.data[i] & 0x80 == 0 {
                return i - pos + 1;
            }
        }
        0
    }

    pub fn getb(&mut self, size: u128) -> &'a [u8] {
        let end = (self.pos as u128 + size).min(self.len() as u128) as usize;
        let start = self.pos.min(end);
        let result = &self.data[start..end];
        self.pos = end;
        result
    }

    pub fn remaining(&self) -> usize {
        self.len().saturating_sub(self.pos)
    }
}

fn detect_crypt_method_15(unp_ver: u128) -> CryptMethod {
    match unp_ver {
        13 => CryptMethod::Rar13,
        15 => CryptMethod::Rar15,
        20 | 26 => CryptMethod::Rar20,
        _ => CryptMethod::Rar30,
    }
}

fn parse_header14_main(data: &[u8]) -> MainHeader {
    if data.len() < SIZEOF_MAINHEAD14 {
        return MainHeader::default();
    }
    let flags = data[6];
    MainHeader {
        is_volume: flags & 0x01 != 0,
        is_solid: flags & 0x08 != 0,
        is_locked: flags & 0x04 != 0,
        ..MainHeader::default()
    }
}

fn parse_header14_file(data: &[u8], pos: usize) -> Option<(FileEntry, usize)> {
    if pos + SIZEOF_FILEHEAD14 > data.len() {
        return None;
    }
    let u32_at = |k: usize| u32::from_le_bytes(data[k..k + 4].try_into().unwrap());
    let data_size = u32_at(pos);
    let unp_size = u32_at(pos + 4);
    let file_crc = u16::from_le_bytes([data[pos + 8], data[pos + 9]]);
    let file_time = u32_at(pos + 12);
    let file_attr = data[pos + 16];
    let flags = data[pos + 17];
    let name_size = data[pos + 19] as usize;
    let method = data[pos + 20];
    if pos + SIZEOF_FILEHEAD14 + name_size > data.len() {
        return None;
    }
    let name_bytes = &data[pos + SIZEOF_FILEHEAD14..pos + SIZEOF_FILEHEAD14 + name_size];
    let encrypted = flags & 0x04 != 0;
    let actual_head_size = SIZEOF_FILEHEAD14 + name_size;
    let entry = FileEntry {
        name: latin1(rstrip_nul(name_bytes)),
        size: Some(unp_size as u128),
        packed_size: data_size as u128,
        date: dos_datetime(file_time),
        method: method as i64,
        is_encrypted: encrypted,
        crypt_method: if encrypted { CryptMethod::Rar13 } else { CryptMethod::None },
        hash_type: HashType::Rar14,
        crc32: file_crc as u32,
        unp_ver: 15,
        win_size: 0x10000,
        is_dir: file_attr & 0x10 != 0,
        data_offset: (pos + actual_head_size) as u128,
        data_size: data_size as u128,
        ..FileEntry::default()
    };
    let next_pos = pos + actual_head_size + data_size as usize;
    Some((entry, next_pos))
}

enum Parsed {
    None,
    Main(MainHeader),
    File(Box<FileEntry>),
    End,
    Crypt(CryptHeader),
}

/// `parse_header15`: the header type, the header size, the parsed object and the distance to
/// the next block.
fn parse_header15(raw: &mut RawReader) -> (u32, u128, Parsed, u128) {
    raw.get2();
    let header_type_raw = raw.get1();
    let flags = raw.get2();
    let head_size = raw.get2() as u128;
    if head_size < SIZEOF_SHORTBLOCKHEAD {
        return (HEAD_UNKNOWN, head_size, Parsed::None, head_size);
    }
    let kind = head3_to_5(header_type(header_type_raw as u128));
    if kind == HEAD_MAIN {
        raw.get2();
        raw.get4();
        let main = MainHeader {
            is_volume: flags & MHD_VOLUME != 0,
            is_solid: flags & MHD_SOLID != 0,
            is_locked: flags & MHD_LOCK != 0,
            is_protected: flags & MHD_PROTECT != 0,
            is_encrypted: flags & MHD_PASSWORD != 0,
        };
        let _ = (MHD_FIRSTVOLUME, MHD_NEWNUMBERING, MHD_COMMENT);
        return (kind, head_size, Parsed::Main(main), head_size);
    }
    if kind == HEAD_FILE || kind == HEAD_SERVICE {
        let mut hd = FileEntry { is_service: kind == HEAD_SERVICE, ..FileEntry::default() };
        hd.split_before = flags & LHD_SPLIT_BEFORE != 0;
        hd.split_after = flags & LHD_SPLIT_AFTER != 0;
        hd.is_encrypted = flags & LHD_PASSWORD != 0;
        hd.solid = !hd.is_service && flags & LHD_SOLID != 0;
        hd.is_dir = flags & LHD_WINDOWMASK == LHD_DIRECTORY;
        hd.win_size = if hd.is_dir { 0 } else { 0x10000u128 << ((flags & LHD_WINDOWMASK) >> 5) };
        let data_size = raw.get4();
        let low_unp_size = raw.get4();
        let host_os = raw.get1();
        hd.hash_type = HashType::Crc32;
        hd.crc32 = raw.get4();
        let file_time = raw.get4();
        hd.unp_ver = raw.get1() as u128;
        hd.method = raw.get1() as i64 - 0x30;
        let name_size = raw.get2();
        let file_flags = raw.get4();
        if hd.is_encrypted {
            hd.crypt_method = detect_crypt_method_15(hd.unp_ver);
        }
        let _ = host_os;
        if hd.unp_ver < 20 && file_flags & 0x10 != 0 {
            hd.is_dir = true;
        }
        let (high_pack, high_unp, unknown_size);
        if flags & LHD_LARGE != 0 {
            high_pack = raw.get4();
            high_unp = raw.get4();
            unknown_size = low_unp_size == 0xFFFFFFFF && high_unp == 0xFFFFFFFF;
        } else {
            high_pack = 0;
            high_unp = 0;
            unknown_size = low_unp_size == 0xFFFFFFFF;
        }
        hd.packed_size = ((high_pack as u128) << 32) | data_size as u128;
        hd.size = if unknown_size { None } else { Some(((high_unp as u128) << 32) | low_unp_size as u128) };
        let read_name_size = (name_size as usize).min(raw.remaining());
        let name_bytes = raw.getb(read_name_size as u128);
        if !hd.is_service {
            if flags & LHD_UNICODE != 0 {
                match name_bytes.iter().position(|b| *b == 0) {
                    Some(null_pos) if null_pos + 1 < name_bytes.len() => {
                        hd.name = decode_rar4_filename(&name_bytes[..null_pos], &name_bytes[null_pos + 1..]);
                    }
                    Some(null_pos) => hd.name = latin1(&name_bytes[..null_pos]),
                    None => hd.name = latin1(name_bytes),
                }
            } else {
                hd.name = latin1(rstrip_nul(name_bytes));
            }
        } else {
            hd.name = latin1(rstrip_nul(name_bytes));
        }
        if flags & LHD_SALT != 0 {
            hd.salt = raw.getb(SIZE_SALT30 as u128).to_vec();
        }
        hd.date = dos_datetime(file_time);
        if flags & LHD_EXTTIME != 0 {
            parse_ext_time(raw, &mut hd, file_time);
        }
        let next_delta = head_size + hd.packed_size;
        return (kind, head_size, Parsed::File(Box::new(hd)), next_delta);
    }
    if kind == HEAD_ENDARC {
        let _ = EARC_NEXT_VOLUME;
        if flags & EARC_DATACRC != 0 {
            raw.get4();
        }
        if flags & EARC_VOLNUMBER != 0 {
            raw.get2();
        }
        return (kind, head_size, Parsed::End, head_size);
    }
    let mut next_delta = head_size;
    if flags & LHD_LONG_BLOCK != 0 {
        next_delta += raw.get4() as u128;
    }
    (kind, head_size, Parsed::None, next_delta)
}

fn parse_ext_time(raw: &mut RawReader, hd: &mut FileEntry, file_time: u32) {
    if raw.remaining() < 2 {
        return;
    }
    let ext_flags = raw.get2();
    for i in 0..4 {
        let rmode = (ext_flags >> ((3 - i) * 4)) & 0xF;
        if rmode & 8 == 0 {
            continue;
        }
        let base_time = if i == 0 {
            file_time
        } else if raw.remaining() >= 4 {
            raw.get4()
        } else {
            0
        };
        let Some(dt) = dos_datetime(base_time) else {
            continue;
        };
        let count = rmode & 3;
        let mut reminder: u32 = 0;
        for j in 0..count {
            let b = raw.get1();
            reminder |= b << ((j + 3 - count) * 8);
        }
        let seconds = if rmode & 4 != 0 { 1 } else { 0 };
        let dt = dt.add_micros(seconds * 1_000_000 + (reminder / 10) as i128);
        if i == 0 {
            hd.date = dt;
        }
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// `parse_header50`: the header type, the total header size, the parsed object and the
/// distance to the next block.
fn parse_header50(data: &[u8]) -> (u32, u128, Parsed, u128) {
    let mut raw = RawReader::new(data);
    raw.get4();
    let size_bytes = raw.getv_size(4);
    let block_size = raw.getv();
    if block_size == 0 || size_bytes == 0 {
        return (HEAD_UNKNOWN, 0, Parsed::None, 0);
    }
    let header_size = 4 + size_bytes as u128 + block_size;
    let kind = header_type(raw.getv());
    let block_flags = raw.getv();
    let mut extra_size = 0;
    if block_flags & HFL_EXTRA != 0 {
        extra_size = raw.getv();
    }
    let mut data_size = 0;
    if block_flags & HFL_DATA != 0 {
        data_size = raw.getv();
    }
    let next_delta = header_size + data_size;

    if kind == HEAD_CRYPT {
        raw.getv();
        let enc_flags = raw.getv();
        let mut use_psw_check = enc_flags & CHFL_CRYPT_PSWCHECK != 0;
        let lg2_count = raw.get1();
        let salt = raw.getb(SIZE_SALT50 as u128).to_vec();
        let mut psw_check = Vec::new();
        if use_psw_check {
            psw_check = raw.getb(SIZE_PSWCHECK as u128).to_vec();
            let csum = raw.getb(SIZE_PSWCHECK_CSUM as u128);
            if csum != &sha256(&psw_check)[..SIZE_PSWCHECK_CSUM] {
                use_psw_check = false;
            }
        }
        return (
            kind,
            header_size,
            Parsed::Crypt(CryptHeader { lg2_count, salt, use_psw_check, psw_check, header_iv: Vec::new() }),
            next_delta,
        );
    }
    if kind == HEAD_MAIN {
        let arc_flags = raw.getv();
        if arc_flags & MHFL_VOLNUMBER != 0 {
            raw.getv();
        }
        let main = MainHeader {
            is_volume: arc_flags & MHFL_VOLUME != 0,
            is_solid: arc_flags & MHFL_SOLID != 0,
            is_locked: arc_flags & MHFL_LOCK != 0,
            is_protected: arc_flags & MHFL_PROTECT != 0,
            is_encrypted: false,
        };
        return (kind, header_size, Parsed::Main(main), next_delta);
    }
    if kind == HEAD_FILE || kind == HEAD_SERVICE {
        let mut hd = FileEntry { is_service: kind == HEAD_SERVICE, ..FileEntry::default() };
        hd.packed_size = data_size;
        let file_flags = raw.getv();
        hd.size = Some(raw.getv());
        if file_flags & FHFL_UNPUNKNOWN != 0 {
            hd.size = None;
        }
        raw.getv();
        hd.is_dir = file_flags & FHFL_DIRECTORY != 0;
        if file_flags & FHFL_UTIME != 0 {
            let unix_time = raw.get4();
            hd.date = Date::from_unix(unix_time as i64);
        }
        if file_flags & FHFL_CRC32 != 0 {
            hd.hash_type = HashType::Crc32;
            hd.crc32 = raw.get4();
        }
        let comp_info = raw.getv();
        let algorithm = comp_info & FCI_ALGO_MASK;
        hd.method = ((comp_info >> FCI_METHOD_SHIFT) & 7) as i64;
        hd.unp_ver = 50 + algorithm;
        hd.solid = comp_info & FCI_SOLID != 0;
        if hd.is_dir || algorithm > 1 {
            hd.win_size = 0;
        } else if algorithm == 0 {
            hd.win_size = 0x20000u128 << ((comp_info & FCI_DICT_MASK_V0) >> FCI_DICT_SHIFT);
        } else {
            let mut win_size = 0x20000u128 << ((comp_info & FCI_DICT_MASK_V1) >> FCI_DICT_SHIFT);
            win_size += win_size / 32 * ((comp_info & FCI_FRACTION_MASK) >> FCI_FRACTION_SHIFT);
            hd.win_size = win_size;
            if comp_info & FCI_RAR5_COMPAT != 0 {
                hd.unp_ver = 50;
            }
        }
        raw.getv();
        let name_size = raw.getv();
        let name_bytes = raw.getb(name_size);
        hd.name = String::from_utf8_lossy(rstrip_nul(name_bytes)).into_owned();
        hd.split_before = block_flags & HFL_SPLITBEFORE != 0;
        hd.split_after = block_flags & HFL_SPLITAFTER != 0;
        if extra_size > 0 {
            parse_extra50(&mut raw, &mut hd, extra_size, header_size);
        }
        return (kind, header_size, Parsed::File(Box::new(hd)), next_delta);
    }
    if kind == HEAD_ENDARC {
        let _ = (raw.getv(), EHFL_NEXTVOLUME);
        return (kind, header_size, Parsed::End, next_delta);
    }
    (kind, header_size, Parsed::None, next_delta)
}

/// `_parse_extra50`. It reads extra fields until the data runs out, also past the end of the
/// header; see temp/arc1/rar/bugs.md.
fn parse_extra50(raw: &mut RawReader, hd: &mut FileEntry, extra_size: u128, header_size: u128) {
    if header_size < extra_size {
        // extra_start is negative, which is less than any position.
        return;
    }
    let extra_start = header_size - extra_size;
    if extra_start < raw.pos as u128 {
        return;
    }
    raw.pos = extra_start.min(usize::MAX as u128) as usize;
    while raw.remaining() >= 2 {
        let field_size = raw.getv();
        if field_size == 0 || raw.remaining() == 0 || field_size > raw.remaining() as u128 {
            break;
        }
        let next_pos = raw.pos + field_size as usize;
        let field_type = raw.getv();
        if field_type == FHEXTRA_CRYPT {
            let enc_version = raw.getv();
            if enc_version == 0 {
                let enc_flags = raw.getv();
                hd.use_psw_check = enc_flags & FHEXTRA_CRYPT_PSWCHECK != 0;
                hd.use_hash_key = enc_flags & FHEXTRA_CRYPT_HASHMAC != 0;
                hd.lg2_count = raw.get1();
                hd.salt = raw.getb(SIZE_SALT50 as u128).to_vec();
                hd.init_v = raw.getb(SIZE_INITV as u128).to_vec();
                if hd.use_psw_check {
                    hd.psw_check = raw.getb(SIZE_PSWCHECK as u128).to_vec();
                    let csum = raw.getb(SIZE_PSWCHECK_CSUM as u128);
                    hd.use_psw_check = csum == &sha256(&hd.psw_check)[..SIZE_PSWCHECK_CSUM];
                    if hd.is_service && hd.psw_check == [0u8; SIZE_PSWCHECK] {
                        hd.use_psw_check = false;
                    }
                }
                hd.crypt_method = CryptMethod::Rar50;
                hd.is_encrypted = true;
            }
        } else if field_type == FHEXTRA_HASH {
            let hash_type = raw.getv();
            if hash_type == FHEXTRA_HASH_BLAKE2 {
                hd.hash_type = HashType::Blake2;
                hd.hash_digest = raw.getb(32).to_vec();
            }
        } else if field_type == FHEXTRA_HTIME {
            let time_flags = raw.getv();
            let is_unix = time_flags & FHEXTRA_HTIME_UNIXTIME != 0;
            if time_flags & FHEXTRA_HTIME_MTIME != 0 {
                if is_unix {
                    let ts = raw.get4();
                    if let Some(date) = Date::from_unix(ts as i64) {
                        hd.date = Some(date);
                    }
                } else {
                    hd.date = Date::from_filetime(raw.get8());
                }
            }
            for flag in [FHEXTRA_HTIME_CTIME, FHEXTRA_HTIME_ATIME] {
                if time_flags & flag != 0 {
                    if is_unix {
                        raw.get4();
                    } else {
                        raw.get8();
                    }
                }
            }
        } else if field_type == FHEXTRA_REDIR {
            raw.getv();
            raw.getv();
            let redir_name_size = raw.getv();
            raw.getb(redir_name_size);
        }
        raw.pos = next_pos;
    }
}

pub struct Headers {
    pub main: Option<MainHeader>,
    pub entries: Vec<FileEntry>,
    pub crypt_header: Option<CryptHeader>,
}

fn aes_cbc_decrypt_padded(key: &[u8], iv: &[u8], data: &[u8]) -> R<Vec<u8>> {
    let mut padded = data.to_vec();
    let pad = (CRYPT_BLOCK_SIZE - padded.len() % CRYPT_BLOCK_SIZE) % CRYPT_BLOCK_SIZE;
    padded.resize(padded.len() + pad, 0);
    crypt::aes_cbc_decrypt(key, iv, &padded)
}

/// `parse_headers` for one volume.
pub fn parse_headers(data: &[u8], fmt: RarFormat, password: Option<&str>) -> R<Headers> {
    let mut main_header: Option<MainHeader> = None;
    let mut entries: Vec<FileEntry> = Vec::new();
    let mut crypt_header: Option<CryptHeader> = None;
    let mut encrypted = false;
    let mut hdr_key: Option<Vec<u8>> = None;

    if fmt == RarFormat::Rar14 {
        main_header = Some(parse_header14_main(data));
        let mut pos = SIZEOF_MAINHEAD14;
        while pos < data.len() {
            let Some((entry, next_pos)) = parse_header14_file(data, pos) else {
                break;
            };
            entries.push(entry);
            if next_pos <= pos {
                break;
            }
            pos = next_pos;
        }
        return Ok(Headers { main: main_header, entries, crypt_header: None });
    }

    let mut pos: u128 = if fmt == RarFormat::Rar50 { SIZEOF_MARKHEAD5 as u128 } else { SIZEOF_MARKHEAD3 as u128 };
    let length = data.len() as u128;
    while pos < length {
        let remaining = &data[pos as usize..];
        if (remaining.len() as u128) < SIZEOF_SHORTBLOCKHEAD {
            break;
        }
        if encrypted {
            if let Some(crypt_header) = &crypt_header {
                let Some(password) = password else { break };
                if fmt != RarFormat::Rar50 {
                    break;
                }
                if hdr_key.is_none() {
                    let (key, _, psw_check_value) = crypt::rar5_pbkdf2(password, &crypt_header.salt, crypt_header.lg2_count);
                    if crypt_header.use_psw_check && crypt::rar5_psw_check(&psw_check_value) != crypt_header.psw_check {
                        return Err(RarError::InvalidPassword);
                    }
                    hdr_key = Some(key);
                }
                if remaining.len() < SIZE_INITV {
                    break;
                }
                let iv = &remaining[..SIZE_INITV];
                let enc_data = &remaining[SIZE_INITV..];
                if enc_data.is_empty() {
                    break;
                }
                let dec_data = aes_cbc_decrypt_padded(hdr_key.as_ref().unwrap(), iv, enc_data)?;
                let (kind, header_size, parsed, next_delta) = parse_header50(&dec_data);
                if header_size == 0 {
                    break;
                }
                let data_size = next_delta - header_size;
                let mut enc_header_size = header_size;
                if enc_header_size % CRYPT_BLOCK_SIZE as u128 != 0 {
                    enc_header_size += CRYPT_BLOCK_SIZE as u128 - enc_header_size % CRYPT_BLOCK_SIZE as u128;
                }
                let abs_data_offset = pos + SIZE_INITV as u128 + enc_header_size;
                match parsed {
                    Parsed::File(mut entry) if kind == HEAD_FILE || kind == HEAD_SERVICE => {
                        entry.data_offset = abs_data_offset;
                        entry.data_size = data_size;
                        entries.push(*entry);
                    }
                    Parsed::Main(main) if kind == HEAD_MAIN => main_header = Some(main),
                    _ => {}
                }
                if kind == HEAD_ENDARC {
                    break;
                }
                pos = abs_data_offset + data_size;
                continue;
            } else if fmt == RarFormat::Rar15 {
                let Some(password) = password else { break };
                if remaining.len() < SIZE_SALT30 + CRYPT_BLOCK_SIZE {
                    break;
                }
                let salt = &remaining[..SIZE_SALT30];
                let (key, iv) = crypt::rar3_kdf(password, salt);
                let enc_data = &remaining[SIZE_SALT30..];
                let dec_data = aes_cbc_decrypt_padded(&key, &iv, enc_data)?;
                let mut raw = RawReader::new(&dec_data);
                let (kind, header_size, parsed, next_delta) = parse_header15(&mut raw);
                if header_size == 0 {
                    break;
                }
                let mut enc_header_size = header_size;
                if enc_header_size % CRYPT_BLOCK_SIZE as u128 != 0 {
                    enc_header_size += CRYPT_BLOCK_SIZE as u128 - enc_header_size % CRYPT_BLOCK_SIZE as u128;
                }
                let abs_data_offset = pos + SIZE_SALT30 as u128 + enc_header_size;
                // next_delta is never less than header_size here.
                let data_size = next_delta - header_size;
                match parsed {
                    Parsed::File(mut entry) if kind == HEAD_FILE || kind == HEAD_SERVICE => {
                        entry.data_offset = abs_data_offset;
                        entry.data_size = data_size;
                        entries.push(*entry);
                    }
                    Parsed::Main(main) if kind == HEAD_MAIN => main_header = Some(main),
                    _ => {}
                }
                if kind == HEAD_ENDARC {
                    break;
                }
                pos = abs_data_offset + data_size;
                continue;
            } else {
                break;
            }
        }

        let (kind, header_size, parsed, next_delta) = match fmt {
            RarFormat::Rar50 => parse_header50(remaining),
            _ => {
                let mut raw = RawReader::new(remaining);
                parse_header15(&mut raw)
            }
        };
        if header_size == 0 {
            break;
        }
        match parsed {
            Parsed::Crypt(mut header) if kind == HEAD_CRYPT => {
                let iv_start = pos + next_delta;
                let iv_end = iv_start + SIZE_INITV as u128;
                if iv_end <= data.len() as u128 {
                    header.header_iv = data[iv_start as usize..iv_end as usize].to_vec();
                }
                crypt_header = Some(header);
                encrypted = true;
            }
            Parsed::Main(main) if kind == HEAD_MAIN => {
                if main.is_encrypted {
                    encrypted = true;
                }
                main_header = Some(main);
            }
            Parsed::File(mut entry) if kind == HEAD_FILE || kind == HEAD_SERVICE => {
                entry.data_offset = pos + header_size;
                entry.data_size = entry.packed_size;
                entries.push(*entry);
            }
            _ => {}
        }
        if kind == HEAD_ENDARC {
            break;
        }
        if next_delta == 0 {
            break;
        }
        pos += next_delta;
    }
    Ok(Headers { main: main_header, entries, crypt_header })
}
