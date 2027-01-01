//! Port of `refinery.lib.rtfc`: compressed RTF (MS-OXRTFCP), derived in the reference from the
//! Python package `compressed_rtf` by Dmitry Alimov (MIT license).
#![cfg(any(not(office_only), office_rtf))]

use crate::error::{Error, Result};

const INIT_DICT: &[u8] = b"{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}{\\f0\\fnil \\froman \
\\fswiss \\fmodern \\fscript \\fdecor MS Sans SerifSymbolArialTimes N\
ew RomanCourier{\\colortbl\\red0\\green0\\blue0\r\n\\par \\pard\\plai\
n\\f0\\fs20\\b\\i\\u\\tab\\tx";

const INIT_DICT_SIZE: usize = INIT_DICT.len();
const MAX_DICT_SIZE: usize = 4096;

/// The signature of compressed data.
pub const COMPRESSED: &[u8; 4] = b"LZFu";
/// The signature of data that is stored without compression.
pub const UNCOMPRESSED: &[u8; 4] = b"MELA";

/// The CRC of MS-OXRTFCP: CRC-32 without the initial and final inversion.
pub fn crc32(data: &[u8]) -> u32 {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut table = [0u32; 256];
        for (n, entry) in table.iter_mut().enumerate() {
            let mut c = n as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { 0xEDB88320 ^ (c >> 1) } else { c >> 1 };
            }
            *entry = c;
        }
        table
    });
    let mut crc = 0u32;
    for &b in data {
        crc = table[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc
}

fn make_dict() -> Vec<u8> {
    let mut d = INIT_DICT.to_vec();
    d.resize(MAX_DICT_SIZE, 0x20);
    d
}

/// The part of `io.BytesIO` that the compressor uses.
struct Stream<'a> {
    data: &'a [u8],
    pos: usize,
}

impl Stream<'_> {
    fn read1(&mut self) -> Option<u8> {
        let b = self.data.get(self.pos).copied();
        if b.is_some() {
            self.pos += 1;
        }
        b
    }

    fn read(&mut self, n: usize) -> &[u8] {
        let start = self.pos.min(self.data.len());
        let end = start.saturating_add(n).min(self.data.len());
        self.pos = self.pos.max(end);
        &self.data[start..end]
    }

    fn seek_back(&mut self, n: usize) {
        // The positions are never negative: the compressor only returns to bytes it has read.
        self.pos = self.pos.saturating_sub(n);
    }
}

fn find_longest_match(dictionary: &mut [u8], stream: &mut Stream, mut write_offset: usize) -> (usize, usize, usize) {
    let Some(mut c) = stream.read1() else {
        return (0, 0, write_offset);
    };
    let prev_write_offset = write_offset;
    let mut dict_index = 0usize;
    let mut match_len = 0usize;
    let mut longest_match_len = 0usize;
    let mut dict_offset = 0usize;
    loop {
        if dictionary[dict_index % MAX_DICT_SIZE] == c {
            match_len += 1;
            if match_len <= 17 && match_len > longest_match_len {
                dict_offset = dict_index + 1 - match_len;
                dictionary[write_offset] = c;
                write_offset = (write_offset + 1) % MAX_DICT_SIZE;
                longest_match_len = match_len;
            }
            match stream.read1() {
                Some(next) => c = next,
                None => {
                    stream.seek_back(match_len);
                    return (dict_offset, longest_match_len, write_offset);
                }
            }
        } else {
            stream.seek_back(match_len + 1);
            match_len = 0;
            match stream.read1() {
                Some(next) => c = next,
                None => break,
            }
        }
        dict_index += 1;
        if dict_index >= prev_write_offset + longest_match_len {
            break;
        }
    }
    stream.seek_back(match_len + 1);
    (dict_offset, longest_match_len, write_offset)
}

/// Compresses data (`compressed`) or stores it in the uncompressed format.
pub fn compress(data: &[u8], compressed: bool) -> Vec<u8> {
    let mut output = Vec::new();
    let comp_type;
    let crc_value;
    if compressed {
        comp_type = COMPRESSED;
        let mut dictionary = make_dict();
        let mut write_offset = INIT_DICT_SIZE;
        let mut stream = Stream { data, pos: 0 };
        let mut control_byte = 0u8;
        let mut control_bit = 1u32;
        let mut token_buffer: Vec<u8> = Vec::new();
        loop {
            let (dict_offset, longest_match, wo) = find_longest_match(&mut dictionary, &mut stream, write_offset);
            write_offset = wo;
            let chars = stream.read(if longest_match > 1 { longest_match } else { 1 }).to_vec();
            if chars.is_empty() {
                control_byte |= 1 << (control_bit - 1);
                let dict_ref = (write_offset & 0xFFF) << 4;
                token_buffer.push((dict_ref >> 8) as u8);
                token_buffer.push(dict_ref as u8);
                output.push(control_byte);
                output.extend_from_slice(&token_buffer);
                break;
            }
            if longest_match > 1 {
                control_byte |= 1 << (control_bit - 1);
                control_bit += 1;
                let dict_ref = (dict_offset & 0xFFF) << 4 | ((longest_match - 2) & 0xF);
                token_buffer.push((dict_ref >> 8) as u8);
                token_buffer.push(dict_ref as u8);
            } else {
                if longest_match == 0 {
                    dictionary[write_offset] = chars[0];
                    write_offset = (write_offset + 1) % MAX_DICT_SIZE;
                }
                control_bit += 1;
                token_buffer.extend_from_slice(&chars);
            }
            if control_bit > 8 {
                output.push(control_byte);
                output.extend_from_slice(&token_buffer);
                control_byte = 0;
                control_bit = 1;
                token_buffer.clear();
            }
        }
        crc_value = crc32(&output);
    } else {
        comp_type = UNCOMPRESSED;
        output.extend_from_slice(data);
        crc_value = 0;
    }
    // Python's int.to_bytes(4) raises an OverflowError for sizes that do not fit; inputs of
    // that size are out of reach here.
    let mut result = Vec::with_capacity(output.len() + 16);
    result.extend_from_slice(&((output.len() + 12) as u32).to_le_bytes());
    result.extend_from_slice(&(data.len() as u32).to_le_bytes());
    result.extend_from_slice(comp_type);
    result.extend_from_slice(&crc_value.to_le_bytes());
    result.extend_from_slice(&output);
    result
}

/// Decompresses compressed RTF in either format.
pub fn decompress(data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 16 {
        return Err(Error::Value("Data must be at least 16 bytes long".into()));
    }
    let u32_at = |k: usize| u32::from_le_bytes(data[k..k + 4].try_into().unwrap());
    let comp_size = u32_at(0) as usize;
    let raw_size = u32_at(4) as usize;
    let comp_type = &data[8..12];
    let crc_value = u32_at(12);
    let end = (comp_size + 4).min(data.len());
    let contents: &[u8] = if end > 16 { &data[16..end] } else { &[] };

    if comp_type == COMPRESSED {
        if crc_value != crc32(contents) {
            return Err(Error::Value("CRC is invalid! The file is corrupt!".into()));
        }
        let mut dictionary = make_dict();
        let mut write_offset = INIT_DICT_SIZE;
        let mut output = Vec::new();
        let mut pos = 0usize;
        let end = contents.len();
        while pos < end {
            let control = contents[pos];
            pos += 1;
            for i in 0..8 {
                if pos >= end {
                    break;
                }
                if control & (1 << i) != 0 {
                    if pos + 1 >= end {
                        break;
                    }
                    let token = (contents[pos] as usize) << 8 | contents[pos + 1] as usize;
                    pos += 2;
                    let offset = (token >> 4) & 0xFFF;
                    let length = (token & 0xF) + 2;
                    if write_offset == offset {
                        return Ok(output);
                    }
                    for step in 0..length {
                        let val = dictionary[(offset + step) % MAX_DICT_SIZE];
                        output.push(val);
                        dictionary[write_offset] = val;
                        write_offset = (write_offset + 1) % MAX_DICT_SIZE;
                    }
                } else {
                    let val = contents[pos];
                    pos += 1;
                    output.push(val);
                    dictionary[write_offset] = val;
                    write_offset = (write_offset + 1) % MAX_DICT_SIZE;
                }
            }
        }
        Ok(output)
    } else if comp_type == UNCOMPRESSED {
        if crc_value != 0 {
            return Err(Error::Value("CRC is invalid! Must be 0x00000000!".into()));
        }
        Ok(contents[..raw_size.min(contents.len())].to_vec())
    } else {
        Err(Error::Value("Unknown type of RTF compression!".into()))
    }
}
