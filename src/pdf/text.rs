//! Text encodings of PDF strings as qpdf implements them (`QUtil`): PDFDocEncoding, UTF-16 with
//! a byte order mark, and explicit UTF-8.

/// PDFDocEncoding of the bytes 0x18 to 0x1F.
const PDF_DOC_LOW: [u16; 8] = [0x02d8, 0x02c7, 0x02c6, 0x02d9, 0x02dd, 0x02db, 0x02da, 0x02dc];

/// PDFDocEncoding of the bytes 0x7F to 0xA0.
const PDF_DOC_HIGH: [u16; 34] = [
    0xfffd, 0x2022, 0x2020, 0x2021, 0x2026, 0x2014, 0x2013, 0x0192, 0x2044, 0x2039, 0x203a, 0x2212, 0x2030,
    0x201e, 0x201c, 0x201d, 0x2018, 0x2019, 0x201a, 0x2122, 0xfb01, 0xfb02, 0x0141, 0x0152, 0x0160, 0x0178,
    0x017d, 0x0131, 0x0142, 0x0153, 0x0161, 0x017e, 0xfffd, 0x20ac,
];

/// `QUtil::toUTF8`: the UTF-8 form of a code point; values up to 0x7FFFFFFF use up to six bytes.
pub fn to_utf8(out: &mut Vec<u8>, value: u32) {
    if value < 128 {
        out.push(value as u8);
        return;
    }
    let mut bytes = [0u8; 6];
    let mut cur = 5usize;
    let mut maxval: u32 = 0x3f;
    let mut uval = value;
    while uval > maxval {
        bytes[cur] = 0x80 + (uval & 0x3f) as u8;
        uval >>= 6;
        maxval >>= 1;
        cur -= 1;
    }
    bytes[cur] = ((0xff - (1 + (maxval << 1))) + uval) as u8;
    out.extend_from_slice(&bytes[cur..]);
}

/// `QUtil::is_utf16`: the string starts with a byte order mark of UTF-16.
pub fn is_utf16(value: &[u8]) -> bool {
    value.len() >= 2 && ((value[0] == 0xfe && value[1] == 0xff) || (value[0] == 0xff && value[1] == 0xfe))
}

/// `QUtil::is_explicit_utf8`: the string starts with the UTF-8 byte order mark.
pub fn is_explicit_utf8(value: &[u8]) -> bool {
    value.starts_with(b"\xef\xbb\xbf")
}

/// `QUtil::utf16_to_utf8`.
pub fn utf16_to_utf8(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut little = false;
    if is_utf16(value) {
        little = value[0] == 0xff;
        start = 2;
    }
    let mut codepoint: u32 = 0;
    let mut i = start;
    while i + 1 < value.len() {
        let (msb, lsb) = if little { (value[i + 1], value[i]) } else { (value[i], value[i + 1]) };
        let bits = ((msb as u32) << 8) | lsb as u32;
        i += 2;
        if bits & 0xfc00 == 0xd800 {
            codepoint = 0x10000 + ((bits & 0x3ff) << 10);
            continue;
        } else if bits & 0xfc00 == 0xdc00 {
            codepoint += bits & 0x3ff;
        } else {
            codepoint = bits;
        }
        to_utf8(&mut out, codepoint);
        codepoint = 0;
    }
    out
}

/// `QUtil::pdf_doc_to_utf8`.
pub fn pdf_doc_to_utf8(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len());
    for &ch in value {
        let code = match ch {
            127..=160 => PDF_DOC_HIGH[(ch - 127) as usize] as u32,
            24..=31 => PDF_DOC_LOW[(ch - 24) as usize] as u32,
            173 => 0xfffd,
            _ => ch as u32,
        };
        to_utf8(&mut out, code);
    }
    out
}

/// `QPDF_String::getUTF8Val`: the text of a string object as UTF-8 bytes.
pub fn string_to_utf8(value: &[u8]) -> Vec<u8> {
    if is_utf16(value) {
        utf16_to_utf8(value)
    } else if is_explicit_utf8(value) {
        value[3..].to_vec()
    } else {
        pdf_doc_to_utf8(value)
    }
}

/// `QUtil::get_next_utf8_codepoint`: decodes one code point and tells whether it was malformed.
fn next_utf8_codepoint(value: &[u8], pos: &mut usize) -> (u32, bool) {
    let start = *pos;
    let ch = value[*pos];
    *pos += 1;
    if ch < 128 {
        return (ch as u32, false);
    }
    let mut needed = 0usize;
    let mut bit_check: u32 = 0x40;
    let mut to_clear: u32 = 0x80;
    while (ch as u32) & bit_check != 0 {
        needed += 1;
        to_clear |= bit_check;
        bit_check >>= 1;
    }
    if needed > 5 || needed < 1 || *pos + needed > value.len() {
        return (0xfffd, true);
    }
    let mut codepoint = (ch as u32) & !to_clear;
    while needed > 0 {
        needed -= 1;
        let c = value[*pos];
        *pos += 1;
        if c & 0xc0 != 0x80 {
            *pos -= 1;
            return (0xfffd, true);
        }
        codepoint = (codepoint << 6) + (c & 0x3f) as u32;
    }
    let lower: u32 = match *pos - start {
        2 => 1 << 7,
        3 => 1 << 11,
        4 => 1 << 16,
        5 => 1 << 12,
        6 => 1 << 26,
        _ => 0,
    };
    (codepoint, lower > 0 && codepoint < lower)
}

fn encode_pdfdoc(codepoint: u32) -> u8 {
    if let Some(k) = PDF_DOC_LOW.iter().position(|c| *c as u32 == codepoint) {
        return 0x18 + k as u8;
    }
    // The table of qpdf maps U+FFFD to 0x9F; 0x7F has no entry.
    if codepoint == 0xfffd {
        return 0x9f;
    }
    match PDF_DOC_HIGH.iter().skip(1).position(|c| *c as u32 == codepoint) {
        Some(k) => 0x80 + k as u8,
        None => 0,
    }
}

/// `QUtil::utf8_to_pdf_doc`: the PDFDocEncoding of UTF-8 text and whether it was lossless.
pub fn utf8_to_pdf_doc(utf8: &[u8], unknown: u8) -> (Vec<u8>, bool) {
    let mut okay = true;
    let mut result = Vec::with_capacity(utf8.len());
    let len = utf8.len();
    if len >= 4 && utf8[0] == 0xc3 {
        if utf8[1..].starts_with(b"\xbe\xc3\xbf")
            || utf8[1..].starts_with(b"\xbf\xc3\xbe")
            || utf8[1..].starts_with(b"\xaf\xc2\xbb\xc2\xbf")
        {
            result.push(unknown);
            okay = false;
        }
    }
    let mut pos = 0;
    while pos < len {
        let (codepoint, error) = next_utf8_codepoint(utf8, &mut pos);
        if error {
            okay = false;
            result.push(unknown);
        } else if codepoint < 128 {
            let ch = codepoint as u8;
            if (0x18..=0x1f).contains(&ch) || ch == 127 {
                okay = false;
                result.push(unknown);
            } else {
                result.push(ch);
            }
        } else if codepoint == 0xad {
            okay = false;
            result.push(unknown);
        } else if codepoint > 160 && codepoint < 256 {
            result.push(codepoint as u8);
        } else {
            let mut ch = encode_pdfdoc(codepoint);
            if ch == 0 {
                okay = false;
                ch = unknown;
            }
            result.push(ch);
        }
    }
    (result, okay)
}
