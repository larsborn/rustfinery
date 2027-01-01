//! The multi-byte codecs of CPython's `cjkcodecs` package (`Modules/cjkcodecs`): `cp932`,
//! `shift_jis`, `gb2312`, `johab` and `iso2022_jp`, with the error handling of `multibytecodec.c`.
//!
//! The mapping tables are generated from the reference interpreter by
//! `conformance/tools/codecs_tables.py`, which also documents the format of `cjk.bin`. The
//! stateless codecs are fully described by their tables: what each byte decodes to, which bytes
//! start a pair, what each pair decodes to, and the exceptions of the encoder from the inverse of
//! the decoder. `iso2022_jp` is a state machine over the 94x94 set of JIS X 0208, ported from
//! `_codecs_iso2022.c`.

use std::collections::HashMap;
use std::sync::OnceLock;

use super::{decode_error, encode_error, encode_error_message, Handler, Rescue, Text};
use crate::error::{Error, Result};

static BLOB: &[u8] = include_bytes!("cjk.bin");

const LEAD: u16 = 0xFFFE;
const ILLEGAL: u16 = 0xFFFF;

const ILLEGAL_SEQUENCE: &str = "illegal multibyte sequence";
const INCOMPLETE_SEQUENCE: &str = "incomplete multibyte sequence";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cjk {
    Cp932,
    ShiftJis,
    Iso2022Jp,
    Gb2312,
    Johab,
}

impl Cjk {
    /// The name of the codec as CPython spells it in `codecs.lookup(name).name` and in the
    /// messages of its errors.
    pub fn name(self) -> &'static str {
        match self {
            Cjk::Cp932 => "cp932",
            Cjk::ShiftJis => "shift_jis",
            Cjk::Iso2022Jp => "iso2022_jp",
            Cjk::Gb2312 => "gb2312",
            Cjk::Johab => "johab",
        }
    }

    pub fn from_name(name: &str) -> Option<Cjk> {
        Some(match name {
            "cp932" => Cjk::Cp932,
            "shift_jis" => Cjk::ShiftJis,
            "iso2022_jp" => Cjk::Iso2022Jp,
            "gb2312" => Cjk::Gb2312,
            "johab" => Cjk::Johab,
            _ => return None,
        })
    }
}

/// The tables of one codec.
struct Table {
    name: String,
    /// What a single byte decodes to, or `LEAD` or `ILLEGAL`; unused for ISO-2022.
    single: [u16; 256],
    /// What a pair of bytes decodes to, indexed by `lead << 8 | trail`; `ILLEGAL` if nothing.
    pairs: Vec<u16>,
    /// The bytes of each code point that the encoder maps: one or two bytes.
    encode: HashMap<u32, (u8, [u8; 2])>,
}

impl Table {
    fn leads(&self, iso2022: bool) -> impl Iterator<Item = usize> + '_ {
        (0..256usize).filter(move |&b| if iso2022 { (0x20..0x80).contains(&b) } else { self.single[b] == LEAD })
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn u8(&mut self) -> u8 {
        self.pos += 1;
        self.data[self.pos - 1]
    }
    fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.u8(), self.u8()])
    }
    fn u32(&mut self) -> u32 {
        u32::from_le_bytes([self.u8(), self.u8(), self.u8(), self.u8()])
    }
}

/// The Shift_JIS bytes of a row and cell of JIS X 0208, as the encoder of CPython computes them.
fn sjis_position(c1: usize, c2: usize) -> usize {
    let t2 = if (c1 - 0x21) & 1 != 0 { 0x5E } else { 0 } + (c2 - 0x21);
    let t1 = (c1 - 0x21) >> 1;
    let b1 = if t1 < 0x1F { t1 + 0x81 } else { t1 + 0xC1 };
    let b2 = if t2 < 0x3F { t2 + 0x40 } else { t2 + 0x41 };
    b1 << 8 | b2
}

fn load() -> Vec<Table> {
    let raw = miniz_oxide::inflate::decompress_to_vec_zlib(BLOB).expect("the generated tables of the CJK codecs");
    let mut r = Reader { data: &raw, pos: 0 };
    assert_eq!(&raw[..4], b"CJK1");
    r.pos = 4;
    let count = r.u8() as usize;
    let mut tables: Vec<Table> = Vec::with_capacity(count);
    for _ in 0..count {
        let length = r.u8() as usize;
        let name = String::from_utf8(raw[r.pos..r.pos + length].to_vec()).unwrap();
        r.pos += length;
        let iso2022 = r.u8() == 1;
        let base = r.u8();
        let mut single = [ILLEGAL; 256];
        if !iso2022 {
            for s in single.iter_mut() {
                *s = r.u16();
            }
        }
        let mut pairs = vec![ILLEGAL; 0x10000];
        if base == 0xFF {
            for _ in 0..r.u16() {
                let lead = r.u8() as usize;
                let (lo, hi) = (r.u8() as usize, r.u8() as usize);
                for trail in lo..=hi {
                    pairs[lead << 8 | trail] = r.u16();
                }
            }
        } else {
            let base = &tables[base as usize];
            if iso2022 {
                for c1 in 0x21..0x7F {
                    for c2 in 0x21..0x7F {
                        pairs[c1 << 8 | c2] = base.pairs[sjis_position(c1, c2)];
                    }
                }
            } else {
                pairs.copy_from_slice(&base.pairs);
            }
            for _ in 0..r.u32() {
                let (lead, trail) = (r.u8() as usize, r.u8() as usize);
                pairs[lead << 8 | trail] = r.u16();
            }
        }
        let mut table = Table { name, single, pairs, encode: HashMap::new() };
        // Only the pairs of the lead bytes of this codec belong to it.
        let leads: Vec<usize> = table.leads(iso2022).collect();
        for lead in 0..256 {
            if !leads.contains(&lead) {
                table.pairs[lead << 8..(lead + 1) << 8].fill(ILLEGAL);
            }
        }
        if !iso2022 {
            for (b, &v) in table.single.iter().enumerate() {
                if v < LEAD {
                    table.encode.entry(v as u32).or_insert((1, [b as u8, 0]));
                }
            }
        }
        for &lead in &leads {
            for trail in 0..256 {
                let v = table.pairs[lead << 8 | trail];
                if v != ILLEGAL {
                    table.encode.entry(v as u32).or_insert((2, [lead as u8, trail as u8]));
                }
            }
        }
        for _ in 0..r.u32() {
            let cp = r.u32();
            match r.u8() {
                0 => {
                    table.encode.remove(&cp);
                }
                1 => {
                    table.encode.insert(cp, (1, [r.u8(), 0]));
                }
                _ => {
                    table.encode.insert(cp, (2, [r.u8(), r.u8()]));
                }
            }
        }
        tables.push(table);
    }
    tables
}

fn table(codec: Cjk) -> &'static Table {
    static TABLES: OnceLock<Vec<Table>> = OnceLock::new();
    let tables = TABLES.get_or_init(load);
    tables.iter().find(|t| t.name == codec.name()).expect("a codec of the generated tables")
}

pub fn decode(codec: Cjk, data: &[u8], handler: Handler) -> Result<Text> {
    match codec {
        Cjk::Iso2022Jp => decode_iso2022_jp(data, handler),
        _ => decode_dbcs(codec, data, handler),
    }
}

pub fn encode(codec: Cjk, text: &[u32], handler: Handler) -> Result<Vec<u8>> {
    let mut encoder = Encoder { codec, table: table(codec), out: Vec::with_capacity(text.len() * 2), g0: ASCII };
    encoder.run(text, handler)?;
    encoder.reset();
    Ok(encoder.out)
}

fn decode_dbcs(codec: Cjk, data: &[u8], handler: Handler) -> Result<Text> {
    let t = table(codec);
    let name = codec.name();
    let mut out = Vec::with_capacity(data.len());
    let mut k = 0;
    while k < data.len() {
        let b = data[k];
        let v = t.single[b as usize];
        if v < LEAD {
            out.push(v as u32);
            k += 1;
        } else if v == LEAD && k + 1 >= data.len() {
            k = decode_error(name, data, k, data.len(), INCOMPLETE_SEQUENCE, handler, &mut out)?;
        } else if v == LEAD && t.pairs[(b as usize) << 8 | data[k + 1] as usize] != ILLEGAL {
            out.push(t.pairs[(b as usize) << 8 | data[k + 1] as usize] as u32);
            k += 2;
        } else {
            k = decode_error(name, data, k, k + 1, ILLEGAL_SEQUENCE, handler, &mut out)?;
        }
    }
    Ok(out)
}

// ---- ISO-2022-JP, a port of the ISO-2022 state machine of CPython with the configuration of
// `iso2022_jp`: the designations JIS X 0208 (`ESC $ B`), JIS X 0201 Roman (`ESC ( J`) and JIS C
// 6226-1978 (`ESC $ @`, decoded as JIS X 0208), no shift functions, and the prefix `ESC & @`.

const ESC: u8 = 0x1B;
const LF: u8 = 0x0A;
const DBCS: u8 = 0x80;
const ASCII: u8 = b'B';
const JISX0201_R: u8 = b'J';
const JISX0208: u8 = b'B' | DBCS;
const JISX0208_O: u8 = b'@' | DBCS;
const MAX_ESCSEQLEN: usize = 16;

fn is_escend(c: u8) -> bool {
    c.is_ascii_uppercase() || c == b'@'
}

fn is_iso2022esc(c: u8) -> bool {
    matches!(c, b'(' | b')' | b'$' | b'.' | b'&')
}

/// How an escape sequence ends: designated, or an error of the multibyte codec.
enum Escape {
    Designated(usize),
    TooFew,
    Illegal(usize),
}

/// `iso2022processesc`: reads the escape sequence at the start of `buf` and designates the
/// character set that it names.
fn process_escape(buf: &[u8], g: &mut [u8; 2]) -> Escape {
    let mut esclen = 0;
    let mut i = 1;
    while i < MAX_ESCSEQLEN {
        if i >= buf.len() {
            return Escape::TooFew;
        }
        if is_escend(buf[i]) {
            esclen = i + 1;
            break;
        } else if i + 1 < buf.len() && buf[i] == b'&' && buf[i + 1] == b'@' {
            i += 2;
        }
        i += 1;
    }
    let (charset, designation) = match esclen {
        0 => return Escape::Illegal(1),
        3 => {
            if buf[1] == b'$' {
                (buf[2] | DBCS, 0)
            } else {
                match buf[1] {
                    b'(' => (buf[2], 0),
                    b')' => (buf[2], 1),
                    _ => return Escape::Illegal(3),
                }
            }
        }
        4 => {
            if buf[1] != b'$' {
                return Escape::Illegal(4);
            }
            match buf[2] {
                b'(' => (buf[3] | DBCS, 0),
                b')' => (buf[3] | DBCS, 1),
                _ => return Escape::Illegal(4),
            }
        }
        6 => {
            if buf[3] == ESC && buf[4] == b'$' && buf[5] == b'B' {
                (JISX0208, 0)
            } else {
                return Escape::Illegal(6);
            }
        }
        _ => return Escape::Illegal(esclen),
    };
    if charset != ASCII && !matches!(charset, JISX0208 | JISX0201_R | JISX0208_O) {
        return Escape::Illegal(esclen);
    }
    g[designation] = charset;
    Escape::Designated(esclen)
}

fn decode_iso2022_jp(data: &[u8], handler: Handler) -> Result<Text> {
    let t = table(Cjk::Iso2022Jp);
    let name = Cjk::Iso2022Jp.name();
    let mut out = Vec::with_capacity(data.len());
    // G0 and G1; G1 can be designated but is never invoked without the shift functions.
    let mut g = [ASCII, ASCII];
    let mut through = false;
    let mut k = 0;
    while k < data.len() {
        let c = data[k];
        if through {
            // An escape sequence that is not ISO-2022 passes through as Latin-1.
            out.push(c as u32);
            k += 1;
            if is_escend(c) {
                through = false;
            }
            continue;
        }
        match c {
            ESC => {
                if data.len() - k < 2 {
                    k = decode_error(name, data, k, data.len(), INCOMPLETE_SEQUENCE, handler, &mut out)?;
                } else if is_iso2022esc(data[k + 1]) {
                    k = match process_escape(&data[k..], &mut g) {
                        Escape::Designated(length) => k + length,
                        Escape::TooFew => {
                            decode_error(name, data, k, data.len(), INCOMPLETE_SEQUENCE, handler, &mut out)?
                        }
                        Escape::Illegal(size) => decode_error(name, data, k, k + size, ILLEGAL_SEQUENCE, handler, &mut out)?,
                    };
                } else {
                    out.push(ESC as u32);
                    through = true;
                    k += 1;
                }
            }
            LF => {
                out.push(LF as u32);
                k += 1;
            }
            _ if c < 0x20 => {
                out.push(c as u32);
                k += 1;
            }
            _ if c >= 0x80 => {
                k = decode_error(name, data, k, k + 1, ILLEGAL_SEQUENCE, handler, &mut out)?;
            }
            _ => match g[0] {
                ASCII => {
                    out.push(c as u32);
                    k += 1;
                }
                JISX0201_R => {
                    out.push(match c {
                        0x5C => 0xA5,
                        0x7E => 0x203E,
                        c => c as u32,
                    });
                    k += 1;
                }
                _ => {
                    if data.len() - k < 2 {
                        k = decode_error(name, data, k, data.len(), INCOMPLETE_SEQUENCE, handler, &mut out)?;
                    } else {
                        let v = t.pairs[(c as usize) << 8 | data[k + 1] as usize];
                        if v == ILLEGAL {
                            k = decode_error(name, data, k, k + 2, ILLEGAL_SEQUENCE, handler, &mut out)?;
                        } else {
                            out.push(v as u32);
                            k += 2;
                        }
                    }
                }
            },
        }
    }
    Ok(out)
}

/// The encoder of a codec with its state, which only ISO-2022 uses: the character set that is
/// designated to G0.
struct Encoder {
    codec: Cjk,
    table: &'static Table,
    out: Vec<u8>,
    g0: u8,
}

impl Encoder {
    /// Writes one character if the codec can encode it.
    fn put(&mut self, c: u32) -> bool {
        let iso2022 = self.codec == Cjk::Iso2022Jp;
        if iso2022 && c < 0x80 {
            if self.g0 != ASCII {
                self.out.extend_from_slice(&[ESC, b'(', b'B']);
                self.g0 = ASCII;
            }
            self.out.push(c as u8);
            return true;
        }
        let Some(&(length, bytes)) = self.table.encode.get(&c) else {
            return false;
        };
        if iso2022 {
            let (charset, escape): (u8, &[u8]) =
                if length == 2 { (JISX0208, &[ESC, b'$', b'B']) } else { (JISX0201_R, &[ESC, b'(', b'J']) };
            if self.g0 != charset {
                self.out.extend_from_slice(escape);
                self.g0 = charset;
            }
        }
        self.out.extend_from_slice(&bytes[..length as usize]);
        true
    }

    /// `multibytecodec_encode` without the final reset, as it encodes the text and, with the
    /// strict handler, the replacement that an error handler returns.
    fn run(&mut self, text: &[u32], handler: Handler) -> Result<()> {
        for (k, &c) in text.iter().enumerate() {
            if self.put(c) {
                continue;
            }
            match handler {
                Handler::Ignore => {}
                Handler::Replace => {
                    if !self.put(b'?' as u32) {
                        self.out.push(b'?');
                    }
                }
                _ => match encode_error(self.codec.name(), text, k, k + 1, ILLEGAL_SEQUENCE, handler)? {
                    Rescue::Bytes(bytes) => self.out.extend(bytes),
                    Rescue::Text(replacement) => {
                        if let Some(bad) = replacement.iter().position(|&r| !self.table_has(r)) {
                            return Err(Error::Value(encode_error_message(
                                self.codec.name(),
                                &replacement,
                                bad,
                                bad + 1,
                                ILLEGAL_SEQUENCE,
                            )));
                        }
                        self.run(&replacement, Handler::Strict)?;
                    }
                },
            }
        }
        Ok(())
    }

    fn table_has(&self, c: u32) -> bool {
        (self.codec == Cjk::Iso2022Jp && c < 0x80) || self.table.encode.contains_key(&c)
    }

    /// The reset of the encoder at the end of the text.
    fn reset(&mut self) {
        if self.g0 != ASCII {
            self.out.extend_from_slice(&[ESC, b'(', b'B']);
            self.g0 = ASCII;
        }
    }
}
