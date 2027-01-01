//! The sections ID1, NAM and TIL and the structure `IdaInfo`, as far as python-idb parses them
//! when it opens a database. Nothing of their content reaches the output of the unit; what
//! matters is where python-idb fails.

use super::typeinf::{self, Def};
use super::{err, find_nul, pyslice, unpack_le, Kind, PyResult};

const PAGE_SIZE: u128 = 0x2000;

fn memory(size: u128) -> PyResult<()> {
    super::allocation(size)
}

/// `ID1.vsParse`
pub fn parse_id1(buf: &[u8], wordsize: usize) -> PyResult<()> {
    let sig = pyslice(buf, 0, 4);
    let (count, entry, start) = if sig == b"VA*\0" {
        unpack_le(buf, 4, 4)?;
        let count = unpack_le(buf, 8, 4)?;
        unpack_le(buf, 12, 4)?;
        let pages = unpack_le(buf, 16, 4)?;
        memory(PAGE_SIZE * pages as u128)?;
        (count, 2 * wordsize, 20)
    } else if sig == b"Va4\0" {
        let count = unpack_le(buf, 4, 2)?;
        let pages = unpack_le(buf, 6, 2)?;
        memory(PAGE_SIZE * pages as u128)?;
        (count, 3 * wordsize, 8)
    } else {
        return err(Kind::Value, "unsupported version");
    };
    // the segment bounds are numeric fields: the data has to hold all of them
    if start as u128 + count as u128 * entry as u128 > buf.len() as u128 {
        return err(Kind::Struct, "Failed to parse field `SegmentBounds`");
    }
    Ok(())
}

/// `NAM.vsParse`
pub fn parse_nam(buf: &[u8], wordsize: usize) -> PyResult<()> {
    for k in 0..4 {
        unpack_le(buf, 4 * k, 4)?;
    }
    let pages = unpack_le(buf, 16, 4)?;
    memory(PAGE_SIZE * pages as u128)?;
    unpack_le(buf, 20, wordsize)?;
    unpack_le(buf, 20 + wordsize as i128, 4)?;
    Ok(())
}

const TIL_ZIP: u64 = 0x0001;
const TIL_ESI: u64 = 0x0004;
const TIL_ORD: u64 = 0x0010;
const TIL_SLD: u64 = 0x0100;

/// The parsed TIL section.
pub struct Til {
    pub format: u64,
    pub flags: u64,
    pub size_e: u64,
    pub syms: Vec<Def>,
    pub types: Vec<Def>,
    pub macros: Vec<Def>,
}

/// A vstruct parse position: numeric fields fail beyond the end, byte fields are cut.
struct Reader<'a> {
    buf: &'a [u8],
    off: i128,
}

impl<'a> Reader<'a> {
    fn num(&mut self, n: usize) -> PyResult<u64> {
        let v = unpack_le(self.buf, self.off, n)?;
        self.off += n as i128;
        Ok(v)
    }

    fn bytes(&mut self, n: u64) -> &'a [u8] {
        let b = pyslice(self.buf, self.off, self.off + n as i128);
        self.off += n as i128;
        b
    }

    /// `v_zstr` and its relatives: up to the next NUL byte, which is consumed.
    fn zstr(&mut self) -> PyResult<&'a [u8]> {
        let start = self.off.max(0) as usize;
        let Some(nul) = (if self.off < 0 { None } else { find_nul(self.buf, start) }) else {
            return err(Kind::Exception, "v_zstr found no NULL terminator!");
        };
        self.off = nul as i128 + 1;
        Ok(&self.buf[start..nul])
    }
}

impl Til {
    /// `TIL.vsParse`, including the deserialisation of the symbols and types.
    pub fn parse(buf: &[u8]) -> PyResult<Til> {
        let mut r = Reader { buf, off: 6 };
        let format = r.num(4)?;
        let flags = r.num(4)?;
        let title = r.num(1)?;
        r.bytes(title);
        let base = r.num(1)?;
        r.bytes(base);
        let mut size_e = 0;
        for k in 0..6 {
            let v = r.num(1)?;
            if k == 4 {
                size_e = v;
            }
        }
        if flags & TIL_ESI != 0 {
            for _ in 0..3 {
                r.num(1)?;
            }
        }
        if flags & TIL_SLD != 0 {
            r.num(1)?;
        }
        let syms = bucket(&mut r, flags, format)?;
        if flags & TIL_ORD != 0 {
            r.num(4)?;
        }
        let mut types = bucket(&mut r, flags, format)?;
        let macros = bucket(&mut r, flags, format)?;
        types.sort_by_key(|d| d.ordinal);
        let til = Til { format, flags, size_e, syms, types, macros };
        typeinf::deserialize(&til)?;
        Ok(til)
    }
}

/// `TILBucket.vsParse`
fn bucket(r: &mut Reader<'_>, flags: u64, format: u64) -> PyResult<Vec<Def>> {
    let ndefs = r.num(4)?;
    let size = r.num(4)?;
    let zip = flags & TIL_ZIP != 0;
    let csize = if zip { Some(r.num(4)?) } else { None };
    let length = csize.unwrap_or(size);
    memory(length as u128)?;
    let raw = r.bytes(length);
    let data: Vec<u8> = match csize {
        Some(csize) => {
            let Some(plain) = crate::image::inflate::zlib_decompress(raw) else {
                return err(Kind::Zlib, "Error -3 while decompressing data");
            };
            // vsSetField("buf", buf) on a v_bytes field of length csize
            if plain.len() as u64 != csize {
                return err(Kind::Exception, "v_bytes field set to wrong length!");
            }
            plain
        }
        None => raw.to_vec(),
    };
    let mut defs = Vec::new();
    let mut d = Reader { buf: &data, off: 0 };
    for _ in 0..ndefs {
        defs.push(type_info(&mut d, format)?);
    }
    Ok(defs)
}

/// `TILTypeInfo.vsParse`
fn type_info(r: &mut Reader<'_>, format: u64) -> PyResult<Def> {
    let mut flags = r.num(4)?;
    if format < 0x12 {
        flags &= 0x7FFFFFFF;
    }
    let wide = flags >> 31 != 0;
    if flags != 0x7FFFFFFF && flags != 0xFFFFFFFF {
        return err(Kind::Exception, format!("unsupported format {}", flags));
    }
    let name = r.zstr()?.to_vec();
    let ordinal = r.num(if wide { 8 } else { 4 })?;
    let type_info = r.zstr()?.to_vec();
    r.zstr()?;
    let fields_buf = r.zstr()?.to_vec();
    let fieldcmts = r.zstr()?.to_vec();
    r.num(1)?;
    Ok(Def::new(name, ordinal, type_info, fields_buf, fieldcmts))
}

/// `IdaInfo.vsParse` through `idb.analysis.Reader`.
pub fn check_idainfo(buf: &[u8], wordsize: usize) -> PyResult<()> {
    let mut r = typeinf::TypeString::new(buf);
    let utf8 = |b: &[u8]| -> PyResult<()> {
        if std::str::from_utf8(b).is_err() {
            return err(Kind::UnicodeDecode, "'utf-8' codec can't decode bytes");
        }
        Ok(())
    };
    let tag = r.read(3)?.to_vec();
    utf8(&tag)?;
    let lower = tag == b"ida";
    if lower {
        r.read(1)?;
    } else if tag != b"IDA" {
        return err(Kind::NotImplemented, "raise unknown database tag");
    }
    let version = u16::from_le_bytes(r.read(2)?.try_into().unwrap());
    let procname_size = if version >= 700 && !lower { Some(r.read(1)?[0] as i128) } else { None };
    let n = procname_size.unwrap_or(if version < 700 { 8 } else { 16 });
    let p = r.read(n)?.to_vec();
    utf8(&p)?;
    let w = wordsize as i128;
    if version < 700 {
        // lflags .. maxref
        for n in [1, 1, 2, w, w, 2, 2, w, 2, w, w, w, w, w, w, w, w, w] {
            r.read(n)?;
        }
        for _ in 0..8 {
            r.read(1)?;
        }
        r.seek(1)?;
        for _ in 0..8 {
            r.read(1)?;
        }
        for n in [w, 1, 2, 1, 1, 1, 1, 1, 1, 1, 16, w, 1] {
            r.read(n)?;
        }
        r.seek(2)?;
        for n in [1, 1, 1, 1, 1, w, w, w, w, w, w, w, 2, 2, 2, 2] {
            r.read(n)?;
        }
        let lprefix = r.read(16)?.to_vec();
        utf8(&lprefix)?;
        for _ in 0..10 {
            r.read(1)?;
        }
        if buf.len() < 193 {
            return Ok(());
        }
        r.read(4)?;
        r.read(1)?;
        r.seek(4)?;
        let abiname = r.read(16)?.to_vec();
        utf8(&abiname)?;
        r.read(4)?;
        r.read(1)?;
        return Ok(());
    }
    let packed = !lower;
    // the readers u8, u16, u32 and word: packed variants for the tag 'IDA'
    let u8_ = |r: &mut typeinf::TypeString| -> PyResult<()> { r.read(1).map(|_| ()) };
    let rd16 = |r: &mut typeinf::TypeString| -> PyResult<()> {
        if !packed {
            return r.read(2).map(|_| ());
        }
        let v = r.read(1)?[0];
        if v == 0xFF {
            r.read(2)?;
        } else if v & 0x80 != 0 {
            r.read(1)?;
        }
        Ok(())
    };
    let rd32 = |r: &mut typeinf::TypeString| -> PyResult<()> {
        if !packed {
            return r.read(4).map(|_| ());
        }
        let v = r.read(1)?[0];
        if v == 0xFF {
            r.read(4)?;
        } else if v & 0xC0 == 0xC0 {
            r.read(1)?;
            r.read(1)?;
            r.read(1)?;
        } else if v & 0x80 != 0 {
            r.read(1)?;
        }
        Ok(())
    };
    let word = |r: &mut typeinf::TypeString| -> PyResult<()> {
        if !packed {
            return r.read(wordsize as i128).map(|_| ());
        }
        rd32(r)?;
        if wordsize == 8 {
            rd32(r)?;
        }
        Ok(())
    };
    rd16(&mut r)?;
    rd32(&mut r)?;
    rd32(&mut r)?;
    rd16(&mut r)?;
    rd16(&mut r)?;
    rd16(&mut r)?;
    u8_(&mut r)?;
    u8_(&mut r)?;
    rd32(&mut r)?;
    rd32(&mut r)?;
    for _ in 0..17 {
        word(&mut r)?;
    }
    for _ in 0..4 {
        u8_(&mut r)?;
    }
    rd16(&mut r)?;
    if lower {
        r.seek(17)?;
    }
    u8_(&mut r)?;
    rd32(&mut r)?;
    rd32(&mut r)?;
    for _ in 0..4 {
        u8_(&mut r)?;
    }
    rd16(&mut r)?;
    rd16(&mut r)?;
    rd32(&mut r)?;
    u8_(&mut r)?;
    u8_(&mut r)?;
    rd16(&mut r)?;
    for _ in 0..4 {
        u8_(&mut r)?;
    }
    rd32(&mut r)?;
    let pref_size = r.read(1)?[0] as i128;
    let pref = r.read(if lower { 16 } else { pref_size })?.to_vec();
    utf8(&pref)?;
    word(&mut r)?;
    word(&mut r)?;
    for _ in 0..10 {
        u8_(&mut r)?;
    }
    rd32(&mut r)?;
    rd32(&mut r)?;
    Ok(())
}
