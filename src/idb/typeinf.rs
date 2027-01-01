//! The type deserialisation of `idb.typeinf`, which python-idb runs for every symbol and type of
//! the TIL section when it opens a database. Its results never reach the unit, but its failures
//! do: `TILTypeInfo.deserialize` catches `OverflowError` only, every other exception aborts the
//! parse. The port therefore follows the control flow of the Python deserialisers exactly and
//! keeps only what decides that flow (base types and typedef targets).

use std::cell::RefCell;

use super::sections::Til;
use super::{err, pyslice, Kind, PyResult};

/// Python frames that are on the stack when python-idb deserialises the first type, as measured
/// with `conformance/tools/ask.py`; the recursion limit of Python is 1000.
const FRAME_BASE: i64 = 13;
const FRAME_LIMIT: i64 = 1000;

const RESERVED_BYTE: u8 = 0xFF;
const TAH_BYTE: u8 = 0xFE;
const FAH_BYTE: u8 = 0xFF;
const TAH_HASATTRS: i64 = 0x10;
const TAFLD_BASECLASS: i64 = 0x20;
const TAENUM_64BIT: i64 = 0x20;
const BTE_BITFIELD: u8 = 0x10;

fn base_type(t: u8) -> u8 {
    t & 0x0F
}

fn type_flags(t: u8) -> u8 {
    t & 0x30
}

fn full_type(t: u8) -> u8 {
    t & 0x3F
}

fn is_typedef(t: u8) -> bool {
    full_type(t) == 0x3D
}

fn is_void(t: u8) -> bool {
    full_type(t) == 0x01
}

fn is_sdacl_byte(t: u8) -> bool {
    ((t & !0x30) ^ 0xC0) <= 0x01
}

fn is_cc_spoiled(cm: u8) -> bool {
    cm & 0xF0 == 0xA0
}

fn is_special_pe(cc: u8) -> bool {
    matches!(cc & 0xF0, 0xF0 | 0xE0 | 0xD0)
}

fn is_voidarg(cc: u8) -> bool {
    cc & 0xF0 == 0x20
}

/// `idb.typeinf.TypeString`. Nested type strings (`ref()`) propagate every seek to their parent,
/// which makes them one cursor over the same bytes; the nesting depth is kept for the count of
/// Python frames that a seek takes.
pub struct TypeString<'a> {
    buf: &'a [u8],
    pos: i128,
    chain: i64,
    frames: i64,
}

impl<'a> TypeString<'a> {
    pub fn new(buf: &'a [u8]) -> TypeString<'a> {
        TypeString { buf, pos: 0, chain: 0, frames: 0 }
    }

    fn frame(&self, extra: i64) -> PyResult<()> {
        if self.frames + extra + self.chain > FRAME_LIMIT {
            return err(Kind::Recursion, "maximum recursion depth exceeded");
        }
        Ok(())
    }

    pub fn seek(&mut self, n: i128) -> PyResult<()> {
        self.frame(1)?;
        self.pos += n;
        if self.pos > self.buf.len() as i128 || self.pos < 0 {
            return err(Kind::Overflow, format!("at offset {}", self.pos));
        }
        Ok(())
    }

    pub fn read(&mut self, n: i128) -> PyResult<&'a [u8]> {
        let value = pyslice(self.buf, self.pos, self.pos + n);
        self.frames += 1;
        let result = self.seek(n);
        self.frames -= 1;
        result.map(|_| value)
    }

    fn peek_u8(&self) -> PyResult<u8> {
        let b = pyslice(self.buf, self.pos, self.pos + 1);
        if b.len() != 1 {
            return err(Kind::Struct, "unpack requires a buffer of 1 bytes");
        }
        Ok(b[0])
    }

    fn u8(&mut self) -> PyResult<u8> {
        self.frames += 1;
        let b = self.read(1);
        self.frames -= 1;
        let b = b?;
        if b.len() != 1 {
            return err(Kind::Struct, "unpack requires a buffer of 1 bytes");
        }
        Ok(b[0])
    }

    fn has_next(&self) -> bool {
        self.pos < self.buf.len() as i128
    }

    fn dt(&mut self) -> PyResult<i64> {
        self.frames += 1;
        let r = (|| {
            let mut val = self.u8()? as i64;
            if val & 0x80 != 0 {
                val = (val & 0x7F) | ((self.u8()? as i64) << 7);
            }
            Ok(val - 1)
        })();
        self.frames -= 1;
        r
    }

    /// `de()`: an unbounded integer in Python; it saturates here, which no caller can tell apart.
    fn de(&mut self) -> PyResult<u128> {
        self.frames += 1;
        let r = (|| {
            let mut val: u128 = 0;
            loop {
                let hi = if val > u128::MAX >> 7 { u128::MAX } else { val << 6 };
                let b = self.u8()?;
                if b & 0x80 == 0 {
                    return Ok(((b & 0x3F) as u128) | hi);
                }
                let lo = if hi == u128::MAX { u128::MAX } else { hi.saturating_mul(2) };
                val = lo | (b & 0x7F) as u128;
            }
        })();
        self.frames -= 1;
        r
    }

    fn da(&mut self) -> PyResult<()> {
        let mut a = 0;
        let mut b = 0;
        loop {
            let typ = self.peek_u8()?;
            if typ & 0x80 == 0 {
                return Ok(());
            }
            self.seek(1)?;
            b += 1;
            if b >= 4 {
                self.peek_u8()?;
                self.u8()?;
                loop {
                    let y = self.peek_u8()?;
                    if y & 0x80 == 0 {
                        break;
                    }
                    self.seek(1)?;
                    a += 1;
                    if a >= 4 {
                        return Ok(());
                    }
                }
            }
        }
    }

    fn pbytes(&mut self) -> PyResult<&'a [u8]> {
        self.frames += 1;
        let r = (|| {
            let length = self.dt()?;
            self.read(length as i128)
        })();
        self.frames -= 1;
        r
    }

    fn pstring(&mut self) -> PyResult<()> {
        let b = self.pbytes()?;
        if !b.is_ascii() {
            return err(Kind::UnicodeDecode, "'ascii' codec can't decode byte");
        }
        Ok(())
    }

    fn type_attr(&mut self) -> PyResult<i64> {
        self.frames += 1;
        let r = (|| {
            let mut val: i64 = 0;
            let tah = self.u8()?;
            let tmp = (((tah & 1) | ((tah >> 3) & 6)) + 1) as i64;
            if tah == TAH_BYTE || tmp == 8 {
                if tmp == 8 {
                    val = tmp;
                }
                let mut shift = 0u32;
                loop {
                    let next = self.u8()?;
                    if next == 0 {
                        return err(Kind::Value, "type_attr(): failed to parse");
                    }
                    if shift < 56 {
                        val |= ((next & 0x7F) as i64) << shift;
                    }
                    if next & 0x80 == 0 {
                        break;
                    }
                    shift += 7;
                }
            }
            if val & TAH_HASATTRS != 0 {
                val = self.dt()?;
                for _ in 0..val.max(0) {
                    self.pstring()?;
                    let skip = self.dt()?;
                    self.seek(skip as i128)?;
                }
            }
            Ok(val)
        })();
        self.frames -= 1;
        r
    }

    fn tah_attr(&mut self) -> PyResult<i64> {
        if self.has_next() && self.peek_u8()? == TAH_BYTE {
            self.frames += 1;
            let r = self.type_attr();
            self.frames -= 1;
            return r;
        }
        Ok(0)
    }

    fn sdacl_attr(&mut self) -> PyResult<i64> {
        if self.has_next() && is_sdacl_byte(self.peek_u8()?) {
            self.frames += 1;
            let r = self.type_attr();
            self.frames -= 1;
            return r;
        }
        Ok(0)
    }
}

/// The target of a typedef.
#[derive(Debug, Clone)]
pub struct Typedef {
    pub ordref: bool,
    pub ordinal: u128,
    pub name: Vec<u8>,
}

/// What remains of a `TInfo`: its base type and, for typedefs, the target.
#[derive(Debug, Clone)]
pub struct TInfo {
    pub base: u8,
    pub typedef: Option<Typedef>,
}

/// The attribute `type` of a `TILTypeInfo`.
#[derive(Debug, Clone)]
pub enum DefType {
    /// Not deserialised yet: reading the attribute raises `AttributeError`.
    Missing,
    /// `ErrorTInfo`, after an `OverflowError`.
    Error,
    Ok(TInfo),
}

/// `TILTypeInfo`
#[derive(Debug)]
pub struct Def {
    pub name: Vec<u8>,
    pub ordinal: u64,
    pub type_info: Vec<u8>,
    pub fields_buf: Vec<u8>,
    pub fieldcmts: Vec<u8>,
    pub ty: RefCell<DefType>,
}

impl Def {
    pub fn new(name: Vec<u8>, ordinal: u64, type_info: Vec<u8>, fields_buf: Vec<u8>, fieldcmts: Vec<u8>) -> Def {
        Def { name, ordinal, type_info, fields_buf, fieldcmts, ty: RefCell::new(DefType::Missing) }
    }

    /// The number of entries of `TILTypeInfo.fields`.
    fn field_count(&self) -> PyResult<usize> {
        let buf = &self.fields_buf;
        let mut pos = 0usize;
        let mut count = 0;
        while pos < buf.len() {
            let length = buf[pos] as usize;
            let field = pyslice(buf, pos as i128 + 1, (pos + length) as i128);
            if !field.is_ascii() {
                return err(Kind::UnicodeDecode, "'ascii' codec can't decode byte");
            }
            if !field.is_empty() {
                count += 1;
            }
            if length == 0 {
                return err(Kind::Hang, "a field of length zero makes python-idb loop forever");
            }
            pos += length;
        }
        Ok(count)
    }
}

struct Ctx<'t> {
    til: &'t Til,
}

impl<'t> Ctx<'t> {
    /// `TInfo.get_next_tinfo` for a typedef: the type of the target in the bucket `types`.
    fn next(&self, t: &Typedef) -> PyResult<Option<TInfo>> {
        let types = &self.til.types;
        let target = if t.ordref {
            // ordinal_defs = {i.ordinal: i for i in self.defs}: the last one wins
            types.iter().rev().find(|d| d.ordinal as u128 == t.ordinal)
        } else if types.is_empty() {
            None
        } else {
            types.iter().find(|d| d.name == t.name)
        };
        let Some(def) = target else {
            return Ok(Some(TInfo { base: 0, typedef: None }));
        };
        match &*def.ty.borrow() {
            DefType::Missing => err(Kind::Attribute, "TILTypeInfo has no attribute type"),
            DefType::Error => Ok(None),
            DefType::Ok(info) => Ok(Some(info.clone())),
        }
    }

    /// `TInfo.get_realtype()`
    fn realtype(&self, t: &TInfo) -> PyResult<u8> {
        let Some(td) = &t.typedef else { return Ok(t.base) };
        if !is_typedef(t.base) {
            return Ok(t.base);
        }
        let mut current = self.next(td)?;
        let mut steps = 0usize;
        loop {
            let Some(info) = current else {
                return err(Kind::Attribute, "'ErrorTInfo' object has no attribute 'is_decl_typedef'");
            };
            match &info.typedef {
                Some(td) if is_typedef(info.base) => {
                    steps += 1;
                    if steps > self.til.types.len() + 1 {
                        return err(Kind::Hang, "the typedefs form a cycle; python-idb loops forever");
                    }
                    current = self.next(td)?;
                }
                _ => return Ok(info.base),
            }
        }
    }

    /// `create_tinfo`
    fn create(&self, ts: &mut TypeString, fields: Option<usize>, cmts: Option<usize>) -> PyResult<TInfo> {
        ts.frame(0)?;
        let typ = ts.peek_u8()?;
        if base_type(typ) <= 0x09 || base_type(typ) == 0x0F {
            ts.frames += 1;
            let r = ts.seek(1);
            ts.frames -= 1;
            r?;
            return Ok(TInfo { base: typ, typedef: None });
        }
        ts.frames += 1;
        let r = self.details(ts, typ, fields, cmts);
        ts.frames -= 1;
        Ok(TInfo { base: typ, typedef: r? })
    }

    /// `create_tinfo(til, ts.ref(), ...)`: one more level of nesting.
    fn nested(&self, ts: &mut TypeString, fields: Option<usize>, cmts: Option<usize>) -> PyResult<TInfo> {
        ts.frames += 1;
        ts.chain += 1;
        let r = self.create(ts, fields, cmts);
        ts.chain -= 1;
        ts.frames -= 1;
        r
    }

    fn details(&self, ts: &mut TypeString, typ: u8, fields: Option<usize>, cmts: Option<usize>) -> PyResult<Option<Typedef>> {
        match base_type(typ) {
            0x0A => {
                // PointerTypeData
                let t = ts.u8()?;
                if type_flags(t) == 0x30 {
                    if ts.u8()? == RESERVED_BYTE {
                        self.nested(ts, None, None)?;
                    } else {
                        ts.u8()?;
                    }
                }
                ts.tah_attr()?;
                self.nested(ts, fields, cmts)?;
                Ok(None)
            }
            0x0C => {
                self.func(ts, fields, cmts)?;
                Ok(None)
            }
            0x0B => {
                // ArrayTypeData
                let t = ts.u8()?;
                if type_flags(t) & 0x10 != 0 {
                    ts.dt()?;
                } else {
                    ts.da()?;
                }
                ts.tah_attr()?;
                self.nested(ts, fields, cmts)?;
                Ok(None)
            }
            0x0D if is_typedef(typ) => self.typedef(ts).map(Some),
            0x0D if type_flags(typ) <= 0x10 => {
                self.udt(ts, typ, fields, cmts)?;
                Ok(None)
            }
            0x0D => {
                self.enumeration(ts, fields)?;
                Ok(None)
            }
            _ => {
                // BitfieldTypeData
                ts.u8()?;
                ts.dt()?;
                ts.tah_attr()?;
                Ok(None)
            }
        }
    }

    fn func(&self, ts: &mut TypeString, fields: Option<usize>, cmts: Option<usize>) -> PyResult<()> {
        ts.u8()?;
        let mut cm = ts.peek_u8()?;
        while is_cc_spoiled(cm) {
            ts.seek(1)?;
            let nspoiled = cm & 0x0F;
            if nspoiled == 15 {
                ts.u8()?;
            } else if nspoiled > 0 {
                return err(Kind::Attribute, "'TypeString' object has no attribute 'read_db'");
            }
            cm = ts.peek_u8()?;
        }
        let cc = ts.u8()?;
        ts.tah_attr()?;
        let rettype = self.nested(ts, fields, cmts)?;
        if is_special_pe(cc) && !is_void(self.realtype(&rettype)?) {
            self.argloc(ts)?;
        }
        if is_voidarg(cc) {
            return Ok(());
        }
        let n = ts.dt()?;
        for _ in 0..n.max(0) {
            if ts.has_next() && ts.peek_u8()? == FAH_BYTE {
                ts.seek(1)?;
                ts.de()?;
            }
            self.nested(ts, fields, cmts)?;
            if is_special_pe(cc) {
                self.argloc(ts)?;
            }
        }
        Ok(())
    }

    /// `FuncTypeData.deserialize_argloc(ts.ref())`
    fn argloc(&self, ts: &mut TypeString) -> PyResult<()> {
        ts.frames += 2;
        ts.chain += 1;
        let r = (|| {
            let t = ts.u8()?;
            if t == 0xFF {
                let typ = ts.dt()?;
                match typ & 0xF {
                    1 | 6 => {
                        ts.de()?;
                    }
                    2 => {
                        for _ in 0..((typ >> 5) & 7) {
                            ts.dt()?;
                            ts.dt()?;
                            ts.dt()?;
                        }
                    }
                    3 => {
                        ts.dt()?;
                        return err(Kind::Type, "unsupported operand type(s) for <<: 'method' and 'int'");
                    }
                    4 => {
                        ts.dt()?;
                    }
                    5 => {
                        ts.dt()?;
                        ts.de()?;
                    }
                    7 => return err(Kind::NotImplemented, ""),
                    _ => {}
                }
            } else if t > 0x80 {
                ts.u8()?;
            }
            Ok(())
        })();
        ts.chain -= 1;
        ts.frames -= 2;
        r
    }

    fn typedef(&self, ts: &mut TypeString) -> PyResult<Typedef> {
        ts.u8()?;
        let buf = ts.pbytes()?;
        if let Some(rest) = buf.strip_prefix(b"#") {
            let mut sub = TypeString { buf: rest, pos: 0, chain: 0, frames: ts.frames + ts.chain + 1 };
            let ordinal = sub.de()?;
            Ok(Typedef { ordref: true, ordinal, name: Vec::new() })
        } else {
            if !buf.is_ascii() {
                return err(Kind::UnicodeDecode, "'ascii' codec can't decode byte");
            }
            Ok(Typedef { ordref: false, ordinal: 0, name: buf.to_vec() })
        }
    }

    /// `create_ref(til, type_info)`
    fn create_ref(&self, ts: &TypeString, info: &[u8]) -> PyResult<()> {
        let mut buf = Vec::new();
        if !info.starts_with(b"=") {
            let n = info.len();
            if n > 0x7FFE {
                return err(Kind::Value, "Value too high for append_dt");
            }
            let lo = n + 1;
            let mut hi = n + 1;
            buf.push(b'=');
            if lo > 127 {
                buf.push((lo & 0x7F | 0x80) as u8);
                hi = (lo >> 7) & 0xFF;
            }
            buf.push(hi as u8);
        }
        buf.extend_from_slice(info);
        let mut sub = TypeString { buf: &buf, pos: 0, chain: 0, frames: ts.frames + ts.chain + 2 };
        self.create(&mut sub, None, None)?;
        Ok(())
    }

    fn udt(&self, ts: &mut TypeString, typ: u8, fields: Option<usize>, cmts: Option<usize>) -> PyResult<()> {
        let is_union = full_type(typ) == 0x1D;
        ts.u8()?;
        let dt = ts.dt()?;
        if dt == 0 {
            let info = ts.pbytes()?;
            self.create_ref(ts, info)?;
            ts.sdacl_attr()?;
            return Ok(());
        }
        let n: i128 = if dt == 0x7FFE { ts.de()?.min(i128::MAX as u128) as i128 } else { dt as i128 };
        let member_cnt = n >> 3;
        ts.sdacl_attr()?;
        let mut field_i: usize = 0;
        let mut i: i128 = 0;
        while i < member_cnt {
            self.nested(ts, fields, cmts)?;
            let attr = if is_union { 0 } else { ts.sdacl_attr()? };
            if attr & TAFLD_BASECLASS == 0 {
                if fields.is_none() {
                    return err(Kind::Type, "object of type 'NoneType' has no len()");
                }
                let Some(cmts) = cmts else {
                    return err(Kind::Type, "object of type 'NoneType' has no len()");
                };
                if n < cmts as i128 && field_i >= cmts {
                    return err(Kind::Index, "index out of range");
                }
                field_i += 1;
            }
            i += 1;
        }
        Ok(())
    }

    fn enumeration(&self, ts: &mut TypeString, fields: Option<usize>) -> PyResult<()> {
        ts.u8()?;
        let dt = ts.dt()?;
        if dt == 0 {
            let info = ts.pbytes()?;
            self.create_ref(ts, info)?;
            ts.sdacl_attr()?;
            return Ok(());
        }
        let n: u128 = if dt == 0x7FFE { ts.de()? } else if dt < 0 { 0 } else { dt as u128 };
        let bits = ts.tah_attr()?;
        let bte = ts.u8()?;
        let mut i: u128 = 0;
        while i < n {
            ts.de()?;
            if bits & TAENUM_64BIT != 0 {
                ts.de()?;
            }
            if bte & BTE_BITFIELD != 0 {
                ts.dt()?;
            }
            match fields {
                None => return err(Kind::Type, "'NoneType' object is not subscriptable"),
                Some(count) if i >= count as u128 => return err(Kind::Index, "list index out of range"),
                _ => {}
            }
            i += 1;
        }
        Ok(())
    }
}

/// `TIL.deserialize_bucket` for the symbols and then the types.
pub fn deserialize(til: &Til) -> PyResult<()> {
    let ctx = Ctx { til };
    for def in til.syms.iter().chain(til.types.iter()) {
        let fields = def.field_count()?;
        let mut ts = TypeString { buf: &def.type_info, pos: 0, chain: 0, frames: FRAME_BASE };
        let ty = match ctx.create(&mut ts, Some(fields), Some(def.fieldcmts.len())) {
            Ok(info) => DefType::Ok(info),
            Err(e) if e.is(Kind::Overflow) => DefType::Error,
            Err(e) => return Err(e),
        };
        *def.ty.borrow_mut() = ty;
    }
    Ok(())
}
