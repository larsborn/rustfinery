//! Python objects as they come out of the unmarshallers: values, their `repr`, `str`, equality,
//! hashing and the iteration order of sets, all as in CPython 3.13.

use std::cell::RefCell;
use std::rc::Rc;

use num_bigint::BigInt;
use num_traits::{ToPrimitive, Zero};

use crate::error::{Error, Result};

use super::code::Code;
use super::tables::NOT_PRINTABLE;

/// A Python object.
#[derive(Clone, Debug)]
pub enum Obj {
    None,
    /// The class `StopIteration`.
    StopIteration,
    Ellipsis,
    Bool(bool),
    Int(BigInt),
    /// `xdis.cross_types.LongTypeForPython3`: an integer whose `repr` has an `L` suffix.
    Long(BigInt),
    Float(f64),
    Complex(f64, f64),
    Bytes(Rc<Vec<u8>>),
    Str(Rc<str>),
    /// `xdis.cross_types.UnicodeForPython3`: a `str` subclass made from bytes; its string value
    /// is `str(bytes)`.
    Unicode2(Rc<Vec<u8>>),
    Tuple(Rc<Vec<Obj>>),
    List(Rc<RefCell<Vec<Obj>>>),
    /// A set; the items are in iteration order.
    Set(Rc<Vec<Obj>>),
    FrozenSet(Rc<Vec<Obj>>),
    Dict(Rc<RefCell<Vec<(Obj, Obj)>>>),
    Slice(Rc<(Obj, Obj, Obj)>),
    Code(Rc<Code>),
}

impl Obj {
    pub fn str(s: &str) -> Obj {
        Obj::Str(Rc::from(s))
    }

    pub fn bytes(b: &[u8]) -> Obj {
        Obj::Bytes(Rc::new(b.to_vec()))
    }

    pub fn tuple(items: Vec<Obj>) -> Obj {
        Obj::Tuple(Rc::new(items))
    }

    pub fn int(v: i64) -> Obj {
        Obj::Int(BigInt::from(v))
    }

    /// The name of the type, as in error messages.
    pub fn type_name(&self) -> &'static str {
        match self {
            Obj::None => "NoneType",
            Obj::StopIteration => "type",
            Obj::Ellipsis => "ellipsis",
            Obj::Bool(_) => "bool",
            Obj::Int(_) => "int",
            Obj::Long(_) => "LongTypeForPython3",
            Obj::Float(_) => "float",
            Obj::Complex(..) => "complex",
            Obj::Bytes(_) => "bytes",
            Obj::Str(_) => "str",
            Obj::Unicode2(_) => "UnicodeForPython3",
            Obj::Tuple(_) => "tuple",
            Obj::List(_) => "list",
            Obj::Set(_) => "set",
            Obj::FrozenSet(_) => "frozenset",
            Obj::Dict(_) => "dict",
            Obj::Slice(_) => "slice",
            Obj::Code(c) => c.class.name(),
        }
    }

    /// `isinstance(o, str)`.
    pub fn is_str(&self) -> bool {
        matches!(self, Obj::Str(_) | Obj::Unicode2(_))
    }

    /// `isinstance(o, int)`, which includes `bool`.
    pub fn is_int(&self) -> bool {
        matches!(self, Obj::Int(_) | Obj::Long(_) | Obj::Bool(_))
    }

    /// The integer value of an `int` instance.
    pub fn as_bigint(&self) -> Option<BigInt> {
        match self {
            Obj::Int(v) | Obj::Long(v) => Some(v.clone()),
            Obj::Bool(b) => Some(BigInt::from(*b as u8)),
            _ => None,
        }
    }

    /// The string data of a `str` instance: for `UnicodeForPython3`, this is `str(bytes)`.
    pub fn str_data(&self) -> Option<String> {
        match self {
            Obj::Str(s) => Some(s.to_string()),
            Obj::Unicode2(b) => Some(crate::value::bytes_repr(b)),
            _ => None,
        }
    }

    /// Items of a tuple or list.
    pub fn seq_items(&self) -> Option<Vec<Obj>> {
        match self {
            Obj::Tuple(t) => Some(t.as_ref().clone()),
            Obj::List(l) => Some(l.borrow().clone()),
            _ => None,
        }
    }

    pub fn truthy(&self) -> bool {
        match self {
            Obj::None => false,
            Obj::Bool(b) => *b,
            Obj::Int(v) | Obj::Long(v) => !v.is_zero(),
            Obj::Float(f) => *f != 0.0,
            Obj::Complex(a, b) => *a != 0.0 || *b != 0.0,
            Obj::Bytes(b) => !b.is_empty(),
            Obj::Str(s) => !s.is_empty(),
            Obj::Unicode2(_) => true,
            Obj::Tuple(t) => !t.is_empty(),
            Obj::List(l) => !l.borrow().is_empty(),
            Obj::Set(s) | Obj::FrozenSet(s) => !s.is_empty(),
            Obj::Dict(d) => !d.borrow().is_empty(),
            _ => true,
        }
    }

    /// Identity of objects that have one.
    fn ident(&self) -> Option<usize> {
        match self {
            Obj::List(l) => Some(Rc::as_ptr(l) as *const u8 as usize),
            Obj::Dict(d) => Some(Rc::as_ptr(d) as *const u8 as usize),
            Obj::Tuple(t) => Some(Rc::as_ptr(t) as *const u8 as usize),
            _ => None,
        }
    }
}

/// `str.isprintable` for one character.
pub fn is_printable(c: char) -> bool {
    let cp = c as u32;
    let k = NOT_PRINTABLE.partition_point(|&(_, hi)| hi < cp);
    !(k < NOT_PRINTABLE.len() && NOT_PRINTABLE[k].0 <= cp)
}

/// `repr` of a `str`.
pub fn str_repr(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    let mut out = String::with_capacity(s.len() + 2);
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7F => out.push_str(&format!("\\x{:02x}", c as u32)),
            c if (c as u32) < 0x7F => out.push(c),
            c if is_printable(c) => out.push(c),
            c => {
                let cp = c as u32;
                if cp <= 0xFF {
                    out.push_str(&format!("\\x{:02x}", cp));
                } else if cp <= 0xFFFF {
                    out.push_str(&format!("\\u{:04x}", cp));
                } else {
                    out.push_str(&format!("\\U{:08x}", cp));
                }
            }
        }
    }
    out.push(quote);
    out
}

/// `repr` of a float inside a complex number: no `.0` is added to integral values.
fn complex_part(f: f64) -> String {
    let r = crate::value::float_repr(f);
    match r.strip_suffix(".0") {
        Some(stripped) => stripped.to_string(),
        None => r,
    }
}

fn complex_repr(re: f64, im: f64) -> String {
    let imag = complex_part(im);
    if re == 0.0 && re.is_sign_positive() {
        return format!("{}j", imag);
    }
    let sign = if im.is_sign_negative() && !im.is_nan() { "" } else { "+" };
    format!("({}{}{}j)", complex_part(re), sign, imag)
}

/// The fake address that stands in for `id(obj)` in the representation of code objects. The
/// reference prints the memory address, which differs between runs.
pub fn fake_address(code: &Code) -> usize {
    0x1000 + 0x10 * (code as *const Code as usize & 0xFFFFF)
}

thread_local! {
    static REPR_STACK: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
}

/// `repr(obj)`.
pub fn repr(o: &Obj) -> String {
    match o {
        Obj::None => "None".into(),
        Obj::StopIteration => "<class 'StopIteration'>".into(),
        Obj::Ellipsis => "Ellipsis".into(),
        Obj::Bool(true) => "True".into(),
        Obj::Bool(false) => "False".into(),
        Obj::Int(v) => v.to_string(),
        Obj::Long(v) => format!("{}L", v),
        Obj::Float(f) => crate::value::float_repr(*f),
        Obj::Complex(re, im) => complex_repr(*re, *im),
        Obj::Bytes(b) => crate::value::bytes_repr(b),
        Obj::Str(s) => str_repr(s),
        Obj::Unicode2(b) => unicode2_repr(b),
        Obj::Code(c) => c.repr(),
        Obj::Slice(s) => format!("slice({}, {}, {})", repr(&s.0), repr(&s.1), repr(&s.2)),
        Obj::Set(items) => {
            if items.is_empty() {
                "set()".into()
            } else {
                format!("{{{}}}", join(items))
            }
        }
        Obj::FrozenSet(items) => {
            if items.is_empty() {
                "frozenset()".into()
            } else {
                format!("frozenset({{{}}})", join(items))
            }
        }
        Obj::Tuple(_) | Obj::List(_) | Obj::Dict(_) => {
            let id = o.ident().unwrap();
            let recursive = REPR_STACK.with(|s| s.borrow().contains(&id));
            if recursive {
                return match o {
                    Obj::Tuple(_) => "(...)".into(),
                    Obj::List(_) => "[...]".into(),
                    _ => "{...}".into(),
                };
            }
            REPR_STACK.with(|s| s.borrow_mut().push(id));
            let result = match o {
                Obj::Tuple(t) => match t.len() {
                    0 => "()".into(),
                    1 => format!("({},)", repr(&t[0])),
                    _ => format!("({})", join(t)),
                },
                Obj::List(l) => format!("[{}]", join(&l.borrow())),
                Obj::Dict(d) => {
                    let d = d.borrow();
                    let parts: Vec<String> = d.iter().map(|(k, v)| format!("{}: {}", repr(k), repr(v))).collect();
                    format!("{{{}}}", parts.join(", "))
                }
                _ => unreachable!(),
            };
            REPR_STACK.with(|s| s.borrow_mut().pop());
            result
        }
    }
}

fn join(items: &[Obj]) -> String {
    items.iter().map(repr).collect::<Vec<_>>().join(", ")
}

fn is_ascii_str(s: &str) -> bool {
    s.is_ascii()
}

/// `UnicodeForPython3.__repr__`.
fn unicode2_repr(value: &[u8]) -> String {
    match std::str::from_utf8(value) {
        Err(_) => {
            let r = crate::value::bytes_repr(value);
            format!("u'{}'", &r[1..])
        }
        Ok(s) if is_ascii_str(s) => format!("u'{}'", s),
        Ok(s) => {
            let stripped: String = s.chars().skip(2).collect();
            let cp: String = stripped
                .chars()
                .map(|c| if c.is_ascii() { c.to_string() } else { format!("{:#x}", c as u32) })
                .collect();
            format!("u'\\u{}'", cp)
        }
    }
}

/// `str(obj)`.
pub fn to_str(o: &Obj) -> String {
    match o {
        Obj::Str(s) => s.to_string(),
        Obj::Unicode2(b) => match std::str::from_utf8(b) {
            Ok(s) => s.to_string(),
            Err(_) => {
                let r = crate::value::bytes_repr(b);
                format!("u'{}'", &r[1..])
            }
        },
        Obj::Long(v) => format!("{}L", v),
        _ => repr(o),
    }
}

/// Numeric value used for equality across `bool`, `int`, `float` and `complex`.
enum Num {
    Int(BigInt),
    Float(f64),
    Complex(f64, f64),
}

fn num(o: &Obj) -> Option<Num> {
    match o {
        Obj::Bool(b) => Some(Num::Int(BigInt::from(*b as u8))),
        Obj::Int(v) | Obj::Long(v) => Some(Num::Int(v.clone())),
        Obj::Float(f) => Some(Num::Float(*f)),
        Obj::Complex(a, b) => Some(Num::Complex(*a, *b)),
        _ => None,
    }
}

fn int_eq_float(i: &BigInt, f: f64) -> bool {
    if !f.is_finite() || f.fract() != 0.0 {
        return false;
    }
    match BigInt::from_f64_exact(f) {
        Some(v) => &v == i,
        None => false,
    }
}

trait FromF64Exact {
    fn from_f64_exact(f: f64) -> Option<BigInt>;
}

impl FromF64Exact for BigInt {
    fn from_f64_exact(f: f64) -> Option<BigInt> {
        use num_traits::FromPrimitive;
        BigInt::from_f64(f)
    }
}

/// `a == b`.
pub fn py_eq(a: &Obj, b: &Obj) -> bool {
    if let (Some(x), Some(y)) = (num(a), num(b)) {
        return match (x, y) {
            (Num::Int(p), Num::Int(q)) => p == q,
            (Num::Int(p), Num::Float(f)) | (Num::Float(f), Num::Int(p)) => int_eq_float(&p, f),
            (Num::Float(f), Num::Float(g)) => f == g,
            (Num::Complex(r, i), Num::Complex(s, j)) => r == s && i == j,
            (Num::Complex(r, i), Num::Float(f)) | (Num::Float(f), Num::Complex(r, i)) => i == 0.0 && r == f,
            (Num::Complex(r, i), Num::Int(p)) | (Num::Int(p), Num::Complex(r, i)) => i == 0.0 && int_eq_float(&p, r),
        };
    }
    match (a, b) {
        (Obj::None, Obj::None) | (Obj::Ellipsis, Obj::Ellipsis) | (Obj::StopIteration, Obj::StopIteration) => true,
        (Obj::Bytes(x), Obj::Bytes(y)) => x == y,
        (Obj::Str(x), Obj::Str(y)) => x == y,
        (Obj::Unicode2(x), Obj::Unicode2(y)) => x == y,
        (Obj::Unicode2(x), Obj::Str(s)) | (Obj::Str(s), Obj::Unicode2(x)) => std::str::from_utf8(x) == Ok(s.as_ref()),
        (Obj::Tuple(x), Obj::Tuple(y)) => x.len() == y.len() && x.iter().zip(y.iter()).all(|(p, q)| py_eq(p, q)),
        (Obj::List(x), Obj::List(y)) => {
            if Rc::ptr_eq(x, y) {
                return true;
            }
            let (x, y) = (x.borrow(), y.borrow());
            x.len() == y.len() && x.iter().zip(y.iter()).all(|(p, q)| py_eq(p, q))
        }
        (Obj::Set(x) | Obj::FrozenSet(x), Obj::Set(y) | Obj::FrozenSet(y)) => {
            x.len() == y.len() && x.iter().all(|p| y.iter().any(|q| py_eq(p, q)))
        }
        (Obj::Dict(x), Obj::Dict(y)) => {
            if Rc::ptr_eq(x, y) {
                return true;
            }
            let (x, y) = (x.borrow(), y.borrow());
            x.len() == y.len()
                && x.iter().all(|(k, v)| y.iter().any(|(k2, v2)| py_eq(k, k2) && py_eq(v, v2)))
        }
        (Obj::Slice(x), Obj::Slice(y)) => py_eq(&x.0, &y.0) && py_eq(&x.1, &y.1) && py_eq(&x.2, &y.2),
        (Obj::Code(x), Obj::Code(y)) => Rc::ptr_eq(x, y),
        _ => false,
    }
}

/// The result of `hash(obj)`.
pub enum Hash {
    /// A hash that is the same in every run.
    Fixed(i64),
    /// A hash that depends on the process (string hashing, object identity).
    Random,
}

const MODULUS: u64 = (1 << 61) - 1;

fn hash_bigint(v: &BigInt) -> i64 {
    let (sign, digits) = v.to_u64_digits();
    // value mod 2**61-1, with 2**64 = 2**3 mod (2**61-1)
    let mut acc: u128 = 0;
    for d in digits.iter().rev() {
        acc = ((acc << 64) | *d as u128) % MODULUS as u128;
    }
    let mut h = acc as i64;
    if sign == num_bigint::Sign::Minus {
        h = -h;
    }
    if h == -1 {
        h = -2;
    }
    h
}

fn hash_float(f: f64) -> Hash {
    if f.is_nan() {
        return Hash::Random;
    }
    if f.is_infinite() {
        return Hash::Fixed(if f > 0.0 { 314159 } else { -314159 });
    }
    let (mut m, mut e) = frexp(f);
    let mut sign = 1i64;
    if m < 0.0 {
        sign = -1;
        m = -m;
    }
    let mut x: u64 = 0;
    while m != 0.0 {
        x = ((x << 28) & MODULUS) | x >> (61 - 28);
        m *= 268435456.0;
        e -= 28;
        let y = m as u64;
        m -= y as f64;
        x += y;
        if x >= MODULUS {
            x -= MODULUS;
        }
    }
    let e = if e >= 0 { e % 61 } else { 61 - 1 - ((-1 - e) % 61) };
    x = ((x << e) & MODULUS) | x >> (61 - e);
    let mut h = x as i64 * sign;
    if h == -1 {
        h = -2;
    }
    Hash::Fixed(h)
}

fn frexp(f: f64) -> (f64, i32) {
    if f == 0.0 || !f.is_finite() {
        return (f, 0);
    }
    let bits = f.to_bits();
    let exp = ((bits >> 52) & 0x7FF) as i32;
    if exp == 0 {
        let (m, e) = frexp(f * (1u64 << 54) as f64);
        return (m, e - 54);
    }
    let e = exp - 1022;
    let m = f64::from_bits((bits & !(0x7FFu64 << 52)) | (1022u64 << 52));
    (m, e)
}

/// `hash(obj)`; an error for unhashable objects.
pub fn py_hash(o: &Obj) -> Result<Hash> {
    Ok(match o {
        Obj::None => Hash::Fixed(0xFCA86420),
        Obj::Bool(b) => Hash::Fixed(*b as i64),
        Obj::Int(v) | Obj::Long(v) => Hash::Fixed(hash_bigint(v)),
        Obj::Float(f) => {
            if f.fract() == 0.0 && f.is_finite() {
                if let Some(v) = BigInt::from_f64_exact(*f) {
                    return Ok(Hash::Fixed(hash_bigint(&v)));
                }
            }
            hash_float(*f)
        }
        Obj::Complex(re, im) => {
            let (Hash::Fixed(a), Hash::Fixed(b)) = (py_hash(&Obj::Float(*re))?, py_hash(&Obj::Float(*im))?) else {
                return Ok(Hash::Random);
            };
            let mut h = (a as u64).wrapping_add((b as u64).wrapping_mul(1000003)) as i64;
            if h == -1 {
                h = -2;
            }
            Hash::Fixed(h)
        }
        Obj::Tuple(items) => {
            const P1: u64 = 11400714785074694791;
            const P2: u64 = 14029467366897019727;
            const P5: u64 = 2870177450012600261;
            let mut acc = P5;
            for item in items.iter() {
                let Hash::Fixed(lane) = py_hash(item)? else {
                    // still check the remaining items for hashability
                    for rest in items.iter() {
                        py_hash(rest)?;
                    }
                    return Ok(Hash::Random);
                };
                acc = acc.wrapping_add((lane as u64).wrapping_mul(P2));
                acc = acc.rotate_left(31);
                acc = acc.wrapping_mul(P1);
            }
            acc = acc.wrapping_add((items.len() as u64) ^ (P5 ^ 3527539));
            if acc == u64::MAX {
                Hash::Fixed(1546275796)
            } else {
                Hash::Fixed(acc as i64)
            }
        }
        Obj::List(_) | Obj::Dict(_) | Obj::Set(_) => {
            return Err(Error::Type(format!("unhashable type: '{}'", o.type_name())));
        }
        Obj::Slice(s) => {
            // slices are hashable since Python 3.12
            py_hash(&s.0)?;
            py_hash(&s.1)?;
            py_hash(&s.2)?;
            Hash::Random
        }
        Obj::FrozenSet(items) => {
            for item in items.iter() {
                py_hash(item)?;
            }
            Hash::Random
        }
        _ => Hash::Random,
    })
}

/// Builds a set the way CPython does by adding the items in order; the result is in iteration
/// order. The second value tells whether that order is the same in every run.
pub fn build_set(items: impl IntoIterator<Item = Obj>) -> Result<(Vec<Obj>, bool)> {
    const LINEAR_PROBES: usize = 9;
    struct Entry {
        key: Obj,
        hash: u64,
    }
    let mut table: Vec<Option<Entry>> = (0..8).map(|_| None).collect();
    let mut mask: usize = 7;
    let mut fill = 0usize;
    let mut deterministic = true;
    let mut order: Vec<Obj> = Vec::new();
    let mut random = 0u64;
    for key in items {
        let hash = match py_hash(&key)? {
            Hash::Fixed(h) => h as u64,
            Hash::Random => {
                deterministic = false;
                random = random.wrapping_add(0x9E3779B97F4A7C15);
                random
            }
        };
        if !deterministic {
            if !order.iter().any(|o| py_eq(o, &key)) {
                order.push(key.clone());
            }
            continue;
        }
        // set_add_entry
        let mut i = (hash as usize) & mask;
        let mut perturb = hash;
        let slot;
        'probe: loop {
            let probes = if i + LINEAR_PROBES <= mask { LINEAR_PROBES } else { 0 };
            let mut j = i;
            for _ in 0..=probes {
                match &table[j] {
                    None => {
                        slot = Some(j);
                        break 'probe;
                    }
                    Some(e) => {
                        if e.hash == hash && py_eq(&e.key, &key) {
                            slot = None;
                            break 'probe;
                        }
                    }
                }
                j += 1;
            }
            perturb >>= 5;
            i = (i.wrapping_mul(5).wrapping_add(1).wrapping_add(perturb as usize)) & mask;
        }
        order.push(key.clone());
        let Some(j) = slot else { continue };
        table[j] = Some(Entry { key, hash });
        fill += 1;
        if fill * 5 < mask * 3 {
            continue;
        }
        let used = fill;
        let minused = if used > 50000 { used * 2 } else { used * 4 };
        let mut newsize = 8usize;
        while newsize <= minused {
            newsize <<= 1;
        }
        let old = std::mem::replace(&mut table, (0..newsize).map(|_| None).collect());
        mask = newsize - 1;
        for e in old.into_iter().flatten() {
            let mut i = (e.hash as usize) & mask;
            let mut perturb = e.hash;
            loop {
                if table[i].is_none() {
                    break;
                }
                let mut found = None;
                if i + LINEAR_PROBES <= mask {
                    for j in 1..=LINEAR_PROBES {
                        if table[i + j].is_none() {
                            found = Some(i + j);
                            break;
                        }
                    }
                }
                if let Some(f) = found {
                    i = f;
                    break;
                }
                perturb >>= 5;
                i = (i.wrapping_mul(5).wrapping_add(1).wrapping_add(perturb as usize)) & mask;
            }
            table[i] = Some(e);
        }
    }
    if !deterministic {
        return Ok((order, false));
    }
    Ok((table.into_iter().flatten().map(|e| e.key).collect(), true))
}

/// `d[key] = value` for a dict that keeps insertion order.
pub fn dict_set(items: &mut Vec<(Obj, Obj)>, key: Obj, value: Obj) -> Result<()> {
    py_hash(&key)?;
    for (k, v) in items.iter_mut() {
        if py_eq(k, &key) {
            *v = value;
            return Ok(());
        }
    }
    items.push((key, value));
    Ok(())
}

/// Integer value as i64 if it fits.
pub fn small_int(o: &Obj) -> Option<i64> {
    o.as_bigint().and_then(|v| v.to_i64())
}
