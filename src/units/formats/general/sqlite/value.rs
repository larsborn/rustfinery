//! SQLite values: storage classes, affinity, the conversions between text and numbers (ports of
//! `sqlite3AtoF`, `sqlite3Atoi64` and `sqlite3FpDecode` of SQLite 3.45) and comparison.

use std::cell::Cell;
use std::cmp::Ordering;

thread_local! {
    /// The text encoding of the database: 1 UTF-8, 2 UTF-16le, 3 UTF-16be. SQLite keeps text in
    /// this encoding, which shows when text becomes a blob or a blob becomes text.
    pub static ENCODING: Cell<u32> = const { Cell::new(1) };
}

/// The bytes of text in the encoding of the database.
pub fn text_to_db_bytes(t: &[u8]) -> Vec<u8> {
    let enc = ENCODING.with(|e| e.get());
    if enc == 1 {
        return t.to_vec();
    }
    let s = String::from_utf8_lossy(t);
    let mut out = Vec::new();
    for u in s.encode_utf16() {
        out.extend_from_slice(&if enc == 2 { u.to_le_bytes() } else { u.to_be_bytes() });
    }
    out
}

/// Text from bytes in the encoding of the database.
pub fn db_bytes_to_text(b: &[u8]) -> Vec<u8> {
    let enc = ENCODING.with(|e| e.get());
    if enc == 1 {
        return b.to_vec();
    }
    let units: Vec<u16> =
        b.chunks_exact(2).map(|c| if enc == 2 { u16::from_le_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], c[1]]) }).collect();
    let s: String = char::decode_utf16(units).map(|c| c.unwrap_or('\u{FFFD}')).collect();
    s.into_bytes()
}

#[derive(Clone, Debug)]
pub enum Val {
    Null,
    Int(i64),
    Real(f64),
    /// Text in the database encoding converted to UTF-8; not necessarily valid UTF-8.
    Text(Vec<u8>),
    Blob(Vec<u8>),
}

impl Val {
    pub fn text(s: &str) -> Val {
        Val::Text(s.as_bytes().to_vec())
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Val::Null)
    }

    pub fn type_name(&self) -> &'static str {
        match self {
            Val::Null => "null",
            Val::Int(_) => "integer",
            Val::Real(_) => "real",
            Val::Text(_) => "text",
            Val::Blob(_) => "blob",
        }
    }

    /// `sqlite3_value_text`: the text form of a value; `None` for NULL.
    pub fn to_text(&self) -> Option<Vec<u8>> {
        match self {
            Val::Null => None,
            Val::Int(i) => Some(i.to_string().into_bytes()),
            Val::Real(r) => Some(real_to_text(*r).into_bytes()),
            Val::Text(t) => Some(t.clone()),
            Val::Blob(b) => Some(db_bytes_to_text(b)),
        }
    }

    /// The text of a value for the concatenation operator, which does not lose empty blobs.
    pub fn concat_text(&self) -> Option<Vec<u8>> {
        match self {
            Val::Blob(b) if b.is_empty() => Some(Vec::new()),
            other => other.to_text(),
        }
    }

    /// The bytes of a value as `sqlite3_value_blob` sees them.
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Val::Blob(b) => b.clone(),
            Val::Null => Vec::new(),
            other => text_to_db_bytes(&other.to_text().unwrap()),
        }
    }

    /// `sqlite3_value_int64`.
    pub fn to_int(&self) -> i64 {
        match self {
            Val::Null => 0,
            Val::Int(i) => *i,
            Val::Real(r) => real_to_int(*r),
            Val::Text(t) | Val::Blob(t) => atoi64(t).0,
        }
    }

    /// `sqlite3_value_double`.
    pub fn to_real(&self) -> f64 {
        match self {
            Val::Null => 0.0,
            Val::Int(i) => *i as f64,
            Val::Real(r) => *r,
            Val::Text(t) | Val::Blob(t) => atof(t).value,
        }
    }

    /// The numeric value used by arithmetic (`numericType` in the VDBE).
    pub fn numeric(&self) -> Val {
        match self {
            Val::Null => Val::Null,
            Val::Int(_) | Val::Real(_) => self.clone(),
            Val::Text(t) | Val::Blob(t) => text_numeric(t),
        }
    }

    /// Truth value in a boolean context; `None` for NULL.
    pub fn truth(&self) -> Option<bool> {
        match self {
            Val::Null => None,
            Val::Int(i) => Some(*i != 0),
            Val::Real(r) => Some(*r != 0.0),
            _ => Some(self.to_real() != 0.0),
        }
    }
}

/// `doubleToInt64`: conversion of a real to an integer with saturation.
pub fn real_to_int(r: f64) -> i64 {
    if r.is_nan() {
        0
    } else if r <= i64::MIN as f64 {
        i64::MIN
    } else if r >= 9223372036854775807.0 {
        i64::MAX
    } else {
        r as i64
    }
}

/// `sqlite3RealSameAsInt`.
pub fn real_same_as_int(r: f64, i: i64) -> bool {
    r == 0.0 || (r.to_bits() == (i as f64).to_bits() && (-2251799813685248..2251799813685248).contains(&i))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Affinity {
    /// No affinity (expressions).
    None,
    Blob,
    Text,
    Numeric,
    Integer,
    Real,
}

impl Affinity {
    pub fn is_numeric(self) -> bool {
        matches!(self, Affinity::Numeric | Affinity::Integer | Affinity::Real)
    }

    /// Whether the affinity is stronger than "none"; BLOB counts.
    pub fn has(self) -> bool {
        self != Affinity::None
    }
}

/// The affinity of a declared column type (`sqlite3AffinityType`), with the estimated width.
pub fn type_affinity(declared: &str) -> Affinity {
    let t = declared.to_ascii_uppercase();
    let mut aff = Affinity::Numeric;
    let bytes = t.as_bytes();
    let mut h: u32 = 0;
    let mut k = 0;
    while k < bytes.len() {
        h = (h << 8).wrapping_add(bytes[k] as u32);
        k += 1;
        if h == u32::from_be_bytes(*b"CHAR") {
            aff = Affinity::Text;
        } else if h == u32::from_be_bytes(*b"CLOB") {
            aff = Affinity::Text;
        } else if h == u32::from_be_bytes(*b"TEXT") {
            aff = Affinity::Text;
        } else if h == u32::from_be_bytes(*b"BLOB") && matches!(aff, Affinity::Numeric | Affinity::Real) {
            aff = Affinity::Blob;
        } else if h == u32::from_be_bytes(*b"REAL") && aff == Affinity::Numeric {
            aff = Affinity::Real;
        } else if h == u32::from_be_bytes(*b"FLOA") && aff == Affinity::Numeric {
            aff = Affinity::Real;
        } else if h == u32::from_be_bytes(*b"DOUB") && aff == Affinity::Numeric {
            aff = Affinity::Real;
        } else if (h & 0x00FF_FFFF) == u32::from_be_bytes(*b"\0INT") {
            aff = Affinity::Integer;
            break;
        }
    }
    aff
}

// ---------------------------------------------------------------------------------------------
// text to number
// ---------------------------------------------------------------------------------------------

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r')
}

pub struct AtoF {
    pub value: f64,
    /// 1: a well-formed integer, 2: a well-formed real, 0: only a prefix is a number (or none),
    /// -1: a prefix is a real number with a decimal point or an exponent.
    pub rc: i32,
}

fn dekker_mul2(x: &mut [f64; 2], y: f64, yy: f64) {
    let mask = 0xffff_ffff_fc00_0000u64;
    let hx = f64::from_bits(x[0].to_bits() & mask);
    let tx = x[0] - hx;
    let hy = f64::from_bits(y.to_bits() & mask);
    let ty = y - hy;
    let p = hx * hy;
    let q = hx * ty + tx * hy;
    let c = p + q;
    let mut cc = p - c + q + tx * ty;
    cc = x[0] * yy + x[1] * y + cc;
    x[0] = c + cc;
    x[1] = c - x[0];
    x[1] += cc;
}

/// `sqlite3AtoF` for UTF-8 text.
pub fn atof(z: &[u8]) -> AtoF {
    const LARGEST_UINT64: u64 = u64::MAX;
    let n = z.len();
    let mut i = 0;
    let mut sign: i32 = 1;
    let mut s: u64 = 0;
    let mut d: i32 = 0;
    let mut esign: i32 = 1;
    let mut e: i32 = 0;
    let mut e_valid = true;
    let mut n_digit = 0;
    let mut e_type = 1;
    while i < n && is_space(z[i]) {
        i += 1;
    }
    if i >= n {
        return AtoF { value: 0.0, rc: 0 };
    }
    if z[i] == b'-' {
        sign = -1;
        i += 1;
    } else if z[i] == b'+' {
        i += 1;
    }
    while i < n && z[i].is_ascii_digit() {
        s = s.wrapping_mul(10).wrapping_add((z[i] - b'0') as u64);
        i += 1;
        n_digit += 1;
        if s >= (LARGEST_UINT64 - 9) / 10 {
            while i < n && z[i].is_ascii_digit() {
                i += 1;
                d += 1;
            }
        }
    }
    'done: {
        if i >= n {
            break 'done;
        }
        if z[i] == b'.' {
            i += 1;
            e_type += 1;
            while i < n && z[i].is_ascii_digit() {
                if s < (LARGEST_UINT64 - 9) / 10 {
                    s = s * 10 + (z[i] - b'0') as u64;
                    d -= 1;
                    n_digit += 1;
                }
                i += 1;
            }
        }
        if i >= n {
            break 'done;
        }
        if z[i] == b'e' || z[i] == b'E' {
            i += 1;
            e_valid = false;
            e_type += 1;
            if i >= n {
                break 'done;
            }
            if z[i] == b'-' {
                esign = -1;
                i += 1;
            } else if z[i] == b'+' {
                i += 1;
            }
            while i < n && z[i].is_ascii_digit() {
                e = if e < 10000 { e * 10 + (z[i] - b'0') as i32 } else { 10000 };
                i += 1;
                e_valid = true;
            }
        }
        while i < n && is_space(z[i]) {
            i += 1;
        }
    }
    let mut result;
    if s == 0 {
        result = if sign < 0 { -0.0 } else { 0.0 };
    } else {
        let mut e2 = e * esign + d;
        while e2 > 0 && s < (LARGEST_UINT64 - 0x7ff) / 10 {
            s *= 10;
            e2 -= 1;
        }
        while e2 < 0 && s % 10 == 0 {
            s /= 10;
            e2 += 1;
        }
        let mut rr = [s as f64, 0.0];
        let s2 = rr[0] as u64;
        rr[1] = if s >= s2 { (s - s2) as f64 } else { -((s2 - s) as f64) };
        if e2 > 0 {
            while e2 >= 100 {
                e2 -= 100;
                dekker_mul2(&mut rr, 1.0e+100, -1.5902891109759918046e+83);
            }
            while e2 >= 10 {
                e2 -= 10;
                dekker_mul2(&mut rr, 1.0e+10, 0.0);
            }
            while e2 >= 1 {
                e2 -= 1;
                dekker_mul2(&mut rr, 1.0e+01, 0.0);
            }
        } else {
            while e2 <= -100 {
                e2 += 100;
                dekker_mul2(&mut rr, 1.0e-100, -1.99918998026028836196e-117);
            }
            while e2 <= -10 {
                e2 += 10;
                dekker_mul2(&mut rr, 1.0e-10, -3.6432197315497741579e-27);
            }
            while e2 <= -1 {
                e2 += 1;
                dekker_mul2(&mut rr, 1.0e-01, -5.5511151231257827021e-18);
            }
        }
        result = rr[0] + rr[1];
        if result.is_nan() {
            result = f64::INFINITY;
        }
        if sign < 0 {
            result = -result;
        }
    }
    let rc = if i == n && n_digit > 0 && e_valid && e_type > 0 {
        e_type
    } else if e_type >= 2 && (e_type == 3 || e_valid) && n_digit > 0 {
        -1
    } else {
        0
    };
    AtoF { value: result, rc }
}

/// `sqlite3Atoi64`: the value and 0 for a well-formed integer, 1 for extra text, -1 for no
/// digits, 2 for overflow and 3 for exactly 9223372036854775808.
pub fn atoi64(z: &[u8]) -> (i64, i32) {
    let n = z.len();
    let mut p = 0;
    while p < n && is_space(z[p]) {
        p += 1;
    }
    let mut neg = false;
    if p < n {
        if z[p] == b'-' {
            neg = true;
            p += 1;
        } else if z[p] == b'+' {
            p += 1;
        }
    }
    let start = p;
    while p < n && z[p] == b'0' {
        p += 1;
    }
    let mut u: u64 = 0;
    let mut i = 0;
    while p + i < n && z[p + i].is_ascii_digit() {
        u = u.wrapping_mul(10).wrapping_add((z[p + i] - b'0') as u64);
        i += 1;
    }
    let mut value = if u > i64::MAX as u64 {
        if neg {
            i64::MIN
        } else {
            i64::MAX
        }
    } else if neg {
        (u as i64).wrapping_neg()
    } else {
        u as i64
    };
    let mut rc = 0;
    if i == 0 && start == p {
        rc = -1;
    } else if p + i < n && z[p + i..].iter().any(|c| !is_space(*c)) {
        rc = 1;
    }
    if i < 19 {
        return (value, rc);
    }
    let c = if i > 19 { Ordering::Greater } else { z[p..p + 19].cmp(b"9223372036854775808".as_slice()) };
    if c == Ordering::Less {
        return (value, rc);
    }
    value = if neg { i64::MIN } else { i64::MAX };
    if c == Ordering::Greater {
        (value, 2)
    } else {
        (value, if neg { rc } else { 3 })
    }
}

/// Numeric value of text for arithmetic (`computeNumericType`).
pub fn text_numeric(t: &[u8]) -> Val {
    let a = atof(t);
    if a.rc <= 0 {
        if a.rc == 0 {
            let (i, rc) = atoi64(t);
            if rc <= 1 {
                return Val::Int(i);
            }
        }
        Val::Real(a.value)
    } else if a.rc == 1 {
        let (i, rc) = atoi64(t);
        if rc == 0 {
            return Val::Int(i);
        }
        Val::Real(a.value)
    } else {
        Val::Real(a.value)
    }
}

/// `applyNumericAffinity`: text that is a well-formed number becomes that number.
pub fn numeric_affinity(v: Val, try_int: bool) -> Val {
    let Val::Text(t) = &v else { return v };
    let a = atof(t);
    if a.rc <= 0 {
        return v;
    }
    if a.rc == 1 {
        let iv = real_to_int(a.value);
        if real_same_as_int(a.value, iv) {
            return Val::Int(iv);
        }
        let (i, rc) = atoi64(t);
        if rc == 0 {
            return Val::Int(i);
        }
    }
    let r = a.value;
    if try_int {
        if let Some(i) = integer_of_real(r) {
            return Val::Int(i);
        }
    }
    Val::Real(r)
}

/// `sqlite3VdbeIntegerAffinity`: a real that is exactly an integer.
pub fn integer_of_real(r: f64) -> Option<i64> {
    let i = real_to_int(r);
    if r == i as f64 && i > i64::MIN && i < i64::MAX {
        Some(i)
    } else {
        None
    }
}

/// Applies a column affinity to a value that is stored or compared.
pub fn apply_affinity(v: Val, aff: Affinity) -> Val {
    match aff {
        Affinity::Text => match v {
            Val::Int(_) | Val::Real(_) => Val::Text(v.to_text().unwrap()),
            other => other,
        },
        Affinity::Numeric | Affinity::Integer => numeric_affinity(v, true),
        Affinity::Real => match numeric_affinity(v, true) {
            Val::Int(i) => Val::Real(i as f64),
            other => other,
        },
        _ => v,
    }
}

// ---------------------------------------------------------------------------------------------
// number to text
// ---------------------------------------------------------------------------------------------

pub struct FpDecode {
    pub sign: u8,
    /// 0: a number, 1: infinity, 2: NaN
    pub special: u8,
    pub digits: Vec<u8>,
    /// position of the decimal point
    pub dp: i32,
}

/// `sqlite3FpDecode`.
pub fn fp_decode(r: f64, round: i32, max_round: i32) -> FpDecode {
    let mut r = r;
    let sign;
    if r < 0.0 {
        sign = b'-';
        r = -r;
    } else if r == 0.0 {
        return FpDecode { sign: b'+', special: 0, digits: b"0".to_vec(), dp: 1 };
    } else {
        sign = b'+';
    }
    let bits = r.to_bits();
    if (bits >> 52) & 0x7ff == 0x7ff {
        return FpDecode { sign, special: if bits == 0x7ff0000000000000 { 1 } else { 2 }, digits: Vec::new(), dp: 0 };
    }
    let mut exp: i32 = 0;
    let mut rr = [r, 0.0];
    if rr[0] > 9.223372036854774784e+18 {
        while rr[0] > 9.223372036854774784e+118 {
            exp += 100;
            dekker_mul2(&mut rr, 1.0e-100, -1.99918998026028836196e-117);
        }
        while rr[0] > 9.223372036854774784e+28 {
            exp += 10;
            dekker_mul2(&mut rr, 1.0e-10, -3.6432197315497741579e-27);
        }
        while rr[0] > 9.223372036854774784e+18 {
            exp += 1;
            dekker_mul2(&mut rr, 1.0e-01, -5.5511151231257827021e-18);
        }
    } else {
        while rr[0] < 9.223372036854774784e-83 {
            exp -= 100;
            dekker_mul2(&mut rr, 1.0e+100, -1.5902891109759918046e+83);
        }
        while rr[0] < 9.223372036854774784e+07 {
            exp -= 10;
            dekker_mul2(&mut rr, 1.0e+10, 0.0);
        }
        while rr[0] < 9.22337203685477478e+17 {
            exp -= 1;
            dekker_mul2(&mut rr, 1.0e+01, 0.0);
        }
    }
    let v: u64 = if rr[1] < 0.0 { (rr[0] as u64).wrapping_sub((-rr[1]) as u64) } else { (rr[0] as u64).wrapping_add(rr[1] as u64) };
    let mut digits: Vec<u8> = v.to_string().into_bytes();
    let mut n = digits.len() as i32;
    let mut dp = n + exp;
    let mut round = round;
    if round <= 0 {
        round = dp - round;
        if round == 0 && digits[0] >= b'5' {
            round = 1;
            digits.insert(0, b'0');
            n += 1;
            dp += 1;
        }
    }
    if round > 0 && (round < n || n > max_round) {
        if round > max_round {
            round = max_round;
        }
        let carry = digits.get(round as usize).is_some_and(|c| *c >= b'5');
        digits.truncate(round as usize);
        if carry {
            let mut j = round as usize - 1;
            loop {
                digits[j] += 1;
                if digits[j] <= b'9' {
                    break;
                }
                digits[j] = b'0';
                if j == 0 {
                    digits.insert(0, b'1');
                    dp += 1;
                    break;
                }
                j -= 1;
            }
        }
    }
    while digits.len() > 1 && *digits.last().unwrap() == b'0' {
        digits.pop();
    }
    if digits.len() == 1 && digits[0] == b'0' {
        // keep a single zero digit
    }
    FpDecode { sign, special: 0, digits, dp }
}

/// SQLite's text form of a real number (`%!.15g`).
pub fn real_to_text(r: f64) -> String {
    let f = super::printf::Flags { altform2: true, ..Default::default() };
    String::from_utf8_lossy(&super::printf::convert_float(r, super::printf::FloatKind::Generic, false, 15, 0, f)).into_owned()
}

// ---------------------------------------------------------------------------------------------
// comparison
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Collation {
    Binary,
    NoCase,
    RTrim,
    /// a collation that does not exist; it is an error once something compares with it
    Unknown,
}

impl Collation {
    pub fn by_name(name: &str) -> Option<Collation> {
        match name.to_ascii_uppercase().as_str() {
            "BINARY" => Some(Collation::Binary),
            "NOCASE" => Some(Collation::NoCase),
            "RTRIM" => Some(Collation::RTrim),
            _ => None,
        }
    }

    pub fn compare(self, a: &[u8], b: &[u8]) -> Ordering {
        match self {
            Collation::Binary | Collation::Unknown => a.cmp(b),
            Collation::NoCase => {
                let n = a.len().min(b.len());
                for k in 0..n {
                    let (x, y) = (a[k].to_ascii_lowercase(), b[k].to_ascii_lowercase());
                    if x != y {
                        return x.cmp(&y);
                    }
                }
                a.len().cmp(&b.len())
            }
            Collation::RTrim => {
                let ta = trim_spaces(a);
                let tb = trim_spaces(b);
                ta.cmp(tb)
            }
        }
    }
}

fn trim_spaces(a: &[u8]) -> &[u8] {
    let mut n = a.len();
    while n > 0 && a[n - 1] == b' ' {
        n -= 1;
    }
    &a[..n]
}

fn class(v: &Val) -> u8 {
    match v {
        Val::Null => 0,
        Val::Int(_) | Val::Real(_) => 1,
        Val::Text(_) => 2,
        Val::Blob(_) => 3,
    }
}

/// Compares an integer with a real like `sqlite3IntFloatCompare`.
pub fn int_float_cmp(i: i64, r: f64) -> Ordering {
    if r.is_nan() {
        return Ordering::Greater;
    }
    if r < -9223372036854775808.0 {
        return Ordering::Greater;
    }
    if r >= 9223372036854775808.0 {
        return Ordering::Less;
    }
    let y = r as i64;
    if i < y {
        return Ordering::Less;
    }
    if i > y {
        return Ordering::Greater;
    }
    let s = i as f64;
    s.partial_cmp(&r).unwrap_or(Ordering::Equal)
}

/// `sqlite3MemCompare`: the total order of values (NULL first) under a collation.
pub fn compare_total(a: &Val, b: &Val, coll: Collation) -> Ordering {
    match (a, b) {
        (Val::Null, Val::Null) => Ordering::Equal,
        (Val::Int(x), Val::Int(y)) => x.cmp(y),
        (Val::Int(x), Val::Real(y)) => int_float_cmp(*x, *y),
        (Val::Real(x), Val::Int(y)) => int_float_cmp(*y, *x).reverse(),
        (Val::Real(x), Val::Real(y)) => x.partial_cmp(y).unwrap_or(Ordering::Equal),
        (Val::Text(x), Val::Text(y)) => coll.compare(x, y),
        (Val::Blob(x), Val::Blob(y)) => x.cmp(y),
        _ => class(a).cmp(&class(b)),
    }
}
