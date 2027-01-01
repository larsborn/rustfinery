//! `pdf_print_obj` of MuPDF in tight mode (`fmt_obj` in `pdf-object.c`).

use super::object::{MDict, MObj};

/// Encrypts a string for output: `pdf_encrypt_data`.
pub type Encryptor<'a> = &'a dyn Fn(&[u8]) -> Vec<u8>;

struct Fmt<'a> {
    out: Vec<u8>,
    sep: bool,
    last: u8,
    crypt: Option<Encryptor<'a>>,
}

fn iswhite(c: u8) -> bool {
    matches!(c, 0 | 9 | 10 | 12 | 13 | 32)
}

fn isdelim(c: u8) -> bool {
    matches!(c, b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%')
}

impl Fmt<'_> {
    fn putc(&mut self, c: u8) {
        if self.sep && !isdelim(self.last) && !iswhite(self.last) && !isdelim(c) && !iswhite(c) {
            self.sep = false;
            self.putc(b' ');
        }
        self.sep = false;
        self.out.push(c);
        self.last = c;
    }

    fn puts(&mut self, s: &[u8]) {
        for &c in s {
            self.putc(c);
        }
    }
}

/// `fmtfloat` (`%g`) of the formatter of MuPDF: the digits of `fz_grisu`, without an
/// exponent and without a leading zero.
pub fn fmt_float(f: f32) -> String {
    let mut f = f;
    if f.is_nan() {
        f = 0.0;
    }
    if f.is_infinite() {
        f = if f < 0.0 { -f32::MAX } else { f32::MAX };
    }
    let mut out = String::new();
    if f.is_sign_negative() {
        out.push('-');
    }
    if f == 0.0 {
        out.push('0');
        return out;
    }
    let (digits, exp) = grisu(f.abs());
    let ndigits = digits.len() as i32;
    let mut point = exp + ndigits;
    if point <= 0 {
        out.push('.');
        while point < 0 {
            out.push('0');
            point += 1;
        }
        out.push_str(std::str::from_utf8(&digits).unwrap());
    } else {
        let mut remaining = ndigits;
        for &d in &digits {
            out.push(d as char);
            remaining -= 1;
            point -= 1;
            if point == 0 && remaining > 0 {
                out.push('.');
            }
        }
        while point > 0 {
            out.push('0');
            point -= 1;
        }
    }
    out
}

/// `fz_grisu` of MuPDF: Grisu2 for floats without the final rounding step. Returns the digits
/// and the exponent `k` such that the value is `digits * 10^k`.
pub fn grisu(v: f32) -> (Vec<u8>, i32) {
    #[derive(Clone, Copy)]
    struct Fp {
        f: u64,
        e: i32,
    }
    fn multiply(x: Fp, y: Fp) -> Fp {
        let half = 32;
        let mask: u64 = (1u64 << half) - 1;
        let (a, b) = (x.f >> half, x.f & mask);
        let (c, d) = (y.f >> half, y.f & mask);
        let (ac, bc, ad, bd) = (a.wrapping_mul(c), b.wrapping_mul(c), a.wrapping_mul(d), b.wrapping_mul(d));
        let mut tmp = (bd >> half).wrapping_add(ad & mask).wrapping_add(bc & mask);
        tmp = tmp.wrapping_add(1u64 << (half - 1));
        Fp { f: ac.wrapping_add(ad >> half).wrapping_add(bc >> half).wrapping_add(tmp >> half), e: x.e + y.e + 64 }
    }
    const SP_SIGNIFICAND_SIZE: i32 = 23;
    const SP_EXPONENT_BIAS: i32 = 127 + SP_SIGNIFICAND_SIZE;
    const SP_HIDDEN_BIT: u64 = 0x800000;
    let bits = v.to_bits();
    let biased_e = ((bits & 0x7f800000) >> 23) as i32;
    let significand = (bits & 0x7fffff) as u64;
    let w = if biased_e != 0 {
        Fp { f: significand + SP_HIDDEN_BIT, e: biased_e - SP_EXPONENT_BIAS }
    } else {
        Fp { f: significand, e: -SP_EXPONENT_BIAS + 1 }
    };
    let normalize_boundary = |mut r: Fp| -> Fp {
        while r.f & (SP_HIDDEN_BIT << 1) == 0 {
            r.f <<= 1;
            r.e -= 1;
        }
        r.f <<= 64 - SP_SIGNIFICAND_SIZE - 2;
        r.e -= 64 - SP_SIGNIFICAND_SIZE - 2;
        r
    };
    let significand_is_zero = w.f == SP_HIDDEN_BIT;
    let mut upper = normalize_boundary(Fp { f: (w.f << 1) + 1, e: w.e - 1 });
    let mut lower = if significand_is_zero { Fp { f: (w.f << 2) - 1, e: w.e - 2 } } else { Fp { f: (w.f << 1) - 1, e: w.e - 1 } };
    lower.f <<= (lower.e - upper.e) as u32;
    lower.e = upper.e;
    upper.f -= 1 << 10;
    lower.f += 1 << 10;
    let alpha = -64 + 4;
    let tmp = alpha - upper.e - 64 + 64 - 1;
    let mk = if tmp > 0 { (tmp * 1233) / (1 << 12) + 1 } else { (tmp * 1233) / (1 << 12) };
    let c_mk = Fp { f: POWERS_TEN[(mk + 37) as usize], e: POWERS_TEN_E[(mk + 37) as usize] };
    let mut d_upper = multiply(upper, c_mk);
    let mut d_lower = multiply(lower, c_mk);
    d_upper.f -= 1;
    d_lower.f += 1;
    let mut delta = d_upper.f - d_lower.f;
    let mut k = -mk;
    let one_e = d_upper.e;
    let one_f: u64 = 1u64 << (-one_e) as u32;
    let mut p1 = (d_upper.f >> (-one_e) as u32) as u8;
    let mut p2 = d_upper.f & (one_f - 1);
    let mut div: u8 = 10;
    let mask = one_f - 1;
    let mut buffer = Vec::new();
    let mut kappa = 2;
    while kappa > 0 {
        let digit = p1 / div;
        if digit != 0 || !buffer.is_empty() {
            buffer.push(b'0' + digit);
        }
        p1 %= div;
        div /= 10;
        if ((p1 as u64) << (-one_e) as u32) + p2 <= delta {
            k += kappa - 1;
            return (buffer, k);
        }
        kappa -= 1;
    }
    loop {
        p2 = p2.wrapping_mul(10);
        buffer.push(b'0' + (p2 >> (-one_e) as u32) as u8);
        p2 &= mask;
        kappa -= 1;
        delta = delta.wrapping_mul(10);
        if p2 <= delta {
            break;
        }
    }
    k += kappa;
    (buffer, k)
}


const POWERS_TEN: [u64; 84] = [
    0x881cea14545c7575, 0xaa242499697392d3, 0xd4ad2dbfc3d07788,
    0x84ec3c97da624ab5, 0xa6274bbdd0fadd62, 0xcfb11ead453994ba,
    0x81ceb32c4b43fcf5, 0xa2425ff75e14fc32, 0xcad2f7f5359a3b3e,
    0xfd87b5f28300ca0e, 0x9e74d1b791e07e48, 0xc612062576589ddb,
    0xf79687aed3eec551, 0x9abe14cd44753b53, 0xc16d9a0095928a27,
    0xf1c90080baf72cb1, 0x971da05074da7bef, 0xbce5086492111aeb,
    0xec1e4a7db69561a5, 0x9392ee8e921d5d07, 0xb877aa3236a4b449,
    0xe69594bec44de15b, 0x901d7cf73ab0acd9, 0xb424dc35095cd80f,
    0xe12e13424bb40e13, 0x8cbccc096f5088cc, 0xafebff0bcb24aaff,
    0xdbe6fecebdedd5bf, 0x89705f4136b4a597, 0xabcc77118461cefd,
    0xd6bf94d5e57a42bc, 0x8637bd05af6c69b6, 0xa7c5ac471b478423,
    0xd1b71758e219652c, 0x83126e978d4fdf3b, 0xa3d70a3d70a3d70a,
    0xcccccccccccccccd, 0x8000000000000000, 0xa000000000000000,
    0xc800000000000000, 0xfa00000000000000, 0x9c40000000000000,
    0xc350000000000000, 0xf424000000000000, 0x9896800000000000,
    0xbebc200000000000, 0xee6b280000000000, 0x9502f90000000000,
    0xba43b74000000000, 0xe8d4a51000000000, 0x9184e72a00000000,
    0xb5e620f480000000, 0xe35fa931a0000000, 0x8e1bc9bf04000000,
    0xb1a2bc2ec5000000, 0xde0b6b3a76400000, 0x8ac7230489e80000,
    0xad78ebc5ac620000, 0xd8d726b7177a8000, 0x878678326eac9000,
    0xa968163f0a57b400, 0xd3c21bcecceda100, 0x84595161401484a0,
    0xa56fa5b99019a5c8, 0xcecb8f27f4200f3a, 0x813f3978f8940984,
    0xa18f07d736b90be5, 0xc9f2c9cd04674edf, 0xfc6f7c4045812296,
    0x9dc5ada82b70b59e, 0xc5371912364ce305, 0xf684df56c3e01bc7,
    0x9a130b963a6c115c, 0xc097ce7bc90715b3, 0xf0bdc21abb48db20,
    0x96769950b50d88f4, 0xbc143fa4e250eb31, 0xeb194f8e1ae525fd,
    0x92efd1b8d0cf37be, 0xb7abc627050305ae, 0xe596b7b0c643c719,
    0x8f7e32ce7bea5c70, 0xb35dbf821ae4f38c, 0xe0352f62a19e306f,
];

const POWERS_TEN_E: [i32; 84] = [
    -186, -183, -180, -176, -173, -170, -166, -163, -160, -157, -153, -150,
    -147, -143, -140, -137, -133, -130, -127, -123, -120, -117, -113, -110,
    -107, -103, -100, -97, -93, -90, -87, -83, -80, -77, -73, -70,
    -67, -63, -60, -57, -54, -50, -47, -44, -40, -37, -34, -30,
    -27, -24, -20, -17, -14, -10, -7, -4, 0, 3, 6, 10,
    13, 16, 20, 23, 26, 30, 33, 36, 39, 43, 46, 49,
    53, 56, 59, 63, 66, 69, 73, 76, 79, 83, 86, 89,
];

fn is_longer_than_hex(s: &[u8]) -> bool {
    let mut m = 0usize;
    for &c in s {
        if c > 126 || c == 0 {
            m += 4;
        } else if b"\n\r\t\x08\x0c()\\".contains(&c) {
            m += 2;
        } else if c < 32 {
            m += 4;
        } else {
            m += 1;
        }
    }
    m > s.len() * 2
}

fn fmt_str_out(f: &mut Fmt, s: &[u8]) {
    for &c in s {
        match c {
            b'\n' => f.puts(b"\\n"),
            b'\r' => f.puts(b"\\r"),
            b'\t' => f.puts(b"\\t"),
            0x08 => f.puts(b"\\b"),
            0x0c => f.puts(b"\\f"),
            b'(' => f.puts(b"\\("),
            b')' => f.puts(b"\\)"),
            b'\\' => f.puts(b"\\\\"),
            c if c < 32 || c >= 127 => {
                f.putc(b'\\');
                f.putc(b'0' + ((c / 64) & 7));
                f.putc(b'0' + ((c / 8) & 7));
                f.putc(b'0' + (c & 7));
            }
            c => f.putc(c),
        }
    }
}

fn fmt_hex_out(f: &mut Fmt, s: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in s {
        f.putc(HEX[(b >> 4) as usize]);
        f.putc(HEX[(b & 15) as usize]);
    }
}

fn fmt_name(f: &mut Fmt, name: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    f.putc(b'/');
    for &c in name {
        if c == 0 {
            break;
        }
        if isdelim(c) || iswhite(c) || c == b'#' || c < 32 || c >= 127 {
            f.putc(b'#');
            f.putc(HEX[(c >> 4) as usize]);
            f.putc(HEX[(c & 15) as usize]);
        } else {
            f.putc(c);
        }
    }
    f.sep = true;
}

fn is_signature(d: &MDict) -> bool {
    d.get("Type").is_some_and(|t| t.is_name("Sig"))
        && d.get("Contents").is_some()
        && d.get("ByteRange").is_some()
        && d.get("Filter").is_some()
}

fn fmt_obj(f: &mut Fmt, obj: &MObj) {
    match obj {
        MObj::Null => {
            f.puts(b"null");
            f.sep = true;
        }
        MObj::Bool(b) => {
            f.puts(if *b { b"true" } else { b"false" });
            f.sep = true;
        }
        MObj::Ref(n, g) => {
            f.puts(format!("{} {} R", n, g).as_bytes());
            f.sep = true;
        }
        MObj::Int(v) => {
            f.puts(v.to_string().as_bytes());
            f.sep = true;
        }
        MObj::Real(r) => {
            // `(int)f` of MSVC is INT_MIN for values out of range.
            let as_int = if *r >= -2147483648.0 && *r < 2147483648.0 { *r as i32 } else { i32::MIN };
            let text = if *r == as_int as f32 { as_int.to_string() } else { fmt_float(*r) };
            f.puts(text.as_bytes());
            f.sep = true;
        }
        MObj::Str(s) => {
            let encrypted = f.crypt.map(|c| c(s));
            let hex = f.crypt.is_some()
                || (s.len() >= 2 && s[0] == 0xff && s[1] == 0xfe)
                || (s.len() >= 2 && s[0] == 0xfe && s[1] == 0xff)
                || is_longer_than_hex(s);
            let data = encrypted.as_deref().unwrap_or(s);
            if hex {
                f.putc(b'<');
                fmt_hex_out(f, data);
                f.putc(b'>');
            } else {
                f.putc(b'(');
                fmt_str_out(f, data);
                f.putc(b')');
            }
        }
        MObj::Name(n) => fmt_name(f, n),
        MObj::Array(items) => {
            f.putc(b'[');
            for item in items {
                fmt_obj(f, item);
            }
            f.putc(b']');
        }
        MObj::Dict(d) => {
            f.puts(b"<<");
            let mut skip_type = false;
            let mut skip_subtype = false;
            if let Some(ty) = d.get("Type") {
                fmt_name(f, b"Type");
                fmt_obj(f, ty);
                if let Some(sub) = d.get("Subtype") {
                    fmt_name(f, b"Subtype");
                    fmt_obj(f, sub);
                    skip_subtype = true;
                }
                skip_type = true;
            }
            let sig = is_signature(d);
            for (key, value) in &d.items {
                if skip_type && key == b"Type" {
                    continue;
                }
                if skip_subtype && key == b"Subtype" {
                    continue;
                }
                fmt_name(f, key);
                if key == b"Contents" && sig {
                    let saved = f.crypt.take();
                    fmt_obj(f, value);
                    f.crypt = saved;
                } else {
                    fmt_obj(f, value);
                }
            }
            f.puts(b">>");
        }
    }
}

/// The tight form of an object; strings are encrypted with the given function.
pub fn print_obj(obj: &MObj, crypt: Option<Encryptor>) -> Vec<u8> {
    let mut f = Fmt { out: Vec::new(), sep: false, last: 0, crypt };
    fmt_obj(&mut f, obj);
    f.out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats() {
        assert_eq!(fmt_float(0.5), ".5");
        assert_eq!(fmt_float(-0.5), "-.5");
        assert_eq!(fmt_float(2.0), "2");
    }
}
