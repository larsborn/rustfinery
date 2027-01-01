//! A port of `sqlite3_str_vappendf` as the SQL functions `printf` and `format` use it, and of
//! the rendering of real numbers that SQLite uses everywhere (`%!.15g`).

use super::value::{fp_decode, Val};

#[derive(Default, Clone, Copy)]
pub struct Flags {
    pub leftjustify: bool,
    pub prefix: Option<u8>,
    pub alternateform: bool,
    pub altform2: bool,
    pub zeropad: bool,
    pub thousand: bool,
}

#[derive(Clone, Copy, PartialEq)]
pub enum FloatKind {
    Float,
    Exp,
    Generic,
}

/// The conversion of a real number, without the padding to the field width (except for the zero
/// padding, which SQLite does inside the conversion).
pub fn convert_float(realvalue: f64, kind: FloatKind, upper: bool, precision: i32, width: i32, f: Flags) -> Vec<u8> {
    let mut precision = if precision < 0 { 6 } else { precision };
    let mut xtype = kind;
    let round = match xtype {
        FloatKind::Float => -precision,
        FloatKind::Generic => {
            if precision == 0 {
                precision = 1;
            }
            precision
        }
        FloatKind::Exp => precision + 1,
    };
    let mut s = fp_decode(realvalue, round, if f.altform2 { 26 } else { 16 });
    if s.special != 0 {
        if s.special == 2 {
            return if f.zeropad { b"null".to_vec() } else { b"NaN".to_vec() };
        } else if f.zeropad {
            s.digits = b"9".to_vec();
            s.dp = 1000;
        } else {
            let mut out = Vec::new();
            if s.sign == b'-' {
                out.push(b'-');
            } else if let Some(p) = f.prefix {
                out.push(p);
            }
            out.extend_from_slice(b"Inf");
            return out;
        }
    }
    let prefix = if s.sign == b'-' { Some(b'-') } else { f.prefix };
    let mut exp = s.dp - 1;
    if xtype == FloatKind::Generic && precision > 0 {
        precision -= 1;
    }
    let flag_rtz;
    if xtype == FloatKind::Generic {
        flag_rtz = !f.alternateform;
        if exp < -4 || exp > precision {
            xtype = FloatKind::Exp;
        } else {
            precision -= exp;
            xtype = FloatKind::Float;
        }
    } else {
        flag_rtz = f.altform2;
    }
    let mut e2 = if xtype == FloatKind::Exp { 0 } else { s.dp - 1 };
    let mut buf: Vec<u8> = Vec::new();
    let flag_dp = precision > 0 || f.alternateform || f.altform2;
    if let Some(p) = prefix {
        buf.push(p);
    }
    let digits = &s.digits;
    let n = digits.len();
    let mut j = 0;
    if e2 < 0 {
        buf.push(b'0');
    } else {
        while e2 >= 0 {
            buf.push(if j < n {
                j += 1;
                digits[j - 1]
            } else {
                b'0'
            });
            if f.thousand && e2 % 3 == 0 && e2 > 1 {
                buf.push(b',');
            }
            e2 -= 1;
        }
    }
    if flag_dp {
        buf.push(b'.');
    }
    e2 += 1;
    while e2 < 0 && precision > 0 {
        buf.push(b'0');
        precision -= 1;
        e2 += 1;
    }
    while precision > 0 {
        precision -= 1;
        buf.push(if j < n {
            j += 1;
            digits[j - 1]
        } else {
            b'0'
        });
    }
    if flag_rtz && flag_dp {
        while buf.last() == Some(&b'0') {
            buf.pop();
        }
        if buf.last() == Some(&b'.') {
            if f.altform2 {
                buf.push(b'0');
            } else {
                buf.pop();
            }
        }
    }
    if xtype == FloatKind::Exp {
        exp = s.dp - 1;
        buf.push(if upper { b'E' } else { b'e' });
        if exp < 0 {
            buf.push(b'-');
            exp = -exp;
        } else {
            buf.push(b'+');
        }
        if exp >= 100 {
            buf.push((exp / 100) as u8 + b'0');
            exp %= 100;
        }
        buf.push((exp / 10) as u8 + b'0');
        buf.push((exp % 10) as u8 + b'0');
    }
    if f.zeropad && !f.leftjustify && (buf.len() as i64) < width as i64 {
        let pad = width as usize - buf.len();
        let at = prefix.is_some() as usize;
        for _ in 0..pad {
            buf.insert(at, b'0');
        }
    }
    buf
}

/// `%!0.15g` (used by `quote`), or `%!0.20e` when the first does not round-trip.
pub fn quote_real(r: f64) -> String {
    let f = Flags { zeropad: true, altform2: true, ..Flags::default() };
    let first = convert_float(r, FloatKind::Generic, false, 15, 0, f);
    let back = super::value::atof(&first).value;
    if back != r {
        let second = convert_float(r, FloatKind::Exp, false, 20, 0, f);
        return String::from_utf8_lossy(&second).into_owned();
    }
    String::from_utf8_lossy(&first).into_owned()
}

fn skip_utf8(z: &[u8], mut i: usize) -> usize {
    if i < z.len() {
        let c = z[i];
        i += 1;
        if c >= 0xC0 {
            while i < z.len() && (z[i] & 0xC0) == 0x80 {
                i += 1;
            }
        }
    }
    i
}

/// The SQL function `printf(FORMAT, ...)`; None (NULL) if nothing was ever appended.
pub fn sql_printf(fmt: &[u8], args: &[Val]) -> Option<Vec<u8>> {
    let mut appended = false;
    let out = sql_printf_inner(fmt, args, &mut appended);
    if appended || !out.is_empty() {
        Some(out)
    } else {
        None
    }
}

fn sql_printf_inner(fmt: &[u8], args: &[Val], appended: &mut bool) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut next_arg = 0usize;
    let mut get_arg = || {
        let v = args.get(next_arg).cloned();
        if v.is_some() {
            next_arg += 1;
        }
        v
    };
    let at = |i: usize| -> u8 { fmt.get(i).copied().unwrap_or(0) };
    let mut p = 0usize;
    loop {
        let mut c = at(p);
        if c == 0 {
            break;
        }
        if c != b'%' {
            let start = p;
            while at(p) != 0 && at(p) != b'%' {
                p += 1;
            }
            out.extend_from_slice(&fmt[start..p]);
            if at(p) == 0 {
                break;
            }
        }
        p += 1;
        c = at(p);
        if c == 0 {
            out.push(b'%');
            break;
        }
        let mut f = Flags::default();
        let mut width: i64 = 0;
        let mut precision: i64 = -1;
        loop {
            let mut done = false;
            match c {
                b'-' => f.leftjustify = true,
                b'+' => f.prefix = Some(b'+'),
                b' ' => f.prefix = Some(b' '),
                b'#' => f.alternateform = true,
                b'!' => f.altform2 = true,
                b'0' => f.zeropad = true,
                b',' => f.thousand = true,
                b'l' => {
                    p += 1;
                    c = at(p);
                    if c == b'l' {
                        p += 1;
                        c = at(p);
                    }
                    done = true;
                }
                b'1'..=b'9' => {
                    let mut wx: u64 = (c - b'0') as u64;
                    loop {
                        p += 1;
                        c = at(p);
                        if !c.is_ascii_digit() {
                            break;
                        }
                        wx = (wx * 10 + (c - b'0') as u64) & 0xFFFF_FFFF;
                    }
                    width = (wx & 0x7fff_ffff) as i64;
                    if c != b'.' && c != b'l' {
                        done = true;
                    } else {
                        p -= 1;
                    }
                }
                b'*' => {
                    width = get_arg().map(|v| v.to_int()).unwrap_or(0) as i32 as i64;
                    if width < 0 {
                        f.leftjustify = true;
                        width = if width >= -2147483647 { -width } else { 0 };
                    }
                    let c1 = at(p + 1);
                    if c1 != b'.' && c1 != b'l' {
                        p += 1;
                        c = at(p);
                        done = true;
                    }
                }
                b'.' => {
                    p += 1;
                    c = at(p);
                    if c == b'*' {
                        precision = get_arg().map(|v| v.to_int()).unwrap_or(0) as i32 as i64;
                        if precision < 0 {
                            precision = if precision >= -2147483647 { -precision } else { -1 };
                        }
                        p += 1;
                        c = at(p);
                    } else {
                        let mut px: u64 = 0;
                        while c.is_ascii_digit() {
                            px = (px * 10 + (c - b'0') as u64) & 0xFFFF_FFFF;
                            p += 1;
                            c = at(p);
                        }
                        precision = (px & 0x7fff_ffff) as i64;
                    }
                    if c == b'l' {
                        p -= 1;
                    } else {
                        done = true;
                    }
                }
                _ => done = true,
            }
            if done {
                break;
            }
            p += 1;
            c = at(p);
            if c == 0 {
                break;
            }
        }
        let mut width = width.min(i32::MAX as i64) as i32;
        let precision = precision.min(i32::MAX as i64) as i32;
        // the conversion
        let text: Vec<u8>;
        match c {
            b'd' | b'i' | b'u' | b'o' | b'x' | b'X' | b'p' => {
                let (signed, base, digits, pre): (bool, u64, &[u8], &[u8]) = match c {
                    b'd' | b'i' => (true, 10, b"0123456789", b""),
                    b'u' => (false, 10, b"0123456789", b""),
                    b'o' => (false, 8, b"01234567", b"0"),
                    b'x' | b'p' => (false, 16, b"0123456789abcdef", b"0x"),
                    _ => (false, 16, b"0123456789ABCDEF", b"0X"),
                };
                let thousand = f.thousand && matches!(c, b'd' | b'i' | b'u');
                let v = get_arg().map(|v| v.to_int()).unwrap_or(0);
                let (mut longvalue, prefix) = if signed {
                    if v < 0 {
                        ((!v as u64).wrapping_add(1), Some(b'-'))
                    } else {
                        (v as u64, f.prefix)
                    }
                } else {
                    (v as u64, None)
                };
                let mut alternate = f.alternateform;
                if longvalue == 0 {
                    alternate = false;
                }
                let mut precision = precision as i64;
                if f.zeropad && precision < width as i64 - prefix.is_some() as i64 {
                    precision = width as i64 - prefix.is_some() as i64;
                }
                let mut body: Vec<u8> = Vec::new();
                loop {
                    body.push(digits[(longvalue % base) as usize]);
                    longvalue /= base;
                    if longvalue == 0 {
                        break;
                    }
                }
                while (body.len() as i64) < precision {
                    body.push(b'0');
                }
                body.reverse();
                if thousand {
                    let length = body.len();
                    let mut with = Vec::new();
                    for (k, d) in body.iter().enumerate() {
                        with.push(*d);
                        let left = length - 1 - k;
                        if left > 0 && left % 3 == 0 {
                            with.push(b',');
                        }
                    }
                    body = with;
                }
                let mut t = Vec::new();
                if alternate && !pre.is_empty() {
                    t.extend_from_slice(pre);
                }
                if let Some(p) = prefix {
                    t.push(p);
                }
                // the reference puts the sign in front of the 0x prefix, then the prefix before it
                if alternate && !pre.is_empty() && prefix.is_some() {
                    t.clear();
                    t.extend_from_slice(pre);
                    t.push(prefix.unwrap());
                }
                t.extend_from_slice(&body);
                text = t;
            }
            b'f' | b'e' | b'E' | b'g' | b'G' => {
                let r = get_arg().map(|v| v.to_real()).unwrap_or(0.0);
                let kind = match c {
                    b'f' => FloatKind::Float,
                    b'e' | b'E' => FloatKind::Exp,
                    _ => FloatKind::Generic,
                };
                text = convert_float(r, kind, c == b'E' || c == b'G', precision, width, f);
            }
            b's' | b'z' => {
                let arg = get_arg().and_then(|v| v.to_text()).unwrap_or_default();
                let arg: Vec<u8> = arg.split(|b| *b == 0).next().unwrap_or(&[]).to_vec();
                let length = if precision >= 0 {
                    if f.altform2 {
                        let mut i = 0;
                        let mut k = precision;
                        while k > 0 && i < arg.len() {
                            i = skip_utf8(&arg, i);
                            k -= 1;
                        }
                        i
                    } else {
                        arg.len().min(precision as usize)
                    }
                } else {
                    arg.len()
                };
                let t = arg[..length].to_vec();
                if f.altform2 && width > 0 {
                    width += t.iter().filter(|b| (**b & 0xC0) == 0x80).count() as i32;
                }
                text = t;
            }
            b'q' | b'Q' | b'w' => {
                let q = if c == b'w' { b'"' } else { b'\'' };
                let arg = get_arg().and_then(|v| v.to_text());
                let isnull = arg.is_none();
                let escarg: Vec<u8> = match arg {
                    Some(a) => a.split(|b| *b == 0).next().unwrap_or(&[]).to_vec(),
                    None => {
                        if c == b'Q' {
                            b"NULL".to_vec()
                        } else {
                            b"(NULL)".to_vec()
                        }
                    }
                };
                let mut k = precision as i64;
                let mut i = 0usize;
                while k != 0 && i < escarg.len() {
                    if f.altform2 && (escarg[i] & 0xC0) == 0xC0 {
                        while i + 1 < escarg.len() && (escarg[i + 1] & 0xC0) == 0x80 {
                            i += 1;
                        }
                    }
                    i += 1;
                    k -= 1;
                }
                let need_quote = !isnull && c == b'Q';
                let mut t = Vec::new();
                if need_quote {
                    t.push(q);
                }
                for &ch in &escarg[..i] {
                    t.push(ch);
                    if ch == q {
                        t.push(ch);
                    }
                }
                if need_quote {
                    t.push(q);
                }
                if f.altform2 && width > 0 {
                    width += t.iter().filter(|b| (**b & 0xC0) == 0x80).count() as i32;
                }
                text = t;
            }
            b'c' => {
                let arg = get_arg().and_then(|v| v.to_text());
                let mut buf: Vec<u8> = Vec::new();
                match arg {
                    Some(a) if !a.is_empty() => {
                        buf.push(a[0]);
                        if (a[0] & 0xC0) == 0xC0 {
                            let mut k = 1;
                            while buf.len() < 4 && k < a.len() && (a[k] & 0xC0) == 0x80 {
                                buf.push(a[k]);
                                k += 1;
                            }
                        }
                    }
                    _ => buf.push(0),
                }
                let mut precision = precision as i64;
                if precision > 1 {
                    *appended = true;
                    width -= (precision - 1) as i32;
                    if width > 1 && !f.leftjustify {
                        out.extend(std::iter::repeat(b' ').take(width as usize - 1));
                        width = 0;
                    }
                    out.extend_from_slice(&buf);
                    precision -= 1;
                    while precision > 1 {
                        out.extend_from_slice(&buf);
                        precision -= 1;
                    }
                }
                let t = buf;
                if width > 0 {
                    width += t.iter().filter(|b| (**b & 0xC0) == 0x80).count() as i32;
                }
                text = t;
            }
            b'%' => text = b"%".to_vec(),
            b'n' => {
                text = Vec::new();
                width = 0;
            }
            _ => return out,
        }
        *appended = true;
        let pad = width as i64 - text.len() as i64;
        if pad > 0 {
            if !f.leftjustify {
                out.extend(std::iter::repeat(b' ').take(pad as usize));
            }
            out.extend_from_slice(&text);
            if f.leftjustify {
                out.extend(std::iter::repeat(b' ').take(pad as usize));
            }
        } else {
            out.extend_from_slice(&text);
        }
        p += 1;
    }
    out
}
