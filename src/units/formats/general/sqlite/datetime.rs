//! A port of the date and time functions of SQLite 3.45 (`date.c`). The functions that depend
//! on the clock or the local time zone ('now', 'localtime', 'utc') are not supported.

use super::printf::{convert_float, Flags, FloatKind};
use super::value::{atof, Val};
use super::SqlError;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum DateFn {
    Date,
    Time,
    DateTime,
    JulianDay,
    UnixEpoch,
    Strftime,
    TimeDiff,
}

#[derive(Clone, Copy, Default)]
struct Dt {
    ijd: i64,
    y: i32,
    m: i32,
    d: i32,
    h: i32,
    mi: i32,
    tz: i32,
    s: f64,
    valid_jd: bool,
    raw_s: bool,
    valid_ymd: bool,
    valid_hms: bool,
    valid_tz: bool,
    is_error: bool,
    use_subsec: bool,
}

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r')
}

fn at(z: &[u8], i: usize) -> u8 {
    z.get(i).copied().unwrap_or(0)
}

/// `getDigits`: parses fields like "40f-21a-21d"; returns the number of fields.
fn get_digits(z: &[u8], mut pos: usize, fmt: &str, out: &mut [i32]) -> usize {
    const MX: [i32; 6] = [12, 14, 24, 31, 59, 14712];
    let f = fmt.as_bytes();
    let mut cnt = 0;
    let mut k = 0;
    loop {
        let n = f[k] - b'0';
        let min = (f[k + 1] - b'0') as i32;
        let max = MX[(f[k + 2] - b'a') as usize];
        let next = f.get(k + 3).copied().unwrap_or(0);
        let mut val = 0i32;
        for _ in 0..n {
            let c = at(z, pos);
            if !c.is_ascii_digit() {
                return cnt;
            }
            val = val * 10 + (c - b'0') as i32;
            pos += 1;
        }
        if val < min || val > max || (next != 0 && next != at(z, pos)) {
            return cnt;
        }
        out[cnt] = val;
        pos += 1;
        cnt += 1;
        k += 4;
        if next == 0 {
            return cnt;
        }
    }
}

fn parse_timezone(z: &[u8], mut i: usize, p: &mut Dt) -> bool {
    while is_space(at(z, i)) {
        i += 1;
    }
    p.tz = 0;
    let c = at(z, i);
    let sgn;
    if c == b'-' {
        sgn = -1;
    } else if c == b'+' {
        sgn = 1;
    } else if c == b'Z' || c == b'z' {
        i += 1;
        while is_space(at(z, i)) {
            i += 1;
        }
        return at(z, i) != 0;
    } else {
        return c != 0;
    }
    i += 1;
    let mut v = [0i32; 2];
    if get_digits(z, i, "20b:20e", &mut v) != 2 {
        return true;
    }
    i += 5;
    p.tz = sgn * (v[1] + v[0] * 60);
    while is_space(at(z, i)) {
        i += 1;
    }
    at(z, i) != 0
}

/// Returns true on an error.
fn parse_hhmmss(z: &[u8], mut i: usize, p: &mut Dt) -> bool {
    let mut v = [0i32; 2];
    if get_digits(z, i, "20c:20e", &mut v) != 2 {
        return true;
    }
    let (h, m) = (v[0], v[1]);
    i += 5;
    let mut ms = 0.0f64;
    let s;
    if at(z, i) == b':' {
        i += 1;
        let mut w = [0i32; 1];
        if get_digits(z, i, "20e", &mut w) != 1 {
            return true;
        }
        s = w[0];
        i += 2;
        if at(z, i) == b'.' && at(z, i + 1).is_ascii_digit() {
            let mut scale = 1.0f64;
            i += 1;
            while at(z, i).is_ascii_digit() {
                ms = ms * 10.0 + (at(z, i) - b'0') as f64;
                scale *= 10.0;
                i += 1;
            }
            ms /= scale;
        }
    } else {
        s = 0;
    }
    p.valid_jd = false;
    p.raw_s = false;
    p.valid_hms = true;
    p.h = h;
    p.mi = m;
    p.s = s as f64 + ms;
    if parse_timezone(z, i, p) {
        return true;
    }
    p.valid_tz = p.tz != 0;
    false
}

fn parse_yyyymmdd(z: &[u8], p: &mut Dt) -> bool {
    let mut i = 0;
    let neg = at(z, 0) == b'-';
    if neg {
        i += 1;
    }
    let mut v = [0i32; 3];
    if get_digits(z, i, "40f-21a-21d", &mut v) != 3 {
        return true;
    }
    i += 10;
    while is_space(at(z, i)) || at(z, i) == b'T' {
        i += 1;
    }
    if !parse_hhmmss(z, i, p) {
    } else if at(z, i) == 0 {
        p.valid_hms = false;
    } else {
        return true;
    }
    p.valid_jd = false;
    p.valid_ymd = true;
    p.y = if neg { -v[0] } else { v[0] };
    p.m = v[1];
    p.d = v[2];
    if p.valid_tz {
        compute_jd(p);
    }
    false
}

fn set_raw_number(p: &mut Dt, r: f64) {
    p.s = r;
    p.raw_s = true;
    if (0.0..5373484.5).contains(&r) {
        p.ijd = (r * 86400000.0 + 0.5) as i64;
        p.valid_jd = true;
    }
}

fn error(p: &mut Dt) {
    *p = Dt::default();
    p.is_error = true;
}

fn compute_jd(p: &mut Dt) {
    if p.valid_jd {
        return;
    }
    let (mut y, mut m, d) = if p.valid_ymd { (p.y, p.m, p.d) } else { (2000, 1, 1) };
    if !(-4713..=9999).contains(&y) || p.raw_s {
        error(p);
        return;
    }
    if m <= 2 {
        y -= 1;
        m += 12;
    }
    let a = y / 100;
    let b = 2 - a + (a / 4);
    let x1 = 36525 * (y + 4716) / 100;
    let x2 = 306001 * (m + 1) / 10000;
    p.ijd = (((x1 + x2 + d + b) as f64 - 1524.5) * 86400000.0) as i64;
    p.valid_jd = true;
    if p.valid_hms {
        p.ijd += (p.h * 3600000 + p.mi * 60000) as i64 + (p.s * 1000.0 + 0.5) as i64;
        if p.valid_tz {
            p.ijd -= p.tz as i64 * 60000;
            p.valid_ymd = false;
            p.valid_hms = false;
            p.valid_tz = false;
        }
    }
}

fn valid_jd(ijd: i64) -> bool {
    (0..=464269060799999).contains(&ijd)
}

fn compute_ymd(p: &mut Dt) {
    if p.valid_ymd {
        return;
    }
    if !p.valid_jd {
        p.y = 2000;
        p.m = 1;
        p.d = 1;
    } else if !valid_jd(p.ijd) {
        error(p);
        return;
    } else {
        let z = ((p.ijd + 43200000) / 86400000) as i32;
        let mut a = ((z as f64 - 1867216.25) / 36524.25) as i32;
        a = z + 1 + a - (a / 4);
        let b = a + 1524;
        let c = ((b as f64 - 122.1) / 365.25) as i32;
        let d = (36525 * (c & 32767)) / 100;
        let e = ((b - d) as f64 / 30.6001) as i32;
        let x1 = (30.6001 * e as f64) as i32;
        p.d = b - d - x1;
        p.m = if e < 14 { e - 1 } else { e - 13 };
        p.y = if p.m > 2 { c - 4716 } else { c - 4715 };
    }
    p.valid_ymd = true;
}

fn compute_hms(p: &mut Dt) {
    if p.valid_hms {
        return;
    }
    compute_jd(p);
    let day_ms = ((p.ijd + 43200000) % 86400000) as i32;
    p.s = (day_ms % 60000) as f64 / 1000.0;
    let day_min = day_ms / 60000;
    p.mi = day_min % 60;
    p.h = day_min / 60;
    p.raw_s = false;
    p.valid_hms = true;
}

fn compute_ymd_hms(p: &mut Dt) {
    compute_ymd(p);
    compute_hms(p);
}

fn clear_ymd_hms_tz(p: &mut Dt) {
    p.valid_ymd = false;
    p.valid_hms = false;
    p.valid_tz = false;
}

fn unsupported() -> SqlError {
    SqlError::unsupported("the current time or the local time zone")
}

fn eq_nocase(a: &[u8], b: &str) -> bool {
    a.eq_ignore_ascii_case(b.as_bytes())
}

/// Returns true on an error (the result is NULL).
fn parse_date_or_time(z: &[u8], p: &mut Dt) -> Result<bool, SqlError> {
    if !parse_yyyymmdd(z, p) {
        return Ok(false);
    }
    if !parse_hhmmss(z, 0, p) {
        return Ok(false);
    }
    if eq_nocase(z, "now") || eq_nocase(z, "subsec") || eq_nocase(z, "subsecond") {
        return Err(unsupported());
    }
    let a = atof(z);
    if a.rc > 0 {
        set_raw_number(p, a.value);
        return Ok(false);
    }
    Ok(true)
}

const XFORM: [(&str, f32, f32); 6] = [
    ("second", 4.6427e+14, 1.0),
    ("minute", 7.7379e+12, 60.0),
    ("hour", 1.2897e+11, 3600.0),
    ("day", 5373485.0, 86400.0),
    ("month", 176546.0, 2592000.0),
    ("year", 14713.0, 31536000.0),
];

/// Returns true if the modifier is not valid.
fn parse_modifier(z: &[u8], p: &mut Dt, idx: usize) -> Result<bool, SqlError> {
    let mut rc = true;
    let first = at(z, 0).to_ascii_lowercase();
    match first {
        b'a' => {
            if eq_nocase(z, "auto") {
                if idx > 1 {
                    return Ok(true);
                }
                if !p.raw_s || p.valid_jd {
                    rc = false;
                    p.raw_s = false;
                } else if p.s >= -21086676.0 * 10000.0 && p.s <= 25340230.0 * 10000.0 + 799.0 {
                    let r = p.s * 1000.0 + 210866760000000.0;
                    clear_ymd_hms_tz(p);
                    p.ijd = (r + 0.5) as i64;
                    p.valid_jd = true;
                    p.raw_s = false;
                    rc = false;
                }
            }
        }
        b'j' => {
            if eq_nocase(z, "julianday") {
                if idx > 1 {
                    return Ok(true);
                }
                if p.valid_jd && p.raw_s {
                    rc = false;
                    p.raw_s = false;
                }
            }
        }
        b'l' => {
            if eq_nocase(z, "localtime") {
                return Err(unsupported());
            }
        }
        b'u' => {
            if eq_nocase(z, "unixepoch") && p.raw_s {
                if idx > 1 {
                    return Ok(true);
                }
                let r = p.s * 1000.0 + 210866760000000.0;
                if (0.0..464269060800000.0).contains(&r) {
                    clear_ymd_hms_tz(p);
                    p.ijd = (r + 0.5) as i64;
                    p.valid_jd = true;
                    p.raw_s = false;
                    rc = false;
                }
            } else if eq_nocase(z, "utc") {
                return Err(unsupported());
            }
        }
        b'w' => {
            if z.len() >= 8 && z[..8].eq_ignore_ascii_case(b"weekday ") {
                let a = atof(&z[8..]);
                let r = a.value;
                if a.rc > 0 && (0.0..7.0).contains(&r) && (r as i32) as f64 == r {
                    let n = r as i64;
                    compute_ymd_hms(p);
                    p.valid_tz = false;
                    p.valid_jd = false;
                    compute_jd(p);
                    let mut zd = ((p.ijd + 129600000) / 86400000) % 7;
                    if zd > n {
                        zd -= 7;
                    }
                    p.ijd += (n - zd) * 86400000;
                    clear_ymd_hms_tz(p);
                    rc = false;
                }
            }
        }
        b's' => {
            if !(z.len() >= 9 && z[..9].eq_ignore_ascii_case(b"start of ")) {
                if eq_nocase(z, "subsec") || eq_nocase(z, "subsecond") {
                    p.use_subsec = true;
                    rc = false;
                }
                return Ok(rc);
            }
            if !p.valid_jd && !p.valid_ymd && !p.valid_hms {
                return Ok(rc);
            }
            let rest = &z[9..];
            compute_ymd(p);
            p.valid_hms = true;
            p.h = 0;
            p.mi = 0;
            p.s = 0.0;
            p.raw_s = false;
            p.valid_tz = false;
            p.valid_jd = false;
            if eq_nocase(rest, "month") {
                p.d = 1;
                rc = false;
            } else if eq_nocase(rest, "year") {
                p.m = 1;
                p.d = 1;
                rc = false;
            } else if eq_nocase(rest, "day") {
                rc = false;
            }
        }
        b'+' | b'-' | b'0'..=b'9' => {
            let z0 = z[0];
            let mut n = 1;
            while at(z, n) != 0 {
                let c = at(z, n);
                if c == b':' || is_space(c) {
                    break;
                }
                if c == b'-' {
                    let mut y = [0i32; 1];
                    if n == 5 && get_digits(z, 1, "40f", &mut y) == 1 {
                        break;
                    }
                    if n == 6 && get_digits(z, 1, "50f", &mut y) == 1 {
                        break;
                    }
                }
                n += 1;
            }
            let a = atof(&z[..n.min(z.len())]);
            if a.rc <= 0 {
                return Ok(true);
            }
            let mut r = a.value;
            let mut zz: &[u8] = z;
            let mut z2: &[u8] = z;
            if at(z, n) == b'-' {
                if z0 != b'+' && z0 != b'-' {
                    return Ok(true);
                }
                let mut v = [0i32; 3];
                if n == 5 {
                    if get_digits(z, 1, "40f-20a-20d", &mut v) != 3 {
                        return Ok(true);
                    }
                } else {
                    if get_digits(z, 1, "50f-20a-20d", &mut v) != 3 {
                        return Ok(true);
                    }
                    zz = &z[1..];
                }
                let (yy, mm, mut dd) = (v[0], v[1], v[2]);
                if mm >= 12 || dd >= 31 {
                    return Ok(true);
                }
                compute_ymd_hms(p);
                p.valid_jd = false;
                if z0 == b'-' {
                    p.y -= yy;
                    p.m -= mm;
                    dd = -dd;
                } else {
                    p.y += yy;
                    p.m += mm;
                }
                let x = if p.m > 0 { (p.m - 1) / 12 } else { (p.m - 12) / 12 };
                p.y += x;
                p.m -= x * 12;
                compute_jd(p);
                p.valid_hms = false;
                p.valid_ymd = false;
                p.ijd += dd as i64 * 86400000;
                if at(zz, 11) == 0 {
                    return Ok(false);
                }
                let mut hm = [0i32; 2];
                if is_space(at(zz, 11)) && get_digits(zz, 12, "20c:20e", &mut hm) == 2 {
                    z2 = &zz[12..];
                    n = 2;
                } else {
                    return Ok(true);
                }
            }
            if at(z2, n) == b':' {
                let mut start = 0;
                if !at(z2, 0).is_ascii_digit() {
                    start = 1;
                }
                let mut tx = Dt::default();
                if parse_hhmmss(z2, start, &mut tx) {
                    return Ok(true);
                }
                compute_jd(&mut tx);
                tx.ijd -= 43200000;
                let day = tx.ijd / 86400000;
                tx.ijd -= day * 86400000;
                if z0 == b'-' {
                    tx.ijd = -tx.ijd;
                }
                compute_jd(p);
                clear_ymd_hms_tz(p);
                p.ijd += tx.ijd;
                return Ok(false);
            }
            let mut i = n;
            while is_space(at(z, i)) {
                i += 1;
            }
            let rest: Vec<u8> = z[i.min(z.len())..].iter().take_while(|b| **b != 0).copied().collect();
            let mut len = rest.len();
            if !(3..=10).contains(&len) {
                return Ok(true);
            }
            if rest[len - 1].to_ascii_lowercase() == b's' {
                len -= 1;
            }
            compute_jd(p);
            let rounder = if r < 0.0 { -0.5 } else { 0.5 };
            for (k, (name, limit, xform)) in XFORM.iter().enumerate() {
                let limit = *limit as f64;
                if name.len() == len && rest[..len].eq_ignore_ascii_case(name.as_bytes()) && r > -limit && r < limit {
                    if k == 4 {
                        compute_ymd_hms(p);
                        p.m += r as i32;
                        let x = if p.m > 0 { (p.m - 1) / 12 } else { (p.m - 12) / 12 };
                        p.y += x;
                        p.m -= x * 12;
                        p.valid_jd = false;
                        r -= (r as i32) as f64;
                    } else if k == 5 {
                        let y = r as i32;
                        compute_ymd_hms(p);
                        p.y += y;
                        p.valid_jd = false;
                        r -= (r as i32) as f64;
                    }
                    compute_jd(p);
                    p.ijd += (r * 1000.0 * *xform as f64 + rounder) as i64;
                    rc = false;
                    break;
                }
            }
            clear_ymd_hms_tz(p);
        }
        _ => {}
    }
    let _ = &mut rc;
    Ok(rc)
}

/// `isDate`: returns None if the result is NULL.
fn is_date(args: &[Val]) -> Result<Option<Dt>, SqlError> {
    let mut p = Dt::default();
    if args.is_empty() {
        return Err(unsupported());
    }
    match &args[0] {
        Val::Int(_) | Val::Real(_) => set_raw_number(&mut p, args[0].to_real()),
        Val::Null => return Ok(None),
        v => {
            let Some(t) = v.to_text() else { return Ok(None) };
            let t: Vec<u8> = t.split(|b| *b == 0).next().unwrap_or(&[]).to_vec();
            if parse_date_or_time(&t, &mut p)? {
                return Ok(None);
            }
        }
    }
    for (i, a) in args.iter().enumerate().skip(1) {
        let Some(t) = a.to_text() else { return Ok(None) };
        let t: Vec<u8> = t.split(|b| *b == 0).next().unwrap_or(&[]).to_vec();
        if parse_modifier(&t, &mut p, i)? {
            return Ok(None);
        }
    }
    compute_jd(&mut p);
    if p.is_error || !valid_jd(p.ijd) {
        return Ok(None);
    }
    if args.len() == 1 && p.valid_ymd && p.d > 28 {
        p.valid_ymd = false;
    }
    Ok(Some(p))
}

fn days_after_jan01(p: &Dt) -> i64 {
    let mut j = *p;
    j.valid_jd = false;
    j.m = 1;
    j.d = 1;
    compute_jd(&mut j);
    (p.ijd - j.ijd + 43200000) / 86400000
}

fn days_after_monday(p: &Dt) -> i64 {
    ((p.ijd + 43200000) / 86400000) % 7
}

fn days_after_sunday(p: &Dt) -> i64 {
    ((p.ijd + 129600000) / 86400000) % 7
}

fn fixed(v: f64, width: i32, precision: i32, zeropad: bool) -> String {
    let f = Flags { zeropad, ..Flags::default() };
    let mut s = String::from_utf8_lossy(&convert_float(v, FloatKind::Float, false, precision, width, f)).into_owned();
    while (s.len() as i32) < width {
        s.insert(0, ' ');
    }
    s
}

fn g16(v: f64) -> String {
    String::from_utf8_lossy(&convert_float(v, FloatKind::Generic, false, 16, 0, Flags::default())).into_owned()
}

fn ymd_text(p: &Dt) -> String {
    let y = p.y.abs();
    let mut s = format!("{}{}{}{}-{:02}-{:02}", (y / 1000) % 10, (y / 100) % 10, (y / 10) % 10, y % 10, p.m % 100, p.d % 100);
    if p.y < 0 {
        s.insert(0, '-');
    }
    s
}

fn hms_text(p: &Dt) -> String {
    let mut s = format!("{}{}:{}{}:", (p.h / 10) % 10, p.h % 10, (p.mi / 10) % 10, p.mi % 10);
    if p.use_subsec {
        let ms = (1000.0 * p.s + 0.5) as i32;
        s.push_str(&format!("{}{}.{}{}{}", (ms / 10000) % 10, (ms / 1000) % 10, (ms / 100) % 10, (ms / 10) % 10, ms % 10));
    } else {
        let si = p.s as i32;
        s.push_str(&format!("{}{}", (si / 10) % 10, si % 10));
    }
    s
}

fn strftime(fmt: &[u8], mut x: Dt) -> Option<Vec<u8>> {
    compute_jd(&mut x);
    compute_ymd_hms(&mut x);
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    let mut j = 0;
    while i < fmt.len() {
        if fmt[i] != b'%' {
            i += 1;
            continue;
        }
        if j < i {
            out.extend_from_slice(&fmt[j..i]);
        }
        i += 1;
        j = i + 1;
        let cf = at(fmt, i);
        let piece: String = match cf {
            b'd' => format!("{:02}", x.d),
            b'e' => format!("{:2}", x.d),
            b'f' => {
                let s = if x.s > 59.999 { 59.999 } else { x.s };
                fixed(s, 6, 3, true)
            }
            b'F' => format!("{}-{:02}-{:02}", pad4(x.y), x.m, x.d),
            b'H' => format!("{:02}", x.h),
            b'k' => format!("{:2}", x.h),
            b'I' | b'l' => {
                let mut h = x.h;
                if h > 12 {
                    h -= 12;
                }
                if h == 0 {
                    h = 12;
                }
                if cf == b'I' {
                    format!("{:02}", h)
                } else {
                    format!("{:2}", h)
                }
            }
            b'j' => format!("{:03}", days_after_jan01(&x) + 1),
            b'J' => g16(x.ijd as f64 / 86400000.0),
            b'm' => format!("{:02}", x.m),
            b'M' => format!("{:02}", x.mi),
            b'p' => (if x.h >= 12 { "PM" } else { "AM" }).to_string(),
            b'P' => (if x.h >= 12 { "pm" } else { "am" }).to_string(),
            b'R' => format!("{:02}:{:02}", x.h, x.mi),
            b's' => {
                if x.use_subsec {
                    fixed((x.ijd - 21086676 * 10000000) as f64 / 1000.0, 0, 3, false)
                } else {
                    format!("{}", x.ijd / 1000 - 21086676 * 10000)
                }
            }
            b'S' => format!("{:02}", x.s as i32),
            b'T' => format!("{:02}:{:02}:{:02}", x.h, x.mi, x.s as i32),
            b'w' => {
                let mut c = (days_after_sunday(&x) as u8 + b'0') as char;
                if c == '0' && cf == b'u' {
                    c = '7';
                }
                c.to_string()
            }
            b'W' => format!("{:02}", (days_after_jan01(&x) - days_after_monday(&x) + 7) / 7),
            b'Y' => pad4(x.y),
            b'%' => "%".to_string(),
            _ => return None,
        };
        out.extend_from_slice(piece.as_bytes());
        i += 1;
    }
    if j < i && j < fmt.len() {
        out.extend_from_slice(&fmt[j..fmt.len()]);
    }
    Some(out)
}

/// `%04d`
fn pad4(v: i32) -> String {
    if v < 0 {
        format!("-{:03}", -v)
    } else {
        format!("{:04}", v)
    }
}

fn timediff(a: &Val, b: &Val) -> Result<Val, SqlError> {
    let Some(mut d1) = is_date(std::slice::from_ref(a))? else { return Ok(Val::Null) };
    let Some(mut d2) = is_date(std::slice::from_ref(b))? else { return Ok(Val::Null) };
    compute_ymd_hms(&mut d1);
    compute_ymd_hms(&mut d2);
    let sign;
    let mut y;
    let mut m;
    if d1.ijd >= d2.ijd {
        sign = '+';
        y = d1.y - d2.y;
        if y != 0 {
            d2.y = d1.y;
            d2.valid_jd = false;
            compute_jd(&mut d2);
        }
        m = d1.m - d2.m;
        if m < 0 {
            y -= 1;
            m += 12;
        }
        if m != 0 {
            d2.m = d1.m;
            d2.valid_jd = false;
            compute_jd(&mut d2);
        }
        while d1.ijd < d2.ijd {
            m -= 1;
            if m < 0 {
                m = 11;
                y -= 1;
            }
            d2.m -= 1;
            if d2.m < 1 {
                d2.m = 12;
                d2.y -= 1;
            }
            d2.valid_jd = false;
            compute_jd(&mut d2);
        }
        d1.ijd -= d2.ijd;
        d1.ijd += 1486995408 * 100000;
    } else {
        sign = '-';
        y = d2.y - d1.y;
        if y != 0 {
            d2.y = d1.y;
            d2.valid_jd = false;
            compute_jd(&mut d2);
        }
        m = d2.m - d1.m;
        if m < 0 {
            y -= 1;
            m += 12;
        }
        if m != 0 {
            d2.m = d1.m;
            d2.valid_jd = false;
            compute_jd(&mut d2);
        }
        while d1.ijd > d2.ijd {
            m -= 1;
            if m < 0 {
                m = 11;
                y -= 1;
            }
            d2.m += 1;
            if d2.m > 12 {
                d2.m = 1;
                d2.y += 1;
            }
            d2.valid_jd = false;
            compute_jd(&mut d2);
        }
        d1.ijd = d2.ijd - d1.ijd;
        d1.ijd += 1486995408 * 100000;
    }
    d1.valid_ymd = false;
    d1.valid_hms = false;
    d1.valid_tz = false;
    compute_ymd_hms(&mut d1);
    Ok(Val::text(&format!("{}{}-{:02}-{:02} {:02}:{:02}:{}", sign, pad4(y), m, d1.d - 1, d1.h, d1.mi, fixed(d1.s, 6, 3, true))))
}

pub fn call(f: DateFn, args: &[Val]) -> Result<Val, SqlError> {
    match f {
        DateFn::TimeDiff => timediff(&args[0], &args[1]),
        DateFn::Strftime => {
            if args.is_empty() {
                return Ok(Val::Null);
            }
            let Some(fmt) = args[0].to_text() else { return Ok(Val::Null) };
            let fmt: Vec<u8> = fmt.split(|b| *b == 0).next().unwrap_or(&[]).to_vec();
            let Some(x) = is_date(&args[1..])? else { return Ok(Val::Null) };
            Ok(match strftime(&fmt, x) {
                Some(t) => Val::Text(t),
                None => Val::Null,
            })
        }
        _ => {
            let Some(mut x) = is_date(args)? else { return Ok(Val::Null) };
            Ok(match f {
                DateFn::JulianDay => {
                    compute_jd(&mut x);
                    Val::Real(x.ijd as f64 / 86400000.0)
                }
                DateFn::UnixEpoch => {
                    compute_jd(&mut x);
                    if x.use_subsec {
                        Val::Real((x.ijd - 21086676 * 10000000) as f64 / 1000.0)
                    } else {
                        Val::Int(x.ijd / 1000 - 21086676 * 10000)
                    }
                }
                DateFn::Date => {
                    compute_ymd(&mut x);
                    Val::text(&ymd_text(&x))
                }
                DateFn::Time => {
                    compute_hms(&mut x);
                    Val::text(&hms_text(&x))
                }
                _ => {
                    compute_ymd_hms(&mut x);
                    Val::text(&format!("{} {}", ymd_text(&x), hms_text(&x)))
                }
            })
        }
    }
}
