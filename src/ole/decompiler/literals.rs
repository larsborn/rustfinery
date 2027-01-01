//! Literals of the decompiler: VBA string literals, floats, currency and dates in the notation of
//! the reference.

use num_bigint::BigInt;

use crate::value::float_repr;

const CONTROL_CHARS: &[(&str, &str)] = &[
    ("\r\n", "vbCrLf"),
    ("\r", "vbCr"),
    ("\n", "vbLf"),
    ("\0", "vbNullChar"),
    ("\t", "vbTab"),
    ("\u{8}", "vbBack"),
    ("\u{c}", "vbFormFeed"),
    ("\u{b}", "vbVerticalTab"),
];

/// Convert a string into a valid VBA string literal, separating out control sequences as
/// separately concatenated parts.
pub fn vba_string_literal(value: &str) -> String {
    let mut concat: Vec<String> = Vec::new();
    let mut buffer = String::new();
    let mut rest = value;
    'outer: while !rest.is_empty() {
        for (seq, name) in CONTROL_CHARS {
            if rest.starts_with(seq) {
                if !buffer.is_empty() {
                    concat.push(format!("\"{}\"", buffer));
                    buffer.clear();
                }
                concat.push((*name).to_string());
                rest = &rest[seq.len()..];
                continue 'outer;
            }
        }
        let c = rest.chars().next().unwrap();
        if c == '"' {
            buffer.push_str("\"\"");
        } else {
            buffer.push(c);
        }
        rest = &rest[c.len_utf8()..];
    }
    if !buffer.is_empty() {
        concat.push(format!("\"{}\"", buffer));
    }
    if concat.is_empty() {
        return "\"\"".into();
    }
    concat.join(" & ")
}

/// Python's `int(value)` of a finite float as a decimal string.
pub fn float_int_str(value: f64) -> String {
    let t = value.trunc();
    if t.abs() < 9.0e15 {
        return format!("{}", t as i64);
    }
    let bits = t.to_bits();
    let negative = bits >> 63 != 0;
    let exponent = ((bits >> 52) & 0x7FF) as i64 - 1075;
    let mantissa = (bits & ((1u64 << 52) - 1)) | (1u64 << 52);
    let mut n = BigInt::from(mantissa);
    if exponent >= 0 {
        n <<= exponent as usize;
    } else {
        n >>= (-exponent) as usize;
    }
    if negative {
        n = -n;
    }
    n.to_string()
}

/// Python's `f'{value:.{places}f}'`.
pub fn fixed(value: f64, places: usize) -> String {
    format!("{:.*}", places, value)
}

/// `VBADecompiler._format_float`
pub fn format_float(value: f64) -> String {
    let text = float_repr(value);
    if !text.contains('e') && !text.contains('E') {
        return text;
    }
    let av = value.abs();
    if av >= 1e15 {
        let (sig, exp) = text.split_once('e').unwrap();
        let exp: i64 = exp.parse().unwrap();
        return format!("{}E{}{}", sig, if exp >= 0 { "+" } else { "-" }, exp.abs());
    }
    let unsigned = text.trim_start_matches('-');
    let sig: String = unsigned.split('e').next().unwrap().replace('.', "");
    let exp: i64 = text.split('e').nth(1).unwrap().parse().unwrap();
    let mut sig_digits = sig.trim_end_matches('0').len() as i64;
    if sig_digits == 0 {
        sig_digits = 1;
    }
    let dec_places = if av < 1.0 { (sig_digits - exp - 1).max(0) } else { 0 };
    let mut result = fixed(value, dec_places.max(1) as usize);
    if result.contains('.') {
        result = result.trim_end_matches('0').trim_end_matches('.').to_string();
    }
    result
}

/// Python's `val / 10000` for an integer `val`, correctly rounded.
pub fn div10000(val: i64) -> f64 {
    if val == 0 {
        return 0.0;
    }
    let negative = val < 0;
    let a = val.unsigned_abs() as u128;
    let mut s: i32 = 0;
    while ((a << s) / 10000) < (1u128 << 53) {
        s += 1;
    }
    let n = a << s;
    let q2 = n / 10000;
    let sticky = n % 10000 != 0;
    // q2 has 54 bits at least; reduce to 54 bits exactly, keeping sticky bits.
    let mut q = q2;
    let mut extra = 0;
    let mut sticky = sticky;
    while q >= (1u128 << 54) {
        sticky |= q & 1 != 0;
        q >>= 1;
        extra += 1;
    }
    let round = q & 1 != 0;
    let mut m = q >> 1;
    if round && (sticky || m & 1 != 0) {
        m += 1;
    }
    let r = (m as f64) * 2f64.powi(1 + extra - s);
    if negative {
        -r
    } else {
        r
    }
}

/// Python's `timedelta(days=value)` in microseconds; `Err` for the errors of Python
/// (`ValueError`, `OverflowError`).
fn timedelta_us(value: f64) -> Result<i128, ()> {
    if !value.is_finite() {
        return Err(());
    }
    const US_PER_DAY: i128 = 86_400_000_000;
    let intpart = value.trunc();
    let frac = value - intpart;
    let mut sum: i128;
    let mut leftover = 0.0f64;
    let ip = big_from_f64(intpart).ok_or(())?;
    sum = ip.checked_mul(US_PER_DAY).ok_or(())?;
    if frac != 0.0 {
        let d = 86_400_000_000.0f64 * frac;
        let ip2 = d.trunc();
        let fp2 = d - ip2;
        sum += big_from_f64(ip2).ok_or(())?;
        leftover += fp2;
    }
    if leftover != 0.0 {
        let mut whole = leftover.round();
        if (whole - leftover).abs() == 0.5 {
            let odd = if sum.rem_euclid(2) == 1 { 1.0 } else { 0.0 };
            whole = 2.0 * ((leftover + odd) * 0.5).round() - odd;
        }
        sum += whole as i128;
    }
    let days = sum.div_euclid(US_PER_DAY);
    if days.abs() > 999_999_999 {
        return Err(());
    }
    Ok(sum)
}

fn big_from_f64(v: f64) -> Option<i128> {
    if v.abs() < 1.0e30 {
        Some(v as i128)
    } else {
        None
    }
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// `VBADecompiler._op_litdate` for the float value of the date.
pub fn date_literal(value: f64) -> String {
    let fail = || format!("#<date:{}>#", float_repr(value));
    let Ok(us) = timedelta_us(value) else {
        return fail();
    };
    const US_PER_DAY: i128 = 86_400_000_000;
    let epoch_days = days_from_civil(1899, 12, 30) as i128;
    let total = epoch_days * US_PER_DAY + us;
    let days = total.div_euclid(US_PER_DAY);
    let rem = total.rem_euclid(US_PER_DAY);
    let min_days = days_from_civil(1, 1, 1) as i128;
    let max_days = days_from_civil(9999, 12, 31) as i128;
    if days < min_days || days > max_days {
        return fail();
    }
    let (year, month, day) = civil_from_days(days as i64);
    let secs = (rem / 1_000_000) as i64;
    let hour = secs / 3600;
    let minute = (secs / 60) % 60;
    let second = secs % 60;
    let has_date = value.trunc() != 0.0;
    let has_time = value != value.trunc();
    let mut parts = Vec::new();
    if has_date {
        parts.push(format!("{}/{}/{}", month, day, year));
    }
    if has_time {
        let ampm = if hour < 12 { "AM" } else { "PM" };
        let h12 = if hour % 12 == 0 { 12 } else { hour % 12 };
        if second != 0 {
            parts.push(format!("{}:{:02}:{:02} {}", h12, minute, second, ampm));
        } else if minute != 0 {
            parts.push(format!("{}:{:02} {}", h12, minute, ampm));
        } else {
            parts.push(format!("{} {}", h12, ampm));
        }
    }
    if parts.is_empty() {
        parts.push(format!("{}/{}/{}", month, day, year));
    }
    format!("#{}#", parts.join(" "))
}
