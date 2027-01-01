//! A strict reader of DER: elements with definite lengths, and the values that `pemeta` reads
//! from signatures (integers, object identifiers, strings, times) as `refinery.lib.asn1.values`
//! decodes them.

use num_bigint::BigInt;

/// One element: its tag and its bytes.
#[derive(Clone, Copy, Debug)]
pub struct Tlv<'a> {
    /// 0 universal, 1 application, 2 context-specific, 3 private.
    pub class: u8,
    pub constructed: bool,
    pub number: u32,
    /// The whole element.
    pub raw: &'a [u8],
    /// Its contents.
    pub body: &'a [u8],
}

pub const INTEGER: u32 = 2;
pub const BIT_STRING: u32 = 3;
pub const OCTET_STRING: u32 = 4;
pub const NULL: u32 = 5;
pub const OID: u32 = 6;
pub const SEQUENCE: u32 = 16;
pub const SET: u32 = 17;
pub const UTC_TIME: u32 = 23;
pub const GEN_TIME: u32 = 24;

impl<'a> Tlv<'a> {
    pub fn is(&self, class: u8, constructed: bool, number: u32) -> bool {
        self.class == class && self.constructed == constructed && self.number == number
    }

    pub fn is_universal(&self, number: u32) -> bool {
        self.class == 0 && self.number == number
    }

    /// The elements of a constructed element; `None` if its contents are not a sequence of
    /// complete elements.
    pub fn children(&self) -> Option<Vec<Tlv<'a>>> {
        if !self.constructed {
            return None;
        }
        children(self.body)
    }

    /// The single element inside an explicit tag.
    pub fn explicit(&self) -> Option<Tlv<'a>> {
        match self.children()?.as_slice() {
            [one] => Some(*one),
            _ => None,
        }
    }
}

/// Reads one element at the start of the data: the element and the number of bytes it takes.
pub fn read(data: &[u8]) -> Option<(Tlv<'_>, usize)> {
    let first = *data.first()?;
    let class = first >> 6;
    let constructed = first & 0x20 != 0;
    let mut pos = 1usize;
    let mut number = (first & 0x1F) as u32;
    if number == 0x1F {
        number = 0;
        loop {
            let b = *data.get(pos)?;
            pos += 1;
            if number > 0x00FF_FFFF {
                return None;
            }
            number = number << 7 | (b & 0x7F) as u32;
            if b & 0x80 == 0 {
                break;
            }
        }
    }
    let lb = *data.get(pos)?;
    pos += 1;
    let length = if lb & 0x80 == 0 {
        lb as usize
    } else {
        let n = (lb & 0x7F) as usize;
        if n == 0 || n > 8 {
            return None;
        }
        let mut length: u64 = 0;
        for _ in 0..n {
            length = length << 8 | *data.get(pos)? as u64;
            pos += 1;
        }
        usize::try_from(length).ok()?
    };
    let end = pos.checked_add(length)?;
    if end > data.len() {
        return None;
    }
    Some((Tlv { class, constructed, number, raw: &data[..end], body: &data[pos..end] }, end))
}

/// Reads exactly one element that spans all of the data.
pub fn read_all(data: &[u8]) -> Option<Tlv<'_>> {
    let (tlv, used) = read(data)?;
    (used == data.len()).then_some(tlv)
}

/// The elements that make up the data.
pub fn children(mut data: &[u8]) -> Option<Vec<Tlv<'_>>> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let (tlv, used) = read(data)?;
        out.push(tlv);
        data = &data[used..];
    }
    Some(out)
}

/// An INTEGER.
pub fn integer(tlv: &Tlv) -> Option<BigInt> {
    if !tlv.is(0, false, INTEGER) || tlv.body.is_empty() {
        return None;
    }
    Some(BigInt::from_signed_bytes_be(tlv.body))
}

/// The arcs of an OBJECT IDENTIFIER in dotted form, as `refinery.lib.asn1.values` reads them.
pub fn oid_text(body: &[u8]) -> Option<String> {
    let mut arcs: Vec<u128> = Vec::new();
    let mut arc: u128 = 0;
    let mut run = 0usize;
    for &b in body {
        if run == 0 && b == 0x80 {
            return None;
        }
        run += 1;
        if run > 18 {
            // More than 126 bits; the reference allows 20 bytes, which never occur here.
            return None;
        }
        arc = arc << 7 | (b & 0x7F) as u128;
        if b & 0x80 == 0 {
            arcs.push(arc);
            arc = 0;
            run = 0;
        }
    }
    if run != 0 || arcs.is_empty() {
        return None;
    }
    let first = arcs[0];
    let mut parts: Vec<String> = Vec::new();
    if first < 40 {
        parts.push("0".into());
        parts.push(first.to_string());
    } else if first < 80 {
        parts.push("1".into());
        parts.push((first - 40).to_string());
    } else {
        parts.push("2".into());
        parts.push((first - 80).to_string());
    }
    parts.extend(arcs[1..].iter().map(|a| a.to_string()));
    Some(parts.join("."))
}

/// An OBJECT IDENTIFIER element.
pub fn oid(tlv: &Tlv) -> Option<String> {
    if !tlv.is(0, false, OID) {
        return None;
    }
    oid_text(tlv.body)
}

/// The value of a primitive string element of a universal string type, decoded as the
/// reference decodes it; `Err` with the bytes where the reference has an `Invalid` value, and
/// `None` for types that are not strings.
pub fn string(number: u32, body: &[u8]) -> Option<Result<String, Vec<u8>>> {
    let invalid = || Err(body.to_vec());
    Some(match number {
        12 => std::str::from_utf8(body).map(|s| s.to_string()).or_else(|_| invalid()),
        18 | 19 | 22 | 23 | 24 | 26 => {
            if body.is_ascii() {
                Ok(body.iter().map(|b| *b as char).collect())
            } else {
                invalid()
            }
        }
        20 | 25 | 27 => Ok(body.iter().map(|b| *b as char).collect()),
        28 => {
            if !body.len().is_multiple_of(4) {
                return Some(invalid());
            }
            let mut s = String::new();
            for c in body.chunks(4) {
                let v = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
                match char::from_u32(v) {
                    Some(ch) => s.push(ch),
                    None => return Some(invalid()),
                }
            }
            Ok(s)
        }
        30 => {
            if !body.len().is_multiple_of(2) {
                return Some(invalid());
            }
            let units: Vec<u16> = body.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
            String::from_utf16(&units).or_else(|_| invalid())
        }
        _ => return None,
    })
}

/// A point in time with an optional offset from UTC in minutes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Moment {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    pub micro: u32,
    pub offset: Option<i32>,
}

impl Moment {
    /// Microseconds since 0001-01-01 in UTC (for moments that have an offset).
    pub fn utc_micros(&self) -> i128 {
        let days = days_from_civil(self.year, self.month, self.day) as i128;
        let seconds = days * 86400 + (self.hour * 3600 + self.minute * 60 + self.second) as i128
            - self.offset.unwrap_or(0) as i128 * 60;
        seconds * 1_000_000 + self.micro as i128
    }

    /// `datetime.isoformat(sep=' ')`.
    pub fn isoformat(&self) -> String {
        let mut s = format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        );
        if self.micro != 0 {
            s.push_str(&format!(".{:06}", self.micro));
        }
        if let Some(offset) = self.offset {
            let sign = if offset < 0 { '-' } else { '+' };
            let a = offset.unsigned_abs();
            s.push_str(&format!("{}{:02}:{:02}", sign, a / 60, a % 60));
        }
        s
    }
}

/// Days since 1970-01-01.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = m as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn days_in_month(year: i64, month: u32) -> u32 {
    crate::extract::date::days_in_month(year, month)
}

/// A UTCTime or GeneralizedTime: the text and the moment that it names, if any.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Time {
    pub text: String,
    pub moment: Option<Moment>,
}

impl Time {
    /// `Time.isoformat`: the moment, or else the text.
    pub fn isoformat(&self) -> String {
        match &self.moment {
            Some(m) => m.isoformat(),
            None => self.text.clone(),
        }
    }

    /// The moment if it names its time zone (`_moment` of `refinery.lib.asn1.signatures`).
    pub fn zoned(&self) -> Option<Moment> {
        self.moment.filter(|m| m.offset.is_some())
    }
}

fn digits(s: &[u8]) -> Option<u32> {
    if s.is_empty() || !s.iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.iter().try_fold(0u32, |a, c| a.checked_mul(10)?.checked_add((c - b'0') as u32))
}

/// `_zone`: the offset in minutes, `Err` where the reference raises.
fn zone(z: &[u8]) -> Result<Option<i32>, ()> {
    if z.is_empty() {
        return Ok(None);
    }
    if z == b"Z" {
        return Ok(Some(0));
    }
    let hours = digits(&z[1..3]).ok_or(())? as i32;
    let minutes = if z.len() > 3 { digits(&z[3..5]).ok_or(())? as i32 } else { 0 };
    if minutes >= 60 {
        return Err(());
    }
    let offset = hours * 60 + minutes;
    // `timezone` only accepts offsets below one day.
    if offset >= 24 * 60 {
        return Err(());
    }
    Ok(Some(if z[0] == b'-' { -offset } else { offset }))
}

fn make(year: i64, month: u32, day: u32, hour: u32, minute: u32, second: u32, offset: Option<i32>) -> Option<Moment> {
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    Some(Moment { year, month, day, hour, minute, second, micro: 0, offset })
}

/// `_moment(text, tag)`.
fn moment(text: &str, tag: u32) -> Option<Moment> {
    let t = text.as_bytes();
    if tag == UTC_TIME {
        // (\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?(Z|[+-]\d{4})
        let (body, z) = if t.last() == Some(&b'Z') {
            (&t[..t.len() - 1], &t[t.len() - 1..])
        } else if t.len() >= 5 && matches!(t[t.len() - 5], b'+' | b'-') {
            (&t[..t.len() - 5], &t[t.len() - 5..])
        } else {
            return None;
        };
        if z.len() == 5 && !z[1..].iter().all(|c| c.is_ascii_digit()) {
            return None;
        }
        if !(body.len() == 10 || body.len() == 12) || !body.iter().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let d = |k: usize| digits(&body[k..k + 2]).unwrap_or(0);
        let mut year = d(0) as i64;
        year += if year < 50 { 2000 } else { 1900 };
        let second = if body.len() == 12 { d(10) } else { 0 };
        let offset = zone(z).ok()?;
        return make(year, d(2), d(4), d(6), d(8), second, offset);
    }
    // (\d{4})(\d\d)(\d\d)(\d\d)(?:(\d\d)(\d\d)?)?(?:[.,](\d+))?(Z|[+-]\d\d(?:\d\d)?)?
    let n = t.len();
    let mut k = 0;
    let take = |k: &mut usize, count: usize| -> Option<u32> {
        if *k + count > n || !t[*k..*k + count].iter().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let v = digits(&t[*k..*k + count]);
        *k += count;
        v
    };
    let year = take(&mut k, 4)? as i64;
    let month = take(&mut k, 2)?;
    let day = take(&mut k, 2)?;
    let hour = take(&mut k, 2)?;
    let mut minute = None;
    let mut second = None;
    // The regular expression is greedy, but backtracks; digits that are not followed by what
    // the rest of the pattern accepts are tried as fewer groups.
    let rest_ok = |k: usize| -> bool { tail_ok(&t[k..]) };
    let mut candidates: Vec<(Option<u32>, Option<u32>, usize)> = Vec::new();
    if k + 4 <= n && t[k..k + 4].iter().all(|c| c.is_ascii_digit()) {
        candidates.push((digits(&t[k..k + 2]), digits(&t[k + 2..k + 4]), k + 4));
    }
    if k + 2 <= n && t[k..k + 2].iter().all(|c| c.is_ascii_digit()) {
        candidates.push((digits(&t[k..k + 2]), None, k + 2));
    }
    candidates.push((None, None, k));
    let mut chosen = None;
    for (m, s, next) in candidates {
        if rest_ok(next) {
            chosen = Some((m, s, next));
            break;
        }
    }
    let (m, s, next) = chosen?;
    minute = m.or(minute);
    second = s.or(second);
    k = next;
    let mut fraction: Option<&[u8]> = None;
    if k < n && matches!(t[k], b'.' | b',') && k + 1 < n && t[k + 1].is_ascii_digit() {
        let start = k + 1;
        let mut end = start;
        while end < n && t[end].is_ascii_digit() {
            end += 1;
        }
        fraction = Some(&t[start..end]);
        k = end;
    }
    let offset = zone(&t[k..]).ok()?;
    let mut result = make(year, month, day, hour, minute.unwrap_or(0), second.unwrap_or(0), offset)?;
    if let Some(fraction) = fraction {
        let unit: u64 = if second.is_some() {
            1
        } else if minute.is_some() {
            60
        } else {
            3600
        };
        let mut digits12: Vec<u8> = fraction.iter().take(12).copied().collect();
        while digits12.len() < 12 {
            digits12.push(b'0');
        }
        let value: u64 = digits12.iter().fold(0u64, |a, c| a * 10 + (c - b'0') as u64);
        let micros = (value as u128 * unit as u128 / 1_000_000) as i128;
        result = add_micros(result, micros)?;
    }
    Some(result)
}

/// Whether the text after the minutes and seconds matches `(?:[.,](\d+))?(Z|[+-]\d\d(?:\d\d)?)?$`.
fn tail_ok(t: &[u8]) -> bool {
    let mut k = 0;
    if k < t.len() && matches!(t[k], b'.' | b',') && k + 1 < t.len() && t[k + 1].is_ascii_digit() {
        k += 1;
        while k < t.len() && t[k].is_ascii_digit() {
            k += 1;
        }
    }
    let z = &t[k..];
    z.is_empty()
        || z == b"Z"
        || (matches!(z.first(), Some(b'+' | b'-'))
            && (z.len() == 3 || z.len() == 5)
            && z[1..].iter().all(|c| c.is_ascii_digit()))
}

fn add_micros(m: Moment, micros: i128) -> Option<Moment> {
    let total = (m.hour as i128 * 3600 + m.minute as i128 * 60 + m.second as i128) * 1_000_000 + m.micro as i128 + micros;
    let day_us = 86_400_000_000i128;
    let extra_days = total.div_euclid(day_us);
    let rem = total.rem_euclid(day_us);
    let days = days_from_civil(m.year, m.month, m.day) as i128 + extra_days;
    let date = crate::extract::date::DateTime::from_timestamp_utc((days * 86400) as i64)?;
    let secs = (rem / 1_000_000) as u32;
    Some(Moment {
        year: date.year,
        month: date.month,
        day: date.day,
        hour: secs / 3600,
        minute: secs / 60 % 60,
        second: secs % 60,
        micro: (rem % 1_000_000) as u32,
        offset: m.offset,
    })
}

/// A UTCTime or GeneralizedTime element; `None` for other elements or text that is not ASCII.
pub fn time(tlv: &Tlv) -> Option<Time> {
    if tlv.class != 0 || tlv.constructed || !(tlv.number == UTC_TIME || tlv.number == GEN_TIME) {
        return None;
    }
    let text = match string(tlv.number, tlv.body)? {
        Ok(text) => text,
        Err(_) => return None,
    };
    let moment = moment(&text, tlv.number);
    Some(Time { text, moment })
}

/// A BIT STRING: the unused bits and the bytes.
pub fn bit_string<'a>(tlv: &Tlv<'a>) -> Option<(u8, &'a [u8])> {
    if !tlv.is(0, false, BIT_STRING) || tlv.body.is_empty() {
        return None;
    }
    let unused = tlv.body[0];
    if unused > 7 || (unused != 0 && tlv.body.len() == 1) {
        return None;
    }
    Some((unused, &tlv.body[1..]))
}
