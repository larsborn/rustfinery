//! The unit `datefix`, with what it needs of Python's `datetime`: `strptime`, `strftime` and
//! date arithmetic.

use num_bigint::BigInt;
use num_traits::ToPrimitive;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

use super::text::{is_space, strip, unicoded};

const WEEKDAYS: [&str; 7] = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
const MONTHS: [&str; 12] = [
    "January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November",
    "December",
];

/// The first digit of every block of decimal digits in Unicode.
const ZEROS: &[u32] = &[
    0x30, 0x660, 0x6F0, 0x7C0, 0x966, 0x9E6, 0xA66, 0xAE6, 0xB66, 0xBE6, 0xC66, 0xCE6, 0xD66, 0xDE6, 0xE50, 0xED0,
    0xF20, 0x1040, 0x1090, 0x17E0, 0x1810, 0x1946, 0x19D0, 0x1A80, 0x1A90, 0x1B50, 0x1BB0, 0x1C40, 0x1C50, 0xA620,
    0xA8D0, 0xA900, 0xA9D0, 0xA9F0, 0xAA50, 0xABF0, 0xFF10, 0x104A0, 0x10D30, 0x11066, 0x110F0, 0x11136, 0x111D0,
    0x112F0, 0x11450, 0x114D0, 0x11650, 0x116C0, 0x11730, 0x118E0, 0x11950, 0x11C50, 0x11D50, 0x11DA0, 0x11F50,
    0x16A60, 0x16AC0, 0x16B50, 0x1D7CE, 0x1D7D8, 0x1D7E2, 0x1D7EC, 0x1D7F6, 0x1E140, 0x1E2F0, 0x1E4F0, 0x1E950,
    0x1FBF0,
];

/// The value of a decimal digit of any script.
fn decimal(c: char) -> Option<u32> {
    let code = c as u32;
    if code < 0x80 {
        return c.to_digit(10);
    }
    ZEROS.iter().find(|zero| (**zero..**zero + 10).contains(&code)).map(|zero| code - zero)
}

/// Python's `str.isdigit` for one character: decimal digits and the digits that are no
/// numbers on their own, like superscripts.
fn is_digit(c: char) -> bool {
    decimal(c).is_some() || matches!(c as u32, 0xB2 | 0xB3 | 0xB9 | 0x2070 | 0x2074..=0x2079 | 0x2080..=0x2089 | 0x2460..=0x2468)
}

fn is_leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if is_leap(year) => 29,
        _ => 28,
    }
}

/// The number of days from 1970-01-01 to the given date.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (month as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    (year, month, day)
}

/// A naive `datetime.datetime`.
#[derive(Clone, Copy, Debug)]
struct DateTime {
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    micro: u32,
}

impl DateTime {
    fn new(year: i64, month: i64, day: i64, hour: i64, minute: i64, second: i64, micro: u32) -> Result<DateTime> {
        if !(1..=9999).contains(&year) {
            return Err(Error::Value(format!("year {} is out of range", year)));
        }
        if !(1..=12).contains(&month) {
            return Err(Error::Value("month must be in 1..12".into()));
        }
        if day < 1 || day > days_in_month(year, month as u32) as i64 {
            return Err(Error::Value("day is out of range for month".into()));
        }
        if !(0..=23).contains(&hour) {
            return Err(Error::Value("hour must be in 0..23".into()));
        }
        if !(0..=59).contains(&minute) {
            return Err(Error::Value("minute must be in 0..59".into()));
        }
        if !(0..=59).contains(&second) {
            return Err(Error::Value("second must be in 0..59".into()));
        }
        Ok(DateTime {
            year,
            month: month as u32,
            day: day as u32,
            hour: hour as u32,
            minute: minute as u32,
            second: second as u32,
            micro,
        })
    }

    /// The seconds since 1970-01-01 00:00:00.
    fn seconds(&self) -> i64 {
        days_from_civil(self.year, self.month, self.day) * 86400
            + self.hour as i64 * 3600
            + self.minute as i64 * 60
            + self.second as i64
    }

    fn from_seconds(seconds: i64, micro: u32) -> Result<DateTime> {
        let (year, month, day) = civil_from_days(seconds.div_euclid(86400));
        if !(1..=9999).contains(&year) {
            return Err(Error::Overflow("date value out of range".into()));
        }
        let rest = seconds.rem_euclid(86400);
        Ok(DateTime {
            year,
            month,
            day,
            hour: (rest / 3600) as u32,
            minute: (rest / 60 % 60) as u32,
            second: (rest % 60) as u32,
            micro,
        })
    }

    /// A port of `refinery.lib.dt.date_from_timestamp`.
    fn from_timestamp(stamp: &BigInt) -> Result<DateTime> {
        // The reference implementation asks the operating system, and the C runtime of Windows
        // knows no time after 3001-01-19 21:59:59; see PYTHON_BUGS.md.
        match stamp.to_i64().filter(|s| (0..=32536850399).contains(s)) {
            Some(seconds) => DateTime::from_seconds(seconds, 0),
            None => Err(Error::Io("[Errno 22] Invalid argument".into())),
        }
    }

    /// A port of `refinery.lib.dt.dostime`.
    fn from_dos(stamp: &BigInt) -> Result<DateTime> {
        let d: BigInt = stamp >> 16;
        let field = |value: &BigInt, mask: u32, shift: u32| -> i64 {
            ((value & BigInt::from(mask)) >> shift).to_i64().unwrap_or(0)
        };
        let t = stamp & BigInt::from(0xFFFF);
        let s = field(&t, 0x1F, 0) << 1;
        DateTime::new(
            field(&d, 0xFE00, 9) + 1980,
            field(&d, 0x01E0, 5),
            field(&d, 0x001F, 0),
            field(&t, 0xF800, 11),
            field(&t, 0x07E0, 5),
            if s == 60 { 59 } else { s },
            0,
        )
    }

    /// Monday is 0.
    fn weekday(&self) -> i64 {
        (days_from_civil(self.year, self.month, self.day) + 3).rem_euclid(7)
    }

    /// The day of the year, starting at 0.
    fn yday(&self) -> i64 {
        days_from_civil(self.year, self.month, self.day) - days_from_civil(self.year, 1, 1)
    }

    /// The year and the week of the ISO calendar.
    fn iso(&self) -> (i64, i64) {
        let weeks = |year: i64| -> i64 {
            let first = (days_from_civil(year, 1, 1) + 3).rem_euclid(7);
            if first == 3 || (first == 2 && is_leap(year)) {
                53
            } else {
                52
            }
        };
        let week = (self.yday() - self.weekday() + 10) / 7;
        if week < 1 {
            (self.year - 1, weeks(self.year - 1))
        } else if week > weeks(self.year) {
            (self.year + 1, 1)
        } else {
            (self.year, week)
        }
    }

    /// One directive of the C function `strftime`, as the C runtime of Windows formats it in
    /// the C locale. With `strip`, leading zeros are removed.
    fn directive(&self, code: char, strip: bool, out: &mut String) -> Result<()> {
        let number = |value: i64, width: usize| -> String {
            if strip {
                value.to_string()
            } else {
                format!("{:0width$}", value, width = width)
            }
        };
        let hour12 = if self.hour % 12 == 0 { 12 } else { self.hour % 12 } as i64;
        let sunday = (self.weekday() + 1) % 7;
        let nested = |codes: &str, separator: &str, out: &mut String| -> Result<()> {
            for (k, code) in codes.chars().enumerate() {
                if k > 0 {
                    out.push_str(separator);
                }
                self.directive(code, strip, out)?;
            }
            Ok(())
        };
        match code {
            '%' => out.push('%'),
            'n' => out.push('\n'),
            't' => out.push('\t'),
            'a' => out.push_str(&WEEKDAYS[self.weekday() as usize][..3]),
            'A' => out.push_str(WEEKDAYS[self.weekday() as usize]),
            'b' | 'h' => out.push_str(&MONTHS[self.month as usize - 1][..3]),
            'B' => out.push_str(MONTHS[self.month as usize - 1]),
            'p' => out.push_str(if self.hour < 12 { "AM" } else { "PM" }),
            'Y' => out.push_str(&number(self.year, 4)),
            'y' => out.push_str(&number(self.year % 100, 2)),
            'C' => out.push_str(&number(self.year / 100, 2)),
            'G' => out.push_str(&number(self.iso().0, 4)),
            'g' => out.push_str(&number(self.iso().0 % 100, 2)),
            'V' => out.push_str(&number(self.iso().1, 2)),
            'm' => out.push_str(&number(self.month as i64, 2)),
            'd' => out.push_str(&number(self.day as i64, 2)),
            'e' => {
                if strip {
                    out.push_str(&self.day.to_string());
                } else {
                    out.push_str(&format!("{:2}", self.day));
                }
            }
            'H' => out.push_str(&number(self.hour as i64, 2)),
            'I' => out.push_str(&number(hour12, 2)),
            'M' => out.push_str(&number(self.minute as i64, 2)),
            'S' => out.push_str(&number(self.second as i64, 2)),
            'j' => out.push_str(&number(self.yday() + 1, 3)),
            'U' => out.push_str(&number((self.yday() + 7 - sunday) / 7, 2)),
            'W' => out.push_str(&number((self.yday() + 7 - self.weekday()) / 7, 2)),
            'w' => out.push_str(&sunday.to_string()),
            'u' => out.push_str(&(self.weekday() + 1).to_string()),
            'D' => nested("mdy", "/", out)?,
            'F' => nested("Ymd", "-", out)?,
            'T' | 'X' => nested("HMS", ":", out)?,
            'R' => nested("HM", ":", out)?,
            'r' => {
                nested("IMS", ":", out)?;
                out.push(' ');
                self.directive('p', strip, out)?;
            }
            'x' if strip => {
                out.push_str(&format!("{}, {} {:02}, {}", WEEKDAYS[self.weekday() as usize], MONTHS[self.month as usize - 1], self.day, self.year));
            }
            'x' => nested("mdy", "/", out)?,
            'c' if strip => {
                self.directive('x', true, out)?;
                out.push(' ');
                self.directive('X', false, out)?;
            }
            'c' => {
                nested("abe", " ", out)?;
                out.push(' ');
                self.directive('T', false, out)?;
                out.push(' ');
                self.directive('Y', false, out)?;
            }
            _ => return Err(Error::Value("Invalid format string".into())),
        }
        Ok(())
    }

    /// Python's `datetime.strftime` for a naive date.
    fn strftime(&self, format: &str) -> Result<String> {
        let invalid = || Error::Value("Invalid format string".into());
        let chars: Vec<char> = format.chars().collect();
        let mut out = String::new();
        let mut k = 0;
        while k < chars.len() {
            let c = chars[k];
            k += 1;
            if c != '%' {
                out.push(c);
                continue;
            }
            let mut code = *chars.get(k).ok_or_else(invalid)?;
            k += 1;
            // These are replaced before the C runtime sees the format: a naive date has no
            // time zone.
            match code {
                'z' | 'Z' => continue,
                'f' => {
                    out.push_str(&format!("{:06}", self.micro));
                    continue;
                }
                ':' if chars.get(k) == Some(&'z') => {
                    k += 1;
                    continue;
                }
                _ => {}
            }
            let mut strip = false;
            if code == '#' {
                strip = true;
                code = *chars.get(k).ok_or_else(invalid)?;
                k += 1;
            }
            if code == 'y' && self.year < 1900 {
                return Err(Error::Value("format %y requires year >= 1900 on Windows".into()));
            }
            if code == 'E' || code == 'O' {
                // The C runtime of Windows accepts both modifiers for every directive.
                code = *chars.get(k).ok_or_else(invalid)?;
                k += 1;
            }
            if strip && matches!(code, 'a' | 'A' | 'b' | 'B' | 'h' | 'p' | 'X' | '%' | 'n' | 't') {
                strip = false;
            }
            self.directive(code, strip, &mut out)?;
        }
        Ok(out)
    }
}

/// An element of a format for `strptime`.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Elem {
    Literal(char),
    Space,
    Year,
    Month,
    Day,
    Hour,
    Minute,
    Second,
    Fraction,
    /// The name of a weekday or of a month, abbreviated or not.
    Name { month: bool, full: bool },
}

#[derive(Clone, Copy, Debug)]
struct Fields {
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
    micro: u32,
}

fn compile(format: &str) -> Result<Vec<Elem>> {
    let mut elems = Vec::new();
    let mut chars = format.chars().peekable();
    while let Some(c) = chars.next() {
        if is_space(c) {
            while chars.peek().map_or(false, |c| is_space(*c)) {
                chars.next();
            }
            elems.push(Elem::Space);
            continue;
        }
        if c != '%' {
            elems.push(Elem::Literal(c));
            continue;
        }
        let bad = |c: Option<char>| match c {
            Some(c) => Error::Value(format!("'{}' is a bad directive in format '{}'", c, format)),
            None => Error::Value("stray % in format".into()),
        };
        elems.push(match chars.next() {
            Some('Y') => Elem::Year,
            Some('m') => Elem::Month,
            Some('d') => Elem::Day,
            Some('H') => Elem::Hour,
            Some('M') => Elem::Minute,
            Some('S') => Elem::Second,
            Some('f') => Elem::Fraction,
            Some('a') => Elem::Name { month: false, full: false },
            Some('A') => Elem::Name { month: false, full: true },
            Some('b') => Elem::Name { month: true, full: false },
            Some('B') => Elem::Name { month: true, full: true },
            Some('%') => Elem::Literal('%'),
            other => return Err(bad(other)),
        });
    }
    Ok(elems)
}

fn same_letter(a: char, b: char) -> bool {
    a == b || a.to_lowercase().eq(b.to_lowercase())
}

/// The ways in which an element can match at a position, in the order in which the regular
/// expression of `_strptime` tries them: the number of characters and the value.
fn candidates(elem: Elem, text: &[char], pos: usize) -> Vec<(usize, i64)> {
    let digit = |k: usize| text.get(pos + k).and_then(|c| decimal(*c)).map(|d| d as i64);
    let mut found = Vec::new();
    // A number of two digits whose first digit is in the given range and whose second digit
    // is at most the given one.
    let two = |found: &mut Vec<(usize, i64)>, first: std::ops::RangeInclusive<i64>, min: i64, max: i64| {
        if let (Some(a), Some(b)) = (digit(0), digit(1)) {
            if first.contains(&a) && (min..=max).contains(&b) {
                found.push((2, a * 10 + b));
            }
        }
    };
    let one = |found: &mut Vec<(usize, i64)>, min: i64| {
        if let Some(a) = digit(0).filter(|a| *a >= min) {
            found.push((1, a));
        }
    };
    match elem {
        Elem::Literal(c) => {
            if text.get(pos).map_or(false, |d| same_letter(c, *d)) {
                found.push((1, 0));
            }
        }
        Elem::Space => {
            let run = text[pos..].iter().take_while(|c| is_space(**c)).count();
            found.extend((1..=run).rev().map(|n| (n, 0)));
        }
        Elem::Year => {
            if let (Some(a), Some(b), Some(c), Some(d)) = (digit(0), digit(1), digit(2), digit(3)) {
                found.push((4, a * 1000 + b * 100 + c * 10 + d));
            }
        }
        Elem::Month => {
            two(&mut found, 1..=1, 0, 2);
            two(&mut found, 0..=0, 1, 9);
            one(&mut found, 1);
        }
        Elem::Day => {
            two(&mut found, 3..=3, 0, 1);
            two(&mut found, 1..=2, 0, 9);
            two(&mut found, 0..=0, 1, 9);
            one(&mut found, 1);
            if text.get(pos) == Some(&' ') {
                if let Some(b) = digit(1).filter(|b| *b >= 1) {
                    found.push((2, b));
                }
            }
        }
        Elem::Hour => {
            two(&mut found, 2..=2, 0, 3);
            two(&mut found, 0..=1, 0, 9);
            one(&mut found, 0);
        }
        Elem::Minute => {
            two(&mut found, 0..=5, 0, 9);
            one(&mut found, 0);
        }
        Elem::Second => {
            two(&mut found, 6..=6, 0, 1);
            two(&mut found, 0..=5, 0, 9);
            one(&mut found, 0);
        }
        Elem::Fraction => {
            let run = text[pos..].iter().take(6).take_while(|c| c.is_ascii_digit()).count();
            for n in (1..=run).rev() {
                let digits: String = text[pos..pos + n].iter().collect();
                let padded = format!("{:0<6}", digits);
                found.push((n, padded.parse().unwrap_or(0)));
            }
        }
        Elem::Name { month, full } => {
            let names: &[&str] = if month { &MONTHS } else { &WEEKDAYS };
            let mut order: Vec<usize> = (0..names.len()).collect();
            let length = |k: usize| if full { names[k].len() } else { 3 };
            order.sort_by_key(|k| std::cmp::Reverse(length(*k)));
            for k in order {
                let name: Vec<char> = names[k].chars().take(length(k)).collect();
                let matches = text.len() >= pos + name.len()
                    && name.iter().zip(&text[pos..]).all(|(a, b)| same_letter(*a, *b));
                if matches {
                    found.push((name.len(), k as i64));
                }
            }
        }
    }
    found
}

fn match_from(elems: &[Elem], text: &[char], pos: usize, fields: Fields) -> Option<(usize, Fields)> {
    let Some((elem, rest)) = elems.split_first() else { return Some((pos, fields)) };
    for (length, value) in candidates(*elem, text, pos) {
        let mut next = fields;
        match elem {
            Elem::Year => next.year = value,
            Elem::Month => next.month = value,
            Elem::Day => next.day = value,
            Elem::Hour => next.hour = value,
            Elem::Minute => next.minute = value,
            Elem::Second => next.second = value,
            Elem::Fraction => next.micro = value as u32,
            Elem::Name { month: true, .. } => next.month = value + 1,
            _ => {}
        }
        if let Some(done) = match_from(rest, text, pos + length, next) {
            return Some(done);
        }
    }
    None
}

/// Python's `datetime.strptime` for the directives that this unit uses.
fn strptime(text: &str, format: &str) -> Result<DateTime> {
    let elems = compile(format)?;
    let chars: Vec<char> = text.chars().collect();
    let start = Fields { year: 1900, month: 1, day: 1, hour: 0, minute: 0, second: 0, micro: 0 };
    let Some((end, fields)) = match_from(&elems, &chars, 0, start) else {
        return Err(Error::Value(format!("time data '{}' does not match format '{}'", text, format)));
    };
    if end != chars.len() {
        let rest: String = chars[end..].iter().collect();
        return Err(Error::Value(format!("unconverted data remains: {}", rest)));
    }
    DateTime::new(fields.year, fields.month, fields.day, fields.hour, fields.minute, fields.second, fields.micro)
}

/// The formats that the unit tries, in the order of the reference implementation.
fn patterns() -> Vec<String> {
    let mut patterns = std::collections::BTreeSet::new();
    patterns.insert("%m/%d/%Y".to_string());
    patterns.insert("%a %b %d %Y %H:%M:%S".to_string());
    patterns.insert("%Y:%m:%d %H:%M:%S".to_string());
    for comma in [",", ""] {
        patterns.insert(format!("%m/%d/%Y{} %H:%M:%S", comma));
        for month in ["%B", "%b"] {
            for suffix in ["st", "nd", "rd", "th", ""] {
                patterns.insert(format!("{} %d{} %Y{} %H:%M:%S", month, suffix, comma));
                patterns.insert(format!("{} %d{} %Y", month, comma));
                patterns.insert(format!("%d{} {} %Y", comma, month));
                for day in ["%a", "%A"] {
                    patterns.insert(format!("{}{} %d{} {} %Y %H:%M:%S", day, comma, suffix, month));
                    patterns.insert(format!("{}{} {} %d{} %Y %H:%M:%S", day, comma, month, suffix));
                    patterns.insert(format!("{}{} {} %d{} %H:%M:%S %Y", day, comma, month, suffix));
                }
            }
        }
    }
    for separator in ["T", " "] {
        for fraction in ["Z%f", ".%f", ""] {
            patterns.insert(format!("%Y-%m-%d{}%H:%M:%S{}", separator, fraction));
        }
    }
    patterns.into_iter().collect()
}

/// A match of the pattern for time zones: where it ends and the offset in minutes.
fn match_zone(text: &[char], pos: usize) -> Option<(usize, i64)> {
    let at = |k: usize| text.get(k).copied();
    // An optional name of the universal time, with optional parentheses.
    let name = |start: usize| -> Option<usize> {
        let mut k = start;
        if at(k) == Some('(') {
            k += 1;
        }
        let word: String = text.get(k..k + 3)?.iter().collect();
        if word != "GMT" && word != "UTC" {
            return None;
        }
        k += 3;
        if at(k) == Some(')') {
            k += 1;
        }
        Some(k)
    };
    let digits = |k: usize| -> Option<i64> { Some(decimal(at(k)?)? as i64 * 10 + decimal(at(k + 1)?)? as i64) };
    let offset = |start: usize| -> Option<(usize, i64)> {
        let sign = match at(start)? {
            '+' => 1,
            '-' => -1,
            _ => return None,
        };
        let hours = digits(start + 1)?;
        let allowed = |k: usize| {
            !matches!(at(k), Some('-') | Some('T'))
                && !(at(k).map_or(false, is_space) && at(k + 1).map_or(false, |c| decimal(c).is_some()))
        };
        let mut k = start + 3;
        if at(k) == Some(':') && allowed(k + 1) {
            k += 1;
        } else if !allowed(k) {
            return None;
        }
        let mut minutes = 0;
        if let Some(m) = digits(k) {
            minutes = m;
            k += 2;
        }
        // An abbreviation of the time zone in parentheses.
        if at(k).map_or(false, is_space) && at(k + 1) == Some('(') {
            let letters = text[k + 2..].iter().take_while(|c| c.is_ascii_uppercase()).count();
            for count in (2..=letters.min(6)).rev() {
                if at(k + 2 + count) == Some(')') {
                    k += count + 3;
                    break;
                }
            }
        }
        Some((k, sign * (hours * 60 + minutes)))
    };
    let named = name(pos);
    if let Some(found) = offset(named.unwrap_or(pos)) {
        return Some(found);
    }
    named.map(|end| (end, 0))
}

/// A port of `datefix._extract_timezone`. An error means that there is more than one zone.
/// The pattern also takes the day of a date like `2025-08-20` for an offset; see PYTHON_BUGS.md.
fn extract_timezone(data: &str) -> std::result::Result<(String, Option<i64>), ()> {
    let chars: Vec<char> = data.chars().collect();
    let mut zone = None;
    let mut rest = String::new();
    let mut k = 0;
    while k < chars.len() {
        match match_zone(&chars, k) {
            Some((end, minutes)) => {
                if zone.is_some() {
                    return Err(());
                }
                zone = Some(minutes);
                k = end;
            }
            None => {
                rest.push(chars[k]);
                k += 1;
            }
        }
    }
    // Runs of whitespace become one space.
    let mut collapsed = String::new();
    let mut run: Vec<char> = Vec::new();
    for c in rest.chars().chain(std::iter::once('x')) {
        if is_space(c) {
            run.push(c);
            continue;
        }
        match run.len() {
            0 => {}
            1 => collapsed.push(run[0]),
            _ => collapsed.push(' '),
        }
        run.clear();
        collapsed.push(c);
    }
    collapsed.pop();
    Ok((strip(&collapsed).to_string(), zone))
}

fn convert(text: &str, format: &str, dos: bool) -> Result<String> {
    let mut data = strip(text).to_string();
    let chars: Vec<char> = data.chars().collect();
    // Dates as exiftool prints them: 2017:01:01
    if chars.len() > 10 && chars[4] == ':' && chars[7] == ':' {
        let part = |a: usize, b: usize| chars[a..b].iter().collect::<String>();
        data = format!("{}-{}-{}", part(0, 4), part(5, 7), part(8, chars.len()));
    }
    if let Some(head) = data.strip_suffix('Z') {
        data = head.to_string();
    }
    if data.starts_with("0x") {
        if let Ok(number) = crate::pyexpr::parse_int(&data, 16) {
            data = number.to_string();
        }
    }
    if !data.is_empty() && data.chars().all(is_digit) {
        // A digit like a superscript is no decimal digit: the reference implementation fails
        // for it; see PYTHON_BUGS.md.
        let digits: Option<Vec<u32>> = data.chars().map(decimal).collect();
        let digits = digits.ok_or_else(|| {
            Error::Value(format!("invalid literal for int() with base 10: {}", crate::value::str_repr(&data)))
        })?;
        let mut stamp = BigInt::from(0);
        for digit in &digits {
            stamp = stamp * 10 + digit;
        }
        let length = digits.len();
        if length > 14 {
            return Err(Error::Value(format!("cannot parse all-numeric string as date: {}", data)));
        }
        if length == 14 {
            return strptime(&data, "%Y%m%d%H%M%S")?.strftime(format);
        }
        if length == 13 {
            stamp /= 1000;
        }
        let date = if dos { DateTime::from_dos(&stamp)? } else { DateTime::from_timestamp(&stamp)? };
        return date.strftime(format);
    }
    let Ok((data, zone)) = extract_timezone(&data) else { return Ok(data) };
    for pattern in patterns() {
        let Ok(date) = strptime(&data, &pattern) else { continue };
        let date = match zone {
            None => date,
            Some(minutes) => DateTime::from_seconds(date.seconds() - minutes * 60, date.micro)?,
        };
        return date.strftime(format);
    }
    Ok(data)
}

/// Parses all kinds of date formats and unifies them into the same format.
#[derive(Default)]
pub struct Datefix;

impl Unit for Datefix {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let format = args.str("format")?;
        let dos = args.flag("dos");
        out.emit(unicoded(&data.data, |text| convert(text, format, dos))?);
        Ok(())
    }
}
