//! `refinery.lib.dt.isodate`: copied from the private functions of `src/units/formats/general/csv.rs`
//! (lines `parse_digits` to `isodate`), which are only compiled with the feature `formats`.

/// Reads exactly `count` ASCII digits; the text ends with a zero byte like a C string.
fn parse_digits(text: &[u8], p: usize, count: usize) -> Option<(usize, i64)> {
    let mut value = 0i64;
    for k in 0..count {
        let digit = text.get(p + k).copied().unwrap_or(0).wrapping_sub(b'0');
        if digit > 9 {
            return None;
        }
        value = value * 10 + digit as i64;
    }
    Some((p + count, value))
}

fn is_leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 31,
    }
}

/// The proleptic Gregorian ordinal of the first day of a year; the first of January in year one
/// is day one.
fn first_day_of_year(year: i64) -> i64 {
    let y = year - 1;
    y * 365 + y / 4 - y / 100 + y / 400 + 1
}

/// `iso_to_ymd`: the calendar date of a day in an ISO week.
fn iso_to_ymd(iso_year: i64, iso_week: i64, iso_day: i64) -> Option<(i64, i64, i64)> {
    if !(1..=9999).contains(&iso_year) {
        return None;
    }
    let first_day = first_day_of_year(iso_year);
    let first_weekday = (first_day + 6) % 7;
    if iso_week <= 0 || iso_week >= 53 {
        // A year has 53 weeks if it starts on a Thursday, or on a Wednesday in a leap year.
        let long = iso_week == 53 && (first_weekday == 3 || (first_weekday == 2 && is_leap(iso_year)));
        if !long {
            return None;
        }
    }
    if iso_day <= 0 || iso_day >= 8 {
        return None;
    }
    let mut week1_monday = first_day - first_weekday;
    if first_weekday > 3 {
        week1_monday += 7;
    }
    let mut ordinal = week1_monday + (iso_week - 1) * 7 + iso_day - 1;
    let mut year = iso_year;
    if ordinal < first_day {
        year -= 1;
    } else if ordinal >= first_day_of_year(iso_year + 1) {
        year += 1;
    }
    ordinal -= first_day_of_year(year);
    let mut month = 1;
    while ordinal >= days_in_month(year, month) {
        ordinal -= days_in_month(year, month);
        month += 1;
    }
    Some((year, month, ordinal + 1))
}

/// `_find_isoformat_datetime_separator`: where the date ends.
fn find_separator(text: &[u8]) -> Option<usize> {
    let len = text.len();
    let at = |k: usize| text.get(k).copied().unwrap_or(0);
    if len == 7 {
        return Some(7);
    }
    if at(4) == b'-' {
        if at(5) == b'W' {
            if len < 8 {
                return None;
            }
            if len > 8 && at(8) == b'-' {
                if len == 9 {
                    return None;
                }
                if len > 10 && at(10).is_ascii_digit() {
                    return Some(8);
                }
                return Some(10);
            }
            return Some(8);
        }
        return Some(10);
    }
    if at(4) == b'W' {
        let mut idx = 7;
        while idx < len && at(idx).is_ascii_digit() {
            idx += 1;
        }
        if idx < 9 {
            return Some(idx);
        }
        return Some(if idx % 2 == 0 { 7 } else { 8 });
    }
    Some(8)
}

/// `parse_isoformat_date`; `len` is the position of the separator.
fn parse_date(text: &[u8], len: usize) -> Option<(i64, i64, i64)> {
    let at = |k: usize| text.get(k).copied().unwrap_or(0);
    let (mut p, year) = parse_digits(text, 0, 4)?;
    let uses_separator = at(p) == b'-';
    if uses_separator {
        p += 1;
    }
    if at(p) == b'W' {
        p += 1;
        let (next, week) = parse_digits(text, p, 2)?;
        p = next;
        let mut day = 1;
        if p < len {
            if uses_separator {
                p += 1;
                if at(p - 1) != b'-' {
                    return None;
                }
            }
            day = parse_digits(text, p, 1)?.1;
        }
        return iso_to_ymd(year, week, day);
    }
    let (next, month) = parse_digits(text, p, 2)?;
    p = next;
    if uses_separator {
        p += 1;
        if at(p - 1) != b'-' {
            return None;
        }
    }
    let (_, day) = parse_digits(text, p, 2)?;
    Some((year, month, day))
}

/// `parse_hh_mm_ss_ff` for the text from `start` to `end`: the hour, minute, second and
/// microsecond, and whether the text goes on behind what was parsed.
fn parse_hh_mm_ss_ff(text: &[u8], start: usize, end: usize) -> Option<([i64; 4], bool)> {
    let at = |k: usize| text.get(k).copied().unwrap_or(0);
    let mut values = [0i64; 4];
    let mut p = start;
    let mut has_separator = true;
    for k in 0..3 {
        let (next, value) = parse_digits(text, p, 2)?;
        values[k] = value;
        p = next;
        let c = at(p);
        p += 1;
        if k == 0 {
            has_separator = c == b':';
        }
        if p >= end {
            return Some((values, c != 0));
        } else if has_separator && c == b':' {
            continue;
        } else if c == b'.' || c == b',' {
            break;
        } else if !has_separator {
            p -= 1;
        } else {
            return None;
        }
    }
    // the fraction of a second
    let to_parse = end.checked_sub(p).filter(|n| *n > 0)?.min(6);
    let (next, mut microsecond) = parse_digits(text, p, to_parse)?;
    p = next;
    for _ in to_parse..6 {
        microsecond *= 10;
    }
    values[3] = microsecond;
    while at(p).is_ascii_digit() {
        p += 1;
    }
    Some((values, at(p) != 0))
}

/// `datetime.fromisoformat(text).isoformat(' ', 'seconds')` of CPython 3.13, `None` where the
/// former raises a `ValueError`.
fn fromisoformat(text: &[u8]) -> Option<String> {
    let at = |k: usize| text.get(k).copied().unwrap_or(0);
    let separator = find_separator(text)?;
    let (year, month, day) = parse_date(text, separator)?;
    let mut time = [0i64; 4];
    // The offset from UTC in microseconds.
    let mut offset: Option<i64> = None;
    if text.len() > separator {
        // Any character can separate the date and the time.
        let mut p = separator;
        p += match at(p) {
            lead if lead & 0x80 == 0 => 1,
            lead if lead & 0xF0 == 0xE0 => 3,
            lead if lead & 0xF0 == 0xF0 => 4,
            _ => 2,
        };
        let end = text.len();
        let mut zone = p;
        loop {
            if matches!(at(zone), b'Z' | b'+' | b'-') {
                break;
            }
            zone += 1;
            if zone >= end {
                break;
            }
        }
        let (values, more) = parse_hh_mm_ss_ff(text, p, zone)?;
        time = values;
        if zone == end {
            if more {
                return None;
            }
        } else if at(zone) == b'Z' {
            if at(zone + 1) != 0 {
                return None;
            }
            offset = Some(0);
        } else {
            let sign = if at(zone) == b'-' { -1 } else { 1 };
            let (tz, more) = parse_hh_mm_ss_ff(text, zone + 1, end)?;
            if more {
                return None;
            }
            let seconds = sign * (tz[0] * 3600 + tz[1] * 60 + tz[2]);
            // An offset of zero seconds is UTC, whatever its fraction is.
            offset = Some(if seconds == 0 { 0 } else { seconds * 1_000_000 + sign * tz[3] });
        }
    }
    if let Some(offset) = offset {
        if offset.abs() >= 86400 * 1_000_000 {
            return None;
        }
    }
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return None;
    }
    if time[0] > 23 || time[1] > 59 || time[2] > 59 {
        return None;
    }
    let mut out = format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", year, month, day, time[0], time[1], time[2]);
    if let Some(offset) = offset {
        let sign = if offset < 0 { '-' } else { '+' };
        let offset = offset.abs();
        let (seconds, microseconds) = (offset / 1_000_000, offset % 1_000_000);
        out.push_str(&format!("{}{:02}:{:02}", sign, seconds / 3600, seconds / 60 % 60));
        if microseconds != 0 {
            out.push_str(&format!(":{:02}.{:06}", seconds % 60, microseconds));
        } else if seconds % 60 != 0 {
            out.push_str(&format!(":{:02}", seconds % 60));
        }
    }
    Some(out)
}

/// `refinery.lib.dt.isodate`, formatted with `isoformat(' ', 'seconds')`.
pub fn isodate(field: &str) -> Option<String> {
    let count = field.chars().count();
    if !(16..=24).contains(&count) {
        return None;
    }
    let end = field.char_indices().nth(19).map_or(field.len(), |(at, _)| at);
    let iso = field[..end].replacen(' ', "T", 1);
    fromisoformat(iso.as_bytes())
}

// Copied from `src/units/formats/general/csv.rs`: the Unicode digits of `str.isdigit` and `int`.
/// The first character of every range of ten decimal digits in Unicode 15.1, which is the
/// version of the Unicode database in the reference interpreter.
static DECIMAL_ZEROS: [u32; 68] = [
    0x30, 0x660, 0x6F0, 0x7C0, 0x966, 0x9E6, 0xA66, 0xAE6, 0xB66, 0xBE6, 0xC66, 0xCE6, 0xD66, 0xDE6, 0xE50, 0xED0,
    0xF20, 0x1040, 0x1090, 0x17E0, 0x1810, 0x1946, 0x19D0, 0x1A80, 0x1A90, 0x1B50, 0x1BB0, 0x1C40, 0x1C50, 0xA620,
    0xA8D0, 0xA900, 0xA9D0, 0xA9F0, 0xAA50, 0xABF0, 0xFF10, 0x104A0, 0x10D30, 0x11066, 0x110F0, 0x11136, 0x111D0,
    0x112F0, 0x11450, 0x114D0, 0x11650, 0x116C0, 0x11730, 0x118E0, 0x11950, 0x11C50, 0x11D50, 0x11DA0, 0x11F50,
    0x16A60, 0x16AC0, 0x16B50, 0x1D7CE, 0x1D7D8, 0x1D7E2, 0x1D7EC, 0x1D7F6, 0x1E140, 0x1E2F0, 0x1E4F0, 0x1E950,
    0x1FBF0,
];

/// The characters for which `str.isdigit` is true and `str.isdecimal` is not: superscripts,
/// circled digits and the like.
static OTHER_DIGITS: [(u32, u32); 20] = [
    (0xB2, 0xB3),
    (0xB9, 0xB9),
    (0x1369, 0x1371),
    (0x19DA, 0x19DA),
    (0x2070, 0x2070),
    (0x2074, 0x2079),
    (0x2080, 0x2089),
    (0x2460, 0x2468),
    (0x2474, 0x247C),
    (0x2488, 0x2490),
    (0x24EA, 0x24EA),
    (0x24F5, 0x24FD),
    (0x24FF, 0x24FF),
    (0x2776, 0x277E),
    (0x2780, 0x2788),
    (0x278A, 0x2792),
    (0x10A40, 0x10A43),
    (0x10E60, 0x10E68),
    (0x11052, 0x1105A),
    (0x1F100, 0x1F10A),
];

/// The value of a decimal digit: `unicodedata.decimal`.
pub fn decimal_value(c: char) -> Option<u32> {
    let code = c as u32;
    let at = DECIMAL_ZEROS.partition_point(|zero| *zero <= code);
    let zero = *DECIMAL_ZEROS.get(at.checked_sub(1)?)?;
    (code - zero < 10).then_some(code - zero)
}

/// `str.isdigit` for one character.
pub fn is_digit(c: char) -> bool {
    let code = c as u32;
    decimal_value(c).is_some() || OTHER_DIGITS.iter().any(|(a, b)| (*a..=*b).contains(&code))
}
