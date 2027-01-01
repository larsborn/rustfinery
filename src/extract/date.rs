//! Dates of extracted items: the parts of `datetime` and `refinery.lib.dt` that extractors use.

/// A calendar date and time without a time zone, like a naive Python `datetime`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DateTime {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
}

/// The number of days in the given month.
pub fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        _ => 0,
    }
}

impl DateTime {
    /// `datetime(year, month, day, hour, minute, second)`: `None` where Python raises an error.
    pub fn new(year: i64, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> Option<DateTime> {
        if !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
            return None;
        }
        if day < 1 || day > days_in_month(year, month) || hour > 23 || minute > 59 || second > 59 {
            return None;
        }
        Some(DateTime { year, month, day, hour, minute, second })
    }

    /// `refinery.lib.dt.date_from_timestamp`: the date of a timestamp in UTC.
    pub fn from_timestamp_utc(timestamp: i64) -> Option<DateTime> {
        let days = timestamp.div_euclid(86400);
        let seconds = timestamp.rem_euclid(86400) as u32;
        // The algorithm `civil_from_days` by Howard Hinnant.
        let z = days + 719468;
        let era = z.div_euclid(146097);
        let doe = z.rem_euclid(146097);
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
        let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
        let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
        DateTime::new(year, month, day, seconds / 3600, seconds / 60 % 60, seconds % 60)
    }

    /// `datetime.fromtimestamp(timestamp)`: the date of a timestamp in the local time zone of
    /// this machine. `None` where the platform cannot convert the timestamp; Python raises an
    /// `OSError` then.
    pub fn from_timestamp_local(timestamp: i64) -> Option<DateTime> {
        let tm = local::localtime(timestamp)?;
        DateTime::new(
            tm.tm_year as i64 + 1900,
            tm.tm_mon as u32 + 1,
            tm.tm_mday as u32,
            tm.tm_hour as u32,
            tm.tm_min as u32,
            // Python folds a leap second into the last second of the minute.
            (tm.tm_sec as u32).min(59),
        )
    }

    /// `refinery.lib.dt.dostime`: the date of a DOS timestamp, with the date in the high word.
    pub fn from_dos(stamp: u32) -> Option<DateTime> {
        let (d, t) = (stamp >> 16, stamp & 0xFFFF);
        let s = (t & 0x1F) << 1;
        DateTime::new(
            (((d & 0xFE00) >> 9) + 1980) as i64,
            (d & 0x01E0) >> 5,
            d & 0x001F,
            (t & 0xF800) >> 11,
            (t & 0x07E0) >> 5,
            if s == 60 { 59 } else { s },
        )
    }

    /// `datetime.isoformat(' ', 'seconds')`, the form in which dates become meta variables.
    pub fn isoformat(&self) -> String {
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }
}

impl std::fmt::Display for DateTime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.isoformat())
    }
}

/// The local time of the C runtime, which is what Python uses.
mod local {
    #[repr(C)]
    #[derive(Default)]
    pub struct Tm {
        pub tm_sec: i32,
        pub tm_min: i32,
        pub tm_hour: i32,
        pub tm_mday: i32,
        pub tm_mon: i32,
        pub tm_year: i32,
        pub tm_wday: i32,
        pub tm_yday: i32,
        pub tm_isdst: i32,
        // glibc and the BSDs append the offset and the name of the zone. The layout is the same
        // as in `crate::units::crypto::cipher::util`, which declares the same C functions.
        tm_gmtoff: i64,
        tm_zone: usize,
    }

    #[cfg(windows)]
    pub fn localtime(timestamp: i64) -> Option<Tm> {
        extern "C" {
            fn _localtime64_s(tm: *mut Tm, time: *const i64) -> i32;
        }
        let mut tm = Tm::default();
        // The function only reads the timestamp and writes the structure.
        let status = unsafe { _localtime64_s(&mut tm, &timestamp) };
        (status == 0).then_some(tm)
    }

    #[cfg(not(windows))]
    pub fn localtime(timestamp: i64) -> Option<Tm> {
        extern "C" {
            fn localtime_r(time: *const i64, tm: *mut Tm) -> *mut Tm;
        }
        let mut tm = Tm::default();
        // The function only reads the timestamp and writes the structure.
        let result = unsafe { localtime_r(&timestamp, &mut tm) };
        (!result.is_null()).then_some(tm)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_dates() {
        assert_eq!(DateTime::from_timestamp_utc(0).unwrap().isoformat(), "1970-01-01 00:00:00");
        assert_eq!(DateTime::from_timestamp_utc(951782400).unwrap().isoformat(), "2000-02-29 00:00:00");
        assert_eq!(DateTime::from_timestamp_utc(1700000000).unwrap().isoformat(), "2023-11-14 22:13:20");
    }

    #[test]
    fn dos_dates() {
        assert_eq!(DateTime::from_dos(0x5A8E_6C20).unwrap().isoformat(), "2025-04-14 13:33:00");
        assert_eq!(DateTime::from_dos(0), None);
    }
}
