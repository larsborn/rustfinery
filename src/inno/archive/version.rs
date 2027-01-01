//! `InnoVersion`: the version of the setup data format, and the table of known versions.

use std::cmp::Ordering;
use std::fmt;

use crate::error::{Error, Result};

pub mod ivf {
    pub const NO_FLAG: u32 = 0b0000;
    pub const LEGACY: u32 = 0b0001;
    pub const BITS16: u32 = 0b0010;
    pub const UTF_16: u32 = 0b0100;
    pub const INNO_SX: u32 = 0b1000;
    pub const LEGACY32: u32 = 0b0001;
    pub const LEGACY16: u32 = 0b0011;
    pub const IS_LEGACY: u32 = 0b0011;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InnoVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    pub build: u32,
    pub flags: u32,
}

const fn v(major: u32, minor: u32, patch: u32, build: u32, flags: u32) -> InnoVersion {
    InnoVersion { major, minor, patch, build, flags }
}

impl InnoVersion {
    pub const fn new(major: u32, minor: u32, patch: u32, build: u32, flags: u32) -> InnoVersion {
        v(major, minor, patch, build, flags)
    }

    pub fn semver(&self) -> (u32, u32, u32, u32) {
        (self.major, self.minor, self.patch, self.build)
    }

    pub fn unicode(&self) -> bool {
        self.flags & ivf::UTF_16 == ivf::UTF_16
    }

    pub fn legacy(&self) -> bool {
        self.flags & ivf::LEGACY != 0
    }

    pub fn ascii(&self) -> bool {
        self.flags & ivf::UTF_16 == 0
    }

    pub fn isx(&self) -> bool {
        self.flags & ivf::INNO_SX != 0
    }

    pub fn bits(&self) -> u32 {
        if self.flags & ivf::BITS16 != 0 {
            0x10
        } else {
            0x20
        }
    }

    /// Python's comparison of the named tuple with a shorter tuple: the version is at least the
    /// given one when the common prefix is greater or equal.
    pub fn cmp_tuple(&self, other: &[u32]) -> Ordering {
        let mine = [self.major, self.minor, self.patch, self.build, self.flags];
        for (a, b) in mine.iter().zip(other.iter()) {
            match a.cmp(b) {
                Ordering::Equal => continue,
                o => return o,
            }
        }
        if other.len() >= 5 {
            Ordering::Equal
        } else {
            Ordering::Greater
        }
    }

    /// `version >= (a, b, c)`.
    pub fn ge(&self, a: u32, b: u32, c: u32) -> bool {
        self.cmp_tuple(&[a, b, c]) != Ordering::Less
    }

    /// `version >= (a, b, c, d)`.
    pub fn ge4(&self, a: u32, b: u32, c: u32, d: u32) -> bool {
        self.cmp_tuple(&[a, b, c, d]) != Ordering::Less
    }

    pub fn lt(&self, a: u32, b: u32, c: u32) -> bool {
        !self.ge(a, b, c)
    }

    pub fn lt4(&self, a: u32, b: u32, c: u32, d: u32) -> bool {
        !self.ge4(a, b, c, d)
    }

    /// `version == (a, b, c)`: never true for the named tuple of five fields.
    pub fn eq3(&self, _a: u32, _b: u32, _c: u32) -> bool {
        false
    }

    /// `InnoVersion.ParseLegacy`.
    pub fn parse_legacy(dfn: &[u8]) -> Result<InnoVersion> {
        let fail = || Error::Value(format!("{}", crate::value::bytes_repr(dfn)));
        let split = dfn.iter().position(|b| *b == 0x1A).ok_or_else(fail)?;
        let text = std::str::from_utf8(&dfn[..split]).map_err(|_| fail())?;
        let rest = text.strip_prefix('i').ok_or_else(fail)?;
        let (numbers, bits) = rest.split_once("--").ok_or_else(fail)?;
        if bits != "16" && bits != "32" {
            return Err(fail());
        }
        let parts: Vec<&str> = numbers.split('.').collect();
        if parts.len() != 3 || parts.iter().any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit())) {
            return Err(fail());
        }
        let num = |s: &str| s.parse::<u32>().map_err(|_| fail());
        let major = num(parts[0])?;
        let minor = num(parts[1])?;
        let build = num(parts[2])?;
        // The reference compares the third number with b'16', which never holds for a build
        // number of a real installer, so every legacy version is a 32-bit one (bugs/inno.md).
        let flags = if parts[2] == "16" { ivf::LEGACY16 } else { ivf::LEGACY32 };
        Ok(v(major, minor, build, 0, flags))
    }

    /// `InnoVersion.Parse`: the versions in the identifier of the setup data.
    pub fn parse(dfn: &[u8]) -> Result<InnoVersion> {
        let mut versions = Vec::new();
        let pattern = crate::pyre::Regex::new(br"(.*?)\((\d+(?:\.\d+){2,3})(?:.*?\(([uU])\))?", crate::pyre::Flags::NONE)
            .map_err(|e| Error::Value(e.to_string()))?;
        for m in pattern.find_iter(dfn, 0, dfn.len()) {
            let prefix = m.group(1).unwrap_or(&[]);
            let numbers = m.group(2).unwrap_or(&[]);
            let unicode = m.group(3).is_some();
            let mut sv: Vec<u32> = Vec::new();
            for part in numbers.split(|b| *b == b'.') {
                let text = std::str::from_utf8(part).unwrap_or("0");
                sv.push(text.parse::<u32>().unwrap_or(u32::MAX));
            }
            sv.push(0);
            sv.truncate(4);
            let mut vf = ivf::NO_FLAG;
            if (sv[0], sv[1], sv[2], sv[3]) >= (6, 3, 0, 0) || unicode {
                vf |= ivf::UTF_16;
            }
            let has = |needle: &[u8]| prefix.windows(needle.len()).any(|w| w == needle);
            if has(b"My Inno Setup Extensions") || has(b"with ISX") {
                vf |= ivf::INNO_SX;
            }
            versions.push(v(sv[0], sv[1], sv[2], sv[3], vf));
        }
        match versions.len() {
            1 => Ok(versions[0]),
            2 => {
                let (a, b) = (versions[0], versions[1]);
                let m = a.semver().max(b.semver());
                Ok(v(m.0, m.1, m.2, m.3, a.flags | b.flags))
            }
            _ => Err(Error::Value(crate::value::bytes_repr(dfn))),
        }
    }

    pub fn is_ambiguous(&self) -> bool {
        match IS_AMBIGUOUS.iter().find(|(k, _)| k == self) {
            Some((_, a)) => *a,
            None => true,
        }
    }
}

impl fmt::Display for InnoVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = format!("v{}.{}.{:02}.{}", self.major, self.minor, self.patch, self.build);
        let mut a = "a";
        if self.flags & ivf::INNO_SX != 0 {
            a = "";
            s.push('x');
        }
        s.push_str(if self.flags & ivf::UTF_16 != 0 { "u" } else { a });
        match self.flags & ivf::IS_LEGACY {
            ivf::LEGACY16 => s.push_str("/16"),
            ivf::LEGACY32 => s.push_str("/32"),
            _ => {}
        }
        f.write_str(&s)
    }
}

use ivf::{INNO_SX as X, LEGACY16 as L16, LEGACY32 as L32, NO_FLAG as N, UTF_16 as U};

pub const DEFAULT_INNO_VERSION: InnoVersion = v(5, 0, 0, 0, U);

/// `_IS_AMBIGUOUS`, in the order of the reference.
pub static IS_AMBIGUOUS: &[(InnoVersion, bool)] = &[
    (v(1, 2, 10, 0, L16), false),
    (v(1, 2, 10, 0, L32), false),
    (v(1, 3, 3, 0, N), false),
    (v(1, 3, 9, 0, N), false),
    (v(1, 3, 10, 0, N), false),
    (v(1, 3, 10, 0, X), false),
    (v(1, 3, 12, 1, X), false),
    (v(1, 3, 21, 0, N), true),
    (v(1, 3, 21, 0, X), true),
    (v(1, 3, 24, 0, N), false),
    (v(1, 3, 24, 0, X), false),
    (v(1, 3, 25, 0, N), false),
    (v(1, 3, 25, 0, X), false),
    (v(2, 0, 0, 0, N), false),
    (v(2, 0, 1, 0, N), true),
    (v(2, 0, 2, 0, N), false),
    (v(2, 0, 5, 0, N), false),
    (v(2, 0, 6, 0, N), false),
    (v(2, 0, 6, 0, X), false),
    (v(2, 0, 7, 0, N), false),
    (v(2, 0, 8, 0, N), false),
    (v(2, 0, 8, 0, X), false),
    (v(2, 0, 10, 0, X), false),
    (v(2, 0, 11, 0, N), false),
    (v(2, 0, 11, 0, X), false),
    (v(2, 0, 17, 0, N), false),
    (v(2, 0, 17, 0, X), false),
    (v(2, 0, 18, 0, N), false),
    (v(2, 0, 18, 0, X), false),
    (v(3, 0, 0, 0, N), false),
    (v(3, 0, 1, 0, N), false),
    (v(3, 0, 1, 0, X), false),
    (v(3, 0, 3, 0, N), true),
    (v(3, 0, 3, 0, X), true),
    (v(3, 0, 4, 0, N), false),
    (v(3, 0, 4, 0, X), false),
    (v(3, 0, 5, 0, N), false),
    (v(3, 0, 6, 1, X), false),
    (v(4, 0, 0, 0, N), false),
    (v(4, 0, 1, 0, N), false),
    (v(4, 0, 3, 0, N), false),
    (v(4, 0, 5, 0, N), false),
    (v(4, 0, 9, 0, N), false),
    (v(4, 0, 10, 0, N), false),
    (v(4, 0, 11, 0, N), false),
    (v(4, 1, 0, 0, N), false),
    (v(4, 1, 2, 0, N), false),
    (v(4, 1, 3, 0, N), false),
    (v(4, 1, 4, 0, N), false),
    (v(4, 1, 5, 0, N), false),
    (v(4, 1, 6, 0, N), false),
    (v(4, 1, 8, 0, N), false),
    (v(4, 2, 0, 0, N), false),
    (v(4, 2, 1, 0, N), false),
    (v(4, 2, 2, 0, N), false),
    (v(4, 2, 3, 0, N), true),
    (v(4, 2, 4, 0, N), false),
    (v(4, 2, 5, 0, N), false),
    (v(4, 2, 6, 0, N), false),
    (v(5, 0, 0, 0, N), false),
    (v(5, 0, 1, 0, N), false),
    (v(5, 0, 3, 0, N), false),
    (v(5, 0, 4, 0, N), false),
    (v(5, 1, 0, 0, N), false),
    (v(5, 1, 2, 0, N), false),
    (v(5, 1, 7, 0, N), false),
    (v(5, 1, 10, 0, N), false),
    (v(5, 1, 13, 0, N), false),
    (v(5, 2, 0, 0, N), false),
    (v(5, 2, 1, 0, N), false),
    (v(5, 2, 3, 0, N), false),
    (v(5, 2, 5, 0, N), false),
    (v(5, 2, 5, 0, U), false),
    (v(5, 3, 0, 0, N), false),
    (v(5, 3, 0, 0, U), false),
    (v(5, 3, 3, 0, N), false),
    (v(5, 3, 3, 0, U), false),
    (v(5, 3, 5, 0, N), false),
    (v(5, 3, 5, 0, U), false),
    (v(5, 3, 6, 0, N), false),
    (v(5, 3, 6, 0, U), false),
    (v(5, 3, 7, 0, N), false),
    (v(5, 3, 7, 0, U), false),
    (v(5, 3, 8, 0, N), false),
    (v(5, 3, 8, 0, U), false),
    (v(5, 3, 9, 0, N), false),
    (v(5, 3, 9, 0, U), false),
    (v(5, 3, 10, 0, N), true),
    (v(5, 3, 10, 0, U), true),
    (v(5, 3, 10, 1, N), false),
    (v(5, 3, 10, 1, U), false),
    (v(5, 4, 2, 0, N), true),
    (v(5, 4, 2, 0, U), true),
    (v(5, 4, 2, 1, N), false),
    (v(5, 4, 2, 1, U), false),
    (v(5, 5, 0, 0, N), true),
    (v(5, 5, 0, 0, U), true),
    (v(5, 5, 0, 1, N), false),
    (v(5, 5, 0, 1, U), false),
    (v(5, 5, 6, 0, N), false),
    (v(5, 5, 6, 0, U), false),
    (v(5, 5, 7, 0, N), true),
    (v(5, 5, 7, 0, U), true),
    (v(5, 5, 7, 1, N), true),
    (v(5, 5, 7, 1, U), true),
    (v(5, 6, 0, 0, N), false),
    (v(5, 6, 0, 0, U), false),
    (v(5, 6, 2, 0, N), false),
    (v(5, 6, 2, 0, U), false),
    (v(6, 0, 0, 0, U), false),
    (v(6, 1, 0, 0, U), false),
    (v(6, 3, 0, 0, U), false),
    (v(6, 4, 0, 0, U), false),
    (v(6, 4, 0, 1, U), false),
    (v(6, 4, 1, 0, U), false),
    (v(6, 4, 2, 0, U), false),
    (v(6, 4, 3, 0, U), false),
    (v(6, 5, 0, 0, U), false),
    (v(6, 5, 1, 0, U), false),
    (v(6, 5, 2, 0, U), false),
    (v(6, 5, 3, 0, U), false),
    (v(6, 5, 4, 0, U), false),
    (v(6, 6, 0, 0, U), false),
    (v(6, 6, 1, 0, U), false),
    (v(6, 7, 0, 0, U), false),
    (v(6, 7, 1, 0, U), false),
    (v(6, 7, 2, 0, U), false),
    (v(6, 7, 3, 0, U), false),
    (v(7, 0, 0, 1, U), false),
    (v(7, 0, 0, 3, U), false),
    (v(7, 0, 1, 0, U), false),
];

/// `_VERSIONS`: the known versions, sorted.
pub fn versions() -> Vec<InnoVersion> {
    let mut all: Vec<InnoVersion> = IS_AMBIGUOUS.iter().map(|(k, _)| *k).collect();
    all.sort();
    all
}

pub fn ambiguous(version: &InnoVersion) -> bool {
    IS_AMBIGUOUS.iter().find(|(k, _)| k == version).map(|(_, a)| *a).unwrap_or(false)
}
