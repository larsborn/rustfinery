//! What `xtp` needs from the Python standard library: indexing and slicing with negative
//! numbers, `fnmatch`, the address classes of `ipaddress`, Windows paths of `pathlib`, and the
//! letter weights of the unit.

use crate::error::{Error, Result};

/// `data[index]`: a negative index counts from the end.
pub fn py_index(data: &[u8], index: i64) -> Result<u8> {
    let size = data.len() as i64;
    let k = if index < 0 { index + size } else { index };
    if k < 0 || k >= size {
        return Err(Error::Index("index out of range".into()));
    }
    Ok(data[k as usize])
}

/// `data[start:stop:step]` for a positive step: negative bounds count from the end.
pub fn py_slice(data: &[u8], start: i64, stop: i64, step: usize) -> Vec<u8> {
    let size = data.len() as i64;
    let bound = |x: i64| if x < 0 { (x + size).max(0) } else { x.min(size) };
    let (start, stop) = (bound(start) as usize, bound(stop) as usize);
    if start >= stop {
        return Vec::new();
    }
    data[start..stop].iter().step_by(step.max(1)).copied().collect()
}

/// `haystack.find(needle)`.
pub fn py_find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// `fnmatch.fnmatch` as it works on Windows, where the reference runs: the case of letters is
/// ignored.
pub fn fnmatch(name: &str, pattern: &str) -> bool {
    fn matches(n: &[char], p: &[char]) -> bool {
        match p.first() {
            None => n.is_empty(),
            Some('*') => (0..=n.len()).any(|k| matches(&n[k..], &p[1..])),
            Some('?') => !n.is_empty() && matches(&n[1..], &p[1..]),
            Some('[') => {
                // The class ends at the first closing bracket that is not its first character.
                let mut j = 1;
                if p.get(j) == Some(&'!') {
                    j += 1;
                }
                if p.get(j) == Some(&']') {
                    j += 1;
                }
                while j < p.len() && p[j] != ']' {
                    j += 1;
                }
                if j >= p.len() {
                    return !n.is_empty() && n[0] == '[' && matches(&n[1..], &p[1..]);
                }
                if n.is_empty() {
                    return false;
                }
                let mut set = &p[1..j];
                let negate = set.first() == Some(&'!');
                if negate {
                    set = &set[1..];
                }
                let mut hit = false;
                let mut k = 0;
                while k < set.len() {
                    if k + 2 < set.len() && set[k + 1] == '-' {
                        hit |= set[k] <= n[0] && n[0] <= set[k + 2];
                        k += 3;
                    } else {
                        hit |= set[k] == n[0];
                        k += 1;
                    }
                }
                hit != negate && matches(&n[1..], &p[j + 1..])
            }
            Some(c) => !n.is_empty() && n[0] == *c && matches(&n[1..], &p[1..]),
        }
    }
    let prepare = |s: &str| -> Vec<char> { s.to_lowercase().replace('/', "\\").chars().collect() };
    matches(&prepare(name), &prepare(pattern))
}

const fn net(a: u8, b: u8, c: u8, d: u8, prefix: u32) -> (u32, u32) {
    let address = ((a as u32) << 24) | ((b as u32) << 16) | ((c as u32) << 8) | d as u32;
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    (address, mask)
}

/// `ipaddress._IPv4Constants._private_networks` of CPython 3.13.
const PRIVATE_NETWORKS: &[(u32, u32)] = &[
    net(0, 0, 0, 0, 8),
    net(10, 0, 0, 0, 8),
    net(127, 0, 0, 0, 8),
    net(169, 254, 0, 0, 16),
    net(172, 16, 0, 0, 12),
    net(192, 0, 0, 0, 24),
    net(192, 0, 0, 170, 31),
    net(192, 0, 2, 0, 24),
    net(192, 168, 0, 0, 16),
    net(198, 18, 0, 0, 15),
    net(198, 51, 100, 0, 24),
    net(203, 0, 113, 0, 24),
    net(240, 0, 0, 0, 4),
    net(255, 255, 255, 255, 32),
];

const PRIVATE_NETWORKS_EXCEPTIONS: &[(u32, u32)] = &[net(192, 0, 0, 9, 32), net(192, 0, 0, 10, 32)];

const PUBLIC_NETWORK: (u32, u32) = net(100, 64, 0, 0, 10);

fn within(ip: u32, network: &(u32, u32)) -> bool {
    ip & network.1 == network.0
}

/// `IPv4Address.is_private`.
pub fn ipv4_is_private(ip: u32) -> bool {
    PRIVATE_NETWORKS.iter().any(|n| within(ip, n)) && !PRIVATE_NETWORKS_EXCEPTIONS.iter().any(|n| within(ip, n))
}

/// `IPv4Address.is_global`.
pub fn ipv4_is_global(ip: u32) -> bool {
    !within(ip, &PUBLIC_NETWORK) && !ipv4_is_private(ip)
}

const fn weights(table: &[(&[u8], u8)]) -> [u8; 256] {
    let mut out = [0u8; 256];
    let mut k = 0;
    while k < table.len() {
        let (letters, weight) = table[k];
        let mut j = 0;
        while j < letters.len() {
            out[letters[j] as usize] = weight;
            j += 1;
        }
        k += 1;
    }
    out
}

/// `LetterWeights.IOC`
const WEIGHTS_IOC: [u8; 256] = weights(&[
    (b"^`", 1),
    (b"!$%&()*+-<=>?[]{}~\t", 2),
    (b"ABCDEFGHIJKLMNOPQRSTUVWXYZ", 4),
    (b".,:;#/\\|@_ ", 5),
    (b"0123456789abcdefghijklmnopqrstuvwxyz", 8),
]);

/// `LetterWeights.Path`
const WEIGHTS_PATH: [u8; 256] = weights(&[
    (b"^`", 1),
    (b"$%&()*+-<=>?[]{}~\t", 2),
    (b".,:;#/\\|@_ ", 4),
    (b"0123456789", 4),
    (b"ABCDEFGHIJKLMNOPQRSTUVWXYZ", 6),
    (b"abcdefghijklmnopqrstuvwxyz", 8),
]);

fn weigh(table: &[u8; 256], data: &[u8]) -> f64 {
    let sum: u64 = data.iter().map(|c| table[*c as usize] as u64).sum();
    sum as f64 / data.len() as f64 / 8.0
}

pub fn weight_ioc(data: &[u8]) -> f64 {
    weigh(&WEIGHTS_IOC, data)
}

pub fn weight_path(data: &[u8]) -> f64 {
    weigh(&WEIGHTS_PATH, data)
}

/// A `pathlib.PureWindowsPath` of CPython 3.13, as far as the unit uses it.
pub struct WinPath {
    pub drive: Vec<u8>,
    pub root: Vec<u8>,
    pub tail: Vec<Vec<u8>>,
}

fn find_from(data: &[u8], byte: u8, start: usize) -> Option<usize> {
    data.get(start..)?.iter().position(|b| *b == byte).map(|k| k + start)
}

/// `ntpath.splitroot` for a path whose separators are backslashes.
fn splitroot(p: &[u8]) -> (&[u8], &[u8], &[u8]) {
    let empty: &[u8] = &[];
    let at = |k: usize| p.get(k).copied();
    if at(0) == Some(b'\\') {
        if at(1) == Some(b'\\') {
            // UNC drives, e.g. \\server\share or \\?\UNC\server\share; device drives.
            let unc = p.len() >= 8 && p[..8].to_ascii_uppercase() == b"\\\\?\\UNC\\";
            let start = if unc { 8 } else { 2 };
            let Some(index) = find_from(p, b'\\', start) else { return (p, empty, empty) };
            let Some(index2) = find_from(p, b'\\', index + 1) else { return (p, empty, empty) };
            (&p[..index2], &p[index2..index2 + 1], &p[index2 + 1..])
        } else {
            (empty, &p[..1], &p[1..])
        }
    } else if at(1) == Some(b':') {
        if at(2) == Some(b'\\') {
            (&p[..2], &p[2..3], &p[3..])
        } else {
            (&p[..2], empty, &p[2..])
        }
    } else {
        (empty, empty, p)
    }
}

impl WinPath {
    /// `PureWindowsPath._parse_path`
    pub fn parse(path: &[u8]) -> WinPath {
        if path.is_empty() {
            return WinPath { drive: Vec::new(), root: Vec::new(), tail: Vec::new() };
        }
        let path: Vec<u8> = path.iter().map(|b| if *b == b'/' { b'\\' } else { *b }).collect();
        let (drive, root, rel) = splitroot(&path);
        let mut root = root.to_vec();
        if root.is_empty() && drive.starts_with(b"\\") && !drive.ends_with(b"\\") {
            let drive_parts: Vec<&[u8]> = drive.split(|b| *b == b'\\').collect();
            // An empty string is contained in every string.
            let special = |part: &[u8]| part.is_empty() || part == b"?" || part == b"." || part == b"?.";
            if (drive_parts.len() == 4 && !special(drive_parts[2])) || drive_parts.len() == 6 {
                root = b"\\".to_vec();
            }
        }
        let tail = rel.split(|b| *b == b'\\').filter(|x| !x.is_empty() && *x != b".").map(<[u8]>::to_vec).collect();
        WinPath { drive: drive.to_vec(), root, tail }
    }

    /// `PurePath.parts`
    pub fn parts(&self) -> Vec<Vec<u8>> {
        let mut parts = Vec::new();
        if !self.drive.is_empty() || !self.root.is_empty() {
            parts.push([self.drive.as_slice(), self.root.as_slice()].concat());
        }
        parts.extend(self.tail.iter().cloned());
        parts
    }

    /// `PurePath.suffix`
    pub fn suffix(&self) -> &[u8] {
        let Some(name) = self.tail.last() else { return &[] };
        match name.iter().rposition(|b| *b == b'.') {
            Some(i) if 0 < i && i < name.len() - 1 => &name[i..],
            _ => &[],
        }
    }
}
