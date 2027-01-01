//! The unit `xkey`: key recovery for byte-wise polyalphabetic XOR and ADD ciphers.

use num_bigint::BigInt;
use num_traits::{ToPrimitive, Zero};

use crate::args::multibin::SliceVal;
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};
use crate::value::{self, Value};

/// A part of a crib: a fixed string, or one of several strings.
enum Part {
    One(&'static [u8]),
    Any(&'static [&'static [u8]]),
}

use Part::{Any, One};

struct Crib {
    /// The name is documentation only.
    #[allow(dead_code)]
    name: &'static str,
    parts: &'static [Part],
}

/// The offsets at which a group of cribs is expected: start, stop and step of a range.
struct CribGroup {
    offsets: (i64, i64, i64),
    cribs: &'static [Crib],
}

macro_rules! crib {
    ($name:literal, $($part:expr),+) => {
        Crib { name: $name, parts: &[$($part),+] }
    };
}

const PE_STUB: &[u8] = b"\x00\x0E\x1F\xBA\x0E\x00\xB4\x09\xCD\x21\xB8\x01\x4C\xCD\x21This program cannot be run in DOS mode.\r";
const PE_DELPHI_STUB: &[u8] =
    b"\x00\xBA\x10\x00\x0E\x1F\xB4\x09\xCD\x21\xB8\x01\x4C\xCD\x21\x90\x90This program must be run under Win";
const TAR: &[u8] = b"\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0ustar";
const DIGITS: &[&[u8]] = &[b"0", b"1", b"2", b"3", b"4", b"5", b"6", b"7", b"8", b"9"];

/// The table `xkey._CRIBS` of the reference implementation, in its order.
static CRIBS: &[CribGroup] = &[
    CribGroup {
        offsets: (16, 0x200, 1),
        cribs: &[crib!(
            "JavaType",
            One(b"java/lang/"),
            Any(&[b"Boolean", b"Exception", b"Integer", b"NullPointerException", b"Object", b"String"])
        )],
    },
    CribGroup {
        offsets: (0, 64, 4),
        cribs: &[
            crib!("ZIP", One(b"PK\x03\x04"), Any(&[b"\x14\x00", b"\x0A\x00"]), Any(&[b"\x08\x00", b"\x00\x00"])),
            crib!("RAR", One(b"Rar!\x1A\x07"), Any(&[b"\x01\x00", b"\x00"])),
            crib!("ZPAQ", One(b"\x37\x6B\x53\x74\xA0\x31\x83\xD3\x8C\xB2\x28\xB0\xD3\x7A\x50\x51")),
            crib!("ZSTD", One(b"\x28\xB5\x2F\xFD")),
            crib!("ZZip", One(b"7z\xBC\xAF\x27\x1C"), Any(&[b"\x00\x02", b"\x00\x03", b"\x00\x04"])),
            crib!("APLib", One(b"AP32\x18\0\0\0")),
            crib!("BZip", One(b"BZh")),
            crib!(
                "LNK",
                One(b"L\0\0\0\x01\x14\x02\0\0\0\0\0\xC0\0\0\0\0\0\0F"),
                Any(&[b"", b"\x9B"])
            ),
            crib!("DDS", One(b"\x00\x00\x00\x01Bud1")),
            crib!("ELF", One(b"\x7FELF")),
            crib!("JavaClass", One(b"\xCA\xFE\xBA\xBE\0\0"), Any(&[b"\x00", b"\x01"])),
            crib!("LZIP", One(b"LZIP")),
            crib!("SZDD", One(b"SZDD\x88\xF0\x27\x33")),
            crib!("LZMA", One(b"\x5D\x00\x00\x00")),
            crib!("LZMA/XZ", One(b"\xFD7zXZ")),
            crib!("LZO", One(b"\x89\x4c\x5a\x4f\x00\x0d\x0a\x1a\x0a")),
            crib!("MachO/BE", One(b"\xCA\xFE\xBA\xBE")),
            crib!("MachO/LE", One(b"\xBE\xBA\xFE\xCA")),
            crib!("MSCF", One(b"\x0A\x51\xE5\xC0")),
            crib!(
                "OleDocument",
                One(b"\xD0\xCF\x11\xE0"),
                Any(&[b"", b"\xA1\xB1\x1A\xE1"]),
                Any(&[b"", b"\0\0\0\0\0\0\0\0"])
            ),
            crib!(
                "PdfDocument",
                One(b"%PDF-"),
                Any(&[b"1", b"2"]),
                One(b"."),
                Any(DIGITS),
                Any(&[b"\r", b"\n"])
            ),
            crib!("SQLite", One(b"SQLite format 3\0")),
            // The reference implementation lists the two signatures as alternatives, but
            // builds a single crib from them; see PYTHON_BUGS.md.
            crib!("GIF", One(b"GIF87a"), One(b"GIF89a")),
            crib!("PNG", One(b"\x89PNG\r\n\x1A\n\0\0\0\x0DIHDR")),
            crib!("DEX", One(b"dex\n035\0")),
            crib!(
                "JPG",
                One(b"\xFF\xD8\xFF"),
                Any(&[b"\xE0", b"\xE1", b"\xEE"]),
                Any(&[b"\x00\x10\x4A\x46\x49\x46\x00\x01", b""])
            ),
            crib!("OneNote", One(b"\xE4\x52\x5C\x7B\x8C\xD8\xA7\x4D\xAE\xB1\x53\x78\xD0\x29\x96\xD3")),
            crib!(
                "A3xScript",
                One(b"\xA3\x48\x4B\xBE\x98\x6C\x4A\xA9\x99\x4C\x53\x0A\x86\xD6\x48\x7DAU3!EA0"),
                Any(&[b"5", b"6"])
            ),
            crib!("RTFDocument", One(b"{\\rtf1"), Any(&[b"\\adeflang", b"\\ansi", b""])),
            crib!(
                "CallToPop",
                One(b"\xE8\0\0\0\0"),
                Any(&[
                    b"\x41\x58", b"\x41\x59", b"\x41\x5A", b"\x41\x5B", b"\x58", b"\x59", b"\x5A", b"\x5B", b"\x5C",
                    b"\x5D", b"\x5E", b"\x5F"
                ])
            ),
            crib!("Cert", One(b"-----BEGIN CERTIFICATE-----")),
            crib!("PrivateKey", One(b"-----BEGIN PRIVATE KEY-----")),
            crib!("PrivateKeyDSA", One(b"-----BEGIN DSA PRIVATE KEY-----")),
            crib!("PrivateKeyRSA", One(b"-----BEGIN RSA PRIVATE KEY-----")),
            crib!("PrivateKeySSH", One(b"-----BEGIN OPENSSH PRIVATE KEY-----")),
            crib!("PEM", One(b"-----BEGIN ")),
            crib!("PuTTY-Key", One(b"PuTTY-User-Key-File-"), Any(&[b"2:", b"3:"])),
            crib!("MsAccess", One(b"\0\x01\0\0Standard "), Any(&[b"ACE", b"Jet"]), One(b" DB")),
        ],
    },
    CribGroup { offsets: (0x10, 0x11, 1), cribs: &[crib!("ASAR", One(b"{\"files\":{\""))] },
    CribGroup {
        offsets: (0, 0x10, 1),
        cribs: &[
            crib!("DocTypeLower", One(b"<!doctype\x20"), Any(&[b"", b"html"])),
            crib!("DocTypeUpper", One(b"<!DOCTYPE\x20"), Any(&[b"", b"HTML"])),
            crib!("HTMLLower", One(b"<html>")),
            crib!("HTMLUpper", One(b"<HTML>")),
            crib!("XML", One(b"<?xml version=\"")),
            crib!("Ace", One(b"**ACE**")),
        ],
    },
    CribGroup {
        offsets: (0x36, 0x41, 1),
        cribs: &[
            crib!("PEStub", One(PE_STUB)),
            crib!("PEDelphiStub", One(PE_DELPHI_STUB), Any(&[b"32", b"64"]), One(b"\x0D\x0A")),
        ],
    },
    CribGroup {
        offsets: (0x48, 0x60, 1),
        cribs: &[
            crib!("PEStubMsg", One(b"This program cannot be run in DOS mode.\r")),
            crib!(
                "PEDelphiStubMsg",
                One(b"This program must be run under Win"),
                Any(&[b"32", b"64"]),
                One(b"\x0D\x0A")
            ),
        ],
    },
    CribGroup {
        offsets: (0xD0, 0xD1, 1),
        cribs: &[crib!("Tar", One(TAR), Any(&[b"\x20\x20\x00", b"\x00\x30\x30"]))],
    },
];

const ENC_ALPHABETS: &[&[u8]] = &[
    b"0123456789,",
    b"0123456789;",
    b"0123456789ABCDEF",
    b"0123456789abcdef",
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
    b"abcdefghijklmnopqrstuvwxyz234567",
    b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ+/",
    b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_",
];

/// All variants of a crib: the product of the choices of its parts, the last part varying
/// fastest.
fn variants(crib: &Crib) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = vec![Vec::new()];
    for part in crib.parts {
        let choices: &[&[u8]] = match part {
            One(one) => std::slice::from_ref(one),
            Any(any) => any,
        };
        let mut next = Vec::with_capacity(out.len() * choices.len());
        for head in &out {
            for choice in choices {
                let mut joined = head.clone();
                joined.extend_from_slice(choice);
                next.push(joined);
            }
        }
        out = next;
    }
    out
}

/// The shortest string that the data is a repetition of, if it repeats at least twice.
fn cyclic_base(data: &[u8]) -> Option<&[u8]> {
    const MIN_REPEAT: usize = 2;
    let n = data.len();
    if n < MIN_REPEAT {
        return None;
    }
    let mut repeat = 0;
    let mut length = 1;
    for k in 1..n {
        if data[k] == data[repeat] {
            repeat = (repeat + 1) % length;
        } else {
            let m = k + 1;
            if m * MIN_REPEAT > n {
                return None;
            }
            repeat = 0;
            length = m;
        }
    }
    Some(&data[..length])
}

/// How a key was found.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum How {
    Crib = 0,
    Alph = 1,
    Freq = 2,
}

/// A recovered key: the `xkey._result` of the reference implementation.
#[derive(Clone, Debug)]
pub struct KeyResult {
    pub key: Vec<u8>,
    pub how: How,
    /// Whether the cipher is XOR rather than ADD, if that is known.
    pub xor: Option<bool>,
    pub score: f64,
}

type Offsets = (i64, i64, i64);

fn process_crib(view: &[u8], xor: bool, criblist: &[(Offsets, Vec<Vec<u8>>)]) -> Result<Option<Vec<u8>>> {
    for ((start, stop, step), cribs) in criblist {
        for crib in cribs {
            let cn = crib.len();
            let mut offset = *start;
            while offset < *stop {
                let (a, b, _) = value::slice_indices(
                    Some(&BigInt::from(offset)),
                    Some(&BigInt::from(offset + cn as i64)),
                    None,
                    view.len(),
                )?;
                let test: &[u8] = if a < b { &view[a as usize..b as usize] } else { &[] };
                if test.len() == cn {
                    let key: Vec<u8> = if xor {
                        test.iter().zip(crib).map(|(a, b)| a ^ b).collect()
                    } else {
                        test.iter().zip(crib).map(|(a, b)| a.wrapping_sub(*b)).collect()
                    };
                    if let Some(key) = cyclic_base(&key) {
                        let shift = (-offset).rem_euclid(key.len() as i64) as usize;
                        let mut rotated = key[shift..].to_vec();
                        rotated.extend_from_slice(&key[..shift]);
                        return Ok(Some(rotated));
                    }
                }
                offset += step;
            }
        }
    }
    Ok(None)
}

/// The byte values of a patch with their counts, in the order of their first occurrence.
struct Histogram {
    order: Vec<u8>,
    count: [usize; 256],
}

impl Histogram {
    fn new(patch: &[u8]) -> Histogram {
        let mut histogram = Histogram { order: Vec::new(), count: [0; 256] };
        for b in patch {
            if histogram.count[*b as usize] == 0 {
                histogram.order.push(*b);
            }
            histogram.count[*b as usize] += 1;
        }
        histogram
    }

    /// The most common value and its count; of several, the one that occurred first.
    fn most_common(&self) -> Option<(u8, usize)> {
        let mut best: Option<(u8, usize)> = None;
        for b in &self.order {
            let count = self.count[*b as usize];
            if best.map_or(true, |(_, c)| count > c) {
                best = Some((*b, count));
            }
        }
        best
    }
}

struct Patches {
    patches: Vec<Vec<u8>>,
    histograms: Vec<Histogram>,
}

struct Attack<'a> {
    view: &'a [u8],
    bounds: (i64, i64, i64),
    /// The alphabets to look for, by their size.
    alphabets: Option<Vec<(usize, Vec<Vec<u8>>)>>,
    freq: bool,
    cache: std::collections::HashMap<i64, Patches>,
}

impl<'a> Attack<'a> {
    fn process_freq(&mut self, xor: bool) -> Result<Option<KeyResult>> {
        let n = self.view.len();
        let (start, stop, step) = self.bounds;
        if step == 0 {
            return Err(Error::Value("range() arg 3 must not be zero".into()));
        }
        let first = self.cache.is_empty();
        let mut score = 0.0;
        let mut guess: Option<Vec<u8>> = None;
        let mut keylen = start;
        while (step > 0 && keylen < stop + 1) || (step < 0 && keylen > stop + 1) {
            let view = self.view;
            let cached = self.cache.entry(keylen).or_insert_with(|| {
                let patches: Vec<Vec<u8>> = (0..keylen.max(0) as usize)
                    .map(|j| view.iter().skip(j).step_by(keylen as usize).copied().collect())
                    .collect();
                let histograms = patches.iter().map(|p| Histogram::new(p)).collect();
                Patches { patches, histograms }
            });
            if let Some(alphabets) = &self.alphabets {
                // The most common size of a histogram, and how many histograms have it.
                let mut sizes: Vec<(usize, usize)> = Vec::new();
                for histogram in &cached.histograms {
                    let size = histogram.order.len();
                    match sizes.iter_mut().find(|(s, _)| *s == size) {
                        Some(entry) => entry.1 += 1,
                        None => sizes.push((size, 1)),
                    }
                }
                let mut top: Option<(usize, usize)> = None;
                for (size, count) in &sizes {
                    if top.map_or(true, |(_, c)| *count > c) {
                        top = Some((*size, *count));
                    }
                }
                let (base, coverage) = top.ok_or_else(|| Error::Index("list index out of range".into()))?;
                let candidates = alphabets.iter().find(|(size, _)| *size == base).map(|(_, list)| list);
                if let Some(candidates) = candidates.filter(|_| (coverage * 2) as i64 > keylen) {
                    let mut keys: Vec<Vec<u8>> = Vec::new();
                    'alphabet: for alphabet in candidates {
                        let mut key = vec![0u8; keylen as usize];
                        for (k, patch) in cached.patches.iter().enumerate() {
                            let mut keybyte = [true; 256];
                            let mut solved = false;
                            for c in patch {
                                let mut possible = [false; 256];
                                for p in alphabet {
                                    let candidate = if xor { c ^ p } else { c.wrapping_sub(*p) };
                                    possible[candidate as usize] = true;
                                }
                                let mut left = 0;
                                let mut last = 0;
                                for value in 0..256 {
                                    keybyte[value] &= possible[value];
                                    if keybyte[value] {
                                        left += 1;
                                        last = value;
                                    }
                                }
                                if left == 1 {
                                    key[k] = last as u8;
                                    solved = true;
                                    break;
                                }
                            }
                            if !solved {
                                continue 'alphabet;
                            }
                        }
                        keys.push(key);
                    }
                    if keys.len() == 1 {
                        let key = keys.pop().unwrap();
                        return Ok(Some(KeyResult { key, how: How::Alph, xor: Some(xor), score: 0.0 }));
                    }
                }
            }
            if first && self.freq {
                let guesses: Option<Vec<(u8, usize)>> = cached.histograms.iter().map(Histogram::most_common).collect();
                // The reference implementation fails for a key that is longer than the data,
                // which has no bytes for some positions of the key; see PYTHON_BUGS.md.
                if let Some(guesses) = guesses {
                    let total: usize = guesses.iter().map(|(_, count)| count).sum();
                    let mut current = total as f64 / n as f64;
                    current *= ((n as i64 - keylen) as f64 / (n as i64 - 1) as f64).powf(keylen as f64);
                    if current > score {
                        score = current;
                        guess = Some(guesses.iter().map(|(value, _)| *value).collect());
                    }
                }
            }
            keylen += step;
        }
        Ok(guess.map(|key| KeyResult { key, how: How::Freq, xor: None, score: score * 100.0 }))
    }
}

fn slice_parts(args: &Args, name: &str) -> Result<(Option<BigInt>, Option<BigInt>, Option<BigInt>)> {
    match args.opt_slice(name)? {
        Some(SliceVal::Slice(a, b, c)) => Ok((a.clone(), b.clone(), c.clone())),
        Some(SliceVal::Int(i)) => Ok((Some(i.clone()), Some(i + 1), None)),
        None => Err(Error::Type(format!("the argument {} is missing", name))),
    }
}

fn small(value: &BigInt) -> Result<i64> {
    value.to_i64().filter(|v| v.abs() < (1 << 48)).ok_or_else(|| Error::Value("the range is too large".into()))
}

/// The first key that the attack of the reference implementation finds: a port of the
/// generator `xkey._attack` up to its first result.
pub fn attack(data: &[u8], args: &Args) -> Result<Option<KeyResult>> {
    let length = data.len();
    if length <= 1 {
        return Ok(None);
    }
    let view = if length >= 0x100 { &data[..length - 4] } else { data };
    let plaintext = args.opt_bytes("plaintext")?.unwrap_or(&[]);
    let (mut alph, mut crib, mut freq) = (args.flag("alph"), args.flag("crib"), args.flag("freq"));
    if !(alph || crib || freq) && plaintext.is_empty() {
        alph = true;
        crib = true;
        freq = true;
    }
    let truthy = |v: &Option<BigInt>| v.clone().filter(|v| !v.is_zero());
    let (first, last, pace) = slice_parts(args, "range")?;
    let mut start = match truthy(&first) {
        Some(v) => small(&v)?,
        None => 1,
    };
    let stop = match truthy(&last) {
        Some(v) => small(&v)?.min(length as i64),
        None => length as i64,
    };
    let step = match &pace {
        None => 1,
        Some(step) => {
            let step = small(step)?;
            if first.is_none() {
                start *= step;
            }
            step
        }
    };
    let mut criblist: Vec<(Offsets, Vec<Vec<u8>>)> = Vec::new();
    if !plaintext.is_empty() {
        let (first, last, _) = slice_parts(args, "searchpos")?;
        let end = match last {
            None => length as i64 - plaintext.len() as i64,
            Some(v) => small(&v)?,
        };
        let begin = match truthy(&first) {
            Some(v) => small(&v)?,
            None => 0,
        };
        criblist.push(((begin, end + 1, 1), vec![plaintext.to_vec()]));
    }
    if crib {
        for group in CRIBS {
            criblist.push((group.offsets, group.cribs.iter().flat_map(variants).collect()));
        }
    }
    let alphabets = alph.then(|| {
        let mut by_size: Vec<(usize, Vec<Vec<u8>>)> = Vec::new();
        for alphabet in ENC_ALPHABETS {
            for suffix in [&b""[..], b"\x20", b"\x0A", b"\x20\x0A"] {
                let mut a = alphabet.to_vec();
                a.extend_from_slice(suffix);
                match by_size.iter_mut().find(|(size, _)| *size == a.len()) {
                    Some(entry) => entry.1.push(a),
                    None => by_size.push((a.len(), vec![a])),
                }
            }
        }
        // The alphabet of script code: printable characters without the angle brackets, and
        // the tabulator.
        let wsh: Vec<u8> = (0u8..0x80).filter(|b| *b == 9 || (*b >= 0x20 && *b != 0x3C && *b != 0x3E)).collect();
        by_size.retain(|(size, _)| *size != wsh.len());
        by_size.push((wsh.len(), vec![wsh]));
        by_size
    });
    for xor in [true, false] {
        if let Some(key) = process_crib(view, xor, &criblist)?.filter(|key| !key.is_empty()) {
            return Ok(Some(KeyResult { key, how: How::Crib, xor: Some(xor), score: 0.0 }));
        }
    }
    let mut state = Attack { view, bounds: (start, stop, step), alphabets, freq, cache: Default::default() };
    let mut by_frequency = None;
    for xor in [true, false] {
        match state.process_freq(xor)? {
            Some(result) if result.key.is_empty() => {}
            Some(result) if result.how == How::Freq => by_frequency = by_frequency.or(Some(result)),
            Some(result) => return Ok(Some(result)),
            None => {}
        }
    }
    Ok(by_frequency)
}

/// Recover the key used for byte-wise polyalphabetic encryption via XOR or ADD ciphers.
#[derive(Default)]
pub struct Xkey;

impl Unit for Xkey {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        match attack(&data.data, args)? {
            None => out.emit(Vec::new()),
            // A key that was found with a crib gets no label in the reference implementation,
            // and the other methods are labelled with a number; see PYTHON_BUGS.md.
            Some(result) if result.how == How::Crib => out.emit(result.key),
            Some(result) => out.emit_labelled(result.key, [("method", Value::int(result.how as u8))]),
        }
        Ok(())
    }
}
