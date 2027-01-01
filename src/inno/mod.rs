//! Port of `refinery.lib.inno`: parsing, extraction and emulation of Inno Setup installers.
//!
//! - `delphi`: the Delphi runtime that the IFPS emulator mimics (x87 arithmetic, number
//!   formatting, variants).
//! - `symbols`, `ifps`: the RemObjects Pascal Script (IFPS) file format and disassembler.
//! - `release`, `archive`: setup header versions, loader, streams, decompression, decryption.
//! - the remaining modules: the IFPS emulator and the Setup host that it runs in.
//!
//! Submodules are declared here by their owners once they compile; a module that does not build
//! yet stays undeclared so that it does not break the build of the others.

#![allow(clippy::too_many_arguments)]

use indexmap::IndexMap;

// Modules that only need the `formats` feature (the ifps units): delphi, symbols, ifps.
// Modules of the archive and the emulator are gated on the features of xtinno:
// #[cfg(all(feature = "formats-archive", feature = "crypto-cipher", feature = "crypto-hash", feature = "formats-pe"))]
// Owners add their `pub mod` lines below, sorted by name, once the module compiles.
#[cfg(all(feature = "formats-archive", feature = "crypto-cipher", feature = "crypto-hash", feature = "formats-pe"))]
pub mod archive;
#[cfg(all(feature = "formats-archive", feature = "crypto-cipher", feature = "crypto-hash", feature = "formats-pe"))]
pub mod config;
#[cfg(all(feature = "formats-archive", feature = "crypto-cipher", feature = "crypto-hash", feature = "formats-pe"))]
pub mod constants;
#[cfg(all(feature = "formats-archive", feature = "crypto-cipher", feature = "crypto-hash", feature = "formats-pe"))]
pub mod emulation;
#[cfg(all(feature = "formats-archive", feature = "crypto-cipher", feature = "crypto-hash", feature = "formats-pe"))]
pub mod emulator;
#[cfg(all(feature = "formats-archive", feature = "crypto-cipher", feature = "crypto-hash", feature = "formats-pe"))]
pub mod expressions;
#[cfg(all(feature = "formats-archive", feature = "crypto-cipher", feature = "crypto-hash", feature = "formats-pe"))]
pub mod host;
#[cfg(all(feature = "formats-archive", feature = "crypto-cipher", feature = "crypto-hash", feature = "formats-pe"))]
pub mod installation;
#[cfg(all(feature = "formats-archive", feature = "crypto-cipher", feature = "crypto-hash", feature = "formats-pe"))]
pub mod pathfunc;
#[cfg(all(feature = "formats-archive", feature = "crypto-cipher", feature = "crypto-hash", feature = "formats-pe"))]
pub mod pascal;
#[cfg(all(feature = "formats-archive", feature = "crypto-cipher", feature = "crypto-hash", feature = "formats-pe"))]
pub mod release;
#[cfg(all(feature = "formats-archive", feature = "crypto-cipher", feature = "crypto-hash", feature = "formats-pe"))]
pub mod wizard;
pub mod delphi;
pub mod ifps;
pub mod symbols;

/// Python's `str.casefold` for the purposes of identifier comparison.
pub fn casefold(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    for c in key.chars() {
        match c {
            'ß' => out.push_str("ss"),
            'ẞ' => out.push_str("ss"),
            'ς' => out.push('σ'),
            _ => out.extend(c.to_lowercase()),
        }
    }
    out
}

/// Port of `refinery.lib.inno.CaseInsensitiveDict`: a dictionary with string keys that are
/// compared case-insensitively and that remembers insertion order and the spelling of the key.
///
/// The Python class keeps the old spelling of a key in its inner dictionary when the same key is
/// set again with another case, so that iteration yields both spellings; this port reproduces it
/// (see `bugs/inno.md`).
#[derive(Clone, Debug)]
pub struct CaseInsensitiveDict<V> {
    fold: IndexMap<String, String>,
    dict: IndexMap<String, V>,
}

impl<V> Default for CaseInsensitiveDict<V> {
    fn default() -> Self {
        Self { fold: IndexMap::new(), dict: IndexMap::new() }
    }
}

impl<V> CaseInsensitiveDict<V> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, key: &str, value: V) {
        self.fold.insert(casefold(key), key.to_string());
        self.dict.insert(key.to_string(), value);
    }

    pub fn get(&self, key: &str) -> Option<&V> {
        let k = self.fold.get(&casefold(key))?;
        self.dict.get(k)
    }

    pub fn get_mut(&mut self, key: &str) -> Option<&mut V> {
        let k = self.fold.get(&casefold(key))?;
        self.dict.get_mut(k)
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    /// Removes the entry; the Python class always raises `KeyError` here (it deletes twice),
    /// this port removes the entry and returns its value.
    pub fn remove(&mut self, key: &str) -> Option<V> {
        let k = self.fold.shift_remove(&casefold(key))?;
        self.dict.shift_remove(&k)
    }

    /// Iteration in the order of the inner dictionary, with the stored spelling of each key.
    /// Like Python's `items()`: each stored spelling with the current value of its folded key.
    pub fn iter(&self) -> impl Iterator<Item = (&String, &V)> {
        self.dict.keys().filter_map(move |k| self.get(k).map(|v| (k, v)))
    }

    pub fn keys(&self) -> impl Iterator<Item = &String> {
        self.dict.keys()
    }

    /// Like Python's `values()`: the current value for each stored spelling.
    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.dict.keys().filter_map(move |k| self.get(k))
    }

    pub fn len(&self) -> usize {
        self.dict.len()
    }

    pub fn is_empty(&self) -> bool {
        self.dict.is_empty()
    }

    /// The pairs of folded key and value, like `CaseInsensitiveDict.casefold`.
    pub fn casefolded(&self) -> impl Iterator<Item = (&String, &V)> {
        self.fold.iter().filter_map(move |(kci, key)| self.dict.get(key).map(|v| (kci, v)))
    }
}
