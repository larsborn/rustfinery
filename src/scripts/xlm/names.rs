//! Port of `names.py`: the defined names of a workbook as the macro language sees them.

use crate::scripts::base::pystr;
use crate::scripts::base::NodeId;

/// `XlmNameEntry`: the name as written, the zero-based sheet scope (`None` = global), and the
/// formula node (in the formula tree of the view).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XlmNameEntry {
    pub name: String,
    pub sheet: Option<i64>,
    pub formula: Option<NodeId>,
}

fn is_subsequence(pattern: &str, name: &str) -> bool {
    let name: Vec<char> = name.chars().collect();
    let mut position = 0usize;
    for c in pattern.chars() {
        match name[position.min(name.len())..].iter().position(|x| *x == c) {
            Some(k) => position += k + 1,
            None => return false,
        }
    }
    true
}

/// `XlmNameTable`.
#[derive(Clone, Debug, Default)]
pub struct XlmNameTable {
    entries: Vec<XlmNameEntry>,
}

impl XlmNameTable {
    pub fn new(entries: Vec<XlmNameEntry>) -> XlmNameTable {
        XlmNameTable { entries }
    }

    pub fn entries(&self) -> Vec<XlmNameEntry> {
        self.entries.clone()
    }

    pub fn entries_ref(&self) -> &[XlmNameEntry] {
        &self.entries
    }

    /// `resolve`.
    pub fn resolve(&self, name: &str, sheet: Option<i64>) -> Option<XlmNameEntry> {
        let key = pystr::lower(name);
        let mut scoped: Option<&XlmNameEntry> = None;
        let mut global: Option<&XlmNameEntry> = None;
        for entry in &self.entries {
            if pystr::lower(&entry.name) != key {
                continue;
            }
            if entry.sheet == sheet && scoped.is_none() {
                scoped = Some(entry);
            } else if entry.sheet.is_none() && global.is_none() {
                global = Some(entry);
            }
        }
        scoped.or(global).cloned()
    }

    /// `fuzzy`.
    pub fn fuzzy(&self, pattern: &str) -> Vec<XlmNameEntry> {
        let pattern = pystr::lower(pattern);
        let matches: Vec<XlmNameEntry> =
            self.entries.iter().filter(|e| pystr::lower(&e.name).starts_with(&pattern)).cloned().collect();
        if !matches.is_empty() {
            return matches;
        }
        self.entries.iter().filter(|e| is_subsequence(&pattern, &pystr::lower(&e.name))).cloned().collect()
    }

    /// `define`.
    pub fn define(&mut self, entry: XlmNameEntry) {
        let key = pystr::lower(&entry.name);
        for existing in self.entries.iter_mut() {
            if pystr::lower(&existing.name) == key && existing.sheet == entry.sheet {
                *existing = entry;
                return;
            }
        }
        self.entries.push(entry);
    }

    /// `restore`.
    pub fn restore(&mut self, entries: Vec<XlmNameEntry>) {
        self.entries = entries;
    }

    /// `undefine`.
    pub fn undefine(&mut self, name: &str) {
        let key = pystr::lower(name);
        self.entries.retain(|e| pystr::lower(&e.name) != key);
    }
}
