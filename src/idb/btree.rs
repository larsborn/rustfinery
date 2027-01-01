//! The B-tree of the ID0 section: `ID0`, `Page`, `Cursor` and the find strategies of
//! `idb.fileformat`, including their behaviour on damaged trees: a page whose entries fail to
//! parse keeps the entries that were read before the failure (python-idb caches the partial
//! list), and the path of a cursor is maintained exactly as python-idb does it, even where that
//! makes `Cursor.next` continue on the wrong page.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use super::{err, pyslice, unpack_le, Kind, NodeId, PyErr, PyResult};

/// Python's default recursion limit, minus the frames of the unit that calls python-idb.
const RECURSION_LIMIT: usize = 900;

/// Steps after which a loop that python-idb would run forever is stopped.
const LOOP_LIMIT: usize = 1 << 20;

/// Entries after which the iteration of a netnode tag is taken to cycle; no tree of the size of
/// a real database has as many entries under one tag.
const YIELD_LIMIT: usize = 1 << 20;

#[derive(Debug)]
pub struct Entry {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
    /// The child page of a branch entry; leaf entries have no such attribute.
    pub page: Option<u64>,
}

impl Entry {
    fn page(&self) -> PyResult<u64> {
        match self.page {
            Some(p) => Ok(p),
            None => err(Kind::Attribute, "LeafEntry has no attribute page"),
        }
    }
}

#[derive(Debug)]
pub struct Page {
    pub number: u64,
    pub ppointer: u64,
    pub entry_count: u64,
    contents: Vec<u8>,
    version: f64,
    entries: RefCell<Vec<Rc<Entry>>>,
}

/// `SIZEOF_ENTRY[btree_version]`
fn sizeof_entry(version: f64) -> PyResult<i128> {
    if version == 2.0 || version == 1.6 {
        Ok(6)
    } else if version == 1.5 {
        Ok(4)
    } else {
        err(Kind::Key, format!("{}", version))
    }
}

impl Page {
    pub fn is_leaf(&self) -> bool {
        self.ppointer == 0
    }

    /// `Page._load_entries`
    fn load(&self) -> PyResult<()> {
        if !self.entries.borrow().is_empty() {
            return Ok(());
        }
        let se = sizeof_entry(self.version)?;
        let c = &self.contents;
        let mut key: Vec<u8> = Vec::new();
        for i in 0..self.entry_count as i128 {
            let p = i * se;
            let entry = if self.is_leaf() {
                let (cp, raw) = if self.version == 2.0 {
                    let cp = unpack_le(c, p, 2)?;
                    unpack_le(c, p + 2, 2)?;
                    (cp, unpack_le(c, p + 4, 2)?)
                } else if self.version == 1.6 {
                    let cp = unpack_le(c, p, 1)?;
                    unpack_le(c, p + 1, 1)?;
                    unpack_le(c, p + 2, 2)?;
                    (cp, unpack_le(c, p + 4, 2)?)
                } else {
                    let cp = unpack_le(c, p, 1)?;
                    unpack_le(c, p + 1, 1)?;
                    (cp, unpack_le(c, p + 2, 2)?)
                };
                let offset = if self.version == 2.0 { raw } else { raw + 1 } as i128;
                let (k, value) = parse_entry(c, offset - se)?;
                let mut full = key[..(cp as usize).min(key.len())].to_vec();
                full.extend_from_slice(&k);
                Entry { key: full, value, page: None }
            } else {
                let (page, raw) = if self.version == 1.5 {
                    (unpack_le(c, p, 2)?, unpack_le(c, p + 2, 2)?)
                } else {
                    (unpack_le(c, p, 4)?, unpack_le(c, p + 4, 2)?)
                };
                let offset = if self.version == 2.0 { raw } else { raw + 1 } as i128;
                let (k, value) = parse_entry(c, offset - se)?;
                Entry { key: k, value, page: Some(page) }
            };
            key = entry.key.clone();
            self.entries.borrow_mut().push(Rc::new(entry));
        }
        Ok(())
    }

    fn entries(&self) -> PyResult<Vec<Rc<Entry>>> {
        self.load()?;
        Ok(self.entries.borrow().clone())
    }

    /// `Page.get_entry`, including Python's negative list indices.
    pub fn get_entry(&self, n: i128) -> PyResult<Rc<Entry>> {
        self.load()?;
        let entries = self.entries.borrow();
        let len = entries.len() as i128;
        if n >= len {
            return err(Kind::Key, format!("{}", n));
        }
        let index = if n < 0 { n + len } else { n };
        if index < 0 {
            return err(Kind::Index, "list index out of range");
        }
        Ok(entries[index as usize].clone())
    }

    /// `Page.find_index`
    pub fn find_index(&self, key: &[u8]) -> PyResult<i128> {
        let entries = self.entries()?;
        if self.is_leaf() {
            for (i, entry) in entries.iter().enumerate() {
                if key == &entry.key[..] {
                    return Ok(i as i128);
                }
            }
        } else {
            for (i, entry) in entries.iter().enumerate() {
                if key <= &entry.key[..] {
                    return Ok(i as i128);
                }
            }
        }
        err(Kind::Key, "key not found")
    }
}

/// `BranchEntry` / `LeafEntry` fields: key length, key, value length, value.
fn parse_entry(c: &[u8], offset: i128) -> PyResult<(Vec<u8>, Vec<u8>)> {
    let kl = unpack_le(c, offset, 2)? as i128;
    let key = pyslice(c, offset + 2, offset + 2 + kl).to_vec();
    let vl = unpack_le(c, offset + 2 + kl, 2)? as i128;
    let value = pyslice(c, offset + 4 + kl, offset + 4 + kl + vl).to_vec();
    Ok((key, value))
}

/// The B-tree index of the ID0 section.
pub struct Id0 {
    buf: Vec<u8>,
    pub wordsize: usize,
    pub page_size: u64,
    pub root_page: u64,
    pub version: f64,
    cache: RefCell<HashMap<u64, Rc<Page>>>,
}

/// `re.match(rb"B-tree v\W?(\d+(\.\d+)?).*", signature).group(1)`
fn signature_version(sig: &[u8]) -> Option<&[u8]> {
    let rest = sig.strip_prefix(b"B-tree v")?;
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let skip = usize::from(!rest.is_empty() && !word(rest[0]));
    let digits = |s: &[u8]| s.iter().take_while(|b| b.is_ascii_digit()).count();
    let s = &rest[skip..];
    let mut n = digits(s);
    if n == 0 {
        return None;
    }
    if s.len() > n + 1 && s[n] == b'.' {
        let m = digits(&s[n + 1..]);
        if m > 0 {
            n += 1 + m;
        }
    }
    Some(&s[..n])
}

impl Id0 {
    /// `ID0.vsParse`
    pub fn parse(buf: Vec<u8>, wordsize: usize) -> PyResult<Id0> {
        unpack_le(&buf, 0, 4)?;
        let page_size = unpack_le(&buf, 4, 2)?;
        let root_page = unpack_le(&buf, 6, 4)?;
        unpack_le(&buf, 10, 4)?;
        unpack_le(&buf, 14, 4)?;
        unpack_le(&buf, 18, 1)?;
        let sig = pyslice(&buf, 19, 44);
        let Some(text) = signature_version(sig) else {
            return err(Kind::Attribute, "'NoneType' object has no attribute 'group'");
        };
        let version: f64 = std::str::from_utf8(text).ok().and_then(|t| t.parse().ok()).unwrap_or(0.0);
        Ok(Id0 { buf, wordsize, page_size, root_page, version, cache: RefCell::new(HashMap::new()) })
    }

    /// `ID0.get_page`
    pub fn get_page(&self, number: u64) -> PyResult<Rc<Page>> {
        if let Some(page) = self.cache.borrow().get(&number) {
            return Ok(page.clone());
        }
        let offset = self.page_size as i128 * number as i128;
        let buf = pyslice(&self.buf, offset, offset + self.page_size as i128);
        let (ppointer, hs) = if self.version >= 1.6 { (unpack_le(buf, 0, 4)?, 4) } else { (unpack_le(buf, 0, 2)?, 2) };
        let entry_count = unpack_le(buf, hs, 2)?;
        let contents = pyslice(buf, hs + 2, hs + 2 + self.page_size as i128).to_vec();
        let page = Rc::new(Page {
            number,
            ppointer,
            entry_count,
            contents,
            version: self.version,
            entries: RefCell::new(Vec::new()),
        });
        self.cache.borrow_mut().insert(number, page.clone());
        Ok(page)
    }

    /// `ID0.find(key)` with the exact match strategy.
    pub fn find(&self, key: &[u8]) -> PyResult<Cursor<'_>> {
        let mut cursor = Cursor { index: self, path: Vec::new(), entry: None, entry_number: 0 };
        cursor.find_exact(self.root_page, key, 0)?;
        Ok(cursor)
    }

    /// `ID0.find_prefix(key)`
    pub fn find_prefix(&self, key: &[u8]) -> PyResult<Cursor<'_>> {
        let mut cursor = Cursor { index: self, path: Vec::new(), entry: None, entry_number: 0 };
        cursor.find_prefix(self.root_page, key, 0)?;
        Ok(cursor)
    }

    /// `Netnode.get_tag_entries(tag)`: the entries whose keys start with the key of the node and
    /// tag. The iterator yields an error and stops where python-idb raises.
    pub fn tag_entries(&self, node: NodeId, tag: char, wordsize: usize) -> PyResult<TagEntries<'_>> {
        let key = super::make_key(node, tag, None, wordsize)?;
        let cursor = match self.find_prefix(&key) {
            Ok(cursor) => Some(cursor),
            Err(e) if e.is(Kind::Key) => None,
            Err(e) => return Err(e),
        };
        Ok(TagEntries { key, cursor, started: false, count: 0 })
    }
}

/// See [`Id0::tag_entries`].
pub struct TagEntries<'a> {
    key: Vec<u8>,
    cursor: Option<Cursor<'a>>,
    started: bool,
    count: usize,
}

impl<'a> Iterator for TagEntries<'a> {
    type Item = PyResult<(Vec<u8>, Vec<u8>)>;

    fn next(&mut self) -> Option<Self::Item> {
        let cursor = self.cursor.as_mut()?;
        if self.started {
            match cursor.next() {
                Ok(()) => {}
                Err(e) if e.is(Kind::Index) => {
                    self.cursor = None;
                    return None;
                }
                Err(e) => {
                    self.cursor = None;
                    return Some(Err(e));
                }
            }
        }
        self.started = true;
        self.count += 1;
        if self.count > YIELD_LIMIT {
            // see temp/bugs/idb.md: python-idb cycles through a damaged tree forever
            self.cursor = None;
            return Some(err(Kind::Hang, "the iteration of the B-tree does not end"));
        }
        let key = cursor.key();
        if !key.starts_with(&self.key) {
            self.cursor = None;
            return None;
        }
        Some(Ok((key, cursor.value())))
    }
}

/// A position in the B-tree.
pub struct Cursor<'a> {
    index: &'a Id0,
    path: Vec<Rc<Page>>,
    entry: Option<Rc<Entry>>,
    entry_number: i128,
}

fn recursion(depth: usize) -> PyResult<()> {
    if depth > RECURSION_LIMIT {
        return err(Kind::Recursion, "maximum recursion depth exceeded");
    }
    Ok(())
}

impl<'a> Cursor<'a> {
    pub fn key(&self) -> Vec<u8> {
        self.entry.as_ref().map(|e| e.key.clone()).unwrap_or_default()
    }

    pub fn value(&self) -> Vec<u8> {
        self.entry.as_ref().map(|e| e.value.clone()).unwrap_or_default()
    }

    fn set(&mut self, entry: Rc<Entry>, number: i128) {
        self.entry = Some(entry);
        self.entry_number = number;
    }

    /// `ExactMatchStrategy._find`
    fn find_exact(&mut self, page_number: u64, key: &[u8], depth: usize) -> PyResult<()> {
        recursion(depth)?;
        let page = self.index.get_page(page_number)?;
        self.path.push(page.clone());
        let mut is_largest = false;
        let entry_number = match page.find_index(key) {
            Ok(i) => i,
            Err(e) if e.is(Kind::Key) => {
                is_largest = true;
                page.entry_count as i128 - 1
            }
            Err(e) => return Err(e),
        };
        let entry = page.get_entry(entry_number)?;
        if entry.key == key {
            self.set(entry, entry_number);
            return Ok(());
        }
        if page.is_leaf() {
            return err(Kind::Key, "no match");
        }
        let next = if is_largest {
            page.get_entry(page.entry_count as i128 - 1)?.page()?
        } else if entry_number == 0 {
            page.ppointer
        } else {
            page.get_entry(entry_number - 1)?.page()?
        };
        self.find_exact(next, key, depth + 1)
    }

    /// `PrefixMatchStrategy._find`
    fn find_prefix(&mut self, page_number: u64, key: &[u8], depth: usize) -> PyResult<()> {
        recursion(depth)?;
        let page = self.index.get_page(page_number)?;
        self.path.push(page.clone());
        if page.is_leaf() {
            for (i, entry) in page.entries()?.into_iter().enumerate() {
                if entry.key.starts_with(key) {
                    self.set(entry, i as i128);
                    return Ok(());
                } else if &entry.key[..] > key {
                    break;
                }
            }
            self.path.pop();
            return err(Kind::Key, "no match");
        }
        let mut next_page = page.ppointer;
        for (i, entry) in page.entries()?.into_iter().enumerate() {
            if entry.key == key {
                self.set(entry, i as i128);
                return Ok(());
            } else if entry.key.starts_with(key) {
                return match self.find_prefix(next_page, key, depth + 1) {
                    Err(e) if e.is(Kind::Key) => {
                        self.set(entry, i as i128);
                        Ok(())
                    }
                    other => other,
                };
            } else if &entry.key[..] > key {
                return self.find_prefix(next_page, key, depth + 1);
            } else {
                next_page = entry.page()?;
            }
        }
        let last = page.get_entry(page.entry_count as i128 - 1)?;
        self.find_prefix(last.page()?, key, depth + 1)
    }

    /// `Cursor.next`
    pub fn next(&mut self) -> PyResult<()> {
        let Some(mut current) = self.path.last().cloned() else {
            return err(Kind::Index, "list index out of range");
        };
        let entry = self.entry.clone().ok_or_else(|| PyErr::new(Kind::Attribute, "no entry"))?;
        if current.is_leaf() {
            if self.entry_number == current.entry_count as i128 - 1 {
                let start_key = entry.key.clone();
                let number = loop {
                    if self.path.len() <= 1 {
                        return err(Kind::Index, "");
                    }
                    self.path.pop();
                    current = self.path.last().cloned().unwrap();
                    match current.find_index(&start_key) {
                        Ok(i) => break i,
                        Err(e) if e.is(Kind::Key) => continue,
                        Err(e) => return Err(e),
                    }
                };
                let next = current.get_entry(number)?;
                self.set(next, number);
            } else {
                let number = self.entry_number + 1;
                let next = current.get_entry(number)?;
                self.set(next, number);
            }
            return Ok(());
        }
        let mut next_page = self.index.get_page(entry.page()?)?;
        let mut steps = 0usize;
        while !next_page.is_leaf() {
            steps += 1;
            if steps > LOOP_LIMIT {
                // python-idb loops forever on a page that is its own left-most child
                return err(Kind::Hang, "the left-most path of the B-tree is a cycle");
            }
            self.path.push(next_page.clone());
            next_page = self.index.get_page(next_page.ppointer)?;
        }
        self.path.push(next_page.clone());
        let first = next_page.get_entry(0)?;
        self.set(first, 0);
        Ok(())
    }
}
