//! Chunks: the pieces of data that units pass to each other.
//!
//! A port of `refinery.lib.frame.Chunk`. Besides its data, a chunk knows where it sits in the
//! frame tree (`path`), whether it is visible at each layer (`view`), and its meta variables.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::Result;
use crate::meta::Meta;
use crate::value::Value;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn fresh_id() -> u64 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

#[derive(Clone, Debug)]
pub struct Chunk {
    /// Identifies the chunk for as long as it is the same piece of data on its way through one
    /// unit: the arguments of a unit are evaluated only once for each chunk.
    pub id: u64,
    pub data: Vec<u8>,
    pub meta: Meta,
    pub path: Vec<u32>,
    pub view: Vec<bool>,
    /// The visibility that the chunk gets in the next frame layer that opens.
    pub fill_scope: Option<bool>,
    /// The index of the batch that the chunk belongs to when two frame layers open at once.
    pub fill_batch: Option<u32>,
    /// Set on an output that is the input chunk itself rather than new data: such a chunk
    /// keeps its own place and meta variables instead of inheriting them.
    pub passed: bool,
}

impl Default for Chunk {
    fn default() -> Chunk {
        Chunk {
            id: fresh_id(),
            data: Vec::new(),
            meta: Meta::default(),
            path: Vec::new(),
            view: Vec::new(),
            fill_scope: None,
            fill_batch: None,
            passed: false,
        }
    }
}

impl Chunk {
    pub fn new(data: impl Into<Vec<u8>>) -> Chunk {
        Chunk { data: data.into(), ..Chunk::default() }
    }

    /// A new chunk with the given data and meta variables, as `Unit.labelled` creates it.
    pub fn labelled(data: impl Into<Vec<u8>>, meta: impl IntoIterator<Item = (&'static str, Value)>) -> Chunk {
        let mut chunk = Chunk::new(data);
        for (key, value) in meta {
            chunk.meta.set(key, value);
        }
        chunk
    }

    pub fn scope(&self) -> usize {
        self.path.len()
    }

    pub fn visible(&self) -> bool {
        self.view.last().copied().unwrap_or(true)
    }

    /// Whether the chunk can be made visible in the current frame.
    pub fn scopable(&self) -> bool {
        self.view.len() <= 1 || self.view[self.view.len() - 2]
    }

    pub fn set_visible(&mut self, value: bool) -> Result<()> {
        match self.view.last_mut() {
            Some(last) => *last = value,
            None if !value => {
                return Err(crate::Error::Value("cannot make chunk invisible outside frame".into()))
            }
            None => {}
        }
        Ok(())
    }

    pub fn truncate(&mut self, scope: usize) {
        self.path.truncate(scope);
        self.view.truncate(scope);
    }

    /// The value of a meta variable, including those that are derived from the data.
    pub fn var(&self, key: &str) -> Option<Value> {
        self.meta.get(key, &self.data)
    }

    pub fn set_var(&mut self, key: &str, value: Value) {
        self.meta.set(key, value);
    }

    /// A copy without the data, with or without the meta variables.
    pub fn shell(&self, meta: bool) -> Chunk {
        Chunk {
            id: fresh_id(),
            data: Vec::new(),
            meta: if meta { self.meta.clone() } else { Meta::new(self.scope()) },
            path: self.path.clone(),
            view: self.view.clone(),
            fill_scope: self.fill_scope,
            fill_batch: self.fill_batch,
            passed: false,
        }
    }

    /// Removes all meta variables whose value differs from that of the other chunk.
    pub fn intersect(&mut self, other: &Chunk) {
        let keys: Vec<String> = self.meta.keys();
        for key in keys {
            let mine = self.meta.get(&key, &self.data);
            let theirs = other.meta.get(&key, &other.data);
            let same = match (&mine, &theirs) {
                (Some(a), Some(b)) => crate::value::equals(a, b),
                (None, None) => true,
                _ => false,
            };
            if !same {
                self.meta.discard(&key);
            }
        }
    }

    /// The chunk as the next unit receives it after the frame depth changed by `nest` and the
    /// chunk was placed at `position` of its frame.
    pub fn transfer(mut self, nest: i32, position: u32) -> Result<Chunk> {
        let scope = (self.scope() as i64 + nest as i64).max(0) as usize;
        let mut fill_scope = self.fill_scope;
        let fill_batch = self.fill_batch;
        let visible = self.visible();
        if nest > 0 {
            let nest = nest as usize;
            match fill_scope.take() {
                Some(fs) => {
                    self.view.extend(std::iter::repeat(visible).take(nest - 1));
                    self.view.push(fs);
                }
                None => self.view.extend(std::iter::repeat(visible).take(nest)),
            }
            self.path.push(position);
            match fill_batch {
                Some(batch) if nest > 1 => {
                    self.path.push(batch);
                    self.path.extend(std::iter::repeat(0).take(nest - 2));
                }
                _ => self.path.extend(std::iter::repeat(0).take(nest - 1)),
            }
        } else if nest < 0 {
            self.view.truncate(scope);
            self.path.truncate(scope);
        }
        debug_assert_eq!(self.path.len(), scope);
        let seed = self.meta.serialize(scope)?;
        Ok(Chunk {
            id: fresh_id(),
            data: self.data,
            meta: Meta::from_seed(scope, seed)?,
            path: self.path,
            view: self.view,
            fill_scope,
            fill_batch: None,
            passed: false,
        })
    }
}

impl From<Vec<u8>> for Chunk {
    fn from(data: Vec<u8>) -> Self {
        Chunk::new(data)
    }
}

impl From<&[u8]> for Chunk {
    fn from(data: &[u8]) -> Self {
        Chunk::new(data.to_vec())
    }
}
