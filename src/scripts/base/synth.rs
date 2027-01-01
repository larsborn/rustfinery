//! The output buffer of a synthesizer (`Synthesizer` of `refinery.lib.scripts`): indentation
//! and the column the output stands at. A synthesizer of a language owns one and dispatches on
//! its node enum itself; it refuses a node that has no spelling ([`unspellable`]).

use super::pystr;
use super::tree::{Kind, NodeId, Tree};
use crate::error::Error;

pub struct SynthBuffer {
    pub indent: String,
    pub line_length: usize,
    pub depth: usize,
    parts: String,
    col: usize,
}

impl Default for SynthBuffer {
    fn default() -> Self {
        SynthBuffer::new("  ", 140)
    }
}

impl SynthBuffer {
    pub fn new(indent: &str, line_length: usize) -> SynthBuffer {
        SynthBuffer { indent: indent.to_string(), line_length, depth: 0, parts: String::new(), col: 0 }
    }

    /// Empties the buffer for a new conversion.
    pub fn reset(&mut self) {
        self.parts.clear();
        self.depth = 0;
        self.col = 0;
    }

    pub fn write(&mut self, text: &str) {
        self.parts.push_str(text);
        match text.rfind('\n') {
            Some(at) => self.col = pystr::len(&text[at + 1..]),
            None => self.col += pystr::len(text),
        }
    }

    pub fn newline(&mut self) {
        self.parts.push('\n');
        for _ in 0..self.depth {
            self.parts.push_str(&self.indent);
        }
        self.col = pystr::len(&self.indent) * self.depth;
    }

    /// The column the output ends at.
    pub fn col(&self) -> usize {
        self.col
    }

    /// `_capture_output`: the state of the buffer for a later [`SynthBuffer::rewind`].
    pub fn capture(&self) -> (usize, usize) {
        (self.parts.len(), self.col)
    }

    /// `_rewind_output`: takes back every write since `capture` returned `captured`.
    pub fn rewind(&mut self, captured: (usize, usize)) {
        self.parts.truncate(captured.0);
        self.col = captured.1;
    }

    pub fn value(&self) -> &str {
        &self.parts
    }

    pub fn take(&mut self) -> String {
        self.col = 0;
        std::mem::take(&mut self.parts)
    }
}

/// `UnspellableNode`: the error for a node the model says has no spelling.
pub fn unspellable<K: Kind>(tree: &Tree<K>, node: NodeId) -> Error {
    Error::Key(format!("{} has no spelling", tree.name(node)))
}

/// The error of `Synthesizer.generic_visit`.
pub fn no_visit_method<K: Kind>(tree: &Tree<K>, node: NodeId) -> Error {
    Error::Key(format!("no synthesizer visit method for {}", tree.name(node)))
}
