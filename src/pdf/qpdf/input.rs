//! `InputSource` and `BufferInputSource` of qpdf: a byte buffer with a position and the offset
//! of the last token or line that was read.

use std::rc::Rc;

#[derive(Clone)]
pub struct Input {
    data: Rc<Vec<u8>>,
    pos: usize,
    last_offset: usize,
}

impl Input {
    pub fn new(data: Rc<Vec<u8>>) -> Input {
        Input { data, pos: 0, last_offset: 0 }
    }

    pub fn data(&self) -> &[u8] {
        &self.data
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn tell(&self) -> usize {
        self.pos
    }

    pub fn seek(&mut self, pos: usize) {
        self.pos = pos;
    }

    pub fn last_offset(&self) -> usize {
        self.last_offset
    }

    pub fn set_last_offset(&mut self, offset: usize) {
        self.last_offset = offset;
    }

    /// `read`: up to `n` bytes; the last offset becomes the position before the read.
    pub fn read(&mut self, n: usize) -> &[u8] {
        let end = self.data.len();
        if self.pos >= end {
            self.last_offset = end;
            return &[];
        }
        self.last_offset = self.pos;
        let take = n.min(end - self.pos);
        let start = self.pos;
        self.pos += take;
        &self.data[start..start + take]
    }

    /// Reads one byte.
    pub fn read_byte(&mut self) -> Option<u8> {
        let b = self.read(1);
        b.first().copied()
    }

    pub fn unread_ch(&mut self) {
        if self.pos > 0 {
            self.pos -= 1;
        }
    }

    /// The byte at the position, for the tokenizer; does not touch the last offset.
    pub fn peek_at(&self, pos: usize) -> Option<u8> {
        self.data.get(pos).copied()
    }

    /// `findAndSkipNextEOL`: moves past the next end of line and all line breaks after it and
    /// returns where the end of line begins, or the end of the data.
    pub fn find_and_skip_next_eol(&mut self) -> usize {
        let end = self.data.len();
        if self.pos >= end {
            self.last_offset = end;
            self.pos = end;
            return end;
        }
        let mut p = self.pos;
        while p < end && !(self.data[p] == b'\r' || self.data[p] == b'\n') {
            p += 1;
        }
        if p < end {
            let result = p;
            self.pos = result + 1;
            p += 1;
            while self.pos < end && (self.data[p] == b'\r' || self.data[p] == b'\n') {
                p += 1;
                self.pos += 1;
            }
            result
        } else {
            self.pos = end;
            end
        }
    }

    /// `readLine`: at most `max` bytes of the next line, which stop at a NUL byte as a C string
    /// would. The position moves past the line and its line breaks.
    pub fn read_line(&mut self, max: usize) -> Vec<u8> {
        let offset = self.pos;
        let buf: Vec<u8> = self.read(max).to_vec();
        self.pos = offset;
        let eol = self.find_and_skip_next_eol();
        self.last_offset = offset;
        let line_length = eol - offset;
        let mut line = buf;
        if line_length < max {
            line.truncate(line_length.min(line.len()));
        }
        if let Some(nul) = line.iter().position(|b| *b == 0) {
            line.truncate(nul);
        }
        line
    }

    /// `findFirst`: the first occurrence of the pattern at or after the offset, starting less
    /// than `len` bytes after it (no limit if `len` is zero), for which the check succeeds; the
    /// check is called with the input positioned at the occurrence.
    pub fn find_first(&mut self, pattern: &[u8], offset: usize, len: usize, check: &mut dyn FnMut(&mut Input) -> bool) -> bool {
        let mut at = offset;
        loop {
            let data = &self.data;
            if at >= data.len() || data.len() - at < pattern.len() {
                return false;
            }
            let Some(k) = data[at..].iter().position(|b| *b == pattern[0]) else {
                return false;
            };
            let p = at + k;
            if len != 0 && p - offset >= len {
                return false;
            }
            if p + pattern.len() > data.len() {
                return false;
            }
            if &data[p..p + pattern.len()] == pattern {
                self.pos = p;
                if check(self) {
                    return true;
                }
            }
            at = p + 1;
        }
    }

    /// `findLast`: the last occurrence for which the check succeeds; the input is left where the
    /// check left it.
    pub fn find_last(&mut self, pattern: &[u8], offset: usize, len: usize, check: &mut dyn FnMut(&mut Input) -> bool) -> bool {
        let mut found = false;
        let mut after = 0usize;
        let mut cur_offset = offset;
        let mut cur_len = len;
        while self.find_first(pattern, cur_offset, cur_len, check) {
            found = true;
            after = self.pos;
            cur_offset = after;
            cur_len = len.wrapping_sub(cur_offset.wrapping_sub(offset));
        }
        if found {
            self.pos = after;
        }
        found
    }
}
