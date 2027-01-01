//! Port of `refinery.lib.intervals`: unions of intervals that fuse when they overlap or touch,
//! with the exact behaviour of the reference (including how `addi` merges).

use std::collections::BTreeMap;

/// The value type of an interval union.
pub trait IntervalValue: Clone {
    type Input: ?Sized;
    fn new_value() -> Self;
    fn size(&self) -> i128;
    /// `insert`: put new data into an interval that covers the start of the new data.
    fn insert(&mut self, start: i128, new_start: i128, new_value: &Self::Input);
    /// `extend`: append the part of a later interval that lies beyond `new_delta`.
    fn extend(&mut self, new_delta: i128, new_value: &Self);
}

/// `IntervalUnion`
#[derive(Clone, Debug, Default)]
pub struct IntervalUnion<V> {
    starts: Vec<i128>,
    values: BTreeMap<i128, V>,
}

impl<V: IntervalValue> IntervalUnion<V> {
    pub fn new() -> Self {
        IntervalUnion { starts: Vec::new(), values: BTreeMap::new() }
    }

    pub fn len(&self) -> usize {
        self.starts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.starts.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (i128, &V)> {
        self.starts.iter().map(move |s| (*s, &self.values[s]))
    }

    fn insertion_point(&self, point: i128, append: bool) -> (usize, Option<i128>) {
        let mut index = self.starts.partition_point(|s| *s <= point);
        let mut start = None;
        if index > 0 {
            let s = self.starts[index - 1];
            let v = &self.values[&s];
            if point >= s && point < s + v.size() + append as i128 {
                index -= 1;
                start = Some(s);
            }
        }
        (index, start)
    }

    /// `addi`
    pub fn addi(&mut self, start: i128, value: &V::Input) -> i128 {
        let (mut index_of_start, cursor) = self.insertion_point(start, true);
        let mut index_of_next = index_of_start + cursor.is_some() as usize;
        let cursor_start = match cursor {
            Some(s) => s,
            None => {
                self.values.insert(start, V::new_value());
                index_of_start = index_of_next;
                index_of_next += 1;
                self.starts.push(start);
                self.starts.sort();
                let _ = index_of_start;
                start
            }
        };
        let mut cv = self.values.remove(&cursor_start).unwrap();
        cv.insert(cursor_start, start, value);
        let end = cursor_start + cv.size();
        let mut insert: Option<(i128, V)> = None;
        let n = self.starts.len();
        let mut index_after_merge = n;
        let mut broke = false;
        let mut k = index_of_next;
        while k < n {
            index_after_merge = k;
            let temp = self.starts[k];
            if temp > end {
                broke = true;
                break;
            }
            let v = self.values.remove(&temp).unwrap();
            insert = Some((temp, v));
            k += 1;
        }
        if !broke && insert.is_some() {
            index_after_merge += 1;
        }
        if let Some((insert_start, insert_value)) = insert {
            self.starts.drain(index_of_next..index_after_merge);
            let delta = end - insert_start;
            if delta >= 0 {
                cv.extend(delta, &insert_value);
            }
        }
        self.values.insert(cursor_start, cv);
        cursor_start
    }

    /// `overlap`: the intervals that overlap with `[start, start + size)`.
    pub fn overlap(&self, start: i128, size: i128) -> Vec<(i128, &V)> {
        let (lower, _) = self.insertion_point(start, false);
        let (upper, b) = self.insertion_point(start + size, false);
        let mut out = Vec::new();
        let hi = upper + b.is_some() as usize;
        let mut k = lower;
        while k < hi && k < self.starts.len() {
            let s = self.starts[k];
            out.push((s, &self.values[&s]));
            k += 1;
        }
        out
    }

    /// `overlaps(start, size)`
    pub fn overlaps(&self, start: i128, size: i128) -> bool {
        !self.overlap(start, size).is_empty()
    }

    /// `overlaps(point)`
    pub fn contains_point(&self, point: i128) -> bool {
        self.insertion_point(point, false).1.is_some()
    }
}

impl IntervalValue for i128 {
    type Input = i128;
    fn new_value() -> Self {
        0
    }
    fn size(&self) -> i128 {
        *self
    }
    fn insert(&mut self, start: i128, new_start: i128, new_value: &i128) {
        *self = (*self).max(new_start - start + new_value);
    }
    fn extend(&mut self, new_delta: i128, new_value: &i128) {
        *self = *self + new_value - new_delta;
    }
}

impl IntervalValue for Vec<u8> {
    type Input = [u8];
    fn new_value() -> Self {
        Vec::new()
    }
    fn size(&self) -> i128 {
        self.len() as i128
    }
    fn insert(&mut self, start: i128, new_start: i128, new_value: &[u8]) {
        // value[rva:end] = new_value, with Python's slice assignment
        let rva = new_start - start;
        let len = self.len() as i128;
        let a = rva.clamp(0, len) as usize;
        let b = (rva + new_value.len() as i128).clamp(a as i128, len) as usize;
        self.splice(a..b, new_value.iter().copied());
    }
    fn extend(&mut self, new_delta: i128, new_value: &Vec<u8>) {
        let d = (new_delta.max(0) as usize).min(new_value.len());
        self.extend_from_slice(&new_value[d..]);
    }
}

/// `IntIntervalUnion`
pub type IntIntervalUnion = IntervalUnion<i128>;
/// `MemoryIntervalUnion`
pub type MemoryIntervalUnion = IntervalUnion<Vec<u8>>;
