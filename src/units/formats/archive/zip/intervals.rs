//! `IntIntervalUnion` of `refinery.lib.intervals`: a union of intervals that are stored as a
//! start and a length. The algorithm is a literal port, since its results decide which parts
//! of an archive count as covered.

use std::collections::HashMap;

#[derive(Clone, Debug, Default)]
pub struct IntIntervalUnion {
    starts: Vec<i128>,
    values: HashMap<i128, i128>,
}

impl IntIntervalUnion {
    pub fn new() -> IntIntervalUnion {
        IntIntervalUnion::default()
    }

    /// The intervals as pairs of start and length, in ascending order.
    pub fn intervals(&self) -> Vec<(i128, i128)> {
        self.starts.iter().map(|start| (*start, self.values[start])).collect()
    }

    /// `_insertion_point`: the index for the point among the starts, and the interval that
    /// covers the point if there is one.
    fn insertion_point(&self, point: i128, append: bool) -> (usize, Option<(i128, i128)>) {
        let index = self.starts.partition_point(|start| *start <= point);
        if index > 0 {
            let start = self.starts[index - 1];
            let value = self.values[&start];
            if point >= start && point < start + value + append as i128 {
                return (index - 1, Some((start, value)));
            }
        }
        (index, None)
    }

    /// Inserts the interval of the given length at `start`.
    pub fn addi(&mut self, start: i128, value: i128) {
        let (mut index_of_start, cursor) = self.insertion_point(start, true);
        let mut index_of_next = index_of_start + cursor.is_some() as usize;
        let (cursor_start, mut cursor_value) = match cursor {
            Some(cursor) => cursor,
            None => {
                self.values.insert(start, 0);
                index_of_start = index_of_next;
                index_of_next += 1;
                self.starts.insert(index_of_start, start);
                (start, 0)
            }
        };
        cursor_value = cursor_value.max(start - cursor_start + value);
        self.values.insert(cursor_start, cursor_value);
        let end = cursor_start + cursor_value;
        let mut merged: Option<(i128, i128)> = None;
        let mut index_after_merge = self.starts.len();
        for index in index_of_next..self.starts.len() {
            let other = self.starts[index];
            if other > end {
                index_after_merge = index;
                break;
            }
            let length = self.values.remove(&other).unwrap_or(0);
            merged = Some((other, length));
        }
        if let Some((merged_start, merged_value)) = merged {
            self.starts.drain(index_of_next..index_after_merge);
            // Only the last interval that is merged decides where the result ends, even if it
            // ends before the interval that was added, see PYTHON_BUGS.md.
            let delta = end - merged_start;
            self.values.insert(cursor_start, cursor_value + merged_value - delta);
        }
    }

    /// Whether an interval contains the point.
    pub fn contains(&self, point: i128) -> bool {
        self.insertion_point(point, false).1.is_some()
    }

    /// The lowest and the highest point of the union.
    pub fn boundary(&self) -> Option<(i128, i128)> {
        let first = *self.starts.first()?;
        let last = *self.starts.last()?;
        Some((first, last + self.values[&last]))
    }

    /// The gaps between the intervals as pairs of start and end.
    pub fn gaps(&self, lower: i128, upper: Option<i128>) -> Vec<(i128, i128)> {
        let mut gaps = Vec::new();
        let mut lower = lower;
        for (start, value) in self.intervals() {
            if upper.is_some_and(|upper| start > upper) {
                break;
            }
            if start > lower {
                gaps.push((lower, start));
            }
            lower = start + value;
        }
        if let Some(upper) = upper {
            if lower < upper {
                gaps.push((lower, upper));
            }
        }
        gaps
    }
}
