//! The unit `drp`, with a port of the suffix tree of `refinery.lib.suffixtree`.

use std::collections::{BTreeMap, HashSet};

use indexmap::IndexSet;

use num_traits::ToPrimitive;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};
use crate::value::Value;

const ROOT: usize = 0;

struct Node {
    start: i64,
    /// The position of the last byte on the edge to this node; a leaf ends where the data ends.
    end: Option<i64>,
    link: usize,
    children: BTreeMap<u8, usize>,
}

/// A suffix tree that is built with the algorithm of Ukkonen.
struct SuffixTree {
    nodes: Vec<Node>,
    /// The position of the last byte that was added to the tree.
    last: i64,
}

impl SuffixTree {
    fn new(data: &[u8]) -> SuffixTree {
        let root = Node { start: -1, end: Some(-1), link: ROOT, children: BTreeMap::new() };
        let mut tree = SuffixTree { nodes: vec![root], last: -1 };
        let mut half: Option<usize>;
        let mut node = ROOT;
        let mut end: i64 = 0;
        let mut suffix_left: i64 = 0;
        let mut length_left: i64 = 0;
        for cursor in 0..data.len() as i64 {
            tree.last = cursor;
            suffix_left += 1;
            half = None;
            while suffix_left > 0 {
                if length_left == 0 {
                    end = cursor;
                }
                let key = data[end as usize];
                match tree.nodes[node].children.get(&key).copied() {
                    Some(bridge) => {
                        let length = tree.end(bridge) - tree.nodes[bridge].start + 1;
                        if length_left >= length {
                            node = bridge;
                            end += length;
                            length_left -= length;
                            continue;
                        }
                        if data[(tree.nodes[bridge].start + length_left) as usize] == data[cursor as usize] {
                            if let Some(h) = half.filter(|_| node != ROOT) {
                                tree.nodes[h].link = node;
                            }
                            length_left += 1;
                            break;
                        }
                        let start = tree.nodes[bridge].start;
                        let split = tree.add(start, Some(start + length_left - 1));
                        tree.nodes[node].children.insert(key, split);
                        let leaf = tree.add(cursor, None);
                        tree.nodes[split].children.insert(data[cursor as usize], leaf);
                        tree.nodes[bridge].start += length_left;
                        let first = data[tree.nodes[bridge].start as usize];
                        tree.nodes[split].children.insert(first, bridge);
                        if let Some(h) = half {
                            tree.nodes[h].link = split;
                        }
                        half = Some(split);
                    }
                    None => {
                        let leaf = tree.add(cursor, None);
                        tree.nodes[node].children.insert(key, leaf);
                        if let Some(h) = half.take() {
                            tree.nodes[h].link = node;
                        }
                    }
                }
                suffix_left -= 1;
                if node != ROOT {
                    node = tree.nodes[node].link;
                } else if length_left > 0 {
                    length_left -= 1;
                    end = cursor - suffix_left + 1;
                }
            }
        }
        tree
    }

    fn add(&mut self, start: i64, end: Option<i64>) -> usize {
        self.nodes.push(Node { start, end, link: ROOT, children: BTreeMap::new() });
        self.nodes.len() - 1
    }

    fn end(&self, node: usize) -> i64 {
        self.nodes[node].end.unwrap_or(self.last)
    }
}

/// A port of `drp._get_patterns`: the repeating strings that the suffix tree of the data shows.
fn get_patterns(data: &[u8], min_size: i64, max_size: Option<i64>, patterns: &mut IndexSet<Vec<u8>>) {
    let tree = SuffixTree::new(data);
    let total = data.len() as i64;
    let mut cursor: i64 = 0;
    while cursor < total {
        let mut node = ROOT;
        let rest = &data[cursor as usize..];
        let remaining = rest.len() as i64;
        let mut length: i64 = 0;
        let mut offset: Option<i64> = None;
        while !tree.nodes[node].children.is_empty() && length < remaining {
            if let Some(child) = tree.nodes[node].children.get(&rest[length as usize]) {
                node = *child;
            }
            if tree.nodes[node].start >= cursor {
                break;
            }
            let position = tree.nodes[node].start - length;
            offset = Some(position);
            length = tree.end(node) + 1 - position;
        }
        if offset.is_none() {
            cursor += 1;
            continue;
        }
        let length = remaining.min(length);
        if length >= min_size && max_size.map_or(true, |max| max >= length) {
            patterns.insert(rest[..length.max(0) as usize].to_vec());
        }
        if length <= 0 {
            // This cannot happen for a tree that is built correctly; it would not end.
            cursor += 1;
            continue;
        }
        cursor += length;
    }
}

/// Python's `bytes.count`: the number of occurrences that do not overlap.
fn count(data: &[u8], pattern: &[u8]) -> usize {
    if pattern.is_empty() {
        return data.len() + 1;
    }
    let mut total = 0;
    let mut k = 0;
    while k + pattern.len() <= data.len() {
        if data[k..].starts_with(pattern) {
            total += 1;
            k += pattern.len();
        } else {
            k += 1;
        }
    }
    total
}

fn consecutive_count(data: &[u8], pattern: &[u8]) -> usize {
    let length = pattern.len();
    if length == 1 {
        return count(data, pattern);
    }
    (0..length)
        .map(|k| (k..data.len()).step_by(length).filter(|i| data[*i..].starts_with(pattern)).count())
        .max()
        .unwrap_or(0)
}

fn truncate_pattern(pattern: &[u8]) -> &[u8] {
    let mut offset = 0;
    for byte in &pattern[1..] {
        if *byte == pattern[offset] {
            offset += 1;
        } else {
            offset = 0;
        }
    }
    &pattern[..pattern.len() - offset]
}

fn find(data: &[u8], pattern: &[u8]) -> Option<usize> {
    if pattern.is_empty() {
        return Some(0);
    }
    data.windows(pattern.len()).position(|w| w == pattern)
}

/// Detect Repeating Patterns - detects the most prevalent repeating byte pattern in a chunk of
/// data.
#[derive(Default)]
pub struct Drp;

impl Unit for Drp {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        if data.data.len() <= 1 {
            out.pass(data);
            return Ok(());
        }
        let number = |name: &str| -> Result<i64> {
            args.int(name)?.to_i64().ok_or_else(|| Error::Value(format!("the argument {} is too large", name)))
        };
        let (mut min_size, mut max_size) = (number("min")?, Some(number("max")?).filter(|max| *max != 0));
        let exact = number("len")?;
        if exact >= 1 {
            min_size = exact;
            max_size = Some(exact);
        }
        let memview = &data.data[..];
        let weight = 1.0 + number("weight")? as f64 / 10.0;
        // The patterns are kept in the order in which they are found. The reference
        // implementation keeps them in a set, whose order differs from one run to the next, and
        // with it the pattern that wins a tie; see PYTHON_BUGS.md.
        let mut patterns: IndexSet<Vec<u8>> = IndexSet::new();
        if args.flag("chug") {
            get_patterns(memview, min_size, max_size, &mut patterns);
        } else {
            let chunksize = number("buffer")?;
            if chunksize == 0 {
                return Err(Error::Value("range() arg 3 must not be zero".into()));
            }
            if chunksize > 0 {
                for part in memview.chunks(usize::try_from(chunksize).unwrap_or(usize::MAX)) {
                    get_patterns(part, min_size, max_size, &mut patterns);
                }
            }
        }
        if patterns.is_empty() {
            return Err(Error::Partial { message: "no repeating sequences found".into(), partial: data.data.clone() });
        }
        let maxlen = patterns.iter().map(Vec::len).max().unwrap_or(0);
        let mut duplicates: HashSet<Vec<u8>> = HashSet::new();
        for pattern in &patterns {
            if pattern.is_empty() {
                return Err(Error::ZeroDivision("integer division or modulo by zero".into()));
            }
            for k in 2..=maxlen / pattern.len() {
                let repeated = pattern.repeat(k);
                if patterns.contains(&repeated) {
                    duplicates.insert(repeated);
                }
            }
        }
        patterns.retain(|p| !duplicates.contains(p));
        let mut patterns: Vec<Vec<u8>> = patterns.into_iter().collect();

        let threshold = number("threshold")? as f64;
        let mut performance: Vec<f64> = patterns.iter().map(|p| count(memview, p) as f64).collect();
        for consecutive in [false, true] {
            if consecutive {
                let truncated: IndexSet<Vec<u8>> = patterns.iter().map(|p| truncate_pattern(p).to_vec()).collect();
                patterns = truncated.into_iter().collect();
                performance = patterns.iter().map(|p| consecutive_count(memview, p) as f64).collect();
            }
            for (pattern, value) in patterns.iter().zip(performance.iter_mut()) {
                *value *= (pattern.len() as f64).powf(weight);
            }
            let best = performance.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
            if best == 0.0 {
                return Err(Error::ZeroDivision("float division by zero".into()));
            }
            for value in performance.iter_mut() {
                *value /= best;
            }
            let keep: Vec<bool> = performance.iter().map(|value| value * 100.0 >= threshold).collect();
            let mut k = 0;
            patterns.retain(|_| {
                k += 1;
                keep[k - 1]
            });
            k = 0;
            performance.retain(|_| {
                k += 1;
                keep[k - 1]
            });
            if !args.flag("consecutive") {
                break;
            }
        }

        if args.flag("all") {
            let mut order: Vec<usize> = (0..patterns.len()).collect();
            order.sort_by(|a, b| performance[*b].partial_cmp(&performance[*a]).unwrap_or(std::cmp::Ordering::Equal));
            for k in order {
                let occurrences = count(memview, &patterns[k]);
                out.emit_labelled(patterns[k].clone(), [("count", Value::int(occurrences))]);
            }
            return Ok(());
        }

        let best = patterns.iter().zip(&performance).find(|(_, value)| **value == 1.0).map(|(pattern, _)| pattern);
        let mut result = best.ok_or_else(|| Error::Index("list index out of range".into()))?.clone();

        if args.flag("align") {
            let mut rotations: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
            for k in 0..result.len() {
                let mut rotated = result[k..].to_vec();
                rotated.extend_from_slice(&result[..k]);
                if let Some(position) = find(memview, &rotated) {
                    rotations.insert(position % result.len(), rotated);
                }
            }
            if let Some((_, first)) = rotations.into_iter().next() {
                result = first;
            }
        }
        out.emit(result);
        Ok(())
    }
}
