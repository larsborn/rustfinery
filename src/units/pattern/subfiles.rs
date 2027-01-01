//! `subfiles`: runs all file carvers.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Instance, Out, Unit};
use crate::value::Value;

/// A union of intervals of integers, each stored as its start and its length:
/// `refinery.lib.intervals.IntIntervalUnion`. Intervals that overlap or touch are fused.
#[derive(Default)]
pub(super) struct IntIntervalUnion {
    /// Sorted by the start.
    items: Vec<(i64, i64)>,
}

impl IntIntervalUnion {
    /// Where the point belongs in the sorted intervals, and whether the interval at that index
    /// covers it; with `append`, an interval also covers the point right behind it.
    fn insertion_point(&self, point: i64, append: bool) -> (usize, bool) {
        let index = self.items.partition_point(|(start, _)| *start <= point);
        if index > 0 {
            let (start, size) = self.items[index - 1];
            if point < start + size + append as i64 {
                return (index - 1, true);
            }
        }
        (index, false)
    }

    /// Adds an interval to the union.
    pub(super) fn addi(&mut self, start: i64, size: i64) {
        let (index_of_start, covered) = self.insertion_point(start, true);
        let index_of_next = index_of_start + 1;
        if !covered {
            self.items.insert(index_of_start, (start, 0));
        }
        let (cursor_start, cursor_value) = self.items[index_of_start];
        let cursor_value = cursor_value.max(start - cursor_start + size);
        self.items[index_of_start].1 = cursor_value;
        let end = cursor_start + cursor_value;

        let mut insert = None;
        let mut index_after_merge = self.items.len();
        let mut stopped = false;
        for index in index_of_next..self.items.len() {
            index_after_merge = index;
            if self.items[index].0 > end {
                stopped = true;
                break;
            }
            insert = Some(self.items[index]);
        }
        if !stopped && insert.is_some() {
            index_after_merge += 1;
        }
        if let Some((insert_start, insert_value)) = insert {
            self.items.drain(index_of_next..index_after_merge);
            // PYTHON_BUGS.md: the fused interval ends where the last interval that it swallows
            // ends, even if that is before its own end.
            self.items[index_of_start].1 = cursor_value + insert_value - (end - insert_start);
        }
    }

    /// The intervals that overlap with the given one or cover the point behind it.
    pub(super) fn overlap(&self, start: i64, size: i64) -> &[(i64, i64)] {
        let (lower, _) = self.insertion_point(start, false);
        let (upper, covered) = self.insertion_point(start + size, false);
        &self.items[lower..upper + covered as usize]
    }

    /// Whether an interval covers the point.
    pub(super) fn contains(&self, point: i64) -> bool {
        self.insertion_point(point, false).1
    }

    /// The lowest point of the union and the point behind its highest one.
    pub(super) fn boundary(&self) -> Option<(i64, i64)> {
        let (first, _) = self.items.first()?;
        let (last, size) = self.items.last()?;
        Some((*first, last + size))
    }

    pub(super) fn intervals(&self) -> &[(i64, i64)] {
        &self.items
    }
}

/// The carvers in the order in which they run, each with the smallest size of what it may
/// contribute.
const CARVERS: [(&str, usize); 11] = [
    ("carve_zip", 1),
    ("carve_7z", 1),
    ("carve_pe", 1),
    ("carve_tar", 1),
    ("carve_lnk", 1),
    ("carve_json", 300),
    ("carve_xml", 300),
    ("carve_rtf", 100),
    ("carve_png", 1),
    ("carve_elf", 1),
    ("carve_pdf", 1),
];

fn bound(chunk: &Chunk, name: &str) -> Result<i64> {
    match chunk.meta.stored(name) {
        Some(Value::Int(value)) => i64::try_from(value).map_err(|_| Error::Overflow(format!("the variable {} is too large", name))),
        _ => Err(Error::Key(name.to_string())),
    }
}

/// Carve embedded files in various formats from the input data.
#[derive(Default)]
pub struct Subfiles;

impl Unit for Subfiles {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let recursive = args.flag("recursive");
        let mut covered = IntIntervalUnion::default();
        for (name, minimum) in CARVERS {
            args.log_info(format!("carving: {}", name.trim_start_matches("carve_")));
            let mut argv: Vec<&str> = Vec::new();
            if name == "carve_pe" {
                argv.extend(["-f", "-r"]);
                if args.flag("memdump") {
                    argv.push("-m");
                }
            }
            // A carver that does not exist yet is reported; its files must not just be missing.
            let mut carver = Instance::assemble(name, &argv)?;
            let mut input = Chunk::new(data.data.clone());
            let carved = carver.act_on(&mut input);
            for chunk in carved.outputs {
                if chunk.data.len() < minimum {
                    continue;
                }
                let start = bound(&chunk, "start")?;
                let end = bound(&chunk, "end")?;
                let size = end - start;
                if covered.overlap(start, size).iter().any(|(a, n)| a + n >= end) {
                    continue;
                }
                if !recursive {
                    covered.addi(start, size);
                }
                out.emit_chunk(chunk);
            }
            if let Some(error) = carved.error {
                return Err(error);
            }
        }
        Ok(())
    }
}
