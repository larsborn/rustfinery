//! `xtwim`: extracts files and NTFS alternate data streams from Windows Imaging Format (WIM)
//! files.
//!
//! The parts of a split WIM are gathered by the filter of the unit: the chunk of the first
//! part is passed on when all parts have arrived or the frame ends, and the other parts are
//! kept for it until it is processed. The reference stores them in the attribute `temp` of the
//! chunk; here they are kept by the identifier of the chunk.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{archive, extract, log_debug, log_warn, Item, PathExtractor};
use crate::frame::ChunkIter;
use crate::unit::{Out, Shared, Unit};
use crate::value::Value;

use super::wim::{
    walk_image, Buffer, WimArchive, WimBlob, WimDirectoryEntry, WimHeader, WimPart, WimStream, WimStreamKind,
    WIM_MAGIC,
};

/// The other parts of a split WIM, by the identifier of the chunk that holds its first part.
type Parts = Rc<RefCell<HashMap<u64, Vec<(u16, Chunk)>>>>;

/// Extract files and NTFS alternate data streams from Windows Imaging Format (WIM) files.
#[derive(Default)]
pub struct XtWim {
    temp: Parts,
}

fn handles(data: &[u8]) -> bool {
    data.starts_with(WIM_MAGIC)
}

/// The GUID and the number of parts of a split WIM.
type SplitId = ([u8; 16], u16);

/// `xtwim._split_position`: the split WIM that the chunk is a part of, and the number of the
/// part.
fn split_position(chunk: &Chunk) -> Option<(SplitId, u16)> {
    if !chunk.visible() || !handles(&chunk.data) {
        return None;
    }
    let header = WimHeader::parse(&chunk.data).ok()?;
    if header.total_parts == 1 {
        return None;
    }
    Some((header.split_id(), header.part_number))
}

/// The parts of split WIMs that are still incomplete: for each split WIM, a list of sets of
/// parts, each of which holds every part number at most once.
#[derive(Default)]
struct Gatherer {
    order: Vec<SplitId>,
    incomplete: HashMap<SplitId, VecDeque<Vec<(u16, Chunk)>>>,
    temp: Parts,
}

impl Gatherer {
    /// `xtwim._combine`: the chunk of the part with the lowest number, which gets the others.
    fn combine(&self, mut parts: Vec<(u16, Chunk)>) -> Chunk {
        parts.sort_by_key(|(number, _)| *number);
        let (_, first) = parts.remove(0);
        self.temp.borrow_mut().insert(first.id, parts);
        first
    }

    /// `xtwim._gather`: the chunk to process now, if any.
    fn gather(&mut self, chunk: Chunk) -> Option<Chunk> {
        let Some((split_id, number)) = split_position(&chunk) else {
            return Some(chunk);
        };
        if !self.incomplete.contains_key(&split_id) {
            self.order.push(split_id);
        }
        let sets = self.incomplete.entry(split_id).or_default();
        let index = sets
            .iter()
            .position(|parts| parts.iter().all(|(other, _)| *other != number))
            .unwrap_or(sets.len());
        if index == sets.len() {
            sets.push_back(Vec::new());
        }
        sets[index].push((number, chunk));
        let (_, total) = split_id;
        if sets[index].len() < total as usize {
            return None;
        }
        let parts = sets.remove(index)?;
        Some(self.combine(parts))
    }

    /// What is left when the frame ends: an incomplete set is processed if it has the first
    /// part, and its chunks are passed on as they are otherwise.
    fn leftovers(&mut self) -> VecDeque<Chunk> {
        let mut chunks = VecDeque::new();
        for split_id in std::mem::take(&mut self.order) {
            for parts in self.incomplete.remove(&split_id).unwrap_or_default() {
                if parts.iter().any(|(number, _)| *number == 1) {
                    chunks.push_back(self.combine(parts));
                } else {
                    chunks.extend(parts.into_iter().map(|(_, chunk)| chunk));
                }
            }
        }
        chunks
    }
}

/// Replaces the path separators in a name by U+FFFD.
fn translate(name: &str) -> String {
    name.replace(['/', '\\'], "\u{FFFD}")
}

/// `xtwim._is_item`: whether the stream of the entry is extracted.
fn is_item(entry: &WimDirectoryEntry, stream: &WimStream) -> bool {
    if !stream.name.is_empty() {
        return true;
    }
    if stream.kind == WimStreamKind::Reparse || entry.is_directory() {
        return false;
    }
    stream.has_data() || entry.reparse_tag.is_none()
}

/// The unit for one chunk, with the other parts of the split WIM that the chunk begins. `xt`
/// uses it with no other parts.
#[derive(Default)]
pub struct Unpacker {
    others: Vec<(u16, Chunk)>,
}

impl Unpacker {
    /// `xtwim._metadata`: the metadata of an image; with `-L` also when its hash check fails.
    fn metadata(&self, index: usize, image: &WimBlob, args: &Args) -> Result<Vec<u8>> {
        match image.data() {
            Ok(data) => Ok(data),
            Err(Error::Partial { message, partial }) => {
                if args.generic.lenient == 0 {
                    return Err(Error::Value(message));
                }
                log_warn(args, format!("the metadata of image {} fails its hash check; paths may be wrong", index));
                Ok(partial)
            }
            Err(error) => Err(error),
        }
    }

    fn image_items<'a>(
        &self,
        wim: &WimArchive<'a>,
        index: usize,
        image: &WimBlob<'a>,
        prefix: &str,
        args: &Args,
        items: &mut Vec<Item<'a>>,
    ) -> Result<()> {
        let metadata = self.metadata(index, image, args)?;
        let date_variable = archive::date_variable(args)?;
        walk_image(&metadata, |entry| {
            let names: Vec<String> = entry.path.iter().map(|name| translate(name)).collect();
            let path = format!("{}{}", prefix, names.join("/"));
            for stream in &entry.streams {
                if !is_item(&entry, stream) {
                    continue;
                }
                let stream_name = translate(&stream.name);
                let name = if stream_name.is_empty() { path.clone() } else { format!("{}:{}", path, stream_name) };
                let item = if !stream.has_data() {
                    Item::new(name, Vec::new())
                } else {
                    match wim.blobs.get(&stream.hash) {
                        None => {
                            let error = wim.missing(&stream.hash);
                            Item::lazy(name, move || Err(error.clone()))
                        }
                        Some(blob) => {
                            let blob = blob.clone();
                            Item::lazy(name, move || blob.data())
                        }
                    }
                };
                // The date is in UTC and carries its time zone, unlike the dates of other
                // archive units.
                items.push(match entry.write_time {
                    Some(date) => item.with(date_variable.clone(), Value::Str(format!("{}+00:00", date.isoformat()))),
                    None => item,
                });
            }
            Ok(())
        })
    }
}

impl PathExtractor for Unpacker {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let header = WimHeader::parse(&data.data)?;
        if header.part_number != 1 {
            return Err(Error::Value(format!(
                "Part {} of a split WIM with {} parts is given without part 1, which lists the files.",
                header.part_number, header.total_parts
            )));
        }
        let mut parts = vec![WimPart::new(Buffer::Borrowed(&data.data))?];
        for (number, chunk) in std::mem::take(&mut self.others) {
            match WimPart::new(Buffer::Shared(Rc::new(chunk.data))) {
                Ok(part) => parts.push(part),
                Err(error) => {
                    if log_debug(args) {
                        return Err(error);
                    }
                    log_warn(args, format!("failed to read part {} of the split WIM: {}", number, error));
                }
            }
        }
        let count = parts.len();
        let wim = WimArchive::new(parts)?;
        if !wim.missing_parts.is_empty() {
            log_warn(
                args,
                format!(
                    "the split WIM has {} parts, of which {} can be read; files whose data is stored in the others cannot be extracted",
                    header.total_parts, count
                ),
            );
        }
        let multiple = wim.images.len() > 1;
        for (index, image) in wim.images.iter().enumerate() {
            let index = index + 1;
            let prefix = if multiple { format!("{}/", index) } else { String::new() };
            // The items of an image that were listed before its directory tree failed stay.
            if let Err(error) = self.image_items(&wim, index, image, &prefix, args, items) {
                if log_debug(args) {
                    return Err(error);
                }
                log_warn(args, format!("failed to list image {}: {}", index, error));
            }
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(handles(data))
    }
}

impl Unit for XtWim {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let others = self.temp.borrow_mut().remove(&data.id).unwrap_or_default();
        extract(&mut Unpacker { others }, data, args, out)
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(handles(data))
    }

    fn filter(&mut self, mut chunks: ChunkIter, _args: &Shared) -> ChunkIter {
        let mut gatherer = Gatherer { temp: self.temp.clone(), ..Gatherer::default() };
        let mut leftovers: Option<VecDeque<Chunk>> = None;
        let mut failed = false;
        Box::new(std::iter::from_fn(move || {
            if failed {
                return None;
            }
            loop {
                if let Some(leftovers) = &mut leftovers {
                    return leftovers.pop_front().map(Ok);
                }
                match chunks.next() {
                    Some(Err(error)) => {
                        failed = true;
                        return Some(Err(error));
                    }
                    Some(Ok(chunk)) => {
                        if let Some(ready) = gatherer.gather(chunk) {
                            return Some(Ok(ready));
                        }
                    }
                    None => leftovers = Some(gatherer.leftovers()),
                }
            }
        }))
    }
}
