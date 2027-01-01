//! `carve_der`: well-formed DER or BER sequences inside other data.
//!
//! The unit is a few lines; most of this file is a port of the class `Extents` of
//! `refinery.lib.asn1.tree`, which says for any offset of the input whether a whole element
//! starts there, and which remembers what it has found so that asking at every offset costs
//! time that is nearly linear in the size of the input.

use std::collections::BTreeMap;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::{Out, Unit};

use super::carve_pdf::carved;

const MAX_TAG_BYTES: usize = 4;
const MAX_LENGTH_BYTES: usize = 8;
const MAX_DEPTH: usize = 100;
const MAX_NODES: u32 = 1_000_000;

const BLOCK_BITS: usize = 12;

const WHOLE: u8 = 1;
const BROKEN: u8 = 2;
const MARKER: u8 = 3;
const REACHED: u8 = 1;
const BLOCKED: u8 = 2;

/// The universal types that BER may encode as constructed strings.
const STRING_TYPES: [u64; 16] = [3, 4, 7, 12, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 30];

/// The header of an element: `_header` of the reference.
#[derive(Clone, Copy)]
struct Header {
    tag: u64,
    head: usize,
    /// The length of the contents; `None` for the indefinite form.
    size: Option<u64>,
    marker: bool,
    problem: bool,
}

fn header(view: &[u8], pos: usize, end: usize) -> Header {
    let problem = |tag: u64, head: usize, size: Option<u64>| Header { tag, head, size, marker: false, problem: true };
    let start = pos;
    let first = view[pos];
    let mut pos = pos + 1;
    let mut number = (first & 0x1F) as u64;
    if number == 0x1F {
        number = 0;
        let mut complete = false;
        for _ in 0..MAX_TAG_BYTES + 1 {
            if pos >= end {
                return problem(0, pos - start, Some(0));
            }
            let byte = view[pos];
            pos += 1;
            number = number << 7 | (byte & 0x7F) as u64;
            if byte & 0x80 == 0 {
                complete = true;
                break;
            }
        }
        if !complete {
            return problem(0, pos - start, Some(0));
        }
    }
    let tag = number << 3 | (first >> 5) as u64;
    if pos >= end {
        return problem(tag, pos - start, Some(0));
    }
    let mut size = Some(view[pos] as u64);
    let length = view[pos];
    pos += 1;
    if length & 0x80 != 0 {
        let count = (length & 0x7F) as usize;
        if count == 0 {
            if first & 0x20 == 0 {
                return problem(tag, pos - start, None);
            }
            size = None;
        } else if count > MAX_LENGTH_BYTES || pos + count > end {
            return problem(tag, pos - start, Some(0));
        } else {
            size = Some(view[pos..pos + count].iter().fold(0u64, |n, b| n << 8 | *b as u64));
            pos += count;
        }
    }
    let head = pos - start;
    Header { tag, head, size, marker: head == 2 && first == 0 && size == Some(0), problem: false }
}

/// Where the header says that the element ends, if it says so.
fn claimed_end(pos: usize, header: &Header) -> Option<u128> {
    if header.problem || header.marker {
        return None;
    }
    Some(pos as u128 + header.head as u128 + header.size? as u128)
}

/// Where a whole element sits in the input: `Extent` of the reference.
#[derive(Clone, Copy)]
struct Extent {
    end: usize,
    tag: u64,
    body: usize,
    stop: usize,
}

impl Extent {
    fn tag_class(&self) -> u64 {
        self.tag >> 1 & 3
    }

    fn constructed(&self) -> bool {
        self.tag & 1 != 0
    }

    fn number(&self) -> u64 {
        self.tag >> 3
    }

    fn string(&self) -> bool {
        STRING_TYPES.contains(&self.number())
    }
}

/// What is known about an offset, or a skip pointer of an offset.
#[derive(Clone, Copy, Default)]
struct Slot {
    kind: u8,
    height: u32,
    count: u32,
    distance: usize,
}

enum Pointer {
    Reached { target: usize, height: u32, count: u32 },
    Blocked(usize),
}

/// An element whose contents are being judged: the state of the generators `_contents` and
/// `_search` of the reference.
struct Judge {
    pos: usize,
    end: Option<usize>,
    here: usize,
    height: u32,
    count: u32,
    level: usize,
}

struct Extents<'a> {
    view: &'a [u8],
    budget: u32,
    size: usize,
    /// For each offset its entry, followed by its skip pointers by level.
    slots: BTreeMap<usize, Vec<Slot>>,
    floor: usize,
    top: usize,
}

fn bit_length(value: usize) -> usize {
    (usize::BITS - value.leading_zeros()) as usize
}

impl<'a> Extents<'a> {
    fn new(view: &'a [u8]) -> Extents<'a> {
        Extents { view, budget: MAX_NODES, size: view.len(), slots: BTreeMap::new(), floor: 0, top: bit_length(view.len()) }
    }

    /// The whole element at `pos`, or `None` when none starts there.
    fn whole(&mut self, pos: usize) -> Option<Extent> {
        if pos >= self.size {
            return None;
        }
        self.forget(pos);
        let entry = self.read(pos);
        (entry.kind == WHOLE).then(|| self.extent(pos, entry))
    }

    /// The first elements in the contents of a whole element, at most `most` of them.
    fn children(&mut self, extent: &Extent, most: usize) -> Vec<Extent> {
        let mut children = Vec::new();
        if !extent.constructed() {
            return children;
        }
        let mut pos = extent.body;
        while pos < extent.stop && children.len() < most {
            let entry = self.read(pos);
            if entry.kind != WHOLE {
                break;
            }
            let child = self.extent(pos, entry);
            pos = child.end;
            children.push(child);
        }
        children
    }

    fn extent(&self, pos: usize, entry: Slot) -> Extent {
        let end = pos + entry.distance;
        let header = header(self.view, pos, self.size);
        Extent { end, tag: header.tag, body: pos + header.head, stop: if header.size.is_some() { end } else { end - 2 } }
    }

    fn entry(&self, pos: usize) -> Slot {
        if pos >= self.size {
            return Slot { kind: BROKEN, ..Slot::default() };
        }
        self.slots.get(&pos).map(|slots| slots[0]).unwrap_or_default()
    }

    fn store(&mut self, pos: usize, entry: Slot) {
        self.floor = self.floor.min(pos >> BLOCK_BITS);
        self.slots.insert(pos, vec![entry]);
    }

    fn store_kind(&mut self, pos: usize, kind: u8) {
        self.store(pos, Slot { kind, ..Slot::default() });
    }

    fn store_whole(&mut self, pos: usize, end: usize, height: u32, count: u32) {
        if height as usize > MAX_DEPTH || count > self.budget {
            self.store_kind(pos, BROKEN);
        } else {
            self.store(pos, Slot { kind: WHOLE, height, count, distance: end - pos });
        }
    }

    fn pointer_slot(&self, pos: usize, level: usize) -> Slot {
        self.slots.get(&pos).and_then(|slots| slots.get(level).copied()).unwrap_or_default()
    }

    fn set_pointer_slot(&mut self, pos: usize, level: usize, slot: Slot) {
        let slots = self.slots.entry(pos).or_insert_with(|| vec![Slot::default()]);
        if slots.len() <= level {
            slots.resize(level + 1, Slot::default());
        }
        slots[level] = slot;
    }

    fn level(&self, pos: usize, entry: Slot) -> usize {
        if entry.kind != WHOLE {
            return self.top;
        }
        bit_length(pos ^ (pos + entry.distance)) - 1
    }

    /// Drops what is remembered about offsets well below `pos`.
    fn forget(&mut self, pos: usize) {
        let floor = pos >> BLOCK_BITS;
        if floor <= self.floor {
            return;
        }
        self.slots = self.slots.split_off(&(floor << BLOCK_BITS));
        self.floor = floor;
    }

    /// Judges the element at `pos` and every element that its judgement needs. Each element
    /// waits for the one it needs, which lies inside it; when more than `MAX_DEPTH` elements
    /// wait, the one that waits longest nests too deep to be whole.
    fn read(&mut self, pos: usize) -> Slot {
        let entry = self.entry(pos);
        if entry.kind != 0 {
            return entry;
        }
        let Some(judge) = self.judge(pos, &header(self.view, pos, self.size)) else { return self.entry(pos) };
        let mut waiting = vec![judge];
        while let Some(mut judge) = waiting.pop() {
            let Some(need) = self.advance(&mut judge) else { continue };
            waiting.push(judge);
            if waiting.len() > MAX_DEPTH {
                let bottom = waiting.remove(0);
                self.store_kind(bottom.pos, BROKEN);
            }
            waiting.push(need);
        }
        self.entry(pos)
    }

    /// Judges the element at `pos` from its header when the header decides; otherwise returns
    /// the judge of its contents, which decides it once it has run.
    fn judge(&mut self, pos: usize, header: &Header) -> Option<Judge> {
        let body = pos + header.head;
        let contents = |end: Option<usize>| Judge { pos, end, here: body, height: 0, count: 0, level: 0 };
        if header.problem {
            self.store_kind(pos, BROKEN);
        } else if header.marker {
            self.store_kind(pos, MARKER);
        } else if let Some(length) = header.size {
            let end = body as u128 + length as u128;
            if end > self.size as u128 {
                self.store_kind(pos, BROKEN);
            } else if header.tag & 1 != 0 {
                return Some(contents(Some(end as usize)));
            } else {
                self.store_whole(pos, end as usize, 0, 1);
            }
        } else {
            return Some(contents(None));
        }
        None
    }

    /// The entry of an element on a chain that is followed up to `limit`. The outer error is
    /// the judge of an element whose contents have to be judged first; the inner one is the
    /// end that the header of the element claims when that lies past the limit, in which case
    /// the element is not read.
    fn follow(&mut self, here: usize, limit: usize) -> std::result::Result<std::result::Result<Slot, u128>, Judge> {
        let entry = self.entry(here);
        if entry.kind != 0 {
            return Ok(Ok(entry));
        }
        let header = header(self.view, here, self.size);
        if let Some(claimed) = claimed_end(here, &header) {
            if claimed > limit as u128 {
                return Ok(Err(claimed));
            }
        }
        match self.judge(here, &header) {
            Some(judge) => Err(judge),
            None => Ok(Ok(self.entry(here))),
        }
    }

    /// Continues to judge the contents of an element: `_contents` and `_search` of the
    /// reference. Returns the judge of an element that has to be judged first; the search then
    /// continues where it was.
    fn advance(&mut self, judge: &mut Judge) -> Option<Judge> {
        let limit = judge.end.unwrap_or(self.size + 1);
        let cap = self.budget + 1;
        let mut stop = None;
        while judge.here < limit {
            let here = judge.here;
            let entry = match self.follow(here, limit) {
                Err(need) => return Some(need),
                Ok(Err(_)) => {
                    // an end past the limit is neither the end of the contents nor a marker
                    self.store_kind(judge.pos, BROKEN);
                    return None;
                }
                Ok(Ok(entry)) => entry,
            };
            if entry.kind != WHOLE || judge.count > self.budget {
                stop = Some(here);
                break;
            }
            let mut level = self.level(here, entry).min(judge.level + 1);
            let mut reached = None;
            while level > 0 {
                match self.pointer(here, entry, level, limit) {
                    Err(need) => return Some(need),
                    Ok(Pointer::Reached { target, height, count }) if target <= limit => {
                        reached = Some((target, height, count));
                        break;
                    }
                    Ok(_) => level -= 1,
                }
            }
            judge.level = level;
            let (target, height, count) = reached.unwrap_or((here + entry.distance, entry.height, entry.count));
            judge.height = judge.height.max(height);
            judge.count = cap.min(judge.count + count);
            judge.here = target;
        }
        let stop = stop.unwrap_or(judge.here);
        match judge.end {
            None if self.entry(stop).kind == MARKER => {
                self.store_whole(judge.pos, stop + 2, judge.height + 1, judge.count + 2)
            }
            Some(end) if stop == end => self.store_whole(judge.pos, end, judge.height + 1, judge.count + 1),
            _ => self.store_kind(judge.pos, BROKEN),
        }
        None
    }

    /// Finds the first element after the whole element at `pos` on its chain whose level is at
    /// least `level`: `_pointer` of the reference, see there. The error is the judge of an
    /// element that has to be judged first; the pointer is then looked for again.
    fn pointer(&mut self, pos: usize, entry: Slot, level: usize, limit: usize) -> std::result::Result<Pointer, Judge> {
        let slot = self.pointer_slot(pos, level);
        if slot.kind == REACHED {
            return Ok(Pointer::Reached { target: pos + slot.distance, height: slot.height, count: slot.count });
        }
        if slot.kind == BLOCKED && limit <= pos + slot.distance {
            return Ok(Pointer::Blocked(pos + slot.distance));
        }
        let mut height = entry.height;
        let mut count = entry.count;
        let following = pos + entry.distance;
        if following < limit {
            let known = self.entry(following);
            if known.kind != 0 && self.level(following, known) >= level {
                return Ok(Pointer::Reached { target: following, height, count });
            }
        }
        let mut here = following;
        if level > 1 {
            match self.pointer(pos, entry, level - 1, limit)? {
                Pointer::Blocked(frontier) => return Ok(self.block(pos, level, frontier)),
                Pointer::Reached { target, height: h, count: c } => {
                    here = target;
                    height = h;
                    count = c;
                }
            }
        }
        let cap = self.budget + 1;
        loop {
            if here >= limit {
                return Ok(self.block(pos, level, here));
            }
            let here_entry = match self.follow(here, limit)? {
                Ok(entry) => entry,
                Err(claimed) => {
                    let frontier = (claimed - 1).min(self.size as u128 + 1) as usize;
                    return Ok(self.block(pos, level, frontier));
                }
            };
            if self.level(here, here_entry) >= level {
                if here != following {
                    self.set_pointer_slot(pos, level, Slot { kind: REACHED, height, count, distance: here - pos });
                }
                return Ok(Pointer::Reached { target: here, height, count });
            }
            if level == 1 {
                height = height.max(here_entry.height);
                count = cap.min(count + here_entry.count);
                here += here_entry.distance;
                continue;
            }
            match self.pointer(here, here_entry, level - 1, limit)? {
                Pointer::Blocked(frontier) => return Ok(self.block(pos, level, frontier)),
                Pointer::Reached { target, height: h, count: c } => {
                    height = height.max(h);
                    count = cap.min(count + c);
                    here = target;
                }
            }
        }
    }

    fn block(&mut self, pos: usize, level: usize, frontier: usize) -> Pointer {
        let frontier = frontier.min(self.size + 1);
        self.set_pointer_slot(pos, level, Slot { kind: BLOCKED, height: 0, count: 0, distance: frontier - pos });
        Pointer::Blocked(frontier)
    }
}

/// Whether the element holds at least two elements below any wrappers that hold only one.
fn holds_several_elements(extents: &mut Extents, element: Extent) -> bool {
    let mut element = element;
    loop {
        if !element.constructed() || (element.tag_class() == 0 && element.string()) {
            return false;
        }
        let children = extents.children(&element, 2);
        if children.len() != 1 {
            return children.len() >= 2;
        }
        let child = children[0];
        if child.tag_class() == 0 && (!child.constructed() || child.string()) {
            return false;
        }
        element = child;
    }
}

/// Extracts anything from the input data that is a well-formed DER or BER sequence.
#[derive(Default)]
pub struct CarveDer;

impl Unit for CarveDer {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let data = &data.data;
        let mut extents = Extents::new(data);
        let mut cursor = 0;
        while let Some(pos) = data.get(cursor..).and_then(|rest| rest.iter().position(|b| *b == 0x30)).map(|p| p + cursor) {
            cursor = pos + 1;
            if data.get(pos + 1) == Some(&0) {
                continue;
            }
            let Some(element) = extents.whole(pos) else { continue };
            if !holds_several_elements(&mut extents, element) {
                continue;
            }
            cursor = element.end;
            out.emit_chunk(carved(&data[pos..cursor], pos, cursor));
        }
        Ok(())
    }
}
