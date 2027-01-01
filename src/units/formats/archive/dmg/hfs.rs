//! HFS+ volumes: a port of `refinery.lib.dmg.hfs`.
//!
//! The reference follows the chains of leaf nodes of its B-trees without remembering where it
//! has been, so a chain that loops makes it run forever; this port stops at a node that it has
//! seen (see bugs/archives2.md).

use std::collections::{HashMap, HashSet};

use crate::error::{Error, Result};
use crate::extract::date::DateTime;

use super::Be;

const MAC_EPOCH_OFFSET: i64 = 2082844800;
const ATTRIBUTES_FILE_ID: u32 = 8;
const FORK_DATA: u8 = 0x00;
const FORK_RSRC: u8 = 0xFF;
const RECORD_FOLDER: u16 = 1;
const RECORD_FILE: u16 = 2;
const NODE_LEAF: u8 = 0xFF;
const NODE_HEADER: u8 = 0x01;

#[derive(Clone, Debug)]
struct Fork {
    size: u64,
    extents: Vec<(u64, u64)>,
}

impl Fork {
    fn parse(r: &mut Be) -> Result<Fork> {
        let size = r.int(8)?;
        r.int(4)?;
        r.int(4)?;
        let mut extents = Vec::new();
        for _ in 0..8 {
            let start = r.int(4)?;
            let count = r.int(4)?;
            extents.push((start, count));
        }
        Ok(Fork { size, extents })
    }
}

#[derive(Clone, Debug)]
struct Item {
    record_type: u16,
    item_id: u32,
    parent_id: u32,
    name: String,
    modify_time: u32,
    data_fork: Option<Fork>,
    resource_fork: Option<Fork>,
}

/// The offset table of a B-tree node: `_iter_node_records`.
fn node_records(node: &[u8], count: usize, node_size: usize) -> Vec<&[u8]> {
    let mut records = Vec::new();
    let u16_at = |pos: usize| -> Option<usize> {
        node.get(pos..pos + 2).map(|b| u16::from_be_bytes([b[0], b[1]]) as usize)
    };
    for i in 0..count {
        let Some(offset_pos) = node_size.checked_sub(2 * (i + 1)) else { break };
        if offset_pos < 14 {
            break;
        }
        let Some(offset) = u16_at(offset_pos) else { break };
        if offset < 14 || offset >= node_size {
            continue;
        }
        let next = match node_size.checked_sub(2 * (i + 2)) {
            Some(pos) if pos >= 14 => u16_at(pos).unwrap_or(0),
            _ => node_size.saturating_sub(2 * (count + 1)),
        };
        let end = next.min(node.len());
        records.push(if offset < end { &node[offset..end] } else { &node[..0] });
    }
    records
}

fn utf16be(data: &[u8]) -> Option<String> {
    if data.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = data.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
    String::from_utf16(&units).ok()
}

/// An HFS+ volume.
pub struct Volume<'a> {
    raw: &'a [u8],
    block_size: u64,
    items: Vec<Item>,
    ids: HashMap<u32, usize>,
    overflow: HashMap<(u32, u8, u64), Vec<(u64, u64)>>,
    attributes: HashMap<(u32, String), Vec<u8>>,
}

/// The node header of a B-tree node: (flink, kind, num_records).
fn node_header(node: &[u8]) -> Result<(u64, u8, usize)> {
    let mut r = Be::new(node);
    let flink = r.int(4)?;
    r.int(4)?;
    let kind = r.int(1)? as u8;
    r.int(1)?;
    let count = r.int(2)? as usize;
    Ok((flink, kind, count))
}

/// The header node of a B-tree: (kind of node 0, first leaf, node size).
fn btree_header(tree: &[u8]) -> Result<(u8, u64, usize)> {
    let (_, kind, _) = node_header(tree)?;
    let mut r = Be::new(tree);
    r.seek(14);
    r.int(2)?;
    r.int(4)?;
    r.int(4)?;
    let first_leaf = r.int(4)?;
    r.int(4)?;
    let node_size = r.int(2)? as usize;
    r.skip(2);
    r.int(4)?;
    Ok((kind, first_leaf, node_size))
}

impl<'a> Volume<'a> {
    pub fn new(raw: &'a [u8]) -> Result<Volume<'a>> {
        if raw.len() < 0x400 + 0x200 {
            return Err(Error::Value("partition data too small for HFS+ volume header".into()));
        }
        let mut r = Be::new(&raw[0x400..]);
        let signature = r.take(2)?;
        if signature != b"H+" && signature != b"HX" {
            return Err(Error::Value("invalid HFS+ signature".into()));
        }
        let version = r.int(2)?;
        if version != 4 && version != 5 {
            return Err(Error::Value(format!("unsupported HFS+ version: {}", version)));
        }
        r.seek(0x20);
        r.int(4)?;
        r.int(4)?;
        let block_size = r.int(4)?;
        r.int(4)?;
        r.seek(0x70);
        let _allocation = Fork::parse(&mut r)?;
        let extents = Fork::parse(&mut r)?;
        let catalog = Fork::parse(&mut r)?;
        let attributes = Fork::parse(&mut r)?;
        let _startup = Fork::parse(&mut r)?;
        let mut volume = Volume {
            raw,
            block_size,
            items: Vec::new(),
            ids: HashMap::new(),
            overflow: HashMap::new(),
            attributes: HashMap::new(),
        };
        volume.parse_extents_overflow(&extents)?;
        volume.parse_catalog(&catalog)?;
        volume.parse_attributes(&attributes)?;
        Ok(volume)
    }

    fn extent(&self, out: &mut Vec<u8>, start: u64, count: u64, remaining: &mut i128) {
        let offset = start.saturating_mul(self.block_size);
        let length = (count as i128 * self.block_size as i128).min(*remaining);
        let length = length.max(0) as u64;
        let begin = usize::try_from(offset).unwrap_or(usize::MAX).min(self.raw.len());
        let end = usize::try_from(offset.saturating_add(length)).unwrap_or(usize::MAX).min(self.raw.len());
        if begin < end {
            out.extend_from_slice(&self.raw[begin..end]);
        }
        *remaining -= length as i128;
    }

    fn read_fork_inline(&self, fork: &Fork) -> Vec<u8> {
        let mut out = Vec::new();
        let mut remaining = fork.size as i128;
        for &(start, count) in &fork.extents {
            if count == 0 {
                break;
            }
            self.extent(&mut out, start, count, &mut remaining);
            if remaining <= 0 {
                break;
            }
        }
        out
    }

    fn read_fork(&self, fork: &Fork, file_id: u32, fork_type: u8) -> Vec<u8> {
        let mut out = Vec::new();
        let mut remaining = fork.size as i128;
        let mut cursor = 0u64;
        for &(start, count) in &fork.extents {
            if count == 0 {
                break;
            }
            self.extent(&mut out, start, count, &mut remaining);
            cursor += count;
            if remaining <= 0 {
                break;
            }
        }
        if remaining > 0 && file_id != 0 && !self.overflow.is_empty() {
            let mut seen = HashSet::new();
            while remaining > 0 {
                let key = (file_id, fork_type, cursor);
                let Some(extra) = self.overflow.get(&key).filter(|e| !e.is_empty()) else { break };
                // a record that adds no blocks would be read forever by the reference
                if !seen.insert(cursor) {
                    break;
                }
                for &(start, count) in extra {
                    if count == 0 {
                        break;
                    }
                    self.extent(&mut out, start, count, &mut remaining);
                    cursor += count;
                    if remaining <= 0 {
                        break;
                    }
                }
            }
        }
        out
    }

    /// Calls `visit` for the records of every leaf node in the chain from the first leaf.
    fn leaves(tree: &[u8], first: u64, node_size: usize, visit: &mut dyn FnMut(&[u8], usize, usize)) -> Result<()> {
        let mut current = first;
        let mut seen = HashSet::new();
        while current != 0 {
            if !seen.insert(current) {
                break;
            }
            let Some(offset) = (current as u128).checked_mul(node_size as u128) else { break };
            if offset + node_size as u128 > tree.len() as u128 {
                break;
            }
            let node = &tree[offset as usize..offset as usize + node_size];
            let (flink, kind, count) = node_header(node)?;
            if kind != NODE_LEAF {
                break;
            }
            visit(node, count, node_size);
            current = flink;
        }
        Ok(())
    }

    fn parse_extents_overflow(&mut self, fork: &Fork) -> Result<()> {
        if fork.size == 0 {
            return Ok(());
        }
        let tree = self.read_fork_inline(fork);
        if tree.is_empty() {
            return Ok(());
        }
        let Ok((kind, first, node_size)) = btree_header(&tree) else { return Ok(()) };
        if kind != NODE_HEADER || node_size == 0 {
            return Ok(());
        }
        let mut overflow = HashMap::new();
        Self::leaves(&tree, first, node_size, &mut |node, count, node_size| {
            for rec in node_records(node, count, node_size) {
                if rec.len() < 12 + 64 {
                    continue;
                }
                let mut r = Be::new(rec);
                let Ok(key_length) = r.int(2) else { continue };
                if key_length < 10 {
                    continue;
                }
                let fork_type = r.int(1).unwrap_or(0) as u8;
                r.skip(1);
                let (Ok(file_id), Ok(start)) = (r.int(4), r.int(4)) else { continue };
                r.seek(2 + key_length as usize);
                r.seek(r.pos + (r.pos & 1));
                let mut extents = Vec::new();
                for _ in 0..8 {
                    if r.pos + 8 > rec.len() {
                        break;
                    }
                    let start = r.int(4).unwrap();
                    let count = r.int(4).unwrap();
                    extents.push((start, count));
                }
                overflow.insert((file_id as u32, fork_type, start), extents);
            }
        })?;
        self.overflow = overflow;
        Ok(())
    }

    fn parse_attributes(&mut self, fork: &Fork) -> Result<()> {
        if fork.size == 0 {
            return Ok(());
        }
        let tree = self.read_fork(fork, ATTRIBUTES_FILE_ID, FORK_DATA);
        if tree.is_empty() {
            return Ok(());
        }
        let Ok((kind, first, node_size)) = btree_header(&tree) else { return Ok(()) };
        if kind != NODE_HEADER || node_size == 0 {
            return Ok(());
        }
        let mut attributes = HashMap::new();
        Self::leaves(&tree, first, node_size, &mut |node, count, node_size| {
            for rec in node_records(node, count, node_size) {
                if let Some((key, value)) = attribute_record(rec) {
                    attributes.insert(key, value);
                }
            }
        })?;
        self.attributes = attributes;
        Ok(())
    }

    fn parse_catalog(&mut self, fork: &Fork) -> Result<()> {
        let tree = self.read_fork(fork, 4, FORK_DATA);
        if tree.is_empty() {
            return Ok(());
        }
        let (kind, first, node_size) = btree_header(&tree)?;
        if kind != NODE_HEADER {
            return Err(Error::Value("catalog B-tree node 0 is not a header node".into()));
        }
        if node_size == 0 {
            return Ok(());
        }
        let mut items = Vec::new();
        Self::leaves(&tree, first, node_size, &mut |node, count, node_size| {
            for rec in node_records(node, count, node_size) {
                if rec.len() < 6 {
                    continue;
                }
                if let Some(item) = catalog_record(rec) {
                    items.push(item);
                }
            }
        })?;
        for (k, item) in items.iter().enumerate() {
            if item.record_type == RECORD_FOLDER || item.record_type == RECORD_FILE {
                self.ids.insert(item.item_id, k);
            }
        }
        self.items = items;
        Ok(())
    }

    fn build_path(&self, item: &Item) -> Option<String> {
        let mut parts = vec![item.name.clone()];
        let mut current = item.parent_id;
        let mut seen = HashSet::new();
        while current != 0 && current != 1 {
            if !seen.insert(current) {
                return None;
            }
            let parent = &self.items[*self.ids.get(&current)?];
            parts.push(parent.name.clone());
            current = parent.parent_id;
        }
        parts.reverse();
        Some(parts.join("/"))
    }

    fn decmpfs(&self, item: &Item) -> Result<Option<Vec<u8>>> {
        let Some(attr) = self.attributes.get(&(item.item_id, "com.apple.decmpfs".to_string())) else {
            return Ok(None);
        };
        if attr.len() < 16 || &attr[..4] != b"fpmc" {
            return Ok(None);
        }
        let method = u32::from_le_bytes(attr[4..8].try_into().unwrap());
        let size = u64::from_le_bytes(attr[8..16].try_into().unwrap());
        if matches!(method, 3 | 7 | 9) {
            let payload = &attr[16..];
            if payload.is_empty() {
                return Ok(Some(Vec::new()));
            }
            let cut = |data: &[u8]| data[..data.len().min(usize::try_from(size).unwrap_or(usize::MAX))].to_vec();
            return Ok(Some(match method {
                3 => {
                    if payload[0] & 0x0F == 0x0F {
                        cut(&payload[1..])
                    } else {
                        cut(&super::raw_inflate(payload)?)
                    }
                }
                7 => lzvn(payload, size)?,
                _ => cut(payload),
            }));
        }
        if matches!(method, 4 | 8 | 12) {
            let Some(fork) = item.resource_fork.as_ref().filter(|f| f.size != 0) else { return Ok(None) };
            let rsrc = self.read_fork(fork, item.item_id, FORK_RSRC);
            if rsrc.is_empty() {
                return Ok(None);
            }
            return Ok(Some(if method == 4 { resource_zlib(&rsrc, size) } else { resource_blocks(&rsrc, method, size)? }));
        }
        Ok(None)
    }

    /// `HFSVolume.files`: (path, data, modification time) of every file.
    pub fn files(&self) -> Vec<(String, Vec<u8>, Option<DateTime>)> {
        let mut result = Vec::new();
        for item in &self.items {
            if item.record_type != RECORD_FILE {
                continue;
            }
            let Some(path) = self.build_path(item) else { continue };
            let mut data = Vec::new();
            if let Some(fork) = item.data_fork.as_ref().filter(|f| f.size > 0) {
                data = self.read_fork(fork, item.item_id, FORK_DATA);
            }
            if data.is_empty() && !self.attributes.is_empty() {
                if let Ok(Some(decompressed)) = self.decmpfs(item) {
                    data = decompressed;
                }
            }
            // `datetime.fromtimestamp` fails for times before 1970 on Windows, where the
            // reference runs; the date is then `None`.
            let unix = item.modify_time as i64 - MAC_EPOCH_OFFSET;
            let mtime = if item.modify_time == 0 || unix < 0 { None } else { DateTime::from_timestamp_utc(unix) };
            result.push((path, data, mtime));
        }
        result
    }
}

fn attribute_record(rec: &[u8]) -> Option<((u32, String), Vec<u8>)> {
    if rec.len() < 12 {
        return None;
    }
    let mut r = Be::new(rec);
    let key_length = r.int(2).ok()? as usize;
    if key_length < 10 || 2 + key_length > rec.len() {
        return None;
    }
    r.skip(2);
    let file_id = r.int(4).ok()? as u32;
    r.skip(4);
    let name_length = r.int(2).ok()? as usize;
    let bytes = name_length * 2;
    if 14 + bytes > 2 + key_length {
        return None;
    }
    let name = utf16be(r.read(bytes))?;
    r.seek(2 + key_length);
    r.seek(r.pos + (r.pos & 1));
    if r.pos + 16 > rec.len() {
        return None;
    }
    let record_type = r.int(4).ok()?;
    if record_type != 0x10 {
        return None;
    }
    r.skip(8);
    let size = r.int(4).ok()? as usize;
    let data = r.read(size).to_vec();
    Some(((file_id, name), data))
}

fn catalog_record(rec: &[u8]) -> Option<Item> {
    let mut r = Be::new(rec);
    let key_length = r.int(2).ok()? as usize;
    if key_length < 6 || 2 + key_length > rec.len() {
        return None;
    }
    let parent_id = r.int(4).ok()? as u32;
    let name_length = r.int(2).ok()? as usize;
    let bytes = name_length * 2;
    if 8 + bytes > 2 + key_length {
        return None;
    }
    let name = utf16be(r.read(bytes)).unwrap_or_default();
    r.seek(2 + key_length);
    r.seek(r.pos + (r.pos & 1));
    if r.pos + 2 > rec.len() {
        return None;
    }
    let start = r.pos;
    let length = rec.len() - start;
    let record_type = u16::from_be_bytes([rec[start], rec[start + 1]]);
    let mut item = Item {
        record_type,
        item_id: 0,
        parent_id,
        name,
        modify_time: 0,
        data_fork: None,
        resource_fork: None,
    };
    if record_type == RECORD_FOLDER || record_type == RECORD_FILE {
        if length < if record_type == RECORD_FOLDER { 12 } else { 14 } {
            return None;
        }
        r.seek(start + 8);
        item.item_id = r.int(4).ok()? as u32;
        if length >= 18 {
            r.int(4).ok()?;
            item.modify_time = r.int(4).ok()? as u32;
        }
        if record_type == RECORD_FILE {
            if length >= 0xA8 {
                r.seek(start + 0x58);
                item.data_fork = Some(Fork::parse(&mut r).ok()?);
            }
            if length >= 0xF8 {
                r.seek(start + 0xA8);
                item.resource_fork = Some(Fork::parse(&mut r).ok()?);
            }
        }
        return Some(item);
    }
    None
}

/// Method 4: a resource fork with a table of zlib blocks.
fn resource_zlib(rsrc: &[u8], size: u64) -> Vec<u8> {
    let mut out = Vec::new();
    if rsrc.len() < 260 {
        return out;
    }
    let data_offset = u32::from_be_bytes(rsrc[..4].try_into().unwrap()) as usize;
    if data_offset + 4 > rsrc.len() {
        return out;
    }
    let start = data_offset + 4;
    if start + 8 > rsrc.len() {
        return out;
    }
    let table = &rsrc[start..];
    let count = u32::from_le_bytes(table[4..8].try_into().unwrap());
    let mut pos = 8;
    for _ in 0..count {
        if pos + 8 > table.len() {
            break;
        }
        let offset = u32::from_le_bytes(table[pos..pos + 4].try_into().unwrap()) as usize;
        let length = u32::from_le_bytes(table[pos + 4..pos + 8].try_into().unwrap()) as usize;
        pos += 8;
        let abs = start + offset;
        if abs + length > rsrc.len() {
            break;
        }
        let chunk = &rsrc[abs..abs + length];
        if chunk.is_empty() {
            continue;
        }
        match super::raw_inflate(chunk) {
            Ok(data) => out.extend_from_slice(&data),
            Err(_) => out.extend_from_slice(chunk),
        }
    }
    out.truncate(usize::try_from(size).unwrap_or(usize::MAX));
    out
}

/// Methods 8 and 12: a table of block offsets, LZVN or LZFSE blocks.
fn resource_blocks(rsrc: &[u8], method: u32, size: u64) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let total = rsrc.len();
    if total < 8 {
        return Ok(out);
    }
    let table_size = u32::from_le_bytes(rsrc[..4].try_into().unwrap()) as usize;
    if table_size < 8 || table_size % 4 != 0 || table_size > total {
        return Ok(out);
    }
    let count = table_size / 4 - 1;
    let offsets: Vec<usize> =
        (0..=count).map(|i| u32::from_le_bytes(rsrc[4 * i..4 * i + 4].try_into().unwrap()) as usize).collect();
    for i in 0..count {
        let (start, stop) = (offsets[i], offsets[i + 1]);
        if !(0 < start && start <= stop && stop <= total) {
            break;
        }
        let remaining = size as i128 - out.len() as i128;
        if remaining <= 0 {
            break;
        }
        let block_size = remaining.min(0x10000) as u64;
        let chunk = &rsrc[start..stop];
        let block = if method == 8 { lzvn(chunk, block_size)? } else { super::lzfse::lzfse_decompress(chunk)? };
        out.extend_from_slice(&block[..block.len().min(block_size as usize)]);
    }
    out.truncate(usize::try_from(size).unwrap_or(usize::MAX));
    Ok(out)
}

/// `_lzvn_decompress_attr`.
fn lzvn(payload: &[u8], expected: u64) -> Result<Vec<u8>> {
    let n = expected.min(0xFFFFFFFF);
    if n == 0 {
        return Ok(Vec::new());
    }
    if payload.first() == Some(&0x06) {
        let rest = &payload[1..];
        return Ok(rest[..rest.len().min(n as usize)].to_vec());
    }
    let mut block = b"bvxn".to_vec();
    block.extend_from_slice(&(n as u32).to_le_bytes());
    block.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    block.extend_from_slice(payload);
    block.extend_from_slice(b"bvx$");
    super::lzfse::lzfse_decompress(&block)
}
