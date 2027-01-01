//! What `pemeta` reads through LIEF's `ResourcesManager`: the version resource
//! (`ResourceVersion`, `ResourceStringFileInfo`, `ResourceStringTable`), the icons and the types
//! of the resource tree. A port of LIEF 0.17.6 (`src/PE/ResourcesManager.cpp`,
//! `src/PE/resources/ResourceVersion.cpp`, `ResourceStringFileInfo.cpp`,
//! `ResourceStringTable.cpp`) on top of the resource tree in `crate::executable::pe::resources`,
//! including the reading rules of LIEF's `BinaryStream`.

use crate::executable::pe::resources::{Node, NodeKind};

/// `ResourcesManager::TYPE` values that LIEF knows (`RESOURCE_TYPES`).
const RESOURCE_TYPES: [u32; 21] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 16, 17, 19, 20, 21, 22, 23, 24];

const TYPE_ICON: u32 = 3;
const TYPE_GROUP_ICON: u32 = 14;
const TYPE_VERSION: u32 = 16;

/// `ResourcesManager::get_node_type`: the first child of the root with the given id.
pub fn get_node_type(root: &Node, kind: u32) -> Option<&Node> {
    root.childs().iter().find(|node| node.id == kind)
}

/// `ResourcesManager::get_types`: the known types among the children of the root, in order.
pub fn get_types(root: &Node) -> Vec<u32> {
    root.childs().iter().filter(|node| RESOURCE_TYPES.contains(&node.id)).map(|node| node.id).collect()
}

/// `has_icons`.
pub fn has_icons(root: &Node) -> bool {
    get_node_type(root, TYPE_ICON).is_some() && get_node_type(root, TYPE_GROUP_ICON).is_some()
}

/// `has_version`.
pub fn has_version(root: &Node) -> bool {
    get_node_type(root, TYPE_VERSION).is_some()
}

/// The language and sub-language of the first icon in `ResourcesManager::icons`, `None` if
/// that list is empty.
pub fn first_icon_language(root: &Node) -> Option<(u32, u32)> {
    let root_icon = get_node_type(root, TYPE_ICON)?;
    let root_group = get_node_type(root, TYPE_GROUP_ICON)?;
    for level2 in root_group.childs() {
        for level3 in level2.childs() {
            let NodeKind::Data { content, .. } = &level3.kind else { continue };
            if content.is_empty() {
                continue;
            }
            if content.len() < 6 {
                continue;
            }
            let group_type = u16::from_le_bytes([content[2], content[3]]);
            let count = u16::from_le_bytes([content[4], content[5]]);
            if group_type != 1 {
                return None;
            }
            for i in 0..count as usize {
                let start = 6 + 14 * i;
                let Some(entry) = content.get(start..start + 14) else { break };
                let id = u16::from_le_bytes([entry[12], entry[13]]) as u32;
                let Some(icon) = root_icon.childs().iter().find(|node| node.id == id) else { continue };
                let Some(first) = icon.childs().first() else { continue };
                if first.is_directory() {
                    continue;
                }
                return Some((level3.id & 0x3FF, level3.id >> 10));
            }
        }
    }
    None
}

/// The code pages of all data nodes below the node, in tree order (`_code_pages`).
pub fn code_pages(node: &Node, out: &mut Vec<u32>) {
    match &node.kind {
        NodeKind::Data { code_page, .. } => out.push(*code_page),
        NodeKind::Directory { childs, .. } => {
            for child in childs {
                code_pages(child, out);
            }
        }
    }
}

/// `ResourceVersion::fixed_file_info_t`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FixedFileInfo {
    pub file_version_ms: u32,
    pub file_version_ls: u32,
    pub product_version_ms: u32,
    pub product_version_ls: u32,
    pub file_os: u32,
    pub file_type: u32,
    pub file_subtype: u32,
    pub file_date_ms: u32,
    pub file_date_ls: u32,
}

/// An entry of a string table: the key and the value as UTF-16 code units.
pub type StringEntry = (Vec<u16>, Vec<u16>);

/// `ResourceVersion`, as far as `pemeta` reads it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResourceVersion {
    pub file_info: FixedFileInfo,
    /// `string_file_info.children`: the entries of each string table; `None` without a
    /// `StringFileInfo`.
    pub string_file_info: Option<Vec<Vec<StringEntry>>>,
}

/// `ResourcesManager::version`: the version resources that LIEF parses successfully.
pub fn versions(root: &Node) -> Vec<ResourceVersion> {
    let mut result = Vec::new();
    let Some(node) = get_node_type(root, TYPE_VERSION) else { return result };
    for level1 in node.childs() {
        if !level1.is_directory() {
            continue;
        }
        for level3 in level1.childs() {
            let NodeKind::Data { content, .. } = &level3.kind else { continue };
            if content.is_empty() {
                continue;
            }
            if let Some(version) = parse_version(content) {
                result.push(version);
            }
        }
    }
    result
}

/// `LIEF::BinaryStream` on a span: reads with the bounds checks of LIEF; the position can move
/// past the end.
struct Stream<'a> {
    data: &'a [u8],
    pos: u64,
}

impl<'a> Stream<'a> {
    fn new(data: &'a [u8]) -> Self {
        Stream { data, pos: 0 }
    }

    fn size(&self) -> u64 {
        self.data.len() as u64
    }

    /// `operator bool`.
    fn ok(&self) -> bool {
        self.pos < self.size()
    }

    fn peek_u16_at(&self, offset: u64) -> Option<u16> {
        let end = offset.checked_add(2)?;
        if offset > self.size() || end > self.size() {
            return None;
        }
        let k = offset as usize;
        Some(u16::from_le_bytes([self.data[k], self.data[k + 1]]))
    }

    fn peek_u16(&self) -> Option<u16> {
        self.peek_u16_at(self.pos)
    }

    fn read_u16(&mut self) -> Option<u16> {
        let value = self.peek_u16()?;
        self.pos += 2;
        Some(value)
    }

    fn peek_u32(&self) -> Option<u32> {
        let end = self.pos.checked_add(4)?;
        if self.pos > self.size() || end > self.size() {
            return None;
        }
        let k = self.pos as usize;
        Some(u32::from_le_bytes([self.data[k], self.data[k + 1], self.data[k + 2], self.data[k + 3]]))
    }

    fn read_u32(&mut self) -> Option<u32> {
        let value = self.peek_u32()?;
        self.pos += 4;
        Some(value)
    }

    /// `peek_u16string`: nothing (with success) unless more than two bytes are left; otherwise
    /// the code units up to a zero, or up to the end of the data, whose last unit is dropped.
    /// An error when a unit runs over the end of an odd-sized tail.
    fn peek_u16string(&self) -> Option<Vec<u16>> {
        let size = self.size();
        if !(self.pos < size && self.pos + 2 < size) {
            return Some(Vec::new());
        }
        let mut units = Vec::new();
        let mut off = self.pos;
        loop {
            let c = self.peek_u16_at(off)?;
            off += 2;
            units.push(c);
            if c == 0 || off >= size {
                break;
            }
        }
        if let Some(last) = units.last_mut() {
            *last = 0;
        }
        let end = units.iter().position(|c| *c == 0).unwrap_or(units.len());
        units.truncate(end);
        Some(units)
    }

    fn read_u16string(&mut self) -> Option<Vec<u16>> {
        let units = self.peek_u16string()?;
        self.pos += (units.len() as u64 + 1) * 2;
        Some(units)
    }

    fn align4(&mut self) {
        let r = self.pos % 4;
        if r != 0 {
            self.pos += 4 - r;
        }
    }

    /// `read_data(container, size)`.
    fn read_data(&mut self, size: u64) -> Option<&'a [u8]> {
        if size == 0 {
            return Some(&[]);
        }
        let end = self.pos.checked_add(size)?;
        if self.pos > self.size() || end > self.size() {
            return None;
        }
        let slice = &self.data[self.pos as usize..end as usize];
        self.pos = end;
        Some(slice)
    }
}

/// `u16tou8`: drops every surrogate, also those of valid pairs, and converts the rest.
fn u16tou8(units: &[u16]) -> String {
    units.iter().filter(|c| !(0xD800..=0xDFFF).contains(*c)).filter_map(|c| char::from_u32(*c as u32)).collect()
}

/// The header of a block: `wLength`, `wValueLength`, `wType` and `szKey`, read without moving
/// the stream, as `is_string_file_info` and `is_var_file_info` do.
fn block_is(stream: &Stream, key: &str) -> bool {
    let mut probe = Stream { data: stream.data, pos: stream.pos };
    let _ = probe.read_u16();
    let _ = probe.read_u16();
    let kind = probe.read_u16().unwrap_or(0xFFFF);
    let name = probe.read_u16string().unwrap_or_default();
    if kind != 0 && kind != 1 {
        return false;
    }
    u16tou8(&name) == key
}

/// `ResourceVersion::parse`.
fn parse_version(content: &[u8]) -> Option<ResourceVersion> {
    let mut stream = Stream::new(content);
    let mut version = ResourceVersion::default();
    let _length = stream.read_u16()?;
    let value_length = stream.read_u16()?;
    let kind = stream.read_u16()?;
    if kind != 0 && kind != 1 {
        return None;
    }
    let key = stream.read_u16string()?;
    if u16tou8(&key) != "VS_VERSION_INFO" {
        return None;
    }
    stream.align4();
    if value_length > 0 {
        let value = stream.read_data(value_length as u64)?;
        if let Some(info) = parse_fixed_file_info(value) {
            version.file_info = info;
        }
    }
    stream.align4();
    parse_children(&mut version, &mut stream);
    Some(version)
}

fn parse_fixed_file_info(value: &[u8]) -> Option<FixedFileInfo> {
    let mut s = Stream::new(value);
    let mut words = [0u32; 13];
    for word in words.iter_mut() {
        *word = s.read_u32()?;
    }
    Some(FixedFileInfo {
        file_version_ms: words[2],
        file_version_ls: words[3],
        product_version_ms: words[4],
        product_version_ls: words[5],
        file_os: words[8],
        file_type: words[9],
        file_subtype: words[10],
        file_date_ms: words[11],
        file_date_ls: words[12],
    })
}

fn parse_children(version: &mut ResourceVersion, stream: &mut Stream) {
    stream.align4();
    for _ in 0..2 {
        let Some(length) = stream.peek_u16() else { return };
        let Some(payload) = stream.read_data(length as u64) else { return };
        let mut child = Stream::new(payload);
        parse_child(version, &mut child);
        stream.align4();
    }
}

fn parse_child(version: &mut ResourceVersion, stream: &mut Stream) {
    if block_is(stream, "VarFileInfo") {
        // `pemeta` does not read the VarFileInfo.
        return;
    }
    if block_is(stream, "StringFileInfo") {
        if let Some(info) = parse_string_file_info(stream) {
            version.string_file_info = Some(info);
        }
    }
}

/// `ResourceStringFileInfo::parse`.
fn parse_string_file_info(stream: &mut Stream) -> Option<Vec<Vec<StringEntry>>> {
    let _length = stream.read_u16()?;
    let _value_length = stream.read_u16()?;
    let kind = stream.read_u16()?;
    if kind != 0 && kind != 1 {
        return None;
    }
    let key = stream.read_u16string()?;
    if u16tou8(&key) != "StringFileInfo" {
        return None;
    }
    stream.align4();
    let mut children = Vec::new();
    while stream.ok() {
        match parse_string_table(stream) {
            Some(table) => children.push(table),
            None => break,
        }
    }
    Some(children)
}

/// `ResourceStringTable::parse`: the entries; the length of the table is ignored, so that the
/// strings of all following tables end up in the first.
fn parse_string_table(stream: &mut Stream) -> Option<Vec<StringEntry>> {
    let _length = stream.read_u16()?;
    let _value_length = stream.read_u16()?;
    let kind = stream.read_u16()?;
    if kind != 0 && kind != 1 {
        return None;
    }
    let _key = stream.read_u16string()?;
    let mut entries = Vec::new();
    while stream.ok() {
        stream.align4();
        match parse_string(stream) {
            Some(entry) => entries.push(entry),
            None => return Some(entries),
        }
    }
    Some(entries)
}

/// `parse_string` of `ResourceStringTable.cpp`.
fn parse_string(stream: &mut Stream) -> Option<StringEntry> {
    let length = stream.read_u16()?;
    if length == 0 {
        return None;
    }
    let end_offset = (stream.pos as u32).wrapping_sub(2).wrapping_add(length as u32) as u64;
    let _value_length = stream.read_u16()?;
    let kind = stream.read_u16()?;
    if kind != 0 && kind != 1 {
        return None;
    }
    let key = stream.read_u16string()?;
    if stream.pos >= end_offset {
        return Some((key, Vec::new()));
    }
    stream.align4();
    if stream.pos >= end_offset {
        return Some((key, Vec::new()));
    }
    let Some(value) = stream.read_u16string() else { return Some((key, Vec::new())) };
    stream.pos = end_offset;
    Some((key, value))
}
