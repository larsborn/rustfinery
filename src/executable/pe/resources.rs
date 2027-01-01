//! The resource tree of a PE file as LIEF parses it (`lief.PE.ResourceNode` and its subclasses).
//!
//! A port of `TreeParser` in LIEF 0.17.6 (`src/PE/ResourceNode.cpp`), including its quirks: the
//! entry after the current one is read before the current one is processed, so that the last
//! entry is lost when the entry array ends at the end of the file; offsets are 32-bit and wrap;
//! a visited set of data entry and directory offsets stops loops; a name longer than 100
//! characters is dropped.

/// A node of the resource tree: `lief.PE.ResourceDirectory` or `lief.PE.ResourceData`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Node {
    /// `node.id`: for a named node, the raw name field with the high bit set.
    pub id: u32,
    /// `node.name` as UTF-16 code units; empty if the node has no name or it was not readable.
    pub name: Vec<u16>,
    /// `node.depth`.
    pub depth: u32,
    pub kind: NodeKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeKind {
    /// `lief.PE.ResourceDirectory`.
    Directory {
        characteristics: u32,
        time_date_stamp: u32,
        major_version: u16,
        minor_version: u16,
        numberof_name_entries: u16,
        numberof_id_entries: u16,
        childs: Vec<Node>,
    },
    /// `lief.PE.ResourceData`.
    Data {
        /// `node.content`.
        content: Vec<u8>,
        /// `node.code_page`.
        code_page: u32,
        /// `node.reserved`.
        reserved: u32,
        /// `node.offset`: the file offset of the content.
        offset: u64,
    },
}

impl Default for NodeKind {
    fn default() -> Self {
        NodeKind::Directory {
            characteristics: 0,
            time_date_stamp: 0,
            major_version: 0,
            minor_version: 0,
            numberof_name_entries: 0,
            numberof_id_entries: 0,
            childs: Vec::new(),
        }
    }
}

impl Node {
    /// `node.has_name`.
    pub fn has_name(&self) -> bool {
        self.id & 0x8000_0000 != 0
    }

    /// `str(node.name)`: the name as LIEF converts it to UTF-8, dropping invalid code points.
    pub fn name_string(&self) -> String {
        // `u16tou8` drops every unit that is not a valid code point on its own, which includes
        // both halves of a surrogate pair.
        self.name.iter().filter_map(|u| char::from_u32(*u as u32)).collect::<String>()
    }

    pub fn childs(&self) -> &[Node] {
        match &self.kind {
            NodeKind::Directory { childs, .. } => childs,
            NodeKind::Data { .. } => &[],
        }
    }

    pub fn is_directory(&self) -> bool {
        matches!(self.kind, NodeKind::Directory { .. })
    }
}

struct TreeParser<'a, 'f> {
    data: &'a [u8],
    rva_to_offset: &'f dyn Fn(u64) -> Option<u64>,
    visited: std::collections::HashSet<u32>,
}

impl TreeParser<'_, '_> {
    fn bytes(&self, offset: u64, n: u64) -> Option<&[u8]> {
        let end = offset.checked_add(n)?;
        if offset > self.data.len() as u64 || end > self.data.len() as u64 {
            return None;
        }
        Some(&self.data[offset as usize..end as usize])
    }

    fn u16(&self, offset: u64) -> Option<u16> {
        self.bytes(offset, 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&self, offset: u64) -> Option<u32> {
        self.bytes(offset, 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn table(&self, offset: u64) -> Option<[u32; 4]> {
        let b = self.bytes(offset, 16)?;
        let u = |k: usize| u32::from_le_bytes([b[k], b[k + 1], b[k + 2], b[k + 3]]);
        Some([u(0), u(4), u(8), u(12)])
    }

    fn entry(&self, offset: u64) -> Option<(u32, u32)> {
        Some((self.u32(offset)?, self.u32(offset + 4)?))
    }

    fn node(&mut self, table: [u32; 4], base: u32, current: u32, depth: u32) -> Option<Node> {
        let characteristics = table[0];
        let time_date_stamp = table[1];
        let major_version = table[2] as u16;
        let minor_version = (table[2] >> 16) as u16;
        let numberof_name_entries = table[3] as u16;
        let numberof_id_entries = (table[3] >> 16) as u16;
        let mut array_offset = current as u64 + 16;
        let mut entry = self.entry(array_offset)?;
        let mut childs = Vec::new();
        let count = numberof_name_entries as usize + numberof_id_entries as usize;
        for _ in 0..count {
            let (id, data_rva) = entry;
            array_offset += 8;
            match self.entry(array_offset) {
                Some(next) => entry = next,
                None => break,
            }
            let mut name = Vec::new();
            if id & 0x8000_0000 != 0 {
                let string_offset = base.wrapping_add(id & 0x7FFF_FFFF);
                if let Some(length) = self.u16(string_offset as u64) {
                    if length <= 100 {
                        if let Some(raw) = self.bytes(string_offset as u64 + 2, length as u64 * 2) {
                            name = raw.chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                        }
                    }
                }
            }
            if data_rva & 0x8000_0000 == 0 {
                let offset = base.wrapping_add(data_rva);
                if !self.visited.insert(offset) {
                    break;
                }
                let Some(d) = self.table(offset as u64) else { break };
                let (rva, size, code_page, reserved) = (d[0], d[1], d[2], d[3]);
                let content_offset = (self.rva_to_offset)(rva as u64);
                let content = match content_offset {
                    None => None,
                    Some(_) if size == 0 => Some(Vec::new()),
                    Some(o) => self.bytes(o, size as u64).map(|b| b.to_vec()),
                };
                let Some(content) = content else { break };
                childs.push(Node {
                    id,
                    name,
                    depth: depth + 1,
                    kind: NodeKind::Data { content, code_page, reserved, offset: content_offset.unwrap_or(0) },
                });
            } else {
                let offset = base.wrapping_add(data_rva & 0x7FFF_FFFF);
                if !self.visited.insert(offset) {
                    break;
                }
                let Some(sub) = self.table(offset as u64) else { break };
                if let Some(mut node) = self.node(sub, base, offset, depth + 1) {
                    node.name = name;
                    node.id = id;
                    childs.push(node);
                }
            }
        }
        Some(Node {
            id: 0,
            name: Vec::new(),
            depth,
            kind: NodeKind::Directory {
                characteristics,
                time_date_stamp,
                major_version,
                minor_version,
                numberof_name_entries,
                numberof_id_entries,
                childs,
            },
        })
    }
}

/// Parses the resource tree whose root directory is at the given RVA, as LIEF does; `None` if
/// LIEF has no resource tree for the file.
pub fn parse(data: &[u8], rva_to_offset: &dyn Fn(u64) -> Option<u64>, rva: u64, _size: u64) -> Option<Node> {
    let base = rva_to_offset(rva)? as u32;
    let mut parser = TreeParser { data, rva_to_offset, visited: Default::default() };
    let table = parser.table(base as u64)?;
    parser.node(table, base, base, 0)
}
