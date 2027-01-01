//! Apple disk images: a port of `refinery.lib.dmg.arc` (the UDIF container with its koly
//! header, block tables and chunk compression, Apple partition maps and bare HFS+ volumes) with
//! the HFS+ reader of `refinery.lib.dmg.hfs` in [`hfs`].

pub mod hfs;
pub mod lzfse;
pub mod plist;

use crate::error::{Error, Result};

use plist::Object;

const KOLY_SIZE: usize = 512;
const SECTOR: u64 = 512;
const APM_ENTRY_SIZE: usize = 512;

const BLK_ZERO: u32 = 0x00000000;
const BLK_RAW: u32 = 0x00000001;
const BLK_IGNORE: u32 = 0x00000002;
const BLK_ADC: u32 = 0x80000004;
const BLK_ZLIB: u32 = 0x80000005;
const BLK_BZ2: u32 = 0x80000006;
const BLK_LZFSE: u32 = 0x80000007;
const BLK_XZ: u32 = 0x80000008;
const BLK_COMMENT: u32 = 0x7FFFFFFE;
const BLK_END: u32 = 0xFFFFFFFF;

/// A reader of big endian integers that fails like `StructReader` at the end of the data.
pub struct Be<'a> {
    pub data: &'a [u8],
    pub pos: usize,
}

impl<'a> Be<'a> {
    pub fn new(data: &'a [u8]) -> Be<'a> {
        Be { data, pos: 0 }
    }

    pub fn int(&mut self, size: usize) -> Result<u64> {
        let bytes = self.take(size)?;
        Ok(bytes.iter().fold(0u64, |acc, b| (acc << 8) | *b as u64))
    }

    pub fn take(&mut self, size: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(size).filter(|e| *e <= self.data.len());
        let Some(end) = end else {
            self.pos = self.data.len();
            return Err(Error::Value("EOF: unexpected end of data".into()));
        };
        let bytes = &self.data[self.pos..end];
        self.pos = end;
        Ok(bytes)
    }

    /// `reader.read(n)`, which returns fewer bytes at the end.
    pub fn read(&mut self, size: usize) -> &'a [u8] {
        let end = self.pos.saturating_add(size).min(self.data.len());
        let bytes = &self.data[self.pos..end];
        self.pos = end;
        bytes
    }

    pub fn seek(&mut self, pos: usize) {
        self.pos = pos.min(self.data.len());
    }

    pub fn skip(&mut self, size: usize) {
        self.seek(self.pos.saturating_add(size));
    }
}

fn slice(data: &[u8], start: u64, length: u64) -> &[u8] {
    let start = usize::try_from(start).unwrap_or(usize::MAX).min(data.len());
    let end = usize::try_from(start as u64 + length.min(u64::MAX - start as u64)).unwrap_or(usize::MAX).min(data.len());
    &data[start..end.max(start)]
}

/// `KolyHeader`: the fields that are used.
struct Koly {
    version: u64,
    header_size: u64,
    data_fork_offset: u64,
    rsrc_fork_offset: u64,
    rsrc_fork_length: u64,
    xml_offset: u64,
    xml_length: u64,
}

impl Koly {
    fn parse(data: &[u8]) -> Result<Koly> {
        let mut r = Be::new(data);
        if r.take(4)? != b"koly" {
            return Err(Error::Value("not a valid DMG koly header".into()));
        }
        let version = r.int(4)?;
        let header_size = r.int(4)?;
        let _flags = r.int(4)?;
        let _running = r.int(8)?;
        let data_fork_offset = r.int(8)?;
        let _data_fork_length = r.int(8)?;
        let rsrc_fork_offset = r.int(8)?;
        let rsrc_fork_length = r.int(8)?;
        r.int(4)?;
        r.int(4)?;
        r.read(16);
        r.int(4)?;
        r.int(4)?;
        r.read(128);
        let xml_offset = r.int(8)?;
        let xml_length = r.int(8)?;
        r.skip(120);
        r.int(4)?;
        r.int(4)?;
        r.read(128);
        r.int(4)?;
        r.int(8)?;
        Ok(Koly { version, header_size, data_fork_offset, rsrc_fork_offset, rsrc_fork_length, xml_offset, xml_length })
    }
}

struct Chunk {
    kind: u32,
    sector_count: u64,
    compressed_offset: u64,
    compressed_length: u64,
}

/// `BlkxTable`.
struct BlkxTable {
    sector_count: u64,
    data_offset: u64,
    chunks: Vec<Chunk>,
}

impl BlkxTable {
    fn parse(data: &[u8]) -> Result<BlkxTable> {
        let mut r = Be::new(data);
        if r.take(4)? != b"mish" {
            return Err(Error::Value("not a valid mish block table".into()));
        }
        r.int(4)?;
        let _first = r.int(8)?;
        let sector_count = r.int(8)?;
        let data_offset = r.int(8)?;
        r.int(4)?;
        r.int(4)?;
        r.skip(24);
        r.int(4)?;
        r.int(4)?;
        r.read(128);
        let count = r.int(4)?;
        let mut chunks = Vec::new();
        for _ in 0..count {
            let kind = r.int(4)? as u32;
            let _comment = r.int(4)?;
            let _sector_number = r.int(8)?;
            let sector_count = r.int(8)?;
            let compressed_offset = r.int(8)?;
            let compressed_length = r.int(8)?;
            chunks.push(Chunk { kind, sector_count, compressed_offset, compressed_length });
        }
        Ok(BlkxTable { sector_count, data_offset, chunks })
    }
}

/// `_adc_decompress`.
fn adc_decompress(src: &[u8]) -> Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    let back = |out: &mut Vec<u8>, offset: usize, count: usize| -> Result<()> {
        for _ in 0..count {
            // `out[-offset]` with an offset of zero reads the first byte
            let index = if offset == 0 {
                0
            } else {
                out.len().checked_sub(offset).ok_or_else(|| Error::Index("bytearray index out of range".into()))?
            };
            let b = *out.get(index).ok_or_else(|| Error::Index("bytearray index out of range".into()))?;
            out.push(b);
        }
        Ok(())
    };
    while i < src.len() {
        let b = src[i];
        i += 1;
        if b & 0x80 != 0 {
            let count = (b & 0x7F) as usize + 1;
            out.extend_from_slice(&src[i.min(src.len())..(i + count).min(src.len())]);
            i += count;
        } else if b & 0x40 != 0 {
            let count = (b & 0x3F) as usize + 4;
            if i + 1 >= src.len() {
                break;
            }
            let offset = u16::from_be_bytes([src[i], src[i + 1]]) as usize;
            i += 2;
            back(&mut out, offset, count)?;
        } else {
            let count = (b >> 2) as usize + 3;
            let low = *src.get(i).ok_or_else(|| Error::Index("index out of range".into()))?;
            let offset = (((b & 0x03) as usize) << 8) + low as usize;
            i += 1;
            back(&mut out, offset, count)?;
        }
    }
    Ok(out)
}

/// `zlib.decompress(data, wbits)`: data after the end of the stream is ignored.
fn inflate(data: &[u8], wbits: i32) -> Result<Vec<u8>> {
    #[cfg(feature = "compression")]
    {
        use crate::units::compression::zl::{Inflater, Outcome};
        let mut inflater = Inflater::new(data, wbits);
        match inflater.feed(data.len()) {
            Ok(Outcome::Eof) => Ok(inflater.out),
            Ok(Outcome::More) => {
                Err(Error::Value("Error -5 while decompressing data: incomplete or truncated stream".into()))
            }
            Err(message) => Err(Error::Value(format!("Error -3 while decompressing data: {}", message))),
        }
    }
    #[cfg(not(feature = "compression"))]
    {
        let _ = (data, wbits);
        Err(Error::NotImplemented("zlib (the feature `compression` is not enabled)".into()))
    }
}

pub(crate) fn raw_inflate(data: &[u8]) -> Result<Vec<u8>> {
    inflate(data, -15)
}

/// A partition: its name, the identifier of its entry, its data and warnings.
pub struct PartitionInfo {
    pub name: String,
    pub entry_id: Option<Object>,
    pub id_truthy: bool,
    pub data: Vec<u8>,
    pub warnings: Vec<String>,
}

#[derive(PartialEq, Eq)]
enum ImageType {
    Udif,
    UdifFront,
    Apm,
    Hfs,
}

fn detect(data: &[u8]) -> Option<ImageType> {
    if data.len() >= KOLY_SIZE && &data[data.len() - KOLY_SIZE..data.len() - KOLY_SIZE + 4] == b"koly" {
        return Some(ImageType::Udif);
    }
    if data.len() >= KOLY_SIZE && &data[..4] == b"koly" {
        if let Ok(koly) = Koly::parse(&data[..KOLY_SIZE]) {
            if koly.version == 4 && koly.header_size == KOLY_SIZE as u64 {
                return Some(ImageType::UdifFront);
            }
        }
    }
    if data.len() >= 1024 && &data[512..514] == b"PM" {
        return Some(ImageType::Apm);
    }
    if data.len() >= 0x402 && matches!(&data[0x400..0x402], b"H+" | b"HX") {
        return Some(ImageType::Hfs);
    }
    None
}

/// `is_dmg`: `Some(true)` for UDIF and APM images, `None` for a bare HFS+ volume.
pub fn is_dmg(data: &[u8]) -> Option<bool> {
    match detect(data) {
        Some(ImageType::Udif | ImageType::UdifFront | ImageType::Apm) => Some(true),
        Some(ImageType::Hfs) => None,
        None => Some(false),
    }
}

/// An entry of the block tables.
struct BlkxEntry {
    name: Result<String>,
    entry_id: Option<Object>,
    id_truthy: bool,
    data: Option<Vec<u8>>,
    /// Data of another type than bytes: `BlkxTable.Parse` fails on it.
    other: bool,
    empty: bool,
}

/// Python's truth value of a property list object.
fn truthy(plist: &plist::Plist, index: usize) -> bool {
    match plist.get(index) {
        Object::None => false,
        Object::Bool(b) => *b,
        Object::Int(i) => i != &num_bigint::BigInt::from(0),
        Object::Real(f) => *f != 0.0,
        Object::Date(_) => true,
        Object::Data(d) => !d.is_empty(),
        Object::Str(s) => !s.is_empty(),
        Object::Uid(_) => true,
        Object::Array(a) => !a.is_empty(),
        Object::Dict(d) => !d.is_empty(),
    }
}

fn blkx_from_plist(xml: &[u8]) -> Result<Vec<BlkxEntry>> {
    let plist = plist::loads(xml).map_err(|e| Error::Value(format!("failed to parse DMG XML plist: {}", e)))?;
    let root = plist.root.ok_or_else(|| Error::Value("'NoneType' object has no attribute 'get'".into()))?;
    if !matches!(plist.get(root), Object::Dict(_)) {
        return Err(Error::Value("the property list is not a dictionary".into()));
    }
    let fork = plist.lookup(root, "resource-fork").unwrap_or(root);
    if !matches!(plist.get(fork), Object::Dict(_)) {
        return Err(Error::Value("the resource fork is not a dictionary".into()));
    }
    let Some(blkx) = plist.lookup(fork, "blkx") else { return Ok(Vec::new()) };
    let items: Vec<usize> = match plist.get(blkx) {
        Object::Array(items) => items.clone(),
        Object::Dict(items) => items.iter().map(|(k, _)| *k).collect(),
        Object::Str(s) => {
            // iterating over a string gives its characters, which are no dictionaries
            return Ok(s
                .chars()
                .enumerate()
                .map(|(k, _)| BlkxEntry {
                    name: Ok(format!("partition_{}", k)),
                    entry_id: None,
                    id_truthy: false,
                    data: None,
                    other: true,
                    empty: false,
                })
                .collect());
        }
        Object::Data(d) => {
            return Ok(d
                .iter()
                .enumerate()
                .map(|(k, b)| BlkxEntry {
                    name: Ok(format!("partition_{}", k)),
                    entry_id: None,
                    id_truthy: false,
                    data: None,
                    other: true,
                    empty: *b == 0,
                })
                .collect());
        }
        _ => return Err(Error::Value("the block tables cannot be iterated".into())),
    };
    let mut entries = Vec::new();
    for (index, item) in items.into_iter().enumerate() {
        if !matches!(plist.get(item), Object::Dict(_)) {
            entries.push(BlkxEntry {
                name: Ok(format!("partition_{}", index)),
                entry_id: None,
                id_truthy: false,
                data: match plist.get(item) {
                    Object::Data(d) => Some(d.clone()),
                    _ => None,
                },
                other: !matches!(plist.get(item), Object::Data(_)),
                empty: !truthy(&plist, item),
            });
            continue;
        }
        let pick = |key: &str| plist.lookup(item, key).filter(|v| truthy(&plist, *v));
        let name = match pick("CFName").or_else(|| pick("Name")) {
            Some(v) => match plist.get(v) {
                // the path of an item is converted with `str`
                Object::Str(s) => Ok(s.clone()),
                Object::Int(i) => Ok(i.to_string()),
                Object::Bool(b) => Ok(if *b { "True" } else { "False" }.to_string()),
                Object::Real(f) => Ok(crate::value::float_repr(*f)),
                _ => Err(Error::NotImplemented("xtdmg: a partition name that is a container, data or a date".into())),
            },
            None => Ok(format!("partition_{}", index)),
        };
        let id = plist.lookup(item, "ID");
        let (data, other, empty) = match plist.lookup(item, "Data") {
            None => (None, false, true),
            Some(v) => match plist.get(v) {
                Object::Data(d) => (Some(d.clone()), false, d.is_empty()),
                _ => (None, true, !truthy(&plist, v)),
            },
        };
        entries.push(BlkxEntry {
            name,
            entry_id: id.map(|i| plist.get(i).clone()),
            id_truthy: id.is_some_and(|i| truthy(&plist, i)),
            data,
            other,
            empty,
        });
    }
    Ok(entries)
}

/// `_parse_rsrc_fork_blkx`.
fn blkx_from_rsrc(view: &[u8], offset: u64, length: u64) -> Result<Vec<BlkxEntry>> {
    if length < 16 {
        return Err(Error::Value("resource fork too small".into()));
    }
    let fork = slice(view, offset, length);
    let mut r = Be::new(fork);
    let data_section = r.int(4)?;
    let map_section = r.int(4)?;
    if map_section + 30 > length {
        return Err(Error::Value("resource fork map section out of bounds".into()));
    }
    let map = slice(fork, map_section, u64::MAX);
    let mut m = Be::new(map);
    m.seek(24);
    let type_list_offset = m.int(2)?;
    let name_list_offset = m.int(2)?;
    let type_list = slice(map, type_list_offset, u64::MAX);
    let mut t = Be::new(type_list);
    let type_count = t.int(2)? + 1;
    let mut entries = Vec::new();
    for k in 0..type_count as usize {
        let entry_offset = 2 + k * 8;
        if entry_offset + 8 > type_list.len() {
            break;
        }
        t.seek(entry_offset);
        let rtype = t.read(4);
        let res_count = t.int(2)? + 1;
        let ref_list_offset = t.int(2)?;
        if rtype != b"blkx" {
            continue;
        }
        let ref_list = slice(type_list, ref_list_offset, u64::MAX);
        for r in 0..res_count as usize {
            let at = r * 12;
            if at + 12 > ref_list.len() {
                break;
            }
            let entry = &ref_list[at..at + 12];
            let res_id = u16::from_be_bytes([entry[0], entry[1]]);
            let name_offset = i16::from_be_bytes([entry[2], entry[3]]);
            let rel = ((entry[5] as u64) << 16) | ((entry[6] as u64) << 8) | entry[7] as u64;
            let abs = data_section + rel;
            if abs + 4 > length {
                continue;
            }
            let mut f = Be::new(slice(fork, abs, u64::MAX));
            let size = f.int(4)?;
            let data = f.read(size as usize).to_vec();
            let mut name = format!("partition_{}", r);
            if name_offset >= 0 {
                let names = slice(map, name_list_offset, u64::MAX);
                let no = name_offset as usize;
                if no < names.len() {
                    let len = names[no] as usize;
                    let bytes = &names[(no + 1).min(names.len())..(no + 1 + len).min(names.len())];
                    name = bytes.iter().map(|b| if *b < 128 { *b as char } else { '\u{FFFD}' }).collect();
                }
            }
            entries.push(BlkxEntry {
                name: Ok(name),
                id_truthy: true,
                entry_id: Some(Object::Int(res_id.into())),
                empty: data.is_empty(),
                data: Some(data),
                other: false,
            });
        }
    }
    Ok(entries)
}

/// `DiskImage`.
pub struct DiskImage<'a> {
    data: &'a [u8],
}

impl<'a> DiskImage<'a> {
    pub fn new(data: &'a [u8]) -> DiskImage<'a> {
        DiskImage { data }
    }

    fn decompress_chunk(&self, chunk: &Chunk, data_offset: u64) -> Result<Vec<u8>> {
        let kind = chunk.kind;
        if kind == BLK_ZERO || kind == BLK_IGNORE {
            let size = chunk.sector_count.checked_mul(SECTOR).ok_or_else(|| Error::Value("MemoryError".into()))?;
            let size = usize::try_from(size).map_err(|_| Error::Value("MemoryError".into()))?;
            let mut out = Vec::new();
            out.try_reserve_exact(size).map_err(|_| Error::Value("MemoryError".into()))?;
            out.resize(size, 0);
            return Ok(out);
        }
        let offset = data_offset.saturating_add(chunk.compressed_offset);
        let src = slice(self.data, offset, chunk.compressed_length);
        match kind {
            BLK_RAW => Ok(src.to_vec()),
            BLK_ZLIB => inflate(src, 15),
            BLK_BZ2 => super::codecs::bzip2(src),
            BLK_XZ => super::codecs::xz(src),
            BLK_LZFSE => lzfse::lzfse_decompress(src),
            BLK_ADC => adc_decompress(src),
            _ => Err(Error::Value(format!("unknown block type 0x{:08X}", kind))),
        }
    }

    fn read_partition(&self, table: &BlkxTable, name: &str, data_offset: u64) -> Result<(Vec<u8>, Vec<String>)> {
        let mut warnings = Vec::new();
        let mut output: Vec<u8> = Vec::new();
        for chunk in &table.chunks {
            if chunk.kind == BLK_COMMENT || chunk.kind == BLK_END {
                continue;
            }
            let size = chunk.sector_count.saturating_mul(SECTOR);
            let block = match self.decompress_chunk(chunk, data_offset) {
                Err(error @ Error::NotImplemented(_)) => return Err(error),
                Err(Error::Partial { message, partial }) => {
                    warnings.push(format!("decompression error in {}: {}", name, message));
                    partial
                }
                Err(error) => {
                    warnings.push(format!("decompression error in {}: {}", name, error));
                    Vec::new()
                }
                Ok(block) => {
                    if block.len() as u64 != size {
                        warnings.push(format!(
                            "a chunk in {} decompressed to {} bytes instead of {}",
                            name,
                            block.len(),
                            size
                        ));
                    }
                    block
                }
            };
            let keep = block.len().min(usize::try_from(size).unwrap_or(usize::MAX));
            let pad = usize::try_from(size.saturating_sub(block.len() as u64)).map_err(|_| Error::Value("MemoryError".into()))?;
            output.try_reserve(keep + pad).map_err(|_| Error::Value("MemoryError".into()))?;
            output.extend_from_slice(&block[..keep]);
            output.resize(output.len() + pad, 0);
        }
        Ok((output, warnings))
    }

    /// `DiskImage.partitions`.
    pub fn partitions(&self) -> Result<Vec<PartitionInfo>> {
        match detect(self.data) {
            Some(ImageType::Udif) => self.partitions_udif(false),
            Some(ImageType::UdifFront) => self.partitions_udif(true),
            Some(ImageType::Apm) => self.partitions_apm(),
            Some(ImageType::Hfs) => Ok(vec![PartitionInfo {
                name: "HFS+".into(),
                entry_id: None,
                id_truthy: false,
                data: self.data.to_vec(),
                warnings: Vec::new(),
            }]),
            None => Err(Error::Value("not a recognized DMG or disk image format".into())),
        }
    }

    fn apm_entry(&self, offset: usize) -> Result<(u64, u64, u64, String)> {
        let entry = slice(self.data, offset as u64, APM_ENTRY_SIZE as u64);
        let mut r = Be::new(entry);
        if r.read(2) != b"PM" {
            return Err(Error::Value(format!("invalid APM entry signature at offset {}", offset)));
        }
        r.skip(2);
        let map_entries = r.int(4)?;
        let start = r.int(4)?;
        let count = r.int(4)?;
        r.seek(48);
        let kind = r.take(32)?;
        let kind = kind.split(|b| *b == 0).next().unwrap_or(&[]);
        let kind: String = kind.iter().map(|b| if *b < 128 { *b as char } else { '\u{FFFD}' }).collect();
        Ok((map_entries, start, count, kind))
    }

    fn partitions_apm(&self) -> Result<Vec<PartitionInfo>> {
        let (count, ..) = self.apm_entry(APM_ENTRY_SIZE)?;
        let mut result = Vec::new();
        for i in 0..count {
            let offset = APM_ENTRY_SIZE as u64 * (i + 1);
            if offset + APM_ENTRY_SIZE as u64 > self.data.len() as u64 {
                break;
            }
            let (_, start, size, name) = self.apm_entry(offset as usize)?;
            result.push(PartitionInfo {
                name,
                entry_id: Some(Object::Int((i + 1).into())),
                id_truthy: true,
                data: slice(self.data, start * SECTOR, size * SECTOR).to_vec(),
                warnings: Vec::new(),
            });
        }
        Ok(result)
    }

    fn partitions_udif(&self, front: bool) -> Result<Vec<PartitionInfo>> {
        let data = self.data;
        let koly_offset = if front { 0 } else { data.len() - KOLY_SIZE };
        let koly = Koly::parse(&data[koly_offset..koly_offset + KOLY_SIZE])?;
        let mut data_fork_offset = koly.data_fork_offset;
        if front && data_fork_offset == 0 {
            data_fork_offset = KOLY_SIZE as u64;
        }
        let entries = if koly.xml_length != 0 {
            blkx_from_plist(slice(data, koly.xml_offset, koly.xml_length))?
        } else if koly.rsrc_fork_length != 0 {
            blkx_from_rsrc(data, koly.rsrc_fork_offset, koly.rsrc_fork_length)?
        } else {
            return Err(Error::Value("DMG has no XML plist and no resource fork".into()));
        };
        if entries.is_empty() {
            return Err(Error::Value("DMG plist contains no blkx entries".into()));
        }
        let mut result = Vec::new();
        for entry in entries {
            if entry.empty {
                continue;
            }
            let name = entry.name?;
            let table = match (&entry.data, entry.other) {
                (Some(d), false) => BlkxTable::parse(d),
                _ => Err(Error::Value("a bytes-like object is required".into())),
            };
            let table = match table {
                Ok(table) => table,
                Err(e) => {
                    let warning = format!("failed to parse blkx table for {}: {}", name, e);
                    result.push(PartitionInfo {
                        name,
                        entry_id: entry.entry_id,
                        id_truthy: entry.id_truthy,
                        data: Vec::new(),
                        warnings: vec![warning],
                    });
                    continue;
                }
            };
            if table.sector_count == 0 {
                continue;
            }
            let (data, warnings) =
                self.read_partition(&table, &name, data_fork_offset.saturating_add(table.data_offset))?;
            result.push(PartitionInfo { name, entry_id: entry.entry_id, id_truthy: entry.id_truthy, data, warnings });
        }
        Ok(result)
    }
}
