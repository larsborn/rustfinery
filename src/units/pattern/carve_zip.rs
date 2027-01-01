//! `carve_zip`: zip archives inside other data.
//!
//! The unit asks the zip parser of the reference, `refinery.lib.zip.Zip`, which parts of the
//! input the last archive in it covers, and which archives end before that one. This file is a
//! port of that parser as far as it decides what is covered: the end of central directory
//! records, the signing blocks in front of a central directory, the directory entries and the
//! file records with their data descriptors. It does not unpack anything, with one exception:
//! a record of unknown size whose data descriptor does not fit is unpacked by the reference to
//! see whether it ends there. That is done here for stored, deflated and bzip2 records; for the other
//! compression methods, the unit reports that it is not implemented.

use std::collections::HashMap;
use std::rc::Rc;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::structures::{rfind, ReadError, StructReader};
use crate::unit::{Out, Unit};

use super::carve_pdf::carved;
use super::subfiles::IntIntervalUnion;

/// The reference reports each archive once for every later archive, and builds every archive
/// again for each of those: PYTHON_BUGS.md. Beyond this many outputs, the unit gives up.
const MAX_OUTPUTS: u64 = 100_000;

/// Why something cannot be parsed.
enum Fault {
    /// Any exception of the reference.
    Fail,
    /// A capability that this port lacks.
    Missing(&'static str),
}

impl From<ReadError> for Fault {
    fn from(_: ReadError) -> Fault {
        Fault::Fail
    }
}

type Parsed<T> = std::result::Result<T, Fault>;

/// `StructReader.read_exactly` with the sizes that Python computes: a negative size reads
/// everything that is left.
fn read_exactly<'a>(reader: &mut StructReader<'a>, size: i128) -> Parsed<&'a [u8]> {
    if size < 0 {
        return Ok(reader.read(None));
    }
    let size = usize::try_from(size).map_err(|_| Fault::Fail)?;
    Ok(reader.read_exactly(size)?)
}

fn expect(reader: &mut StructReader, signature: &[u8]) -> Parsed<()> {
    if reader.read(Some(signature.len())) == signature {
        Ok(())
    } else {
        Err(Fault::Fail)
    }
}

/// `ZipExtraField.ParseBuffer`
fn extra_fields(data: &[u8]) -> Vec<(u16, &[u8])> {
    let mut reader = StructReader::new(data);
    let mut extras = Vec::new();
    while !reader.eof() {
        let Ok(header_id) = reader.u16() else { break };
        let Ok(size) = reader.u16() else { break };
        let Ok(data) = reader.read_exactly(size as usize) else { break };
        extras.push((header_id, data));
    }
    extras
}

/// `ZipExtAES`
#[derive(Clone, Copy)]
struct Aes {
    version: u16,
    strength: u8,
    /// The compression method if it is a known one.
    method: Option<u16>,
}

/// The values of `ZipCompressionMethod`.
fn known_method(value: u16) -> Option<u16> {
    matches!(value, 0x00..=0x14 | 0x5D..=0x63).then_some(value)
}

/// What the extra fields of a record or of a directory entry hold.
#[derive(Default)]
struct Extras {
    aes: Option<Aes>,
    /// The name from a unicode path field whose checksum matches the name of the entry.
    name: Option<String>,
}

/// The extra fields other than the one with 64-bit sizes, which is read by the callers.
fn parse_extra(header_id: u16, data: &[u8], name_bytes: &[u8], extras: &mut Extras) -> Parsed<()> {
    let mut reader = StructReader::new(data);
    match header_id {
        0x9901 => {
            let version = reader.u16()?;
            reader.u16()?;
            let strength = reader.u8()?;
            if !(1..=3).contains(&strength) {
                return Err(Fault::Fail);
            }
            let method = known_method(reader.u16()?);
            extras.aes = Some(Aes { version, strength, method });
        }
        0x7075 => {
            reader.u8()?;
            let crc = reader.u32()?;
            let name = std::str::from_utf8(reader.read(None)).map_err(|_| Fault::Fail)?;
            if crc == crc32fast::hash(name_bytes) {
                extras.name = Some(name.to_string());
            }
        }
        0x7875 => {
            reader.u8()?;
            for _ in 0..2 {
                let size = reader.u8()? as usize;
                reader.read_exactly(size)?;
            }
        }
        0x5455 => {
            reader.u8()?;
        }
        _ => {}
    }
    Ok(())
}

fn decode_name(name_bytes: &[u8], flags: u16) -> Parsed<String> {
    if flags & 0x0800 != 0 {
        Ok(std::str::from_utf8(name_bytes).map_err(|_| Fault::Fail)?.to_string())
    } else {
        Ok(name_bytes.iter().map(|b| *b as char).collect())
    }
}

/// `ZipDirEntry`
struct DirEntry {
    header_offset: u64,
    crc32: u32,
    aes: Option<Aes>,
    size: usize,
}

impl DirEntry {
    fn parse(reader: &mut StructReader) -> Parsed<DirEntry> {
        let start = reader.tell();
        expect(reader, b"PK\x01\x02")?;
        reader.u16()?;
        reader.u16()?;
        let flags = reader.u16()?;
        reader.u16()?;
        reader.u16()?;
        reader.u16()?;
        let crc32 = reader.u32()?;
        let csize = reader.u32()?;
        let usize = reader.u32()?;
        let nl = reader.u16()? as usize;
        let xl = reader.u16()? as usize;
        let cl = reader.u16()? as usize;
        let disk_nr_start = reader.u16()?;
        reader.u16()?;
        reader.u32()?;
        let mut header_offset = reader.u32()? as u64;
        let name_bytes = reader.read_exactly(nl)?;
        let xtra = reader.read_exactly(xl)?;
        reader.read_exactly(cl)?;
        decode_name(name_bytes, flags)?;
        let mut extras = Extras::default();
        for (header_id, data) in extra_fields(xtra) {
            if header_id == 0x0001 {
                let mut x = StructReader::new(data);
                if usize == 0xFFFFFFFF {
                    x.u64()?;
                }
                if csize == 0xFFFFFFFF {
                    x.u64()?;
                }
                if header_offset == 0xFFFFFFFF {
                    header_offset = x.u64()?;
                }
                if disk_nr_start == 0xFFFF {
                    x.u32()?;
                }
            } else {
                parse_extra(header_id, data, name_bytes, &mut extras)?;
            }
        }
        Ok(DirEntry { header_offset, crc32, aes: extras.aes, size: reader.tell() - start })
    }
}

/// `ZipEncryptionHeader`: returns its size.
fn encryption_header(reader: &mut StructReader) -> Parsed<usize> {
    let start = reader.tell();
    let iv = reader.u16()? as usize;
    reader.read_exactly(iv)?;
    reader.u32()?;
    if reader.u16()? != 3 {
        return Err(Fault::Fail);
    }
    let algorithm = reader.u16()?;
    if !matches!(algorithm, 0x6601 | 0x6602 | 0x6603 | 0x6609 | 0x660E | 0x660F | 0x6610 | 0x6702 | 0x6720 | 0x6721 | 0x6801 | 0xFFFF) {
        return Err(Fault::Fail);
    }
    reader.u16()?;
    reader.u16()?;
    let erd = reader.u16()? as usize;
    reader.read_exactly(erd)?;
    if reader.u32()? != 0 {
        let reserved = reader.u16()? as usize;
        reader.read_exactly(reserved)?;
    }
    let validation = reader.u16()? as usize;
    if validation <= 4 {
        return Err(Fault::Fail);
    }
    reader.read_exactly(validation - 4)?;
    reader.u32()?;
    Ok(reader.tell() - start)
}

/// `ZipDataDescriptor`
struct DataDescriptor {
    csize: u64,
    usize: u64,
    is64bit: bool,
}

impl DataDescriptor {
    fn parse(reader: &mut StructReader, is64bit: bool, expected_size: Option<u64>) -> Parsed<DataDescriptor> {
        let mut is64bit = is64bit;
        expect(reader, b"PK\x07\x08")?;
        reader.u32()?;
        if let Some(expected) = expected_size {
            let u64value = reader.peek_u64()?;
            let u32value = reader.peek_u32()? as u64;
            if expected == u32value {
                if expected != u64value {
                    is64bit = false;
                }
            } else if expected == u64value {
                is64bit = true;
            }
        }
        let (csize, mut usize) = if is64bit {
            (reader.u64()?, reader.u64()?)
        } else {
            (reader.u32()? as u64, reader.u32()? as u64)
        };
        if !is64bit && usize == 0 && csize > 0x100 {
            // This is likely a 64-bit descriptor despite what we thought.
            usize = reader.u64()?;
            is64bit = true;
        }
        Ok(DataDescriptor { csize, usize, is64bit })
    }
}

/// `ZipFileRecord.unpack` without a password: the size of the unpacked data.
fn unpack(data: &[u8], encrypted: bool, method: Option<u16>, crc32: u32, dir: Option<&DirEntry>) -> Parsed<u64> {
    if encrypted {
        return Err(Fault::Fail);
    }
    let unpacked: std::borrow::Cow<[u8]> = match method.ok_or(Fault::Fail)? {
        0x00 => data.into(),
        0x08 => miniz_oxide::inflate::decompress_to_vec(data).map_err(|_| Fault::Fail)?.into(),
        0x01 => return Err(Fault::Missing("zip records that are compressed with the method shrink")),
        0x02..=0x05 => return Err(Fault::Missing("zip records that are compressed with the method reduce")),
        0x06 => return Err(Fault::Missing("zip records that are compressed with the method implode")),
        0x09 => return Err(Fault::Missing("zip records that are compressed with the method deflate64")),
        #[cfg(feature = "compression")]
        0x0C => crate::units::compression::bz2::decompress(data).map_err(|_| Fault::Fail)?.into(),
        #[cfg(not(feature = "compression"))]
        0x0C => return Err(Fault::Missing("zip records that are compressed with the method bzip2")),
        0x0E => return Err(Fault::Missing("zip records that are compressed with the method lzma")),
        0x5D => return Err(Fault::Missing("zip records that are compressed with the method zstd")),
        0x5F => return Err(Fault::Missing("zip records that are compressed with the method xz")),
        0x62 => return Err(Fault::Missing("zip records that are compressed with the method ppmd")),
        _ => return Err(Fault::Fail),
    };
    let crc32dir = dir.map_or(0, |dir| dir.crc32);
    if crc32 == 0 && crc32dir == 0 {
        return Ok(unpacked.len() as u64);
    }
    let computed = crc32fast::hash(&unpacked);
    if computed == crc32 || computed == crc32dir {
        Ok(unpacked.len() as u64)
    } else {
        Err(Fault::Fail)
    }
}

/// `ZipFileRecord`: the size of the record that starts at `start` and whether its sizes are
/// stored with 64 bits.
fn file_record(view: &[u8], start: usize, is64bit: bool, ddirs: &[usize], dir: Option<&DirEntry>) -> Parsed<(usize, bool)> {
    let mut is64bit = is64bit;
    let mut reader = StructReader::new(view);
    reader.seekset(start as i64);
    let reader = &mut reader;
    expect(reader, b"PK\x03\x04")?;
    reader.u16()?;
    let flags = reader.u16()?;
    let mut method = known_method(reader.u16()?);
    reader.u16()?;
    reader.u16()?;
    let descriptor = reader.peek(Some(12));
    let crc32 = reader.u32()?;
    let mut csize = reader.u32()? as u64;
    let mut usize = reader.u32()? as u64;
    let nl = reader.u16()? as usize;
    let xl = reader.u16()? as usize;
    let name_bytes = reader.read_exactly(nl)?;
    let xtra = reader.read_exactly(xl)?;
    let mut name = decode_name(name_bytes, flags)?;
    let mut extras = Extras::default();
    for (header_id, data) in extra_fields(xtra) {
        match header_id {
            0x0001 => {
                let mut x = StructReader::new(data);
                if usize == 0xFFFFFFFF {
                    usize = x.u64()?;
                    is64bit = true;
                }
                if csize == 0xFFFFFFFF {
                    csize = x.u64()?;
                    is64bit = true;
                }
            }
            0x9901 => {
                parse_extra(header_id, data, name_bytes, &mut extras)?;
                if method != Some(0x63) {
                    return Err(Fault::Fail);
                }
                method = extras.aes.and_then(|aes| aes.method);
            }
            _ => parse_extra(header_id, data, name_bytes, &mut extras)?,
        }
        if let Some(unicode) = extras.name.take() {
            name = unicode;
        }
    }
    let data_offset = reader.tell();
    let skipped = if flags & 0x0001 == 0 {
        0
    } else if flags & 0x0040 != 0 {
        encryption_header(reader)?
    } else {
        match dir.and_then(|dir| dir.aes).or(extras.aes) {
            Some(aes) => {
                reader.read(Some((aes.strength as usize + 1) << 2));
                reader.read(Some(2));
                if aes.version == 3 {
                    reader.read(Some(12));
                }
            }
            None => {
                reader.read(Some(12));
            }
        }
        reader.tell() - data_offset
    };
    if csize > 0 {
        let rest = csize as i128 - skipped as i128;
        if rest < 0 {
            return Err(Fault::Fail);
        }
        read_exactly(reader, rest)?;
    }
    if !ddirs.is_empty() && csize == 0 {
        let first = ddirs.partition_point(|ddpos| *ddpos < data_offset);
        for &ddpos in &ddirs[first..] {
            let size = (ddpos - data_offset) as u64;
            let data = read_exactly(reader, size as i128 - skipped as i128)?;
            let info = DataDescriptor::parse(reader, is64bit, Some(size))?;
            if info.csize == size {
                usize = info.usize;
                is64bit = info.is64bit;
                break;
            }
            match unpack(data, skipped > 0, method, crc32, dir) {
                Ok(unpacked) => {
                    usize = unpacked;
                    break;
                }
                Err(Fault::Fail) => {}
                Err(missing) => return Err(missing),
            }
            reader.seekset(data_offset as i64);
        }
    } else if flags & 0x0008 != 0 || reader.peek(Some(4)) == b"PK\x07\x08" {
        let info = DataDescriptor::parse(reader, is64bit, None)?;
        is64bit = info.is64bit;
        if usize == 0 {
            usize = info.usize;
        }
    } else if reader.peek(Some(12)) == descriptor {
        // a data descriptor without a header
        reader.read(Some(12));
    }
    if name == "AndroidManifest.xml" {
        let checkpoint = reader.tell();
        reader.seekset(data_offset as i64);
        if reader.peek(Some(4)) == b"\x03\x00\x08\x00" && usize != 0 && reader.remaining_bytes() as i128 >= usize as i128 {
            read_exactly(reader, usize as i128)?;
        } else {
            reader.seekset(checkpoint as i64);
        }
    }
    Ok((reader.tell().saturating_sub(start), is64bit))
}

/// What the unit needs to know of a `Zip`.
struct Zip {
    coverage: IntIntervalUnion,
    eocd_offset: usize,
    sub_archives: Vec<Rc<Zip>>,
    /// How many archives this one and the archives before it are reported as.
    count: u64,
}

/// The signing blocks that can precede a central directory, with the distance between the
/// size that they store and their own size.
const SIGNING_BLOCKS: [(&[u8], usize); 4] =
    [(b"APK Sig Block 42", 8), (b"RPK Sig Block 42", 8), (b"@PK Sig Block 42", 8), (b"PK\x05\x07", 12)];

/// `ApkSigningBlock42` and `UnknownSigningBlockPK57`: the size of the block at the cursor.
fn signing_block(reader: &mut StructReader, signature: &[u8], size: u64) -> Parsed<usize> {
    let start = reader.tell();
    if signature.len() == 4 {
        reader.u32()?;
        read_exactly(reader, size as i128 - 4)?;
        if reader.u64()? != size {
            return Err(Fault::Fail);
        }
        expect(reader, signature)?;
    } else {
        let n = reader.u64()?;
        if n != size || n < 0x18 {
            return Err(Fault::Fail);
        }
        read_exactly(reader, n as i128 - 0x18)?;
        if reader.u64()? != n {
            return Err(Fault::Fail);
        }
        expect(reader, signature)?;
    }
    Ok(reader.tell().saturating_sub(start))
}

/// The archive that ends the data, without the archives before it: `Zip.__init__` up to where
/// it looks for those.
fn archive(view: &[u8], all_ddirs: &[usize]) -> Parsed<Zip> {
    let mut coverage = IntIntervalUnion::default();
    let mut reader = StructReader::new(view);
    let reader = &mut reader;
    if view.starts_with(b"PK00") {
        coverage.addi(0, 4);
    }
    if view.starts_with(b"Cr24") {
        reader.read(Some(4));
        let key_len = match reader.u32()? {
            2 => Some(reader.u32()?),
            3 => Some(0),
            _ => None,
        };
        if let Some(key_len) = key_len {
            let sig_len = reader.u32()?;
            reader.read_exactly(key_len as usize)?;
            reader.read_exactly(sig_len as usize)?;
            coverage.addi(0, reader.tell() as i64);
        }
    }

    let mut is64bit = true;
    let end;
    let directory_size: u64;
    let directory_offset: u64;
    let entries_in_directory: u64;
    if let Some(found) = rfind(view, b"PK\x06\x06").filter(|_| !view.is_empty()) {
        end = found;
        reader.seekset(end as i64);
        reader.read(Some(4));
        reader.u64()?;
        reader.u16()?;
        reader.u16()?;
        reader.u32()?;
        reader.u32()?;
        reader.u64()?;
        entries_in_directory = reader.u64()?;
        directory_size = reader.u64()?;
        directory_offset = reader.u64()?;
        expect(reader, b"PK\x06\x07")?;
        reader.u32()?;
        reader.u64()?;
        reader.u32()?;
        expect(reader, b"PK\x05\x06")?;
        for _ in 0..4 {
            reader.u16()?;
        }
        reader.u32()?;
        reader.u32()?;
        reader.u16()?;
    } else if let Some(found) = rfind(view, b"PK\x05\x06").filter(|_| !view.is_empty()) {
        is64bit = false;
        end = found;
        reader.seekset(end as i64);
        reader.read(Some(4));
        reader.u16()?;
        reader.u16()?;
        reader.u16()?;
        entries_in_directory = reader.u16()? as u64;
        directory_size = reader.u32()? as u64;
        directory_offset = reader.u32()? as u64;
        reader.u16()?;
    } else {
        return Err(Fault::Fail);
    }
    coverage.addi(end as i64, (reader.tell() - end) as i64);

    let shift = end as i128 - directory_size as i128 - directory_offset as i128;
    let mut start = end as i128 - directory_size as i128;
    if start < 0 {
        return Err(Fault::Fail);
    }
    reader.seekset(start as i64);

    for (signature, delta) in SIGNING_BLOCKS {
        let cd = reader.tell();
        let Some(seek) = cd.checked_sub(signature.len() + 8) else { continue };
        reader.seekset(seek as i64);
        let size = reader.u64()?;
        if reader.read(Some(signature.len())) != signature {
            continue;
        }
        let offset = reader.tell() as i128 - size as i128 - delta as i128;
        if offset < 0 {
            continue;
        }
        reader.seekset(offset as i64);
        match signing_block(reader, signature, size) {
            Ok(length) => {
                if length as u128 != size as u128 + delta as u128 {
                    return Err(Fault::Fail);
                }
                coverage.addi(offset as i64, length as i64);
                break;
            }
            Err(_) => {
                reader.seekset(cd as i64);
            }
        }
    }

    if reader.peek(Some(4)) == b"PK\x06\x08" {
        let before = reader.tell();
        reader.read(Some(4));
        let size = reader.u32()? as usize;
        reader.read_exactly(size)?;
        coverage.addi(start as i64, (reader.tell() - before) as i64);
        start = reader.tell() as i128;
    }
    if reader.peek(Some(4)) != b"PK\x01\x02" {
        // An encrypted central directory needs a password, and so does an archive without
        // entries, whose end is taken for the header of the encryption: PYTHON_BUGS.md.
        return Err(Fault::Fail);
    }
    let mut directory = Vec::new();
    let mut directory_length = 0;
    for _ in 0..entries_in_directory {
        let entry = DirEntry::parse(reader)?;
        directory_length += entry.size;
        directory.push(entry);
    }
    coverage.addi(start as i64, directory_length as i64);

    let start = reader.tell();
    if reader.peek(Some(4)) == b"PK\x05\x05" {
        reader.read(Some(4));
        let size = reader.u16()? as usize;
        reader.read_exactly(size)?;
        coverage.addi(start as i64, (reader.tell() - start) as i64);
    }

    // The data descriptors that lie within this part of the input.
    let ddirs = &all_ddirs[..all_ddirs.partition_point(|ddpos| ddpos + 4 <= view.len())];

    let mut records: HashMap<usize, bool> = HashMap::new();
    let read_all = |is64bit: bool, records: &mut HashMap<usize, bool>, coverage: &mut IntIntervalUnion| -> Parsed<Vec<bool>> {
        let mut verdicts = Vec::new();
        for entry in &directory {
            let position = entry.header_offset as i128 + shift;
            if position < 0 || position >= view.len() as i128 {
                continue;
            }
            let position = position as usize;
            if let Some(verdict) = records.get(&position) {
                verdicts.push(*verdict);
                continue;
            }
            match file_record(view, position, is64bit, ddirs, Some(entry)) {
                Ok((length, verdict)) => {
                    records.insert(position, verdict);
                    coverage.addi(position as i64, length as i64);
                    verdicts.push(verdict);
                }
                Err(Fault::Fail) => {}
                Err(missing) => return Err(missing),
            }
        }
        Ok(verdicts)
    };
    let verdicts = read_all(is64bit, &mut records, &mut coverage)?;
    if verdicts.contains(&!is64bit) {
        // For at least one record, a data descriptor indicated that the 64-bit assumption was
        // incorrect; the records are read again with the opposite assumption.
        records.clear();
        read_all(!is64bit, &mut records, &mut coverage)?;
    }
    Ok(Zip { coverage, eocd_offset: end, sub_archives: Vec::new(), count: 1 })
}

/// An archive whose earlier archives are being looked for.
struct Pending {
    /// How much of the input the archive was read from.
    size: usize,
    zip: Zip,
    /// Where the next earlier archive has to end.
    end: usize,
    sub_archives_covered: bool,
}

/// `Zip(view, read_unreferenced_records=False, sub_archives_covered=False)`. The reference
/// builds the archive that ends before another one again for every archive behind it; here,
/// each one is built once.
fn zip(view: &[u8]) -> Parsed<Zip> {
    let mut ddirs = Vec::new();
    let mut from = 0;
    while let Some(position) = crate::structures::find(view, b"PK\x07\x08", from) {
        ddirs.push(position);
        from = position + 4;
    }
    let mut known: HashMap<usize, Option<Rc<Zip>>> = HashMap::new();
    let top = archive(view, &ddirs)?;
    let mut waiting = vec![Pending { size: view.len(), end: top.eocd_offset, zip: top, sub_archives_covered: false }];
    loop {
        let current = waiting.last_mut().expect("the archive that was asked for is waiting");
        match known.get(&current.end) {
            None => match archive(&view[..current.end], &ddirs) {
                Ok(sub) => {
                    let pending = Pending { size: current.end, end: sub.eocd_offset, zip: sub, sub_archives_covered: true };
                    waiting.push(pending);
                }
                Err(Fault::Fail) => {
                    known.insert(current.end, None);
                }
                Err(missing) => return Err(missing),
            },
            Some(Some(sub)) => {
                let sub = sub.clone();
                current.end = sub.eocd_offset;
                if current.zip.coverage.contains(sub.eocd_offset as i64) {
                    continue;
                }
                if current.sub_archives_covered {
                    for &(start, size) in sub.coverage.intervals() {
                        current.zip.coverage.addi(start, size);
                    }
                }
                current.zip.count = current.zip.count.saturating_add(sub.count);
                current.zip.sub_archives.push(sub);
            }
            Some(None) => {
                let done = waiting.pop().expect("an archive is waiting");
                if waiting.is_empty() {
                    return Ok(done.zip);
                }
                known.insert(done.size, Some(Rc::new(done.zip)));
            }
        }
    }
}

fn sub_archive_boundaries(zip: &Zip, boundaries: &mut Vec<(i64, i64)>) {
    if let Some(boundary) = zip.coverage.boundary() {
        for sub in &zip.sub_archives {
            sub_archive_boundaries(sub, boundaries);
        }
        boundaries.push(boundary);
    }
}

/// Extracts anything from the input data that looks like a zip archive file.
#[derive(Default)]
pub struct CarveZip;

impl Unit for CarveZip {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let data = &data.data;
        let zip = match zip(data) {
            Ok(zip) => zip,
            Err(Fault::Fail) => return Ok(()),
            Err(Fault::Missing(what)) => return Err(Error::NotImplemented(what.to_string())),
        };
        if zip.count > MAX_OUTPUTS {
            return Err(Error::Value(format!("the input holds too many zip archives to report each one {} times", zip.count)));
        }
        let mut boundaries = Vec::new();
        sub_archive_boundaries(&zip, &mut boundaries);
        for (lower, upper) in boundaries {
            let (lower, upper) = (lower.max(0) as usize, upper.max(0) as usize);
            let slice = data.get(lower.min(data.len())..upper.min(data.len())).unwrap_or(&[]);
            out.emit_chunk(carved(slice, lower, upper));
        }
        Ok(())
    }
}
