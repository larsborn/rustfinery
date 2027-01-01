//! The libtiff decoder of Pillow (`TiffDecode.c`) with the parts of libtiff it relies on:
//! reading a directory (`tif_dirread.c`, the checks and defaults that matter for decoding),
//! reading strips and tiles (`tif_read.c`, memory-mapped input), the codecs and predictors.

use super::super::Image;
use super::ifd::Ifd;
use super::unpack;
use super::Setup;
use crate::error::Error;

/// How decoding failed: a negative error code of the decoder (the pixels decoded so far are
/// kept), or an exception raised before decoding.
pub enum Failure {
    Code(i32),
    Raise(Error),
}

const BROKEN: i32 = -2;

/// A directory entry as libtiff reads it.
#[derive(Clone, Debug)]
struct Entry {
    tag: u16,
    typ: u16,
    count: u64,
    /// The inline value field (4 or 8 bytes).
    value: [u8; 8],
}

/// The fields of `TIFFDirectory` that decoding uses.
#[derive(Clone, Debug)]
pub struct Dir {
    pub le: bool,
    pub big: bool,
    pub width: u32,
    pub length: u32,
    pub bps: u16,
    pub spp: u16,
    pub compression: u16,
    pub photometric: u16,
    pub photometric_set: bool,
    pub planar: u16,
    pub fillorder: u16,
    pub rowsperstrip: u32,
    pub rowsperstrip_set: bool,
    pub tiled: bool,
    pub tilewidth: u32,
    pub tilelength: u32,
    pub extrasamples: Vec<u16>,
    pub sampleformat: u16,
    pub predictor: u16,
    pub g3opts: u32,
    pub g4opts: u32,
    pub jpegtables: Option<Vec<u8>>,
    pub ycbcr_sub: (u16, u16),
    pub colormap: bool,
    pub stripoffsets: Vec<u64>,
    pub stripbytecounts: Vec<u64>,
    pub nstrips: u32,
}

struct Reader<'a> {
    data: &'a [u8],
    le: bool,
    big: bool,
}

#[derive(Debug)]
enum ReadErr {
    Count,
    Type,
    Range,
    Io,
    Psdif,
}

impl<'a> Reader<'a> {
    fn u16(&self, b: &[u8]) -> u16 {
        if self.le {
            u16::from_le_bytes([b[0], b[1]])
        } else {
            u16::from_be_bytes([b[0], b[1]])
        }
    }

    fn u32(&self, b: &[u8]) -> u32 {
        let a = [b[0], b[1], b[2], b[3]];
        if self.le {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        }
    }

    fn u64(&self, b: &[u8]) -> u64 {
        let a: [u8; 8] = b[..8].try_into().unwrap();
        if self.le {
            u64::from_le_bytes(a)
        } else {
            u64::from_be_bytes(a)
        }
    }

    /// `TIFFFetchDirectory` (mapped): the entries and the next offset.
    fn fetch(&self, off: u64) -> Option<(Vec<Entry>, u64)> {
        let size = self.data.len() as u64;
        let (cnt_size, entry_size, value_size) = if self.big { (8, 20, 8) } else { (2, 12, 4) };
        if off > size || size - off < cnt_size {
            return None;
        }
        let mut p = off as usize;
        let count = if self.big { self.u64(&self.data[p..]) } else { self.u16(&self.data[p..]) as u64 };
        p += cnt_size as usize;
        if count == 0 {
            return None;
        }
        // libtiff reads as many whole entries as the file holds
        let avail = (self.data.len() - p) as u64 / entry_size;
        let n = count.min(avail).min(65535);
        if n < count {
            // "Can not read TIFF directory count" / truncated directory: libtiff rejects it
            return None;
        }
        let mut entries = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let e = &self.data[p..p + entry_size as usize];
            let tag = self.u16(&e[0..]);
            let typ = self.u16(&e[2..]);
            let (count, value) = if self.big {
                (self.u64(&e[4..]), e[12..20].try_into().unwrap())
            } else {
                let mut v = [0u8; 8];
                v[..4].copy_from_slice(&e[8..12]);
                (self.u32(&e[4..]) as u64, v)
            };
            let _ = value_size;
            entries.push(Entry { tag, typ, count, value });
            p += entry_size as usize;
        }
        let next = if self.big {
            self.data.get(p..p + 8).map(|b| self.u64(b)).unwrap_or(0)
        } else {
            self.data.get(p..p + 4).map(|b| self.u32(b) as u64).unwrap_or(0)
        };
        Some((entries, next))
    }

    fn type_width(typ: u16) -> Option<u64> {
        Some(match typ {
            1 | 2 | 6 | 7 => 1,
            3 | 8 => 2,
            4 | 9 | 11 | 13 => 4,
            5 | 10 | 12 | 16 | 17 | 18 => 8,
            _ => return None,
        })
    }

    /// The raw bytes of an entry (`TIFFReadDirEntryData`).
    fn entry_data(&self, e: &Entry) -> Result<Vec<u8>, ReadErr> {
        let w = Self::type_width(e.typ).ok_or(ReadErr::Type)?;
        let size = e.count.checked_mul(w).ok_or(ReadErr::Io)?;
        let inline = if self.big { 8 } else { 4 };
        if size <= inline {
            return Ok(e.value[..size as usize].to_vec());
        }
        let off = if self.big { self.u64(&e.value) } else { self.u32(&e.value) as u64 };
        let len = self.data.len() as u64;
        if off > len || size > len - off {
            return Err(ReadErr::Io);
        }
        Ok(self.data[off as usize..(off + size) as usize].to_vec())
    }

    /// Integer values of an entry (the integer types that libtiff converts).
    fn ints(&self, e: &Entry) -> Result<Vec<i128>, ReadErr> {
        self.ints_limited(e, u64::MAX)
    }

    /// `TIFFReadDirEntryArrayWithLimit` for integers: at most `maxcount` values are read.
    fn ints_limited(&self, e: &Entry, maxcount: u64) -> Result<Vec<i128>, ReadErr> {
        let w = Self::type_width(e.typ).ok_or(ReadErr::Type)?;
        if !matches!(e.typ, 1 | 3 | 4 | 6 | 8 | 9 | 13 | 16 | 17 | 18) {
            return Err(ReadErr::Type);
        }
        let n = e.count.min(maxcount);
        if n == 0 {
            return Ok(Vec::new());
        }
        let datasize = n.checked_mul(w).ok_or(ReadErr::Io)?;
        if datasize > u32::MAX as u64 || datasize > self.data.len() as u64 {
            return Err(ReadErr::Io);
        }
        let inline = if self.big { 8 } else { 4 };
        let clamped = e.count.min(10) * w;
        let d: Vec<u8> = if clamped <= inline && datasize <= inline {
            e.value[..datasize as usize].to_vec()
        } else {
            let off = if self.big { self.u64(&e.value) } else { self.u32(&e.value) as u64 };
            let len = self.data.len() as u64;
            if off > len || datasize > len - off {
                return Err(ReadErr::Io);
            }
            self.data[off as usize..(off + datasize) as usize].to_vec()
        };
        let n = n as usize;
        Ok(match e.typ {
            1 => d.iter().map(|&b| b as i128).collect(),
            6 => d.iter().map(|&b| b as i8 as i128).collect(),
            3 => (0..n).map(|i| self.u16(&d[2 * i..]) as i128).collect(),
            8 => (0..n).map(|i| self.u16(&d[2 * i..]) as i16 as i128).collect(),
            4 | 13 => (0..n).map(|i| self.u32(&d[4 * i..]) as i128).collect(),
            9 => (0..n).map(|i| self.u32(&d[4 * i..]) as i32 as i128).collect(),
            16 | 18 => (0..n).map(|i| self.u64(&d[8 * i..]) as i128).collect(),
            17 => (0..n).map(|i| self.u64(&d[8 * i..]) as i64 as i128).collect(),
            _ => return Err(ReadErr::Type),
        })
    }

    /// `TIFFReadDirEntryShort`/`Long`: one value in `0..=max`.
    fn uint(&self, e: &Entry, max: i128) -> Result<i128, ReadErr> {
        if e.count != 1 {
            return Err(ReadErr::Count);
        }
        let v = self.ints(e)?[0];
        if v < 0 || v > max {
            return Err(ReadErr::Range);
        }
        Ok(v)
    }

    /// `TIFFReadDirEntryShort` falling back to `TIFFReadDirEntryPersampleShort`.
    fn persample_short(&self, e: &Entry, spp: u16) -> Result<u16, ReadErr> {
        match self.uint(e, 0xFFFF) {
            Err(ReadErr::Count) => {
                if e.count < spp as u64 {
                    return Err(ReadErr::Count);
                }
                let vals = self.ints(e)?;
                let n = spp.max(1) as usize;
                let first = vals[0];
                if vals[..n.min(vals.len())].iter().any(|&v| v != first) {
                    return Err(ReadErr::Psdif);
                }
                if !(0..=0xFFFF).contains(&first) {
                    return Err(ReadErr::Range);
                }
                Ok(first as u16)
            }
            r => r.map(|v| v as u16),
        }
    }
}

fn howmany(a: u64, b: u64) -> u64 {
    if b == 0 {
        0
    } else {
        a.div_ceil(b)
    }
}

impl Dir {
    /// `TIFFScanlineSize64`.
    pub fn scanline_size(&self) -> u64 {
        let w = self.width as u64;
        let bps = self.bps as u64;
        if self.planar == 1 {
            if self.photometric == 6 && self.spp == 3 && !self.upsampled() {
                let (s0, s1) = self.ycbcr_sub;
                if !(s0 == 1 || s0 == 2 || s0 == 4) || !(s1 == 1 || s1 == 2 || s1 == 4) {
                    return 0;
                }
                let block = (s0 as u64) * (s1 as u64) + 2;
                let hor = howmany(w, s0 as u64);
                let row = howmany(hor * block * bps, 8);
                return row / s1 as u64;
            }
            howmany(w * self.spp as u64 * bps, 8)
        } else {
            howmany(w * bps, 8)
        }
    }

    /// Whether libjpeg converts YCbCr to RGB (`TIFF_UPSAMPLED`, set for `JPEGCOLORMODE_RGB`).
    fn upsampled(&self) -> bool {
        self.compression == 7 && self.photometric == 6 && self.planar == 1
    }

    /// `TIFFVStripSize64(nrows)`.
    pub fn vstrip_size(&self, nrows: u64) -> u64 {
        if self.planar == 1 && self.photometric == 6 && !self.upsampled() {
            if self.spp != 3 {
                return 0;
            }
            let (s0, s1) = self.ycbcr_sub;
            if !(s0 == 1 || s0 == 2 || s0 == 4) || !(s1 == 1 || s1 == 2 || s1 == 4) {
                return 0;
            }
            let block = (s0 as u64) * (s1 as u64) + 2;
            let hor = howmany(self.width as u64, s0 as u64);
            let ver = howmany(nrows, s1 as u64);
            let row = howmany(hor * block * self.bps as u64, 8);
            return row * ver;
        }
        nrows * self.scanline_size()
    }

    /// `TIFFStripSize64`.
    pub fn strip_size(&self) -> u64 {
        let rps = (self.rowsperstrip as u64).min(self.length as u64);
        self.vstrip_size(rps)
    }

    /// `TIFFTileRowSize64`.
    pub fn tile_row_size(&self) -> u64 {
        if self.tilelength == 0 || self.tilewidth == 0 {
            return 0;
        }
        let samples = if self.planar == 1 { self.spp as u64 } else { 1 };
        howmany(self.tilewidth as u64 * samples * self.bps as u64, 8)
    }

    /// `TIFFVTileSize64(tilelength)`.
    pub fn tile_size(&self) -> u64 {
        if self.tilelength == 0 || self.tilewidth == 0 {
            return 0;
        }
        if self.planar == 1 && self.photometric == 6 && self.spp == 3 && !self.upsampled() {
            let (s0, s1) = self.ycbcr_sub;
            if !(s0 == 1 || s0 == 2 || s0 == 4) || !(s1 == 1 || s1 == 2 || s1 == 4) {
                return 0;
            }
            let block = (s0 as u64) * (s1 as u64) + 2;
            let hor = howmany(self.tilewidth as u64, s0 as u64);
            let ver = howmany(self.tilelength as u64, s1 as u64);
            return howmany(hor * block * self.bps as u64, 8) * ver;
        }
        self.tilelength as u64 * self.tile_row_size()
    }
}

/// `TIFFReadDirectory` at `off`: `Err` where libtiff fails to read the directory.
pub fn read_directory(data: &[u8], off: u64) -> Result<Dir, String> {
    if data.len() < 8 {
        return Err("Cannot read TIFF header".into());
    }
    let le = match &data[..2] {
        b"II" => true,
        b"MM" => false,
        _ => return Err("Not a TIFF file, bad byte order header".into()),
    };
    let r0 = Reader { data, le, big: false };
    let version = r0.u16(&data[2..]);
    let big = match version {
        42 => false,
        43 => {
            if data.len() < 16 {
                return Err("Cannot read BigTIFF header".into());
            }
            let bytesize = r0.u16(&data[4..]);
            let zero = r0.u16(&data[6..]);
            if bytesize != 8 || zero != 0 {
                return Err("Not a TIFF file, bad BigTIFF offsetsize".into());
            }
            true
        }
        _ => return Err("Not a TIFF file, bad version number".into()),
    };
    let r = Reader { data, le, big };
    let (entries, _next) = r.fetch(off).ok_or("Failed to read directory")?;
    // duplicates of a tag are ignored
    let mut seen = std::collections::HashSet::new();
    let entries: Vec<Entry> = entries.into_iter().filter(|e| seen.insert(e.tag)).collect();
    let find = |tag: u16| entries.iter().find(|e| e.tag == tag);
    let mut d = Dir {
        le,
        big,
        width: 0,
        length: 0,
        bps: 1,
        spp: 1,
        compression: 1,
        photometric: 0,
        photometric_set: false,
        planar: 1,
        fillorder: 1,
        rowsperstrip: u32::MAX,
        rowsperstrip_set: false,
        tiled: false,
        tilewidth: 0,
        tilelength: 0,
        extrasamples: Vec::new(),
        sampleformat: 1,
        predictor: 1,
        g3opts: 0,
        g4opts: 0,
        jpegtables: None,
        ycbcr_sub: (2, 2),
        colormap: false,
        stripoffsets: Vec::new(),
        stripbytecounts: Vec::new(),
        nstrips: 0,
    };
    let bad = |m: &str| -> Result<Dir, String> { Err(m.to_string()) };
    if let Some(e) = find(277) {
        match r.uint(e, 0xFFFF) {
            Ok(0) => return bad("Bad value 0 for SamplesPerPixel"),
            Ok(v) => d.spp = v as u16,
            Err(_) => return bad("SamplesPerPixel"),
        }
    }
    if let Some(e) = find(259) {
        match r.persample_short(e, d.spp) {
            Ok(v) => d.compression = v,
            Err(_) => return bad("Compression"),
        }
    }
    let mut dims = false;
    for e in &entries {
        match e.tag {
            256 | 257 => {
                let v = r.uint(e, u32::MAX as i128).map_err(|_| "ImageWidth/ImageLength".to_string())?;
                if e.tag == 256 {
                    d.width = v as u32;
                } else {
                    d.length = v as u32;
                }
                dims = true;
            }
            322 | 323 => {
                let v = r.uint(e, u32::MAX as i128).map_err(|_| "TileWidth/TileLength".to_string())?;
                if v == 0 {
                    return bad("Nonstandard tile size");
                }
                if e.tag == 322 {
                    d.tilewidth = v as u32;
                } else {
                    d.tilelength = v as u32;
                }
                d.tiled = true;
            }
            284 => {
                let v = r.uint(e, 0xFFFF).map_err(|_| "PlanarConfiguration".to_string())?;
                if v != 1 && v != 2 {
                    return bad("Bad value for PlanarConfiguration");
                }
                d.planar = v as u16;
            }
            278 => {
                let v = r.uint(e, u32::MAX as i128).map_err(|_| "RowsPerStrip".to_string())?;
                if v == 0 {
                    return bad("Bad value 0 for RowsPerStrip");
                }
                d.rowsperstrip = v as u32;
                d.rowsperstrip_set = true;
            }
            338 => {
                let vals = r.ints(e).map_err(|_| "ExtraSamples".to_string())?;
                if vals.len() > d.spp as usize {
                    return bad("Bad value for ExtraSamples");
                }
                let mut out = Vec::new();
                for (i, &v) in vals.iter().enumerate() {
                    if !(0..=2).contains(&v) {
                        if i + 1 < vals.len() {
                            return bad("Bad value for ExtraSamples");
                        }
                        out.push(0);
                    } else {
                        out.push(v as u16);
                    }
                }
                d.extrasamples = out;
            }
            _ => {}
        }
    }
    if !dims {
        return bad("TIFF directory is missing required \"ImageLength\" field");
    }
    // second pass
    for e in &entries {
        match e.tag {
            258 => match r.persample_short(e, d.spp) {
                Ok(v) => d.bps = v,
                Err(_) => return bad("BitsPerSample"),
            },
            339 => match r.persample_short(e, d.spp) {
                Ok(v) if (1..=6).contains(&v) => d.sampleformat = v,
                _ => return bad("SampleFormat"),
            },
            262 => {
                if let Ok(v) = r.uint(e, 0xFFFF) {
                    d.photometric = v as u16;
                    d.photometric_set = true;
                }
            }
            266 => {
                if let Ok(v) = r.uint(e, 0xFFFF) {
                    if v == 1 || v == 2 {
                        d.fillorder = v as u16;
                    }
                }
            }
            317 => {
                if let Ok(v) = r.uint(e, 0xFFFF) {
                    d.predictor = v as u16;
                }
            }
            292 => {
                if let Ok(v) = r.uint(e, u32::MAX as i128) {
                    d.g3opts = v as u32;
                }
            }
            293 => {
                if let Ok(v) = r.uint(e, u32::MAX as i128) {
                    d.g4opts = v as u32;
                }
            }
            347 => {
                if e.typ == 7 || e.typ == 1 {
                    if let Ok(b) = r.entry_data(e) {
                        d.jpegtables = Some(b);
                    }
                }
            }
            530 => {
                if let Ok(v) = r.ints(e) {
                    if v.len() == 2 {
                        d.ycbcr_sub = (v[0] as u16, v[1] as u16);
                    }
                }
            }
            _ => {}
        }
    }
    // the colour map is only taken with a valid count after BitsPerSample
    if let Some(e) = find(320) {
        if d.bps <= 24 && e.count == 3 * (1u64 << d.bps) && r.ints(e).is_ok() {
            d.colormap = true;
        }
    }
    let nstrips: u64 = if !d.tiled {
        let nrows = if d.rowsperstrip == u32::MAX { d.length } else { d.rowsperstrip };
        let mut n = if nrows == 0 { 1 } else { howmany(d.length as u64, nrows as u64) };
        if d.planar == 2 {
            n *= d.spp as u64;
        }
        d.tilewidth = d.width;
        d.tilelength = d.rowsperstrip;
        n
    } else {
        let (dx, dy) = (d.tilewidth as u64, d.tilelength as u64);
        let dx = if dx == 0 && d.tilewidth == 0 { 0 } else { dx };
        let mut n = if dx == 0 || dy == 0 { 0 } else { howmany(d.width as u64, dx) * howmany(d.length as u64, dy) };
        if d.planar == 2 {
            n *= d.spp as u64;
        }
        n
    };
    if nstrips == 0 {
        return bad("Cannot handle zero number of strips");
    }
    if nstrips > u32::MAX as u64 {
        return bad("Too many strips");
    }
    d.nstrips = nstrips as u32;
    let offsets_tag = if d.tiled { 324 } else { 273 };
    let counts_tag = if d.tiled { 325 } else { 279 };
    let Some(oe) = find(offsets_tag) else {
        return bad("TIFF directory is missing required \"StripOffsets\" field");
    };
    let fetch = |e: &Entry| -> Result<Vec<u64>, String> {
        let vals = r.ints_limited(e, d.nstrips as u64).map_err(|_| "strip array".to_string())?;
        let mut out: Vec<u64> = Vec::with_capacity(d.nstrips as usize);
        for &v in vals.iter().take(d.nstrips as usize) {
            if v < 0 {
                return Err("negative strip value".into());
            }
            out.push(v as u64);
        }
        out.resize(d.nstrips as usize, 0);
        Ok(out)
    };
    d.stripoffsets = fetch(oe)?;
    let color_channels = match d.photometric {
        0 | 1 => 1,
        2 | 6 | 8 => 3,
        5 => 4,
        3 => 1,
        _ => 0,
    };
    if color_channels > 0 && (d.spp as i64 - d.extrasamples.len() as i64) > color_channels {
        let n = d.spp as usize - color_channels as usize;
        d.extrasamples.resize(n, 0);
    }
    if d.photometric == 3 && !d.colormap {
        if d.bps >= 8 && d.spp == 3 {
            d.photometric = 2;
        } else if d.bps >= 8 {
            d.photometric = 1;
        } else {
            return bad("TIFF directory is missing required \"Colormap\" field");
        }
    }
    match find(counts_tag) {
        None => {
            if (d.planar == 1 && d.nstrips > 1) || (d.planar == 2 && d.nstrips != d.spp as u32) {
                return bad("TIFF directory is missing required \"StripByteCounts\" field");
            }
            estimate_bytecounts(&mut d, &entries, data.len() as u64)?;
        }
        Some(ce) => {
            d.stripbytecounts = fetch(ce)?;
            if d.nstrips == 1 && !d.tiled {
                let (bc, off0) = (d.stripbytecounts[0], d.stripoffsets[0]);
                if off0 != 0 && bc == 0 {
                    estimate_bytecounts(&mut d, &entries, data.len() as u64)?;
                }
            }
        }
    }
    // _TIFFGetStrileOffsetOrByteCountValue: offsets and byte counts must both be inline or both
    // be out of line, otherwise every value reads as 0
    let counts_count = find(counts_tag).map(|e| e.count).unwrap_or(0);
    if (oe.count <= 4) != (counts_count <= 4) {
        d.stripoffsets.iter_mut().for_each(|v| *v = 0);
        d.stripbytecounts.iter_mut().for_each(|v| *v = 0);
    }
    if d.scanline_size() == 0 {
        return bad("Cannot handle zero scanline size");
    }
    if d.tiled {
        if d.tile_size() == 0 {
            return bad("Cannot handle zero tile size");
        }
    } else if d.strip_size() == 0 {
        return bad("Cannot handle zero strip size");
    }
    Ok(d)
}

/// `EstimateStripByteCounts` for compressed images.
fn estimate_bytecounts(d: &mut Dir, entries: &[Entry], filesize: u64) -> Result<(), String> {
    let mut space: u64 = if d.big { 16 + 8 + entries.len() as u64 * 20 + 8 } else { 8 + 2 + entries.len() as u64 * 12 + 4 };
    for e in entries {
        let w = Reader::type_width(e.typ).ok_or("Cannot determine size of unknown tag type")?;
        let mut size = w.saturating_mul(e.count);
        if size <= if d.big { 8 } else { 4 } {
            size = 0;
        }
        space = space.saturating_add(size);
    }
    let mut space = if filesize < space { filesize } else { filesize - space };
    if d.planar == 2 {
        space /= d.spp as u64;
    }
    d.stripbytecounts = vec![space; d.nstrips as usize];
    let last = d.nstrips as usize - 1;
    if d.stripoffsets[last].saturating_add(d.stripbytecounts[last]) > filesize {
        d.stripbytecounts[last] = filesize.saturating_sub(d.stripoffsets[last]);
    }
    if !d.rowsperstrip_set {
        d.rowsperstrip = d.length;
    }
    Ok(())
}

/// The state of a codec across the strips of one directory.
enum Codec {
    Lzw(super::lzw::Decoder),
    Fax(Box<super::fax::Decoder>),
    Other,
}

/// Decode one strip or tile into `buf` (`TIFFFillStrip`/`TIFFFillTile` + `tif_decodestrip` +
/// `tif_postdecode`). `index` is the strip or tile number.
fn read_chunk(data: &[u8], d: &Dir, codec: &mut Codec, index: usize, buf: &mut [u8], rowsize: usize) -> Result<(), String> {
    let bytecount = *d.stripbytecounts.get(index).ok_or("strip out of range")?;
    let offset = d.stripoffsets[index];
    if bytecount == 0 || bytecount > i64::MAX as u64 {
        buf.fill(0);
        return Err(format!("Invalid strip byte count {}, strip {}", bytecount, index));
    }
    let size = data.len() as u64;
    if bytecount > size || offset > size - bytecount {
        buf.fill(0);
        return Err(format!("Read error on strip {}", index));
    }
    let raw = &data[offset as usize..(offset + bytecount) as usize];
    let is_fax = matches!(d.compression, 2 | 3 | 4 | 32771);
    let reversed: Vec<u8>;
    let raw: &[u8] = if d.fillorder == 2 && !is_fax {
        reversed = raw.iter().map(|b| b.reverse_bits()).collect();
        &reversed
    } else {
        raw
    };
    match d.compression {
        1 => {
            // DumpModeDecode
            if raw.len() < buf.len() {
                return Err("Not enough data for scanline".into());
            }
            buf.copy_from_slice(&raw[..buf.len()]);
        }
        5 => match codec {
            Codec::Lzw(dec) => dec.decode(raw, buf)?,
            _ => unreachable!(),
        },
        8 | 32946 => zip_decode(raw, buf)?,
        32773 => super::packbits::decode(raw, buf)?,
        2 | 3 | 4 | 32771 => match codec {
            Codec::Fax(dec) => {
                dec.odd_address = offset & 1 == 1;
                dec.decode_strip(raw, buf)?
            }
            _ => unreachable!(),
        },
        c => return Err(format!("compression {} is not configured", c)),
    }
    let swap = !d.le;
    if d.predictor != 1 {
        super::predict::decode(d.predictor, d.bps as usize, if d.planar == 1 { d.spp as usize } else { 1 }, swap, rowsize, buf)?;
    } else if swap {
        let w = match d.bps {
            16 => 2,
            24 => 3,
            32 => 4,
            64 | 128 => 8,
            _ => 0,
        };
        if w > 0 {
            for c in buf.chunks_exact_mut(w) {
                c.reverse();
            }
        }
    }
    Ok(())
}

/// Why reading a strip failed: `TIFFFillStrip` (nothing decoded) or the codec.
enum ChunkErr {
    Fill,
    Decode,
}

fn read_chunk_kind(data: &[u8], d: &Dir, codec: &mut Codec, index: usize, buf: &mut [u8], rowsize: usize) -> Result<(), ChunkErr> {
    let bytecount = d.stripbytecounts.get(index).copied().unwrap_or(0);
    let offset = d.stripoffsets.get(index).copied().unwrap_or(0);
    let size = data.len() as u64;
    if bytecount == 0 || bytecount > i64::MAX as u64 || bytecount > size || offset > size - bytecount {
        return Err(ChunkErr::Fill);
    }
    read_chunk(data, d, codec, index, buf, rowsize).map_err(|_| ChunkErr::Decode)
}

/// The float values of a rational tag of the directory Pillow read (libtiff reads the same).
fn ifd_rationals(ifd: &Ifd, tag: u16, n: usize) -> Option<Vec<f32>> {
    let v = ifd.get_items(tag)?;
    if v.len() != n {
        return None;
    }
    v.iter().map(|x| x.num().map(|f| f as f32)).collect()
}

/// `ZIPDecode`.
fn zip_decode(raw: &[u8], buf: &mut [u8]) -> Result<(), String> {
    let mut inf = super::super::inflate::Inflate::new();
    let mut out = Vec::with_capacity(buf.len());
    let (_, status) = inf.inflate(raw, &mut out, buf.len());
    use super::super::inflate::Status;
    buf[..out.len()].copy_from_slice(&out);
    match status {
        Status::StreamEnd | Status::Ok => {}
        Status::DataError => {
            buf[out.len()..].fill(0);
            return Err("Decoding error".into());
        }
        _ => {
            buf[out.len()..].fill(0);
            return Err("ZLib error".into());
        }
    }
    if out.len() != buf.len() {
        buf[out.len()..].fill(0);
        return Err(format!("Not enough data at scanline (short {} bytes)", buf.len() - out.len()));
    }
    Ok(())
}

/// `TIFFYCbCrToRGBInit` + `TIFFYCbCrtoRGB` of `tif_color.c` for 8-bit samples.
struct YccTables {
    cr_r: [i32; 256],
    cb_b: [i32; 256],
    cr_g: [i32; 256],
    cb_g: [i32; 256],
    y: [i32; 256],
}

impl YccTables {
    fn new(luma: [f32; 3], rbw: [f32; 6]) -> YccTables {
        const SHIFT: i32 = 16;
        const ONE_HALF: i32 = 1 << (SHIFT - 1);
        let fix = |x: f32| -> i32 { ((x as f64) * (1i64 << SHIFT) as f64 + 0.5) as i32 };
        let clamp = |f: f32, lo: f32, hi: f32| -> f32 {
            if !(f >= lo) {
                lo
            } else if f > hi {
                hi
            } else {
                f
            }
        };
        let code2v = |c: i32, rb: f32, rw: f32, cr: f32| -> f32 {
            ((c - rb as i32) as f32 * cr) / (if rw - rb != 0.0 { rw - rb } else { 1.0 })
        };
        let (lr, lg, lb) = (luma[0], luma[1], luma[2]);
        let f1 = 2.0 - 2.0 * lr;
        let d1 = fix(clamp(f1, 0.0, 2.0));
        let f2 = lr * f1 / lg;
        let d2 = -fix(clamp(f2, 0.0, 2.0));
        let f3 = 2.0 - 2.0 * lb;
        let d3 = fix(clamp(f3, 0.0, 2.0));
        let f4 = lb * f3 / lg;
        let d4 = -fix(clamp(f4, 0.0, 2.0));
        let mut t = YccTables { cr_r: [0; 256], cb_b: [0; 256], cr_g: [0; 256], cb_g: [0; 256], y: [0; 256] };
        for i in 0..256usize {
            let x = i as i32 - 128;
            let cr = clamp(code2v(x, rbw[4] - 128.0, rbw[5] - 128.0, 127.0), -128.0 * 32.0, 128.0 * 32.0) as i32;
            let cb = clamp(code2v(x, rbw[2] - 128.0, rbw[3] - 128.0, 127.0), -128.0 * 32.0, 128.0 * 32.0) as i32;
            t.cr_r[i] = (d1.wrapping_mul(cr).wrapping_add(ONE_HALF)) >> SHIFT;
            t.cb_b[i] = (d3.wrapping_mul(cb).wrapping_add(ONE_HALF)) >> SHIFT;
            t.cr_g[i] = d2.wrapping_mul(cr);
            t.cb_g[i] = d4.wrapping_mul(cb).wrapping_add(ONE_HALF);
            t.y[i] = clamp(code2v(x + 128, rbw[0], rbw[1], 255.0), -128.0 * 32.0, 128.0 * 32.0) as i32;
        }
        t
    }

    fn rgb(&self, y: u8, cb: u8, cr: u8) -> [u8; 3] {
        let (y, cb, cr) = (y as usize, cb as usize, cr as usize);
        let c = |i: i32| i.clamp(0, 255) as u8;
        [
            c(self.y[y] + self.cr_r[cr]),
            c(self.y[y] + ((self.cb_g[cb].wrapping_add(self.cr_g[cr])) >> 16)),
            c(self.y[y] + self.cb_b[cb]),
        ]
    }
}

/// `_decodeAsRGBA`: `TIFFRGBAImageGet` block by block for contiguous 8-bit YCbCr without
/// subsampling (`gtStripContig` + `putcontig8bitYCbCr11tile`).
fn decode_rgba(
    data: &[u8],
    d: &Dir,
    refbw: Option<[f32; 6]>,
    luma: [f32; 3],
    image: &mut Image,
    bits: usize,
    shuffle: super::super::unpack::UnpackFn,
) -> Result<(), Failure> {
    if bits != 32 {
        return Err(Failure::Code(BROKEN));
    }
    if d.tiled || d.planar != 1 || d.bps != 8 || d.spp != 3 || d.ycbcr_sub != (1, 1) {
        return Err(Failure::Raise(Error::NotImplemented("decoding this YCbCr TIFF layout through TIFFRGBAImage".into())));
    }
    if !codec_supported(d.compression)? {
        return Err(Failure::Code(BROKEN));
    }
    let rbw = refbw.unwrap_or([0.0, 255.0, 128.0, 255.0, 128.0, 255.0]);
    let tables = YccTables::new(luma, rbw);
    let (xsize, ysize) = (image.width, image.height);
    let rows_per_block = if d.rowsperstrip == u32::MAX { ysize } else { d.rowsperstrip as usize };
    let lib_rps = if d.rowsperstrip == u32::MAX { ysize.max(1) } else { (d.rowsperstrip as usize).max(1) };
    let scanline = d.scanline_size() as usize;
    let mut codec = match d.compression {
        5 => Codec::Lzw(super::lzw::Decoder::new()),
        _ => Codec::Other,
    };
    let mut raster = vec![0u8; xsize * 4 * rows_per_block.min(ysize).max(1)];
    let mut y = 0usize;
    while y < ysize {
        let rows = rows_per_block.min(ysize - y);
        let mut row = 0usize;
        while row < rows {
            let abs = y + row;
            let rowstoread = lib_rps - abs % lib_rps;
            let nrow = if row + rowstoread > rows { rows - row } else { rowstoread };
            let strip = abs / lib_rps;
            let strip_rows = (d.length as usize - (strip * lib_rps).min(d.length as usize)).min(lib_rps);
            let want = ((abs % lib_rps) + nrow) * scanline;
            let size = want.min(strip_rows * scanline);
            let mut buf = vec![0u8; size];
            match read_chunk_kind(data, d, &mut codec, strip, &mut buf, scanline) {
                Ok(()) | Err(ChunkErr::Decode) => {}
                Err(ChunkErr::Fill) => return Err(Failure::Code(BROKEN)),
            }
            let start = (abs % lib_rps) * scanline;
            for k in 0..nrow {
                let src = &buf[(start + k * scanline).min(buf.len())..];
                let dst = &mut raster[(row + k) * xsize * 4..(row + k + 1) * xsize * 4];
                for x in 0..xsize {
                    let p = src.get(3 * x..3 * x + 3).map(|p| [p[0], p[1], p[2]]).unwrap_or([0, 0, 0]);
                    let c = tables.rgb(p[0], p[1], p[2]);
                    dst[4 * x..4 * x + 4].copy_from_slice(&[c[0], c[1], c[2], 255]);
                }
            }
            row += nrow;
        }
        for k in 0..rows {
            let o = (y + k) * xsize * 4;
            shuffle(&mut image.data[o..o + xsize * 4], &raster[k * xsize * 4..(k + 1) * xsize * 4], xsize);
        }
        y += rows_per_block;
    }
    Ok(())
}


/// Whether libtiff of the oracle decodes a compression scheme (the others fail when a strip is
/// read; those that are not ported are reported as such).
fn codec_supported(c: u16) -> Result<bool, Failure> {
    match c {
        1 | 2 | 3 | 4 | 5 | 8 | 32771 | 32773 | 32946 => Ok(true),
        6 | 7 | 32809 | 34676 | 34677 | 34925 | 50000 | 50001 | 34712 | 32908 | 32909 | 32947 | 34661 | 34892 | 34887 => {
            Err(Failure::Raise(Error::NotImplemented(format!("decoding TIFF compression {}", c))))
        }
        _ => Ok(false),
    }
}

/// `ImagingLibTiffDecode` for the current frame of `ifd` into `image`.
pub fn decode(data: &[u8], ifd: &Ifd, setup: &Setup, image: &mut Image) -> Result<(), Failure> {
    // TIFFClientOpen reads the first directory; failing that, the decoder reports "broken"
    let first = if data.len() >= 8 {
        let le = &data[..2] == b"II";
        let r = Reader { data, le, big: data.get(2) == Some(&43) || data.get(3) == Some(&43) };
        if r.big {
            data.get(8..16).map(|b| r.u64(b)).unwrap_or(0)
        } else {
            r.u32(&data[4..8]) as u64
        }
    } else {
        0
    };
    if read_directory(data, first).is_err() {
        return Err(Failure::Code(BROKEN));
    }
    // TIFFSetSubDirectory(ifd offset): a failure ends decoding without an error code
    let d = match read_directory(data, ifd.offset) {
        Ok(d) => d,
        Err(_) => return Ok(()),
    };
    let (xsize, ysize) = (image.width, image.height);
    if d.width as usize != xsize || d.length as usize != ysize {
        return Err(Failure::Code(BROKEN));
    }
    let _ = setup;
    let mode = image.mode;
    let (shuffle, bits) = unpack::find(mode, &setup.rawmode)
        .ok_or_else(|| Failure::Raise(Error::Value("unknown raw mode for given image mode".into())))?;
    let ycbcr = d.photometric == 6;
    if ycbcr && d.compression == 7 && d.planar == 1 {
        return Err(Failure::Raise(Error::NotImplemented("decoding TIFF compression 7".into())));
    }
    if ycbcr {
        let refbw = ifd_rationals(ifd, 532, 6).map(|v| [v[0], v[1], v[2], v[3], v[4], v[5]]);
        let luma = ifd_rationals(ifd, 529, 3).map(|v| [v[0], v[1], v[2]]).unwrap_or([0.299, 0.587, 0.114]);
        return decode_rgba(data, &d, refbw, luma, image, bits, shuffle);
    }
    if !codec_supported(d.compression)? {
        // NotConfigured: reading the first strip fails
        return Err(Failure::Code(BROKEN));
    }
    if d.predictor != 1 {
        if super::predict::check(d.predictor, d.bps, d.sampleformat).is_err() {
            return Err(Failure::Code(BROKEN));
        }
    }
    // _pickUnpackers
    let mut unpackers: Vec<super::super::unpack::UnpackFn> = Vec::new();
    let planes = if d.planar == 2 && mode.bands() > 1 {
        if d.bps != 8 && d.bps != 16 {
            return Err(Failure::Code(BROKEN));
        }
        for name in if d.bps == 16 { ["R;16N", "G;16N", "B;16N", "A;16N"] } else { ["R", "G", "B", "A"] } {
            unpackers.push(unpack::find(super::super::Mode::RGBA, name).unwrap().0);
        }
        mode.bands()
    } else {
        unpackers.push(shuffle);
        1
    };
    let mut codec = match d.compression {
        5 => Codec::Lzw(super::lzw::Decoder::new()),
        2 | 3 | 4 | 32771 => {
            let mut p = super::fax::Params::new(d.compression, if d.tiled { d.tilewidth as usize } else { d.width as usize });
            p.group3_options = d.g3opts;
            p.group4_options = d.g4opts;
            p.fill_order = d.fillorder;
            let rowbytes = if d.tiled { d.tile_row_size() } else { d.scanline_size() } as usize;
            match super::fax::Decoder::new(&p, rowbytes) {
                Ok(dec) => Codec::Fax(Box::new(dec)),
                Err(_) => return Err(Failure::Code(BROKEN)),
            }
        }
        _ => Codec::Other,
    };
    let ps = mode.pixel_size();
    // the decoder's buffer: calloc'd for one row of the raw mode, grown without clearing
    let initial = (bits * xsize + 7) / 8;
    if d.tiled {
        let tile_bytes = d.tile_size() as usize;
        let row_bytes = d.tile_row_size() as usize;
        if tile_bytes == 0 || row_bytes == 0 || row_bytes > tile_bytes {
            return Err(Failure::Code(BROKEN));
        }
        let (tw, tl) = (d.tilewidth as usize, d.tilelength as usize);
        let unpacker_row = (tw * bits / planes + 7) / 8;
        if tile_bytes != unpacker_row * tl || unpacker_row > row_bytes {
            return Err(Failure::Code(BROKEN));
        }
        let mut buffer = vec![0u8; tile_bytes.max(initial)];
        let xpt = howmany(d.width as u64, tw as u64) as usize;
        let ypt = howmany(d.length as u64, tl as u64) as usize;
        let mut y = 0usize;
        while y < ysize {
            for plane in 0..planes {
                let mut x = 0usize;
                while x < xsize {
                    let mut tile = xpt * (y / tl) + x / tw;
                    if d.planar == 2 {
                        tile += xpt * ypt * plane;
                    }
                    if read_chunk(data, &d, &mut codec, tile, &mut buffer[..tile_bytes], row_bytes).is_err() {
                        return Err(Failure::Code(BROKEN));
                    }
                    let cw = tw.min(xsize - x);
                    let cl = tl.min(ysize - y);
                    for ty in 0..cl {
                        let o = ((ty + y) * xsize + x) * ps;
                        unpackers[plane](&mut image.data[o..o + cw * ps], &buffer[ty * row_bytes..], cw);
                    }
                    x += tw;
                }
            }
            y += tl;
        }
    } else {
        let rows_per_strip = if d.rowsperstrip_set { d.rowsperstrip as usize } else { ysize };
        let strip_size = d.strip_size() as usize;
        let unpacker_row = (xsize * bits / planes + 7) / 8;
        if strip_size > unpacker_row.saturating_mul(rows_per_strip) {
            return Err(Failure::Code(BROKEN));
        }
        let row_bytes = d.scanline_size() as usize;
        if row_bytes == 0 || unpacker_row > row_bytes {
            return Err(Failure::Code(BROKEN));
        }
        let mut buffer = vec![0u8; strip_size.max(initial)];
        let lib_rps = (d.rowsperstrip as usize).min(d.length as usize).max(1);
        let strips_per_plane = howmany(d.length as u64, lib_rps as u64) as usize;
        let mut y = 0usize;
        while y < ysize {
            for plane in 0..planes {
                let mut strip = y / lib_rps;
                if d.planar == 2 {
                    strip += plane * strips_per_plane;
                }
                // TIFFReadEncodedStripGetStripSize: the last strip of a plane is shorter
                let in_plane = strip % strips_per_plane.max(1);
                let rows = (d.length as usize - in_plane * lib_rps).min(lib_rps);
                let size = (d.vstrip_size(rows as u64) as usize).min(strip_size);
                if strip >= d.nstrips as usize {
                    return Err(Failure::Code(BROKEN));
                }
                if read_chunk(data, &d, &mut codec, strip, &mut buffer[..size], row_bytes).is_err() {
                    return Err(Failure::Code(BROKEN));
                }
                let n = rows_per_strip.min(ysize - y);
                for k in 0..n {
                    let o = (y + k) * xsize * ps;
                    let src = &buffer[(k * row_bytes).min(buffer.len())..];
                    if src.len() < unpacker_row {
                        break;
                    }
                    unpackers[plane](&mut image.data[o..o + xsize * ps], src, xsize);
                }
            }
            y += rows_per_strip;
        }
    }
    if planes > 3 && mode == super::super::Mode::RGBA && matches!(d.extrasamples.first(), Some(0) | Some(1)) {
        let (f, _) = unpack::find(super::super::Mode::RGBA, "RGBa").unwrap();
        for y in 0..ysize {
            let row = image.data[y * xsize * 4..(y + 1) * xsize * 4].to_vec();
            f(&mut image.data[y * xsize * 4..(y + 1) * xsize * 4], &row, xsize);
        }
    }
    Ok(())
}
