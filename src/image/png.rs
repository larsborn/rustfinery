//! PNG reader: a port of `PIL/PngImagePlugin.py` (`PngStream`, `PngImageFile._open`,
//! `load_read`, `load_end`) and of the PNG part of `libImaging/ZipDecode.c`.

use super::inflate::{Inflate, Status};
use super::open::{Opened, PyErr, PyResult, Reader};
use super::palette::{Palette, PaletteMode};
use super::{unpack, Image, InfoValue, Mode, Transparency};
use crate::error::{Error, Result};

pub const MAGIC: &[u8] = b"\x89PNG\r\n\x1a\n";
const MAXBLOCK: usize = 65536;
const MAX_TEXT_CHUNK: usize = 1 << 20;

pub fn accept(prefix: &[u8]) -> bool {
    prefix.starts_with(MAGIC)
}

fn i32be(s: &[u8], o: usize) -> PyResult<u32> {
    if s.len() < o + 4 {
        return Err(PyErr::Struct);
    }
    Ok(u32::from_be_bytes([s[o], s[o + 1], s[o + 2], s[o + 3]]))
}

fn i16be(s: &[u8], o: usize) -> PyResult<u32> {
    if s.len() < o + 2 {
        return Err(PyErr::Struct);
    }
    Ok(u16::from_be_bytes([s[o], s[o + 1]]) as u32)
}

fn is_cid(cid: &[u8]) -> bool {
    cid.len() >= 4 && cid[..4].iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_')
}

fn mode_for(bits: u8, color: u8) -> Option<(Mode, &'static str)> {
    Some(match (bits, color) {
        (1, 0) => (Mode::One, "1"),
        (2, 0) => (Mode::L, "L;2"),
        (4, 0) => (Mode::L, "L;4"),
        (8, 0) => (Mode::L, "L"),
        (16, 0) => (Mode::I16, "I;16B"),
        (8, 2) => (Mode::RGB, "RGB"),
        (16, 2) => (Mode::RGB, "RGB;16B"),
        (1, 3) => (Mode::P, "P;1"),
        (2, 3) => (Mode::P, "P;2"),
        (4, 3) => (Mode::P, "P;4"),
        (8, 3) => (Mode::P, "P"),
        (8, 4) => (Mode::LA, "LA"),
        (16, 4) => (Mode::RGBA, "LA;16B"),
        (8, 6) => (Mode::RGBA, "RGBA"),
        (16, 6) => (Mode::RGBA, "RGBA;16B"),
        _ => return None,
    })
}

/// zlib.decompressobj().decompress(s, MAX_TEXT_CHUNK) with the unconsumed-tail check.
enum TextZ {
    Ok(Vec<u8>),
    TooLarge,
    ZlibError,
}

fn safe_zlib_decompress(s: &[u8]) -> TextZ {
    let mut z = Inflate::new();
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let room = MAX_TEXT_CHUNK - out.len();
        let (n, st) = z.inflate(&s[pos..], &mut out, room);
        pos += n;
        match st {
            Status::StreamEnd => return TextZ::Ok(out),
            Status::DataError => return TextZ::ZlibError,
            Status::NeedDict => return TextZ::ZlibError,
            _ => {}
        }
        if out.len() >= MAX_TEXT_CHUNK {
            if pos < s.len() {
                return TextZ::TooLarge;
            }
            return TextZ::Ok(out);
        }
        if pos >= s.len() || n == 0 && st == Status::BufError {
            // an incomplete stream: decompressobj returns what it has without an error
            return TextZ::Ok(out);
        }
    }
}

/// Image state that `PngStream` collects.
#[derive(Clone, Default)]
struct Stream {
    size: (u32, u32),
    mode: Option<Mode>,
    rawmode: &'static str,
    interlace: bool,
    palette: Option<Vec<u8>>,
    transparency: Option<Transparency>,
    icc_profile: Option<Option<Vec<u8>>>,
    exif: Option<Vec<u8>>,
    tile: Option<Tile>,
    n_frames: Option<u32>,
    seq_num: Option<u32>,
    bbox: Option<(u32, u32, u32, u32)>,
    default_image: bool,
    text_memory: usize,
}

#[derive(Clone, Copy)]
struct Tile {
    bbox: (u32, u32, u32, u32),
    pos: usize,
}

/// What a chunk handler did.
enum Handled {
    Data,
    /// `EOFError` (IDAT, IEND, fdAT): the handler stopped the header loop.
    Eof,
    /// `AttributeError`: no handler for this chunk type.
    Unknown,
}

impl Stream {
    fn call(&mut self, r: &mut Reader, cid: &[u8], pos: usize, length: usize) -> PyResult<Handled> {
        match cid {
            b"IHDR" => {
                let s = r.safe_read(length)?;
                if length < 13 {
                    return Err(PyErr::Value("Truncated IHDR chunk".into()));
                }
                self.size = (i32be(s, 0)?, i32be(s, 4)?);
                if let Some((m, raw)) = mode_for(s[8], s[9]) {
                    self.mode = Some(m);
                    self.rawmode = raw;
                }
                if s[12] != 0 {
                    self.interlace = true;
                }
                if s[11] != 0 {
                    return Err(PyErr::Syntax("unknown filter category".into()));
                }
                Ok(Handled::Data)
            }
            b"IDAT" => {
                self.chunk_idat(pos);
                Ok(Handled::Eof)
            }
            b"IEND" => Ok(Handled::Eof),
            b"PLTE" => {
                let s = r.safe_read(length)?;
                if self.mode == Some(Mode::P) {
                    self.palette = Some(s.to_vec());
                }
                Ok(Handled::Data)
            }
            b"tRNS" => {
                let s = r.safe_read(length)?;
                match self.mode {
                    Some(Mode::P) => {
                        if simple_palette(s) {
                            if let Some(i) = s.iter().position(|&b| b == 0) {
                                self.transparency = Some(Transparency::Index(i as u32));
                            }
                        } else {
                            self.transparency = Some(Transparency::Bytes(s.to_vec()));
                        }
                    }
                    Some(m @ (Mode::One | Mode::L | Mode::I16 | Mode::RGB)) => {
                        if length < if m == Mode::RGB { 6 } else { 2 } {
                            return Err(PyErr::Value("Truncated tRNS chunk".into()));
                        }
                        self.transparency = Some(match m {
                            Mode::One => Transparency::Index(if i16be(s, 0)? != 0 { 255 } else { 0 }),
                            Mode::RGB => Transparency::Rgb(i16be(s, 0)?, i16be(s, 2)?, i16be(s, 4)?),
                            _ => Transparency::Index(i16be(s, 0)?),
                        });
                    }
                    _ => {}
                }
                Ok(Handled::Data)
            }
            b"gAMA" | b"cHRM" | b"sRGB" | b"pHYs" => {
                r.safe_read(length)?;
                let need = match cid {
                    b"gAMA" => 4,
                    b"cHRM" => 32,
                    b"sRGB" => 1,
                    _ => 9,
                };
                if length < need {
                    let name = std::str::from_utf8(cid).unwrap_or("");
                    return Err(PyErr::Value(format!("Truncated {} chunk", name)));
                }
                Ok(Handled::Data)
            }
            b"iCCP" => {
                let s = r.safe_read(length)?;
                let i = s.iter().position(|&b| b == 0).map(|i| i as isize).unwrap_or(-1);
                let at = (i + 1) as usize;
                let comp = *s.get(at).ok_or(PyErr::Index)?;
                if comp != 0 {
                    return Err(PyErr::Syntax(format!(
                        "Unknown compression method {} in iCCP chunk",
                        comp
                    )));
                }
                let rest = s.get(at + 1..).unwrap_or(&[]);
                self.icc_profile = Some(match safe_zlib_decompress(rest) {
                    TextZ::Ok(v) => Some(v),
                    TextZ::TooLarge => {
                        return Err(PyErr::Value(
                            "Decompressed data too large for PngImagePlugin.MAX_TEXT_CHUNK".into(),
                        ))
                    }
                    TextZ::ZlibError => None,
                });
                Ok(Handled::Data)
            }
            b"tEXt" => {
                let s = r.safe_read(length)?;
                let (k, v) = match s.iter().position(|&b| b == 0) {
                    Some(i) => (&s[..i], &s[i + 1..]),
                    None => (s, &[][..]),
                };
                if !k.is_empty() {
                    if k == b"exif" {
                        self.exif = Some(v.to_vec());
                    }
                    self.check_text_memory(v.len())?;
                }
                Ok(Handled::Data)
            }
            b"zTXt" => {
                let s = r.safe_read(length)?;
                let (k, v) = match s.iter().position(|&b| b == 0) {
                    Some(i) => (&s[..i], &s[i + 1..]),
                    None => (s, &[][..]),
                };
                let comp = v.first().copied().unwrap_or(0);
                if comp != 0 {
                    return Err(PyErr::Syntax(format!(
                        "Unknown compression method {} in zTXt chunk",
                        comp
                    )));
                }
                let text = match safe_zlib_decompress(v.get(1..).unwrap_or(&[])) {
                    TextZ::Ok(t) => t,
                    TextZ::TooLarge => {
                        return Err(PyErr::Value(
                            "Decompressed data too large for PngImagePlugin.MAX_TEXT_CHUNK".into(),
                        ))
                    }
                    TextZ::ZlibError => Vec::new(),
                };
                if !k.is_empty() {
                    if k == b"exif" {
                        self.exif = None;
                    }
                    self.check_text_memory(text.len())?;
                }
                Ok(Handled::Data)
            }
            b"iTXt" => {
                let s = r.safe_read(length)?;
                self.chunk_itxt(s)?;
                Ok(Handled::Data)
            }
            b"eXIf" => {
                let s = r.safe_read(length)?;
                let mut e = b"Exif\x00\x00".to_vec();
                e.extend_from_slice(s);
                self.exif = Some(e);
                Ok(Handled::Data)
            }
            b"acTL" => {
                let s = r.safe_read(length)?;
                if length < 8 {
                    return Err(PyErr::Value("APNG contains truncated acTL chunk".into()));
                }
                if self.n_frames.is_some() {
                    self.n_frames = None;
                    return Ok(Handled::Data);
                }
                let n = i32be(s, 0)?;
                if n == 0 || n > 0x8000_0000 {
                    return Ok(Handled::Data);
                }
                self.n_frames = Some(n);
                Ok(Handled::Data)
            }
            b"fcTL" => {
                let s = r.safe_read(length)?;
                if length < 26 {
                    return Err(PyErr::Value("APNG contains truncated fcTL chunk".into()));
                }
                let seq = i32be(s, 0)?;
                if (self.seq_num.is_none() && seq != 0)
                    || (self.seq_num.is_some() && Some(seq.wrapping_sub(1)) != self.seq_num)
                {
                    return Err(PyErr::Syntax("APNG contains frame sequence errors".into()));
                }
                self.seq_num = Some(seq);
                let (w, h) = (i32be(s, 4)? as u64, i32be(s, 8)? as u64);
                let (px, py) = (i32be(s, 12)? as u64, i32be(s, 16)? as u64);
                if px + w > self.size.0 as u64 || py + h > self.size.1 as u64 {
                    return Err(PyErr::Syntax("APNG contains invalid frames".into()));
                }
                self.bbox = Some((px as u32, py as u32, (px + w) as u32, (py + h) as u32));
                Ok(Handled::Data)
            }
            b"fdAT" => {
                if length < 4 {
                    return Err(PyErr::Value("APNG contains truncated fDAT chunk".into()));
                }
                let s = r.safe_read(4)?;
                let seq = i32be(s, 0)?;
                if self.seq_num.map(|v| v as u64 + 1) != Some(seq as u64) {
                    return Err(PyErr::Syntax("APNG contains frame sequence errors".into()));
                }
                self.seq_num = Some(seq);
                self.chunk_idat(pos + 4);
                Ok(Handled::Eof)
            }
            _ => Ok(Handled::Unknown),
        }
    }

    fn chunk_idat(&mut self, pos: usize) {
        let bbox = match self.bbox {
            Some(b) => b,
            None => {
                if self.n_frames.is_some() {
                    self.default_image = true;
                }
                (0, 0, self.size.0, self.size.1)
            }
        };
        self.tile = Some(Tile { bbox, pos });
    }

    fn check_text_memory(&mut self, n: usize) -> PyResult<()> {
        self.text_memory += n;
        if self.text_memory > 64 * MAX_TEXT_CHUNK {
            return Err(PyErr::Value(format!(
                "Too much memory used in text chunks: {}>MAX_TEXT_MEMORY",
                self.text_memory
            )));
        }
        Ok(())
    }

    fn chunk_itxt(&mut self, s: &[u8]) -> PyResult<()> {
        let i = match s.iter().position(|&b| b == 0) {
            Some(i) => i,
            None => return Ok(()),
        };
        let r = &s[i + 1..];
        if r.len() < 2 {
            return Ok(());
        }
        let (cf, cm, r) = (r[0], r[1], &r[2..]);
        let a = match r.iter().position(|&b| b == 0) {
            Some(a) => a,
            None => return Ok(()),
        };
        let b = match r[a + 1..].iter().position(|&b| b == 0) {
            Some(b) => a + 1 + b,
            None => return Ok(()),
        };
        let (lang, tk) = (&r[..a], &r[a + 1..b]);
        let mut v = r[b + 1..].to_vec();
        if cf != 0 {
            if cm != 0 {
                return Ok(());
            }
            match safe_zlib_decompress(&v) {
                TextZ::Ok(t) => v = t,
                TextZ::TooLarge => {
                    return Err(PyErr::Value(
                        "Decompressed data too large for PngImagePlugin.MAX_TEXT_CHUNK".into(),
                    ))
                }
                TextZ::ZlibError => return Ok(()),
            }
        }
        if std::str::from_utf8(lang).is_err() || std::str::from_utf8(tk).is_err() {
            return Ok(());
        }
        match std::str::from_utf8(&v) {
            Ok(t) => self.check_text_memory(t.chars().count()),
            Err(_) => Ok(()),
        }
    }
}

/// `re.compile(b"^\xff*\x00\xff*$").match`; `$` also matches before a final newline.
fn simple_palette(s: &[u8]) -> bool {
    let t = if s.last() == Some(&b'\n') { &s[..s.len() - 1] } else { s };
    let check = |t: &[u8]| t.iter().filter(|&&b| b == 0).count() == 1 && t.iter().all(|&b| b == 0 || b == 0xff);
    check(s) || check(t)
}

/// `ChunkStream.read` on a fresh chunk header.
fn read_chunk(r: &mut Reader) -> PyResult<(Vec<u8>, usize, usize)> {
    let s = r.read(8);
    let cid = s.get(4..).unwrap_or(&[]).to_vec();
    let pos = r.tell();
    let length = i32be(s, 0)? as usize;
    if !is_cid(&cid) {
        return Err(PyErr::Syntax(format!("broken PNG file (chunk {:?})", cid)));
    }
    Ok((cid, pos, length))
}

/// `ChunkStream.crc`.
fn check_crc(r: &mut Reader, cid: &[u8], data: &[u8]) -> PyResult<()> {
    let mut h = crc32fast::Hasher::new();
    h.update(cid);
    h.update(data);
    let crc1 = h.finalize();
    let s = r.read(4);
    if s.len() < 4 {
        return Err(PyErr::Syntax("broken PNG file (incomplete checksum)".into()));
    }
    let crc2 = u32::from_be_bytes([s[0], s[1], s[2], s[3]]);
    if crc1 != crc2 {
        return Err(PyErr::Syntax("broken PNG file (bad header checksum)".into()));
    }
    Ok(())
}

pub fn open(data: &[u8]) -> PyResult<Opened<'_>> {
    let mut r = Reader::new(data);
    if !accept(r.read(8)) {
        return Err(PyErr::Syntax("not a PNG file".into()));
    }
    let mut st = Stream::default();
    let (mut cid, mut length);
    loop {
        let (c, pos, l) = read_chunk(&mut r)?;
        cid = c;
        length = l;
        let before = r.tell();
        match st.call(&mut r, &cid, pos, length)? {
            Handled::Eof => break,
            Handled::Data => {
                let end = r.tell();
                let s = &data[before.min(data.len())..end.min(data.len())];
                check_crc(&mut r, &cid, s)?;
            }
            Handled::Unknown => {
                let s = r.safe_read(length)?;
                check_crc(&mut r, &cid, s)?;
            }
        }
    }
    let mode = st
        .mode
        .ok_or_else(|| PyErr::Syntax("not identified by this driver".into()))?;
    let (w, h) = st.size;
    if w == 0 || h == 0 || w > i32::MAX as u32 || h > i32::MAX as u32 {
        // ImageFile requires a positive size (i32 reads are unsigned and can exceed C int)
        if w == 0 || h == 0 {
            return Err(PyErr::Syntax("not identified by this driver".into()));
        }
    }
    let prepare_idat = if cid == b"fdAT" {
        length.saturating_sub(4)
    } else {
        length
    };
    let pos_after = r.tell();
    let palette = st.palette.clone();
    Ok(Opened {
        width: w as usize,
        height: h as usize,
        load: Box::new(move || load(data, st, mode, palette, prepare_idat, pos_after)),
    })
}

fn load(
    data: &[u8],
    mut st: Stream,
    mode: Mode,
    palette: Option<Vec<u8>>,
    prepare_idat: usize,
    _pos: usize,
) -> Result<Image> {
    let tile = match st.tile {
        Some(t) => t,
        None => return Err(Error::Io("cannot load this image".into())),
    };
    let (w, h) = (st.size.0 as usize, st.size.1 as usize);
    if w > i32::MAX as usize || h > i32::MAX as usize {
        return Err(Error::Value("invalid image size".into()));
    }
    let mut image = Image::new(mode, w, h);
    image.palette = None;
    if mode == Mode::P {
        // ImagePalette.raw("RGB", data) loaded through putpalette; without PLTE Pillow keeps
        // the default palette of a new "P" image (all black, 256 entries? see load())
        image.palette = Some(match &palette {
            Some(p) if p.len() / 3 > 256 => return Err(Error::Value("invalid palette size".into())),
            Some(p) => Palette::from_raw(PaletteMode::Rgb, p, 3),
            None => Palette::new(PaletteMode::Rgb),
        });
    }
    let (x0, y0, x1, y1) = tile.bbox;
    let (x0, y0, x1, y1) = (x0 as usize, y0 as usize, x1 as usize, y1 as usize);
    if x1 <= x0 || y1 <= y0 || x1 > w || y1 > h {
        return Err(Error::Value("tile cannot extend outside image".into()));
    }
    let (unpacker, bits) = unpack::find(mode, st.rawmode).ok_or_else(|| Error::Value("unknown raw mode".into()))?;
    let mut r = Reader::new(data);
    r.seek(tile.pos);
    let mut dec = ZipDecoder::new(x1 - x0, y1 - y0, x0, y0, bits, st.interlace, unpacker);
    let mut idat = prepare_idat;
    let err_code;
    loop {
        // load_read(MAXBLOCK)
        let mut chunk_end = false;
        while idat == 0 {
            r.read(4);
            let (cid, pos, length) = match read_chunk(&mut r) {
                Ok(x) => x,
                Err(PyErr::Struct) | Err(PyErr::Index) => {
                    return Err(Error::Io("image file is truncated".into()));
                }
                Err(e) => return Err(e.into_error()),
            };
            if cid != b"IDAT" && cid != b"DDAT" && cid != b"fdAT" {
                r.seek(pos);
                r.pos -= 8;
                chunk_end = true;
                break;
            }
            if cid == b"fdAT" {
                match st.call(&mut r, &cid, pos, length) {
                    Ok(_) | Err(PyErr::Eof(_)) => {}
                    Err(e) => return Err(e.into_error()),
                }
                idat = length.saturating_sub(4);
            } else {
                idat = length;
            }
        }
        let s: &[u8] = if chunk_end {
            &[]
        } else {
            let n = MAXBLOCK.min(idat);
            idat -= n;
            r.read(n)
        };
        if s.is_empty() {
            return Err(Error::Io("image file is truncated (0 bytes not processed)".into()));
        }
        match dec.decode(&mut image, s) {
            Progress::More => continue,
            Progress::Done(code) => {
                err_code = code;
                break;
            }
        }
    }
    // load_end
    if idat != 0 {
        r.read(idat);
    }
    let tail: Result<()> = (|| {
        loop {
            r.read(4);
            let (cid, pos, length) = match read_chunk(&mut r) {
                Ok(x) => x,
                Err(_) => break,
            };
            if cid == b"IEND" {
                break;
            }
            if cid == b"fcTL" && st.n_frames.map(|n| n > 1 || st.default_image).unwrap_or(false) {
                let n = st.n_frames.unwrap_or(1) + st.default_image as u32;
                if n > 1 {
                    break;
                }
            }
            match st.call(&mut r, &cid, pos, length) {
                Ok(Handled::Data) => {}
                Ok(Handled::Eof) | Err(PyErr::Eof(_)) => {
                    let l = if cid == b"fdAT" {
                        length.saturating_sub(4)
                    } else {
                        length
                    };
                    r.safe_read(l).map_err(PyErr::into_error)?;
                }
                Ok(Handled::Unknown) => {
                    r.safe_read(length).map_err(PyErr::into_error)?;
                }
                Err(e) => return Err(e.into_error()),
            }
        }
        if err_code < 0 {
            return Err(Error::Io("broken data stream when reading image file".into()));
        }
        Ok(())
    })();
    image.transparency = st.transparency.clone();
    image.format = Some("PNG");
    match (mode, &palette) {
        (Mode::P, Some(p)) => image.info_set(super::save::PY_PALETTE, InfoValue::Bytes(p.clone())),
        (Mode::P, None) => image.info_set(super::save::PY_NO_PALETTE, InfoValue::Int(1)),
        _ => {}
    }
    if let Some(Some(icc)) = &st.icc_profile {
        image.info_set("icc_profile", InfoValue::Bytes(icc.clone()));
    }
    if let Some(e) = &st.exif {
        image.info_set("exif", InfoValue::Bytes(e.clone()));
    }
    if st.interlace {
        image.info_set("interlace", InfoValue::Int(1));
    }
    if let Err(e) = tail {
        // ImageFile.load cleared the tile before this error: a second load returns the pixels
        super::open::set_partial(image);
        return Err(e);
    }
    let _ = &mut st;
    Ok(image)
}

enum Progress {
    More,
    Done(i32),
}

const OFFSET: [usize; 7] = [7, 3, 3, 1, 1, 0, 0];
const STARTING_COL: [usize; 7] = [0, 4, 0, 2, 0, 1, 0];
const STARTING_ROW: [usize; 7] = [0, 0, 4, 0, 2, 0, 1];
const COL_INCREMENT: [usize; 7] = [8, 8, 4, 4, 2, 2, 1];
const ROW_INCREMENT: [usize; 7] = [8, 8, 8, 4, 4, 2, 2];

/// `ImagingZipDecode` in PNG mode.
struct ZipDecoder {
    z: Inflate,
    xsize: usize,
    ysize: usize,
    xoff: usize,
    yoff: usize,
    bits: usize,
    bytes: usize,
    interlaced: bool,
    pass: usize,
    y: usize,
    buffer: Vec<u8>,
    previous: Vec<u8>,
    last_output: usize,
    shuffle: unpack::UnpackFn,
}

impl ZipDecoder {
    fn new(
        xsize: usize,
        ysize: usize,
        xoff: usize,
        yoff: usize,
        bits: usize,
        interlaced: bool,
        shuffle: unpack::UnpackFn,
    ) -> Self {
        let bytes = (bits * xsize + 7) / 8;
        ZipDecoder {
            z: Inflate::new(),
            xsize,
            ysize,
            xoff,
            yoff,
            bits,
            bytes,
            interlaced,
            pass: 0,
            y: 0,
            buffer: vec![0; bytes + 1],
            previous: vec![0; bytes + 1],
            last_output: 0,
            shuffle,
        }
    }

    fn row_len(&self, pass: usize) -> usize {
        let n = (self.xsize + OFFSET[pass]) / COL_INCREMENT[pass];
        (n * self.bits + 7) / 8
    }

    fn decode(&mut self, im: &mut Image, buf: &[u8]) -> Progress {
        let mut row_len = if self.interlaced {
            self.row_len(self.pass)
        } else {
            self.bytes
        };
        let mut pos = 0;
        let ps = im.mode.pixel_size();
        while pos < buf.len() {
            let want = row_len + 1 - self.last_output;
            let mut out = Vec::with_capacity(want);
            let (n_in, err) = self.z.inflate(&buf[pos..], &mut out, want);
            pos += n_in;
            let lo = self.last_output;
            self.buffer[lo..lo + out.len()].copy_from_slice(&out);
            if err.is_error() {
                return Progress::Done(-2);
            }
            let n = lo + out.len();
            if n < row_len + 1 {
                self.last_output = n;
                break;
            }
            let bpp = (self.bits + 7) / 8;
            let b = &mut self.buffer;
            let p = &self.previous;
            match b[0] {
                0 => {}
                1 => {
                    for i in bpp + 1..=row_len {
                        b[i] = b[i].wrapping_add(b[i - bpp]);
                    }
                }
                2 => {
                    for i in 1..=row_len {
                        b[i] = b[i].wrapping_add(p[i]);
                    }
                }
                3 => {
                    let mut i = 1;
                    while i <= bpp && i <= row_len {
                        b[i] = b[i].wrapping_add(p[i] / 2);
                        i += 1;
                    }
                    while i <= row_len {
                        b[i] = b[i].wrapping_add(((b[i - bpp] as u32 + p[i] as u32) / 2) as u8);
                        i += 1;
                    }
                }
                4 => {
                    let mut i = 1;
                    while i <= bpp && i <= row_len {
                        b[i] = b[i].wrapping_add(p[i]);
                        i += 1;
                    }
                    while i <= row_len {
                        let a = b[i - bpp] as i32;
                        let bb = p[i] as i32;
                        let c = p[i - bpp] as i32;
                        let pa = (bb - c).abs();
                        let pb = (a - c).abs();
                        let pc = (a + bb - 2 * c).abs();
                        let v = if pa <= pb && pa <= pc {
                            a
                        } else if pb <= pc {
                            bb
                        } else {
                            c
                        };
                        b[i] = b[i].wrapping_add(v as u8);
                        i += 1;
                    }
                }
                _ => return Progress::Done(-9),
            }
            if self.interlaced {
                let mut col = STARTING_COL[self.pass];
                let w = im.width;
                let y = self.y;
                if self.bits >= 8 {
                    let step = (self.bits + 7) / 8;
                    let mut i = 0;
                    while i < row_len {
                        let o = (y * w + col) * ps;
                        (self.shuffle)(&mut im.data[o..o + ps], &self.buffer[1 + i..], 1);
                        col += COL_INCREMENT[self.pass];
                        i += step;
                    }
                } else {
                    let row_bits = ((self.xsize + OFFSET[self.pass]) / COL_INCREMENT[self.pass]) * self.bits;
                    let mut i = 0;
                    while i < row_bits {
                        let byte = self.buffer[1 + i / 8] << (i % 8);
                        let o = (y * w + col) * ps;
                        (self.shuffle)(&mut im.data[o..o + ps], &[byte], 1);
                        col += COL_INCREMENT[self.pass];
                        i += self.bits;
                    }
                }
                self.y += ROW_INCREMENT[self.pass];
                while self.y >= self.ysize || row_len == 0 {
                    self.pass += 1;
                    if self.pass == 7 {
                        self.y = self.ysize;
                        break;
                    }
                    self.y = STARTING_ROW[self.pass];
                    row_len = self.row_len(self.pass);
                    for v in self.buffer.iter_mut() {
                        *v = 0;
                    }
                }
            } else {
                let w = im.width;
                let o = ((self.y + self.yoff) * w + self.xoff) * ps;
                let end = o + self.xsize * ps;
                (self.shuffle)(&mut im.data[o..end], &self.buffer[1..], self.xsize);
                self.y += 1;
            }
            self.last_output = 0;
            if self.y >= self.ysize || err == Status::StreamEnd {
                return Progress::Done(0);
            }
            std::mem::swap(&mut self.buffer, &mut self.previous);
        }
        Progress::More
    }
}
