//! GIF reader (first frame): a port of `PIL/GifImagePlugin.py` (`_open`, `_seek(0)`,
//! `load_prepare`) and of `libImaging/GifDecode.c`.

use super::open::{bomb_check, Opened, PyErr, PyResult, Reader};
use super::palette::{Palette, PaletteMode};
use super::{Image, InfoValue, Mode, Transparency};
use crate::error::{Error, Result};

pub fn accept(prefix: &[u8]) -> bool {
    prefix.starts_with(b"GIF87a") || prefix.starts_with(b"GIF89a")
}

fn i16(s: &[u8], o: usize) -> PyResult<usize> {
    s.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize).ok_or(PyErr::Struct)
}

/// `GifImageFile.data`: the next data sub-block, `None` at a terminator or at the end.
fn sub_block<'a>(r: &mut Reader<'a>) -> Option<&'a [u8]> {
    let s = r.read(1);
    if !s.is_empty() && s[0] != 0 {
        Some(r.read(s[0] as usize))
    } else {
        None
    }
}

/// `_is_palette_needed`; IndexError for a palette whose length is not a multiple of 3.
fn palette_needed(p: &[u8]) -> PyResult<bool> {
    let mut i = 0;
    while i < p.len() {
        let (a, b, c) = (p[i], *p.get(i + 1).ok_or(PyErr::Index)?, *p.get(i + 2).ok_or(PyErr::Index)?);
        if !(i / 3 == a as usize && a == b && b == c) {
            return Ok(true);
        }
        i += 3;
    }
    Ok(false)
}

pub struct Gif {
    width: usize,
    height: usize,
    palette: Option<Vec<u8>>,
    transparency: Option<u8>,
    tile: (usize, usize, usize, usize),
    offset: usize,
    bits: u8,
    interlace: bool,
    info: Vec<(String, InfoValue)>,
}

pub fn open(data: &[u8]) -> PyResult<Opened<'_>> {
    let mut r = Reader::new(data);
    let s = r.read(13);
    if !accept(s) {
        return Err(PyErr::Syntax("not a GIF file".into()));
    }
    let mut info: Vec<(String, InfoValue)> = vec![("version".into(), InfoValue::Bytes(s[..6].to_vec()))];
    let (mut width, mut height) = (i16(s, 6)?, i16(s, 8)?);
    let flags = *s.get(10).ok_or(PyErr::Index)?;
    let bits = (flags & 7) + 1;
    let mut global_palette = None;
    if flags & 128 != 0 {
        info.push(("background".into(), InfoValue::Int(*s.get(11).ok_or(PyErr::Index)? as i64)));
        let p = r.read(3 << bits);
        if palette_needed(p)? {
            global_palette = Some(p.to_vec());
        }
    }
    // _seek(0)
    let first = r.read(1);
    if first.is_empty() || first == b";" {
        return Err(PyErr::Eof("no more images in GIF file".into()));
    }
    let mut s: Vec<u8> = first.to_vec();
    let mut frame_palette: Option<Option<Vec<u8>>> = None;
    let mut transparency = None;
    let mut interlace = None;
    let mut tile = (0, 0, 0, 0);
    let mut lzw_bits = 0u8;
    let mut offset = 0;
    let mut comment: Vec<u8> = Vec::new();
    let mut has_comment = false;
    let mut duration = None;
    let mut extension = None;
    loop {
        if s.is_empty() {
            s = r.read(1).to_vec();
        }
        if s.is_empty() || s == b";" {
            break;
        } else if s == b"!" {
            let label = r.read(1);
            let mut block = sub_block(&mut r);
            let l = *label.first().ok_or(PyErr::Index)?;
            if l == 249 && block.is_some() {
                let b = block.unwrap();
                let flags = *b.first().ok_or(PyErr::Index)?;
                if flags & 1 != 0 {
                    transparency = Some(*b.get(3).ok_or(PyErr::Index)?);
                }
                duration = Some(i16(b, 1)? as i64 * 10);
            } else if l == 254 {
                if block.map(|b| !b.is_empty()).unwrap_or(false) && has_comment {
                    comment.push(b'\n');
                }
                while let Some(b) = block {
                    if b.is_empty() {
                        break;
                    }
                    comment.extend_from_slice(b);
                    has_comment = true;
                    block = sub_block(&mut r);
                }
                s.clear();
                continue;
            } else if l == 255 && block.is_some() {
                let b = block.unwrap();
                extension = Some((b.to_vec(), r.tell()));
                if b.starts_with(b"NETSCAPE2.0") {
                    if let Some(b2) = sub_block(&mut r) {
                        if b2.len() >= 3 && b2[0] == 1 {
                            info.push(("loop".into(), InfoValue::Int(i16(b2, 1)? as i64)));
                        }
                    }
                }
            }
            while sub_block(&mut r).map(|b| !b.is_empty()).unwrap_or(false) {}
        } else if s == b"," {
            let d = r.read(9);
            let (x0, y0) = (i16(d, 0)?, i16(d, 2)?);
            let (x1, y1) = (x0 + i16(d, 4)?, y0 + i16(d, 6)?);
            if x1 > width || y1 > height {
                let size = (x1.max(width), y1.max(height));
                bomb_check(size.0, size.1).map_err(|e| PyErr::Value(e.message().to_string()))?;
                width = size.0;
                height = size.1;
            }
            tile = (x0, y0, x1, y1);
            let flags = *d.get(8).ok_or(PyErr::Index)?;
            interlace = Some(flags & 64 != 0);
            if flags & 128 != 0 {
                let bits = (flags & 7) + 1;
                let p = r.read(3 << bits);
                frame_palette = Some(if palette_needed(p)? { Some(p.to_vec()) } else { None });
            }
            lzw_bits = *r.read(1).first().ok_or(PyErr::Index)?;
            offset = r.tell();
            break;
        }
        s.clear();
    }
    let interlace = interlace.ok_or_else(|| PyErr::Eof("image not found in GIF frame".into()))?;
    let palette = match frame_palette {
        Some(Some(p)) => Some(p),
        Some(None) => None,
        None => global_palette,
    };
    if let Some(t) = transparency {
        info.push(("transparency".into(), InfoValue::Int(t as i64)));
    }
    if has_comment {
        info.push(("comment".into(), InfoValue::Bytes(comment)));
    }
    if let Some(d) = duration {
        info.push(("duration".into(), InfoValue::Int(d)));
    }
    if let Some((b, pos)) = extension {
        info.push(("extension".into(), InfoValue::Bytes(b)));
        let _ = pos;
    }
    let gif = Gif { width, height, palette, transparency, tile, offset, bits: lzw_bits, interlace, info };
    Ok(Opened { width, height, load: Box::new(move || gif.load(data)) })
}

impl Gif {
    fn load(self, data: &[u8]) -> Result<Image> {
        let mode = if self.palette.is_some() { Mode::P } else { Mode::L };
        let mut image = Image::new(mode, self.width, self.height);
        image.palette = None;
        if let Some(t) = self.transparency {
            image.data.iter_mut().for_each(|v| *v = t);
        }
        if let Some(p) = &self.palette {
            if p.len() / 3 > 256 {
                return Err(Error::Value("invalid palette size".into()));
            }
            image.palette = Some(Palette::from_raw(PaletteMode::Rgb, p, 3));
        }
        let (x0, y0, x1, y1) = self.tile;
        if x1 <= x0 || y1 <= y0 || x1 > self.width || y1 > self.height {
            return Err(Error::Value("tile cannot extend outside image".into()));
        }
        let result = decode(&mut image, data, self.offset, self.tile, self.bits, self.interlace);
        image.format = Some("GIF");
        if let Some(p) = &self.palette {
            image.info_set(super::save::PY_PALETTE, InfoValue::Bytes(p.clone()));
        }
        for (k, v) in self.info {
            if k == "transparency" {
                if let InfoValue::Int(t) = v {
                    image.transparency = Some(Transparency::Index(t as u32));
                }
            } else {
                image.info_set(&k, v);
            }
        }
        match result {
            Err(Error::Io(m)) if !m.starts_with("image file is truncated") => {
                // the decoder failed (not the read loop): ImageFile.load cleared the tile list
                super::open::set_partial(image);
                Err(Error::Io(m))
            }
            Err(e) => Err(e),
            Ok(()) => Ok(image),
        }
    }
}

/// `ImagingGifDecode` fed with all data after `offset`; the end of the data before the image is
/// complete is the "image file is truncated" error of `ImageFile.load`.
fn decode(im: &mut Image, data: &[u8], offset: usize, tile: (usize, usize, usize, usize), bits: u8, interlace: bool) -> Result<()> {
    const TABLE: usize = 4096;
    let truncated = || Error::Io("image file is truncated".into());
    let broken = || Error::Io("broken data stream when reading image file".into());
    if bits > 12 {
        return Err(Error::Io("decoder error -8 when reading image file".into()));
    }
    let src = if offset <= data.len() { &data[offset..] } else { &[][..] };
    let (xoff, yoff) = (tile.0, tile.1);
    let (xsize, ysize) = (tile.2 - tile.0, tile.3 - tile.1);
    let width = im.width;
    let clear = 1usize << bits;
    let end = clear + 1;
    let (mut il, mut step) = if interlace { (1, 8) } else { (0, 1) };
    let (mut x, mut y) = (0usize, 0usize);
    let mut ptr = 0usize;
    let mut bitbuffer: u32 = 0;
    let mut bitcount = 0u32;
    let mut blocksize = 0usize;
    let mut state = 1;
    let mut next = 0usize;
    let mut codesize = 0u32;
    let mut codemask = 0usize;
    let mut bufferindex = TABLE;
    let mut buffer = [0u8; TABLE];
    let mut link = [0u16; TABLE];
    let mut table = [0u8; TABLE];
    let mut lastcode = 0usize;
    let mut lastdata = 0u8;
    loop {
        if state == 1 {
            next = clear + 2;
            codesize = bits as u32 + 1;
            codemask = (1 << codesize) - 1;
            bufferindex = TABLE;
            state = 2;
        }
        let run: Vec<u8>;
        if bufferindex < TABLE {
            run = buffer[bufferindex..].to_vec();
            bufferindex = TABLE;
        } else {
            while bitcount < codesize {
                if blocksize > 0 {
                    let c = src[ptr];
                    ptr += 1;
                    blocksize -= 1;
                    bitbuffer |= (c as u32) << bitcount;
                    bitcount += 8;
                } else {
                    if ptr >= src.len() {
                        return Err(truncated());
                    }
                    let c = src[ptr] as usize;
                    if src.len() - ptr < c + 1 {
                        return Err(truncated());
                    }
                    blocksize = c;
                    ptr += 1;
                }
            }
            let mut c = bitbuffer as usize & codemask;
            bitbuffer >>= codesize;
            bitcount -= codesize;
            if c == clear {
                if state != 2 {
                    state = 1;
                }
                continue;
            }
            if c == end {
                // the decoder returns here, and ImageFile.load calls it again with more data
                continue;
            }
            if state == 2 {
                if c > clear {
                    return Err(broken());
                }
                lastdata = c as u8;
                lastcode = c;
                state = 3;
            } else {
                let thiscode = c;
                if c > next {
                    return Err(broken());
                }
                if c == next {
                    if bufferindex == 0 {
                        return Err(broken());
                    }
                    bufferindex -= 1;
                    buffer[bufferindex] = lastdata;
                    c = lastcode;
                }
                while c >= clear {
                    if bufferindex == 0 || c >= TABLE {
                        return Err(broken());
                    }
                    bufferindex -= 1;
                    buffer[bufferindex] = table[c];
                    c = link[c] as usize;
                }
                lastdata = c as u8;
                if next < TABLE {
                    table[next] = c as u8;
                    link[next] = lastcode as u16;
                    if next == codemask && codesize < 12 {
                        codesize += 1;
                        codemask = (1 << codesize) - 1;
                    }
                    next += 1;
                }
                lastcode = thiscode;
            }
            run = vec![lastdata];
        }
        if y >= ysize {
            return Err(Error::Io("decoder error -1 when reading image file".into()));
        }
        // GifDecode.c writes pixel by pixel (the shortcuts give the same result without
        // transparency, which the first frame never has)
        for &v in &run {
            im.data[(y + yoff) * width + xoff + x] = v;
            x += 1;
            if x >= xsize {
                x = 0;
                y += step;
                while y >= ysize {
                    match il {
                        1 => {
                            y = 4;
                            il = 2;
                        }
                        2 => {
                            step = 4;
                            y = 2;
                            il = 3;
                        }
                        3 => {
                            step = 2;
                            y = 1;
                            il = 0;
                        }
                        _ => return Ok(()),
                    }
                }
            }
        }
    }
}
