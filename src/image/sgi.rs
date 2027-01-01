//! SGI reader and writer: a port of `PIL/SgiImagePlugin.py` and `libImaging/SgiRleDecode.c`.

use super::open::{Opened, PyErr, PyResult};
use super::tiff::tiles::{self, Tile};
use super::tiff::unpack;
use super::{Image, Mode};
use crate::error::{Error, Result};

const HEADLEN: usize = 512;

fn i16(s: &[u8], o: usize) -> PyResult<usize> {
    s.get(o..o + 2).map(|b| u16::from_be_bytes([b[0], b[1]]) as usize).ok_or(PyErr::Struct)
}

pub fn accept(prefix: &[u8]) -> bool {
    prefix.len() >= 2 && prefix[0] == 0x01 && prefix[1] == 0xDA
}

pub fn open(data: &[u8]) -> PyResult<Opened<'_>> {
    let s = &data[..data.len().min(HEADLEN)];
    if !accept(s) {
        return Err(PyErr::Value("Not an SGI image file".into()));
    }
    let compression = *s.get(2).ok_or(PyErr::Index)?;
    let bpc = *s.get(3).ok_or(PyErr::Index)? as usize;
    let dimension = i16(s, 4)?;
    let xsize = i16(s, 6)?;
    let ysize = i16(s, 8)?;
    let zsize = i16(s, 10)?;
    let rawmode: &'static str = match (bpc, dimension, zsize) {
        (1, 1, 1) | (1, 2, 1) => "L",
        (2, 1, 1) | (2, 2, 1) => "L;16B",
        (1, 3, 3) => "RGB",
        (2, 3, 3) => "RGB;16B",
        (1, 3, 4) => "RGBA",
        (2, 3, 4) => "RGBA;16B",
        _ => return Err(PyErr::Value("Unsupported SGI image mode".into())),
    };
    let mode = Mode::from_name(rawmode.split(';').next().unwrap()).unwrap();
    if xsize == 0 || ysize == 0 {
        return Err(PyErr::Syntax("not identified by this driver".into()));
    }
    if compression != 0 && compression != 1 {
        // no tile: ImageFile.load raises "cannot load this image"
        return Ok(Opened {
            width: xsize,
            height: ysize,
            load: Box::new(move || Err(Error::Io("cannot load this image".into()))),
        });
    }
    Ok(Opened {
        width: xsize,
        height: ysize,
        load: Box::new(move || {
            let mut image = super::raw::blank(mode, xsize, ysize);
            if compression == 0 {
                let pagesize = xsize * ysize * bpc;
                if bpc == 2 {
                    sgi16(&mut image, data)?;
                } else {
                    let layers: &[&str] = match mode {
                        Mode::L => &["L"],
                        Mode::RGB => &["R", "G", "B"],
                        _ => &["R", "G", "B", "A"],
                    };
                    let list: Vec<Tile> = layers
                        .iter()
                        .enumerate()
                        .map(|(k, layer)| Tile {
                            extents: (0, 0, xsize as i64, ysize as i64),
                            offset: (HEADLEN + k * pagesize) as u64,
                            rawmode: layer.to_string(),
                            stride: 0,
                            ystep: -1,
                        })
                        .collect();
                    match tiles::load_raw(&mut image, data, &list)? {
                        tiles::Outcome::Done(Some(code)) => {
                            image.format = Some("SGI");
                            super::open::set_partial(image);
                            return Err(Error::Io(format!("decoder error {}", code)));
                        }
                        tiles::Outcome::Done(None) => {}
                    }
                }
            } else {
                if let Err(code) = rle_decode(&mut image, data, rawmode, bpc) {
                    image.format = Some("SGI");
                    super::open::set_partial(image);
                    return Err(Error::Io(match code {
                        -1 => "buffer overrun when reading image file".to_string(),
                        c => format!("decoder error {}", c),
                    }));
                }
            }
            image.format = Some("SGI");
            Ok(image)
        }),
    })
}

/// `SGI16Decoder`: each band read as `L;16B` with `frombytes`, bottom-up.
fn sgi16(image: &mut Image, data: &[u8]) -> Result<()> {
    let (w, h) = (image.width, image.height);
    let pagesize = w * h;
    let bands = image.mode.bands();
    let offsets = image.mode.band_offsets();
    let ps = image.mode.pixel_size();
    let mut pos = HEADLEN.min(data.len());
    for band in 0..bands {
        let end = (pos + 2 * pagesize).min(data.len());
        let chunk = &data[pos..end];
        pos = end;
        if chunk.len() < 2 * pagesize {
            return Err(Error::Value("not enough image data".into()));
        }
        for k in 0..h {
            let y = h - 1 - k;
            for x in 0..w {
                let v = chunk[2 * (k * w + x)];
                let o = (y * w + x) * ps;
                if ps == 1 {
                    image.data[o] = v;
                } else {
                    image.data[o + offsets[band]] = v;
                    if bands == 1 {
                        image.data[o] = v;
                    }
                }
            }
        }
    }
    if image.mode == Mode::RGB {
        // putband leaves the padding byte of the fresh image
    }
    Ok(())
}

/// `ImagingSgiRleDecode`: `Err(errcode)` for a failure.
fn rle_decode(im: &mut Image, data: &[u8], rawmode: &str, bpc: usize) -> std::result::Result<(), i32> {
    let bands = im.mode.bands();
    let (xsize, ysize) = (im.width, im.height);
    let bufsize = data.len() as i64 - HEADLEN as i64;
    let tablen = (bands * ysize) as i64;
    if bufsize < 8 * tablen {
        return Err(-1);
    }
    let ptr = &data[HEADLEN..];
    let bufsize = bufsize as usize;
    let rd = |o: usize| u32::from_be_bytes([ptr[o], ptr[o + 1], ptr[o + 2], ptr[o + 3]]);
    let starttab: Vec<u32> = (0..tablen as usize).map(|i| rd(4 * i)).collect();
    let lengthtab: Vec<u32> = (0..tablen as usize).map(|i| rd(4 * tablen as usize + 4 * i)).collect();
    let (shuffle, _) = unpack::find(im.mode, rawmode).ok_or(-9)?;
    let mut buffer = vec![0u8; xsize * bands * 2];
    let end = bufsize as i64 - 1;
    let ps = im.mode.pixel_size();
    for rowno in 0..ysize {
        let y = ysize - 1 - rowno;
        for channo in 0..bands {
            let rleoffset = starttab[rowno + channo * ysize];
            let rlelength = lengthtab[rowno + channo * ysize];
            if (rleoffset as usize) < HEADLEN {
                return Err(-1);
            }
            let off = rleoffset as i64 - HEADLEN as i64;
            let status = if bpc == 1 {
                expandrow(&mut buffer, channo, ptr, off, rlelength as i32, bands, xsize, end)
            } else {
                expandrow2(&mut buffer, channo * 2, ptr, off, rlelength as i32, bands, xsize, end)
            };
            match status {
                -1 => return Err(-1),
                1 => return Ok(()),
                _ => {}
            }
        }
        let o = y * xsize * ps;
        shuffle(&mut im.data[o..o + xsize * ps], &buffer, xsize);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn expandrow(dest: &mut [u8], d0: usize, src: &[u8], s0: i64, n: i32, z: usize, xsize: usize, end: i64) -> i32 {
    let mut s = s0;
    let mut d = d0;
    let mut x = 0usize;
    let mut n = n;
    while n > 0 {
        if s > end {
            return -1;
        }
        let pixel = src[s as usize];
        s += 1;
        if n == 1 && pixel != 0 {
            return n;
        }
        let count = (pixel & 0x7f) as usize;
        if count == 0 {
            return 0;
        }
        if x + count > xsize {
            return -1;
        }
        x += count;
        if pixel & 0x80 != 0 {
            if s + count as i64 > end {
                return -1;
            }
            for _ in 0..count {
                dest[d] = src[s as usize];
                s += 1;
                d += z;
            }
        } else {
            if s > end {
                return -1;
            }
            let p = src[s as usize];
            s += 1;
            for _ in 0..count {
                dest[d] = p;
                d += z;
            }
        }
        n -= 1;
    }
    0
}

#[allow(clippy::too_many_arguments)]
fn expandrow2(dest: &mut [u8], d0: usize, src: &[u8], s0: i64, n: i32, z: usize, xsize: usize, end: i64) -> i32 {
    let mut s = s0;
    let mut d = d0;
    let mut x = 0usize;
    let mut n = n;
    while n > 0 {
        if s + 1 > end {
            return -1;
        }
        let pixel = src[s as usize + 1];
        s += 2;
        if n == 1 && pixel != 0 {
            return n;
        }
        let count = (pixel & 0x7f) as usize;
        if count == 0 {
            return 0;
        }
        if x + count > xsize {
            return -1;
        }
        x += count;
        if pixel & 0x80 != 0 {
            if s + 2 * count as i64 > end {
                return -1;
            }
            for _ in 0..count {
                dest[d] = src[s as usize];
                dest[d + 1] = src[s as usize + 1];
                s += 2;
                d += z * 2;
            }
        } else {
            if s + 2 > end {
                return -1;
            }
            for _ in 0..count {
                dest[d] = src[s as usize];
                dest[d + 1] = src[s as usize + 1];
                d += z * 2;
            }
            s += 2;
        }
        n -= 1;
    }
    0
}

/// `SgiImagePlugin._save` with default parameters (`bpc=1`, no file name).
pub fn save(im: &Image) -> Result<Vec<u8>> {
    if !matches!(im.mode, Mode::RGB | Mode::RGBA | Mode::L) {
        return Err(Error::Value("Unsupported SGI image mode".into()));
    }
    let (x, y) = (im.width, im.height);
    let z = im.mode.name().len();
    let dimension: u16 = if im.mode == Mode::L {
        if y == 1 {
            1
        } else {
            2
        }
    } else {
        3
    };
    if x > 0xFFFF || y > 0xFFFF {
        return Err(Error::Value("struct.error: 'H' format requires 0 <= number <= 65535".into()));
    }
    let mut out = Vec::with_capacity(512 + x * y * z);
    out.extend_from_slice(&474i16.to_be_bytes());
    out.push(0);
    out.push(1);
    out.extend_from_slice(&dimension.to_be_bytes());
    out.extend_from_slice(&(x as u16).to_be_bytes());
    out.extend_from_slice(&(y as u16).to_be_bytes());
    out.extend_from_slice(&(z as u16).to_be_bytes());
    out.extend_from_slice(&0i32.to_be_bytes());
    out.extend_from_slice(&255i32.to_be_bytes());
    out.extend_from_slice(&[0u8; 4]);
    out.extend_from_slice(&[0u8; 79]);
    out.push(0);
    out.extend_from_slice(&0i32.to_be_bytes());
    out.extend_from_slice(&[0u8; 404]);
    let ps = im.mode.pixel_size();
    let offsets = im.mode.band_offsets();
    for band in 0..z {
        for k in 0..y {
            let row = y - 1 - k;
            for c in 0..x {
                let o = (row * x + c) * ps;
                out.push(if ps == 1 { im.data[o] } else { im.data[o + offsets[band]] });
            }
        }
    }
    Ok(out)
}
