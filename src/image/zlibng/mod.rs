//! Byte-exact PNG compression as Pillow 13 writes it: `ZipEncode.c` (PNG row filters and the
//! way rows are fed to zlib), the packers of `Pack.c` for the raw modes of
//! `PngImagePlugin._OUTMODES`, the IDAT chunking of `ImageFile._save`, and a port of the
//! zlib-ng 2.3.3 compressor that Pillow's Windows wheels link (`deflate`, see
//! [`deflate`]). `compress_stock_zlib` covers Python's own `zlib.compress` (stock zlib 1.3.1)
//! used for `iCCP` chunks.

pub mod deflate;
mod stock;
mod trees;

use crate::image::{Image, Mode};
use deflate::{Deflate, Z_FILTERED, Z_FINISH, Z_NO_FLUSH, Z_OK, Z_STREAM_END};

/// A whole zlib stream as zlib-ng's `compress2(dest, &destLen, data, len, level)` writes it
/// (`deflateInit(level)`, i.e. window bits 15, memLevel 8, default strategy; one
/// `deflate(Z_FINISH)` call with `compressBound(len)` bytes of output space). `level` is
/// -1 (= 6) or 0..9; other values panic.
pub fn compress(level: i32, data: &[u8]) -> Vec<u8> {
    let mut s = Deflate::new(level, 8, 0).expect("invalid compression level");
    let n = data.len();
    // compressBound of zlib-ng with the quick strategy compiled in.
    let bound = n + (n == 0) as usize + (n < 9) as usize + ((n * 1 + 7) >> 3) + 3 + 6;
    s.set_input(data);
    s.out = Vec::with_capacity(bound);
    s.avail_out = bound;
    loop {
        let err = s.deflate(Z_FINISH);
        if err != Z_OK {
            assert_eq!(err, Z_STREAM_END);
            break;
        }
        if s.avail_out == 0 {
            // cannot happen with compressBound, but keep the stream complete
            s.avail_out = 1 << 16;
        }
    }
    s.out
}

/// A zlib stream with explicit parameters: `deflateInit2(level, 8, 15, mem_level, strategy)`,
/// input fed in pieces of `in_chunk` bytes with `Z_NO_FLUSH` (0 = all at once), output drained
/// in buffers of `out_chunk` bytes, then `Z_FINISH` - the calling pattern of Pillow's
/// `ZipEncode` for unfiltered data. Returns the output buffers, or `None` for parameters that
/// `deflateInit2` rejects.
pub fn compress_chunked(level: i32, mem_level: i32, strategy: i32, data: &[u8], in_chunk: usize, out_chunk: usize) -> Option<Vec<Vec<u8>>> {
    let s = Deflate::new(level, mem_level, strategy)?;
    let in_chunk = if in_chunk == 0 { data.len().max(1) } else { in_chunk };
    let rows: Vec<&[u8]> = data.chunks(in_chunk).collect();
    let mut enc = ZipStream { s, rows: rows.into_iter().map(|r| r.to_vec()).collect(), y: 0, phase: 1 };
    Some(enc.run(out_chunk))
}

/// Python's `zlib.compress(data)` (CPython 3.13 linked with stock zlib 1.3.1, level 6).
pub fn compress_stock_zlib(data: &[u8]) -> Option<Vec<u8>> {
    Some(stock::compress(6, data))
}

/// Drives a deflate stream exactly like `ImagingZipEncode` and `ImageFile._encode_tile`.
struct ZipStream {
    s: Deflate,
    rows: Vec<Vec<u8>>,
    y: usize,
    phase: u8,
}

impl ZipStream {
    /// `encoder.encode(bufsize)`: returns the bytes and whether the stream ended.
    fn encode(&mut self, bufsize: usize, mut next_row: impl FnMut(usize) -> Vec<u8>) -> (Vec<u8>, bool) {
        let s = &mut self.s;
        s.out = Vec::with_capacity(bufsize);
        s.avail_out = bufsize;
        if s.avail_in() > 0 {
            s.deflate(Z_NO_FLUSH);
        }
        let mut done = false;
        if self.phase == 1 {
            while s.avail_out > 0 {
                if self.y >= self.rows.len() {
                    self.phase = 2;
                    break;
                }
                let row = next_row(self.y);
                self.y += 1;
                s.set_input(&row);
                s.deflate(Z_NO_FLUSH);
            }
            if s.avail_out == 0 {
                return (std::mem::take(&mut s.out), false);
            }
        }
        while s.avail_out > 0 {
            let err = s.deflate(Z_FINISH);
            if err == Z_STREAM_END {
                done = true;
                break;
            }
            if s.avail_out == 0 {
                break;
            }
        }
        (std::mem::take(&mut s.out), done)
    }

    /// `encode(bufsize)` until the stream ends, with the rows stored in `self.rows`.
    fn run(&mut self, bufsize: usize) -> Vec<Vec<u8>> {
        let rows = self.rows.clone();
        let mut chunks = Vec::new();
        loop {
            let (data, done) = self.encode(bufsize, |y| rows[y].clone());
            chunks.push(data);
            if done {
                break;
            }
        }
        chunks
    }
}

/// Bits per pixel of the PNG raw modes.
fn rawmode_bits(rawmode: &str) -> Option<usize> {
    Some(match rawmode {
        "1" | "L;1" | "P;1" => 1,
        "L;2" | "P;2" => 2,
        "L;4" | "P;4" => 4,
        "L" | "P" => 8,
        "LA" | "I;16B" => 16,
        "RGB" => 24,
        "RGBA" => 32,
        _ => return None,
    })
}

fn pack1(out: &mut [u8], row: &[u8]) {
    for (i, chunk) in row.chunks(8).enumerate() {
        let mut b = 0u8;
        let mut m = 128u8;
        for &v in chunk {
            if v != 0 {
                b |= m;
            }
            m >>= 1;
        }
        out[i] = b;
    }
}

fn pack_l2(out: &mut [u8], row: &[u8]) {
    for (i, c) in row.chunks(4).enumerate() {
        let mut b = c[0] << 6;
        if c.len() > 1 {
            b |= (c[1] & 3) << 4;
        }
        if c.len() > 2 {
            b |= (c[2] & 3) << 2;
        }
        if c.len() > 3 {
            b |= c[3] & 3;
        }
        out[i] = b;
    }
}

fn pack_l4(out: &mut [u8], row: &[u8]) {
    for (i, c) in row.chunks(2).enumerate() {
        out[i] = if c.len() == 2 { (c[0] << 4) | (c[1] & 15) } else { c[0] << 4 };
    }
}

/// The packer that `get_packer(im.mode, rawmode)` selects, or `None` if Pillow has none.
fn packer(mode: Mode, rawmode: &str) -> Option<fn(&mut [u8], &[u8])> {
    let f: fn(&mut [u8], &[u8]) = match (mode, rawmode) {
        (Mode::One, "1") | (Mode::L, "L;1") | (Mode::P, "P;1") => pack1,
        (Mode::L, "L;2") | (Mode::P, "P;2") => pack_l2,
        (Mode::L, "L;4") | (Mode::P, "P;4") => pack_l4,
        (Mode::L, "L") | (Mode::P, "P") | (Mode::I16B, "I;16B") | (Mode::RGBA, "RGBA") => |o, r| o.copy_from_slice(r),
        (Mode::LA, "LA") => |o, r| {
            for (d, s) in o.chunks_exact_mut(2).zip(r.chunks_exact(4)) {
                d[0] = s[0];
                d[1] = s[3];
            }
        },
        (Mode::I16, "I;16B") => |o, r| {
            for (d, s) in o.chunks_exact_mut(2).zip(r.chunks_exact(2)) {
                d[0] = s[1];
                d[1] = s[0];
            }
        },
        (Mode::RGB, "RGB") => |o, r| {
            for (d, s) in o.chunks_exact_mut(3).zip(r.chunks_exact(4)) {
                d.copy_from_slice(&s[..3]);
            }
        },
        _ => return None,
    };
    Some(f)
}

#[inline]
fn dist0(v: u8) -> i32 {
    if v < 128 {
        v as i32
    } else {
        256 - v as i32
    }
}

/// The PNG row filter selection of `ImagingZipEncode` (mode `ZIP_PNG`). `buffer` and
/// `previous` hold the filter byte slot at index 0; returns the filtered row with its filter
/// type byte.
fn filter_row(buffer: &[u8], previous: &[u8], bpp: usize, optimize: bool) -> Vec<u8> {
    let bytes = buffer.len() - 1;
    let mut sum: i32 = 0;
    for i in 1..=bytes {
        sum += dist0(buffer[i]);
    }
    let mut output: Vec<u8> = buffer.to_vec();
    output[0] = 0;
    if sum > 0 {
        let mut up = vec![2u8; bytes + 1];
        let mut s = 0;
        for i in 1..=bytes {
            let v = buffer[i].wrapping_sub(previous[i]);
            up[i] = v;
            s += dist0(v);
        }
        if s < sum {
            output = up;
            sum = s;
        }
    }
    if sum > 0 {
        let mut prior = vec![1u8; bytes + 1];
        let mut s = 0;
        for i in 1..=bytes {
            let v = if i <= bpp { buffer[i] } else { buffer[i].wrapping_sub(buffer[i - bpp]) };
            prior[i] = v;
            s += dist0(v);
        }
        if s < sum {
            output = prior;
            sum = s;
        }
    }
    if optimize && sum > 0 {
        let mut average = vec![3u8; bytes + 1];
        let mut s = 0;
        for i in 1..=bytes {
            let v = if i <= bpp {
                buffer[i].wrapping_sub(previous[i] / 2)
            } else {
                buffer[i].wrapping_sub(((buffer[i - bpp] as u32 + previous[i] as u32) / 2) as u8)
            };
            average[i] = v;
            s += dist0(v);
        }
        if s < sum {
            output = average;
            sum = s;
        }
    }
    if sum > 0 {
        let mut paeth = vec![4u8; bytes + 1];
        let mut s = 0;
        for i in 1..=bytes {
            let v = if i <= bpp {
                buffer[i].wrapping_sub(previous[i])
            } else {
                let a = buffer[i - bpp] as i32;
                let b = previous[i] as i32;
                let c = previous[i - bpp] as i32;
                let pa = (b - c).abs();
                let pb = (a - c).abs();
                let pc = (a + b - 2 * c).abs();
                let p = if pa <= pb && pa <= pc {
                    a
                } else if pb <= pc {
                    b
                } else {
                    c
                };
                buffer[i].wrapping_sub(p as u8)
            };
            paeth[i] = v;
            s += dist0(v);
        }
        if s < sum {
            output = paeth;
        }
    }
    output
}

/// The payloads of the IDAT chunks that `image.save(fp, 'PNG', compress_level=...,
/// optimize=...)` writes. `rawmode` is `_OUTMODES[outmode][0]` (`1`, `L;1`, `L;2`, `L;4`, `L`,
/// `LA`, `I;16B`, `P;1`, `P;2`, `P;4`, `P`, `RGB`, `RGBA`), `compress_level` is -1 (default,
/// = 6) or 0..9, `optimize` selects level 9 and adds the Average filter to the heuristic.
///
/// Returns an empty list where Pillow raises instead (no packer for this mode/rawmode pair,
/// a compression level outside -1..9, an empty image).
pub fn png_idat(image: &Image, rawmode: &str, compress_level: i32, optimize: bool) -> Vec<Vec<u8>> {
    png_idat_ex(image, rawmode, compress_level, optimize, -1)
}

/// [`png_idat`] with Pillow's `compress_type` option (-1 = default: `Z_FILTERED` for filtered
/// data, `Z_DEFAULT_STRATEGY` for the raw modes `P`/`PA`; otherwise a zlib strategy 0..4).
pub fn png_idat_ex(image: &Image, rawmode: &str, compress_level: i32, optimize: bool, compress_type: i32) -> Vec<Vec<u8>> {
    let (Some(bits), Some(pack)) = (rawmode_bits(rawmode), packer(image.mode, rawmode)) else {
        return Vec::new();
    };
    if image.width == 0 || image.height == 0 {
        return Vec::new();
    }
    let png_filter = rawmode != "P" && rawmode != "PA";
    let level = if optimize { 9 } else { compress_level };
    let strategy = if compress_type == -1 {
        if png_filter {
            Z_FILTERED
        } else {
            0
        }
    } else {
        compress_type
    };
    let Some(s) = Deflate::new(level, 9, strategy) else {
        return Vec::new();
    };
    let bytes = (bits * image.width + 7) / 8;
    let bpp = (bits + 7) / 8;
    let bufsize = 65536.max(image.width * 4);
    let mut enc = ZipStream { s, rows: vec![Vec::new(); image.height], y: 0, phase: 1 };
    let mut previous = vec![0u8; bytes + 1];
    let mut buffer = vec![0u8; bytes + 1];
    let mut chunks = Vec::new();
    loop {
        let (data, done) = enc.encode(bufsize, |y| {
            buffer[0] = 0;
            pack(&mut buffer[1..], image.row(y));
            let out = if png_filter { filter_row(&buffer, &previous, bpp, optimize) } else { buffer.clone() };
            std::mem::swap(&mut buffer, &mut previous);
            out
        });
        chunks.push(data);
        if done {
            break;
        }
    }
    chunks
}
