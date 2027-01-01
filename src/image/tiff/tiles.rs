//! `ImageFile.load` for a list of tiles handled by the raw decoder (`RawDecode.c`) and the
//! `setimage` checks of `decode.c`.

use super::super::Image;
use super::unpack;
use crate::error::{Error, Result};

/// One tile: `(decoder, (x0, y0, x1, y1), offset, (rawmode, stride, ystep))`.
#[derive(Clone, Debug, PartialEq)]
pub struct Tile {
    pub extents: (i64, i64, i64, i64),
    pub offset: u64,
    pub rawmode: String,
    pub stride: i64,
    pub ystep: i32,
}

/// The outcome of `ImageFile.load` over raw tiles: the error raised inside the tile loop (the
/// tiles stay, so a second load fails the same way), or the error code of the last tile.
pub enum Outcome {
    /// Pixels decoded; `Some(code)` if the last decoder returned a negative error code, which
    /// `load` raises after `load_end` (the pixels are kept).
    Done(Option<i32>),
}

/// `setimage`: the checks on the extents.
pub fn check_extents(image: &Image, e: (i64, i64, i64, i64)) -> Result<()> {
    let (x0, y0, x1, y1) = e;
    let (w, h) = (image.width as i64, image.height as i64);
    if x0 < 0 || y0 < 0 || x1 <= x0 || y1 <= y0 || x1 > w || y1 > h {
        return Err(Error::Value("tile cannot extend outside image".into()));
    }
    Ok(())
}

/// Run the tiles. Errors raised inside the loop are returned as `Err`.
pub fn load_raw(image: &mut Image, data: &[u8], tiles: &[Tile]) -> Result<Outcome> {
    let mut tiles: Vec<Tile> = tiles.to_vec();
    // sort tiles in file order (a stable sort like Python's)
    tiles.sort_by_key(|t| t.offset);
    // remove consecutive duplicates that only differ by their offset, keeping the last
    let mut deduped: Vec<Tile> = Vec::new();
    for t in tiles {
        if let Some(last) = deduped.last_mut() {
            if last.extents == t.extents && last.rawmode == t.rawmode && last.stride == t.stride && last.ystep == t.ystep {
                *last = t;
                continue;
            }
        }
        deduped.push(t);
    }
    let mut err_code = -3;
    for tile in &deduped {
        let (f, bits) = unpack::find(image.mode, &tile.rawmode)
            .ok_or_else(|| Error::Value("unknown raw mode for given image mode".into()))?;
        check_extents(image, tile.extents)?;
        let (x0, y0, x1, y1) = tile.extents;
        let xsize = (x1 - x0) as usize;
        let ysize = (y1 - y0) as usize;
        let bytes = (xsize * bits + 7) / 8;
        let start = (tile.offset.min(data.len() as u64)) as usize;
        let src = &data[start..];
        if src.is_empty() {
            return Err(Error::Io("image file is truncated (0 bytes not processed)".into()));
        }
        let skip = if tile.stride != 0 {
            let skip = tile.stride - bytes as i64;
            if skip < 0 {
                err_code = -8;
                continue;
            }
            skip as usize
        } else {
            0
        };
        let ps = image.mode.pixel_size();
        let width = image.width;
        let mut pos = 0usize;
        let mut k = 0usize;
        loop {
            if k > 0 {
                if src.len() < pos + skip {
                    return Err(Error::Io(format!("image file is truncated ({} bytes not processed)", src.len() - pos)));
                }
                pos += skip;
            }
            if src.len() < pos + bytes {
                return Err(Error::Io(format!("image file is truncated ({} bytes not processed)", src.len() - pos)));
            }
            let y = if tile.ystep < 0 { ysize - 1 - k } else { k } + y0 as usize;
            let o = (y * width + x0 as usize) * ps;
            f(&mut image.data[o..o + xsize * ps], &src[pos..pos + bytes], xsize);
            pos += bytes;
            k += 1;
            if k >= ysize {
                break;
            }
        }
        err_code = 0;
    }
    Ok(Outcome::Done(if err_code < 0 { Some(err_code) } else { None }))
}
