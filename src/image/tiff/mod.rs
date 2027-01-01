//! TIFF: a port of Pillow's `TiffImagePlugin` (reading, multi-page access, writing) and of the
//! parts of libtiff that Pillow uses to decode and encode compressed TIFF files.

pub mod fax;
pub mod ifd;
pub mod libtiff;
pub mod libtiff_write;
pub mod lzw;
pub mod packbits;
pub mod predict;
pub mod tags;
pub mod tiles;
pub mod unpack;
pub mod write;

use super::open::{Opened, PyErr, PyResult};
use super::palette::{Palette, PaletteMode};
use super::{Image, InfoValue, Mode};
use crate::error::{Error, Result};
use ifd::{Ifd, TagVal, V};
use tiles::Tile;

pub use ifd::accept;

/// The key in `Image.info` under which a decoded TIFF image keeps the tags of its directory, for
/// saving it as TIFF again (Pillow keeps them in `tag_v2`).
pub const TAGS_KEY: &str = "\u{0}tiff-tags";

pub const COMPRESSION: u16 = 259;
pub const PHOTOMETRIC: u16 = 262;
pub const ORIENTATION: u16 = 274;
pub const XMP: u16 = 700;

/// `COMPRESSION_INFO`.
pub fn compression_name(code: i128) -> Option<&'static str> {
    Some(match code {
        1 => "raw",
        2 => "tiff_ccitt",
        3 => "group3",
        4 => "group4",
        5 => "tiff_lzw",
        6 => "tiff_jpeg",
        7 => "jpeg",
        8 => "tiff_adobe_deflate",
        32771 => "tiff_raw_16",
        32773 => "packbits",
        32809 => "tiff_thunderscan",
        32946 => "tiff_deflate",
        34676 => "tiff_sgilog",
        34677 => "tiff_sgilog24",
        34925 => "lzma",
        50000 => "zstd",
        50001 => "webp",
        _ => return None,
    })
}

/// `COMPRESSION_INFO_REV`.
pub fn compression_code(name: &str) -> Option<u16> {
    [1, 2, 3, 4, 5, 6, 7, 8, 32771, 32773, 32809, 32946, 34676, 34677, 34925, 50000, 50001]
        .into_iter()
        .find(|&c| compression_name(c as i128) == Some(name))
}

/// `OPEN_INFO` without the byte order (the entries are the same for both byte orders, except
/// those listed in `OPEN_INFO_II` and `OPEN_INFO_MM`): photometric, sample format, fill order,
/// bits per sample, extra samples, mode, raw mode.
type Key = (i128, &'static [i128], i128, &'static [i128], &'static [i128]);
static OPEN_INFO: &[(Key, &str, &str)] = &[
    ((0, &[1], 1, &[1], &[]), "1", "1;I"),
    ((0, &[1], 2, &[1], &[]), "1", "1;IR"),
    ((1, &[1], 1, &[1], &[]), "1", "1"),
    ((1, &[1], 2, &[1], &[]), "1", "1;R"),
    ((0, &[1], 1, &[2], &[]), "L", "L;2I"),
    ((0, &[1], 2, &[2], &[]), "L", "L;2IR"),
    ((1, &[1], 1, &[2], &[]), "L", "L;2"),
    ((1, &[1], 2, &[2], &[]), "L", "L;2R"),
    ((0, &[1], 1, &[4], &[]), "L", "L;4I"),
    ((0, &[1], 2, &[4], &[]), "L", "L;4IR"),
    ((1, &[1], 1, &[4], &[]), "L", "L;4"),
    ((1, &[1], 2, &[4], &[]), "L", "L;4R"),
    ((0, &[1], 1, &[8], &[]), "L", "L;I"),
    ((0, &[1], 2, &[8], &[]), "L", "L;IR"),
    ((1, &[1], 1, &[8], &[]), "L", "L"),
    ((1, &[2], 1, &[8], &[]), "L", "L"),
    ((1, &[1], 2, &[8], &[]), "L", "L;R"),
    ((1, &[1], 1, &[8, 8], &[0]), "L", "LX"),
    ((1, &[1], 1, &[8, 8], &[1]), "La", "La"),
    ((1, &[1], 1, &[8, 8], &[2]), "LA", "LA"),
    ((2, &[1], 1, &[8, 8, 8], &[]), "RGB", "RGB"),
    ((2, &[1], 2, &[8, 8, 8], &[]), "RGB", "RGB;R"),
    ((2, &[1], 1, &[8, 8, 8, 8], &[]), "RGBA", "RGBA"),
    ((2, &[1], 1, &[8, 8, 8, 8], &[0]), "RGB", "RGBX"),
    ((2, &[1], 1, &[8, 8, 8, 8, 8], &[0, 0]), "RGB", "RGBXX"),
    ((2, &[1], 1, &[8, 8, 8, 8, 8, 8], &[0, 0, 0]), "RGB", "RGBXXX"),
    ((2, &[1], 1, &[8, 8, 8, 8], &[1]), "RGBA", "RGBa"),
    ((2, &[1], 1, &[8, 8, 8, 8, 8], &[1, 0]), "RGBA", "RGBaX"),
    ((2, &[1], 1, &[8, 8, 8, 8, 8, 8], &[1, 0, 0]), "RGBA", "RGBaXX"),
    ((2, &[1], 1, &[8, 8, 8, 8], &[2]), "RGBA", "RGBA"),
    ((2, &[1], 1, &[8, 8, 8, 8, 8], &[2, 0]), "RGBA", "RGBAX"),
    ((2, &[1], 1, &[8, 8, 8, 8, 8, 8], &[2, 0, 0]), "RGBA", "RGBAXX"),
    ((2, &[1], 1, &[8, 8, 8, 8], &[999]), "RGBA", "RGBA"),
    ((3, &[1], 1, &[1], &[]), "P", "P;1"),
    ((3, &[1], 2, &[1], &[]), "P", "P;1R"),
    ((3, &[1], 1, &[2], &[]), "P", "P;2"),
    ((3, &[1], 2, &[2], &[]), "P", "P;2R"),
    ((3, &[1], 1, &[4], &[]), "P", "P;4"),
    ((3, &[1], 2, &[4], &[]), "P", "P;4R"),
    ((3, &[1], 1, &[8], &[]), "P", "P"),
    ((3, &[1], 1, &[8, 8], &[0]), "P", "PX"),
    ((3, &[1], 1, &[8, 8], &[2]), "PA", "PA"),
    ((3, &[1], 2, &[8], &[]), "P", "P;R"),
    ((5, &[1], 1, &[8, 8, 8, 8], &[]), "CMYK", "CMYK"),
    ((5, &[1], 1, &[8, 8, 8, 8, 8], &[0]), "CMYK", "CMYKX"),
    ((5, &[1], 1, &[8, 8, 8, 8, 8, 8], &[0, 0]), "CMYK", "CMYKXX"),
    ((6, &[1], 1, &[8], &[]), "L", "L"),
    ((6, &[1], 1, &[8, 8, 8], &[]), "YCbCr", "YCbCr"),
    ((8, &[1], 1, &[8, 8, 8], &[]), "LAB", "LAB"),
];

static OPEN_INFO_II: &[(Key, &str, &str)] = &[
    ((1, &[1], 1, &[12], &[]), "I;16", "I;12"),
    ((0, &[1], 1, &[16], &[]), "I;16", "I;16"),
    ((1, &[1], 1, &[16], &[]), "I;16", "I;16"),
    ((1, &[1], 2, &[16], &[]), "I;16", "I;16R"),
    ((1, &[2], 1, &[16], &[]), "I", "I;16S"),
    ((0, &[3], 1, &[32], &[]), "F", "F;32F"),
    ((1, &[1], 1, &[32], &[]), "I", "I;32N"),
    ((1, &[2], 1, &[32], &[]), "I", "I;32S"),
    ((1, &[3], 1, &[32], &[]), "F", "F;32F"),
    ((2, &[1], 1, &[16, 16, 16], &[]), "RGB", "RGB;16L"),
    ((2, &[1], 1, &[16, 16, 16, 16], &[]), "RGBA", "RGBA;16L"),
    ((2, &[1], 1, &[16, 16, 16, 16], &[0]), "RGB", "RGBX;16L"),
    ((2, &[1], 1, &[16, 16, 16, 16], &[1]), "RGBA", "RGBa;16L"),
    ((2, &[1], 1, &[16, 16, 16, 16], &[2]), "RGBA", "RGBA;16L"),
    ((5, &[1], 1, &[16, 16, 16, 16], &[]), "CMYK", "CMYK;16L"),
];

static OPEN_INFO_MM: &[(Key, &str, &str)] = &[
    ((1, &[1], 1, &[16], &[]), "I;16B", "I;16B"),
    ((1, &[2], 1, &[16], &[]), "I", "I;16BS"),
    ((0, &[3], 1, &[32], &[]), "F", "F;32BF"),
    ((1, &[2], 1, &[32], &[]), "I", "I;32BS"),
    ((1, &[3], 1, &[32], &[]), "F", "F;32BF"),
    ((2, &[1], 1, &[16, 16, 16], &[]), "RGB", "RGB;16B"),
    ((2, &[1], 1, &[16, 16, 16, 16], &[]), "RGBA", "RGBA;16B"),
    ((2, &[1], 1, &[16, 16, 16, 16], &[0]), "RGB", "RGBX;16B"),
    ((2, &[1], 1, &[16, 16, 16, 16], &[1]), "RGBA", "RGBa;16B"),
    ((2, &[1], 1, &[16, 16, 16, 16], &[2]), "RGBA", "RGBA;16B"),
    ((5, &[1], 1, &[16, 16, 16, 16], &[]), "CMYK", "CMYK;16B"),
];

pub const MAX_SAMPLESPERPIXEL: i128 = 6;

/// A Python sequence value (a tuple, or `bytes`, whose items are ints).
#[derive(Clone, Debug)]
struct Seq {
    items: Vec<V>,
    bytes: bool,
}

fn seq(v: &TagVal) -> PyResult<Seq> {
    match v {
        TagVal::Many(items) => Ok(Seq { items: items.clone(), bytes: false }),
        TagVal::One(V::Bytes(b)) => Ok(Seq { items: b.iter().map(|&x| V::Int(x as i128)).collect(), bytes: true }),
        TagVal::One(V::Str(s)) => Ok(Seq { items: s.chars().map(|c| V::Str(c.to_string())).collect(), bytes: true }),
        // len() or iteration of a number
        TagVal::One(_) => Err(PyErr::Type),
    }
}

/// Python `a == k` where `a` is a tag value and `k` an int.
fn eq(v: &TagVal, k: i128) -> bool {
    matches!(v, TagVal::One(x) if x.eq_int(k))
}

fn seq_matches(s: &Seq, key: &[i128]) -> bool {
    !s.bytes && s.items.len() == key.len() && s.items.iter().zip(key).all(|(a, &b)| a.eq_int(b))
}

/// Python `max(items)` over numbers, compared with 0.
fn max_is_zero(items: &[V]) -> PyResult<bool> {
    let mut best: Option<f64> = None;
    for v in items {
        let n = v.num().ok_or(PyErr::Type)?;
        best = Some(match best {
            None => n,
            Some(b) => {
                if n > b {
                    n
                } else {
                    b
                }
            }
        });
    }
    Ok(best == Some(0.0))
}

/// Python slice `items[:n]` for an integer `n`.
fn slice_to(items: &[V], n: i128) -> Vec<V> {
    let len = items.len() as i128;
    let end = if n < 0 { (len + n).max(0) } else { n.min(len) };
    items[..end as usize].to_vec()
}

/// What `_setup` derives from the tags of the current frame.
#[derive(Clone, Debug)]
pub struct Setup {
    pub mode: Mode,
    pub rawmode: String,
    pub compression: &'static str,
    pub planar: TagVal,
    pub photo: TagVal,
    pub fillorder: TagVal,
    pub tile_size: (usize, usize),
    pub size: (usize, usize),
    pub libtiff: bool,
    pub tiles: Vec<Tile>,
    /// A tile whose extents or arguments Pillow accepts in `_setup` but `load` rejects.
    pub bad_tiles: Option<Error>,
    pub info: Vec<(String, InfoValue)>,
    /// `tuple(b // 256 for b in tag_v2[COLORMAP])`.
    pub palette: Option<Vec<i128>>,
}

fn syntax(m: &str) -> PyErr {
    PyErr::Syntax(m.into())
}

/// `TiffImageFile._setup`.
pub fn setup(ifd: &Ifd) -> PyResult<Setup> {
    if ifd.contains(0xBC01) {
        return Err(PyErr::Os("Windows Media Photo files not yet supported".into()));
    }
    let get = |tag: u16| ifd.get(tag);
    let comp_val = get(COMPRESSION).unwrap_or(TagVal::One(V::Int(1)));
    let compression = match &comp_val {
        TagVal::One(v) => (1..=50001).find(|&c| v.eq_int(c) && compression_name(c).is_some()).and_then(compression_name),
        _ => None,
    }
    .ok_or(PyErr::Key)?;
    let planar = get(284).unwrap_or(TagVal::One(V::Int(1)));
    let mut photo = get(PHOTOMETRIC).unwrap_or(TagVal::One(V::Int(0)));
    if compression == "tiff_jpeg" {
        photo = TagVal::One(V::Int(6));
    }
    let fillorder = get(266).unwrap_or(TagVal::One(V::Int(1)));
    let (xsize, ysize) = match (get(256), get(257)) {
        (Some(x), Some(y)) => (x, y),
        _ => return Err(PyErr::Type),
    };
    let (xsize, ysize) = match (xsize.as_int(), ysize.as_int()) {
        (Some(x), Some(y)) => (x, y),
        _ => return Err(PyErr::Value("Invalid dimensions".into())),
    };
    let orientation = get(ORIENTATION);
    let swapped = matches!(&orientation, Some(o) if (5..=8).any(|k| eq(o, k)));
    let size = if swapped { (ysize, xsize) } else { (xsize, ysize) };
    let mut sample_format = match get(339) {
        Some(v) => seq(&v)?,
        None => Seq { items: vec![V::Int(1)], bytes: false },
    };
    if sample_format.items.len() > 1 {
        let nums: Option<Vec<f64>> = sample_format.items.iter().map(V::num).collect();
        let nums = nums.ok_or(PyErr::Type)?;
        let mx = nums.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
        let mn = nums.iter().cloned().fold(f64::INFINITY, f64::min);
        if mx == mn {
            sample_format = Seq { items: vec![sample_format.items[0].clone()], bytes: false };
        }
    }
    let mut bps = match get(258) {
        Some(v) => seq(&v)?,
        None => Seq { items: vec![V::Int(1)], bytes: false },
    };
    let mut extra = match get(338) {
        Some(v) => seq(&v)?,
        None => Seq { items: vec![], bytes: false },
    };
    let spp_default = if compression == "tiff_jpeg" && (eq(&photo, 2) || eq(&photo, 6)) { 3 } else { 1 };
    let spp_val = match get(277) {
        Some(TagVal::One(v)) => v,
        Some(TagVal::Many(_)) => return Err(PyErr::Type),
        None => V::Int(spp_default),
    };
    let mut spp: i128 = match spp_val {
        V::Int(i) => i,
        V::Float(_) | V::Rat(_, _) => {
            // comparisons work, but slicing or repeating a tuple with a float raises TypeError
            return Err(PyErr::Type);
        }
        _ => return Err(PyErr::Type),
    };
    let mut bps_count: i128 = if [2, 6, 8].iter().any(|&k| eq(&photo, k)) {
        3
    } else if eq(&photo, 5) {
        4
    } else {
        1
    };
    if eq(&planar, 2) && !extra.items.is_empty() && max_is_zero(&extra.items)? {
        let n = extra.items.len() as i128;
        bps.items = slice_to(&bps.items, -n);
        spp -= n;
        extra = Seq { items: vec![], bytes: false };
    }
    bps_count += extra.items.len() as i128;
    let bps_actual = bps.items.len() as i128;
    if spp > MAX_SAMPLESPERPIXEL {
        return Err(syntax("Invalid value for samples per pixel"));
    }
    if spp < bps_actual {
        bps.items = slice_to(&bps.items, spp);
    } else if spp > bps_actual && bps_actual == 1 {
        let one = bps.items[0].clone();
        bps.items = vec![one; spp.max(0) as usize];
    }
    if bps.items.len() as i128 != spp {
        return Err(syntax("unknown data organization"));
    }
    let lookup = |fill: i128| -> Option<(&'static str, &'static str)> {
        let table: &[(Key, &str, &str)] = if ifd.le { OPEN_INFO_II } else { OPEN_INFO_MM };
        for (key, mode, rawmode) in OPEN_INFO.iter().chain(table.iter()) {
            if eq(&photo, key.0)
                && seq_matches(&sample_format, key.1)
                && (fill == key.2)
                && seq_matches(&bps, key.3)
                && seq_matches(&extra, key.4)
            {
                return Some((mode, rawmode));
            }
        }
        None
    };
    let fill_int: Option<i128> = match &fillorder {
        TagVal::One(v) => (0..=2).find(|&k| v.eq_int(k)).or(match v {
            V::Int(i) => Some(*i),
            _ => None,
        }),
        _ => None,
    };
    let (mut mode, mut rawmode) = fill_int.and_then(lookup).ok_or_else(|| syntax("unknown pixel mode"))?;
    let mut info: Vec<(String, InfoValue)> = vec![("compression".into(), InfoValue::Text(compression.into()))];
    let xres = get(282).unwrap_or(TagVal::One(V::Int(1)));
    let yres = get(283).unwrap_or(TagVal::One(V::Int(1)));
    let truthy = |v: &TagVal| match v {
        TagVal::One(x) => x.truthy(),
        TagVal::Many(items) => !items.is_empty(),
    };
    if truthy(&xres) && truthy(&yres) {
        let resunit = get(296);
        let num = |v: &TagVal| match v {
            TagVal::One(x) => x.num(),
            _ => None,
        };
        let pair = |a: f64, b: f64| InfoValue::Pair(a, b);
        match &resunit {
            Some(r) if eq(r, 2) => {
                if let (Some(a), Some(b)) = (num(&xres), num(&yres)) {
                    info.push(("dpi".into(), pair(a, b)));
                }
            }
            Some(r) if eq(r, 3) => match (num(&xres), num(&yres)) {
                (Some(a), Some(b)) => info.push(("dpi".into(), pair(a * 2.54, b * 2.54))),
                _ => return Err(PyErr::Type),
            },
            None => {
                if let (Some(a), Some(b)) = (num(&xres), num(&yres)) {
                    info.push(("dpi".into(), pair(a, b)));
                    info.push(("resolution".into(), pair(a, b)));
                }
            }
            _ => {
                if let (Some(a), Some(b)) = (num(&xres), num(&yres)) {
                    info.push(("resolution".into(), pair(a, b)));
                }
            }
        }
    }
    let libtiff = compression != "raw";
    let mut tiles = Vec::new();
    let mut bad_tiles = None;
    let mut rawmode_s = rawmode.to_string();
    if libtiff {
        if fill_int == Some(2) {
            let (m, r) = lookup(1).ok_or_else(|| syntax("unknown pixel mode"))?;
            mode = m;
            rawmode = r;
            rawmode_s = r.to_string();
        }
        if eq(&photo, 6) {
            mode = "RGB";
            rawmode_s = if compression == "jpeg" && eq(&planar, 1) { "RGB".into() } else { "RGBX".into() };
        } else if rawmode == "I;16" {
            rawmode_s = "I;16N".into();
        } else if rawmode.ends_with(";16B") || rawmode.ends_with(";16L") {
            rawmode_s = format!("{}N", &rawmode[..rawmode.len() - 1]);
        }
    } else if ifd.contains(273) || ifd.contains(324) {
        let (offsets, h, w): (Seq, TagVal, TagVal) = if ifd.contains(273) {
            let offsets = seq(&get(273).ok_or(PyErr::Key)?)?;
            (offsets, get(278).unwrap_or(TagVal::One(V::Int(ysize))), TagVal::One(V::Int(xsize)))
        } else {
            let offsets = seq(&get(324).ok_or(PyErr::Key)?)?;
            let tw = get(322);
            let th = get(323);
            match (tw.as_ref().and_then(TagVal::as_int), th.as_ref().and_then(TagVal::as_int)) {
                (Some(_), Some(_)) => {}
                _ => return Err(PyErr::Value("Invalid tile dimensions".into())),
            }
            (offsets, th.unwrap(), tw.unwrap())
        };
        let (Some(w), Some(h)) = (w.as_int(), h.as_int()) else {
            // a float or rational RowsPerStrip gives float extents, which setimage rejects
            bad_tiles = Some(Error::Value("invalid extents".into()));
            return Ok(Setup {
                mode: Mode::from_name(mode).unwrap(),
                rawmode: rawmode_s,
                compression,
                planar,
                photo,
                fillorder,
                tile_size: (xsize as usize, ysize as usize),
                size: (size.0 as usize, size.1 as usize),
                libtiff,
                tiles,
                bad_tiles,
                info,
                palette: None,
            });
        };
        let mut offsets = offsets.items;
        if w == xsize && h == ysize && !eq(&planar, 2) {
            offsets = offsets.split_off(offsets.len().saturating_sub(1));
        }
        let bps_sum: f64 = bps.items.iter().map(|v| v.num().unwrap_or(0.0)).sum();
        let (mut x, mut y, mut layer) = (0i128, 0i128, 0usize);
        for offset in offsets {
            let mut stride = if x + w > xsize { w as f64 * bps_sum / 8.0 } else { 0.0 };
            let mut tile_rawmode = rawmode.to_string();
            if eq(&planar, 2) {
                let c = rawmode.chars().nth(layer).ok_or(PyErr::Index)?;
                tile_rawmode = c.to_string();
                stride /= bps_count as f64;
            }
            let offset = match offset {
                V::Int(o) if o >= 0 => o,
                V::Int(_) => {
                    bad_tiles = Some(Error::Value("no negative offsets allowed for SEEK_SET.".into()));
                    0
                }
                _ => {
                    bad_tiles = Some(Error::Type("'<' not supported".into()));
                    0
                }
            };
            tiles.push(Tile {
                extents: (x as i64, y as i64, (x + w).min(xsize) as i64, (y + h).min(ysize) as i64),
                offset: offset.max(0) as u64,
                rawmode: tile_rawmode,
                stride: stride.trunc() as i64,
                ystep: 1,
            });
            x += w;
            if x >= xsize {
                x = 0;
                y += h;
                if y >= ysize {
                    y = 0;
                    layer += 1;
                }
            }
        }
    } else {
        return Err(syntax("unknown data organization"));
    }
    if ifd.contains(34675) {
        if let Some(TagVal::One(V::Bytes(icc))) = get(34675) {
            info.push(("icc_profile".into(), InfoValue::Bytes(icc)));
        }
    }
    let palette = if mode == "P" || mode == "PA" {
        let cm = seq(&get(320).ok_or(PyErr::Key)?)?;
        let mut out = Vec::with_capacity(cm.items.len());
        for v in &cm.items {
            match v {
                V::Int(i) => out.push(i.div_euclid(256)),
                _ => out.push(-1),
            }
        }
        Some(out)
    } else {
        None
    };
    if size.0 <= 0 || size.1 <= 0 {
        // ImageFile.__init__: "not identified by this driver"
        return Err(syntax("not identified by this driver"));
    }
    Ok(Setup {
        mode: Mode::from_name(mode).unwrap(),
        rawmode: rawmode_s,
        compression,
        planar,
        photo,
        fillorder,
        tile_size: (xsize as usize, ysize as usize),
        size: (size.0 as usize, size.1 as usize),
        libtiff,
        tiles,
        bad_tiles,
        info,
        palette,
    })
}

/// A TIFF file opened like `TiffImageFile`: the current frame's directory and the frame list.
pub struct TiffFile<'a> {
    pub data: &'a [u8],
    pub ifd: Ifd,
    next: u64,
    frame_pos: Vec<u64>,
    tag_data_remaining: u64,
    tag_data_limits: Vec<u64>,
    n_frames: Option<usize>,
    pub is_animated: bool,
    frame: usize,
    pub setup: Setup,
    pub xmp: Option<V>,
    /// The image of the previous load, which Pillow decodes into again when the next frame has
    /// the same mode and size.
    reuse: std::cell::RefCell<Option<Image>>,
}

impl<'a> TiffFile<'a> {
    /// `TiffImageFile._open`.
    pub fn open(data: &'a [u8]) -> PyResult<TiffFile<'a>> {
        let mut ifh = data[..data.len().min(8)].to_vec();
        if *ifh.get(2).ok_or(PyErr::Index)? == 43 {
            ifh.extend_from_slice(&data[8.min(data.len())..data.len().min(16)]);
        }
        let ifd = Ifd::new(&ifh).ok_or_else(|| syntax("not a TIFF file"))?;
        let first = ifd.next;
        let mut file = TiffFile {
            data,
            ifd,
            next: first,
            frame_pos: Vec::new(),
            tag_data_remaining: data.len() as u64,
            tag_data_limits: Vec::new(),
            n_frames: None,
            is_animated: false,
            frame: 0,
            setup: Setup {
                mode: Mode::L,
                rawmode: String::new(),
                compression: "raw",
                planar: TagVal::One(V::Int(1)),
                photo: TagVal::One(V::Int(0)),
                fillorder: TagVal::One(V::Int(1)),
                tile_size: (0, 0),
                size: (0, 0),
                libtiff: false,
                tiles: Vec::new(),
                bad_tiles: None,
                info: Vec::new(),
                palette: None,
            },
            xmp: None,
            reuse: std::cell::RefCell::new(None),
        };
        let mut animated = None;
        file.seek_internal(0, &mut animated)?;
        file.is_animated = animated.unwrap_or(false);
        Ok(file)
    }

    fn seek_internal(&mut self, frame: usize, animated: &mut Option<bool>) -> PyResult<()> {
        while self.frame_pos.len() <= frame {
            if self.next == 0 {
                return Err(PyErr::Eof("no more images in TIFF file".into()));
            }
            if self.next >= 1 << 63 {
                return Err(PyErr::Value("Unable to seek to frame".into()));
            }
            let pos = self.next.min(self.data.len() as u64);
            self.frame_pos.push(self.next);
            self.tag_data_limits.push(self.tag_data_remaining);
            self.ifd.load(self.data, pos as usize, Some(self.tag_data_remaining));
            self.tag_data_remaining = self.tag_data_remaining.saturating_sub(self.ifd.tag_data_size);
            self.next = if self.frame_pos.contains(&self.ifd.next) { 0 } else { self.ifd.next };
            if self.next == 0 && self.n_frames.is_none() {
                self.n_frames = Some(frame + 1);
            }
            if animated.is_none() {
                *animated = Some(self.next != 0);
            }
        }
        let pos = self.frame_pos[frame].min(self.data.len() as u64) as usize;
        self.ifd.load(self.data, pos, Some(self.tag_data_limits[frame]));
        self.xmp = match self.ifd.get(XMP) {
            Some(TagVal::One(v)) => Some(v),
            Some(TagVal::Many(v)) if v.len() == 1 => Some(v[0].clone()),
            Some(TagVal::Many(_)) => Some(V::Str("<tuple>".into())),
            None => None,
        };
        self.frame = frame;
        self.setup = setup(&self.ifd)?;
        Ok(())
    }

    /// The number of frames (`n_frames`).
    pub fn n_frames(&mut self) -> PyResult<usize> {
        if let Some(n) = self.n_frames {
            return Ok(n);
        }
        let current = self.frame;
        let mut animated = Some(self.is_animated);
        let mut k = self.frame_pos.len();
        loop {
            self.seek_internal(k, &mut animated)?;
            if self.n_frames.is_some() {
                break;
            }
            k += 1;
        }
        self.seek_internal(current, &mut animated)?;
        Ok(self.n_frames.unwrap())
    }

    /// `seek(frame)`.
    pub fn seek(&mut self, frame: usize) -> PyResult<()> {
        if let Some(n) = self.n_frames {
            if frame >= n {
                return Err(PyErr::Eof("attempt to seek outside sequence".into()));
            }
        }
        let mut animated = Some(self.is_animated);
        self.seek_internal(frame, &mut animated)
    }

    pub fn tell(&self) -> usize {
        self.frame
    }

    /// `load()` of the current frame. On failure, the pixels that Pillow keeps (and that a
    /// second `load()` returns) are passed with the error.
    pub fn load(&self) -> std::result::Result<Image, (Error, Option<Image>)> {
        let s = &self.setup;
        let (w, h) = s.tile_size;
        if s.tiles.is_empty() && !s.libtiff {
            return Err((Error::Io("cannot load this image".into()), None));
        }
        super::open::bomb_check(w, h).map_err(|e| (e, None))?;
        let previous = self.reuse.borrow_mut().take();
        let mut image = match previous {
            Some(p) if p.mode == s.mode && p.width == w && p.height == h => p,
            _ => super::raw::blank(s.mode, w, h),
        };
        let result = self.load_into(&mut image);
        *self.reuse.borrow_mut() = Some(image);
        result
    }

    fn load_into(&self, image: &mut Image) -> std::result::Result<Image, (Error, Option<Image>)> {
        let s = &self.setup;
        let late_error;
        if s.libtiff {
            match libtiff::decode(self.data, &self.ifd, s, image) {
                Ok(()) => late_error = None,
                Err(libtiff::Failure::Code(code)) => late_error = Some(Error::Io(format!("decoder error {}", code))),
                Err(libtiff::Failure::Raise(e)) => return Err((e, None)),
            }
        } else {
            if let Some(e) = &s.bad_tiles {
                return Err((e.clone(), None));
            }
            match tiles::load_raw(image, self.data, &s.tiles) {
                Ok(tiles::Outcome::Done(code)) => late_error = code.map(|c| Error::Io(format!("decoder error {}", c))),
                Err(e) => return Err((e, None)),
            }
        }
        // load_end
        let decoded = image.clone();
        let result = self.load_end(decoded);
        if let Ok(done) = &result {
            // exif_transpose replaces the image of the file object
            image.data = done.data.clone();
            image.width = done.width;
            image.height = done.height;
        }
        let image = match result {
            Ok(image) => image,
            Err((e, partial)) => return Err((e, partial.and_then(|p| self.realize_palette(p).ok()))),
        };
        if let Some(e) = late_error {
            let partial = self.realize_palette(image).ok();
            return Err((e, partial));
        }
        self.realize_palette(image).map_err(|e| (e, None))
    }

    /// `Image.load` realizing the raw palette `RGB;L`.
    fn realize_palette(&self, mut image: Image) -> Result<Image> {
        if let Some(cm) = &self.setup.palette {
            let n = cm.len() / 3;
            if cm.iter().any(|&v| !(0..=255).contains(&v)) {
                return Err(Error::Type("an integer is required".into()));
            }
            if n > 256 {
                return Err(Error::Value("invalid palette size".into()));
            }
            let mut pal = Palette::new(PaletteMode::Rgb);
            for i in 0..n {
                pal.colors[4 * i] = cm[i] as u8;
                pal.colors[4 * i + 1] = cm[i + n] as u8;
                pal.colors[4 * i + 2] = cm[i + 2 * n] as u8;
            }
            pal.size = n;
            image.palette = Some(pal);
        }
        Ok(image)
    }

    /// `TiffImageFile.load_end`: loading the EXIF sub-directories and `exif_transpose`.
    fn load_end(&self, image: Image) -> std::result::Result<Image, (Error, Option<Image>)> {
        let mut image = image;
        image.format = Some("TIFF");
        for (k, v) in &self.setup.info {
            image.info_set(k, v.clone());
        }
        if let Some(V::Bytes(x)) = &self.xmp {
            image.info_set("xmp", InfoValue::Bytes(x.clone()));
        }
        // getexif: the directory read again, without the budget for tag data
        let mut exif = self.ifd.clone();
        exif.load(self.data, self.ifd.offset as usize, None);
        let exif_get = |tag: u16| -> Option<TagVal> {
            match exif.get(tag)? {
                TagVal::Many(v) if v.len() == 1 => Some(TagVal::One(v[0].clone())),
                v => Some(v),
            }
        };
        if !self.is_animated {
            // getexif().get_ifd() for the EXIF and GPS pointers: only a negative offset raises
            // (in MemoryFile.seek); the Interop pointer is looked up in the EXIF directory
            for key in [34665u16, 34853] {
                if exif.contains(key) {
                    self.sub_ifd(exif_get(key)).map_err(|e| (e, Some(image.clone())))?;
                }
            }
        }
        let mut orientation = exif_get(ORIENTATION);
        if orientation.is_none() {
            if let Some(V::Bytes(x)) = &self.xmp {
                orientation = xmp_orientation(x).map(|o| TagVal::One(V::Int(o)));
            }
        }
        use super::transform::{transpose, Transpose};
        let method = orientation.and_then(|o| {
            [
                (2, Transpose::FlipLeftRight),
                (3, Transpose::Rotate180),
                (4, Transpose::FlipTopBottom),
                (5, Transpose::Transpose),
                (6, Transpose::Rotate270),
                (7, Transpose::Transverse),
                (8, Transpose::Rotate90),
            ]
            .into_iter()
            .find(|(k, _)| eq(&o, *k))
            .map(|(_, m)| m)
        });
        if let Some(m) = method {
            let format = image.format;
            image = transpose(&image, m);
            image.format = format;
        }
        let mut tags = self.ifd.clone();
        tags.remove(ORIENTATION);
        image.info_set(TAGS_KEY, InfoValue::Bytes(write::serialize_tags(&tags)));
        Ok(image)
    }

    /// `Exif._get_ifd_dict` for the value of a sub-directory pointer: `Some` if a directory was
    /// read.
    fn sub_ifd(&self, offset: Option<TagVal>) -> Result<Option<()>> {
        match offset {
            Some(TagVal::One(V::Int(o))) => {
                if o < 0 {
                    return Err(Error::Value("no negative offsets allowed for SEEK_SET.".into()));
                }
                Ok(Some(()))
            }
            Some(TagVal::One(V::Float(_))) | Some(TagVal::One(V::Rat(_, _))) => Ok(Some(())),
            _ => Ok(None),
        }
    }
}

/// `re.search(rb'tiff:Orientation(="|>)([0-9])', xmp)`.
fn xmp_orientation(x: &[u8]) -> Option<i128> {
    let pat = b"tiff:Orientation";
    let mut i = 0;
    while i + pat.len() < x.len() {
        if &x[i..i + pat.len()] == pat {
            let rest = &x[i + pat.len()..];
            if rest.len() >= 3 && &rest[..2] == b"=\"" && rest[2].is_ascii_digit() {
                return Some((rest[2] - b'0') as i128);
            }
            if rest.len() >= 2 && rest[0] == b'>' && rest[1].is_ascii_digit() {
                return Some((rest[1] - b'0') as i128);
            }
        }
        i += 1;
    }
    None
}

/// `Image.open` for TIFF.
pub fn open(data: &[u8]) -> PyResult<Opened<'_>> {
    let file = TiffFile::open(data)?;
    let (w, h) = file.setup.size;
    Ok(Opened {
        width: w,
        height: h,
        load: Box::new(move || match file.load() {
            Ok(image) => Ok(image),
            Err((e, partial)) => {
                if let Some(p) = partial {
                    super::open::set_partial(p);
                }
                Err(e)
            }
        }),
    })
}

/// `Image.save(fp, "TIFF")`.
pub fn save(im: &Image) -> Result<Vec<u8>> {
    write::save(im)
}
