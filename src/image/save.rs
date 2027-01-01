//! `Image.save(fp, format)` with default parameters for the ported formats: BMP/DIB, PPM, TGA,
//! GIF (ports of the `_save` functions of the plugins and of `RawEncode.c`, `TgaRleEncode.c`,
//! `GifEncode.c`). PNG, JPEG, ICO and TIFF are added as their encoders are ported.

use super::convert::convert;
use super::pack::{self, pack};
use super::palette::PaletteMode;
use super::{Image, InfoValue, Mode, Transparency};
use crate::error::{Error, Result};

/// The formats in `Image.SAVE` of the oracle.
const SAVE: &[&str] = &[
    "AVIF", "BLP", "BMP", "BUFR", "DDS", "DIB", "EPS", "GIF", "GRIB", "HDF5", "ICNS", "ICO", "IM", "JPEG",
    "JPEG2000", "MPO", "MSP", "PALM", "PCX", "PDF", "PNG", "PPM", "QOI", "SGI", "SPIDER", "TGA", "TIFF", "WEBP",
    "WMF", "XBM",
];

/// The key under which the bytes of the Python `ImagePalette` are kept in `info` when they differ
/// from what the core palette gives.
pub const PY_PALETTE: &str = "\u{0}palette";

/// Marks a `P` image whose Python `palette` attribute is `None` (a PNG without PLTE).
pub const PY_NO_PALETTE: &str = "\u{0}nopalette";

/// `im.palette.mode` and `im.palette.palette` of the Python image.
pub fn python_palette(im: &Image) -> Option<(PaletteMode, Vec<u8>)> {
    let pal = im.palette.as_ref()?;
    if im.info_get(PY_NO_PALETTE).is_some() {
        return None;
    }
    if let Some(InfoValue::Bytes(b)) = im.info_get(PY_PALETTE) {
        return Some((pal.mode, b.clone()));
    }
    let bands = if pal.mode == PaletteMode::Rgb { 3 } else { 4 };
    let mut out = Vec::with_capacity(pal.size * bands);
    for i in 0..pal.size {
        out.extend_from_slice(&pal.colors[4 * i..4 * i + bands]);
    }
    Some((pal.mode, out))
}

/// `image.save(out, format)`.
pub fn save(im: &Image, format: &str) -> Result<Vec<u8>> {
    let format = format.to_uppercase();
    if !SAVE.contains(&format.as_str()) {
        return Err(Error::Key(format!("'{}'", format)));
    }
    match format.as_str() {
        "BMP" => save_bmp(im, true),
        "DIB" => save_bmp(im, false),
        "PPM" => save_ppm(im),
        "TGA" => save_tga(im),
        "GIF" => save_gif(im),
        "PNG" => super::save_png::save_png(im),
        "ICO" => save_ico(im),
        "TIFF" => super::tiff::save(im),
        "SGI" => super::sgi::save(im),
        "XBM" => super::xbm::save(im),
        "JPEG" => super::jpeg::encode(im),
        "MPO" => super::jpeg::encode_mpo(im),
        "WEBP" => super::webp::save(im),
        _ => Err(Error::NotImplemented(format!("saving images as {}", format))),
    }
}

fn os_error(m: String) -> Error {
    Error::Io(m)
}

/// The raw encoder (`RawEncode.c`): rows packed into `rawmode`, zero-padded to `stride`.
fn raw_encode(im: &Image, rawmode: &str, stride: usize, ystep: i32) -> Result<Vec<u8>> {
    let bytes = (im.width * pack::bits(rawmode) + 7) / 8;
    if stride > 0 && stride < bytes {
        return Err(os_error("encoder error -8 when writing image file".into()));
    }
    let stride = if stride > 0 { stride } else { bytes };
    let mut out = Vec::with_capacity(stride * im.height);
    for k in 0..im.height {
        let y = if ystep < 0 { im.height - 1 - k } else { k };
        let row = pack(im.mode, rawmode, im.row(y), im.width)
            .ok_or_else(|| Error::Value(format!("No packer found from {} to {}", im.mode.name(), rawmode)))?;
        out.extend_from_slice(&row);
        out.resize(out.len() + (stride - row.len()), 0);
    }
    Ok(out)
}

fn o16(v: usize) -> [u8; 2] {
    (v as u16).to_le_bytes()
}

fn o32(v: usize) -> [u8; 4] {
    (v as u32).to_le_bytes()
}

fn save_bmp(im: &Image, bitmap_header: bool) -> Result<Vec<u8>> {
    let (rawmode, bits, mut colors) = match im.mode {
        Mode::One => ("1", 1usize, 2usize),
        Mode::L => ("L", 8, 256),
        Mode::P => ("P", 8, 256),
        Mode::RGB => ("BGR", 24, 0),
        Mode::RGBA => ("BGRA", 32, 0),
        m => return Err(os_error(format!("cannot write mode {} as BMP", m.name()))),
    };
    // dpi (96, 96): int(96 * 39.3701 + 0.5)
    let ppm = (96.0f64 * 39.3701 + 0.5) as usize;
    let stride = ((im.width * bits + 7) / 8 + 3) & !3;
    let header = 40;
    let image = stride * im.height;
    let palette: Option<Vec<u8>> = match im.mode {
        Mode::One => Some([0u8, 255].iter().flat_map(|&i| [i, i, i, 0]).collect()),
        Mode::L => Some((0..=255u8).flat_map(|i| [i, i, i, 0]).collect()),
        Mode::P => {
            let pal = im.palette.as_ref().ok_or_else(|| Error::Value("no palette".into()))?;
            let mut p: Vec<u8> = (0..pal.size).flat_map(|i| [pal.colors[4 * i + 2], pal.colors[4 * i + 1], pal.colors[4 * i], 0]).collect();
            if p.is_empty() {
                p = vec![0, 0, 0, 0];
            }
            colors = p.len() / 4;
            Some(p)
        }
        _ => None,
    };
    let mut out = Vec::new();
    if bitmap_header {
        let offset = 14 + header + colors * 4;
        let file_size = offset + image;
        if file_size > u32::MAX as usize {
            return Err(Error::Value("File size is too large for the BMP format".into()));
        }
        out.extend_from_slice(b"BM");
        out.extend_from_slice(&o32(file_size));
        out.extend_from_slice(&o32(0));
        out.extend_from_slice(&o32(offset));
    }
    out.extend_from_slice(&o32(header));
    out.extend_from_slice(&o32(im.width));
    out.extend_from_slice(&o32(im.height));
    out.extend_from_slice(&o16(1));
    out.extend_from_slice(&o16(bits));
    out.extend_from_slice(&o32(0));
    out.extend_from_slice(&o32(image));
    out.extend_from_slice(&o32(ppm));
    out.extend_from_slice(&o32(ppm));
    out.extend_from_slice(&o32(colors));
    out.extend_from_slice(&o32(colors));
    if let Some(p) = palette {
        out.extend_from_slice(&p);
    }
    out.extend_from_slice(&raw_encode(im, rawmode, stride, -1)?);
    Ok(out)
}

fn save_ppm(im: &Image) -> Result<Vec<u8>> {
    let (rawmode, head): (&str, &[u8]) = match im.mode {
        Mode::One => ("1;I", b"P4"),
        Mode::L => ("L", b"P5"),
        Mode::I | Mode::I16 => ("I;16B", b"P5"),
        Mode::RGB | Mode::RGBA => ("RGB", b"P6"),
        Mode::F => ("F;32F", b"Pf"),
        m => return Err(os_error(format!("cannot write mode {} as PPM", m.name()))),
    };
    let mut out = head.to_vec();
    out.extend_from_slice(format!("\n{} {}\n", im.width, im.height).as_bytes());
    match head {
        b"P6" => out.extend_from_slice(b"255\n"),
        b"P5" => out.extend_from_slice(if rawmode == "L" { b"255\n" } else { b"65535\n" }),
        b"Pf" => out.extend_from_slice(b"-1.0\n"),
        _ => {}
    }
    let order = if im.mode == Mode::F { -1 } else { 1 };
    out.extend_from_slice(&raw_encode(im, rawmode, 0, order)?);
    Ok(out)
}

fn info_int(im: &Image, key: &str) -> Option<i64> {
    match im.info_get(key) {
        Some(InfoValue::Int(v)) => Some(*v),
        _ => None,
    }
}

fn save_tga(im: &Image) -> Result<Vec<u8>> {
    let (rawmode, bits, colormaptype, mut imagetype) = match im.mode {
        Mode::One => ("1", 1u8, 0u8, 3u8),
        Mode::L => ("L", 8, 0, 3),
        Mode::LA => ("LA", 16, 0, 3),
        Mode::P => ("P", 8, 1, 1),
        Mode::RGB => ("BGR", 24, 0, 2),
        Mode::RGBA => ("BGRA", 32, 0, 2),
        m => return Err(os_error(format!("cannot write mode {} as TGA", m.name()))),
    };
    let rle = matches!(im.info_get("compression"), Some(InfoValue::Text(t)) if t == "tga_rle");
    if rle {
        if im.mode == Mode::One {
            return Err(os_error("cannot write mode 1 as TGA with run-length encoding".into()));
        }
        imagetype += 8;
    }
    let id_section = match im.info_get("id_section") {
        Some(InfoValue::Bytes(b)) => b[..b.len().min(255)].to_vec(),
        _ => Vec::new(),
    };
    let (palette, maplen, mapentry) = if colormaptype != 0 {
        let (pmode, _) = python_palette(im).ok_or_else(|| Error::Type("'NoneType' object has no attribute 'mode'".into()))?;
        let pal = im.palette.as_ref().unwrap();
        if pmode == PaletteMode::Rgba {
            let p: Vec<u8> = (0..pal.size).flat_map(|i| [pal.colors[4 * i + 2], pal.colors[4 * i + 1], pal.colors[4 * i], pal.colors[4 * i + 3]]).collect();
            let n = p.len() / 4;
            (p, n, 32u8)
        } else {
            let p: Vec<u8> = (0..pal.size).flat_map(|i| [pal.colors[4 * i + 2], pal.colors[4 * i + 1], pal.colors[4 * i]]).collect();
            let n = p.len() / 3;
            (p, n, 24u8)
        }
    } else {
        (Vec::new(), 0, 0)
    };
    let mut flags = if matches!(im.mode, Mode::LA | Mode::RGBA) { 8u8 } else { 0 };
    let orientation = info_int(im, "orientation").unwrap_or(-1);
    if orientation > 0 {
        flags |= 0x20;
    }
    let mut out = vec![id_section.len() as u8, colormaptype, imagetype];
    out.extend_from_slice(&o16(0));
    out.extend_from_slice(&o16(maplen));
    out.push(mapentry);
    out.extend_from_slice(&o16(0));
    out.extend_from_slice(&o16(0));
    out.extend_from_slice(&o16(im.width));
    out.extend_from_slice(&o16(im.height));
    out.push(bits);
    out.push(flags);
    out.extend_from_slice(&id_section);
    out.extend_from_slice(&palette);
    let ystep = if orientation > 0 { 1 } else { -1 };
    if rle {
        out.extend_from_slice(&tga_rle_encode(im, rawmode, ystep)?);
    } else {
        out.extend_from_slice(&raw_encode(im, rawmode, 0, ystep)?);
    }
    out.extend_from_slice(&[0u8; 8]);
    out.extend_from_slice(b"TRUEVISION-XFILE.\x00");
    Ok(out)
}

/// `ImagingTgaRleEncode`.
fn tga_rle_encode(im: &Image, rawmode: &str, ystep: i32) -> Result<Vec<u8>> {
    let bpp = (pack::bits(rawmode) + 7) / 8;
    let w = im.width;
    let mut out = Vec::new();
    for k in 0..im.height {
        let y = if ystep < 0 { im.height - 1 - k } else { k };
        let row = pack(im.mode, rawmode, im.row(y), w).ok_or_else(|| Error::Value("no packer".into()))?;
        let same = |x: usize| row[x * bpp..(x + 1) * bpp] == row[(x + 1) * bpp..(x + 2) * bpp];
        let mut x = 0usize;
        while x < w {
            let start = x;
            let mut descriptor = 0u8;
            let mut count = bpp;
            if x + 1 < w {
                let is_raw = !same(x);
                x += 1;
                let max_lookup = (x + 126).min(w - 1);
                if is_raw {
                    while x < max_lookup {
                        if !same(x) {
                            x += 1;
                        } else {
                            x -= 1;
                            break;
                        }
                    }
                    count += (x - start) * bpp;
                } else {
                    descriptor |= 0x80;
                    while x < max_lookup {
                        if same(x) {
                            x += 1;
                        } else {
                            break;
                        }
                    }
                }
            }
            descriptor += (x - start) as u8;
            out.push(descriptor);
            x += 1;
            out.extend_from_slice(&row[x * bpp - count..x * bpp]);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// GIF

/// The GIF LZW code stream of `GifEncode.c` (`glzwe`) for 8-bit pixels.
fn gif_lzw(data: &[u8]) -> Vec<u8> {
    use std::collections::HashMap;
    const BITS: u32 = 8;
    let clear = 1u32 << BITS;
    let end = clear + 1;
    let mut out = Vec::new();
    let mut code_buffer: u32 = 0;
    let mut buf_bits_left: u32 = 8;
    let mut next_code;
    let mut max_code;
    let mut width;
    let mut table: HashMap<(u32, u32), u32> = HashMap::new();
    let put = |code: u32, width: u32, out: &mut Vec<u8>, code_buffer: &mut u32, buf_bits_left: &mut u32| {
        let mut code = code;
        let mut left = width;
        loop {
            if *buf_bits_left == 0 {
                out.push(*code_buffer as u8);
                *code_buffer = 0;
                *buf_bits_left = 8;
            }
            let n = (*buf_bits_left).min(left);
            *code_buffer |= (code & ((1 << n) - 1)) << (8 - *buf_bits_left);
            code >>= n;
            *buf_bits_left -= n;
            left -= n;
            if left == 0 {
                break;
            }
        }
    };
    macro_rules! reset {
        () => {
            next_code = end + 1;
            max_code = 2 * clear - 1;
            width = BITS + 1;
            table.clear();
        };
    }
    reset!();
    put(clear, width, &mut out, &mut code_buffer, &mut buf_bits_left);
    let mut head = data[0] as u32;
    for &t in &data[1..] {
        let tail = t as u32;
        if let Some(&c) = table.get(&(head, tail)) {
            head = c;
            continue;
        }
        put(head, width, &mut out, &mut code_buffer, &mut buf_bits_left);
        if next_code < 4096 {
            table.insert((head, tail), next_code);
            if next_code > max_code {
                max_code = max_code * 2 + 1;
                width += 1;
            }
            next_code += 1;
        } else {
            put(clear, width, &mut out, &mut code_buffer, &mut buf_bits_left);
            reset!();
        }
        head = tail;
    }
    put(head, width, &mut out, &mut code_buffer, &mut buf_bits_left);
    put(end, width, &mut out, &mut code_buffer, &mut buf_bits_left);
    if buf_bits_left < 8 {
        out.push(code_buffer as u8);
    }
    let _ = max_code;
    out
}

/// Pixels of a GIF frame in the order of the encoder (interlaced or not), packed with the raw
/// mode of `RAWMODE`.
fn gif_pixels(im: &Image, interlace: bool) -> Vec<u8> {
    let mut rows = Vec::new();
    if interlace {
        for (start, step) in [(0, 8), (4, 8), (2, 4), (1, 2)] {
            let mut y = start;
            while y < im.height {
                rows.push(y);
                y += step;
            }
        }
    } else {
        rows.extend(0..im.height);
    }
    let mut out = Vec::with_capacity(im.width * im.height);
    for y in rows {
        out.extend_from_slice(im.row(y));
    }
    out
}

/// What `_normalize_palette` and the header code need: the image to encode (mode P or L),
/// the palette bytes to write, and the effective encoder info.
struct GifInfo {
    transparency: Option<InfoValue>,
    duration: Option<f64>,
    disposal: i64,
    loop_: Option<i64>,
    comment: Option<Vec<u8>>,
    background: i64,
    version89: bool,
    interlace: bool,
}

fn save_gif(im: &Image) -> Result<Vec<u8>> {
    // _normalize_mode
    let mut im_out = match im.mode {
        Mode::One | Mode::L | Mode::P => im.clone(),
        m if super::convert::modebase(m) == Mode::RGB => {
            super::quant::gif_normalize_rgb(im)?
        }
        _ => convert(im, Mode::L)?,
    };
    // encoderinfo = {"optimize": True} plus the str keys of im_out.info
    let info_get = |k: &str| -> Option<InfoValue> {
        if k == "transparency" {
            return im_out.transparency.as_ref().map(|t| match t {
                Transparency::Index(i) => InfoValue::Int(*i as i64),
                Transparency::Bytes(b) => InfoValue::Bytes(b.clone()),
                Transparency::Rgb(r, g, b) => InfoValue::Text(format!("({}, {}, {})", r, g, b)),
            });
        }
        im_out.info_get(k).cloned()
    };
    let mut transparency = info_get("transparency");
    let duration = match info_get("duration") {
        Some(InfoValue::Int(d)) => Some(d as f64),
        Some(InfoValue::Float(d)) => Some(d),
        _ => None,
    };
    let disposal = match info_get("disposal") {
        Some(InfoValue::Int(d)) => d,
        _ => 0,
    };
    let loop_ = match info_get("loop") {
        Some(InfoValue::Int(l)) => Some(l),
        _ => None,
    };
    let comment = match info_get("comment") {
        Some(InfoValue::Bytes(b)) if !b.is_empty() => Some(b),
        Some(InfoValue::Text(t)) if !t.is_empty() => Some(t.into_bytes()),
        _ => None,
    };
    let background = match info_get("background") {
        Some(InfoValue::Int(b)) => b,
        _ => 0,
    };
    let background_tuple = match info_get("background") {
        Some(InfoValue::Text(t)) if t.starts_with('(') => Some(t),
        _ => None,
    };
    let version89 = matches!(im_out.info_get("version"), Some(InfoValue::Bytes(v)) if v == b"89a");
    // _normalize_palette (no palette argument, optimize=True)
    let source_palette: Vec<u8> = if im_out.mode == Mode::P {
        let pal = im_out.palette.as_ref().ok_or_else(|| Error::Value("no palette".into()))?;
        let bands = if pal.mode == PaletteMode::Rgb { 3 } else { 4 };
        (0..pal.size).flat_map(|i| pal.colors[4 * i..4 * i + bands].to_vec()).collect()
    } else {
        (0..768).map(|i| (i / 3) as u8).collect()
    };
    let (py_mode, py_bytes) = if im_out.mode == Mode::P {
        python_palette(&im_out).unwrap_or((PaletteMode::Rgb, Vec::new()))
    } else {
        (PaletteMode::Rgb, source_palette.clone())
    };
    let optimized = gif_optimize(&im_out, py_mode, &py_bytes);
    let (palette_mode, palette_bytes);
    if let Some(used) = optimized {
        // remap_palette(used, source_palette)
        let (bands, pmode) = if source_palette.len() > 768 { (4, PaletteMode::Rgba) } else { (3, PaletteMode::Rgb) };
        let mut pb = Vec::new();
        let mut new_positions = [0u8; 256];
        for (i, &old) in used.iter().enumerate() {
            let s = (old * bands).min(source_palette.len());
            let e = (old * bands + bands).min(source_palette.len());
            pb.extend_from_slice(&source_palette[s..e]);
            new_positions[old] = i as u8;
        }
        let mut remapped = Image::new(Mode::P, im_out.width, im_out.height);
        for (d, &s) in remapped.data.iter_mut().zip(im_out.data.iter()) {
            *d = new_positions[s as usize];
        }
        if let Some(InfoValue::Int(t)) = &transparency {
            transparency = used.iter().position(|&u| u as i64 == *t).map(|p| InfoValue::Int(p as i64));
        } else if transparency.is_some() {
            // `optimized_palette_colors.index(bytes)` raises ValueError: the key is deleted
            transparency = None;
        }
        im_out = remapped;
        palette_mode = pmode;
        palette_bytes = pb;
    } else {
        if im_out.mode == Mode::P && python_palette(&im_out).is_none() {
            return Err(Error::Type("'NoneType' object has no attribute 'palette'".into()));
        }
        palette_mode = py_mode;
        palette_bytes = source_palette;
    }
    let mut palette_bytes = palette_bytes;
    let background = match background_tuple {
        // WebPImagePlugin stores an RGBA tuple: `_get_background` looks it up with getcolor
        Some(t) => {
            let c: Vec<u8> = t.trim_matches(|c| c == '(' || c == ')').split(", ").filter_map(|x| x.parse().ok()).collect();
            let trns = match &transparency {
                Some(InfoValue::Int(t)) => Some(*t as usize),
                _ => None,
            };
            gif_background_color(&im_out, palette_mode, &mut palette_bytes, &c, trns)
        }
        _ => background,
    };
    let interlace = im.width.min(im.height) >= 16;
    let info = GifInfo { transparency, duration, disposal, loop_, comment, background, version89, interlace };
    gif_write(&im_out, palette_mode, &palette_bytes, &info)
}

/// `_get_background` for a colour tuple (`info['background']` of a WebP image):
/// `ImagePalette.getcolor(color, im)`, which may allocate a palette entry; the `ValueError`s for
/// a non-opaque colour and a full palette give 0.
fn gif_background_color(im: &Image, mode: PaletteMode, palette: &mut Vec<u8>, color: &[u8], trns: Option<usize>) -> i64 {
    let color: Vec<u8> = match mode {
        PaletteMode::Rgb if color.len() == 4 => {
            if color[3] != 255 {
                return 0;
            }
            color[..3].to_vec()
        }
        PaletteMode::Rgba if color.len() == 3 => [color, &[255]].concat(),
        _ => color.to_vec(),
    };
    let ml = if mode == PaletteMode::Rgb { 3 } else { 4 };
    if let Some(i) = palette.chunks(ml).position(|c| c == color.as_slice()) {
        return i as i64;
    }
    // _new_color_index
    let mut index = palette.len() / ml;
    while Some(index) == trns {
        // the index points past the end of the palette: a black entry is added first
        palette.extend(std::iter::repeat(0).take(ml));
        index += 1;
    }
    if index >= 256 {
        let mut hist = [0usize; 256];
        for &v in &im.data {
            hist[v as usize] += 1;
        }
        if let Some(i) = (0..256).rev().find(|&i| hist[i] == 0 && Some(i) != trns) {
            index = i;
        }
        if index >= 256 {
            return 0;
        }
    }
    if index * ml < palette.len() {
        let end = (index * ml + ml).min(palette.len());
        palette.splice(index * ml..end, color);
    } else {
        palette.extend_from_slice(&color);
    }
    index as i64
}

/// `_get_optimize`: the used palette entries if the palette should be optimized.
fn gif_optimize(im: &Image, py_mode: PaletteMode, py_bytes: &[u8]) -> Option<Vec<usize>> {
    if !matches!(im.mode, Mode::P | Mode::L) || im.width == 0 || im.height == 0 {
        return None;
    }
    let optimise = im.mode == Mode::L;
    if !(optimise || im.width * im.height < 512 * 512) {
        return None;
    }
    let mut hist = [0usize; 256];
    for &v in &im.data {
        hist[v as usize] += 1;
    }
    let used: Vec<usize> = (0..256).filter(|&i| hist[i] > 0).collect();
    if optimise || *used.iter().max().unwrap() >= used.len() {
        return Some(used);
    }
    let bands = if py_mode == PaletteMode::Rgb { 3 } else { 4 };
    let n = py_bytes.len() / bands;
    let bitlen = |v: i64| -> u32 { if v == 0 { 0 } else { 64 - v.unsigned_abs().leading_zeros() } };
    let current = 1usize << bitlen(n as i64 - 1);
    if used.len() <= current / 2 && current > 2 {
        return Some(used);
    }
    None
}

fn gif_color_table_size(palette: &[u8]) -> u32 {
    if palette.is_empty() {
        0
    } else if palette.len() < 9 {
        1
    } else {
        let n = (palette.len() / 3) as f64;
        (n.ln() / 2f64.ln()).ceil() as u32 - 1
    }
}

fn gif_write(im: &Image, palette_mode: PaletteMode, palette: &[u8], info: &GifInfo) -> Result<Vec<u8>> {
    // _get_palette_bytes
    let palette: Vec<u8> = if palette_mode == PaletteMode::Rgba {
        (0..palette.len() / 3)
            .flat_map(|i| {
                let s = (i * 4).min(palette.len());
                let e = (i * 4 + 3).min(palette.len());
                palette[s..e].to_vec()
            })
            .collect()
    } else {
        palette.to_vec()
    };
    let transparency = match &info.transparency {
        None => None,
        Some(InfoValue::Int(t)) => Some(*t),
        Some(_) => return Err(Error::Type("'bytes' object cannot be interpreted as an integer".into())),
    };
    let version89 = info.version89 || transparency.is_some() || info.loop_.is_some() || info.duration.map(|d| d != 0.0).unwrap_or(false) || info.comment.is_some();
    let size = gif_color_table_size(&palette);
    let mut out = Vec::new();
    out.extend_from_slice(if version89 { b"GIF89a" } else { b"GIF87a" });
    out.extend_from_slice(&o16(im.width));
    out.extend_from_slice(&o16(im.height));
    out.push((size + 128) as u8);
    out.push(info.background as u8);
    out.push(0);
    let mut header_palette = palette.clone();
    let diff = (2i64 << size) - (palette.len() / 3) as i64;
    if diff > 0 {
        header_palette.resize(header_palette.len() + 3 * diff as usize, 0);
    }
    out.extend_from_slice(&header_palette);
    if let Some(l) = info.loop_ {
        out.extend_from_slice(b"!\xff\x0bNETSCAPE2.0\x03\x01");
        out.extend_from_slice(&o16(l as usize));
        out.push(0);
    }
    if let Some(c) = &info.comment {
        out.extend_from_slice(b"!\xfe");
        for chunk in c.chunks(255) {
            out.push(chunk.len() as u8);
            out.extend_from_slice(chunk);
        }
        out.push(0);
    }
    // _write_local_header
    let duration = info.duration.map(|d| (d / 10.0) as i64).unwrap_or(0);
    if transparency.is_some() || duration != 0 || info.disposal != 0 {
        let mut packed = if transparency.is_some() { 1u8 } else { 0 };
        packed |= (info.disposal << 2) as u8;
        out.extend_from_slice(&[b'!', 249, 4, packed]);
        out.extend_from_slice(&o16(duration as usize));
        out.push(transparency.unwrap_or(0) as u8);
        out.push(0);
    }
    out.push(b',');
    out.extend_from_slice(&o16(0));
    out.extend_from_slice(&o16(0));
    out.extend_from_slice(&o16(im.width));
    out.extend_from_slice(&o16(im.height));
    out.push(if info.interlace { 64 } else { 0 });
    out.push(8);
    let lzw = gif_lzw(&gif_pixels(im, info.interlace));
    for chunk in lzw.chunks(255) {
        out.push(chunk.len() as u8);
        out.extend_from_slice(chunk);
    }
    out.push(0);
    out.push(b';');
    Ok(out)
}

/// `IcoImagePlugin._save` with the default sizes: one PNG frame per size
/// (`resample::ico_frames`).
fn save_ico(im: &Image) -> Result<Vec<u8>> {
    let frames = super::resample::ico_frames(im)?;
    let mut out = b"\0\0\x01\0".to_vec();
    out.extend_from_slice(&o16(frames.len()));
    let mut offset = 6 + frames.len() * 16;
    let mut images = Vec::new();
    for frame in &frames {
        let png = super::save_png::save_png(frame)?;
        out.push(if frame.width < 256 { frame.width as u8 } else { 0 });
        out.push(if frame.height < 256 { frame.height as u8 } else { 0 });
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&o16(32));
        out.extend_from_slice(&o32(png.len()));
        out.extend_from_slice(&o32(offset));
        offset += png.len();
        images.push(png);
    }
    for png in images {
        out.extend_from_slice(&png);
    }
    Ok(out)
}
