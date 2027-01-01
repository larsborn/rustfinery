//! `PngImagePlugin._save` for a single frame with default parameters; the IDAT data comes from
//! `super::zlibng::png_idat` (Pillow's ZipEncode with zlib-ng).

use super::palette::PaletteMode;
use super::save::python_palette;
use super::{Image, InfoValue, Mode, Transparency};
use crate::error::{Error, Result};

fn chunk(out: &mut Vec<u8>, cid: &[u8], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(cid);
    out.extend_from_slice(data);
    let mut h = crc32fast::Hasher::new();
    h.update(cid);
    h.update(data);
    out.extend_from_slice(&h.finalize().to_be_bytes());
}

pub fn save_png(im: &Image) -> Result<Vec<u8>> {
    let mode = im.mode;
    let mut palette: Option<Vec<u8>> = None;
    let mut palette_frame_with_alpha = false;
    if mode == Mode::P {
        if python_palette(im).is_none() {
            // `palette` stays unbound in PngImagePlugin._save: UnboundLocalError
            return Err(Error::Value("cannot access local variable 'palette'".into()));
        }
        if let Some(pal) = &im.palette {
            palette = Some(pal.rgb_bytes());
            palette_frame_with_alpha = python_palette(im).map(|(m, _)| m == PaletteMode::Rgba).unwrap_or(false);
        }
    }
    let mut colors = 0usize;
    let outmode: String = if mode == Mode::P {
        let n = palette.as_ref().map(|p| p.len() / 3).unwrap_or(0);
        colors = n.min(256).max(1);
        if colors <= 16 {
            let bits = if colors <= 2 {
                1
            } else if colors <= 4 {
                2
            } else {
                4
            };
            format!("P;{}", bits)
        } else {
            "P".into()
        }
    } else {
        mode.name().to_string()
    };
    let (rawmode, bit_depth, color_type): (&str, u8, u8) = match outmode.as_str() {
        "1" => ("1", 1, 0),
        "L" => ("L", 8, 0),
        "LA" => ("LA", 8, 4),
        "I;16" | "I;16B" => ("I;16B", 16, 0),
        "P;1" => ("P;1", 1, 3),
        "P;2" => ("P;2", 2, 3),
        "P;4" => ("P;4", 4, 3),
        "P" => ("P", 8, 3),
        "RGB" => ("RGB", 8, 2),
        "RGBA" => ("RGBA", 8, 6),
        _ => return Err(Error::Io(format!("cannot write mode {} as PNG", mode.name()))),
    };
    let mut iccp = None;
    if let Some(InfoValue::Bytes(icc)) = im.info_get("icc_profile") {
        if !icc.is_empty() {
            // the iCCP chunk is compressed with Python's zlib module (stock zlib)
            let z = super::zlibng::compress_stock_zlib(icc)
                .ok_or_else(|| Error::NotImplemented("PNG with an ICC profile".into()))?;
            let mut d = b"ICC Profile\0\0".to_vec();
            d.extend_from_slice(&z);
            iccp = Some(d);
        }
    }
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&(im.width as u32).to_be_bytes());
    ihdr.extend_from_slice(&(im.height as u32).to_be_bytes());
    ihdr.extend_from_slice(&[bit_depth, color_type, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &ihdr);
    if let Some(d) = iccp {
        chunk(&mut out, b"iCCP", &d);
    }
    if mode == Mode::P {
        let p = match &palette {
            Some(p) if !p.is_empty() => p[..(colors * 3).min(p.len())].to_vec(),
            _ => vec![0, 0, 0],
        };
        chunk(&mut out, b"PLTE", &p);
    }
    match &im.transparency {
        Some(t) => match mode {
            Mode::P => match t {
                Transparency::Bytes(b) => chunk(&mut out, b"tRNS", &b[..b.len().min(colors)]),
                Transparency::Index(i) => {
                    let t = (*i).min(255) as usize;
                    let mut alpha = vec![0xffu8; t];
                    alpha.push(0);
                    alpha.truncate(colors);
                    chunk(&mut out, b"tRNS", &alpha);
                }
                Transparency::Rgb(..) => {
                    return Err(Error::Value("transparency for P must be an integer or bytes".into()))
                }
            },
            Mode::One | Mode::L | Mode::I | Mode::I16 => match t {
                Transparency::Index(i) => chunk(&mut out, b"tRNS", &((*i).min(65535) as u16).to_be_bytes()),
                _ => return Err(Error::Value(format!("transparency for {} must be an integer", mode.name()))),
            },
            Mode::RGB => match t {
                Transparency::Rgb(r, g, b) => {
                    let mut d = Vec::new();
                    for v in [r, g, b] {
                        d.extend_from_slice(&(*v as u16).to_be_bytes());
                    }
                    chunk(&mut out, b"tRNS", &d);
                }
                _ => return Err(Error::Value("transparency for RGB must be list or tuple".into())),
            },
            _ => {}
        },
        None => {
            if mode == Mode::P && palette_frame_with_alpha {
                let pal = im.palette.as_ref().unwrap();
                let alpha: Vec<u8> = (0..pal.size.min(colors)).map(|i| pal.colors[4 * i + 3]).collect();
                chunk(&mut out, b"tRNS", &alpha);
            }
        }
    }
    for idat in super::zlibng::png_idat(im, rawmode, -1, false) {
        chunk(&mut out, b"IDAT", &idat);
    }
    chunk(&mut out, b"IEND", b"");
    Ok(out)
}
