//! Plugins of Pillow that are not ported: their `accept` functions (or, for plugins without one,
//! an approximation of the checks in `_open`), so that such inputs give `NotImplemented` instead
//! of a wrong "cannot identify image file".

fn i16le(p: &[u8], o: usize) -> Option<u32> {
    p.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as u32)
}
fn i16be(p: &[u8], o: usize) -> Option<u32> {
    p.get(o..o + 2).map(|b| u16::from_be_bytes([b[0], b[1]]) as u32)
}
fn i32le(p: &[u8], o: usize) -> Option<u32> {
    p.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
fn i32be(p: &[u8], o: usize) -> Option<u32> {
    p.get(o..o + 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

pub type Accept = fn(&[u8], &[u8]) -> bool;

/// The unported plugins after the preinit ones, by name, in the order of `Image.ID`.
/// `accept(prefix, data)` gets the first 16 bytes and the whole input.
pub fn accepts(name: &str) -> Option<Accept> {
    let f: Accept = match name {
        "AVIF" => |p, _| p.get(4..8) == Some(b"ftyp") && matches!(p.get(8..12), Some(b"avif" | b"avis" | b"mif1" | b"msf1")),
        "BLP" => |p, _| p.starts_with(b"BLP1") || p.starts_with(b"BLP2"),
        "BUFR" => |p, _| p.starts_with(b"BUFR") || p.starts_with(b"ZCZC"),
        "CUR" => |p, _| p.starts_with(b"\0\0\x02\0"),
        "PCX" => |p, _| p.len() >= 2 && p[0] == 10 && [0, 2, 3, 5].contains(&p[1]),
        "DCX" => |p, _| i32le(p, 0) == Some(0x3ADE68B1),
        "DDS" => |p, _| p.starts_with(b"DDS "),
        "EPS" => |p, _| p.starts_with(b"%!PS") || i32le(p, 0) == Some(0xC6D3D0C5),
        "FITS" => |p, _| p.starts_with(b"SIMPLE"),
        "FLI" => |p, _| p.len() >= 16 && matches!(i16le(p, 4), Some(0xAF11 | 0xAF12)) && matches!(i16le(p, 14), Some(0 | 3)),
        "FTEX" => |p, _| p.starts_with(b"FTEX"),
        "GRIB" => |p, _| p.len() >= 8 && p.starts_with(b"GRIB") && p[7] == 1,
        "HDF5" => |p, _| p.starts_with(b"\x89HDF\r\n\x1a\n"),
        "JPEG2000" => |p, _| p.starts_with(b"\xff\x4f\xff\x51") || p.starts_with(b"\x00\x00\x00\x0cjP  \x0d\x0a\x87\x0a"),
        "ICNS" => |p, _| p.starts_with(b"icns"),
        "IM" => |_, d| {
            let head = &d[..d.len().min(100)];
            head.contains(&b'\n') && (contains(d, b"Image type") || contains(d, b"Image size"))
        },
        "IMT" => |_, d| d[..d.len().min(100)].contains(&b'\n') && contains(d, b"pixel n8"),
        "IPTC" => |_, d| d.first() == Some(&0x1c),
        "MCIDAS" => |p, _| p.starts_with(b"\x00\x00\x00\x00\x00\x00\x00\x04"),
        "MPEG" => |p, _| p.starts_with(b"\x00\x00\x01\xb3"),
        "MSP" => |p, _| p.starts_with(b"DanM") || p.starts_with(b"LinS"),
        "PCD" => |_, d| d.get(2048..).map(|t| t.starts_with(b"PCD_IPI")).unwrap_or(false),
        "PIXAR" => |p, _| p.starts_with(b"\x80\xe8\x00\x00"),
        "PSD" => |p, _| p.starts_with(b"8BPS"),
        "QOI" => |p, _| p.starts_with(b"qoif"),
        "SGI" => |p, _| i16be(p, 0) == Some(474),
        "SPIDER" => |_, d| spider(d),
        "SUN" => |p, _| i32be(p, 0) == Some(0x59A66A95),
        "WEBP" => |p, _| p.starts_with(b"RIFF") && p.get(8..12) == Some(b"WEBP") && matches!(p.get(12..16), Some(b"VP8 " | b"VP8X" | b"VP8L")),
        "WMF" => |p, _| p.starts_with(b"\xd7\xcd\xc6\x9a\x00\x00") || p.starts_with(b"\x01\x00\x00\x00"),
        "XBM" => |p, _| p.starts_with(b"#define") || p.starts_with(b"\n#define") || p.starts_with(b"/*"),
        "XPM" => |p, _| p.starts_with(b"/* XPM */"),
        "XVTHUMB" => |p, _| p.starts_with(b"P7 332"),
        "TIFF" => |p, _| [&b"MM\x00\x2a"[..], b"II\x2a\x00", b"MM\x2a\x00", b"II\x00\x2a", b"MM\x00\x2b", b"II\x2b\x00"].iter().any(|m| p.starts_with(m)),
        _ => return None,
    };
    Some(f)
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// `SpiderImageFile._open` up to the checks that reject other data.
fn spider(d: &[u8]) -> bool {
    if d.len() < 108 {
        return false;
    }
    let header = |big: bool| -> Vec<f32> {
        (0..27)
            .map(|i| {
                let b = [d[4 * i], d[4 * i + 1], d[4 * i + 2], d[4 * i + 3]];
                if big {
                    f32::from_be_bytes(b)
                } else {
                    f32::from_le_bytes(b)
                }
            })
            .collect()
    };
    let is_int = |f: f32| f.is_finite() && f == f.trunc();
    let check = |t: &[f32]| -> bool {
        let h = |i: usize| t[i - 1] as f64;
        for i in [1, 2, 5, 12, 13, 22, 23] {
            if !is_int(t[i - 1]) {
                return false;
            }
        }
        let iform = h(5) as i64;
        if ![1, 3, -11, -12, -21, -22].contains(&iform) {
            return false;
        }
        let (labrec, labbyt, lenbyt) = (h(13) as i64, h(22) as i64, h(23) as i64);
        labbyt == labrec * lenbyt && labbyt != 0
    };
    check(&header(true)) || check(&header(false))
}
