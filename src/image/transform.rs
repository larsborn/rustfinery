//! `Image.transpose` (`libImaging/Geometry.c`).

use super::Image;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transpose {
    FlipLeftRight,
    FlipTopBottom,
    Rotate90,
    Rotate180,
    Rotate270,
    Transpose,
    Transverse,
}

/// `image.transpose(method)`; keeps palette and info like `Image._new`.
pub fn transpose(im: &Image, method: Transpose) -> Image {
    let (w, h) = (im.width, im.height);
    let ps = im.mode.pixel_size();
    let (ow, oh) = match method {
        Transpose::FlipLeftRight | Transpose::FlipTopBottom | Transpose::Rotate180 => (w, h),
        _ => (h, w),
    };
    let mut out = im.clone();
    out.width = ow;
    out.height = oh;
    out.format = None;
    let mut data = vec![0u8; ow * oh * ps];
    for y in 0..h {
        for x in 0..w {
            let (ox, oy) = match method {
                Transpose::FlipLeftRight => (w - 1 - x, y),
                Transpose::FlipTopBottom => (x, h - 1 - y),
                Transpose::Rotate180 => (w - 1 - x, h - 1 - y),
                Transpose::Rotate90 => (y, w - 1 - x),
                Transpose::Rotate270 => (h - 1 - y, x),
                Transpose::Transpose => (y, x),
                Transpose::Transverse => (h - 1 - y, w - 1 - x),
            };
            let s = (y * w + x) * ps;
            let d = (oy * ow + ox) * ps;
            data[d..d + ps].copy_from_slice(&im.data[s..s + ps]);
        }
    }
    out.data = data;
    // Image._new gives a P image without Python palette a new, empty ImagePalette
    if out.info_get(super::save::PY_NO_PALETTE).is_some() {
        out.info.retain(|(k, _)| k != super::save::PY_NO_PALETTE);
        out.info_set(super::save::PY_PALETTE, super::InfoValue::Bytes(Vec::new()));
    }
    out
}
