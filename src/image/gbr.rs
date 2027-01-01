//! GIMP brush reader: a port of `PIL/GbrImagePlugin.py`.

use super::open::{Opened, PyErr, PyResult};
use super::Mode;

fn i32be(s: &[u8], o: usize) -> PyResult<u32> {
    s.get(o..o + 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]])).ok_or(PyErr::Struct)
}

pub fn accept(prefix: &[u8]) -> bool {
    prefix.len() >= 8
        && u32::from_be_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]) >= 20
        && matches!(u32::from_be_bytes([prefix[4], prefix[5], prefix[6], prefix[7]]), 1 | 2)
}

pub fn open(data: &[u8]) -> PyResult<Opened<'_>> {
    let header_size = i32be(data, 0)? as usize;
    if header_size < 20 {
        return Err(PyErr::Syntax("not a GIMP brush".into()));
    }
    let version = i32be(data, 4)?;
    if version != 1 && version != 2 {
        return Err(PyErr::Syntax(format!("Unsupported GIMP brush version: {}", version)));
    }
    let width = i32be(data, 8)? as usize;
    let height = i32be(data, 12)? as usize;
    if width == 0 || height == 0 {
        return Err(PyErr::Syntax("not a GIMP brush".into()));
    }
    let color_depth = i32be(data, 16)?;
    if color_depth != 1 && color_depth != 4 {
        return Err(PyErr::Syntax(format!("Unsupported GIMP brush color depth: {}", color_depth)));
    }
    let (start, comment_length) = if version == 1 {
        (20, header_size as i64 - 20)
    } else {
        if data.get(20..24) != Some(b"GIMP") {
            return Err(PyErr::Syntax("not a GIMP brush, bad magic number".into()));
        }
        // the spacing is read with `i32` and a short read is a struct.error
        i32be(data, 24)?;
        (28, header_size as i64 - 28)
    };
    // `fp.read(n)` with a negative `n` reads everything that is left.
    let offset = if comment_length < 0 { data.len() } else { (start + comment_length as usize).min(data.len()) };
    let mode = if color_depth == 1 { Mode::L } else { Mode::RGBA };
    Ok(Opened {
        width,
        height,
        load: Box::new(move || {
            let mut image = super::raw::blank(mode, width, height);
            let rawmode = if mode == Mode::L { "L" } else { "RGBA" };
            image.format = Some("GBR");
            // `self.im` is set before `frombytes` fails, so the blank image stays behind.
            let blank = image.clone();
            if let Err(e) = super::raw::set_as_raw(&mut image, &data[offset..], rawmode, 1) {
                super::open::set_partial(blank);
                return Err(e);
            }
            Ok(image)
        }),
    })
}
