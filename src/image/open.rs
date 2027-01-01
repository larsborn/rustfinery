//! `PIL.Image.open` followed by `load()`: identifies the format like Pillow's plugin registry
//! (in the order of `Image.ID`) and decodes the first frame.

use super::Image;
use crate::error::{Error, Result};

/// A Python exception raised inside a plugin. `Image.open` tries the next plugin for the kinds
/// that `_open_core` catches (after `ImageFile.__init__` turned `IndexError`, `TypeError`,
/// `KeyError`, `EOFError` and `struct.error` into `SyntaxError`); all others propagate.
#[derive(Debug, Clone)]
pub enum PyErr {
    Syntax(String),
    Index,
    Type,
    Key,
    Eof(String),
    Struct,
    Value(String),
    Os(String),
    /// A feature that Pillow supports but that is not ported.
    Unsupported(String),
}

impl PyErr {
    /// Whether `Image.open` moves on to the next plugin.
    pub fn tries_next(&self) -> bool {
        matches!(self, PyErr::Syntax(_) | PyErr::Index | PyErr::Type | PyErr::Key | PyErr::Eof(_) | PyErr::Struct)
    }

    pub fn into_error(self) -> Error {
        match self {
            PyErr::Syntax(m) => Error::Value(format!("SyntaxError: {}", m)),
            PyErr::Index => Error::Index("index out of range".into()),
            PyErr::Type => Error::Type("type error".into()),
            PyErr::Key => Error::Key("key error".into()),
            PyErr::Eof(m) => Error::Io(format!("EOFError: {}", m)),
            PyErr::Struct => Error::Value("struct.error".into()),
            PyErr::Value(m) => Error::Value(m),
            PyErr::Os(m) => Error::Io(m),
            PyErr::Unsupported(m) => Error::NotImplemented(m),
        }
    }
}

impl From<PyErr> for Error {
    fn from(e: PyErr) -> Error {
        e.into_error()
    }
}

pub type PyResult<T> = std::result::Result<T, PyErr>;

/// A byte stream with the semantics of `BytesIO.read`.
#[derive(Clone)]
pub struct Reader<'a> {
    pub data: &'a [u8],
    pub pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Reader { data, pos: 0 }
    }

    /// `fp.read(n)`: at most `n` bytes.
    pub fn read(&mut self, n: usize) -> &'a [u8] {
        let start = self.pos.min(self.data.len());
        let end = start.saturating_add(n).min(self.data.len());
        self.pos = end;
        &self.data[start..end]
    }

    /// `ImageFile._safe_read`.
    pub fn safe_read(&mut self, n: usize) -> PyResult<&'a [u8]> {
        if n == 0 {
            return Ok(&[]);
        }
        let s = self.read(n);
        if s.len() < n {
            return Err(PyErr::Os("Truncated File Read".into()));
        }
        Ok(s)
    }

    /// `MemoryFile.seek`: clamped to the data.
    pub fn seek(&mut self, pos: usize) {
        self.pos = pos.min(self.data.len());
    }

    pub fn tell(&self) -> usize {
        self.pos
    }
}

pub const MAX_IMAGE_PIXELS: u64 = 1024 * 1024 * 1024 / 4 / 3;

/// `_decompression_bomb_check` (only the error part; the warning has no effect).
pub fn bomb_check(width: usize, height: usize) -> Result<()> {
    let pixels = (width.max(1) as u64).saturating_mul(height.max(1) as u64);
    if pixels > 2 * MAX_IMAGE_PIXELS {
        return Err(Error::Value(format!(
            "Image size ({} pixels) exceeds limit of {} pixels, could be decompression bomb DOS attack.",
            pixels,
            2 * MAX_IMAGE_PIXELS
        )));
    }
    Ok(())
}

/// The result of a plugin's `_open`: a function that loads the pixels.
pub type Loader<'a> = Box<dyn FnOnce() -> Result<Image> + 'a>;

/// An identified image: size for the bomb check, and the loader.
pub struct Opened<'a> {
    pub width: usize,
    pub height: usize,
    pub load: Loader<'a>,
}

type OpenFn = for<'a> fn(&'a [u8]) -> PyResult<Opened<'a>>;

/// The plugins in the order of `Image.ID` after `init()`; `None` marks plugins that are not
/// ported.
const ORDER: &[&str] = &[
    "BMP", "DIB", "GIF", "JPEG", "PPM", "PNG", "AVIF", "BLP", "BUFR", "CUR", "PCX", "DCX", "DDS", "EPS", "FITS",
    "FLI", "FTEX", "GBR", "GRIB", "HDF5", "JPEG2000", "ICNS", "ICO", "IM", "IMT", "IPTC", "MCIDAS", "MPEG",
    "TIFF", "MSP", "PCD", "PIXAR", "PSD", "QOI", "SGI", "SPIDER", "SUN", "TGA", "WEBP", "WMF", "XBM", "XPM",
    "XVTHUMB",
];

fn ported(name: &str) -> Option<(fn(&[u8]) -> bool, OpenFn)> {
    Some(match name {
        "BMP" => (super::bmp::accept, super::bmp::open),
        "DIB" => (super::bmp::accept_dib, super::bmp::open_dib),
        "GIF" => (super::gif::accept, super::gif::open),
        "JPEG" => (super::jpeg::accept, super::jpeg::open),
        "PPM" => (super::ppm::accept, super::ppm::open),
        "PNG" => (super::png::accept, super::png::open),
        "ICO" => (super::ico::accept, super::ico::open),
        "CUR" => (super::cur::accept, super::cur::open),
        "TGA" => (super::tga::accept, super::tga::open),
        "TIFF" => (super::tiff::accept, super::tiff::open),
        "SGI" => (super::sgi::accept, super::sgi::open),
        "SUN" => (super::sun::accept, super::sun::open),
        "GBR" => (super::gbr::accept, super::gbr::open),
        "WEBP" => (super::webp::accept, super::webp::open),
        "XBM" => (super::xbm::accept, super::xbm::open),
        _ => return None,
    })
}

/// Open and fully decode an image. An input that no plugin of Pillow accepts gives
/// `Error::Value` (`UnidentifiedImageError`); formats that Pillow knows but that are not ported
/// give `Error::NotImplemented`.
pub fn open(data: &[u8]) -> Result<Image> {
    let prefix = &data[..data.len().min(16)];
    for name in ORDER {
        match ported(name) {
            Some((accept, open)) => {
                if !accept(prefix) {
                    continue;
                }
                match open(data) {
                    Ok(opened) => {
                        bomb_check(opened.width, opened.height)?;
                        return (opened.load)();
                    }
                    Err(e) if e.tries_next() => continue,
                    Err(e) => return Err(e.into_error()),
                }
            }
            None => {
                if let Some(accept) = super::other::accepts(name) {
                    if accept(prefix, data) {
                        return Err(Error::NotImplemented(format!("the {} image format is not supported", name)));
                    }
                }
            }
        }
    }
    Err(unidentified())
}

/// The error of `Image.open` when no plugin accepts the data.
pub fn unidentified() -> Error {
    Error::Value("cannot identify image file".into())
}

thread_local! {
    static PARTIAL: std::cell::RefCell<Option<Image>> = const { std::cell::RefCell::new(None) };
}

/// Called by a loader that fails after `ImageFile.load` has cleared the tile list: Pillow keeps the
/// decoded pixels, and loading the image a second time succeeds with them.
pub fn set_partial(image: Image) {
    PARTIAL.with(|p| *p.borrow_mut() = Some(image));
}

/// `open`, and for a load error after which Pillow keeps the pixels, the image a second `load()`
/// returns.
pub fn open_with_partial(data: &[u8]) -> std::result::Result<Image, (Error, Option<Image>)> {
    PARTIAL.with(|p| *p.borrow_mut() = None);
    let result = open(data);
    let partial = PARTIAL.with(|p| p.borrow_mut().take());
    result.map_err(|e| (e, partial))
}
