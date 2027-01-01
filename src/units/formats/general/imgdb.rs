//! `imgdb`: emits the pixel rows of an image; a port of `refinery.units.formats.imgdb`.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::id::get_image_format;
use crate::image::{open::open, Image, Pixel};
use crate::unit::{Out, Unit};

/// Provides access to the direct bytes of an image file, one chunk per row of pixels.
#[derive(Default)]
pub struct ImgDb;

/// `Image.open` errors become `ValueError('input could not be parsed as an image')`, but only
/// the errors of `open`; errors of the loader (`OSError`) propagate. The port cannot tell them
/// apart exactly, and both are errors.
pub(crate) fn open_image(data: &[u8], message: &str) -> Result<Image> {
    match open(data) {
        Ok(image) => Ok(image),
        Err(Error::NotImplemented(m)) => Err(Error::NotImplemented(m)),
        Err(Error::Io(m)) => Err(Error::Io(m)),
        Err(_) => Err(Error::Value(message.into())),
    }
}

/// The error that `open_image` gives for an error of `open`.
pub(crate) fn open_image_error(e: Error) -> Result<()> {
    match e {
        Error::NotImplemented(m) => Err(Error::NotImplemented(m)),
        Error::Io(m) => Err(Error::Io(m)),
        _ => Err(Error::Value("input could not be parsed as an image".into())),
    }
}

impl Unit for ImgDb {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let image = open_image(&data.data, "input could not be parsed as an image")?;
        if image.width == 0 || image.height == 0 {
            return Err(Error::Index("image index out of range".into()));
        }
        match image.get_pixel(0, 0) {
            Pixel::Int(_) => {
                args.log_info("reading each pixel as an integer");
                for y in 0..image.height {
                    let mut row = Vec::with_capacity(image.width);
                    for x in 0..image.width {
                        match image.get_pixel(x, y) {
                            Pixel::Int(v) if (0..256).contains(&v) => row.push(v as u8),
                            Pixel::Int(_) => return Err(Error::Value("byte must be in range(0, 256)".into())),
                            _ => return Err(Error::Type("an integer is required".into())),
                        }
                    }
                    out.emit(row);
                }
            }
            Pixel::Float(_) => {
                // bytearray(list of floats) raises TypeError
                return Err(Error::Type("'float' object cannot be interpreted as an integer".into()));
            }
            Pixel::Tuple(t) => {
                args.log_info("reading each pixel as a color value tuple");
                let count = t.len();
                let total = count * image.width;
                // The reference yields its row buffer only once, after the loop, so only the last
                // row is emitted (temp/bugs/image.md).
                let mut buffer = vec![0u8; total];
                for y in 0..image.height {
                    for x in 0..image.width {
                        if let Pixel::Tuple(p) = image.get_pixel(x, y) {
                            for (k, v) in p.iter().enumerate() {
                                buffer[x * count + k] = *v as u8;
                            }
                        }
                    }
                }
                out.emit(buffer);
            }
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if get_image_format(data).is_some() {
            Some(true)
        } else {
            None
        }
    }
}
