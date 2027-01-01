//! `stego`: decodes the pixel values of an image into raw bytes; a port of
//! `refinery.units.formats.stego`.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::id::get_image_format;
use crate::image::{convert::convert, open::open, Mode, Pixel};
use crate::unit::{Out, Unit};

/// Decode pixel values from an image and output them as raw bytes.
#[derive(Default)]
pub struct Stego {
    parts: Vec<usize>,
}

/// `Arg.AsOption(p, PIXEL_PART)` for one letter.
fn part(c: char) -> Result<usize> {
    match c.to_lowercase().to_string().as_str() {
        "r" => Ok(0),
        "g" => Ok(1),
        "b" => Ok(2),
        "a" => Ok(3),
        _ => Err(Error::Value(format!(
            "Could not transform {} into PIXEL_PART; the choices are: r, g, b, a",
            c
        ))),
    }
}

impl Unit for Stego {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        let parts = args.opt_str("parts")?.unwrap_or("RGB").to_string();
        self.parts = parts.chars().map(part).collect::<Result<Vec<_>>>()?;
        Ok(())
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let split = args.flag("split");
        let mut image = open(&data.data)?;
        let name = image.mode.name();
        let no_colors = name.starts_with('L') || name.starts_with('1');
        if !no_colors {
            image = convert(&image, Mode::RGBA)?;
        }
        let (width, height) = (image.width, image.height);
        let chunk_size = if no_colors { 1 } else { self.parts.len() };
        let mut output = Vec::new();
        let mut buffer = vec![0u8; chunk_size * width];
        for y in 0..height {
            let mut offset = 0;
            for x in 0..width {
                let pixel = image.get_pixel(x, y);
                if no_colors {
                    match pixel {
                        Pixel::Int(v) => buffer[offset] = v as u8,
                        // an LA pixel is a tuple: `buffer[offset] = (l, a)` raises TypeError
                        _ => return Err(Error::Type("'tuple' object cannot be interpreted as an integer".into())),
                    }
                } else if let Pixel::Tuple(p) = pixel {
                    for (k, &part) in self.parts.iter().enumerate() {
                        buffer[offset + k] = p[part] as u8;
                    }
                }
                offset += chunk_size;
            }
            if split {
                out.emit(buffer.clone());
            } else {
                output.extend_from_slice(&buffer);
            }
        }
        if !split {
            out.emit(output);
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
