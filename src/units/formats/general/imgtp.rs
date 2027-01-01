//! `imgtp`: transposes an image (rotate, flip, mirror); a port of
//! `refinery.units.formats.imgtp`.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::id::get_image_format;
use crate::image::{open::open, save::save, transform::{transpose, Transpose}};
use crate::unit::{Out, Unit};

/// Perform transpositions on an input image (rotate, flip, mirror).
#[derive(Default)]
pub struct ImgTp {
    steps: Vec<Transpose>,
}

impl Unit for ImgTp {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        let spec = args.opt_str("transformation")?.unwrap_or("R").to_string();
        self.steps = spec
            .chars()
            .map(|c| match c.to_lowercase().to_string().as_str() {
                "v" => Ok(Transpose::FlipTopBottom),
                "h" => Ok(Transpose::FlipLeftRight),
                "r" => Ok(Transpose::Rotate90),
                _ => Err(Error::Value(format!("Could not transform {} into T; the choices are: V, H, R", c))),
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(())
    }

    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let mut image = match open(&data.data) {
            Ok(image) => image,
            Err(Error::NotImplemented(m)) => return Err(Error::NotImplemented(m)),
            Err(_) => return Err(Error::Value("input could not be parsed as an image".into())),
        };
        let format = image.format.unwrap_or("PNG");
        for &step in &self.steps {
            image = transpose(&image, step);
        }
        out.emit(save(&image, format)?);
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
