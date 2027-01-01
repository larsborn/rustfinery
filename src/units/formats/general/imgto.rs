//! `imgto`: converts an image to another format; a port of `refinery.units.formats.imgto`.

use super::imgdb::open_image_error;
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::id::get_image_format;
use crate::image::{convert::convert, open::open_with_partial, save::save, Mode};
use crate::unit::{Out, Unit};

/// Convert an image to a given format.
#[derive(Default)]
pub struct ImgTo;

impl Unit for ImgTo {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        // `Image.open` only identifies the file; the pixels are loaded by the first `save`. When
        // that load fails after decoding, the fallback `convert('RGB')` loads again and gets them.
        let (image, failed) = match open_with_partial(&data.data) {
            Ok(image) => (image, false),
            Err((_, Some(partial))) => (partial, true),
            Err((e, None)) => {
                open_image_error(e)?;
                unreachable!()
            }
        };
        let mut format = args.opt_str("format")?.unwrap_or("png").to_uppercase();
        if format == "JPG" {
            format = "JPEG".into();
        }
        if failed {
            out.emit(save(&convert(&image, Mode::RGB)?, &format)?);
            return Ok(());
        }
        let result = match save(&image, &format) {
            Ok(bytes) => bytes,
            Err(crate::Error::NotImplemented(m)) => return Err(crate::Error::NotImplemented(m)),
            Err(_) => save(&convert(&image, Mode::RGB)?, &format)?,
        };
        out.emit(result);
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
