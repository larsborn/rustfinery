//! `qr`: decodes QR codes from images; a port of `refinery.units.formats.qr` and of the reader
//! in `refinery.lib.qr`.

mod binarize;
mod correct;
pub mod decode;
pub mod finders;
mod grouping;
mod placement;
pub mod pymath;
pub mod reader;
mod tables;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::id::get_image_format;
use crate::image::open::open;
use crate::unit::{Out, Unit};
use crate::value::Value;

/// Decode QR codes from images.
#[derive(Default)]
pub struct Qr;

impl Unit for Qr {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let image = match open(&data.data) {
            Ok(image) => image,
            Err(Error::NotImplemented(m)) => return Err(Error::NotImplemented(m)),
            Err(_) => return Err(Error::Value("the input data is not recognized as an image".into())),
        };
        for code in reader::codes(&image)? {
            if let Some(unknown) = code.unknown {
                args.log_warn(&format!("the payload is incomplete: it continues with text of unknown kind {}", unknown));
            }
            if code.missing > 0 {
                args.log_warn(&format!("the payload is incomplete: {} of its characters could not be read", code.missing));
            }
            if code.payload.is_empty() {
                continue;
            }
            match code.series {
                None => out.emit(code.payload),
                Some(series) => out.emit_labelled(
                    code.payload,
                    [
                        ("part", Value::int(series.part)),
                        ("parts", Value::int(series.parts)),
                        ("series", Value::int(series.identifier)),
                    ],
                ),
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
