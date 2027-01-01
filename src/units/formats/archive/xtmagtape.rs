//! `xtmagtape`: extracts files from SIMH magtape files.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{log_info, log_warn};
use crate::structures::StructReader;
use crate::unit::{Out, Unit};

/// Extract files from SIMH magtape files.
#[derive(Default)]
pub struct XtMagtape;

impl Unit for XtMagtape {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let mut reader = StructReader::new(&data.data);
        let mut r = 0usize;
        loop {
            let mut buffer: Vec<u8> = Vec::new();
            let mut k = 0usize;
            loop {
                let head = reader.peek(Some(4));
                let header = reader.read_integer(24).and_then(|size| Ok((size, reader.read_byte()?)));
                let Ok((size, mark)) = header else {
                    log_info(args, "end of file while reading chunk header, terminating");
                    return Ok(());
                };
                if head.iter().all(|b| *b == 0) {
                    if k == 0 {
                        return Ok(());
                    }
                    break;
                }
                if mark != 0 {
                    log_warn(args, format!("error code 0x{:02X} in record {}.{}", mark, r, k));
                }
                buffer.extend_from_slice(reader.read(Some(size as usize)));
                if reader.peek(Some(4)) != head {
                    let padded = reader.peek(Some(5));
                    if reader.tell() % 2 == 1 && padded.get(1..) == Some(head) {
                        let padding = reader.read_byte()?;
                        if padding != 0 {
                            log_info(args, format!("nonzero padding byte in record {}.{}", r, k));
                        }
                    } else {
                        return Err(Error::Value("Invalid footer, data is corrupted.".into()));
                    }
                }
                reader.seekrel(4);
                k += 1;
            }
            out.emit(buffer);
            r += 1;
        }
    }
}
