use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

use super::javalib::ClassFile;

/// Extract string constants from Java class files.
#[derive(Default)]
pub struct JvStr;

impl Unit for JvStr {
    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(data.starts_with(b"\xCA\xFE\xBA\xBE"))
    }

    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let class = ClassFile::parse(&data.data)?;
        // PYTHON_BUGS.md: the reference implementation keeps the strings in a set, whose order
        // changes from one run to the next; here they are in the order of the constant pool.
        for string in &class.strings {
            match string {
                Some(string) => out.emit(string.as_bytes().to_vec()),
                None => return Err(Error::Value("a string constant has no value".into())),
            }
        }
        Ok(())
    }
}
