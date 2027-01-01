//! `PCodeDisassembler`: the disassembler for the modules of one VBA project.

use crate::error::{Error, Result};
use crate::ole::vba::{VBAModule, VBAProject};

use super::{get_identifiers, pcode_dump, PCodeModule};

/// VBA p-code disassembler for the modules of one `VBAProject`. The identifiers of the project
/// are read from its `_VBA_PROJECT` stream when the disassembler is created.
pub struct PCodeDisassembler {
    vba_project_data: Vec<u8>,
    identifiers: Vec<String>,
    is_64bit: bool,
    codec: String,
}

impl PCodeDisassembler {
    pub fn new(project: &VBAProject) -> Result<Self> {
        let path = format!("{}VBA/_VBA_PROJECT", project.storage);
        let vba_project_data = project.ole.openstream(&path)?;
        let codec = project.codec().to_string();
        let identifiers = get_identifiers(&vba_project_data, &codec);
        Ok(PCodeDisassembler { vba_project_data, identifiers, is_64bit: project.is_64bit(), codec })
    }

    /// Disassemble the p-code of a module of the project. The path of the result is the location
    /// of the module stream.
    pub fn disassemble(&self, module: &VBAModule) -> Result<PCodeModule> {
        let data = module.read()?;
        let lines = pcode_dump(&data, &self.vba_project_data, &self.identifiers, self.is_64bit, &self.codec)
            .map_err(|_| {
                Error::Value(format!(
                    "unpack_from requires a buffer of at least 4 bytes for unpacking 2 bytes at offset 2 (actual buffer size is {})",
                    data.len()
                ))
            })?;
        Ok(PCodeModule { path: module.location.clone(), lines, identifiers_stripped: self.identifiers.is_empty() })
    }
}
