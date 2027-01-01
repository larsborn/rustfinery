//! Unit `vbapc`: extract and decompile VBA macro p-code from Office documents.
#![cfg(any(not(office_only), office_pcode))]
//! Needs the area office_vba (`crate::ole::vba`, the unit base in `office::vba`).

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::extract::{Item, PathExtractor};
use crate::ole::decompiler::PCodeParser;
use crate::ole::pcode::repr::strip;
use crate::ole::pcode::{format_pcode_text, PCodeDisassembler};
use crate::ole::vba::{self, VBAModule, VBAProject};
use crate::units::formats::office::vba::{handles, unpack_modules, ModuleReader, VBAModuleUnit};

/// Extract and decompile VBA macro p-code from Office documents and Microsoft Access databases.
#[derive(Default)]
pub struct VbaPc;

impl VBAModuleUnit for VbaPc {
    fn module_reader<'p>(&mut self, project: &'p VBAProject, args: &Args) -> Result<ModuleReader<'p>> {
        // The code pages that are not ported (CJK) fail like in the other VBA units.
        vba::decode(b"", project.codec())?;
        let disassembler = PCodeDisassembler::new(project)?;
        let raw = args.flag("raw");
        Ok(Box::new(move |module: &VBAModule| {
            let pcode = disassembler.disassemble(module)?;
            let code = if raw {
                format_pcode_text(&pcode.path, 0, &pcode.lines)
            } else {
                PCodeParser::new().decompile_module(&pcode)
            };
            Ok(if strip(&code).is_empty() { None } else { Some(code) })
        }))
    }
}

impl PathExtractor for VbaPc {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        unpack_modules(self, data, args, items)
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        handles(data)
    }
}
