//! A port of the parts of [smda](https://github.com/danielplohmann/smda) 1.14.3 that the unit
//! `vmemref` uses: `Disassembler(config).disassembleUnmappedBuffer(data)` with the default
//! configuration (except that the SCC, nesting and hashing metadata are not computed), and
//! from the resulting report the functions with their blocks and instructions
//! (`SmdaReport.xcfg`, `SmdaFunction.getInstructions`) and the data references of an
//! instruction (`SmdaInstruction.getDataRefs`).
//!
//! smda maps the file into a flat image (`loader`), collects function start candidates from
//! symbols, call references, prologues, stub chains, exception data and language specific
//! metadata, and explores them recursively in the order of a priority queue, followed by an
//! exploration of the gaps between the functions found (`intel`). The heuristics, the order
//! of the candidates, the jump table and register call analysis and Python's behaviour for
//! out-of-range slices are reproduced; so is the iteration order of the one Python set whose
//! order changes the result (`pyset`). Disassembly uses the port of capstone in
//! `crate::disasm`.
//!
//! Where Python raises an exception, the port returns an [`SmdaError`] with the name of the
//! exception class. smda catches exceptions during the analysis and returns an error report,
//! which `vmemref` cannot use either; both cases are an error here.
//!
//! Not ported: the analysis timeout (600 seconds in `vmemref`), Delphi knowledge base files,
//! and the LIEF based `pclntab` lookup of the Go label provider (which fails for every input
//! with the LIEF version smda runs with).

mod definitions;
mod intel;
mod language;
mod loader;
mod pyset;
mod state;
mod util;

use std::collections::BTreeMap;
use std::fmt;

use crate::disasm;

/// An exception raised by the reference, with the name of its class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmdaError {
    pub kind: &'static str,
    pub message: String,
}

impl SmdaError {
    pub(crate) fn new(kind: &'static str, message: impl Into<String>) -> SmdaError {
        SmdaError { kind, message: message.into() }
    }
}

impl fmt::Display for SmdaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.message)
    }
}

impl std::error::Error for SmdaError {}

/// An instruction of a function (`SmdaInstruction`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instruction {
    pub offset: i128,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
}

/// A function (`SmdaFunction`): its blocks by the address of their first instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Function {
    pub offset: i128,
    pub blocks: BTreeMap<i128, Vec<Instruction>>,
}

impl Function {
    /// `getInstructions()`: the instructions of all blocks, in the order of the blocks.
    pub fn instructions(&self) -> impl Iterator<Item = &Instruction> {
        self.blocks.values().flatten()
    }
}

/// The result of the analysis (`SmdaReport`).
#[derive(Debug, Clone)]
pub struct Report {
    /// The base address of the mapped image.
    pub base_addr: i128,
    /// The size of the mapped image.
    pub binary_size: i128,
    pub bitness: u32,
    /// `xcfg`: the functions by their start address, in the order in which smda found them.
    pub functions: Vec<(i128, Function)>,
}

impl Report {
    /// `isAddrWithinMemoryImage`
    pub fn is_addr_within_memory_image(&self, address: i128) -> bool {
        self.base_addr <= address && address < self.base_addr + self.binary_size
    }

    /// The function start addresses in ascending order: `[f.offset for f in getFunctions()]`.
    pub fn function_offsets(&self) -> Vec<i128> {
        let mut out: Vec<i128> = self.functions.iter().map(|(a, _)| *a).collect();
        out.sort();
        out
    }

    /// `SmdaInstruction.getDataRefs()`: the immediates, displacements and RIP-relative
    /// addresses of the operands of an instruction that lie in the mapped image. `None` where
    /// Python raises an exception (the bytes do not disassemble).
    pub fn data_refs(&self, instruction: &Instruction) -> Option<Vec<i128>> {
        if definitions::is_cfg_mnemonic(&instruction.mnemonic) {
            return Some(Vec::new());
        }
        let bits = if self.bitness == 64 { 64 } else { 32 };
        let decoded = disasm::disasm_x86_detail(&instruction.bytes, instruction.offset as u64, bits, 0);
        let (insn, operands) = decoded.last()?;
        let mut out = Vec::new();
        for op in operands {
            let mut value = op.value as i128;
            if op.mem && op.base_rip {
                value += insn.address as i128 + insn.size as i128;
            }
            if self.is_addr_within_memory_image(value) {
                out.push(value);
            }
        }
        Some(out)
    }
}

/// `Disassembler(config).disassembleUnmappedBuffer(data)`.
pub fn disassemble_unmapped_buffer(data: &[u8]) -> Result<Report, SmdaError> {
    let loaded = loader::load(data)?;
    let oep = loader::oep(data);
    let binary_size = loaded.binary.len() as i128;
    let analysis = intel::Disassembler::analyze(data, loaded, oep)?;
    let functions = analysis
        .functions
        .into_iter()
        .map(|(offset, blocks)| {
            let mut map = BTreeMap::new();
            for block in blocks {
                let instructions: Vec<Instruction> = block
                    .into_iter()
                    .map(|i| Instruction { offset: i.addr, bytes: i.bytes, mnemonic: i.mnemonic, operands: i.op_str })
                    .collect();
                map.insert(instructions[0].offset, instructions);
            }
            (offset, Function { offset, blocks: map })
        })
        .collect();
    let _ = analysis.binary;
    Ok(Report { base_addr: analysis.base_addr, binary_size, bitness: analysis.bitness, functions })
}

#[doc(hidden)]
pub mod testing {
    //! Internals that `tests/smda.rs` checks against Python.
    pub use super::pyset::PairSet;
}
