//! `opc`: disassemble the input and emit one chunk per instruction, labelled with the
//! mnemonic, the address and the operands. A port of `refinery/units/formats/exe/opc.py`;
//! the disassembler is `crate::disasm`, a port of capstone 5.0.9.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::disasm::opc;
use crate::error::Result;
use crate::unit::{Out, Unit};

#[derive(Default)]
pub struct Opc;

impl Unit for Opc {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let mode = args.str("mode")?.to_string();
        let count = opc::count_argument(args.opt_int("count")?.as_ref());
        let until = args.opt_str("until")?.map(str::to_string);
        let nvar = args.str("nvar")?.to_string();
        let avar = args.str("avar")?.to_string();
        let ovar = args.str("ovar")?.to_string();
        opc::process(&data.data, &mode, count, until.as_deref(), &nvar, &avar, &ovar, |item| {
            let mut chunk = Chunk::new(item.insn.bytes);
            for (key, value) in item.meta {
                chunk.set_var(&key, value);
            }
            out.emit_chunk(chunk);
            Ok(())
        })
    }
}
