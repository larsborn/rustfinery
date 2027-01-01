//! `asm`: a human-readable disassembly listing. A port of `refinery/units/sinks/asm.py`, which
//! pretty-prints the output of `opc` (see `crate::disasm::opc`).

use crate::args::Args;
use crate::chunk::Chunk;
use crate::disasm::opc;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

use super::hexdump::{hexdump, Metrics};

#[derive(Default)]
pub struct Asm;

/// Pads text on the right to the given number of characters, as `format(s, '<n')`.
fn ljust(text: &str, width: usize) -> String {
    let mut out = text.to_string();
    for _ in text.chars().count()..width {
        out.push(' ');
    }
    out
}

impl Unit for Asm {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let mode = args.str("mode")?.to_string();
        let count = opc::count_argument(args.opt_int("count")?.as_ref());
        let until = args.opt_str("until")?.map(str::to_string);
        let no_address = args.flag("no_address");
        let no_hexdump = args.flag("no_hexdump");

        let mut insns = Vec::new();
        opc::process(&data.data, &mode, count, until.as_deref(), "_name", "_addr", "_arg", |item| {
            insns.push(item.insn);
            Ok(())
        })?;
        if insns.is_empty() {
            return Ok(());
        }

        let args_width = insns.iter().map(|i| i.op_str.chars().count()).max().unwrap_or(0);
        let mut memo_width = insns.iter().map(|i| i.mnemonic.chars().count()).max().unwrap_or(0);
        // len(hex(addr)) counts the 0x prefix
        let mut addr_width = insns.iter().map(|i| format!("0x{:x}", i.address).len()).max().unwrap_or(0);
        if no_address {
            addr_width = 0;
            memo_width += 2;
        }
        let max_data_bytes_count = insns.iter().map(|i| i.bytes.len()).max().unwrap_or(0);
        let padding = addr_width + memo_width + args_width + 10;
        let metrics = Metrics { hex_columns: max_data_bytes_count as i64, padding: padding as i64, ..Metrics::default() };

        for insn in &insns {
            let lines = hexdump(&insn.bytes, &metrics, false)?;
            if lines.len() != 1 {
                return Err(Error::Value("expected exactly one hexdump line".into()));
            }
            let hd = &lines[0];
            let mut msg = format!(" {}  {}", ljust(&insn.mnemonic, memo_width), ljust(&insn.op_str, args_width));
            if !no_hexdump {
                msg = format!("{}  ; {}", msg, hd);
            }
            if !no_address {
                msg = format!("{:0width$X}: {}", insn.address, msg, width = addr_width);
            }
            out.emit(msg.into_bytes());
        }
        Ok(())
    }
}
