//! Instructions as the scanners of decompyle3 and uncompyle6 get them from xdis:
//! `Scanner.build_instructions` with the opcode module `xdis.opcodes.opcode_XY[pypy]`.

use crate::error::{Error, Result};
use crate::pylib::code::Code;
use crate::pylib::dis::{disassemble, Instruction, OpModule};
use crate::pylib::obj::Obj;
use crate::pylib::tables::OP_MODULES;

/// `importlib.import_module("xdis.opcodes." + name)`
pub fn opcode_module(name: &str) -> Result<&'static OpModule> {
    OP_MODULES
        .iter()
        .find(|m| m.name == name)
        .ok_or_else(|| Error::Value(format!("ModuleNotFoundError: No module named 'xdis.opcodes.{}'", name)))
}

/// The name of the opcode module that `Scanner.__init__` imports.
pub fn opcode_module_name(v2: (u32, u32), is_pypy: bool) -> String {
    format!("opcode_{}{}{}", v2.0, v2.1, if is_pypy { "pypy" } else { "" })
}

/// `array("B", co.co_code)`
pub fn code_array(co: &Code) -> Result<Vec<u8>> {
    let items = match &co.code {
        Obj::Bytes(b) => return Ok(b.to_vec()),
        Obj::Str(_) | Obj::Unicode2(_) => {
            return Err(Error::Type("cannot use a str to initialize an array with typecode 'B'".into()))
        }
        Obj::List(l) => l.borrow().clone(),
        Obj::Tuple(t) => t.to_vec(),
        other => return Err(Error::Type(format!("'{}' object is not iterable", other.type_name()))),
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let value = match &item {
            Obj::Int(i) => i.clone(),
            Obj::Bool(b) => num_bigint::BigInt::from(*b as u8),
            other => {
                return Err(Error::Type(format!(
                    "'{}' object cannot be interpreted as an integer",
                    other.type_name()
                )))
            }
        };
        let byte = u8::try_from(&value).map_err(|_| {
            if value.sign() == num_bigint::Sign::Minus {
                Error::Overflow("unsigned byte integer is less than minimum".into())
            } else {
                Error::Overflow("unsigned byte integer is greater than maximum".into())
            }
        })?;
        out.push(byte);
    }
    Ok(out)
}

/// `list(Bytecode(co, opc))`
pub fn instructions(co: &Code, opc: &'static OpModule) -> Result<Vec<Instruction>> {
    disassemble(co, opc)
}

/// `xdis.instruction.Instruction` as the scanners use it.
#[derive(Clone, Debug)]
pub struct Inst {
    pub opname: &'static str,
    pub opcode: u32,
    pub arg: Option<i64>,
    pub argval: Obj,
    pub argrepr: Obj,
    pub offset: i64,
    pub starts_line: Option<i64>,
    pub is_jump_target: bool,
    pub has_arg: bool,
    pub optype: &'static str,
    pub inst_size: i64,
    pub has_extended_arg: bool,
    pub tos_str: Option<String>,
    pub start_offset: Option<i64>,
}
