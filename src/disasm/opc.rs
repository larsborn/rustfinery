//! The algorithm of refinery's `opc` unit (`refinery/units/formats/exe/opc.py`), shared by the
//! units `opc` and `asm`, which live in different unit groups.

use num_bigint::BigInt;
use num_traits::ToPrimitive;

use super::{disasm, Arch, Insn};
use crate::error::{Error, Result};
use crate::meta;
use crate::value::Value;

/// One output of `opc`: the instruction bytes and the meta variables in the order in which the
/// Python unit builds its keyword arguments (later duplicates replace earlier values in place,
/// as in a Python dict).
pub struct Item {
    pub insn: Insn,
    pub meta: Vec<(String, Value)>,
}

fn put(meta: &mut Vec<(String, Value)>, key: String, value: Value) {
    if let Some(slot) = meta.iter_mut().find(|(k, _)| *k == key) {
        slot.1 = value;
    } else {
        meta.push((key, value));
    }
}

/// `capstone.Cs.disasm(data, 0, count)` with `count = self.args.count or 0`: the binding passes
/// the count as a `size_t`, so negative and huge values wrap modulo 2**64.
pub fn count_argument(count: Option<&BigInt>) -> u64 {
    match count {
        None => 0,
        Some(c) => {
            let m: BigInt = c % (BigInt::from(1u8) << 64);
            let m = if m < BigInt::from(0) { m + (BigInt::from(1u8) << 64) } else { m };
            m.to_u64().unwrap_or(0)
        }
    }
}

/// `Unit.labelled` refuses meta variables that are derived from the chunk.
fn check_variable_names(meta: &[(String, Value)]) -> Result<()> {
    for (name, _) in meta {
        if meta::is_derived_name(name) {
            return Err(Error::Value(format!(
                "A unit attempted to set the meta variable \"{}\", but that name is reserved for a property that is derived from the chunk.",
                name
            )));
        }
    }
    Ok(())
}

/// `opc.process`. Items are produced one at a time by `each`, which receives them in order; an
/// error (such as a reserved variable name) ends the iteration after the items before it.
pub fn process(
    data: &[u8],
    mode: &str,
    count: u64,
    until: Option<&str>,
    nvar: &str,
    avar: &str,
    ovar: &str,
    mut each: impl FnMut(Item) -> Result<()>,
) -> Result<()> {
    let arch = Arch::from_name(&mode.to_lowercase())
        .ok_or_else(|| Error::Value(format!("invalid mode: {}", mode.to_lowercase())))?;
    let count = usize::try_from(count).unwrap_or(usize::MAX);
    // temp/bugs/disasm.md (1): Python raises on empty input; here it simply has no instructions.
    let insns = disasm(arch, data, 0, count).map_err(|e| Error::NotImplemented(e.to_string()))?;
    let until = until.map(|u| u.to_lowercase());
    for insn in insns {
        let mut kw: Vec<(String, Value)> = Vec::new();
        put(&mut kw, avar.to_string(), Value::int(insn.address));
        put(&mut kw, nvar.to_string(), Value::Str(insn.mnemonic.clone()));
        let ops = insn.op_str.clone();
        let operands: Vec<String> = ops.split(',').map(|s| py_strip(s).to_string()).collect();
        put(&mut kw, format!("{}s", ovar), Value::Str(ops.clone()));
        for (k, op) in operands.iter().enumerate() {
            if op.is_empty() {
                break;
            }
            let value = match crate::pyexpr::parse_int(op, 0) {
                Ok(v) => Value::Int(v),
                Err(_) => Value::Str(op.clone()),
            };
            put(&mut kw, format!("{}{}", ovar, k + 1), value);
        }
        check_variable_names(&kw)?;
        let stop = match &until {
            None => false,
            Some(u) => ops.to_lowercase().contains(u.as_str()) || insn.mnemonic.to_lowercase().contains(u.as_str()),
        };
        each(Item { insn, meta: kw })?;
        if stop {
            break;
        }
    }
    Ok(())
}

/// Python's `str.strip()` without arguments (capstone output is ASCII, but be exact anyway).
fn py_strip(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
}
