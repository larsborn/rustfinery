//! `refinery.lib.py.extract_code_from_buffer`, `decompile_buffer` and `disassemble_code`.
//!
//! The reference decompiles with decompyle3 and uncompyle6; with the feature `decompile`, their
//! port `crate::decompile` runs here. Where both fail, the reference prints their errors and a
//! disassembly. Without the feature, only that fallback exists and decompiling bytecode of a
//! version that one of them supports (Python 3.8 and older) is reported as not implemented.

use crate::error::{Error, Result};

use super::code::Code;
use super::dis::{disassemble, display_opname, op_module, Instruction};
use super::obj::{to_str, Obj};
use super::tables::{DECOMPYLE3_VERSIONS, UNCOMPYLE6_VERSIONS};
use super::xdis::load_module;

/// `refinery.lib.py.Code`
#[derive(Clone, Debug)]
pub struct PyCode {
    pub version: Vec<u32>,
    pub timestamp: Option<u32>,
    pub magic: u32,
    pub container: Obj,
    pub is_pypy: bool,
}

/// `extract_code_from_buffer(buffer, file_name)`
pub fn extract_code_from_buffer(buffer: &[u8], file_name: Option<&str>) -> Result<Vec<PyCode>> {
    let file_name = match file_name {
        Some(f) if !f.is_empty() => f,
        _ => "<unknown>",
    };
    let loaded = load_module(buffer, file_name)?;
    let codes = match &loaded.code {
        Obj::List(l) => l.borrow().clone(),
        other => vec![other.clone()],
    };
    Ok(codes
        .into_iter()
        .map(|container| PyCode {
            version: loaded.version.clone(),
            timestamp: loaded.timestamp,
            magic: loaded.magic_int,
            container,
            is_pypy: loaded.is_pypy,
        })
        .collect())
}

/// `disassemble_code(code, version)` with a version tuple.
pub fn disassemble_code(code: &Obj, version: &[u32]) -> Result<Vec<Instruction>> {
    let opc = op_module(version);
    match code {
        Obj::Code(c) => disassemble(c, opc),
        // xdis compiles a string as Python source code and disassembles the result
        Obj::Str(_) | Obj::Unicode2(_) => {
            Err(Error::NotImplemented("disassembly of a string, which xdis compiles as Python source".into()))
        }
        other => Err(Error::Type(format!("don't know how to disassemble {} objects", other.type_name()))),
    }
}

/// `xdis.version_info.version_tuple_to_str`
pub fn version_tuple_to_str(v: &[u32]) -> String {
    v.iter().take(3).map(|x| x.to_string()).collect::<Vec<_>>().join(".")
}

/// The comment lines that `decompile_buffer` writes for the decompilers that fail, or an error
/// if one of them would succeed.
fn decompiler_errors(code: &PyCode) -> Result<String> {
    let v2 = (code.version[0], code.version.get(1).copied().unwrap_or(0));
    if !matches!(code.container, Obj::Code(_)) {
        let what = to_str(&code.container);
        let mut errors = String::new();
        for name in ["decompyle3", "uncompyle6"] {
            errors.push_str(&format!("# Error while decompiling with {}:\n# {} does not smell like code\n", name, what));
        }
        return Ok(errors);
    }
    if DECOMPYLE3_VERSIONS.contains(&v2) || UNCOMPYLE6_VERSIONS.contains(&v2) {
        return Err(Error::NotImplemented(format!(
            "decompilation of Python {} bytecode (decompyle3, uncompyle6)",
            version_tuple_to_str(&code.version)
        )));
    }
    let message = format!("Unsupported Python version, {}, for decompilation", version_tuple_to_str(&code.version));
    let mut errors = String::new();
    for name in ["decompyle3", "uncompyle6"] {
        errors.push_str(&format!("# Error while decompiling with {}:\n# {}\n", name, message));
    }
    Ok(errors)
}

/// The disassembly of one code object as `decompile_buffer` prints it, and its instructions.
pub fn listing(code: &PyCode) -> Result<(String, Vec<Instruction>)> {
    let mut out = String::new();
    let instructions = disassemble_code(&code.container, &code.version)?;
    let width = instructions
        .iter()
        .map(|i| i.offset.to_string().len())
        .max()
        .ok_or_else(|| Error::Value("max() iterable argument is empty".into()))?;
    for i in instructions.iter() {
        let opname = display_opname(i.opname);
        let offset = format!("{:0width$}", i.offset, width = width);
        out.push_str(&format!("# {:>5} {} {}\n", offset, pad(&opname, 25), to_str(&i.argrepr)));
    }
    Ok((out, instructions))
}

/// The disassembly listing that `decompile_buffer` prints.
pub fn disassembly_listing(codes: &[PyCode]) -> Result<String> {
    let mut out = String::new();
    for code in codes {
        out.push_str(&listing(code)?.0);
    }
    out.push('\n');
    Ok(out)
}

fn pad(s: &str, width: usize) -> String {
    let n = s.chars().count();
    if n >= width {
        s.to_string()
    } else {
        format!("{}{}", s, " ".repeat(width - n))
    }
}

/// The decompilers on one code object: what the one that succeeded wrote, or the error
/// comments of all of them.
fn run_decompilers(code: &PyCode) -> Result<std::result::Result<String, String>> {
    #[cfg(feature = "decompile")]
    {
        let _ = decompiler_errors;
        match crate::decompile::decompile(code)? {
            crate::decompile::Outcome::Source(python) => Ok(Ok(python)),
            crate::decompile::Outcome::Errors(errors) => Ok(Err(errors)),
        }
    }
    #[cfg(not(feature = "decompile"))]
    {
        decompiler_errors(code).map(Err)
    }
}

/// The output of `decompile_buffer` when a decompiler succeeded: its leading comment lines
/// are removed.
fn decompiled(python: &str) -> Result<Vec<u8>> {
    #[cfg(feature = "decompile")]
    {
        Ok(crate::decompile::engine::strip_leading_comments(python)?.into_bytes())
    }
    #[cfg(not(feature = "decompile"))]
    {
        Ok(python.as_bytes().to_vec())
    }
}

/// `decompile_buffer(code)` for a code object from `extract_code_from_buffer`.
pub fn decompile_code(code: &PyCode) -> Result<Vec<u8>> {
    let errors = match run_decompilers(code)? {
        Ok(python) => return decompiled(&python),
        Err(errors) => errors,
    };
    let mut out = errors;
    out.push_str("# Generating Disassembly:\n\n");
    out.push_str(&disassembly_listing(std::slice::from_ref(code))?);
    Ok(out.into_bytes())
}

/// `decompile_buffer(buffer, file_name)` for raw data.
pub fn decompile_buffer(buffer: &[u8], file_name: Option<&str>) -> Result<Vec<u8>> {
    let codes = extract_code_from_buffer(buffer, file_name)?;
    let mut errors = String::new();
    let mut python = None;
    for code in codes.iter() {
        match run_decompilers(code)? {
            Ok(p) => python = Some(p),
            Err(e) => errors.push_str(&e),
        }
    }
    if let Some(python) = python.filter(|p| !p.is_empty()) {
        return decompiled(&python);
    }
    // the longest run of printable characters, if it is almost all of the input
    let mut best: &[u8] = &[];
    let mut found = false;
    let mut k = 0;
    while k < buffer.len() {
        let printable = |b: u8| (b' '..=b'~').contains(&b) || matches!(b, b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r');
        if printable(buffer[k]) {
            let s = k;
            while k < buffer.len() && printable(buffer[k]) {
                k += 1;
            }
            if !found || k - s > best.len() {
                best = &buffer[s..k];
                found = true;
            }
        } else {
            k += 1;
        }
    }
    if !found {
        return Err(Error::Value("max() iterable argument is empty".into()));
    }
    if buffer.len() - best.len() < 0x20 {
        return Ok(best.to_vec());
    }
    let mut out = errors;
    out.push_str("# Generating Disassembly:\n\n");
    out.push_str(&disassembly_listing(&codes)?);
    Ok(out.into_bytes())
}

/// The code object of a container, if it is one.
pub fn as_code(o: &Obj) -> Option<&Code> {
    match o {
        Obj::Code(c) => Some(c),
        _ => None,
    }
}
