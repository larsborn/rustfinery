//! Units `xlm` and `xlmp`.
#![cfg(any(not(office_only), office_xlm))]

use num_bigint::BigInt;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::excel::common::rc2ref;
use crate::id::{get_microsoft_format, get_office_xml_type, Fmt};
use crate::scripts::base::pystr;
use crate::scripts::xlm::trace::step_visible;
use crate::scripts::xlm::{XlmEngine, XlmStep, XlmView};
use crate::unit::{Out, Unit};
use crate::value::Value;

/// The interpreter recurses as deeply as the reference allows (ten thousand frames).
const STACK_SIZE: usize = 512 << 20;

fn handles(data: &[u8]) -> Option<bool> {
    if get_microsoft_format(data) == Some(Fmt::XLS) {
        return Some(true);
    }
    if get_office_xml_type(data) == Some(Fmt::XLSX) {
        return Some(true);
    }
    None
}

/// The visible steps of the run of a workbook (`visible_steps(engine.run(cell), filter)`).
fn trace(data: &[u8], args: &Args) -> Result<Vec<XlmStep>> {
    let level = args.count("filter") as i64;
    let day = args.i64("day")?;
    let cell = args.str("cell")?.to_string();
    let timeout = args.i64("timeout")?;
    let run = move || -> Result<Vec<XlmStep>> {
        let mut view = XlmView::from_bytes(data)?;
        let mut engine = XlmEngine::new(&mut view, day, timeout.max(0) as u64, 1_000_000);
        let mut steps = Vec::new();
        engine.run(&cell, &mut |step, _| {
            if step_visible(&step, level) {
                steps.push(step);
            }
            true
        });
        Ok(steps)
    };
    std::thread::scope(|scope| {
        match std::thread::Builder::new().stack_size(STACK_SIZE).spawn_scoped(scope, run) {
            Ok(handle) => handle.join().unwrap_or_else(|_| Err(Error::Value("the interpreter failed".into()))),
            Err(_) => Err(Error::Value("the interpreter could not be started".into())),
        }
    })
}

fn encoded(text: &str) -> Result<Vec<u8>> {
    if let Some((position, c)) = text.chars().enumerate().find(|(_, c)| pystr::is_surrogate(*c)) {
        return Err(Error::Value(format!(
            "'utf-8' codec can't encode character '\\u{:x}' in position {}: surrogates not allowed",
            pystr::ord(c),
            position
        )));
    }
    Ok(text.as_bytes().to_vec())
}

/// Deobfuscates Excel v4.0 (XLM) macros from XLS, XLSM, and XLSB documents.
#[derive(Default)]
pub struct Xlm;

impl Unit for Xlm {
    fn handles(&self, data: &[u8]) -> Option<bool> {
        handles(data)
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        for step in trace(&data.data, args)? {
            let text = encoded(&step.text)?;
            let cell = rc2ref(step.row, step.col)?;
            out.emit_labelled(
                text,
                [
                    ("cell", Value::Str(cell)),
                    ("depth", Value::Int(BigInt::from(step.indent))),
                    ("severity", Value::Int(BigInt::from(step.severity.value()))),
                    ("sheet", Value::Str(step.sheet.clone())),
                    ("status", Value::Str(step.status.name().to_string())),
                ],
            );
        }
        Ok(())
    }
}

/// The pretty-printed trace of `xlm`.
#[derive(Default)]
pub struct XlmP;

impl Unit for XlmP {
    fn handles(&self, data: &[u8]) -> Option<bool> {
        handles(data)
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        for step in trace(&data.data, args)? {
            encoded(&step.text)?;
            let cell = rc2ref(step.row, step.col)?;
            let pad = " ".repeat(2 * step.indent.max(0) as usize);
            let severity = match step.severity.value() {
                1 => ' ',
                2 => '*',
                _ => '!',
            };
            let padded = format!("{:>10}", cell);
            out.emit(format!("{} {}  {}{}", padded, severity, pad, step.text).into_bytes());
        }
        Ok(())
    }
}
