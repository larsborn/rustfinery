//! Port of `handlers/system.py`: external calls, files, environment answers, and the Kernel32
//! pseudo-commands. Everything is emulated in process: no file, process or network is touched.

use num_bigint::BigInt;
use num_traits::ToPrimitive;

use crate::scripts::base::pystr;
use crate::scripts::base::NodeId;

use super::super::engine::XlmEngine;
use super::super::pyops::R;
use super::super::references::XlmCursor;
use super::super::trace::XlmStatus;
use super::super::values::{ansi_bytes, is_number, is_number_str, wrap_str, XlmData, XlmOutcome, XlmValue};
use super::{eval_arg, partial, Handler};

const DIRECTORY: &str = r"C:\Users\user\Documents";

pub fn handler(name: &str) -> Option<Handler> {
    Some(match name {
        "APP.MAXIMIZE" => app_maximize,
        "CALL" => call_,
        "DIRECTORY" => directory,
        "ERROR" => error,
        "FILES" => files,
        "FOPEN" => fopen,
        "FSIZE" => fsize,
        "FWRITE" => fwrite,
        "FWRITELN" => fwriteln,
        "GET.CELL" => get_cell,
        "GET.DOCUMENT" => get_document,
        "GET.WINDOW" => get_window,
        "GET.WORKSPACE" => get_workspace,
        "Kernel32.RtlCopyMemory" => rtl_copy_memory,
        "Kernel32.VirtualAlloc" => virtual_alloc,
        "Kernel32.WriteProcessMemory" => write_process_memory,
        "REGISTER" => register,
        "REGISTER.ID" => register_id,
        _ => return None,
    })
}

fn wide(i: &BigInt) -> i128 {
    i.to_i128().unwrap_or(if i.sign() == num_bigint::Sign::Minus { i128::MIN / 4 } else { i128::MAX / 4 })
}

fn arguments(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<Vec<XlmValue>> {
    e.framed(1, |e| arguments_inner(e, call, cursor))
}

fn arguments_inner(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<Vec<XlmValue>> {
    let mut out = Vec::new();
    for node in e.args(call) {
        out.push(e.evaluate(node, cursor)?);
    }
    Ok(out)
}

fn texts(arguments: &[XlmValue]) -> String {
    arguments.iter().map(|a| a.text.clone()).collect::<Vec<_>>().join(",")
}

fn call_(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let args = arguments(e, call, cursor)?;
    let p = args.iter().any(|a| a.partial);
    Ok(XlmOutcome::of(XlmValue::make(
        XlmData::int(0),
        Some(format!("CALL({})", texts(&args))),
        p,
        false,
        None,
        None,
        false,
    )))
}

fn register(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    if e.args(call).len() < 4 {
        let s = e.spell(call)?;
        return Ok(XlmOutcome::with_status(XlmValue::texted(XlmData::int(0), s), XlmStatus::Error));
    }
    let args = arguments(e, call, cursor)?;
    let target = format!("{}.{}", args[0].unwrap(), args[1].unwrap());
    e.register_alias(&args[3].unwrap(), &target);
    Ok(XlmOutcome::of(XlmValue::texted(XlmData::int(0), format!("REGISTER({})", texts(&args)))))
}

fn register_id(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    if e.args(call).len() < 3 {
        let s = e.spell(call)?;
        return Ok(XlmOutcome::with_status(XlmValue::texted(XlmData::int(0), s), XlmStatus::Error));
    }
    let args = arguments(e, call, cursor)?;
    Ok(XlmOutcome::of(XlmValue::texted(
        XlmData::Str(format!("{}.{}", args[0].unwrap(), args[1].unwrap())),
        format!("REGISTER.ID({})", texts(&args)),
    )))
}

fn fopen(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let name = eval_arg(e, call, 0, cursor)?;
    let mut access = "1".to_string();
    let args = e.args(call);
    if args.len() > 1 {
        access = e.evaluate(args[1], cursor)?.value.py_str();
    }
    let file_name = if !name.partial { name.unwrap() } else { "default_name".to_string() };
    e.open_file(&file_name, &access);
    Ok(XlmOutcome::of(XlmValue::make(
        XlmData::Str(file_name),
        Some(format!("FOPEN({},{})", name.text, access)),
        name.partial,
        false,
        None,
        None,
        false,
    )))
}

fn fsize(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let name = eval_arg(e, call, 0, cursor)?;
    if name.partial {
        return Ok(partial(spelled));
    }
    let file_name = name.unwrap();
    let text = format!("FSIZE({})", wrap_str(&file_name, false));
    Ok(XlmOutcome::of(match e.files.size(&file_name) {
        None => XlmValue::partial_texted(XlmData::int(0), text),
        Some(size) => XlmValue::texted(XlmData::int(size as i64), text),
    }))
}

fn fwrite_impl(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor, line: &str) -> R<XlmOutcome> {
    let name = eval_arg(e, call, 0, cursor)?;
    let content = eval_arg(e, call, 1, cursor)?;
    let mut file_name = name.value.py_str();
    if pystr::strip(&file_name).is_empty() || is_number_str(&file_name) {
        file_name = e.files.first();
    }
    let written = content.unwrap();
    let took = e.write_file(&file_name, &format!("{}{}", written, line));
    Ok(XlmOutcome::of(XlmValue::make(
        XlmData::int(0),
        Some(format!("FWRITE({},{})", wrap_str(&file_name, false), wrap_str(&written, false))),
        !took,
        false,
        None,
        None,
        false,
    )))
}

fn fwrite(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    fwrite_impl(e, call, cursor, "")
}

fn fwriteln(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    fwrite_impl(e, call, cursor, "\r\n")
}

fn files(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let name = eval_arg(e, call, 0, cursor)?;
    let directory = name.unwrap();
    let text = format!("FILES({})", wrap_str(&directory, false));
    Ok(XlmOutcome::of(XlmValue::texted(XlmData::Str(directory), text)))
}

fn directory(_e: &mut XlmEngine<'_>, _call: NodeId, _cursor: &XlmCursor) -> R<XlmOutcome> {
    Ok(XlmOutcome::of(XlmValue::texted(XlmData::str(DIRECTORY), DIRECTORY)))
}

fn error(e: &mut XlmEngine<'_>, call: NodeId, _cursor: &XlmCursor) -> R<XlmOutcome> {
    let s = e.spell(call)?;
    Ok(XlmOutcome::of(XlmValue::texted(XlmData::int(0), s)))
}

fn app_maximize(_e: &mut XlmEngine<'_>, _call: NodeId, _cursor: &XlmCursor) -> R<XlmOutcome> {
    Ok(XlmOutcome::of(XlmValue::of_bool(true)))
}

fn get_workspace(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let args = e.args(call);
    if args.len() != 1 {
        return Ok(partial(spelled));
    }
    let number = e.evaluate(args[0], cursor)?;
    if number.partial || !is_number_str(&number.text) {
        return Ok(partial(spelled));
    }
    let index = XlmData::Str(number.unwrap()).int_float_i64()?;
    let answer = match e.environment.workspace(index) {
        Some(s) => XlmData::str(s),
        None => XlmData::None,
    };
    Ok(XlmOutcome::of(XlmValue::texted(answer, format!("GET.WORKSPACE({})", number.text))))
}

fn get_window(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let args = e.args(call);
    if args.len() != 1 {
        return Ok(XlmOutcome::with_status(XlmValue::texted(XlmData::str(""), spelled), XlmStatus::Error));
    }
    let number = e.evaluate(args[0], cursor)?;
    if number.partial || !is_number_str(&number.text) {
        return Ok(XlmOutcome::of(XlmValue::partial_texted(XlmData::str(""), format!("GET.WINDOW({})", number.text))));
    }
    let index = XlmData::Str(number.unwrap()).int_float_i64()?;
    let answer = e.environment.window_value(index, &e.view.workbook_name, &cursor.sheet).unwrap_or(XlmData::None);
    let window = e.environment.window(index);
    let text = window.map(|w| w.py_str());
    Ok(XlmOutcome::of(XlmValue::make(answer, text, false, false, None, None, false)))
}

fn get_document(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let number = eval_arg(e, call, 0, cursor)?;
    if number.partial || !is_number(&number.value) {
        return Ok(XlmOutcome::with_status(XlmValue::texted(XlmData::str(""), spelled), XlmStatus::Error));
    }
    let index = number.value.int_float_i64()?;
    match e.environment.document(index, &e.view.workbook_name, &cursor.sheet) {
        None => Ok(partial(spelled)),
        Some(answer) => Ok(XlmOutcome::of(XlmValue::texted(XlmData::Str(answer.clone()), answer))),
    }
}

fn get_cell(e: &mut XlmEngine<'_>, call: NodeId, _cursor: &XlmCursor) -> R<XlmOutcome> {
    Ok(partial(e.spell(call)?))
}

fn virtual_alloc(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let base = eval_arg(e, call, 0, cursor)?;
    let size = eval_arg(e, call, 1, cursor)?;
    if base.partial || size.partial || !is_number(&base.value) || !is_number(&size.value) {
        return Ok(partial(spelled));
    }
    let b = wide(&base.value.int_float()?);
    let s = wide(&size.value.int_float()?);
    let address = e.allocate_memory(b, s)?;
    Ok(XlmOutcome::of(XlmValue::texted(XlmData::Int(BigInt::from(address)), spelled)))
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn write_process_memory(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    if e.args(call).len() <= 4 {
        return Ok(partial(spelled));
    }
    let args = arguments(e, call, cursor)?;
    if args.iter().any(|a| a.partial) {
        return Ok(partial(spelled));
    }
    let base = args[1].value.int_float()?;
    let data = ansi_bytes(&args[2].value.py_str());
    let size = args[3].value.int_float()?;
    if !e.write_memory(wide(&base), &data, wide(&size)) {
        return Ok(XlmOutcome::with_status(XlmValue::texted(XlmData::int(0), spelled), XlmStatus::Error));
    }
    Ok(XlmOutcome::of(XlmValue::texted(
        XlmData::int(0),
        format!(
            "Kernel32.WriteProcessMemory({},{},\"{}\",{},{})",
            args[0].text,
            base,
            hex(&data),
            size,
            args[4].text
        ),
    )))
}

fn rtl_copy_memory(e: &mut XlmEngine<'_>, call: NodeId, cursor: &XlmCursor) -> R<XlmOutcome> {
    let spelled = e.spell(call)?;
    let a = e.args(call);
    if a.len() != 3 {
        return Ok(partial(spelled));
    }
    let destination = e.evaluate(a[0], cursor)?;
    let source = e.evaluate(a[1], cursor)?;
    let size = e.evaluate(a[2], cursor)?;
    if destination.partial || source.partial {
        return Ok(partial(spelled));
    }
    let data = ansi_bytes(&source.value.py_str());
    let target = wide(&destination.value.int_float()?);
    if !e.write_memory(target, &data, data.len() as i128) {
        return Ok(XlmOutcome::with_status(XlmValue::texted(XlmData::int(0), spelled), XlmStatus::Error));
    }
    Ok(XlmOutcome::of(XlmValue::texted(
        XlmData::int(0),
        format!("Kernel32.RtlCopyMemory({},\"{}\",{})", destination.text, hex(&data), size.text),
    )))
}
