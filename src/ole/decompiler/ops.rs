//! `VBADecompiler`: executes p-code instructions against a stack of strings to rebuild VBA source.
//!
//! The handlers are those of the reference. Python raises exceptions on odd input (a missing
//! operand, an empty stack where an item is indexed); the parser prints the message of such an
//! exception into the output, so the messages are reproduced here: `DecErr::Generic` carries the
//! text of `str(exception)`, `DecErr::PCode` the one of a `PCodeDecompilerError`.

use std::collections::HashSet;

use crate::ole::pcode::repr::{char_len, chars_drop_last, chars_from, inner, lstrip, str_repr, strip};
use crate::ole::pcode::{ArgInfo, FuncInfo, OpcodeArg, TypeRef};

use super::dispatch::dispatch;
use super::literals::{date_literal, div10000, float_int_str, format_float, vba_string_literal};

/// Signature of a handler method: its positional parameters (without `self`), how many of them
/// have defaults, and whether it takes `*args`.
pub struct Sig {
    pub name: &'static str,
    pub params: &'static [&'static str],
    pub defaults: usize,
    pub varargs: bool,
}

pub enum Dispatch {
    Override,
    Handler(Sig),
    Binary(&'static str),
    Unary(&'static str),
    Unknown,
}

#[derive(Debug, Clone)]
pub enum DecErr {
    /// `PCodeDecompilerError`
    PCode(String),
    /// any other exception, with the text of `str(exception)`
    Generic(String),
}

type R<T> = Result<T, DecErr>;

fn generic<T>(msg: impl Into<String>) -> R<T> {
    Err(DecErr::Generic(msg.into()))
}

fn pcode_err<T>(msg: impl Into<String>) -> R<T> {
    Err(DecErr::PCode(msg.into()))
}

const POP_EMPTY: &str = "pop from empty list";
const LIST_INDEX: &str = "list index out of range";
const TUPLE_INDEX: &str = "tuple index out of range";

/// Python's `int(text, 16)`.
fn hex_int(text: &str) -> R<i128> {
    let invalid = || DecErr::Generic(format!("invalid literal for int() with base 16: {}", str_repr(text)));
    let t = strip(text);
    let (neg, mut digits) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    if digits.len() >= 2 && (digits.starts_with("0x") || digits.starts_with("0X")) {
        digits = &digits[2..];
        digits = digits.strip_prefix('_').unwrap_or(digits);
    }
    if digits.is_empty() {
        return Err(invalid());
    }
    let mut value: i128 = 0;
    let mut underscore = true;
    for c in digits.chars() {
        if c == '_' {
            if underscore {
                return Err(invalid());
            }
            underscore = true;
            continue;
        }
        underscore = false;
        let d = c.to_digit(16).ok_or_else(invalid)?;
        value = value.checked_mul(16).and_then(|v| v.checked_add(d as i128)).ok_or_else(invalid)?;
    }
    if underscore {
        return Err(invalid());
    }
    Ok(if neg { -value } else { value })
}

fn hex_usize(text: &str) -> R<usize> {
    Ok(hex_int(text)?.max(0) as usize)
}

/// Python's `bytes.fromhex(text)` for the hex digits of a literal.
fn from_hex(text: &str) -> R<Vec<u8>> {
    let clean: Vec<char> = text.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len() % 2 != 0 || !clean.iter().all(|c| c.is_ascii_hexdigit()) {
        return generic("non-hexadecimal number found in fromhex() arg");
    }
    Ok(clean
        .chunks(2)
        .map(|p| ((p[0].to_digit(16).unwrap() << 4) | p[1].to_digit(16).unwrap()) as u8)
        .collect())
}

fn type_name_of(a: &OpcodeArg) -> &'static str {
    match a {
        OpcodeArg::Str(_) => "str",
        OpcodeArg::Type(_) => "TypeRef",
        OpcodeArg::Var(_) => "VarInfo",
        OpcodeArg::Func(_) => "FuncInfo",
        OpcodeArg::Dim(_) => "DimScope",
        OpcodeArg::Coerce(_) => "CoerceType",
        OpcodeArg::Rec(_) => "RecordInfo",
    }
}

fn no_attribute<T>(a: &OpcodeArg, attr: &str) -> R<T> {
    generic(format!("'{}' object has no attribute '{}'", type_name_of(a), attr))
}

const SUFFIX_FOR_TYPE: &[(&str, &str)] =
    &[("Integer", "%"), ("Long", "&"), ("Single", "!"), ("Double", "#"), ("Currency", "@"), ("String", "$")];

fn suffix_for(name: &str) -> Option<&'static str> {
    SUFFIX_FOR_TYPE.iter().find(|(k, _)| *k == name).map(|(_, v)| *v)
}

/// `VBADecompiler._type_annotation` with `USE_SUFFIX_NOTATION = None`.
pub fn type_annotation(type_ref: Option<&TypeRef>, as_new: bool) -> (String, String) {
    let Some(t) = type_ref.filter(|t| !t.name.is_empty()) else {
        if let Some(t) = type_ref {
            if t.is_array {
                return ("()".into(), String::new());
            }
        }
        return (String::new(), String::new());
    };
    if t.from_suffix && !as_new {
        if let Some(sfx) = suffix_for(&t.name) {
            return (if t.is_array { format!("{}()", sfx) } else { sfx.to_string() }, String::new());
        }
    }
    let array = if t.is_array { "()" } else { "" };
    let kw = if as_new { "As New" } else { "As" };
    (array.to_string(), format!("{} {}", kw, t.name))
}

fn render_arg(arg: &ArgInfo) -> String {
    let mut parts: Vec<String> = Vec::new();
    if arg.is_paramarray {
        parts.push("ParamArray".into());
    } else if arg.is_optional {
        parts.push("Optional".into());
    }
    if arg.is_byval {
        parts.push("ByVal".into());
    } else if arg.is_byref {
        parts.push("ByRef".into());
    }
    let (suffix, as_clause) = type_annotation(arg.type_.as_ref(), false);
    parts.push(format!("{}{}", arg.name, suffix));
    if !as_clause.is_empty() {
        parts.push(as_clause);
    }
    if let Some(dv) = &arg.default_value {
        let mut dv = dv.clone();
        if char_len(&dv) >= 2 && dv.starts_with('"') && dv.ends_with('"') {
            dv = vba_string_literal(inner(&dv));
        }
        parts.push(format!("= {}", dv));
    }
    parts.join(" ")
}

pub fn render_func(func: &FuncInfo) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !func.scope.is_empty() {
        parts.push(func.scope.clone());
    }
    if func.is_declare {
        parts.push("Declare".into());
        if func.is_ptrsafe {
            parts.push("PtrSafe".into());
        }
    }
    if func.is_static {
        parts.push("Static".into());
    }
    parts.push(func.kind.clone());
    let has_return_type = func.kind == "Function" || func.kind == "Property Get";
    let mut func_name = func.name.clone();
    let mut ret_suffix = String::new();
    let mut ret_as = String::new();
    if has_return_type {
        (ret_suffix, ret_as) = type_annotation(func.return_type.as_ref(), false);
        if !ret_suffix.is_empty() && !ret_suffix.starts_with('(') {
            func_name.push_str(&ret_suffix);
        }
    }
    let arg_strs: Vec<String> = func.args.iter().map(render_arg).collect();
    let name_and_args = match &func.lib_name {
        Some(lib) if func.is_declare && !lib.is_empty() => {
            let mut s = format!("{} Lib \"{}\"", func_name, lib);
            if let Some(alias) = func.alias_name.as_ref().filter(|a| !a.is_empty()) {
                s.push_str(&format!(" Alias \"{}\"", alias));
            }
            s.push_str(&format!("({})", arg_strs.join(", ")));
            s
        }
        _ => format!("{}({})", func_name, arg_strs.join(", ")),
    };
    parts.push(name_and_args);
    if !ret_as.is_empty() {
        if !ret_suffix.is_empty() {
            ret_as.push_str(&ret_suffix);
        }
        parts.push(ret_as);
    }
    parts.join(" ")
}

fn split_arg_list(text: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut depth: i64 = 0;
    let mut current = String::new();
    for ch in text.chars() {
        match ch {
            '(' => {
                depth += 1;
                current.push(ch);
            }
            ')' => {
                depth -= 1;
                current.push(ch);
            }
            ',' if depth == 0 => {
                parts.push(std::mem::take(&mut current));
            }
            _ => current.push(ch),
        }
    }
    if !current.is_empty() {
        parts.push(current);
    }
    parts
}

const DECLS: &[&str] = &[
    "Dim",
    "Global",
    "Private",
    "Public",
    "Protected",
    "Friend",
    "Protected Friend",
    "Shared",
    "Shadows",
    "Static",
    "ReadOnly",
];

fn pop_front(values: &mut Vec<String>) -> R<String> {
    if values.is_empty() {
        generic(POP_EMPTY)
    } else {
        Ok(values.remove(0))
    }
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Case-insensitive match of an ASCII keyword at the start of `s`, as Python's `re.IGNORECASE`
/// on a `str`; returns the rest.
fn keyword<'s>(s: &'s str, kw: &str) -> Option<&'s str> {
    let mut chars = s.char_indices();
    for k in kw.chars() {
        let (_, c) = chars.next()?;
        let k = k.to_ascii_lowercase();
        let ok = c.to_ascii_lowercase() == k
            || (k == 's' && c == '\u{17F}')
            || (k == 'k' && c == '\u{212A}')
            || (k == 'i' && (c == '\u{130}' || c == '\u{131}'));
        if !ok {
            return None;
        }
    }
    Some(match chars.next() {
        Some((i, _)) => &s[i..],
        None => "",
    })
}

fn spaces1(s: &str) -> Option<&str> {
    let rest = lstrip(s);
    if rest.len() == s.len() {
        None
    } else {
        Some(rest)
    }
}

fn boundary(s: &str) -> bool {
    !s.chars().next().is_some_and(is_word_char)
}

fn any_keyword<'s>(s: &'s str, kws: &[&str]) -> Vec<&'s str> {
    kws.iter().filter_map(|k| keyword(s, k)).collect()
}

/// `_PROC_OPEN.match(text)`
pub fn proc_open(text: &str) -> bool {
    let s = lstrip(text);
    let mut starts = vec![s];
    for rest in any_keyword(s, &["Public", "Private", "Friend"]) {
        if let Some(r) = spaces1(rest) {
            starts.push(r);
        }
    }
    let mut after_static = starts.clone();
    for s in &starts {
        if let Some(rest) = keyword(s, "Static") {
            if let Some(r) = spaces1(rest) {
                after_static.push(r);
            }
        }
    }
    for s in after_static {
        for rest in any_keyword(s, &["Sub", "Function"]) {
            if boundary(rest) {
                return true;
            }
        }
        if let Some(rest) = keyword(s, "Property") {
            if let Some(r) = spaces1(rest) {
                for rest in any_keyword(r, &["Get", "Let", "Set"]) {
                    if boundary(rest) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// `_PROC_CLOSE.match(text)`
pub fn proc_close(text: &str) -> bool {
    let s = lstrip(text);
    let Some(rest) = keyword(s, "End") else {
        return false;
    };
    let Some(rest) = spaces1(rest) else {
        return false;
    };
    any_keyword(rest, &["Sub", "Function", "Property"]).into_iter().any(boundary)
}

pub struct VBADecompiler {
    pub stack: Vec<String>,
    pub indent_level: i64,
    pub indent_increase_pending: bool,
    pub has_bos: bool,
    pub one_line_if: i64,
    pub has_structural_prefix: bool,
    lbif_indent_stack: Vec<i64>,
    pub enum_lines: HashSet<usize>,
    pub current_line: usize,
    loop_depth: i64,
}

impl Default for VBADecompiler {
    fn default() -> Self {
        Self::new()
    }
}

impl VBADecompiler {
    pub fn new() -> Self {
        VBADecompiler {
            stack: Vec::new(),
            indent_level: 0,
            indent_increase_pending: false,
            has_bos: false,
            one_line_if: 0,
            has_structural_prefix: false,
            lbif_indent_stack: Vec::new(),
            enum_lines: HashSet::new(),
            current_line: 0,
            loop_depth: 0,
        }
    }

    fn pop(&mut self) -> String {
        self.stack.pop().unwrap_or_default()
    }

    fn push(&mut self, s: impl Into<String>) {
        self.stack.push(s.into());
    }

    fn top(&self) -> R<&str> {
        match self.stack.last() {
            Some(s) => Ok(s),
            None => generic(LIST_INDEX),
        }
    }

    fn drain(&mut self) -> Vec<String> {
        std::mem::take(&mut self.stack)
    }

    fn pop_n(&mut self, n: usize) -> Vec<String> {
        let mut params: Vec<String> = (0..n).map(|_| self.pop()).collect();
        params.reverse();
        params
    }

    fn pop_params(&mut self, num_hex: &str) -> R<Vec<String>> {
        let n = hex_usize(num_hex)?;
        Ok(self.pop_n(n))
    }

    fn binary_op(&mut self, op: &str) {
        let rhs = self.pop();
        let lhs = self.pop();
        self.push(format!("{} {} {}", lhs, op, rhs));
    }

    fn unary_prefix(&mut self, prefix: &str) {
        let v = self.pop();
        self.push(format!("{}{}", prefix, v));
    }

    fn unary_fn(&mut self, name: &str) {
        let v = self.pop();
        self.push(format!("{}({})", name, v));
    }

    fn mem_access(&mut self, sep: &str, var: &str) {
        let v = self.pop();
        self.push(format!("{}{}{}", v, sep, var));
    }

    fn redim_body(&mut self, args: &mut Vec<OpcodeArg>, obj_prefix: &str) -> R<String> {
        let mut preserve = false;
        if args.first().and_then(OpcodeArg::as_str) == Some("(Preserve)") {
            args.remove(0);
            preserve = true;
        }
        let var_name = match args.iter().find_map(|a| if let OpcodeArg::Var(v) = a { Some(v) } else { None }) {
            Some(v) => v.name.clone(),
            None => match args.first() {
                Some(a) => a.py_str(),
                None => return generic(LIST_INDEX),
            },
        };
        let mut values = self.drain();
        let mut val;
        if values.first().is_some_and(|v| v.starts_with("ReDim")) {
            val = format!("{}, {}{}(", values.remove(0), obj_prefix, var_name);
        } else {
            val = String::from("ReDim ");
            if preserve {
                val.push_str("Preserve ");
            }
            val.push_str(&format!("{}{}(", obj_prefix, var_name));
        }
        let first1 = pop_front(&mut values)?;
        let first2 = pop_front(&mut values)?;
        if first1 == "OptionBase" {
            val.push_str(&first2);
        } else {
            val.push_str(&format!("{} To {}", first1, first2));
        }
        while !values.is_empty() {
            val.push_str(", ");
            let v1 = pop_front(&mut values)?;
            let v2 = pop_front(&mut values)?;
            if v1 == "OptionBase" {
                val.push_str(&v2);
            } else {
                val.push_str(&format!("{} To {}", v1, v2));
            }
        }
        val.push(')');
        Ok(val)
    }

    fn redim_as_suffix(args: &[OpcodeArg]) -> String {
        let t = args.iter().find_map(|a| if let OpcodeArg::Type(t) = a { Some(t) } else { None });
        match t {
            Some(t) if !t.name.is_empty() && t.name != "Variant" => format!(" As {}", t.name),
            _ => String::new(),
        }
    }

    fn collect_print_elements(&mut self) -> R<String> {
        let elmts = self.drain();
        let Some(first) = elmts.first() else {
            return generic(LIST_INDEX);
        };
        let mut val = first.clone();
        for (pos, e) in elmts.iter().enumerate().skip(1) {
            if (e == ";" || e == ",") && pos != 1 {
                val.push_str(e);
            } else {
                val.push(' ');
                val.push_str(e);
            }
        }
        Ok(val)
    }

    fn collect_print_simple(&mut self) -> R<String> {
        let elmts = self.drain();
        let Some(first) = elmts.first() else {
            return generic(LIST_INDEX);
        };
        let mut val = first.clone();
        for e in &elmts[1..] {
            val.push(' ');
            val.push_str(e);
        }
        Ok(val)
    }

    fn call_params(&mut self, mut val: String, nb: usize, is_call: bool) -> String {
        let params = self.pop_n(nb);
        let mut end_val = "";
        if let Some(first) = params.first() {
            if params.len() == 1 && first.starts_with('(') && first.ends_with(')') && !is_call {
                val.push('(');
                val.push_str(inner(first));
                end_val = ")";
            } else if is_call {
                val.push('(');
                val.push_str(first);
                end_val = ")";
            } else {
                val.push(' ');
                val.push_str(first);
            }
            for p in &params[1..] {
                val.push_str(", ");
                val.push_str(p);
            }
        }
        val.push_str(end_val);
        val
    }

    fn build_call(&mut self, mut args: Vec<String>, target_prefix: &str) -> R<()> {
        let mut is_call = false;
        if args.first().map(String::as_str) == Some("(Call)") {
            args.remove(0);
            is_call = true;
        }
        let name = if args.is_empty() { String::new() } else { args[..args.len() - 1].join(" ") };
        let val = if is_call { format!("Call {}{}", target_prefix, name) } else { format!("{}{}", target_prefix, name) };
        let Some(last) = args.last() else {
            return generic(LIST_INDEX);
        };
        let nb = hex_usize(last)?;
        let val = self.call_params(val, nb, is_call);
        self.push(val);
        Ok(())
    }

    fn lock_unlock(&mut self, keyword: &str) {
        match self.stack.len() {
            3 => {
                let last = self.pop();
                let first = self.pop();
                let chan = self.pop();
                self.push(format!("{} {}, {} To {}", keyword, chan, first, last));
            }
            2 => {
                let rec = self.pop();
                let chan = self.pop();
                self.push(format!("{} {}, {}", keyword, chan, rec));
            }
            1 => {
                let v = self.pop();
                self.push(format!("{} {}", keyword, v));
            }
            _ => {}
        }
    }

    fn mid_statement(&mut self, name: &str) {
        if self.stack.len() > 3 {
            let length = self.pop();
            let start = self.pop();
            let obj = self.pop();
            let rhs = self.pop();
            self.push(format!("{}({}, {}, {}) = {}", name, obj, start, length, rhs));
        } else {
            let start = self.pop();
            let obj = self.pop();
            let rhs = self.pop();
            self.push(format!("{}({}, {}) = {}", name, obj, start, rhs));
        }
    }

    fn push_case(&mut self, clause: String) {
        if self.stack.last().is_some_and(|t| t.starts_with("Case ")) {
            let prev = self.pop();
            self.push(format!("{}, {}", prev, clause));
        } else {
            self.push(format!("Case {}", clause));
        }
    }

    fn loop_close(&mut self) {
        if self.loop_depth > 0 {
            self.loop_depth -= 1;
            self.indent_level -= 1;
        }
    }

    fn patch_optional_defaults(&mut self, decl: String) -> String {
        let (Some(open), Some(close)) = (decl.find('('), decl.rfind(')')) else {
            return decl;
        };
        let arg_text = if open < close { &decl[open + 1..close] } else { "" };
        if !arg_text.contains("Optional ") || self.stack.is_empty() {
            return decl;
        }
        let mut parts = split_arg_list(arg_text);
        let defaults = self.drain();
        let mut di = 0;
        let mut changed = false;
        for part in parts.iter_mut() {
            let stripped = strip(part);
            if !stripped.starts_with("Optional ") {
                continue;
            }
            if stripped.contains('=') {
                continue;
            }
            if di >= defaults.len() {
                break;
            }
            *part = format!("{} = {}", part, defaults[di]);
            di += 1;
            changed = true;
        }
        for leftover in defaults[di..].iter().rev() {
            self.stack.push(leftover.clone());
        }
        if !changed {
            return decl;
        }
        format!("{}{}{}", &decl[..open + 1], parts.join(", "), &decl[close..])
    }

    fn funcdefn(&mut self, arg: &OpcodeArg) -> R<()> {
        let OpcodeArg::Func(func) = arg else {
            return no_attribute(arg, "scope");
        };
        let val = render_func(func);
        let val = self.patch_optional_defaults(val);
        self.push(val);
        if !func.is_declare {
            self.indent_increase_pending = true;
        }
        self.loop_depth = 0;
        Ok(())
    }

    fn vardefn(&mut self, args: &[OpcodeArg]) -> R<()> {
        let mut var_info = None;
        let mut type_ref = None;
        for a in args {
            match a {
                OpcodeArg::Var(v) => var_info = Some(v),
                OpcodeArg::Type(t) => type_ref = Some(t),
                _ => {}
            }
        }
        let Some(var_info) = var_info else {
            return pcode_err("VarDefn without VarInfo");
        };
        let mut var = String::new();
        if var_info.has_withevents {
            var.push_str("WithEvents ");
        }
        var.push_str(&var_info.name);
        let as_type = type_ref.or(var_info.type_.as_ref());
        let (suffix, as_clause) = type_annotation(as_type, var_info.has_new);
        var.push_str(&suffix);
        let ending = if as_clause.is_empty() { String::new() } else { format!(" {}", as_clause) };
        let stacktop = self.pop();
        if stacktop == "DimImplicit" {
            self.push(format!("{}{}", var, ending));
            return Ok(());
        }
        if DECLS.contains(&stacktop.as_str()) {
            self.push(format!("{} {}{}", stacktop, var, ending));
            return Ok(());
        }
        self.push(stacktop);
        let mut values = self.drain();
        if values.len() == 1 {
            for decl in DECLS {
                if values[0].starts_with(decl) {
                    let v = format!("{}, {}{}", values[0], var, ending);
                    self.push(v);
                    return Ok(());
                }
            }
        }
        if values[0].contains("Const") {
            let decl_part = pop_front(&mut values)?;
            let end_val = format!(" = {}", pop_front(&mut values)?);
            if !values.is_empty() {
                return pcode_err("undefined variable declaration");
            }
            self.push(format!("{} {}{}{}", decl_part, var, ending, end_val));
            return Ok(());
        }
        let mut decl_prefix = String::new();
        if DECLS.contains(&values[0].as_str()) {
            decl_prefix = format!("{} ", values.remove(0));
        } else if values[0] == "DimImplicit" {
            values.remove(0);
        } else {
            for decl in DECLS {
                if values[0].starts_with(decl) {
                    decl_prefix = format!("{}, ", values.remove(0));
                    break;
                }
            }
        }
        let ending_stripped = strip(&ending);
        if ending_stripped.starts_with("As") && values.len() == 1 {
            let type_name = chars_from(ending_stripped, 3);
            self.push(format!("{}{} As {} * {}", decl_prefix, var, type_name, values[0]));
            return Ok(());
        }
        if values.len() == 1 {
            self.push(format!("{}{}({}){}", decl_prefix, var, values[0], ending));
            return Ok(());
        }
        let mut val = format!("{}{}(", decl_prefix, var);
        let v1 = pop_front(&mut values)?;
        let v2 = pop_front(&mut values)?;
        if v1 == "OptionBase" {
            val.push_str(&v2);
        } else {
            val.push_str(&format!("{} To {}", v1, v2));
        }
        while !values.is_empty() {
            val.push_str(", ");
            let v1 = pop_front(&mut values)?;
            let v2 = pop_front(&mut values)?;
            if v1 == "OptionBase" {
                val.push_str(&v2);
            } else {
                val.push_str(&format!("{} To {}", v1, v2));
            }
        }
        val.push(')');
        val.push_str(&ending);
        self.push(val);
        Ok(())
    }

    /// Dispatch a single opcode with its arguments.
    pub fn execute(&mut self, opcode: &str, args: &[OpcodeArg]) -> R<()> {
        match dispatch(opcode) {
            Dispatch::Override => {
                if !args.is_empty() {
                    return generic(format!(
                        "<lambda>() takes 1 positional argument but {} were given",
                        args.len() + 1
                    ));
                }
                match opcode {
                    "FnCurDir$" => self.push("CurDir$"),
                    "FnError$" => self.push("Error$"),
                    "Mid$" => self.mid_statement("Mid$"),
                    _ => self.mid_statement("MidB$"),
                }
                Ok(())
            }
            Dispatch::Handler(sig) => {
                check_arity(&sig, args.len())?;
                self.handle(sig.name, args)
            }
            Dispatch::Binary(op) => {
                self.binary_op(op);
                Ok(())
            }
            Dispatch::Unary(name) => {
                self.unary_fn(name);
                Ok(())
            }
            Dispatch::Unknown => pcode_err(format!("unknown opcode: {}", opcode)),
        }
    }

    pub fn apply_pending_indent(&mut self) {
        if self.indent_increase_pending {
            self.indent_level += 1;
        }
        self.indent_increase_pending = false;
    }

    fn handle(&mut self, name: &str, args: &[OpcodeArg]) -> R<()> {
        let a = |i: usize| -> String { args.get(i).map(OpcodeArg::py_str).unwrap_or_default() };
        let strs = |from: usize| -> Vec<String> { args.iter().skip(from).map(OpcodeArg::py_str).collect() };
        // `' '.join(args[:-1])` and `args[-1]` of handlers that take `*args`
        let head_last = || -> R<(String, String)> {
            let all = strs(0);
            match all.split_last() {
                Some((last, head)) => Ok((head.join(" "), last.clone())),
                None => generic(TUPLE_INDEX),
            }
        };
        match name {
            "_op_not" => self.unary_prefix("Not "),
            "_op_umi" => self.unary_prefix("-"),
            "_op_paren" => {
                let v = self.pop();
                self.push(format!("({})", v));
            }
            "_op_sharp" => {
                let v = self.pop();
                self.push(format!("#{}", v));
            }
            "_op_ldlhs" => return pcode_err("not implemented: LdLHS"),
            "_op_ld" => {
                let mut var = a(0);
                if var == "id_FFFF" {
                    var = "Me".into();
                }
                self.push(var);
            }
            "_op_memld" => self.mem_access(".", &a(0)),
            "_op_dictld" => self.mem_access("!", &a(0)),
            "_op_indexld" => {
                let obj = self.pop();
                let params = self.pop_params(&a(0))?;
                self.push(format!("{}({})", obj, params.join(", ")));
            }
            "_op_argsld" | "_op_argsarray" => {
                let (var, n) = head_last()?;
                let params = self.pop_params(&n)?;
                self.push(format!("{}({})", var, params.join(", ")));
            }
            "_op_argsmemld" | "_op_argsdictld" => {
                let sep = if name == "_op_argsmemld" { "." } else { "!" };
                let (var, n) = head_last()?;
                let obj = self.pop();
                let params = self.pop_params(&n)?;
                self.push(format!("{}{}{}({})", obj, sep, var, params.join(", ")));
            }
            "_op_st" | "_op_setorst" => {
                let v = self.pop();
                self.push(format!("{} = {}", a(0), v));
            }
            "_op_memst" => {
                let obj = format!("{}.{}", self.pop(), a(0));
                let v = self.pop();
                self.push(format!("{} = {}", obj, v));
            }
            "_op_dictst" => {
                let obj = self.pop();
                let v = self.pop();
                self.push(format!("{}!{} = {}", obj, a(0), v));
            }
            "_op_indexst" | "_op_indexset" => {
                let obj = self.pop();
                let params = self.pop_params(&a(0))?;
                let v = self.pop();
                let set = if name == "_op_indexset" { "Set " } else { "" };
                self.push(format!("{}{}({}) = {}", set, obj, params.join(", "), v));
            }
            "_op_argsst" => {
                let (var, n) = head_last()?;
                let params = self.pop_params(&n)?;
                let v = self.pop();
                self.push(format!("{}({}) = {}", var, params.join(", "), v));
            }
            "_op_argsmemst" | "_op_argsdictst" => {
                let sep = if name == "_op_argsmemst" { "." } else { "!" };
                let (var, n) = head_last()?;
                let obj = format!("{}{}", self.pop(), sep);
                let params = self.pop_params(&n)?;
                let v = self.pop();
                self.push(format!("{}{}({}) = {}", obj, var, params.join(", "), v));
            }
            "_op_set" => {
                let v = self.pop();
                self.push(format!("Set {} = {}", a(0), v));
            }
            "_op_memset" | "_op_dictset" => {
                let sep = if name == "_op_memset" { "." } else { "!" };
                let obj = self.pop();
                let v = self.pop();
                self.push(format!("Set {}{}{} = {}", obj, sep, a(0), v));
            }
            "_op_argsset" => {
                let arg = self.pop();
                let v = self.pop();
                self.push(format!("Set {}({}) = {}", a(0), arg, v));
            }
            "_op_argsmemset" | "_op_argsdictset" => {
                let sep = if name == "_op_argsmemset" { "." } else { "!" };
                let (var, n) = head_last()?;
                let obj = self.pop();
                let params = self.pop_params(&n)?;
                let v = self.pop();
                self.push(format!("Set {}{}{}({}) = {}", obj, sep, var, params.join(", "), v));
            }
            "_op_memldwith" => self.push(format!(".{}", a(0))),
            "_op_dictldwith" => self.push(format!("!{}", a(0))),
            "_op_argsmemldwith" | "_op_argsdictldwith" => {
                let sep = if name == "_op_argsmemldwith" { "." } else { "!" };
                let (var, n) = head_last()?;
                let params = self.pop_params(&n)?;
                self.push(format!("{}{}({})", sep, var, params.join(", ")));
            }
            "_op_memstwith" => {
                let v = self.pop();
                self.push(format!(".{} = {}", a(0), v));
            }
            "_op_dictstwith" => {
                let v = self.pop();
                self.push(format!("!{} = {}", a(0), v));
            }
            "_op_argsmemstwith" => {
                let (var, n) = head_last()?;
                let params = self.pop_params(&n)?;
                let v = self.pop();
                self.push(format!(".{}({}) = {}", var, params.join(", "), v));
            }
            "_op_argsdictstwith" => {
                let all = strs(0);
                let var = if all.len() > 1 {
                    all[..all.len() - 1].join(" ")
                } else {
                    match all.first() {
                        Some(v) => v.clone(),
                        None => return generic(TUPLE_INDEX),
                    }
                };
                let v = self.pop();
                self.push(format!("!{} = {}", var, v));
            }
            "_op_memsetwith" => {
                let v = self.pop();
                self.push(format!("Set .{} = {}", a(0), v));
            }
            "_op_dictsetwith" => {
                let v = self.pop();
                self.push(format!("Set !{} = {}", a(0), v));
            }
            // Python bug: `!` also for the member form (bugs/office-pcode.md #3)
            "_op_argsmemsetwith" | "_op_argsdictsetwith" => {
                let (var, n) = head_last()?;
                let params = self.pop_params(&n)?;
                let v = self.pop();
                self.push(format!("Set !{}({}) = {}", var, params.join(", "), v));
            }
            "_op_argscall" => {
                let all = strs(0);
                let Some(first) = all.first() else {
                    return generic(TUPLE_INDEX);
                };
                let is_call = first == "(Call)";
                let nb = hex_usize(all.last().unwrap())?;
                let val = if is_call {
                    let name = if all.len() >= 2 { all[1..all.len() - 1].join(" ") } else { String::new() };
                    format!("Call {}", name)
                } else {
                    all[..all.len() - 1].join(" ")
                };
                let val = self.call_params(val, nb, is_call);
                self.push(val);
            }
            "_op_argsmemcall" => {
                let prefix = format!("{}.", self.pop());
                self.build_call(strs(0), &prefix)?;
            }
            "_op_argsmemcallwith" => self.build_call(strs(0), ".")?,
            "_op_assert" => {
                let v = self.pop();
                self.push(format!("Debug.Assert {}", v));
            }
            "_op_bos" => {
                if hex_int(&a(0))? == 0 {
                    let v = self.pop();
                    self.push(format!("{}:", v));
                }
                self.has_bos = true;
            }
            "_op_bosimplicit" => self.has_bos = true,
            "_op_bol" => return pcode_err("not implemented: BoL"),
            "_op_ldaddressof" => self.push(format!("AddressOf {}", a(0))),
            "_op_memaddressof" => {
                let v = self.pop();
                self.push(format!("AddressOf {}.{}", v, a(0)));
            }
            "_op_case" => {
                let v = self.pop();
                self.push_case(v);
            }
            "_op_caseto" => {
                let upper = self.pop();
                let lower = self.pop();
                self.push_case(format!("{} To {}", lower, upper));
            }
            "_op_casegt" | "_op_caselt" | "_op_casege" | "_op_casele" | "_op_casene" | "_op_caseeq" => {
                let op = match name {
                    "_op_casegt" => ">",
                    "_op_caselt" => "<",
                    "_op_casege" => ">=",
                    "_op_casele" => "<=",
                    "_op_casene" => "<>",
                    _ => "=",
                };
                let v = self.pop();
                self.push_case(format!("Is {} {}", op, v));
            }
            "_op_caseelse" => self.push("Case Else"),
            "_op_casedone" => {}
            "_op_circle" => {
                let obj = self.pop();
                let params = self.pop_n(7);
                let mut val = format!("{}.Circle ({}, {}), {}", obj, params[0], params[1], params[2]);
                let mut trailing: Vec<String> = params[3..].to_vec();
                while trailing.last().is_some_and(|p| p == "0") {
                    trailing.pop();
                }
                for p in trailing {
                    if p == "0" {
                        val.push_str(", ");
                    } else {
                        val.push_str(&format!(", {}", p));
                    }
                }
                self.push(val);
            }
            "_op_close" => {
                let params = self.pop_params(&a(0))?;
                self.push(format!("Close {}", params.join(", ")));
            }
            "_op_closeall" => self.push("Close"),
            "_op_coerce" => {
                let arg = &args[0];
                let OpcodeArg::Coerce(t) = arg else {
                    return no_attribute(arg, "type_short");
                };
                let f = match t.as_str() {
                    "?" => "CLngPtr",
                    "Str" => "CStr",
                    "Var" => "CVar",
                    "Sng" => "CSng",
                    "Lng" => "CLng",
                    "Int" => "CInt",
                    "Dbl" => "CDbl",
                    "Date" => "CDate",
                    "Cur" => "CCur",
                    "Byte" => "CByte",
                    "Bool" => "CBool",
                    _ => return pcode_err(format!("not implemented coerce type: {}", t)),
                };
                let v = self.pop();
                self.push(format!("{}({})", f, v));
            }
            "_op_coercevar" => {
                let arg = &args[0];
                let OpcodeArg::Coerce(t) = arg else {
                    return no_attribute(arg, "type_short");
                };
                if t == "Err" {
                    let v = self.pop();
                    self.push(format!("CVErr({})", v));
                } else {
                    return pcode_err(format!("not implemented coercevar type: {}", t));
                }
            }
            "_op_context" => {}
            "_op_debug" => self.push("Debug"),
            "_op_deftype" => {
                let start = hex_int(&a(1))? + 'A' as i128;
                let end = hex_int(&a(2))? + 'A' as i128;
                let to_char = |n: i128| -> R<char> {
                    if !(0..0x110000).contains(&n) {
                        return generic("chr() arg not in range(0x110000)");
                    }
                    // A lone surrogate cannot be held in a Rust string; Python would fail later
                    // when it encodes the output.
                    Ok(char::from_u32(n as u32).unwrap_or('\u{FFFD}'))
                };
                let s = to_char(start)?;
                let e = to_char(end)?;
                let arg = &args[0];
                let OpcodeArg::Coerce(t) = arg else {
                    return no_attribute(arg, "type_short");
                };
                if s == e {
                    self.push(format!("Def{} {}", t, s));
                } else {
                    self.push(format!("Def{} {}-{}", t, s, e));
                }
            }
            "_op_dim" => {
                let val = match args.first() {
                    Some(OpcodeArg::Dim(k)) => k.join(" "),
                    Some(other) => other.py_str(),
                    None => "Dim".into(),
                };
                self.push(val);
            }
            "_op_dimimplicit" => self.push("DimImplicit"),
            "_op_do" => {
                self.push("Do");
                self.indent_increase_pending = true;
                self.loop_depth += 1;
            }
            "_op_doevents" => self.push("DoEvents"),
            "_op_dounitil" | "_op_dowhile" => {
                let kw = if name == "_op_dounitil" { "Until" } else { "While" };
                let v = self.pop();
                self.push(format!("Do {} {}", kw, v));
                self.indent_increase_pending = true;
                self.loop_depth += 1;
            }
            "_op_else" => self.push("Else"),
            "_op_elseblock" => {
                self.push("Else");
                self.indent_level -= 1;
                self.indent_increase_pending = true;
                self.has_structural_prefix = true;
            }
            "_op_elseifblock" => {
                let v = self.pop();
                self.push(format!("ElseIf {} Then", v));
                self.indent_level -= 1;
                self.indent_increase_pending = true;
                self.has_structural_prefix = true;
            }
            "_op_elseiftypeblock" => {
                let obj = self.pop();
                self.push(format!("ElseIf TypeOf {} Is {} Then", obj, a(0)));
                self.indent_level -= 1;
                self.indent_increase_pending = true;
                self.has_structural_prefix = true;
            }
            "_op_end" => self.push("End"),
            "_op_endcontext" => {}
            "_op_endfunc" | "_op_endprop" | "_op_endsub" => {
                self.push(match name {
                    "_op_endfunc" => "End Function",
                    "_op_endprop" => "End Property",
                    _ => "End Sub",
                });
                self.indent_level = (self.indent_level - 1).max(0);
                self.loop_depth = 0;
            }
            "_op_endif" => {
                if self.one_line_if > 0 {
                    self.one_line_if -= 1;
                } else {
                    self.push("End If");
                    self.indent_level -= 1;
                }
            }
            "_op_endifblock" | "_op_endselect" | "_op_endtype" | "_op_endwith" | "_op_endenum" => {
                self.push(match name {
                    "_op_endifblock" => "End If",
                    "_op_endselect" => "End Select",
                    "_op_endtype" => "End Type",
                    "_op_endwith" => "End With",
                    _ => "End Enum",
                });
                self.indent_level -= 1;
            }
            "_op_endimmediate" => return pcode_err("not implemented: EndImmediate"),
            "_op_erase" => {
                let n = hex_usize(&a(0))?;
                let params = self.pop_n(n);
                self.push(format!("Erase {}", params.join(", ")));
            }
            "_op_error" => {
                let v = self.pop();
                self.push(format!("Error {}", v));
            }
            // Python bug: always fails with one operand (bugs/office-pcode.md #2)
            "_op_eventdecl" => {
                let all = strs(0);
                if all.len() < 2 {
                    return generic(TUPLE_INDEX);
                }
                let mut val = all[1].clone();
                for x in all.iter().take(all.len() - 1).skip(2) {
                    val.push(' ');
                    val.push_str(x);
                }
                let last = chars_drop_last(&all[all.len() - 1], 1).to_string();
                self.push(format!("Event {} {}", val, last));
            }
            "_op_raiseevent" => {
                let nb = hex_usize(&a(1))?;
                let mut suffix = String::new();
                if nb > 0 {
                    let params = self.pop_n(nb);
                    suffix = format!("({})", params.join(", "));
                }
                self.push(format!("RaiseEvent {}{}", a(0), suffix));
            }
            "_op_argsmemraiseevent" | "_op_argsmemraiseeventwith" => {
                let nb = hex_usize(&a(1))?;
                let mut val = if name == "_op_argsmemraiseevent" {
                    let obj = self.pop();
                    format!("RaiseEvent {}.{}(", obj, a(0))
                } else {
                    format!("RaiseEvent .{}(", a(0))
                };
                if nb > 0 {
                    let params = self.pop_n(nb);
                    val.push_str(&params.join(", "));
                    val.push(')');
                }
                self.push(val);
            }
            "_op_exitdo" => self.push("Exit Do"),
            "_op_exitfor" => self.push("Exit For"),
            "_op_exitfunc" => self.push("Exit Function"),
            "_op_exitprop" => self.push("Exit Property"),
            "_op_exitsub" => self.push("Exit Sub"),
            "_op_fncurdir" => self.push("CurDir"),
            "_op_fndir" | "_op_fnformat" => {
                let n = if args.is_empty() { "0x0000".to_string() } else { a(0) };
                let params = self.pop_params(&n)?;
                let f = if name == "_op_fndir" { "Dir" } else { "Format" };
                if params.is_empty() {
                    self.push(f);
                } else {
                    self.push(format!("{}({})", f, params.join(", ")));
                }
            }
            "_op_empty0" => self.push(""),
            "_op_empty1" => self.push("Empty"),
            "_op_fnerror" => self.push("Error"),
            "_op_fnfreefile" => self.push("FreeFile"),
            "_op_fninstr" | "_op_fninstrb" | "_op_fnstrcomp" => {
                let a2 = self.pop();
                let a1 = self.pop();
                let f = match name {
                    "_op_fninstr" => "Instr",
                    "_op_fninstrb" => "InstrB",
                    _ => "StrComp",
                };
                self.push(format!("{}({}, {})", f, a1, a2));
            }
            "_op_fninstr3" | "_op_fninstrb3" | "_op_fnstrcomp3" => {
                let a3 = self.pop();
                let a2 = self.pop();
                let a1 = self.pop();
                let f = match name {
                    "_op_fninstr3" => "Instr",
                    "_op_fninstrb3" => "InstrB",
                    _ => "StrComp",
                };
                self.push(format!("{}({}, {}, {})", f, a1, a2, a3));
            }
            "_op_fninstr4" | "_op_fninstrb4" => {
                let a4 = self.pop();
                let a3 = self.pop();
                let a2 = self.pop();
                let a1 = self.pop();
                let f = if name == "_op_fninstr4" { "Instr" } else { "InstrB" };
                self.push(format!("{}({}, {}, {}, {})", f, a1, a2, a3, a4));
            }
            "_op_fnlbound" | "_op_fnubound" => {
                let n = hex_usize(&a(0))? + 1;
                let params = self.pop_n(n);
                let f = if name == "_op_fnlbound" { "LBound" } else { "UBound" };
                self.push(format!("{}({})", f, params.join(", ")));
            }
            "_op_fnstringvar" | "_op_fnstringstr" => {
                let n = if args.is_empty() { "0x0000".to_string() } else { a(0) };
                let params = self.pop_params(&n)?;
                self.push(format!("String({})", params.join(", ")));
            }
            "_op_for" => {
                let maxvar = self.pop();
                let minvar = self.pop();
                let loopvar = self.pop();
                self.push(format!("For {} = {} To {}", loopvar, minvar, maxvar));
                self.indent_increase_pending = true;
                self.loop_depth += 1;
            }
            "_op_foreach" | "_op_foreachas" => {
                let collect = self.pop();
                let loopvar = self.pop();
                self.push(format!("For Each {} In {}", loopvar, collect));
                self.indent_increase_pending = true;
                self.loop_depth += 1;
            }
            "_op_forstep" => {
                let step = self.pop();
                let maxvar = self.pop();
                let minvar = self.pop();
                let loopvar = self.pop();
                self.push(format!("For {} = {} To {} Step {}", loopvar, minvar, maxvar, step));
                self.indent_increase_pending = true;
                self.loop_depth += 1;
            }
            "_op_funcdefn" | "_op_funcdefnsave" => self.funcdefn(&args[0])?,
            "_op_getrec" => {
                let record = self.pop();
                let record_num = self.pop();
                let chan = self.pop();
                if chan.is_empty() {
                    self.push(format!("Get {}, , {}", record_num, record));
                } else {
                    self.push(format!("Get {}, {}, {}", chan, record_num, record));
                }
            }
            "_op_gosub" => self.push(format!("GoSub {}", a(0))),
            "_op_goto" => self.push(format!("GoTo {}", a(0))),
            "_op_if" => {
                let v = self.pop();
                self.push(format!("If {} Then", v));
                self.one_line_if += 1;
            }
            "_op_ifblock" => {
                let v = self.pop();
                self.push(format!("If {} Then", v));
                self.indent_increase_pending = true;
            }
            "_op_typeof" => {
                let obj = self.pop();
                self.push(format!("TypeOf {} Is {}", obj, a(0)));
            }
            "_op_iftypeblock" => {
                let obj = self.pop();
                self.push(format!("If TypeOf {} Is {} Then", obj, a(0)));
                self.indent_increase_pending = true;
            }
            "_op_implements" => {
                let v = self.pop();
                self.push(format!("Implements {}", v));
            }
            "_op_input" => {
                let v = self.pop();
                self.push(format!("Input {}", v));
            }
            "_op_inputdone" => {
                let elmts = self.drain();
                if elmts.is_empty() {
                    return generic(LIST_INDEX);
                }
                self.push(elmts.concat());
            }
            "_op_inputitem" => {
                let v = self.pop();
                self.push(format!(", {}", v));
            }
            "_op_label" => {
                self.push(format!("{}:", a(0)));
                self.has_bos = true;
            }
            "_op_let" => {
                self.push("Let");
                self.has_bos = true;
            }
            "_op_line" => {
                let obj = self.pop();
                let nb = hex_usize(&a(0))?;
                let params = self.pop_n(nb);
                let mut val = format!("{}.Line ", obj);
                if params.len() >= 4 {
                    let step1 = if params[0] != "0" { "Step " } else { "" };
                    let step2 = if params[1] != "0" { "Step " } else { "" };
                    val.push_str(&format!("{}({}, {})", step1, params[2], params[3]));
                    if params.len() >= 6 {
                        val.push_str(&format!("-{}({}, {})", step2, params[4], params[5]));
                    }
                    if params.len() >= 7 && params[6] != "0" {
                        val.push_str(&format!(", {}", params[6]));
                    }
                    if params.len() >= 8 && params[7] != "0" {
                        val.push_str(&format!(", {}", params[7]));
                    }
                }
                self.push(val);
            }
            "_op_linecont" => {}
            "_op_lineinput" => {
                let var = self.pop();
                let num_file = self.pop();
                self.push(format!("Line Input #{}, {}", num_file, var));
            }
            "_op_linenum" => {}
            "_op_litcy" => {
                let hexstr = format!("{}{}{}{}", chars_from(&a(3), 2), chars_from(&a(2), 2), chars_from(&a(1), 2), chars_from(&a(0), 2));
                let val = hex_int(&hexstr)?;
                let val = (val as u64) as i64;
                let cy = div10000(val);
                if cy == cy.trunc() {
                    self.push(float_int_str(cy));
                } else {
                    self.push(crate::value::float_repr(cy));
                }
            }
            "_op_litdate" => {
                let hexstr = format!("{}{}{}{}", chars_from(&a(3), 2), chars_from(&a(2), 2), chars_from(&a(1), 2), chars_from(&a(0), 2));
                let bytes = from_hex(&hexstr)?;
                if bytes.len() != 8 {
                    return generic("unpack requires a buffer of 8 bytes");
                }
                let value = f64::from_be_bytes(bytes.try_into().unwrap());
                self.push(date_literal(value));
            }
            "_op_litdefault" => self.push(""),
            "_op_litdi2" => {
                let v = hex_int(&a(0))?;
                self.push(v.to_string());
            }
            "_op_litdi4" => {
                let mut val = hex_int(&format!("{}{}", a(1), chars_from(&a(0), 2)))?;
                if val >= 0x80000000 {
                    val -= 0x100000000;
                }
                let suffix = if (-32768..=32767).contains(&val) { "&" } else { "" };
                self.push(format!("{}{}", val, suffix));
            }
            "_op_litdi8" => {
                let hexstr = format!("{}{}{}{}", chars_from(&a(3), 2), chars_from(&a(2), 2), chars_from(&a(1), 2), chars_from(&a(0), 2));
                let v = hex_int(&hexstr)?;
                self.push(v.to_string());
            }
            "_op_lithi2" => {
                let first = a(0);
                let v = strip_zeros(chars_from(&first, 2)).to_string();
                self.push(format!("&H{}", v));
            }
            "_op_lithi4" => {
                let val = format!("{}{}", chars_from(&a(1), 2), chars_from(&a(0), 2));
                let ival = hex_int(&val)?;
                let suffix = if ival <= 0xFFFF { "&" } else { "" };
                self.push(format!("&H{}{}", strip_zeros(&val), suffix));
            }
            "_op_lithi8" => {
                let val = format!("{}{}{}{}", chars_from(&a(3), 2), chars_from(&a(2), 2), chars_from(&a(1), 2), chars_from(&a(0), 2));
                self.push(format!("&H{}", strip_zeros(&val)));
            }
            "_op_litnothing" => self.push("Nothing"),
            "_op_litoi2" => {
                let v = hex_int(&a(0))?;
                self.push(format!("&O{}", oct_tail(v)));
            }
            "_op_litoi4" => {
                let mut v = hex_int(&format!("{}{}", chars_from(&a(1), 2), chars_from(&a(0), 2)))?;
                if v >= 0x80000000 {
                    v -= 0x100000000;
                }
                let suffix = if (-32768..=32767).contains(&v) { "&" } else { "" };
                self.push(format!("&O{}{}", oct_tail(v), suffix));
            }
            "_op_litoi8" => {
                let val = format!("{}{}{}{}", chars_from(&a(3), 2), chars_from(&a(2), 2), chars_from(&a(1), 2), chars_from(&a(0), 2));
                let v = hex_int(&val)?;
                self.push(format!("&O{}", oct_tail(v)));
            }
            "_op_litr4" => {
                let hexstr = format!("{}{}", chars_from(&a(1), 2), chars_from(&a(0), 2));
                let bytes = from_hex(&hexstr)?;
                if bytes.len() != 4 {
                    return generic("unpack requires a buffer of 4 bytes");
                }
                let value = f32::from_be_bytes(bytes.try_into().unwrap()) as f64;
                check_int(value)?;
                if value == value.trunc() {
                    self.push(format!("{}!", float_int_str(value)));
                } else {
                    self.push(format_float(value));
                }
            }
            "_op_litr8" => {
                let hexstr = format!("{}{}{}{}", chars_from(&a(3), 2), chars_from(&a(2), 2), chars_from(&a(1), 2), chars_from(&a(0), 2));
                let bytes = from_hex(&hexstr)?;
                if bytes.len() != 8 {
                    return generic("unpack requires a buffer of 8 bytes");
                }
                let value = f64::from_be_bytes(bytes.try_into().unwrap());
                check_int(value)?;
                if value == value.trunc() && value.abs() < 1e15 {
                    self.push(format!("{}#", float_int_str(value)));
                } else {
                    self.push(format_float(value));
                }
            }
            "_op_litsmalli2" => self.push(a(0)),
            "_op_litstr" => {
                let mut val = strs(1).join(" ");
                if char_len(&val) >= 2 {
                    val = vba_string_literal(inner(&val));
                }
                self.push(val);
            }
            "_op_litvarspecial" => self.push(a(0)),
            "_op_lock" => self.lock_unlock("Lock"),
            "_op_unlock" => self.lock_unlock("Unlock"),
            "_op_loop" => {
                self.push("Loop");
                self.loop_close();
            }
            "_op_loopuntil" | "_op_loopwhile" => {
                let kw = if name == "_op_loopuntil" { "Until" } else { "While" };
                let v = self.pop();
                self.push(format!("Loop {} {}", kw, v));
                self.loop_close();
            }
            "_op_lset" | "_op_rset" => {
                let var = self.pop();
                let val = self.pop();
                let kw = if name == "_op_lset" { "LSet" } else { "RSet" };
                self.push(format!("{} {} = {}", kw, var, val));
            }
            "_op_me" => self.push("Me"),
            "_op_meimplicit" => self.push("MeImplicit"),
            "_op_memredim" | "_op_memredimas" => {
                let obj = self.pop();
                let mut list = args.to_vec();
                let mut val = self.redim_body(&mut list, &format!("{}.", obj))?;
                if name == "_op_memredimas" {
                    val.push_str(&Self::redim_as_suffix(&list));
                }
                self.push(val);
            }
            "_op_memredimwith" | "_op_memredimaswith" => {
                let mut list = args.to_vec();
                let mut val = self.redim_body(&mut list, ".")?;
                if name == "_op_memredimaswith" {
                    val.push_str(&Self::redim_as_suffix(&list));
                }
                self.push(val);
            }
            "_op_redim" | "_op_redimas" => {
                let mut list = args.to_vec();
                let mut val = self.redim_body(&mut list, "")?;
                if name == "_op_redimas" {
                    val.push_str(&Self::redim_as_suffix(&list));
                }
                self.push(val);
            }
            "_op_mid" => self.mid_statement("Mid"),
            "_op_midb" => self.mid_statement("MidB"),
            "_op_name" => {
                let newname = self.pop();
                let oldname = self.pop();
                self.push(format!("Name {} As {}", oldname, newname));
            }
            "_op_new" => {
                let var = a(0);
                self.push(if var.is_empty() { "New".to_string() } else { format!("New {}", var) });
            }
            "_op_next" => {
                self.push("Next");
                self.loop_close();
                self.indent_increase_pending = false;
            }
            "_op_nextvar" => {
                let var = self.pop();
                if self.stack.last().is_some_and(|t| t.starts_with("Next ")) {
                    let prev = self.pop();
                    self.push(format!("{}, {}", prev, var));
                } else {
                    self.push(format!("Next {}", var));
                }
                self.loop_close();
            }
            "_op_onerror" => {
                let first = a(0);
                if first == "(Resume Next)" {
                    self.push("On Error Resume Next");
                } else if first == "(GoTo 0)" {
                    self.push("On Error GoTo 0");
                } else {
                    self.push(format!("On Error GoTo {}", first));
                }
            }
            "_op_ongosub" | "_op_ongoto" => {
                let kw = if name == "_op_ongosub" { "GoSub" } else { "GoTo" };
                let v = self.pop();
                self.push(format!("On {} {} {}", v, kw, strs(1).join(" ")));
            }
            "_op_open" => {
                let rec_length = self.pop();
                let chan = self.pop();
                let mode_str = a(0);
                let mode = if mode_str.starts_with('(') && mode_str.ends_with(')') && char_len(&mode_str) >= 2 {
                    inner(&mode_str).to_string()
                } else if mode_str == "(" || mode_str == ")" {
                    // `'('.startswith('(') and '('.endswith(')')` is false; `')'` likewise
                    mode_str.clone()
                } else {
                    mode_str.clone()
                };
                let filename = self.pop();
                let mut val = format!("Open {} {} As {}", filename, mode, chan);
                if !rec_length.is_empty() {
                    val.push_str(&format!(" Len = {}", rec_length));
                }
                self.push(val);
            }
            "_op_option" => self.push(format!("Option {}", a(0))),
            "_op_optionbase" => self.push("OptionBase"),
            "_op_parambyval" => {
                let v = self.pop();
                self.push(format!("ByVal {}", v));
            }
            "_op_paramomitted" => self.push(""),
            "_op_paramnamed" => {
                let v = self.pop();
                self.push(format!("{}:={}", a(0), v));
            }
            "_op_printchan" => {
                let v = self.pop();
                self.push(format!("Print {},", v));
            }
            "_op_printcomma" => self.push(","),
            "_op_printeos" | "_op_printitemnl" => {
                let v = self.collect_print_elements()?;
                self.push(v);
            }
            "_op_printitemcomma" => {
                let v = self.collect_print_simple()?;
                self.push(v + ",");
            }
            "_op_printitemsemi" => {
                let v = self.collect_print_simple()?;
                self.push(v + ";");
            }
            "_op_printnl" => {
                let v = self.collect_print_simple()?;
                self.push(v);
            }
            "_op_printobj" => {
                if self.top()? == "MeImplicit" {
                    self.pop();
                    self.push("Print");
                } else {
                    let v = self.pop();
                    self.push(format!("{}.Print", v));
                }
            }
            "_op_printsemi" => self.push(";"),
            "_op_printspc" => {
                let v = self.pop();
                self.push(format!("Spc({})", v));
            }
            "_op_printtab" => {
                let v = self.pop();
                self.push(format!("Tab({})", v));
            }
            "_op_printtabcomma" => self.push("Tab"),
            "_op_pset" => {
                let obj = self.pop();
                let first_arg = self.pop();
                let nb = hex_usize(&a(0))?;
                let mut val = format!("{}.PSet(", obj);
                if first_arg != "0" {
                    val.push_str(&format!("{}, ", first_arg));
                }
                let params = self.pop_n(nb);
                val.push_str(&params.join(", "));
                val.push(')');
                self.push(val);
            }
            "_op_putrec" => {
                let record = self.pop();
                let record_num = self.pop();
                let chan = self.pop();
                self.push(format!("Put {}, {}, {}", chan, record_num, record));
            }
            "_op_quoterem" => {
                let rest = strs(2);
                let Some(first) = rest.first() else {
                    return generic(TUPLE_INDEX);
                };
                let mut val = format!("'{}", chars_from(first, 1));
                for x in &rest[1..] {
                    val.push(' ');
                    val.push_str(x);
                }
                let mut val = chars_drop_last(&val, 1).to_string();
                if !self.stack.is_empty() {
                    val = format!("{} {}", self.pop(), val);
                }
                self.push(val);
            }
            "_op_reparse" => {
                let all = strs(0);
                if all.len() < 2 {
                    return generic(TUPLE_INDEX);
                }
                let mut val = chars_from(&all[1], 1).to_string();
                for x in &all[2..] {
                    val.push(' ');
                    val.push_str(x);
                }
                let val = lstrip(chars_drop_last(&val, 1)).to_string();
                if proc_open(&val) {
                    self.indent_increase_pending = true;
                    self.loop_depth = 0;
                } else if proc_close(&val) {
                    self.indent_level = (self.indent_level - 1).max(0);
                    self.loop_depth = 0;
                }
                self.push(val);
            }
            "_op_rem" => self.push(format!("Rem {}", inner(&a(1)))),
            "_op_resume" => {
                let first = a(0);
                if first.is_empty() {
                    self.push("Resume");
                } else if first == "(Next)" {
                    self.push("Resume Next");
                } else {
                    self.push(format!("Resume {}", first));
                }
            }
            "_op_return" => self.push("Return"),
            "_op_scale" => {
                let obj = self.pop();
                let nb = hex_usize(&a(0))?;
                let params = self.pop_n(nb);
                let mut val = format!("{}.Scale ", obj);
                if params.len() >= 4 {
                    val.push_str(&format!("({}, {})-({}, {})", params[0], params[1], params[2], params[3]));
                }
                self.push(val);
            }
            "_op_seek" => {
                let data = self.pop();
                let v = self.pop();
                self.push(format!("Seek {}, {}", v, data));
            }
            "_op_selectcase" => {
                let v = self.pop();
                self.push(format!("Select Case {}", v));
                self.indent_increase_pending = true;
            }
            "_op_selectis" => return pcode_err("not implemented: SelectIs"),
            "_op_selecttype" => return pcode_err("not implemented: SelectType"),
            "_op_setstmt" => {}
            "_op_stack" => return pcode_err("not implemented: Stack"),
            "_op_stop" => self.push("Stop"),
            // Python bug: the scope operand is taken as the record (bugs/office-pcode.md #1)
            "_op_type" => {
                let Some(rec) = args.first() else {
                    return generic(TUPLE_INDEX);
                };
                let text = match rec {
                    OpcodeArg::Rec(t) => t.clone(),
                    other => other.py_str(),
                };
                let kw = if self.enum_lines.contains(&self.current_line) { "Enum" } else { "Type" };
                if let Some(rest) = text.strip_prefix("(Private) ") {
                    self.push(format!("Private {} {}", kw, rest));
                } else if let Some(rest) = text.strip_prefix("(Public) ") {
                    self.push(format!("Public {} {}", kw, rest));
                } else {
                    self.push(format!("{} {}", kw, text));
                }
                self.indent_increase_pending = true;
            }
            "_op_vardefn" => self.vardefn(args)?,
            "_op_wend" => {
                self.push("Wend");
                self.loop_close();
            }
            "_op_while" => {
                let v = self.pop();
                self.push(format!("While {}", v));
                self.indent_increase_pending = true;
                self.loop_depth += 1;
            }
            "_op_with" => {
                let v = self.pop();
                self.push(format!("With {}", v));
                self.indent_increase_pending = true;
            }
            "_op_writechan" => {
                let v = self.pop();
                self.push(format!("Write {},", v));
            }
            "_op_constfuncexpr" => {}
            "_op_lbconst" => {
                let v = self.pop();
                self.push(format!("#Const {} = {}", a(0), v));
            }
            "_op_lbif" => {
                self.lbif_indent_stack.push(self.indent_level);
                let v = self.pop();
                self.push(format!("#If {} Then", v));
                self.indent_increase_pending = true;
            }
            "_op_lbelse" | "_op_lbelseif" => {
                if name == "_op_lbelse" {
                    self.push("#Else");
                } else {
                    let v = self.pop();
                    self.push(format!("#ElseIf {} Then", v));
                }
                match self.lbif_indent_stack.last() {
                    Some(&level) => self.indent_level = level,
                    None => self.indent_level -= 1,
                }
                self.indent_increase_pending = true;
                self.has_structural_prefix = true;
            }
            "_op_lbendif" => {
                self.push("#End If");
                self.indent_level -= 1;
                self.lbif_indent_stack.pop();
            }
            "_op_lbmark" | "_op_endforvariable" | "_op_startforvariable" | "_op_startwithexpr" => {}
            "_op_newredim" => return pcode_err("not implemented: NewRedim"),
            "_op_illegal" => return pcode_err("not implemented: Illegal"),
            "_op_newline" => self.push(""),
            other => return pcode_err(format!("unknown opcode: {}", other)),
        }
        Ok(())
    }
}

/// Python's `int(value)` raises for infinity and NaN (bugs/office-pcode.md #5).
fn check_int(value: f64) -> R<()> {
    if value.is_nan() {
        return generic("cannot convert float NaN to integer");
    }
    if value.is_infinite() {
        return generic("cannot convert float infinity to integer");
    }
    Ok(())
}

fn strip_zeros(s: &str) -> &str {
    let mut v = s;
    while v.starts_with('0') && v.len() > 1 {
        v = &v[1..];
    }
    v
}

/// `oct(v)[2:]`; garbage for negative values (bugs/office-pcode.md #4)
fn oct_tail(v: i128) -> String {
    if v < 0 {
        format!("o{:o}", -v)
    } else {
        format!("{:o}", v)
    }
}

fn check_arity(sig: &Sig, n: usize) -> R<()> {
    let p = sig.params.len();
    let qual = format!("VBADecompiler.{}()", sig.name);
    if !sig.varargs && n > p {
        let takes = if sig.defaults == 0 {
            let k = p + 1;
            format!("{} positional argument{}", k, if k == 1 { "" } else { "s" })
        } else {
            format!("from {} to {} positional arguments", p - sig.defaults + 1, p + 1)
        };
        let given = n + 1;
        return generic(format!("{} takes {} but {} {} given", qual, takes, given, if given == 1 { "was" } else { "were" }));
    }
    let required = p - sig.defaults;
    if n < required {
        let missing: Vec<String> = sig.params[n..required].iter().map(|s| format!("'{}'", s)).collect();
        let k = missing.len();
        let names = match k {
            1 => missing[0].clone(),
            2 => format!("{} and {}", missing[0], missing[1]),
            _ => format!("{}, and {}", missing[..k - 1].join(", "), missing[k - 1]),
        };
        return generic(format!(
            "{} missing {} required positional argument{}: {}",
            qual,
            k,
            if k == 1 { "" } else { "s" },
            names
        ));
    }
    Ok(())
}
