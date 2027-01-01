//! `vcall`: calls a function of an executable in the emulator and captures its results.

use indexmap::IndexMap;
use num_bigint::BigInt;
use num_traits::ToPrimitive;

use crate::args::spec::Type;
use crate::args::{convert_argument, Arg, Args};
use crate::chunk::Chunk;
use crate::emulator::abstraction::{CallConv, EmuError, EmuResult, Emulator, Handler, Hooks};
use crate::emulator::units;
use crate::error::{Error, Result};
use crate::log::Level;
use crate::structures::{StructReader, Unpacked};
use crate::unit::{Out, Unit};
use crate::value::Value;

/// Call a single function inside an input executable with one of the emulator backends and
/// capture its results as meta variables.
#[derive(Default)]
pub struct VCall;

#[derive(Clone, Debug)]
enum Count {
    Literal(String),
    Ref(String),
    LengthOf(String),
}

#[derive(Clone, Debug)]
enum Size {
    Count(Count),
    Spec(String),
}

#[derive(Clone, Debug)]
enum Readback {
    Struct(String),
    Bytes(Count),
}

#[derive(Clone, Debug)]
enum Base {
    Value(String),
    Alloc(Size),
    Length(String),
}

#[derive(Clone, Debug)]
struct ArgSlot {
    boxes: usize,
    name: Option<String>,
    base: Base,
    readback: Option<Readback>,
    deref: bool,
}

#[derive(Clone, Debug)]
enum Addr {
    Rv,
    Ref(String),
    Literal(String),
    Deref(Box<Addr>),
}

#[derive(Clone, Debug)]
struct OutBinding {
    name: String,
    src: Addr,
    readback: Option<Readback>,
}

const BODY: &str = "B";
const RETURN_VALUE: &str = "R";

fn value_error(msg: impl Into<String>) -> Error {
    Error::Value(msg.into())
}

/// `[A-Za-z_]\w*`
fn is_identifier(text: &str) -> bool {
    let mut chars = text.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_alphanumeric() || c == '_')
}

fn ident(text: &str) -> Result<String> {
    if !is_identifier(text) {
        return Err(value_error(format!("expected an identifier, got {}", crate::value::str_repr(text))));
    }
    Ok(text.to_string())
}

fn spec_matches(spec: &str, decode: bool) -> bool {
    let letters = if decode { "xcbB?hHiIlLqQefdspPauwgk" } else { "xcbB?hHiIlLqQefdspP" };
    let mut seen_letter_after_digits = true;
    if spec.is_empty() {
        return false;
    }
    for c in spec.chars() {
        if c.is_ascii_digit() {
            seen_letter_after_digits = false;
        } else if letters.contains(c) {
            seen_letter_after_digits = true;
        } else {
            return false;
        }
    }
    seen_letter_after_digits
}

fn struct_spec(spec: &str, decode: bool) -> Result<String> {
    if spec.is_empty() {
        return Err(value_error("the struct specification after # is empty"));
    }
    if !spec_matches(spec, decode) {
        return Err(value_error(format!("invalid struct specification: #{}", spec)));
    }
    Ok(spec.to_string())
}

fn count(text: &str) -> Result<Count> {
    if text.is_empty() {
        return Err(value_error("empty count expression"));
    }
    if let Some(rest) = text.strip_prefix('.') {
        return Ok(Count::LengthOf(ident(rest)?));
    }
    if is_identifier(text) {
        return Ok(Count::Ref(text.to_string()));
    }
    Ok(Count::Literal(text.to_string()))
}

fn size(text: &str) -> Result<Size> {
    if let Some(rest) = text.strip_prefix('#') {
        return Ok(Size::Spec(struct_spec(rest, false)?));
    }
    Ok(Size::Count(count(text)?))
}

fn readback(text: &str) -> Result<Readback> {
    if text.is_empty() {
        return Err(value_error("empty read-back type after :"));
    }
    if let Some(rest) = text.strip_prefix('#') {
        return Ok(Readback::Struct(struct_spec(rest, true)?));
    }
    Ok(Readback::Bytes(count(text)?))
}

fn split_bracket(text: &str) -> Result<(String, String)> {
    let mut depth = 0i32;
    for (k, c) in text.char_indices() {
        if c == '[' {
            depth += 1;
        } else if c == ']' {
            depth -= 1;
            if depth == 0 {
                return Ok((text[1..k].to_string(), text[k + 1..].to_string()));
            }
        }
    }
    Err(value_error(format!("unbalanced brackets: {}", crate::value::str_repr(text))))
}

fn arg_base(token: &str) -> Result<(Base, Option<Readback>)> {
    if token.is_empty() {
        return Err(value_error("empty argument specification"));
    }
    if token.starts_with('[') {
        let (inside, rest) = split_bracket(token)?;
        let base = Base::Alloc(size(&inside)?);
        if rest.is_empty() {
            return Ok((base, None));
        }
        let Some(r) = rest.strip_prefix(':') else {
            return Err(value_error(format!("unexpected text after allocation: {}", crate::value::str_repr(&rest))));
        };
        return Ok((base, Some(readback(r)?)));
    }
    if let Some(rest) = token.strip_prefix('.') {
        let (name, kind) = match rest.find(':') {
            Some(k) => (&rest[..k], Some(&rest[k + 1..])),
            None => (rest, None),
        };
        let rb = match kind {
            Some(k) => Some(readback(k)?),
            None => None,
        };
        return Ok((Base::Length(ident(name)?), rb));
    }
    Ok((Base::Value(token.to_string()), None))
}

fn check_variable_name(name: &str) -> Result<()> {
    let error = if name.chars().count() == 1 && name.to_uppercase() == name && name != "_" {
        Some("a capitalized single letter, which are reserved for state machines.")
    } else if !crate::meta::is_valid_variable_name(name) && !is_py_identifier(name) {
        Some("not an identifier.")
    } else if name == crate::meta::INDEX || crate::meta::DERIVATIONS.contains(&name) {
        Some("reserved for a derived property.")
    } else {
        None
    };
    match error {
        Some(e) => Err(value_error(format!("The variable name \"{}\" is invalid; it is {}", name, e))),
        None => Ok(()),
    }
}

fn is_py_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_alphabetic() || c == '_' => chars.all(|c| c.is_alphanumeric() || c == '_'),
        _ => false,
    }
}

fn parse_arg_slot(token: &str) -> Result<ArgSlot> {
    let mut deref = false;
    let (mut head, sep, tail) = match token.find('=') {
        Some(k) => (token[..k].to_string(), true, token[k + 1..].to_string()),
        None => (token.to_string(), false, String::new()),
    };
    if sep && head.starts_with('@') && is_identifier(&head[1..]) {
        deref = true;
        head = head[1..].to_string();
    }
    let (name, mut rest) = if sep && is_identifier(&head) { (Some(head), tail) } else { (None, token.to_string()) };
    if let Some(n) = &name {
        check_variable_name(n)?;
    }
    let mut boxes = 0;
    while rest.starts_with('@') {
        boxes += 1;
        rest = rest[1..].to_string();
    }
    let (base, rb) = arg_base(&rest)?;
    if rb.is_some() && !deref {
        return Err(value_error("a :type read-back requires a named binding with a leading @"));
    }
    Ok(ArgSlot { boxes, name, base, readback: rb, deref })
}

fn parse_addr(text: &str) -> Result<Addr> {
    if text.is_empty() {
        return Err(value_error("empty address or source"));
    }
    if text.starts_with('[') {
        let (inside, rest) = split_bracket(text)?;
        if !rest.is_empty() {
            return Err(value_error(format!("unexpected text after dereference: {}", crate::value::str_repr(&rest))));
        }
        return Ok(Addr::Deref(Box::new(parse_addr(&inside)?)));
    }
    if text == RETURN_VALUE {
        return Ok(Addr::Rv);
    }
    if is_identifier(text) {
        return Ok(Addr::Ref(text.to_string()));
    }
    Ok(Addr::Literal(text.to_string()))
}

fn place(text: &str) -> Result<(Addr, Option<Readback>)> {
    if text.is_empty() {
        return Err(value_error("empty output place"));
    }
    if text.starts_with('[') {
        let (inside, rest) = split_bracket(text)?;
        let src = Addr::Deref(Box::new(parse_addr(&inside)?));
        if rest.is_empty() {
            return Ok((src, None));
        }
        let Some(r) = rest.strip_prefix(':') else {
            return Err(value_error(format!("unexpected text after dereference: {}", crate::value::str_repr(&rest))));
        };
        return Ok((src, Some(readback(r)?)));
    }
    let (head, kind) = match text.find(':') {
        Some(k) => (&text[..k], Some(&text[k + 1..])),
        None => (text, None),
    };
    let rb = match kind {
        Some(k) => Some(readback(k)?),
        None => None,
    };
    Ok((parse_addr(head)?, rb))
}

fn parse_out_binding(token: &str) -> Result<OutBinding> {
    let Some(k) = token.find('=') else {
        return Err(value_error(format!("output binding must be NAME=PLACE: {}", crate::value::str_repr(token))));
    };
    let head = &token[..k];
    if !is_identifier(head) {
        return Err(value_error(format!("output binding must be NAME=PLACE: {}", crate::value::str_repr(token))));
    }
    check_variable_name(head)?;
    let (src, rb) = place(&token[k + 1..])?;
    Ok(OutBinding { name: head.to_string(), src, readback: rb })
}

/// A captured value: `int`, `bytes`, `str`, `float`, `bool` or a list of these.
#[derive(Clone, Debug)]
enum Extract {
    Int(i128),
    Bytes(Vec<u8>),
    Str(String),
    Float(f64),
    Bool(bool),
    List(Vec<Extract>),
}

impl Extract {
    fn from_unpacked(u: Unpacked) -> Extract {
        match u {
            Unpacked::Int(i) => Extract::Int(i),
            Unpacked::Bool(b) => Extract::Bool(b),
            Unpacked::Float(f) => Extract::Float(f),
            Unpacked::Bytes(b) => Extract::Bytes(b),
            Unpacked::Str(s) => Extract::Str(s),
        }
    }

    fn as_int(&self) -> Option<i128> {
        match self {
            Extract::Int(i) => Some(*i),
            Extract::Bool(b) => Some(*b as i128),
            _ => None,
        }
    }

    fn to_value(&self) -> Value {
        match self {
            Extract::Int(i) => Value::int(*i),
            Extract::Bytes(b) => Value::Bytes(b.clone()),
            Extract::Str(s) => Value::Str(s.clone()),
            Extract::Float(f) => Value::Float(*f),
            Extract::Bool(b) => Value::Bool(*b),
            Extract::List(items) => Value::List(items.iter().map(Extract::to_value).collect()),
        }
    }
}

#[derive(Clone, Debug)]
struct Binding {
    address: Option<u64>,
    value: Option<i128>,
    length: i128,
    readback: Option<Readback>,
    default_spec: Option<String>,
    deref: bool,
}

#[derive(Clone, Debug)]
struct Core {
    scalar: Option<i128>,
    addr: Option<u64>,
    length: i128,
    default_spec: Option<String>,
}

/// `_DisassemblingEmulator`: logs every instruction; the hook of `vcall -v`.
struct Disassembler<'a> {
    args: &'a Args,
    enabled: bool,
}

impl<'a> Handler for Disassembler<'a> {
    fn hook_code_execute(&mut self, emu: &mut Emulator, address: u64, _size: u32) -> EmuResult<()> {
        if !self.enabled {
            return Ok(());
        }
        match emu.disassemble_instruction(self, address) {
            Some(insn) => {
                crate::log::log(
                    self.args.interface.name,
                    &self.args.generic,
                    Level::Always,
                    &format!("0x{:08X} {} {}", address, insn.mnemonic, insn.op_str),
                );
            }
            None => emu.halt(),
        }
        Ok(())
    }
}

struct Evaluator<'e, 'a, 'h> {
    emu: &'e mut Emulator<'a>,
    h: &'h mut dyn Handler,
    data: Chunk,
    cc: CallConv,
    max_read: i128,
    passed: Vec<i128>,
    bindings: IndexMap<String, Binding>,
    presize: IndexMap<String, (bool, i128)>,
    inputs: IndexMap<usize, Core>,
    extracted: IndexMap<String, Extract>,
    pending: Vec<String>,
    outmap: IndexMap<String, OutBinding>,
}

fn emu_err(e: EmuError) -> Error {
    e.into_error()
}

impl<'e, 'a, 'h> Evaluator<'e, 'a, 'h> {
    fn ptr(&self) -> usize {
        self.emu.ptr_bytes()
    }

    fn manifest(&mut self, expression: &str, ty: Type) -> Result<Arg> {
        let arg = convert_argument(expression, ty)?;
        if arg.pending() {
            arg.manifest(&mut self.data)
        } else {
            Ok(arg)
        }
    }

    /// `_value`: a number, or else a multibin buffer.
    fn value(&mut self, expression: &str) -> Result<std::result::Result<i128, Vec<u8>>> {
        if let Ok(Arg::Int(i)) = self.manifest(expression, Type::Number { min: None, max: None }) {
            return Ok(Ok(i.to_i128().ok_or_else(|| Error::Overflow("the number is too large".into()))?));
        }
        match self.manifest(expression, Type::Binary)? {
            Arg::Bytes(b) => Ok(Err(b)),
            Arg::Int(i) => Ok(Ok(i.to_i128().unwrap_or(0))),
            _ => Err(value_error(format!("cannot evaluate {}", crate::value::str_repr(expression)))),
        }
    }

    fn number(&mut self, expression: &str) -> Result<i128> {
        match self.manifest(expression, Type::Number { min: None, max: None })? {
            Arg::Int(i) => i.to_i128().ok_or_else(|| Error::Overflow("the number is too large".into())),
            _ => Err(Error::Argument(format!("invalid number: {}", expression))),
        }
    }

    fn translate(&self, spec: &str) -> String {
        let word = if self.ptr() == 8 { "Q" } else { "I" };
        spec.replace('p', word).replace('P', word)
    }

    fn calcsize(&self, spec: &str) -> Result<i128> {
        let spec = self.translate(spec);
        let mut total: i128 = 0;
        let mut count: Option<i128> = None;
        for c in spec.chars() {
            if let Some(d) = c.to_digit(10) {
                count = Some(count.unwrap_or(0) * 10 + d as i128);
                continue;
            }
            let width = match c {
                'x' | 'c' | 'b' | 'B' | '?' | 's' | 'p' => 1,
                'h' | 'H' | 'e' => 2,
                'i' | 'I' | 'l' | 'L' | 'f' => 4,
                'q' | 'Q' | 'd' => 8,
                other => return Err(Error::Value(format!("bad char in struct format: {}", other))),
            };
            total += width * count.take().unwrap_or(1);
        }
        Ok(total)
    }

    fn lookup(&self, name: &str) -> Result<(bool, i128)> {
        self.presize
            .get(name)
            .copied()
            .ok_or_else(|| value_error(format!("reference to undefined binding {}", crate::value::str_repr(name))))
    }

    fn length_of(&self, name: &str) -> Result<i128> {
        let (buffer, value) = self.lookup(name)?;
        if !buffer {
            return Err(value_error(format!("cannot take the length of scalar binding {}", crate::value::str_repr(name))));
        }
        Ok(value)
    }

    fn eval_size(&mut self, size: &Size) -> Result<i128> {
        match size {
            Size::Spec(spec) => self.calcsize(spec),
            Size::Count(Count::LengthOf(name)) => self.length_of(name),
            Size::Count(Count::Ref(name)) => Ok(self.lookup(name)?.1),
            Size::Count(Count::Literal(text)) => self.number(text),
        }
    }

    fn setup(&mut self, slots: &[ArgSlot]) -> Result<()> {
        for (k, slot) in slots.iter().enumerate() {
            let Base::Value(expr) = &slot.base else { continue };
            let value = self.value(expr)?;
            let presize = match value {
                Ok(v) => {
                    self.inputs.insert(k, Core { scalar: Some(v), addr: None, length: 0, default_spec: None });
                    (false, v)
                }
                Err(buffer) => {
                    let addr = self.emu.malloc(buffer.len() as i128).map_err(emu_err)?;
                    self.emu.mem_write(self.h, addr, &buffer).map_err(emu_err)?;
                    self.inputs.insert(k, Core { scalar: None, addr: Some(addr), length: buffer.len() as i128, default_spec: None });
                    (true, buffer.len() as i128)
                }
            };
            if let Some(name) = &slot.name {
                self.presize.insert(name.clone(), presize);
            }
        }
        for (k, slot) in slots.iter().enumerate() {
            let v = self.build(k, slot)?;
            self.passed.push(v);
        }
        Ok(())
    }

    fn build(&mut self, index: usize, slot: &ArgSlot) -> Result<i128> {
        let core = match &slot.base {
            Base::Value(_) => self.inputs[&index].clone(),
            Base::Alloc(size) => {
                let n = self.eval_size(size)?;
                let addr = self.emu.malloc(n).map_err(emu_err)?;
                let spec = match size {
                    Size::Spec(s) => Some(s.clone()),
                    _ => None,
                };
                if let Some(name) = &slot.name {
                    self.presize.insert(name.clone(), (true, n));
                }
                Core { scalar: None, addr: Some(addr), length: n, default_spec: spec }
            }
            Base::Length(name) => {
                let length = self.length_of(name)?;
                if let Some(n) = &slot.name {
                    self.presize.insert(n.clone(), (false, length));
                }
                Core { scalar: Some(length), addr: None, length: 0, default_spec: None }
            }
        };
        self.boxed(slot, core)
    }

    fn boxed(&mut self, slot: &ArgSlot, core: Core) -> Result<i128> {
        let ptr = self.ptr();
        let passed: i128;
        let anchor: Option<(u64, i128)>;
        match core.addr {
            None => {
                let mut p = core.scalar.unwrap_or(0);
                let mut a = None;
                for level in 0..slot.boxes {
                    let cell = self.emu.malloc(ptr as i128).map_err(emu_err)?;
                    self.emu.mem_write_int(self.h, cell, p, ptr).map_err(emu_err)?;
                    if level == 0 {
                        a = Some((cell, ptr as i128));
                    }
                    p = cell as i128;
                }
                passed = p;
                anchor = a;
            }
            Some(addr) => {
                let mut p = addr as i128;
                for _ in 0..slot.boxes {
                    let cell = self.emu.malloc(ptr as i128).map_err(emu_err)?;
                    self.emu.mem_write_int(self.h, cell, p, ptr).map_err(emu_err)?;
                    p = cell as i128;
                }
                passed = p;
                anchor = Some((addr, core.length));
            }
        }
        if let Some(name) = &slot.name {
            let binding = match anchor {
                None => Binding {
                    address: None,
                    value: core.scalar,
                    length: 0,
                    readback: slot.readback.clone(),
                    default_spec: None,
                    deref: slot.deref,
                },
                Some((a, l)) => Binding {
                    address: Some(a),
                    value: None,
                    length: l,
                    readback: slot.readback.clone(),
                    default_spec: core.default_spec.clone(),
                    deref: slot.deref,
                },
            };
            self.bindings.insert(name.clone(), binding);
        }
        Ok(passed)
    }

    fn extract(&mut self, outputs: Vec<OutBinding>) -> Result<IndexMap<String, Extract>> {
        let mut names: Vec<String> = self.bindings.keys().cloned().collect();
        for o in &outputs {
            names.push(o.name.clone());
        }
        self.outmap = outputs.into_iter().map(|o| (o.name.clone(), o)).collect();
        let mut out = IndexMap::new();
        for name in names {
            let v = self.get(&name)?;
            out.insert(name, v);
        }
        Ok(out)
    }

    fn get(&mut self, name: &str) -> Result<Extract> {
        if let Some(v) = self.extracted.get(name) {
            return Ok(v.clone());
        }
        if self.pending.iter().any(|p| p == name) {
            return Err(value_error(format!("cyclic reference involving {}", crate::value::str_repr(name))));
        }
        self.pending.push(name.to_string());
        let value = if let Some(binding) = self.bindings.get(name).cloned() {
            self.extract_binding(name, &binding)?
        } else if let Some(output) = self.outmap.get(name).cloned() {
            self.extract_place(&output)?
        } else {
            return Err(value_error(format!("reference to undefined output {}", crate::value::str_repr(name))));
        };
        self.pending.retain(|p| p != name);
        self.extracted.insert(name.to_string(), value.clone());
        Ok(value)
    }

    fn mem_read(&mut self, address: u64, size: i128) -> Result<Vec<u8>> {
        if size < 0 {
            return Err(Error::Value("negative size".into()));
        }
        self.emu.mem_read(self.h, address, size as usize).map_err(emu_err)
    }

    fn mem_read_int(&mut self, address: u64) -> Result<i128> {
        let ptr = self.ptr();
        Ok(self.emu.mem_read_int(self.h, address, ptr).map_err(emu_err)? as i128)
    }

    fn decode(&mut self, address: u64, spec: &str) -> Result<Extract> {
        let spec = self.translate(spec);
        let data = if spec.chars().any(|c| "auwgk".contains(c)) {
            self.read_window(address)
        } else {
            let n = self.calcsize(&spec)?;
            self.mem_read(address, n)?
        };
        let mut reader = StructReader::new(&data);
        let values = reader.read_struct(&spec).map_err(Error::from)?;
        if values.is_empty() {
            return Ok(Extract::Bytes(Vec::new()));
        }
        if values.len() == 1 {
            return Ok(Extract::from_unpacked(values.into_iter().next().unwrap()));
        }
        Ok(Extract::List(values.into_iter().map(Extract::from_unpacked).collect()))
    }

    fn read_window(&mut self, address: u64) -> Vec<u8> {
        let mut cap = self.max_read;
        while cap > 0 {
            if let Ok(data) = self.emu.mem_read(self.h, address, cap as usize) {
                return data;
            }
            cap /= 2;
        }
        Vec::new()
    }

    fn count(&mut self, count: &Count) -> Result<i128> {
        match count {
            Count::LengthOf(name) => self.post_length(name),
            Count::Ref(name) => {
                if let Some(b) = self.bindings.get(name) {
                    if b.address.is_some() && !b.deref {
                        return Err(value_error(format!(
                            "cannot use the pointer of {} as a count; use .{} for its length",
                            crate::value::str_repr(name),
                            name
                        )));
                    }
                }
                match self.get(name)? {
                    Extract::Int(i) => Ok(i),
                    Extract::Bool(b) => Ok(b as i128),
                    Extract::Bytes(b) => Ok(b.len() as i128),
                    _ => Err(value_error(format!("cannot use {} as a count", crate::value::str_repr(name)))),
                }
            }
            Count::Literal(text) => self.number(text),
        }
    }

    fn post_length(&mut self, name: &str) -> Result<i128> {
        if let Some(b) = self.bindings.get(name) {
            if b.address.is_some() {
                return Ok(b.length);
            }
        }
        match self.get(name)? {
            Extract::Bytes(b) => Ok(b.len() as i128),
            _ => Err(value_error(format!("cannot take the length of {}", crate::value::str_repr(name)))),
        }
    }

    fn natural_readback(binding: &Binding) -> Readback {
        if let Some(r) = &binding.readback {
            return r.clone();
        }
        if let Some(s) = &binding.default_spec {
            return Readback::Struct(s.clone());
        }
        Readback::Bytes(Count::Literal(binding.length.to_string()))
    }

    fn extract_binding(&mut self, name: &str, binding: &Binding) -> Result<Extract> {
        let Some(address) = binding.address else {
            if binding.deref {
                return Err(value_error(format!("cannot capture the contents of scalar binding {}", crate::value::str_repr(name))));
            }
            return Ok(match binding.value {
                Some(v) => Extract::Int(v),
                None => Extract::Int(0),
            });
        };
        if !binding.deref {
            return Ok(Extract::Int(address as i128));
        }
        match Self::natural_readback(binding) {
            Readback::Struct(spec) => self.decode(address, &spec),
            Readback::Bytes(c) => {
                let n = self.count(&c)?;
                Ok(Extract::Bytes(self.mem_read(address, n)?))
            }
        }
    }

    fn extract_place(&mut self, output: &OutBinding) -> Result<Extract> {
        if let Addr::Deref(inner) = &output.src {
            let mut rb = output.readback.clone();
            if rb.is_none() {
                if let Addr::Ref(name) = inner.as_ref() {
                    if let Some(b) = self.bindings.get(name) {
                        if b.address.is_some() && !b.deref {
                            rb = Some(Self::natural_readback(b));
                        }
                    }
                }
            }
            let a = self.addr(inner)?;
            return self.read_at(a, rb);
        }
        let value = self.src_value(&output.src)?;
        match &output.readback {
            None => Ok(value),
            Some(rb) => self.reinterpret(value, rb),
        }
    }

    fn src_value(&mut self, src: &Addr) -> Result<Extract> {
        match src {
            Addr::Rv => Ok(Extract::Int(self.emu.rv() as i128)),
            Addr::Ref(name) => self.get(name),
            Addr::Literal(text) => Ok(Extract::Int(self.number(text)?)),
            Addr::Deref(_) => unreachable!(),
        }
    }

    fn addr(&mut self, src: &Addr) -> Result<u64> {
        let v = match src {
            Addr::Rv => self.emu.rv() as i128,
            Addr::Deref(inner) => {
                let a = self.addr(inner)?;
                self.mem_read_int(a)?
            }
            Addr::Ref(name) => match self.get(name)?.as_int() {
                Some(i) => i,
                None => return Err(value_error(format!("binding {} is not usable as an address", crate::value::str_repr(name)))),
            },
            Addr::Literal(text) => self.number(text)?,
        };
        if v < 0 || v > u64::MAX as i128 {
            return Err(Error::Overflow("the address is out of range".into()));
        }
        Ok(v as u64)
    }

    fn read_at(&mut self, address: u64, rb: Option<Readback>) -> Result<Extract> {
        match rb {
            None => Ok(Extract::Int(self.mem_read_int(address)?)),
            Some(Readback::Struct(spec)) => self.decode(address, &spec),
            Some(Readback::Bytes(c)) => {
                let n = self.count(&c)?;
                Ok(Extract::Bytes(self.mem_read(address, n)?))
            }
        }
    }

    fn reinterpret(&mut self, value: Extract, rb: &Readback) -> Result<Extract> {
        let Some(v) = value.as_int() else {
            return Err(value_error("cannot reinterpret a non-integer source value"));
        };
        let (spec, n) = match rb {
            Readback::Struct(spec) => {
                let t = self.translate(spec);
                let n = self.calcsize(&t)?;
                (Some(t), n)
            }
            Readback::Bytes(c) => (None, self.count(c)?),
        };
        if n < 0 {
            return Err(Error::Value("length argument must be non-negative".into()));
        }
        let bits = (n * 8).min(128) as u32;
        let masked: u128 = if bits >= 128 { v as u128 } else { (v as u128) & ((1u128 << bits) - 1) };
        let mut raw = vec![0u8; n as usize];
        for (k, b) in raw.iter_mut().enumerate().take(16) {
            *b = (masked >> (8 * k)) as u8;
        }
        let Some(spec) = spec else { return Ok(Extract::Bytes(raw)) };
        let mut reader = StructReader::new(&raw);
        let values = reader.read_struct(&spec).map_err(Error::from)?;
        if values.len() == 1 {
            return Ok(Extract::from_unpacked(values.into_iter().next().unwrap()));
        }
        Ok(Extract::List(values.into_iter().map(Extract::from_unpacked).collect()))
    }
}

impl Unit for VCall {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        units::engine(args)?;
        Ok(())
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let engine = units::engine(args)?;
        units::require_unicorn(engine)?;
        let verbose = args.logs(Level::Info);
        let mut hooks = Hooks::errors();
        if verbose {
            hooks.code_execute = true;
        }
        let arch = units::arch(args)?;
        let base = units::base(args)?;
        let input = data.data.clone();
        let mut emu = Emulator::new(&input, base, arch, hooks, 0x1000, 0x1000).map_err(emu_err)?;
        let mut handler = Disassembler { args, enabled: verbose };
        emu.reset(&mut handler).map_err(emu_err)?;
        let address = units::parse_address(data, &emu.exe, args.str("address")?)?;

        let mut outputs = Vec::new();
        if let Arg::List(items) = args.get("put") {
            for item in items {
                if let Arg::Str(token) = item {
                    outputs.push(parse_out_binding(token)?);
                }
            }
        }
        let body_place = args.opt_str("out")?.map(|s| s.to_string());
        if let Some(text) = &body_place {
            let (src, rb) = place(text)?;
            outputs.push(OutBinding { name: BODY.to_string(), src, readback: rb });
        }
        let cc_name = args.str("cc")?;
        let cc = CallConv::from_name(cc_name).ok_or_else(|| value_error(format!("invalid calling convention: {}", cc_name)))?;
        let max_read = args.int("max_read")?.to_i128().unwrap_or(0);
        let mut slots = Vec::new();
        for item in args.list("argument") {
            if let Arg::Str(token) = item {
                slots.push(parse_arg_slot(token)?);
            }
        }
        let timeout = args.int("timeout")?;
        let mut evaluator = Evaluator {
            emu: &mut emu,
            h: &mut handler,
            data: data.clone(),
            cc,
            max_read,
            passed: Vec::new(),
            bindings: IndexMap::new(),
            presize: IndexMap::new(),
            inputs: IndexMap::new(),
            extracted: IndexMap::new(),
            pending: Vec::new(),
            outmap: IndexMap::new(),
        };
        evaluator.setup(&slots)?;
        let Some(start) = address.start.as_ref().and_then(|s| s.to_i128()) else {
            return Err(Error::Type("unsupported operand type(s) for -: 'NoneType' and 'int'".into()));
        };
        let start = evaluator.emu.base_exe_to_emu(start);
        let stop = match &address.stop {
            Some(s) => Some(evaluator.emu.base_exe_to_emu(s.to_i128().unwrap_or(0)) as u64),
            None => None,
        };
        let timeout = timeout.to_u64().filter(|t| *t > 0);
        let passed = evaluator.passed.clone();
        let cc = evaluator.cc;
        let result = evaluator.emu.call(evaluator.h, start as u64, &passed, stop, cc, timeout);
        match result {
            Ok(_) | Err(EmuError::Timeout(_)) => {}
            Err(e) => return Err(e.into_error()),
        }
        let mut extracted = evaluator.extract(outputs)?;
        if body_place.is_some() {
            let body = extracted.shift_remove(BODY).unwrap();
            let bytes = match body {
                Extract::Int(i) => i.to_string().into_bytes(),
                Extract::Bool(b) => (if b { "True" } else { "False" }).as_bytes().to_vec(),
                Extract::Str(s) => s.into_bytes(),
                Extract::Bytes(b) => b,
                Extract::Float(f) => {
                    return Err(Error::Type(format!("cannot convert 'float' object to bytearray: {}", f)));
                }
                Extract::List(items) => {
                    let mut out = Vec::new();
                    for item in items {
                        match item.as_int() {
                            Some(v) if (0..256).contains(&v) => out.push(v as u8),
                            Some(_) => return Err(value_error("byte must be in range(0, 256)")),
                            None => return Err(Error::Type("'bytes' object cannot be interpreted as an integer".into())),
                        }
                    }
                    out
                }
            };
            data.data = bytes;
        }
        for (name, value) in extracted {
            data.meta.set(&name, value.to_value());
        }
        let _ = BigInt::from(0);
        out.pass(data);
        Ok(())
    }

    fn handles(&self, _data: &[u8]) -> Option<bool> {
        None
    }
}
