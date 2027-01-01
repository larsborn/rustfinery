//! The emulated external functions of `IFPSEmulator` (the methods decorated with `@external`).
//!
//! The registry maps the namespace (the class or the DLL of a declaration, empty for functions)
//! and the name to a [`Handler`]: a Rust function, the parameters passed by reference (Python reads
//! them from the annotations: a `Variable` parameter is passed by reference), and whether it is a
//! procedure. Names are compared without case, as the Python `CaseInsensitiveDict`.

use std::collections::HashMap;
use std::sync::OnceLock;

use crate::inno::casefold;
use crate::inno::delphi::errors::SysConst;
use crate::inno::delphi::formatting::{self, VType, VarRec, VarRecValue};
use crate::inno::delphi::variants::{self, VarType, VariantValue};
use crate::inno::delphi::x87::{self, Format, Real, Rounding, RESERVED_BIT};
use crate::inno::delphi::{numbers, strings};
use crate::inno::emulation::{EmulatorErrorKind, Event, IFPSException, InnoError, InnoResult, PSError};
use crate::inno::host::{architecture, processor};
use crate::inno::ifps::{Dialect, TypeKind, TC};
use crate::inno::installation::{ArgumentKind, SetupCall, TextBoxId};
use crate::inno::pascal::{self, chr, ord, signed32, Obj, Val};
use crate::inno::pathfunc::expand_file_name;
use crate::inno::wizard::{comma_strings, comma_text, list_contains, ChangeHandler, CheckOperation, ChoiceControl, PageEvent, PageStyle, TEditCharCase};

use super::core::{Ctx, IFPSEmulator};
use super::value::{self as v};

pub type HandlerFn = fn(&mut IFPSEmulator, &mut Ctx) -> InnoResult<Val>;

/// `IFPSEmulatedFunction`.
#[derive(Clone, Copy)]
pub struct Handler {
    pub call: HandlerFn,
    /// For each parameter, whether it is passed by reference.
    pub spec: &'static [bool],
    pub void: bool,
}

/// `IFPSEmulator.external_symbols`.
pub struct Registry {
    map: HashMap<String, HashMap<String, Handler>>,
}

impl Registry {
    pub fn get(&self, namespace: &str, name: &str) -> Option<&Handler> {
        self.map.get(&casefold(namespace))?.get(&casefold(name))
    }

    /// The registered names, as `namespace::name` for members.
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .map
            .iter()
            .flat_map(|(ns, m)| m.keys().map(move |k| if ns.is_empty() { k.clone() } else { format!("{ns}::{k}") }))
            .collect();
        names.sort();
        names
    }

    fn add(&mut self, name: &str, spec: &'static [bool], void: bool, call: HandlerFn, aliases: &[&str]) {
        let (namespace, name) = match name.rfind('.') {
            Some(k) => (&name[..k], &name[k + 1..]),
            None => match name.rfind("__") {
                Some(k) => (&name[..k], &name[k + 2..]),
                None => ("", name),
            },
        };
        let handler = Handler { call, spec, void };
        let registry = self.map.entry(casefold(namespace)).or_default();
        registry.insert(casefold(name), handler);
        for alias in aliases {
            registry.insert(casefold(alias), handler);
        }
    }
}

const ERROR_NO_MORE_FILES: i128 = 0x100123;
const OUT_OF_STRING_RANGE: &str = "Out of string range";
const INVALID_FLOAT: &str = "Invalid float";
const NIL_INVOKE: &str = "Variant is null, cannot invoke";

fn ifps(message: impl Into<String>) -> InnoError {
    InnoError::Ifps(IFPSException::msg(message))
}

fn b(x: bool) -> InnoResult<Val> {
    Ok(Val::Bool(x))
}

fn i(x: impl Into<i128>) -> InnoResult<Val> {
    Ok(Val::Int(x.into()))
}

fn s(x: impl Into<String>) -> InnoResult<Val> {
    Ok(Val::Str(x.into()))
}

fn none() -> InnoResult<Val> {
    Ok(Val::Nil)
}

fn obj(o: Obj) -> InnoResult<Val> {
    Ok(Val::Obj(o))
}

fn chars(text: &str) -> Vec<char> {
    text.chars().collect()
}

fn slice(text: &[char], start: i128, end: i128) -> String {
    let n = text.len() as i128;
    let norm = |k: i128| -> usize {
        let k = if k < 0 { (k + n).max(0) } else { k.min(n) };
        k as usize
    };
    let (a, z) = (norm(start), norm(end));
    if a >= z {
        return String::new();
    }
    text[a..z].iter().collect()
}

fn delphi_err(e: crate::inno::delphi::errors::DelphiError) -> InnoError {
    InnoError::Delphi(e)
}

/// The wizard form for a function that Setup runs through `GetWizardForm`.
fn require_form(emu: &IFPSEmulator) -> InnoResult<()> {
    emu.wizard_form.borrow().require()
}

fn text_box(this: &Val) -> Option<TextBoxId> {
    match this {
        Val::Obj(Obj::TextBox(id)) => Some(*id),
        _ => None,
    }
}

fn page_id(this: &Val) -> InnoResult<i64> {
    match this {
        Val::Obj(Obj::Page(id)) => Ok(*id),
        other => Err(InnoError::type_error(format!("The emulator does not model the wizard page {}.", other.repr()))),
    }
}

/// The call that a text box makes of its `OnChange` handler.
fn notify_call() -> SetupCall {
    SetupCall::new(&[(ArgumentKind::Object, true)], None)
}

/// `text_changed`: runs the handler of a text box whose text changed.
pub fn text_changed(emu: &mut IFPSEmulator, id: TextBoxId) -> InnoResult<()> {
    let handler = id.get(&emu.wizard_form.borrow()).on_change;
    match handler {
        Some(ChangeHandler::Script(f)) => {
            emu.call_from_setup(f, &[Val::Obj(Obj::TextBox(id))], &notify_call(), None)?;
        }
        Some(ChangeHandler::Setup(_)) => super::host::user_info_edit_change(emu, id)?,
        None => {}
    }
    Ok(())
}

fn box_text(emu: &IFPSEmulator, this: &Val) -> String {
    match text_box(this) {
        Some(id) => id.get(&emu.wizard_form.borrow()).text().to_string(),
        None => String::new(),
    }
}

fn set_box_text(emu: &mut IFPSEmulator, this: &Val, value: &str) -> InnoResult<()> {
    if let Some(id) = text_box(this) {
        let changed = id.get_mut(&mut emu.wizard_form.borrow_mut()).set_text(value);
        if changed {
            text_changed(emu, id)?;
        }
    }
    Ok(())
}

fn check_list_op<R>(
    emu: &IFPSEmulator,
    this: &Val,
    f: impl FnOnce(&mut dyn CheckListOps) -> InnoResult<R>,
) -> Option<InnoResult<R>> {
    let Val::Obj(Obj::Choice(c)) = this else { return None };
    let mut form = emu.wizard_form.borrow_mut();
    Some(match c {
        ChoiceControl::ComponentsList => f(&mut form.components),
        ChoiceControl::TasksList => f(&mut form.tasks),
        ChoiceControl::RunList => f(&mut form.run_list),
        _ => return None,
    })
}

/// The operations of a check list that the emulated functions use, for every element type.
trait CheckListOps {
    fn checked(&self, index: i64) -> InnoResult<bool>;
    fn set_checked(&mut self, index: i64, checked: bool) -> InnoResult<()>;
    fn state(&self, index: i64) -> InnoResult<i128>;
    fn enabled(&self, index: i64) -> InnoResult<bool>;
    fn check(&mut self, index: i64, operation: CheckOperation) -> InnoResult<bool>;
}

impl<T: Clone> CheckListOps for crate::inno::wizard::CheckList<T> {
    fn checked(&self, index: i64) -> InnoResult<bool> {
        crate::inno::wizard::CheckList::checked(self, index)
    }
    fn set_checked(&mut self, index: i64, checked: bool) -> InnoResult<()> {
        crate::inno::wizard::CheckList::set_checked(self, index, checked)
    }
    fn state(&self, index: i64) -> InnoResult<i128> {
        Ok(crate::inno::wizard::CheckList::state(self, index)? as i128)
    }
    fn enabled(&self, index: i64) -> InnoResult<bool> {
        crate::inno::wizard::CheckList::enabled(self, index)
    }
    fn check(&mut self, index: i64, operation: CheckOperation) -> InnoResult<bool> {
        crate::inno::wizard::CheckList::check(self, index, operation)
    }
}

fn selected(names: Option<&Vec<String>>, expression: &str) -> InnoResult<bool> {
    let expression = expression.replace('/', "\\");
    let Some(names) = names else { return Ok(true) };
    if expression.is_empty() {
        return Ok(true);
    }
    crate::inno::expressions::decide(&expression, &mut |name| Ok(list_contains(names, name)), crate::inno::expressions::NAMES)
}

fn set_page_handler(emu: &mut IFPSEmulator, ctx: &Ctx, event: PageEvent) -> InnoResult<Val> {
    let id = page_id(&ctx.val(0))?;
    let handler = match ctx.val(1) {
        Val::Func(f) => emu.function_index(&f),
        _ => None,
    };
    let mut form = emu.wizard_form.borrow_mut();
    let page = form.page(id)?;
    match handler {
        Some(f) => {
            page.handlers.insert(event, f);
        }
        None => {
            page.handlers.shift_remove(&event);
        }
    }
    none()
}

fn add_page(emu: &mut IFPSEmulator, after: i128, style: u32) -> InnoResult<Val> {
    require_form(emu)?;
    let id = emu.wizard_form.borrow_mut().add_page(after as i64, style)?.id;
    obj(Obj::Page(id))
}

fn page_after(emu: &mut IFPSEmulator, ctx: &mut Ctx) -> InnoResult<Val> {
    let after = ctx.int(0)?;
    add_page(emu, after, PageStyle::Normal)
}

fn progress_page(emu: &mut IFPSEmulator, _: &mut Ctx) -> InnoResult<Val> {
    add_page(emu, -1, PageStyle::AlwaysSkip | PageStyle::NoButtons)
}

fn real_arg(ctx: &Ctx, k: usize) -> InnoResult<Real> {
    match ctx.val(k) {
        Val::Real(r) => Ok(r),
        Val::Int(n) => Ok(pascal::real_of_int(n)),
        other => Err(InnoError::type_error(format!("expected a float, got {}", other.repr()))),
    }
}

fn open_array_element(element: &v::Var) -> VarRec {
    let target = v::deref(element);
    let code = target.borrow().type_.borrow().code;
    let kind = match code {
        TC::U08 | TC::S08 | TC::U16 | TC::S16 | TC::U32 | TC::S32 => VType::Integer,
        TC::S64 | TC::U64 => VType::Int64,
        TC::Single | TC::Double | TC::Extended => VType::Extended,
        TC::Char => VType::Char,
        TC::WideChar => VType::WideChar,
        TC::AnsiString => VType::AnsiString,
        TC::PChar => VType::PChar,
        TC::WideString => VType::WideString,
        TC::UnicodeString => VType::UnicodeString,
        TC::Variant => VType::Variant,
        TC::Class => VType::Object,
        TC::Interface => VType::Interface,
        _ => return VarRec::new(VType::Integer, VarRecValue::Int(0)),
    };
    let value = v::get(&target);
    let value = match (kind, value) {
        (VType::Integer, Val::Int(n)) => VarRecValue::Int(signed32(n)),
        (VType::Int64, Val::Int(n)) => VarRecValue::Int(pascal::signed(n, 64)),
        (_, Val::Int(n)) => VarRecValue::Int(n),
        (_, Val::Real(r)) => VarRecValue::Real(r),
        (_, Val::Str(t)) => VarRecValue::Str(t),
        (_, Val::Variant(x)) => VarRecValue::Variant(x),
        (_, Val::Nil) => VarRecValue::None,
        (_, Val::Obj(o)) => VarRecValue::Object(formatting::VarRecObject(o.to_object())),
        (_, other) => VarRecValue::Object(formatting::VarRecObject(std::rc::Rc::new(other))),
    };
    VarRec::new(kind, value)
}

/// A simple `shlex.split`: words separated by whitespace, with quotes and backslash escapes.
fn shlex_split(text: &str) -> InnoResult<Vec<String>> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut it = text.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            c if c.is_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut word));
                    in_word = false;
                }
            }
            '\\' => {
                in_word = true;
                match it.next() {
                    Some(n) => word.push(n),
                    None => return Err(InnoError::other("ValueError", "No escaped character")),
                }
            }
            '\'' => {
                in_word = true;
                loop {
                    match it.next() {
                        Some('\'') => break,
                        Some(n) => word.push(n),
                        None => return Err(InnoError::other("ValueError", "No closing quotation")),
                    }
                }
            }
            '"' => {
                in_word = true;
                loop {
                    match it.next() {
                        Some('"') => break,
                        Some('\\') => match it.peek() {
                            Some('"') | Some('\\') => word.push(it.next().unwrap()),
                            _ => word.push('\\'),
                        },
                        Some(n) => word.push(n),
                        None => return Err(InnoError::other("ValueError", "No closing quotation")),
                    }
                }
            }
            c => {
                in_word = true;
                word.push(c);
            }
        }
    }
    if in_word {
        words.push(word);
    }
    Ok(words)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|x| format!("{x:02x}")).collect()
}

fn latin1(text: &str) -> InnoResult<Vec<u8>> {
    text.chars()
        .map(|c| u8::try_from(c as u32).map_err(|_| InnoError::other("UnicodeEncodeError", "'latin-1' codec can't encode character")))
        .collect()
}

fn digest(kind: u8, data: &[u8]) -> String {
    use md5::Digest as _;
    match kind {
        0 => hex(&md5::Md5::digest(data)),
        1 => hex(&sha1::Sha1::digest(data)),
        _ => hex(&sha2::Sha256::digest(data)),
    }
}

fn bound(emu: &IFPSEmulator, var: &v::Var, high: bool) -> InnoResult<Val> {
    let var = v::deref(var);
    let t = var.borrow().type_.clone();
    let tb = t.borrow();
    if tb.code == TC::Array {
        return i(if high { v::length(&var)? as i128 - 1 } else { 0 });
    }
    if let TypeKind::TStaticArray { size, offset, .. } = &tb.kind {
        let start = offset.unwrap_or(0) as i128;
        return i(if high { start + *size as i128 - 1 } else { start });
    }
    if tb.code == TC::AnsiString {
        return i(if high { v::get(&var).as_str().map(|x| x.chars().count()).unwrap_or(0) as i128 } else { 1 });
    }
    if let Some((start, stop)) = tb.code.integer_range() {
        return i(if high { stop - 1 } else { start });
    }
    let _ = emu;
    Err(InnoError::Ifps(IFPSException::of_kind(PSError::CouldNotCallProc)))
}

fn set_array_length(emu: &mut IFPSEmulator, array: &v::Var, n: i128) -> InnoResult<()> {
    let array = v::deref(array);
    let t = array.borrow().type_.clone();
    let element = match &t.borrow().kind {
        TypeKind::TArray { type_ } => Some(type_.clone()),
        _ => None,
    };
    if let Some(element) = element {
        emu.reserve_variables(&element, n.max(0) as usize)?;
    }
    v::resize(&array, n)
}

fn string_change(emu: &mut IFPSEmulator, ctx: &mut Ctx) -> InnoResult<Val> {
    let var = ctx.var(0)?;
    let haystack = v::get(&var).as_str().unwrap_or_default().to_string();
    let (old, new) = (ctx.str(1)?, ctx.str(2)?);
    let count = if old.is_empty() { haystack.chars().count() + 1 } else { haystack.matches(old.as_str()).count() };
    let len = haystack.chars().count() as i128 + count as i128 * (new.chars().count() as i128 - old.chars().count() as i128);
    emu.reserve_text(len.max(0) as usize, true)?;
    let replaced = if old.is_empty() {
        let mut out = new.clone();
        for c in haystack.chars() {
            out.push(c);
            out.push_str(&new);
        }
        out
    } else {
        haystack.replace(old.as_str(), &new)
    };
    v::set_val(&var, &Val::Str(replaced))?;
    i(count as i128)
}

fn version_ex(emu: &mut IFPSEmulator, ctx: &mut Ctx) -> InnoResult<Val> {
    let tv = ctx.var(0)?;
    let (a, b2, c) = emu.config.windows_os_version;
    let (d, e) = emu.config.windows_sp_version;
    let values = [Val::Int(a as i128), Val::Int(b2 as i128), Val::Int(c as i128), Val::Int(d as i128), Val::Int(e as i128), Val::Bool(true), Val::Int(0), Val::Int(0)];
    let target = v::deref(&tv);
    for (k, value) in values.iter().enumerate() {
        if v::is_container(&target) {
            v::set_val(&v::at(&target, k)?, value)?;
        } else {
            return Err(InnoError::type_error("object does not support item assignment"));
        }
    }
    none()
}

fn split_spans(string: &[char], separators: &[String], quote: &str) -> Vec<(usize, usize)> {
    let seps: Vec<Vec<char>> = separators.iter().filter(|x| !x.is_empty()).map(|x| x.chars().collect()).collect();
    let q: Option<char> = if quote.chars().count() == 1 { quote.chars().next() } else { None };
    let mut spans = Vec::new();
    let mut start = 0;
    let mut k = 0;
    let n = string.len();
    'outer: while k < n {
        if let Some(q) = q {
            if string[k] == q {
                let mut j = k + 1;
                while j < n && string[j] != q {
                    j += 1;
                }
                k = if j < n { j + 1 } else { n };
                continue;
            }
        }
        for sep in &seps {
            if string[k..].starts_with(sep) {
                spans.push((start, k));
                k += sep.len();
                start = k;
                continue 'outer;
            }
        }
        k += 1;
    }
    spans.push((start, n));
    spans
}

fn string_split(emu: &mut IFPSEmulator, string: &str, separators: &Val, quote: &str, how: i128) -> InnoResult<Val> {
    let seps: Vec<String> = match separators {
        Val::List(items) => items.iter().map(|x| x.as_str().unwrap_or_default().to_string()).collect(),
        _ => Vec::new(),
    };
    let text = chars(string);
    let mut spans = split_spans(&text, &seps, quote);
    match how {
        1 => spans.retain(|(a, z)| a < z),
        2 => {
            if let Some((a, z)) = spans.last().copied() {
                if a >= z {
                    spans.pop();
                }
            }
        }
        _ => {}
    }
    let string_type = v::primitive(TC::UnicodeString);
    emu.reserve_variables(&string_type, spans.len())?;
    Ok(Val::List(spans.iter().map(|(a, z)| Val::Str(text[*a..*z].iter().collect())).collect()))
}

/// Python's `fnmatch.fnmatch` on Windows: case-insensitive, `/` and `\` equal, with `*`, `?` and
/// character classes.
fn fnmatch(text: &str, pattern: &str) -> bool {
    let norm = |x: &str| x.to_lowercase().replace('/', "\\");
    let t: Vec<char> = norm(text).chars().collect();
    let p: Vec<char> = norm(pattern).chars().collect();
    fn go(t: &[char], p: &[char]) -> bool {
        match p.first() {
            None => t.is_empty(),
            Some('*') => (0..=t.len()).any(|k| go(&t[k..], &p[1..])),
            Some('?') => !t.is_empty() && go(&t[1..], &p[1..]),
            Some('[') => {
                let Some(close) = p.iter().skip(2).position(|c| *c == ']').map(|k| k + 2) else {
                    return !t.is_empty() && t[0] == '[' && go(&t[1..], &p[1..]);
                };
                let Some(c) = t.first() else { return false };
                let mut class = &p[1..close];
                let negate = class.first() == Some(&'!');
                if negate {
                    class = &class[1..];
                }
                let mut hit = false;
                let mut k = 0;
                while k < class.len() {
                    if k + 2 < class.len() && class[k + 1] == '-' {
                        if class[k] <= *c && *c <= class[k + 2] {
                            hit = true;
                        }
                        k += 3;
                    } else {
                        if class[k] == *c {
                            hit = true;
                        }
                        k += 1;
                    }
                }
                hit != negate && go(&t[1..], &p[close + 1..])
            }
            Some(x) => !t.is_empty() && t[0] == *x && go(&t[1..], &p[1..]),
        }
    }
    go(&t, &p)
}

const F: &[bool] = &[];
const V1: &[bool] = &[false];
const V2: &[bool] = &[false, false];
const V3: &[bool] = &[false, false, false];
const V4: &[bool] = &[false, false, false, false];
const V5: &[bool] = &[false, false, false, false, false];
const V6: &[bool] = &[false; 6];
const R1: &[bool] = &[true];

/// The registry of the emulated functions.
pub fn registry() -> &'static Registry {
    static REGISTRY: OnceLock<Registry> = OnceLock::new();
    REGISTRY.get_or_init(build)
}

fn build() -> Registry {
    let mut r = Registry { map: HashMap::new() };
    macro_rules! f {
        ($name:expr, $spec:expr, $void:expr, $aliases:expr, $body:expr) => {
            r.add($name, $spec, $void, $body, $aliases)
        };
    }
    // Wizard form and pages
    f!("TInputDirWizardPage__GetValues", V2, false, &[], |_, c| s(format!("$InputDir{}", c.int(1)?)));
    f!("TInputFileWizardPage__GetValues", V2, false, &[], |_, c| s(format!("$InputFile{}", c.int(1)?)));
    f!("TWizardForm__GetPasswordEdit", V1, false, &[], |_, _| obj(Obj::TextBox(TextBoxId::Password)));
    f!("TWizardForm__GetDirEdit", V1, false, &[], |_, _| obj(Obj::TextBox(TextBoxId::DirEdit)));
    f!("TWizardForm__GetGroupEdit", V1, false, &[], |_, _| obj(Obj::TextBox(TextBoxId::GroupEdit)));
    f!("TWizardForm__GetUserInfoNameEdit", V1, false, &[], |_, _| obj(Obj::TextBox(TextBoxId::UserInfoName)));
    f!("TWizardForm__GetUserInfoOrgEdit", V1, false, &[], |_, _| obj(Obj::TextBox(TextBoxId::UserInfoOrg)));
    f!("TWizardForm__GetUserInfoSerialEdit", V1, false, &[], |_, _| obj(Obj::TextBox(TextBoxId::UserInfoSerial)));
    f!("TWizardForm__GetPrevAppDir", V1, false, &[], |_, _| s(""));
    // Text boxes
    for name in ["TEdit__GetText", "TCustomEdit__GetText", "TPasswordEdit__GetText"] {
        f!(name, V1, false, &[], |e, c| s(box_text(e, &c.val(0))));
    }
    for name in ["TEdit__SetText", "TCustomEdit__SetText"] {
        f!(name, V2, true, &[], |e, c| {
            set_box_text(e, &c.val(0), &c.str(1)?)?;
            none()
        });
    }
    f!("TPasswordEdit__SetText", V2, true, &[], |e, c| {
        let value = c.str(1)?;
        set_box_text(e, &c.val(0), &value)?;
        if !value.is_empty() {
            e.emit(Event::Password(value))?;
        }
        none()
    });
    f!("TCustomEdit__Clear", V1, true, &[], |e, c| {
        if let Some(id) = text_box(&c.val(0)) {
            id.get_mut(&mut e.wizard_form.borrow_mut()).clear();
            text_changed(e, id)?;
        }
        none()
    });
    f!("TCustomEdit__ClearSelection", V1, true, &[], |e, c| {
        if let Some(id) = text_box(&c.val(0)) {
            let changed = id.get_mut(&mut e.wizard_form.borrow_mut()).clear_selection();
            if changed {
                text_changed(e, id)?;
            }
        }
        none()
    });
    f!("TCustomEdit__GetSelText", V1, false, &[], |e, c| match text_box(&c.val(0)) {
        Some(id) => s(id.get(&e.wizard_form.borrow()).selected_text()),
        None => s(""),
    });
    f!("TCustomEdit__SetSelText", V2, true, &[], |e, c| {
        if let Some(id) = text_box(&c.val(0)) {
            id.get_mut(&mut e.wizard_form.borrow_mut()).replace_selection(&c.str(1)?);
            text_changed(e, id)?;
        }
        none()
    });
    f!("TCustomEdit__SelectAll", V1, true, &[], |e, c| {
        if let Some(id) = text_box(&c.val(0)) {
            id.get_mut(&mut e.wizard_form.borrow_mut()).select(0, -1);
        }
        none()
    });
    f!("TCustomEdit__GetSelStart", V1, false, &[], |e, c| match text_box(&c.val(0)) {
        Some(id) => i(id.get(&e.wizard_form.borrow()).selection_start as i128),
        None => i(0),
    });
    f!("TCustomEdit__SetSelStart", V2, true, &[], |e, c| {
        if let Some(id) = text_box(&c.val(0)) {
            let value = c.int(1)? as i64;
            id.get_mut(&mut e.wizard_form.borrow_mut()).select(value, value);
        }
        none()
    });
    f!("TCustomEdit__GetSelLength", V1, false, &[], |e, c| match text_box(&c.val(0)) {
        Some(id) => i(id.get(&e.wizard_form.borrow()).selection_length as i128),
        None => i(0),
    });
    f!("TCustomEdit__SetSelLength", V2, true, &[], |e, c| {
        if let Some(id) = text_box(&c.val(0)) {
            let value = c.int(1)? as i64;
            let mut form = e.wizard_form.borrow_mut();
            let tb = id.get_mut(&mut form);
            let start = tb.selection_start as i64;
            tb.select(start, start + value);
        }
        none()
    });
    f!("TEdit__SetCharCase", V2, true, &[], |e, c| {
        if let Some(id) = text_box(&c.val(0)) {
            let case = match c.int(1)? {
                0 => Some(TEditCharCase::ecNormal),
                1 => Some(TEditCharCase::ecUpperCase),
                2 => Some(TEditCharCase::ecLowerCase),
                _ => None,
            };
            if let Some(case) = case {
                id.get_mut(&mut e.wizard_form.borrow_mut()).set_case(case);
            }
        }
        none()
    });
    for name in ["TEdit__SetOnChange", "TPasswordEdit__SetOnChange"] {
        f!(name, V2, true, &[], |e, c| {
            if let Some(id) = text_box(&c.val(0)) {
                let handler = match c.val(1) {
                    Val::Func(func) => e.function_index(&func).map(ChangeHandler::Script),
                    _ => None,
                };
                id.get_mut(&mut e.wizard_form.borrow_mut()).on_change = handler;
            }
            none()
        });
    }
    // Windows API
    f!("shell32__ShellExecute", V6, false, &["ShellExecuteA", "ShellExecuteW"], |e, c| {
        if c.str(2)? == e.config.executable {
            for arg in shlex_split(&c.str(3)?)? {
                if arg.to_uppercase().starts_with("/PASSWORD=") {
                    e.emit(Event::Password(arg.chars().skip(10).collect()))?;
                }
            }
        }
        i(0x40)
    });
    f!("kernel32__GetLastError", F, false, &[], |e, _| i(e.win32api_last_error));
    f!("kernel32__SetLastError", V1, true, &[], |e, c| {
        e.win32api_last_error = c.int(0)?;
        none()
    });
    f!("kernel32__GetTickCount", F, false, &[], |e, _| {
        let tick = e.clock as f64 * e.config.milliseconds_per_instruction + e.seconds_slept * 1000.0;
        i(tick as i128)
    });
    f!("user32__GetSystemMetrics", V1, false, &[], |_, c| i(match c.int(0)? {
        80 => 1,
        43 => 2,
        _ => 0,
    }));
    f!("IsArm32Compatible", F, false, &[], |e, _| b(architecture("arm32compatible", e.config.x64)?));
    f!("IsArm64", F, false, &[], |e, _| b(architecture("arm64", e.config.x64)?));
    f!("IsX64", F, false, &[], |e, _| b(architecture("x64", e.config.x64)?));
    f!("IsX64OS", F, false, &[], |e, _| b(architecture("x64os", e.config.x64)?));
    f!("IsX64Compatible", F, false, &[], |e, _| b(architecture("x64compatible", e.config.x64)?));
    f!("IsX86", F, false, &[], |e, _| b(architecture("x86", e.config.x64)?));
    f!("IsX86OS", F, false, &[], |e, _| b(architecture("x86os", e.config.x64)?));
    f!("IsX86Compatible", F, false, &[], |e, _| b(architecture("x86compatible", e.config.x64)?));
    f!("Terminated", F, false, &["Debugging", "IsUninstaller"], |_, _| b(false));
    f!("IsAdmin", F, false, &[], |e, _| b(e.config.admin));
    for name in ["kernel32__Sleep", "Sleep"] {
        f!(name, V1, true, &[], |e, c| {
            e.seconds_slept += c.int(0)? as f64 / 1000.0;
            none()
        });
    }
    f!("WStrGet", &[true, false], false, &["StrGet"], |e, c| {
        let text = chars(v::get(&c.var(0)?).as_str().unwrap_or_default());
        let index = c.int(1)?;
        if !(1 <= index && index <= text.len() as i128) {
            return Err(InnoError::Ifps(IFPSException::new(
                Some(OUT_OF_STRING_RANGE.into()),
                PSError::CustomError,
                None,
                e.dialect == Dialect::Inno6,
            )));
        }
        s(text[index as usize - 1].to_string())
    });
    f!("WStrSet", &[false, false, true], true, &["StrSet"], |_, c| {
        let ch = c.str(0)?;
        let index = c.int(1)?;
        let dst = c.var(2)?;
        let old = chars(v::get(&dst).as_str().unwrap_or_default());
        if !(1 <= index && index <= old.len() as i128) {
            return Err(InnoError::Ifps(IFPSException::new(Some(OUT_OF_STRING_RANGE.into()), PSError::CustomError, None, false)));
        }
        let k = index as usize - 1;
        let new: String = old[..k].iter().collect::<String>() + &ch + &old[k + 1..].iter().collect::<String>();
        v::set_val(&dst, &Val::Str(new))?;
        none()
    });
    f!("GetEnv", V1, false, &[], |e, c| {
        let name = c.str(0)?;
        s(e.config.environment.get(&name).cloned().unwrap_or_else(|| format!("%{name}%")))
    });
    f!("Beep", F, true, &[], |_, _| none());
    f!("Abort", F, true, &[], |e, _| {
        if e.config.throw_abort {
            return Err(InnoError::emulator(EmulatorErrorKind::AbortEmulation, ""));
        }
        Err(ifps(SysConst::SOperationAborted))
    });
    f!("DirExists", V1, false, &[], |e, c| b(e.installed.directory_exists(&c.str(0)?)?));
    f!("FileOrDirExists", V1, false, &[], |e, c| b(e.installed.exists(&c.str(0)?)?));
    f!("ForceDirectories", V1, false, &[], |_, _| b(true));
    f!("LoadStringFromFile", &[false, true], false, &["LoadStringFromLockedFile"], |_, _| b(true));
    f!("LoadStringsFromFile", &[false, true], false, &["LoadStringsFromLockedFile"], |_, _| b(true));
    f!("ExpandConstant", V1, false, &[], |e, c| {
        let text = c.str(0)?;
        s(e.expand_with(&text, None, c.caller)?)
    });
    f!("ExpandConstantEx", V3, false, &[], |e, c| {
        let text = c.str(0)?;
        let mut custom = crate::inno::constants::Custom::new();
        custom.insert(c.str(1)?, c.str(2)?);
        s(e.expand_with(&text, Some(&custom), c.caller)?)
    });
    f!("DeleteFile", V1, false, &[], |e, c| {
        e.installed.remove(&c.str(0)?)?;
        b(true)
    });
    f!("FileExists", V1, false, &[], |e, c| b(e.installed.file_exists(&c.str(0)?)?));
    f!("Log", V1, true, &[], |_, _| none());
    for (name, up) in [("Inc", true), ("Dec", false)] {
        let call: HandlerFn = if up {
            |_, c| {
                let p = c.var(0)?;
                if !v::deref(&p).borrow().type_.borrow().code.integer() {
                    return Err(InnoError::Ifps(IFPSException::of_kind(PSError::CouldNotCallProc)));
                }
                let x = v::get(&p).as_int().unwrap_or(0);
                v::set_val(&p, &Val::Int(x + 1))?;
                none()
            }
        } else {
            |_, c| {
                let p = c.var(0)?;
                if !v::deref(&p).borrow().type_.borrow().code.integer() {
                    return Err(InnoError::Ifps(IFPSException::of_kind(PSError::CouldNotCallProc)));
                }
                let x = v::get(&p).as_int().unwrap_or(0);
                v::set_val(&p, &Val::Int(x - 1))?;
                none()
            }
        };
        r.add(name, R1, true, call, &[]);
    }
    f!("FindFirst", &[false, true], false, &[], |_, _| b(false));
    f!("Round", V1, false, &[], |e, c| {
        let x = real_arg(c, 0)?;
        let rounding = if e.setup.release.since(&[6, 6, 0])? { Some(Rounding::Nearest) } else { None };
        i(e.machine.runtime.fpu.integer(&x, rounding).map_err(delphi_err)? as i128)
    });
    f!("Trunc", V1, false, &[], |e, c| {
        let x = real_arg(c, 0)?;
        i(e.machine.runtime.fpu.integer(&x, Some(Rounding::TowardZero)).map_err(delphi_err)? as i128)
    });
    f!("Int", V1, false, &[], |e, c| {
        let x = real_arg(c, 0)?;
        Ok(Val::Real(e.machine.runtime.fpu.round_integral(&x, Some(Rounding::TowardZero)).map_err(delphi_err)?))
    });
    f!("Abs", V1, false, &[], |e, c| Ok(Val::Real(e.machine.runtime.fpu.absolute(&real_arg(c, 0)?))));
    f!("Pi", F, false, &[], |e, _| Ok(Val::Real(e.machine.runtime.fpu.pi().map_err(delphi_err)?)));
    f!("Sqrt", V1, false, &[], |e, c| Ok(Val::Real(e.machine.runtime.fpu.square_root(&real_arg(c, 0)?).map_err(delphi_err)?)));
    f!("Sin", V1, false, &[], |e, c| Ok(Val::Real(e.machine.runtime.fpu.sine(&real_arg(c, 0)?).map_err(delphi_err)?)));
    f!("Cos", V1, false, &[], |e, c| Ok(Val::Real(e.machine.runtime.fpu.cosine(&real_arg(c, 0)?).map_err(delphi_err)?)));
    f!("GetSpaceOnDisk", &[false, false, true, true], false, &[], |_, c| {
        let (mut a, mut t) = (3_000_000i128, 5_000_000i128);
        if !c.bool(1)? {
            a *= 1000;
            t *= 1000;
        }
        v::set_val(&c.var(2)?, &Val::Int(a))?;
        v::set_val(&c.var(3)?, &Val::Int(t))?;
        b(true)
    });
    f!("GetSpaceOnDisk64", &[false, true, true], false, &[], |_, c| {
        v::set_val(&c.var(1)?, &Val::Int(3_000_000_000))?;
        v::set_val(&c.var(2)?, &Val::Int(5_000_000_000))?;
        b(true)
    });
    f!("Exec", &[false, false, false, false, false, true], false, &[], |_, c| {
        v::set_val(&c.var(5)?, &Val::Int(0))?;
        b(true)
    });
    f!("GetCmdTail", F, false, &[], |_, _| s(""));
    f!("ParamCount", F, false, &[], |_, _| i(0));
    f!("ParamStr", V1, false, &[], |_, _| s(""));
    f!("ActiveLanguage", F, false, &[], |e, _| s(e.setup.language_name.clone()));
    f!("CustomMessage", V1, false, &[], |e, c| {
        let name = c.str(0)?;
        match e.setup.custom_message(&name) {
            Some(m) => s(m),
            None => Err(InnoError::internal(format!("Unknown custom message name \"{name}\""))),
        }
    });
    f!("FmtMessage", V2, false, &[], |_, c| {
        let args: Vec<String> = match c.val(1) {
            Val::List(items) => items.iter().map(|x| x.as_str().unwrap_or_default().to_string()).collect(),
            _ => Vec::new(),
        };
        s(crate::inno::constants::fmt_message(&c.str(0)?, &args))
    });
    f!("Format", &[false, true], false, &[], |e, c| {
        let fmt = c.str(0)?;
        let elements = v::deref(&c.var(1)?);
        let n = v::length(&elements)?;
        let mut arguments = Vec::with_capacity(n);
        for k in 0..n {
            arguments.push(open_array_element(&v::at(&elements, k)?));
        }
        let runtime = e.machine.runtime.clone();
        let mut reserve = |length: i64| -> InnoResult<()> { e.reserve_text(length.max(0) as usize, true) };
        s(formatting::format::<InnoError>(&fmt, &arguments, &runtime, Some(&mut reserve))?)
    });
    f!("SetupMessage", V1, false, &[], |e, c| s(e.setup.message(c.int(0)? as i64)));
    f!("IsWin64", F, false, &[], |e, _| b(e.config.x64));
    f!("Is64BitInstallMode", F, false, &[], |e, _| b(e.setup.install_mode.decided()?));
    f!("RaiseException", V1, true, &[], |_, c| Err(ifps(c.str(0)?)));
    f!("GetExceptionMessage", F, false, &[], |_, c| match c.caller.and_then(|run| run.current_exception()) {
        None => s("(There is no current exception)"),
        Some(error) => s(error.message),
    });
    f!("ProcessorArchitecture", F, false, &[], |e, _| i(processor(e.config.x64) as i128));
    f!("GetUserNameString", F, false, &[], |e, _| s(e.config.user_name.clone()));
    f!("GetComputerNameString", F, false, &[], |e, _| s(e.config.host_name.clone()));
    f!("GetUILanguage", F, false, &[], |e, _| i(e.config.lcid as i128));
    f!("GetArrayLength", R1, false, &[], |_, c| i(v::length(&v::deref(&c.var(0)?))? as i128));
    f!("SetArrayLength", &[true, false], true, &[], |e, c| {
        set_array_length(e, &c.var(0)?, c.int(1)?)?;
        none()
    });
    f!("WizardForm", F, false, &[], |e, _| {
        require_form(e)?;
        obj(Obj::WizardForm)
    });
    f!("GetWizardForm", F, false, &[], |e, _| {
        require_form(e)?;
        obj(Obj::WizardForm)
    });
    f!("MainForm", F, false, &[], |e, _| {
        if e.wizard_form.borrow().main.is_none() {
            return Err(InnoError::internal("An attempt was made to access MainForm before it has been created"));
        }
        obj(Obj::MainForm)
    });
    f!("CreateCustomPage", V3, false, &[], page_after);
    f!("CreateInputQueryPage", V4, false, &[], page_after);
    f!("CreateInputOptionPage", V6, false, &[], page_after);
    f!("CreateInputDirPage", V6, false, &[], page_after);
    f!("CreateInputFilePage", V4, false, &[], page_after);
    f!("CreateOutputMsgPage", V4, false, &[], page_after);
    f!("CreateOutputMsgMemoPage", V5, false, &[], page_after);
    f!("CreateOutputProgressPage", V2, false, &["CreateOutputMarqueeProgressPage"], progress_page);
    f!("CreateDownloadPage", V3, false, &["CreateExtractionPage"], progress_page);
    f!("TWizardPage__GetID", V1, false, &[], |_, c| i(page_id(&c.val(0))? as i128));
    f!("Class__SetNil", V1, false, &[], |_, _| none());
    f!("Class__CastToType", V1, false, &[], |_, c| Ok(c.val(0)));
    f!("PageFromID", V1, false, &[], |e, c| {
        require_form(e)?;
        let id = e.wizard_form.borrow_mut().page(c.int(0)? as i64)?.id;
        obj(Obj::Page(id))
    });
    f!("PageIndexFromID", V1, false, &[], |e, c| {
        require_form(e)?;
        i(e.wizard_form.borrow().page_index(c.int(0)? as i64)? as i128)
    });
    f!("WizardDirValue", F, false, &[], |e, _| {
        require_form(e)?;
        let text = e.wizard_form.borrow().dir_edit.text().to_string();
        s(e.setup.path_func()?.remove_backslash_unless_root(&text))
    });
    f!("WizardGroupValue", F, false, &[], |e, _| {
        require_form(e)?;
        let text = e.wizard_form.borrow().group_edit.text().to_string();
        s(e.setup.path_func()?.remove_backslash_unless_root(&text))
    });
    f!("IsAdminInstallMode", F, false, &[], |e, _| b(e.setup.admin_install_mode));
    f!("GetPreviousData", V2, false, &[], |e, c| {
        let app_id = e.app_id.clone();
        e.expand_with(&app_id, None, c.caller)?;
        Ok(c.val(1))
    });
    f!("TWizardForm__GetCurPageID", V1, false, &[], |e, _| i(e.wizard_form.borrow().current as i128));
    f!("TWizardPage__SetOnActivate", V2, true, &[], |e, c| set_page_handler(e, c, PageEvent::OnActivate));
    f!("TWizardPage__SetOnShouldSkipPage", V2, true, &[], |e, c| set_page_handler(e, c, PageEvent::OnShouldSkipPage));
    f!("TWizardPage__SetOnNextButtonClick", V2, true, &[], |e, c| set_page_handler(e, c, PageEvent::OnNextButtonClick));
    f!("TWizardPage__SetOnBackButtonClick", V2, true, &[], |e, c| set_page_handler(e, c, PageEvent::OnBackButtonClick));
    f!("TWizardPage__SetOnCancelButtonClick", V2, true, &[], |e, c| set_page_handler(e, c, PageEvent::OnCancelButtonClick));
    // Variants
    f!("Unassigned", F, false, &[], |_, _| Ok(Val::Variant(variants::EMPTY)));
    f!("Null", F, false, &[], |_, _| Ok(Val::Variant(variants::Variant::new(VarType::Null, VariantValue::None))));
    fn vt(c: &Ctx) -> u32 {
        match c.val(0) {
            Val::Variant(x) => x.vtype,
            _ => 0,
        }
    }
    f!("VarType", V1, false, &[], |_, c| i(vt(c) as i128));
    f!("VarIsNull", V1, false, &[], |_, c| b(vt(c) == VarType::Null.code()));
    f!("VarIsEmpty", V1, false, &[], |_, c| b(vt(c) == VarType::Empty.code()));
    f!("VarIsClear", V1, false, &[], |_, c| {
        let t = vt(c);
        let none_value = matches!(c.val(0), Val::Variant(x) if x.value == VariantValue::None);
        b(t == VarType::Empty.code() || (t == VarType::Dispatch.code() || t == VarType::Unknown.code()) && none_value)
    });
    f!("Set8087CW", V1, true, &[], |e, c| {
        let cw = (c.int(0)? & 0xFFFF) as u32;
        e.machine.runtime.set_control_word(cw);
        none()
    });
    f!("Get8087CW", F, false, &[], |e, _| i((e.machine.runtime.control_word() | RESERVED_BIT) as i128));
    // Strings
    f!("Chr", V1, false, &[], |_, c| s(chr(c.int(0)?)));
    f!("Ord", V1, false, &[], |_, c| {
        let text = c.str(0)?;
        if text.chars().count() != 1 {
            return Err(InnoError::type_error(format!("ord() expected a character, but string of length {} found", text.chars().count())));
        }
        i(ord(&text) as i128)
    });
    f!("Copy", V3, false, &[], |_, c| {
        let text = chars(&c.str(0)?);
        let index = c.int(1)? - 1;
        let count = c.int(2)?;
        s(slice(&text, index, index + count))
    });
    f!("Length", V1, false, &[], |_, c| i(c.str(0)?.chars().count() as i128));
    f!("Lowercase", V1, false, &["AnsiLowercase"], |_, c| s(c.str(0)?.to_lowercase()));
    f!("Uppercase", V1, false, &["AnsiUppercase"], |_, c| s(c.str(0)?.to_uppercase()));
    f!("StringOfChar", V2, false, &["Replicate"], |e, c| {
        let count = c.int(1)?;
        e.reserve_text(count.max(0) as usize, false)?;
        s(c.str(0)?.repeat(count.max(0) as usize))
    });
    f!("Delete", &[true, false, false], true, &[], |_, c| {
        let var = c.var(0)?;
        let index = c.int(1)? - 1;
        let count = c.int(2)?;
        let old = chars(v::get(&var).as_str().unwrap_or_default());
        let n = old.len() as i128;
        let new = slice(&old, 0, index) + &slice(&old, index + count, n.max(index + count + 1));
        v::set_val(&var, &Val::Str(new))?;
        none()
    });
    f!("Insert", &[false, true, false], true, &[], |_, c| {
        let text = c.str(0)?;
        let dest = c.var(1)?;
        let index = c.int(2)? - 1;
        let old = chars(v::get(&dest).as_str().unwrap_or_default());
        let n = old.len() as i128;
        let new = slice(&old, 0, index) + &text + &slice(&old, index, n.max(index + 1));
        v::set_val(&dest, &Val::Str(new))?;
        none()
    });
    f!("StringChange", &[true, false, false], false, &[], string_change);
    f!("StringChangeEx", &[true, false, false, false], false, &[], string_change);
    f!("Pos", V2, false, &[], |_, c| {
        let sub = c.str(0)?;
        if sub.is_empty() {
            return i(0);
        }
        let text = c.str(1)?;
        i(match text.find(&sub) {
            Some(k) => text[..k].chars().count() as i128 + 1,
            None => 0,
        })
    });
    f!("AddQuotes", V1, false, &[], |_, c| {
        let text = c.str(0)?;
        if !text.is_empty() && (!text.starts_with('"') || !text.ends_with('"')) && text.contains(' ') {
            return s(format!("\"{text}\""));
        }
        s(text)
    });
    f!("RemoveQuotes", V1, false, &[], |_, c| {
        let text = chars(&c.str(0)?);
        if !text.is_empty() && text[0] == '"' && text[text.len() - 1] == '"' {
            return s(slice(&text, 1, -1));
        }
        s(text.iter().collect::<String>())
    });
    fn cmp(a: &str, b2: &str) -> InnoResult<Val> {
        i(match a.cmp(b2) {
            std::cmp::Ordering::Greater => 1,
            std::cmp::Ordering::Less => -1,
            std::cmp::Ordering::Equal => 0,
        })
    }
    f!("CompareText", V2, false, &[], |_, c| cmp(&casefold(&c.str(0)?), &casefold(&c.str(1)?)));
    f!("CompareStr", V2, false, &[], |_, c| cmp(&c.str(0)?, &c.str(1)?));
    f!("SameText", V2, false, &[], |_, c| b(casefold(&c.str(0)?) == casefold(&c.str(1)?)));
    f!("SameStr", V2, false, &[], |_, c| b(c.str(0)? == c.str(1)?));
    f!("IsWildcard", V1, false, &[], |_, c| {
        let p = c.str(0)?;
        b(p.contains('*') || p.contains('?'))
    });
    f!("WildcardMatch", V2, false, &[], |_, c| b(fnmatch(&c.str(0)?, &c.str(1)?)));
    f!("Trim", V1, false, &[], |_, c| s(strings::trim(&c.str(0)?)));
    f!("TrimLeft", V1, false, &[], |_, c| s(strings::trim_left(&c.str(0)?)));
    f!("TrimRight", V1, false, &[], |_, c| s(strings::trim_right(&c.str(0)?)));
    f!("StringJoin", V2, false, &[], |e, c| {
        let sep = c.str(0)?;
        let values: Vec<String> = match c.val(1) {
            Val::List(items) => items.iter().map(|x| x.as_str().unwrap_or_default().to_string()).collect(),
            _ => Vec::new(),
        };
        let total: usize = values.iter().map(|x| x.chars().count()).sum::<usize>() + sep.chars().count() * values.len().saturating_sub(1);
        e.reserve_text(total, true)?;
        s(values.join(&sep))
    });
    f!("StringSplitEx", V4, false, &[], |e, c| {
        let (text, quote, how) = (c.str(0)?, c.str(2)?, c.int(3)?);
        string_split(e, &text, &c.val(1), &quote, how)
    });
    f!("StringSplit", V3, false, &[], |e, c| {
        let (text, how) = (c.str(0)?, c.int(2)?);
        string_split(e, &text, &c.val(1), "", how)
    });
    f!("StrToInt", V1, false, &[], |_, c| {
        let (value, error) = numbers::val_integer(&c.str(0)?, 32);
        i(if error != 0 { -1 } else { value })
    });
    f!("StrToIntDef", V2, false, &[], |_, c| {
        let (value, error) = numbers::val_integer(&c.str(0)?, 32);
        i(if error != 0 { c.int(1)? } else { value })
    });
    f!("StrToInt64", V1, false, &[], |_, c| i(numbers::str_to_int64(&c.str(0)?).map_err(delphi_err)? as i128));
    f!("StrToInt64Def", V2, false, &[], |_, c| {
        let d = pascal::signed(c.int(1)?, 64) as i64;
        i(numbers::str_to_int64_default(&c.str(0)?, d) as i128)
    });
    f!("StrToFloat", V1, false, &[], |e, c| {
        let runtime = &e.machine.runtime;
        let (value, error) = numbers::val_float(&c.str(0)?, &runtime.library).map_err(delphi_err)?;
        let Some(value) = value.filter(|_| error == 0) else {
            return Err(ifps(INVALID_FLOAT));
        };
        Ok(Val::Real(runtime.fpu.store(&value, Format::Extended).map_err(delphi_err)?))
    });
    f!("FloatToStr", V1, false, &[], |e, c| {
        let x = real_arg(c, 0)?;
        if e.dialect == Dialect::Inno6 {
            return s(numbers::str_fixed(&x, 12, &e.machine.runtime.library).map_err(delphi_err)?);
        }
        s(numbers::float_to_str(&x, &e.machine.runtime).map_err(delphi_err)?)
    });
    f!("StrToUInt64", V1, false, &[], |_, c| i(numbers::str_to_uint64(&c.str(0)?).map_err(delphi_err)? as i128));
    f!("StrToUInt64Def", V2, false, &[], |_, c| {
        let d = (c.int(1)? & 0xFFFF_FFFF_FFFF_FFFF) as u64;
        i(numbers::str_to_uint64_default(&c.str(0)?, d) as i128)
    });
    f!("UIntToStr", V1, false, &["UInt64ToStr"], |_, c| s((c.int(0)? & 0xFFFF_FFFF_FFFF_FFFF).to_string()));
    f!("IntToStr", V1, false, &["Int64ToStr"], |_, c| s(c.int(0)?.to_string()));
    fn pad(e: &mut IFPSEmulator, c: &Ctx, fill: char, left: bool) -> InnoResult<Val> {
        let text = c.str(0)?;
        let n = c.int(1)?;
        e.reserve_text(n.max(0) as usize, true)?;
        let len = text.chars().count() as i128;
        if n <= len {
            return s(text);
        }
        let padding: String = std::iter::repeat_n(fill, (n - len) as usize).collect();
        s(if left { padding + &text } else { text + &padding })
    }
    f!("PadL", V2, false, &[], |e, c| pad(e, c, ' ', true));
    f!("PadR", V2, false, &[], |e, c| pad(e, c, ' ', false));
    f!("PadZ", V2, false, &[], |e, c| pad(e, c, '0', true));
    f!("StrToVersion", &[false, true], false, &[], |_, c| {
        let text = c.str(0)?;
        let mut packed = Vec::new();
        for part in text.split('.') {
            let t = part.trim();
            let t = t.strip_prefix('+').unwrap_or(t);
            let Ok(n) = t.replace('_', "").parse::<i64>() else { return b(false) };
            if t.is_empty() || !(0..256).contains(&n) {
                return b(false);
            }
            packed.push(n as u8);
        }
        if packed.len() != 4 {
            return b(false);
        }
        v::set_val(&c.var(1)?, &Val::Int(u32::from_le_bytes([packed[0], packed[1], packed[2], packed[3]]) as i128))?;
        b(true)
    });
    f!("CharLength", V2, false, &[], |_, _| i(1));
    f!("AddBackslash", V1, false, &[], |_, c| s(crate::inno::pathfunc::PathFunc::add_backslash(&c.str(0)?)));
    f!("AddPeriod", V1, false, &[], |_, c| {
        let text = c.str(0)?;
        if !text.is_empty() && !text.ends_with('.') {
            return s(format!("{text}."));
        }
        s(text)
    });
    f!("RemoveBackslashUnlessRoot", V1, false, &[], |e, c| s(e.setup.path_func()?.remove_backslash_unless_root(&c.str(0)?)));
    f!("RemoveBackslash", V1, false, &[], |_, c| s(crate::inno::pathfunc::PathFunc::remove_backslash(&c.str(0)?)));
    f!("ChangeFileExt", V2, false, &[], |e, c| s(e.setup.path_func()?.change_ext(&c.str(0)?, &c.str(1)?)));
    f!("ExtractFileExt", V1, false, &[], |e, c| s(e.setup.path_func()?.extract_ext(&c.str(0)?)));
    f!("ExtractFileDir", V1, false, &[], |e, c| s(e.setup.path_func()?.extract_dir(&c.str(0)?)));
    f!("ExtractFilePath", V1, false, &[], |e, c| s(e.setup.path_func()?.extract_path(&c.str(0)?)));
    f!("ExtractFileName", V1, false, &[], |e, c| s(e.setup.path_func()?.extract_name(&c.str(0)?)));
    f!("ExtractFileDrive", V1, false, &[], |e, c| s(e.setup.path_func()?.extract_drive(&c.str(0)?)));
    f!("ExtractRelativePath", V2, false, &[], |e, c| s(e.setup.path_func()?.extract_relative_path(&c.str(0)?, &c.str(1)?)));
    f!("ExpandFileName", V1, false, &[], |e, c| {
        let folder = e.current_folder.path();
        match e.setup.path_func()?.expand(&c.str(0)?, &folder) {
            Ok(x) => s(x),
            Err(InnoError::PathFunc(m)) => Err(InnoError::DelphiException(m)),
            Err(x) => Err(x),
        }
    });
    f!("ExpandUNCFileName", V1, false, &[], |e, c| s(expand_file_name(&c.str(0)?, &e.current_folder.path())?));
    f!("GetCurrentDir", F, false, &[], |e, _| s(e.current_folder.path()));
    f!("SetLength", &[true, false], true, &[], |e, c| {
        let target = v::deref(&c.var(0)?);
        let size = c.int(1)?;
        if v::is_container(&target) {
            set_array_length(e, &target, size)?;
            return none();
        }
        let size = size.max(0) as usize;
        let code = target.borrow().type_.borrow().code;
        e.reserve_text(size, !matches!(code, TC::AnsiString | TC::PChar))?;
        let mut old = chars(v::get(&target).as_str().unwrap_or_default());
        old.resize(size.max(old.len()), '\0');
        old.truncate(size);
        v::set_val(&target, &Val::Str(old.into_iter().collect()))?;
        none()
    });
    f!("CharToOemBuff", R1, true, &["OemToCharBuff"], |_, _| none());
    f!("Utf8Encode", V1, false, &[], |_, c| s(c.str(0)?.as_bytes().iter().map(|x| *x as char).collect::<String>()));
    f!("Utf8Decode", V1, false, &[], |_, c| {
        let bytes = latin1(&c.str(0)?)?;
        match String::from_utf8(bytes) {
            Ok(x) => s(x),
            Err(_) => Err(InnoError::other("UnicodeDecodeError", "'utf-8' codec can't decode bytes")),
        }
    });
    f!("GetMD5OfString", V1, false, &[], |_, c| s(digest(0, &latin1(&c.str(0)?)?)));
    f!("GetMD5OfUnicodeString", V1, false, &[], |_, c| s(digest(0, c.str(0)?.as_bytes())));
    f!("GetSHA1OfString", V1, false, &[], |_, c| s(digest(1, &latin1(&c.str(0)?)?)));
    f!("GetSHA1OfUnicodeString", V1, false, &[], |_, c| s(digest(1, c.str(0)?.as_bytes())));
    f!("GetSHA256OfString", V1, false, &[], |_, c| s(digest(2, &latin1(&c.str(0)?)?)));
    f!("GetSHA256OfUnicodeString", V1, false, &[], |_, c| s(digest(2, c.str(0)?.as_bytes())));
    f!("SysErrorMessage", V1, false, &[], |_, c| s(format!("[description for error {:08X}]", c.int(0)? & 0xFFFF_FFFF)));
    f!("MinimizePathName", V3, false, &[], |_, c| Ok(c.val(0)));
    f!("CheckForMutexes", V1, false, &[], |e, c| b(c.str(0)?.split(',').any(|m| e.mutexes.contains(m))));
    f!("CreateMutex", V1, true, &[], |e, c| {
        let name = c.str(0)?;
        if e.config.log_mutexes {
            e.emit(Event::Mutex(name.clone()))?;
        }
        e.mutexes.insert(name);
        none()
    });
    f!("GetWinDir", F, false, &[], |e, _| s(e.expand_constant("{win}", None)?));
    f!("GetSystemDir", F, false, &[], |e, _| s(e.expand_constant("{sys}", None)?));
    f!("GetWindowsVersion", F, false, &[], |e, _| {
        let (a, b2, c2) = e.config.windows_os_version;
        i(((a as i128 & 0xFF) << 24) | ((b2 as i128 & 0xFF) << 16) | (c2 as i128 & 0xFFFF))
    });
    f!("GetWindowsVersionEx", R1, true, &[], version_ex);
    f!("GetWindowsVersionString", F, false, &[], |e, _| {
        let (a, b2, c2) = e.config.windows_os_version;
        s(format!("{a}.{b2:02}.{c2:04}"))
    });
    f!("CreateOleObject", V1, false, &[], |_, c| obj(Obj::Ole(std::rc::Rc::new(c.str(0)?))));
    f!("GetActiveOleObject", V1, false, &[], |_, c| obj(Obj::Ole(std::rc::Rc::new(c.str(0)?))));
    f!("IDispatchInvoke", V4, false, &[], |_, c| {
        if matches!(c.val(0), Val::Nil) {
            return Err(ifps(NIL_INVOKE));
        }
        Ok(Val::Variant(variants::EMPTY))
    });
    f!("FindWindowByClassName", V1, false, &[], |_, _| i(0));
    f!("FindWindowByWindowName", V1, false, &[], |_, _| i(0));
    f!("WizardSilent", F, false, &[], |e, _| b(e.config.wizard_silent));
    f!("WizardNoIcons", F, false, &[], |e, _| {
        require_form(e)?;
        b(e.wizard_form.borrow().icons_off())
    });
    f!("WizardSetupType", V1, false, &[], |e, c| {
        require_form(e)?;
        let form = e.wizard_form.borrow();
        let Some(setup_type) = form.setup_type() else { return s("") };
        if c.bool(0)? {
            return s(form.type_description(form.type_index.max(0) as usize));
        }
        s(setup_type.str("Name").unwrap_or_default().to_string())
    });
    f!("WizardSelectedComponents", V1, false, &[], |e, c| {
        require_form(e)?;
        let form = e.wizard_form.borrow().clone();
        let caller = c.caller;
        let mut expand = |_: &crate::inno::archive::value::Rec, _: crate::inno::emulation::EntryField, text: &str| e.expand_with(text, None, caller);
        s(comma_text(&form.selected_components(c.bool(0)?, false, &mut expand)?))
    });
    f!("WizardSelectedTasks", V1, false, &[], |e, c| {
        require_form(e)?;
        let form = e.wizard_form.borrow().clone();
        let caller = c.caller;
        let mut expand = |_: &crate::inno::archive::value::Rec, _: crate::inno::emulation::EntryField, text: &str| e.expand_with(text, None, caller);
        s(comma_text(&form.selected_tasks(c.bool(0)?, false, false, &mut expand)?))
    });
    f!("WizardIsComponentSelected", V1, false, &["IsComponentSelected"], |e, c| {
        require_form(e)?;
        let selection = e.wizard_form.borrow().selection();
        b(selected(selection.components.as_ref(), &c.str(0)?)?)
    });
    f!("WizardIsTaskSelected", V1, false, &["IsTaskSelected"], |e, c| {
        require_form(e)?;
        let selection = e.wizard_form.borrow().selection();
        b(selected(selection.tasks.as_ref(), &c.str(0)?)?)
    });
    f!("WizardSelectComponents", V1, true, &[], |e, c| {
        require_form(e)?;
        let names = comma_strings(&c.str(0)?.replace('/', "\\"));
        e.wizard_form.borrow_mut().select_components(&names, &[] as &[String], true)?;
        none()
    });
    f!("WizardSelectTasks", V1, true, &[], |e, c| {
        require_form(e)?;
        let names = comma_strings(&c.str(0)?.replace('/', "\\"));
        e.wizard_form.borrow_mut().select_tasks(&names, &[] as &[String])?;
        none()
    });
    f!("TWizardForm__GetComponentsList", V1, false, &[], |_, _| obj(Obj::Choice(ChoiceControl::ComponentsList)));
    f!("TWizardForm__GetTasksList", V1, false, &[], |_, _| obj(Obj::Choice(ChoiceControl::TasksList)));
    f!("TWizardForm__GetRunList", V1, false, &[], |_, _| obj(Obj::Choice(ChoiceControl::RunList)));
    f!("TWizardForm__GetTypesCombo", V1, false, &[], |_, _| obj(Obj::Choice(ChoiceControl::TypesCombo)));
    f!("TWizardForm__GetNoIconsCheck", V1, false, &[], |_, _| obj(Obj::Choice(ChoiceControl::NoIconsCheck)));
    f!("TNewCheckListBox__GetChecked", V2, false, &[], |e, c| {
        let index = c.int(1)? as i64;
        match check_list_op(e, &c.val(0), |l| l.checked(index)) {
            Some(r) => b(r?),
            None => b(true),
        }
    });
    f!("TNewCheckListBox__SetChecked", V3, true, &[], |e, c| {
        let (index, checked) = (c.int(1)? as i64, c.bool(2)?);
        if let Some(r) = check_list_op(e, &c.val(0), |l| l.set_checked(index, checked)) {
            r?;
        }
        none()
    });
    f!("TNewCheckListBox__GetState", V2, false, &[], |e, c| {
        let index = c.int(1)? as i64;
        match check_list_op(e, &c.val(0), |l| l.state(index)) {
            Some(r) => i(r?),
            None => i(1),
        }
    });
    f!("TNewCheckListBox__GetItemEnabled", V2, false, &[], |e, c| {
        let index = c.int(1)? as i64;
        match check_list_op(e, &c.val(0), |l| l.enabled(index)) {
            Some(r) => b(r?),
            None => b(true),
        }
    });
    f!("TNewCheckListBox__CheckItem", V3, false, &[], |e, c| {
        let index = c.int(1)? as i64;
        let operation = match c.int(2)? {
            0 => CheckOperation::Uncheck,
            1 => CheckOperation::Check,
            2 => CheckOperation::CheckWithChildren,
            n => return Err(InnoError::other("ValueError", format!("{n} is not a valid CheckOperation"))),
        };
        match check_list_op(e, &c.val(0), |l| l.check(index, operation)) {
            Some(r) => b(r?),
            None => b(true),
        }
    });
    f!("CurrentFilename", F, false, &[], |e, _| match &e.current_file {
        Some(file) if !file.destination.is_empty() => s(file.destination.clone()),
        _ => Err(super::host::outside_file_entry("CurrentFilename", "")),
    });
    f!("CurrentSourceFilename", F, false, &[], |e, _| match &e.current_file {
        Some(file) if !file.source.is_empty() => s(file.source.clone()),
        _ => Err(super::host::outside_file_entry("CurrentSourceFilename", " with flag \"external\"")),
    });
    f!("Low", R1, false, &[], |e, c| bound(e, &c.var(0)?, false));
    f!("High", R1, false, &[], |e, c| bound(e, &c.var(0)?, true));
    f!("SizeOf", R1, false, &[], |e, c| {
        let var = c.var(0)?;
        let t = var.borrow().type_.clone();
        let size = pascal::size_of(&t.borrow(), &e.machine.runtime);
        i(size as i128)
    });
    let _ = ERROR_NO_MORE_FILES;
    let _ = x87::nearest;
    r
}

/// The emulated functions of Python that this port does not have; a call of one is skipped as an
/// unimplemented function (`InnoSetupEmulator.unimplemented`).
pub const UNPORTED: &[&str] = &[
    "kernel32::CreateToolhelp32Snapshot",
    "kernel32::Process32First (Process32FirstW)",
    "kernel32::Process32Next (Process32NextW)",
    "kernel32::LoadLibrary (LoadLibraryA, LoadLibraryW)",
    "kernel32::GetProcAddress (GetProcAddressA)",
    "Random",
    "GetDateTimeString",
];
