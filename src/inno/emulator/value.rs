//! The variables of the IFPS runtime (`Variable` and `_DynamicArray` of `emulator.py`).
//!
//! A Python `Variable` is a shared mutable object that the stack, the globals and pointers refer
//! to; here it is a [`Var`] (`Rc<RefCell<Variable>>`). Its data is a value, the elements of a record
//! or static array, the shared elements of a dynamic array, or the target of a pointer.

use std::cell::RefCell;
use std::rc::Rc;

use crate::inno::emulation::{InnoError, InnoResult};
use crate::inno::ifps::{IFPSType, Spec, TypeKind, TypeRef, TC};
use crate::inno::pascal::{self, type_mismatch, Val};

pub type Var = Rc<RefCell<Variable>>;

/// `_DynamicArray`: the elements of a dynamic array and the number of variables that hold them.
#[derive(Debug)]
pub struct DynArray {
    pub elements: Vec<Var>,
    pub holders: usize,
}

impl DynArray {
    fn new(elements: Vec<Var>) -> Rc<RefCell<DynArray>> {
        Rc::new(RefCell::new(DynArray { elements, holders: 1 }))
    }
}

#[derive(Debug, Clone)]
pub enum Data {
    Value(Val),
    /// The members of a record or the elements of a static array.
    Elements(Vec<Var>),
    /// The elements of a dynamic array.
    Dynamic(Rc<RefCell<DynArray>>),
    /// The target of a pointer.
    Pointer(Var),
}

/// A global or stack variable in the IFPS runtime.
#[derive(Debug)]
pub struct Variable {
    pub type_: TypeRef,
    pub spec: Option<Spec>,
    pub path: Vec<usize>,
    pub data: Data,
}

thread_local! {
    static VARIANT_TYPE: TypeRef = crate::inno::ifps::IFPSType::new(TC::Variant, TypeKind::TPrimitive).into_ref();
}

/// `TPrimitive(TC.Variant)`.
pub fn variant_type() -> TypeRef {
    VARIANT_TYPE.with(|t| t.clone())
}

/// `TPrimitive(code)`.
pub fn primitive(code: TC) -> TypeRef {
    IFPSType::new(code, TypeKind::TPrimitive).into_ref()
}

fn code_of(t: &TypeRef) -> TC {
    t.borrow().code
}

/// The number of elements of a record or a static array type (`t.size`).
fn fixed_size(t: &IFPSType) -> Option<usize> {
    match &t.kind {
        TypeKind::TStaticArray { size, .. } => Some(*size as usize),
        TypeKind::TRecord { members } => Some(members.len()),
        _ => None,
    }
}

/// `Variable(type, spec, path)`: a new variable that holds the default value of its type.
pub fn new_var(type_: &TypeRef, spec: Option<Spec>, path: Vec<usize>) -> InnoResult<Var> {
    let data = default_data(type_, &spec, &path)?;
    Ok(Rc::new(RefCell::new(Variable { type_: type_.clone(), spec, path, data })))
}

/// `Variable(type, data=value)`: an unbound variable that holds the given value.
pub fn new_with(type_: &TypeRef, value: &Val) -> InnoResult<Var> {
    let var = new_var(type_, None, Vec::new())?;
    set_val(&var, value)?;
    Ok(var)
}

fn sub_path(path: &[usize], k: usize) -> Vec<usize> {
    let mut p = path.to_vec();
    p.push(k);
    p
}

fn default_data(type_: &TypeRef, spec: &Option<Spec>, path: &[usize]) -> InnoResult<Data> {
    let t = type_.borrow();
    match &t.kind {
        TypeKind::TRecord { members } => {
            let members = members.clone();
            drop(t);
            let mut v = Vec::with_capacity(members.len());
            for (k, m) in members.iter().enumerate() {
                v.push(new_var(m, spec.clone(), sub_path(path, k))?);
            }
            Ok(Data::Elements(v))
        }
        TypeKind::TStaticArray { type_: element, size, .. } => {
            let (element, size) = (element.clone(), *size as usize);
            drop(t);
            let mut v = Vec::with_capacity(size);
            for k in 0..size {
                v.push(new_var(&element, spec.clone(), sub_path(path, k))?);
            }
            Ok(Data::Elements(v))
        }
        TypeKind::TArray { .. } => Ok(Data::Dynamic(DynArray::new(Vec::new()))),
        _ if t.code == TC::Pointer => Ok(Data::Pointer(new_var(&variant_type(), None, Vec::new())?)),
        _ => Ok(Data::Value(pascal::default(&t)?)),
    }
}

/// Whether the variable is a container (`Variable.container`).
pub fn is_container(var: &Var) -> bool {
    var.borrow().type_.borrow().container()
}

/// Whether the variable is a pointer (`Variable.pointer`).
pub fn is_pointer(var: &Var) -> bool {
    code_of(&var.borrow().type_) == TC::Pointer
}

/// `Variable.deref`: follows pointers to the variable that they point to.
pub fn deref(var: &Var) -> Var {
    let mut v = var.clone();
    loop {
        let next = match &v.borrow().data {
            Data::Pointer(target) => target.clone(),
            _ => return v.clone(),
        };
        v = next;
    }
}

/// `len(variable)`: the number of elements of a container, or the length of a string.
pub fn length(var: &Var) -> InnoResult<usize> {
    let v = var.borrow();
    match &v.data {
        Data::Elements(e) => Ok(e.len()),
        Data::Dynamic(d) => Ok(d.borrow().elements.len()),
        Data::Value(Val::Str(s)) => Ok(s.chars().count()),
        Data::Value(Val::List(l)) => Ok(l.len()),
        _ => Err(InnoError::type_error("object has no len()")),
    }
}

/// The element variables of a container.
pub fn elements(var: &Var) -> InnoResult<Vec<Var>> {
    let v = var.borrow();
    match &v.data {
        Data::Elements(e) => Ok(e.clone()),
        Data::Dynamic(d) => Ok(d.borrow().elements.clone()),
        _ => Err(InnoError::type_error("the variable is not a container")),
    }
}

/// `Variable.at`: the element with the given index of the container that the variable holds.
pub fn at(var: &Var, k: usize) -> InnoResult<Var> {
    let target = deref(var);
    let v = target.borrow();
    let element = match &v.data {
        Data::Elements(e) => e.get(k).cloned(),
        Data::Dynamic(d) => d.borrow().elements.get(k).cloned(),
        _ => return Err(InnoError::type_error("the variable is not a container")),
    };
    element.ok_or_else(|| InnoError::other("IndexError", "list index out of range"))
}

/// `Variable.get`: the value, with the values of the elements of a container as a list.
pub fn get(var: &Var) -> Val {
    let target = deref(var);
    let v = target.borrow();
    match &v.data {
        Data::Value(x) => x.clone(),
        Data::Elements(e) => Val::List(e.iter().map(get).collect()),
        Data::Dynamic(d) => Val::List(d.borrow().elements.iter().map(get).collect()),
        Data::Pointer(_) => unreachable!("deref returns no pointer"),
    }
}

/// The raw data of a variable that holds a value (`Variable.data`).
pub fn data(var: &Var) -> Val {
    match &var.borrow().data {
        Data::Value(v) => v.clone(),
        _ => Val::Nil,
    }
}

/// Sets the raw value of a variable that holds no other variables (`var.data = value`).
pub fn set_data(var: &Var, value: Val) {
    var.borrow_mut().data = Data::Value(value);
}

/// `Variable.resize`.
pub fn resize(var: &Var, n: i128) -> InnoResult<()> {
    let t = var.borrow().type_.clone();
    let tb = t.borrow();
    if tb.code != TC::Array {
        if !matches!(tb.code, TC::StaticArray | TC::Record) {
            return Err(InnoError::type_error(""));
        }
        let size = fixed_size(&tb).unwrap_or(0);
        if n == size as i128 {
            return Ok(());
        }
        return Err(InnoError::other("ValueError", format!("Attempt to resize {} of size {} to {}.", tb, size, n)));
    }
    let TypeKind::TArray { type_: element } = &tb.kind else {
        return Err(InnoError::type_error(""));
    };
    let element = element.clone();
    drop(tb);
    let (spec, path, dynamic) = {
        let v = var.borrow();
        let Data::Dynamic(d) = &v.data else {
            return Err(InnoError::type_error(""));
        };
        (v.spec.clone(), v.path.clone(), d.clone())
    };
    let n = n.max(0) as usize;
    if dynamic.borrow().elements.len() == n {
        return Ok(());
    }
    let mut dynamic = dynamic;
    if dynamic.borrow().holders > 1 {
        let kept: Vec<Var> = {
            let mut d = dynamic.borrow_mut();
            d.holders -= 1;
            d.elements.iter().take(n).cloned().collect()
        };
        let mut copies = Vec::with_capacity(kept.len());
        for (k, element_var) in kept.iter().enumerate() {
            let copy = new_var(&element, spec.clone(), sub_path(&path, k))?;
            copy_from(&copy, element_var)?;
            copies.push(copy);
        }
        dynamic = DynArray::new(copies);
        var.borrow_mut().data = Data::Dynamic(dynamic.clone());
    }
    let current = {
        let mut d = dynamic.borrow_mut();
        d.elements.truncate(n);
        d.elements.len()
    };
    for k in current..n {
        let e = new_var(&element, spec.clone(), sub_path(&path, k))?;
        dynamic.borrow_mut().elements.push(e);
    }
    Ok(())
}

fn share(var: &Var, elements: &Rc<RefCell<DynArray>>) -> InnoResult<()> {
    let current = match &var.borrow().data {
        Data::Dynamic(d) => d.clone(),
        _ => return Err(InnoError::type_error("")),
    };
    if Rc::ptr_eq(&current, elements) {
        return Ok(());
    }
    current.borrow_mut().holders -= 1;
    elements.borrow_mut().holders += 1;
    var.borrow_mut().data = Data::Dynamic(elements.clone());
    Ok(())
}

/// `Variable.setptr`: points a pointer variable to the given variable, or to a copy of it.
pub fn setptr(var: &Var, target: &Var, copy: bool) -> InnoResult<()> {
    if !is_pointer(var) {
        return Err(InnoError::type_error(""));
    }
    let mut target = deref(target);
    if copy {
        let t = target.borrow().type_.clone();
        let c = new_var(&t, None, Vec::new())?;
        set_var(&c, &target)?;
        target = c;
    }
    var.borrow_mut().data = Data::Pointer(target);
    Ok(())
}

/// `Variable.set` with a variable.
pub fn set_var(var: &Var, value: &Var) -> InnoResult<()> {
    if is_pointer(var) {
        return set_var(&deref(var), value);
    }
    let source = deref(value);
    let (dst_container, dst_type) = {
        let t = var.borrow().type_.clone();
        let c = t.borrow().container();
        (c, t)
    };
    let (src_container, src_type) = {
        let t = source.borrow().type_.clone();
        let c = t.borrow().container();
        (c, t)
    };
    if dst_container && src_container {
        return copy_elements(var, &source);
    }
    if !src_container && (Rc::ptr_eq(&dst_type, &src_type) || pascal::type_eq(&dst_type.borrow(), &src_type.borrow())) {
        let d = source.borrow().data.clone();
        var.borrow_mut().data = d;
        return Ok(());
    }
    let assigned = get(&source);
    set_val(var, &assigned)
}

/// `Variable.set` with a value of Python code.
pub fn set_val(var: &Var, value: &Val) -> InnoResult<()> {
    if is_pointer(var) {
        return set_val(&deref(var), value);
    }
    let t = var.borrow().type_.clone();
    let (container, code) = {
        let tb = t.borrow();
        (tb.container(), tb.code)
    };
    if container {
        let Val::List(items) = value else {
            return Err(InnoError::type_error(""));
        };
        if code == TC::Array {
            share(var, &DynArray::new(Vec::new()))?;
        }
        resize(var, items.len() as i128)?;
        for (element, item) in elements(var)?.iter().zip(items) {
            set_val(element, item)?;
        }
        return Ok(());
    }
    let r = pascal::representation(&t.borrow(), value)?;
    var.borrow_mut().data = Data::Value(r);
    Ok(())
}

fn copy_elements(var: &Var, source: &Var) -> InnoResult<()> {
    let source_data = source.borrow().data.clone();
    let copied: Vec<Var> = match &source_data {
        Data::Elements(e) => e.clone(),
        Data::Dynamic(d) => {
            if code_of(&var.borrow().type_) == TC::Array {
                return share(var, d);
            }
            d.borrow().elements.clone()
        }
        _ => return Err(InnoError::type_error("")),
    };
    if !matches!(var.borrow().data, Data::Elements(_) | Data::Dynamic(_)) {
        return Err(InnoError::type_error(""));
    }
    if code_of(&var.borrow().type_) == TC::Array {
        share(var, &DynArray::new(Vec::new()))?;
    }
    resize(var, copied.len() as i128)?;
    for (element, c) in elements(var)?.iter().zip(copied.iter()) {
        copy_from(element, c)?;
    }
    Ok(())
}

fn copy_from(var: &Var, copied: &Var) -> InnoResult<()> {
    if !is_pointer(var) {
        return set_var(var, copied);
    }
    let target = match &copied.borrow().data {
        Data::Pointer(t) => t.clone(),
        _ => return Err(type_mismatch()),
    };
    let unbound = target.borrow().spec.is_none();
    setptr(var, &target, unbound)
}

/// `Variable.name`.
pub fn name(var: &Var) -> String {
    let v = var.borrow();
    let Some(spec) = &v.spec else {
        return "Unbound".into();
    };
    let mut name = spec.to_string();
    for k in &v.path {
        name = format!("{name}[{k}]");
    }
    name
}

/// `_variables_held`: the number of variables that a variable of the given type holds.
pub fn variables_held(t: &IFPSType) -> usize {
    match &t.kind {
        TypeKind::TStaticArray { type_, size, .. } => 1 + *size as usize * variables_held(&type_.borrow()),
        TypeKind::TRecord { members } => 1 + members.iter().map(|m| variables_held(&m.borrow())).sum::<usize>(),
        _ => 1,
    }
}
