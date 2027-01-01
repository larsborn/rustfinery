//! Code objects: the portable code types of xdis (`Code13` to `Code311`) and native CPython 3.13
//! code objects.

use std::rc::Rc;

use crate::error::{Error, Result};

use super::obj::{fake_address, repr, to_str, Obj};

/// The class of a code object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CodeClass {
    Code13,
    Code15,
    Code2,
    Code3,
    Code38,
    Code310,
    Code311,
    /// A `types.CodeType` of the running interpreter, CPython 3.13.
    Native,
}

impl CodeClass {
    pub fn name(self) -> &'static str {
        match self {
            CodeClass::Code13 => "Code13",
            CodeClass::Code15 => "Code15",
            CodeClass::Code2 => "Code2",
            CodeClass::Code3 => "Code3",
            CodeClass::Code38 => "Code38",
            CodeClass::Code310 => "Code310",
            CodeClass::Code311 => "Code311",
            CodeClass::Native => "code",
        }
    }

    /// `xdis.codetype.portableCodeType`
    pub fn portable(version: &[u32]) -> CodeClass {
        let v2 = (version[0], version.get(1).copied().unwrap_or(0));
        if v2.0 >= 3 {
            if v2 < (3, 8) {
                CodeClass::Code3
            } else if v2 < (3, 10) {
                CodeClass::Code38
            } else if v2 == (3, 10) {
                CodeClass::Code310
            } else {
                CodeClass::Code311
            }
        } else if version > &[2, 0][..] {
            CodeClass::Code2
        } else if version < &[1, 5][..] {
            CodeClass::Code13
        } else {
            CodeClass::Code15
        }
    }

    /// Whether the code object has the attribute `co_firstlineno`.
    pub fn has_firstlineno(self) -> bool {
        self != CodeClass::Code13
    }

    /// Whether the code object has `co_cellvars` and `co_freevars`.
    pub fn has_cells(self) -> bool {
        self >= CodeClass::Code2
    }

    /// Whether the code object has a `co_lines` method.
    pub fn has_co_lines(self) -> bool {
        self >= CodeClass::Code310
    }

    /// Whether the code object has the attribute `co_exceptiontable`.
    pub fn has_exceptiontable(self) -> bool {
        self >= CodeClass::Code311
    }
}

/// A code object.
#[derive(Debug)]
pub struct Code {
    pub class: CodeClass,
    pub argcount: i64,
    pub posonlyargcount: Option<i64>,
    pub kwonlyargcount: i64,
    pub nlocals: i64,
    pub stacksize: i64,
    pub flags: i64,
    /// `co_code`; for native code objects, this is what the `co_code` getter returns.
    pub code: Obj,
    pub consts: Obj,
    pub names: Obj,
    pub varnames: Obj,
    pub freevars: Obj,
    pub cellvars: Obj,
    pub filename: Obj,
    pub name: Obj,
    pub qualname: Obj,
    pub firstlineno: i64,
    pub linetable: Obj,
    pub exceptiontable: Option<Obj>,
}

/// The qualified name of the class of an object, as `type(o)` shows it.
pub fn py_class(o: &Obj) -> String {
    match o {
        Obj::Unicode2(_) => "xdis.cross_types.UnicodeForPython3".into(),
        Obj::Long(_) => "xdis.cross_types.LongTypeForPython3".into(),
        Obj::Code(c) => match c.class {
            CodeClass::Native => "code".into(),
            CodeClass::Code13 => "xdis.codetype.code13.Code13".into(),
            CodeClass::Code15 => "xdis.codetype.code15.Code15".into(),
            CodeClass::Code2 => "xdis.codetype.code20.Code2".into(),
            CodeClass::Code3 => "xdis.codetype.code30.Code3".into(),
            CodeClass::Code38 => "xdis.codetype.code38.Code38".into(),
            CodeClass::Code310 => "xdis.codetype.code310.Code310".into(),
            CodeClass::Code311 => "xdis.codetype.code311.Code311".into(),
        },
        other => other.type_name().into(),
    }
}

impl Code {
    /// `CodeBase.__repr__` or `code.__repr__`.
    pub fn repr(&self) -> String {
        let address = fake_address(self);
        match self.class {
            CodeClass::Native => format!(
                "<code object {} at 0x{:016X}, file \"{}\", line {}>",
                to_str(&self.name),
                address,
                to_str(&self.filename),
                self.firstlineno
            ),
            class => {
                let mut msg = format!(
                    "<{} code object {} at {:#x}, file {}>",
                    class.name(),
                    to_str(&self.name),
                    address,
                    to_str(&self.filename)
                );
                if class.has_firstlineno() {
                    msg.push_str(&format!(", line {}", self.firstlineno));
                }
                msg
            }
        }
    }

    /// `check()` of the portable code types: the assertions on the field types, in the order of
    /// the `CodeXXFieldTypes` dictionaries of xdis. The integer fields cannot have another type
    /// here.
    pub fn check(&self) -> Result<()> {
        use CodeClass::*;
        const CODE_OLD: &[&str] = &["str", "bytes", "list", "tuple"];
        const CODE_NEW: &[&str] = &["bytes", "list", "str"];
        const SEQ: &[&str] = &["tuple", "list"];
        const NAME: &[&str] = &["str", "bytes", "xdis.cross_types.UnicodeForPython3"];
        const LINES: &[&str] = &["str", "bytes", "dict"];
        let class = self.class;
        let mut fields: Vec<(&str, &Obj, &[&str])> = vec![
            ("co_code", &self.code, if class >= Code310 { CODE_NEW } else { CODE_OLD }),
            ("co_consts", &self.consts, SEQ),
            ("co_names", &self.names, SEQ),
            ("co_varnames", &self.varnames, SEQ),
            ("co_filename", &self.filename, NAME),
            ("co_name", &self.name, NAME),
        ];
        if class >= Code15 {
            fields.push((if class >= Code310 { "co_linetable" } else { "co_lnotab" }, &self.linetable, LINES));
        }
        if class >= Code2 {
            fields.push(("co_freevars", &self.freevars, SEQ));
            fields.push(("co_cellvars", &self.cellvars, SEQ));
        }
        for (field, value, types) in fields {
            let cls = py_class(value);
            if !types.contains(&cls.as_str()) {
                let tuple = types.iter().map(|t| format!("<class '{}'>", t)).collect::<Vec<_>>().join(", ");
                return Err(Error::Value(format!(
                    "AssertionError: {} should be one of the types ({}); is type <class '{}'>",
                    field, tuple, cls
                )));
            }
        }
        if class >= Code38 && self.posonlyargcount.is_none() {
            return Err(Error::Value(
                "AssertionError: co_posonlyargcount should have type <class 'int'>; is type <class 'NoneType'>".into(),
            ));
        }
        if class >= Code311 && !self.qualname.is_str() {
            return Err(Error::Value(format!(
                "AssertionError: co_qualname should have type <class 'str'>; is type <class '{}'>",
                py_class(&self.qualname)
            )));
        }
        Ok(())
    }

    /// `co_consts` as a list of items, for tuples and lists.
    pub fn consts_items(&self) -> Option<Vec<Obj>> {
        self.consts.seq_items()
    }

    /// A description for debugging.
    pub fn describe(&self) -> String {
        format!(
            "{} name={} filename={} argc={} posonly={:?} kwonly={} nlocals={} stack={} flags={} firstline={} consts={} names={} varnames={} freevars={} cellvars={} code={} lines={} exc={}",
            self.class.name(),
            repr(&self.name),
            repr(&self.filename),
            self.argcount,
            self.posonlyargcount,
            self.kwonlyargcount,
            self.nlocals,
            self.stacksize,
            self.flags,
            self.firstlineno,
            repr(&self.consts),
            repr(&self.names),
            repr(&self.varnames),
            repr(&self.freevars),
            repr(&self.cellvars),
            repr(&self.code),
            repr(&self.linetable),
            self.exceptiontable.as_ref().map(repr).unwrap_or_else(|| "None".into()),
        )
    }
}

pub type CodeRef = Rc<Code>;
