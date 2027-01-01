//! Java class files: the constant pool, the members of a class, and the disassembly of JVM
//! bytecode.
//!
//! A port of `refinery.lib.java`.

use crate::error::{Error, Result};
use crate::value;

fn eof() -> Error {
    Error::Value("unexpected end of the data".into())
}

/// Reads big-endian integers from a buffer.
pub struct Reader<'a> {
    pub data: &'a [u8],
    pub position: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Reader<'a> {
        Reader { data, position: 0 }
    }

    pub fn eof(&self) -> bool {
        self.position >= self.data.len()
    }

    /// Reads up to the given number of bytes; fewer if the data ends.
    pub fn read(&mut self, count: usize) -> &'a [u8] {
        let end = self.position.saturating_add(count).min(self.data.len());
        let slice = &self.data[self.position..end];
        self.position = end;
        slice
    }

    pub fn read_exactly(&mut self, count: usize) -> Result<&'a [u8]> {
        if count > self.data.len() - self.position {
            self.position = self.data.len();
            return Err(eof());
        }
        Ok(self.read(count))
    }

    fn uint(&mut self, size: usize) -> Result<u64> {
        Ok(self.read_exactly(size)?.iter().fold(0u64, |value, b| value << 8 | *b as u64))
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.uint(1)? as u8)
    }

    pub fn u16(&mut self) -> Result<u16> {
        Ok(self.uint(2)? as u16)
    }

    pub fn u32(&mut self) -> Result<u32> {
        Ok(self.uint(4)? as u32)
    }

    pub fn u64(&mut self) -> Result<u64> {
        self.uint(8)
    }

    /// Moves the cursor to the next multiple of the block size; it stops at the end.
    fn align(&mut self, blocksize: usize) {
        let rest = self.position % blocksize;
        if rest != 0 {
            self.position = (self.position + blocksize - rest).min(self.data.len());
        }
    }
}

pub const TAG_UTF8: u8 = 0x01;
pub const TAG_INT: u8 = 0x03;
pub const TAG_FLOAT: u8 = 0x04;
pub const TAG_LONG: u8 = 0x05;
pub const TAG_DOUBLE: u8 = 0x06;
pub const TAG_CLASS: u8 = 0x07;
pub const TAG_STRING: u8 = 0x08;
pub const TAG_FIELD: u8 = 0x09;
pub const TAG_METHOD: u8 = 0x0A;
pub const TAG_INTERFACE_METHOD: u8 = 0x0B;
pub const TAG_NAME_AND_TYPE: u8 = 0x0C;
pub const TAG_METHOD_HANDLE: u8 = 0x0F;
pub const TAG_METHOD_TYPE: u8 = 0x10;
pub const TAG_DYNAMIC: u8 = 0x11;
pub const TAG_INVOKE_DYNAMIC: u8 = 0x12;
pub const TAG_MODULE: u8 = 0x13;
pub const TAG_PACKAGE: u8 = 0x14;

/// An entry of the constant pool.
#[derive(Clone, Debug, PartialEq)]
pub enum Constant {
    Utf8(String),
    /// An integer constant; the reference implementation reads these as unsigned numbers.
    Integer(u64),
    Float(f64),
    /// The slot after a long or double constant, which is not used.
    Reserved,
    /// A class, string, method type, module or package: an index to its text.
    Text { tag: u8, value: u16 },
    /// A field or method: indices to its class and to its name and type.
    Property { name: u16, info: u16 },
    NameAndType { name: u16, descriptor: u16 },
    MethodHandle { kind: u8, reference: u16 },
    Dynamic { bootstrap: u16, info: u16 },
}

/// What the reference implementation raises when an index does not lead to a constant of the
/// type that is expected there.
fn mismatch() -> Error {
    Error::Type("a constant pool entry does not have the expected type".into())
}

pub struct Pool(pub Vec<Constant>);

impl Pool {
    /// The entry with the given index; the index zero stands for no entry.
    fn entry(&self, index: u16) -> Result<Option<&Constant>> {
        if index == 0 {
            return Ok(None);
        }
        self.0.get(index as usize - 1).map(Some).ok_or_else(mismatch)
    }

    /// The string that an index refers to; `None` for the index zero.
    pub fn string(&self, index: u16) -> Result<Option<&str>> {
        match self.entry(index)? {
            None => Ok(None),
            Some(Constant::Utf8(text)) => Ok(Some(text)),
            Some(_) => Err(mismatch()),
        }
    }

    /// The text of a class or string constant that an index refers to, as `str()` gives it.
    pub fn text(&self, index: u16) -> Result<&str> {
        match self.entry(index)? {
            Some(Constant::Text { value, .. }) => self.string(*value)?.ok_or_else(mismatch),
            _ => Err(mismatch()),
        }
    }

    /// The representation of a field or method: its class with dots, and its name.
    fn property(&self, name: u16, info: u16) -> Result<String> {
        let class = self.text(name)?.replace('/', ".");
        let member = match self.entry(info)? {
            None => "None".to_string(),
            Some(Constant::NameAndType { name, .. }) => self.string(*name)?.ok_or_else(mismatch)?.to_string(),
            Some(_) => return Err(mismatch()),
        };
        Ok(format!("{}::{}", class, member))
    }
}

/// An attribute of a class, of a member, or of code.
pub struct Attribute<'a> {
    pub name: u16,
    pub data: &'a [u8],
}

impl<'a> Attribute<'a> {
    fn read(reader: &mut Reader<'a>) -> Result<Attribute<'a>> {
        let name = reader.u16()?;
        let size = reader.u32()? as usize;
        Ok(Attribute { name, data: reader.read(size) })
    }
}

/// A field or a method.
pub struct Member<'a> {
    pub name: u16,
    pub descriptor: u16,
    pub attributes: Vec<Attribute<'a>>,
}

impl<'a> Member<'a> {
    fn read(reader: &mut Reader<'a>) -> Result<Member<'a>> {
        reader.u16()?;
        let name = reader.u16()?;
        let descriptor = reader.u16()?;
        let count = reader.u16()?;
        let mut attributes = Vec::new();
        for _ in 0..count {
            attributes.push(Attribute::read(reader)?);
        }
        Ok(Member { name, descriptor, attributes })
    }
}

pub struct ClassFile<'a> {
    pub pool: Pool,
    /// The values of the string constants, in the order of the pool and without repetitions;
    /// `None` is a string constant without a value.
    pub strings: Vec<Option<String>>,
    pub this: u16,
    pub methods: Vec<Member<'a>>,
}

/// Decodes the modified UTF-8 of class files: a port of `JvClassFile.decode_utf8m`.
fn decode_utf8m(string: &[u8]) -> Result<String> {
    let truncated = || Error::Index("index out of range".to_string());
    let at = |k: usize| string.get(k).copied().ok_or_else(truncated);
    let mut out = Vec::with_capacity(string.len());
    let length = string.len();
    let mut i = 0;
    while i < length {
        let byte1 = string[i];
        if byte1 & 0x80 == 0 {
            out.push(byte1);
        } else if byte1 & 0xE0 == 0xC0 {
            i += 1;
            let byte2 = at(i)?;
            if byte1 != 0xC0 || byte2 != 0x80 {
                out.push(byte1);
                out.push(byte2);
            } else {
                out.push(0);
            }
        } else if byte1 & 0xF0 == 0xE0 {
            i += 1;
            let byte2 = at(i)?;
            i += 1;
            let byte3 = at(i)?;
            if i + 3 < length && byte1 == 0xED && byte2 & 0xF0 == 0xA0 {
                let (byte4, byte5, byte6) = (string[i + 1], string[i + 2], string[i + 3]);
                if byte4 == 0xED && byte5 & 0xF0 == 0xB0 {
                    i += 3;
                    let mut u21 = ((byte2 as u32 & 0x0F) + 1) << 16;
                    u21 += (byte3 as u32 & 0x3F) << 10;
                    u21 += (byte5 as u32 & 0x0F) << 6;
                    u21 += byte6 as u32 & 0x3F;
                    out.push(0xF0 + ((u21 >> 18) & 0x07) as u8);
                    out.push(0x80 + ((u21 >> 12) & 0x3F) as u8);
                    out.push(0x80 + ((u21 >> 6) & 0x3F) as u8);
                    out.push(0x80 + (u21 & 0x3F) as u8);
                    // The reference continues without moving past the last byte of the pair,
                    // which is then read once more as a byte of its own.
                    continue;
                }
            }
            out.push(byte1);
            out.push(byte2);
            out.push(byte3);
        }
        i += 1;
    }
    String::from_utf8(out).map_err(|_| Error::Value("the string is not valid UTF-8".into()))
}

impl<'a> ClassFile<'a> {
    pub fn parse(data: &'a [u8]) -> Result<ClassFile<'a>> {
        let mut reader = Reader::new(data);
        if reader.read(4) != b"\xCA\xFE\xBA\xBE" {
            return Err(Error::Value("class file magic missing.".into()));
        }
        reader.u16()?;
        reader.u16()?;

        let mut pool = Vec::new();
        let size = (reader.u16()? as usize).saturating_sub(1);
        let mut reserved_slot = false;
        for _ in 0..size {
            if reserved_slot {
                pool.push(Constant::Reserved);
                reserved_slot = false;
                continue;
            }
            let tag = reader.u8()?;
            let constant = match tag {
                TAG_UTF8 => {
                    let size = reader.u16()? as usize;
                    Constant::Utf8(decode_utf8m(reader.read(size))?)
                }
                TAG_LONG => {
                    reserved_slot = true;
                    Constant::Integer(reader.u64()?)
                }
                TAG_DOUBLE => {
                    reserved_slot = true;
                    Constant::Float(f64::from_bits(reader.u64()?))
                }
                TAG_INT => Constant::Integer(reader.u32()? as u64),
                TAG_FLOAT => Constant::Float(f32::from_bits(reader.u32()?) as f64),
                TAG_CLASS | TAG_STRING | TAG_METHOD_TYPE | TAG_MODULE | TAG_PACKAGE => {
                    Constant::Text { tag, value: reader.u16()? }
                }
                TAG_FIELD | TAG_METHOD | TAG_INTERFACE_METHOD => {
                    Constant::Property { name: reader.u16()?, info: reader.u16()? }
                }
                TAG_NAME_AND_TYPE => Constant::NameAndType { name: reader.u16()?, descriptor: reader.u16()? },
                TAG_METHOD_HANDLE => {
                    let kind = reader.u8()?;
                    if !(1..=9).contains(&kind) {
                        return Err(Error::Value(format!("{} is not a valid JvMethodHandleRefKind", kind)));
                    }
                    Constant::MethodHandle { kind, reference: reader.u16()? }
                }
                TAG_DYNAMIC | TAG_INVOKE_DYNAMIC => Constant::Dynamic { bootstrap: reader.u16()?, info: reader.u16()? },
                other => return Err(Error::Value(format!("{} is not a valid JvConstType", other))),
            };
            pool.push(constant);
        }
        let pool = Pool(pool);

        let mut strings: Vec<Option<String>> = Vec::new();
        for constant in &pool.0 {
            if let Constant::Text { tag: TAG_STRING, value } = constant {
                let text = pool.string(*value)?.map(str::to_string);
                if !strings.contains(&text) {
                    strings.push(text);
                }
            }
        }

        reader.u16()?;
        let this = reader.u16()?;
        reader.u16()?;

        for _ in 0..reader.u16()? {
            let index = reader.u16()? as usize;
            if index == 0 || index > pool.0.len() {
                return Err(Error::Value("Failed parsing Interfaces.".into()));
            }
        }
        let members = |reader: &mut Reader<'a>| -> Result<Vec<Member<'a>>> {
            let count = reader.u16()?;
            let mut list = Vec::new();
            for _ in 0..count {
                list.push(Member::read(reader)?);
            }
            Ok(list)
        };
        members(&mut reader)?;
        let methods = members(&mut reader)?;
        for _ in 0..reader.u16()? {
            Attribute::read(&mut reader)?;
        }
        Ok(ClassFile { pool, strings, this, methods })
    }
}

/// The names of the opcodes; an empty name is an opcode that does not exist.
pub static OPCODES: [&str; 256] = {
    let mut names = [""; 256];
    let known: [&str; 203] = [
        "nop", "aconst_null", "iconst_m1", "iconst_0", "iconst_1", "iconst_2", "iconst_3", "iconst_4", "iconst_5",
        "lconst_0", "lconst_1", "fconst_0", "fconst_1", "fconst_2", "dconst_0", "dconst_1", "bipush", "sipush", "ldc",
        "ldc_w", "ldc2_w", "iload", "lload", "fload", "dload", "aload", "iload_0", "iload_1", "iload_2", "iload_3",
        "lload_0", "lload_1", "lload_2", "lload_3", "fload_0", "fload_1", "fload_2", "fload_3", "dload_0", "dload_1",
        "dload_2", "dload_3", "aload_0", "aload_1", "aload_2", "aload_3", "iaload", "laload", "faload", "daload",
        "aaload", "baload", "caload", "saload", "istore", "lstore", "fstore", "dstore", "astore", "istore_0",
        "istore_1", "istore_2", "istore_3", "lstore_0", "lstore_1", "lstore_2", "lstore_3", "fstore_0", "fstore_1",
        "fstore_2", "fstore_3", "dstore_0", "dstore_1", "dstore_2", "dstore_3", "astore_0", "astore_1", "astore_2",
        "astore_3", "iastore", "lastore", "fastore", "dastore", "aastore", "bastore", "castore", "sastore", "pop",
        "pop2", "dup", "dup_x1", "dup_x2", "dup2", "dup2_x1", "dup2_x2", "swap", "iadd", "ladd", "fadd", "dadd",
        "isub", "lsub", "fsub", "dsub", "imul", "lmul", "fmul", "dmul", "idiv", "ldiv", "fdiv", "ddiv", "irem",
        "lrem", "frem", "drem", "ineg", "lneg", "fneg", "dneg", "ishl", "lshl", "ishr", "lshr", "iushr", "lushr",
        "iand", "land", "ior", "lor", "ixor", "lxor", "iinc", "i2l", "i2f", "i2d", "l2i", "l2f", "l2d", "f2i", "f2l",
        "f2d", "d2i", "d2l", "d2f", "i2b", "i2c", "i2s", "lcmp", "fcmpl", "fcmpg", "dcmpl", "dcmpg", "ifeq", "ifne",
        "iflt", "ifge", "ifgt", "ifle", "if_icmpeq", "if_icmpne", "if_icmplt", "if_icmpge", "if_icmpgt", "if_icmple",
        "if_acmpeq", "if_acmpne", "goto", "jsr", "ret", "tableswitch", "lookupswitch", "ireturn", "lreturn",
        "freturn", "dreturn", "areturn", "vreturn", "getstatic", "putstatic", "getfield", "putfield",
        "invokevirtual", "invokespecial", "invokestatic", "invokeinterface", "invokedynamic", "new", "newarray",
        "anewarray", "arraylength", "athrow", "checkcast", "instanceof", "monitorenter", "monitorexit", "wide",
        "multianewarray", "ifnull", "ifnonnull", "goto_w", "jsr_w", "dbgbreak",
    ];
    let mut k = 0;
    while k < known.len() {
        names[k] = known[k];
        k += 1;
    }
    names[0xFE] = "impdep1";
    names[0xFF] = "impdep2";
    names
};

pub const OP_LDC: u8 = 0x12;
pub const OP_GOTO: u8 = 0xA7;
pub const OP_TABLESWITCH: u8 = 0xAA;
pub const OP_LOOKUPSWITCH: u8 = 0xAB;
pub const OP_NEW: u8 = 0xBB;
pub const OP_NEWARRAY: u8 = 0xBC;
pub const OP_WIDE: u8 = 0xC4;
pub const OP_GOTO_W: u8 = 0xC8;

/// The layout of the arguments of an opcode in the notation of the Python module `struct`.
fn argument_format(code: u8) -> Option<&'static str> {
    Some(match code {
        0x10 => "b",
        0x11 => "h",
        0x12 => "B",
        0x13 | 0x14 => "H",
        0x15..=0x19 | 0x36..=0x3A | 0xA9 => "B",
        0x84 => "Bb",
        0x99..=0xA8 => "H",
        0xB2..=0xB8 => "H",
        0xB9 => "HBx",
        0xBA => "Hxx",
        0xBB | 0xBD | 0xC0 | 0xC1 => "H",
        0xC5 => "HB",
        0xC6 | 0xC7 => "H",
        0xC8 | 0xC9 => "L",
        _ => return None,
    })
}

/// Whether the first argument of the opcode is an index into the constant pool.
fn takes_constant(code: u8) -> bool {
    matches!(code, 0x12..=0x14 | 0xB2..=0xB8 | 0xBB | 0xBD | 0xC0 | 0xC1 | 0xC5)
}

/// An argument of an instruction.
#[derive(Clone, Debug, PartialEq)]
pub enum Argument {
    Int(i64),
    /// An entry of the constant pool.
    Constant(Constant),
    /// The class that is instantiated: the text of a constant with dots in place of slashes.
    TypePath(String),
    /// The type of the items of a new array.
    BaseType(u8),
    /// The opcode that `wide` modifies.
    Opcode(u8),
}

pub struct Instruction {
    pub code: u8,
    pub arguments: Vec<Argument>,
    /// The jump table of a switch: the keys with their offsets, and the default offset.
    pub table: Option<(Vec<(u64, u64)>, u64)>,
    pub raw: Vec<u8>,
}

const BASE_TYPES: [&str; 8] = ["BOOLEAN", "CHAR", "FLOAT", "DOUBLE", "BYTE", "SHORT", "INT", "LONG"];

/// The name of the type with the given code in a `newarray` instruction.
pub fn base_type(code: u8) -> &'static str {
    BASE_TYPES[code as usize - 4]
}

impl Instruction {
    fn read(reader: &mut Reader, pool: &Pool) -> Result<Instruction> {
        let start = reader.position;
        let code = reader.u8()?;
        if OPCODES[code as usize].is_empty() {
            return Err(Error::Value(format!("{} is not a valid opc", code)));
        }
        let mut arguments = Vec::new();
        let mut table = None;
        if let Some(format) = argument_format(code) {
            for letter in format.chars() {
                match letter {
                    'b' => arguments.push(Argument::Int(reader.u8()? as i8 as i64)),
                    'h' => arguments.push(Argument::Int(reader.u16()? as i16 as i64)),
                    'B' => arguments.push(Argument::Int(reader.u8()? as i64)),
                    // PYTHON_BUGS.md: the offsets of branches are read as unsigned numbers.
                    'H' => arguments.push(Argument::Int(reader.u16()? as i64)),
                    'L' => arguments.push(Argument::Int(reader.u32()? as i64)),
                    _ => {
                        reader.u8()?;
                    }
                }
            }
        }
        if code == OP_NEWARRAY {
            let kind = reader.u8()?;
            if !(4..=11).contains(&kind) {
                return Err(Error::Value(format!("{} is not a valid JvBaseType", kind)));
            }
            arguments = vec![Argument::BaseType(kind)];
        } else if takes_constant(code) {
            if let Some(Argument::Int(index)) = arguments.first().cloned() {
                // The index zero selects the last entry, because the reference implementation
                // subtracts one and a negative index counts from the end of a list.
                let position = if index == 0 { pool.0.len().checked_sub(1) } else { Some(index as usize - 1) };
                if let Some(constant) = position.and_then(|k| pool.0.get(k)) {
                    arguments[0] = Argument::Constant(constant.clone());
                }
            }
            if code == OP_NEW {
                let text = match &arguments[0] {
                    Argument::Int(number) => number.to_string(),
                    Argument::Constant(constant) => plain(constant, pool)?,
                    _ => String::new(),
                };
                arguments[0] = Argument::TypePath(text.replace('/', "."));
            }
        } else if code == OP_LOOKUPSWITCH {
            reader.align(4);
            let default = reader.u32()? as u64;
            let npairs = reader.u32()? as usize;
            if npairs.saturating_mul(8) > reader.data.len() - reader.position {
                return Err(eof());
            }
            let mut pairs: Vec<(u64, u64)> = Vec::new();
            for _ in 0..npairs {
                let key = reader.u32()? as u64;
                let offset = reader.u32()? as u64;
                // A key that occurs again replaces the offset of its first occurrence.
                match pairs.iter_mut().find(|(k, _)| *k == key) {
                    Some(pair) => pair.1 = offset,
                    None => pairs.push((key, offset)),
                }
            }
            table = Some((pairs, default));
        } else if code == OP_TABLESWITCH {
            reader.align(4);
            let default = reader.u32()? as u64;
            let low = reader.u32()? as u64;
            let high = reader.u32()? as u64;
            if low > high {
                return Err(Error::Value("the bounds of a table switch are not in order".into()));
            }
            let count = (high - low + 1) as usize;
            if count.saturating_mul(4) > reader.data.len() - reader.position {
                return Err(eof());
            }
            let mut pairs = Vec::with_capacity(count);
            for k in 0..count as u64 {
                pairs.push((k + low, reader.u32()? as u64));
            }
            table = Some((pairs, default));
        } else if code == OP_WIDE {
            let argop = reader.u8()?;
            if OPCODES[argop as usize].is_empty() {
                return Err(Error::Value(format!("{} is not a valid opc", argop)));
            }
            arguments = vec![Argument::Opcode(argop), Argument::Int(reader.u16()? as i64)];
            if argop == 0x84 {
                arguments.push(Argument::Int(reader.u16()? as i16 as i64));
            } else if !matches!(argop, 0x15..=0x19 | 0x36..=0x3A | 0xA9) {
                return Err(Error::Value("the opcode cannot be modified by wide".into()));
            }
        }
        Ok(Instruction { code, arguments, table, raw: reader.data[start..reader.position].to_vec() })
    }
}

/// `str()` of a constant, as far as it is the same in every run of the reference.
fn plain(constant: &Constant, pool: &Pool) -> Result<String> {
    Ok(match constant {
        Constant::Utf8(text) => text.clone(),
        Constant::Text { value, .. } => pool.string(*value)?.ok_or_else(mismatch)?.to_string(),
        other => represent(other, pool)?,
    })
}

/// `repr()` of a constant.
pub fn represent(constant: &Constant, pool: &Pool) -> Result<String> {
    Ok(match constant {
        Constant::Utf8(text) => value::str_repr(text),
        // Numbers are held in lists of one item by the reference implementation.
        Constant::Integer(number) => format!("[{}]", number),
        Constant::Float(number) => format!("[{}]", value::float_repr(*number)),
        Constant::Reserved => "NotImplemented".to_string(),
        Constant::Text { value, .. } => match pool.string(*value)? {
            Some(text) => value::str_repr(text),
            None => "None".to_string(),
        },
        Constant::Property { name, info } => pool.property(*name, *info)?,
        Constant::NameAndType { name, .. } => pool.string(*name)?.ok_or_else(mismatch)?.to_string(),
        // PYTHON_BUGS.md: these have no representation in the reference implementation, which
        // shows the address of the object in memory.
        Constant::MethodHandle { .. } => "<refinery.lib.java.JvMethodHandle object>".to_string(),
        Constant::Dynamic { .. } => "<refinery.lib.java.JvDynamic object>".to_string(),
    })
}

/// The instructions in the `Code` attribute of a method.
pub fn disassemble(attribute: &[u8], pool: &Pool) -> Result<Vec<Instruction>> {
    let mut reader = Reader::new(attribute);
    reader.u16()?;
    reader.u16()?;
    let size = reader.u32()? as usize;
    let mut code = Reader::new(reader.read(size));
    let mut disassembly = Vec::new();
    while !code.eof() {
        disassembly.push(Instruction::read(&mut code, pool)?);
    }
    // The table of exceptions and the attributes of the code are read, but not used.
    for _ in 0..reader.u16()? {
        reader.read_exactly(8)?;
    }
    for _ in 0..reader.u16()? {
        Attribute::read(&mut reader)?;
    }
    Ok(disassembly)
}
