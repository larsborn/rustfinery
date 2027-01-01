use std::collections::{HashMap, HashSet};
use std::io::IsTerminal;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{log_warn, Item, PathExtractor};
use crate::value;

use super::javalib::{
    base_type, disassemble, represent, Argument, ClassFile, Constant, Instruction, Pool, OPCODES, OP_GOTO, OP_GOTO_W,
    OP_TABLESWITCH,
};

/// Disassemble JVM bytecode from Java class files.
///
/// The unit is a path extractor; each path is the name of one method of the class.
#[derive(Default)]
pub struct JvDasm;

/// The colours of the listing; every colour is the empty string when the output is not coloured.
struct Colors {
    none: &'static str,
    space: &'static str,
    types: &'static str,
    member: &'static str,
    kwd: &'static str,
    constant: &'static str,
    string: &'static str,
    address: &'static str,
    label: &'static str,
}

const PLAIN: Colors =
    Colors { none: "", space: "", types: "", member: "", kwd: "", constant: "", string: "", address: "", label: "" };

const COLORED: Colors = Colors {
    none: "\x1b[0m",
    space: "\x1b[96m",
    types: "\x1b[96m",
    member: "\x1b[93m",
    kwd: "\x1b[93m",
    constant: "\x1b[91m",
    string: "\x1b[91m",
    address: "\x1b[90m",
    label: "\x1b[0m",
};

/// Whether the output of the unit goes to a terminal. Only a unit that is the command of the
/// process writes to one; this is derived from the name of the program, because a unit is not
/// told.
fn isatty() -> bool {
    std::io::stdout().is_terminal()
        && std::env::current_exe()
            .ok()
            .and_then(|path| path.file_stem().map(|stem| stem.to_string_lossy().to_string()))
            .map(|stem| stem == "rf" || crate::unit::exists(&stem))
            .unwrap_or(false)
}

fn malformed(descriptor: &str) -> Error {
    Error::Value(format!("the descriptor {} cannot be parsed", descriptor))
}

/// The types in a list of type descriptors: a port of `parse_type_list`.
fn parse_type_list(list: &str, c: &Colors, descriptor: &str) -> Result<Vec<String>> {
    let mut types = Vec::new();
    let mut args = list;
    while !args.is_empty() {
        let mut suffix = String::new();
        while let Some(rest) = args.strip_prefix('[') {
            args = rest;
            suffix.push_str("[]");
        }
        let code = args.chars().next().ok_or_else(|| malformed(descriptor))?;
        args = &args[code.len_utf8()..];
        let spec = if code == 'L' {
            let (spec, rest) = args.split_once(';').unwrap_or((args, ""));
            args = rest;
            let mut parts: Vec<&str> = spec.split('/').collect();
            let name = parts.pop().unwrap_or("");
            let namespace: Vec<String> = parts.iter().map(|part| format!("{}{}{}", c.space, part, c.none)).collect();
            // PYTHON_BUGS.md: the dot is also written for a class without a package.
            format!("{}.{}{}{}", namespace.join("."), c.types, name, c.none)
        } else {
            let name = match code {
                'Z' => "boolean",
                'B' => "byte",
                'S' => "short",
                'I' => "int",
                'J' => "long",
                'F' => "float",
                'D' => "double",
                'C' => "char",
                'V' => "void",
                _ => return Err(malformed(descriptor)),
            };
            format!("{}{}{}", c.types, name, c.none)
        };
        types.push(format!("{}{}{}{}", spec, c.kwd, suffix, c.none));
    }
    Ok(types)
}

/// The return type and the argument types of a method: a port of `_parse_descriptor`.
fn parse_descriptor(descriptor: &str, c: &Colors) -> Result<(String, Vec<String>)> {
    // The reference matches the expression ^\((.*?)\)(.*?)$ in which the dot matches no line
    // break and the end can be before a final line break.
    let inner = descriptor.strip_prefix('(').ok_or_else(|| malformed(descriptor))?;
    let (args, retval) = inner.split_once(')').ok_or_else(|| malformed(descriptor))?;
    let retval = retval.strip_suffix('\n').unwrap_or(retval);
    if args.contains('\n') || retval.contains('\n') {
        return Err(malformed(descriptor));
    }
    let mut retval = parse_type_list(retval, c, descriptor)?;
    if retval.len() != 1 {
        return Err(malformed(descriptor));
    }
    Ok((retval.remove(0), parse_type_list(args, c, descriptor)?))
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" ")
}

/// Shows an argument of an instruction: a port of `_color`.
fn color(arg: &Argument, offset: u64, labels: &HashSet<u64>, pool: &Pool, c: &Colors) -> Result<String> {
    let numeric = |number: i64, text: String| {
        let target = number.wrapping_add(offset as i64);
        if target >= 0 && labels.contains(&(target as u64)) {
            format!("{}0x{:08X}{}", c.label, target, c.none)
        } else {
            format!("{}{}{}", c.constant, text, c.none)
        }
    };
    Ok(match arg {
        Argument::Int(number) => numeric(*number, number.to_string()),
        Argument::BaseType(code) => numeric(*code as i64, base_type(*code).to_string()),
        Argument::Opcode(code) => numeric(*code as i64, OPCODES[*code as usize].to_string()),
        Argument::TypePath(path) => path.clone(),
        Argument::Constant(constant) => match constant {
            Constant::Utf8(text) => format!("{}{}{}", c.string, value::str_repr(text), c.none),
            Constant::Text { .. } => format!("{}{}{}", c.string, represent(constant, pool)?, c.none),
            Constant::Property { .. } => {
                let text = represent(constant, pool)?;
                match text.split_once("::") {
                    None => text,
                    Some((namespace, property)) => {
                        let namespace: Vec<String> =
                            namespace.split('.').map(|part| format!("{}{}{}", c.space, part, c.none)).collect();
                        format!("{}::{}{}{}", namespace.join("."), c.member, property, c.none)
                    }
                }
            }
            other => represent(other, pool)?,
        },
    })
}

impl JvDasm {
    fn listing(method_name: &str, descriptor: &str, namespace: &str, code: &[Instruction], pool: &Pool, c: &Colors) -> Result<String> {
        let opcw = OPCODES.iter().map(|name| name.len()).max().unwrap_or(0);
        let tab = " ";
        let (rv, args) = parse_descriptor(descriptor, c)?;
        let mut display = format!(
            "{}{}{} {}{}{}::{}{}{}({})\n",
            c.types,
            rv,
            c.none,
            c.space,
            namespace,
            c.none,
            c.member,
            method_name,
            c.none,
            args.join(", ")
        );

        let mut offset = 0u64;
        let mut labels: HashSet<u64> = HashSet::new();
        let mut addresses: HashSet<u64> = HashSet::new();
        for op in code {
            addresses.insert(offset);
            if let Some((table, default)) = &op.table {
                labels.extend(table.iter().map(|(_, jump)| offset + jump));
                labels.insert(offset + default);
            } else if op.code == OP_GOTO || op.code == OP_GOTO_W {
                for arg in &op.arguments {
                    if let Argument::Int(number) = arg {
                        labels.insert(offset.wrapping_add(*number as u64));
                    }
                }
            }
            offset += op.raw.len() as u64;
        }
        let labels: HashSet<u64> = labels.intersection(&addresses).copied().collect();

        let mut offset = 0u64;
        for op in code {
            let label = if labels.contains(&offset) {
                format!("{}{:08X}{}:", c.label, offset, c.none)
            } else {
                format!("{}{:08X}{}:", c.address, offset, c.none)
            };
            let addr = offset;
            let mut olen = op.raw.len();
            offset += olen as u64;
            let args = match &op.table {
                None => {
                    let shown: Vec<String> =
                        op.arguments.iter().map(|a| color(a, addr, &labels, pool, c)).collect::<Result<_>>()?;
                    shown.join(", ")
                }
                Some((table, default)) => {
                    let ow = if op.code == OP_TABLESWITCH { 4 } else { 8 };
                    olen -= table.len() * ow;
                    let mut lines = vec![format!("___default => {}{:#010x}{}", c.label, default + addr, c.none)];
                    for (k, (key, jump)) in table.iter().enumerate() {
                        let start = (olen + k * ow).min(op.raw.len());
                        let end = (start + ow).min(op.raw.len());
                        lines.push(format!(
                            "{}{}{:<width$} {}{:#010x}{} => {}{:#010x}{}",
                            label,
                            tab,
                            hex(&op.raw[start..end]),
                            c.constant,
                            key,
                            c.none,
                            c.label,
                            jump + addr,
                            c.none,
                            width = opcw + 15
                        ));
                    }
                    lines.join("\n")
                }
            };
            let mut opch = hex(&op.raw[..olen]);
            if opch.len() > 14 {
                opch.push_str(&format!("\n{}{}{:<15}", label, tab, tab));
            }
            display.push_str(&format!(
                "{}{}{:<15}{}{:<width$}{} {}\n",
                label,
                tab,
                opch,
                c.kwd,
                OPCODES[op.code as usize],
                c.none,
                args,
                width = opcw
            ));
        }
        Ok(display)
    }
}

impl PathExtractor for JvDasm {
    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(data.starts_with(b"\xCA\xFE\xBA\xBE"))
    }

    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let c = if args.flag("gray") || !isatty() { &PLAIN } else { &COLORED };
        let class = ClassFile::parse(&data.data)?;
        let pool = &class.pool;
        let this = pool.text(class.this)?.to_string();
        let namespace = this.replace('/', ".");
        let name_of = |index: u16| -> Result<String> {
            let name = pool.string(index)?.ok_or_else(|| Error::Type("a method has no name".into()))?;
            Ok(if name == "<init>" {
                this.rsplit('/').next().unwrap_or("").to_string()
            } else if name.len() >= 2 && name.starts_with('<') && name.ends_with('>') && !name.contains('\n') {
                format!(".{}", name)
            } else {
                name.to_string()
            })
        };
        let path_of = |index: u16| -> Result<String> { Ok(format!("{}/{}", this, name_of(index)?)) };

        let mut path_counter: HashMap<String, usize> = HashMap::new();
        let mut path_index: HashMap<String, usize> = HashMap::new();
        for method in &class.methods {
            *path_counter.entry(path_of(method.name)?).or_default() += 1;
        }
        for method in &class.methods {
            let mut code = None;
            for attribute in &method.attributes {
                let name = pool.string(attribute.name)?;
                if name == Some("Code") {
                    code = Some(attribute);
                    break;
                }
            }
            let Some(attribute) = code else {
                let name = pool.string(method.name)?.unwrap_or("None");
                log_warn(args, format!("no code found for method: {}", name));
                continue;
            };
            let disassembly = disassemble(attribute.data, pool)?;
            let descriptor = pool.string(method.descriptor)?.ok_or_else(|| Error::Type("a method has no descriptor".into()))?;
            let display = Self::listing(&name_of(method.name)?, descriptor, &namespace, &disassembly, pool, c)?;
            let mut path = path_of(method.name)?;
            if path_counter[&path] > 1 {
                let k = path_index.entry(path.clone()).or_default();
                path = format!("{}[{}]", path, *k);
                *k += 1;
            }
            items.push(Item::new(path, display.into_bytes()));
        }
        Ok(())
    }
}
