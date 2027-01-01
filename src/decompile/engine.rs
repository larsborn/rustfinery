//! What one engine produces, the header that both engines write before the source, and the
//! way `decompile_buffer` turns their output and their errors into text.

use crate::error::{Error, Result};
use crate::pylib::code::Code;
use crate::pylib::decompile::PyCode;
use crate::pylib::obj::{to_str, Obj};

/// The result of one engine on one code object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attempt {
    /// Everything that the engine wrote to its output stream.
    Source(String),
    /// The engine raised an exception with this message, `str(exception)`.
    Failed(String),
}

/// The result of all engines on one code object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The source code, after `decompile_buffer` removed the leading comment lines.
    Source(String),
    /// The error comments of all engines.
    Errors(String),
}

/// `str(exception)` for an error of the port that stands for a Python exception.
pub fn message(error: &Error) -> String {
    let m = error.message();
    // an exception without a message carries only its class name
    if matches!(error, Error::Value(_)) && ["AssertionError", "RecursionError", "StopIteration"].contains(&m) {
        return String::new();
    }
    // Exceptions without their own variant carry their class name as a prefix.
    for prefix in [
        "AttributeError: ",
        "ImportError: ",
        "RuntimeError: ",
        "AssertionError: ",
        "RecursionError: ",
        "ModuleNotFoundError: ",
        "StopIteration: ",
        "UnicodeEncodeError: ",
    ] {
        if let Some(rest) = m.strip_prefix(prefix) {
            return rest.to_string();
        }
    }
    m.to_string()
}

/// `str.splitlines(keepends=True)`
pub fn splitlines_keepends(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut it = s.char_indices().peekable();
    while let Some((k, c)) = it.next() {
        let end = match c {
            '\r' => {
                if let Some((_, '\n')) = it.peek() {
                    it.next();
                    k + 2
                } else {
                    k + 1
                }
            }
            '\n' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}' => {
                k + c.len_utf8()
            }
            _ => continue,
        };
        out.push(&s[start..end]);
        start = end;
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

thread_local! {
    /// Whether printing goes to the latin-1 stdout of `decompile_buffer`; the stage dumps of the
    /// tests were made with a `StringIO` instead, and the stage tests turn this off.
    pub static LATIN1_STDOUT: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
}

/// `print(text)` while `decompile_buffer` runs the engines: `NoLogging` replaces `sys.stdout`
/// with a `TextIOWrapper` of encoding latin-1 around `os.devnull`, so printing a character
/// above U+00FF raises `UnicodeEncodeError` (see temp/bugs/decompile.md).
pub fn print_latin1(text: &str) -> Result<()> {
    if !LATIN1_STDOUT.with(|f| f.get()) {
        return Ok(());
    }
    // the wrapper translates "\n" to os.linesep, "\r\n" on Windows, before it encodes
    let chars: Vec<char> = text.replace('\n', "\r\n").chars().collect();
    let Some(start) = chars.iter().position(|c| (*c as u32) > 0xFF) else {
        return Ok(());
    };
    let mut end = start;
    while end < chars.len() && (chars[end] as u32) > 0xFF {
        end += 1;
    }
    let what = if end - start == 1 {
        let c = chars[start] as u32;
        let escaped = if c < 0x10000 { format!("\\u{:04x}", c) } else { format!("\\U{:08x}", c) };
        format!("character '{}' in position {}", escaped, start)
    } else {
        format!("characters in position {}-{}", start, end - 1)
    };
    Err(Error::Value(format!("UnicodeEncodeError: 'latin-1' codec can't encode {}: ordinal not in range(256)", what)))
}

/// The instruction context that `PythonParser.error` of both engines prints before it raises a
/// `ParserError` for the token at `index` (whose line starts at `start`); an error where the
/// printing raises.
pub fn print_error_context(
    tokens: &[super::tree::Node],
    index: isize,
    format: &dyn Fn(&super::tree::Token) -> Result<String>,
) -> Result<()> {
    // The stage tests decode tokens without their opcode module, so formatting them is not
    // faithful there; the end-to-end tests cover this path.
    if index < 0 || !LATIN1_STDOUT.with(|f| f.get()) {
        return Ok(());
    }
    let n = tokens.len() as isize;
    let index_u = if index < n { index } else { return Ok(()) };
    let mut start = index_u;
    while start >= 0 {
        if tokens[start as usize].linestart().is_some_and(|l| l != 0) {
            break;
        }
        if start == 0 {
            break;
        }
        start -= 1;
    }
    // `for finish in range(index + 1, len(instructions))`: -1 if the range is empty, else the
    // first token that starts a line or the last token
    let mut finish: isize = -1;
    let mut f = index_u + 1;
    while f < n {
        finish = f;
        if tokens[f as usize].linestart().is_some_and(|l| l != 0) {
            break;
        }
        f += 1;
    }
    print_latin1("Instruction context:")?;
    let mut i = start;
    while i < finish {
        let indent = if i != index_u { "   " } else { "-> " };
        let text = match tokens[i as usize].tok() {
            Some(t) => format(&t)?,
            None => return Ok(()),
        };
        print_latin1(&format!("{}{}", indent, text))?;
        i += 1;
    }
    Ok(())
}

/// The comment lines that `decompile_buffer` adds for an engine that raised an exception.
pub fn error_comment(name: &str, message: &str) -> String {
    let header = format!("Error while decompiling with {}:", name);
    let mut lines = vec![header.as_str()];
    lines.extend(splitlines_keepends(message));
    let mut out = lines.iter().map(|line| format!("# {}", line)).collect::<Vec<_>>().join("\n");
    out.push('\n');
    out
}

/// The code object of a container, or the message of the assertion in both engines.
pub fn code_of(code: &PyCode) -> std::result::Result<&Code, String> {
    match &code.container {
        Obj::Code(c) => Ok(c),
        other => Err(format!("{} does not smell like code", to_str(other))),
    }
}

/// `sys.version` of the interpreter that ran the reference.
const SYS_VERSION: &str = "3.13.2 (tags/v3.13.2:4f8bb39, Feb  4 2025, 15:23:48) [MSC v.1942 64 bit (AMD64)]";

/// `xdis.version_info.version_tuple_to_str`
pub fn version_str(v: &[u32]) -> String {
    v.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(".")
}

/// The output of an engine: its header, the source and the final line break. The header only
/// matters where a line of it does not start with a `#`, which happens for a file name with a
/// line break in it; the date of the header is therefore left out.
pub fn output(engine: &str, code: &PyCode, co: &Code, body: &str) -> String {
    let mut out = format!(
        "# {} version 3.9.3\n# {}Python bytecode version base {}{}\n# Decompiled from: Python {}\n",
        engine,
        if code.is_pypy { "PyPy " } else { "" },
        version_str(&code.version),
        if code.magic != 0 { format!(" ({})", code.magic) } else { String::new() },
        SYS_VERSION
    );
    if co.filename.truthy() {
        out.push_str(&format!("# Embedded file name: {}\n", to_str(&co.filename)));
    }
    if code.timestamp.is_some_and(|t| t != 0) {
        out.push_str("# Compiled at: (date)\n");
    }
    out.push_str(body);
    out.push('\n');
    out
}

/// What `decompile_buffer` does with the output of the engine that succeeded: it removes the
/// leading lines that are comments.
pub fn strip_leading_comments(python: &str) -> Result<String> {
    let lines = splitlines_keepends(python);
    let mut k = 0;
    loop {
        let Some(line) = lines.get(k) else {
            return Err(Error::Index("list index out of range".into()));
        };
        if !line.trim_matches(|c: char| c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)).starts_with('#') {
            break;
        }
        k += 1;
    }
    Ok(lines[k..].concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comments() {
        assert_eq!(error_comment("x", "a\nb"), "# Error while decompiling with x:\n# a\n\n# b\n");
        assert_eq!(error_comment("x", ""), "# Error while decompiling with x:\n");
        assert_eq!(strip_leading_comments("# a\n  # b\nx = 1\n# c\n").unwrap(), "x = 1\n# c\n");
    }
}
