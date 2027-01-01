//! `guess_lexer` and the `analyse_text` functions of the lexers.
//!
//! Every `analyse_text` of Pygments 2.21.1 is ported by hand below, keyed by the name of the class
//! that defines it (`LexerClass::analyse_owner`). The raw functions return what the Python
//! function returns, converted to a float (`True` is 1, `None` and `False` are 0); a Python
//! exception is any error other than `NotImplemented`. `analyse_owner` then applies what
//! `pygments.util.make_analysator` does: an exception or a falsy value gives 0, everything else
//! is clamped into `[0, 1]`. Several functions return a `re.Match` object, which `float()`
//! rejects; `match_result` reproduces that (the value is 0).

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use super::data::data;
use super::engine::{not_ported, strip_ws, Lexer};
use super::ure::{self, uni, Regex};
use crate::error::{Error, Result};

const I: u32 = ure::IGNORECASE;
const M: u32 = ure::MULTILINE;
const S: u32 = ure::DOTALL;
const X: u32 = ure::VERBOSE;

type T = [u32];

/// `re.compile(pattern, flags)`, cached.
fn rx(pattern: &str, flags: u32) -> Result<&'static Regex> {
    static CACHE: OnceLock<Mutex<HashMap<(String, u32), &'static Regex>>> = OnceLock::new();
    let mut map = CACHE.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
    if let Some(r) = map.get(&(pattern.to_string(), flags)) {
        return Ok(r);
    }
    let r = Regex::compile(pattern, flags)
        .map_err(|e| Error::NotImplemented(format!("cannot compile the pattern {:?}: {}", pattern, e)))?;
    let r: &'static Regex = Box::leak(Box::new(r));
    map.insert((pattern.to_string(), flags), r);
    Ok(r)
}

/// `re.search(pattern, text, flags) is not None`
fn search(text: &T, pattern: &str, flags: u32) -> Result<bool> {
    Ok(rx(pattern, flags)?.search(text, 0, text.len()).is_some())
}

/// `re.match(pattern, text, flags) is not None`
fn rmatch(text: &T, pattern: &str, flags: u32) -> Result<bool> {
    Ok(rx(pattern, flags)?.match_at(text, 0, text.len()).is_some())
}

/// `len(re.findall(pattern, text, flags))`
fn count(text: &T, pattern: &str, flags: u32) -> Result<usize> {
    Ok(rx(pattern, flags)?.find_iter(text).count())
}

fn cps(s: &str) -> Vec<u32> {
    ure::codepoints(s)
}

fn find_from(text: &T, needle: &T, from: usize) -> Option<usize> {
    if from > text.len() {
        return None;
    }
    if needle.is_empty() {
        return Some(from);
    }
    text[from..].windows(needle.len()).position(|w| w == needle).map(|k| k + from)
}

/// `needle in text`
fn has(text: &T, needle: &str) -> bool {
    find_from(text, &cps(needle), 0).is_some()
}

/// `text.startswith(prefix)`
fn sw(text: &T, prefix: &str) -> bool {
    let p = cps(prefix);
    text.len() >= p.len() && text[..p.len()] == p[..]
}

/// `text[:n]`
fn head(text: &T, n: usize) -> &T {
    &text[..n.min(text.len())]
}

fn eq(text: &T, s: &str) -> bool {
    text == &cps(s)[..]
}

fn b(x: bool) -> f64 {
    if x {
        1.0
    } else {
        0.0
    }
}

/// `min(x, 1.0)`
fn min1(x: f64) -> f64 {
    if 1.0 < x {
        1.0
    } else {
        x
    }
}

/// The value of a function that returns a `re.Match`: `float()` raises a `TypeError`.
fn match_result() -> Result<f64> {
    Err(Error::Type("float() argument must be a string or a real number, not 're.Match'".into()))
}

/// `str.lower()` on code points.
fn lower(text: &T) -> Vec<u32> {
    let mut out = Vec::with_capacity(text.len());
    for &c in text {
        match char::from_u32(c) {
            Some(ch) if !ch.is_ascii() => out.extend(uni::str_lower(ch.encode_utf8(&mut [0; 4])).chars().map(|x| x as u32)),
            Some(ch) => out.push(ch.to_ascii_lowercase() as u32),
            None => out.push(c),
        }
    }
    out
}

/// `str.casefold()`, exact for the characters whose case folding contains ASCII letters, which
/// is all that matters for the searches for ASCII substrings that it is used for.
fn casefold(text: &T) -> Vec<u32> {
    let mut out = Vec::with_capacity(text.len());
    for &c in text {
        let full: &[u32] = match c {
            0xDF | 0x1E9E => &[0x73, 0x73],
            0x130 => &[0x69, 0x307],
            0x149 => &[0x2BC, 0x6E],
            0x17F => &[0x73],
            0x1F0 => &[0x6A, 0x30C],
            0x1E96 => &[0x68, 0x331],
            0x1E97 => &[0x74, 0x308],
            0x1E98 => &[0x77, 0x30A],
            0x1E99 => &[0x79, 0x30A],
            0x1E9A => &[0x61, 0x2BE],
            0x212A => &[0x6B],
            0xFB00 => &[0x66, 0x66],
            0xFB01 => &[0x66, 0x69],
            0xFB02 => &[0x66, 0x6C],
            0xFB03 => &[0x66, 0x66, 0x69],
            0xFB04 => &[0x66, 0x66, 0x6C],
            0xFB05 | 0xFB06 => &[0x73, 0x74],
            _ => &[],
        };
        if !full.is_empty() {
            out.extend_from_slice(full);
        } else if c < 128 {
            out.push((c as u8).to_ascii_lowercase() as u32);
        } else {
            out.push(c);
        }
    }
    out
}

/// `text.split()`
fn split_ws(text: &T) -> Vec<&T> {
    text.split(|c| uni::is_space(*c)).filter(|w| !w.is_empty()).collect()
}

/// `text.split(sep)` for a single character.
fn split_char(text: &T, sep: u32) -> Vec<&T> {
    text.split(|c| *c == sep).collect()
}

/// `text.splitlines()`
fn splitlines(text: &T) -> Vec<&T> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut k = 0;
    while k < text.len() {
        let c = text[k];
        if matches!(c, 0x0A | 0x0B | 0x0C | 0x0D | 0x1C | 0x1D | 0x1E | 0x85 | 0x2028 | 0x2029) {
            out.push(&text[start..k]);
            if c == 0x0D && text.get(k + 1) == Some(&0x0A) {
                k += 1;
            }
            start = k + 1;
        }
        k += 1;
    }
    if start < text.len() {
        out.push(&text[start..]);
    }
    out
}

/// `sum(items)` of CPython 3.12 and later for a non-empty sequence of floats: the start value is
/// the integer 0 and the floats are added with Neumaier's compensated summation.
fn py_sum(items: &[f64]) -> f64 {
    let Some((&first, rest)) = items.split_first() else {
        return 0.0;
    };
    let mut f = 0.0 + first;
    let mut c = 0.0;
    for &x in rest {
        let t = f + x;
        if f.abs() >= x.abs() {
            c += (f - t) + x;
        } else {
            c += (x - t) + f;
        }
        f = t;
    }
    if c != 0.0 && c.is_finite() {
        f += c;
    }
    f
}

// ---------------------------------------------------------------------------------------------
// pygments.util

/// `shebang_matches(text, regex)`
fn shebang_matches(text: &T, regex: &str) -> Result<bool> {
    let first = match find_from(text, &[0x0A], 0) {
        Some(index) => &text[..index],
        None => text,
    };
    let first = lower(first);
    if !sw(&first, "#!") {
        return Ok(false);
    }
    let rest = strip_ws(&first[2..]);
    let found = rest
        .split(|c| matches!(*c, 0x2F | 0x5C | 0x20))
        .filter(|x| !x.is_empty() && x[0] != 0x2D)
        .last();
    let Some(found) = found else {
        return Ok(false);
    };
    search(found, &format!(r"^{}(\.(exe|cmd|bat|bin))?$", regex), I)
}

const DOCTYPE_LOOKUP: &str = r#"
    <!DOCTYPE\s+(
     [a-zA-Z_][a-zA-Z0-9]*
     (?: \s+      # optional in HTML5
     [a-zA-Z_][a-zA-Z0-9]*\s+
     "[^"]*")?
     )
     [^>]*>
"#;

/// `doctype_matches(text, regex)`
fn doctype_matches(text: &T, regex: &str) -> Result<bool> {
    let Some(m) = rx(DOCTYPE_LOOKUP, S | M | X)?.search(text, 0, text.len()) else {
        return Ok(false);
    };
    let doctype = strip_ws(m.group(1).unwrap_or(&[]));
    rmatch(doctype, regex, I)
}

/// `html_doctype_matches(text)`
fn html_doctype_matches(text: &T) -> Result<bool> {
    doctype_matches(text, "html")
}

/// `looks_like_xml(text)`
fn looks_like_xml(text: &T) -> Result<bool> {
    if rmatch(text, r"\s*<\?xml[^>]*\?>", I)? {
        return Ok(true);
    }
    if search(text, DOCTYPE_LOOKUP, S | M | X)? {
        return Ok(true);
    }
    search(head(text, 1000), r"<([a-zA-Z][a-zA-Z0-9._:-]*)(\s[^>]*)?>.*?</\1\s*>", I | S | M)
}

// ---------------------------------------------------------------------------------------------
// pygments.modeline

/// `get_filetype_from_buffer(buf)`
fn get_filetype_from_buffer(buf: &T) -> Result<Option<Vec<u32>>> {
    let re = rx(
        r"
    (?: vi | vim | ex ) (?: [<=>]? \d* )? :
    .* (?: ft | filetype | syn | syntax ) = ( [^:\s]+ )
",
        X,
    )?;
    let from_line = |line: &T| -> Option<Vec<u32>> {
        let m = re.search(line, 0, line.len())?;
        m.group(1).filter(|g| !g.is_empty()).map(|g| g.to_vec())
    };
    let lines = splitlines(buf);
    for line in lines.iter().rev().take(5) {
        if let Some(ft) = from_line(line) {
            return Ok(Some(ft));
        }
    }
    for i in (0..=5).rev() {
        if i < lines.len() {
            if let Some(ft) = from_line(lines[i]) {
                return Ok(Some(ft));
            }
        }
    }
    Ok(None)
}

// ---------------------------------------------------------------------------------------------
// The public interface

/// `guess_lexer(text)` for a decoded text.
pub fn guess_lexer(text: &[u32]) -> Result<Lexer> {
    if let Some(ft) = get_filetype_from_buffer(text)? {
        match super::get_lexer_by_name(&ure::to_string(&ft)) {
            Ok(lexer) => return Ok(lexer),
            Err(Error::NotImplemented(what)) => return Err(Error::NotImplemented(what)),
            Err(_) => {}
        }
    }
    let mut best: (f64, Option<&str>) = (0.0, None);
    for key in &data().sorted {
        let rv = analyse_text(key, text)?;
        if rv == 1.0 {
            return Lexer::new(key, Vec::new());
        }
        if rv > best.0 {
            best = (rv, Some(key.as_str()));
        }
    }
    match best {
        (rv, Some(key)) if rv != 0.0 => Lexer::new(key, Vec::new()),
        _ => Err(super::class_not_found("no lexer matching the text found".into())),
    }
}

/// `cls.analyse_text(text)` for the lexer class with the given name.
pub fn analyse_text(key: &str, text: &[u32]) -> Result<f64> {
    let class = data().class(key).ok_or_else(|| not_ported(&format!("lexer class {}", key)))?;
    match &class.analyse_owner {
        None => Ok(0.0),
        Some(owner) => analyse_owner(owner, text),
    }
}

/// The `analyse_text` that the given class defines, wrapped by `make_analysator`.
fn analyse_owner(owner: &str, text: &T) -> Result<f64> {
    match raw(owner, text) {
        Ok(rv) => {
            if rv == 0.0 || rv.is_nan() {
                // NaN cannot occur; `max(0.0, nan)` would be 0.0 as well.
                Ok(0.0)
            } else {
                let rv = if rv > 0.0 { rv } else { 0.0 };
                Ok(min1(rv))
            }
        }
        Err(Error::NotImplemented(what)) => Err(Error::NotImplemented(what)),
        Err(_) => Ok(0.0),
    }
}

/// `Cls.analyse_text(text)` called from another `analyse_text`.
fn an(key: &str, text: &T) -> Result<f64> {
    analyse_text(key, text)
}

/// The analysers that take `self` as well: `make_analysator` calls them with one argument and
/// they raise a `TypeError`.
fn takes_self() -> Result<f64> {
    Err(Error::Type("analyse_text() missing 1 required positional argument: 'text'".into()))
}

fn antlr(text: &T, pattern: &str, flags: u32) -> Result<f64> {
    let a = an("AntlrLexer", text)?;
    if a == 0.0 {
        return Ok(0.0);
    }
    if search(text, pattern, flags)? {
        match_result()
    } else {
        Ok(0.0)
    }
}

/// The raw `analyse_text` defined by the class `owner`.
fn raw(owner: &str, text: &T) -> Result<f64> {
    let t = text;
    Ok(match owner {
        "ActionScript3Lexer" => {
            if search(t, r"\bimport\s+flash\.", 0)? {
                0.2
            } else {
                0.0
            }
        }
        "ActionScriptLexer" => 0.0,
        "AntlrLexer" => {
            if search(t, r"^\s*grammar\s+[a-zA-Z0-9]+\s*;", M)? {
                return match_result();
            }
            0.0
        }
        "AntlrActionScriptLexer" => return antlr(t, r"^\s*language\s*=\s*ActionScript\s*;", M),
        "AntlrCSharpLexer" => return antlr(t, r"^\s*language\s*=\s*CSharp2\s*;", M),
        "AntlrCppLexer" => return antlr(t, r"^\s*language\s*=\s*C\s*;", M),
        "AntlrJavaLexer" => {
            if an("AntlrLexer", t)? == 0.0 {
                0.0
            } else {
                0.9
            }
        }
        "AntlrObjectiveCLexer" => return antlr(t, r"^\s*language\s*=\s*ObjC\s*;", 0),
        "AntlrPerlLexer" => return antlr(t, r"^\s*language\s*=\s*Perl5\s*;", M),
        "AntlrPythonLexer" => return antlr(t, r"^\s*language\s*=\s*Python\s*;", M),
        "AntlrRubyLexer" => return antlr(t, r"^\s*language\s*=\s*Ruby\s*;", M),
        "CppLexer" => {
            if search(t, "#include <[a-z_]+>", 0)? {
                0.2
            } else if search(t, "using namespace ", 0)? {
                0.4
            } else {
                0.0
            }
        }
        "AscLexer" => b(search(t, r"^-----BEGIN [^\n]+-----\r?\n", 0)?),
        "BBCBasicLexer" => {
            if sw(t, "10REM >") || sw(t, "REM >") {
                0.9
            } else {
                0.0
            }
        }
        "BashLexer" => {
            if shebang_matches(t, r"(ba|z|)sh")? {
                1.0
            } else if sw(t, "$ ") {
                0.2
            } else {
                0.0
            }
        }
        "BddLexer" | "Ca65Lexer" | "GherkinLexer" | "SqlLexer" => return takes_self(),
        "BrainfuckLexer" => {
            let range = t.len().max(256);
            let mut pm = 0usize;
            let mut gl = 0usize;
            for &c in head(t, range) {
                if c == 0x2B || c == 0x2D {
                    pm += 1;
                }
                if c == 0x3C || c == 0x3E {
                    gl += 1;
                }
            }
            let limit = 0.25 * range as f64;
            if pm as f64 > limit || gl as f64 > limit {
                1.0
            } else if has(t, "[-]") {
                0.5
            } else {
                0.0
            }
        }
        "BugsLexer" => {
            if search(t, r"^\s*model\s*{", M)? {
                0.7
            } else {
                0.0
            }
        }
        "CLexer" => {
            if search(t, r#"^\s*#include [<"]"#, M)? || search(t, r"^\s*#ifn?def ", M)? {
                0.1
            } else {
                0.0
            }
        }
        "CMakeLexer" => {
            let exp = concat!(
                r"^[ \t]*CMAKE_MINIMUM_REQUIRED[ \t]*",
                r"\([ \t]*VERSION[ \t]*\d+(\.\d+)*[ \t]*",
                r"([ \t]FATAL_ERROR)?[ \t]*\)[ \t]*",
                r"(#[^\n]*)?$"
            );
            if search(t, exp, M | I)? {
                0.8
            } else {
                0.0
            }
        }
        "CSharpAspxLexer" => {
            if search(t, r#"Page\s*Language="C#""#, I)? {
                0.2
            } else if search(t, r#"script[^>]+language=["\']C#"#, I)? {
                0.15
            } else {
                0.0
            }
        }
        "CarbonLexer" => {
            let mut result = 0.0;
            for word in [
                "forall", "type", "Self", "observe", "package", "library", "choice", "addr", "constraint", "impl",
            ] {
                if has(t, word) {
                    result += 0.1;
                }
            }
            result
        }
        "CbmBasicV2Lexer" => {
            if rmatch(t, r"^\d+", 0)? {
                0.2
            } else {
                0.0
            }
        }
        "CommonLispLexer" => {
            if search(t, r"^\s*\(defun\s", 0)? {
                0.8
            } else {
                0.0
            }
        }
        "ComponentPascalLexer" => {
            let mut result = 0.0;
            for word in ["BEGIN", "END", "PROCEDURE", "MODULE"] {
                if has(t, word) {
                    result += 0.01;
                }
            }
            result
        }
        "PrologLexer" => {
            if has(t, ":-") {
                0.5
            } else {
                0.0
            }
        }
        "CssDjangoLexer" | "JavascriptDjangoLexer" => an("DjangoLexer", t)? - 0.05,
        "CssErbLexer" | "JavascriptErbLexer" => an("ErbLexer", t)? - 0.05,
        "CssGenshiLexer" | "JavascriptGenshiLexer" => an("GenshiLexer", t)? - 0.05,
        "CssPhpLexer" => an("PhpLexer", t)? - 0.05,
        "CssSmartyLexer" | "JavascriptSmartyLexer" => an("SmartyLexer", t)? - 0.05,
        "JavascriptPhpLexer" => an("PhpLexer", t)?,
        "DesktopLexer" => {
            if sw(t, "[Desktop Entry]") {
                1.0
            } else if search(head(t, 500), r"^\[Desktop Entry\][ \t]*$", M)? {
                0.9
            } else {
                0.0
            }
        }
        "DiffLexer" => {
            if sw(t, "Index: ") || sw(t, "diff ") {
                1.0
            } else if sw(t, "--- ") {
                0.9
            } else {
                0.0
            }
        }
        "DjangoLexer" => {
            let mut rv = 0.0;
            if search(t, r"\{%\s*(block|extends)", 0)? {
                rv += 0.4;
            }
            if search(t, r"\{%\s*if\s*.*?%\}", 0)? {
                rv += 0.1;
            }
            if search(t, r"\{\{.*?\}\}", 0)? {
                rv += 0.1;
            }
            rv
        }
        "DnsZoneLexer" => b(sw(t, "$ORIGIN")),
        "DtdLexer" => {
            if !looks_like_xml(t)? && (has(t, "<!ELEMENT") || has(t, "<!ATTLIST") || has(t, "<!ENTITY")) {
                0.8
            } else {
                0.0
            }
        }
        "ECLLexer" => {
            let mut result = 0.0;
            for word in ["->", "BEGIN", "END"] {
                if has(t, word) {
                    result += 0.01;
                }
            }
            result
        }
        "EasytrieveLexer" => return easytrieve(t),
        "ErbLexer" => {
            if has(t, "<%") && has(t, "%>") {
                0.4
            } else {
                0.0
            }
        }
        "EvoqueHtmlLexer" | "EvoqueXmlLexer" => an("EvoqueLexer", t)?,
        "EvoqueLexer" => b(has(t, "$evoque")),
        "ExeclineLexer" => b(shebang_matches(t, "execlineb")?),
        "EzhilLexer" => {
            if t.iter().filter(|c| (0x0B80..=0x0BFF).contains(*c)).count() > 10 {
                0.25
            } else {
                0.0
            }
        }
        "FSharpLexer" => {
            let mut result = 0.0;
            if has(t, "|>") {
                result += 0.05;
            }
            if has(t, "<|") {
                result += 0.05;
            }
            result
        }
        "ForthLexer" => {
            if search(t, "\n:[^\n]+;\n", 0)? {
                0.3
            } else {
                0.0
            }
        }
        "GAPConsoleLexer" => {
            if search(t, r"^gap> ", 0)? {
                0.9
            } else {
                0.0
            }
        }
        "GAPLexer" => {
            let mut score = 0.0;
            if search(
                t,
                concat!(
                    r"(InstallTrueMethod|Declare(Attribute|Category|Filter|Operation",
                    r"|GlobalFunction|Synonym|SynonymAttr|Property))"
                ),
                0,
            )? {
                score += 0.7;
            }
            if search(
                t,
                concat!(
                    r"(DeclareRepresentation|Install(GlobalFunction|Method|",
                    r"ImmediateMethod|OtherMethod)|New(Family|Type)|Objectify)"
                ),
                0,
            )? {
                score += 0.7;
            }
            min1(score)
        }
        "GDScriptLexer" => {
            let mut score = 0.0;
            if search(t, r"func (_ready|_init|_input|_process|_unhandled_input)", 0)? {
                score += 0.8;
            }
            if search(t, r"(extends |class_name |onready |preload|load|setget|func [^_])", 0)? {
                score += 0.4;
            }
            if search(t, r"(var|const|enum|export|signal|tool)", 0)? {
                score += 0.2;
            }
            min1(score)
        }
        "GasLexer" => {
            if search(t, r"^\.(text|data|section)", M)? {
                1.0
            } else if search(t, r"^\.\w+", M)? {
                0.1
            } else {
                0.0
            }
        }
        "GenshiLexer" => {
            let mut rv = 0.0;
            if search(t, r"\$\{.*?\}", 0)? {
                rv += 0.2;
            }
            if search(t, r#"py:(.*?)=["\']"#, 0)? {
                rv += 0.2;
            }
            rv + an("XmlLexer", t)? - 0.01
        }
        "HtmlGenshiLexer" => {
            let mut rv = 0.0;
            if search(t, r"\$\{.*?\}", 0)? {
                rv += 0.2;
            }
            if search(t, r#"py:(.*?)=["\']"#, 0)? {
                rv += 0.2;
            }
            rv + an("HtmlLexer", t)? - 0.01
        }
        "GoogleSqlLexer" => {
            let n = split_ws(t)
                .into_iter()
                .filter(|w| GOOGLESQL_IDENTIFIERS.iter().any(|id| eq(w, id)))
                .count();
            0.001 * n as f64
        }
        "GroffLexer" => {
            if !sw(t, ".") {
                0.0
            } else if sw(t, r#".\""#) || sw(t, ".TH ") {
                1.0
            } else {
                let s = &t[1.min(t.len())..3.min(t.len())];
                if !s.is_empty() && s.iter().all(|c| uni::is_alnum(*c)) {
                    let c = *t.get(3).ok_or_else(|| Error::Index("string index out of range".into()))?;
                    if uni::is_space(c) {
                        0.9
                    } else {
                        0.0
                    }
                } else {
                    0.0
                }
            }
        }
        "GroovyLexer" => b(shebang_matches(t, "groovy")?),
        "HaxeLexer" => {
            let mut rv: f64 = 0.0;
            if search(t, r"\bimport\s+haxe\.", 0)? {
                rv = rv.max(0.2);
            }
            if search(t, r"\bStd\.", 0)? {
                rv = rv.max(0.1);
            }
            if search(t, r"\btrace\s*\(", 0)? {
                rv = rv.max(0.05);
            }
            rv
        }
        "HtmlDjangoLexer" => html_plus(an("DjangoLexer", t)?, t)?,
        "HtmlPhpLexer" => html_plus(an("PhpLexer", t)?, t)?,
        "HtmlSmartyLexer" => html_plus(an("SmartyLexer", t)?, t)?,
        "LassoHtmlLexer" => html_plus(an("LassoLexer", t)?, t)?,
        "RhtmlLexer" => html_plus(an("ErbLexer", t)?, t)?,
        "HtmlLexer" => {
            if html_doctype_matches(t)? {
                0.5
            } else {
                0.0
            }
        }
        "HttpLexer" => b(search(
            t,
            r"^([a-zA-Z][-_a-zA-Z]+)( +)([^ ]+)( +)(HTTP)(/)(1\.[01]|2(?:\.0)?|3)(\r?\n|\Z)",
            0,
        )? || search(
            t,
            r"^(HTTP)(/)(1\.[01]|2(?:\.0)?|3)( +)(\d{3})(?:( +)([^\r\n]*))?(\r?\n|\Z)",
            0,
        )?),
        "HyLexer" => {
            if has(t, "(import ") || has(t, "(defn ") {
                0.9
            } else {
                0.0
            }
        }
        "HybrisLexer" => {
            if search(t, r"\b(?:public|private)\s+method\b", 0)? {
                0.01
            } else {
                0.0
            }
        }
        "IDLLexer" => {
            let mut result = 0.0;
            if has(t, "endelse") {
                result += 0.2;
            }
            if has(t, "endswitch") {
                result += 0.01;
            }
            result
        }
        "Inform6Lexer" => {
            if search(t, r"\borigsource\b", I)? {
                0.05
            } else {
                0.0
            }
        }
        "IniLexer" => match find_from(t, &[0x0A], 0) {
            Some(npos) if npos >= 3 => {
                if t[0] == 0x5B && t[npos - 1] == 0x5D {
                    0.8
                } else {
                    0.0
                }
            }
            _ => 0.0,
        },
        "JagsLexer" => {
            if search(t, r"^\s*model\s*\{", M)? {
                if search(t, r"^\s*data\s*\{", M)? || search(t, r"^\s*var", M)? {
                    0.9
                } else {
                    0.3
                }
            } else {
                0.0
            }
        }
        "JasminLexer" => {
            let mut score = 0.0;
            if search(t, r"^\s*\.class\s", M)? {
                score += 0.5;
                if search(t, r"^\s*[a-z]+_[a-z]+\b", M)? {
                    score += 0.3;
                }
            }
            if search(
                t,
                concat!(
                    r"^\s*\.(attribute|bytecode|debug|deprecated|enclosing|",
                    r"inner|interface|limit|set|signature|stack)\b"
                ),
                M,
            )? {
                score += 0.6;
            }
            min1(score)
        }
        "JclLexer" => {
            let lines = split_char(t, 0x0A);
            if rmatch(lines[0], r"^//[a-z#$@][a-z0-9#$@]{0,7}\s+job(\s+.*)?$", I)? {
                1.0
            } else {
                0.0
            }
        }
        "JspLexer" => {
            let mut rv = an("JavaLexer", t)? - 0.01;
            if looks_like_xml(t)? {
                rv += 0.4;
            }
            if has(t, "<%") && has(t, "%>") {
                rv += 0.1;
            }
            rv
        }
        "JuliaLexer" => b(shebang_matches(t, "julia")?),
        "LassoCssLexer" => {
            let mut rv = an("LassoLexer", t)? - 0.05;
            if search(t, r"\w:[^;]{1,100};", 0)? {
                rv += 0.1;
            }
            if has(t, "padding:") {
                rv += 0.1;
            }
            rv
        }
        "LassoJavascriptLexer" => an("LassoLexer", t)? - 0.05,
        "LassoLexer" => {
            let mut rv = 0.0;
            if has(t, "bin/lasso9") {
                rv += 0.8;
            }
            if search(t, r"<\?lasso", I)? {
                rv += 0.4;
            }
            if search(t, r"local\(", I)? {
                rv += 0.4;
            }
            rv
        }
        "LassoXmlLexer" => xml_plus(an("LassoLexer", t)?, t)?,
        "XmlDjangoLexer" => xml_plus(an("DjangoLexer", t)?, t)?,
        "XmlErbLexer" => xml_plus(an("ErbLexer", t)?, t)?,
        "XmlPhpLexer" => xml_plus(an("PhpLexer", t)?, t)?,
        "XmlSmartyLexer" => xml_plus(an("SmartyLexer", t)?, t)?,
        "VelocityXmlLexer" => xml_plus(an("VelocityLexer", t)?, t)?,
        "Lean3Lexer" => {
            if search(t, r"^import [a-z]", M)? {
                0.1
            } else {
                0.0
            }
        }
        "Lean4Lexer" => {
            if search(t, r"^import [A-Z]", M)? {
                0.1
            } else {
                0.0
            }
        }
        "LimboLexer" => {
            if search(t, r"^implement \w+;", M)? {
                0.7
            } else {
                0.0
            }
        }
        "LogosLexer" => b(search(t, r"%(?:hook|ctor|init|c\()", 0)?),
        "LogtalkLexer" => {
            if has(t, ":- object(") || has(t, ":- protocol(") || has(t, ":- category(") {
                1.0
            } else if search(t, r"^:-\s[a-z]", M)? {
                0.9
            } else {
                0.0
            }
        }
        "MakefileLexer" => {
            if search(t, r"\$\([A-Z_]+\)", 0)? {
                0.1
            } else {
                0.0
            }
        }
        "MapleLexer" => {
            if has(t, ":=") {
                0.1
            } else {
                0.0
            }
        }
        "MasonLexer" => {
            if search(t, r"</%(class|doc|init)>", 0)? {
                1.0
            } else if search(t, r"<&.+&>", S)? {
                0.11
            } else {
                0.0
            }
        }
        "MatlabLexer" => {
            let first: &T = if rmatch(t, r"^\s*%", 0)? {
                &[]
            } else {
                splitlines(t).first().copied().unwrap_or(&[])
            };
            let first = strip_ws(first);
            if sw(first, "function") && !has(first, "{") {
                1.0
            } else if search(t, r"^\s*%", M)? || search(t, r"^!\w+", M)? {
                0.2
            } else {
                0.0
            }
        }
        "MaximaLexer" => {
            let mut strength = 0.0;
            if search(t, r"\$\s*$", M)? {
                strength += 0.05;
            }
            if has(t, ":=") {
                strength += 0.02;
            }
            strength
        }
        "Modula2Lexer" => {
            if !(has(t, "(*") && has(t, "*)") && has(t, ":=")) {
                0.0
            } else {
                let mut result = 0.0;
                if search(t, r"\bPROCEDURE\b", 0)? {
                    result += 0.6;
                }
                if search(t, r"\bFUNCTION\b", 0)? {
                    result = 0.0;
                }
                result
            }
        }
        "MojoLexer" => {
            if shebang_matches(t, "mojo?")? {
                1.0
            } else if has(head(t, 1000), "import ") {
                0.9
            } else {
                0.0
            }
        }
        "MySqlLexer" => {
            let backtick = count(t, r"`[a-zA-Z_]\w*`", 0)?;
            let bracket = count(t, r"\[[a-zA-Z_]\w*\]", 0)?;
            if backtick + bracket >= 1 && backtick >= 2 * bracket {
                0.5
            } else if backtick > bracket {
                0.2
            } else if backtick > 0 {
                0.1
            } else {
                0.0
            }
        }
        "NasmLexer" => {
            rmatch(t, "PROC", I)?;
            0.0
        }
        "NemerleLexer" => {
            if has(t, "@if") {
                0.1
            } else {
                0.0
            }
        }
        "NixLexer" => {
            let mut rv = 0.0;
            if search(t, r"import.+?<[^>]+>", 0)? {
                rv += 0.4;
            }
            if search(t, r"mkDerivation\s+(\(|\{|rec)", 0)? {
                rv += 0.4;
            }
            if search(t, r"=\s+mkIf\s+", 0)? {
                rv += 0.4;
            }
            if search(t, r"\{[a-zA-Z,\s]+\}:", 0)? {
                rv += 0.1;
            }
            rv
        }
        "NotmuchLexer" => b(sw(t, "\x0cmessage{")),
        "NumPyLexer" => {
            let lt = head(t, 1000);
            let a = shebang_matches(t, r"pythonw?(3(\.\d)?)?")? || has(lt, "import ");
            b(a && (has(lt, "import numpy") || has(lt, "from numpy import")))
        }
        "GeneratedObjectiveCVariant" => {
            if search(t, r"@(?:end|implementation|protocol)", 0)? {
                1.0
            } else if has(t, "@\"") {
                0.8
            } else if search(t, "@[0-9]+", 0)? {
                0.7
            } else if search(t, r"\[\s*[a-zA-Z_]\w*\s+(?:[a-zA-Z_]\w*\s*\]|(?:[a-zA-Z_]\w*)?:)", 0)? {
                0.8
            } else {
                0.0
            }
        }
        "ObjectiveJLexer" => b(search(t, r#"^\s*@import\s+[<"]"#, M)?),
        "OctaveLexer" => 0.0,
        "OpenEdgeLexer" => {
            let mut result = 0.0;
            for word in ["END.", "END PROCEDURE.", "ELSE DO:"] {
                if has(t, word) {
                    result += 0.05;
                }
            }
            result
        }
        "PawnLexer" => {
            if has(t, "tagof") {
                0.01
            } else {
                0.0
            }
        }
        "Perl6Lexer" => return perl6(t),
        "PerlLexer" => {
            if shebang_matches(t, "perl")? {
                1.0
            } else {
                let mut result = 0.0;
                if search(t, r"(?:my|our)\s+[$@%(]", 0)? {
                    result += 0.9;
                }
                if has(t, ":=") {
                    result /= 2.0;
                }
                result
            }
        }
        "PhpLexer" => {
            if shebang_matches(t, "php")? {
                1.0
            } else if search(t, r"<\?(?!xml)", 0)? {
                0.0 + 0.3
            } else {
                0.0
            }
        }
        "PovrayLexer" => {
            let mut result = 0.0;
            if has(t, "#version") {
                result += 0.05;
            }
            if has(t, "#declare") {
                result += 0.05;
            }
            if has(t, "camera") {
                result += 0.05;
            }
            if has(t, "light_source") {
                result += 0.1;
            }
            result
        }
        "Python2Lexer" => b(shebang_matches(t, r"pythonw?2(\.\d)?")?),
        "PythonLexer" => b(shebang_matches(t, r"pythonw?(3(\.\d)?)?")? || has(head(t, 1000), "import ")),
        "QBasicLexer" => {
            if has(t, "$DYNAMIC") || has(t, "$STATIC") {
                0.9
            } else {
                0.0
            }
        }
        "RagelCLexer" => b(has(t, "@LANG: c")),
        "RagelCppLexer" => b(has(t, "@LANG: c++")),
        "RagelDLexer" => b(has(t, "@LANG: d")),
        "RagelEmbeddedLexer" => b(has(t, "@LANG: indep")),
        "RagelJavaLexer" => b(has(t, "@LANG: java")),
        "RagelObjectiveCLexer" => b(has(t, "@LANG: objc")),
        "RagelRubyLexer" => b(has(t, "@LANG: ruby")),
        "RebolLexer" => {
            if rmatch(t, r"^\s*REBOL\s*\[", I)? {
                1.0
            } else if search(t, r"\s*REBOL\s*\[", I)? {
                0.5
            } else {
                0.0
            }
        }
        "RegeditLexer" => b(sw(t, "Windows Registry Editor")),
        "ResourceLexer" => b(sw(t, "root:table")),
        "RexxLexer" => {
            if search(t, r"/\*\**\s*rexx", I)? {
                1.0
            } else if sw(t, "/*") {
                let lower_text = lower(t);
                let mut weights = Vec::new();
                for (pattern, weight) in [
                    (r"^\s*address\s+command\b", 0.2),
                    (r"^\s*address\s+", 0.05),
                    (r"^\s*do\s+while\b", 0.1),
                    (r"\belse\s+do\s*$", 0.1),
                    (r"^\s*if\b.+\bthen\s+do\s*$", 0.1),
                    (r"^\s*([a-z_]\w*)(\s*)(:)(\s*)(procedure)\b", 0.5),
                    (r"^\s*parse\s+(upper\s+)?(arg|value)\b", 0.2),
                ] {
                    if search(&lower_text, pattern, M)? {
                        weights.push(weight);
                    }
                }
                min1(py_sum(&weights) + 0.01)
            } else {
                0.0
            }
        }
        "RocqLexer" => b(has(t, "Qed") && has(t, "Proof")),
        "RslLexer" => b(search(t, r"scheme\s*.*?=\s*class\s*type", I)?),
        "RstLexer" => {
            if head(t, 2) == &cps("..")[..] && head(&t[2.min(t.len())..], 1) != &[0x2E] {
                0.3
            } else {
                let p1 = find_from(t, &[0x0A], 0).map_or(-1, |p| p as isize);
                let p2 = find_from(t, &[0x0A], (p1 + 1) as usize).map_or(-1, |p| p as isize);
                if p2 > -1 && p1 * 2 + 1 == p2 {
                    let c = t[(p1 + 1) as usize];
                    if (c == 0x2D || c == 0x3D) && c == t[(p2 - 1) as usize] {
                        0.5
                    } else {
                        0.0
                    }
                } else {
                    0.0
                }
            }
        }
        "RubyLexer" => b(shebang_matches(t, r"ruby(1\.\d)?")?),
        "SLexer" => {
            if search(t, r"[a-z0-9_\])\s]<-(?!-)", 0)? {
                0.11
            } else {
                0.0
            }
        }
        "ScdocLexer" => {
            let mut result = 0.0;
            if has(t, "*") {
                result += 0.01;
            }
            if has(t, "_") {
                result += 0.01;
            }
            let first = match find_from(t, &[0x0A], 0) {
                Some(k) => &t[..k],
                None => t,
            };
            if search(first, r#"^.*\([1-7]\)( "[^"]+"){0,2}$"#, 0)? {
                result += 0.5;
            }
            result
        }
        "ScilabLexer" => {
            let mut score = 0.0;
            if search(t, r"^\s*//", 0)? {
                score += 0.1;
            }
            if search(t, r"^\s*/\*", 0)? {
                score += 0.1;
            }
            min1(score)
        }
        "SingularityLexer" => {
            let mut result = 0.0;
            if search(t, r"\b(?:osversion|includecmd|mirrorurl)\b", I)? {
                result += 0.5;
            }
            if search(
                t,
                r"(%(?:pre|post|setup|environment|help|labels|test|runscript|files|startscript))(\s*)",
                0,
            )? {
                result += 0.49;
            }
            result
        }
        "SmaliLexer" => {
            let mut score = 0.0;
            if search(t, r"^\s*\.class\s", M)? {
                score += 0.5;
                if search(
                    t,
                    concat!(
                        r"\b((check-cast|instance-of|throw-verification-error",
                        r")\b|(-to|add|[ais]get|[ais]put|and|cmpl|const|div|",
                        r"if|invoke|move|mul|neg|not|or|rem|return|rsub|shl|",
                        r"shr|sub|ushr)[-/])|{|}"
                    ),
                    M,
                )? {
                    score += 0.3;
                }
            }
            if search(
                t,
                concat!(
                    r"(\.(catchall|epilogue|restart local|prologue)|",
                    r"\b(array-data|class-change-error|declared-synchronized|",
                    r"(field|inline|vtable)@0x[0-9a-fA-F]|generic-error|",
                    r"illegal-class-access|illegal-field-access|",
                    r"illegal-method-access|instantiation-error|no-error|",
                    r"no-such-class|no-such-field|no-such-method|",
                    r"packed-switch|sparse-switch))\b"
                ),
                M,
            )? {
                score += 0.6;
            }
            score
        }
        "SmartyLexer" => {
            let mut rv = 0.0;
            if search(t, r"\{if\s+[^{}]*\}", 0)? && has(t, "{/if}") {
                rv += 0.15;
            }
            if search(t, r"\{include\s+file=[^{}]*\}", 0)? {
                rv += 0.15;
            }
            if search(t, r"\{foreach\s+[^{}]*\}", 0)? && has(t, "{/foreach}") {
                rv += 0.15;
            }
            if search(t, r"\{\$[^{}]*\}", 0)? {
                rv += 0.01;
            }
            rv
        }
        "SourcesListLexer" => {
            let mut rv = 0.0;
            for line in splitlines(t) {
                let line = strip_ws(line);
                if sw(line, "deb ") || sw(line, "deb-src ") {
                    rv = 1.0;
                    break;
                }
            }
            rv
        }
        "SqlJinjaLexer" => {
            let mut rv = 0.0;
            if search(t, r"\{\{\s*ref\(.*\)\s*\}\}", 0)? {
                rv += 0.4;
            }
            if search(t, r"\{\{\s*source\(.*\)\s*\}\}", 0)? {
                rv += 0.25;
            }
            if search(t, r"\{%-?\s*macro \w+\(.*\)\s*-?%\}", 0)? {
                rv += 0.15;
            }
            rv
        }
        "SspLexer" => {
            let mut rv = 0.0;
            if search(t, r"val \w+\s*:", 0)? {
                rv += 0.6;
            }
            if looks_like_xml(t)? {
                rv += 0.2;
            }
            if has(t, "<%") && has(t, "%>") {
                rv += 0.1;
            }
            rv
        }
        "StanLexer" => {
            if search(t, r"^\s*parameters\s*\{", M)? {
                1.0
            } else {
                0.0
            }
        }
        "SuperColliderLexer" => {
            if has(t, "SinOsc") || has(t, "thisFunctionDef") {
                0.1
            } else {
                0.0
            }
        }
        "SwigLexer" => {
            let mut rv = 0.0;
            for m in rx(r"^\s*(%[a-z_][a-z0-9_]*)", M)?.find_iter(t) {
                let g = m.group(1).unwrap_or(&[]);
                if SWIG_DIRECTIVES.iter().any(|d| eq(g, d)) {
                    rv = 0.98;
                    break;
                }
                rv = 0.91;
            }
            rv
        }
        "SystemdLexer" => {
            if sw(t, "[Unit]") {
                1.0
            } else if search(head(t, 500), r"^\[Unit\][ \t]*$", M)? {
                0.9
            } else {
                0.0
            }
        }
        "Tads3Lexer" => {
            let mut result = 0.0;
            if has(t, "__TADS") || has(t, "GameMainDef") {
                result += 0.2;
            }
            if has(t, "versionInfo") && has(t, "IFID") {
                result += 0.1;
            }
            result
        }
        "TalLexer" => b(has(head(t, 500), "|0100")),
        "TasmLexer" => b(rmatch(t, "PROC", I)?),
        "TclLexer" => b(shebang_matches(t, "(tcl)")?),
        "TeaTemplateLexer" => {
            let mut rv = an("TeaLangLexer", t)? - 0.01;
            if looks_like_xml(t)? {
                rv += 0.4;
            }
            if has(t, "<%") && has(t, "%>") {
                rv += 0.1;
            }
            rv
        }
        "TeraTermLexer" => {
            if search(t, TERATERM_COMMANDS, 0)? {
                0.01
            } else {
                0.0
            }
        }
        "TexLexer" => b([r"\documentclass", r"\input", r"\documentstyle", r"\relax"].iter().any(|s| sw(t, s))),
        "TextLexer" => data().class("TextLexer").map_or(0.01, |c| c.priority),
        "TransactSqlLexer" => {
            if search(t, r"\bdeclare\s+@", I)? {
                1.0
            } else {
                let mut rating = 0.0;
                let backtick = count(t, r"`[a-zA-Z_]\w*`", 0)?;
                let bracket = count(t, r"\[[a-zA-Z_]\w*\]", 0)?;
                if backtick + bracket >= 1 && bracket >= 2 * backtick {
                    rating += 0.5;
                } else if bracket > backtick {
                    rating += 0.2;
                } else if bracket > 0 {
                    rating += 0.1;
                }
                if search(t, r"@[a-zA-Z_]\w*\b", 0)? {
                    rating += 0.1;
                }
                if search(t, r"\bgo\b", I)? {
                    rating += 0.1;
                }
                rating
            }
        }
        "TurtleLexer" => {
            let mut rv = 0.0;
            for p in [r"^\s*@base ", r"^\s*BASE ", r"^\s*@prefix ", r"^\s*PREFIX "] {
                if search(t, p, 0)? {
                    rv = 0.80;
                    break;
                }
            }
            rv
        }
        "UcodeLexer" => {
            let mut result = 0.0;
            if has(t, "endsuspend") {
                result += 0.1;
            }
            if has(t, "endrepeat") {
                result += 0.1;
            }
            if has(t, ":=") {
                result += 0.01;
            }
            if has(t, "procedure") && has(t, "end") {
                result += 0.01;
            }
            if has(t, r"\self") && has(t, "/self") {
                result += 0.5;
            }
            result
        }
        "UrbiscriptLexer" => {
            let mut result = 0.0;
            if has(t, "freezeif") {
                result += 0.05;
            }
            if has(t, "waituntil") {
                result += 0.05;
            }
            result
        }
        "VCLLexer" => {
            if sw(t, "vcl 4.0;") {
                1.0
            } else if has(head(t, 1000), "\nvcl 4.0;") {
                0.9
            } else {
                0.0
            }
        }
        "VCLSnippetLexer" => 0.0,
        "VbNetAspxLexer" => {
            if search(t, r#"Page\s*Language="Vb""#, I)? {
                0.2
            } else if search(t, r#"script[^>]+language=["\']vb"#, I)? {
                0.15
            } else {
                0.0
            }
        }
        "VbNetLexer" => {
            if search(t, r"^\s*(#If|Module|Namespace)", M)? {
                0.5
            } else {
                0.0
            }
        }
        "VelocityLexer" => {
            let mut rv = 0.0;
            if search(t, r"#\{?macro\}?\(.*?\).*?#\{?end\}?", S)? {
                rv += 0.25;
            }
            if search(t, r"#\{?if\}?\(.+?\).*?#\{?end\}?", S)? {
                rv += 0.15;
            }
            if search(t, r"#\{?foreach\}?\(.+?\).*?#\{?end\}?", S)? {
                rv += 0.15;
            }
            if search(t, r"\$!?\{?[a-zA-Z_]\w*(\([^)]*\))?(\.\w+(\([^)]*\))?)*\}?", 0)? {
                rv += 0.01;
            }
            rv
        }
        "VerilogLexer" => {
            let mut result = 0.0;
            for word in ["reg", "wire", "assign"] {
                if has(t, word) {
                    result += 0.1;
                }
            }
            result
        }
        "VisualPrologGrammarLexer" => {
            if search(t, r"^\s*(end\s+grammar|(nonterminals|startsymbols|terminals|rules|precedence)\s*$)", 0)? {
                0.98
            } else {
                0.0
            }
        }
        "VisualPrologLexer" => {
            if search(
                t,
                r"^\s*(end\s+(interface|class|implement)|(clauses|predicates|domains|facts|constants|properties)\s*$)",
                0,
            )? {
                0.98
            } else {
                0.0
            }
        }
        "WoWTocLexer" => {
            let mut result = 0.0;
            let m = rx(r"(?i)^(##)( *)(Interface)( *)(:)( *)(.*?)( *)$", 0)?.search(t, 0, t.len());
            if let Some(m) = m {
                if rmatch(m.group(7).unwrap_or(&[]), r"(\d+)(\d{2})(\d{2})", 0)? {
                    result += 0.8;
                }
            }
            let folded = casefold(t);
            if has(&folded, ".lua") {
                result += 0.1;
            }
            if has(&folded, ".xml") {
                result += 0.05;
            }
            result
        }
        "XmlLexer" => {
            if looks_like_xml(t)? {
                0.45
            } else {
                0.0
            }
        }
        "XsltLexer" => {
            if looks_like_xml(t)? && has(t, "<xsl") {
                0.8
            } else {
                0.0
            }
        }
        _ => return Err(Error::NotImplemented(format!("analyse_text of {} is not ported", owner))),
    })
}

/// `rv = Other.analyse_text(text) - 0.01; if html_doctype_matches(text): rv += 0.5`
fn html_plus(other: f64, text: &T) -> Result<f64> {
    let mut rv = other - 0.01;
    if html_doctype_matches(text)? {
        rv += 0.5;
    }
    Ok(rv)
}

/// `rv = Other.analyse_text(text) - 0.01; if looks_like_xml(text): rv += 0.4`
fn xml_plus(other: f64, text: &T) -> Result<f64> {
    let mut rv = other - 0.01;
    if looks_like_xml(text)? {
        rv += 0.4;
    }
    Ok(rv)
}

/// `EasytrieveLexer.analyse_text`
fn easytrieve(text: &T) -> Result<f64> {
    let mut result = 0.0;
    let lines = split_char(text, 0x0A);
    let mut has_end_proc = false;
    let mut has_header_comment = false;
    let mut has_file = false;
    let mut has_job = false;
    let mut has_proc = false;
    let mut has_parm = false;
    let mut has_report = false;
    let is_empty = |line: &T| strip_ws(line).is_empty();
    let mut first = 0;
    while first < lines.len() && (is_empty(lines[first]) || rmatch(lines[first], r"^\s*\*", 0)?) {
        if !is_empty(lines[first]) {
            has_header_comment = true;
        }
        first += 1;
    }
    let lines = &lines[first..];
    let Some(head_line) = lines.first() else {
        return Err(Error::Index("list index out of range".into()));
    };
    if rmatch(head_line, r"^\s*MACRO", 0)? {
        result = 0.4;
        if has_header_comment {
            result += 0.4;
        }
    } else {
        for line in lines {
            let words = split_ws(line);
            if words.len() >= 2 {
                let fw = words[0];
                if !has_report {
                    if !has_job {
                        if !has_file {
                            if !has_parm && eq(fw, "PARM") {
                                has_parm = true;
                            }
                            if eq(fw, "FILE") {
                                has_file = true;
                            }
                        }
                        if eq(fw, "JOB") {
                            has_job = true;
                        }
                    } else if eq(fw, "PROC") {
                        has_proc = true;
                    } else if eq(fw, "END-PROC") {
                        has_end_proc = true;
                    } else if eq(fw, "REPORT") {
                        has_report = true;
                    }
                }
            }
        }
        if has_job && (has_proc == has_end_proc) {
            if has_header_comment {
                result += 0.1;
            }
            if has_parm {
                if has_proc {
                    result += 0.8;
                } else {
                    result += 0.5;
                }
            } else {
                result += 0.11;
                if has_parm {
                    result += 0.2;
                }
                if has_file {
                    result += 0.01;
                }
                if has_report {
                    result += 0.01;
                }
            }
        }
    }
    if !(0.0..=1.0).contains(&result) {
        return Err(Error::Value("AssertionError".into()));
    }
    Ok(result)
}

/// `Perl6Lexer.analyse_text`
fn perl6(text: &T) -> Result<f64> {
    let mut lines: Vec<&T> = Vec::new();
    let mut in_pod = false;
    for line in splitlines(text) {
        if rmatch(line, r"^=(?:end|cut)", 0)? {
            in_pod = false;
        } else if rmatch(line, r"^=\w+", 0)? {
            in_pod = true;
        } else if !in_pod {
            lines.push(line);
        }
    }
    let joined: Vec<u32> = lines.join(&0x0A);
    if shebang_matches(&joined, "perl6|rakudo|niecza|pugs")? {
        return Ok(1.0);
    }
    let mut saw_perl_decl = false;
    let mut rating = 0.0;
    if search(&joined, r"(?:my|our|has)\s+(?:['\w:-]+\s+)?[$@%&(]", 0)? {
        rating = 0.8;
        saw_perl_decl = true;
    }
    let class_re = rx(r"^\s*(?:(?P<scope>my|our)\s+)?(?:module|class|role|enum|grammar)", 0)?;
    for line in &lines {
        let line = match line.iter().position(|c| *c == 0x23) {
            Some(k) => &line[..k],
            None => line,
        };
        if rmatch(line, r"^\s*$", 0)? {
            continue;
        }
        if rmatch(line, r"^\s*(?:use\s+)?v6(?:\.\d(?:\.\d)?)?;", 0)? {
            return Ok(1.0);
        }
        if let Some(m) = class_re.match_at(line, 0, line.len()) {
            if saw_perl_decl || m.span(1).is_some() {
                return Ok(1.0);
            }
            rating = 0.05;
            continue;
        }
        break;
    }
    if has(&joined, ":=") {
        rating /= 2.0;
    }
    Ok(rating)
}

const SWIG_DIRECTIVES: &[&str] = &[
    "%apply", "%arg", "%attribute", "%bang", "%begin", "%callback", "%catches", "%clear", "%constant",
    "%copyctor", "%csconst", "%csconstvalue", "%csenum", "%csmethodmodifiers", "%csnothrowexception",
    "%default", "%defaultctor", "%defaultdtor", "%define", "%defined", "%delete", "%delobject",
    "%descriptor", "%director", "%enddef", "%exception", "%exceptionclass", "%exceptionvar", "%extend",
    "%extend_smart_pointer", "%feature", "%fragment", "%fragments", "%header", "%ifcplusplus", "%ignore",
    "%ignorewarn", "%immutable", "%implicit", "%implicitconv", "%import", "%include", "%init", "%inline",
    "%insert", "%javaconst", "%javaconstvalue", "%javaenum", "%javaexception", "%javamethodmodifiers",
    "%kwargs", "%luacode", "%module", "%mutable", "%naturalvar", "%nestedworkaround", "%newobject",
    "%nspace", "%perlcode", "%pragma", "%pythonabc", "%pythonappend", "%pythoncallback", "%pythoncode",
    "%pythondynamic", "%pythonmaybecall", "%pythonnondynamic", "%pythonprepend", "%refobject", "%rename",
    "%shadow", "%shared_ptr", "%sizeof", "%template", "%trackobjects", "%typecheck", "%typemap", "%types",
    "%unrefobject", "%varargs", "%warn", "%warnfilter",
];

const TERATERM_COMMANDS: &str = concat!(
    r"(?i)\b(basename|beep|bplusrecv|bplussend|break|bringupbox|callmenu|changedir|checksum16|",
    r"checksum16file|checksum32|checksum32file|checksum8|checksum8file|clearscreen|clipb2var|",
    r"closesbox|closett|code2str|connect|continue|crc16|crc16file|crc32|crc32file|cygconnect|",
    r"delpassword|delpassword2|dirname|dirnamebox|disconnect|dispstr|do|else|elseif|enablekeyb|",
    r"end|endif|enduntil|endwhile|exec|execcmnd|exit|expandenv|fileclose|fileconcat|filecopy|",
    r"filecreate|filedelete|filelock|filemarkptr|filenamebox|fileopen|fileread|filereadln|",
    r"filerename|filesearch|fileseek|fileseekback|filestat|filestrseek|filestrseek2|filetruncate|",
    r"fileunlock|filewrite|filewriteln|findclose|findfirst|findnext|flushrecv|foldercreate|",
    r"folderdelete|foldersearch|for|getdate|getdir|getenv|getfileattr|gethostname|getipv4addr|",
    r"getipv6addr|getmodemstatus|getpassword|getpassword2|getspecialfolder|gettime|gettitle|",
    r"getttdir|getttpos|getver|if|ifdefined|include|inputbox|int2str|intdim|ispassword|",
    r"ispassword2|kmtfinish|kmtget|kmtrecv|kmtsend|listbox|loadkeymap|logautoclosemode|logclose|",
    r"loginfo|logopen|logpause|logrotate|logstart|logwrite|loop|makepath|messagebox|mpause|next|",
    r"passwordbox|pause|quickvanrecv|quickvansend|random|recvfilerecvln|regexoption|restoresetup|",
    r"return|rotateleft|rotateright|scprecv|scpsend|send|sendbinary|sendbreak|sendbroadcast|",
    r"sendfile|sendkcode|sendln|sendlnbroadcast|sendlnmulticast|sendmulticast|sendtext|setbaud|",
    r"setdate|setdebug|setdir|setdlgpos|setdtr|setecho|setenv|setexitcode|setfileattr|setflowctrl|",
    r"setmulticastname|setpassword|setpassword2|setrts|",
    r"setserialdelaycharsetserialdelaylinesetspeed|setsync|settime|settitle|show|showtt|sprintf|",
    r"sprintf2|statusbox|str2code|str2int|strcompare|strconcat|strcopy|strdim|strinsert|strjoin|",
    r"strlen|strmatch|strremove|strreplace|strscan|strspecial|strsplit|strtrim|testlink|then|",
    r"tolower|toupper|unlink|until|uptime|var2clipb|wait|wait4all|waitevent|waitln|waitn|",
    r"waitrecv|waitregex|while|xmodemrecv|xmodemsend|yesnobox|ymodemrecv|ymodemsend|zmodemrecv|",
    r"zmodemsend)\b"
);

/// `pygments.lexers.sql.googlesql_identifiers`
const GOOGLESQL_IDENTIFIERS: &[&str] = &[
    "ABS", "ACOS", "ACOSH", "AEAD.DECRYPT_BYTES", "AEAD.DECRYPT_STRING", "AEAD.ENCRYPT",
    "AEAD.ENVELOPE_DECRYPT_BYTES", "AEAD.ENVELOPE_DECRYPT_STRING", "AEAD.ENVELOPE_ENCRYPT",
    "ALL_DIFFERENT", "ANON_AVG", "ANON_COUNT", "ANON_COUNT", "ANON_PERCENTILE_CONT",
    "ANON_QUANTILES", "ANON_STDDEV_POP", "ANON_SUM", "ANON_VAR_POP", "ANY_VALUE",
    "APPROX_COSINE_DISTANCE", "APPROX_COUNT_DISTINCT", "APPROX_DOT_PRODUCT",
    "APPROX_EUCLIDEAN_DISTANCE", "APPROX_QUANTILES", "APPROX_TOP_COUNT", "APPROX_TOP_SUM",
    "ARRAY[KEY()]", "ARRAY[SAFE_KEY()]", "ARRAY_AGG", "ARRAY_AVG", "ARRAY_CONCAT",
    "ARRAY_CONCAT_AGG", "ARRAY_FILTER", "ARRAY_FIND", "ARRAY_FIND_ALL", "ARRAY_FIRST",
    "ARRAY_FIRST_N", "ARRAY_INCLUDES", "ARRAY_INCLUDES_ALL", "ARRAY_INCLUDES_ANY",
    "ARRAY_IS_DISTINCT", "ARRAY_LAST", "ARRAY_LAST_N", "ARRAY_LENGTH", "ARRAY_MAX", "ARRAY_MIN",
    "ARRAY_OFFSET", "ARRAY_OFFSETS", "ARRAY_REMOVE_FIRST_N", "ARRAY_REMOVE_LAST_N",
    "ARRAY_REVERSE", "ARRAY_SLICE", "ARRAY_SUM", "ARRAY_TO_STRING", "ARRAY_TRANSFORM", "ARRAY_ZIP",
    "ASCII", "ASIN", "ASINH", "ATAN", "ATAN2", "ATANH", "AVG", "BIT_AND", "BIT_COUNT", "BIT_OR",
    "BIT_XOR", "BOOL", "BOOL_ARRAY", "BYTE_LENGTH", "CASE", "CAST", "CBRT", "CEIL", "CEILING",
    "CHARACTER_LENGTH", "CHAR_LENGTH", "CHR", "COALESCE", "CODE_POINTS_TO_BYTES",
    "CODE_POINTS_TO_STRING", "COLLATE", "CONCAT", "CORR", "COS", "COSH", "COSINE_DISTANCE", "COT",
    "COTH", "COUNT", "COUNT(*)", "COUNTIF", "COVAR_POP", "COVAR_SAMP", "CSC", "CSCH", "CUME_DIST",
    "CURRENT_DATE", "CURRENT_DATETIME", "CURRENT_TIME", "CURRENT_TIMESTAMP", "D3A_COUNT.EXTRACT",
    "D3A_COUNT.INIT", "D3A_COUNT.MERGE", "D3A_COUNT.MERGE_PARTIAL", "D3A_COUNT.TO_HLL", "DATE",
    "DATETIME", "DATETIME_ADD", "DATETIME_BUCKET", "DATETIME_DIFF", "DATETIME_SUB",
    "DATETIME_TRUNC", "DATE_ADD", "DATE_BUCKET", "DATE_DIFF", "DATE_FROM_UNIX_DATE", "DATE_SUB",
    "DATE_TRUNC", "DENSE_RANK", "DESTINATION_NODE_ID", "DETERMINISTIC_DECRYPT_BYTES",
    "DETERMINISTIC_DECRYPT_STRING", "DETERMINISTIC_ENCRYPT", "DIV", "DOT_PRODUCT", "EDGES",
    "EDIT_DISTANCE", "ELEMENTWISE_AVG", "ELEMENTWISE_SUM", "ELEMENT_DEFINITION_NAME", "ELEMENT_ID",
    "ENDS_WITH", "ENUM_VALUE_DESCRIPTOR_PROTO", "ERROR", "EUCLIDEAN_DISTANCE", "EXP", "EXTRACT",
    "EXTRACT_FOR_DP_APPROX_COUNT_DISTINCT", "FARM_FINGERPRINT", "FILTER_FIELDS", "FIRST_VALUE",
    "FLATTEN", "FLOAT32", "FLOAT32_ARRAY", "FLOAT64", "FLOAT64_ARRAY", "FLOOR", "FORMAT",
    "FORMAT_DATE", "FORMAT_DATETIME", "FORMAT_TIME", "FORMAT_TIMESTAMP", "FROM_BASE32",
    "FROM_BASE64", "FROM_HEX", "GENERATE_ARRAY", "GENERATE_DATE_ARRAY", "GENERATE_RANGE_ARRAY",
    "GENERATE_TIMESTAMP_ARRAY", "GENERATE_UUID", "GREATEST", "GROUPING", "HLL_COUNT.EXTRACT",
    "HLL_COUNT.INIT", "HLL_COUNT.MERGE", "HLL_COUNT.MERGE_PARTIAL", "IEEE_DIVIDE", "IF", "IFERROR",
    "IFNULL", "IN UNNEST", "INITCAP", "INIT_FOR_DP_APPROX_COUNT_DISTINCT", "INSTR", "INT64",
    "INT64_ARRAY", "IS DESTINATION OF", "IS DISTINCT FROM", "IS NOT DISTINCT FROM", "IS SOURCE OF",
    "ISERROR", "IS_ACYCLIC", "IS_INF", "IS_NAN", "IS_SIMPLE", "IS_TRAIL", "JSON_ARRAY",
    "JSON_ARRAY_APPEND", "JSON_ARRAY_INSERT", "JSON_CONTAINS", "JSON_EXTRACT",
    "JSON_EXTRACT_ARRAY", "JSON_EXTRACT_SCALAR", "JSON_EXTRACT_STRING_ARRAY", "JSON_KEYS",
    "JSON_OBJECT", "JSON_QUERY", "JSON_QUERY_ARRAY", "JSON_REMOVE", "JSON_SET", "JSON_STRIP_NULLS",
    "JSON_TYPE", "JSON_VALUE", "JSON_VALUE_ARRAY", "JUSTIFY_DAYS", "JUSTIFY_HOURS",
    "JUSTIFY_INTERVAL", "KEYS.ADD_KEY_FROM_RAW_BYTES", "KEYS.KEYSET_CHAIN",
    "KEYS.KEYSET_FROM_JSON", "KEYS.KEYSET_LENGTH", "KEYS.KEYSET_TO_JSON", "KEYS.NEW_KEYSET",
    "KEYS.NEW_WRAPPED_KEYSET", "KEYS.REWRAP_KEYSET", "KEYS.ROTATE_KEYSET",
    "KEYS.ROTATE_WRAPPED_KEYSET", "KLL_QUANTILES.EXTRACT_FLOAT64", "KLL_QUANTILES.EXTRACT_INT64",
    "KLL_QUANTILES.EXTRACT_POINT_FLOAT64", "KLL_QUANTILES.EXTRACT_POINT_INT64",
    "KLL_QUANTILES.INIT_FLOAT64", "KLL_QUANTILES.INIT_INT64", "KLL_QUANTILES.MERGE_FLOAT64",
    "KLL_QUANTILES.MERGE_INT64", "KLL_QUANTILES.MERGE_PARTIAL",
    "KLL_QUANTILES.MERGE_POINT_FLOAT64", "KLL_QUANTILES.MERGE_POINT_INT64", "L1_NORM", "L2_NORM",
    "LABELS", "LAG", "LAST_DAY", "LAST_VALUE", "LAX_BOOL", "LAX_BOOL_ARRAY", "LAX_FLOAT32",
    "LAX_FLOAT32_ARRAY", "LAX_FLOAT64", "LAX_FLOAT64_ARRAY", "LAX_INT64", "LAX_INT64_ARRAY",
    "LAX_STRING", "LAX_STRING_ARRAY", "LEAD", "LEAST", "LEFT", "LENGTH", "LIKE ALL",
    "LIKE ALL UNNEST", "LIKE ANY", "LIKE ANY UNNEST", "LN", "LOG", "LOG10", "LOGICAL_AND",
    "LOGICAL_OR", "LOWER", "LPAD", "LTRIM", "MAKE_INTERVAL", "MANHATTAN_DISTANCE",
    "MAP_CARDINALITY", "MAP_CONTAINS_KEY", "MAP_DELETE", "MAP_EMPTY", "MAP_ENTRIES_SORTED",
    "MAP_ENTRIES_UNSORTED", "MAP_FILTER", "MAP_FROM_ARRAY", "MAP_GET", "MAP_INSERT",
    "MAP_INSERT_OR_REPLACE", "MAP_KEYS_SORTED", "MAP_KEYS_UNSORTED", "MAP_REPLACE",
    "MAP_VALUES_SORTED", "MAP_VALUES_SORTED_BY_KEY", "MAP_VALUES_UNSORTED", "MAX", "MD5",
    "MERGE_PARTIAL_FOR_DP_APPROX_COUNT_DISTINCT", "MIN", "MOD", "NET.HOST", "NET.IPV4_FROM_INT64",
    "NET.IPV4_TO_INT64", "NET.IP_FROM_STRING", "NET.IP_NET_MASK", "NET.IP_TO_STRING",
    "NET.IP_TRUNC", "NET.PUBLIC_SUFFIX", "NET.REG_DOMAIN", "NET.SAFE_IP_FROM_STRING", "NEW_UUID",
    "NODES", "NORMALIZE", "NORMALIZE_AND_CASEFOLD", "NOT LIKE ALL", "NOT LIKE ALL UNNEST",
    "NOT LIKE ANY", "NOT LIKE ANY UNNEST", "NTH_VALUE", "NTILE", "NULLIF", "NULLIFERROR",
    "NULLIFZERO", "OCTET_LENGTH", "OFFSET", "ORDINAL", "PARSE_BIGNUMERIC", "PARSE_DATE",
    "PARSE_DATETIME", "PARSE_JSON", "PARSE_NUMERIC", "PARSE_TIME", "PARSE_TIMESTAMP", "PATH",
    "PATH_FIRST", "PATH_LAST", "PATH_LENGTH", "PERCENTILE_CONT", "PERCENTILE_DISC", "PERCENT_RANK",
    "PI", "PIVOT", "PI_BIGNUMERIC", "PI_NUMERIC", "POW", "POWER", "PROPERTY_EXISTS",
    "PROPERTY_NAMES", "PROTO_MAP_CONTAINS_KEY", "PROTO_MODIFY_MAP", "RAND", "RANGE",
    "RANGE_BUCKET", "RANGE_CONTAINS", "RANGE_END", "RANGE_INTERSECT", "RANGE_IS_END_UNBOUNDED",
    "RANGE_IS_START_UNBOUNDED", "RANGE_OVERLAPS", "RANGE_START", "RANK", "REGEXP_CONTAINS",
    "REGEXP_EXTRACT", "REGEXP_EXTRACT_ALL", "REGEXP_INSTR", "REGEXP_REPLACE", "REGEXP_SUBSTR",
    "REPEAT", "REPLACE", "REVERSE", "RIGHT", "ROUND", "ROW_NUMBER", "RPAD", "RTRIM",
    "S2_CELLIDFROMPOINT", "S2_COVERINGCELLIDS", "SAFE_ADD", "SAFE_CONVERT_BYTES_TO_STRING",
    "SAFE_DIVIDE", "SAFE_MULTIPLY", "SAFE_NEGATE", "SAFE_OFFSET", "SAFE_ORDINAL", "SAFE_SUBTRACT",
    "SAFE_TO_JSON", "SAME", "SEC", "SECH", "SESSION_USER", "SHA1", "SHA256", "SHA512", "SIGN",
    "SIN", "SINH", "SOUNDEX", "SOURCE_NODE_ID", "SPLIT", "SPLIT_SUBSTR", "SQRT", "STARTS_WITH",
    "STDDEV", "STDDEV_POP", "STDDEV_SAMP", "STRING", "STRING_AGG", "STRING_ARRAY", "STRPOS",
    "ST_ANGLE", "ST_AREA", "ST_ASBINARY", "ST_ASGEOJSON", "ST_ASKML", "ST_ASTEXT", "ST_AZIMUTH",
    "ST_BOUNDARY", "ST_BOUNDINGBOX", "ST_BUFFER", "ST_BUFFERWITHTOLERANCE", "ST_CENTROID",
    "ST_CENTROID_AGG", "ST_CLOSESTPOINT", "ST_CLUSTERDBSCAN", "ST_CONTAINS", "ST_CONVEXHULL",
    "ST_COVEREDBY", "ST_COVERS", "ST_DIFFERENCE", "ST_DIMENSION", "ST_DISJOINT", "ST_DISTANCE",
    "ST_DUMP", "ST_DUMPPOINTS", "ST_DWITHIN", "ST_ENDPOINT", "ST_EQUALS", "ST_EXTENT",
    "ST_EXTERIORRING", "ST_GEOGFROM", "ST_GEOGFROMGEOJSON", "ST_GEOGFROMKML", "ST_GEOGFROMTEXT",
    "ST_GEOGFROMWKB", "ST_GEOGPOINT", "ST_GEOGPOINTFROMGEOHASH", "ST_GEOHASH", "ST_GEOMETRYTYPE",
    "ST_HAUSDORFFDISTANCE", "ST_HAUSDORFFDWITHIN", "ST_INTERIORRINGS", "ST_INTERSECTION",
    "ST_INTERSECTS", "ST_INTERSECTSBOX", "ST_ISCLOSED", "ST_ISCOLLECTION", "ST_ISEMPTY",
    "ST_ISRING", "ST_LENGTH", "ST_LINEINTERPOLATEPOINT", "ST_LINELOCATEPOINT", "ST_LINESUBSTRING",
    "ST_MAKELINE", "ST_MAKEPOLYGON", "ST_MAKEPOLYGONORIENTED", "ST_MAXDISTANCE",
    "ST_NEAREST_NEIGHBORS", "ST_NPOINTS", "ST_NUMGEOMETRIES", "ST_NUMPOINTS", "ST_PERIMETER",
    "ST_POINTN", "ST_SIMPLIFY", "ST_SNAPTOGRID", "ST_STARTPOINT", "ST_TOUCHES", "ST_UNARYUNION",
    "ST_UNION", "ST_UNION_AGG", "ST_WITHIN", "ST_X", "ST_Y", "SUBSTR", "SUBSTRING", "SUM", "TAN",
    "TANH", "TIME", "TIMESTAMP", "TIMESTAMP_ADD", "TIMESTAMP_BUCKET", "TIMESTAMP_DIFF",
    "TIMESTAMP_FROM_UNIX_MICROS", "TIMESTAMP_FROM_UNIX_MILLIS", "TIMESTAMP_FROM_UNIX_SECONDS",
    "TIMESTAMP_MICROS", "TIMESTAMP_MILLIS", "TIMESTAMP_SECONDS", "TIMESTAMP_SUB",
    "TIMESTAMP_TRUNC", "TIME_ADD", "TIME_DIFF", "TIME_SUB", "TIME_TRUNC", "TO_BASE32", "TO_BASE64",
    "TO_CODE_POINTS", "TO_HEX", "TO_JSON", "TO_JSON_STRING", "TRANSLATE", "TRIM", "TRUNC",
    "TYPEOF", "UNICODE", "UNIX_DATE", "UNIX_MICROS", "UNIX_MILLIS", "UNIX_SECONDS", "UNNEST",
    "UNPIVOT", "UPPER", "VARIANCE", "VAR_POP", "VAR_SAMP", "ZEROIFNULL", "ABORT", "ACCESS",
    "ACTION", "ACYCLIC", "ADD", "AFTER", "AGGREGATE", "ALL", "ALTER", "ALWAYS", "ANALYZE", "AND",
    "ANY", "APPROX", "ARE", "AS", "ASC", "ASCENDING", "ASSERT", "ASSERT_ROWS_MODIFIED", "AT",
    "BATCH", "BEGIN", "BETWEEN", "BIGDECIMAL", "BREAK", "BY", "CALL", "CASCADE", "CASE", "CAST",
    "CHECK", "CLAMPED", "CLONE", "CLUSTER", "COLLATE", "COLUMN", "COLUMNS", "COMMIT", "CONFLICT",
    "CONNECTION", "CONSTANT", "CONSTRAINT", "CONTAINS", "CONTINUE", "COPY", "CORRESPONDING",
    "CREATE", "CROSS", "CUBE", "CURRENT", "CYCLE", "DATA", "DATABASE", "DAY", "DAYOFWEEK",
    "DAYOFYEAR", "DECIMAL", "DECLARE", "DEFAULT", "DEFINE", "DEFINER", "DELETE", "DELETION",
    "DEPTH", "DESC", "DESCENDING", "DESCRIBE", "DESCRIPTOR", "DESTINATION", "DETERMINISTIC",
    "DISTINCT", "DO", "DROP", "EDGE", "ELSE", "ELSEIF", "END", "ENFORCED", "ERROR", "ESCAPE",
    "EXCEPT", "EXCEPTION", "EXCLUDE", "EXECUTE", "EXISTS", "EXPLAIN", "EXPORT", "EXTEND",
    "EXTERNAL", "EXTRACT", "FALSE", "FETCH", "FIELD", "FILES", "FILL", "FILTER", "FIRST",
    "FOLLOWING", "FOR", "FOREIGN", "FORK", "FORMAT", "FRIDAY", "FROM", "FULL", "FUNCTION",
    "GENERATED", "GRANT", "GRAPH", "GRAPH_TABLE", "GROUP", "GROUPING", "GROUPS", "GROUP_ROWS",
    "HAS", "HASH", "HAVING", "HIDDEN", "HOUR", "IDENTITY", "IF", "IGNORE", "IMMEDIATE",
    "IMMUTABLE", "IMPORT", "IN", "INCLUDE", "INCREMENT", "INDEX", "INNER", "INOUT", "INPUT",
    "INSERT", "INTERLEAVE", "INTERSECT", "INTO", "INVOKER", "IS", "ISOLATION", "ISOWEEK ",
    "ISOYEAR", "ITERATE", "JOIN", "KEY", "LABEL", "LABELED", "LANGUAGE", "LAST", "LATERAL",
    "LEAVE", "LEFT", "LET", "LEVEL", "LIKE", "LIMIT", "LOAD", "LOG", "LOOKUP", "LOOP", "MACRO",
    "MATCH", "MATCHED", "MATCH_RECOGNIZE", "MATERIALIZED", "MAX", "MAXVALUE", "MEASURES", "MERGE",
    "MESSAGE", "METADATA", "MICROSECOND", "MILLISECOND", "MIN", "MINUTE", "MINVALUE", "MODEL",
    "MODULE", "MONDAY", "MONTH", "NAME", "NANOSECOND", "NATURAL", "NEW", "NEXT", "NO", "NODE",
    "NOT", "NOTHING", "NULL", "NULLS", "NULL_FILTERED", "OF", "OFFSET", "ON", "ONEOF_CASE", "ONLY",
    "OPTIONAL", "OPTIONS", "OR", "ORDER", "OUT", "OUTER", "OUTPUT", "OVER", "OVERWRITE", "PARENT",
    "PARTITION", "PARTITIONS", "PAST", "PATH", "PATHS", "PATTERN", "PERCENT", "PIVOT", "POLICIES",
    "POLICY", "PRECEDING", "PRIMARY", "PRIVATE", "PRIVILEGE", "PRIVILEGES", "PROCEDURE", "PROJECT",
    "PROPERTIES", "PROPERTY", "PUBLIC", "QUALIFY", "QUARTER", "RAISE", "RAW", "READ", "RECURSIVE",
    "REFERENCES", "REMOTE", "REMOVE", "RENAME", "REPEAT", "REPEATABLE", "REPLACE",
    "REPLACE_FIELDS", "REPLICA", "REPORT", "RESPECT", "RESTRICT", "RESTRICTION", "RETURN",
    "RETURNS", "REVOKE", "RIGHT", "ROLLBACK", "ROLLUP", "ROW", "ROWS", "RUN", "SAFE_CAST",
    "SATURDAY", "SCHEMA", "SEARCH", "SECOND ", "SECURITY", "SELECT", "SEQUENCE", "SET", "SETS",
    "SHORTEST", "SHOW", "SIMPLE", "SKIP", "SNAPSHOT", "SOME", "SOURCE", "SQL", "STABLE", "START",
    "STATIC_DESCRIBE", "STORED", "STORING", "STRICT", "SUNDAY", "SYSTEM", "SYSTEM_TIME", "TABLE",
    "TABLES", "TABLESAMPLE", "TARGET", "TEMP", "TEMPORARY", "THEN", "THURSDAY", "TO", "TRAIL",
    "TRANSACTION", "TRANSFORM", "TREAT", "TRUE", "TRUNCATE", "TUESDAY", "TYPE", "UNBOUNDED",
    "UNDROP", "UNION", "UNIQUE", "UNKNOWN", "UNNEST", "UNPIVOT", "UNTIL", "UPDATE", "USING",
    "VALUE", "VALUES", "VECTOR", "VIEW", "VIEWS", "VOLATILE", "WALK", "WEDNESDAY", "WEEK",
    "WEIGHT", "WHEN", "WHERE", "WHILE", "WINDOW", "WITH", "WITHIN", "WRITE", "YEAR", "ZONE",
    "ARRAY", "BIGNUMERIC", "BOOL", "BYTES", "DATE", "DATETIME", "DOUBLE", "ENUM", "EXTENDED",
    "FLOAT", "GEOGRAPHY", "GRAPH_ELEMENT", "GRAPH_PATH", "INT32", "INT64", "INTERVAL", "JSON",
    "MAP", "MEASURE", "NUMERIC", "PROTO", "RANGE", "STRING", "STRUCT", "TIME", "TIMESTAMP",
    "TIMESTAMP_PICOS", "TOKENLIST", "UINT32", "UINT64", "UUID",
];
