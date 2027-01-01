//! The grammar of .NET type names: a port of `refinery.lib.scripts.ps1.dotnet`.
//!
//! API:
//!
//! - [`TypeName`] (`Ps1TypeName`): `name`, `arity`, `arguments`, `ranks`, `pointers`, `byref`,
//!   `assembly`; [`TypeName::definition`], [`TypeName::generic_definition`],
//!   [`TypeName::is_array`]; `Display` is `__str__` (the PowerShell source form, assembly
//!   qualification not rendered). Equality and hashing are those of the named tuple: every field
//!   counts, the assembly included.
//! - [`parse_type_name`]`(text) -> Option<TypeName>`: the source or reflection form of a name,
//!   `None` where the text is not one.
//!
//! Deviation: an arity too large for `usize` (twenty digits and more) is read as no type name,
//! where the reference keeps the integer (or raises `ValueError` past 4300 digits); no type has
//! such an arity, so `resolve_type` answers `None` either way.

use std::fmt;

use crate::scripts::base::{pynum, pystr};

/// `Ps1TypeName`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Default)]
pub struct TypeName {
    pub name: String,
    pub arity: usize,
    pub arguments: Vec<TypeName>,
    pub ranks: Vec<usize>,
    pub pointers: usize,
    pub byref: bool,
    pub assembly: Option<String>,
}

impl TypeName {
    /// `Ps1TypeName(name)` with every other field at its default.
    pub fn new(name: impl Into<String>) -> TypeName {
        TypeName { name: name.into(), ..TypeName::default() }
    }

    /// `definition`: the base name carrying its arity marker but not its arguments.
    pub fn definition(&self) -> String {
        if self.arity != 0 {
            format!("{}`{}", self.name, self.arity)
        } else {
            self.name.clone()
        }
    }

    /// `generic_definition`: this name with its type arguments dropped.
    pub fn generic_definition(&self) -> TypeName {
        if self.arguments.is_empty() {
            return self.clone();
        }
        TypeName { arguments: Vec::new(), ..self.clone() }
    }

    /// `is_array`.
    pub fn is_array(&self) -> bool {
        !self.ranks.is_empty()
    }
}

impl fmt::Display for TypeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)?;
        if !self.arguments.is_empty() {
            f.write_str("[")?;
            for (k, argument) in self.arguments.iter().enumerate() {
                if k > 0 {
                    f.write_str(", ")?;
                }
                write!(f, "{}", argument)?;
            }
            f.write_str("]")?;
        } else if self.arity != 0 {
            write!(f, "`{}", self.arity)?;
        }
        for &rank in &self.ranks {
            f.write_str("[")?;
            for _ in 1..rank {
                f.write_str(",")?;
            }
            f.write_str("]")?;
        }
        for _ in 0..self.pointers {
            f.write_str("*")?;
        }
        if self.byref {
            f.write_str("&")?;
        }
        Ok(())
    }
}

/// `\w` of a `str` pattern.
fn is_word(c: char) -> bool {
    c == '_' || pystr::is_alnum(c)
}

/// `\d` of a `str` pattern.
fn is_decimal(c: char) -> bool {
    pystr::is_decimal(c)
}

/// `_IDENTIFIER.fullmatch(name)`:
/// `[^\W\d]\w*(?:`\d+)?(?:[.+][^\W\d]\w*(?:`\d+)?)*`.
fn is_identifier(name: &[char]) -> bool {
    let mut k = 0;
    loop {
        // [^\W\d]\w*
        match name.get(k) {
            Some(&c) if is_word(c) && !is_decimal(c) => k += 1,
            _ => return false,
        }
        while k < name.len() && is_word(name[k]) {
            k += 1;
        }
        // (?:`\d+)?
        if name.get(k) == Some(&'`') && name.get(k + 1).is_some_and(|&c| is_decimal(c)) {
            k += 1;
            while k < name.len() && is_decimal(name[k]) {
                k += 1;
            }
        }
        if k == name.len() {
            return true;
        }
        // [.+] and the next part
        if name[k] == '.' || name[k] == '+' {
            k += 1;
            continue;
        }
        return false;
    }
}

struct Parser<'a> {
    text: &'a [char],
    pos: usize,
}

type Parsed<T> = Result<T, ()>;

impl Parser<'_> {
    fn parse(&mut self) -> Parsed<TypeName> {
        let result = self.parse_type(true)?;
        self.skip_space();
        if self.pos != self.text.len() {
            return Err(());
        }
        Ok(result)
    }

    fn skip_space(&mut self) {
        while self.pos < self.text.len() && pystr::is_space(self.text[self.pos]) {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<char> {
        self.skip_space();
        self.text.get(self.pos).copied()
    }

    fn parse_type(&mut self, qualified: bool) -> Parsed<TypeName> {
        let (name, mut arity) = self.parse_name()?;
        let mut arguments = Vec::new();
        if self.peek() == Some('[') && !self.at_rank_specifier() {
            arguments = self.parse_arguments()?;
            if arity == 0 {
                arity = arguments.len();
            } else if arity != arguments.len() {
                return Err(());
            }
        }
        let mut ranks = Vec::new();
        while self.peek() == Some('[') {
            if !self.at_rank_specifier() {
                return Err(());
            }
            ranks.push(self.parse_rank()?);
        }
        let mut pointers = 0;
        while self.peek() == Some('*') {
            pointers += 1;
            self.pos += 1;
        }
        let byref = self.peek() == Some('&');
        if byref {
            self.pos += 1;
        }
        if matches!(self.peek(), Some('[' | '*' | '&')) {
            return Err(());
        }
        let mut assembly = None;
        if qualified && self.peek() == Some(',') {
            self.pos += 1;
            assembly = Some(self.parse_assembly()?);
        }
        Ok(TypeName { name, arity, arguments, ranks, pointers, byref, assembly })
    }

    fn parse_name(&mut self) -> Parsed<(String, usize)> {
        let mut parts: Vec<char> = Vec::new();
        while self.pos < self.text.len() {
            let c = self.text[self.pos];
            if pystr::is_space(c) {
                self.pos += 1;
                continue;
            }
            if matches!(c, '[' | ']' | ',' | '*' | '&') {
                break;
            }
            parts.push(c);
            self.pos += 1;
        }
        if !is_identifier(&parts) {
            return Err(());
        }
        // _ARITY_SUFFIX = r'`(\d+)$'
        let mut start = parts.len();
        while start > 0 && is_decimal(parts[start - 1]) {
            start -= 1;
        }
        if start < parts.len() && start > 0 && parts[start - 1] == '`' {
            let digits: String = parts[start..].iter().collect();
            let ascii = pynum::decimal_digits(&digits).ok_or(())?;
            let arity: usize = ascii.parse().map_err(|_| ())?;
            let name: String = parts[..start - 1].iter().collect();
            return Ok((name, arity));
        }
        Ok((parts.into_iter().collect(), 0))
    }

    fn parse_arguments(&mut self) -> Parsed<Vec<TypeName>> {
        self.pos += 1;
        let mut arguments = Vec::new();
        loop {
            arguments.push(self.parse_argument()?);
            let c = self.peek();
            self.pos += 1;
            match c {
                Some(',') => continue,
                Some(']') => return Ok(arguments),
                _ => return Err(()),
            }
        }
    }

    fn parse_argument(&mut self) -> Parsed<TypeName> {
        if self.peek() != Some('[') {
            return self.parse_type(false);
        }
        self.pos += 1;
        let argument = self.parse_type(true)?;
        if self.peek() != Some(']') {
            return Err(());
        }
        self.pos += 1;
        Ok(argument)
    }

    fn at_rank_specifier(&self) -> bool {
        let mut cursor = self.pos + 1;
        while cursor < self.text.len() {
            let c = self.text[cursor];
            if c == ']' {
                return true;
            }
            if c != ',' && !pystr::is_space(c) {
                return false;
            }
            cursor += 1;
        }
        false
    }

    fn parse_rank(&mut self) -> Parsed<usize> {
        self.pos += 1;
        let mut rank = 1;
        loop {
            let c = self.peek();
            self.pos += 1;
            match c {
                Some(',') => rank += 1,
                Some(']') => return Ok(rank),
                _ => return Err(()),
            }
        }
    }

    fn parse_assembly(&mut self) -> Parsed<String> {
        let start = self.pos;
        let mut depth = 0usize;
        while self.pos < self.text.len() {
            match self.text[self.pos] {
                '[' => depth += 1,
                ']' => {
                    if depth == 0 {
                        break;
                    }
                    depth -= 1;
                }
                _ => {}
            }
            self.pos += 1;
        }
        let raw: String = self.text[start..self.pos].iter().collect();
        let assembly = pystr::strip(&raw);
        if assembly.is_empty() {
            return Err(());
        }
        Ok(assembly.to_string())
    }
}

/// `parse_type_name`: a .NET type name in source or reflection form, `None` when the text is not
/// one.
pub fn parse_type_name(text: &str) -> Option<TypeName> {
    let chars: Vec<char> = text.chars().collect();
    Parser { text: &chars, pos: 0 }.parse().ok()
}
