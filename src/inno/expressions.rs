//! Port of `refinery.lib.inno.expressions`: Setup's boolean expressions as Inno Setup's
//! `TSimpleExpression` evaluates them.
//!
//! The Python evaluator is a generator that yields whatever its callbacks yield (the requests of
//! the script emulator). Here the callbacks are the methods of an [`Evaluator`], called
//! synchronously; the emulator implements the trait and runs the script function inside the call.

use crate::inno::emulation::{InnoError, InnoResult};

/// A parameter of an identifier: `str | int | bool`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Parameter {
    Str(String),
    Int(i64),
    Bool(bool),
}

/// The callbacks of an evaluation: the value of each identifier with its parameters, and the
/// value of the constant text in an `ExpandConstant` parameter. `expand` returns `None` when there
/// is no expander, and then the text is passed as it is.
pub trait Evaluator {
    fn identifier(&mut self, name: &str, parameters: &[Parameter]) -> InnoResult<bool>;

    fn expand(&mut self, _text: &str) -> Option<InnoResult<String>> {
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Token {
    End,
    Open,
    Close,
    Comma,
    Not,
    And,
    Or,
    Identifier,
    String,
    Integer,
    Boolean,
}

const MAX_PARAMETERS: usize = 10;

/// The nesting that the evaluator follows before it fails like Python's `RecursionError`: a
/// parenthesis costs three Python frames and a `not` one, and the reference fails at about 988
/// frames when called near the top of the stack (329 parentheses or 988 `not`). The exact depth
/// depends on the interpreter's stack at the call, so this is an approximation.
pub const MAX_DEPTH: usize = 960;

/// How Setup reads an expression.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Rules {
    pub lazy: bool,
    pub parameters: bool,
    pub silent_or: bool,
    pub single: bool,
}

/// The rules of `EvalCheck`.
pub const CHECK: Rules = Rules { lazy: true, parameters: true, silent_or: false, single: false };
/// The rules of a `BeforeInstall` or `AfterInstall` parameter.
pub const INSTALL: Rules = Rules { lazy: false, parameters: true, silent_or: false, single: true };
/// The rules of `EvalExpression`.
pub const NAMES: Rules = Rules { lazy: true, parameters: false, silent_or: true, single: false };

fn is_letter(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn is_identifier(c: char) -> bool {
    is_letter(c) || c.is_ascii_digit() || c == '\\'
}

/// `RecursionError` of the Python evaluator.
pub fn recursion_error() -> InnoError {
    InnoError::other("RecursionError", "maximum recursion depth exceeded")
}

struct Reader<'a> {
    text: Vec<char>,
    cursor: usize,
    evaluator: &'a mut dyn Evaluator,
    rules: Rules,
    token: Token,
    value: String,
    depth: usize,
}

impl Reader<'_> {
    fn next(&mut self) -> InnoResult<()> {
        let text = &self.text;
        let end = text.len();
        let mut cursor = self.cursor;
        while cursor < end && ('\x01'..=' ').contains(&text[cursor]) {
            cursor += 1;
        }
        if cursor >= end || text[cursor] == '\0' {
            self.cursor = cursor;
            self.token = Token::End;
            self.value.clear();
            return Ok(());
        }
        let character = text[cursor];
        if let Some(token) = match character {
            '(' => Some(Token::Open),
            ')' => Some(Token::Close),
            ',' => Some(Token::Comma),
            _ => None,
        } {
            self.cursor = cursor + 1;
            self.value = character.to_string();
            self.token = token;
            return Ok(());
        }
        if is_letter(character) {
            let start = cursor;
            cursor += 1;
            while cursor < end && is_identifier(text[cursor]) {
                cursor += 1;
            }
            self.cursor = cursor;
            self.value = text[start..cursor].iter().collect();
            self.token = match self.value.to_ascii_lowercase().as_str() {
                "not" => Token::Not,
                "and" => Token::And,
                "or" => Token::Or,
                "true" | "false" => Token::Boolean,
                _ => Token::Identifier,
            };
            return Ok(());
        }
        if character.is_ascii_digit() {
            let start = cursor;
            cursor += 1;
            while cursor < end && text[cursor].is_ascii_digit() {
                cursor += 1;
            }
            self.cursor = cursor;
            self.value = text[start..cursor].iter().collect();
            self.token = Token::Integer;
            return Ok(());
        }
        if character == '\'' {
            let mut output = String::new();
            loop {
                cursor += 1;
                if cursor >= end || text[cursor] == '\0' {
                    return Err(InnoError::expression("Unexpected end of expression while reading string constant"));
                }
                let character = text[cursor];
                if character == '\n' || character == '\r' {
                    return Err(InnoError::expression("Unterminated string"));
                }
                if character == '\'' {
                    cursor += 1;
                    if cursor >= end || text[cursor] != '\'' {
                        break;
                    }
                }
                output.push(character);
            }
            self.cursor = cursor;
            self.value = output;
            self.token = Token::String;
            return Ok(());
        }
        Err(InnoError::expression(format!("Invalid symbol '{character}' found")))
    }

    fn invalid(&self) -> InnoError {
        InnoError::expression(format!("Invalid token '{}' found", self.value))
    }

    fn parameters(&mut self) -> InnoResult<Vec<Parameter>> {
        let mut parameters = Vec::new();
        while matches!(self.token, Token::Identifier | Token::String | Token::Integer | Token::Boolean) {
            if parameters.len() >= MAX_PARAMETERS {
                return Err(InnoError::expression("Maximum number of parameters exceeded"));
            }
            match self.token {
                Token::Identifier => {
                    if self.value.to_lowercase() != "expandconstant" {
                        return Err(InnoError::expression(
                            "Can only call function \"ExpandConstant\" within parameter lists",
                        ));
                    }
                    self.next()?;
                    if self.token != Token::Open {
                        return Err(self.invalid());
                    }
                    self.next()?;
                    if self.token != Token::String {
                        return Err(self.invalid());
                    }
                    let mut value = self.value.clone();
                    if let Some(expanded) = self.evaluator.expand(&value) {
                        value = expanded?;
                    }
                    parameters.push(Parameter::Str(value));
                    self.next()?;
                    if self.token != Token::Close {
                        return Err(self.invalid());
                    }
                }
                Token::String => parameters.push(Parameter::Str(self.value.clone())),
                Token::Integer => parameters.push(Parameter::Int(integer(&self.value)?)),
                _ => parameters.push(Parameter::Bool(self.value.to_lowercase() == "true")),
            }
            self.next()?;
            if self.token != Token::Comma {
                break;
            }
            self.next()?;
        }
        Ok(parameters)
    }

    fn identifier_value(&mut self, lazy_branch: bool) -> InnoResult<bool> {
        let name = self.value.clone();
        self.next()?;
        let mut parameters = Vec::new();
        if self.rules.parameters && self.token == Token::Open {
            self.next()?;
            parameters = self.parameters()?;
            if self.token != Token::Close {
                return Err(self.invalid());
            }
            self.next()?;
        }
        if self.rules.lazy && lazy_branch {
            return Ok(true);
        }
        self.evaluator.identifier(&name, &parameters)
    }

    fn deeper(&mut self, cost: usize) -> InnoResult<()> {
        self.depth += cost;
        if self.depth > MAX_DEPTH {
            return Err(recursion_error());
        }
        Ok(())
    }

    fn factor(&mut self, lazy_branch: bool) -> InnoResult<bool> {
        match self.token {
            Token::Open => {
                self.next()?;
                self.deeper(3)?;
                let result = self.expression(lazy_branch)?;
                self.depth -= 3;
                if self.token != Token::Close {
                    return Err(InnoError::expression("Invalid token"));
                }
                self.next()?;
                Ok(result)
            }
            Token::Not => {
                self.next()?;
                self.deeper(1)?;
                let result = !self.factor(lazy_branch)?;
                self.depth -= 1;
                Ok(result)
            }
            Token::Identifier => self.identifier_value(lazy_branch),
            _ => Err(self.invalid()),
        }
    }

    fn term(&mut self, lazy_branch: bool) -> InnoResult<bool> {
        let mut result = self.factor(lazy_branch)?;
        while self.token == Token::And {
            self.next()?;
            if !result {
                self.factor(true)?;
            } else {
                result = self.factor(lazy_branch)?;
            }
        }
        Ok(result)
    }

    fn expression(&mut self, lazy_branch: bool) -> InnoResult<bool> {
        let mut result = self.term(lazy_branch)?;
        while self.token == Token::Or || (self.rules.silent_or && self.token == Token::Identifier) {
            if self.token == Token::Or {
                self.next()?;
            }
            if result {
                self.term(true)?;
            } else {
                result = self.term(lazy_branch)?;
            }
        }
        Ok(result)
    }
}

/// Delphi's `StrToInt` of a run of decimal digits, which raises for a value beyond an `Integer`.
fn integer(digits: &str) -> InnoResult<i64> {
    let significant = digits.trim_start_matches('0');
    if significant.len() <= 10 {
        let value: i64 = if significant.is_empty() { 0 } else { significant.parse().unwrap() };
        if value <= 0x7FFF_FFFF {
            return Ok(value);
        }
    }
    Err(InnoError::expression(format!("'{digits}' is not a valid integer value")))
}

/// Evaluates the expression as Setup's `TSimpleExpression.Eval` does.
pub fn evaluate(text: &str, evaluator: &mut dyn Evaluator, rules: Rules) -> InnoResult<bool> {
    let mut reader = Reader {
        text: text.chars().collect(),
        cursor: 0,
        evaluator,
        rules,
        token: Token::End,
        value: String::new(),
        depth: 0,
    };
    reader.next()?;
    let result = if !rules.single {
        reader.expression(false)?
    } else {
        if reader.token != Token::Identifier {
            return Err(reader.invalid());
        }
        reader.identifier_value(false)?
    };
    if reader.token != Token::End {
        return Err(reader.invalid());
    }
    Ok(result)
}

struct Names<'a> {
    identifier: &'a mut dyn FnMut(&str) -> InnoResult<bool>,
}

impl Evaluator for Names<'_> {
    fn identifier(&mut self, name: &str, _parameters: &[Parameter]) -> InnoResult<bool> {
        (self.identifier)(name)
    }
}

/// Setup's `EvalExpression`: evaluates an expression whose identifiers run no script. An error of
/// the expression or of an identifier becomes an internal error.
pub fn decide(text: &str, identifier: &mut dyn FnMut(&str) -> InnoResult<bool>, rules: Rules) -> InnoResult<bool> {
    let mut names = Names { identifier };
    match evaluate(text, &mut names, rules) {
        Err(InnoError::Expression(message)) => Err(InnoError::internal(format!("Expression error '{message}'"))),
        other => other,
    }
}
