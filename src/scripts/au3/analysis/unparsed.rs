//! What the text of an error node names: a port of
//! `refinery.lib.scripts.au3.analysis.unparsed`.

use std::collections::HashSet;

use crate::scripts::au3::lexer::{decode_au3_string, Lexer, Tk, Token};
use crate::scripts::au3::parser::{BLOCK_OPENERS, STRAY_TERMINATORS};
use crate::scripts::base::pystr;

/// `spelled_name`: the name a variable token spells: the text before a NUL, without the leading
/// dollar signs, lowercase.
pub fn spelled_name(text: &str) -> String {
    let head = text.split('\0').next().unwrap_or("");
    pystr::lower(head.trim_start_matches('$'))
}

/// `Au3UnparsedText`.
#[derive(Clone, Debug, Default)]
pub struct Au3UnparsedText {
    pub variables: HashSet<String>,
    pub identifiers: HashSet<String>,
    pub strings: Vec<String>,
    pub directives: Vec<String>,
    pub macros: HashSet<String>,
    pub computed_callee: bool,
    pub declares_function: bool,
    pub block_keyword: bool,
}

/// A word character of `re` for a `str` pattern.
fn is_word(c: char) -> bool {
    c == '_' || pystr::is_alnum(c)
}

/// Whether `c` matches the lowercase ASCII letter `e` under `re.IGNORECASE`.
fn ignorecase_eq(c: char, e: char) -> bool {
    if c.to_ascii_lowercase() == e {
        return true;
    }
    matches!((c, e), ('\u{212A}', 'k') | ('\u{017F}', 's') | ('\u{0130}', 'i') | ('\u{0131}', 'i'))
}

/// `_BLOCK_KEYWORDS.search(text) is not None`.
fn holds_block_keyword(text: &str) -> bool {
    let words: Vec<Vec<char>> = BLOCK_OPENERS
        .iter()
        .chain(STRAY_TERMINATORS.iter())
        .filter_map(|kind| kind.keyword_spelling())
        .map(|spelling| spelling.to_ascii_lowercase().chars().collect())
        .collect();
    let chars: Vec<char> = text.chars().collect();
    for start in 0..chars.len() {
        if start > 0 && is_word(chars[start - 1]) {
            continue;
        }
        for word in &words {
            let end = start + word.len();
            if end > chars.len() {
                continue;
            }
            if !chars[start..end].iter().zip(word).all(|(c, e)| ignorecase_eq(*c, *e)) {
                continue;
            }
            if end == chars.len() || !is_word(chars[end]) {
                return true;
            }
        }
    }
    false
}

/// `read_unparsed`.
pub fn read_unparsed(text: &str) -> Au3UnparsedText {
    let mut result = Au3UnparsedText::default();
    let source: Vec<char> = text.chars().collect();
    let mut previous: Option<Token> = None;
    for token in Lexer::new(&source).tokenize() {
        match token.kind {
            Tk::Variable => {
                result.variables.insert(spelled_name(&token.value));
            }
            Tk::Identifier => {
                result.identifiers.insert(pystr::lower(&token.value));
            }
            Tk::String => result.strings.push(decode_au3_string(&token.value)),
            Tk::Directive => result.directives.push(token.value.clone()),
            Tk::Macro => {
                result.macros.insert(pystr::lower(&token.value.chars().skip(1).collect::<String>()));
            }
            Tk::LParen => {
                if previous.as_ref().is_some_and(|p| matches!(p.kind, Tk::Variable | Tk::RParen | Tk::RBracket)) {
                    result.computed_callee = true;
                }
            }
            Tk::Func | Tk::ByRef => result.declares_function = true,
            _ => {}
        }
        previous = Some(token);
    }
    result.block_keyword = holds_block_keyword(text);
    result
}
