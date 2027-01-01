//! `RobotFrameworkLexer.get_tokens_unprocessed`: a port of the row, table and variable tokenizers
//! of `pygments/lexers/robotframework.py`.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::OnceLock;

use crate::error::{Error, Result};
use crate::units::sinks::pygments::engine::{strip_ws, Tok};
use crate::units::sinks::pygments::token::{t, TokenType};
use crate::units::sinks::pygments::ure::{self, uni, Regex};

fn heading() -> TokenType {
    t::GenericHeading()
}
fn setting() -> TokenType {
    t::KeywordNamespace()
}
fn import() -> TokenType {
    t::NameNamespace()
}
fn tc_kw_name() -> TokenType {
    TokenType::new("Generic.Subheading")
}
fn keyword() -> TokenType {
    t::NameFunction()
}
fn argument() -> TokenType {
    t::String()
}
fn variable() -> TokenType {
    t::NameVariable()
}
fn comment() -> TokenType {
    t::Comment()
}
fn syntax() -> TokenType {
    t::Punctuation()
}
fn gherkin() -> TokenType {
    TokenType::new("Generic.Emph")
}
fn error() -> TokenType {
    t::Error()
}

type Pairs = Vec<(String, TokenType)>;

/// `normalize(string, remove)`.
fn normalize(string: &str, remove: &str) -> String {
    let mut out = uni::str_lower(string);
    for c in remove.chars().chain(std::iter::once(' ')) {
        out = out.replace(c, "");
    }
    out
}

fn chars(s: &str) -> Vec<char> {
    s.chars().collect()
}

fn cat(c: &[char]) -> String {
    c.iter().collect()
}

// ------------------------------------------------------------------------------------------------
// VariableSplitter

#[derive(Clone, Copy, PartialEq)]
enum VState {
    Variable,
    InternalStart,
    WaitingIndex,
    ListIndex,
}

struct VarSplit {
    identifier: char,
    base: Vec<char>,
    index: Option<Vec<char>>,
    start: isize,
    end: isize,
}

fn is_escaped(s: &[char], mut index: usize) -> bool {
    let mut escaped = false;
    while index > 0 && s[index - 1] == '\\' {
        index -= 1;
        escaped = !escaped;
    }
    escaped
}

/// `str.find(c, start, end)`.
fn find_char(s: &[char], c: char, start: usize, end: usize) -> Option<usize> {
    let end = end.min(s.len());
    if start >= end {
        return None;
    }
    s[start..end].iter().position(|x| *x == c).map(|k| k + start)
}

fn find_start_index(s: &[char], ids: &str, start: usize, end: usize) -> Option<usize> {
    let mut start = start;
    loop {
        let found = find_char(s, '{', start, end)?;
        if found == 0 {
            return None;
        }
        let index = found - 1;
        if ids.contains(s[index]) && !is_escaped(s, index) {
            return Some(index);
        }
        start = index + 2;
    }
}

fn find_variable(s: &[char], ids: &str) -> Option<(usize, usize)> {
    let mut s = s;
    loop {
        let max_end = s.iter().rposition(|c| *c == '}')?;
        if is_escaped(s, max_end) {
            s = &s[..max_end];
            continue;
        }
        let start = find_start_index(s, ids, 1, max_end)?;
        return Some((start, max_end));
    }
}

/// `VariableSplitter(string, identifiers)`; `None` when no variable is found.
fn split_variable(s: &[char], ids: &str) -> Option<VarSplit> {
    let (start, max_index) = find_variable(s, ids)?;
    let mut open_curly: i32 = 1;
    let mut state = VState::Variable;
    let mut var_chars = vec![s[start], '{'];
    let mut list_chars: Vec<char> = Vec::new();
    let is_list_or_dict = matches!(s[start], '@' | '&');
    for index in start + 2..s.len() {
        let c = s[index];
        let mut stop = false;
        // `_variable_state`, also run by `_internal_variable_start_state` for anything but `{`
        let variable_state =|state: &mut VState, var_chars: &mut Vec<char>, open_curly: &mut i32| -> bool {
            var_chars.push(c);
            if c == '}' && !is_escaped(s, index) {
                *open_curly -= 1;
                if *open_curly == 0 {
                    if !is_list_or_dict {
                        return true;
                    }
                    *state = VState::WaitingIndex;
                }
            } else if ids.contains(c) {
                *state = VState::InternalStart;
            }
            false
        };
        match state {
            VState::Variable => stop = variable_state(&mut state, &mut var_chars, &mut open_curly),
            VState::InternalStart => {
                state = VState::Variable;
                if c == '{' {
                    var_chars.push(c);
                    open_curly += 1;
                } else {
                    stop = variable_state(&mut state, &mut var_chars, &mut open_curly);
                }
            }
            VState::WaitingIndex => {
                if c != '[' {
                    stop = true;
                } else {
                    list_chars.push(c);
                    state = VState::ListIndex;
                }
            }
            VState::ListIndex => {
                list_chars.push(c);
                if c == ']' {
                    stop = true;
                }
            }
        }
        if stop {
            break;
        }
        if index == max_index && !matches!(state, VState::WaitingIndex | VState::ListIndex) {
            break;
        }
    }
    let identifier = var_chars[0];
    let base = if var_chars.len() > 3 { var_chars[2..var_chars.len() - 1].to_vec() } else { Vec::new() };
    let mut end = start + var_chars.len();
    let mut index = None;
    if list_chars.last() == Some(&']') {
        index = Some(if list_chars.len() > 2 { list_chars[1..list_chars.len() - 1].to_vec() } else { Vec::new() });
        end += list_chars.len();
    }
    Some(VarSplit { identifier, base, index, start: start as isize, end: end as isize })
}

/// `VariableTokenizer.tokenize`.
fn tokenize_variables(string: &[char], token: TokenType, out: &mut Pairs) {
    let var = split_variable(string, "$@%&");
    let var = match var {
        Some(v) if token != comment() && token != error() && v.start >= 0 => v,
        _ => {
            out.push((cat(string), token));
            return;
        }
    };
    let mut parts: Pairs = Vec::new();
    let start = var.start as usize;
    parts.push((cat(&string[..start]), token));
    parts.push((format!("{}{{", var.identifier), syntax()));
    tokenize_variables(&var.base, variable(), &mut parts);
    parts.push(("}".into(), syntax()));
    if let Some(index) = &var.index {
        parts.push(("[".into(), syntax()));
        tokenize_variables(index, variable(), &mut parts);
        parts.push(("]".into(), syntax()));
    }
    let end = (var.end as usize).min(string.len());
    tokenize_variables(&string[end..], token, &mut parts);
    out.extend(parts.into_iter().filter(|(v, _)| !v.is_empty()));
}

/// `Tokenizer._is_assign`.
fn is_assign(value: &str) -> bool {
    let mut v = chars(value);
    if value.ends_with('=') {
        v.pop();
        let cp: Vec<u32> = v.iter().map(|c| *c as u32).collect();
        v = ure::to_string(strip_ws(&cp)).chars().collect();
    }
    match split_variable(&v, "$@&") {
        Some(var) => var.start == 0 && var.end == v.len() as isize,
        None => false,
    }
}

fn gherkin_tokenize(value: &str, token: TokenType) -> Pairs {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::compile("^(Given|When|Then|And|But) ", ure::IGNORECASE).unwrap());
    let cp = ure::codepoints(value);
    match re.match_at(&cp, 0, usize::MAX) {
        None => vec![(value.to_string(), token)],
        Some(m) => {
            let end = m.end();
            vec![(ure::to_string(&cp[..end]), gherkin()), (ure::to_string(&cp[end..]), token)]
        }
    }
}

// ------------------------------------------------------------------------------------------------
// Tokenizers

#[derive(Clone, Copy, PartialEq)]
enum SettingKind {
    Setting,
    TestCase,
    Keyword,
}

#[derive(Clone, Copy, PartialEq)]
enum Setter {
    /// `TestCaseTable.set_default_template` of the test case table.
    Default,
    /// `TestCaseTable.set_test_template` of the test case table.
    Test,
}

/// The template state of the (single) test case table.
#[derive(Default)]
struct Templates {
    test: Option<bool>,
    default: Option<bool>,
}

fn is_template_set(template: &str) -> bool {
    !matches!(normalize(template, "").as_str(), "" | "\\" | "none" | "${empty}")
}

enum Kind {
    Comment,
    Setting { kind: SettingKind, setter: Option<Setter>, custom: Option<Box<Tokenizer>> },
    Import,
    Variable,
    KeywordCall { found: bool, assigns: usize },
    Templated,
    ForLoop { in_args: bool },
}

struct Tokenizer {
    index: usize,
    kind: Kind,
}

type Shared = Rc<RefCell<Tokenizer>>;

enum Res {
    Tok(TokenType),
    List(Pairs),
}

impl Tokenizer {
    fn new(kind: Kind) -> Tokenizer {
        Tokenizer { index: 0, kind }
    }

    fn shared(kind: Kind) -> Shared {
        Rc::new(RefCell::new(Tokenizer::new(kind)))
    }

    fn tokenize(&mut self, value: &str, tpl: &mut Templates) -> Pairs {
        let index = self.index;
        let r = self.inner(value, index as isize, tpl);
        self.index += 1;
        match r {
            Res::Tok(tt) => vec![(value.to_string(), tt)],
            Res::List(l) => l,
        }
    }

    /// `Tokenizer._tokenize` of the base class.
    fn base(&self, index: isize) -> TokenType {
        let tokens: &[TokenType] = &match self.kind {
            Kind::Comment => vec![comment()],
            Kind::Setting { .. } => vec![setting(), argument()],
            Kind::Import => vec![import(), argument()],
            Kind::Variable => vec![syntax(), argument()],
            Kind::KeywordCall { .. } => vec![keyword(), argument()],
            Kind::Templated => vec![argument()],
            Kind::ForLoop { .. } => vec![],
        };
        let n = tokens.len() as isize;
        let k = index.min(n - 1);
        let k = if k < 0 { k + n } else { k };
        tokens[k as usize]
    }

    fn setting(&mut self, value: &str, index: isize, tpl: &mut Templates) -> Res {
        let Kind::Setting { kind, setter, custom } = &mut self.kind else { unreachable!() };
        if index == 1 {
            match setter {
                Some(Setter::Default) => tpl.default = Some(is_template_set(value)),
                Some(Setter::Test) => tpl.test = Some(is_template_set(value)),
                None => {}
            }
        }
        if index == 0 {
            let normalized = normalize(value, "");
            let (keywords, imports, others): (&[&str], &[&str], &[&str]) = match kind {
                SettingKind::Setting => (
                    &[
                        "suitesetup", "suiteprecondition", "suiteteardown", "suitepostcondition", "testsetup",
                        "tasksetup", "testprecondition", "testteardown", "taskteardown", "testpostcondition",
                        "testtemplate", "tasktemplate",
                    ],
                    &["library", "resource", "variables"],
                    &["documentation", "metadata", "forcetags", "defaulttags", "testtimeout", "tasktimeout"],
                ),
                SettingKind::TestCase => (
                    &["setup", "precondition", "teardown", "postcondition", "template"],
                    &[],
                    &["documentation", "tags", "timeout"],
                ),
                SettingKind::Keyword => {
                    (&["teardown"], &[], &["documentation", "arguments", "return", "timeout", "tags"])
                }
            };
            if keywords.contains(&normalized.as_str()) {
                *custom = Some(Box::new(Tokenizer::new(Kind::KeywordCall { found: true, assigns: 0 })));
            } else if imports.contains(&normalized.as_str()) {
                *custom = Some(Box::new(Tokenizer::new(Kind::Import)));
            } else if !others.contains(&normalized.as_str()) {
                return Res::Tok(error());
            }
        } else if let Some(c) = custom {
            return Res::List(c.tokenize(value, tpl));
        }
        Res::Tok(self.base(index))
    }

    fn inner(&mut self, value: &str, index: isize, tpl: &mut Templates) -> Res {
        match &mut self.kind {
            Kind::Setting { kind, .. } => {
                if *kind != SettingKind::Setting && index == 0 {
                    let cs = chars(value);
                    let inner = if cs.len() >= 2 { cat(&cs[1..cs.len() - 1]) } else { String::new() };
                    let tt = match self.setting(&inner, 0, tpl) {
                        Res::Tok(tt) => tt,
                        Res::List(_) => unreachable!(),
                    };
                    return Res::List(vec![("[".into(), syntax()), (inner, tt), ("]".into(), syntax())]);
                }
                self.setting(value, index, tpl)
            }
            Kind::Variable => {
                if index == 0 && !is_assign(value) {
                    return Res::Tok(error());
                }
                Res::Tok(self.base(index))
            }
            Kind::KeywordCall { found, assigns } => {
                if !*found && is_assign(value) {
                    *assigns += 1;
                    return Res::Tok(syntax());
                }
                if *found {
                    let k = index - *assigns as isize;
                    return Res::Tok(self.base(k));
                }
                *found = true;
                Res::List(gherkin_tokenize(value, keyword()))
            }
            Kind::ForLoop { in_args } => {
                let tt = if *in_args { argument() } else { syntax() };
                let upper = uni::str_upper(value);
                if upper == "IN" || upper == "IN RANGE" {
                    *in_args = true;
                }
                Res::Tok(tt)
            }
            _ => Res::Tok(self.base(index)),
        }
    }
}

// ------------------------------------------------------------------------------------------------
// Tables

#[derive(Clone, Copy, PartialEq)]
enum TableKind {
    Unknown,
    Variable,
    Setting,
    TestCase,
    Keyword,
}

struct Table {
    kind: TableKind,
    tokenizer: Option<Shared>,
    prev: Option<Shared>,
    prev_values: Vec<String>,
}

fn new_tokenizer(kind: TableKind, tpl: &Templates) -> Shared {
    Tokenizer::shared(match kind {
        TableKind::Unknown => Kind::Comment,
        TableKind::Variable => Kind::Variable,
        TableKind::Setting => Kind::Setting { kind: SettingKind::Setting, setter: None, custom: None },
        TableKind::TestCase => {
            if tpl.test == Some(true) || (tpl.default == Some(true) && tpl.test != Some(false)) {
                Kind::Templated
            } else {
                Kind::KeywordCall { found: false, assigns: 0 }
            }
        }
        TableKind::Keyword => Kind::KeywordCall { found: false, assigns: 0 },
    })
}

impl Table {
    fn new(kind: TableKind, tpl: &Templates) -> Table {
        Table { kind, tokenizer: Some(new_tokenizer(kind, tpl)), prev: None, prev_values: Vec::new() }
    }

    fn run(&mut self, value: &str, tpl: &mut Templates) -> Result<Pairs> {
        let tokenizer = self
            .tokenizer
            .clone()
            .ok_or_else(|| Error::Value("'NoneType' object has no attribute 'tokenize'".into()))?;
        let result = tokenizer.borrow_mut().tokenize(value, tpl);
        Ok(result)
    }

    fn is_empty(value: &str) -> bool {
        value.is_empty() || value == "\\"
    }

    fn continues(&self, value: &str, index: isize) -> bool {
        let base = || value == "..." && self.prev_values.iter().all(|v| Table::is_empty(v));
        match self.kind {
            TableKind::Unknown => false,
            TableKind::TestCase | TableKind::Keyword => index > 0 && base(),
            _ => base(),
        }
    }

    fn tokenize(&mut self, value: &str, index: isize, tpl: &mut Templates) -> Result<Pairs> {
        let result = if self.continues(value, index) {
            self.tokenizer = self.prev.clone();
            vec![(value.to_string(), syntax())]
        } else {
            self.tokenize_value(value, index, tpl)?
        };
        self.prev_values.push(value.to_string());
        Ok(result)
    }

    fn tokenize_value(&mut self, value: &str, index: isize, tpl: &mut Templates) -> Result<Pairs> {
        match self.kind {
            TableKind::Setting => {
                if index == 0 && normalize(value, "") == "testtemplate" {
                    self.tokenizer = Some(Tokenizer::shared(Kind::Setting {
                        kind: SettingKind::Setting,
                        setter: Some(Setter::Default),
                        custom: None,
                    }));
                }
                self.run(value, tpl)
            }
            TableKind::TestCase | TableKind::Keyword => {
                let testcases = self.kind == TableKind::TestCase;
                if index == 0 {
                    if !value.is_empty() && testcases {
                        tpl.test = None;
                    }
                    return Ok(gherkin_tokenize(value, tc_kw_name()));
                }
                if index == 1 && value.starts_with('[') && value.ends_with(']') {
                    let setting_kind = if testcases { SettingKind::TestCase } else { SettingKind::Keyword };
                    if testcases && normalize(value, "") == "[template]" {
                        tpl.test = Some(false);
                        self.tokenizer = Some(Tokenizer::shared(Kind::Setting {
                            kind: setting_kind,
                            setter: Some(Setter::Test),
                            custom: None,
                        }));
                    } else {
                        self.tokenizer =
                            Some(Tokenizer::shared(Kind::Setting { kind: setting_kind, setter: None, custom: None }));
                    }
                }
                if index == 1 && value.starts_with(':') && normalize(value, ":") == "for" {
                    self.tokenizer = Some(Tokenizer::shared(Kind::ForLoop { in_args: false }));
                }
                if index == 1 && Table::is_empty(value) {
                    return Ok(vec![(value.to_string(), syntax())]);
                }
                self.run(value, tpl)
            }
            _ => self.run(value, tpl),
        }
    }

    fn end_row(&mut self, tpl: &Templates) {
        self.prev = self.tokenizer.take();
        self.tokenizer = Some(new_tokenizer(self.kind, tpl));
        self.prev_values.clear();
    }
}

// ------------------------------------------------------------------------------------------------
// Rows

/// `RowSplitter.split`.
fn split_row(row: &str) -> Vec<String> {
    let mut out = Vec::new();
    if row.starts_with("| ") {
        static PIPE: OnceLock<Regex> = OnceLock::new();
        let pipe = PIPE.get_or_init(|| Regex::compile(r"((?:^| +)\|(?: +|$))", 0).unwrap());
        let cp = ure::codepoints(row);
        let split = |text: &[u32]| -> Option<(String, String, Vec<u32>)> {
            let m = pipe.search(text, 0, usize::MAX)?;
            Some((ure::to_string(&text[..m.start()]), m.text(), text[m.end()..].to_vec()))
        };
        let (_, separator, mut rest) = split(&cp).expect("a row that starts with '| ' has a pipe");
        out.push(separator);
        while let Some((cell, separator, more)) = split(&rest) {
            out.push(cell);
            out.push(separator);
            rest = more;
        }
        out.push(ure::to_string(&rest));
    } else {
        out.push(String::new());
        // re.split('( {2,})', row)
        let cs = chars(row);
        let mut last = 0;
        let mut k = 0;
        while k < cs.len() {
            if cs[k] == ' ' {
                let run = cs[k..].iter().take_while(|c| **c == ' ').count();
                if run >= 2 {
                    out.push(cat(&cs[last..k]));
                    out.push(cat(&cs[k..k + run]));
                    last = k + run;
                }
                k += run;
            } else {
                k += 1;
            }
        }
        out.push(cat(&cs[last..]));
    }
    out.push("\n".into());
    out
}

struct RowTokenizer {
    /// settings, variables, test cases, keywords
    tables: Vec<Table>,
    /// the index of the current table, or `None` for an unknown table
    current: Option<usize>,
    unknown: Table,
    templates: Templates,
}

impl RowTokenizer {
    fn new() -> RowTokenizer {
        let templates = Templates::default();
        let tables = [TableKind::Setting, TableKind::Variable, TableKind::TestCase, TableKind::Keyword]
            .into_iter()
            .map(|k| Table::new(k, &templates))
            .collect();
        RowTokenizer { tables, current: None, unknown: Table::new(TableKind::Unknown, &templates), templates }
    }

    fn table(&mut self) -> &mut Table {
        match self.current {
            Some(k) => &mut self.tables[k],
            None => &mut self.unknown,
        }
    }

    fn start_table(&mut self, header: &str) {
        let name = normalize(header, "*");
        self.current = match name.as_str() {
            "settings" | "setting" | "metadata" => Some(0),
            "variables" | "variable" => Some(1),
            "testcases" | "testcase" | "tasks" | "task" => Some(2),
            "keywords" | "keyword" | "userkeywords" | "userkeyword" => Some(3),
            _ => None,
        };
        if self.current.is_none() {
            self.unknown = Table::new(TableKind::Unknown, &self.templates);
        }
    }

    fn tokenize(&mut self, row: &str, out: &mut Pairs) -> Result<()> {
        let mut commented = false;
        let mut heading_row = false;
        for (i, value) in split_row(row).into_iter().enumerate() {
            let (index, separator) = ((i as isize - 1).div_euclid(2), (i as isize - 1).rem_euclid(2) != 0);
            if value.starts_with('#') {
                commented = true;
            } else if index == 0 && value.starts_with('*') {
                self.start_table(&value);
                heading_row = true;
            }
            if commented {
                out.push((value, comment()));
            } else if separator {
                out.push((value, syntax()));
            } else if heading_row {
                out.push((value, heading()));
            } else {
                let mut tpl = std::mem::take(&mut self.templates);
                let result = self.table().tokenize(&value, index, &mut tpl);
                self.templates = tpl;
                out.extend(result?);
            }
        }
        let tpl = std::mem::take(&mut self.templates);
        self.table().end_row(&tpl);
        self.templates = tpl;
        Ok(())
    }
}

/// `str.splitlines()` on code points.
fn splitlines(text: &[u32]) -> Vec<&[u32]> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut k = 0;
    while k < text.len() {
        let c = text[k];
        let is_break = matches!(c, 0x0A | 0x0B | 0x0C | 0x0D | 0x1C | 0x1D | 0x1E | 0x85 | 0x2028 | 0x2029);
        if is_break {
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

pub fn robot(text: &[u32]) -> Result<Vec<Tok>> {
    let mut rows = RowTokenizer::new();
    let mut out = Vec::new();
    let mut index = 0;
    for row in splitlines(text) {
        let mut cells = Vec::new();
        rows.tokenize(&ure::to_string(row), &mut cells)?;
        for (value, token) in cells {
            let mut parts = Vec::new();
            tokenize_variables(&chars(&value), token, &mut parts);
            for (v, tt) in parts {
                if !v.is_empty() {
                    let n = v.chars().count();
                    out.push((index, tt, v));
                    index += n;
                }
            }
        }
    }
    Ok(out)
}
