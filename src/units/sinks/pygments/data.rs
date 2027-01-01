//! The data that `conformance/tools/pygments_dump.py` extracts from Pygments: the lexer index,
//! the processed token tables of every lexer and the styles.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use super::token::TokenType;
use super::ure::{self, Regex};

static RAW: &[u8] = include_bytes!("data/pygments.json.z");

/// A JSON value; strings are kept as code points because patterns contain lone surrogates.
#[derive(Clone, Debug, PartialEq)]
pub enum JVal {
    Null,
    Bool(bool),
    Num(f64),
    Str(Vec<u32>),
    List(Vec<JVal>),
    Dict(Vec<(String, JVal)>),
}

impl JVal {
    pub fn get(&self, key: &str) -> Option<&JVal> {
        match self {
            JVal::Dict(items) => items.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn str(&self) -> String {
        match self {
            JVal::Str(s) => ure::to_string(s),
            _ => String::new(),
        }
    }

    pub fn list(&self) -> &[JVal] {
        match self {
            JVal::List(items) => items,
            _ => &[],
        }
    }

    pub fn num(&self) -> f64 {
        match self {
            JVal::Num(n) => *n,
            JVal::Bool(b) => *b as u8 as f64,
            _ => 0.0,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, JVal::Null)
    }

    /// Python truthiness.
    pub fn truthy(&self) -> bool {
        match self {
            JVal::Null => false,
            JVal::Bool(b) => *b,
            JVal::Num(n) => *n != 0.0,
            JVal::Str(s) => !s.is_empty(),
            JVal::List(l) => !l.is_empty(),
            JVal::Dict(d) => !d.is_empty(),
        }
    }
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.i < self.s.len() && matches!(self.s[self.i], b' ' | b'\n' | b'\r' | b'\t') {
            self.i += 1;
        }
    }

    fn value(&mut self) -> JVal {
        self.ws();
        match self.s[self.i] {
            b'{' => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.s[self.i] == b'}' {
                    self.i += 1;
                    return JVal::Dict(items);
                }
                loop {
                    self.ws();
                    let key = ure::to_string(&self.string());
                    self.ws();
                    assert_eq!(self.s[self.i], b':');
                    self.i += 1;
                    let value = self.value();
                    items.push((key, value));
                    self.ws();
                    let c = self.s[self.i];
                    self.i += 1;
                    if c == b'}' {
                        return JVal::Dict(items);
                    }
                }
            }
            b'[' => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.s[self.i] == b']' {
                    self.i += 1;
                    return JVal::List(items);
                }
                loop {
                    items.push(self.value());
                    self.ws();
                    let c = self.s[self.i];
                    self.i += 1;
                    if c == b']' {
                        return JVal::List(items);
                    }
                }
            }
            b'"' => JVal::Str(self.string()),
            b'n' => {
                self.i += 4;
                JVal::Null
            }
            b't' => {
                self.i += 4;
                JVal::Bool(true)
            }
            b'f' => {
                self.i += 5;
                JVal::Bool(false)
            }
            _ => {
                let start = self.i;
                while self.i < self.s.len()
                    && matches!(self.s[self.i], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
                {
                    self.i += 1;
                }
                let text = std::str::from_utf8(&self.s[start..self.i]).unwrap();
                JVal::Num(text.parse().unwrap())
            }
        }
    }

    fn hex4(&mut self) -> u32 {
        let text = std::str::from_utf8(&self.s[self.i..self.i + 4]).unwrap();
        self.i += 4;
        u32::from_str_radix(text, 16).unwrap()
    }

    fn string(&mut self) -> Vec<u32> {
        assert_eq!(self.s[self.i], b'"');
        self.i += 1;
        let mut out = Vec::new();
        loop {
            let c = self.s[self.i];
            self.i += 1;
            match c {
                b'"' => return out,
                b'\\' => {
                    let e = self.s[self.i];
                    self.i += 1;
                    let v = match e {
                        b'n' => 0x0A,
                        b't' => 0x09,
                        b'r' => 0x0D,
                        b'b' => 0x08,
                        b'f' => 0x0C,
                        b'u' => {
                            let v = self.hex4();
                            if (0xD800..0xDC00).contains(&v)
                                && self.s.get(self.i) == Some(&b'\\')
                                && self.s.get(self.i + 1) == Some(&b'u')
                            {
                                let save = self.i;
                                self.i += 2;
                                let w = self.hex4();
                                if (0xDC00..0xE000).contains(&w) {
                                    out.push(0x10000 + ((v - 0xD800) << 10) + (w - 0xDC00));
                                    continue;
                                }
                                self.i = save;
                            }
                            v
                        }
                        other => other as u32,
                    };
                    out.push(v);
                }
                c => out.push(c as u32),
            }
        }
    }
}

/// What a rule does with its match.
#[derive(Clone, Debug)]
pub enum Action {
    /// `None`: nothing is emitted.
    Nothing,
    Token(TokenType),
    ByGroups(Vec<Action>),
    Using { target: Option<String>, kwargs: Vec<(String, JVal)>, stack: Option<Vec<String>> },
    /// A Python callback that has to be ported by hand.
    Custom { name: String, closure: JVal },
}

/// The state transition of a rule.
#[derive(Clone, Debug)]
pub enum NewState {
    Keep,
    /// A negative integer: pop that many states.
    Pop(usize),
    Push,
    /// A tuple of states, `#pop` and `#push`.
    Tuple(Vec<String>),
}

#[derive(Clone, Debug)]
pub struct Rule {
    pub pattern: usize,
    pub action: Action,
    pub new_state: NewState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Regex,
    Extended,
    Delegating,
    Lexer,
}

#[derive(Debug)]
pub struct Delegation {
    pub root: String,
    pub root_options: Vec<(String, JVal)>,
    pub language: String,
    pub language_options: Vec<(String, JVal)>,
    pub needle: TokenType,
}

/// A lexer class.
#[derive(Debug)]
pub struct LexerClass {
    /// The Python class name.
    pub key: String,
    pub name: String,
    pub aliases: Vec<String>,
    pub filenames: Vec<String>,
    pub alias_filenames: Vec<String>,
    pub mimetypes: Vec<String>,
    pub priority: f64,
    /// The classes of the MRO below the Pygments base classes.
    pub mro: Vec<String>,
    /// The class that defines the `analyse_text` that this class uses, unless it is the one of
    /// `Lexer`, which always returns 0.
    pub analyse_owner: Option<String>,
    /// The methods that the classes of the MRO override, like `CFamilyLexer.__init__`.
    pub overrides: Vec<String>,
    pub kind: Kind,
    /// Whether the dumped data describes the lexer completely.
    pub pure: bool,
    pub custom_callbacks: Vec<String>,
    pub flags: u32,
    pub states: HashMap<String, usize>,
    pub delegation: Option<Delegation>,
    /// For lexers with custom code: the attributes of the instance and its classes that are
    /// collections of strings.
    pub attrs: HashMap<String, JVal>,
    /// The same attributes as sets, for those that are lists of strings.
    pub sets: HashMap<String, HashSet<String>>,
}

pub struct Data {
    pub classes: HashMap<String, LexerClass>,
    /// `LEXERS` of `pygments.lexers._mapping` in its order: class name, lexer name, aliases.
    pub mapping: Vec<(String, String, Vec<String>)>,
    /// The keys of `LEXERS`, sorted.
    pub sorted: Vec<String>,
    pub patterns: Vec<(Vec<u32>, u32)>,
    compiled: Vec<OnceLock<Result<Regex, String>>>,
    pub rulesets: Vec<Vec<Rule>>,
    /// For every style, the escape sequences of `Terminal256Formatter` per token type.
    pub styles: HashMap<String, HashMap<TokenType, (String, String)>>,
    /// Module level collections of strings that hand-written lexers use, by `module:NAME`.
    pub globals: HashMap<String, JVal>,
    /// The same as sets.
    pub global_sets: HashMap<String, HashSet<String>>,
    /// Callbacks that are chains of `re.match(pattern, word)` tests: the patterns (`None` for
    /// the final `else`) with their token types.
    pub word_rules: HashMap<String, Vec<(Option<Vec<u32>>, TokenType)>>,
}

fn options(v: Option<&JVal>) -> Vec<(String, JVal)> {
    match v {
        Some(JVal::Dict(items)) => items.clone(),
        _ => Vec::new(),
    }
}

fn strings(v: Option<&JVal>) -> Vec<String> {
    v.map(|v| v.list().iter().map(JVal::str).collect()).unwrap_or_default()
}

fn action(v: &JVal) -> Action {
    match v {
        JVal::Null => Action::Nothing,
        JVal::Str(s) => Action::Token(TokenType::new(&ure::to_string(s))),
        JVal::Dict(_) => {
            if let Some(groups) = v.get("bygroups") {
                Action::ByGroups(groups.list().iter().map(action).collect())
            } else if let Some(target) = v.get("using") {
                let target = target.str();
                Action::Using {
                    target: if target == "this" { None } else { Some(target) },
                    kwargs: options(v.get("kwargs")),
                    stack: match v.get("stack") {
                        Some(JVal::List(items)) => Some(items.iter().map(JVal::str).collect()),
                        _ => None,
                    },
                }
            } else {
                Action::Custom {
                    name: v.get("custom").map(JVal::str).unwrap_or_default(),
                    closure: v.get("closure").cloned().unwrap_or(JVal::Null),
                }
            }
        }
        _ => panic!("bad action"),
    }
}

fn new_state(v: &JVal) -> NewState {
    match v {
        JVal::Null => NewState::Keep,
        JVal::Num(n) => NewState::Pop((-*n) as usize),
        JVal::Str(_) => NewState::Push,
        JVal::List(items) => NewState::Tuple(items.iter().map(JVal::str).collect()),
        _ => panic!("bad new state"),
    }
}

fn load() -> Data {
    let raw = miniz_oxide::inflate::decompress_to_vec_zlib(RAW).expect("the Pygments data is corrupt");
    let root = Parser { s: &raw, i: 0 }.value();
    let patterns: Vec<(Vec<u32>, u32)> = root
        .get("patterns")
        .unwrap()
        .list()
        .iter()
        .map(|p| match p.list() {
            [JVal::Str(s), f] => (s.clone(), f.num() as u32),
            _ => panic!("bad pattern"),
        })
        .collect();
    let rulesets = root
        .get("rulesets")
        .unwrap()
        .list()
        .iter()
        .map(|rules| {
            rules
                .list()
                .iter()
                .map(|r| match r.list() {
                    [p, a, n] => Rule { pattern: p.num() as usize, action: action(a), new_state: new_state(n) },
                    _ => panic!("bad rule"),
                })
                .collect()
        })
        .collect();
    let mut classes = HashMap::new();
    if let Some(JVal::Dict(items)) = root.get("lexers") {
        for (key, v) in items {
            let kind = match v.get("kind").map(JVal::str).as_deref() {
                Some("regex") => Kind::Regex,
                Some("extended") => Kind::Extended,
                Some("delegating") => Kind::Delegating,
                _ => Kind::Lexer,
            };
            let mut states = HashMap::new();
            if let Some(JVal::Dict(s)) = v.get("tokens") {
                for (name, index) in s {
                    states.insert(name.clone(), index.num() as usize);
                }
            }
            let delegation = (kind == Kind::Delegating).then(|| Delegation {
                root: v.get("root").map(JVal::str).unwrap_or_default(),
                root_options: options(v.get("root_options")),
                language: v.get("language").map(JVal::str).unwrap_or_default(),
                language_options: options(v.get("language_options")),
                needle: TokenType::new(&v.get("needle").map(JVal::str).unwrap_or_default()),
            });
            classes.insert(
                key.clone(),
                LexerClass {
                    key: key.clone(),
                    name: v.get("name").map(JVal::str).unwrap_or_default(),
                    aliases: strings(v.get("aliases")),
                    filenames: strings(v.get("filenames")),
                    alias_filenames: strings(v.get("alias_filenames")),
                    mimetypes: strings(v.get("mimetypes")),
                    priority: v.get("priority").map(JVal::num).unwrap_or(0.0),
                    mro: strings(v.get("mro")),
                    overrides: strings(v.get("overrides")),
                    analyse_owner: v.get("analyse_owner").filter(|o| !o.is_null()).map(JVal::str),
                    kind,
                    pure: v.get("pure").is_some_and(JVal::truthy),
                    custom_callbacks: strings(v.get("custom_callbacks")),
                    flags: v.get("flags").map(JVal::num).unwrap_or(8.0) as u32,
                    states,
                    delegation,
                    sets: match v.get("attrs") {
                        Some(JVal::Dict(items)) => items
                            .iter()
                            .filter(|(_, x)| matches!(x, JVal::List(_)))
                            .map(|(k, x)| (k.clone(), x.list().iter().map(JVal::str).collect()))
                            .collect(),
                        _ => HashMap::new(),
                    },
                    attrs: match v.get("attrs") {
                        Some(JVal::Dict(items)) => items.iter().cloned().collect(),
                        _ => HashMap::new(),
                    },
                },
            );
        }
    }
    let mapping = root
        .get("mapping")
        .unwrap()
        .list()
        .iter()
        .map(|m| match m.list() {
            [k, n, a] => (k.str(), n.str(), a.list().iter().map(JVal::str).collect()),
            _ => panic!("bad mapping"),
        })
        .collect();
    let sorted = strings(root.get("sorted"));
    let mut styles = HashMap::new();
    if let Some(JVal::Dict(items)) = root.get("styles") {
        for (name, v) in items {
            let mut map = HashMap::new();
            if let JVal::Dict(entries) = v {
                for (tt, pair) in entries {
                    if let [on, off] = pair.list() {
                        map.insert(TokenType::new(tt), (on.str(), off.str()));
                    }
                }
            }
            styles.insert(name.clone(), map);
        }
    }
    let globals: HashMap<String, JVal> = match root.get("globals") {
        Some(JVal::Dict(items)) => items.iter().cloned().collect(),
        _ => HashMap::new(),
    };
    let global_sets = globals
        .iter()
        .filter(|(_, x)| x.list().iter().all(|e| matches!(e, JVal::Str(_))))
        .map(|(k, x)| (k.clone(), x.list().iter().map(JVal::str).collect()))
        .collect();
    let mut word_rules = HashMap::new();
    if let Some(JVal::Dict(items)) = root.get("word_rules") {
        for (name, rules) in items {
            let rules = rules
                .list()
                .iter()
                .map(|r| match r.list() {
                    [JVal::Str(p), t] => (Some(p.clone()), TokenType::new(&t.str())),
                    [_, t] => (None, TokenType::new(&t.str())),
                    _ => panic!("bad word rule"),
                })
                .collect();
            word_rules.insert(name.clone(), rules);
        }
    }
    let compiled = (0..patterns.len()).map(|_| OnceLock::new()).collect();
    Data { classes, mapping, sorted, patterns, compiled, rulesets, styles, globals, global_sets, word_rules }
}

/// The data, loaded on first use.
pub fn data() -> &'static Data {
    static DATA: OnceLock<Data> = OnceLock::new();
    DATA.get_or_init(load)
}

impl Data {
    /// The compiled regular expression of a pattern.
    pub fn regex(&self, index: usize) -> Result<&Regex, String> {
        self.compiled[index]
            .get_or_init(|| {
                let (pattern, flags) = &self.patterns[index];
                Regex::new(pattern, *flags).map_err(|e| e.to_string())
            })
            .as_ref()
            .map_err(|e| e.clone())
    }

    pub fn class(&self, key: &str) -> Option<&LexerClass> {
        self.classes.get(key)
    }
}
