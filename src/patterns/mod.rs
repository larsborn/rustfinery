//! Named regular expressions for common data formats and indicators.
//!
//! A port of `refinery.lib.patterns`. The patterns are built with the same construction logic
//! as in Python, so that a change there can be followed here; `tests/patterns.rs` checks that
//! every pattern is byte-identical to the one of the reference implementation.
//!
//! ```
//! use rustfinery::patterns::{formats, indicators};
//! let hex = formats().get("hex").unwrap();
//! assert_eq!(hex.bin_pattern(), b"(?:[0-9a-fA-F]{2})+");
//! let m = indicators().get("ipv4").unwrap().bin().unwrap().search(b"at 10.0.0.1!", 0, usize::MAX);
//! assert_eq!(m.unwrap().as_bytes(), b"10.0.0.1");
//! ```

mod tlds;

use std::sync::OnceLock;

use indexmap::IndexMap;

use crate::error::{Error, Result};
use crate::pyre::{Flags, Regex};

pub use tlds::TLDS;

/// Python's `str.format` for templates that only have named fields: `{name}` is replaced, and
/// `{{` and `}}` stand for braces.
fn fmt(template: &str, fields: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len() * 2);
    let mut rest = template;
    while let Some(k) = rest.find(['{', '}']) {
        out.push_str(&rest[..k]);
        let brace = rest.as_bytes()[k];
        rest = &rest[k + 1..];
        if rest.as_bytes().first() == Some(&brace) {
            out.push(brace as char);
            rest = &rest[1..];
        } else if brace == b'{' {
            let end = rest.find('}').expect("unbalanced brace in a pattern template");
            let name = &rest[..end];
            let value = fields
                .iter()
                .find(|(key, _)| *key == name)
                .unwrap_or_else(|| panic!("unknown field {} in a pattern template", name))
                .1;
            out.push_str(value);
            rest = &rest[end + 1..];
        } else {
            panic!("single closing brace in a pattern template");
        }
    }
    out.push_str(rest);
    out
}

fn sized_suffix(lower: i64, upper: i64) -> String {
    if lower <= 0 {
        if upper <= 0 {
            "*".to_string()
        } else {
            format!("{{1,{}}}", upper)
        }
    } else if upper <= 0 {
        if lower == 1 {
            "+".to_string()
        } else {
            format!("{{{},}}", lower)
        }
    } else {
        format!("{{{},{}}}", lower, upper)
    }
}

/// The parameters of a pattern that was built as an `alphabet`: strings of letters from an
/// alphabet, with an optional prefix and suffix.
#[derive(Clone, Debug, PartialEq)]
pub struct Alphabet {
    pub repeat: String,
    pub prefix: String,
    pub suffix: String,
    pub lower: i64,
    pub upper: i64,
    pub prefix_min: i64,
    pub prefix_max: i64,
    pub suffix_min: i64,
    pub suffix_max: i64,
    pub token_size: i64,
}

impl Alphabet {
    pub fn new(repeat: &str) -> Alphabet {
        Alphabet {
            repeat: repeat.to_string(),
            prefix: String::new(),
            suffix: String::new(),
            lower: 1,
            upper: 0,
            prefix_min: 0,
            prefix_max: 0,
            suffix_min: 0,
            suffix_max: 0,
            token_size: 1,
        }
    }

    pub fn suffix(mut self, suffix: &str, suffix_max: i64) -> Alphabet {
        self.suffix = suffix.to_string();
        self.suffix_max = suffix_max;
        self
    }

    pub fn token_size(mut self, token_size: i64) -> Alphabet {
        self.token_size = token_size;
        self
    }

    pub fn bounds(mut self, lower: i64, upper: i64) -> Alphabet {
        self.lower = lower;
        self.upper = upper;
        self
    }

    /// Builds the pattern; `lower` and `upper` bound the length of the entire match and are
    /// converted to bounds for the number of repetitions, as the constructor in Python does.
    pub fn build(mut self, flags: Flags, description: &'static str) -> Pattern {
        let mut lower = self.lower - self.suffix_max - self.prefix_max;
        let mut upper = self.upper - self.suffix_min - self.prefix_min;
        if self.token_size > 1 {
            let r = lower.rem_euclid(self.token_size);
            lower = lower.div_euclid(self.token_size);
            if r != 0 && lower == 0 {
                lower = r;
            }
            let r = upper.rem_euclid(self.token_size);
            upper = upper.div_euclid(self.token_size);
            if r != 0 && upper >= 0 {
                upper += 1;
            }
        }
        self.lower = lower;
        self.upper = upper;
        let count = sized_suffix(lower, upper);
        let pattern = format!("{}(?:{}){}{}", self.prefix, self.repeat, count, self.suffix);
        Pattern::build(pattern, flags, description, Some(self))
    }
}

/// A sequence of tokens that are separated by a separator; `bound` is required before and after
/// each token. A port of the class `tokenize`.
pub fn tokenize(token: &str, sep: &str, bound: &str, unique_sep: bool, sep_ignores_whitespace: bool) -> String {
    let p = if unique_sep {
        if sep_ignores_whitespace {
            concat!(
                r"(?:{b}{t}{b}\s{{0,50}}(?P<__sep__>{s})\s{{0,50}})",
                r"(?:(?:{b}{t}{b}\s{{0,50}}(?P=__sep__)\s{{0,50}})+{b}{t}{b}|{b}{t}{b})",
            )
        } else {
            r"(?:{b}{t}{b}(?P<__sep__>{s}))(?:(?:{b}{t}{b}(?P=__sep__))+{b}{t}{b}|{b}{t}{b})"
        }
    } else {
        r"(?:{b}{t}{b}{s})+(?:{b}{t}{b})"
    };
    fmt(p, &[("s", sep), ("b", bound), ("t", token)])
}

/// A named regular expression; the equivalent of the class `pattern`.
#[derive(Debug)]
pub struct Pattern {
    /// The name of the pattern in its collection; empty for patterns that are in none.
    pub name: &'static str,
    pattern: String,
    pub flags: Flags,
    pub description: &'static str,
    /// Set if the pattern was built from an alphabet; such a pattern can be given size limits.
    pub alphabet: Option<Alphabet>,
    bin: OnceLock<Result<Regex>>,
    plain: OnceLock<Result<Regex>>,
}

impl Clone for Pattern {
    fn clone(&self) -> Pattern {
        Pattern {
            name: self.name,
            pattern: self.pattern.clone(),
            flags: self.flags,
            description: self.description,
            alphabet: self.alphabet.clone(),
            bin: OnceLock::new(),
            plain: OnceLock::new(),
        }
    }
}

impl Pattern {
    fn build(pattern: String, flags: Flags, description: &'static str, alphabet: Option<Alphabet>) -> Pattern {
        Pattern { name: "", pattern, flags, description, alphabet, bin: OnceLock::new(), plain: OnceLock::new() }
    }

    pub fn new(pattern: impl Into<String>, flags: Flags) -> Pattern {
        Pattern::build(pattern.into(), flags, "", None)
    }

    /// The pattern as text (`str(pattern)`); all patterns are ASCII.
    pub fn str_pattern(&self) -> &str {
        &self.pattern
    }

    /// The pattern as bytes (`pattern.bin_pattern`).
    pub fn bin_pattern(&self) -> &[u8] {
        self.pattern.as_bytes()
    }

    /// The compiled pattern as Python compiles it for bytes (`pattern.bin`): wrapped in a
    /// group, so that group 1 is the entire match. Compiled when it is first used. Some
    /// patterns of the reference implementation do not compile; they yield an error here, too.
    pub fn bin(&self) -> Result<&Regex> {
        self.bin
            .get_or_init(|| {
                let mut wrapped = Vec::with_capacity(self.pattern.len() + 2);
                wrapped.push(b'(');
                wrapped.extend_from_slice(self.pattern.as_bytes());
                wrapped.push(b')');
                Regex::new(&wrapped, self.flags)
            })
            .as_ref()
            .map_err(Error::clone)
    }

    /// The pattern compiled as it is, without the group around it (`pattern.str` in Python,
    /// but for bytes).
    pub fn regex(&self) -> Result<&Regex> {
        self.plain.get_or_init(|| Regex::new(self.pattern.as_bytes(), self.flags)).as_ref().map_err(Error::clone)
    }

    /// Equality as Python defines it for patterns: the same pattern with the same flags.
    pub fn same(&self, other: &Pattern) -> bool {
        self.pattern == other.pattern && self.flags == other.flags
    }
}

/// An enumeration of named patterns, with aliases.
pub struct Collection {
    members: Vec<Pattern>,
    index: IndexMap<&'static str, usize>,
}

impl Collection {
    fn new() -> Collection {
        Collection { members: Vec::new(), index: IndexMap::new() }
    }

    fn add(&mut self, name: &'static str, mut pattern: Pattern) {
        pattern.name = name;
        self.index.insert(name, self.members.len());
        self.members.push(pattern);
    }

    fn plain(&mut self, name: &'static str, pattern: impl Into<String>, flags: Flags, description: &'static str) {
        self.add(name, Pattern::build(pattern.into(), flags, description, None));
    }

    fn alias(&mut self, alias: &'static str, name: &'static str) {
        let k = self.index[name];
        self.index.insert(alias, k);
    }

    /// The pattern with the given name or alias (`collection[name]`).
    pub fn get(&self, name: &str) -> Option<&Pattern> {
        self.index.get(name).map(|k| &self.members[*k])
    }

    /// The pattern for a name as it is written on the command line: separators are normalized
    /// to underscores, and for formats, `[x]` stands for `xarray`.
    pub fn from_dashname(&self, key: &str) -> Option<&Pattern> {
        self.get(&normalize_to_identifier(key))
    }

    /// All names in the order of their definition, aliases included (`__members__`).
    pub fn names(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.index.keys().copied()
    }

    /// The patterns in the order of their definition, without aliases (iteration over the
    /// enumeration).
    pub fn members(&self) -> impl Iterator<Item = &Pattern> {
        self.members.iter()
    }
}

/// `refinery.lib.tools.normalize_to_identifier`: runs of separators become one underscore, and
/// leading and trailing underscores are removed.
pub fn normalize_to_identifier(words: &str) -> String {
    let mut out = String::with_capacity(words.len());
    let mut separated = false;
    for c in words.chars() {
        if matches!(c, '-' | '_' | '.' | ',' | ';' | ':' | '/' | '\\') || c.is_whitespace() {
            separated = true;
        } else {
            if separated {
                out.push('_');
                separated = false;
            }
            out.push(c);
        }
    }
    if separated {
        out.push('_');
    }
    out.trim_matches('_').to_string()
}

/// The format for a name as it is written on the command line (`formats.from_dashname`).
pub fn format_from_dashname(key: &str) -> Option<&'static Pattern> {
    if key.len() >= 2 && key.starts_with('[') && key.ends_with(']') {
        formats().from_dashname(&format!("{}array", &key[1..key.len() - 1]))
    } else {
        formats().from_dashname(key)
    }
}

fn sized_pattern_integer(lower: i64, upper: i64) -> String {
    let x = sized_suffix((lower - 3).max(1), upper - 2);
    let o = sized_suffix((lower - 3).max(0), upper - 2);
    let d = sized_suffix((lower - 2).max(0), upper - 1);
    format!(
        "[-+]?(?:0[bB][01]{x}|0[xX][0-9a-fA-F]{x}|0[1-7][0-7]{o}|[1-9][0-9]{d}|0){tail}",
        x = x,
        o = o,
        d = d,
        tail = r"(?=[uU]?[iI]\d{1,2}|[LlHh]|[^a-zA-Z0-9]|$)",
    )
}

fn sized_pattern_string(lower: i64, upper: i64) -> String {
    let ml = sized_suffix(lower - 6, upper - 6);
    let sl = sized_suffix((lower - 2).div_euclid(2), upper - 2);
    let sl = sl.as_str();
    let ml = ml.as_str();
    let parts = [
        fmt(r#"[rR]""".{ml}?""""#, &[("ml", ml)]),
        fmt(r"[rR]'''.{ml}?'''", &[("ml", ml)]),
        fmt(r#""""(?:[^\\]|\\.){ml}?""""#, &[("ml", ml)]),
        fmt(r"'''(?:[^\\]|\\.){ml}?'''", &[("ml", ml)]),
        fmt(r#"[rR]"[^\r\n]{sl}""#, &[("sl", sl)]),
        fmt(r"[rR]'[^\r\n]{sl}'", &[("sl", sl)]),
        fmt(r#""(?:[^"\\\r\n]|\\[^\r\n]){sl}""#, &[("sl", sl)]),
        fmt(r"'(?:[^'\\\r\n]|\\[^\r\n]){sl}'", &[("sl", sl)]),
        fmt(r"`(?:[^`\\]|\\.){sl}`", &[("sl", sl)]),
    ];
    format!("(?:{})", parts.join("|"))
}

fn sized_pattern_cmdstr(lower: i64, upper: i64) -> String {
    let n = sized_suffix((lower - 2).div_euclid(2), upper - 2);
    fmt(r#"(?:"(?:""|[^"]){n}"|'(?:''|[^']){n}')"#, &[("n", &n)])
}

/// The pattern for one line of a hex dump whose blocks have the given size.
pub fn make_hexline_pattern(blocksize: usize) -> String {
    let token = format!("(?:0[xX])?[0-9a-fA-F]{{{}}}h?", 2 * blocksize);
    let h = tokenize(&token, r"[- \t\/:;,\\]{1,3}", r"\b", false, true);
    fmt(r"(?:{s}+\s+)?\s*({h})(?:[ \t]+(.+?))?", &[("h", &h), ("s", r"[-\w:;,#\.\$\?!\/\\=\(\)\[\]\{\}]")])
}

/// The pattern strings that the collections are made of, named like the module variables in
/// Python (`_pattern_integer` is `integer`, and so on).
struct Parts {
    integer: String,
    float: String,
    number: String,
    string: String,
    cmdstr: String,
    ps1str: String,
    vbaint: String,
    vbastr_token: String,
    vbastr: String,
    urlenc: String,
    urlhex: String,
    htmlesc: String,
    json: String,
    wshenc: String,
    utf8: String,
    b92: String,
    hexline: String,
    uuencode: String,
    date: String,
    serrated_domain: String,
    subdomain: String,
    serrated_ipv4: String,
    ipv6: String,
    serrated_socket: String,
    serrated_host: String,
    defanged_host: String,
    serrated_url: String,
    defanged_url: String,
    email: String,
    guid: String,
    pem: String,
    pathpart_nospace: String,
    win_env_variable: String,
    win_path: String,
    win_path_terse: String,
    nix_path: String,
    nix_path_terse: String,
    any_path: String,
    any_path_terse: String,
}

fn parts() -> &'static Parts {
    static PARTS: OnceLock<Parts> = OnceLock::new();
    PARTS.get_or_init(make_parts)
}

fn make_parts() -> Parts {
    let dealbreakers = [r"[a-z]", r"[A-Za-z]{3}", r"\.\w\w", r#"\([\'"\w)]"#].join("|");
    let tlds = fmt(
        r"(?i:{possible_tld})(?!(?:{dealbreakers}))",
        &[("possible_tld", &TLDS.join("|")), ("dealbreakers", &dealbreakers)],
    );

    // see https://tools.ietf.org/html/rfc2181#section-11
    let format_serrated_domain = concat!(r"(?:\w[a-zA-Z0-9\-\_]{{0,62}}?\.){repeat}", r"\w[a-zA-Z0-9\-\_]{{0,62}}\.{tlds}");
    let format_defanged_domain = concat!(
        r"(?:\w[a-zA-Z0-9\-\_]{{0,62}}?(?:\[\.\]|\(.\)|\.)){repeat}",
        r"\w[a-zA-Z0-9\-\_]{{0,62}}(?:\[\.\]|\(.\)|\.){tlds}"
    );

    let utf8 = r"(?:[\x00-\x7F]|[\xC0-\xDF][\x80-\xBF]|[\xE0-\xEF][\x80-\xBF]{2}|[\xF0-\xF7][\x80-\xBF]{3})+".to_string();
    let b92 = r"~|(?:[!-_a-}]{2})+[!-_a-}]?".to_string();

    let serrated_domain = fmt(format_serrated_domain, &[("repeat", "{0,20}"), ("tlds", &tlds)]);
    let defanged_domain = fmt(format_defanged_domain, &[("repeat", "{0,20}"), ("tlds", &tlds)]);
    let subdomain = fmt(format_serrated_domain, &[("repeat", "{1,20}"), ("tlds", &tlds)]);

    let octet = r"(?:1\d\d|2[0-4]\d|25[0-5]|[1-9]?\d)";
    let serrated_ipv4 = fmt(r"(?<![0-9])(?:{o}\.){{3}}{o}(?![0-9])", &[("o", octet)]);
    let defanged_ipv4 = fmt(r"(?:{o}{d}){{3}}{o}", &[("o", octet), ("d", r"(?:\[\.\]|\.)")]);

    // Taken from: https://stackoverflow.com/a/17871737/9130824
    let ipv6 = concat!(
        r"(",
        r"([0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}|",
        r"[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|",
        r"([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|",
        r"([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|",
        r"([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|",
        r"([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|",
        r"([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|",
        r"([0-9a-fA-F]{1,4}:){1,7}:|",
        r":((:[0-9a-fA-F]{1,4}){1,7}|:)|",
        r"fe80:(:[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}|",
        r"::(ffff(:0{1,4}){0,1}:){0,1}",
        r"((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}",
        r"(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])|",
        r"([0-9a-fA-F]{1,4}:){1,4}:",
        r"((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}",
        r"(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])",
        r")",
    )
    .to_string();

    let serrated_socket = format!("(?:{}|{})(?::\\d{{2,5}})", serrated_ipv4, serrated_domain);
    let defanged_socket = format!("(?:{}|{})(?::\\d{{2,5}})", defanged_ipv4, defanged_domain);
    let serrated_host = format!("{}?", serrated_socket);
    let defanged_host = format!("{}?", defanged_socket);

    let integer = sized_pattern_integer(0, 0);
    let float = r"[-+]?[0-9]*\.?[0-9]+(?:[eE][-+]?[0-9]+)?".to_string();
    let number = concat!(
        r"[-+]?(?:0[bB][01]+|0[xX][0-9a-fA-F]+|0[1-7][0-7]*|(?:[1-9][0-9]*|0)(?P<__fp1__>\.[0-9]*)?|(?P<__fp2__>\.[0-9]+))",
        r"(?(__fp1__)(?:[eE][-+]?[0-9]+)?|(?(__fp2__)(?:[eE][-+]?[0-9]+)?|(?=[uU]?[iI]\d{1,2}|[LlHh]|[^a-zA-Z0-9]|$)))",
    )
    .to_string();

    let weekdays = [
        "[sS]un(?:day)?",
        "[mM]on(?:day)?",
        "[tT]ue(?:sday)?",
        "[wW]ed(?:nesday)?",
        "[tT]hu(?:rsday)?",
        "[fF]ri(?:day)?",
        "[sS]at(?:urday)?",
    ];
    let months = [
        "[jJ]an(?:uary)?",
        "[fF]eb(?:ruary)?",
        "[mM]ar(?:ch)?",
        "[aA]pr(?:il)?",
        "[mM]ay",
        "[jJ]un(?:e)?",
        "[jJ]ul(?:y)?",
        "[aA]ug(?:ust)?",
        "[sS]ep(?:tember)?",
        "[oO]ct(?:ober)?",
        "[nN]ov(?:ember)?",
        "[dD]ec(?:ember)?",
    ];
    let weekday = format!("(?:{})", weekdays.join("|"));
    let month = format!("(?:{})", months.join("|"));
    let mut date_elements: Vec<(&str, &str)> = vec![
        ("A", &weekday),
        ("B", &month),
        ("D", "(?:(?:1[0-9]|20|2[4-9]|30|[4-9])th|[23]?1st|2?2nd|2?3rd)"),
        ("d", "(?:0?[1-9]|[12][0-9]|3[01])"),
        ("m", "(?:0[1-9]|1[012])"),
        ("I", "(?:0[1-9]|1[0-2])"),
        ("p", "(?:[ap]m|[AP]M)"),
        ("H", "(?:[01][0-9]|2[0-3])"),
        ("M", "(?:[0-5][0-9])"),
        ("S", "(?:[0-5][0-9])"),
        ("z", r"(?:[-+](?:[0-9]{2}){1,3}(?:\.[0-9]{6})?)"),
        ("y", "(?:[0-9]{2})"),
        ("Y", "(?:[0-9]{4})"),
        ("c", r"(?:[,;]|\s|[,;]\s)"),
        ("gap", r"\s{1,3}"),
    ];
    let time = fmt(r"(?:{H}:{M}(?::{S})?|{I}:{M}(?::{S})?{c}?\(?{p}\)?)", &date_elements);
    date_elements.push(("T", &time));
    let date_list = [
        r"(?:{d}|{D}){c}{B}{c}{Y}",
        r"{A}{c}(?:{d}|{D}){gap}{B}{c}{Y}(?:\s{T})?",
        r"{B}\s(?:{d}|{D}){c}{Y}(?:\s{T})?",
        r"{Y}[-:]{m}[-:]{d}(?:[T\x20]{H}:{M}(?::{S})?(?:\.[0-9]{{1,6}})?(?:Z|{z})?)",
        r"{m}/{d}/{Y}(?:{c}{T})?",
        r"{A}{c}{B}{c}(?:{d}|{D}){c}{T}(?:\s\(?UTC\)?)?\s{Y}",
    ];
    let date = date_list.iter().map(|p| fmt(p, &date_elements)).collect::<Vec<_>>().join("|");

    let cmdstr = sized_pattern_cmdstr(0, 0);
    let ps1str =
        r#"(?:(?:@"\s*?[\r\n].*?[\r\n]"@)|(?:@'\s*?[\r\n].*?[\r\n]'@)|(?:"(?:`.|""|[^"\n])*")|(?:'(?:''|[^'\n])*'))"#.to_string();
    let vbaint = r"(?:&[bB][01]+|&[hH][0-9a-fA-F]+|&[oO][0-7]+|[-+]?(?:[1-9][0-9]*|0))(?=\b|$)".to_string();
    let string = sized_pattern_string(0, 0);

    let vbastr_literals = r#""(?:""|[^"])*""#;
    let vbastr_charcode = format!("chrw?\\$?\\({}\\)", vbaint);
    let vbastr_specials = r"vb(?:CrLf|Cr|Lf|NullChar|Tab|Back|FormFeed|VerticalTab)";
    let vbastr_token = [vbastr_literals, &vbastr_charcode, vbastr_specials].join("|");
    let vbastr = fmt(r"(?:{t})(?:\s{{0,8}}[+&]\s{{0,8}}(?:{t}))*", &[("t", &vbastr_token)]);

    let urlenc = r"(?:%[0-9a-fA-F]{2}|[0-9a-zA-Z\-\._~\?!$&=])+".to_string();
    let urlhex = r"(?:%[0-9a-fA-F]{2})+".to_string();
    let htmlesc = r"(?:&(?:#[0-9]+|#[xX][0-9a-fA-F]+|[a-zA-Z]{2,32}[0-9]{0,2});?)+".to_string();

    let json = concat!(
        r#"\s{0,20}[\[\{](?:"(?:[^"\\\r\n]|\\[^\r\n])*"#,
        r#""(?:\s*[:,])?|(?:none|true|false|%s|%s|\]|\})(?:\s*,)?|[,\]\}\[\{\s]+)*[\]\}]"#,
    )
    .replacen("%s", &integer, 1)
    .replacen("%s", &float, 1);

    let wshenc = r"#@~\^[ -~]{6}==(?:.*?)[ -~]{6}==\^#~@".to_string();

    let part_url_credentials =
        concat!(r#"(?:([^"\'\s\x00-\x20\x7F-\xFF]{1,256})?"#, r#"(?::([^"\'\s\x00-\x20\x7F-\xFF]{0,256})?)?@)?"#);
    let prefix_serrated_url = format!("{}{}", r"(([a-zA-Z0-9][-a-zA-Z0-9]{0,20}:)?\/\/)", part_url_credentials);
    let prefix_defanged_url = format!("{}{}", r"(([a-zA-Z0-9][-a-zA-Z0-9]{0,20}(?:\[:\]|:))?\/\/)", part_url_credentials);
    let suffix_combined_url = r"([/?#](?:[#/=:;$!?&.,\w\+\%\-\*\'~@()](?![a-zA-Z0-9][-a-zA-Z0-9]{0,20}://))*)?";

    let serrated_url = format!("{}({}){}", prefix_serrated_url, serrated_host, suffix_combined_url);
    let defanged_url = format!("{}({}){}", prefix_defanged_url, defanged_host, suffix_combined_url);

    let email = format!(r"(?:[a-zA-Z0-9_\.\+\-]{{1,256}}?)@(?:{})", serrated_domain);
    let guid = concat!(
        r"(?:\{[0-9A-Fa-f]{8}(?:\-[0-9A-Fa-f]{4}){3}\-[0-9A-Fa-f]{12}\}",
        r"|\b[0-9A-Fa-f]{8}(?:\-[0-9A-Fa-f]{4}){3}\-[0-9A-Fa-f]{12}\b)",
    )
    .to_string();

    let pathpart_nospace = r"[-\w+,.;~@\]\[{}^`()#=]{1,256}".to_string();
    let win_path_element = fmt(r"(?:{n} ){{0,4}}{n}", &[("n", &pathpart_nospace)]);
    let nix_path_element = fmt(r"(?:{n} ){{0,1}}{n}", &[("n", &pathpart_nospace)]);
    let win_env_variable = r"%[a-zA-Z][a-zA-Z0-9_\-\(\)]*%".to_string();

    let win_path_template_abs = r"(?:{s})(?P<__pathsep__>[\\\/])(?:{p}(?P=__pathsep__)){{0,256}}{p}(?:(?P=__pathsep__)|\b)";
    let win_path_template_rel = r"(?:{p}|)\\(?:{p}\\){{0,256}}{p}(?:\\|\b)";
    let win_path_template = format!("(?:{}|{})", win_path_template_abs, win_path_template_rel);

    let win_root = [
        win_env_variable.as_str(),      // environment variable
        r"[A-Za-z]:",                   // drive letter with colon
        r"\\\\[a-zA-Z0-9_.$@]{1,50}",   // UNC path
        r"HK[A-Z_]{1,30}",              // registry root key
    ]
    .join("|");
    let win_path = fmt(&win_path_template, &[("s", &win_root), ("p", &win_path_element)]);
    let win_path_terse = fmt(&win_path_template, &[("s", "[A-Za-z]:"), ("p", &pathpart_nospace)]);

    let nix_path_template = r"(?:/(?:{n}/)+|(?:{n}/){{2,}}){n}";
    let nix_path = fmt(nix_path_template, &[("n", &nix_path_element)]);
    let nix_path_terse = fmt(nix_path_template, &[("n", &pathpart_nospace)]);

    let any_path = format!("(?:{})|(?:{})", nix_path, win_path);
    let any_path_terse = format!("(?:{})|(?:{})", nix_path_terse, win_path_terse);

    let uuencode = r"begin\s+\d{3}\s+[\x20!-~]+?\r?\n(?:M[\x20-\x60]{60}\r?\n)*(?:.*?\r?\n)?`\r?\nend".to_string();

    let hexline = make_hexline_pattern(1);

    let pem = fmt(
        concat!(
            r"-----BEGIN(?:\s[A-Z0-9]+)+-----{n}",
            r"(?:{b}{{40,100}}{n})*{b}{{1,100}}={{0,2}}{n}",
            r"-----END(?:\s[A-Z0-9]+)+-----",
        ),
        &[("n", r"(?:\r\n|\n\r|\n)"), ("b", r"[0-9a-zA-Z\+\/]")],
    );

    Parts {
        integer,
        float,
        number,
        string,
        cmdstr,
        ps1str,
        vbaint,
        vbastr_token,
        vbastr,
        urlenc,
        urlhex,
        htmlesc,
        json,
        wshenc,
        utf8,
        b92,
        hexline,
        uuencode,
        date,
        serrated_domain,
        subdomain,
        serrated_ipv4,
        ipv6,
        serrated_socket,
        serrated_host,
        defanged_host,
        serrated_url,
        defanged_url,
        email,
        guid,
        pem,
        pathpart_nospace,
        win_env_variable,
        win_path,
        win_path_terse,
        nix_path,
        nix_path_terse,
        any_path,
        any_path_terse,
    }
}

/// `pattern_vbastr_token`: one token of a VBA string expression.
pub fn pattern_vbastr_token() -> &'static str {
    &parts().vbastr_token
}

/// `AnsiColor`: an ANSI escape sequence that sets a colour.
pub fn ansi_color() -> &'static Pattern {
    static PATTERN: OnceLock<Pattern> = OnceLock::new();
    PATTERN.get_or_init(|| Pattern::new(r"\x1b\[(?:22|[34]\d|(?:9|10)[0-8]|0?[0-2])(?:;\d+){0,20}m", Flags::NONE))
}

/// The enumeration `checks`.
pub fn checks() -> &'static Collection {
    static COLLECTION: OnceLock<Collection> = OnceLock::new();
    COLLECTION.get_or_init(|| {
        let p = parts();
        let n = Flags::NONE;
        let mut c = Collection::new();
        c.plain("json", &p.json, n, "Data that consists of JSON-like tokens; cannot detect actual JSON data.");
        c.plain(
            "path_element_nospace",
            &p.pathpart_nospace,
            n,
            "A string that can be a valid file system path component and contains no spaces.",
        );
        c
    })
}

/// The enumeration `formats`: patterns for certain formats.
pub fn formats() -> &'static Collection {
    static COLLECTION: OnceLock<Collection> = OnceLock::new();
    COLLECTION.get_or_init(|| {
        let p = parts();
        let n = Flags::NONE;
        let mut c = Collection::new();
        let array = |token: &str| tokenize(token, r"[;,]", "", true, true);
        c.plain("integer", &p.integer, n, "any integer literal expression");
        c.plain("float", &p.float, n, "floating point literals");
        c.plain("number", &p.number, n, "either an integer or a float");
        c.plain("string", &p.string, n, "c-syntax string literal");
        c.plain("cmdstr", &p.cmdstr, n, "Windows command line escaped string literal");
        c.plain("ps1str", &p.ps1str, Flags::DOTALL, "PowerShell escaped string literal");
        c.plain("vbastr", &p.vbastr, Flags::IGNORECASE, "VBS/VBA string literal");
        c.plain("vbaint", &p.vbaint, n, "VBS/VBA integer literal");
        c.add("printable", Alphabet::new(r"[\s!-~]").build(n, "printable strings (includes whitespace)"));
        c.plain("urlquote", &p.urlenc, n, "url-encoded characters, default char set");
        c.plain("urlhex", &p.urlhex, n, "hex-encoded buffer using URL escape sequences");
        c.plain("htmlesc", &p.htmlesc, n, "sequence of HTML-escape characters");
        c.plain("intarray", array(&p.integer), n, "integers separated by commas or semicolons");
        c.plain("strarray", array(&p.string), n, "strings separated by commas or semicolons");
        // The pattern does not compile, because the token defines named groups and occurs
        // several times; see PYTHON_BUGS.md.
        c.plain("numarray", array(&p.number), n, "numbers separated by commas or semicolons");
        c.plain("hexarray", array(r"[0-9A-Fa-f]{2}"), n, "hex sequences separated by commas or semicolons");
        c.add("letters", Alphabet::new(r"[a-zA-Z]").build(n, "alphabetic characters"));
        c.plain("wshenc", &p.wshenc, n, "encoded Windows Scripting Host Scripts (JS/VBS)");
        c.add("alnum", Alphabet::new(r"[a-zA-Z0-9]").build(n, "alphanumeric characters"));
        c.plain("base32", "[A-Z2-7]+|[a-z2-7]+", n, "Base32 encoded strings");
        // The stray `(?:` in the next two is in the reference implementation, where these
        // patterns do not compile either; see PYTHON_BUGS.md.
        c.add("base58", Alphabet::new(r"(?:[1-9A-HJ-NP-Za-km-z]").build(n, "Base58 encoded strings"));
        c.add("base62", Alphabet::new(r"(?:[0-9A-Za-z]").build(n, "Base62 encoded strings"));
        c.add(
            "base64",
            Alphabet::new(r"(?:[0-9a-zA-Z\+/]{4})")
                .suffix(r"(?:(?:[0-9a-zA-Z\+/]{2,3})={0,2})?", 6)
                .token_size(4)
                .build(n, "Base64 encoded strings"),
        );
        c.add("base85", Alphabet::new(r"[-!+*()#-&^-~0-9;-Z]").build(n, "Base85 encoded strings"));
        c.add("ascii85", Alphabet::new(r"[!-u]").build(n, "Ascii85 encoded strings"));
        c.add("z85", Alphabet::new(r"[-0-9a-zA-Z.:+=^!/*?&<>()\[\]{}@%$#]").build(n, "Z85 encoded strings"));
        c.plain("base92", &p.b92, n, "Base92 encoded strings");
        c.add(
            "base64u",
            Alphabet::new(r"[-\w]{4}")
                .suffix(r"(?:[-\w]{2,3}={0,3})?", 6)
                .build(n, "Base64 encoded strings using URL-safe alphabet"),
        );
        c.add("hex", Alphabet::new(r"[0-9a-fA-F]{2}").token_size(2).build(n, "hexadecimal strings"));
        c.add("base16", Alphabet::new(r"[0-9A-F]{2}").token_size(2).build(n, "uppercase hexadecimal strings"));
        c.plain("base16s", tokenize(r"[0-9a-fA-F]+", r"\s*", "", false, true), n, "hexadecimal strings");
        c.add(
            "base64s",
            Alphabet::new(r"[-\s\w\+/]")
                .suffix(r"(?:={0,3})?", 3)
                .build(n, "Base64 encoded strings, separated by whitespace"),
        );
        c.add(
            "base85s",
            Alphabet::new(r"[-!+*()#-&^-~0-9;-Z\s]").build(n, "Base85 encoded string, separated by whitespace"),
        );
        c.add("a85s", Alphabet::new(r"[!-u\s]").build(n, "Ascii85 encoded string, separated by whitespace"));
        c.add(
            "z85s",
            Alphabet::new(r"[-\s0-9a-zA-Z.:+=^!/*?&<>()\[\]{}@%$#]").build(n, "Z85 encoded string, separated by whitespace"),
        );
        c.plain("utf8", &p.utf8, n, "sequences of bytes that can be decoded as UTF8");
        c.plain("hexdump", tokenize(&p.hexline, r"\s*\n", "", false, true), n, "typical hexdump output");
        c.plain("uuenc", &p.uuencode, n, "UUEncoded data");

        // shortcuts
        c.alias("flt", "float");
        c.alias("int", "integer");
        c.alias("num", "number");
        c.alias("str", "string");
        c.alias("b32", "base32");
        c.alias("b58", "base58");
        c.alias("b62", "base62");
        c.alias("b64", "base64");
        c.alias("b85", "base85");
        c.alias("b92", "base92");
        c.alias("a85", "ascii85");
        c.alias("b16", "base16");
        c.alias("b64u", "base64u");
        c.alias("b16s", "base16s");
        c.alias("b64s", "base64s");
        c.alias("b85s", "base85s");
        c.alias("ps", "printable");
        c.alias("hd", "hexdump");
        c.alias("uq", "urlquote");
        c.alias("uh", "urlhex");
        c
    })
}

/// The enumeration `wallets`: addresses of crypto currency wallets.
pub fn wallets() -> &'static Collection {
    static COLLECTION: OnceLock<Collection> = OnceLock::new();
    COLLECTION.get_or_init(|| {
        // https://gist.github.com/etherx-dev/76559d9e6d916917a960e33ceea91481
        const WALLETS: &[(&str, &str)] = &[
            ("ADA", r"addr1[a-z0-9]{53,98}|addr_test1[a-z0-9]{53,98}|(Ae2|DdzFF)[1-9A-HJ-NP-Za-km-z]{50,104}"),
            ("ALGO", r"[A-Z2-7]{58}"),
            ("ATOM", r"cosmos[-\w\.]{10,}"),
            ("AVAX", r"(X-|P-)avax1[0ac-hj-np-z2-9]{38}"),
            ("BCH", r"(bitcoincash:)?(q|p)[0ac-hj-np-z2-9]{41}|(BITCOINCASH:)?(Q|P)[0AC-HJ-NP-Z2-9]{41}"),
            ("BTC", r"(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{25,59})"),
            ("DASH", r"X[1-9A-HJ-NP-Za-km-z]{33}"),
            ("DOGE", r"D{1}[5-9A-HJ-NP-U]{1}[1-9A-HJ-NP-Za-km-z]{32}"),
            ("DOT", r"1[0-9a-zA-Z]{47}"),
            ("ETH", r"0x[0-9a-fA-F]{40}"),
            ("IOTA", r"iota[a-z0-9]{10,}"),
            ("LSK", r"[0-9]{19}L"),
            ("LTC", r"(?:[LM3][a-km-zA-HJ-NP-Z1-9]{26,33}|ltc1[a-z0-9]{25,87})"),
            ("NEO", r"N[1-9A-HJ-NP-Za-km-z]{33}"),
            ("ONE", r"(?:bnb|one)1[a-z0-9]{38}"),
            ("ONT", r"A[1-9A-HJ-NP-Za-km-z]{33}"),
            ("RONIN", r"ronin:[0-9a-fA-F]{40}"),
            ("RVN", r"R[1-9A-HJ-NP-Za-km-z]{33}"),
            ("SOLANA", r"[1-9A-HJ-NP-Za-km-z]{43,44}"),
            ("TERRA", r"terra1[a-z0-9]{38}"),
            ("TON", r"[UE][Qf][0-9a-zA-Z_-]{46}"),
            ("TRON", r"T[A-Za-z1-9]{33}"),
            ("WIF", r"5[HJK][1-9A-HJ-NP-Za-km-z]{49}"),
            ("XEM", r"N[A-Z2-7]{39}|N[A-Z2-7]{4,7}(?:-[A-Z2-7]{4,7}){4,6}"),
            ("XLM", r"G[A-D][A-Z2-7]{54}"),
            ("XMR", r"4[0-9AB][1-9A-HJ-NP-Za-km-z]{90,120}"),
            ("XNO", r"(?:nano|xrb)_[13][13-9a-km-uw-z]{59}"),
            ("XRP", r"r[0-9a-zA-Z]{24,34}|X[1-9A-HJ-NP-Za-km-z]{46}"),
            ("XTZ", r"(?:tz[123]|KT1)[1-9A-HJ-NP-Za-km-z]{33}"),
            (
                "ZCASH",
                r"(t[13][1-9A-HJ-NP-Za-km-z]{33}|zc[1-9A-HJ-NP-Za-km-z]{76,93}|zs1[0ac-hj-np-z2-9]{75}|u1[0ac-hj-np-z2-9]{100,1000})",
            ),
        ];
        let mut c = Collection::new();
        for (name, pattern) in WALLETS {
            c.plain(*name, *pattern, Flags::NONE, "");
        }
        c
    })
}

/// The enumeration `indicators`: patterns for indicators.
pub fn indicators() -> &'static Collection {
    static COLLECTION: OnceLock<Collection> = OnceLock::new();
    COLLECTION.get_or_init(|| {
        let p = parts();
        let n = Flags::NONE;
        let mut c = Collection::new();
        let hash = |size: i64, description: &'static str| Alphabet::new("[0-9A-Fa-f]").bounds(size, size).build(n, description);
        c.plain("date", &p.date, n, "date or timestamp value in a common format");
        c.plain("domain", &p.serrated_domain, n, "domain names");
        c.plain("email", &p.email, n, "email addresses");
        c.plain("guid", &p.guid, n, "Windows GUID");
        c.plain("ipv4", &p.serrated_ipv4, n, "IPv4 address string");
        c.plain("ipv6", &p.ipv6, n, "IPv6 address string");
        c.plain("host", &p.serrated_host, n, "domain or IPv4 optionally followed by colon and port");
        c.plain("socket", &p.serrated_socket, n, "domain or IPv4 followed by colon and port number");
        c.plain("url", &p.serrated_url, n, "uniform resource locator addresses");
        c.add("md5", hash(32, "hex strings of length 32"));
        c.add("sha1", hash(40, "hex strings of length 40"));
        c.add("sha256", hash(64, "hex strings of length 64"));
        c.plain("subdomain", &p.subdomain, n, "domain containing at least three parts including TLD");
        c.plain("pem", &p.pem, n, "PEM encoded cryptographic parameters");
        c.plain("path", &p.any_path, n, "any file path");
        c.plain("nixpath", &p.nix_path, n, "file paths (Linux)");
        c.plain("winpath", &p.win_path, n, "file paths (Windows)");
        c.plain("tpath", &p.any_path_terse, n, "file paths without whitespace");
        c.plain("nixtpath", &p.nix_path_terse, n, "tpath for Linux");
        c.plain("wintpath", &p.win_path_terse, n, "tpath for Windows");
        c.plain("evar", &p.win_env_variable, n, "Windows environment variable, i.e. %AppData%");
        c.alias("hostname", "host");
        c
    })
}

/// The enumeration `defanged`: patterns for defanged indicators.
pub fn defanged() -> &'static Collection {
    static COLLECTION: OnceLock<Collection> = OnceLock::new();
    COLLECTION.get_or_init(|| {
        let p = parts();
        let mut c = Collection::new();
        c.plain("host", &p.defanged_host, Flags::NONE, "");
        c.plain("url", &p.defanged_url, Flags::NONE, "");
        c
    })
}

/// The collection with the given name: `formats`, `indicators`, `checks`, `wallets` or
/// `defanged`.
pub fn collection(name: &str) -> Option<&'static Collection> {
    match name {
        "formats" => Some(formats()),
        "indicators" => Some(indicators()),
        "checks" => Some(checks()),
        "wallets" => Some(wallets()),
        "defanged" => Some(defanged()),
        _ => None,
    }
}

/// Attempts to construct a pattern from a given format that includes the given lower and upper
/// bounds on the total match size. This is not always possible; the pattern is then returned
/// as it is.
pub fn pattern_with_size_limits(p: &Pattern, lower: Option<i64>, upper: Option<i64>) -> Pattern {
    let lower = lower.unwrap_or(0).max(0);
    let upper = upper.unwrap_or(0).max(0);
    if let Some(alphabet) = &p.alphabet {
        // The bounds of the given pattern are those for the number of repetitions; they are
        // replaced by the new ones, which are converted again.
        let mut sized = alphabet.clone().bounds(lower, upper).build(p.flags, "");
        sized.name = p.name;
        return sized;
    }
    let formats = formats();
    let is = |name: &str| formats.get(name).is_some_and(|q| q.same(p));
    // The flags of the result are those of the integer format, as in the reference.
    let flags = formats.get("int").map(|q| q.flags).unwrap_or(Flags::NONE);
    let pattern = if is("int") {
        sized_pattern_integer(lower, upper)
    } else if is("cmdstr") {
        sized_pattern_cmdstr(lower, upper)
    } else if is("string") {
        sized_pattern_string(lower, upper)
    } else {
        return p.clone();
    };
    let mut sized = Pattern::new(pattern, flags);
    sized.name = p.name;
    sized
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_fields() {
        assert_eq!(fmt("a{x}b{{1,2}}{y}", &[("x", "X"), ("y", "{}")]), "aXb{1,2}{}");
    }

    #[test]
    fn identifiers() {
        assert_eq!(normalize_to_identifier("-foo--bar baz."), "foo_bar_baz");
    }
}
