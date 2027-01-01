//! Command line parsing for units.
//!
//! The Python reference implementation parses unit arguments with `argparse`. Which argument a
//! token belongs to is decided by argparse's own algorithm, with all of its quirks: abbreviated
//! long options, joined short options, negative numbers, and the way positional arguments are
//! spread over the gaps between options. This module is a port of that algorithm (CPython 3.13),
//! so that a command line means the same thing here as it does there.

use crate::args::spec::{Interface, Kind, Nargs, Param};
use crate::error::{Error, Result};

/// The options that every unit understands.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Generic {
    pub lenient: u32,
    pub quiet: bool,
    pub verbose: u32,
    pub reverse: bool,
    pub trypass: bool,
    pub iff: u32,
    /// The change in frame depth that the trailing bracket argument requests.
    pub nesting: i32,
    pub squeeze: bool,
    /// Set when help was requested: `Some(true)` for the compact form.
    pub help: Option<bool>,
    /// Whether the unit runs as a command and writes log messages. A unit that is used as a
    /// library is detached: it logs nothing and reports problems as errors.
    pub attached: bool,
}

/// What the command line said about one parameter, before any type conversion.
#[derive(Clone, Debug, PartialEq)]
pub enum Raw {
    Flag(bool),
    Count(u32),
    One(String),
    Many(Vec<String>),
    /// An option with an optional value was given without one.
    Constant,
    /// A positional with an optional value received none.
    Default,
}

#[derive(Clone, Debug, Default)]
pub struct Parsed {
    pub generic: Generic,
    /// The raw value of each parameter that the command line mentions, by parameter index.
    pub values: Vec<(usize, Raw)>,
    /// The destinations in the order in which the command line set them.
    pub order: Vec<&'static str>,
    /// The arguments that no parameter accepted.
    pub extras: Vec<String>,
}

impl Parsed {
    pub fn get(&self, index: usize) -> Option<&Raw> {
        self.values.iter().find(|(k, _)| *k == index).map(|(_, v)| v)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Target {
    Param(usize),
    Help(bool),
    Lenient,
    Quiet,
    Verbose,
    Reverse,
    Try,
    Iff,
}

struct Action {
    target: Target,
    flags: Vec<&'static str>,
    nargs: Nargs,
    group: Option<u32>,
    name: String,
}

fn usage(message: impl Into<String>) -> Error {
    Error::Usage(message.into())
}

struct Atom {
    set: &'static str,
    min: usize,
    max: usize,
}

const MANY: usize = usize::MAX;

fn nargs_pattern(nargs: Nargs, option: bool) -> Vec<Atom> {
    let a = |set, min, max| Atom { set, min, max };
    if option {
        return match nargs {
            Nargs::One => vec![a("A", 1, 1)],
            Nargs::Optional => vec![a("A", 0, 1)],
            Nargs::ZeroOrMore => vec![a("A", 0, MANY)],
            Nargs::OneOrMore => vec![a("A", 1, MANY)],
            Nargs::Remainder => vec![a("AO", 0, MANY)],
            Nargs::Zero => vec![],
        };
    }
    match nargs {
        Nargs::One => vec![a("-", 0, MANY), a("A", 1, 1), a("-", 0, MANY)],
        Nargs::Optional => vec![a("-", 0, MANY), a("A", 0, 1), a("-", 0, MANY)],
        Nargs::ZeroOrMore => vec![a("-", 0, MANY), a("A-", 0, MANY)],
        Nargs::OneOrMore => vec![a("-", 0, MANY), a("A", 1, 1), a("A-", 0, MANY)],
        Nargs::Remainder => vec![a("AO-", 0, MANY)],
        Nargs::Zero => vec![],
    }
}

/// Matches a sequence of groups at the start of the pattern string, greedily and with
/// backtracking, like `re.match` does for the patterns that argparse builds. Returns the length
/// of each group.
fn match_groups(groups: &[Vec<Atom>], subject: &[u8]) -> Option<Vec<usize>> {
    let flat: Vec<(usize, &Atom)> =
        groups.iter().enumerate().flat_map(|(g, atoms)| atoms.iter().map(move |a| (g, a))).collect();
    let mut lengths = vec![0usize; groups.len()];

    fn walk(flat: &[(usize, &Atom)], k: usize, subject: &[u8], pos: usize, lengths: &mut Vec<usize>) -> bool {
        if k == flat.len() {
            return true;
        }
        let (group, atom) = flat[k];
        let mut available = 0;
        while pos + available < subject.len()
            && available < atom.max
            && atom.set.as_bytes().contains(&subject[pos + available])
        {
            available += 1;
        }
        if available < atom.min {
            return false;
        }
        let mut count = available;
        loop {
            lengths[group] += count;
            if walk(flat, k + 1, subject, pos + count, lengths) {
                return true;
            }
            lengths[group] -= count;
            if count == atom.min {
                return false;
            }
            count -= 1;
        }
    }

    if walk(&flat, 0, subject, 0, &mut lengths) {
        Some(lengths)
    } else {
        None
    }
}

fn is_negative_number(text: &str) -> bool {
    let Some(rest) = text.strip_prefix('-') else { return false };
    if rest.is_empty() {
        return false;
    }
    if rest.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    match rest.split_once('.') {
        Some((head, tail)) => {
            head.bytes().all(|b| b.is_ascii_digit()) && !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit())
        }
        None => false,
    }
}

/// One way to read a token as an option: the action, the option string that matched, the
/// separator, and a value that is attached to the token.
type OptionTuple = (Option<usize>, String, Option<String>, Option<String>);

struct Parser<'a> {
    interface: &'a Interface,
    actions: Vec<Action>,
    has_negative_number_options: bool,
}

impl<'a> Parser<'a> {
    fn new(interface: &'a Interface) -> Parser<'a> {
        let mut actions = Vec::new();
        let mut add = |target, flags: &[&'static str], nargs| {
            actions.push(Action { target, flags: flags.to_vec(), nargs, group: None, name: flags.join("/") })
        };
        add(Target::Help(false), &["-h", "--help"], Nargs::Zero);
        add(Target::Help(true), &["-H"], Nargs::Zero);
        add(Target::Help(true), &["-?"], Nargs::Zero);
        add(Target::Lenient, &["-L", "--lenient"], Nargs::Zero);
        add(Target::Quiet, &["-Q", "--quiet"], Nargs::Zero);
        add(Target::Verbose, &["-v", "--verbose"], Nargs::Zero);
        if interface.reversible {
            add(Target::Reverse, &["-R", "--reverse"], Nargs::Zero);
        }
        add(Target::Try, &["-T", "--try"], Nargs::Zero);
        if interface.handles {
            add(Target::Iff, &["-F", "--iff"], Nargs::Zero);
        }
        for (index, param) in interface.params.iter().enumerate() {
            actions.push(Action {
                target: Target::Param(index),
                flags: param.flags.to_vec(),
                nargs: param.nargs,
                group: param.group,
                name: action_name(param),
            });
        }
        let has_negative_number_options =
            actions.iter().any(|a| a.flags.iter().any(|f| is_negative_number(f)));
        Parser { interface, actions, has_negative_number_options }
    }

    fn option(&self, flag: &str) -> Option<usize> {
        self.actions.iter().position(|a| a.flags.contains(&flag))
    }

    fn all_flags(&self) -> impl Iterator<Item = (usize, &'static str)> + '_ {
        self.actions.iter().enumerate().flat_map(|(k, a)| a.flags.iter().map(move |f| (k, *f)))
    }

    fn option_tuples(&self, token: &str) -> Vec<OptionTuple> {
        let mut result = Vec::new();
        let bytes = token.as_bytes();
        let (prefix, sep, explicit) = match token.split_once('=') {
            Some((p, e)) => (p, Some("=".to_string()), Some(e.to_string())),
            None => (token, None, None),
        };
        if bytes[1] == b'-' {
            for (k, flag) in self.all_flags() {
                if flag.starts_with(prefix) {
                    result.push((Some(k), flag.to_string(), sep.clone(), explicit.clone()));
                }
            }
        } else {
            let mut chars = token.char_indices();
            chars.next();
            let cut = chars.nth(1).map(|(i, _)| i).unwrap_or(token.len());
            let short_prefix = &token[..cut];
            let short_explicit = &token[cut..];
            for (k, flag) in self.all_flags() {
                if flag == short_prefix {
                    result.push((Some(k), flag.to_string(), Some(String::new()), Some(short_explicit.to_string())));
                } else if flag.starts_with(prefix) {
                    result.push((Some(k), flag.to_string(), sep.clone(), explicit.clone()));
                }
            }
        }
        result
    }

    fn parse_optional(&self, token: &str) -> Option<Vec<OptionTuple>> {
        if !token.starts_with('-') {
            return None;
        }
        if let Some(k) = self.option(token) {
            return Some(vec![(Some(k), token.to_string(), None, None)]);
        }
        if token.chars().count() == 1 {
            return None;
        }
        if let Some((option, explicit)) = token.split_once('=') {
            if let Some(k) = self.option(option) {
                return Some(vec![(Some(k), option.to_string(), Some("=".into()), Some(explicit.to_string()))]);
            }
        }
        let tuples = self.option_tuples(token);
        if !tuples.is_empty() {
            return Some(tuples);
        }
        if is_negative_number(token) && !self.has_negative_number_options {
            return None;
        }
        if token.contains(' ') {
            return None;
        }
        Some(vec![(None, token.to_string(), None, None)])
    }

    fn match_argument(&self, action: usize, pattern: &[u8]) -> Result<usize> {
        let a = &self.actions[action];
        let groups = vec![nargs_pattern(a.nargs, !a.flags.is_empty())];
        match match_groups(&groups, pattern) {
            Some(lengths) => Ok(lengths[0]),
            None => {
                let message = match a.nargs {
                    Nargs::One => "expected one argument",
                    Nargs::Optional => "expected at most one argument",
                    Nargs::OneOrMore => "expected at least one argument",
                    _ => "expected a different number of arguments",
                };
                Err(usage(format!("argument {}: {}", a.name, message)))
            }
        }
    }

    fn match_arguments_partial(&self, positionals: &[usize], pattern: &[u8]) -> Vec<usize> {
        for count in (1..=positionals.len()).rev() {
            let groups: Vec<Vec<Atom>> =
                positionals[..count].iter().map(|k| nargs_pattern(self.actions[*k].nargs, false)).collect();
            if let Some(mut lengths) = match_groups(&groups, pattern) {
                let end: usize = lengths.iter().sum();
                if end < pattern.len() && pattern[end] == b'O' {
                    while lengths.last() == Some(&0) {
                        lengths.pop();
                    }
                }
                return lengths;
            }
        }
        Vec::new()
    }
}

fn action_name(param: &Param) -> String {
    if !param.flags.is_empty() {
        param.flags.join("/")
    } else if let Some(metavar) = param.metavar {
        metavar.to_string()
    } else {
        param.dest.to_string()
    }
}

/// Splits the trailing bracket argument off a command line; returns the remaining arguments,
/// the requested nesting, and whether outputs are squeezed.
pub fn split_nesting(argv: &[String]) -> (Vec<String>, i32, bool) {
    let mut args = argv.to_vec();
    let mut nesting = 0i32;
    let mut squeeze = false;
    if let Some(last) = args.last().filter(|a| !a.is_empty()) {
        // The reference implementation turns on squeezing for any last argument that starts
        // with `[]`, even if it is data; see PYTHON_BUGS.md. Here it has to be framing syntax.
        let (nestarg, squeezed) = match last.strip_prefix("[]") {
            Some(rest) => (rest, true),
            None => (last.as_str(), false),
        };
        let count = nestarg.chars().count() as i32;
        if nestarg.chars().all(|c| c == ']') {
            nesting = -count;
            squeeze = squeezed;
            args.pop();
        } else if nestarg.chars().all(|c| c == '[') {
            nesting = count;
            squeeze = squeezed;
            args.pop();
        }
    }
    (args, nesting, squeeze)
}

pub fn parse(interface: &Interface, argv: &[String]) -> Result<Parsed> {
    let parser = Parser::new(interface);
    let (args, nesting, squeeze) = split_nesting(argv);
    let mut parsed = Parsed::default();
    parsed.generic.nesting = nesting;
    parsed.generic.squeeze = squeeze;

    let mut option_tuples: Vec<Option<Vec<OptionTuple>>> = Vec::with_capacity(args.len());
    let mut pattern: Vec<u8> = Vec::with_capacity(args.len());
    let mut literal = false;
    for arg in &args {
        if literal {
            pattern.push(b'A');
            option_tuples.push(None);
        } else if arg == "--" {
            pattern.push(b'-');
            option_tuples.push(None);
            literal = true;
        } else {
            match parser.parse_optional(arg) {
                None => {
                    pattern.push(b'A');
                    option_tuples.push(None);
                }
                some => {
                    pattern.push(b'O');
                    option_tuples.push(some);
                }
            }
        }
    }

    let mut seen: Vec<usize> = Vec::new();
    let mut seen_non_default: Vec<usize> = Vec::new();
    let mut extras: Vec<String> = Vec::new();
    let mut positionals: Vec<usize> =
        (0..parser.actions.len()).filter(|k| parser.actions[*k].flags.is_empty()).collect();

    let mut take = |parsed: &mut Parsed, action: usize, values: Vec<String>, by_option: bool| -> Result<()> {
        let a = &parser.actions[action];
        if !seen.contains(&action) {
            seen.push(action);
        }
        if by_option || !values.is_empty() {
            if let Some(group) = a.group {
                if let Some(other) = seen_non_default
                    .iter()
                    .find(|k| **k != action && parser.actions[**k].group == Some(group))
                {
                    return Err(usage(format!(
                        "argument {}: not allowed with argument {}",
                        a.name, parser.actions[*other].name
                    )));
                }
            }
            if !seen_non_default.contains(&action) {
                seen_non_default.push(action);
            }
        }
        let generic = &mut parsed.generic;
        let index = match a.target {
            Target::Help(compact) => {
                generic.help = Some(compact);
                return Ok(());
            }
            Target::Lenient => {
                generic.lenient += 1;
                return Ok(());
            }
            Target::Quiet => {
                generic.quiet = true;
                return Ok(());
            }
            Target::Verbose => {
                generic.verbose += 1;
                return Ok(());
            }
            Target::Reverse => {
                generic.reverse = true;
                return Ok(());
            }
            Target::Try => {
                generic.trypass = true;
                return Ok(());
            }
            Target::Iff => {
                generic.iff += 1;
                return Ok(());
            }
            Target::Param(index) => index,
        };
        let param = &parser.interface.params[index];
        if !parsed.order.contains(&param.dest) {
            parsed.order.push(param.dest);
        }
        let position = parsed.values.iter().position(|(k, _)| *k == index);
        let raw = match param.kind {
            Kind::StoreTrue => Raw::Flag(true),
            Kind::StoreFalse => Raw::Flag(false),
            Kind::Count => {
                let previous = match position.map(|p| &parsed.values[p].1) {
                    Some(Raw::Count(n)) => *n,
                    _ => 0,
                };
                Raw::Count(previous + 1)
            }
            Kind::Store | Kind::Append => {
                let value = match (a.nargs, values.len()) {
                    (Nargs::Optional, 0) => {
                        if by_option {
                            Raw::Constant
                        } else {
                            Raw::Default
                        }
                    }
                    (Nargs::One, 1) | (Nargs::Optional, 1) => Raw::One(values.into_iter().next().unwrap()),
                    (Nargs::ZeroOrMore, 0) if !by_option => Raw::Default,
                    _ => Raw::Many(values),
                };
                if param.kind == Kind::Append {
                    let mut items = match position.map(|p| parsed.values[p].1.clone()) {
                        Some(Raw::Many(items)) => items,
                        _ => Vec::new(),
                    };
                    match value {
                        Raw::One(v) => items.push(v),
                        Raw::Many(v) => items.extend(v),
                        _ => {}
                    }
                    Raw::Many(items)
                } else {
                    value
                }
            }
        };
        match position {
            Some(p) => parsed.values[p].1 = raw,
            None => parsed.values.push((index, raw)),
        }
        Ok(())
    };

    let consume_positionals = |parsed: &mut Parsed,
                               positionals: &mut Vec<usize>,
                               take: &mut dyn FnMut(&mut Parsed, usize, Vec<String>, bool) -> Result<()>,
                               mut start: usize|
     -> Result<usize> {
        let counts = parser.match_arguments_partial(positionals, &pattern[start..]);
        for (action, count) in positionals.iter().zip(&counts) {
            let mut values: Vec<String> = args[start..start + count].to_vec();
            if parser.actions[*action].nargs != Nargs::Remainder {
                if let Some(offset) = pattern[start..start + count].iter().position(|c| *c == b'-') {
                    values.remove(offset);
                }
            }
            start += count;
            take(parsed, *action, values, false)?;
        }
        positionals.drain(..counts.len());
        Ok(start)
    };

    let max_option_index = option_tuples.iter().rposition(|t| t.is_some());
    let mut start = 0usize;
    if let Some(max_option_index) = max_option_index {
        while start <= max_option_index {
            let next_option =
                (start..=max_option_index).find(|k| option_tuples[*k].is_some()).unwrap_or(max_option_index + 1);
            if start != next_option {
                let end = consume_positionals(&mut parsed, &mut positionals, &mut take, start)?;
                if end > start {
                    start = end;
                    continue;
                }
                start = end;
            }
            if option_tuples[start].is_none() {
                extras.extend(args[start..next_option].iter().cloned());
                start = next_option;
            }
            let tuples = option_tuples[start].as_ref().unwrap();
            if tuples.len() > 1 {
                let matches: Vec<&str> = tuples.iter().map(|t| t.1.as_str()).collect();
                return Err(usage(format!(
                    "ambiguous option: {} could match {}",
                    args[start],
                    matches.join(", ")
                )));
            }
            let (mut action, mut option_string, mut sep, mut explicit) = tuples[0].clone();
            let mut pending: Vec<(usize, Vec<String>)> = Vec::new();
            let stop;
            loop {
                let Some(current) = action else {
                    extras.push(args[start].clone());
                    stop = start + 1;
                    break;
                };
                if let Some(explicit_arg) = explicit.clone() {
                    let count = parser.match_argument(current, b"A")?;
                    let second = option_string.chars().nth(1).unwrap_or('-');
                    if count == 0 && second != '-' && !explicit_arg.is_empty() {
                        if sep.as_deref().map_or(false, |s| !s.is_empty()) || explicit_arg.starts_with('-') {
                            return Err(usage(format!(
                                "argument {}: ignored explicit argument {:?}",
                                parser.actions[current].name, explicit_arg
                            )));
                        }
                        pending.push((current, Vec::new()));
                        let mut chars = explicit_arg.chars();
                        let first = chars.next().unwrap();
                        let rest: String = chars.collect();
                        option_string = format!("-{}", first);
                        match parser.option(&option_string) {
                            Some(next) => {
                                action = Some(next);
                                if rest.is_empty() {
                                    sep = None;
                                    explicit = None;
                                } else if let Some(value) = rest.strip_prefix('=') {
                                    sep = Some("=".into());
                                    explicit = Some(value.to_string());
                                } else {
                                    sep = Some(String::new());
                                    explicit = Some(rest);
                                }
                            }
                            None => {
                                extras.push(format!("-{}", explicit_arg));
                                stop = start + 1;
                                break;
                            }
                        }
                    } else if count == 1 {
                        pending.push((current, vec![explicit_arg]));
                        stop = start + 1;
                        break;
                    } else {
                        return Err(usage(format!(
                            "argument {}: ignored explicit argument {:?}",
                            parser.actions[current].name, explicit_arg
                        )));
                    }
                } else {
                    let first = start + 1;
                    let count = parser.match_argument(current, &pattern[first..])?;
                    pending.push((current, args[first..first + count].to_vec()));
                    stop = first + count;
                    break;
                }
            }
            for (action, values) in pending {
                take(&mut parsed, action, values, true)?;
            }
            start = stop;
        }
    }
    let stop = consume_positionals(&mut parsed, &mut positionals, &mut take, start)?;
    extras.extend(args[stop..].iter().cloned());

    if parsed.generic.help.is_some() {
        return Ok(parsed);
    }
    let required: Vec<&str> = parser
        .actions
        .iter()
        .enumerate()
        .filter(|(k, a)| {
            !seen.contains(k)
                && match a.target {
                    Target::Param(index) => interface.params[index].required,
                    _ => false,
                }
        })
        .map(|(_, a)| a.name.as_str())
        .collect();
    if !required.is_empty() {
        return Err(usage(format!("the following arguments are required: {}", required.join(", "))));
    }
    parsed.extras = extras;
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::spec::{Def, Type};

    fn param(dest: &'static str, flags: &'static [&'static str], kind: Kind, nargs: Nargs, required: bool) -> Param {
        Param {
            dest,
            flags,
            kind,
            nargs,
            ty: Type::Plain,
            default: Def::None,
            constant: Def::None,
            choices: None,
            required,
            metavar: None,
            help: None,
            group: None,
        }
    }

    fn interface(params: &'static [Param]) -> Interface {
        Interface {
            name: "test",
            module: "test",
            doc: "",
            reversible: true,
            handles: false,
            filter: false,
            finish: false,
            filter_everything: false,
            params,
        }
    }

    fn argv(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn nesting_is_split_off() {
        assert_eq!(split_nesting(&argv(&["a", "[["])), (argv(&["a"]), 2, false));
        assert_eq!(split_nesting(&argv(&["a", "]"])), (argv(&["a"]), -1, false));
        assert_eq!(split_nesting(&argv(&["a", "[]]]"])), (argv(&["a"]), -2, true));
        assert_eq!(split_nesting(&argv(&["a", "[]"])), (argv(&["a"]), 0, true));
        assert_eq!(split_nesting(&argv(&["a", "[x"])), (argv(&["a", "[x"]), 0, false));
        assert_eq!(split_nesting(&argv(&["a", "[]x"])), (argv(&["a", "[]x"]), 0, false));
    }

    #[test]
    fn options_and_positionals_are_assigned_like_argparse() {
        let params: &'static [Param] = Box::leak(Box::new([
            param("argument", &[], Kind::Store, Nargs::ZeroOrMore, false),
            param("bigendian", &["-E", "--bigendian"], Kind::StoreTrue, Nargs::Zero, false),
            param("blocksize", &["-B", "--blocksize"], Kind::Store, Nargs::One, false),
        ]));
        let i = interface(params);
        let p = parse(&i, &argv(&["-B3", "btoi[-2]:H:BEEF"])).unwrap();
        assert_eq!(p.get(2), Some(&Raw::One("3".into())));
        assert_eq!(p.get(0), Some(&Raw::Many(vec!["btoi[-2]:H:BEEF".into()])));
        let p = parse(&i, &argv(&["-EB", "4", "1", "2", "-R"])).unwrap();
        assert_eq!(p.get(1), Some(&Raw::Flag(true)));
        assert_eq!(p.get(2), Some(&Raw::One("4".into())));
        assert!(p.generic.reverse);
        let p = parse(&i, &argv(&["--block=2", "-5", "--", "-E"])).unwrap();
        assert_eq!(p.get(2), Some(&Raw::One("2".into())));
        assert_eq!(p.get(0), Some(&Raw::Many(vec!["-5".into(), "-E".into()])));
        assert_eq!(parse(&i, &argv(&["--nope"])).unwrap().extras, argv(&["--nope"]));
        assert_eq!(parse(&i, &argv(&["1", "-E", "2"])).unwrap().extras, argv(&["2"]));
        assert!(parse(&i, &argv(&["-B"])).is_err());
    }
}
