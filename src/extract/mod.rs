//! The shared behaviour of units that extract named items from a container.
//!
//! A port of the base classes in `refinery.units.formats`.
//!
//! # Writing an extractor
//!
//! A unit that extracts items with a path implements [`PathExtractor`]: its `unpack` method
//! lists the items of the input as [`Item`]s, each with a path, data that can be lazy, and
//! meta variables. Everything else is shared and comes with the blanket implementation of
//! `Unit` for path extractors: the path patterns and their fuzzy matching, `-l`, `-j`, `-d`,
//! `-r`, `-x`, `-P`, the numbering of repeated paths, generated names for items without a
//! path, and the handling of items that cannot be read.
//!
//! ```ignore
//! #[derive(Default)]
//! pub struct XtCpio;
//!
//! impl PathExtractor for XtCpio {
//!     fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
//!         let mut reader = StructReader::new(&data.data);
//!         while let Some(entry) = next_entry(&mut reader)? {
//!             items.push(archive::pack(args, entry.name, entry.date, entry.data)?);
//!         }
//!         Ok(())
//!     }
//!
//!     fn handles(&self, data: &[u8]) -> Option<bool> {
//!         Some(data.starts_with(b"070701"))
//!     }
//! }
//! ```
//!
//! `src/units/formats/archive/xtcpio.rs` is the worked example. Items that were pushed before
//! `unpack` returns an error are discarded together with the error, as in Python, where the
//! results of the generator are collected before any of them is emitted.
//!
//! The modules:
//! - [`archive`]: `ArchiveUnit`, with the password and the date of an item.
//! - [`date`]: dates of items.
//! - [`encoder`]: `JSONEncoderUnit`, for units that show parsed data as JSON.
//! - [`table`]: `JSONTableUnit`.
//! - [`xmlpath`]: `XMLToPathExtractorUnit`, which derives paths from a tree of tagged nodes.
//! - [`fnmatch`]: shell wildcard patterns.

pub mod archive;
pub mod date;
pub mod encoder;
pub mod fnmatch;
pub mod table;
pub mod xmlpath;

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::pyre::{Flags, Regex};
use crate::unit::{Out, Unit};
use crate::value::Value;

/// Reports a problem that does not stop the unit, like `Unit.log_warn`.
pub fn log_warn(args: &Args, message: impl AsRef<str>) {
    if args.generic.attached && !args.generic.quiet {
        eprintln!("({}) warning: {}", args.interface.name.replace('_', "-"), message.as_ref());
    }
}

/// Reports what the unit does when `-v` is given, like `Unit.log_info`.
pub fn log_info(args: &Args, message: impl AsRef<str>) {
    if args.generic.attached && !args.generic.quiet && args.generic.verbose >= 1 {
        eprintln!("({}) comment: {}", args.interface.name.replace('_', "-"), message.as_ref());
    }
}

/// Whether the unit runs with `-vv`, like the return value of `Unit.log_debug`. An extractor
/// then fails for an item that cannot be read instead of skipping it.
pub fn log_debug(args: &Args) -> bool {
    args.generic.attached && !args.generic.quiet && args.generic.verbose >= 2
}

/// `EndOfStringNotFound`: the error of an extractor that cannot find where a string ends.
pub fn end_of_string_not_found() -> Error {
    Error::Value("end of string could not be determined".into())
}

/// Normalizes a path that is separated by backward or forward slashes to forward slashes.
pub fn pathspec(expression: &str) -> String {
    expression.replace('\\', "/")
}

/// Returns the given names in their order, with a number appended to every name that occurs
/// more than once: the copies of a name are counted in order, and a number is skipped when the
/// numbered name would be equal to another given name or to an earlier numbered one.
pub fn number_repeated_names(names: &[String], separator: &str) -> Vec<String> {
    let mut occurrences: HashMap<&str, usize> = HashMap::new();
    for name in names {
        *occurrences.entry(name).or_default() += 1;
    }
    let mut taken: HashSet<String> = names.iter().cloned().collect();
    let mut counters: HashMap<&str, usize> = HashMap::new();
    let mut numbered = Vec::with_capacity(names.len());
    for name in names {
        if occurrences[name.as_str()] < 2 {
            numbered.push(name.clone());
            continue;
        }
        let counter = counters.entry(name).or_default();
        let candidate = loop {
            *counter += 1;
            let candidate = format!("{}{}{}", name, separator, counter);
            if !taken.contains(&candidate) {
                break candidate;
            }
        };
        taken.insert(candidate.clone());
        numbered.push(candidate);
    }
    numbered
}

/// The data of an item: available, or computed when the item is extracted.
enum Source<'a> {
    Ready(Cow<'a, [u8]>),
    Lazy(Box<dyn FnMut() -> Result<Vec<u8>> + 'a>),
    Released,
}

/// One item of a container: `UnpackResult`.
///
/// The data can be given as a closure, which only runs if the item is selected; its result is
/// kept, so that it runs once even if several patterns select the item. A closure that fails
/// with `Error::Partial` has the item extracted from the partial data when the unit runs with
/// `-L`, and any failure makes the unit skip the item with a warning.
pub struct Item<'a> {
    pub path: String,
    /// The meta variables of the output chunk, in addition to the path.
    pub meta: Vec<(String, Value)>,
    data: Source<'a>,
}

impl<'a> Item<'a> {
    /// An item whose data is available.
    pub fn new(path: impl Into<String>, data: impl Into<Cow<'a, [u8]>>) -> Item<'a> {
        Item { path: path.into(), meta: Vec::new(), data: Source::Ready(data.into()) }
    }

    /// An item whose data is computed when it is needed.
    pub fn lazy(path: impl Into<String>, data: impl FnMut() -> Result<Vec<u8>> + 'a) -> Item<'a> {
        Item { path: path.into(), meta: Vec::new(), data: Source::Lazy(Box::new(data)) }
    }

    /// Adds a meta variable. As in Python, a variable whose value is `None` is not set.
    pub fn with(mut self, name: impl Into<String>, value: Value) -> Item<'a> {
        self.set(name, value);
        self
    }

    pub fn set(&mut self, name: impl Into<String>, value: Value) {
        if matches!(value, Value::None) {
            return;
        }
        crate::json::dict_set(&mut self.meta, name.into(), value);
    }

    /// The data of the item; a lazy item is computed now.
    pub fn get_data(&mut self) -> Result<&[u8]> {
        if let Source::Lazy(compute) = &mut self.data {
            let data = compute()?;
            self.data = Source::Ready(Cow::Owned(data));
        }
        match &self.data {
            Source::Ready(data) => Ok(data),
            _ => Err(Error::Critical(format!("The data of {} was already handed out.", self.path))),
        }
    }

    /// Replaces the data of the item.
    pub fn set_data(&mut self, data: Vec<u8>) {
        self.data = Source::Ready(Cow::Owned(data));
    }

    /// Drops the data of the item and returns it if it was computed.
    pub fn release(&mut self) -> Option<Vec<u8>> {
        match std::mem::replace(&mut self.data, Source::Released) {
            Source::Ready(data) => Some(data.into_owned()),
            _ => None,
        }
    }

    /// `check_variable_names_of_unit`: an item must not set a variable that every chunk has.
    pub fn check(&self) -> Result<()> {
        for (name, _) in &self.meta {
            if crate::meta::is_derived_name(name) {
                return Err(Error::Value(format!(
                    "A unit attempted to set the meta variable \"{}\", but that name is reserved for a property that is derived from the chunk.",
                    name
                )));
            }
        }
        Ok(())
    }
}

/// How the path of an item is joined with the path of the input: `CustomJoinBehaviour`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Join {
    /// `{root}{sep}{path}`, the default: the item is placed below the path of the input.
    Below,
    /// `{path}`: the path of the input is ignored.
    Replace,
}

/// A unit that extracts items with a virtual path from a container: `PathExtractorUnit`.
pub trait PathExtractor {
    /// Lists the items of the input by adding them to `items`.
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()>;

    /// `CustomPathSeparator`: the separator of path components if it is not the slash.
    fn separator(&self) -> Option<&'static str> {
        None
    }

    /// `CustomJoinBehaviour`.
    fn join(&self) -> Join {
        Join::Below
    }

    /// Whether the unit can process the given data; `None` if it cannot tell.
    fn handles(&self, _data: &[u8]) -> Option<bool> {
        None
    }

    /// What the constructor of the unit does with its arguments.
    fn setup(&mut self, _args: &mut Args) -> Result<()> {
        Ok(())
    }
}

impl<T: PathExtractor> Unit for T {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        extract(self, data, args, out)
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        PathExtractor::handles(self, data)
    }

    fn setup(&mut self, args: &mut Args) -> Result<()> {
        PathExtractor::setup(self, args)
    }
}

/// A pattern that selects items by their path: `PathPattern`.
pub struct PathPattern {
    pub query: String,
    pub regex: bool,
    pub exclude: bool,
    exact: Regex,
    prefixed: Regex,
    caseless: Regex,
    /// For a wildcard pattern with characters outside of ASCII: the pattern in lower case. The
    /// engine for regular expressions ignores case in ASCII only.
    lowered: Option<Regex>,
}

impl PathPattern {
    pub fn new(query: &str, regex: bool, exclude: bool) -> Result<PathPattern> {
        let compile = |text: &str, flags: Flags| Regex::new(text.as_bytes(), flags);
        let translated = if regex { query.to_string() } else { fnmatch::translate(query) };
        let exact = compile(&translated, Flags::NONE)?;
        let prefixed = compile(&format!(".*?{}", translated), Flags::NONE)?;
        let caseless = compile(&translated, Flags::IGNORECASE)?;
        let lowered = if regex {
            None
        } else {
            let lower = fnmatch::translate(&query.to_lowercase());
            Some(compile(&lower, Flags::IGNORECASE)?)
        };
        Ok(PathPattern { query: query.to_string(), regex, exclude, exact, prefixed, caseless, lowered })
    }

    /// Whether the pattern matches the path: entirely for `fuzzy` 0, at its end for 1, and
    /// anywhere for 2.
    pub fn check(&self, path: &str, fuzzy: u32, ignorecase: bool) -> bool {
        let subject = path.as_bytes();
        let all = usize::MAX;
        if !ignorecase {
            return match fuzzy {
                0 => self.exact.fullmatch(subject, 0, all).is_some(),
                1 => self.prefixed.fullmatch(subject, 0, all).is_some(),
                _ => self.exact.search(subject, 0, all).is_some(),
            };
        }
        // The matcher of the reference implementation for a leading wildcard does not ignore
        // case, see PYTHON_BUGS.md.
        if fuzzy == 1 {
            return self.prefixed.fullmatch(subject, 0, all).is_some();
        }
        let lowered;
        let (regex, subject) = match &self.lowered {
            Some(regex) if !path.is_ascii() || !self.query.is_ascii() => {
                lowered = path.to_lowercase();
                (regex, lowered.as_bytes())
            }
            _ => (&self.caseless, subject),
        };
        match fuzzy {
            0 => regex.fullmatch(subject, 0, all).is_some(),
            _ => regex.search(subject, 0, all).is_some(),
        }
    }
}

/// Folds the case of a name at least as far as a case-insensitive regular expression does.
fn caseless(name: &str) -> String {
    name.to_lowercase().replace('\u{131}', "i").replace('\u{307}', "")
}

/// The extension that the reference implementation derives from the content of an item
/// without a path: `FileMagicInfo(data).extension`.
fn guess_extension(data: &[u8]) -> Result<String> {
    Ok(crate::id::FileMagicInfo::new(data).extension)
}

fn check_pattern(text: &str) -> Result<&str> {
    let length = text.chars().count();
    if length >= 0x1000 {
        return Err(Error::Value(format!("Invalid path pattern of length {}.", length)));
    }
    Ok(text)
}

/// The patterns that the arguments of a path extractor define.
fn patterns(args: &Args) -> Result<Vec<PathPattern>> {
    let regex = args.flag("regex");
    let mut patterns = Vec::new();
    let paths = args.list("paths");
    if paths.is_empty() {
        patterns.push(PathPattern::new(if regex { ".*" } else { "*" }, regex, false)?);
    }
    let text = |arg: &crate::args::Arg| -> Result<String> {
        match arg {
            crate::args::Arg::Str(s) => Ok(s.clone()),
            crate::args::Arg::Bytes(b) => Ok(String::from_utf8_lossy(b).into_owned()),
            other => Err(Error::Value(format!("Invalid path pattern: {:?}", other))),
        }
    };
    for path in paths {
        patterns.push(PathPattern::new(check_pattern(&text(path)?)?, regex, false)?);
    }
    for query in args.list("exclude") {
        patterns.push(PathPattern::new(check_pattern(&text(query)?)?, regex, true)?);
    }
    Ok(patterns)
}

/// The name of the meta variable that receives the path: the argument `-P`.
pub fn path_variable(args: &Args) -> Result<String> {
    match args.opt_bytes("path")? {
        Some(name) => String::from_utf8(name.to_vec())
            .map_err(|_| Error::Value("the name of the path variable is not valid UTF-8".into())),
        None => Ok("path".to_string()),
    }
}

/// Joins the path of an item with the root and removes components that are empty or dots; a
/// component of several dots also removes components before it.
fn normalize(path: &str, root: &str, separator: Option<&str>, join: Join) -> String {
    let pathsep = separator.unwrap_or("/");
    let joined = match join {
        Join::Below => format!("{}{}{}", root, pathsep, path),
        Join::Replace => path.to_string(),
    };
    let mut parts: Vec<&str> = match separator {
        Some(separator) => joined.split(separator).collect(),
        None => joined.split(['\\', '/']).collect(),
    };
    while let Some(k) = parts.iter().position(|part| part.trim_matches('.').is_empty()) {
        let parents = parts[k].chars().count().saturating_sub(1);
        parts.drain(k.saturating_sub(parents)..=k);
    }
    parts.join(pathsep)
}

/// A result with the names by which a pattern selects it.
struct Selectable {
    index: usize,
    names: Vec<String>,
    ignorecase: bool,
}

fn select(pattern: &PathPattern, candidates: &[Selectable], args: &Args) -> Vec<usize> {
    let fuzzy = args.count("fuzzy");
    let mut matches = Vec::new();
    for level in fuzzy.min(2)..3 {
        matches = candidates
            .iter()
            .filter(|c| c.names.iter().any(|name| pattern.check(name, level, c.ignorecase)))
            .map(|c| c.index)
            .collect();
        if !matches.is_empty() || args.flag("exact") || fuzzy > 0 {
            break;
        }
    }
    matches
}

/// The data of an item as the unit extracts it: with `-L`, the partial data of a failure.
fn data_of<'i>(item: &'i mut Item, args: &Args) -> Result<&'i [u8]> {
    if let Source::Lazy(compute) = &mut item.data {
        match compute() {
            Ok(data) => item.data = Source::Ready(Cow::Owned(data)),
            Err(Error::Partial { message, partial }) if args.generic.lenient > 0 => {
                log_warn(args, format!("extracting {} despite an error: {}", item.path, message));
                item.data = Source::Ready(Cow::Owned(partial));
            }
            Err(error) => return Err(error),
        }
    }
    item.get_data()
}

/// Gives every item its final path and returns the items that the path patterns select, in the
/// order in which they are extracted: a port of `PathExtractorUnit._selection`. An item appears
/// once for every pattern that selects it.
pub fn selection(
    items: &mut [Item],
    data: &Chunk,
    args: &Args,
    metavar: &str,
    separator: Option<&'static str>,
    join: Join,
) -> Result<Vec<usize>> {
    for item in items.iter() {
        item.check()?;
    }
    let patterns = patterns(args)?;
    let mut root = String::new();
    if args.flag("join_path") {
        match data.meta.stored(metavar) {
            Some(Value::Str(s)) => root = s.clone(),
            Some(Value::Bytes(b)) => root = String::from_utf8_lossy(b).into_owned(),
            Some(other) => return Err(Error::Type(format!("The argument {} is not a buffer or string.", other.repr()))),
            None => {}
        }
    }
    let mut uuid = 0usize;
    for item in items.iter_mut() {
        let mut path = normalize(&item.path, &root, separator, join);
        if path.is_empty() {
            let crc = crate::digest::crc32(&data.data);
            path = format!("_{:08X}.{:04X}", crc, uuid);
            uuid += 1;
            let extension = match data_of(item, args) {
                Ok(content) => guess_extension(content)?,
                Err(error @ Error::NotImplemented(_)) => return Err(error),
                Err(_) => "bin".to_string(),
            };
            if extension != "bin" {
                path = format!("{}.{}", path, extension);
            }
            log_warn(args, format!("read chunk with empty path; using generated name {}", path));
        }
        item.path = path;
    }

    // Number the repeated paths and remember the path that each numbered item had before.
    let pathsep = separator.unwrap_or("/");
    let before: Vec<String> = items.iter().map(|item| item.path.clone()).collect();
    let numbered = number_repeated_names(&before, pathsep);
    for (item, path) in items.iter_mut().zip(numbered) {
        if path != item.path {
            log_info(args, format!("read chunk with duplicate path; deduplicating to {}", path));
            item.path = path;
        }
    }

    // A pattern ignores case for an item unless one of its names differs only by case from a
    // name of an item that has another path before the number.
    let mut owners: HashMap<String, HashSet<&str>> = HashMap::new();
    for (item, base) in items.iter().zip(&before) {
        owners.entry(caseless(&item.path)).or_default().insert(base);
        owners.entry(caseless(base)).or_default().insert(base);
    }
    let ambiguous: HashSet<&str> =
        owners.values().filter(|shared| shared.len() > 1).flat_map(|shared| shared.iter().copied()).collect();
    let mut candidates: Vec<Selectable> = Vec::with_capacity(items.len());
    for (index, (item, base)) in items.iter().zip(&before).enumerate() {
        let mut names = vec![item.path.clone()];
        if *base != item.path {
            names.push(base.clone());
        }
        candidates.push(Selectable { index, names, ignorecase: !ambiguous.contains(base.as_str()) });
    }

    let excludes: Vec<&PathPattern> = patterns.iter().filter(|p| p.exclude).collect();
    if !excludes.is_empty() {
        let mut discard: HashSet<usize> = HashSet::new();
        for pattern in excludes {
            discard.extend(select(pattern, &candidates, args));
        }
        candidates.retain(|c| !discard.contains(&c.index));
    }
    let mut selected = Vec::new();
    for pattern in patterns.iter().filter(|p| !p.exclude) {
        selected.extend(select(pattern, &candidates, args));
    }
    Ok(selected)
}

/// Unpacks the input with the given extractor and emits the selected items: a port of
/// `PathExtractorUnit.process`.
pub fn extract<E: PathExtractor + ?Sized>(unit: &mut E, data: &Chunk, args: &Args, out: &mut Out) -> Result<()> {
    let metavar = path_variable(args)?;
    let mut items: Vec<Item> = Vec::new();
    unit.unpack(data, args, &mut items)?;
    let selected = selection(&mut items, data, args, &metavar, unit.separator(), unit.join())?;
    let mut remaining: HashMap<usize, usize> = HashMap::new();
    for index in &selected {
        *remaining.entry(*index).or_default() += 1;
    }
    let list = args.flag("list");
    let drop = args.flag("drop_path");
    for index in selected {
        let count = remaining.entry(index).or_default();
        *count -= 1;
        let last = *count == 0;
        let item = &mut items[index];
        if list {
            item.check()?;
            let mut chunk = Chunk::new(item.path.as_bytes().to_vec());
            for (name, value) in &item.meta {
                chunk.meta.set(name, value.clone());
            }
            out.emit_chunk(chunk);
            continue;
        }
        if !drop {
            let path = item.path.clone();
            item.set(metavar.clone(), Value::Str(path));
        }
        let outcome = data_of(item, args).map(|bytes| if last { None } else { Some(bytes.to_vec()) });
        let bytes = match outcome {
            Ok(Some(bytes)) => bytes,
            Ok(None) => item.release().unwrap_or_default(),
            // An item that needs something that is not ported is not skipped like an item
            // that cannot be read: the unit reports what is missing.
            Err(error @ Error::NotImplemented(_)) => return Err(error),
            Err(error) => {
                if log_debug(args) {
                    return Err(error);
                }
                let mut message = error.to_string();
                if !message.contains(&item.path) {
                    message = format!("extraction failure for {}: {}", item.path, message);
                }
                if matches!(error, Error::Partial { .. }) {
                    message = format!("{} (use -L to extract it anyway)", message);
                }
                log_warn(args, message);
                continue;
            }
        };
        // The unit fails when it labels a chunk with a variable that every chunk has.
        item.check()?;
        let mut chunk = Chunk::new(bytes);
        for (name, value) in &item.meta {
            chunk.meta.set(name, value.clone());
        }
        out.emit_chunk(chunk);
    }
    Ok(())
}

/// Unpacks the container once with the given extractor and returns, for each given name, the
/// data of the first item that the extractor lists under this name, or `None` if there is none
/// or it cannot be read: a port of `read_parts`. A name that differs only by case or by
/// backslashes in place of forward slashes is used when no item has the exact name.
pub fn read_parts<E: PathExtractor + ?Sized>(
    extractor: &mut E,
    data: &[u8],
    args: &Args,
    names: &[&str],
) -> Result<Vec<Option<Vec<u8>>>> {
    fn folded(name: &str) -> String {
        name.replace('\\', "/").to_lowercase()
    }
    let chunk = Chunk::new(data.to_vec());
    let mut items: Vec<Item> = Vec::new();
    extractor.unpack(&chunk, args, &mut items)?;
    let mut parts = Vec::with_capacity(names.len());
    for name in names {
        let mut named: Vec<usize> = (0..items.len()).filter(|k| items[*k].path == *name).collect();
        if named.is_empty() {
            named = (0..items.len()).filter(|k| folded(&items[*k].path) == folded(name)).collect();
        }
        let Some(first) = named.first().copied() else {
            parts.push(None);
            continue;
        };
        if named.len() > 1 {
            log_warn(args, format!("the input has {} items named {}; reading the first one", named.len(), name));
        }
        match items[first].get_data() {
            Ok(data) => parts.push(Some(data.to_vec())),
            Err(error) => {
                log_info(args, format!("failed to read {}: {}", name, error));
                parts.push(None);
            }
        }
    }
    Ok(parts)
}

/// The result of `read_parts` for a single name.
pub fn read_part<E: PathExtractor + ?Sized>(
    extractor: &mut E,
    data: &[u8],
    args: &Args,
    name: &str,
) -> Result<Option<Vec<u8>>> {
    Ok(read_parts(extractor, data, args, &[name])?.pop().flatten())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbering() {
        let names: Vec<String> = ["a", "a", "a/1", "b"].iter().map(|s| s.to_string()).collect();
        assert_eq!(number_repeated_names(&names, "/"), ["a/2", "a/3", "a/1", "b"]);
    }

    #[test]
    fn normalizing() {
        assert_eq!(normalize("a/./b//c", "", None, Join::Below), "a/b/c");
        assert_eq!(normalize("a/b/../c", "root", None, Join::Below), "root/a/c");
        assert_eq!(normalize("a\\b/.../c", "", None, Join::Below), "c");
        assert_eq!(normalize("a.b..c", "", Some("."), Join::Below), "a.b.c");
    }
}
