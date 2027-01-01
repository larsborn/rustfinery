//! What the units of this group share: a port of the base classes in
//! `refinery/units/pattern/__init__.py` (`PatternExtractorBase`, `RegexUnit`, `RefinedMatch`).

use std::borrow::Cow;
use std::collections::HashSet;
use std::rc::Rc;
use std::sync::OnceLock;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::meta;
use crate::patterns::Alphabet;
use crate::pyre::{Flags, Match, Regex};
use crate::value::Value;

/// The flags of a `RegexUnit`: without `-M`, a dot matches line breaks; with it, caret and
/// dollar match at line breaks instead.
pub fn regex_flags(args: &Args) -> Flags {
    let mut flags = if args.flag("multiline") { Flags::MULTILINE } else { Flags::DOTALL };
    if args.flag("ignorecase") {
        flags |= Flags::IGNORECASE;
    }
    flags
}

/// `SingleRegexUnit.regex`: the regular expression argument, compiled.
pub fn compile_argument(args: &Args) -> Result<Regex> {
    Regex::new(args.bytes("regex")?, regex_flags(args))
}

/// `Unit.labelled` refuses meta variables that are derived from the chunk.
pub fn check_variable_names_of_unit<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<()> {
    for name in names {
        if meta::is_derived_name(name) {
            return Err(Error::Value(format!(
                "A unit attempted to set the meta variable \"{}\", but that name is reserved for a property that is derived from the chunk.",
                name
            )));
        }
    }
    Ok(())
}

/// The command line options of a `PatternExtractorBase`.
#[derive(Clone, Debug)]
pub struct Options {
    pub min: i64,
    /// `None` stands for no limit.
    pub max: Option<i64>,
    pub len: i64,
    pub stripspace: bool,
    pub duplicates: bool,
    pub longest: bool,
    /// `None` stands for no limit.
    pub take: Option<i64>,
    pub ascii: bool,
    pub utf16: bool,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            min: 1,
            max: None,
            len: 0,
            stripspace: false,
            duplicates: false,
            longest: false,
            take: None,
            ascii: true,
            utf16: true,
        }
    }
}

impl Options {
    /// Reads the options that the unit has; the others keep their defaults.
    pub fn read(args: &Args) -> Result<Options> {
        let has = |name: &str| args.interface.params.iter().any(|p| p.dest == name);
        let mut options = Options::default();
        if has("min") {
            options.min = args.i64("min")?;
        }
        if has("max") {
            options.max = Some(args.i64("max")?).filter(|n| *n != 0);
        }
        if has("len") {
            options.len = args.i64("len")?;
        }
        if has("take") {
            options.take = Some(args.i64("take")?).filter(|n| *n != 0);
        }
        options.stripspace = args.flag("stripspace");
        options.longest = args.flag("longest");
        if has("duplicates") {
            options.duplicates = args.flag("duplicates");
        }
        if has("ascii") {
            options.ascii = args.flag("ascii");
        }
        if has("utf16") {
            options.utf16 = args.flag("utf16");
        }
        Ok(options)
    }

    /// `_getbounds`: the least and the greatest length that a match can have.
    fn bounds(&self) -> Result<(i64, Option<i64>)> {
        if self.len > 0 {
            return Ok((self.len, Some(self.len)));
        }
        if let Some(max) = self.max {
            if max < self.min {
                return Err(Error::Value(format!("The maximum {} is lesser than the minimum {}.", max, self.min)));
            }
        }
        Ok((self.min, self.max))
    }
}

/// A match of a pattern extractor.
#[derive(Clone, Debug)]
pub struct Found {
    /// Where the match is in the data.
    pub start: usize,
    pub end: usize,
    /// Start and end of every group, in the buffer that was searched.
    spans: Vec<Option<(usize, usize)>>,
    /// The buffer that was searched if it is not the data: for a match of UTF-16 encoded text,
    /// this is every second byte of a part of the data.
    subject: Option<Rc<Vec<u8>>>,
}

impl Found {
    fn new(m: &Match, start: usize, end: usize, subject: Option<Rc<Vec<u8>>>) -> Found {
        let spans = (0..=m.regex().groups()).map(|group| m.span(group)).collect();
        Found { start, end, spans, subject }
    }

    /// A match in the data itself.
    pub fn plain(m: &Match) -> Found {
        Found::new(m, m.start(), m.end(), None)
    }

    /// What a group of the regular expression matched; `None` if it did not take part.
    pub fn raw_group<'a>(&'a self, data: &'a [u8], group: usize) -> Option<&'a [u8]> {
        let (start, end) = (*self.spans.get(group)?)?;
        match &self.subject {
            Some(subject) => subject.get(start..end),
            None => data.get(start..end),
        }
    }

    /// The length of the entire match in the buffer that was searched.
    fn hit_len(&self) -> usize {
        self.spans[0].map_or(0, |(start, end)| end - start)
    }
}

/// `RefinedMatch`: named patterns that are inserted into a regular expression can contain
/// groups for back-references, which have names like `__sep__`. These are hidden: the groups
/// that the user wrote are numbered as if the internal ones did not exist.
#[derive(Clone, Debug)]
pub struct Refined {
    /// The number of each visible group in the regular expression.
    map: Vec<usize>,
    /// The visible named groups and their numbers in the regular expression.
    names: Vec<(String, usize)>,
}

impl Refined {
    pub fn new(regex: &Regex) -> Refined {
        let internal = |name: &str| name.starts_with("__") && name.ends_with("__");
        let mut skipped: Vec<usize> =
            regex.groupindex().iter().filter(|(name, _)| internal(name)).map(|(_, group)| *group).collect();
        skipped.sort();
        skipped.push(regex.groups() + 1);
        let mut map = vec![0];
        let mut index = 0;
        let mut delta = 0;
        for num in skipped {
            for k in index + 1..num.saturating_sub(delta) {
                map.push(k + delta);
                index = k;
            }
            delta += 1;
        }
        let names = regex
            .groupindex()
            .iter()
            .filter(|(name, _)| !internal(name))
            .map(|(name, group)| (name.clone(), *group))
            .collect();
        Refined { map, names }
    }

    /// The number of visible groups, the entire match included.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// `match[group]`: fails for a group that does not exist; `None` for one that did not match.
    pub fn group<'a>(&self, found: &'a Found, data: &'a [u8], group: usize) -> Result<Option<&'a [u8]>> {
        match self.map.get(group) {
            Some(real) => Ok(found.raw_group(data, *real)),
            None => Err(Error::Key(group.to_string())),
        }
    }

    /// `match.grouplist()`: all visible groups, the entire match first.
    pub fn grouplist<'a>(&self, found: &'a Found, data: &'a [u8]) -> Vec<Option<&'a [u8]>> {
        self.map.iter().map(|real| found.raw_group(data, *real)).collect()
    }

    /// `match.groupdict()`: the visible named groups.
    pub fn groupdict<'a, 'b>(&'b self, found: &'a Found, data: &'a [u8]) -> Vec<(&'b str, Option<&'a [u8]>)> {
        self.names.iter().map(|(name, real)| (name.as_str(), found.raw_group(data, *real))).collect()
    }
}

/// The pattern that finds UTF-16 encoded text: any byte followed by a zero byte, repeatedly.
fn utf16_pattern(min: i64, max: Option<i64>) -> Result<Regex> {
    let alphabet = Alphabet {
        repeat: ".\\0".into(),
        prefix: "(.?)".into(),
        suffix: String::new(),
        lower: min.max(1),
        upper: max.unwrap_or(0).max(0),
        prefix_min: 0,
        prefix_max: 0,
        suffix_min: 0,
        suffix_max: 0,
        token_size: 2,
    };
    let pattern = alphabet.build(Flags::DOTALL, "");
    let mut wrapped = b"(".to_vec();
    wrapped.extend_from_slice(pattern.bin_pattern());
    wrapped.push(b')');
    Regex::new(&wrapped, Flags::DOTALL)
}

fn strip_space(data: &[u8]) -> Vec<u8> {
    data.iter().copied().filter(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C)).collect()
}

/// The data that the matches refer to, and the matches.
pub struct Matches<'a> {
    pub data: Cow<'a, [u8]>,
    pub found: Vec<Found>,
}

/// `matches_filtered` without the transformations: searches the data for the pattern, as
/// plain text and as UTF-16 encoded text, and filters the matches according to the options.
/// The matches are in the order in which the unit emits them.
pub fn matches_filtered<'a>(options: &Options, data: &'a [u8], pattern: &Regex) -> Result<Matches<'a>> {
    let data: Cow<'a, [u8]> = if options.stripspace { Cow::Owned(strip_space(data)) } else { Cow::Borrowed(data) };
    let found = find(options, &data, pattern)?;
    Ok(Matches { data, found })
}

fn find(options: &Options, data: &[u8], pattern: &Regex) -> Result<Vec<Found>> {
    let (min, max) = options.bounds()?;
    let mut barrier: HashSet<Vec<u8>> = HashSet::new();
    let mut found: Vec<Found> = Vec::new();
    let limit = options.take.unwrap_or(i64::MAX);

    // `_prefilter`; returns whether the search is over.
    let mut accept = |candidate: Found, found: &mut Vec<Found>| -> bool {
        let size = candidate.hit_len() as i64;
        if size == 0 || size < min || max.is_some_and(|max| size > max) {
            return false;
        }
        if !options.duplicates {
            let hit = candidate.raw_group(data, 0).unwrap_or(&[]);
            if !barrier.insert(hit.to_vec()) {
                return false;
            }
        }
        found.push(candidate);
        !options.longest && found.len() as i64 >= limit
    };

    let mut done = false;
    if options.ascii {
        for m in pattern.find_iter(data, 0, usize::MAX) {
            if accept(Found::plain(&m), &mut found) {
                done = true;
                break;
            }
        }
    }
    if options.utf16 && !done {
        let utf16 = utf16_pattern(min, max)?;
        'search: for zm in utf16.find_iter(data, 0, usize::MAX) {
            let (mut a, mut b) = (zm.start(), zm.end());
            if zm.group(2).is_some_and(|prefix| !prefix.is_empty()) {
                a += 1;
                if data[a] != 0 {
                    b += 1;
                }
            }
            let b = b.min(data.len());
            let decoded: Rc<Vec<u8>> = Rc::new(data[a..b].iter().step_by(2).copied().collect());
            for m in pattern.find_iter(&decoded, 0, usize::MAX) {
                let candidate = Found::new(&m, a + 2 * m.start(), a + 2 * m.end(), Some(decoded.clone()));
                if accept(candidate, &mut found) {
                    break 'search;
                }
            }
        }
    }

    // `_postfilter`
    if let Some(take) = options.take {
        if take < 0 {
            return Err(Error::Value(
                "Indices for islice() must be None or an integer: 0 <= x <= sys.maxsize.".into(),
            ));
        }
        let take = take as usize;
        if options.longest {
            let mut indices: Vec<usize> = (0..found.len()).collect();
            indices.sort_by(|x, y| found[*y].hit_len().cmp(&found[*x].hit_len()));
            indices.truncate(take);
            indices.sort();
            found = indices.into_iter().map(|k| found[k].clone()).collect();
        } else {
            found.truncate(take);
        }
    } else if options.longest {
        found.sort_by(|x, y| (y.end - y.start).cmp(&(x.end - x.start)));
    }
    Ok(found)
}

/// The chunk for one output of a match: labelled with where the match is, and placed in the
/// batch of the match, so that the outputs for one match stay together when two frame layers
/// are opened.
pub fn output(data: impl Into<Vec<u8>>, found: &Found, batch: usize) -> Chunk {
    let mut chunk = Chunk::new(data);
    label(&mut chunk, found, batch);
    chunk
}

/// Labels an output with the position of a match and its batch.
pub fn label(chunk: &mut Chunk, found: &Found, batch: usize) {
    chunk.set_var("start", Value::int(found.start));
    chunk.set_var("end", Value::int(found.end));
    chunk.fill_batch = Some(batch as u32);
}

/// Compiles a pattern once and keeps it.
pub fn cached(cell: &'static OnceLock<Regex>, pattern: &[u8], flags: Flags) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern, flags).expect("valid pattern"))
}
