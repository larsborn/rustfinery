//! Paths for the nodes of a document tree: a port of `XMLToPathExtractorUnit`.
//!
//! The units for XML and HTML name every node of the document by an attribute that tells it
//! from its siblings if there is one, and by its tag and position otherwise; the argument `-f`
//! replaces this with a format expression over the attributes of the node.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::format::{Formatter, Positional};
use crate::value::Value;

/// A node of a document tree, as far as paths are concerned: `XMLNodeBase`.
pub trait Node: Sized {
    /// The tag; `None` for a node that holds text only.
    fn tag(&self) -> Option<&str>;
    /// The position among the siblings with the same tag, counted from one, if there are any.
    fn index(&self) -> Option<usize>;
    /// The attributes in the order of the document; no name occurs twice.
    fn attributes(&self) -> &[(String, String)];
    fn children(&self) -> &[Self];

    /// `XMLNodeBase.basename`.
    fn basename(&self) -> String {
        let tag = self.tag().unwrap_or("None");
        match self.index() {
            Some(index) => format!("{}[{}]", tag, index),
            None => tag.to_string(),
        }
    }
}

/// Whether Python's `\s` matches the character in a string.
fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// The characters that are replaced in a value. The backslash is not one of them: in the
/// pattern of the reference implementation it only escapes the dollar sign.
fn is_bad(c: char) -> bool {
    matches!(c, '/' | '$' | '&' | '%' | '#' | ':' | '.')
}

/// Replaces every run of special characters with the whitespace around it: by a space if
/// whitespace follows and `spaced` is set, by a dot otherwise.
fn replace_bad(text: &[char], spaced: bool) -> Vec<char> {
    let mut out = Vec::with_capacity(text.len());
    let n = text.len();
    let mut i = 0;
    while i < n {
        let mut j = i;
        while j < n && is_space(text[j]) {
            j += 1;
        }
        let bad = j;
        while j < n && is_bad(text[j]) {
            j += 1;
        }
        if j == bad {
            // No special character follows the whitespace that starts here.
            out.push(text[i]);
            i += 1;
            continue;
        }
        let mut k = j;
        while k < n && is_space(text[k]) {
            k += 1;
        }
        if spaced {
            if k == j {
                out.push(text[i]);
                i += 1;
                continue;
            }
            out.push(' ');
        } else {
            out.push('.');
        }
        i = k;
    }
    out
}

/// `XMLToPathExtractorUnit._normalize_val`: makes the value of an attribute fit for a path.
pub fn normalize_val(attr: &str) -> String {
    let text: Vec<char> = attr.chars().map(|c| match c {
        '[' => '(',
        ']' => ')',
        c => c,
    }).collect();
    let text = replace_bad(&text, true);
    let text = replace_bad(&text, false);
    let text: String = text.into_iter().collect();
    text.trim_matches(is_space).to_string()
}

/// `XMLToPathExtractorUnit._normalize_key`: makes the name of an attribute fit for a variable.
pub fn normalize_key(attribute: &str) -> String {
    let name = attribute.rsplit(':').next().unwrap_or(attribute);
    let mut out = String::with_capacity(name.len());
    let mut replaced = false;
    for c in name.chars() {
        if c.is_alphanumeric() || c == '_' {
            out.push(c);
            replaced = false;
        } else if !replaced {
            out.push('_');
            replaced = true;
        }
    }
    out
}

/// Whether the normalized value of an attribute can name a node.
fn names_a_node(value: &str) -> bool {
    let length = value.chars().count();
    if !(2..65).contains(&length) {
        return false;
    }
    let normalized = normalize_val(value);
    !normalized.is_empty()
        && normalized.chars().all(|c| c.is_alphanumeric() || is_space(c) || "-_+,.;@()".contains(c))
}

/// Maps the path of every node below the given one to the attribute that names it among its
/// siblings, or to `None` if there is no such attribute.
fn map_path_attributes<N: Node>(node: &N, path: &str, nmap: &mut HashMap<String, Option<String>>) {
    let children = node.children();
    let mut tags: HashSet<Option<&str>> = HashSet::new();
    let repeated = children.iter().any(|child| !tags.insert(child.tag()));
    let mut attr: Option<String> = None;
    if repeated {
        let mut counts: Vec<(&str, usize)> = Vec::new();
        for child in children {
            for (key, value) in child.attributes() {
                if names_a_node(value) {
                    match counts.iter_mut().find(|(k, _)| *k == key.as_str()) {
                        Some(entry) => entry.1 += 1,
                        None => counts.push((key, 1)),
                    }
                }
            }
        }
        let value_of = |child: &N, key: &str| -> Option<String> {
            child.attributes().iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
        };
        let mut candidates: Vec<&str> = counts
            .into_iter()
            .filter(|(key, count)| {
                let distinct: HashSet<Option<String>> = children.iter().map(|child| value_of(child, key)).collect();
                *count == children.len() && distinct.len() == children.len()
            })
            .map(|(key, _)| key)
            .collect();
        // The longest name comes first, and of those the one with the least whitespace.
        candidates.sort_by(|a, b| {
            let rank = |name: &str| (name.chars().count(), name.chars().filter(|c| is_space(*c)).count());
            let (la, sa) = rank(a);
            let (lb, sb) = rank(b);
            lb.cmp(&la).then(sa.cmp(&sb))
        });
        attr = candidates.first().map(|name| name.to_string());
    }
    for child in children {
        let child_path = format!("{}/{}", path, child.basename());
        nmap.insert(child_path.clone(), attr.clone());
        map_path_attributes(child, &child_path, nmap);
    }
}

/// Computes the name of a node for the path of an extracted item.
pub struct PathBuilder<'a> {
    format: Option<String>,
    nmap: HashMap<String, Option<String>>,
    chunk: &'a Chunk,
    /// A copy of the chunk that receives the attributes of a node as variables for the format
    /// expression; it is made when the first node is formatted.
    scratch: RefCell<Option<Chunk>>,
}

impl<'a> PathBuilder<'a> {
    /// A port of `_make_path_builder`. `root_path` is the path of the root node as its
    /// `XMLNodeBase.path` is in Python, which includes the names of the nodes above it. Units
    /// without a format argument pass `None` for `format`.
    pub fn new<N: Node>(chunk: &'a Chunk, format: Option<&str>, root: &N, root_path: &str) -> PathBuilder<'a> {
        let mut nmap = HashMap::new();
        if format.is_none() {
            map_path_attributes(root, root_path, &mut nmap);
        }
        PathBuilder { format: format.map(str::to_string), nmap, chunk, scratch: RefCell::new(None) }
    }

    /// The format argument `-f` of the unit.
    pub fn format_argument(args: &Args) -> Result<Option<String>> {
        Ok(args.opt_str("format")?.map(str::to_string))
    }

    /// The name of the node whose `XMLNodeBase.path` is `node_path`.
    pub fn name<N: Node>(&self, node: &N, node_path: &str) -> Result<String> {
        let Some(tag) = node.tag() else {
            return Err(Error::Value(format!("Attempt to format node without a tag: <{}>", node_path)));
        };
        let attrs = node.attributes();
        if let Some(format) = self.format.as_deref().filter(|f| !f.is_empty()) {
            let mut scratch = self.scratch.borrow_mut();
            let scratch = scratch.get_or_insert_with(|| self.chunk.clone());
            scratch.meta = self.chunk.meta.clone();
            for (key, value) in attrs {
                scratch.meta.set(&normalize_key(key), Value::Str(normalize_val(value)));
            }
            let formatter = Formatter::new(scratch, vec![Positional::Bytes(tag.as_bytes())], false);
            match formatter.format(format, false) {
                Ok(bytes) => {
                    return String::from_utf8(bytes)
                        .map_err(|_| Error::Value("the formatted path is not valid UTF-8".into()))
                }
                Err(Error::Key(_)) => {}
                Err(error) => return Err(error),
            }
        }
        if let Some(Some(attr)) = self.nmap.get(node_path) {
            if let Some((_, value)) = attrs.iter().find(|(key, _)| key == attr) {
                return Ok(normalize_val(value));
            }
        }
        let name = normalize_val(tag);
        Ok(match node.index() {
            Some(index) => format!("{}.{}", index, name),
            None => name,
        })
    }
}
