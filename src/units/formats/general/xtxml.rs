//! `xtxml`: extracts values from an XML document.

use std::rc::Rc;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::xmlpath::{normalize_key, normalize_val, PathBuilder};
use crate::extract::{Item, PathExtractor};
use crate::meta::{is_derived_name, is_valid_variable_name};
use crate::value::Value;
use crate::xml::{self, Element, Encoding};

/// Extract values from an XML document.
#[derive(Default)]
pub struct XtXml;

/// The deepest nesting for which the reference implementation does not exceed the recursion
/// limit of Python.
const MAX_DEPTH: usize = 495;

/// Python's `bytes.strip()`.
fn strip(data: &[u8]) -> &[u8] {
    let space = |b: &u8| matches!(b, b' ' | 9..=13);
    let start = data.iter().position(|b| !space(b)).unwrap_or(data.len());
    let end = data.iter().rposition(|b| !space(b)).map_or(start, |at| at + 1);
    &data[start..end]
}

/// The element that the given child positions lead to.
fn locate<'e>(root: &'e Element, position: &[usize]) -> &'e Element {
    position.iter().fold(root, |node, k| &node.children[*k])
}

/// The data of an element: its text if it has no children, and otherwise its formatted XML.
fn extract(node: &Element) -> Vec<u8> {
    if node.children.is_empty() {
        // The reference implementation has a random UUID in place of every reference to an
        // entity that is not declared, see PYTHON_BUGS.md; the reference is kept here.
        return node.content().into_bytes();
    }
    let raw = node.write(Encoding::Ascii, false);
    // The serialized element includes the text that follows it. With such text it is not a
    // document, and the unformatted data is returned; this matches the reference.
    xml::pretty(&raw, 4, false).unwrap_or(raw)
}

fn walk<'a>(
    root: &Rc<Element>,
    builder: &PathBuilder,
    node: &Element,
    node_path: &str,
    position: &mut Vec<usize>,
    parts: &mut Vec<String>,
    items: &mut Vec<Item<'a>>,
) -> Result<()> {
    if parts.len() > MAX_DEPTH {
        return Err(Error::Value("maximum recursion depth exceeded".into()));
    }
    let mut attributes: Vec<(String, String)> = Vec::new();
    for (key, value) in &node.attrib {
        crate::json::dict_set(&mut attributes, normalize_key(key), normalize_val(value));
    }
    if !attributes.iter().all(|(key, _)| is_valid_variable_name(key) && !is_derived_name(key)) {
        for (key, _) in attributes.iter_mut() {
            key.insert(0, '_');
        }
    }
    let (document, place) = (root.clone(), position.clone());
    let mut item = Item::lazy(parts.join("/"), move || Ok(extract(locate(&document, &place))));
    for (key, value) in attributes {
        item.set(key, Value::Str(value));
    }
    items.push(item);
    for (k, child) in node.children.iter().enumerate() {
        let child_path = format!("{}/{}", node_path, child.basename());
        parts.push(builder.name(child, &child_path)?);
        position.push(k);
        walk(root, builder, child, &child_path, position, parts, items)?;
        position.pop();
        parts.pop();
    }
    Ok(())
}

impl PathExtractor for XtXml {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let root = Rc::new(xml::parse(strip(&data.data))?);
        let format = PathBuilder::format_argument(args)?;
        let root_path = root.basename();
        let builder = PathBuilder::new(data, format.as_deref(), &*root, &root_path);
        let mut parts = vec![builder.name(&*root, &root_path)?];
        walk(&root, &builder, &root, &root_path, &mut Vec::new(), &mut parts, items)
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(crate::id::is_likely_xml(data))
    }
}
