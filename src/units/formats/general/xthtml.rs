//! `xthtml`: extracts the contents of HTML elements by the path of their tags.
//!
//! A port of `refinery.units.formats.html`: the document is parsed with a port of the HTML
//! parser of the Python standard library into a tree of elements and text, and every element
//! is listed under the path of the tags that lead to it.

use std::collections::HashMap;
use std::rc::Rc;

use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::xmlpath::{Node, PathBuilder};
use crate::extract::{Item, PathExtractor};
use crate::value::Value;

use super::htmlparser::{self, is_space, Handler, StartTag};

/// Extract contents of HTML elements by tag hierarchy path.
#[derive(Default)]
pub struct XtHtml;

/// `_HTML_DATA_ROOT_TAG`
const ROOT_TAG: &str = "html";

/// `HTMLTreeParser._SELF_CLOSING_TAGS`
const SELF_CLOSING_TAGS: [&str; 14] =
    ["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wb"];

/// The deepest nesting of elements below the listed root for which the reference
/// implementation does not exceed the recursion limit of Python, see PYTHON_BUGS.md.
const MAX_DEPTH: usize = 494;

/// `HTMLNode`: an element, or text if it has no tag. The nodes of a document are stored in one
/// vector and refer to each other by their position in it.
struct HtmlNode {
    tag: Option<String>,
    index: Option<usize>,
    parent: Option<usize>,
    /// The source of the start tag of an element with the indentation in front of it, or the
    /// text of a text node.
    content: String,
    empty: bool,
    children: Vec<usize>,
    attributes: Vec<(String, String)>,
}

impl HtmlNode {
    fn new(tag: Option<String>, parent: Option<usize>, content: String) -> HtmlNode {
        HtmlNode { tag, index: None, parent, content, empty: false, children: Vec::new(), attributes: Vec::new() }
    }

    /// `XMLNodeBase.basename`
    fn basename(&self) -> String {
        let tag = self.tag.as_deref().unwrap_or("None");
        match self.index {
            Some(index) => format!("{}[{}]", tag, index),
            None => tag.to_string(),
        }
    }
}

/// A node as the path builder sees it. The builder only looks at the children of a node when
/// the unit has no format for the paths, and this unit always has one.
struct View<'t>(&'t HtmlNode);

impl Node for View<'_> {
    fn tag(&self) -> Option<&str> {
        self.0.tag.as_deref()
    }

    fn index(&self) -> Option<usize> {
        self.0.index
    }

    fn attributes(&self) -> &[(String, String)] {
        &self.0.attributes
    }

    fn children(&self) -> &[Self] {
        &[]
    }
}

/// The nodes of a parsed document; the first one is the root.
struct Tree {
    nodes: Vec<HtmlNode>,
}

impl Tree {
    /// `HTMLNode.recover`: the source of the node, or of its content only.
    fn recover(&self, node: usize, inner: bool, out: &mut String) {
        let node = &self.nodes[node];
        if !inner {
            out.push_str(&node.content);
        }
        for child in &node.children {
            self.recover(*child, false, out);
        }
        if !inner && !node.empty {
            if let Some(tag) = &node.tag {
                if !tag.is_empty() {
                    out.push_str("</");
                    out.push_str(tag);
                    out.push('>');
                }
            }
        }
    }

    /// `XMLNodeBase.reindex`: numbers the nodes below the given one that share their tag with
    /// a sibling.
    fn reindex(&mut self, start: usize) {
        let mut pending = vec![start];
        while let Some(node) = pending.pop() {
            let children = self.nodes[node].children.clone();
            let mut total: HashMap<Option<&str>, usize> = HashMap::new();
            for child in &children {
                *total.entry(self.nodes[*child].tag.as_deref()).or_default() += 1;
            }
            let mut count: HashMap<Option<&str>, usize> = HashMap::new();
            let mut indices = Vec::with_capacity(children.len());
            for child in &children {
                let tag = self.nodes[*child].tag.as_deref();
                indices.push(if total[&tag] == 1 {
                    None
                } else {
                    let seen = count.entry(tag).or_default();
                    *seen += 1;
                    Some(*seen)
                });
            }
            for (child, index) in children.iter().zip(indices) {
                self.nodes[*child].index = index;
            }
            pending.extend(children);
        }
    }
}

/// `HTMLTreeParser`: builds the tree from what the parser reports.
struct TreeParser<'x> {
    args: &'x Args,
    nodes: Vec<HtmlNode>,
    /// The element that is open: the top of the stack.
    tos: usize,
}

impl TreeParser<'_> {
    fn cleanup_self_closing_tags(&mut self) {
        loop {
            let node = &self.nodes[self.tos];
            let self_closing = node.tag.as_deref().is_some_and(|tag| SELF_CLOSING_TAGS.contains(&tag));
            match node.parent {
                Some(parent) if self_closing => self.tos = parent,
                _ => break,
            }
        }
    }

    fn append(&mut self, node: HtmlNode) -> usize {
        let id = self.nodes.len();
        self.nodes.push(node);
        self.nodes[self.tos].children.push(id);
        id
    }
}

impl Handler for TreeParser<'_> {
    fn handle_starttag(&mut self, tag: &str, attrs: Vec<(String, Option<String>)>, at: &StartTag) {
        self.cleanup_self_closing_tags();
        let tag = tag.split('=').next().unwrap_or(tag);
        let mut node = HtmlNode::new(Some(tag.to_string()), Some(self.tos), at.text.iter().collect());
        for (key, value) in attrs {
            let Some(value) = value.filter(|value| !value.is_empty() && !key.is_empty()) else { continue };
            match node.attributes.iter_mut().find(|(name, _)| *name == key) {
                Some(known) => known.1 = value,
                None => node.attributes.push((key, value)),
            }
        }
        let previous = self.nodes[self.tos].children.last().copied();
        let id = self.append(node);
        self.tos = id;
        let Some(previous) = previous else { return };
        if self.nodes[previous].tag.is_some() {
            return;
        }
        let text = std::mem::take(&mut self.nodes[previous].content);
        if at.position == (1, text.chars().count()) {
            // The text in front of a tag that begins the document belongs to the tag.
            self.nodes[id].content.insert_str(0, &text);
            return;
        }
        let lf = text.rfind('\n').map_or(0, |at| at + 1);
        let leading_space = &text[lf..];
        if lf > 0 && !leading_space.is_empty() && leading_space.chars().all(is_space) {
            self.nodes[id].content.insert_str(0, leading_space);
            self.nodes[previous].content = text[..lf].to_string();
        } else {
            self.nodes[previous].content = text;
        }
    }

    fn handle_startendtag(&mut self, tag: &str, attrs: Vec<(String, Option<String>)>, at: &StartTag) {
        self.handle_starttag(tag, attrs, at);
        let node = &mut self.nodes[self.tos];
        node.empty = true;
        if let Some(parent) = node.parent {
            self.tos = parent;
        }
    }

    fn handle_endtag(&mut self, tag: &str) {
        let mut cursor = &self.nodes[self.tos];
        loop {
            let Some(parent) = cursor.parent else {
                self.args.log_warn(format!("ignoring closing tag that never opened: {}", tag));
                return;
            };
            let name = cursor.tag.as_deref().unwrap_or("None");
            if name == tag {
                self.tos = parent;
                return;
            }
            if !SELF_CLOSING_TAGS.contains(&name) {
                self.args.log_info(format!("skipping unclosed tag: {}", name));
            }
            cursor = &self.nodes[parent];
        }
    }

    fn handle_data(&mut self, data: &[char]) {
        self.cleanup_self_closing_tags();
        self.append(HtmlNode::new(None, Some(self.tos), data.iter().collect()));
    }

    fn handle_entityref(&mut self, name: &str) {
        self.cleanup_self_closing_tags();
        let ntt = format!("&{};", name);
        if let Some(last) = self.nodes[self.tos].children.last().copied() {
            let last = &mut self.nodes[last];
            if last.tag.is_none() {
                last.content.push_str(&ntt);
                return;
            }
        }
        self.append(HtmlNode::new(None, Some(self.tos), ntt));
    }

    fn handle_charref(&mut self, name: &str) {
        self.handle_entityref(&format!("#{}", name));
    }

    fn after_starttag(&mut self, lasttag: &str) -> Option<String> {
        let (tag, method) = lasttag.split_once('=')?;
        (tag == "macro" || tag == "func" && method.contains("exec")).then(|| tag.to_string())
    }
}

/// What `xthtml._tree` needs to list the elements.
struct Walk<'w> {
    tree: &'w Rc<Tree>,
    builder: &'w PathBuilder<'w>,
    outer: bool,
    attributes: bool,
}

impl Walk<'_> {
    /// `xthtml._tree`: lists the element and the elements below it.
    fn tree<'a>(&self, id: usize, node_path: &str, parts: &mut Vec<String>, items: &mut Vec<Item<'a>>) -> Result<()> {
        if parts.len() > MAX_DEPTH + 1 {
            return Err(Error::Value("maximum recursion depth exceeded".into()));
        }
        let node = &self.tree.nodes[id];
        let inner = node.tag.as_deref() == Some(ROOT_TAG) || !self.outer;
        let tree = Rc::clone(self.tree);
        let mut item = Item::lazy(parts.join("/"), move || {
            let mut out = String::new();
            tree.recover(id, inner, &mut out);
            Ok(out.into_bytes())
        });
        if self.attributes {
            // The reference fails for the attributes `self`, `cls`, `_br__path` and `_br__data`,
            // see PYTHON_BUGS.md; they are variables like all others here.
            for (key, value) in &node.attributes {
                item.set(key.clone(), Value::Str(value.clone()));
            }
        }
        items.push(item);
        for child in &node.children {
            let child_node = &self.tree.nodes[*child];
            if child_node.tag.is_none() {
                continue;
            }
            let child_path = format!("{}/{}", node_path, child_node.basename());
            parts.push(self.builder.name(&View(child_node), &child_path)?);
            self.tree(*child, &child_path, parts, items)?;
            parts.pop();
        }
        Ok(())
    }
}

impl PathExtractor for XtHtml {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let text: Vec<char> = match std::str::from_utf8(&data.data) {
            Ok(text) => text.chars().collect(),
            Err(_) => data.data.iter().map(|byte| *byte as char).collect(),
        };

        let mut html = TreeParser { args, nodes: vec![HtmlNode::new(Some(ROOT_TAG.to_string()), None, String::new())], tos: 0 };
        htmlparser::feed(&mut html, text)?;
        let tos = html.tos;
        let mut tree = Tree { nodes: html.nodes };
        // Only the elements below the last open one are numbered, see PYTHON_BUGS.md.
        tree.reindex(tos);
        let tree = Rc::new(tree);

        // The names of the nodes only depend on the variables of the chunk, not on its data.
        let variables = Chunk { meta: data.meta.clone(), ..Chunk::default() };
        let format = PathBuilder::format_argument(args)?;
        let builder = PathBuilder::new(&variables, format.as_deref(), &View(&tree.nodes[tos]), "");

        let mut cursor = tos;
        while let Some(parent) = tree.nodes[cursor].parent {
            args.log_info(format!("tag was not closed: {}", tree.nodes[cursor].tag.as_deref().unwrap_or("None")));
            cursor = parent;
        }

        let mut root = cursor;
        let mut root_path = tree.nodes[root].basename();
        while let [child] = tree.nodes[root].children[..] {
            if tree.nodes[child].tag != tree.nodes[root].tag {
                break;
            }
            root = child;
            root_path = format!("{}/{}", root_path, tree.nodes[root].basename());
        }

        let walk = Walk { tree: &tree, builder: &builder, outer: args.flag("outer"), attributes: args.flag("attributes") };
        let mut parts = vec![builder.name(&View(&tree.nodes[root]), &root_path)?];
        walk.tree(root, &root_path, &mut parts, items)
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(crate::id::is_likely_htm(data))
    }

    fn setup(&mut self, args: &mut Args) -> Result<()> {
        // The constructor replaces the format that was given for the paths.
        args.set("format", Arg::Str("{tag}".into()));
        Ok(())
    }
}
