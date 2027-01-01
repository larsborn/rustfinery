//! A port of `refinery.lib.asn1.reader`: decodes the elements that [`super::tree`] reads by the
//! schemas of [`super::schema`], strictly or tolerantly.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use num_bigint::BigInt;

use super::defs::{defs, Defs};
use super::schema::*;
use super::tree::{Buf, Contents, Headers, Node, NodeId, Problem, Tree, TAG_CLASS_NAMES};
use super::values::{self, decode as decode_value, is_string_type, value as node_value, BitString, Invalid, Joined, Prim};
use crate::json::Json;

/// A problem found at an offset of the input, and the name of the field it concerns.
#[derive(Clone, Debug, PartialEq)]
pub struct Issue {
    pub offset: usize,
    pub problem: Problem,
    pub detail: String,
}

impl Issue {
    fn new(offset: usize, problem: Problem) -> Issue {
        Issue { offset, problem, detail: String::new() }
    }
}

/// A decoded value.
#[derive(Clone, Debug)]
pub enum Value {
    Prim(Prim),
    Record(Rc<Record>),
    Items(Rc<Items>),
    Element(Rc<Element>),
    /// A plain list: the raw forms kept under the key `...` of a record.
    List(Rc<Vec<Value>>),
}

impl Value {
    pub fn none() -> Value {
        Value::Prim(Prim::Null)
    }
    pub fn is_none(&self) -> bool {
        matches!(self, Value::Prim(Prim::Null))
    }
    pub fn as_record(&self) -> Option<&Rc<Record>> {
        match self {
            Value::Record(r) => Some(r),
            _ => None,
        }
    }
    pub fn as_items(&self) -> Option<&Rc<Items>> {
        match self {
            Value::Items(r) => Some(r),
            _ => None,
        }
    }
    /// The value as a list, for `isinstance(value, list)`: the items of a list or `...`.
    pub fn as_list(&self) -> Option<&[Value]> {
        match self {
            Value::Items(r) => Some(&r.items),
            Value::List(l) => Some(l),
            _ => None,
        }
    }
    /// An OBJECT IDENTIFIER in dotted form.
    pub fn as_oid(&self) -> Option<&str> {
        match self {
            Value::Prim(Prim::Oid(s)) => Some(s),
            _ => None,
        }
    }
    /// The bytes of a memoryview value.
    pub fn as_bytes(&self) -> Option<&Rc<[u8]>> {
        match self {
            Value::Prim(Prim::Bytes(b)) => Some(b),
            _ => None,
        }
    }
    /// An integer that is not a boolean, for `type(value) is int`.
    pub fn as_int(&self) -> Option<&BigInt> {
        match self {
            Value::Prim(Prim::Int(i)) => Some(i),
            _ => None,
        }
    }
    /// The text of a value that is a Python `str`: strings, OBJECT IDENTIFIERs and times.
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Prim(Prim::Str(s)) | Value::Prim(Prim::Oid(s)) => Some(s),
            Value::Prim(Prim::Time(t)) => Some(&t.text),
            _ => None,
        }
    }
    /// `value == text` in Python.
    pub fn eq_text(&self, text: &str) -> bool {
        self.as_text() == Some(text)
    }
    /// `value == number` in Python, for small numbers.
    pub fn eq_int(&self, number: i64) -> bool {
        match self {
            Value::Prim(Prim::Int(i)) => *i == BigInt::from(number),
            Value::Prim(Prim::Bool(b)) => *b as i64 == number,
            Value::Prim(Prim::Float(f)) => *f == number as f64,
            _ => false,
        }
    }
    /// Whether the value is a Python dictionary.
    pub fn is_dict(&self) -> bool {
        matches!(self, Value::Record(_) | Value::Element(_))
    }
    /// `dict.get` of a value that is a dictionary.
    pub fn dict_get(&self, key: &str) -> Option<Value> {
        match self {
            Value::Record(r) => r.get(key).cloned(),
            Value::Element(e) => match key {
                "tag" => Some(Value::Prim(Prim::Str(e.tag.clone()))),
                "value" => Some(e.value.clone()),
                _ => None,
            },
            _ => None,
        }
    }
}

/// The value of a record.
#[derive(Clone, Debug)]
pub struct Record {
    pub node: NodeId,
    pub view: Buf,
    pub schema: SchemaId,
    pub entries: Vec<(String, Value)>,
    pub elements: Vec<Option<NodeId>>,
    pub problems: Vec<Issue>,
    pub damaged: bool,
}

/// What `Record.octets` gives: the bytes, or an `Invalid` value.
pub enum Octets {
    Bytes(Rc<[u8]>),
    Invalid(Invalid),
}

impl Record {
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn contains(&self, key: &str) -> bool {
        self.entries.iter().any(|(k, _)| k == key)
    }

    fn located(&self, name: &str) -> Option<(FieldId, NodeId)> {
        let d = defs();
        let fields = d.s.fields_of(self.schema);
        for (field, node) in fields.iter().zip(self.elements.iter()) {
            if let Some(node) = node {
                if d.s.field(*field).name == name {
                    return Some((*field, *node));
                }
            }
        }
        None
    }

    /// The element that the field was decoded from.
    pub fn element(&self, name: &str) -> Option<NodeId> {
        self.located(name).map(|(_, n)| n)
    }

    /// `Record.octets`; `None` stands for the `KeyError`.
    pub fn octets(&self, tree: &Tree, name: &str) -> Option<Octets> {
        let (field, mut node) = self.located(name)?;
        let d = defs();
        let view = &self.view;
        let n = tree.node(node);
        if let Some(problem) = tree.first_problem(node) {
            return Some(Octets::Invalid(Invalid { data: Rc::from(&view[n.body()..n.stop()]), problem }));
        }
        let field = d.s.field(field);
        if field.explicit.is_some() {
            let children = n.children.as_deref().unwrap_or(&[]);
            if children.len() != 1 {
                return Some(Octets::Invalid(Invalid {
                    data: Rc::from(&view[n.body()..n.stop()]),
                    problem: Problem::ExplicitCount,
                }));
            }
            node = children[0];
        }
        let n = tree.node(node);
        let kind = match d.s.get(field.ty) {
            Schema::Prim(k) => Some(*k),
            _ => (n.tag_class() == 0).then(|| n.number()),
        };
        if let Some(kind) = kind {
            if n.children.is_some() && is_string_type(kind) {
                return Some(match values::joined(tree, view, node, kind) {
                    Joined::Ok(b) => Octets::Bytes(Rc::from(b)),
                    Joined::Bad(i) => Octets::Invalid(i),
                });
            }
        }
        Some(Octets::Bytes(Rc::from(&view[n.body()..n.stop()])))
    }
}

/// The value of a list, or the raw form of a constructed element.
#[derive(Clone, Debug)]
pub struct Items {
    pub node: NodeId,
    pub view: Buf,
    pub schema: SchemaId,
    pub items: Vec<Value>,
    pub problems: Vec<Issue>,
    pub damaged: bool,
    pub excluded: Vec<Value>,
}

/// The raw form of an element with a tag of a class other than universal.
#[derive(Clone, Debug)]
pub struct Element {
    pub node: NodeId,
    pub tag: String,
    pub value: Value,
    pub problems: Vec<Issue>,
    pub damaged: bool,
}

/// `is_damaged`
pub fn is_damaged(item: &Value) -> bool {
    match item {
        Value::Record(r) => r.damaged,
        Value::Items(i) => i.damaged,
        Value::Element(e) => e.damaged,
        Value::Prim(Prim::Invalid(_)) => true,
        Value::Prim(Prim::Time(t)) => t.moment.is_none(),
        _ => false,
    }
}

fn problem_of(item: &Value) -> Option<Problem> {
    match item {
        Value::Prim(p) => p.problem(),
        _ => None,
    }
}

/// The result of decoding one element.
#[derive(Clone, Debug)]
pub struct Decoding {
    pub view: Buf,
    pub node: Option<NodeId>,
    pub value: Value,
    pub issues: Vec<Issue>,
}

impl Decoding {
    /// Every problem found while decoding, in the order of their offsets.
    pub fn problems(&self) -> Vec<Issue> {
        let mut found = self.issues.clone();
        let mut stack = vec![self.value.clone()];
        let mut seen: HashSet<usize> = HashSet::new();
        while let Some(item) = stack.pop() {
            let id = match &item {
                Value::Record(r) => Some(Rc::as_ptr(r) as *const u8 as usize),
                Value::Items(r) => Some(Rc::as_ptr(r) as *const u8 as usize),
                Value::Element(r) => Some(Rc::as_ptr(r) as *const u8 as usize),
                Value::List(r) => Some(Rc::as_ptr(r) as *const u8 as usize),
                _ => None,
            };
            if let Some(id) = id {
                if !seen.insert(id) {
                    continue;
                }
            }
            match &item {
                Value::Record(r) => {
                    found.extend(r.problems.iter().cloned());
                    stack.extend(r.entries.iter().map(|(_, v)| v.clone()));
                }
                Value::Items(r) => {
                    found.extend(r.problems.iter().cloned());
                    stack.extend(r.items.iter().cloned());
                    stack.extend(r.excluded.iter().cloned());
                }
                Value::Element(r) => {
                    found.extend(r.problems.iter().cloned());
                    stack.push(r.value.clone());
                }
                Value::List(l) => stack.extend(l.iter().cloned()),
                Value::Prim(_) => {}
            }
        }
        found.sort_by_key(|i| i.offset);
        found
    }
}

/// `ASN1SchemaMismatch`
#[derive(Clone, Debug, PartialEq)]
pub struct SchemaMismatch(pub String);

enum Fail {
    Mismatch(String),
    Misfit(Problem),
}

type R<T> = Result<T, Fail>;

/// `_READ_PAST`
fn read_past(problem: Problem) -> bool {
    matches!(problem, Problem::EocInDefinite | Problem::LengthConflict)
}

/// `_tag_test`
fn tag_test(d: &Defs, schema: SchemaId) -> (Option<u64>, bool) {
    if matches!(d.s.get(schema), Schema::Any | Schema::Choice(_)) {
        return (None, false);
    }
    match d.s.expected_tag(schema) {
        None => (None, false),
        Some(tag) => (Some(tag), d.s.masked(schema)),
    }
}

/// `fits_schema`; `None` stands for the Python `None`, which fits every element.
fn fits_schema(d: &Defs, schema: Option<SchemaId>, node: &Node, tree: &Tree) -> bool {
    let Some(schema) = schema else { return true };
    let (tag, masked) = tag_test(d, schema);
    match tag {
        None => {
            if d.s.is_choice(schema) {
                choice_alternative(d, schema, node, tree).is_some()
            } else {
                true
            }
        }
        Some(tag) => {
            if masked {
                node.tag | 1 == tag | 1
            } else {
                node.tag == tag
            }
        }
    }
}

/// `fits`
fn fits(d: &Defs, field: FieldId, node: &Node, tree: &Tree) -> bool {
    let f = d.s.field(field);
    let (kind, tag) = f.fit;
    match kind {
        Fit::Exact => node.tag == tag,
        Fit::Masked => node.tag | 1 == tag | 1,
        Fit::Any => true,
        Fit::Choice => choice_alternative(d, f.ty, node, tree).is_some(),
    }
}

/// `choice_alternative`
fn choice_alternative(d: &Defs, choice: SchemaId, node: &Node, tree: &Tree) -> Option<FieldId> {
    d.s.fields_of(choice).iter().copied().find(|a| fits(d, *a, node, tree))
}

/// `_by_tag`
fn by_tag(d: &Defs, tree: &Tree, fields: &[FieldId], children: &[NodeId]) -> Vec<Option<usize>> {
    let mut placement = Vec::with_capacity(children.len());
    let mut index = 0;
    for &child in children {
        let node = tree.node(child);
        let mut slot = index;
        while slot < fields.len() && !fits(d, fields[slot], node, tree) {
            slot += 1;
        }
        if slot == fields.len() {
            placement.push(None);
            continue;
        }
        placement.push(Some(slot));
        index = slot + 1;
    }
    placement
}

/// `_record_schema_of`
fn record_schema_of(d: &Defs, schema: Option<SchemaId>, node: &Node, tree: &Tree) -> Option<SchemaId> {
    let mut schema = schema?;
    if d.s.is_choice(schema) {
        let alternative = choice_alternative(d, schema, node, tree)?;
        let a = d.s.field(alternative);
        if a.explicit.is_some() {
            return None;
        }
        schema = a.ty;
    }
    if let Schema::Tagged { inner, explicit: false, .. } = d.s.get(schema) {
        schema = *inner;
    }
    d.s.is_record(schema).then_some(schema)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ShapeKind {
    List,
    Explicit,
    Record,
}

struct Expectation {
    element: Option<SchemaId>,
    fields: Option<Vec<FieldId>>,
}

impl Expectation {
    fn slot(&self, d: &Defs, tree: &Tree, node: NodeId, index: usize) -> Option<usize> {
        let n = tree.node(node);
        match &self.fields {
            None => fits_schema(d, self.element, n, tree).then_some(0),
            Some(fields) => (index..fields.len()).find(|&slot| fits(d, fields[slot], n, tree)),
        }
    }

    fn after(&self, slot: Option<usize>, index: usize) -> usize {
        if self.fields.is_none() {
            return 0;
        }
        match slot {
            None => index,
            Some(s) => s + 1,
        }
    }

    fn shape(&self, d: &Defs, tree: &Tree, slot: Option<usize>, node: NodeId) -> (ShapeKind, Option<SchemaId>) {
        let n = tree.node(node);
        let mut placed = match &self.fields {
            None => self.element,
            Some(fields) => match slot {
                None => return (ShapeKind::List, None),
                Some(slot) => {
                    let field = d.s.field(fields[slot]);
                    if field.explicit.is_some() {
                        return (ShapeKind::Explicit, None);
                    }
                    Some(field.ty)
                }
            },
        };
        if let Some(record) = record_schema_of(d, placed, n, tree) {
            return (ShapeKind::Record, Some(record));
        }
        if let Some(p) = placed {
            if let Schema::Tagged { inner, explicit: false, .. } = d.s.get(p) {
                placed = Some(*inner);
            }
        }
        if let Some(p) = placed {
            if let Schema::SeqOf(e) | Schema::SetOf(e) = d.s.get(p) {
                return (ShapeKind::List, Some(*e));
            }
        }
        (ShapeKind::List, None)
    }
}

fn conflicted(tree: &Tree, node: NodeId) -> bool {
    let n = tree.node(node);
    n.problem.is_none()
        && n.children.as_deref().and_then(|c| c.last()).is_some_and(|last| tree.node(*last).problem.is_some_and(Problem::is_cut))
}

/// `_joined_pieces`
fn joined_pieces(tree: &Tree, node: NodeId, skip: usize) -> (Vec<usize>, Vec<usize>) {
    let mut joined = Vec::new();
    let mut source = Vec::new();
    let mut size = 0usize;
    for piece in values::pieces(tree, node) {
        let p = tree.node(piece);
        if p.children.is_none() {
            joined.push(size);
            source.push(p.body() + skip);
            size = (size + p.size).wrapping_sub(skip);
        }
    }
    (joined, source)
}

/// Where the pieces of a constructed string start when joined and in their buffer.
type Pieces = Rc<(Vec<usize>, Vec<usize>)>;

/// The mapping of offsets of a buffer of joined pieces to offsets of the enclosing buffer.
struct Origin {
    joined: Vec<usize>,
    source: Vec<usize>,
    parent: Option<Rc<Origin>>,
}

#[derive(Clone, Copy)]
enum StrictHit {
    Failed,
}

/// What one decoding shares among its decoders.
struct Shared<'t> {
    tree: &'t mut Tree,
    d: &'static Defs,
    strays: Vec<Vec<Value>>,
    strict_records: HashMap<(SchemaId, NodeId), Result<Rc<Record>, StrictHit>>,
    tolerant_records: HashMap<(SchemaId, NodeId), Rc<Record>>,
    strict_fields: HashMap<(FieldId, NodeId), bool>,
    endings: HashMap<(bool, Option<SchemaId>, NodeId), Rc<[NodeId]>>,
}

/// `_Decoder`
struct Dec<'a, 't> {
    sh: &'a mut Shared<'t>,
    view: Buf,
    strict: bool,
    origin: Option<Rc<Origin>>,
}

type Iss<'x> = Option<&'x mut Vec<Issue>>;

macro_rules! rb {
    ($e:expr) => {
        $e.as_deref_mut()
    };
}

impl<'a, 't> Dec<'a, 't> {
    fn d(&self) -> &'static Defs {
        self.sh.d
    }

    fn node(&self, id: NodeId) -> Node {
        let n = self.sh.tree.node(id);
        Node { children: n.children.clone(), declared: None, ..*n }
    }

    fn children(&self, id: NodeId) -> Option<Rc<[NodeId]>> {
        self.sh.tree.node(id).children.clone()
    }

    fn slice(&self, a: usize, b: usize) -> Rc<[u8]> {
        Rc::from(&self.view[a..b])
    }

    fn fits_schema(&self, schema: Option<SchemaId>, node: NodeId) -> bool {
        fits_schema(self.d(), schema, self.sh.tree.node(node), self.sh.tree)
    }

    fn fits(&self, field: FieldId, node: NodeId) -> bool {
        fits(self.d(), field, self.sh.tree.node(node), self.sh.tree)
    }

    fn choice_alternative(&self, choice: SchemaId, node: NodeId) -> Option<FieldId> {
        choice_alternative(self.d(), choice, self.sh.tree.node(node), self.sh.tree)
    }

    /// The offset in the input of an offset in the buffer that the decoder reads.
    fn at(&self, offset: usize) -> usize {
        let mut offset = offset;
        let mut origin = self.origin.as_ref();
        while let Some(o) = origin {
            let index = o.joined.partition_point(|&j| j <= offset).wrapping_sub(1);
            let index = if index == usize::MAX { o.joined.len() - 1 } else { index };
            offset = (o.source[index] + offset).wrapping_sub(o.joined[index]);
            origin = o.parent.as_ref();
        }
        offset
    }

    fn report(&self, issues: Iss, offset: usize, problem: Problem, detail: &str) -> R<()> {
        let offset = self.at(offset);
        if self.strict {
            return Err(Fail::Mismatch(format!("{} at offset {}", problem.value(), offset)));
        }
        if let Some(issues) = issues {
            issues.push(Issue { offset, problem, detail: detail.to_string() });
        }
        Ok(())
    }

    fn root(&mut self, node: NodeId, schema: SchemaId) -> Result<Decoding, SchemaMismatch> {
        let mut issues = Vec::new();
        let attempt = if !self.fits_schema(Some(schema), node) {
            Err(Fail::Misfit(if self.d().s.is_choice(schema) { Problem::NoAlternative } else { Problem::ElementOfAnotherType }))
        } else {
            self.match_(node, schema, Some(&mut issues))
        };
        let result = match attempt {
            Ok(v) => v,
            Err(Fail::Misfit(problem)) => {
                let start = self.sh.tree.node(node).start;
                if self.strict {
                    return Err(SchemaMismatch(format!("{} at offset {}", problem.value(), self.at(start))));
                }
                issues.push(Issue::new(self.at(start), problem));
                match self.any(node, Some(&mut issues)) {
                    Ok(v) => v,
                    Err(Fail::Mismatch(m)) => return Err(SchemaMismatch(m)),
                    Err(Fail::Misfit(p)) => return Err(SchemaMismatch(p.value().to_string())),
                }
            }
            Err(Fail::Mismatch(m)) => return Err(SchemaMismatch(m)),
        };
        Ok(Decoding { view: self.view.clone(), node: Some(node), value: result, issues })
    }

    fn match_(&mut self, node: NodeId, schema: SchemaId, mut issues: Iss) -> R<Value> {
        let d = self.d();
        match d.s.get(schema) {
            Schema::Seq(_) | Schema::Set(_) => Ok(Value::Record(self.record(node, schema)?)),
            Schema::Prim(n) => self.primitive(node, *n, issues),
            Schema::SeqOf(e) | Schema::SetOf(e) => Ok(Value::Items(self.items(node, *e)?)),
            Schema::Any => self.any(node, issues),
            Schema::Choice(alternatives) => {
                let Some(alternative) = self.choice_alternative(schema, node) else {
                    return Err(Fail::Misfit(Problem::NoAlternative));
                };
                let result = self.field_value(alternative, node, None, rb!(issues))?;
                let a = d.s.field(alternative);
                if a.implicit.is_none() && a.explicit.is_none() {
                    return Ok(result);
                }
                let damaged = is_damaged(&result);
                let chosen = Record {
                    node,
                    view: self.view.clone(),
                    schema,
                    entries: vec![(a.name.clone(), result)],
                    elements: alternatives.iter().map(|o| (*o == alternative).then_some(node)).collect(),
                    problems: Vec::new(),
                    damaged,
                };
                Ok(Value::Record(Rc::new(chosen)))
            }
            Schema::Tagged { inner, explicit, .. } => {
                if *explicit {
                    self.explicit(node, *inner, issues)
                } else {
                    self.implicit(node, *inner, issues)
                }
            }
            _ => self.any(node, issues),
        }
    }

    fn any(&mut self, node: NodeId, issues: Iss) -> R<Value> {
        let result = self.raw(node);
        let start = self.sh.tree.node(node).start;
        if self.strict && is_damaged(&result) {
            return Err(Fail::Mismatch(format!("damaged element at offset {}", self.at(start))));
        }
        if let Some(problem) = problem_of(&result) {
            self.report(issues, start, problem, "")?;
        }
        Ok(result)
    }

    fn unconstructed(&mut self, node: NodeId, issues: Iss) -> R<Value> {
        let n = self.node(node);
        let problem = n.problem.unwrap_or(Problem::PrimitiveConstructed);
        self.report(issues, n.start, problem, "")?;
        Ok(Value::Prim(Prim::Invalid(Invalid { data: self.slice(n.body(), n.stop()), problem })))
    }

    fn primitive(&mut self, node: NodeId, number: u64, issues: Iss) -> R<Value> {
        let n = self.node(node);
        if number == SEQUENCE || number == SET {
            if n.children.is_none() {
                return self.unconstructed(node, issues);
            }
            return self.any(node, issues);
        }
        let result = if n.problem.is_none() && n.children.is_none() {
            decode_value(number, &self.view[n.body()..n.stop()])
        } else {
            node_value(self.sh.tree, &self.view, node, Some(number))
        };
        if let Some(problem) = result.problem() {
            self.report(issues, n.start, problem, "")?;
        }
        Ok(Value::Prim(result))
    }

    fn explicit(&mut self, node: NodeId, schema: SchemaId, mut issues: Iss) -> R<Value> {
        let children = self.wrapped(node, schema)?;
        if !self.fits_schema(Some(schema), children[0]) {
            return Err(Fail::Misfit(Problem::ElementOfAnotherType));
        }
        let inner = self.unwrap(node, &children, rb!(issues))?;
        self.match_(inner, schema, issues)
    }

    fn wrapped(&mut self, node: NodeId, schema: SchemaId) -> R<Rc<[NodeId]>> {
        let children = if self.strict {
            self.children(node).unwrap_or_else(|| Rc::from(Vec::new()))
        } else {
            self.resolved(node, None, Some(schema))
        };
        if children.is_empty() {
            return Err(Fail::Misfit(Problem::ExplicitCount));
        }
        Ok(children)
    }

    fn unwrap(&mut self, node: NodeId, children: &[NodeId], mut issues: Iss) -> R<NodeId> {
        let n = self.node(node);
        if let Some(problem) = n.problem {
            self.report(rb!(issues), n.start, problem, "")?;
        }
        if children.len() > 1 {
            self.report(rb!(issues), n.start, Problem::ExplicitCount, "")?;
            if !self.sh.strays.is_empty() {
                for &extra in &children[1..] {
                    let v = self.any(extra, rb!(issues))?;
                    self.sh.strays.last_mut().unwrap().push(v);
                }
            }
        }
        Ok(children[0])
    }

    fn implicit(&mut self, node: NodeId, schema: SchemaId, issues: Iss) -> R<Value> {
        let d = self.d();
        let n = self.node(node);
        match d.s.get(schema) {
            Schema::Prim(k) => return self.primitive(node, *k, issues),
            Schema::Seq(_) | Schema::Set(_) | Schema::SeqOf(_) | Schema::SetOf(_) if n.children.is_none() => {
                return self.unconstructed(node, issues);
            }
            Schema::Seq(_) | Schema::Set(_) => return Ok(Value::Record(self.record(node, schema)?)),
            Schema::SeqOf(e) | Schema::SetOf(e) => return Ok(Value::Items(self.items(node, *e)?)),
            Schema::Tagged { inner, explicit, .. } => {
                return if *explicit { self.explicit(node, *inner, issues) } else { self.implicit(node, *inner, issues) };
            }
            Schema::Choice(_) => return self.match_(node, schema, issues),
            _ => {}
        }
        if n.children.is_some() {
            let result = self.raw_items(node);
            if self.strict && result.damaged {
                return Err(Fail::Mismatch(format!("damaged element at offset {}", self.at(n.start))));
            }
            return Ok(Value::Items(Rc::new(result)));
        }
        if let Some(problem) = n.problem {
            self.report(issues, n.start, problem, "")?;
            return Ok(Value::Prim(Prim::Invalid(Invalid { data: self.slice(n.body(), n.stop()), problem })));
        }
        Ok(Value::Prim(Prim::Bytes(self.slice(n.body(), n.stop()))))
    }

    fn field_value(&mut self, field: FieldId, node: NodeId, record: Option<&[(String, Value)]>, issues: Iss) -> R<Value> {
        let f = self.d().s.field(field);
        if let Some(declared) = &f.declared {
            return self.declared(field, declared, record, node, issues);
        }
        if f.explicit.is_some() {
            return self.explicit(node, f.ty, issues);
        }
        if f.implicit.is_some() {
            return self.implicit(node, f.ty, issues);
        }
        self.match_(node, f.ty, issues)
    }

    fn record(&mut self, node: NodeId, schema: SchemaId) -> R<Rc<Record>> {
        let key = (schema, node);
        if self.strict {
            match self.sh.strict_records.get(&key) {
                Some(Err(StrictHit::Failed)) => {
                    let start = self.sh.tree.node(node).start;
                    return Err(Fail::Mismatch(format!("record at offset {}", self.at(start))));
                }
                Some(Ok(hit)) => return Ok(hit.clone()),
                None => {}
            }
            return match self.record_inner(node, schema) {
                Ok(result) => {
                    let result = Rc::new(result);
                    self.sh.strict_records.insert(key, Ok(result.clone()));
                    Ok(result)
                }
                Err(e) => {
                    self.sh.strict_records.insert(key, Err(StrictHit::Failed));
                    Err(e)
                }
            };
        }
        if let Some(hit) = self.sh.tolerant_records.get(&key) {
            return Ok(hit.clone());
        }
        if let Some(Ok(hit)) = self.sh.strict_records.get(&key) {
            return Ok(hit.clone());
        }
        let result = Rc::new(self.record_inner(node, schema)?);
        self.sh.tolerant_records.insert(key, result.clone());
        Ok(result)
    }

    fn record_inner(&mut self, node: NodeId, schema: SchemaId) -> R<Record> {
        let d = self.d();
        let fields: Vec<FieldId> = d.s.fields_of(schema).to_vec();
        let n = self.node(node);
        if self.strict {
            let children: Rc<[NodeId]> = n.children.clone().unwrap_or_else(|| Rc::from(Vec::new()));
            if n.problem.is_some() || children.len() > fields.len() {
                return Err(Fail::Mismatch(format!("elements of the record at offset {} do not line up", self.at(n.start))));
            }
            let placement = by_tag(d, self.sh.tree, &fields, &children);
            if placement.contains(&None) {
                return Err(Fail::Mismatch(format!("elements of the record at offset {} do not line up", self.at(n.start))));
            }
            for (index, field) in fields.iter().enumerate() {
                let f = d.s.field(*field);
                if !placement.contains(&Some(index)) && !f.optional {
                    return Err(Fail::Mismatch(format!("field {} missing at offset {}", f.name, self.at(n.start))));
                }
            }
            return self.build(node, schema, &placement, &children);
        }
        let children = self.resolved(node, Some(schema), None);
        let placement = by_tag(d, self.sh.tree, &fields, &children);
        let mut result = self.build(node, schema, &placement, &children)?;
        if result.damaged && !children.is_empty() {
            let better = self.by_strict_match(&fields, &children)?;
            if better != placement {
                result = self.build(node, schema, &better, &children)?;
            }
        }
        Ok(result)
    }

    fn by_strict_match(&mut self, fields: &[FieldId], children: &[NodeId]) -> R<Vec<Option<usize>>> {
        let d = self.d();
        let mut placement = Vec::new();
        let mut index = 0;
        for &child in children {
            let mut chosen = None;
            let mut first = None;
            for (slot, &field) in fields.iter().enumerate().skip(index) {
                if !self.fits(field, child) {
                    continue;
                }
                if d.s.field(field).declared.is_some() || self.fits_strictly(field, child) {
                    chosen = Some(slot);
                    break;
                }
                if first.is_none() {
                    first = Some(slot);
                }
            }
            if chosen.is_none() {
                chosen = first;
            }
            placement.push(chosen);
            if let Some(c) = chosen {
                index = c + 1;
            }
        }
        Ok(placement)
    }

    fn fits_strictly(&mut self, field: FieldId, node: NodeId) -> bool {
        let key = (field, node);
        if let Some(&hit) = self.sh.strict_fields.get(&key) {
            return hit;
        }
        let strict = self.strict;
        self.strict = true;
        let hit = self.field_value(field, node, None, None).is_ok();
        self.strict = strict;
        self.sh.strict_fields.insert(key, hit);
        hit
    }

    fn build(&mut self, node: NodeId, schema: SchemaId, placement: &[Option<usize>], children: &[NodeId]) -> R<Record> {
        let d = self.d();
        let n = self.node(node);
        let fields: Vec<FieldId> = d.s.fields_of(schema).to_vec();
        let mut problems: Vec<Issue> = Vec::new();
        if let Some(problem) = n.problem {
            self.report(Some(&mut problems), n.start, problem, "")?;
        }
        let mut entries: Vec<(String, Value)> = Vec::new();
        let mut dots: Option<(usize, Vec<Value>)> = None;
        let mut elements: Vec<Option<NodeId>> = vec![None; fields.len()];
        let mut extras: Vec<(NodeId, bool)> = Vec::new();
        let mut damaged = false;
        let mut filled = 0usize;
        self.sh.strays.push(Vec::new());
        let outcome: R<()> = (|| {
            for (&child, index) in children.iter().zip(placement.iter()) {
                let Some(index) = *index else {
                    extras.push((child, false));
                    continue;
                };
                for &field in &fields[filled.min(index)..index] {
                    self.absent(&mut entries, &mut problems, n.start, field)?;
                }
                filled = index + 1;
                let field = fields[index];
                let f = d.s.field(field);
                match self.field_value(field, child, Some(&entries), Some(&mut problems)) {
                    Err(Fail::Misfit(problem)) => {
                        let start = self.sh.tree.node(child).start;
                        self.report(Some(&mut problems), start, problem, "")?;
                        extras.push((child, true));
                        if !f.optional {
                            self.report(Some(&mut problems), n.start, Problem::FieldMissing, &f.name)?;
                        }
                        continue;
                    }
                    Err(e) => return Err(e),
                    Ok(item) => {
                        crate::json::dict_set(&mut entries, f.name.clone(), item.clone());
                        elements[index] = Some(child);
                        match &item {
                            Value::Record(r) => damaged = damaged || r.damaged,
                            Value::Element(e) => damaged = damaged || e.damaged,
                            Value::Items(i) => {
                                damaged = damaged || i.damaged;
                                if !i.excluded.is_empty() {
                                    let dl = dots.get_or_insert_with(|| {
                                        entries.push(("...".to_string(), Value::none()));
                                        (entries.len() - 1, Vec::new())
                                    });
                                    dl.1.extend(i.excluded.iter().cloned());
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            Ok(())
        })();
        let strays = self.sh.strays.pop().unwrap();
        outcome?;
        for &field in &fields[filled.min(fields.len())..] {
            self.absent(&mut entries, &mut problems, n.start, field)?;
        }
        if !extras.is_empty() || !strays.is_empty() {
            let dl = dots.get_or_insert_with(|| {
                entries.push(("...".to_string(), Value::none()));
                (entries.len() - 1, Vec::new())
            });
            let mut raw = std::mem::take(&mut dl.1);
            for (child, misfit) in extras {
                if !misfit {
                    let start = self.sh.tree.node(child).start;
                    self.report(Some(&mut problems), start, Problem::UnexpectedElement, "")?;
                }
                raw.push(self.any(child, Some(&mut problems))?);
            }
            raw.extend(strays);
            dots.as_mut().unwrap().1 = raw;
        }
        if let Some((index, list)) = dots {
            entries[index].1 = Value::List(Rc::new(list));
        }
        let damaged = damaged || !problems.is_empty();
        Ok(Record { node, view: self.view.clone(), schema, entries, elements, problems, damaged })
    }

    fn absent(&mut self, entries: &mut Vec<(String, Value)>, problems: &mut Vec<Issue>, start: usize, field: FieldId) -> R<()> {
        let f = self.d().s.field(field);
        if let Some(default) = &f.default {
            let value = match default {
                DefaultValue::Null => Prim::Null,
                DefaultValue::Bool(b) => Prim::Bool(*b),
                DefaultValue::Int(i) => Prim::Int(i.clone()),
                DefaultValue::Str(s) => Prim::Str(s.clone()),
            };
            crate::json::dict_set(entries, f.name.clone(), Value::Prim(value));
        } else if !f.optional {
            self.report(Some(problems), start, Problem::FieldMissing, &f.name)?;
        }
        Ok(())
    }

    fn items(&mut self, node: NodeId, element: SchemaId) -> R<Rc<Items>> {
        let d = self.d();
        let n = self.node(node);
        let mut result = Items { node, view: self.view.clone(), schema: element, items: Vec::new(), problems: Vec::new(), damaged: false, excluded: Vec::new() };
        let mut problems = Vec::new();
        if let Some(problem) = n.problem {
            self.report(Some(&mut problems), n.start, problem, "")?;
        }
        let children = if self.strict {
            n.children.clone().unwrap_or_else(|| Rc::from(Vec::new()))
        } else {
            self.resolved(node, None, Some(element))
        };
        let nested = d.s.is_list(element);
        let (tag, masked) = tag_test(d, element);
        for &child in children.iter() {
            let c = self.sh.tree.node(child);
            let fitting = match tag {
                None => self.fits_schema(Some(element), child),
                Some(tag) if masked => c.tag | 1 == tag | 1,
                Some(tag) => c.tag == tag,
            };
            let attempt = if fitting { self.match_(child, element, Some(&mut problems)) } else { Err(Fail::Misfit(Problem::ElementOfAnotherType)) };
            let item = match attempt {
                Err(Fail::Misfit(problem)) => {
                    let start = self.sh.tree.node(child).start;
                    self.report(Some(&mut problems), start, problem, "")?;
                    let raw = self.any(child, Some(&mut problems))?;
                    result.excluded.push(raw);
                    continue;
                }
                Err(e) => return Err(e),
                Ok(item) => item,
            };
            if nested {
                if let Value::Items(inner) = &item {
                    result.items.extend(inner.items.iter().cloned());
                    problems.extend(inner.problems.iter().cloned());
                    result.excluded.extend(inner.excluded.iter().cloned());
                    if inner.damaged {
                        result.damaged = true;
                    }
                    continue;
                }
            }
            if is_damaged(&item) {
                result.damaged = true;
            }
            result.items.push(item);
        }
        if !problems.is_empty() {
            result.damaged = true;
        }
        result.problems = problems;
        Ok(Rc::new(result))
    }

    /// The raw form of an element: what its bytes hold, read without a schema.
    fn raw(&mut self, node: NodeId) -> Value {
        let n = self.node(node);
        if n.tag_class() == 0 {
            if n.children.is_none() || is_string_type(n.number()) {
                return Value::Prim(node_value(self.sh.tree, &self.view, node, None));
            }
            return Value::Items(Rc::new(self.raw_items(node)));
        }
        let tag = format!("{}-{}", TAG_CLASS_NAMES[n.tag_class() as usize], n.number());
        if n.children.is_some() {
            let inner = self.raw_items(node);
            let damaged = inner.damaged;
            return Value::Element(Rc::new(Element { node, tag, value: Value::Items(Rc::new(inner)), problems: Vec::new(), damaged }));
        }
        if let Some(problem) = n.problem {
            let value = Value::Prim(Prim::Invalid(Invalid { data: self.slice(n.body(), n.stop()), problem }));
            return Value::Element(Rc::new(Element { node, tag, value, problems: vec![Issue::new(self.at(n.start), problem)], damaged: true }));
        }
        let value = Value::Prim(Prim::Bytes(self.slice(n.body(), n.stop())));
        Value::Element(Rc::new(Element { node, tag, value, problems: Vec::new(), damaged: false }))
    }

    fn raw_items(&mut self, node: NodeId) -> Items {
        let n = self.node(node);
        let mut result = Items { node, view: self.view.clone(), schema: self.d().any, items: Vec::new(), problems: Vec::new(), damaged: false, excluded: Vec::new() };
        if let Some(problem) = n.problem {
            result.problems.push(Issue::new(self.at(n.start), problem));
        }
        for &child in n.children.as_deref().unwrap_or(&[]) {
            let item = self.raw(child);
            if let Some(problem) = problem_of(&item) {
                let start = self.sh.tree.node(child).start;
                result.problems.push(Issue::new(self.at(start), problem));
            } else if is_damaged(&item) {
                result.damaged = true;
            }
            result.items.push(item);
        }
        if !result.problems.is_empty() {
            result.damaged = true;
        }
        result
    }

    fn declared(&mut self, field: FieldId, declared: &Declared, record: Option<&[(String, Value)]>, node: NodeId, mut issues: Iss) -> R<Value> {
        let d = self.d();
        let schema = declared_schema(declared, record);
        let f = d.s.field(field);
        let mut node = node;
        if f.explicit.is_some() {
            let inner = match schema {
                Some(s) if matches!(d.s.get(s), Schema::Contains(_)) => d.s.prim_of(OCTET_STRING).unwrap(),
                None => d.any,
                Some(s) => s,
            };
            let children = self.wrapped(node, inner)?;
            node = self.unwrap(node, &children, rb!(issues))?;
        } else if self.strict {
            let n = self.sh.tree.node(node);
            if let Some(problem) = n.problem {
                return Err(Fail::Mismatch(format!("{} at offset {}", problem.value(), self.at(n.start))));
            }
        }
        let strict = self.strict;
        self.strict = false;
        let result = self.declared_value(field, schema, node, issues);
        self.strict = strict;
        result
    }

    fn declared_value(&mut self, field: FieldId, schema: Option<SchemaId>, node: NodeId, issues: Iss) -> R<Value> {
        let d = self.d();
        let f = d.s.field(field);
        let kind = f.ty;
        let n = self.node(node);
        if f.explicit.is_some() {
            if let Some(Schema::Contains(contained)) = schema.map(|s| d.s.get(s)) {
                let mut issues = issues;
                if n.tag_class() == 0 && n.number() == OCTET_STRING {
                    if let Some(result) = self.contained(node, *contained, rb!(issues), 0)? {
                        return Ok(result);
                    }
                } else {
                    self.report(rb!(issues), n.start, Problem::ElementOfAnotherType, "")?;
                }
                return self.any(node, issues);
            }
            let Some(schema) = schema else { return self.any(node, issues) };
            let mut issues = issues;
            if !self.fits_schema(Some(schema), node) {
                self.report(rb!(issues), n.start, Problem::ElementOfAnotherType, "")?;
                return self.any(node, issues);
            }
            return self.match_(node, schema, issues);
        }
        if let Schema::Prim(k) = d.s.get(kind) {
            if *k == OCTET_STRING || *k == BIT_STRING {
                let mut issues = issues;
                if let Some(schema) = schema {
                    let skip = if *k == BIT_STRING { 1 } else { 0 };
                    if let Some(result) = self.contained(node, schema, rb!(issues), skip)? {
                        return Ok(result);
                    }
                }
                return self.primitive(node, *k, issues);
            }
        }
        if let Schema::SeqOf(e) | Schema::SetOf(e) = d.s.get(kind) {
            if n.children.is_none() {
                return self.unconstructed(node, issues);
            }
            let Some(schema) = schema else { return Ok(Value::Items(self.items(node, *e)?)) };
            let mut result = Items { node, view: self.view.clone(), schema: kind, items: Vec::new(), problems: Vec::new(), damaged: false, excluded: Vec::new() };
            let mut problems = Vec::new();
            if let Some(problem) = n.problem {
                self.report(Some(&mut problems), n.start, problem, "")?;
            }
            let children = self.resolved(node, None, Some(schema));
            for &child in children.iter() {
                let item = if self.fits_schema(Some(schema), child) {
                    match self.match_(child, schema, Some(&mut problems)) {
                        Ok(v) => v,
                        Err(Fail::Misfit(problem)) => {
                            let start = self.sh.tree.node(child).start;
                            self.report(Some(&mut problems), start, problem, "")?;
                            self.any(child, Some(&mut problems))?
                        }
                        Err(e) => return Err(e),
                    }
                } else {
                    let start = self.sh.tree.node(child).start;
                    self.report(Some(&mut problems), start, Problem::ElementOfAnotherType, "")?;
                    self.any(child, Some(&mut problems))?
                };
                if let Value::Items(i) = &item {
                    result.excluded.extend(i.excluded.iter().cloned());
                }
                if is_damaged(&item) {
                    result.damaged = true;
                }
                result.items.push(item);
            }
            if !problems.is_empty() {
                result.damaged = true;
            }
            result.problems = problems;
            return Ok(Value::Items(Rc::new(result)));
        }
        let mut issues = issues;
        match schema {
            Some(s) if self.fits_schema(Some(s), node) => self.match_(node, s, issues),
            other => {
                if other.is_some() {
                    self.report(rb!(issues), n.start, Problem::ElementOfAnotherType, "")?;
                }
                self.any(node, issues)
            }
        }
    }

    fn contained(&mut self, node: NodeId, schema: SchemaId, mut issues: Iss, skip: usize) -> R<Option<Value>> {
        let cached = self.sh.tree.node(node).declared.clone();
        let contents = match cached {
            Some(c) if c.skip == skip => c,
            _ => {
                let c = self.read_contents(node, skip);
                self.sh.tree.node_mut(node).declared = Some(c.clone());
                c
            }
        };
        let Some(child) = contents.element else {
            let start = self.sh.tree.node(node).start;
            self.report(rb!(issues), start, Problem::NotOneElement, "")?;
            return Ok(None);
        };
        if Rc::ptr_eq(&contents.buffer, &self.view) {
            return self.contained_in(child, schema, issues);
        }
        let (joined, source) = match &contents.pieces {
            Some(p) => (p.0.clone(), p.1.clone()),
            None => (vec![0], vec![0]),
        };
        let origin = Some(Rc::new(Origin { joined, source, parent: self.origin.clone() }));
        let mut sub = Dec { sh: &mut *self.sh, view: contents.buffer.clone(), strict: self.strict, origin };
        sub.contained_in(child, schema, issues)
    }

    fn contained_in(&mut self, child: NodeId, schema: SchemaId, mut issues: Iss) -> R<Option<Value>> {
        let start = self.sh.tree.node(child).start;
        if !self.fits_schema(Some(schema), child) {
            self.report(rb!(issues), start, Problem::ElementOfAnotherType, "")?;
            return Ok(None);
        }
        match self.match_(child, schema, rb!(issues)) {
            Ok(v) => Ok(Some(v)),
            Err(Fail::Misfit(problem)) => {
                self.report(issues, start, problem, "")?;
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    fn read_contents(&mut self, node: NodeId, skip: usize) -> Contents {
        let n = self.node(node);
        let none = |buffer: Buf| Contents { skip, buffer, element: None, pieces: None };
        if n.problem.is_some() {
            return none(self.view.clone());
        }
        let (buffer, start, stop, joined): (Buf, usize, usize, Option<Pieces>);
        if n.children.is_none() {
            buffer = self.view.clone();
            start = n.body() + skip;
            stop = n.stop();
            joined = None;
            if skip != 0 && (start > stop || self.view[n.body()] != 0) {
                return none(buffer);
            }
        } else {
            let number = if skip != 0 { BIT_STRING } else { OCTET_STRING };
            let contents = node_value(self.sh.tree, &self.view, node, Some(number));
            let data = match contents {
                Prim::Bits(BitString { data, unused }) => {
                    if unused != 0 {
                        return none(self.view.clone());
                    }
                    data
                }
                Prim::Bytes(b) => b,
                _ => return none(self.view.clone()),
            };
            stop = data.len();
            buffer = data;
            start = 0;
            joined = Some(Rc::new(joined_pieces(self.sh.tree, node, skip)));
        }
        let depth = n.depth + 1;
        let child = self.sh.tree.parse(&buffer, start, Some(stop), depth);
        let child = child.filter(|&c| {
            let cn = self.sh.tree.node(c);
            cn.end() == stop && cn.problem.is_none()
        });
        Contents { skip, buffer, element: child, pieces: joined }
    }

    fn resolved(&mut self, node: NodeId, schema: Option<SchemaId>, element: Option<SchemaId>) -> Rc<[NodeId]> {
        let n = self.sh.tree.node(node);
        if !n.conflict {
            return n.children.clone().unwrap_or_else(|| Rc::from(Vec::new()));
        }
        let key = (element.is_none(), if element.is_none() { schema } else { element }, node);
        if let Some(hit) = self.sh.endings.get(&key) {
            return hit.clone();
        }
        let d = self.d();
        let expectation = Expectation { element, fields: schema.map(|s| d.s.fields_of(s).to_vec()) };
        let hit: Rc<[NodeId]> = Rc::from(self.resolve(node, &expectation));
        self.sh.endings.insert(key, hit.clone());
        hit
    }

    fn resolve(&mut self, node: NodeId, expectation: &Expectation) -> Vec<NodeId> {
        let d = self.d();
        let n = self.node(node);
        let end = n.stop();
        let depth = n.depth + 1;
        let mut known: HashMap<usize, NodeId> = HashMap::new();
        for &c in n.children.as_deref().unwrap_or(&[]) {
            known.insert(self.sh.tree.node(c).start, c);
        }
        let view = self.view.clone();
        let mut headers = Headers::new(view.clone(), end);
        let mut reached: HashMap<(usize, usize), usize> = HashMap::new();

        let mut out = Vec::new();
        let mut position = n.body();
        let mut index = 0usize;
        while position < end {
            let child = match known.get(&position) {
                Some(&c) => c,
                None => {
                    let c = self.sh.tree.parse(&view, position, Some(end), depth).unwrap();
                    known.insert(position, c);
                    c
                }
            };
            let slot = expectation.slot(d, self.sh.tree, child, index);
            let mut child = child;
            if conflicted(self.sh.tree, child) {
                let shape = expectation.shape(d, self.sh.tree, slot, child);
                let plans = self.endings(child, shape, &mut headers);
                if !plans.is_empty() {
                    let following = expectation.after(slot, index);
                    let child_end = self.sh.tree.node(child).end();
                    let mut best = self.reach(&mut headers, &known, &mut reached, expectation, end, depth, child_end, following);
                    let mut chosen = None;
                    for plan in &plans {
                        let distance = self.reach(&mut headers, &known, &mut reached, expectation, end, depth, plan.0, following);
                        if distance > best {
                            best = distance;
                            chosen = Some(plan.clone());
                        }
                    }
                    if let Some(plan) = chosen {
                        child = self.ended(child, &plan, end);
                    }
                }
            }
            out.push(child);
            index = expectation.after(slot, index);
            let c = self.sh.tree.node(child);
            if let Some(problem) = c.problem {
                if !read_past(problem) {
                    break;
                }
            }
            position = c.end();
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn reach(
        &mut self,
        headers: &mut Headers,
        known: &HashMap<usize, NodeId>,
        reached: &mut HashMap<(usize, usize), usize>,
        expectation: &Expectation,
        end: usize,
        depth: u32,
        position: usize,
        index: usize,
    ) -> usize {
        let d = self.d();
        let mut path = Vec::new();
        let (mut position, mut index) = (position, index);
        let result;
        loop {
            let key = (position, index);
            if let Some(&r) = reached.get(&key) {
                result = r;
                break;
            }
            if position >= end {
                result = position;
                break;
            }
            path.push(key);
            let current = match known.get(&position) {
                Some(&c) => c,
                None => headers.at(self.sh.tree, position, depth),
            };
            let slot = expectation.slot(d, self.sh.tree, current, index);
            let c = self.sh.tree.node(current);
            if slot.is_none() || c.problem.is_some() {
                result = position;
                break;
            }
            position = c.end();
            index = expectation.after(slot, index);
        }
        for key in path {
            reached.insert(key, result);
        }
        result
    }

    fn endings(&mut self, node: NodeId, shape: (ShapeKind, Option<SchemaId>), headers: &mut Headers) -> Vec<(usize, Vec<usize>)> {
        let d = self.d();
        let n = self.node(node);
        let end = headers.end;
        let depth = n.depth + 1;
        let children = n.children.clone().unwrap();
        let whole = &children[..children.len() - 1];
        let cut = self.sh.tree.node(children[children.len() - 1]).start;
        let mut plans: Vec<(usize, Vec<usize>)> = Vec::new();
        if !whole.is_empty() || shape.0 != ShapeKind::Explicit {
            plans.push((cut, Vec::new()));
        }
        match shape.0 {
            ShapeKind::Explicit => {
                if whole.is_empty() {
                    let inner = headers.at(self.sh.tree, n.body(), depth);
                    plans.push((self.sh.tree.node(inner).end(), vec![n.body()]));
                }
            }
            ShapeKind::List => {
                if let Some(schema) = shape.1 {
                    let part = headers.at(self.sh.tree, cut, depth);
                    let p = self.sh.tree.node(part);
                    if p.problem.is_none() && fits_schema(d, Some(schema), p, self.sh.tree) {
                        plans.push((p.end(), vec![cut]));
                    }
                }
            }
            ShapeKind::Record => {
                if let Some(record) = shape.1 {
                    let fields: Vec<FieldId> = d.s.fields_of(record).to_vec();
                    let placement = by_tag(d, self.sh.tree, &fields, whole);
                    let mut index = placement.iter().filter_map(|s| *s).max().map_or(0, |m| m + 1);
                    let mut resume = cut;
                    let mut planned = Vec::new();
                    while index < fields.len() && resume < end {
                        let part = headers.at(self.sh.tree, resume, depth);
                        let p = self.sh.tree.node(part);
                        let mut slot = index;
                        while slot < fields.len() && !fits(d, fields[slot], p, self.sh.tree) {
                            slot += 1;
                        }
                        if slot == fields.len() {
                            break;
                        }
                        planned.push(resume);
                        index = slot + 1;
                        resume = p.end();
                        if p.problem.is_some() {
                            break;
                        }
                    }
                    if !planned.is_empty() {
                        plans.push((resume, planned));
                    }
                }
            }
        }
        let stop = n.stop();
        plans.into_iter().filter(|p| p.0 != stop).collect()
    }

    fn ended(&mut self, node: NodeId, plan: &(usize, Vec<usize>), end: usize) -> NodeId {
        let n = self.node(node);
        let (stop, planned) = plan;
        let children = n.children.clone().unwrap_or_else(|| Rc::from(Vec::new()));
        let mut parts: Vec<NodeId> = if !planned.is_empty() && planned[0] == n.body() {
            Vec::new()
        } else {
            children[..children.len().saturating_sub(1)].to_vec()
        };
        let view = self.view.clone();
        for &position in planned {
            let part = self.sh.tree.parse(&view, position, Some(end), n.depth + 1).unwrap();
            parts.push(part);
        }
        let conflict = parts.iter().any(|&p| conflicted(self.sh.tree, p));
        self.sh.tree.push_node(Node {
            tag: n.tag,
            start: n.start,
            head: n.head,
            size: stop - n.body(),
            tail: 0,
            children: Some(Rc::from(parts)),
            problem: Some(Problem::LengthConflict),
            depth: n.depth,
            conflict,
            declared: None,
        })
    }
}

/// `_declared_schema`
fn declared_schema(declared: &Declared, record: Option<&[(String, Value)]>) -> Option<SchemaId> {
    if declared.key.is_empty() {
        return match &declared.table {
            Table::One(s) => Some(*s),
            Table::Map(_) => None,
        };
    }
    let Table::Map(table) = &declared.table else { return None };
    let mut parts = declared.key.iter();
    let first = parts.next()?;
    let mut item: Value = record?.iter().find(|(k, _)| k == first).map(|(_, v)| v.clone())?;
    for part in parts {
        if !item.is_dict() {
            return None;
        }
        item = item.dict_get(part)?;
    }
    match &item {
        Value::Prim(Prim::Oid(oid)) => table.iter().find(|(k, _)| matches!(k, TableKey::Oid(o) if o == oid)).map(|(_, v)| *v),
        Value::Prim(Prim::Bytes(b)) => {
            table.iter().find(|(k, _)| matches!(k, TableKey::Bytes(o) if o[..] == b[..])).map(|(_, v)| *v)
        }
        _ => None,
    }
}

/// The decoder state for decoding elements of one tree.
fn shared(tree: &mut Tree) -> Shared<'_> {
    Shared {
        tree,
        d: defs(),
        strays: Vec::new(),
        strict_records: HashMap::new(),
        tolerant_records: HashMap::new(),
        strict_fields: HashMap::new(),
        endings: HashMap::new(),
    }
}

/// `decode_element`: decodes an element that `Tree::parse` read from the buffer by the schema.
pub fn decode_element(tree: &mut Tree, view: &Buf, node: NodeId, schema: SchemaId, strict: bool) -> Result<Decoding, SchemaMismatch> {
    let mut sh = shared(tree);
    let mut dec = Dec { sh: &mut sh, view: view.clone(), strict, origin: None };
    dec.root(node, schema)
}

/// The tree of an input and the decoding of its first element.
pub struct Decoded {
    pub tree: Tree,
    pub decoding: Decoding,
}

/// `decode`: decodes the element at `start` by the schema.
pub fn decode(data: &[u8], schema: SchemaId, strict: bool) -> Result<Decoded, SchemaMismatch> {
    let view: Buf = Rc::from(data);
    let mut tree = Tree::new();
    let Some(node) = tree.parse(&view, 0, None, 0) else {
        if strict {
            return Err(SchemaMismatch("no element to decode".into()));
        }
        return Ok(Decoded { tree, decoding: Decoding { view, node: None, value: Value::none(), issues: Vec::new() } });
    };
    let decoding = decode_element(&mut tree, &view, node, schema, strict)?;
    Ok(Decoded { tree, decoding })
}

/// The raw form of an element, as `ASN1Reader.read_tlv` gives it before `plain`.
pub fn raw(tree: &mut Tree, view: &Buf, node: NodeId) -> Value {
    let mut sh = shared(tree);
    let mut dec = Dec { sh: &mut sh, view: view.clone(), strict: false, origin: None };
    dec.raw(node)
}

/// `plain`: a decoded value as plain data, with byte strings as `Json::Bytes`.
pub fn plain(item: &Value) -> Json {
    match item {
        Value::Element(e) => Json::Object(vec![("tag".into(), Json::Str(e.tag.clone())), ("value".into(), plain(&e.value))]),
        Value::Record(r) => Json::Object(r.entries.iter().map(|(k, v)| (k.clone(), plain(v))).collect()),
        Value::Items(i) => Json::Array(i.items.iter().map(plain).collect()),
        Value::List(l) => Json::Array(l.iter().map(plain).collect()),
        Value::Prim(p) => match p {
            Prim::Null => Json::Null,
            Prim::Bool(b) => Json::Bool(*b),
            Prim::Int(i) => Json::Int(i.clone()),
            Prim::Float(f) => Json::Float(*f),
            Prim::Str(s) => Json::Str(s.clone()),
            Prim::Oid(o) => Json::Str(values::oid_display(o)),
            Prim::Time(t) => Json::Str(t.text.clone()),
            Prim::Bits(b) => {
                if b.unused != 0 {
                    Json::Str(b.bits())
                } else {
                    Json::Bytes(b.data.to_vec())
                }
            }
            Prim::Invalid(i) => Json::Bytes(i.data.to_vec()),
            Prim::Bytes(b) => Json::Bytes(b.to_vec()),
        },
    }
}
