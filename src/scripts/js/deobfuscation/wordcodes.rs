//! A port of `refinery.lib.scripts.js.deobfuscation.wordcodes`.
//!
//! Unpack a program that is kept as a text in which every word is replaced by a short code, beside
//! the list of the words. A decoder function, written where it is called, puts the words back, and
//! `eval` runs the text it returns:
//!
//! ```text
//! eval(function(p,a,c,k,e,d){...}('2 0="1";3.4(0)',62,5,'x|hi|var|console|log'.split('|'),0,{}))
//! ```
//!
//! A call of the decoder with literal arguments becomes the string it returns. The decoder is
//! recognized by its normal form ([`super::templates`]).

use std::sync::LazyLock;

use super::helpers::{access_key, apply_replacement, batched_look_at_each, batched_looking, batched_submit, cached, make_string_literal};
use super::helpers::{BatchedTransformer, BatchedUnitTransformer, PlanBatch, PlanState, Replacement};
use super::templates::{match_template, Template};
use super::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::base::modelcache::Shared;
use crate::scripts::base::unitpass::{unit_visit, Due, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{NodeId, Transformer, TransformerState};
use crate::scripts::js::analysis::cache::{model_cache, ModelCache};
use crate::scripts::js::analysis::model::{JsModel, SemanticModel};
use crate::scripts::js::analysis::reads;
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::model::{strip_parens, Js, JsTree};
use crate::scripts::js::parser::JsParser;
use crate::scripts::js::values::longer_than_a_fold_builds;

/// `Codes`: how a decoder writes the number of a word as its code, each valued by the largest
/// radix it writes one in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codes {
    Base62,
    Radix,
    Decimal,
}

impl Codes {
    pub fn value(self) -> u32 {
        match self {
            Codes::Base62 => 62,
            Codes::Radix => 36,
            Codes::Decimal => 10,
        }
    }
}

/// `Form`: a decoder: whether it puts every word back in one pass over the text, and how it
/// writes a code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Form {
    pub one_pass: bool,
    pub codes: Codes,
}

/// `_BASE_62`.
const BASE_62: &str = r#"function(c){return(c<a?"":e(parseInt(c/a)))+((c=c%a)>35?String.fromCharCode(c+29):c.toString(36))}"#;

/// `_one_by_one`.
fn one_by_one(encoder: &str) -> Template {
    Template::new(format!(
        r#"function D(p,a,c,k,e,d){{e={};while(c--)if(k[c])p=p.replace(new RegExp("\\b"+e(c)+"\\b","g"),k[c]);return p}}"#,
        encoder
    ))
}

/// `_one_pass`.
fn one_pass(encoder: &str, key: &str) -> Template {
    Template::new(format!(
        concat!(
            r#"function D(p,a,c,k,e,d){{e={};if(!"".replace(/^/,String)){{while(c--)d[{}]=k[c]||{};"#,
            r#"k=[function(e){{return d[e]}}];e=function(){{return"\\w+"}};c=1}}while(c--)if(k[c])p=p.replace("#,
            r#"new RegExp("\\b"+e(c)+"\\b","g"),k[c]);return p}}"#
        ),
        encoder, key, key
    ))
}

/// `_FORMS`: the decoders, each as the text it is written from and what it does, in the order of
/// the reference.
pub static FORMS: LazyLock<Vec<(Template, Form)>> = LazyLock::new(|| {
    vec![
        (one_pass(BASE_62, "e(c)"), Form { one_pass: true, codes: Codes::Base62 }),
        (one_pass("function(c){return c.toString(36)}", "c.toString(a)"), Form { one_pass: true, codes: Codes::Radix }),
        (one_pass("function(c){return c.toString(a)}", "e(c)"), Form { one_pass: true, codes: Codes::Radix }),
        (one_pass("String", "c"), Form { one_pass: true, codes: Codes::Decimal }),
        (one_pass("function(c){return c}", "c"), Form { one_pass: true, codes: Codes::Decimal }),
        (one_by_one(BASE_62), Form { one_pass: false, codes: Codes::Base62 }),
    ]
});

/// `_TEMPLATES`.
pub static TEMPLATES: LazyLock<Vec<Template>> = LazyLock::new(|| FORMS.iter().map(|(t, _)| t.clone()).collect());

/// `_COUNTS`.
pub const COUNTS: f64 = 2147483648.0;

/// `_READ_OF_A_PATTERN`.
const READ_OF_A_PATTERN: [&str; 10] = ["exec", "flags", "global", "ignoreCase", "multiline", "dotAll", "unicode", "unicodeSets", "sticky", "hasIndices"];

/// `sys.maxsize`.
const MAXSIZE: u64 = i64::MAX as u64;

fn digit_value(c: char) -> Option<u32> {
    match c {
        '0'..='9' => Some(c as u32 - '0' as u32),
        'a'..='z' => Some(c as u32 - 'a' as u32 + 10),
        'A'..='Z' => Some(c as u32 - 'A' as u32 + 36),
        _ => None,
    }
}

fn is_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The matches of `_WORD` (`[0-9A-Za-z_]+`) in `text`, as ranges of character indices.
fn words_of(text: &[char]) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    let mut i = 0;
    while i < text.len() {
        if is_word_char(text[i]) {
            let start = i;
            while i < text.len() && is_word_char(text[i]) {
                i += 1;
            }
            found.push((start, i));
        } else {
            i += 1;
        }
    }
    found
}

/// `_Arguments`.
#[derive(Clone, Debug, PartialEq)]
pub struct Arguments {
    pub text: String,
    pub radix: f64,
    pub counted: f64,
    pub words: Vec<String>,
    pub split: bool,
    pub table: bool,
}

/// `_words`: the words `node` lists, and whether it splits them off one string.
fn words(tree: &JsTree, node: Option<NodeId>) -> Option<(Vec<String>, bool)> {
    let node = node?;
    match tree.kind(node) {
        Js::ArrayExpression { elements, terminated } => {
            let mut words = Vec::new();
            for element in elements {
                match element.map(|e| tree.kind(e)) {
                    Some(Js::StringLiteral { value: Some(value), .. }) => words.push(value.clone()),
                    _ => return None,
                }
            }
            if *terminated {
                Some((words, false))
            } else {
                None
            }
        }
        Js::CallExpression { callee, arguments, optional, .. } => {
            if *optional || arguments.len() != 1 {
                return None;
            }
            let callee = strip_parens(tree, *callee)?;
            let Js::MemberExpression { object, optional, .. } = tree.kind(callee) else { return None };
            if *optional || access_key(tree, callee).as_deref() != Some("split") {
                return None;
            }
            let joined = strip_parens(tree, *object)?;
            let separator = strip_parens(tree, Some(arguments[0]))?;
            let Js::StringLiteral { value: joined, .. } = tree.kind(joined) else { return None };
            let Js::StringLiteral { value: separator, .. } = tree.kind(separator) else { return None };
            let joined = joined.as_ref()?;
            let separator = separator.as_ref().filter(|s| !s.is_empty())?;
            Some((joined.split(separator.as_str()).map(|s| s.to_string()).collect(), true))
        }
        _ => None,
    }
}

/// `_arguments`: the arguments `call` is written with where they are those of a call of a
/// decoder, each a literal: four of them, or six.
pub fn arguments_of(tree: &JsTree, call: NodeId) -> Option<Arguments> {
    let Js::CallExpression { arguments, optional, .. } = tree.kind(call) else { return None };
    if *optional || !(arguments.len() == 4 || arguments.len() == 6) {
        return None;
    }
    let parts: Vec<Option<NodeId>> = arguments.iter().map(|a| strip_parens(tree, Some(*a))).collect();
    let Some(Js::StringLiteral { value: Some(text), .. }) = parts[0].map(|n| tree.kind(n)) else { return None };
    let Some(Js::NumericLiteral { value: radix, .. }) = parts[1].map(|n| tree.kind(n)) else { return None };
    let Some(Js::NumericLiteral { value: counted, .. }) = parts[2].map(|n| tree.kind(n)) else { return None };
    let behind = parts.len() == 6;
    if behind {
        let Some(Js::NumericLiteral { value: zero, .. }) = parts[4].map(|n| tree.kind(n)) else { return None };
        if *zero != 0.0 {
            return None;
        }
        let Some(Js::ObjectExpression { properties, terminated }) = parts[5].map(|n| tree.kind(n)) else { return None };
        if !properties.is_empty() || !*terminated {
            return None;
        }
    }
    let (listed, split) = words(tree, parts[3])?;
    Some(Arguments { text: text.clone(), radix: *radix, counted: *counted, words: listed, split, table: behind })
}

thread_local! {
    static LARGEST_DECODER: std::cell::OnceCell<usize> = const { std::cell::OnceCell::new() };
}

/// `_largest_decoder`: twice the number of nodes of the largest decoder.
pub fn largest_decoder() -> usize {
    LARGEST_DECODER.with(|cell| {
        *cell.get_or_init(|| {
            let _apart = reads::apart::<JsModel>();
            TEMPLATES
                .iter()
                .map(|template| {
                    let mut tree = JsTree::new();
                    let script = JsParser::new(&template.text, &mut tree).parse().expect("a template parses");
                    tree.walk(script).len()
                })
                .max()
                .unwrap_or(0)
                * 2
        })
    })
}

/// `_form`: the decoder `function` is, or `None`.
fn form(tree: &mut JsTree, model: &SemanticModel, function: NodeId) -> Option<Form> {
    let limit = largest_decoder();
    if tree.walk(function).len() > limit + 1 {
        return None;
    }
    let empty = Default::default();
    let nodes = Default::default();
    let (template, _) = match_template(tree, model, function, &TEMPLATES, &empty, &nodes, &[])?;
    FORMS.iter().find(|(t, _)| t == template).map(|(_, f)| *f)
}

/// `_decoder`: the decoder `call` calls where one is written in the place of the callee.
fn decoder(tree: &mut JsTree, model: &SemanticModel, call: NodeId) -> Option<Form> {
    let Js::CallExpression { callee, .. } = tree.kind(call) else { return None };
    let function = strip_parens(tree, *callee)?;
    let Js::FunctionExpression { params, .. } = tree.kind(function) else { return None };
    if params.len() != 6 {
        return None;
    }
    model.noting_the_code_below(tree, function);
    form(tree, model, function)
}

/// `_number`: the number below `count` whose code in `radix` is `token`, or `None`.
pub fn number(token: &[char], radix: u64, count: u64) -> Option<u64> {
    if token[0] == '0' && token.len() > 1 {
        return None;
    }
    let mut number: u64 = 0;
    for &digit in token {
        let value = digit_value(digit).map_or(radix, |v| v as u64);
        if value >= radix {
            return None;
        }
        number = number * radix + value;
        if number >= count {
            return None;
        }
    }
    Some(number)
}

/// `_Returned`: the length of the text a call returns, counted no further than `sys.maxsize`,
/// and the text.
pub struct Returned {
    pub length: u64,
    pieces: Pieces,
}

enum Pieces {
    Flat(Vec<String>),
    Nested { parts: Vec<Part>, entries: Vec<std::rc::Rc<Vec<Part>>> },
}

impl Returned {
    /// `''.join(returned.pieces)`.
    pub fn text(&self) -> String {
        match &self.pieces {
            Pieces::Flat(pieces) => pieces.concat(),
            Pieces::Nested { parts, entries } => {
                let mut out = String::new();
                let mut pending: Vec<(&[Part], usize)> = vec![(parts.as_slice(), 0)];
                while let Some((list, index)) = pending.pop() {
                    let mut index = index;
                    let mut descended = false;
                    while index < list.len() {
                        match &list[index] {
                            Part::Text(text) => {
                                out.push_str(text);
                                index += 1;
                            }
                            Part::Word(word) => {
                                pending.push((list, index + 1));
                                pending.push((entries[*word].as_slice(), 0));
                                descended = true;
                                break;
                            }
                        }
                    }
                    let _ = descended;
                }
                out
            }
        }
    }
}

/// A part of `_parts`: a piece of text, or the number of a listed word.
#[derive(Clone, Debug)]
enum Part {
    Text(String),
    Word(usize),
}

/// `_put_back_in_one_pass`.
fn put_back_in_one_pass(text: &str, listed: &[String], number: &dyn Fn(&[char]) -> Option<u64>) -> Option<Returned> {
    let chars: Vec<char> = text.chars().collect();
    let mut pieces = Vec::new();
    let mut length: u64 = 0;
    let mut cursor = 0usize;
    for (start, end) in words_of(&chars) {
        let token = &chars[start..end];
        let index = number(token)? as usize;
        let word: String = if index < listed.len() && !listed[index].is_empty() { listed[index].clone() } else { token.iter().collect() };
        pieces.push(chars[cursor..start].iter().collect::<String>());
        length = length.saturating_add((start - cursor) as u64).saturating_add(word.chars().count() as u64);
        pieces.push(word);
        cursor = end;
    }
    pieces.push(chars[cursor..].iter().collect());
    Some(Returned { length: length.saturating_add((chars.len() - cursor) as u64).min(MAXSIZE), pieces: Pieces::Flat(pieces) })
}

/// `_parts`.
fn parts_of(text: &str, below: usize, listed: &[String], number: &dyn Fn(&[char]) -> Option<u64>) -> Vec<Part> {
    let chars: Vec<char> = text.chars().collect();
    let mut parts = Vec::new();
    let mut cursor = 0;
    for (start, end) in words_of(&chars) {
        let Some(index) = number(&chars[start..end]) else { continue };
        let index = index as usize;
        if index >= below || listed[index].is_empty() {
            continue;
        }
        if cursor < start {
            parts.push(Part::Text(chars[cursor..start].iter().collect()));
        }
        parts.push(Part::Word(index));
        cursor = end;
    }
    if cursor < chars.len() {
        parts.push(Part::Text(chars[cursor..].iter().collect()));
    }
    parts
}

/// `_length`.
fn length_of(parts: &[Part], lengths: &[Option<u64>]) -> Option<u64> {
    let mut length: u64 = 0;
    for part in parts {
        match part {
            Part::Text(text) => length = length.saturating_add(text.chars().count() as u64),
            Part::Word(index) => length = length.saturating_add(lengths[*index]?),
        }
    }
    Some(length.min(MAXSIZE))
}

/// `_put_back_one_by_one`.
fn put_back_one_by_one(text: &str, listed: &[String], count: u64, number: &dyn Fn(&[char]) -> Option<u64>) -> Option<Returned> {
    let total = (count.min(listed.len() as u64)) as usize;
    let mut entries: Vec<std::rc::Rc<Vec<Part>>> = Vec::new();
    let mut lengths: Vec<Option<u64>> = Vec::new();
    for index in 0..total {
        let word = &listed[index];
        let entry = parts_of(word, index, listed, number);
        lengths.push(if word.contains('$') { None } else { length_of(&entry, &lengths) });
        let alone = if entry.len() == 1 { if let Part::Word(w) = entry[0] { Some(w) } else { None } } else { None };
        entries.push(match alone {
            Some(w) => entries[w].clone(),
            None => std::rc::Rc::new(entry),
        });
    }
    let parts = parts_of(text, total, listed, number);
    let length = length_of(&parts, &lengths)?;
    Some(Returned { length, pieces: Pieces::Nested { parts, entries } })
}

/// `_returned`: the text a call of the decoder `form` with `arguments` returns, or `None` where
/// the arguments do not settle it.
pub fn returned(form: Form, arguments: &Arguments) -> Option<Returned> {
    if form.one_pass && !arguments.table {
        return None;
    }
    let counted = arguments.counted;
    if counted.fract() != 0.0 || !counted.is_finite() || !(0.0..COUNTS).contains(&counted) {
        return None;
    }
    let count = counted as u64;
    let radix = if form.codes == Codes::Decimal {
        10
    } else if arguments.radix.is_finite() && arguments.radix.fract() == 0.0 && 2.0 <= arguments.radix && arguments.radix <= form.codes.value() as f64 {
        arguments.radix as u64
    } else {
        return None;
    };
    let number = move |token: &[char]| number(token, radix, count);
    if form.one_pass {
        put_back_in_one_pass(&arguments.text, &arguments.words, &number)
    } else {
        put_back_one_by_one(&arguments.text, &arguments.words, count, &number)
    }
}

/// `_built_ins_as_written`.
fn built_ins_as_written(tree: &mut JsTree, models: &Shared<ModelCache>, form: Form, split: bool) -> Option<bool> {
    let mut names = vec!["RegExp"];
    let mut keys: Vec<(&str, &str)> = vec![("String", "replace")];
    keys.extend(READ_OF_A_PATTERN.iter().map(|k| ("RegExp", *k)));
    if split {
        keys.push(("String", "split"));
    }
    if form.one_pass {
        names.push("String");
    }
    match form.codes {
        Codes::Base62 => {
            names.extend(["String", "parseInt"]);
            keys.extend([("String", "fromCharCode"), ("Number", "toString")]);
        }
        Codes::Radix => keys.push(("Number", "toString")),
        Codes::Decimal => {}
    }
    let writes = cached(tree, models, |c, t| c.intrinsic_writes(t))?;
    Some(!(names.iter().any(|n| writes.name_stored(n)) || keys.iter().any(|(owner, key)| writes.key_stored(owner, key, None))))
}

/// `_unpacked`: the string `call` returns where it calls a decoder with literal arguments and
/// the text of the program settles what that returns, or `None`.
fn unpacked(tree: &mut JsTree, models: &Shared<ModelCache>, call: NodeId) -> Option<String> {
    let model = cached(tree, models, |c, t| c.model(t))?;
    let (arguments, form) = {
        let model = model.borrow();
        let arguments = arguments_of(tree, call)?;
        let form = decoder(tree, &model, call)?;
        if model.stands_in_a_with_body(tree, call) {
            return None;
        }
        model.noting_the_whole_program();
        (arguments, form)
    };
    if !built_ins_as_written(tree, models, form, arguments.split)? {
        return None;
    }
    let returned = returned(form, &arguments)?;
    model.borrow().noting_the_whole_program();
    let length = usize::try_from(returned.length).unwrap_or(usize::MAX);
    if longer_than_a_fold_builds(tree, length) {
        return None;
    }
    Some(returned.text())
}

/// `JsWordCodeDecoder`: replace every call of a decoder this module describes by the string it
/// returns.
#[derive(Default)]
pub struct JsWordCodeDecoder {
    state: TransformerState,
    units: UnitState<Js>,
    plans: PlanState<Replacement>,
}

impl JsWordCodeDecoder {
    fn look_inner(&mut self, tree: &mut JsTree, program: NodeId, unit: NodeId) {
        if !matches!(tree.kind(program), Js::Script { .. }) {
            return;
        }
        let models = model_cache(&mut self.state, tree, program);
        for call in self.code_of(tree, unit) {
            if tree.failed() {
                return;
            }
            if !matches!(tree.kind(call), Js::CallExpression { .. }) {
                continue;
            }
            if let Some(text) = unpacked(tree, &models, call) {
                let replacement = make_string_literal(tree, &text);
                self.submit(Replacement { node: call, replacement });
            }
        }
    }
}

impl Transformer<Js> for JsWordCodeDecoder {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        unit_visit(self, tree, node)
    }
}

impl UnitTransformer<Js> for JsWordCodeDecoder {
    fn unit_state(&self) -> &UnitState<Js> {
        &self.units
    }

    fn unit_state_mut(&mut self) -> &mut UnitState<Js> {
        &mut self.units
    }

    fn units(&self) -> UnitRule<Js> {
        MODEL_UNITS
    }

    fn handle(&mut self, tree: &mut JsTree, node: NodeId) -> Option<NodeId> {
        visit_script(self, tree, node)
    }

    fn look_at_each(&mut self, tree: &mut JsTree, program: NodeId, due: &Due) {
        batched_look_at_each(self, tree, program, due)
    }

    fn looking<R>(&mut self, tree: &mut JsTree, unit: NodeId, block: impl FnOnce(&mut Self, &mut JsTree) -> R) -> R {
        batched_looking(self, tree, unit, block)
    }

    fn look(&mut self, tree: &mut JsTree, program: NodeId, unit: NodeId) {
        if !tree.enter(1) {
            return;
        }
        self.look_inner(tree, program, unit);
        tree.leave(1);
    }
}

impl JsUnitTransformer for JsWordCodeDecoder {
    fn asks(&self) -> bool {
        true
    }
}

impl BatchedTransformer for JsWordCodeDecoder {}

impl PlanBatch<Replacement> for JsWordCodeDecoder {
    fn plan_state(&mut self) -> &mut PlanState<Replacement> {
        &mut self.plans
    }

    fn submit(&mut self, plan: Replacement) {
        batched_submit(self, plan)
    }

    fn apply_plan(&mut self, tree: &mut JsTree, plan: Replacement) {
        apply_replacement(self, tree, plan)
    }
}

impl BatchedUnitTransformer<Replacement> for JsWordCodeDecoder {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scripts::js::deobfuscation::pipeline::JsSpec;
    use crate::scripts::js::deobfuscation::templates::test_rows::{check_passes, opt_s, pure, s};

    #[test]
    fn returned_vectors() {
        let rows = pure("wc");
        assert!(!rows.is_empty());
        for row in &rows {
            let form = FORMS[row["form"].as_u64().unwrap() as usize].1;
            let arguments = Arguments {
                text: s(&row["text"]),
                radix: row["radix"].as_f64().unwrap(),
                counted: row["count"].as_f64().unwrap(),
                words: row["words"].as_array().unwrap().iter().map(s).collect(),
                split: false,
                table: row["table"].as_bool().unwrap(),
            };
            let got = returned(form, &arguments);
            assert_eq!(got.as_ref().map(|r| r.length), row["length"].as_u64(), "{:?}", arguments);
            assert_eq!(got.map(|r| r.text()), opt_s(&row["out"]), "{:?}", arguments);
        }
    }

    #[test]
    fn pass_alone_vectors() {
        check_passes("JsWordCodeDecoder", JsSpec::unit::<JsWordCodeDecoder>("JsWordCodeDecoder", false));
    }
}
