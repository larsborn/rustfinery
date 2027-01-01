//! A port of `refinery.lib.scripts.js.deobfuscation.lzstrings`, with the parts of
//! `refinery.lib.lzstring` it needs ([`decompress_from_utf16_within`]).
//!
//! Decompress the strings a program keeps in the compressed form of the lz-string library. A call
//! of its `decompressFromUTF16` with a string literal becomes the string it returns, where the name
//! holds the library's object and nothing changes that object before the call. The library is
//! recognized by its normal form ([`super::templates`]). The run records the builds the input holds
//! before its first pass ([`JsLZStringDecoder::read_input`]).
//!
//! The template below is the minified build of the lz-string library, copyright (c) 2013 pieroxy,
//! covered by an MIT license. Regardless of the license used for this project, this code file is
//! also subject to the terms and conditions of that license:
//!
//! Permission is hereby granted, free of charge, to any person obtaining a copy of this software
//! and associated documentation files (the "Software"), to deal in the Software without
//! restriction, including without limitation the rights to use, copy, modify, merge, publish,
//! distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the
//! Software is furnished to do so, subject to the following conditions: The above copyright notice
//! and this permission notice shall be included in all copies or substantial portions of the
//! Software. THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED,
//! INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR
//! PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR
//! ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
//! ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
//! SOFTWARE.
//!
//! Port notes: `_WRITTEN`, a weak dictionary keyed by the cache, is a per-thread list keyed by a
//! weak reference to the shared cache; the builds are held as the set of their ids.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::{Rc, Weak};
use std::sync::LazyLock;

use super::helpers::{access_key, apply_replacement, batched_look_at_each, batched_looking, batched_submit, cached, make_string_literal};
use super::helpers::{BatchedTransformer, BatchedUnitTransformer, PlanBatch, PlanState, Replacement};
use super::templates::{matches, Template};
use super::unitpass::{visit_script, JsUnitTransformer};
use crate::scripts::base::modelcache::{ModelCache as _, Shared};
use crate::scripts::base::pystr;
use crate::scripts::base::unitpass::{unit_visit, Due, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{NodeId, Transformer, TransformerState};
use crate::scripts::js::analysis::cache::{model_cache, ModelCache};
use crate::scripts::js::analysis::model::{enclosing_function, BindingId};
use crate::scripts::js::analysis::reads::{KindSet, ReadKind};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::keys::{names, Names};
use crate::scripts::js::model::{strip_parens, Js, JsTree};
use crate::scripts::js::values::longer_than_a_fold_builds;

// ------------------------------------------------------------------------------------------------
// refinery.lib.lzstring
// ------------------------------------------------------------------------------------------------

/// What `decompress_from_utf16_within` raises: `ValueError` for a stream whose first code the
/// library has no case for, `OutputTooLong` (a `ValueError`) once the output is longer than the
/// caller takes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LzError {
    NoFirstEntry,
    OutputTooLong(usize),
}

impl LzError {
    /// The message of the exception of the reference.
    pub fn message(&self) -> String {
        match self {
            LzError::NoFirstEntry => "the stream starts with a code the library reads no first entry for".to_string(),
            LzError::OutputTooLong(total) => format!("the decompressed text grew to {} characters", total),
        }
    }
}

/// `decompress_from_utf16`: what the library's `decompressFromUTF16` returns for `text`, a string
/// given as its UTF-16 code units, one to a character; `None` where the library returns `null`.
pub fn decompress_from_utf16(text: &str, limit: Option<usize>) -> Result<Option<String>, LzError> {
    match limit {
        None => decompress_from_utf16_within(text, None),
        Some(limit) => decompress_from_utf16_within(text, Some(&mut |length| length > limit)),
    }
}

/// `decompress_from_utf16_within`: what `decompress_from_utf16` returns for `text`, where
/// `too_long` answers whether an output of the length it is handed is longer than the caller
/// takes.
pub fn decompress_from_utf16_within(text: &str, too_long: Option<&mut dyn FnMut(usize) -> bool>) -> Result<Option<String>, LzError> {
    if text.is_empty() {
        return Ok(None);
    }
    let units: Vec<i64> = text.chars().map(|c| pystr::ord(c) as i64 - 32).collect();
    let length = units.len();
    decompress(length, 16384, &|index| if index < length { units[index] } else { 0 }, too_long)
}

/// `_decompress`: the library's `_decompress`. A number past the end of the input reads as zero
/// bits.
fn decompress(length: usize, reset: i64, value_at: &dyn Fn(usize) -> i64, mut too_long: Option<&mut dyn FnMut(usize) -> bool>) -> Result<Option<String>, LzError> {
    // The dictionary from code 3 on; the entries are strings with their length in characters.
    let mut dictionary: Vec<(String, usize)> = Vec::new();
    let mut enlarge_in: i64 = 4;
    let mut size: usize = 4;
    let mut width: u32 = 3;
    let mut result = String::new();
    let mut value = value_at(0);
    let mut position = reset;
    let mut index: usize = 1;
    let read = |count: u32, value: &mut i64, position: &mut i64, index: &mut usize| -> u32 {
        let mut bits: u32 = 0;
        for power in 0..count {
            let bit = *value & *position;
            *position >>= 1;
            if *position == 0 {
                *position = reset;
                *value = value_at(*index);
                *index += 1;
            }
            if bit > 0 {
                bits |= 1 << power;
            }
        }
        bits
    };
    let kind = read(2, &mut value, &mut position, &mut index);
    let entry = match kind {
        0 => pystr::chr(read(8, &mut value, &mut position, &mut index)).expect("a code unit"),
        1 => pystr::chr(read(16, &mut value, &mut position, &mut index)).expect("a code unit"),
        2 => return Ok(Some(String::new())),
        _ => return Err(LzError::NoFirstEntry),
    };
    let entry = (entry.to_string(), 1usize);
    dictionary.push(entry.clone());
    let mut previous = entry.clone();
    result.push_str(&entry.0);
    let mut total: usize = 1;
    loop {
        if index > length {
            return Ok(Some(String::new()));
        }
        let mut code = read(width, &mut value, &mut position, &mut index) as usize;
        if code == 0 || code == 1 {
            let read_bits = if code == 0 { 8 } else { 16 };
            let c = pystr::chr(read(read_bits, &mut value, &mut position, &mut index)).expect("a code unit");
            // `dictionary[size] = ...`: size is always one past the last entry.
            dictionary.push((c.to_string(), 1));
            size += 1;
            code = size - 1;
            enlarge_in -= 1;
        } else if code == 2 {
            return Ok(Some(result));
        }
        if enlarge_in == 0 {
            enlarge_in = 1 << width;
            width += 1;
        }
        let entry = if code >= 3 && code < 3 + dictionary.len() {
            dictionary[code - 3].clone()
        } else if code == size {
            let first = previous.0.chars().next().expect("an entry is not empty");
            let mut text = previous.0.clone();
            text.push(first);
            (text, previous.1 + 1)
        } else {
            return Ok(None);
        };
        result.push_str(&entry.0);
        total += entry.1;
        if let Some(too_long) = too_long.as_mut() {
            if too_long(total) {
                return Err(LzError::OutputTooLong(total));
            }
        }
        let first = entry.0.chars().next().expect("an entry is not empty");
        let mut grown = previous.0.clone();
        grown.push(first);
        dictionary.push((grown, previous.1 + 1));
        size += 1;
        enlarge_in -= 1;
        previous = entry;
        if enlarge_in == 0 {
            enlarge_in = 1 << width;
            width += 1;
        }
    }
}

// ------------------------------------------------------------------------------------------------
// The library and its recognition
// ------------------------------------------------------------------------------------------------

/// `_LIBRARY`: the function of the library's minified build.
pub const LIBRARY: &str = concat!(
    r#"function(){var r=String.fromCharCode,o="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=","#,
    r#"n="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-$",e={};function t(r,o){if(!e[r]){e[r]={};"#,
    r#"for(var n=0;n<r.length;n++)e[r][r.charAt(n)]=n}return e[r][o]}var i={compressToBase64:function(r){if(null==r)"#,
    r#"return"";var n=i._compress(r,6,function(r){return o.charAt(r)});switch(n.length%4){default:case 0:return n;case 1:"#,
    r#"return n+"===";case 2:return n+"==";case 3:return n+"="}},decompressFromBase64:function(r){return null==r?"":""=="#,
    r#"r?null:i._decompress(r.length,32,function(n){return t(o,r.charAt(n))})},compressToUTF16:function(o){return null=="#,
    r#"o?"":i._compress(o,15,function(o){return r(o+32)})+" "},decompressFromUTF16:function(r){return null==r?"":""==r?"#,
    r#"null:i._decompress(r.length,16384,function(o){return r.charCodeAt(o)-32})},compressToUint8Array:function(r){for("#,
    r#"var o=i.compress(r),n=new Uint8Array(2*o.length),e=0,t=o.length;e<t;e++){var s=o.charCodeAt(e);n[2*e]=s>>>8,n[2*e"#,
    r#"+1]=s%256}return n},decompressFromUint8Array:function(o){if(null==o)return i.decompress(o);for(var n=new Array(o"#,
    r#".length/2),e=0,t=n.length;e<t;e++)n[e]=256*o[2*e]+o[2*e+1];var s=[];return n.forEach(function(o){s.push(r(o))}),i"#,
    r#".decompress(s.join(""))},compressToEncodedURIComponent:function(r){return null==r?"":i._compress(r,6,function(r)"#,
    r#"{return n.charAt(r)})},decompressFromEncodedURIComponent:function(r){return null==r?"":""==r?null:(r=r.replace(/ "#,
    r#"/g,"+"),i._decompress(r.length,32,function(o){return t(n,r.charAt(o))}))},compress:function(o){return i._compress"#,
    r#"(o,16,function(o){return r(o)})},_compress:function(r,o,n){if(null==r)return"";var e,t,i,s={},u={},a="",p="",c=""#,
    r#"",l=2,f=3,h=2,d=[],m=0,v=0;for(i=0;i<r.length;i+=1)if(a=r.charAt(i),Object.prototype.hasOwnProperty.call(s,a)||("#,
    r#"s[a]=f++,u[a]=!0),p=c+a,Object.prototype.hasOwnProperty.call(s,p))c=p;else{if(Object.prototype.hasOwnProperty.ca"#,
    r#"ll(u,c)){if(c.charCodeAt(0)<256){for(e=0;e<h;e++)m<<=1,v==o-1?(v=0,d.push(n(m)),m=0):v++;for(t=c.charCodeAt(0),e"#,
    r#"=0;e<8;e++)m=m<<1|1&t,v==o-1?(v=0,d.push(n(m)),m=0):v++,t>>=1}else{for(t=1,e=0;e<h;e++)m=m<<1|t,v==o-1?(v=0,d.pu"#,
    r#"sh(n(m)),m=0):v++,t=0;for(t=c.charCodeAt(0),e=0;e<16;e++)m=m<<1|1&t,v==o-1?(v=0,d.push(n(m)),m=0):v++,t>>=1}0==-"#,
    r#"-l&&(l=Math.pow(2,h),h++),delete u[c]}else for(t=s[c],e=0;e<h;e++)m=m<<1|1&t,v==o-1?(v=0,d.push(n(m)),m=0):v++,t"#,
    r#">>=1;0==--l&&(l=Math.pow(2,h),h++),s[p]=f++,c=String(a)}if(""!==c){if(Object.prototype.hasOwnProperty.call(u,c)"#,
    r#"){if(c.charCodeAt(0)<256){for(e=0;e<h;e++)m<<=1,v==o-1?(v=0,d.push(n(m)),m=0):v++;for(t=c.charCodeAt(0),e=0;e<8;"#,
    r#"e++)m=m<<1|1&t,v==o-1?(v=0,d.push(n(m)),m=0):v++,t>>=1}else{for(t=1,e=0;e<h;e++)m=m<<1|t,v==o-1?(v=0,d.push(n(m)"#,
    r#"),m=0):v++,t=0;for(t=c.charCodeAt(0),e=0;e<16;e++)m=m<<1|1&t,v==o-1?(v=0,d.push(n(m)),m=0):v++,t>>=1}0==--l&&(l="#,
    r#"Math.pow(2,h),h++),delete u[c]}else for(t=s[c],e=0;e<h;e++)m=m<<1|1&t,v==o-1?(v=0,d.push(n(m)),m=0):v++,t>>=1;0="#,
    r#"=--l&&(l=Math.pow(2,h),h++)}for(t=2,e=0;e<h;e++)m=m<<1|1&t,v==o-1?(v=0,d.push(n(m)),m=0):v++,t>>=1;for(;;){if(m<"#,
    r#"<=1,v==o-1){d.push(n(m));break}v++}return d.join("")},decompress:function(r){return null==r?"":""==r?null:i._dec"#,
    r#"ompress(r.length,32768,function(o){return r.charCodeAt(o)})},_decompress:function(o,n,e){var t,i,s,u,a,p,c,l=[],"#,
    r#"f=4,h=4,d=3,m="",v=[],g={val:e(0),position:n,index:1};for(t=0;t<3;t+=1)l[t]=t;for(s=0,a=Math.pow(2,2),p=1;p!=a;)"#,
    r#"u=g.val&g.position,g.position>>=1,0==g.position&&(g.position=n,g.val=e(g.index++)),s|=(u>0?1:0)*p,p<<=1;switch(s"#,
    r#"){case 0:for(s=0,a=Math.pow(2,8),p=1;p!=a;)u=g.val&g.position,g.position>>=1,0==g.position&&(g.position=n,g.val="#,
    r#"e(g.index++)),s|=(u>0?1:0)*p,p<<=1;c=r(s);break;case 1:for(s=0,a=Math.pow(2,16),p=1;p!=a;)u=g.val&g.position,g."#,
    r#"position>>=1,0==g.position&&(g.position=n,g.val=e(g.index++)),s|=(u>0?1:0)*p,p<<=1;c=r(s);break;case 2:return""}"#,
    r#"for(l[3]=c,i=c,v.push(c);;){if(g.index>o)return"";for(s=0,a=Math.pow(2,d),p=1;p!=a;)u=g.val&g.position,g.positio"#,
    r#"n>>=1,0==g.position&&(g.position=n,g.val=e(g.index++)),s|=(u>0?1:0)*p,p<<=1;switch(c=s){case 0:for(s=0,a=Math.po"#,
    r#"w(2,8),p=1;p!=a;)u=g.val&g.position,g.position>>=1,0==g.position&&(g.position=n,g.val=e(g.index++)),s|=(u>0?1:0)"#,
    r#"*p,p<<=1;l[h++]=r(s),c=h-1,f--;break;case 1:for(s=0,a=Math.pow(2,16),p=1;p!=a;)u=g.val&g.position,g.position>>=1"#,
    r#",0==g.position&&(g.position=n,g.val=e(g.index++)),s|=(u>0?1:0)*p,p<<=1;l[h++]=r(s),c=h-1,f--;break;case 2:return"#,
    r#" v.join("")}if(0==f&&(f=Math.pow(2,d),d++),l[c])m=l[c];else{if(c!==h)return null;m=i+i.charAt(0)}v.push(m),l[h++"#,
    r#"]=i+m.charAt(0),i=m,0==--f&&(f=Math.pow(2,d),d++)}}};return i}"#,
);

/// `_TEMPLATES`: the library's function as inserted, with its two counting loops written with
/// `++`, and either of these with the initializer of `m` in `_decompress` left out.
pub static TEMPLATES: LazyLock<Vec<Template>> = LazyLock::new(|| {
    let mut templates = Vec::new();
    let counted = LIBRARY.replace("i+=1", "i++").replace("t+=1", "t++");
    for written in [LIBRARY.to_string(), counted] {
        for text in [written.clone(), written.replace("m=\"\",", "m,")] {
            templates.push(Template::new(format!("function LZString{}", &text["function".len()..])));
        }
    }
    templates
});

/// `_METHODS`: the methods of the object the library returns.
pub static METHODS: LazyLock<Names> = LazyLock::new(|| {
    names(&[
        "compressToBase64",
        "decompressFromBase64",
        "compressToUTF16",
        "decompressFromUTF16",
        "compressToUint8Array",
        "decompressFromUint8Array",
        "compressToEncodedURIComponent",
        "decompressFromEncodedURIComponent",
        "compress",
        "_compress",
        "decompress",
        "_decompress",
    ])
});

type WeakCache = Weak<RefCell<dyn crate::scripts::base::AnalysisCache>>;

thread_local! {
    /// `_WRITTEN`: the builds of the library each run's input holds, by the cache of the run.
    static WRITTEN: RefCell<Vec<(WeakCache, Rc<HashSet<NodeId>>)>> = const { RefCell::new(Vec::new()) };
}

fn written_of(models: &Shared<ModelCache>) -> Option<Rc<HashSet<NodeId>>> {
    let shared = models.shared();
    WRITTEN.with(|written| {
        let mut written = written.borrow_mut();
        written.retain(|(weak, _)| weak.strong_count() > 0);
        written.iter().find(|(weak, _)| std::ptr::addr_eq(weak.as_ptr(), Rc::as_ptr(&shared))).map(|(_, builds)| builds.clone())
    })
}

/// `_library_builds`: the functions of the tree the cache is created over that have the normal
/// form of the library's build. The model is asked for only where a function holds a property
/// named as the library's.
fn library_builds(tree: &mut JsTree, models: &Shared<ModelCache>) -> HashSet<NodeId> {
    let mut builds = HashSet::new();
    let root = models.with(|c| c.root());
    for node in tree.walk(root) {
        let Js::Property { key: Some(key), computed: false, .. } = tree.kind(node) else { continue };
        if !matches!(tree.kind(*key), Js::Identifier { name, .. } if name == "decompressFromUTF16") {
            continue;
        }
        let Some(function) = enclosing_function(tree, node) else { continue };
        if !matches!(tree.kind(function), Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. }) || builds.contains(&function) {
            continue;
        }
        let Some(model) = cached(tree, models, |c, t| c.model(t)) else { return builds };
        let model = model.borrow();
        if matches(tree, &model, function, &TEMPLATES, &HashMap::new(), &HashMap::new(), &[]) {
            builds.insert(function);
        }
    }
    builds
}

/// `_is_the_library`: whether `function` is a build of the library: one the run's input held,
/// or one that has the library's normal form now.
fn is_the_library(tree: &mut JsTree, models: &Shared<ModelCache>, function: NodeId) -> bool {
    if written_of(models).is_some_and(|w| w.contains(&function)) {
        return true;
    }
    let Some(model) = cached(tree, models, |c, t| c.model(t)) else { return false };
    let model = model.borrow();
    matches(tree, &model, function, &TEMPLATES, &HashMap::new(), &HashMap::new(), &[])
}

/// `_library_call`: the string literal `call` decompresses when it is
/// `L.decompressFromUTF16("...")` and `L` holds the object the library's function returns,
/// unchanged where `call` runs.
fn library_call(tree: &mut JsTree, models: &Shared<ModelCache>, call: NodeId) -> Option<NodeId> {
    let Js::CallExpression { callee, arguments, optional: call_optional, .. } = tree.kind(call).clone() else { return None };
    let callee = strip_parens(tree, callee)?;
    let Js::MemberExpression { object, optional, .. } = tree.kind(callee).clone() else { return None };
    if access_key(tree, callee).as_deref() != Some("decompressFromUTF16") {
        return None;
    }
    if optional || call_optional || arguments.len() != 1 {
        return None;
    }
    let argument = strip_parens(tree, Some(arguments[0]))?;
    if !matches!(tree.kind(argument), Js::StringLiteral { value: Some(_), .. }) {
        return None;
    }
    let name = strip_parens(tree, object)?;
    if !matches!(tree.kind(name), Js::Identifier { .. }) {
        return None;
    }
    let model = cached(tree, models, |c, t| c.model(t))?;
    let binding = {
        let model = model.borrow();
        let binding = model.resolve(tree, name)?;
        if model.reflection_can_reach(tree, binding) {
            return None;
        }
        model.noting_the_whole_program();
        binding
    };
    if !in_place(tree, models, binding, call) {
        return None;
    }
    Some(argument)
}

/// `_in_place`: whether `binding` holds the object a build of the library returns, unchanged
/// where `call` runs, and the built-ins the library reads are those of the language where it is
/// built and at `call`.
fn in_place(tree: &mut JsTree, models: &Shared<ModelCache>, binding: BindingId, call: NodeId) -> bool {
    let Some(built) = build_of_the_library(tree, models, binding) else { return false };
    let Some(dominance) = cached(tree, models, |c, t| c.dominance(t)) else { return false };
    if !dominance.binding_established_before(tree, Some(binding), call) {
        return false;
    }
    let Some(effects) = cached(tree, models, |c, t| c.effects(t)) else { return false };
    if !effects.binding_is_immutable_container(tree, binding, Some(&METHODS), None, false) {
        return false;
    }
    built_ins_trusted(tree, models, built) && built_ins_trusted(tree, models, call)
}

/// `_build_of_the_library`: the one value `binding` holds where it is a call, made where it is
/// written, of a build of the library that reads `String` and `Math` as globals.
fn build_of_the_library(tree: &mut JsTree, models: &Shared<ModelCache>, binding: BindingId) -> Option<NodeId> {
    let model = cached(tree, models, |c, t| c.model(t))?;
    let value = model.borrow().singular_value(tree, Some(binding));
    let built = strip_parens(tree, value)?;
    let Js::CallExpression { callee, arguments, .. } = tree.kind(built) else { return None };
    if !arguments.is_empty() {
        return None;
    }
    let function = strip_parens(tree, *callee)?;
    if !matches!(tree.kind(function), Js::FunctionExpression { .. } | Js::ArrowFunctionExpression { .. }) {
        return None;
    }
    if !is_the_library_reading_globals(tree, models, function) {
        return None;
    }
    Some(built)
}

/// `_is_the_library_reading_globals`.
fn is_the_library_reading_globals(tree: &mut JsTree, models: &Shared<ModelCache>, function: NodeId) -> bool {
    if !is_the_library(tree, models, function) {
        return false;
    }
    let Some(model) = cached(tree, models, |c, t| c.model(t)) else { return false };
    let model = model.borrow();
    !tree.walk(function).into_iter().any(|node| {
        matches!(tree.kind(node), Js::Identifier { name, .. } if name == "String" || name == "Math") && model.resolve(tree, node).is_some()
    })
}

/// `_built_ins_trusted`: whether the built-ins the library reads are those of the language at
/// `anchor`.
fn built_ins_trusted(tree: &mut JsTree, models: &Shared<ModelCache>, anchor: NodeId) -> bool {
    let Some(trust) = cached(tree, models, |c, t| c.trust_at(t, anchor)) else { return false };
    if !trust.intrinsic_name(tree, "String") || !trust.intrinsic_name(tree, "Math") {
        return false;
    }
    trust.prototype(tree, "str") && trust.prototype(tree, "list") && trust.chain(tree, "list")
}

// ------------------------------------------------------------------------------------------------
// The pass
// ------------------------------------------------------------------------------------------------

/// `JsLZStringDecoder`: replace every call decompressing a string literal with the lz-string
/// library by the string it returns.
#[derive(Default)]
pub struct JsLZStringDecoder {
    state: TransformerState,
    units: UnitState<Js>,
    plans: PlanState<Replacement>,
}

impl JsLZStringDecoder {
    /// `read_input`: record the builds of the library the tree `models` was created over holds,
    /// before the run's first pass changes them.
    pub fn read_input(tree: &mut JsTree, models: &Shared<ModelCache>) {
        if written_of(models).is_some() {
            return;
        }
        let builds = Rc::new(library_builds(tree, models));
        let weak: WeakCache = Rc::downgrade(&models.shared());
        WRITTEN.with(|written| written.borrow_mut().push((weak, builds)));
    }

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
            let Some(argument) = library_call(tree, &models, call) else { continue };
            let Js::StringLiteral { value: Some(value), .. } = tree.kind(argument) else { continue };
            let value = value.clone();
            let decompressed = {
                let tree_ref: &JsTree = tree;
                let mut too_long = |length: usize| longer_than_a_fold_builds(tree_ref, length);
                decompress_from_utf16_within(&value, Some(&mut too_long))
            };
            let Ok(decompressed) = decompressed else { continue };
            let replacement = match decompressed {
                None => tree.add(Js::NullLiteral {}),
                Some(text) => make_string_literal(tree, &text),
            };
            self.submit(Replacement { node: call, replacement });
        }
    }
}

impl Transformer<Js> for JsLZStringDecoder {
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

impl UnitTransformer<Js> for JsLZStringDecoder {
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

impl JsUnitTransformer for JsLZStringDecoder {
    fn asks(&self) -> bool {
        true
    }

    fn kinds(&self) -> KindSet {
        KindSet::of(&[ReadKind::Resolution])
    }
}

impl BatchedTransformer for JsLZStringDecoder {}

impl PlanBatch<Replacement> for JsLZStringDecoder {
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

impl BatchedUnitTransformer<Replacement> for JsLZStringDecoder {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scripts::js::deobfuscation::pipeline::JsSpec;
    use crate::scripts::js::deobfuscation::templates::test_rows::{check_passes, opt_s, pure, s};

    /// `decompress_from_utf16` against the reference, with and without an output limit.
    #[test]
    fn lz_vectors() {
        let rows = pure("lz");
        assert!(!rows.is_empty());
        for row in &rows {
            let text = s(&row["text"]);
            let limit = row["limit"].as_u64().map(|l| l as usize);
            let got = decompress_from_utf16(&text, limit);
            match row["err"].as_str() {
                Some("long") => assert!(matches!(got, Err(LzError::OutputTooLong(_))), "{:?}: {:?}", text, got),
                Some(_) => assert_eq!(got, Err(LzError::NoFirstEntry), "{:?}", text),
                None => assert_eq!(got, Ok(opt_s(&row["out"])), "{:?} limit {:?}", text, limit),
            }
        }
    }

    #[test]
    fn pass_alone_vectors() {
        check_passes("JsLZStringDecoder", JsSpec::unit::<JsLZStringDecoder>("JsLZStringDecoder", false));
    }
}
