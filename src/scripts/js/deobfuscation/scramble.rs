//! A port of `refinery.lib.scripts.js.deobfuscation.scramble`, with `refinery.lib.fast.scramble`
//! ([`decrypt_round`]).
//!
//! Resolves string concealment using the Scramble cipher. Scramble uses PBKDF2 key derivation
//! followed by multiple rounds of a permutation-based substitution cipher with CBC-like chaining.
//! Detection is structural: a class whose constructor calls pbkdf2Sync with 'sha256', assigns
//! this.masterKey and this.rounds, and exposes a decode method.

use std::collections::HashSet;

use num_bigint::BigInt;
use sha2::{Digest, Sha256};

use super::helpers::{access_key, cached, make_string_literal, names_this_realms_global_object, nothing_still_names, remove_declarator};
use super::unitpass::{visit_script, JsUnitTransformer};
use crate::error::Error;
use crate::scripts::base::modelcache::Shared;
use crate::scripts::base::unitpass::{unit_visit, UnitState, UnitTransformer};
use crate::scripts::base::units::UnitRule;
use crate::scripts::base::{NodeId, Transformer, TransformerState};
use crate::scripts::js::analysis::cache::{model_cache, ModelCache};
use crate::scripts::js::analysis::model::SemanticModel;
use crate::scripts::js::analysis::reads::{KindSet, ReadKind};
use crate::scripts::js::analysis::units::MODEL_UNITS;
use crate::scripts::js::model::{wraps_return, Js, JsTree, MethodKind};
use crate::scripts::js::numbers::exact_integer;

// ------------------------------------------------------------------------------------------------
// refinery.lib.fast.scramble
// ------------------------------------------------------------------------------------------------

/// `_PRNG`: a stream of the digests of the seeded hash and a counter.
struct Prng {
    seeded: Sha256,
    counter: u64,
    buf: [u8; 32],
    offset: usize,
}

impl Prng {
    fn new(key: &[u8]) -> Prng {
        let mut seeded = Sha256::new();
        seeded.update(key);
        Prng { seeded, counter: 0, buf: [0; 32], offset: 32 }
    }

    fn next_byte(&mut self) -> u8 {
        if self.offset >= 32 {
            let mut h = self.seeded.clone();
            h.update(self.counter.to_be_bytes());
            self.counter += 1;
            self.buf = h.finalize().into();
            self.offset = 0;
        }
        let b = self.buf[self.offset];
        self.offset += 1;
        b
    }

    fn next_u32(&mut self) -> u32 {
        let mut result = 0u32;
        for _ in 0..4 {
            result = (result << 8) | self.next_byte() as u32;
        }
        result
    }
}

/// `_generate_inverse_permutation`.
fn generate_inverse_permutation(seed: &[u8]) -> [u8; 256] {
    let mut prng = Prng::new(seed);
    let mut table: [u8; 256] = std::array::from_fn(|i| i as u8);
    for n in (1..=255u32).rev() {
        let threshold = 0xFFFF_FFFFu32 - (0xFFFF_FFFFu32 % (n + 1));
        let rand = loop {
            let rand = prng.next_u32();
            if rand <= threshold {
                break rand;
            }
        };
        let j = (rand % (n + 1)) as usize;
        table.swap(n as usize, j);
    }
    let mut inv = [0u8; 256];
    for (i, &v) in table.iter().enumerate() {
        inv[v as usize] = i as u8;
    }
    inv
}

/// `decrypt_round`.
pub fn decrypt_round(data: &[u8], key: &[u8], round_idx: u8) -> Vec<u8> {
    let mut result = vec![0u8; data.len()];
    let mut prev = 0u8;
    let mut round_seeded = Sha256::new();
    round_seeded.update(key);
    round_seeded.update([round_idx]);
    for (i, &byte) in data.iter().enumerate() {
        let mut h = round_seeded.clone();
        h.update(i.to_string().as_bytes());
        let digest: [u8; 32] = h.finalize().into();
        let inv = generate_inverse_permutation(&digest);
        result[i] = inv[byte as usize] ^ prev;
        prev = byte;
    }
    result
}

// ------------------------------------------------------------------------------------------------
// The cipher
// ------------------------------------------------------------------------------------------------

/// `_DEFAULT_ROUNDS`, `_DEFAULT_ITERATIONS`, `_MAX_ROUNDS`, `_MAX_ITERATIONS`.
pub const DEFAULT_ROUNDS: u32 = 3;
pub const DEFAULT_ITERATIONS: u32 = 200000;
pub const MAX_ROUNDS: u32 = 64;
pub const MAX_ITERATIONS: u32 = 1000000;

/// HMAC-SHA256 with its two padded keys absorbed once.
struct Hmac {
    inner: Sha256,
    outer: Sha256,
}

impl Hmac {
    fn new(key: &[u8]) -> Hmac {
        let mut block = [0u8; 64];
        if key.len() > 64 {
            block[..32].copy_from_slice(&Sha256::digest(key));
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        let mut inner = Sha256::new();
        inner.update(block.map(|b| b ^ 0x36));
        let mut outer = Sha256::new();
        outer.update(block.map(|b| b ^ 0x5C));
        Hmac { inner, outer }
    }

    fn mac(&self, message: &[u8]) -> [u8; 32] {
        let mut inner = self.inner.clone();
        inner.update(message);
        let mut outer = self.outer.clone();
        outer.update(inner.finalize());
        outer.finalize().into()
    }
}

/// `hashlib.pbkdf2_hmac('sha256', password, salt, iterations, dklen=32)`.
fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let hmac = Hmac::new(password);
    let mut message = salt.to_vec();
    message.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac.mac(&message);
    let mut block = u;
    for _ in 1..iterations {
        u = hmac.mac(&u);
        for (b, x) in block.iter_mut().zip(u.iter()) {
            *b ^= *x;
        }
    }
    block
}

/// `base64.b64decode` of a `str` without validation: `None` where it raises (a character beyond
/// ASCII, a stray last character, missing padding).
pub fn b64decode(text: &str) -> Option<Vec<u8>> {
    if !text.is_ascii() {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut quad = 0u8;
    let mut left: u32 = 0;
    let mut pads = 0usize;
    for c in text.bytes() {
        if c == b'=' {
            if quad >= 2 {
                pads += 1;
                if quad as usize + pads >= 4 {
                    return Some(out);
                }
            }
            continue;
        }
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        } as u32;
        pads = 0;
        match quad {
            0 => {
                quad = 1;
                left = v;
            }
            1 => {
                quad = 2;
                out.push(((left << 2) | (v >> 4)) as u8);
                left = v & 0x0F;
            }
            2 => {
                quad = 3;
                out.push(((left << 4) | (v >> 2)) as u8);
                left = v & 0x03;
            }
            _ => {
                quad = 0;
                out.push(((left << 6) | v) as u8);
                left = 0;
            }
        }
    }
    if quad != 0 {
        return None;
    }
    Some(out)
}

/// The text of `text` as Python's UTF-8 encoder writes it, or the message of the
/// `UnicodeEncodeError` it raises at a lone surrogate.
fn encode_utf8_strict(text: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(text.len());
    for (position, c) in text.chars().enumerate() {
        let code = crate::scripts::base::pystr::ord(c);
        if (0xD800..0xE000).contains(&code) {
            return Err(format!(
                "'utf-8' codec can't encode character '\\u{:04x}' in position {}: surrogates not allowed",
                code, position
            ));
        }
        let mut buf = [0u8; 4];
        out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
    }
    Ok(out)
}

/// `ScrambleCipher`.
pub struct ScrambleCipher {
    master_key: [u8; 32],
    rounds: u32,
}

impl ScrambleCipher {
    /// The constructor: `Err` with the message of the `UnicodeEncodeError` a password or salt
    /// holding a lone surrogate raises.
    pub fn new(password: &str, salt: &str, iterations: u32, rounds: u32) -> Result<ScrambleCipher, String> {
        let password = encode_utf8_strict(password)?;
        let salt = encode_utf8_strict(salt)?;
        Ok(ScrambleCipher { master_key: pbkdf2_sha256(&password, &salt, iterations), rounds })
    }

    /// `decode`: `None` where the reference raises.
    pub fn decode(&self, encoded: &str) -> Option<String> {
        let data = b64decode(encoded)?;
        let split = data.len().min(16);
        let (nonce, ciphertext) = data.split_at(split);
        let mut hasher = Sha256::new();
        hasher.update(self.master_key);
        hasher.update(nonce);
        let round_key: [u8; 32] = hasher.finalize().into();
        let mut ciphertext = ciphertext.to_vec();
        for r in (0..self.rounds).rev() {
            ciphertext = decrypt_round(&ciphertext, &round_key, r as u8);
        }
        String::from_utf8(ciphertext).ok()
    }
}

// ------------------------------------------------------------------------------------------------
// Recognition
// ------------------------------------------------------------------------------------------------

/// `_method_name`.
fn method_name(tree: &JsTree, method: NodeId) -> Option<String> {
    let Js::MethodDefinition { key, kind, computed, .. } = tree.kind(method) else { return None };
    if *kind == MethodKind::Constructor {
        return Some("constructor".to_string());
    }
    let key = (*key)?;
    match tree.kind(key) {
        Js::Identifier { name, .. } if !*computed => Some(name.clone()),
        Js::StringLiteral { value, .. } => value.clone(),
        _ => None,
    }
}

/// `_is_scramble_class`.
fn is_scramble_class(tree: &JsTree, node: NodeId) -> bool {
    let body = match tree.kind(node) {
        Js::ClassDeclaration { body, .. } | Js::ClassExpression { body, .. } => *body,
        _ => None,
    };
    let Some(body) = body else { return false };
    let Js::ClassBody { body: members, .. } = tree.kind(body) else { return false };
    let mut decode = None;
    let mut constructor = None;
    for &method in members {
        match tree.kind(method) {
            Js::PropertyDefinition { is_static: false, .. } => return false,
            Js::MethodDefinition { is_static: false, kind, .. } => {
                let kind = *kind;
                let name = method_name(tree, method);
                if name.as_deref() == Some("decode") && kind == MethodKind::Method {
                    decode = Some(method);
                } else if name.as_deref() == Some("constructor") {
                    constructor = Some(method);
                }
            }
            _ => {}
        }
    }
    let Some(decode) = decode else { return false };
    let Js::MethodDefinition { value, .. } = tree.kind(decode) else { return false };
    let Some(value) = *value else { return false };
    if wraps_return(tree, value) {
        return false;
    }
    constructor.is_some_and(|c| constructor_has_pbkdf2(tree, c))
}

fn method_function_body(tree: &JsTree, method: NodeId) -> Option<NodeId> {
    let Js::MethodDefinition { value, .. } = tree.kind(method) else { return None };
    tree.kind((*value)?).function_body()
}

/// `_constructor_has_pbkdf2`.
fn constructor_has_pbkdf2(tree: &JsTree, method: NodeId) -> bool {
    let Some(body) = method_function_body(tree, method) else { return false };
    for node in tree.walk(body) {
        let Js::AssignmentExpression { left, right, .. } = tree.kind(node) else { continue };
        if !is_this_member(tree, *left, "masterKey") {
            continue;
        }
        let Some(Js::CallExpression { arguments, .. }) = right.map(|r| tree.kind(r)) else { continue };
        if arguments.len() < 5 {
            continue;
        }
        let last = *arguments.last().unwrap();
        return matches!(tree.kind(last), Js::StringLiteral { value: Some(v), .. } if v == "sha256");
    }
    false
}

/// `_is_this_member`.
fn is_this_member(tree: &JsTree, node: Option<NodeId>, name: &str) -> bool {
    let Some(node) = node else { return false };
    let Js::MemberExpression { object: Some(object), .. } = tree.kind(node) else { return false };
    matches!(tree.kind(*object), Js::ThisExpression {}) && access_key(tree, node).as_deref() == Some(name)
}

/// `_declared_count`.
fn declared_count(tree: &JsTree, node: Option<NodeId>, largest: u32) -> Option<u32> {
    let Js::NumericLiteral { value, .. } = tree.kind(node?) else { return None };
    let count = exact_integer(*value)?;
    if count < BigInt::from(1) || count > BigInt::from(largest) {
        return None;
    }
    u32::try_from(count).ok()
}

/// `_extract_constructor_params`: the round and iteration counts, or `None`.
fn extract_constructor_params(tree: &JsTree, method: NodeId) -> Option<(u32, u32)> {
    let mut rounds = DEFAULT_ROUNDS;
    let mut iterations = DEFAULT_ITERATIONS;
    let Some(body) = method_function_body(tree, method) else { return Some((rounds, iterations)) };
    for node in tree.walk(body) {
        let Js::AssignmentExpression { left, right, .. } = tree.kind(node) else { continue };
        if is_this_member(tree, *left, "rounds") {
            rounds = declared_count(tree, *right, MAX_ROUNDS)?;
        } else if is_this_member(tree, *left, "masterKey") {
            let Some(Js::CallExpression { arguments, .. }) = right.map(|r| tree.kind(r)) else { continue };
            if arguments.len() < 5 {
                continue;
            }
            iterations = declared_count(tree, Some(arguments[2]), MAX_ITERATIONS)?;
        }
    }
    Some((rounds, iterations))
}

/// `_get_class_params`.
fn get_class_params(tree: &JsTree, class_node: NodeId) -> Option<(u32, u32)> {
    let Js::ClassDeclaration { body, .. } = tree.kind(class_node) else { return None };
    let Some(body) = *body else { return Some((DEFAULT_ROUNDS, DEFAULT_ITERATIONS)) };
    let Js::ClassBody { body: members, .. } = tree.kind(body) else { return Some((DEFAULT_ROUNDS, DEFAULT_ITERATIONS)) };
    for &method in members {
        if !matches!(tree.kind(method), Js::MethodDefinition { .. }) {
            continue;
        }
        if method_name(tree, method).as_deref() == Some("constructor") {
            return extract_constructor_params(tree, method);
        }
    }
    Some((DEFAULT_ROUNDS, DEFAULT_ITERATIONS))
}

/// `_resolve_string`: `Some(None)` for a string literal denoting nothing.
fn resolve_string(tree: &JsTree, node: Option<NodeId>, scope_body: &[NodeId]) -> Option<String> {
    let node = node?;
    match tree.kind(node) {
        Js::StringLiteral { value, .. } => return value.clone(),
        Js::Identifier { .. } => {}
        _ => return None,
    }
    let Js::Identifier { name, .. } = tree.kind(node) else { return None };
    for &stmt in scope_body {
        let Js::VariableDeclaration { declarations, .. } = tree.kind(stmt) else { continue };
        for &decl in declarations {
            let Js::VariableDeclarator { id: Some(id), init: Some(init) } = tree.kind(decl) else { continue };
            if !matches!(tree.kind(*id), Js::Identifier { name: n, .. } if n == name) {
                continue;
            }
            if let Js::StringLiteral { value, .. } = tree.kind(*init) {
                return value.clone();
            }
        }
    }
    None
}

/// `_InstanceInfo`.
#[derive(Clone, Debug)]
struct InstanceInfo {
    name: String,
    password: String,
    salt: String,
    iterations: u32,
    rounds: u32,
}

fn identifier_name(tree: &JsTree, node: Option<NodeId>) -> Option<String> {
    match tree.kind(node?) {
        Js::Identifier { name, .. } => Some(name.clone()),
        _ => None,
    }
}

fn find_instance(tree: &JsTree, body: &[NodeId], class_name: &str, class_node: NodeId) -> Option<InstanceInfo> {
    for &stmt in body {
        let Js::VariableDeclaration { declarations, .. } = tree.kind(stmt) else { continue };
        for &decl in declarations {
            let Js::VariableDeclarator { id, init } = tree.kind(decl) else { continue };
            let Some(name) = identifier_name(tree, *id) else { continue };
            let Some(Js::NewExpression { callee, arguments, .. }) = init.map(|i| tree.kind(i)) else { continue };
            if identifier_name(tree, *callee).as_deref() != Some(class_name) {
                continue;
            }
            if arguments.len() < 2 {
                continue;
            }
            let password = resolve_string(tree, Some(arguments[0]), body);
            let salt = resolve_string(tree, Some(arguments[1]), body);
            let (Some(password), Some(salt)) = (password, salt) else { continue };
            let Some((rounds, iterations)) = get_class_params(tree, class_node) else { continue };
            return Some(InstanceInfo { name, password, salt, iterations, rounds });
        }
    }
    None
}

/// `_is_decode_wrapper`.
fn is_decode_wrapper(tree: &JsTree, function: NodeId, instance_name: &str) -> bool {
    if wraps_return(tree, function) {
        return false;
    }
    let Some(body) = tree.kind(function).function_body() else { return false };
    let Js::BlockStatement { body: statements, .. } = tree.kind(body) else { return false };
    if statements.len() != 1 {
        return false;
    }
    let Js::ReturnStatement { argument: Some(call) } = tree.kind(statements[0]) else { return false };
    let Js::CallExpression { callee: Some(callee), .. } = tree.kind(*call) else { return false };
    let Js::MemberExpression { object, .. } = tree.kind(*callee) else { return false };
    identifier_name(tree, *object).as_deref() == Some(instance_name) && access_key(tree, *callee).as_deref() == Some("decode")
}

/// `_resolve_global_property_name`.
fn resolve_global_property_name(tree: &JsTree, model: &SemanticModel, member: NodeId, body: &[NodeId]) -> Option<String> {
    let Js::MemberExpression { object, property, computed, .. } = tree.kind(member) else { return None };
    if !names_this_realms_global_object(tree, model, *object) {
        return None;
    }
    if let Some(key) = access_key(tree, member) {
        return Some(key);
    }
    if *computed && identifier_name(tree, *property).is_some() {
        return resolve_string(tree, *property, body);
    }
    None
}

fn find_aliases(tree: &JsTree, model: &SemanticModel, body: &[NodeId], known: &HashSet<String>) -> HashSet<String> {
    let mut aliases = HashSet::new();
    for &stmt in body {
        let Js::ExpressionStatement { expression: Some(expr), .. } = tree.kind(stmt) else { continue };
        let Js::AssignmentExpression { left, operator, right } = tree.kind(*expr) else { continue };
        if operator != "=" {
            continue;
        }
        if !identifier_name(tree, *right).is_some_and(|n| known.contains(&n)) {
            continue;
        }
        let Some(left) = *left else { continue };
        match tree.kind(left) {
            Js::Identifier { name, .. } => {
                aliases.insert(name.clone());
            }
            Js::MemberExpression { .. } => {
                if let Some(name) = resolve_global_property_name(tree, model, left, body) {
                    aliases.insert(name);
                }
            }
            _ => {}
        }
    }
    aliases
}

fn find_decode_functions(tree: &JsTree, model: &SemanticModel, body: &[NodeId], instance_name: &str) -> HashSet<String> {
    let mut names = HashSet::new();
    for &stmt in body {
        match tree.kind(stmt) {
            Js::FunctionDeclaration { id, .. } => {
                if is_decode_wrapper(tree, stmt, instance_name) {
                    if let Some(name) = identifier_name(tree, *id) {
                        names.insert(name);
                    }
                }
            }
            Js::VariableDeclaration { declarations, .. } => {
                for &decl in declarations {
                    let Js::VariableDeclarator { id, init } = tree.kind(decl) else { continue };
                    let Some(name) = identifier_name(tree, *id) else { continue };
                    let Some(init) = *init else { continue };
                    if !matches!(tree.kind(init), Js::FunctionExpression { .. }) {
                        continue;
                    }
                    if is_decode_wrapper(tree, init, instance_name) {
                        names.insert(name);
                    }
                }
            }
            _ => {}
        }
    }
    let aliases = find_aliases(tree, model, body, &names);
    names.extend(aliases);
    names
}

// ------------------------------------------------------------------------------------------------
// The pass
// ------------------------------------------------------------------------------------------------

/// `JsScrambleStringDecoder`: detects Scramble cipher infrastructure, decrypts all encoded strings
/// and replaces call sites with the decoded string literals.
#[derive(Default)]
pub struct JsScrambleStringDecoder {
    state: TransformerState,
    units: UnitState<Js>,
}

impl JsScrambleStringDecoder {
    fn look_inner(&mut self, tree: &mut JsTree, program: NodeId, unit: NodeId) {
        if !matches!(tree.kind(program), Js::Script { .. }) || !matches!(tree.kind(unit), Js::ClassDeclaration { .. }) || tree.parent(unit) != Some(program) {
            return;
        }
        let Js::ClassDeclaration { id, .. } = tree.kind(unit) else { return };
        if identifier_name(tree, *id).is_none() {
            return;
        }
        let models = model_cache(&mut self.state, tree, program);
        let Some(model) = cached(tree, &models, |c, t| c.model(t)) else { return };
        let is_class = {
            let model = model.borrow();
            model.reading_the_code_below(tree, unit, || is_scramble_class(tree, unit))
        };
        if is_class {
            model.borrow().noting_the_whole_program();
            drop(model);
            self.decode_with(tree, &models, unit, program);
        }
    }

    /// `_decode_with`.
    fn decode_with(&mut self, tree: &mut JsTree, models: &Shared<ModelCache>, class_node: NodeId, node: NodeId) {
        let Js::ClassDeclaration { id, .. } = tree.kind(class_node) else { return };
        let Some(class_name) = identifier_name(tree, *id) else { return };
        let Js::Script { body, .. } = tree.kind(node) else { return };
        let body = body.clone();
        let Some(instance) = find_instance(tree, &body, &class_name, class_node) else { return };
        let Some(model) = cached(tree, models, |c, t| c.model(t)) else { return };
        let decode_names = find_decode_functions(tree, &model.borrow(), &body, &instance.name);
        drop(model);
        if decode_names.is_empty() {
            return;
        }
        let cipher = match ScrambleCipher::new(&instance.password, &instance.salt, instance.iterations, instance.rounds) {
            Ok(cipher) => cipher,
            Err(message) => {
                tree.fail_with(Error::Value(message));
                return;
            }
        };
        let count = substitute_calls(tree, node, &decode_names, &cipher);
        if count == 0 {
            return;
        }
        self.mark_changed(tree);
        self.remove_infrastructure(tree, models, node, &body, class_node, &instance, &decode_names);
    }

    /// `_remove_infrastructure`.
    #[allow(clippy::too_many_arguments)]
    fn remove_infrastructure(
        &mut self,
        tree: &mut JsTree,
        models: &Shared<ModelCache>,
        _root: NodeId,
        body: &[NodeId],
        class_node: NodeId,
        instance: &InstanceInfo,
        decode_names: &HashSet<String>,
    ) {
        let Some(model) = cached(tree, models, |c, t| c.model(t)) else { return };
        let model = model.borrow();
        let mut removals: Vec<NodeId> = vec![class_node];
        let mut declarator_removals: Vec<NodeId> = Vec::new();
        let mut global_name_vars: HashSet<String> = HashSet::new();
        for &stmt in body {
            let Js::ExpressionStatement { expression: Some(expr), .. } = tree.kind(stmt) else { continue };
            let Js::AssignmentExpression { left: Some(left), operator, right } = tree.kind(*expr) else { continue };
            if operator != "=" {
                continue;
            }
            let Js::MemberExpression { property, computed, .. } = tree.kind(*left) else { continue };
            if !identifier_name(tree, *right).is_some_and(|n| decode_names.contains(&n)) {
                continue;
            }
            let name = resolve_global_property_name(tree, &model, *left, body);
            if name.is_some_and(|n| decode_names.contains(&n)) {
                removals.push(stmt);
                if *computed {
                    if let Some(property) = identifier_name(tree, *property) {
                        global_name_vars.insert(property);
                    }
                }
            }
        }
        for &stmt in body {
            match tree.kind(stmt) {
                Js::VariableDeclaration { declarations, .. } => {
                    for &decl in declarations {
                        let Js::VariableDeclarator { id, .. } = tree.kind(decl) else { continue };
                        let Some(name) = identifier_name(tree, *id) else { continue };
                        if name == instance.name || decode_names.contains(&name) || global_name_vars.contains(&name) {
                            declarator_removals.push(decl);
                        }
                    }
                }
                Js::FunctionDeclaration { id, .. } => {
                    if identifier_name(tree, *id).is_some_and(|n| decode_names.contains(&n)) {
                        removals.push(stmt);
                    }
                }
                Js::ExpressionStatement { expression: Some(expr), .. } => {
                    if let Js::AssignmentExpression { left, operator, .. } = tree.kind(*expr) {
                        if operator == "=" && identifier_name(tree, *left).is_some_and(|n| decode_names.contains(&n)) {
                            removals.push(stmt);
                        }
                    }
                }
                _ => {}
            }
        }
        let mut all = removals.clone();
        all.extend(declarator_removals.iter().copied());
        if !nothing_still_names(tree, &model, &all) {
            return;
        }
        drop(model);
        for decl in declarator_removals {
            remove_declarator(tree, decl);
        }
        for stmt in removals {
            tree.remove_from_parent(stmt);
        }
    }
}

/// `_substitute_calls`.
fn substitute_calls(tree: &mut JsTree, root: NodeId, decode_names: &HashSet<String>, cipher: &ScrambleCipher) -> usize {
    let mut count = 0;
    for node in tree.walk(root) {
        let Js::CallExpression { callee, arguments, .. } = tree.kind(node) else { continue };
        if !identifier_name(tree, *callee).is_some_and(|n| decode_names.contains(&n)) {
            continue;
        }
        if arguments.len() != 1 {
            continue;
        }
        let Js::StringLiteral { value: Some(value), .. } = tree.kind(arguments[0]) else { continue };
        let Some(decoded) = cipher.decode(value) else { continue };
        let literal = make_string_literal(tree, &decoded);
        tree.replace_in_parent(node, literal);
        count += 1;
    }
    count
}

fn is_class_declaration(kind: &Js) -> bool {
    matches!(kind, Js::ClassDeclaration { .. })
}

impl Transformer<Js> for JsScrambleStringDecoder {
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

impl UnitTransformer<Js> for JsScrambleStringDecoder {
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

    fn looks_at(&self) -> Option<fn(&Js) -> bool> {
        Some(is_class_declaration)
    }

    fn look(&mut self, tree: &mut JsTree, program: NodeId, unit: NodeId) {
        if !tree.enter(1) {
            return;
        }
        self.look_inner(tree, program, unit);
        tree.leave(1);
    }
}

impl JsUnitTransformer for JsScrambleStringDecoder {
    fn asks(&self) -> bool {
        true
    }

    fn kinds(&self) -> KindSet {
        KindSet::of(&[ReadKind::Resolution])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scripts::js::deobfuscation::pipeline::JsSpec;
    use crate::scripts::js::deobfuscation::templates::test_rows::{check_passes, opt_s, pure, s};

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|k| u8::from_str_radix(&text[k..k + 2], 16).unwrap()).collect()
    }

    #[test]
    fn round_vectors() {
        let rows = pure("round");
        assert!(!rows.is_empty());
        for row in &rows {
            let data = hex(row["data"].as_str().unwrap());
            let key = hex(row["key"].as_str().unwrap());
            let round = row["round"].as_u64().unwrap() as u8;
            assert_eq!(decrypt_round(&data, &key, round), hex(row["out"].as_str().unwrap()));
        }
    }

    #[test]
    fn b64_vectors() {
        let rows = pure("b64");
        assert!(!rows.is_empty());
        for row in &rows {
            let text = s(&row["text"]);
            assert_eq!(b64decode(&text), row["out"].as_str().map(hex), "{:?}", text);
        }
    }

    #[test]
    fn cipher_vectors() {
        let rows = pure("scramble");
        assert!(!rows.is_empty());
        for row in &rows {
            let cipher = ScrambleCipher::new(
                &s(&row["password"]),
                &s(&row["salt"]),
                row["iterations"].as_u64().unwrap() as u32,
                row["rounds"].as_u64().unwrap() as u32,
            )
            .unwrap();
            let encoded = s(&row["encoded"]);
            assert_eq!(cipher.decode(&encoded), opt_s(&row["out"]), "{:?}", encoded);
        }
    }

    #[test]
    fn pass_alone_vectors() {
        check_passes("JsScrambleStringDecoder", JsSpec::unit::<JsScrambleStringDecoder>("JsScrambleStringDecoder", false));
    }
}
