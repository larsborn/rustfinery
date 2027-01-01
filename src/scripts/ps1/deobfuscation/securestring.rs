//! The SecureString decryption pass: a port of
//! `refinery.lib.scripts.ps1.deobfuscation.securestring` (`Ps1SecureStringDecryptor`), together
//! with the part of `refinery.lib.securestring` it calls (`decrypt`, `export_fields`).
//!
//! Public API: [`SecureStringDecryptor`] (the pass), [`spec`], [`decrypt`] (`securestring.decrypt`;
//! `Err(())` where the reference raises `ValueError`).
//!
//! The AES-CBC decryption runs on the `aes` crate (a plain dependency of the crate) with the
//! PKCS#7 unpadding of PyCryptodome's `unpad` written out here; no code of `src/units/crypto` is
//! used, because that module is behind another feature. `base64.b64decode` (non-strict) and
//! `base64.b16decode(casefold=True)` are written out with the errors of `binascii`.

use cipher::{BlockCipherDecrypt, KeyInit};

use crate::scripts::base::{generic_visit, pystr, NodeId, Transformer, TransformerSpec, TransformerState};
use crate::scripts::ps1::analysis::cache::model_cache;
use crate::scripts::ps1::analysis::values::{collect_byte_array, make_string_literal};
use crate::scripts::ps1::ast::resolve_command_name;
use crate::scripts::ps1::model::{integer_value, ArgumentKind, Ps1, Ps1Tree};
use crate::scripts::ps1::token::parameter_name;

use super::substitution::substitute_list;

/// `base64.b64decode(data)` with `validate=False`: characters outside the alphabet are skipped,
/// a pad sequence ends the input, and a partial quad raises (`Err`).
fn b64decode(data: &[u8]) -> Result<Vec<u8>, ()> {
    fn value(c: u8) -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a') as u32 + 26,
            b'0'..=b'9' => (c - b'0') as u32 + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        })
    }
    let mut out = Vec::with_capacity(data.len() / 4 * 3);
    let mut quad_pos = 0;
    let mut pads = 0;
    let mut left_char: u32 = 0;
    for &c in data {
        if c == b'=' {
            if quad_pos >= 2 {
                pads += 1;
                if quad_pos + pads >= 4 {
                    return Ok(out);
                }
            }
            continue;
        }
        let Some(v) = value(c) else { continue };
        pads = 0;
        match quad_pos {
            0 => {
                quad_pos = 1;
                left_char = v;
            }
            1 => {
                quad_pos = 2;
                out.push(((left_char << 2) | (v >> 4)) as u8);
                left_char = v & 0x0F;
            }
            2 => {
                quad_pos = 3;
                out.push(((left_char << 4) | (v >> 2)) as u8);
                left_char = v & 0x03;
            }
            _ => {
                quad_pos = 0;
                out.push(((left_char << 6) | v) as u8);
                left_char = 0;
            }
        }
    }
    if quad_pos != 0 {
        return Err(());
    }
    Ok(out)
}

/// `base64.b16decode(text, casefold=True)`.
fn b16decode(text: &str) -> Result<Vec<u8>, ()> {
    if !text.is_ascii() || text.len() % 2 != 0 {
        return Err(());
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16).ok_or(())?;
        let lo = (pair[1] as char).to_digit(16).ok_or(())?;
        out.push((hi * 16 + lo) as u8);
    }
    Ok(out)
}

/// `bytes.decode('utf-16le')` (strict); `Err` for an odd length or a lone surrogate.
fn utf16le_strict(data: &[u8]) -> Result<String, ()> {
    if data.len() % 2 != 0 {
        return Err(());
    }
    let units: Vec<u16> = data.chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16(&units).map_err(|_| ())
}

/// `base64.b64decode(text)` of a `str`: only ASCII text is accepted.
fn b64decode_text(text: &str) -> Result<Vec<u8>, ()> {
    if !text.is_ascii() {
        return Err(());
    }
    b64decode(text.as_bytes())
}

/// `export_fields`: the header with its version, the IV and the ciphertext.
fn export_fields(data: &[u8]) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>), ()> {
    let decoded = b64decode(data)?;
    let mut parts: Vec<&[u8]> = Vec::new();
    let mut start = 0;
    let mut k = 0;
    while k + 1 < decoded.len() {
        if decoded[k] == b'|' && decoded[k + 1] == 0 {
            parts.push(&decoded[start..k]);
            k += 2;
            start = k;
        } else {
            k += 1;
        }
    }
    parts.push(&decoded[start..]);
    if parts.len() != 3 {
        return Err(());
    }
    let iv = b64decode_text(&utf16le_strict(parts[1])?)?;
    let ciphertext = b16decode(&utf16le_strict(parts[2])?)?;
    Ok((parts[0].to_vec(), iv, ciphertext))
}

/// `HEADER + VERSION.encode('utf-16le')`.
fn header_and_version() -> Vec<u8> {
    let mut head = b64decode(b"76492d1116743f0423413b16050a5345").expect("the header is Base64");
    head.extend_from_slice(&[b'2', 0]);
    head
}

/// `_BASE64_TEXT.fullmatch(text)` for `[0-9A-Za-z+/]*={0,2}`.
fn is_base64_text(text: &str) -> bool {
    let body = text.trim_end_matches('=');
    if text.len() - body.len() > 2 {
        return false;
    }
    body.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

enum Aes {
    A128(aes::Aes128),
    A192(aes::Aes192),
    A256(aes::Aes256),
}

impl Aes {
    fn new(key: &[u8]) -> Option<Aes> {
        Some(match key.len() {
            16 => Aes::A128(aes::Aes128::new_from_slice(key).ok()?),
            24 => Aes::A192(aes::Aes192::new_from_slice(key).ok()?),
            32 => Aes::A256(aes::Aes256::new_from_slice(key).ok()?),
            _ => return None,
        })
    }

    fn decrypt_block(&self, block: &mut [u8; 16]) {
        match self {
            Aes::A128(c) => c.decrypt_block(block.into()),
            Aes::A192(c) => c.decrypt_block(block.into()),
            Aes::A256(c) => c.decrypt_block(block.into()),
        }
    }
}

/// `unpad(data, 16)` of PyCryptodome (PKCS#7).
fn unpad(mut data: Vec<u8>) -> Result<Vec<u8>, ()> {
    let n = data.len();
    if n == 0 || n % 16 != 0 {
        return Err(());
    }
    let padding = data[n - 1] as usize;
    if padding < 1 || padding > 16.min(n) {
        return Err(());
    }
    if data[n - padding..].iter().any(|&b| b as usize != padding) {
        return Err(());
    }
    data.truncate(n - padding);
    Ok(data)
}

/// `securestring.decrypt(text, key)`: the code units of the protected string, as a string in which
/// a lone surrogate is kept (mapped per `pystr`). `Err` where the reference raises `ValueError`.
pub fn decrypt(text: &str, key: &[u8]) -> Result<String, ()> {
    if !is_base64_text(text) {
        return Err(());
    }
    let (head, iv, ciphertext) = export_fields(text.as_bytes())?;
    if head != header_and_version() {
        return Err(());
    }
    let cipher = Aes::new(key).ok_or(())?;
    if iv.len() != 16 || ciphertext.len() % 16 != 0 {
        return Err(());
    }
    let mut previous: [u8; 16] = iv.as_slice().try_into().map_err(|_| ())?;
    let mut plain = Vec::with_capacity(ciphertext.len());
    for chunk in ciphertext.chunks(16) {
        let mut block: [u8; 16] = chunk.try_into().map_err(|_| ())?;
        let saved = block;
        cipher.decrypt_block(&mut block);
        for (b, p) in block.iter_mut().zip(previous.iter()) {
            *b ^= p;
        }
        plain.extend_from_slice(&block);
        previous = saved;
    }
    let plain = unpad(plain)?;
    if plain.len() % 2 != 0 {
        return Err(());
    }
    let units: Vec<u16> = plain.chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let mut out = String::with_capacity(units.len());
    for decoded in char::decode_utf16(units.iter().copied()) {
        match decoded {
            Ok(c) => out.push(c),
            Err(e) => out.push(pystr::chr(e.unpaired_surrogate() as u32).expect("a surrogate maps to a char")),
        }
    }
    Ok(out)
}

/// `_plaintext`: the decrypted string, where a string literal can hold it.
fn plaintext(exported: &str, key: &[u8]) -> Option<String> {
    let text = decrypt(exported, key).ok()?;
    if text.chars().any(|c| (0x10F800..=0x10FFFF).contains(&(c as u32))) {
        return None;
    }
    Some(text)
}

/// `_collect_key_bytes`.
fn collect_key_bytes(tree: &Ps1Tree, node: NodeId) -> Option<Vec<u8>> {
    match tree.kind(node) {
        Ps1::ParenExpression { expression: Some(inner) } => return collect_key_bytes(tree, *inner),
        Ps1::RangeExpression { start: Some(start), end: Some(end) } => {
            if let (Ps1::IntegerLiteral { raw: a, .. }, Ps1::IntegerLiteral { raw: b, .. }) = (tree.kind(*start), tree.kind(*end)) {
                let a = integer_value(a);
                let b = integer_value(b);
                let (lo, hi) = if a <= b { (a.clone(), b.clone()) } else { (b.clone(), a.clone()) };
                // `bytes(range(...))` raises for any element outside a byte.
                let lo = u8::try_from(lo).ok()?;
                let hi = u8::try_from(hi).ok()?;
                let mut out: Vec<u8> = (lo..=hi).collect();
                if a > b {
                    out.reverse();
                }
                return Some(out);
            }
        }
        _ => {}
    }
    collect_byte_array(tree, Some(node))
}

/// `_find_key_argument`.
fn find_key_argument(tree: &Ps1Tree, cmd: NodeId) -> Option<Vec<u8>> {
    let Ps1::CommandInvocation { arguments, .. } = tree.kind(cmd) else { return None };
    let arguments = arguments.clone();
    for &arg in &arguments {
        if let Ps1::CommandArgument { kind: ArgumentKind::Named, name, value: Some(value) } = tree.kind(arg) {
            if parameter_name(name).starts_with("ke") {
                return collect_key_bytes(tree, *value);
            }
        }
    }
    for (i, &arg) in arguments.iter().enumerate() {
        let Ps1::CommandArgument { kind: ArgumentKind::Switch, name, .. } = tree.kind(arg) else { continue };
        if !parameter_name(name).starts_with("ke") {
            continue;
        }
        if let Some(&next) = arguments.get(i + 1) {
            if let Ps1::CommandArgument { kind: ArgumentKind::Positional, value: Some(value), .. } = tree.kind(next) {
                return collect_key_bytes(tree, *value);
            }
        }
    }
    None
}

/// `Ps1SecureStringDecryptor`.
#[derive(Default)]
pub struct SecureStringDecryptor {
    state: TransformerState,
}

impl SecureStringDecryptor {
    pub fn new() -> Self {
        Self::default()
    }

    fn visit_pipeline(&mut self, tree: &mut Ps1Tree, node: NodeId) {
        generic_visit(self, tree, node);
        if tree.failed() {
            return;
        }
        let count = |tree: &Ps1Tree| match tree.kind(node) {
            Ps1::Pipeline { elements } => elements.len(),
            _ => 0,
        };
        if count(tree) < 2 {
            return;
        }
        let mut k = 0;
        while k + 1 < count(tree) {
            let elements = match tree.kind(node) {
                Ps1::Pipeline { elements } => elements.clone(),
                _ => return,
            };
            let lhs = elements[k];
            let rhs = elements[k + 1];
            let exported = match tree.kind(lhs) {
                Ps1::PipelineElement { expression: Some(e), .. } => match tree.kind(*e) {
                    Ps1::StringLiteral { value, .. } => Some(value.clone()),
                    _ => None,
                },
                _ => None,
            };
            let Some(exported) = exported else {
                k += 1;
                continue;
            };
            let cmd = match tree.kind(rhs) {
                Ps1::PipelineElement { expression: Some(e), .. } if matches!(tree.kind(*e), Ps1::CommandInvocation { .. }) => *e,
                _ => {
                    k += 1;
                    continue;
                }
            };
            if resolve_command_name(tree, cmd).as_deref() != Some("convertto-securestring") {
                k += 1;
                continue;
            }
            let Some(key) = find_key_argument(tree, cmd) else {
                k += 1;
                continue;
            };
            let Some(text) = plaintext(&exported, &key) else {
                k += 1;
                continue;
            };
            let cache = model_cache(&mut self.state, tree, node);
            let world = cache.with(|c| c.world_reach(tree));
            if tree.failed() {
                return;
            }
            if !world.may_trust_invocation(tree, cmd) {
                k += 1;
                continue;
            }
            let (name, invocation_operator) = match tree.kind(cmd) {
                Ps1::CommandInvocation { name, invocation_operator, .. } => (*name, invocation_operator.clone()),
                _ => unreachable!(),
            };
            let literal = make_string_literal(tree, &text);
            let positional = tree.add(Ps1::CommandArgument { kind: ArgumentKind::Positional, name: String::new(), value: Some(literal) });
            let plain = tree.add(Ps1::CommandArgument { kind: ArgumentKind::Switch, name: "-AsPlainText".into(), value: None });
            let force = tree.add(Ps1::CommandArgument { kind: ArgumentKind::Switch, name: "-Force".into(), value: None });
            let call = tree.add(Ps1::CommandInvocation {
                name,
                arguments: vec![positional, plain, force],
                invocation_operator,
                redirections: Vec::new(),
            });
            let element = tree.add(Ps1::PipelineElement { expression: Some(call), redirections: Vec::new() });
            let mut new_elements: Vec<NodeId> = elements[..k].to_vec();
            new_elements.push(element);
            new_elements.extend_from_slice(&elements[k + 2..]);
            if !substitute_list(tree, node, "elements", new_elements) {
                k += 1;
                continue;
            }
            self.mark_changed(tree);
        }
    }
}

impl Transformer<Ps1> for SecureStringDecryptor {
    fn state(&self) -> &TransformerState {
        &self.state
    }

    fn state_mut(&mut self) -> &mut TransformerState {
        &mut self.state
    }

    fn visit(&mut self, tree: &mut Ps1Tree, node: NodeId) -> Option<NodeId> {
        if !tree.enter(1) {
            return None;
        }
        if matches!(tree.kind(node), Ps1::Pipeline { .. }) {
            if tree.enter(1) {
                self.visit_pipeline(tree, node);
                tree.leave(1);
            }
        } else {
            generic_visit(self, tree, node);
        }
        tree.leave(1);
        None
    }
}

/// The transformer class `Ps1SecureStringDecryptor`.
pub fn spec() -> TransformerSpec<Ps1> {
    TransformerSpec::new("Ps1SecureStringDecryptor", || Box::new(SecureStringDecryptor::new()))
}
