//! `QPDFParser`: reads one object from the input with the tokenizer.

use super::input::Input;
use super::object::{Dict, Obj};
use super::tokenizer::{read_token, Kind, Token};

/// What the parser needs from the document: indirect references are registered in the object
/// cache without being resolved, and strings may have to be decrypted.
pub trait Context {
    fn get_object(&mut self, id: i32, gen: i32) -> Obj;
    /// Decrypts a string of the object being read, if the document is encrypted.
    fn decrypt(&mut self, value: Vec<u8>) -> Vec<u8>;
    fn encrypted(&self) -> bool;
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum FrameState {
    DictKey,
    DictValue,
    Array,
}

struct Frame {
    olist: Vec<Obj>,
    dict: Dict,
    state: FrameState,
    key: Vec<u8>,
    null_count: usize,
    contents_string: Option<Vec<u8>>,
}

impl Frame {
    fn new(array: bool) -> Frame {
        Frame {
            olist: Vec::new(),
            dict: Dict::new(),
            state: if array { FrameState::Array } else { FrameState::DictKey },
            key: Vec::new(),
            null_count: 0,
            contents_string: None,
        }
    }

    fn add(&mut self, obj: Obj) {
        if self.state != FrameState::DictValue {
            self.olist.push(obj);
        } else {
            self.dict.insert(std::mem::take(&mut self.key), obj);
            self.state = FrameState::DictKey;
        }
    }

    fn add_null(&mut self) {
        self.add(Obj::Null);
        self.null_count += 1;
    }
}

/// Parses an integer token like `QUtil::string_to_ll`; `None` on overflow, where qpdf throws.
pub fn string_to_ll(text: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(text).ok()?;
    let digits = s.trim_start_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
    // strtoll accepts a sign and decimal digits and stops at the first other character.
    let mut end = 0;
    let bytes = digits.as_bytes();
    if end < bytes.len() && (bytes[end] == b'+' || bytes[end] == b'-') {
        end += 1;
    }
    let start_digits = end;
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }
    if end == start_digits {
        return Some(0);
    }
    digits[..end].parse::<i64>().ok()
}

/// An error that qpdf raises as an exception while parsing (an integer that does not fit).
#[derive(Debug)]
pub struct ParseError(pub String);

/// `QPDFParser::parse`: the object and whether the input was empty (an `endobj` without
/// anything before it).
pub fn parse(input: &mut Input, ctx: &mut dyn Context) -> Result<(Obj, bool), ParseError> {
    let token = read_token(input, 0);
    match token.kind {
        Kind::Eof => Ok((Obj::Null, false)),
        Kind::Bad => Ok((Obj::Null, false)),
        Kind::BraceOpen | Kind::BraceClose => Ok((Obj::Null, false)),
        Kind::ArrayClose => Ok((Obj::Null, false)),
        Kind::DictClose => Ok((Obj::Null, false)),
        Kind::ArrayOpen | Kind::DictOpen => {
            let obj = parse_remainder(input, ctx, token.kind == Kind::ArrayOpen)?;
            Ok((obj, false))
        }
        Kind::Bool => Ok((Obj::Bool(token.value == b"true"), false)),
        Kind::Null => Ok((Obj::Null, false)),
        Kind::Integer => Ok((Obj::Int(int_value(&token)?), false)),
        Kind::Real => Ok((Obj::Real(token.value), false)),
        Kind::Name => Ok((Obj::Name(token.value), false)),
        Kind::Word => {
            if token.value == b"endobj" {
                let last = input.last_offset();
                input.seek(last);
                Ok((Obj::Null, true))
            } else {
                Ok((Obj::Str(token.value), false))
            }
        }
        Kind::String => {
            if ctx.encrypted() {
                Ok((Obj::Str(ctx.decrypt(token.value)), false))
            } else {
                Ok((Obj::Str(token.value), false))
            }
        }
    }
}

fn int_value(token: &Token) -> Result<i64, ParseError> {
    string_to_ll(&token.value).ok_or_else(|| {
        ParseError(format!(
            "overflow/underflow converting {} to 64-bit integer",
            String::from_utf8_lossy(&token.value)
        ))
    })
}

fn parse_remainder(input: &mut Input, ctx: &mut dyn Context, array: bool) -> Result<Obj, ParseError> {
    let mut stack: Vec<Frame> = vec![Frame::new(array)];
    let mut bad_count = 0usize;
    let mut good_count = 0usize;
    let mut b_contents = false;
    let mut int_count = 0usize;
    let mut int_buffer = [0i64; 2];

    let too_many_bad = |good_count: &mut usize, bad_count: &mut usize| -> bool {
        if *good_count <= 4 {
            *bad_count += 1;
            if *bad_count > 5 {
                return true;
            }
        } else {
            *bad_count = 1;
        }
        *good_count = 0;
        false
    };

    loop {
        let token = read_token(input, 0);
        good_count += 1;
        let frame = stack.last_mut().unwrap();

        if int_count != 0 {
            if token.kind == Kind::Integer {
                int_count += 1;
                if int_count > 2 {
                    frame.add(Obj::Int(int_buffer[int_count % 2]));
                }
                int_buffer[int_count % 2] = int_value(&token)?;
                continue;
            } else if int_count >= 2 && token.kind == Kind::Word && token.value == b"R" {
                let id = int_buffer[(int_count - 1) % 2];
                let gen = int_buffer[int_count % 2];
                let (Ok(id), Ok(gen)) = (i32::try_from(id), i32::try_from(gen)) else {
                    return Err(ParseError("integer out of range".into()));
                };
                if !(id < 1 || gen < 0 || gen >= 65535) {
                    let obj = ctx.get_object(id, gen);
                    frame.add(obj);
                } else {
                    frame.add_null();
                }
                int_count = 0;
                continue;
            } else {
                if int_count > 1 {
                    frame.add(Obj::Int(int_buffer[(int_count - 1) % 2]));
                }
                frame.add(Obj::Int(int_buffer[int_count % 2]));
                int_count = 0;
            }
        }

        match token.kind {
            Kind::Eof => return Ok(Obj::Null),
            Kind::Bad => {
                if too_many_bad(&mut good_count, &mut bad_count) {
                    return Ok(Obj::Null);
                }
                frame.add_null();
            }
            Kind::BraceOpen | Kind::BraceClose => {
                if too_many_bad(&mut good_count, &mut bad_count) {
                    return Ok(Obj::Null);
                }
                frame.add_null();
            }
            Kind::ArrayClose => {
                if frame.state == FrameState::Array {
                    let frame = stack.pop().unwrap();
                    let object = Obj::Array(frame.olist);
                    match stack.last_mut() {
                        None => return Ok(object),
                        Some(parent) => parent.add(object),
                    }
                } else {
                    if too_many_bad(&mut good_count, &mut bad_count) {
                        return Ok(Obj::Null);
                    }
                    frame.add_null();
                }
            }
            Kind::DictClose => {
                if frame.state != FrameState::Array {
                    let mut frame = stack.pop().unwrap();
                    if frame.state == FrameState::DictValue {
                        frame.dict.insert(std::mem::take(&mut frame.key), Obj::Null);
                    }
                    if !frame.olist.is_empty() {
                        fix_missing_keys(&mut frame);
                    }
                    if let Some(contents) = frame.contents_string.take().filter(|c| !c.is_empty()) {
                        let is_sig = frame.dict.get(b"/Type".as_slice()).is_some_and(|t| t.is_name("/Sig"));
                        if is_sig
                            && frame.dict.contains_key(b"/ByteRange".as_slice())
                            && matches!(frame.dict.get(b"/Contents".as_slice()), Some(Obj::Str(_)))
                        {
                            frame.dict.insert(b"/Contents".to_vec(), Obj::Str(contents));
                        }
                    }
                    let object = Obj::Dict(frame.dict);
                    match stack.last_mut() {
                        None => return Ok(object),
                        Some(parent) => parent.add(object),
                    }
                } else {
                    if too_many_bad(&mut good_count, &mut bad_count) {
                        return Ok(Obj::Null);
                    }
                    frame.add_null();
                }
            }
            Kind::ArrayOpen | Kind::DictOpen => {
                if stack.len() > 499 {
                    return Ok(Obj::Null);
                }
                b_contents = false;
                stack.push(Frame::new(token.kind == Kind::ArrayOpen));
            }
            Kind::Bool => frame.add(Obj::Bool(token.value == b"true")),
            Kind::Null => frame.add_null(),
            Kind::Integer => {
                int_buffer[1] = int_value(&token)?;
                int_count = 1;
            }
            Kind::Real => frame.add(Obj::Real(token.value)),
            Kind::Name => {
                if frame.state == FrameState::DictKey {
                    b_contents = ctx.encrypted() && token.value == b"/Contents";
                    frame.key = token.value;
                    frame.state = FrameState::DictValue;
                } else {
                    frame.add(Obj::Name(token.value));
                }
            }
            Kind::Word => {
                if too_many_bad(&mut good_count, &mut bad_count) {
                    return Ok(Obj::Null);
                }
                frame.add(Obj::Str(token.value));
            }
            Kind::String => {
                if ctx.encrypted() {
                    if b_contents {
                        frame.contents_string = Some(token.value.clone());
                        b_contents = false;
                    }
                    let value = ctx.decrypt(token.value);
                    stack.last_mut().unwrap().add(Obj::Str(value));
                } else {
                    frame.add(Obj::Str(token.value));
                }
            }
        }
    }
}

/// `QPDFParser::fixMissingKeys`: values without a key get the keys `/QPDFFake1`, ... that are
/// neither in use nor among the names in the list.
fn fix_missing_keys(frame: &mut Frame) {
    let names: std::collections::HashSet<Vec<u8>> = frame
        .olist
        .iter()
        .filter_map(|o| match o {
            Obj::Name(n) => Some(n.clone()),
            _ => None,
        })
        .collect();
    let mut next = 1usize;
    for item in std::mem::take(&mut frame.olist) {
        loop {
            let key = format!("/QPDFFake{}", next).into_bytes();
            next += 1;
            if !frame.dict.contains_key(&key) && !names.contains(&key) {
                frame.dict.insert(key, item);
                break;
            }
        }
    }
}
