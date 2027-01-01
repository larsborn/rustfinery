use std::collections::{HashMap, HashSet};

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

use super::common;
use super::morse_tables as tables;

type Table = &'static [(&'static str, &'static str)];

fn find(table: Table, key: &str) -> Option<&'static str> {
    table.iter().find(|(k, _)| *k == key).map(|(_, v)| *v)
}

/// `re.split('(\\s+)', text)`: the parts between runs of whitespace alternate with the runs.
fn split(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut chars = text.char_indices().peekable();
    while let Some((k, c)) = chars.next() {
        if !common::is_space_char(c) {
            continue;
        }
        parts.push(&text[start..k]);
        let mut end = k + c.len_utf8();
        while let Some((j, d)) = chars.peek().copied() {
            if !common::is_space_char(d) {
                break;
            }
            end = j + d.len_utf8();
            chars.next();
        }
        parts.push(&text[k..end]);
        start = end;
    }
    parts.push(&text[start..]);
    parts
}

fn language(args: &Args) -> Result<Option<usize>> {
    let Some(name) = args.opt_str("language")? else { return Ok(None) };
    let name = name.to_lowercase();
    tables::LANGUAGES
        .iter()
        .position(|l| *l == name)
        .map(Some)
        .ok_or_else(|| Error::Value(format!("Could not transform {} into MorseLanguage", name)))
}

fn decode(text: &str, language: Option<usize>) -> Result<String> {
    let parsed = split(text);
    let tokens: HashSet<&str> = parsed.iter().step_by(2).copied().filter(|t| !t.is_empty()).collect();
    let table: Table = match language {
        Some(k) => tables::DECODE[k],
        None => {
            let special = |t: &str| find(tables::DECODE_SYMBOL, t).is_some() || find(tables::DECODE_DIGITS, t).is_some();
            let english = tables::LANGUAGES.iter().position(|l| *l == "en");
            let mut best_ratio = 1.0;
            let mut best_table = None;
            for (k, table) in tables::DECODE.iter().enumerate() {
                if !tokens.iter().all(|t| find(table, t).is_some() || special(t)) {
                    continue;
                }
                if Some(k) == english {
                    best_table = Some(*table);
                    break;
                }
                let unused = table.iter().filter(|(code, _)| !tokens.contains(code)).count();
                let ratio = unused as f64 / table.len() as f64;
                if ratio < best_ratio {
                    best_ratio = ratio;
                    best_table = Some(*table);
                }
            }
            best_table.ok_or_else(|| Error::Value("Unable to determine language, please specify it manually.".into()))?
        }
    };
    let lookup: HashMap<&str, &str> =
        table.iter().rev().chain(tables::DECODE_DIGITS.iter().rev()).chain(tables::DECODE_SYMBOL.iter().rev()).copied().collect();
    let mut out = String::with_capacity(text.len() / 2);
    for (k, part) in parsed.iter().enumerate() {
        if k % 2 == 1 {
            // One space separates letters; any more stand for whitespace in the text.
            let mut rest = part.chars();
            rest.next();
            if rest.clone().count() > 1 {
                rest.next_back();
            }
            out.push_str(rest.as_str());
        } else if !part.is_empty() {
            out.push_str(lookup.get(part).ok_or_else(|| Error::Value(format!("invalid token: {}", part)))?);
        }
    }
    Ok(out)
}

fn encode(text: &str, language: Option<usize>) -> Result<String> {
    let mut lookup: HashMap<&str, &str> = HashMap::new();
    let mut add = |table: Table| {
        for (letter, code) in table {
            lookup.entry(letter).or_insert(code);
        }
    };
    add(tables::ENCODE_SYMBOL);
    add(tables::ENCODE_DIGITS);
    match language {
        Some(k) => add(tables::ENCODE[k]),
        None => tables::ENCODE_ORDER.iter().for_each(|k| add(tables::ENCODE[*k])),
    }
    let mut out = String::with_capacity(text.len() * 4);
    let mut buffer = [0u8; 4];
    for (k, word) in split(text).into_iter().enumerate() {
        if k % 2 == 1 {
            out.push(' ');
            out.push_str(word);
            out.push(' ');
            continue;
        }
        for (j, letter) in word.to_lowercase().chars().enumerate() {
            if j > 0 {
                out.push(' ');
            }
            let letter: &str = letter.encode_utf8(&mut buffer);
            out.push_str(lookup.get(letter).ok_or_else(|| Error::Value(format!("cannot encode letter \"{}\"", letter)))?);
        }
    }
    Ok(out)
}

/// Morse encoding and decoding. All tokens in the input data which consist of dashes and dots are
/// replaced by their Morse decoding.
#[derive(Default)]
pub struct Morse;

impl Unit for Morse {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        language(args).map(|_| ())
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let language = language(args)?;
        out.emit(common::unicoded(&data.data, |text| decode(text, language))?);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let language = language(args)?;
        out.emit(common::unicoded(&data.data, |text| encode(text, language))?);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        let fits = !data.is_empty() && data.iter().all(|b| matches!(b, b'-' | b'.') || common::is_space(*b));
        fits.then_some(true)
    }
}
