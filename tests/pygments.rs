//! Differential tests of the Pygments port against what Pygments computes, recorded by
//! `conformance/tools/pygments_vectors.py` into `conformance/core/pygments_*.jsonl`.
//!
//! Lexers that are not ported (custom Python code) fail with `NotImplemented`; their vectors
//! count as pending. `RF_VERBOSE=1` prints every failure, `RF_LEXER=<class>` restricts the
//! token vectors to one lexer class.
#![cfg(feature = "sinks")]

use std::collections::BTreeMap;

use rustfinery::units::sinks::pygments::{self, data::{data, JVal}, engine::Lexer, format::Formatter, token::TokenType, ure};
use rustfinery::Error;
use serde_json::Value as Json;

fn raw_lines(name: &str) -> Vec<(String, Json)> {
    let path = format!("{}/conformance/core/{}", env!("CARGO_MANIFEST_DIR"), name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {}", path, e));
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| (l.to_string(), serde_json::from_str(l).unwrap()))
        .collect()
}

fn lines(name: &str) -> Vec<Json> {
    raw_lines(name).into_iter().map(|(_, v)| v).collect()
}

/// The number of a key in the raw JSON text; serde_json does not round floats exactly.
fn raw_number(raw: &str, key: &str) -> Option<f64> {
    let needle = format!("\"{}\": ", key);
    let start = raw.find(&needle)? + needle.len();
    let rest = &raw[start..];
    let end = rest.find([',', '}']).unwrap_or(rest.len());
    rest[..end].trim().parse().ok()
}

fn head(text: &str) -> String {
    text.chars().take(40).collect()
}

fn verbose() -> bool {
    std::env::var("RF_VERBOSE").is_ok_and(|v| v == "1")
}

#[derive(Default)]
struct Tally {
    pass: usize,
    fail: usize,
    pending: BTreeMap<String, usize>,
}

impl Tally {
    fn report(&self, what: &str) {
        let pending: usize = self.pending.values().sum();
        println!("{}: {} passed, {} failed, {} pending", what, self.pass, self.fail, pending);
        if verbose() {
            for (k, v) in &self.pending {
                println!("  pending {:5} {}", v, k);
            }
        }
    }
}

/// A lexer option value of a vector.
fn jval(x: &Json) -> JVal {
    match x {
        Json::Null => JVal::Null,
        Json::Bool(b) => JVal::Bool(*b),
        Json::Number(n) => JVal::Num(n.as_f64().unwrap()),
        Json::String(s) => JVal::Str(ure::codepoints(s)),
        Json::Array(items) => JVal::List(items.iter().map(jval).collect()),
        Json::Object(items) => JVal::Dict(items.iter().map(|(k, v)| (k.clone(), jval(v))).collect()),
    }
}

fn show(tokens: &[(TokenType, String)]) -> String {
    tokens.iter().map(|(t, v)| format!("({}, {:?})", t.path(), v)).collect::<Vec<_>>().join(" ")
}

#[test]
fn patterns_compile() {
    let d = data();
    let mut failed = 0;
    for k in 0..d.patterns.len() {
        if let Err(e) = d.regex(k) {
            failed += 1;
            if failed < 20 {
                println!("pattern {} fails: {} {:?}", k, e, ure::to_string(&d.patterns[k].0));
            }
        }
    }
    println!("{} of {} patterns fail to compile", failed, d.patterns.len());
    assert_eq!(failed, 0);
}

#[test]
fn tokens() {
    let only = std::env::var("RF_LEXER").ok();
    let mut tally = Tally::default();
    let mut exact: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for v in lines("pygments_tokens.jsonl") {
        let key = v["lexer"].as_str().unwrap();
        if only.as_deref().is_some_and(|o| o != key) {
            continue;
        }
        let input = v["input"].as_str().unwrap();
        let options = match v.get("options") {
            Some(Json::Object(items)) => items.iter().map(|(k, x)| (k.clone(), jval(x))).collect(),
            _ => Vec::new(),
        };
        let result = Lexer::new(key, options).and_then(|lx| lx.get_tokens(&ure::codepoints(input)));
        let entry = exact.entry(key.to_string()).or_default();
        match (&result, v.get("tokens")) {
            (Err(Error::NotImplemented(what)), _) => {
                *tally.pending.entry(what.clone()).or_default() += 1;
                entry.1 += 1;
                continue;
            }
            (Ok(got), Some(want)) => {
                let want: Vec<(TokenType, String)> = want
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| (TokenType::new(p[0].as_str().unwrap()), p[1].as_str().unwrap().to_string()))
                    .collect();
                if *got == want {
                    tally.pass += 1;
                    entry.0 += 1;
                    continue;
                }
                tally.fail += 1;
                entry.1 += 1;
                if verbose() {
                    let k = got.iter().zip(&want).position(|(a, b)| a != b).unwrap_or(got.len().min(want.len()));
                    let lo = k.saturating_sub(3);
                    println!(
                        "FAIL {} {:?}\n  at token {}:\n  want {}\n  got  {}",
                        key,
                        head(input),
                        k,
                        show(&want[lo..want.len().min(k + 4)]),
                        show(&got[lo..got.len().min(k + 4)])
                    );
                }
            }
            (Err(_), None) => {
                tally.pass += 1;
                entry.0 += 1;
            }
            (Err(e), Some(_)) => {
                tally.fail += 1;
                entry.1 += 1;
                if verbose() {
                    println!("FAIL {} {:?}: error {:?}", key, head(input), e);
                }
            }
            (Ok(_), None) => {
                tally.fail += 1;
                entry.1 += 1;
                if verbose() {
                    println!("FAIL {}: expected the error {}", key, v["error"]);
                }
            }
        }
    }
    tally.report("pygments tokens");
    let complete = exact.values().filter(|(_, bad)| *bad == 0).count();
    println!("lexer classes with all vectors passing: {} of {}", complete, exact.len());
    if verbose() {
        for (k, (good, bad)) in &exact {
            if *bad > 0 {
                println!("  incomplete {} ({} passed, {} not)", k, good, bad);
            }
        }
    }
    assert_eq!(tally.fail, 0);
}

#[test]
fn misc() {
    let mut by_name = Tally::default();
    let mut guess = Tally::default();
    let mut analyse = Tally::default();
    let mut format = Tally::default();
    for (raw, v) in raw_lines("pygments_misc.jsonl") {
        if let Some(alias) = v.get("by_name") {
            let got = pygments::get_lexer_by_name(alias.as_str().unwrap()).ok().map(|l| l.key().to_string());
            let want = v["result"].as_str().map(str::to_string);
            if got == want {
                by_name.pass += 1;
            } else {
                by_name.fail += 1;
                if verbose() {
                    println!("FAIL by_name {}: want {:?} got {:?}", alias, want, got);
                }
            }
        } else if let Some(text) = v.get("guess") {
            let text = text.as_str().unwrap();
            let want = v["result"].as_str().map(str::to_string);
            match pygments::analyse::guess_lexer(&ure::codepoints(text)) {
                Err(Error::NotImplemented(what)) => *guess.pending.entry(what).or_default() += 1,
                result => {
                    let got = result.ok().map(|l| l.key().to_string());
                    if got == want {
                        guess.pass += 1;
                    } else {
                        guess.fail += 1;
                        if verbose() {
                            println!("FAIL guess {:?}: want {:?} got {:?}", head(text), want, got);
                        }
                    }
                }
            }
        } else if let Some(key) = v.get("analyse") {
            let key = key.as_str().unwrap();
            let text = v["input"].as_str().unwrap();
            let want = raw_number(&raw, "value").unwrap();
            match pygments::analyse::analyse_text(key, &ure::codepoints(text)) {
                Err(Error::NotImplemented(what)) => *analyse.pending.entry(what).or_default() += 1,
                Err(e) => {
                    analyse.fail += 1;
                    if verbose() {
                        println!("FAIL analyse {} {:?}: {:?}", key, head(text), e);
                    }
                }
                Ok(got) => {
                    if got == want {
                        analyse.pass += 1;
                    } else {
                        analyse.fail += 1;
                        if verbose() {
                            println!("FAIL analyse {} {:?}: want {} got {}", key, head(text), want, got);
                        }
                    }
                }
            }
        } else if let Some(name) = v.get("format") {
            let name = name.as_str().unwrap();
            let formatter = match name {
                "terminal-light" => Formatter::Terminal { dark: false },
                "terminal-dark" => Formatter::Terminal { dark: true },
                other => Formatter::Terminal256 { style: other.strip_prefix("256-").unwrap().to_string() },
            };
            let key = v["lexer"].as_str().unwrap();
            let text = v["input"].as_str().unwrap();
            let result = Lexer::new(key, Vec::new())
                .and_then(|lx| lx.get_tokens(&ure::codepoints(text)))
                .and_then(|toks| formatter.format(&toks));
            match result {
                Err(Error::NotImplemented(what)) => *format.pending.entry(what).or_default() += 1,
                Ok(got) if got == v["output"].as_str().unwrap() => format.pass += 1,
                other => {
                    format.fail += 1;
                    if verbose() {
                        println!("FAIL format {} {}: want {:?} got {:?}", name, key, v["output"], other);
                    }
                }
            }
        }
    }
    by_name.report("get_lexer_by_name");
    guess.report("guess_lexer");
    analyse.report("analyse_text");
    format.report("formatters");
    assert_eq!(by_name.fail + guess.fail + analyse.fail + format.fail, 0);
}
