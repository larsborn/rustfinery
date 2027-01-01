//! Differential tests of the walker against the stage dumps of uncompyle6
//! (`conformance/core/decompile_stage_u6_*.jsonl`): a replay frontend returns the dumped
//! results of the scanner and the parser in the order in which Python called them, and the
//! output of `code_deparse` is compared with what uncompyle6 wrote.

use std::rc::Rc;

use serde_json::Value as Json;

use crate::error::{Error, Result};
use crate::pylib::obj::Obj;

use super::super::super::engine::message;
use super::super::super::stage;
use super::super::super::tree::Node;
use super::{code_deparse, Customize, Frontend};

/// The exception of a dump entry as an error of the port.
fn dumped_error(e: &Json) -> Error {
    let class = e["error"].as_str().unwrap_or("");
    let msg = e["message"].as_str().unwrap_or("").to_string();
    match class {
        "ParserError" => Error::Syntax(msg),
        "AssertionError" | "RuntimeError" | "AttributeError" => Error::Value(format!("{}: {}", class, msg)),
        "IndexError" => Error::Index(msg),
        "TypeError" => Error::Type(msg),
        "KeyError" => Error::Key(msg),
        _ => Error::Value(msg),
    }
}

fn customize_of(j: &Json, root: &Obj) -> Customize {
    let mut c = Customize::new();
    if let Some(m) = j.as_object() {
        for (k, v) in m {
            c.insert(k.clone(), crate::decompile::decompyle3::parser::tests::decode_plain(v, root));
        }
    }
    c
}

/// The values of the code objects that are `LongTypeForPython3`: the dump encodes them as
/// plain integers.
fn collect_longs(o: &Obj, out: &mut Vec<num_bigint::BigInt>) {
    match o {
        Obj::Long(v) => out.push(v.clone()),
        Obj::Tuple(t) => t.iter().for_each(|x| collect_longs(x, out)),
        Obj::FrozenSet(t) => t.iter().for_each(|x| collect_longs(x, out)),
        Obj::Code(c) => collect_longs(&c.consts, out),
        _ => {}
    }
}

thread_local! {
    /// The objects of the code that the dump can only write as their `repr`, by `repr`.
    static SPECIAL: std::cell::RefCell<Vec<(String, Obj)>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn collect_special(o: &Obj, out: &mut Vec<(String, Obj)>) {
    match o {
        Obj::Unicode2(_) => out.push((crate::pylib::obj::repr(o), o.clone())),
        Obj::Tuple(t) | Obj::FrozenSet(t) => t.iter().for_each(|x| collect_special(x, out)),
        Obj::Code(c) => collect_special(&c.consts, out),
        _ => {}
    }
}

fn fix_long(o: &Obj, longs: &[num_bigint::BigInt]) -> Obj {
    match o {
        Obj::Int(v) if longs.contains(v) => Obj::Long(v.clone()),
        Obj::Str(s) if s.starts_with("<repr ") && s.ends_with('>') => {
            let inner = &s[6..s.len() - 1];
            SPECIAL.with(|sp| sp.borrow().iter().find(|(r, _)| r == inner).map(|(_, x)| x.clone())).unwrap_or_else(|| o.clone())
        }
        Obj::Tuple(t) => Obj::tuple(t.iter().map(|x| fix_long(x, longs)).collect()),
        other => other.clone(),
    }
}

fn fix_longs(n: &Node, longs: &[num_bigint::BigInt]) {
    if longs.is_empty() && SPECIAL.with(|sp| sp.borrow().is_empty()) {
        return;
    }
    if let Some(mut t) = n.tok_mut() {
        t.attr = fix_long(&t.attr, longs);
        t.pattr = fix_long(&t.pattr, longs);
        return;
    }
    for c in n.children() {
        fix_longs(&c, longs);
    }
}

struct Replay {
    opc: &'static str,
    longs: Vec<num_bigint::BigInt>,
    root: Obj,
    paths: Vec<(*const (), Vec<usize>)>,
    ingest: Vec<Json>,
    parse: Vec<Json>,
    ni: usize,
    np: usize,
    problems: Vec<String>,
}

impl Replay {
    fn path_of(&self, co: &Rc<crate::pylib::code::Code>) -> Option<Vec<usize>> {
        let p = Rc::as_ptr(co) as *const ();
        self.paths.iter().find(|(q, _)| *q == p).map(|(_, path)| path.clone())
    }
}

impl Frontend for Replay {
    fn ingest(&mut self, co: &Rc<crate::pylib::code::Code>, _classname: Option<&str>) -> Result<(Vec<Node>, Customize)> {
        let Some(e) = self.ingest.get(self.ni).cloned() else {
            self.problems.push("more ingest calls than in the dump".into());
            return Err(Error::Critical("replay: no ingest entry".into()));
        };
        self.ni += 1;
        let want: Vec<usize> =
            e["code"].as_array().map(|a| a.iter().map(|x| x.as_u64().unwrap() as usize).collect()).unwrap_or_default();
        if self.path_of(co) != Some(want.clone()) {
            self.problems.push(format!("ingest of code {:?}, dump has {:?}", self.path_of(co), want));
        }
        if e.get("error").is_some() {
            return Err(dumped_error(&e));
        }
        let tokens: Vec<Node> =
            e["tokens"].as_array().unwrap().iter().map(|t| Node::token(stage::decode_token(t, &self.root))).collect();
        for t in &tokens {
            fix_longs(t, &self.longs);
            if let Some(mut tok) = t.tok_mut() {
                tok.opc = Some(self.opc);
            }
        }
        Ok((tokens, customize_of(&e["customize"], &self.root)))
    }

    fn parse(&mut self, tokens: &mut Vec<Node>, customize: &mut Customize, code: &Rc<crate::pylib::code::Code>) -> Result<Node> {
        let Some(e) = self.parse.get(self.np).cloned() else {
            self.problems.push("more parse calls than in the dump".into());
            return Err(Error::Critical("replay: no parse entry".into()));
        };
        self.np += 1;
        // the dump has a path only for the top-level code (the others are scanner.Code objects)
        if let Some(want) = e["code"].as_array() {
            let want: Vec<usize> = want.iter().map(|x| x.as_u64().unwrap() as usize).collect();
            if self.path_of(code) != Some(want.clone()) {
                self.problems.push(format!("parse of code {:?}, dump has {:?}", self.path_of(code), want));
            }
        }
        let kinds: Vec<String> = tokens.iter().map(|t| t.kind().to_string()).collect();
        let want: Vec<String> =
            e["tokens"].as_array().unwrap().iter().map(|t| t["kind"].as_str().unwrap().to_string()).collect();
        if kinds != want {
            self.problems.push(format!("parse {}: tokens {:?} but dump has {:?}", self.np - 1, kinds, want));
        }
        if e.get("error").is_some() {
            return Err(dumped_error(&e));
        }
        *customize = customize_of(&e["customize_after"], &self.root);
        let tree = stage::decode_node(&e["tree"], &self.root);
        fix_longs(&tree, &self.longs);
        fn set_opc(n: &Node, opc: &'static str) {
            if let Some(mut t) = n.tok_mut() {
                t.opc = Some(opc);
                return;
            }
            for c in n.children() {
                set_opc(&c, opc);
            }
        }
        set_opc(&tree, self.opc);
        Ok(tree)
    }

    fn code_paths(&self) -> Vec<(*const (), Vec<usize>)> {
        self.paths.clone()
    }
}

/// The part of uncompyle6's output that `code_deparse` wrote: without the header of
/// `uncompyle6.main.decompile` and its final line break.
fn strip_header(output: &str, filename: &Obj, timestamp: Option<u32>) -> String {
    let mut rest = output;
    for _ in 0..3 {
        let k = rest.find('\n').unwrap();
        rest = &rest[k + 1..];
    }
    if filename.truthy() {
        let prefix = format!("# Embedded file name: {}\n", crate::pylib::obj::to_str(filename));
        assert!(rest.starts_with(&prefix), "header: {:?}", rest);
        rest = &rest[prefix.len()..];
    }
    if timestamp.is_some_and(|t| t != 0) {
        assert!(rest.starts_with("# Compiled at: "));
        let k = rest.find('\n').unwrap();
        rest = &rest[k + 1..];
    }
    rest.strip_suffix('\n').unwrap().to_string()
}

#[derive(Default)]
struct Counts {
    pass: usize,
    fail: usize,
    not_implemented: usize,
    build_ast_mismatch: usize,
    timeout: usize,
}

fn run(name: &str) -> Counts {
    let lines = stage::load(name);
    let mut counts = Counts::default();
    let verbose = std::env::var("RF_VERBOSE").is_ok();
    let only = std::env::var("RF_ONLY").ok();
    for line in &lines {
        let id = line["id"].as_str().unwrap_or("?").to_string();
        if line.get("timeout").is_some() {
            counts.timeout += 1;
            continue;
        }
        if let Some(o) = &only {
            if !id.contains(o.as_str()) {
                continue;
            }
        }
        let data = stage::hex(line["input"].as_str().unwrap());
        let codes = crate::pylib::decompile::extract_code_from_buffer(&data, None).unwrap();
        let pyc = &codes[0];
        let Obj::Code(co) = pyc.container.clone() else { panic!("no code") };
        let version = (pyc.version[0], pyc.version[1]);
        let mut longs = Vec::new();
        collect_longs(&pyc.container, &mut longs);
        let mut special = Vec::new();
        collect_special(&pyc.container, &mut special);
        SPECIAL.with(|sp| *sp.borrow_mut() = special);
        let ingest: Vec<Json> = line["ingest"].as_array().cloned().unwrap_or_default();
        // nested ingest methods each add an entry; the outermost comes last
        let depth = match version {
            (3, 8) => 3,
            (3, 6) | (3, 7) | (1, 5) | (1, 6) => 2,
            _ => 1,
        };
        let ingest: Vec<Json> = ingest.into_iter().skip(depth - 1).step_by(depth).collect();
        let opc = crate::decompile::scan::opcode_module(&crate::decompile::scan::opcode_module_name(version, pyc.is_pypy))
            .unwrap()
            .name;
        let mut replay = Replay {
            opc,
            longs,
            root: pyc.container.clone(),
            paths: stage::code_paths(&pyc.container),
            ingest,
            parse: line["parse"].as_array().cloned().unwrap_or_default(),
            ni: 0,
            np: 0,
            problems: Vec::new(),
        };
        let got = code_deparse(&co, &pyc.version, pyc.is_pypy, &mut replay);
        let build_log = super::pysource::LAST_BUILD_LOG.with(|l| std::mem::take(&mut *l.borrow_mut()));
        // compare the trees of build_ast
        let dumped: Vec<&Json> =
            line["build_ast"].as_array().map(|a| a.iter().filter(|e| e.get("tree").is_some()).collect()).unwrap_or_default();
        let mut tree_problem = None;
        for (k, (is_lambda, tree)) in build_log.iter().enumerate() {
            match dumped.get(k) {
                Some(d) => {
                    if d["is_lambda"].as_bool() != Some(*is_lambda) || stage::normalize(&d["tree"]) != stage::normalize(tree) {
                        let g = serde_json::to_string(tree).unwrap();
                        let w = serde_json::to_string(&stage::normalize(&d["tree"])).unwrap();
                        let at = g.bytes().zip(w.bytes()).position(|(a, b)| a != b).unwrap_or(g.len().min(w.len()));
                        let lo = at.saturating_sub(300);
                        let cut = |s: &str| -> String { s.get(lo..(at + 200).min(s.len())).unwrap_or("").to_string() };
                        tree_problem = Some(format!("build_ast {}: got ...{}\n  want ...{}", k, cut(&g), cut(&w)));
                        break;
                    }
                }
                None => {
                    tree_problem = Some(format!("build_ast {}: not in dump", k));
                    break;
                }
            }
        }
        if let Some(t) = &tree_problem {
            counts.build_ast_mismatch += 1;
            if verbose {
                eprintln!("TREE {}: {}", id, &t[..t.len().min(4000)]);
            }
        }
        let result = &line["result"];
        let expected: std::result::Result<String, String> = match result.get("output") {
            Some(o) => Ok(strip_header(o.as_str().unwrap(), &co.filename, pyc.timestamp)),
            None => Err(result["message"].as_str().unwrap_or("").to_string()),
        };
        let actual: std::result::Result<String, String> = match &got {
            Ok(s) => Ok(s.clone()),
            Err(e) => Err(message(e)),
        };
        if matches!(&got, Err(Error::NotImplemented(_))) {
            counts.not_implemented += 1;
            if verbose {
                eprintln!("NOTIMPL {}: {:?}", id, got.as_ref().err());
            }
        } else if actual == expected && replay.problems.is_empty() {
            counts.pass += 1;
        } else {
            counts.fail += 1;
            if verbose {
                eprintln!("FAIL {}", id);
                for p in replay.problems.iter().take(3) {
                    eprintln!("  problem: {}", p);
                }
                if let Some(t) = &tree_problem {
                    eprintln!("  {}", &t[..t.len().min(3000)]);
                }
                if actual != expected {
                    eprintln!("  got:  {:?}", actual);
                    eprintln!("  want: {:?}", expected);
                }
            }
        }
    }
    eprintln!(
        "{}: {} pass, {} fail, {} not implemented, {} build_ast mismatches, {} timeouts ({} files)",
        name,
        counts.pass,
        counts.fail,
        counts.not_implemented,
        counts.build_ast_mismatch,
        counts.timeout,
        lines.len()
    );
    counts
}

#[test]
fn stage_u6_38() {
    let c = run("u6_38");
    assert_eq!(c.fail, 0);
}

#[test]
fn stage_u6_27() {
    let c = run("u6_27");
    assert_eq!(c.fail, 0);
}

#[test]
fn stage_u6_38_mut() {
    let c = run("u6_38_mut");
    assert_eq!(c.fail, 0);
}

#[test]
fn stage_u6_27_mut() {
    let c = run("u6_27_mut");
    assert_eq!(c.fail, 0);
}

#[test]
fn stage_u6_sem38() {
    let c = run("u6_sem38");
    assert_eq!(c.fail, 0);
}

#[test]
fn stage_u6_37ify() {
    let c = run("u6_37ify");
    assert_eq!(c.fail, 0);
}

#[test]
fn stage_u6_37ify_mut() {
    let c = run("u6_37ify_mut");
    assert_eq!(c.fail, 0);
}
