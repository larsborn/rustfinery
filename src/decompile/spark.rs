//! `spark_parser.spark`: the Earley parser `GenericParser` and the tree builder
//! `GenericASTBuilder` that both decompilers derive their parsers from.
//!
//! The port keeps the data structures of the Python code, because the order in which items,
//! links and rules are visited decides between ambiguous parses: rules per left-hand side in the
//! order in which they were added, items of a set in the order in which they were added, and the
//! same sort order for the cores of states. Symbols are interned; their names are compared
//! where Python compares strings.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::IndexMap;

use crate::error::{Error, Result};

use super::tree::Node;

pub type Sym = u32;
pub type RuleId = usize;
type StateId = usize;
/// An Earley item: a state and the index of the set in which its rules started.
type Item = (StateId, usize);
/// A pointer to an item in a set.
type Ptr = (Item, usize);
/// The reason for an item: the completed item, its set, and the completed rule.
type Why = (Item, usize, RuleId);

pub const NULLABLE: &str = "\\e_";
pub const START: &str = "START";
pub const BOF: &str = "|-";

/// A grammar rule.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Rule {
    pub lhs: Sym,
    pub rhs: Vec<Sym>,
}

/// How a reduction is checked, the values of `GenericParser.check_reduce`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    /// The check gets the parse tree of the reduction.
    Ast,
    /// The check only gets the tokens.
    NoAst,
}

/// What a decompiler parser adds to the generic parser.
pub trait Hooks {
    /// `typestring(token)`
    fn typestring(&self, token: &Node) -> Rc<str>;
    /// `nonterminal(kind, children)` of the tree builder.
    fn nonterminal(&mut self, kind: &str, children: Vec<Node>) -> Result<Node>;
    /// `resolve(names)`: picks one of the names of ambiguous rules, sorted by the length of
    /// their right-hand sides and by name.
    fn resolve(&self, names: &[Rc<str>]) -> Result<Rc<str>> {
        names.first().cloned().ok_or_else(|| Error::Index("list index out of range".into()))
    }
    /// `reduce_is_invalid(rule, ast, tokens, first, last)`
    fn reduce_is_invalid(
        &mut self,
        grammar: &Grammar,
        rule: &Rule,
        ast: Option<Vec<Node>>,
        tokens: &[Node],
        first: usize,
        last: usize,
    ) -> Result<bool>;
    /// `error(tokens, index)`: the exception for a syntax error at a token. `parse` calls
    /// `error(None, None)` when there are no tokens at all.
    fn error(&mut self, tokens: Option<&[Node]>, index: Option<isize>) -> Error;
}

/// A state of the LR(0)-like automaton that the parser builds as it goes.
#[derive(Clone, Debug, Default)]
struct State {
    /// Terminal symbols on which the state has transitions.
    t: Vec<Sym>,
    complete: Vec<RuleId>,
    items: Vec<(RuleId, usize)>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum CoreKey {
    Kernel(Vec<(RuleId, usize)>),
    Predicted(Vec<Sym>),
}

/// The symbols, rules and the derived parser tables.
#[derive(Clone, Default)]
pub struct Grammar {
    names: Vec<Rc<str>>,
    symbols: HashMap<Rc<str>, Sym>,
    /// `rules`: the rules of every left-hand side, in the order in which they were added.
    pub rules: IndexMap<Sym, Vec<RuleId>>,
    /// All rules that were ever added; `rule_name` says which are present.
    store: Vec<Rule>,
    index: HashMap<Rule, RuleId>,
    /// `rule2name`
    rule_name: HashMap<RuleId, Rc<str>>,
    pub list_like_nt: HashSet<Sym>,
    pub optional_nt: HashSet<Sym>,
    start_rule: Option<RuleId>,
    ruleschanged: bool,
    nullable: HashMap<Sym, bool>,
    newrules: IndexMap<Sym, Vec<RuleId>>,
    new2old: HashMap<RuleId, RuleId>,
    states: Vec<State>,
    edges: HashMap<(StateId, Option<Sym>), Option<StateId>>,
    cores: HashMap<CoreKey, StateId>,
    /// `check_reduce`
    pub check_reduce: HashMap<Sym, Check>,
}

/// `tokens[k - 1]` with Python's negative indices.
fn token_at(tokens: &[Node], k: usize) -> Result<Node> {
    let i = if k == 0 { tokens.len().checked_sub(1) } else { Some(k - 1) };
    i.and_then(|i| tokens.get(i)).cloned().ok_or_else(|| Error::Index("list index out of range".into()))
}

/// `rule2str`
pub fn rule_to_string(g: &Grammar, rule: &Rule) -> String {
    let rhs: Vec<&str> = rule.rhs.iter().map(|s| g.name(*s)).collect();
    format!("{} ::= {}", g.name(rule.lhs), rhs.join(" ")).trim_end().to_string()
}

impl Grammar {
    pub fn new() -> Grammar {
        Grammar { ruleschanged: true, ..Default::default() }
    }

    /// A grammar from the static tables of `conformance/tools/decompile_grammar.py`: the rules
    /// of a freshly constructed parser object, already augmented with the `START` rule, in the
    /// order of its rule dictionary and with the names of the defining methods.
    pub fn from_static(
        rules: &[(&str, &[(&[&str], &str)])],
        list_like: &[&str],
        optional: &[&str],
        start: &str,
    ) -> Grammar {
        let mut g = Grammar::new();
        for (lhs, list) in rules {
            let l = g.sym(lhs);
            g.rules.entry(l).or_default();
            for (rhs, name) in list.iter() {
                let r: Vec<Sym> = rhs.iter().map(|s| g.sym(s)).collect();
                let id = g.intern_rule(Rule { lhs: l, rhs: r });
                let entry = g.rules.get_mut(&l).unwrap();
                if !entry.contains(&id) {
                    entry.push(id);
                    g.rule_name.insert(id, Rc::from(*name));
                }
            }
        }
        for s in list_like {
            let s = g.sym(s);
            g.list_like_nt.insert(s);
        }
        for s in optional {
            let s = g.sym(s);
            g.optional_nt.insert(s);
        }
        let (l, b, s) = (g.sym(START), g.sym(BOF), g.sym(start));
        g.start_rule = g.index.get(&Rule { lhs: l, rhs: vec![b, s] }).copied();
        g
    }

    /// `check_reduce[lhs] = check`
    pub fn set_check(&mut self, lhs: &str, check: Check) {
        let s = self.sym(lhs);
        self.check_reduce.insert(s, check);
    }

    /// `rule2name[rule]`
    pub fn rule_name(&self, id: RuleId) -> Option<&Rc<str>> {
        self.rule_name.get(&id)
    }

    pub fn sym(&mut self, name: &str) -> Sym {
        if let Some(s) = self.symbols.get(name) {
            return *s;
        }
        let rc: Rc<str> = Rc::from(name);
        let s = self.names.len() as Sym;
        self.names.push(rc.clone());
        self.symbols.insert(rc, s);
        s
    }

    pub fn lookup(&self, name: &str) -> Option<Sym> {
        self.symbols.get(name).copied()
    }

    pub fn name(&self, s: Sym) -> &str {
        &self.names[s as usize]
    }

    pub fn name_rc(&self, s: Sym) -> Rc<str> {
        self.names[s as usize].clone()
    }

    pub fn rule(&self, id: RuleId) -> &Rule {
        &self.store[id]
    }

    fn intern_rule(&mut self, rule: Rule) -> RuleId {
        if let Some(id) = self.index.get(&rule) {
            return *id;
        }
        let id = self.store.len();
        self.store.push(rule.clone());
        self.index.insert(rule, id);
        id
    }

    /// Whether a symbol is the left-hand side of rules: `sym in self.rules`.
    pub fn has_lhs(&self, s: Sym) -> bool {
        self.rules.contains_key(&s)
    }

    /// The rules of a left-hand side, as strings.
    pub fn rules_of(&self, lhs: &str) -> Vec<Vec<Rc<str>>> {
        let Some(s) = self.lookup(lhs) else { return Vec::new() };
        self.rules
            .get(&s)
            .map(|ids| ids.iter().map(|id| self.store[*id].rhs.iter().map(|x| self.name_rc(*x)).collect()).collect())
            .unwrap_or_default()
    }

    /// Whether the grammar has the rule `lhs ::= rhs`.
    pub fn has_rule(&self, lhs: &str, rhs: &[&str]) -> bool {
        let (Some(l), Some(r)) = (self.lookup(lhs), rhs.iter().map(|x| self.lookup(x)).collect::<Option<Vec<_>>>())
        else {
            return false;
        };
        let rule = Rule { lhs: l, rhs: r };
        match (self.index.get(&rule), self.rules.get(&l)) {
            (Some(id), Some(list)) => list.contains(id),
            _ => false,
        }
    }

    /// Splits the text of rules into `(lhs, rhs)` pairs as `addRule` does.
    fn split_rules(doc: &str) -> Vec<(String, Vec<String>)> {
        let lines: Vec<&str> = doc
            .lines()
            .filter(|s| !s.is_empty() && !s.trim_start_matches(|c: char| c.is_whitespace()).starts_with('#'))
            .collect();
        let joined = lines.join("\n");
        let words: Vec<&str> = joined.split_whitespace().collect();
        let mut index = Vec::new();
        for (i, w) in words.iter().enumerate() {
            if *w == "::=" {
                index.push(i as isize - 1);
            }
        }
        index.push(words.len() as isize);
        let mut out = Vec::new();
        for k in 0..index.len() - 1 {
            let l = index[k];
            if l < 0 {
                // `rules[-1]` in Python: the last word
                let lhs = words[words.len() - 1].to_string();
                let rhs = words[(l + 2) as usize..index[k + 1] as usize].iter().map(|s| s.to_string()).collect();
                out.push((lhs, rhs));
                continue;
            }
            let lhs = words[l as usize].to_string();
            let start = (l + 2) as usize;
            let end = (index[k + 1] as usize).max(start);
            let rhs = words[start..end].iter().map(|s| s.to_string()).collect();
            out.push((lhs, rhs));
        }
        out
    }

    /// `addRule(doc, func)`: adds the rules of a text; `name` is the name of the function,
    /// without its prefix `p_`, which decides between ambiguous rules.
    pub fn add_rules(&mut self, doc: &str, name: &str) -> Result<()> {
        for (lhs, rhs) in Self::split_rules(doc) {
            self.add_rule_pair(&lhs, rhs, name)?;
        }
        Ok(())
    }

    fn add_rule_pair(&mut self, lhs: &str, rhs: Vec<String>, name: &str) -> Result<()> {
        if rhs.len() == 1 {
            if rhs[0] == lhs {
                return Err(Error::Type(format!("Complete recursive rule {} ::= {}", lhs, rhs[0])));
            }
            let last = rhs[0].chars().last();
            if let Some(repeat @ ('*' | '+' | '?')) = last {
                let nt = rhs[0][..rhs[0].len() - 1].to_string();
                let l = self.sym(lhs);
                let new_rhs = if repeat == '?' {
                    self.optional_nt.insert(l);
                    vec![nt.clone()]
                } else {
                    self.list_like_nt.insert(l);
                    vec![lhs.to_string(), nt.clone()]
                };
                self.add_rules(&format!("{} ::= {}", lhs, new_rhs.join(" ")).trim_end().to_string(), name)?;
                let second = if repeat == '+' { nt } else { String::new() };
                self.add_rules(&format!("{} ::= {}", lhs, second).trim_end().to_string(), name)?;
                return Ok(());
            }
        }
        let l = self.sym(lhs);
        let r: Vec<Sym> = rhs.iter().map(|s| self.sym(s)).collect();
        let id = self.intern_rule(Rule { lhs: l, rhs: r });
        let list = self.rules.entry(l).or_default();
        if list.contains(&id) {
            return Ok(());
        }
        list.push(id);
        self.rule_name.insert(id, Rc::from(name));
        self.ruleschanged = true;
        Ok(())
    }

    /// `remove_rules(doc)`
    pub fn remove_rules(&mut self, doc: &str) {
        for (lhs, rhs) in Self::split_rules(doc) {
            let Some(l) = self.lookup(&lhs) else { return };
            if !self.rules.contains_key(&l) {
                return;
            }
            let Some(r) = rhs.iter().map(|s| self.lookup(s)).collect::<Option<Vec<_>>>() else { continue };
            let Some(id) = self.index.get(&Rule { lhs: l, rhs: r }).copied() else { continue };
            let list = self.rules.get_mut(&l).unwrap();
            if let Some(k) = list.iter().position(|x| *x == id) {
                list.remove(k);
                self.rule_name.remove(&id);
                self.ruleschanged = true;
            }
        }
    }

    /// `augment(start)`
    pub fn augment(&mut self, start: &str) -> Result<()> {
        let s = self.sym(start);
        if !self.rules.contains_key(&s) {
            return Err(Error::Type(format!("Start symbol \"{}\" is not in LHS of any rule", start)));
        }
        let l = self.sym(START);
        let b = self.sym(BOF);
        let id = self.intern_rule(Rule { lhs: l, rhs: vec![b, s] });
        let list = self.rules.entry(l).or_default();
        if !list.contains(&id) {
            list.push(id);
            self.rule_name.insert(id, Rc::from("<lambda>"[2..].to_string().as_str()));
        }
        self.start_rule = Some(id);
        self.ruleschanged = true;
        Ok(())
    }

    fn compute_null(&mut self) -> Result<()> {
        self.nullable.clear();
        let mut tbd: Vec<RuleId> = Vec::new();
        for (_, list) in self.rules.iter() {
            if list.is_empty() {
                continue;
            }
            let lhs = self.store[list[0]].lhs;
            self.nullable.insert(lhs, false);
            for id in list {
                let rhs = &self.store[*id].rhs;
                if rhs.is_empty() {
                    self.nullable.insert(lhs, true);
                    continue;
                }
                if rhs.iter().all(|s| self.rules.contains_key(s)) {
                    tbd.push(*id);
                }
            }
        }
        let mut changes = true;
        while changes {
            changes = false;
            for id in &tbd {
                let Rule { lhs, rhs } = &self.store[*id];
                if self.nullable[lhs] {
                    continue;
                }
                let mut all = true;
                for s in rhs {
                    match self.nullable.get(s) {
                        Some(true) => {}
                        Some(false) => {
                            all = false;
                            break;
                        }
                        None => return Err(Error::Key(format!("'{}'", self.name(*s)))),
                    }
                }
                if all {
                    self.nullable.insert(*lhs, true);
                    changes = true;
                }
            }
        }
        Ok(())
    }

    fn make_new_rules(&mut self) {
        let mut worklist: Vec<(RuleId, usize, bool, RuleId)> = Vec::new();
        for (_, list) in self.rules.iter() {
            for id in list {
                worklist.push((*id, 0, true, *id));
            }
        }
        let mut w = 0;
        while w < worklist.len() {
            let (rule, mut i, mut candidate, oldrule) = worklist[w];
            w += 1;
            let Rule { lhs, rhs } = self.store[rule].clone();
            let n = rhs.len();
            while i < n {
                let sym = rhs[i];
                if !self.rules.contains_key(&sym) || !self.nullable.get(&sym).copied().unwrap_or(false) {
                    candidate = false;
                    i += 1;
                    continue;
                }
                let mut newrhs = rhs.clone();
                let nullable_name = format!("{}{}", NULLABLE, self.name(sym));
                newrhs[i] = self.sym(&nullable_name);
                let newrule = self.intern_rule(Rule { lhs, rhs: newrhs });
                worklist.push((newrule, i + 1, candidate, oldrule));
                candidate = false;
                i += 1;
            }
            let (lhs, rule) = if candidate {
                let l = self.sym(&format!("{}{}", NULLABLE, self.name(lhs)));
                (l, self.intern_rule(Rule { lhs: l, rhs }))
            } else {
                (lhs, rule)
            };
            self.newrules.entry(lhs).or_default().push(rule);
            self.new2old.insert(rule, oldrule);
        }
    }

    fn is_nullable_sym(&self, s: Sym) -> bool {
        self.name(s).starts_with(NULLABLE)
    }

    fn skip(&self, rule: RuleId, mut pos: usize) -> usize {
        let rhs = &self.store[rule].rhs;
        while pos < rhs.len() {
            if !self.is_nullable_sym(rhs[pos]) {
                break;
            }
            pos += 1;
        }
        pos
    }

    /// Compares two kernel items as Python compares `((lhs, rhs), pos)` tuples.
    fn cmp_items(&self, a: &(RuleId, usize), b: &(RuleId, usize)) -> std::cmp::Ordering {
        let ra = &self.store[a.0];
        let rb = &self.store[b.0];
        self.name(ra.lhs)
            .cmp(self.name(rb.lhs))
            .then_with(|| {
                for (x, y) in ra.rhs.iter().zip(rb.rhs.iter()) {
                    let c = self.name(*x).cmp(self.name(*y));
                    if c != std::cmp::Ordering::Equal {
                        return c;
                    }
                }
                ra.rhs.len().cmp(&rb.rhs.len())
            })
            .then_with(|| a.1.cmp(&b.1))
    }

    fn make_state0(&self) -> State {
        let mut s0 = State::default();
        let start = self.lookup(START).unwrap();
        for rule in &self.newrules[&start] {
            s0.items.push((*rule, 0));
        }
        s0
    }

    fn make_state(&mut self, state: StateId, sym: Sym) -> StateId {
        let mut kitems: Vec<(RuleId, usize)> = Vec::new();
        for (rule, pos) in self.states[state].items.clone() {
            let rhs = &self.store[rule].rhs;
            if rhs.get(pos) == Some(&sym) && pos < rhs.len() {
                kitems.push((rule, self.skip(rule, pos + 1)));
            }
        }
        let mut sorted = kitems.clone();
        sorted.sort_by(|a, b| self.cmp_items(a, b));
        let tcore = CoreKey::Kernel(sorted);
        if let Some(k) = self.cores.get(&tcore) {
            return *k;
        }
        let k = self.states.len();
        self.cores.insert(tcore, k);
        let mut kstate = State { items: kitems, ..Default::default() };
        let mut nk = State::default();
        let mut predicted: IndexMap<Sym, ()> = IndexMap::new();
        // K: edges go straight into self.edges; NK: into a temporary map
        let mut temp_edges: HashMap<(StateId, Option<Sym>), Option<StateId>> = HashMap::new();
        for x in 0..2 {
            let stateno = k + x;
            let mut idx = 0;
            loop {
                let items_len = if x == 0 { kstate.items.len() } else { nk.items.len() };
                if idx >= items_len {
                    break;
                }
                let (rule, pos) = if x == 0 { kstate.items[idx] } else { nk.items[idx] };
                idx += 1;
                let rhs_len = self.store[rule].rhs.len();
                if pos == rhs_len {
                    if x == 0 {
                        kstate.complete.push(rule);
                    } else {
                        nk.complete.push(rule);
                    }
                    continue;
                }
                let next_sym = self.store[rule].rhs[pos];
                let key = (stateno, Some(next_sym));
                if !self.newrules.contains_key(&next_sym) {
                    let edges = if x == 0 { &mut self.edges } else { &mut temp_edges };
                    if let std::collections::hash_map::Entry::Vacant(e) = edges.entry(key) {
                        e.insert(None);
                        if x == 0 {
                            kstate.t.push(next_sym);
                        } else {
                            nk.t.push(next_sym);
                        }
                    }
                } else {
                    let edges = if x == 0 { &mut self.edges } else { &mut temp_edges };
                    edges.insert(key, None);
                    if !predicted.contains_key(&next_sym) {
                        predicted.insert(next_sym, ());
                        for prule in self.newrules[&next_sym].clone() {
                            let ppos = self.skip(prule, 0);
                            nk.items.push((prule, ppos));
                        }
                    }
                }
            }
        }
        // both states exist in the list of states, but NK only counts if it is new
        self.states.push(kstate);
        if nk.items.is_empty() {
            return k;
        }
        let mut names: Vec<Sym> = predicted.keys().copied().collect();
        names.sort_by(|a, b| self.name(*a).cmp(self.name(*b)));
        let tcore = CoreKey::Predicted(names);
        if let Some(existing) = self.cores.get(&tcore).copied() {
            self.edges.insert((k, None), Some(existing));
            return k;
        }
        let nkno = k + 1;
        self.cores.insert(tcore, nkno);
        self.edges.insert((k, None), Some(nkno));
        self.edges.extend(temp_edges);
        self.states.push(nk);
        k
    }

    fn goto(&mut self, state: StateId, sym: Option<Sym>) -> Option<StateId> {
        let key = (state, sym);
        let rv = *self.edges.get(&key)?;
        match rv {
            Some(s) => Some(s),
            None => {
                let s = self.make_state(state, sym.expect("a symbol"));
                self.edges.insert(key, Some(s));
                Some(s)
            }
        }
    }

    /// Prepares the tables after the rules changed.
    fn prepare(&mut self) -> Result<()> {
        if self.ruleschanged {
            self.compute_null()?;
            self.newrules = IndexMap::new();
            self.new2old = HashMap::new();
            self.make_new_rules();
            self.ruleschanged = false;
            self.edges = HashMap::new();
            self.cores = HashMap::new();
            self.states = vec![self.make_state0()];
            let bof = self.sym(BOF);
            self.make_state(0, bof);
        }
        Ok(())
    }
}

/// The state of one parse.
struct Run<'t> {
    tokens: &'t [Node],
    sets: Vec<Vec<Item>>,
    members: Vec<HashSet<Item>>,
    links: HashMap<(Item, usize), Vec<(Ptr, Option<Why>)>>,
}

impl Run<'_> {
    fn add(&mut self, set: usize, item: Item, i: usize, link: Option<(Ptr, Option<Why>)>) -> Result<()> {
        let fresh = self.members[set].insert(item);
        if fresh {
            self.sets[set].push(item);
        }
        if let Some(link) = link {
            if fresh {
                self.links.insert((item, i), vec![link]);
            } else {
                // an item that was added without a link has no list of links in Python
                match self.links.get_mut(&(item, i)) {
                    Some(entry) => entry.push(link),
                    None => return Err(Error::Key(format!("(({}, {}), {})", item.0, item.1, i))),
                }
            }
        }
        Ok(())
    }
}

/// `GenericASTBuilder`: a grammar and the parse function.
pub struct Parser {
    pub grammar: Grammar,
}

impl Parser {
    pub fn new(grammar: Grammar) -> Parser {
        Parser { grammar }
    }

    /// `parse(tokens)`
    pub fn parse(&mut self, tokens: &[Node], hooks: &mut dyn Hooks) -> Result<Node> {
        self.grammar.prepare()?;
        let mut run = Run {
            tokens,
            sets: vec![vec![(1, 0), (2, 0)]],
            members: vec![[(1, 0), (2, 0)].into_iter().collect()],
            links: HashMap::new(),
        };
        let mut i = 0;
        let mut finished = true;
        for k in 0..tokens.len() {
            i = k;
            run.sets.push(Vec::new());
            run.members.push(HashSet::new());
            if run.sets[k].is_empty() {
                finished = false;
                break;
            }
            self.make_set(&mut run, Some(k), k, hooks)?;
        }
        if finished {
            run.sets.push(Vec::new());
            run.members.push(HashSet::new());
            self.make_set(&mut run, None, tokens.len(), hooks)?;
        }
        let final_state = self.final_state(tokens);
        let finalitem = (final_state.unwrap_or(usize::MAX), 0);
        let n = run.sets.len();
        if final_state.is_none() || !run.members[n - 2].contains(&finalitem) {
            if !tokens.is_empty() {
                // sic: `i = min(i, 1)`, so the error is always reported at token 0 or -1
                let i = i.min(1) as isize;
                return Err(hooks.error(Some(tokens), Some(i - 1)));
            }
            return Err(hooks.error(None, None));
        }
        let start = self.grammar.lookup(START).unwrap();
        self.build_tree(&mut run, start, finalitem, n - 2, hooks)
    }

    fn final_state(&mut self, tokens: &[Node]) -> Option<StateId> {
        let start = self.grammar.lookup(START).unwrap();
        if self.grammar.newrules[&start].len() == 2 && tokens.is_empty() {
            return Some(1);
        }
        let id = self.grammar.rules[&start][0];
        let s = self.grammar.store[id].rhs[1];
        self.grammar.goto(1, Some(s))
    }

    fn make_set(&mut self, run: &mut Run, token: Option<usize>, i: usize, hooks: &mut dyn Hooks) -> Result<()> {
        let ttype = token.map(|k| hooks.typestring(&run.tokens[k]));
        let tsym = ttype.as_ref().and_then(|t| self.grammar.lookup(t));
        let mut idx = 0;
        while idx < run.sets[i].len() {
            let item = run.sets[i][idx];
            idx += 1;
            let ptr = (item, i);
            let (state, parent) = item;
            // gotoT, or gotoST for the final set, which never matches
            if ttype.is_some() {
                let k = match tsym {
                    Some(s) => self.grammar.goto(state, Some(s)),
                    None => None,
                };
                if let Some(k) = k {
                    run.add(i + 1, (k, parent), i + 1, Some((ptr, None)))?;
                    if let Some(nk) = self.grammar.goto(k, None) {
                        run.add(i + 1, (nk, i + 1), i + 1, None)?;
                    }
                }
            }
            if parent == i {
                continue;
            }
            for rule in self.grammar.states[state].complete.clone() {
                let lhs = self.grammar.store[rule].lhs;
                if let Some(check) = self.grammar.check_reduce.get(&lhs).copied() {
                    let ast = if check == Check::Ast { Some(self.reduce_ast(run, rule, item, i, hooks)?) } else { None };
                    let r = self.grammar.store[rule].clone();
                    if hooks.reduce_is_invalid(&self.grammar, &r, ast, run.tokens, parent, i)? {
                        continue;
                    }
                }
                let mut p = 0;
                while p < run.sets[parent].len() {
                    let pitem = run.sets[parent][p];
                    p += 1;
                    let (pstate, pparent) = pitem;
                    if let Some(k) = self.grammar.goto(pstate, Some(lhs)) {
                        let why = (item, i, rule);
                        let pptr = (pitem, parent);
                        run.add(i, (k, pparent), i, Some((pptr, Some(why))))?;
                        if let Some(nk) = self.grammar.goto(k, None) {
                            run.add(i, (nk, i), i, None)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn predecessor(&self, run: &Run, key: (Item, usize), causal: Option<Why>) -> Result<Ptr> {
        let links = run.links.get(&key).ok_or_else(|| Self::key_error(key))?;
        for (p, c) in links {
            if *c == causal {
                return Ok(*p);
            }
        }
        // `assert 0`
        Err(Error::Value("AssertionError: ".into()))
    }

    fn key_error(key: (Item, usize)) -> Error {
        Error::Key(format!("(({}, {}), {})", key.0 .0, key.0 .1, key.1))
    }

    fn causal(&self, run: &Run, key: (Item, usize), hooks: &dyn Hooks) -> Result<Option<Why>> {
        let links = run.links.get(&key).ok_or_else(|| Self::key_error(key))?;
        if links.len() == 1 {
            return Ok(links[0].1);
        }
        let mut choices = Vec::new();
        let mut rule2cause = HashMap::new();
        for (_, c) in links {
            // `rule = c[2]` on a link without a cause
            let c = c.ok_or_else(|| Error::Type("'NoneType' object is not subscriptable".into()))?;
            choices.push(c.2);
            rule2cause.insert(c.2, c);
        }
        let rule = self.ambiguity(&choices, hooks)?;
        Ok(rule2cause.get(&rule).copied())
    }

    /// `ambiguity(rules)`
    fn ambiguity(&self, rules: &[RuleId], hooks: &dyn Hooks) -> Result<RuleId> {
        let g = &self.grammar;
        let mut sortlist: Vec<(usize, Rc<str>)> = Vec::new();
        let mut name2index: HashMap<Rc<str>, usize> = HashMap::new();
        for (i, rule) in rules.iter().enumerate() {
            let old = g.new2old[rule];
            let name = g.rule_name.get(&old).cloned().unwrap_or_else(|| Rc::from(""));
            sortlist.push((g.store[*rule].rhs.len(), name.clone()));
            name2index.insert(name, i);
        }
        sortlist.sort();
        let names: Vec<Rc<str>> = sortlist.into_iter().map(|(_, n)| n).collect();
        let chosen = hooks.resolve(&names)?;
        match name2index.get(&chosen) {
            Some(i) => Ok(rules[*i]),
            None => Err(Error::Key(format!("'{}'", chosen))),
        }
    }

    fn call_func(&self, rule: RuleId, attr: Vec<Option<Node>>, hooks: &mut dyn Hooks) -> Result<Node> {
        let old = self.grammar.new2old[&rule];
        if Some(old) == self.grammar.start_rule {
            return attr.into_iter().nth(1).flatten().ok_or_else(|| Error::Index("list index out of range".into()));
        }
        let lhs = self.grammar.name(self.grammar.store[old].lhs).to_string();
        let children = attr
            .into_iter()
            .map(|a| a.ok_or_else(|| Error::NotImplemented("a parse tree node without a child".into())))
            .collect::<Result<Vec<Node>>>()?;
        hooks.nonterminal(&lhs, children)
    }

    fn derive_epsilon(&self, nt: Sym, hooks: &mut dyn Hooks) -> Result<Node> {
        let rules = &self.grammar.newrules[&nt];
        let rule = if rules.len() > 1 { self.ambiguity(rules, hooks)? } else { rules[0] };
        let rhs = self.grammar.store[rule].rhs.clone();
        let mut attr: Vec<Option<Node>> = vec![None; rhs.len()];
        for i in (0..rhs.len()).rev() {
            attr[i] = Some(self.derive_epsilon(rhs[i], hooks)?);
        }
        self.call_func(rule, attr, hooks)
    }

    fn build_tree(&self, run: &mut Run, nt: Sym, item: Item, k: usize, hooks: &mut dyn Hooks) -> Result<Node> {
        struct Frame {
            nt: Sym,
            item: Item,
            k: usize,
            has_parent: bool,
            attr: Vec<Option<Node>>,
            rule: Option<RuleId>,
        }
        let bof = self.grammar.lookup(BOF);
        let mut stack = vec![Frame { nt, item, k, has_parent: false, attr: Vec::new(), rule: None }];
        let mut node = None;
        while let Some(frame) = stack.pop() {
            let Frame { nt, mut item, mut k, has_parent, mut attr, rule } = frame;
            let (state, _) = item;
            let rule = match rule {
                Some(r) => r,
                None => {
                    let choices: Vec<RuleId> = self.grammar.states[state]
                        .complete
                        .iter()
                        .copied()
                        .filter(|r| self.grammar.store[*r].lhs == nt)
                        .collect();
                    if choices.len() == 1 {
                        choices[0]
                    } else {
                        self.ambiguity(&choices, hooks)?
                    }
                }
            };
            let rhs = self.grammar.store[rule].rhs.clone();
            let mut pushed = false;
            let upper = rhs.len() as isize - 1 - attr.len() as isize;
            let mut i = upper;
            while i >= 0 {
                let sym = rhs[i as usize];
                i -= 1;
                if !self.grammar.newrules.contains_key(&sym) {
                    if Some(sym) != bof {
                        attr.push(Some(token_at(run.tokens, k)?));
                        let key = (item, k);
                        let (it, kk) = self.predecessor(run, key, None)?;
                        item = it;
                        k = kk;
                    } else {
                        attr.push(None);
                    }
                    continue;
                }
                if self.grammar.is_nullable_sym(sym) {
                    attr.push(Some(self.derive_epsilon(sym, hooks)?));
                    continue;
                }
                let key = (item, k);
                let why = self.causal(run, key, hooks)?;
                if let Some(why) = why {
                    let (it, kk) = self.predecessor(run, key, Some(why))?;
                    let attr = std::mem::take(&mut attr);
                    stack.push(Frame { nt, item: it, k: kk, has_parent, attr, rule: Some(rule) });
                    stack.push(Frame { nt: sym, item: why.0, k: why.1, has_parent: true, attr: Vec::new(), rule: None });
                    pushed = true;
                    break;
                }
                // without a reason, Python goes on with the next symbol and adds nothing
            }
            if pushed {
                continue;
            }
            attr.reverse();
            let built = self.call_func(rule, attr, hooks)?;
            if has_parent {
                stack.last_mut().expect("a parent").attr.push(Some(built));
                continue;
            }
            node = Some(built);
        }
        node.ok_or_else(|| Error::Value("empty parse".into()))
    }

    /// `reduce_ast(rule, tokens, item, k, sets)`
    fn reduce_ast(&self, run: &mut Run, rule: RuleId, mut item: Item, mut k: usize, hooks: &mut dyn Hooks) -> Result<Vec<Node>> {
        let rhs = self.grammar.store[rule].rhs.clone();
        let bof = self.grammar.lookup(BOF);
        let mut ast: Vec<Option<Node>> = vec![None; rhs.len()];
        for i in (0..rhs.len()).rev() {
            let sym = rhs[i];
            if !self.grammar.newrules.contains_key(&sym) {
                if Some(sym) != bof {
                    ast[i] = Some(token_at(run.tokens, k)?);
                    let (it, kk) = self.predecessor(run, (item, k), None)?;
                    item = it;
                    k = kk;
                }
            } else if self.grammar.is_nullable_sym(sym) {
                ast[i] = Some(self.derive_epsilon(sym, hooks)?);
            } else {
                let key = (item, k);
                let why = self
                    .causal(run, key, hooks)?
                    .ok_or_else(|| Error::Type("'NoneType' object is not subscriptable".into()))?;
                ast[i] = Some(self.build_tree(run, sym, why.0, why.1, hooks)?);
                let (it, kk) = self.predecessor(run, key, Some(why))?;
                item = it;
                k = kk;
            }
        }
        Ok(ast.into_iter().map(|a| a.unwrap_or_else(|| Node::tree("", Vec::new()))).collect())
    }
}

#[cfg(test)]
mod tests {
    //! The expected trees come from `spark_parser.GenericASTBuilder` with the same grammar (two
    //! methods `p_a` and `p_b` with the rules below) and its default `nonterminal`.
    use super::*;
    use crate::decompile::tree::Token;

    struct Plain;

    impl Hooks for Plain {
        fn typestring(&self, token: &Node) -> Rc<str> {
            token.kind()
        }
        fn nonterminal(&mut self, kind: &str, children: Vec<Node>) -> Result<Node> {
            Ok(Node::tree(kind, children))
        }
        fn reduce_is_invalid(&mut self, _: &Grammar, _: &Rule, _: Option<Vec<Node>>, _: &[Node], _: usize, _: usize) -> Result<bool> {
            Ok(false)
        }
        fn error(&mut self, _tokens: Option<&[Node]>, index: Option<isize>) -> Error {
            Error::Value(format!("error at {}", index.map(|i| i.to_string()).unwrap_or("None".into())))
        }
    }

    fn show(n: &Node) -> String {
        if n.is_token() {
            return n.kind().to_string();
        }
        format!("{}({})", n.kind(), n.children().iter().map(show).collect::<Vec<_>>().join(" "))
    }

    fn run(text: &str) -> String {
        let mut g = Grammar::new();
        g.add_rules(
            "
            stmts ::= stmt+
            stmt  ::= expr SEMI
            stmt  ::= opt_pass SEMI
            opt_pass ::= PASS?
            expr  ::= expr PLUS expr
            expr  ::= NUM
            expr  ::= NUM opt_pass
            ",
            "a",
        )
        .unwrap();
        g.add_rules("expr  ::= expr PLUS NUM", "b").unwrap();
        g.augment("stmts").unwrap();
        let tokens: Vec<Node> = text.split_whitespace().map(|k| Node::token(Token::new(k))).collect();
        match Parser::new(g).parse(&tokens, &mut Plain) {
            Ok(t) => show(&t),
            Err(e) => e.message().to_string(),
        }
    }

    #[test]
    fn ambiguous_and_nullable() {
        assert_eq!(
            run("NUM PLUS NUM PLUS NUM SEMI"),
            "stmts(stmt(expr(expr(NUM opt_pass()) PLUS expr(expr(NUM opt_pass()) PLUS expr(NUM opt_pass()))) SEMI))"
        );
        assert_eq!(
            run("SEMI NUM SEMI PASS SEMI"),
            "stmts(stmts(stmts(stmt(opt_pass() SEMI)) stmt(expr(NUM opt_pass()) SEMI)) stmt(opt_pass(PASS) SEMI))"
        );
        assert_eq!(run("NUM NUM"), "error at 0");
        assert_eq!(run(""), "error at None");
    }
}
