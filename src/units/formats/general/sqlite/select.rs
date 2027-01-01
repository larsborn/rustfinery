//! Compilation and execution of SELECT statements: FROM with joins, subqueries, views and common
//! table expressions, WHERE, GROUP BY with aggregates, HAVING, DISTINCT, compound selects, ORDER
//! BY and LIMIT. Rows come in the order in which SQLite would produce them, which depends on the
//! index that its query planner picks; see `plan_table`.

use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::rc::Rc;

use super::btree::Db;
use super::expr::{cmp_affinity, Env, Info, E};
use super::func::{self, AggKind, AggSpec, AggState};
use super::parse::{self, BinOp, CompoundOp, Core, Expr, FromItem, JoinKind, ResultCol, Select};
use super::plan::OrderWish;
use super::schema::{scan, Schema, Table};
use super::value::{apply_affinity, compare_total, Affinity, Collation, Val};
use super::SqlError;

#[derive(Clone, Debug)]
pub struct ColInfo {
    pub name: String,
    pub aff: Affinity,
    pub coll: Collation,
}

/// A FROM item as the name resolution sees it.
#[derive(Clone, Debug)]
pub struct Item {
    pub name: String,
    pub offset: usize,
    pub cols: Vec<ColInfo>,
    /// whether the item has a rowid slot after its columns
    pub rowid: bool,
    /// the column that is an alias of the rowid
    pub rowid_alias: Option<usize>,
    /// columns that a USING clause or a NATURAL join merged into an earlier item
    pub hidden: Vec<bool>,
}

impl Item {
    fn width(&self) -> usize {
        self.cols.len() + self.rowid as usize
    }
}

#[derive(Default)]
pub struct Frame {
    pub items: Vec<Item>,
    pub width: usize,
    pub aliases: Vec<(String, Expr)>,
    pub alias_ok: bool,
    pub in_alias: bool,
    pub alias_name: String,
    pub agg_ok: bool,
    pub aggs: Vec<AggSpec>,
    pub has_agg: bool,
    pub min_ref: usize,
    pub used: Vec<bool>,
}

pub struct OutCol {
    pub name: String,
    /// the name of the column when the query is a subquery in FROM
    pub sub_name: String,
    pub aff: Affinity,
    pub coll: Option<Collation>,
}

pub enum OrderKey {
    Result(usize),
    Expr(E),
}

pub struct OrderSpec {
    pub key: OrderKey,
    pub desc: bool,
    pub nulls_first: Option<bool>,
    pub coll: Collation,
}

pub(super) enum Source {
    Table {
        table: Rc<Table>,
        defaults: Vec<Val>,
        order: Option<Vec<(usize, Collation, bool)>>,
    },
    Query {
        q: Box<Query>,
        correlated: bool,
        cache: RefCell<Option<Rc<Vec<Vec<Val>>>>>,
    },
    /// the current row of a recursive common table expression
    Working(Rc<RefCell<Vec<Vec<Val>>>>),
    Recursive {
        init: Box<Query>,
        step: Box<Query>,
        working: Rc<RefCell<Vec<Vec<Val>>>>,
        all: bool,
        limit: Option<E>,
        offset: Option<E>,
        colls: Vec<Collation>,
    },
}

pub(super) struct FromPlan {
    pub(super) sources: Vec<Source>,
    pub(super) items: Vec<Item>,
    /// for every item: whether it is the right side of a LEFT JOIN, and its ON condition
    pub(super) joins: Vec<(bool, Option<E>)>,
    /// the order of the nested loops
    pub(super) order: Vec<usize>,
    /// a CROSS JOIN keeps the order of the tables
    pub(super) cross: bool,
    /// for every item: a MULTI-INDEX OR (the WHERE term and the order of each branch)
    pub(super) or_plans: Vec<Option<(usize, Vec<Option<Vec<(usize, Collation, bool)>>>)>>,
}

pub struct CoreQ {
    from: Option<FromPlan>,
    /// WHERE terms and the level (FROM item) after which they can be evaluated
    terms: Vec<(usize, E)>,
    results: Vec<E>,
    group: Vec<(E, Collation)>,
    having: Option<E>,
    aggs: Vec<AggSpec>,
    aggregate: bool,
    distinct: bool,
    colls: Vec<Collation>,
    width: usize,
    values: Option<Vec<Vec<E>>>,
    order: Vec<OrderSpec>,
}

pub struct Query {
    cores: Vec<(Option<CompoundOp>, CoreQ)>,
    /// ORDER BY of a compound select, by result column
    order: Vec<OrderSpec>,
    limit: Option<E>,
    offset: Option<E>,
    pub columns: Vec<OutCol>,
    pub first_info: Info,
}

struct CteDef {
    name: String,
    cols: Option<Vec<String>>,
    sel: Select,
    recursive: bool,
    /// while the recursive part of a CTE is compiled: the table of the current row
    working: Option<(Rc<RefCell<Vec<Vec<Val>>>>, Vec<ColInfo>)>,
}

/// Whether the FROM clauses of a select refer to a table name.
fn select_refers(sel: &Select, name: &str) -> bool {
    fn item_refers(item: &FromItem, name: &str) -> bool {
        match item {
            FromItem::Table { schema: None, name: n, .. } => n.eq_ignore_ascii_case(name),
            FromItem::Table { .. } | FromItem::Func { .. } => false,
            FromItem::Subquery { sel, .. } => select_refers(sel, name),
            FromItem::Nested { from, .. } => item_refers(&from.first, name) || from.joins.iter().any(|j| item_refers(&j.item, name)),
        }
    }
    let core_refers = |c: &Core| c.from.as_ref().is_some_and(|f| item_refers(&f.first, name) || f.joins.iter().any(|j| item_refers(&j.item, name)));
    core_refers(&sel.first) || sel.compound.iter().any(|(_, c)| core_refers(c))
}

pub struct Engine<'a> {
    pub data: &'a [u8],
    pub db: Option<Db<'a>>,
    pub schema: Option<Rc<Schema>>,
    pub frames: Vec<Frame>,
    ctes: Vec<CteDef>,
    cache: RefCell<HashMap<String, Rc<Vec<Vec<Val>>>>>,
    pub bad_collation: Option<String>,
}

fn is_rowid_name(name: &str) -> bool {
    ["rowid", "_rowid_", "oid"].iter().any(|n| n.eq_ignore_ascii_case(name))
}

fn ordinal(n: usize) -> String {
    let suffix = match (n % 100, n % 10) {
        (11..=13, _) => "th",
        (_, 1) => "st",
        (_, 2) => "nd",
        (_, 3) => "rd",
        _ => "th",
    };
    format!("{}{}", n, suffix)
}

/// The FROM item slots that an expression refers to; None if it cannot be analyzed.
pub(super) fn referenced_slots(e: &E, out: &mut Vec<usize>) -> bool {
    match e {
        E::Lit(_) => true,
        E::Col(0, s) => {
            out.push(*s);
            true
        }
        E::Col(_, _) => true,
        E::Agg(_) => false,
        E::Neg(x) | E::BitNot(x) | E::Not(x) | E::Cast(x, _) | E::IsNull(x, _) => referenced_slots(x, out),
        E::And(x, y) | E::Or(x, y) | E::Arith(_, x, y) | E::Cmp(_, x, y, _, _) | E::Concat(x, y) => {
            referenced_slots(x, out) && referenced_slots(y, out)
        }
        E::Like { lhs, rhs, escape, .. } => {
            referenced_slots(lhs, out) && referenced_slots(rhs, out) && escape.as_ref().map_or(true, |e| referenced_slots(e, out))
        }
        E::Between { e, lo, hi, .. } => referenced_slots(e, out) && referenced_slots(lo, out) && referenced_slots(hi, out),
        E::In { e, list, .. } => referenced_slots(e, out) && list.iter().all(|x| referenced_slots(x, out)),
        E::Case { base, whens, default } => {
            base.as_ref().map_or(true, |b| referenced_slots(b, out))
                && whens.iter().all(|(w, t, _, _)| referenced_slots(w, out) && referenced_slots(t, out))
                && default.as_ref().map_or(true, |d| referenced_slots(d, out))
        }
        E::Func(_, args, _) | E::Vector(args) => args.iter().all(|x| referenced_slots(x, out)),
        E::InSub { e, correlated, .. } => !*correlated && referenced_slots(e, out),
        E::Exists(_, correlated, _) | E::Sub(_, correlated, _) => !*correlated,
    }
}

fn split_and(e: E, out: &mut Vec<E>) {
    match e {
        E::And(x, y) => {
            split_and(*x, out);
            split_and(*y, out);
        }
        other => out.push(other),
    }
}

impl<'a> Engine<'a> {
    pub fn new(data: &'a [u8]) -> Engine<'a> {
        Engine { data, db: None, schema: None, frames: Vec::new(), ctes: Vec::new(), cache: RefCell::new(HashMap::new()), bad_collation: None }
    }

    /// Opens the database and reads the schema, the first time it is needed.
    pub fn schema(&mut self) -> Result<Rc<Schema>, SqlError> {
        if let Some(s) = &self.schema {
            return Ok(s.clone());
        }
        if self.data.is_empty() {
            let s = Rc::new(Schema::default());
            self.schema = Some(s.clone());
            return Ok(s);
        }
        let db = Db::open(self.data)?;
        super::value::ENCODING.with(|e| e.set(db.encoding));
        let master = Table::master();
        let mut rows = Vec::new();
        scan(&db, &master, &[Val::Null, Val::Null, Val::Null, Val::Null, Val::Null], &mut |row| {
            rows.push(row);
            Ok(true)
        })?;
        let s = Rc::new(Schema::load(&db, &rows)?);
        self.db = Some(db);
        self.schema = Some(s.clone());
        Ok(s)
    }

    // -----------------------------------------------------------------------------------------
    // name resolution
    // -----------------------------------------------------------------------------------------

    fn slot_name(&self, frame: usize, slot: usize) -> Option<String> {
        for item in &self.frames[frame].items {
            if slot >= item.offset && slot < item.offset + item.width() {
                let k = slot - item.offset;
                if k < item.cols.len() {
                    return Some(item.cols[k].name.clone());
                }
                return Some(match item.rowid_alias {
                    Some(a) => item.cols[a].name.clone(),
                    None => "rowid".into(),
                });
            }
        }
        None
    }

    pub fn resolve_column(&mut self, schema: Option<&str>, table: Option<&str>, name: &str, quoted: bool) -> Result<(E, Info), SqlError> {
        let n = self.frames.len();
        for f in (0..n).rev() {
            let mut found: Vec<(usize, Affinity, Collation)> = Vec::new();
            let mut table_matched = false;
            for item in &self.frames[f].items {
                if let Some(t) = table {
                    if !item.name.eq_ignore_ascii_case(t) {
                        continue;
                    }
                    if let Some(s) = schema {
                        if !s.eq_ignore_ascii_case("main") && !s.eq_ignore_ascii_case("temp") {
                            continue;
                        }
                    }
                }
                table_matched = true;
                for (k, c) in item.cols.iter().enumerate() {
                    if c.name.eq_ignore_ascii_case(name) && !(table.is_none() && item.hidden[k]) {
                        found.push((item.offset + k, c.aff, c.coll));
                    }
                }
            }
            let _ = table_matched;
            if found.is_empty() && is_rowid_name(name) {
                for item in &self.frames[f].items {
                    if let Some(t) = table {
                        if !item.name.eq_ignore_ascii_case(t) {
                            continue;
                        }
                    }
                    if item.rowid {
                        found.push((item.offset + item.cols.len(), Affinity::Integer, Collation::Binary));
                    }
                }
            }
            if found.len() > 1 {
                let full = match table {
                    Some(t) => format!("{}.{}", t, name),
                    None => name.to_string(),
                };
                return Err(SqlError::new(format!("ambiguous column name: {}", full)));
            }
            if let Some((slot, aff, coll)) = found.pop() {
                let depth = n - 1 - f;
                self.frames[f].used[slot] = true;
                for g in f + 1..n {
                    if self.frames[g].min_ref > f {
                        self.frames[g].min_ref = f;
                    }
                }
                return Ok((E::Col(depth, slot), Info { aff, coll: Some(coll), explicit: false }));
            }
            // an alias of a result column
            if f == n - 1 && table.is_none() && self.frames[f].alias_ok && !self.frames[f].in_alias {
                if let Some((alias, expr)) = self.frames[f].aliases.iter().find(|(a, _)| a.eq_ignore_ascii_case(name)).cloned() {
                    self.frames[f].in_alias = true;
                    self.frames[f].alias_name = alias;
                    let saved_agg = self.frames[f].agg_ok;
                    let r = self.compile(&expr);
                    self.frames[f].in_alias = false;
                    self.frames[f].agg_ok = saved_agg;
                    return r;
                }
            }
        }
        if table.is_none() {
            if quoted {
                return Ok((E::Lit(Val::text(name)), Info { aff: Affinity::None, coll: None, explicit: false }));
            }
            if name.eq_ignore_ascii_case("true") {
                return Ok((E::Lit(Val::Int(1)), Info { aff: Affinity::None, coll: None, explicit: false }));
            }
            if name.eq_ignore_ascii_case("false") {
                return Ok((E::Lit(Val::Int(0)), Info { aff: Affinity::None, coll: None, explicit: false }));
            }
        }
        Err(SqlError::new(match (schema, table) {
            (Some(s), Some(t)) => format!("no such column: {}.{}.{}", s, t, name),
            (None, Some(t)) => format!("no such column: {}.{}", t, name),
            _ => format!("no such column: {}", name),
        }))
    }

    // -----------------------------------------------------------------------------------------
    // compilation
    // -----------------------------------------------------------------------------------------

    /// Compiles a subquery of an expression; returns whether it refers to an outer query.
    pub fn compile_subquery(&mut self, sel: &Select) -> Result<(Box<Query>, bool), SqlError> {
        let level = self.frames.len();
        let mut min_ref = usize::MAX;
        let q = self.compile_select_tracking(sel, &mut min_ref)?;
        Ok((Box::new(q), min_ref < level))
    }

    fn compile_select_tracking(&mut self, sel: &Select, min_ref: &mut usize) -> Result<Query, SqlError> {
        let level = self.frames.len();
        let q = self.compile_select_inner(sel, min_ref)?;
        let _ = level;
        Ok(q)
    }

    pub fn compile_select(&mut self, sel: &Select) -> Result<Query, SqlError> {
        let mut min_ref = usize::MAX;
        self.compile_select_inner(sel, &mut min_ref)
    }

    fn compile_select_inner(&mut self, sel: &Select, min_ref: &mut usize) -> Result<Query, SqlError> {
        let cte_mark = self.ctes.len();
        for cte in &sel.with {
            self.ctes.push(CteDef { name: cte.name.clone(), cols: cte.cols.clone(), sel: cte.sel.clone(), recursive: true, working: None });
        }
        let result = self.compile_select_body(sel, min_ref);
        self.ctes.truncate(cte_mark);
        result
    }

    fn compile_select_body(&mut self, sel: &Select, min_ref: &mut usize) -> Result<Query, SqlError> {
        let compound = !sel.compound.is_empty();
        let mut cores = Vec::new();
        let limit_hint = match (&sel.limit, compound) {
            (Some(Expr::Lit(Val::Int(l))), false) if *l >= 0 => Some(*l),
            _ => None,
        };
        let (first, columns, first_info, first_results_ast) =
            self.compile_core(&sel.first, if compound { &[] } else { &sel.order }, min_ref, limit_hint)?;
        let ncols = columns.len();
        cores.push((None, first));
        let mut columns = columns;
        for (op, core) in &sel.compound {
            let (c, cols, _, _) = self.compile_core(core, &[], min_ref, None)?;
            if cols.len() != ncols {
                let name = match op {
                    CompoundOp::UnionAll => "UNION ALL",
                    CompoundOp::Union => "UNION",
                    CompoundOp::Intersect => "INTERSECT",
                    CompoundOp::Except => "EXCEPT",
                };
                return Err(SqlError::new(format!("SELECTs to the left and right of {} do not have the same number of result columns", name)));
            }
            for (k, col) in cols.iter().enumerate() {
                if columns[k].aff == Affinity::None {
                    columns[k].aff = col.aff;
                }
                if columns[k].coll.is_none() {
                    columns[k].coll = col.coll;
                }
            }
            cores.push((Some(*op), c));
        }
        let mut order = Vec::new();
        if compound {
            for (i, term) in sel.order.iter().enumerate() {
                let (inner, explicit) = match &term.e {
                    Expr::Collate(x, c) => {
                        (&**x, Some(Collation::by_name(c).ok_or_else(|| SqlError::new(format!("no such collation sequence: {}", c)))?))
                    }
                    x => (x, None),
                };
                let index = match inner {
                    Expr::Lit(Val::Int(k)) => {
                        if *k < 1 || *k as usize > ncols {
                            return Err(SqlError::new(format!("{} ORDER BY term out of range - should be between 1 and {}", ordinal(i + 1), ncols)));
                        }
                        Some(*k as usize - 1)
                    }
                    Expr::Unary(parse::UnOp::Neg, x) if matches!(**x, Expr::Lit(Val::Int(_))) => {
                        return Err(SqlError::new(format!("{} ORDER BY term out of range - should be between 1 and {}", ordinal(i + 1), ncols)));
                    }
                    Expr::Col(None, None, name, _) => columns
                        .iter()
                        .position(|c| c.name.eq_ignore_ascii_case(name))
                        .or_else(|| first_results_ast.iter().position(|e| matches!(e, Some(Expr::Col(_, _, n, _)) if n.eq_ignore_ascii_case(name)))),
                    other => {
                        let text = format!("{:?}", other);
                        first_results_ast.iter().position(|e| e.as_ref().is_some_and(|e| format!("{:?}", e) == text))
                    }
                };
                let Some(index) = index else {
                    return Err(SqlError::new(format!("{} ORDER BY term does not match any column in the result set", ordinal(i + 1))));
                };
                let coll = explicit.or(columns[index].coll).unwrap_or(Collation::Binary);
                order.push(OrderSpec { key: OrderKey::Result(index), desc: term.desc, nulls_first: term.nulls_first, coll });
            }
        }
        let (limit, offset) = {
            self.frames.push(Frame::default());
            let limit = match &sel.limit {
                Some(e) => Some(self.compile(e).map(|x| x.0)),
                None => None,
            };
            let offset = match (&limit, &sel.offset) {
                (Some(Ok(_)), Some(e)) | (None, Some(e)) => Some(self.compile(e).map(|x| x.0)),
                _ => None,
            };
            self.frames.pop();
            (limit.transpose()?, offset.transpose()?)
        };
        Ok(Query { cores, order, limit, offset, columns, first_info })
    }

    /// The columns of a FROM item for a compiled subquery: unique names.
    fn subquery_cols(q: &Query, names: Option<&Vec<String>>, use_sub_names: bool) -> Result<Vec<ColInfo>, SqlError> {
        let mut out: Vec<ColInfo> = Vec::new();
        if let Some(names) = names {
            if names.len() != q.columns.len() {
                return Err(SqlError::new(format!("expected {} columns for view but got {}", names.len(), q.columns.len())));
            }
        }
        for (k, c) in q.columns.iter().enumerate() {
            let mut name = match names {
                Some(n) => n[k].clone(),
                None => {
                    if use_sub_names {
                        c.sub_name.clone()
                    } else {
                        c.name.clone()
                    }
                }
            };
            let mut cnt = 0;
            while out.iter().any(|o| o.name.eq_ignore_ascii_case(&name)) {
                let mut base = name.as_str();
                if let Some(p) = base.rfind(':') {
                    if base[p + 1..].bytes().all(|b| b.is_ascii_digit()) && p > 0 {
                        base = &base[..p];
                    }
                }
                cnt += 1;
                name = format!("{}:{}", base, cnt);
            }
            out.push(ColInfo { name, aff: c.aff, coll: c.coll.unwrap_or(Collation::Binary) });
        }
        Ok(out)
    }

    fn compile_from_item(&mut self, item: &FromItem, offset: usize, sources: &mut Vec<Source>, items: &mut Vec<Item>) -> Result<(), SqlError> {
        match item {
            FromItem::Table { schema: sname, name, alias, .. } => {
                if let Some(s) = sname {
                    let master =
                        ["sqlite_master", "sqlite_schema", "sqlite_temp_master", "sqlite_temp_schema"].iter().any(|m| m.eq_ignore_ascii_case(name));
                    if !s.eq_ignore_ascii_case("main") && !(s.eq_ignore_ascii_case("temp") && master) {
                        self.schema()?;
                        return Err(SqlError::new(format!("no such table: {}.{}", s, name)));
                    }
                }
                // a common table expression
                if sname.is_none() {
                    if let Some(pos) = self.ctes.iter().rposition(|c| c.name.eq_ignore_ascii_case(name)) {
                        if let Some((rows, cols)) = &self.ctes[pos].working {
                            let cols = cols.clone();
                            items.push(Item {
                                name: alias.clone().unwrap_or_else(|| name.clone()),
                                offset,
                                hidden: vec![false; cols.len()],
                                cols,
                                rowid: false,
                                rowid_alias: None,
                            });
                            sources.push(Source::Working(rows.clone()));
                            return Ok(());
                        }
                        let cte_sel = self.ctes[pos].sel.clone();
                        if self.ctes[pos].recursive && select_refers(&cte_sel, name) {
                            return self.compile_recursive(pos, name, alias, offset, sources, items);
                        }
                        let cols = self.ctes[pos].cols.clone();
                        // the CTE cannot see itself (no recursion) nor later CTEs
                        let saved: Vec<CteDef> = self.ctes.drain(pos..).collect();
                        let mut min_ref = usize::MAX;
                        let r = self.compile_select_inner(&cte_sel, &mut min_ref);
                        self.ctes.extend(saved);
                        let q = r?;
                        let correlated = min_ref < self.frames.len();
                        let cols = Self::subquery_cols(&q, cols.as_ref(), true)?;
                        items.push(Item {
                            name: alias.clone().unwrap_or_else(|| name.clone()),
                            offset,
                            hidden: vec![false; cols.len()],
                            cols,
                            rowid: false,
                            rowid_alias: None,
                        });
                        sources.push(Source::Query { q: Box::new(q), correlated, cache: RefCell::new(None) });
                        return Ok(());
                    }
                }
                let schema = self.schema()?;
                let lname = name.to_ascii_lowercase();
                if lname == "sqlite_master" || lname == "sqlite_schema" || lname == "sqlite_temp_master" || lname == "sqlite_temp_schema" {
                    let t = Table::master();
                    let cols = t.columns.iter().map(|c| ColInfo { name: c.name.clone(), aff: c.affinity, coll: c.coll }).collect::<Vec<_>>();
                    items.push(Item {
                        name: alias.clone().unwrap_or_else(|| name.clone()),
                        offset,
                        hidden: vec![false; cols.len()],
                        cols,
                        rowid: true,
                        rowid_alias: None,
                    });
                    let temp = lname.contains("temp");
                    let mut t = t;
                    if temp {
                        t.root = 0;
                    }
                    sources.push(Source::Table { table: Rc::new(t), defaults: vec![Val::Null; 5], order: None });
                    return Ok(());
                }
                if let Some(t) = schema.table(name) {
                    if t.virtual_table {
                        return Err(SqlError::unsupported("virtual tables"));
                    }
                    if t.generated {
                        return Err(SqlError::unsupported("generated columns"));
                    }
                    let cols = t.columns.iter().map(|c| ColInfo { name: c.name.clone(), aff: c.affinity, coll: c.coll }).collect::<Vec<_>>();
                    let defaults = self.defaults(t)?;
                    items.push(Item {
                        name: alias.clone().unwrap_or_else(|| t.name.clone()),
                        offset,
                        hidden: vec![false; cols.len()],
                        cols,
                        rowid: t.has_rowid(),
                        rowid_alias: t.rowid_alias,
                    });
                    sources.push(Source::Table { table: Rc::new(t.clone()), defaults, order: None });
                    return Ok(());
                }
                if let Some(v) = schema.view(name) {
                    let v = v.clone();
                    let saved_frames = std::mem::take(&mut self.frames);
                    let saved_ctes = std::mem::take(&mut self.ctes);
                    let r = self.compile_select(&v.sel);
                    self.frames = saved_frames;
                    self.ctes = saved_ctes;
                    let q = r?;
                    let cols = Self::subquery_cols(&q, v.cols.as_ref(), false)?;
                    items.push(Item {
                        name: alias.clone().unwrap_or_else(|| v.name.clone()),
                        offset,
                        hidden: vec![false; cols.len()],
                        cols,
                        rowid: false,
                        rowid_alias: None,
                    });
                    sources.push(Source::Query { q: Box::new(q), correlated: false, cache: RefCell::new(None) });
                    return Ok(());
                }
                Err(SqlError::new(match sname {
                    Some(s) => format!("no such table: {}.{}", s, name),
                    None => format!("no such table: {}", name),
                }))
            }
            FromItem::Subquery { sel, alias } => {
                let mut min_ref = usize::MAX;
                let q = self.compile_select_inner(sel, &mut min_ref)?;
                let correlated = min_ref < self.frames.len();
                let cols = Self::subquery_cols(&q, None, true)?;
                let name = alias.clone().unwrap_or_else(|| format!("(subquery-{})", items.len() + 1));
                items.push(Item { name, offset, hidden: vec![false; cols.len()], cols, rowid: false, rowid_alias: None });
                sources.push(Source::Query { q: Box::new(q), correlated, cache: RefCell::new(None) });
                Ok(())
            }
            FromItem::Func { .. } => Err(SqlError::unsupported("table-valued functions")),
            FromItem::Nested { from, alias } => {
                if from.joins.is_empty() {
                    let mut inner = from.first.clone();
                    if let Some(a) = alias {
                        match &mut inner {
                            FromItem::Table { alias: al, .. }
                            | FromItem::Subquery { alias: al, .. }
                            | FromItem::Nested { alias: al, .. }
                            | FromItem::Func { alias: al, .. } => *al = Some(a.clone()),
                        }
                    }
                    return self.compile_from_item(&inner, offset, sources, items);
                }
                Err(SqlError::unsupported("parenthesized joins"))
            }
        }
    }

    /// A recursive common table expression: the initial select, and the recursive select that
    /// runs once for every row in the queue.
    fn compile_recursive(
        &mut self,
        pos: usize,
        name: &str,
        alias: &Option<String>,
        offset: usize,
        sources: &mut Vec<Source>,
        items: &mut Vec<Item>,
    ) -> Result<(), SqlError> {
        let cte_sel = self.ctes[pos].sel.clone();
        let cols = self.ctes[pos].cols.clone();
        let Some((op, last)) = cte_sel.compound.last().cloned() else {
            return Err(SqlError::new(format!("circular reference: {}", name)));
        };
        if !matches!(op, CompoundOp::Union | CompoundOp::UnionAll) || !cte_sel.order.is_empty() {
            return Err(SqlError::unsupported("this form of recursive common table expression"));
        }
        let mut init = cte_sel.clone();
        init.compound.pop();
        init.order.clear();
        init.limit = None;
        init.offset = None;
        if select_refers(&init, name) {
            return Err(SqlError::unsupported("several recursive selects"));
        }
        let saved: Vec<CteDef> = self.ctes.drain(pos..).collect();
        let mut min_ref = usize::MAX;
        let r = self.compile_select_inner(&init, &mut min_ref);
        self.ctes.extend(saved);
        let init_q = r?;
        let col_infos = Self::subquery_cols(&init_q, cols.as_ref(), true)?;
        let working = Rc::new(RefCell::new(Vec::new()));
        let step_sel = Select { with: Vec::new(), recursive: false, first: last, compound: Vec::new(), order: Vec::new(), limit: None, offset: None };
        let saved_later: Vec<CteDef> = self.ctes.drain(pos + 1..).collect();
        self.ctes[pos].working = Some((working.clone(), col_infos.clone()));
        let mut min_ref2 = usize::MAX;
        let r = self.compile_select_inner(&step_sel, &mut min_ref2);
        self.ctes[pos].working = None;
        self.ctes.extend(saved_later);
        let step_q = r?;
        if step_q.columns.len() != init_q.columns.len() {
            return Err(SqlError::new(format!(
                "SELECTs to the left and right of {} do not have the same number of result columns",
                if op == CompoundOp::Union { "UNION" } else { "UNION ALL" }
            )));
        }
        self.frames.push(Frame::default());
        let limit = match &cte_sel.limit {
            Some(e) => Some(self.compile(e).map(|x| x.0)),
            None => None,
        };
        let off = match &cte_sel.offset {
            Some(e) => Some(self.compile(e).map(|x| x.0)),
            None => None,
        };
        self.frames.pop();
        let limit = limit.transpose()?;
        let off = off.transpose()?;
        items.push(Item {
            name: alias.clone().unwrap_or_else(|| name.to_string()),
            offset,
            hidden: vec![false; col_infos.len()],
            cols: col_infos,
            rowid: false,
            rowid_alias: None,
        });
        let colls = init_q.columns.iter().map(|c| c.coll.unwrap_or(Collation::Binary)).collect();
        sources.push(Source::Recursive {
            init: Box::new(init_q),
            step: Box::new(step_q),
            working,
            all: op == CompoundOp::UnionAll,
            limit,
            offset: off,
            colls,
        });
        Ok(())
    }

    /// The values of the columns of a table that rows written before the column was added use.
    fn defaults(&mut self, t: &Table) -> Result<Vec<Val>, SqlError> {
        let mut out = Vec::new();
        for c in &t.columns {
            let v = match &c.default {
                None => Val::Null,
                Some(e) => {
                    self.frames.push(Frame::default());
                    let r = self.compile(e);
                    self.frames.pop();
                    match r {
                        Ok((x, _)) => {
                            let env = Env { row: &[], aggs: &[], parent: None };
                            apply_affinity(self.eval(&x, &env)?, c.affinity)
                        }
                        Err(_) => Val::Null,
                    }
                }
            };
            out.push(v);
        }
        Ok(out)
    }

    fn compile_from(&mut self, from: &parse::From) -> Result<(FromPlan, Vec<(usize, Expr)>, Vec<(usize, Vec<(usize, usize)>)>), SqlError> {
        let mut sources = Vec::new();
        let mut items = Vec::new();
        let mut offset = 0;
        self.compile_from_item(&from.first, offset, &mut sources, &mut items)?;
        offset += items[0].width();
        let mut join_kinds = vec![(false, None::<Expr>)];
        let mut using_pairs: Vec<(usize, Vec<(usize, usize)>)> = Vec::new();
        for j in &from.joins {
            if matches!(j.kind, JoinKind::Right | JoinKind::Full) {
                return Err(SqlError::unsupported("RIGHT and FULL joins"));
            }
            let index = items.len();
            self.compile_from_item(&j.item, offset, &mut sources, &mut items)?;
            offset += items[index].width();
            if j.natural && (j.on.is_some() || j.using.is_some()) {
                return Err(SqlError::new("a NATURAL join may not have an ON or USING clause".into()));
            }
            if j.on.is_some() && j.using.is_some() {
                return Err(SqlError::new("cannot have both ON and USING clauses in the same join".into()));
            }
            // USING and NATURAL: the columns that both sides have
            let mut names: Vec<String> = Vec::new();
            if let Some(u) = &j.using {
                for n in u {
                    let left =
                        items[..index].iter().any(|it| it.cols.iter().enumerate().any(|(k, c)| c.name.eq_ignore_ascii_case(n) && !it.hidden[k]));
                    let right = items[index].cols.iter().any(|c| c.name.eq_ignore_ascii_case(n));
                    if !left || !right {
                        return Err(SqlError::new(format!("cannot join using column {} - column not present in both tables", n)));
                    }
                    names.push(n.clone());
                }
            } else if j.natural {
                for c in &items[index].cols {
                    let left = items[..index]
                        .iter()
                        .any(|it| it.cols.iter().enumerate().any(|(k, lc)| lc.name.eq_ignore_ascii_case(&c.name) && !it.hidden[k]));
                    if left {
                        names.push(c.name.clone());
                    }
                }
            }
            let mut pairs = Vec::new();
            for n in &names {
                let mut left_slot = None;
                for it in &items[..index] {
                    if let Some(k) = it.cols.iter().enumerate().position(|(k, c)| c.name.eq_ignore_ascii_case(n) && !it.hidden[k]) {
                        left_slot = Some(it.offset + k);
                        break;
                    }
                }
                let rk = items[index].cols.iter().position(|c| c.name.eq_ignore_ascii_case(n)).unwrap();
                items[index].hidden[rk] = true;
                pairs.push((left_slot.unwrap(), items[index].offset + rk));
            }
            using_pairs.push((index, pairs));
            join_kinds.push((j.kind == JoinKind::Left, j.on.clone()));
        }
        let ons: Vec<(usize, Expr)> = join_kinds.iter().enumerate().filter_map(|(k, (_, on))| on.clone().map(|e| (k, e))).collect();
        let joins: Vec<(bool, Option<E>)> = join_kinds.into_iter().map(|(left, _)| (left, None)).collect();
        let order = (0..joins.len()).collect();
        let cross = from.joins.iter().any(|j| j.kind == JoinKind::Cross);
        let or_plans = (0..joins.len()).map(|_| None).collect();
        Ok((FromPlan { sources, items, joins, order, cross, or_plans }, ons, using_pairs))
    }

    /// Compiles one SELECT (or VALUES); returns it, its result columns, the information about its
    /// first result column, and the expressions of its result columns.
    fn compile_core(
        &mut self,
        core: &Core,
        order: &[parse::OrderTerm],
        min_ref: &mut usize,
        limit_hint: Option<i64>,
    ) -> Result<(CoreQ, Vec<OutCol>, Info, Vec<Option<Expr>>), SqlError> {
        if let Some(rows) = &core.values {
            self.frames.push(Frame { min_ref: usize::MAX, ..Frame::default() });
            let mut out_rows = Vec::new();
            let mut first_info = Info { aff: Affinity::None, coll: None, explicit: false };
            let n = rows[0].len();
            let result = (|| -> Result<(), SqlError> {
                for (r, row) in rows.iter().enumerate() {
                    if row.len() != n {
                        return Err(SqlError::new("all VALUES must have the same number of terms".into()));
                    }
                    let mut cr = Vec::new();
                    for (k, e) in row.iter().enumerate() {
                        let (x, info) = self.compile(e)?;
                        if r == 0 && k == 0 {
                            first_info = info;
                        }
                        cr.push(x);
                    }
                    out_rows.push(cr);
                }
                Ok(())
            })();
            let frame = self.frames.pop().unwrap();
            *min_ref = (*min_ref).min(frame.min_ref);
            result?;
            let columns: Vec<OutCol> = (0..n)
                .map(|k| OutCol { name: format!("column{}", k + 1), sub_name: format!("column{}", k + 1), aff: Affinity::None, coll: None })
                .collect();
            let mut core_q = CoreQ {
                from: None,
                terms: Vec::new(),
                results: Vec::new(),
                group: Vec::new(),
                having: None,
                aggs: Vec::new(),
                aggregate: false,
                distinct: false,
                colls: vec![Collation::Binary; n],
                width: 0,
                values: Some(out_rows),
                order: Vec::new(),
            };
            // ORDER BY on a VALUES clause refers to result columns
            for term in order {
                let idx = match &term.e {
                    Expr::Lit(Val::Int(k)) if *k >= 1 && (*k as usize) <= n => *k as usize - 1,
                    Expr::Col(None, None, name, _) => match columns.iter().position(|c| c.name.eq_ignore_ascii_case(name)) {
                        Some(p) => p,
                        None => return Err(SqlError::new(format!("no such column: {}", name))),
                    },
                    _ => return Err(SqlError::unsupported("ORDER BY on VALUES")),
                };
                core_q.order.push(OrderSpec { key: OrderKey::Result(idx), desc: term.desc, nulls_first: term.nulls_first, coll: Collation::Binary });
            }
            return Ok((core_q, columns, first_info, vec![None; n]));
        }
        if core.window {
            return Err(SqlError::unsupported("window functions"));
        }
        // FROM first; its subqueries are compiled before this query's frame exists
        let mut from_plan = None;
        let mut ons = Vec::new();
        let mut using_pairs = Vec::new();
        if let Some(from) = &core.from {
            let (fp, o, u) = self.compile_from(from)?;
            from_plan = Some(fp);
            ons = o;
            using_pairs = u;
        }
        let items = from_plan.as_ref().map(|f| f.items.clone()).unwrap_or_default();
        let width: usize = items.iter().map(|i| i.width()).sum();
        let aliases: Vec<(String, Expr)> = core
            .cols
            .iter()
            .filter_map(|c| match c {
                ResultCol::Expr(e, Some(a), _) => Some((a.clone(), e.clone())),
                _ => None,
            })
            .collect();
        self.frames.push(Frame {
            items,
            width,
            aliases,
            alias_ok: false,
            agg_ok: true,
            min_ref: usize::MAX,
            used: vec![false; width],
            ..Frame::default()
        });
        let r = self.compile_core_body(core, order, from_plan, ons, using_pairs);
        let frame = self.frames.pop().unwrap();
        *min_ref = (*min_ref).min(frame.min_ref);
        let (mut cq, cols, info, asts) = r?;
        cq.aggs = frame.aggs;
        cq.aggregate = cq.aggregate || frame.has_agg;
        if let Some(mut fp) = cq.from.take() {
            let wish = order_wish(&cq, &fp, limit_hint);
            self.plan(&mut fp, &mut cq.terms, &frame.used, wish);
            cq.from = Some(fp);
        }
        Ok((cq, cols, info, asts))
    }

    #[allow(clippy::type_complexity)]
    fn compile_core_body(
        &mut self,
        core: &Core,
        order: &[parse::OrderTerm],
        mut from_plan: Option<FromPlan>,
        ons: Vec<(usize, Expr)>,
        using_pairs: Vec<(usize, Vec<(usize, usize)>)>,
    ) -> Result<(CoreQ, Vec<OutCol>, Info, Vec<Option<Expr>>), SqlError> {
        let f = self.frames.len() - 1;
        // result columns
        let mut results = Vec::new();
        let mut columns = Vec::new();
        let mut asts: Vec<Option<Expr>> = Vec::new();
        let mut first_info = Info { aff: Affinity::None, coll: None, explicit: false };
        for rc in &core.cols {
            match rc {
                ResultCol::Star | ResultCol::TableStar(_) => {
                    let items = self.frames[f].items.clone();
                    if items.is_empty() {
                        return Err(SqlError::new("no tables specified".into()));
                    }
                    let mut any = false;
                    for item in &items {
                        if let ResultCol::TableStar(t) = rc {
                            if !item.name.eq_ignore_ascii_case(t) {
                                continue;
                            }
                        }
                        any = true;
                        for (k, c) in item.cols.iter().enumerate() {
                            if matches!(rc, ResultCol::Star) && item.hidden[k] {
                                continue;
                            }
                            let slot = item.offset + k;
                            self.frames[f].used[slot] = true;
                            if results.is_empty() {
                                first_info = Info { aff: c.aff, coll: Some(c.coll), explicit: false };
                            }
                            results.push(E::Col(0, slot));
                            columns.push(OutCol { name: c.name.clone(), sub_name: c.name.clone(), aff: c.aff, coll: Some(c.coll) });
                            asts.push(Some(Expr::Col(None, Some(item.name.clone()), c.name.clone(), false)));
                        }
                    }
                    if !any {
                        if let ResultCol::TableStar(t) = rc {
                            return Err(SqlError::new(format!("no such table: {}", t)));
                        }
                    }
                }
                ResultCol::Expr(e, alias, span) => {
                    let (x, info) = self.compile(e)?;
                    let source_name = match (&x, e) {
                        (E::Col(0, slot), Expr::Col(..)) => self.slot_name(f, *slot),
                        _ => None,
                    };
                    let name = alias.clone().or_else(|| source_name.clone()).unwrap_or_else(|| span.clone());
                    let sub_name = match alias {
                        Some(a) => a.clone(),
                        None => match e {
                            Expr::Col(_, _, n, _) => n.clone(),
                            _ => span.clone(),
                        },
                    };
                    if results.is_empty() {
                        first_info = info;
                    }
                    results.push(x);
                    columns.push(OutCol { name, sub_name, aff: info.aff, coll: info.coll });
                    asts.push(Some(e.clone()));
                }
            }
        }
        let had_agg_in_results = self.frames[f].has_agg;
        // WHERE, with the ON clauses and USING conditions of inner joins
        self.frames[f].agg_ok = false;
        self.frames[f].alias_ok = true;
        let mut conj: Vec<E> = Vec::new();
        if let Some(w) = &core.where_ {
            let (x, _) = self.compile(w)?;
            split_and(x, &mut conj);
        }
        let mut join_conds: Vec<Vec<E>> = Vec::new();
        if let Some(fp) = &from_plan {
            join_conds = (0..fp.items.len()).map(|_| Vec::new()).collect();
            for (index, pairs) in &using_pairs {
                for (l, r) in pairs {
                    let li = self.frames[f]
                        .items
                        .iter()
                        .find(|it| *l >= it.offset && *l < it.offset + it.width())
                        .map(|it| it.cols[l - it.offset].clone())
                        .unwrap();
                    let ri = self.frames[f]
                        .items
                        .iter()
                        .find(|it| *r >= it.offset && *r < it.offset + it.width())
                        .map(|it| it.cols[r - it.offset].clone())
                        .unwrap();
                    self.frames[f].used[*l] = true;
                    self.frames[f].used[*r] = true;
                    let aff = cmp_affinity(li.aff, ri.aff);
                    join_conds[*index].push(E::Cmp(BinOp::Eq, Box::new(E::Col(0, *l)), Box::new(E::Col(0, *r)), aff, li.coll));
                }
            }
            for (index, on) in &ons {
                let (x, _) = self.compile(on)?;
                let mut parts = Vec::new();
                split_and(x, &mut parts);
                join_conds[*index].extend(parts);
            }
        }
        // GROUP BY
        let mut group = Vec::new();
        let saved_has_agg = self.frames[f].has_agg;
        self.frames[f].agg_ok = true;
        for (i, g) in core.group.iter().enumerate() {
            let (inner, explicit) = match g {
                Expr::Collate(x, c) => {
                    (&**x, Some(Collation::by_name(c).ok_or_else(|| SqlError::new(format!("no such collation sequence: {}", c)))?))
                }
                x => (x, None),
            };
            let (x, info) = match inner {
                Expr::Lit(Val::Int(k)) => {
                    if *k < 1 || *k as usize > results.len() {
                        return Err(SqlError::new(format!(
                            "{} GROUP BY term out of range - should be between 1 and {}",
                            ordinal(i + 1),
                            results.len()
                        )));
                    }
                    let e = core_result_expr(&core.cols, *k as usize - 1);
                    match e {
                        Some(e) => self.compile(&e)?,
                        None => (
                            self.copy_result(&results[*k as usize - 1]),
                            Info { aff: columns[*k as usize - 1].aff, coll: columns[*k as usize - 1].coll, explicit: false },
                        ),
                    }
                }
                other => {
                    let (x, info) = self.compile(other)?;
                    if matches_agg(&x) {
                        return Err(SqlError::new("aggregate functions are not allowed in the GROUP BY clause".into()));
                    }
                    (x, info)
                }
            };
            group.push((x, explicit.or(info.coll).unwrap_or(Collation::Binary)));
        }
        self.frames[f].has_agg = saved_has_agg || self.frames[f].has_agg;
        // HAVING
        self.frames[f].agg_ok = true;
        let having = match &core.having {
            Some(h) => Some(self.compile(h)?.0),
            None => None,
        };
        // ORDER BY
        let mut order_specs = Vec::new();
        for (i, term) in order.iter().enumerate() {
            let (inner, explicit) = match &term.e {
                Expr::Collate(x, c) => {
                    (&**x, Some(Collation::by_name(c).ok_or_else(|| SqlError::new(format!("no such collation sequence: {}", c)))?))
                }
                x => (x, None),
            };
            let by_alias = match inner {
                Expr::Col(None, None, name, _) => core.cols.iter().enumerate().find_map(|(k, c)| match c {
                    ResultCol::Expr(_, Some(a), _) if a.eq_ignore_ascii_case(name) => Some(result_index(&core.cols, k, &self.frames[f].items)),
                    _ => None,
                }),
                _ => None,
            };
            let spec = if let Some(k) = by_alias {
                OrderSpec {
                    key: OrderKey::Result(k),
                    desc: term.desc,
                    nulls_first: term.nulls_first,
                    coll: explicit.or(columns[k].coll).unwrap_or(Collation::Binary),
                }
            } else if let Expr::Lit(Val::Int(k)) = inner {
                if *k < 1 || *k as usize > results.len() {
                    return Err(SqlError::new(format!("{} ORDER BY term out of range - should be between 1 and {}", ordinal(i + 1), results.len())));
                }
                let k = *k as usize - 1;
                OrderSpec {
                    key: OrderKey::Result(k),
                    desc: term.desc,
                    nulls_first: term.nulls_first,
                    coll: explicit.or(columns[k].coll).unwrap_or(Collation::Binary),
                }
            } else if matches!(inner, Expr::Unary(parse::UnOp::Neg, x) if matches!(**x, Expr::Lit(Val::Int(_)))) {
                return Err(SqlError::new(format!("{} ORDER BY term out of range - should be between 1 and {}", ordinal(i + 1), results.len())));
            } else {
                let (x, info) = self.compile(inner)?;
                OrderSpec {
                    key: OrderKey::Expr(x),
                    desc: term.desc,
                    nulls_first: term.nulls_first,
                    coll: explicit.or(info.coll).unwrap_or(Collation::Binary),
                }
            };
            order_specs.push(spec);
        }
        let aggregate = !core.group.is_empty() || self.frames[f].has_agg;
        if core.having.is_some() && !aggregate {
            return Err(SqlError::new("HAVING clause on a non-aggregate query".into()));
        }
        let _ = had_agg_in_results;
        // place the WHERE terms
        let mut terms = Vec::new();
        let nitems = from_plan.as_ref().map(|p| p.items.len()).unwrap_or(0);
        let item_of = |slot: usize, items: &[Item]| items.iter().position(|it| slot >= it.offset && slot < it.offset + it.width()).unwrap_or(0);
        let items = self.frames[f].items.clone();
        let left_joined: Vec<bool> = from_plan.as_ref().map(|p| p.joins.iter().map(|j| j.0).collect()).unwrap_or_default();
        for c in conj {
            let mut slots = Vec::new();
            let level = if nitems == 0 {
                0
            } else if referenced_slots(&c, &mut slots) {
                let lvl = slots.iter().map(|s| item_of(*s, &items)).max().unwrap_or(0);
                // a term on the right side of a LEFT JOIN waits until the row exists
                let _ = &left_joined;
                lvl
            } else {
                nitems - 1
            };
            terms.push((level, c));
        }
        if let Some(fp) = &mut from_plan {
            for (index, conds) in join_conds.into_iter().enumerate() {
                if conds.is_empty() {
                    continue;
                }
                if fp.joins[index].0 {
                    // the ON clause of a LEFT JOIN decides whether a row matches
                    let mut acc: Option<E> = None;
                    for c in conds {
                        acc = Some(match acc {
                            None => c,
                            Some(p) => E::And(Box::new(p), Box::new(c)),
                        });
                    }
                    fp.joins[index].1 = acc;
                } else {
                    for c in conds {
                        let mut slots = Vec::new();
                        let level = if referenced_slots(&c, &mut slots) {
                            slots.iter().map(|s| item_of(*s, &items)).max().unwrap_or(0).max(index)
                        } else {
                            nitems - 1
                        };
                        terms.push((level, c));
                    }
                }
            }
        }
        let colls = columns.iter().map(|c| c.coll.unwrap_or(Collation::Binary)).collect();
        let width = self.frames[f].width;
        let cq = CoreQ {
            from: from_plan,
            terms,
            results,
            group,
            having,
            aggs: Vec::new(),
            aggregate,
            distinct: core.distinct,
            colls,
            width,
            values: None,
            order: order_specs,
        };
        Ok((cq, columns, first_info, asts))
    }

    fn copy_result(&self, e: &E) -> E {
        match e {
            E::Col(d, s) => E::Col(*d, *s),
            E::Lit(v) => E::Lit(v.clone()),
            _ => E::Lit(Val::Null),
        }
    }

    // -----------------------------------------------------------------------------------------
    // execution
    // -----------------------------------------------------------------------------------------

    /// All rows of a table (with the rowid last), in the order of the chosen index.
    fn table_rows(&self, table: &Table, defaults: &[Val], order: &Option<Vec<(usize, Collation, bool)>>) -> Result<Rc<Vec<Vec<Val>>>, SqlError> {
        let key = format!("{}#{}#{:?}", table.name, table.root, order.as_ref().map(|o| o.iter().map(|(c, _, d)| (*c, *d)).collect::<Vec<_>>()));
        if let Some(rows) = self.cache.borrow().get(&key) {
            return Ok(rows.clone());
        }
        let mut rows = Vec::new();
        if table.root != 0 {
            let db = self.db.as_ref().expect("the database is open");
            scan(db, table, defaults, &mut |row| {
                rows.push(row);
                Ok(true)
            })?;
        }
        if let Some(keys) = order {
            rows.sort_by(|a, b| {
                for (c, coll, desc) in keys {
                    let o = compare_total(&a[*c], &b[*c], *coll);
                    if o != Ordering::Equal {
                        return if *desc { o.reverse() } else { o };
                    }
                }
                Ordering::Equal
            });
        }
        let rows = Rc::new(rows);
        self.cache.borrow_mut().insert(key, rows.clone());
        Ok(rows)
    }

    fn source_rows(&self, src: &Source, parent: Option<&Env>) -> Result<Rc<Vec<Vec<Val>>>, SqlError> {
        match src {
            Source::Table { table, defaults, order } => self.table_rows(table, defaults, order),
            Source::Working(rows) => Ok(Rc::new(rows.borrow().clone())),
            Source::Recursive { init, step, working, all, limit, offset, colls } => {
                let limit = self.limit_value(limit, parent)?.filter(|l| *l >= 0);
                let mut skip = self.limit_value(offset, parent)?.unwrap_or(0).max(0);
                let mut queue: std::collections::VecDeque<Vec<Val>> = std::collections::VecDeque::new();
                let mut seen: Vec<Vec<Val>> = Vec::new();
                let mut out = Vec::new();
                let push = |row: Vec<Val>, queue: &mut std::collections::VecDeque<Vec<Val>>, seen: &mut Vec<Vec<Val>>| {
                    if !*all {
                        if seen.iter().any(|s| rows_equal(s, &row, colls)) {
                            return;
                        }
                        seen.push(row.clone());
                    }
                    queue.push_back(row);
                };
                let mut first = Vec::new();
                self.run_query(init, parent, &mut |row| {
                    first.push(row);
                    Ok(true)
                })?;
                for row in first {
                    push(row, &mut queue, &mut seen);
                }
                if limit == Some(0) {
                    return Ok(Rc::new(out));
                }
                while let Some(row) = queue.pop_front() {
                    if skip > 0 {
                        skip -= 1;
                    } else {
                        out.push(row.clone());
                        if limit.is_some_and(|l| out.len() as i64 >= l) {
                            break;
                        }
                    }
                    if out.len() > 10_000_000 {
                        return Err(SqlError::unsupported("recursive queries this large"));
                    }
                    *working.borrow_mut() = vec![row];
                    let mut next = Vec::new();
                    self.run_query(step, parent, &mut |r| {
                        next.push(r);
                        Ok(true)
                    })?;
                    for r in next {
                        push(r, &mut queue, &mut seen);
                    }
                }
                Ok(Rc::new(out))
            }
            Source::Query { q, correlated, cache } => {
                if !*correlated {
                    if let Some(rows) = &*cache.borrow() {
                        return Ok(rows.clone());
                    }
                }
                let mut rows = Vec::new();
                self.run_query(q, parent, &mut |row| {
                    rows.push(row);
                    Ok(true)
                })?;
                let rows = Rc::new(rows);
                if !*correlated {
                    *cache.borrow_mut() = Some(rows.clone());
                }
                Ok(rows)
            }
        }
    }

    /// The nested loops over the FROM items; `emit` gets every joined row that passes the WHERE
    /// terms and returns false to stop.
    #[allow(clippy::too_many_arguments)]
    fn join_loop(
        &self,
        core: &CoreQ,
        fp: &FromPlan,
        p: usize,
        row: &mut Vec<Val>,
        parent: Option<&Env>,
        emit: &mut dyn FnMut(&[Val]) -> Result<bool, SqlError>,
    ) -> Result<bool, SqlError> {
        let k = fp.order[p];
        let item = &fp.items[k];
        let last = p + 1 == fp.items.len();
        let (left, on) = (&fp.joins[k].0, &fp.joins[k].1);
        let mut matched = false;
        let mut visit = |this: &Self, r: &[Val], row: &mut Vec<Val>, matched: &mut bool| -> Result<bool, SqlError> {
            row[item.offset..item.offset + item.width()].clone_from_slice(&r[..item.width()]);
            if let Some(on) = on {
                let env = Env { row, aggs: &[], parent };
                if this.eval(on, &env)?.truth() != Some(true) {
                    return Ok(true);
                }
            }
            *matched = true;
            for (lvl, t) in &core.terms {
                if *lvl == p {
                    let env = Env { row, aggs: &[], parent };
                    if this.eval(t, &env)?.truth() != Some(true) {
                        return Ok(true);
                    }
                }
            }
            if last {
                emit(row)
            } else {
                this.join_loop(core, fp, p + 1, row, parent, emit)
            }
        };
        let src = &fp.sources[k];
        if let (Some((ti, orders)), Source::Table { table, defaults, .. }) = (&fp.or_plans[k], src) {
            // MULTI-INDEX OR: the rows of each branch in the order of its index, each row once
            let base = self.table_rows(table, defaults, &None)?;
            let mut branches = Vec::new();
            collect_or(&core.terms[*ti].1, &mut branches);
            let mut seen = vec![false; base.len()];
            let mut ordered: Vec<usize> = Vec::new();
            let mut probe = row.clone();
            for (b, keys) in branches.iter().zip(orders) {
                let mut hits: Vec<usize> = Vec::new();
                for (i, r) in base.iter().enumerate() {
                    if seen[i] {
                        continue;
                    }
                    probe[item.offset..item.offset + item.width()].clone_from_slice(&r[..item.width()]);
                    let env = Env { row: &probe, aggs: &[], parent };
                    if self.eval(b, &env)?.truth() == Some(true) {
                        hits.push(i);
                    }
                }
                if let Some(keys) = keys {
                    hits.sort_by(|x, y| {
                        for (c, coll, desc) in keys {
                            let o = compare_total(&base[*x][*c], &base[*y][*c], *coll);
                            if o != Ordering::Equal {
                                return if *desc { o.reverse() } else { o };
                            }
                        }
                        Ordering::Equal
                    });
                }
                for i in hits {
                    seen[i] = true;
                    ordered.push(i);
                }
            }
            for i in ordered {
                if !visit(self, &base[i], row, &mut matched)? {
                    return Ok(false);
                }
            }
            if *left && !matched {
                return Err(SqlError::unsupported("MULTI-INDEX OR in a LEFT JOIN"));
            }
            return Ok(true);
        }
        let lazy = p == 0 && matches!(src, Source::Table { order: None, .. });
        if lazy {
            if let Source::Table { table, defaults, .. } = src {
                if table.root != 0 {
                    let db = self.db.as_ref().expect("the database is open");
                    let mut stop_err: Option<SqlError> = None;
                    let mut stopped = false;
                    scan(db, table, defaults, &mut |r| match visit(self, &r, row, &mut matched) {
                        Ok(true) => Ok(true),
                        Ok(false) => {
                            stopped = true;
                            Ok(false)
                        }
                        Err(e) => {
                            stop_err = Some(e);
                            Ok(false)
                        }
                    })?;
                    if let Some(e) = stop_err {
                        return Err(e);
                    }
                    if stopped {
                        return Ok(false);
                    }
                }
            }
        } else {
            let rows = self.source_rows(src, parent)?;
            for r in rows.iter() {
                if !visit(self, r, row, &mut matched)? {
                    return Ok(false);
                }
            }
        }
        if *left && !matched {
            for v in row[item.offset..item.offset + item.width()].iter_mut() {
                *v = Val::Null;
            }
            for (lvl, t) in &core.terms {
                if *lvl == p {
                    let env = Env { row, aggs: &[], parent };
                    if self.eval(t, &env)?.truth() != Some(true) {
                        return Ok(true);
                    }
                }
            }
            return if last { emit(row) } else { self.join_loop(core, fp, p + 1, row, parent, emit) };
        }
        Ok(true)
    }

    /// Produces the rows that pass FROM and WHERE.
    fn core_rows(&self, core: &CoreQ, parent: Option<&Env>, emit: &mut dyn FnMut(&[Val]) -> Result<bool, SqlError>) -> Result<(), SqlError> {
        match &core.from {
            None => {
                let row: Vec<Val> = Vec::new();
                for (_, t) in &core.terms {
                    let env = Env { row: &row, aggs: &[], parent };
                    if self.eval(t, &env)?.truth() != Some(true) {
                        return Ok(());
                    }
                }
                emit(&row)?;
            }
            Some(fp) => {
                let mut row = vec![Val::Null; core.width];
                self.join_loop(core, fp, 0, &mut row, parent, emit)?;
            }
        }
        Ok(())
    }

    fn order_keys(&self, core: &CoreQ, env: &Env, out: &[Val]) -> Result<Vec<Val>, SqlError> {
        let mut keys = Vec::new();
        for spec in &core.order {
            keys.push(match &spec.key {
                OrderKey::Result(k) => out[*k].clone(),
                OrderKey::Expr(e) => self.eval(e, env)?,
            });
        }
        Ok(keys)
    }

    /// Runs one SELECT core; `emit` gets the result row and the ORDER BY keys.
    fn run_core(
        &self,
        core: &CoreQ,
        parent: Option<&Env>,
        emit: &mut dyn FnMut(Vec<Val>, Vec<Val>) -> Result<bool, SqlError>,
    ) -> Result<(), SqlError> {
        self.run_core_gated(core, parent, None, emit)
    }

    /// With `gate`, the query has ORDER BY and LIMIT: like SQLite's sorter with a limit, a row
    /// whose key would not make it into the first `gate` rows is dropped before its other
    /// result columns are computed.
    fn run_core_gated(
        &self,
        core: &CoreQ,
        parent: Option<&Env>,
        gate: Option<usize>,
        emit: &mut dyn FnMut(Vec<Val>, Vec<Val>) -> Result<bool, SqlError>,
    ) -> Result<(), SqlError> {
        if let (Some(cap), false, false, None) = (gate, core.aggregate, core.distinct, &core.values) {
            let mut kept: Vec<Vec<Val>> = Vec::new();
            let mut stop_err = None;
            let cmp = |a: &[Val], b: &[Val]| -> Ordering {
                for (i, spec) in core.order.iter().enumerate() {
                    let o = order_cmp(&a[i], &b[i], spec.desc, spec.nulls_first, spec.coll);
                    if o != Ordering::Equal {
                        return o;
                    }
                }
                Ordering::Equal
            };
            self.core_rows(core, parent, &mut |row| {
                let env = Env { row, aggs: &[], parent };
                let r = (|| -> Result<Option<(Vec<Val>, Vec<Val>)>, SqlError> {
                    let mut out: Vec<Option<Val>> = vec![None; core.results.len()];
                    let mut keys = Vec::with_capacity(core.order.len());
                    for spec in &core.order {
                        keys.push(match &spec.key {
                            OrderKey::Result(k) => {
                                if out[*k].is_none() {
                                    out[*k] = Some(self.eval(&core.results[*k], &env)?);
                                }
                                out[*k].clone().unwrap()
                            }
                            OrderKey::Expr(e) => self.eval(e, &env)?,
                        });
                    }
                    if kept.len() >= cap && kept.last().is_some_and(|m| cmp(&keys, m) != Ordering::Less) {
                        return Ok(None);
                    }
                    let at = kept.partition_point(|k| cmp(k, &keys) != Ordering::Greater);
                    kept.insert(at, keys.clone());
                    kept.truncate(cap);
                    let mut full = Vec::with_capacity(out.len());
                    for (k, v) in out.into_iter().enumerate() {
                        full.push(match v {
                            Some(v) => v,
                            None => self.eval(&core.results[k], &env)?,
                        });
                    }
                    Ok(Some((full, keys)))
                })();
                match r {
                    Ok(None) => Ok(true),
                    Ok(Some((out, keys))) => emit(out, keys),
                    Err(e) => {
                        stop_err = Some(e);
                        Ok(false)
                    }
                }
            })?;
            if let Some(e) = stop_err {
                return Err(e);
            }
            return Ok(());
        }
        if let Some(rows) = &core.values {
            let env = Env { row: &[], aggs: &[], parent };
            for r in rows {
                let mut out = Vec::new();
                for e in r {
                    out.push(self.eval(e, &env)?);
                }
                let keys = self.order_keys(core, &env, &out)?;
                if !emit(out, keys)? {
                    break;
                }
            }
            return Ok(());
        }
        if !core.aggregate {
            let mut seen: Vec<Vec<Val>> = Vec::new();
            let mut stop_err = None;
            self.core_rows(core, parent, &mut |row| {
                let env = Env { row, aggs: &[], parent };
                let mut out = Vec::with_capacity(core.results.len());
                for e in &core.results {
                    match self.eval(e, &env) {
                        Ok(v) => out.push(v),
                        Err(err) => {
                            stop_err = Some(err);
                            return Ok(false);
                        }
                    }
                }
                if core.distinct {
                    if seen.iter().any(|s| rows_equal(s, &out, &core.colls)) {
                        return Ok(true);
                    }
                    seen.push(out.clone());
                }
                let keys = match self.order_keys(core, &env, &out) {
                    Ok(k) => k,
                    Err(err) => {
                        stop_err = Some(err);
                        return Ok(false);
                    }
                };
                emit(out, keys)
            })?;
            if let Some(e) = stop_err {
                return Err(e);
            }
            return Ok(());
        }
        // aggregate queries: collect the rows, group them, and compute the aggregates
        let mut rows: Vec<(Vec<Val>, Vec<Val>)> = Vec::new();
        let mut err = None;
        self.core_rows(core, parent, &mut |row| {
            let env = Env { row, aggs: &[], parent };
            let mut key = Vec::with_capacity(core.group.len());
            for (g, _) in &core.group {
                match self.eval(g, &env) {
                    Ok(v) => key.push(v),
                    Err(e) => {
                        err = Some(e);
                        return Ok(false);
                    }
                }
            }
            rows.push((key, row.to_vec()));
            Ok(true)
        })?;
        if let Some(e) = err {
            return Err(e);
        }
        if !core.group.is_empty() {
            rows.sort_by(|a, b| {
                for (i, (_, coll)) in core.group.iter().enumerate() {
                    let o = compare_total(&a.0[i], &b.0[i], *coll);
                    if o != Ordering::Equal {
                        return o;
                    }
                }
                Ordering::Equal
            });
        }
        let mut groups: Vec<(usize, usize)> = Vec::new();
        if core.group.is_empty() {
            groups.push((0, rows.len()));
        } else {
            let mut start = 0;
            for i in 1..=rows.len() {
                if i == rows.len()
                    || core.group.iter().enumerate().any(|(g, (_, coll))| compare_total(&rows[start].0[g], &rows[i].0[g], *coll) != Ordering::Equal)
                {
                    if i > start {
                        groups.push((start, i));
                    }
                    start = i;
                }
            }
        }
        let has_minmax = core.aggs.iter().any(|a| matches!(a.kind, AggKind::Min | AggKind::Max));
        let null_row = vec![Val::Null; core.width];
        for (start, end) in groups {
            let mut states: Vec<AggState> = core.aggs.iter().map(|a| AggState::new(a.kind)).collect();
            let mut distinct_seen: Vec<Vec<Val>> = core.aggs.iter().map(|_| Vec::new()).collect();
            let mut acc: Option<&Vec<Val>> = None;
            for (_, row) in &rows[start..end] {
                let env = Env { row, aggs: &[], parent };
                let mut load = acc.is_none();
                for (i, spec) in core.aggs.iter().enumerate() {
                    if let Some(f) = &spec.filter {
                        if self.eval(f, &env)?.truth() != Some(true) {
                            continue;
                        }
                    }
                    let mut args = Vec::with_capacity(spec.args.len());
                    for a in &spec.args {
                        args.push(self.eval(a, &env)?);
                    }
                    if spec.distinct {
                        if args[0].is_null() {
                            continue;
                        }
                        if distinct_seen[i].iter().any(|v| compare_total(v, &args[0], spec.coll) == Ordering::Equal) {
                            continue;
                        }
                        distinct_seen[i].push(args[0].clone());
                    }
                    let l = func::agg_step(spec.kind, &mut states[i], &args, spec.coll);
                    if matches!(spec.kind, AggKind::Min | AggKind::Max) {
                        load = l;
                    }
                }
                if !has_minmax {
                    load = acc.is_none();
                }
                if load {
                    acc = Some(row);
                }
            }
            let mut finals = Vec::with_capacity(states.len());
            for (i, s) in states.iter().enumerate() {
                finals.push(func::agg_final(core.aggs[i].kind, s)?);
            }
            let row: &[Val] = acc.map(|r| r.as_slice()).unwrap_or(&null_row);
            let env = Env { row, aggs: &finals, parent };
            if let Some(h) = &core.having {
                if self.eval(h, &env)?.truth() != Some(true) {
                    continue;
                }
            }
            let mut out = Vec::with_capacity(core.results.len());
            for e in &core.results {
                out.push(self.eval(e, &env)?);
            }
            let keys = self.order_keys(core, &env, &out)?;
            if !emit(out, keys)? {
                return Ok(());
            }
        }
        Ok(())
    }

    fn limit_value(&self, e: &Option<E>, parent: Option<&Env>) -> Result<Option<i64>, SqlError> {
        let Some(e) = e else { return Ok(None) };
        let env = Env { row: &[], aggs: &[], parent };
        let v = self.eval(e, &env)?;
        let v = match v {
            Val::Int(i) => i,
            Val::Real(r) => match super::value::integer_of_real(r) {
                Some(i) => i,
                None => return Err(SqlError::new("datatype mismatch".into())),
            },
            Val::Text(_) => match super::value::numeric_affinity(v, true) {
                Val::Int(i) => i,
                _ => return Err(SqlError::new("datatype mismatch".into())),
            },
            _ => return Err(SqlError::new("datatype mismatch".into())),
        };
        Ok(Some(v))
    }

    /// Runs a query; `emit` gets every result row and returns false to stop.
    pub fn run_query(&self, q: &Query, parent: Option<&Env>, emit: &mut dyn FnMut(Vec<Val>) -> Result<bool, SqlError>) -> Result<(), SqlError> {
        let limit = self.limit_value(&q.limit, parent)?;
        let offset = self.limit_value(&q.offset, parent)?.unwrap_or(0).max(0);
        let limit = match limit {
            Some(l) if l >= 0 => Some(l),
            _ => None,
        };
        if limit == Some(0) {
            return Ok(());
        }
        let mut skipped = 0i64;
        let mut produced = 0i64;
        let mut deliver = |row: Vec<Val>| -> Result<bool, SqlError> {
            if skipped < offset {
                skipped += 1;
                return Ok(true);
            }
            produced += 1;
            if !emit(row)? {
                return Ok(false);
            }
            Ok(limit.map_or(true, |l| produced < l))
        };
        if q.cores.len() == 1 {
            let core = &q.cores[0].1;
            if core.order.is_empty() {
                let mut stop = false;
                self.run_core(core, parent, &mut |out, _| {
                    let r = deliver(out)?;
                    if !r {
                        stop = true;
                    }
                    Ok(r)
                })?;
                return Ok(());
            }
            let mut rows: Vec<(Vec<Val>, Vec<Val>)> = Vec::new();
            let gate = limit.map(|l| (l + offset) as usize);
            self.run_core_gated(core, parent, gate, &mut |out, keys| {
                rows.push((keys, out));
                Ok(true)
            })?;
            sort_rows(&mut rows, &core.order);
            for (_, out) in rows {
                if !deliver(out)? {
                    break;
                }
            }
            return Ok(());
        }
        // compound selects
        let colls: Vec<Collation> = q.columns.iter().map(|c| c.coll.unwrap_or(Collation::Binary)).collect();
        let mut acc: Vec<Vec<Val>> = Vec::new();
        let mut distinct_result = false;
        for (op, core) in &q.cores {
            let mut rows = Vec::new();
            self.run_core(core, parent, &mut |out, _| {
                rows.push(out);
                Ok(true)
            })?;
            match op {
                None | Some(CompoundOp::UnionAll) => acc.extend(rows),
                Some(CompoundOp::Union) => {
                    acc.extend(rows);
                    acc = dedupe_last(acc, &colls);
                    distinct_result = true;
                }
                Some(CompoundOp::Except) => {
                    let left = dedupe_last(acc, &colls);
                    acc = left.into_iter().filter(|r| !rows.iter().any(|s| rows_equal(r, s, &colls))).collect();
                    distinct_result = true;
                }
                Some(CompoundOp::Intersect) => {
                    let left = dedupe_last(acc, &colls);
                    acc = left.into_iter().filter(|r| rows.iter().any(|s| rows_equal(r, s, &colls))).collect();
                    distinct_result = true;
                }
            }
        }
        let mut order: Vec<(usize, bool, Option<bool>, Collation)> = q
            .order
            .iter()
            .map(|s| match s.key {
                OrderKey::Result(k) => (k, s.desc, s.nulls_first, s.coll),
                OrderKey::Expr(_) => (0, s.desc, s.nulls_first, s.coll),
            })
            .collect();
        if distinct_result {
            for (k, coll) in colls.iter().enumerate() {
                if !order.iter().any(|o| o.0 == k) {
                    order.push((k, false, None, *coll));
                }
            }
        }
        if !order.is_empty() {
            acc.sort_by(|a, b| {
                for (k, desc, nulls_first, coll) in &order {
                    let o = order_cmp(&a[*k], &b[*k], *desc, *nulls_first, *coll);
                    if o != Ordering::Equal {
                        return o;
                    }
                }
                Ordering::Equal
            });
        }
        for row in acc {
            if !deliver(row)? {
                break;
            }
        }
        Ok(())
    }
}

/// What order the query would like the rows of a single table in.
fn order_wish(core: &CoreQ, fp: &FromPlan, limit: Option<i64>) -> Option<OrderWish> {
    if fp.items.len() != 1 {
        return None;
    }
    let plain = |e: &E| -> Option<usize> {
        match e {
            E::Col(0, s) => Some(*s),
            _ => None,
        }
    };
    let n_result = core.results.len();
    if !core.order.is_empty() {
        let mut cols = Some(Vec::new());
        for spec in &core.order {
            let slot = match &spec.key {
                OrderKey::Result(k) => core.results.get(*k).and_then(plain),
                OrderKey::Expr(e) => plain(e),
            };
            match (slot, cols.as_mut()) {
                (Some(s), Some(c)) => c.push((s, spec.desc, spec.coll)),
                _ => cols = None,
            }
        }
        return Some(OrderWish { cols, any_order: false, n_result, limit, distinct: false });
    }
    if core.aggregate {
        if core.group.is_empty() {
            return None;
        }
        let mut cols = Some(Vec::new());
        for (g, coll) in &core.group {
            match (plain(g), cols.as_mut()) {
                (Some(s), Some(c)) => c.push((s, false, *coll)),
                _ => cols = None,
            }
        }
        return Some(OrderWish { cols, any_order: true, n_result, limit: None, distinct: false });
    }
    if core.distinct {
        let item = &fp.items[0];
        let rowid_slot = if item.rowid { Some(item.offset + item.cols.len()) } else { None };
        let mut cols = Some(Vec::new());
        for (k, r) in core.results.iter().enumerate() {
            match (plain(r), cols.as_mut()) {
                (Some(s), Some(c)) => {
                    // the rowid makes every row distinct
                    if Some(s) == rowid_slot || item.rowid_alias.is_some_and(|a| item.offset + a == s) {
                        return None;
                    }
                    c.push((s, false, core.colls[k]));
                }
                _ => cols = None,
            }
        }
        return Some(OrderWish { cols, any_order: true, n_result, limit, distinct: true });
    }
    None
}

fn collect_or<'e>(e: &'e E, out: &mut Vec<&'e E>) {
    match e {
        E::Or(x, y) => {
            collect_or(x, out);
            collect_or(y, out);
        }
        other => out.push(other),
    }
}

fn matches_agg(e: &E) -> bool {
    match e {
        E::Agg(_) => true,
        E::Neg(x) | E::BitNot(x) | E::Not(x) | E::Cast(x, _) | E::IsNull(x, _) => matches_agg(x),
        E::And(x, y) | E::Or(x, y) | E::Arith(_, x, y) | E::Cmp(_, x, y, _, _) | E::Concat(x, y) => matches_agg(x) || matches_agg(y),
        E::Func(_, args, _) => args.iter().any(matches_agg),
        _ => false,
    }
}

/// The expression of the k-th result column, when the result columns have no star.
fn core_result_expr(cols: &[ResultCol], k: usize) -> Option<Expr> {
    if cols.iter().any(|c| !matches!(c, ResultCol::Expr(..))) {
        return None;
    }
    match &cols[k] {
        ResultCol::Expr(e, _, _) => Some(e.clone()),
        _ => None,
    }
}

/// The index of a result column given its position among the written result columns.
fn result_index(cols: &[ResultCol], k: usize, items: &[Item]) -> usize {
    let mut n = 0;
    for c in &cols[..k] {
        n += match c {
            ResultCol::Expr(..) => 1,
            ResultCol::Star => items.iter().map(|i| i.hidden.iter().filter(|h| !**h).count()).sum(),
            ResultCol::TableStar(t) => items.iter().filter(|i| i.name.eq_ignore_ascii_case(t)).map(|i| i.cols.len()).sum(),
        };
    }
    n
}

fn rows_equal(a: &[Val], b: &[Val], colls: &[Collation]) -> bool {
    a.iter().zip(b).enumerate().all(|(k, (x, y))| compare_total(x, y, colls.get(k).copied().unwrap_or(Collation::Binary)) == Ordering::Equal)
}

/// Removes duplicates; like an insert into SQLite's ephemeral index, a later duplicate replaces
/// an earlier one.
fn dedupe_last(rows: Vec<Vec<Val>>, colls: &[Collation]) -> Vec<Vec<Val>> {
    let mut out: Vec<Vec<Val>> = Vec::new();
    for r in rows {
        if let Some(p) = out.iter().position(|s| rows_equal(s, &r, colls)) {
            out[p] = r;
        } else {
            out.push(r);
        }
    }
    out
}

fn order_cmp(a: &Val, b: &Val, desc: bool, nulls_first: Option<bool>, coll: Collation) -> Ordering {
    let nulls_first = nulls_first.unwrap_or(!desc);
    match (a.is_null(), b.is_null()) {
        (true, true) => return Ordering::Equal,
        (true, false) => return if nulls_first { Ordering::Less } else { Ordering::Greater },
        (false, true) => return if nulls_first { Ordering::Greater } else { Ordering::Less },
        _ => {}
    }
    let o = compare_total(a, b, coll);
    if desc {
        o.reverse()
    } else {
        o
    }
}

fn sort_rows(rows: &mut [(Vec<Val>, Vec<Val>)], order: &[OrderSpec]) {
    rows.sort_by(|a, b| {
        for (i, spec) in order.iter().enumerate() {
            let o = order_cmp(&a.0[i], &b.0[i], spec.desc, spec.nulls_first, spec.coll);
            if o != Ordering::Equal {
                return o;
            }
        }
        Ordering::Equal
    });
}
