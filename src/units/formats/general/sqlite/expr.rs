//! Name resolution and evaluation of expressions with the semantics of SQLite: affinity,
//! collation, three-valued logic and the arithmetic of the VDBE.

use std::cell::RefCell;
use std::cmp::Ordering;

use super::func::{self, AggKind, Scalar};
use super::parse::{BinOp, Expr, LikeOp, UnOp};
use super::select::{Engine, Query};
use super::value::{apply_affinity, atof, atoi64, compare_total, numeric_affinity, real_to_int, type_affinity, Affinity, Collation, Val};
use super::SqlError;

/// The value of a numeric literal.
pub fn number_literal(n: &str) -> Val {
    if let Some(hex) = n.strip_prefix("0x").or_else(|| n.strip_prefix("0X")) {
        return Val::Int(
            u64::from_str_radix(hex.trim_start_matches('0').get(..).unwrap_or("0"), 16)
                .or_else(|_| if hex.trim_start_matches('0').is_empty() { Ok(0) } else { Err(()) })
                .unwrap_or(0) as i64,
        );
    }
    let is_int = n.bytes().all(|b| b.is_ascii_digit());
    if is_int {
        let (i, rc) = atoi64(n.as_bytes());
        if rc == 0 {
            return Val::Int(i);
        }
    }
    Val::Real(atof(n.as_bytes()).value)
}

/// A compiled expression.
pub enum E {
    Lit(Val),
    /// A column of the row `depth` levels up (0 is the current query).
    Col(usize, usize),
    /// The value of an aggregate of the current group.
    Agg(usize),
    Neg(Box<E>),
    BitNot(Box<E>),
    Not(Box<E>),
    And(Box<E>, Box<E>),
    Or(Box<E>, Box<E>),
    Arith(BinOp, Box<E>, Box<E>),
    Cmp(BinOp, Box<E>, Box<E>, Affinity, Collation),
    Concat(Box<E>, Box<E>),
    Like {
        op: LikeOp,
        not: bool,
        lhs: Box<E>,
        rhs: Box<E>,
        escape: Option<Box<E>>,
    },
    Between {
        not: bool,
        e: Box<E>,
        lo: Box<E>,
        hi: Box<E>,
        lo_cmp: (Affinity, Collation),
        hi_cmp: (Affinity, Collation),
    },
    In {
        not: bool,
        e: Box<E>,
        list: Vec<E>,
        aff: Affinity,
        coll: Collation,
    },
    InSub {
        not: bool,
        e: Box<E>,
        q: Box<Query>,
        aff: Affinity,
        coll: Collation,
        correlated: bool,
        cache: RefCell<Option<Vec<Val>>>,
    },
    IsNull(Box<E>, bool),
    Case {
        base: Option<Box<E>>,
        whens: Vec<(E, E, Affinity, Collation)>,
        default: Option<Box<E>>,
    },
    Cast(Box<E>, Affinity),
    Func(Scalar, Vec<E>, Collation),
    Exists(Box<Query>, bool, RefCell<Option<bool>>),
    Sub(Box<Query>, bool, RefCell<Option<Val>>),
    Vector(Vec<E>),
}

/// The information about an expression that its compilation computes: its affinity and its
/// collation (and whether the collation is explicit).
#[derive(Clone, Copy, Debug)]
pub struct Info {
    pub aff: Affinity,
    pub coll: Option<Collation>,
    pub explicit: bool,
}

impl Info {
    fn none() -> Info {
        Info { aff: Affinity::None, coll: None, explicit: false }
    }
}

/// `comparisonAffinity` of two operands.
pub fn cmp_affinity(l: Affinity, r: Affinity) -> Affinity {
    if l.has() && r.has() {
        if l.is_numeric() || r.is_numeric() {
            Affinity::Numeric
        } else {
            Affinity::Blob
        }
    } else if l.has() {
        l
    } else {
        r
    }
}

/// `sqlite3BinaryCompareCollSeq`.
pub fn cmp_collation(l: &Info, r: &Info) -> Collation {
    if l.explicit {
        l.coll.unwrap_or(Collation::Binary)
    } else if r.explicit {
        r.coll.unwrap_or(Collation::Binary)
    } else {
        l.coll.or(r.coll).unwrap_or(Collation::Binary)
    }
}

/// The collation that propagates up from operands with an explicit COLLATE.
fn propagate(parts: &[Info]) -> (Option<Collation>, bool) {
    for p in parts {
        if p.explicit {
            return (p.coll, true);
        }
    }
    (None, false)
}

/// The evaluation environment: the current row, the aggregates of the current group, and the
/// environment of the enclosing query.
pub struct Env<'e> {
    pub row: &'e [Val],
    pub aggs: &'e [Val],
    pub parent: Option<&'e Env<'e>>,
}

impl<'e> Env<'e> {
    fn up(&self, depth: usize) -> &Env<'e> {
        let mut env = self;
        for _ in 0..depth {
            env = env.parent.expect("the environment of an outer query");
        }
        env
    }
}

/// Compares two values after applying a comparison affinity; `None` if one is NULL.
pub fn compare_aff(a: &Val, b: &Val, aff: Affinity, coll: Collation) -> Option<Ordering> {
    if a.is_null() || b.is_null() {
        return None;
    }
    let convert = |v: &Val| -> Val {
        if aff.is_numeric() {
            if let Val::Text(_) = v {
                return numeric_affinity(v.clone(), false);
            }
        } else if aff == Affinity::Text {
            if let Val::Int(_) | Val::Real(_) = v {
                return Val::Text(v.to_text().unwrap());
            }
        }
        v.clone()
    };
    if aff.is_numeric() || aff == Affinity::Text {
        let (x, y) = (convert(a), convert(b));
        return Some(compare_total(&x, &y, coll));
    }
    Some(compare_total(a, b, coll))
}

fn bool_val(b: bool) -> Val {
    Val::Int(b as i64)
}

/// The arithmetic of the VDBE (`OP_Add` and friends).
pub fn arith(op: BinOp, a: &Val, b: &Val) -> Val {
    if a.is_null() || b.is_null() {
        return Val::Null;
    }
    let (na, nb) = (a.numeric(), b.numeric());
    if let (Val::Int(x), Val::Int(y)) = (&na, &nb) {
        let (x, y) = (*x, *y);
        let r = match op {
            BinOp::Add => x.checked_add(y),
            BinOp::Sub => x.checked_sub(y),
            BinOp::Mul => x.checked_mul(y),
            BinOp::Div => {
                if y == 0 {
                    return Val::Null;
                }
                if y == -1 && x == i64::MIN {
                    None
                } else {
                    Some(x / y)
                }
            }
            _ => {
                if y == 0 {
                    return Val::Null;
                }
                let y = if y == -1 { 1 } else { y };
                Some(x % y)
            }
        };
        if let Some(r) = r {
            return Val::Int(r);
        }
    }
    let (ra, rb) = (a.to_real(), b.to_real());
    let r = match op {
        BinOp::Add => ra + rb,
        BinOp::Sub => ra - rb,
        BinOp::Mul => ra * rb,
        BinOp::Div => {
            if rb == 0.0 {
                return Val::Null;
            }
            ra / rb
        }
        _ => {
            let ia = a.to_int();
            let mut ib = b.to_int();
            if ib == 0 {
                return Val::Null;
            }
            if ib == -1 {
                ib = 1;
            }
            (ia % ib) as f64
        }
    };
    if r.is_nan() {
        Val::Null
    } else {
        Val::Real(r)
    }
}

fn bits(op: BinOp, a: &Val, b: &Val) -> Val {
    if a.is_null() || b.is_null() {
        return Val::Null;
    }
    let mut ia = a.to_int();
    let mut ib = b.to_int();
    match op {
        BinOp::BitAnd => Val::Int(ia & ib),
        BinOp::BitOr => Val::Int(ia | ib),
        _ => {
            let mut left = op == BinOp::Shl;
            if ib != 0 {
                if ib < 0 {
                    left = !left;
                    ib = if ib > -64 { -ib } else { 64 };
                }
                if ib >= 64 {
                    ia = if ia >= 0 || left { 0 } else { -1 };
                } else {
                    let mut ua = ia as u64;
                    if left {
                        ua <<= ib;
                    } else {
                        ua >>= ib;
                        if ia < 0 {
                            ua |= u64::MAX << (64 - ib);
                        }
                    }
                    ia = ua as i64;
                }
            }
            Val::Int(ia)
        }
    }
}

/// `sqlite3VdbeMemCast`.
pub fn cast(v: Val, aff: Affinity) -> Val {
    match v {
        Val::Null => Val::Null,
        v => match aff {
            Affinity::Blob | Affinity::None => match v {
                Val::Blob(_) => v,
                other => Val::Blob(other.to_bytes()),
            },
            Affinity::Numeric => match v {
                Val::Int(_) | Val::Real(_) => v,
                Val::Text(t) | Val::Blob(t) => {
                    let a = atof(&t);
                    let (ix, rc) = atoi64(&t);
                    if (a.rc == 0 || a.rc == 1) && rc <= 1 {
                        Val::Int(ix)
                    } else {
                        let i = real_to_int(a.value);
                        if super::value::real_same_as_int(a.value, i) {
                            Val::Int(i)
                        } else {
                            Val::Real(a.value)
                        }
                    }
                }
                Val::Null => Val::Null,
            },
            Affinity::Integer => Val::Int(v.to_int()),
            Affinity::Real => Val::Real(v.to_real()),
            Affinity::Text => match v {
                Val::Text(_) => v,
                other => Val::Text(other.to_text().unwrap_or_default()),
            },
        },
    }
}

impl<'a> Engine<'a> {
    /// Compiles an expression in the current scope.
    pub fn compile(&mut self, e: &Expr) -> Result<(E, Info), SqlError> {
        Ok(match e {
            Expr::Lit(v) => (E::Lit(v.clone()), Info::none()),
            Expr::Var => (E::Lit(Val::Null), Info::none()),
            Expr::Col(schema, table, name, quoted) => return self.resolve_column(schema.as_deref(), table.as_deref(), name, *quoted),
            Expr::Unary(op, inner) => {
                let (x, info) = self.compile(inner)?;
                match op {
                    UnOp::Plus => (x, Info { aff: Affinity::None, coll: info.coll, explicit: info.explicit }),
                    UnOp::Neg => (
                        E::Neg(Box::new(x)),
                        Info { aff: Affinity::None, coll: if info.explicit { info.coll } else { None }, explicit: info.explicit },
                    ),
                    UnOp::BitNot => (
                        E::BitNot(Box::new(x)),
                        Info { aff: Affinity::None, coll: if info.explicit { info.coll } else { None }, explicit: info.explicit },
                    ),
                    UnOp::Not => (
                        E::Not(Box::new(x)),
                        Info { aff: Affinity::None, coll: if info.explicit { info.coll } else { None }, explicit: info.explicit },
                    ),
                }
            }
            Expr::Binary(op @ (BinOp::Is | BinOp::IsNot), l, r) if matches!(&**r, Expr::Col(None, None, n, false) if n.eq_ignore_ascii_case("true") || n.eq_ignore_ascii_case("false")) =>
            {
                let (y, _) = self.compile(r)?;
                if let E::Lit(Val::Int(b)) = y {
                    // x IS TRUE and x IS FALSE test the truth value of x
                    let (x, _) = self.compile(l)?;
                    let want = b != 0;
                    let test = E::Func(Scalar::IsTruth(want), vec![x], Collation::Binary);
                    let e = if *op == BinOp::IsNot { E::Not(Box::new(test)) } else { test };
                    return Ok((e, Info::none()));
                }
                return self.compile_plain_binary(*op, l, r);
            }
            Expr::Binary(op, l, r) => return self.compile_plain_binary(*op, l, r),
            Expr::Like { not, op, lhs, rhs, escape } => {
                if *op == LikeOp::Regexp {
                    return Err(SqlError::new("no such function: REGEXP".into()));
                }
                let (x, li) = self.compile(lhs)?;
                let (y, ri) = self.compile(rhs)?;
                let esc = match escape {
                    Some(e) => Some(Box::new(self.compile(e)?.0)),
                    None => None,
                };
                if *op == LikeOp::Match {
                    return Err(SqlError::new("unable to use function MATCH in the requested context".into()));
                }
                let (coll, explicit) = propagate(&[li, ri]);
                (E::Like { op: *op, not: *not, lhs: Box::new(x), rhs: Box::new(y), escape: esc }, Info { aff: Affinity::None, coll, explicit })
            }
            Expr::Between { not, e, lo, hi } => {
                let (x, xi) = self.compile(e)?;
                let (l, li) = self.compile(lo)?;
                let (h, hi_) = self.compile(hi)?;
                let lo_cmp = (cmp_affinity(xi.aff, li.aff), cmp_collation(&xi, &li));
                let hi_cmp = (cmp_affinity(xi.aff, hi_.aff), cmp_collation(&xi, &hi_));
                let (coll, explicit) = propagate(&[xi, li, hi_]);
                (
                    E::Between { not: *not, e: Box::new(x), lo: Box::new(l), hi: Box::new(h), lo_cmp, hi_cmp },
                    Info { aff: Affinity::None, coll, explicit },
                )
            }
            Expr::InList { not, e, list } => {
                let (x, xi) = self.compile(e)?;
                if matches!(x, E::Vector(_)) {
                    return Err(SqlError::unsupported("row values in IN"));
                }
                let mut items = Vec::new();
                let mut infos = vec![xi];
                for item in list {
                    let (c, ci) = self.compile(item)?;
                    if matches!(c, E::Vector(_)) {
                        return Err(SqlError::new("row value misused".into()));
                    }
                    items.push(c);
                    infos.push(ci);
                }
                let coll = if xi.explicit {
                    xi.coll.unwrap_or(Collation::Binary)
                } else if let Some(first) = infos.get(1).filter(|i| i.explicit) {
                    first.coll.unwrap_or(Collation::Binary)
                } else {
                    xi.coll.unwrap_or(Collation::Binary)
                };
                let (pc, explicit) = propagate(&infos);
                (E::In { not: *not, e: Box::new(x), list: items, aff: xi.aff, coll }, Info { aff: Affinity::None, coll: pc, explicit })
            }
            Expr::InSelect { not, e, sel } => {
                let (x, xi) = self.compile(e)?;
                if matches!(x, E::Vector(_)) {
                    return Err(SqlError::unsupported("row values in IN"));
                }
                let (q, correlated) = self.compile_subquery(sel)?;
                if q.columns.len() != 1 {
                    return Err(SqlError::new(format!("sub-select returns {} columns - expected 1", q.columns.len())));
                }
                let si = q.first_info;
                let aff = cmp_affinity(si.aff, xi.aff);
                let coll = cmp_collation(&xi, &si);
                (
                    E::InSub { not: *not, e: Box::new(x), q, aff, coll, correlated, cache: RefCell::new(None) },
                    Info { aff: Affinity::None, coll: if xi.explicit { xi.coll } else { None }, explicit: xi.explicit },
                )
            }
            Expr::InTable { not, e, table } => {
                let sel = super::parse::Select {
                    with: Vec::new(),
                    recursive: false,
                    first: super::parse::Core {
                        distinct: false,
                        cols: vec![super::parse::ResultCol::Star],
                        from: Some(super::parse::From {
                            first: super::parse::FromItem::Table { schema: None, name: table.clone(), alias: None, indexed: None },
                            joins: Vec::new(),
                        }),
                        where_: None,
                        group: Vec::new(),
                        having: None,
                        values: None,
                        window: false,
                    },
                    compound: Vec::new(),
                    order: Vec::new(),
                    limit: None,
                    offset: None,
                };
                return self.compile(&Expr::InSelect { not: *not, e: e.clone(), sel: Box::new(sel) });
            }
            Expr::IsNull(inner) | Expr::NotNull(inner) => {
                let (x, info) = self.compile(inner)?;
                (
                    E::IsNull(Box::new(x), matches!(e, Expr::NotNull(_))),
                    Info { aff: Affinity::None, coll: if info.explicit { info.coll } else { None }, explicit: info.explicit },
                )
            }
            Expr::Case { base, whens, default } => {
                let mut infos = Vec::new();
                let (b, bi) = match base {
                    Some(b) => {
                        let (x, i) = self.compile(b)?;
                        infos.push(i);
                        (Some(Box::new(x)), Some(i))
                    }
                    None => (None, None),
                };
                let mut cw = Vec::new();
                for (w, t) in whens {
                    let (wx, wi) = self.compile(w)?;
                    let (tx, ti) = self.compile(t)?;
                    let (aff, coll) = match &bi {
                        Some(bi) => (cmp_affinity(bi.aff, wi.aff), cmp_collation(bi, &wi)),
                        None => (Affinity::None, Collation::Binary),
                    };
                    infos.push(wi);
                    infos.push(ti);
                    cw.push((wx, tx, aff, coll));
                }
                let d = match default {
                    Some(d) => {
                        let (x, i) = self.compile(d)?;
                        infos.push(i);
                        Some(Box::new(x))
                    }
                    None => None,
                };
                let (coll, explicit) = propagate(&infos);
                (E::Case { base: b, whens: cw, default: d }, Info { aff: Affinity::None, coll, explicit })
            }
            Expr::Cast(inner, type_name) => {
                let (x, info) = self.compile(inner)?;
                let aff = type_affinity(type_name);
                (E::Cast(Box::new(x), aff), Info { aff, coll: info.coll, explicit: info.explicit })
            }
            Expr::Collate(inner, name) => {
                let (x, info) = self.compile(inner)?;
                let coll = match Collation::by_name(name) {
                    Some(c) => c,
                    None => {
                        self.bad_collation = Some(name.clone());
                        Collation::Unknown
                    }
                };
                (x, Info { aff: info.aff, coll: Some(coll), explicit: true })
            }
            Expr::Func { name, distinct, args, star, filter, over } => {
                return self.compile_function(name, *distinct, args, *star, filter.as_deref(), *over)
            }
            Expr::Exists(sel) => {
                let (q, correlated) = self.compile_subquery(sel)?;
                (E::Exists(q, correlated, RefCell::new(None)), Info::none())
            }
            Expr::Subquery(sel) => {
                let (q, correlated) = self.compile_subquery(sel)?;
                if q.columns.len() != 1 {
                    return Err(SqlError::unsupported("row value subqueries"));
                }
                let info = Info { aff: q.first_info.aff, coll: None, explicit: false };
                (E::Sub(q, correlated, RefCell::new(None)), info)
            }
            Expr::Vector(items) => {
                let mut out = Vec::new();
                let mut first = Info::none();
                for (k, item) in items.iter().enumerate() {
                    let (x, i) = self.compile(item)?;
                    if k == 0 {
                        first = i;
                    }
                    out.push(x);
                }
                (E::Vector(out), first)
            }
            Expr::CurrentTime(_) => return Err(SqlError::unsupported("the current time")),
            Expr::Raise => return Err(SqlError::new("RAISE() may only be used within a trigger-program".into())),
        })
    }

    fn compile_plain_binary(&mut self, op: BinOp, l: &Expr, r: &Expr) -> Result<(E, Info), SqlError> {
        let op = &op;
        let (x, li) = self.compile(l)?;
        let (y, ri) = self.compile(r)?;
        if matches!((&x, &y), (E::Vector(_), _) | (_, E::Vector(_))) {
            return self.vector_compare(*op, x, y, li, ri);
        }
        let (coll, explicit) = propagate(&[li, ri]);
        let info = Info { aff: Affinity::None, coll, explicit };
        let compiled = match op {
            BinOp::And => E::And(Box::new(x), Box::new(y)),
            BinOp::Or => E::Or(Box::new(x), Box::new(y)),
            BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge | BinOp::Is | BinOp::IsNot => {
                let aff = cmp_affinity(li.aff, ri.aff);
                let coll = cmp_collation(&li, &ri);
                if coll == Collation::Unknown {
                    return Err(SqlError::new(format!("no such collation sequence: {}", self.bad_collation.clone().unwrap_or_default())));
                }
                E::Cmp(*op, Box::new(x), Box::new(y), aff, coll)
            }
            BinOp::Concat => E::Concat(Box::new(x), Box::new(y)),
            BinOp::Ptr | BinOp::Ptr2 => return Err(SqlError::unsupported("JSON operators")),
            BinOp::BitAnd | BinOp::BitOr | BinOp::Shl | BinOp::Shr | BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Rem => {
                E::Arith(*op, Box::new(x), Box::new(y))
            }
        };
        Ok((compiled, info))
    }

    fn vector_compare(&mut self, op: BinOp, x: E, y: E, _li: Info, _ri: Info) -> Result<(E, Info), SqlError> {
        let (E::Vector(a), E::Vector(b)) = (x, y) else {
            return Err(SqlError::new("row value misused".into()));
        };
        if a.len() != b.len() {
            return Err(SqlError::new("row value misused".into()));
        }
        match op {
            BinOp::Eq | BinOp::Ne | BinOp::Is | BinOp::IsNot => {
                // (a, b) = (c, d) is a = c AND b = d
                let mut acc: Option<E> = None;
                let base = if matches!(op, BinOp::Ne) {
                    BinOp::Eq
                } else if matches!(op, BinOp::IsNot) {
                    BinOp::Is
                } else {
                    op
                };
                for (p, q) in a.into_iter().zip(b) {
                    let term = E::Cmp(base, Box::new(p), Box::new(q), Affinity::None, Collation::Binary);
                    acc = Some(match acc {
                        None => term,
                        Some(prev) => E::And(Box::new(prev), Box::new(term)),
                    });
                }
                let e = acc.unwrap();
                let e = if matches!(op, BinOp::Ne | BinOp::IsNot) { E::Not(Box::new(e)) } else { e };
                Ok((e, Info::none()))
            }
            _ => Err(SqlError::unsupported("row value comparisons")),
        }
    }

    fn compile_function(
        &mut self,
        name: &str,
        distinct: bool,
        args: &[Expr],
        star: bool,
        filter: Option<&Expr>,
        over: bool,
    ) -> Result<(E, Info), SqlError> {
        let nargs = if star { 0 } else { args.len() };
        let kind = func::lookup(name, nargs, star)?;
        if over {
            return Err(SqlError::unsupported("window functions"));
        }
        match kind {
            func::Kind::Aggregate(agg) => {
                if distinct && nargs != 1 {
                    return Err(SqlError::new("DISTINCT aggregates must have exactly one argument".into()));
                }
                let frame = self.frames.len() - 1;
                if !self.frames[frame].agg_ok {
                    if self.frames[frame].in_alias || self.frames[frame].has_agg {
                        return Err(SqlError::new(format!("misuse of aggregate: {}()", name)));
                    }
                    return Err(SqlError::new(format!("misuse of aggregate function {}()", name)));
                }
                self.frames[frame].agg_ok = false;
                let mut cargs = Vec::new();
                let mut infos = Vec::new();
                let result = (|| -> Result<(), SqlError> {
                    for a in args {
                        let (x, i) = self.compile(a)?;
                        cargs.push(x);
                        infos.push(i);
                    }
                    Ok(())
                })();
                let fcompiled = match (&result, filter) {
                    (Ok(()), Some(f)) => Some(self.compile(f).map(|(x, _)| x)),
                    _ => None,
                };
                self.frames[frame].agg_ok = true;
                result?;
                let filter = match fcompiled {
                    Some(f) => Some(f?),
                    None => None,
                };
                let coll = infos.iter().find_map(|i| i.coll).unwrap_or(Collation::Binary);
                let aff =
                    if matches!(agg, AggKind::Min | AggKind::Max) { infos.first().map(|i| i.aff).unwrap_or(Affinity::None) } else { Affinity::None };
                let _ = aff;
                let index = self.frames[frame].aggs.len();
                self.frames[frame].aggs.push(func::AggSpec { kind: agg, args: cargs, distinct, filter, coll });
                self.frames[frame].has_agg = true;
                Ok((E::Agg(index), Info::none()))
            }
            func::Kind::Scalar(f) => {
                if filter.is_some() {
                    return Err(SqlError::new(format!("FILTER may not be used with non-aggregate {}()", name)));
                }
                if distinct {
                    return Err(SqlError::new(format!("DISTINCT aggregates must have exactly one argument")));
                }
                let mut cargs = Vec::new();
                let mut infos = Vec::new();
                for a in args {
                    let (x, i) = self.compile(a)?;
                    cargs.push(x);
                    infos.push(i);
                }
                if f == Scalar::Likelihood {
                    let ok = match cargs.get(1) {
                        Some(E::Lit(v @ (Val::Int(_) | Val::Real(_)))) => (0.0..=1.0).contains(&v.to_real()),
                        _ => false,
                    };
                    if !ok {
                        return Err(SqlError::new("second argument to likelihood() must be a constant between 0.0 and 1.0".into()));
                    }
                }
                let coll = infos.iter().find_map(|i| i.coll).unwrap_or(Collation::Binary);
                let (pc, explicit) = propagate(&infos);
                let aff = match f {
                    Scalar::Likely | Scalar::Unlikely | Scalar::Likelihood => infos.first().map(|i| i.aff).unwrap_or(Affinity::None),
                    _ => Affinity::None,
                };
                Ok((E::Func(f, cargs, coll), Info { aff, coll: pc, explicit }))
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // evaluation
    // -----------------------------------------------------------------------------------------

    pub fn eval(&self, e: &E, env: &Env) -> Result<Val, SqlError> {
        Ok(match e {
            E::Lit(v) => v.clone(),
            E::Col(depth, idx) => env.up(*depth).row[*idx].clone(),
            E::Agg(i) => env.aggs[*i].clone(),
            E::Neg(x) => {
                let v = self.eval(x, env)?;
                arith(BinOp::Sub, &Val::Int(0), &v)
            }
            E::BitNot(x) => match self.eval(x, env)? {
                Val::Null => Val::Null,
                v => Val::Int(!v.to_int()),
            },
            E::Not(x) => match self.eval(x, env)?.truth() {
                None => Val::Null,
                Some(b) => bool_val(!b),
            },
            E::And(x, y) => {
                let a = self.eval(x, env)?.truth();
                if a == Some(false) {
                    return Ok(Val::Int(0));
                }
                let b = self.eval(y, env)?.truth();
                match (a, b) {
                    (_, Some(false)) => Val::Int(0),
                    (Some(true), Some(true)) => Val::Int(1),
                    _ => Val::Null,
                }
            }
            E::Or(x, y) => {
                let a = self.eval(x, env)?.truth();
                if a == Some(true) {
                    return Ok(Val::Int(1));
                }
                let b = self.eval(y, env)?.truth();
                match (a, b) {
                    (_, Some(true)) => Val::Int(1),
                    (Some(false), Some(false)) => Val::Int(0),
                    _ => Val::Null,
                }
            }
            E::Arith(op, x, y) => {
                let a = self.eval(x, env)?;
                let b = self.eval(y, env)?;
                match op {
                    BinOp::BitAnd | BinOp::BitOr | BinOp::Shl | BinOp::Shr => bits(*op, &a, &b),
                    _ => arith(*op, &a, &b),
                }
            }
            E::Cmp(op, x, y, aff, coll) => {
                let a = self.eval(x, env)?;
                let b = self.eval(y, env)?;
                match op {
                    BinOp::Is | BinOp::IsNot => {
                        let same = match (a.is_null(), b.is_null()) {
                            (true, true) => true,
                            (false, false) => compare_aff(&a, &b, *aff, *coll) == Some(Ordering::Equal),
                            _ => false,
                        };
                        bool_val(same == (*op == BinOp::Is))
                    }
                    _ => match compare_aff(&a, &b, *aff, *coll) {
                        None => Val::Null,
                        Some(o) => bool_val(match op {
                            BinOp::Eq => o == Ordering::Equal,
                            BinOp::Ne => o != Ordering::Equal,
                            BinOp::Lt => o == Ordering::Less,
                            BinOp::Le => o != Ordering::Greater,
                            BinOp::Gt => o == Ordering::Greater,
                            _ => o != Ordering::Less,
                        }),
                    },
                }
            }
            E::Concat(x, y) => {
                let a = self.eval(x, env)?;
                let b = self.eval(y, env)?;
                match (a.concat_text(), b.concat_text()) {
                    (Some(mut p), Some(q)) => {
                        p.extend_from_slice(&q);
                        Val::Text(p)
                    }
                    _ => Val::Null,
                }
            }
            E::Like { op, not, lhs, rhs, escape } => {
                let s = self.eval(lhs, env)?;
                let p = self.eval(rhs, env)?;
                let esc = match escape {
                    Some(e) => Some(self.eval(e, env)?),
                    None => None,
                };
                let r = func::like_glob(*op == LikeOp::Glob, &p, &s, esc.as_ref())?;
                match r {
                    Val::Int(i) if *not => Val::Int((i == 0) as i64),
                    other => other,
                }
            }
            E::Between { not, e, lo, hi, lo_cmp, hi_cmp } => {
                let v = self.eval(e, env)?;
                let l = self.eval(lo, env)?;
                let h = self.eval(hi, env)?;
                let a = compare_aff(&v, &l, lo_cmp.0, lo_cmp.1).map(|o| o != Ordering::Less);
                let b = compare_aff(&v, &h, hi_cmp.0, hi_cmp.1).map(|o| o != Ordering::Greater);
                let r = match (a, b) {
                    (Some(false), _) | (_, Some(false)) => Some(false),
                    (Some(true), Some(true)) => Some(true),
                    _ => None,
                };
                match r {
                    None => Val::Null,
                    Some(b) => bool_val(b != *not),
                }
            }
            E::In { not, e, list, aff, coll } => {
                let v = self.eval(e, env)?;
                let mut values = Vec::with_capacity(list.len());
                for item in list {
                    values.push(self.eval(item, env)?);
                }
                in_result(&v, &values, *aff, *coll, *not)
            }
            E::InSub { not, e, q, aff, coll, correlated, cache } => {
                let v = self.eval(e, env)?;
                let values = if !*correlated && cache.borrow().is_some() {
                    cache.borrow().clone().unwrap()
                } else {
                    let mut values = Vec::new();
                    self.run_query(q, Some(env), &mut |row| {
                        values.push(row.into_iter().next().unwrap_or(Val::Null));
                        Ok(true)
                    })?;
                    if !*correlated {
                        *cache.borrow_mut() = Some(values.clone());
                    }
                    values
                };
                // the right-hand side values get the affinity of the comparison
                in_result(&v, &values, *aff, *coll, *not)
            }
            E::IsNull(x, not) => {
                let v = self.eval(x, env)?;
                bool_val(v.is_null() != *not)
            }
            E::Case { base, whens, default } => {
                match base {
                    Some(b) => {
                        let bv = self.eval(b, env)?;
                        for (w, t, aff, coll) in whens {
                            let wv = self.eval(w, env)?;
                            if compare_aff(&bv, &wv, *aff, *coll) == Some(Ordering::Equal) {
                                return self.eval(t, env);
                            }
                        }
                    }
                    None => {
                        for (w, t, _, _) in whens {
                            if self.eval(w, env)?.truth() == Some(true) {
                                return self.eval(t, env);
                            }
                        }
                    }
                }
                match default {
                    Some(d) => self.eval(d, env)?,
                    None => Val::Null,
                }
            }
            E::Cast(x, aff) => cast(self.eval(x, env)?, *aff),
            E::Func(f, args, coll) => {
                if let Some(v) = self.eval_lazy_func(*f, args, env)? {
                    return Ok(v);
                }
                let mut values = Vec::with_capacity(args.len());
                for a in args {
                    values.push(self.eval(a, env)?);
                }
                func::call(*f, &values, *coll)?
            }
            E::Exists(q, correlated, cache) => {
                if !*correlated {
                    if let Some(b) = *cache.borrow() {
                        return Ok(bool_val(b));
                    }
                }
                let mut found = false;
                self.run_query(q, Some(env), &mut |_| {
                    found = true;
                    Ok(false)
                })?;
                if !*correlated {
                    *cache.borrow_mut() = Some(found);
                }
                bool_val(found)
            }
            E::Sub(q, correlated, cache) => {
                if !*correlated {
                    if let Some(v) = &*cache.borrow() {
                        return Ok(v.clone());
                    }
                }
                let mut value = Val::Null;
                self.run_query(q, Some(env), &mut |row| {
                    value = row.into_iter().next().unwrap_or(Val::Null);
                    Ok(false)
                })?;
                if !*correlated {
                    *cache.borrow_mut() = Some(value.clone());
                }
                value
            }
            E::Vector(_) => return Err(SqlError::new("row value misused".into())),
        })
    }

    /// Functions that do not evaluate all of their arguments.
    fn eval_lazy_func(&self, f: Scalar, args: &[E], env: &Env) -> Result<Option<Val>, SqlError> {
        match f {
            Scalar::Coalesce | Scalar::IfNull => {
                for a in args {
                    let v = self.eval(a, env)?;
                    if !v.is_null() {
                        return Ok(Some(v));
                    }
                }
                Ok(Some(Val::Null))
            }
            Scalar::Iif => {
                let c = self.eval(&args[0], env)?;
                Ok(Some(if c.truth() == Some(true) { self.eval(&args[1], env)? } else { self.eval(&args[2], env)? }))
            }
            _ => Ok(None),
        }
    }
}

/// The result of `v IN (values)`.
pub fn in_result(v: &Val, values: &[Val], aff: Affinity, coll: Collation, not: bool) -> Val {
    if values.is_empty() {
        return bool_val(not);
    }
    if v.is_null() {
        return Val::Null;
    }
    let lhs = match aff {
        Affinity::None | Affinity::Blob => v.clone(),
        a => apply_affinity(v.clone(), if a == Affinity::Real { Affinity::Numeric } else { a }),
    };
    let mut saw_null = false;
    for item in values {
        if item.is_null() {
            saw_null = true;
            continue;
        }
        let rhs = match aff {
            Affinity::None | Affinity::Blob => item.clone(),
            a => apply_affinity(item.clone(), if a == Affinity::Real { Affinity::Numeric } else { a }),
        };
        if compare_total(&lhs, &rhs, coll) == Ordering::Equal {
            return bool_val(!not);
        }
    }
    if saw_null {
        Val::Null
    } else {
        bool_val(not)
    }
}
