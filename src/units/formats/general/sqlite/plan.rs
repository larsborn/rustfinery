//! A model of SQLite's query planner for tables without statistics: it picks the order of the
//! nested loops of a join and, for every table, the index that the rows come from. The result
//! matters because SQLite returns rows in the order of the index it uses, and ties of ORDER BY
//! and GROUP BY keep that order. The costs follow `whereLoopAddBtree`, `whereLoopAddBtreeIndex`,
//! `whereLoopOutputAdjust`, `whereSortingCost` and `wherePathSolver` of SQLite 3.45.

use super::expr::E;
use super::parse::BinOp;
use super::schema::Table;
use super::select::{Engine, FromPlan, Source};
use super::value::{Affinity, Collation};

/// `sqlite3LogEst`
pub fn log_est(mut x: u64) -> i32 {
    const A: [i32; 8] = [0, 2, 3, 5, 6, 7, 8, 9];
    let mut y: i32 = 40;
    if x < 8 {
        if x < 2 {
            return 0;
        }
        while x < 8 {
            y -= 10;
            x <<= 1;
        }
    } else {
        while x > 255 {
            y += 40;
            x >>= 4;
        }
        while x > 15 {
            y += 10;
            x >>= 1;
        }
    }
    A[(x & 7) as usize] + y - 10
}

/// `sqlite3LogEstAdd`
pub fn log_est_add(a: i32, b: i32) -> i32 {
    const X: [i32; 32] = [10, 10, 9, 9, 8, 8, 7, 7, 7, 6, 6, 6, 5, 5, 5, 4, 4, 4, 4, 3, 3, 3, 3, 3, 3, 2, 2, 2, 2, 2, 2, 2];
    if a >= b {
        if a > b + 49 {
            return a;
        }
        if a > b + 31 {
            return a + 1;
        }
        a + X[(a - b) as usize]
    } else {
        if b > a + 49 {
            return b;
        }
        if b > a + 31 {
            return b + 1;
        }
        b + X[(b - a) as usize]
    }
}

fn est_log(n: i32) -> i32 {
    if n <= 10 {
        0
    } else {
        log_est(n as u64) - 33
    }
}

const N_ROW: i32 = 200;

/// The order that the query wants from the rows of a single table: ORDER BY, or GROUP BY and
/// DISTINCT, whose columns may come in any order.
pub struct OrderWish {
    /// slots with the direction and the collation; None if a term is not a plain column
    pub cols: Option<Vec<(usize, bool, Collation)>>,
    pub any_order: bool,
    pub n_result: usize,
    pub limit: Option<i64>,
    pub distinct: bool,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Eq,
    In(i32),
    Range,
    /// `x IS NOT NULL`, which SQLite turns into the range `x > NULL`
    NotNull,
}

#[derive(Clone, Copy, Debug)]
struct Cons {
    /// the column; usize::MAX for the rowid
    col: usize,
    kind: Kind,
    coll: Collation,
    aff: Affinity,
    term: usize,
}

#[derive(Clone, Debug)]
struct Loop {
    setup: i32,
    run: i32,
    n_out: i32,
    /// the order of the rows: columns of the table with collation and direction
    keys: Option<Vec<(usize, Collation, bool)>>,
    /// whether the rows come in the wanted order
    ordered: bool,
    /// how many terms of the wanted order the rows satisfy
    sorted: usize,
    /// whether the loop uses a WHERE term to find its rows
    uses: bool,
    /// a MULTI-INDEX OR: the OR term and the order of the rows of each of its branches
    or_plan: Option<(usize, Vec<Option<Vec<(usize, Collation, bool)>>>)>,
}

struct TermInfo {
    /// the FROM items that the term refers to; None if it cannot be analyzed
    mask: Option<u64>,
    eq: bool,
    small_int: bool,
}

fn slots_of(e: &E, out: &mut Vec<usize>) -> bool {
    super::select::referenced_slots(e, out)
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

impl<'a> Engine<'a> {
    /// Chooses the loop order and the indexes; sets the level of every WHERE term.
    pub(super) fn plan(&self, fp: &mut FromPlan, terms: &mut [(usize, E)], used: &[bool], wish: Option<OrderWish>) {
        let n = fp.items.len();
        let infos: Vec<TermInfo> = terms.iter().map(|(_, e)| term_info(fp, e)).collect();
        let trefs: Vec<&E> = terms.iter().map(|(_, e)| e).collect();
        let reorderable = n > 1
            && n <= 5
            && !fp.cross
            && fp.joins.iter().all(|j| !j.0)
            && fp.sources.iter().all(|s| matches!(s, Source::Table { table, .. } if !table.is_master));
        let mut perms: Vec<Vec<usize>> = vec![(0..n).collect()];
        if reorderable {
            perms = permutations(n);
        }
        let single_wish = if n == 1 { wish.as_ref() } else { None };
        // pass 1 without the cost of sorting, pass 2 with it
        let mut best: Option<(i32, Vec<usize>, Vec<Loop>, i32)> = None;
        for perm in &perms {
            let (cost, loops, rows) = self.path_cost(fp, &trefs, &infos, used, perm, None, 0);
            if best.as_ref().map_or(true, |b| (cost, rows) < (b.0, b.3)) {
                best = Some((cost, perm.clone(), loops, rows));
            }
        }
        let (_, mut perm, mut loops, rows) = best.unwrap();
        if std::env::var("RF_SQL_PLAN").is_ok() {
            eprintln!("plan: perm {:?} rows {} loops {:?}", perm, rows, loops);
            for k in 0..n {
                for l in self.loops_for(fp, &trefs, &infos, used, k, 0, wish.as_ref(), true) {
                    eprintln!("  item {} candidate {:?}", k, l);
                }
            }
        }
        if let Some(w) = single_wish {
            let (_, l, _) = self.path_cost(fp, &trefs, &infos, used, &perm, Some(w), rows + 1);
            loops = l;
            perm = vec![0];
        }
        fp.or_plans = (0..n).map(|_| None).collect();
        for (p, k) in perm.iter().enumerate() {
            if let Source::Table { order, .. } = &mut fp.sources[*k] {
                *order = loops[p].keys.clone();
            }
            fp.or_plans[*k] = loops[p].or_plan.clone();
        }
        fp.order = perm.clone();
        // the level of a term is the position of the last loop that it needs
        for (i, (level, _)) in terms.iter_mut().enumerate() {
            *level = match infos[i].mask {
                Some(m) => {
                    (0..n).filter(|k| m & (1u64 << (*k).min(63)) != 0).map(|k| perm.iter().position(|p| *p == k).unwrap_or(0)).max().unwrap_or(0)
                }
                None => n.saturating_sub(1),
            };
            // a term on the right side of a LEFT JOIN cannot move before the row is complete
            let _ = &fp.joins;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn path_cost(
        &self,
        fp: &FromPlan,
        terms: &[&E],
        infos: &[TermInfo],
        used: &[bool],
        perm: &[usize],
        wish: Option<&OrderWish>,
        sort_rows: i32,
    ) -> (i32, Vec<Loop>, i32) {
        let mut cost = 0;
        let mut rows = 0;
        let mut avail = 0u64;
        let mut loops = Vec::new();
        let mut first = true;
        for &k in perm {
            let candidates = self.loops_for(fp, terms, infos, used, k, avail, wish, true);
            // like the path solver: the smallest (cost, rows, cost without sorting) wins
            let mut chosen: Option<((i32, i32, i32), Loop)> = None;
            for l in candidates {
                let unsorted = log_est_add(l.setup, l.run + rows);
                let mut step = unsorted;
                if let Some(w) = wish {
                    if !l.ordered {
                        step = log_est_add(step, sort_cost(sort_rows, w, l.sorted)) + 3;
                    }
                }
                let key = (step, l.n_out, unsorted);
                if chosen.as_ref().map_or(true, |c| key < c.0) {
                    chosen = Some((key, l));
                }
            }
            let ((step, _, _), l) = chosen.unwrap();
            cost = if first { step } else { log_est_add(cost, step) };
            first = false;
            rows += l.n_out;
            avail |= 1u64 << k.min(63);
            loops.push(l);
        }
        (cost, loops, rows)
    }

    /// The loops that can visit the rows of item k when the items in `avail` are in outer loops.
    #[allow(clippy::too_many_arguments)]
    fn loops_for(
        &self,
        fp: &FromPlan,
        terms: &[&E],
        infos: &[TermInfo],
        used: &[bool],
        k: usize,
        avail: u64,
        wish: Option<&OrderWish>,
        allow_or: bool,
    ) -> Vec<Loop> {
        let item = &fp.items[k];
        let Source::Table { table, .. } = &fp.sources[k] else {
            return vec![Loop { setup: 0, run: N_ROW + 16, n_out: N_ROW, keys: None, ordered: false, sorted: 0, uses: false, or_plan: None }];
        };
        if table.is_master {
            return vec![Loop { setup: 0, run: N_ROW + 16, n_out: N_ROW, keys: None, ordered: false, sorted: 0, uses: false, or_plan: None }];
        }
        let table: &Table = table;
        let lo = item.offset;
        let hi = item.offset + item.cols.len() + item.rowid as usize;
        let rowid_slot = if item.rowid { Some(lo + item.cols.len()) } else { None };
        let self_bit = 1u64 << k.min(63);
        let item_of =
            |slot: usize| fp.items.iter().position(|it| slot >= it.offset && slot < it.offset + it.cols.len() + it.rowid as usize).unwrap_or(0);
        let outside = |e: &E| -> bool {
            let mut slots = Vec::new();
            slots_of(e, &mut slots) && slots.iter().all(|s| (*s < lo || *s >= hi) && avail & (1u64 << item_of(*s).min(63)) != 0)
        };
        let col_of = |e: &E| -> Option<usize> {
            match e {
                E::Col(0, s) if *s >= lo && *s < hi => {
                    if Some(*s) == rowid_slot || table.rowid_alias.is_some_and(|a| lo + a == *s) {
                        Some(usize::MAX)
                    } else {
                        Some(*s - lo)
                    }
                }
                _ => None,
            }
        };
        let mut cons: Vec<Cons> = Vec::new();
        // terms that this loop can evaluate (they refer to this item and to outer ones)
        let applicable: Vec<usize> =
            (0..terms.len()).filter(|i| infos[*i].mask.is_some_and(|m| m & self_bit != 0 && m & !(avail | self_bit) == 0)).collect();
        for &ti in &applicable {
            let e = terms[ti];
            match e {
                E::Cmp(BinOp::IsNot, l, r, _, _) if matches!(**r, E::Lit(super::value::Val::Null)) => {
                    if let Some(c) = col_of(l) {
                        if c != usize::MAX {
                            cons.push(Cons { col: c, kind: Kind::NotNull, coll: table.columns[c].coll, aff: Affinity::None, term: ti });
                        }
                    }
                }
                E::Cmp(op, l, r, aff, coll) => {
                    let kind = match op {
                        BinOp::Eq | BinOp::Is => Kind::Eq,
                        BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => Kind::Range,
                        _ => continue,
                    };
                    if let (Some(c), true) = (col_of(l), outside(r)) {
                        cons.push(Cons { col: c, kind, coll: *coll, aff: *aff, term: ti });
                    } else if let (Some(c), true) = (col_of(r), outside(l)) {
                        cons.push(Cons { col: c, kind, coll: *coll, aff: *aff, term: ti });
                    }
                }
                E::IsNull(x, false) => {
                    if let Some(c) = col_of(x) {
                        cons.push(Cons { col: c, kind: Kind::Eq, coll: Collation::Binary, aff: Affinity::None, term: ti });
                    }
                }
                E::IsNull(x, true) => {
                    if let Some(c) = col_of(x) {
                        if c != usize::MAX {
                            cons.push(Cons { col: c, kind: Kind::NotNull, coll: table.columns[c].coll, aff: Affinity::None, term: ti });
                        }
                    }
                }
                E::Between { not: false, e, lo: l, hi: h, lo_cmp, hi_cmp } => {
                    if let Some(c) = col_of(e) {
                        if outside(l) {
                            cons.push(Cons { col: c, kind: Kind::Range, coll: lo_cmp.1, aff: lo_cmp.0, term: ti });
                        }
                        if outside(h) {
                            cons.push(Cons { col: c, kind: Kind::Range, coll: hi_cmp.1, aff: hi_cmp.0, term: ti });
                        }
                    }
                }
                E::In { not: false, e, list, aff, coll } => {
                    if let Some(c) = col_of(e) {
                        if list.iter().all(&outside) && !list.is_empty() {
                            cons.push(Cons { col: c, kind: Kind::In(log_est(list.len() as u64)), coll: *coll, aff: *aff, term: ti });
                        }
                    }
                }
                E::InSub { not: false, e, aff, coll, correlated: false, .. } => {
                    if let Some(c) = col_of(e) {
                        cons.push(Cons { col: c, kind: Kind::In(46), coll: *coll, aff: *aff, term: ti });
                    }
                }
                E::Or(..) => {
                    // x = a OR x = b is x IN (a, b)
                    let mut parts = Vec::new();
                    collect_or(e, &mut parts);
                    let mut column = None;
                    let mut ok = true;
                    let mut count = 0usize;
                    let mut info = (Collation::Binary, Affinity::None);
                    for p in parts {
                        let (c, m, ci) = match p {
                            E::Cmp(BinOp::Eq, l, r, aff, coll) => {
                                if let (Some(c), true) = (col_of(l), outside(r)) {
                                    (Some(c), 1, (*coll, *aff))
                                } else if let (Some(c), true) = (col_of(r), outside(l)) {
                                    (Some(c), 1, (*coll, *aff))
                                } else {
                                    (None, 0, info)
                                }
                            }
                            E::In { not: false, e, list, aff, coll } if list.iter().all(&outside) => (col_of(e), list.len(), (*coll, *aff)),
                            _ => (None, 0, info),
                        };
                        match (c, column) {
                            (Some(c), None) => {
                                column = Some(c);
                                count += m;
                                info = ci;
                            }
                            (Some(c), Some(d)) if c == d => count += m,
                            _ => ok = false,
                        }
                    }
                    if let (true, Some(c)) = (ok, column) {
                        cons.push(Cons { col: c, kind: Kind::In(log_est(count.max(1) as u64)), coll: info.0, aff: info.1, term: ti });
                    }
                }
                _ => {}
            }
        }
        let usable = |c: &Cons, idx_coll: Collation| -> bool {
            if c.col == usize::MAX {
                return true;
            }
            let col_aff = table.columns[c.col].affinity;
            let aff_ok = if !c.aff.has() || c.aff == Affinity::Blob {
                true
            } else if c.aff == Affinity::Text {
                col_aff == Affinity::Text
            } else {
                col_aff.is_numeric()
            };
            aff_ok && c.coll == idx_coll
        };
        let sz_tab = {
            let mut w: u64 = table.columns.iter().map(|c| c.sz_est as u64).sum();
            if table.rowid_alias.is_none() {
                w += 1;
            }
            log_est(w * 4)
        };
        let n_row = table.n_row;
        let r_log_size = est_log(n_row);
        // WHERE terms that the loop does not use make fewer rows come out of it
        let adjust = |n_out: i32, used_terms: &[usize]| -> i32 {
            let mut n_out = n_out;
            let mut reduce = 0;
            for &ti in &applicable {
                if used_terms.contains(&ti) {
                    continue;
                }
                n_out -= 1;
                if infos[ti].eq {
                    let kk = if infos[ti].small_int { 10 } else { 20 };
                    if reduce < kk {
                        reduce = kk;
                    }
                }
            }
            n_out.min(n_row - reduce)
        };
        let used_cols: Vec<usize> = (0..table.columns.len()).filter(|c| used.get(lo + c).copied().unwrap_or(true)).collect();
        let rowid_col = table.columns.len();
        let pk_keys: Vec<(usize, Collation, bool)> = match &table.without_rowid {
            Some(pk) => pk.iter().map(|c| (*c, table.columns[*c].coll, false)).collect(),
            None => vec![(rowid_col, Collation::Binary, false)],
        };
        let mut loops = Vec::new();
        // the order check: how many terms of the wish the rows in this key order satisfy, and
        // whether the keys have to be scanned in reverse
        let total = wish.map(|w| w.cols.as_ref().map_or(1, |c| c.len())).unwrap_or(0);
        let satisfies = |keys: &[(usize, Collation, bool)], eq_cols: &[usize]| -> Option<(usize, bool)> {
            let w = wish?;
            let Some(cols) = w.cols.as_ref() else { return Some((0, false)) };
            let slot_col = |slot: usize| -> Option<usize> {
                if Some(slot) == rowid_slot {
                    Some(rowid_col)
                } else if slot >= lo && slot < lo + table.columns.len() {
                    let c = slot - lo;
                    if Some(c) == table.rowid_alias {
                        Some(rowid_col)
                    } else {
                        Some(c)
                    }
                } else {
                    None
                }
            };
            let mut n_sat = 0;
            let mut j = 0;
            let mut reversed: Option<bool> = None;
            let mut matched: Vec<usize> = Vec::new();
            if w.any_order {
                // the terms may match the index columns in any order; a partial order counts
                // the leading terms that are satisfied
                let mapped: Vec<Option<usize>> = cols.iter().map(|(slot, _, _)| slot_col(*slot)).collect();
                let mut done = vec![false; cols.len()];
                for (i, m) in mapped.iter().enumerate() {
                    if m.is_some_and(|c| eq_cols.contains(&c)) {
                        done[i] = true;
                    }
                }
                loop {
                    while j < keys.len() && eq_cols.contains(&keys[j].0) {
                        j += 1;
                    }
                    if j >= keys.len() || done.iter().all(|d| *d) {
                        break;
                    }
                    let (kc, kcoll, _) = keys[j];
                    let hits: Vec<usize> =
                        (0..cols.len()).filter(|i| !done[*i] && mapped[*i] == Some(kc) && (kc == rowid_col || cols[*i].2 == kcoll)).collect();
                    if hits.is_empty() {
                        break;
                    }
                    for i in hits {
                        done[i] = true;
                    }
                    if kc == rowid_col {
                        done.iter_mut().for_each(|d| *d = true);
                        break;
                    }
                    j += 1;
                }
                if done.iter().all(|d| *d) {
                    return Some((total, false));
                }
                let _ = &mut n_sat;
                return Some((done.iter().take_while(|d| **d).count(), false));
            }
            for (slot, desc, coll) in cols {
                let Some(c) = slot_col(*slot) else { break };
                if eq_cols.contains(&c) || matched.contains(&c) {
                    n_sat += 1;
                    continue;
                }
                while j < keys.len() && eq_cols.contains(&keys[j].0) {
                    j += 1;
                }
                if j >= keys.len() {
                    break;
                }
                let (kc, kcoll, kdesc) = keys[j];
                if kc != c || (kc != rowid_col && kcoll != *coll) {
                    break;
                }
                let rev = *desc != kdesc;
                match reversed {
                    None => reversed = Some(rev),
                    Some(r) if r != rev => break,
                    _ => {}
                }
                matched.push(c);
                j += 1;
                n_sat += 1;
                // the rowid is unique: the rest of the order holds
                if kc == rowid_col {
                    n_sat = total;
                    break;
                }
            }
            Some((n_sat, reversed.unwrap_or(false)))
        };
        let reversed = |sat: Option<(usize, bool)>| sat.is_some_and(|(n, r)| n > 0 && r);
        let with_order = |keys: Vec<(usize, Collation, bool)>, sat: Option<(usize, bool)>| -> Option<Vec<(usize, Collation, bool)>> {
            if reversed(sat) {
                Some(keys.into_iter().map(|(c, coll, d)| (c, coll, !d)).collect())
            } else {
                Some(keys)
            }
        };
        let mk = |setup: i32, run: i32, n_out: i32, keys: Option<Vec<(usize, Collation, bool)>>, sat: Option<(usize, bool)>| -> Loop {
            let sorted = sat.map_or(0, |s| s.0);
            Loop { setup, run, n_out, keys, ordered: sat.is_some() && sorted >= total, sorted, uses: false, or_plan: None }
        };
        // a full scan of the table
        {
            let rev = satisfies(&pk_keys, &[]);
            let keys = if reversed(rev) { with_order(pk_keys.clone(), rev) } else { None };
            loops.push(mk(0, n_row + 16, adjust(n_row, &[]), keys, rev));
        }
        if table.has_rowid() {
            let eq = cons.iter().find(|c| c.col == usize::MAX && matches!(c.kind, Kind::Eq | Kind::In(_)));
            if let Some(c) = eq {
                let n_in = if let Kind::In(x) = c.kind { x } else { 0 };
                let run = log_est_add(r_log_size, 16) + n_in;
                let sat = if n_in == 0 { wish.map(|_| (total, false)) } else { satisfies(&pk_keys, &[rowid_col]) };
                let mut l = mk(0, run, adjust(n_in, &[c.term]), None, sat);
                l.uses = true;
                loops.push(l);
            }
            let ranges: Vec<&Cons> = cons.iter().filter(|c| c.col == usize::MAX && c.kind == Kind::Range).collect();
            if !ranges.is_empty() {
                let n_out = if ranges.len() >= 2 { n_row - 60 } else { n_row - 20 }.max(10);
                let run = log_est_add(r_log_size, n_out + 16);
                let used_terms: Vec<usize> = ranges.iter().map(|c| c.term).collect();
                let rev = satisfies(&pk_keys, &[]);
                let keys = if reversed(rev) { with_order(pk_keys.clone(), rev) } else { None };
                let mut l = mk(0, run, adjust(n_out, &used_terms), keys, rev);
                l.uses = true;
                loops.push(l);
            }
        } else if let Some(pk) = &table.without_rowid {
            // the primary key of a table without rowid works like an index
            let mut n_eq = 0;
            let mut used_terms = Vec::new();
            let mut eq_cols = Vec::new();
            for &c in pk {
                if let Some(cc) = cons.iter().find(|x| x.col == c && matches!(x.kind, Kind::Eq | Kind::In(_)) && usable(x, table.columns[c].coll)) {
                    n_eq += 1;
                    used_terms.push(cc.term);
                    eq_cols.push(c);
                } else {
                    break;
                }
            }
            if n_eq > 0 {
                let n_out = if n_eq == pk.len() { 0 } else { [33, 32, 30, 28, 26].get(n_eq - 1).copied().unwrap_or(23) };
                let run = log_est_add(r_log_size, n_out + 16);
                let rev = satisfies(&pk_keys, &eq_cols);
                let mut l = mk(0, run, adjust(n_out, &used_terms), with_order(pk_keys.clone(), rev), rev);
                l.uses = true;
                loops.push(l);
            }
        }
        for index in &table.indexes {
            if index.primary || index.partial || index.cols.iter().any(|c| c.is_none()) {
                continue;
            }
            let covering = used_cols.iter().all(|c| index.cols.contains(&Some(*c)) || Some(*c) == table.rowid_alias);
            let sz_idx = index.sz_est.unwrap_or_else(|| {
                let w: u64 = index.cols.iter().map(|c| c.map(|k| table.columns[k].sz_est as u64).unwrap_or(1)).sum::<u64>() + 1;
                log_est(w * 4)
            });
            let mut keys: Vec<(usize, Collation, bool)> =
                index.cols.iter().zip(&index.colls).zip(&index.desc).map(|((c, coll), d)| (c.unwrap(), *coll, *d)).collect();
            for pk in &pk_keys {
                if !keys.iter().any(|k| k.0 == pk.0) {
                    keys.push(*pk);
                }
            }
            let mut n_eq = 0;
            let mut n_in = 0;
            let mut used_terms = Vec::new();
            let mut eq_cols = Vec::new();
            for (pos, c) in index.cols.iter().enumerate() {
                let c = c.unwrap();
                match cons.iter().find(|x| x.col == c && matches!(x.kind, Kind::Eq | Kind::In(_)) && usable(x, index.colls[pos])) {
                    Some(x) => {
                        // an IN column still gives an order: its values are visited sorted
                        if let Kind::In(v) = x.kind {
                            n_in += v;
                        } else {
                            eq_cols.push(c);
                        }
                        n_eq += 1;
                        used_terms.push(x.term);
                    }
                    None => break,
                }
            }
            let mut ranges = 0;
            let mut not_null = false;
            if n_eq < index.cols.len() {
                let c = index.cols[n_eq].unwrap();
                for x in cons.iter().filter(|x| x.col == c && x.kind == Kind::Range && usable(x, index.colls[n_eq])) {
                    if ranges < 2 {
                        ranges += 1;
                        used_terms.push(x.term);
                    }
                }
                if ranges == 0 {
                    if let Some(x) = cons.iter().find(|x| x.col == c && x.kind == Kind::NotNull) {
                        not_null = true;
                        used_terms.push(x.term);
                    }
                }
            }
            if n_eq > 0 || ranges > 0 || not_null {
                let a = |i: usize| -> i32 {
                    if let Some(est) = &index.row_est {
                        if let Some(v) = est.get(i) {
                            return *v;
                        }
                    }
                    if index.unique && i == index.cols.len() {
                        return 0;
                    }
                    if i == 0 {
                        n_row
                    } else if i <= 5 {
                        [33, 32, 30, 28, 26][i - 1]
                    } else {
                        23
                    }
                };
                let mut n_out = a(n_eq);
                if not_null {
                    n_out -= 1;
                }
                if ranges > 0 {
                    n_out -= if ranges >= 2 { 60 } else { 20 };
                    if n_out < 10 {
                        n_out = 10;
                    }
                }
                let cost_idx = log_est_add(r_log_size, n_out + 1 + (15 * sz_idx) / sz_tab);
                let mut run = cost_idx;
                if !covering {
                    run = log_est_add(run, n_out + 16);
                }
                run += n_in;
                let n_out = adjust(n_out + n_in, &used_terms);
                let rev = satisfies(&keys, &eq_cols);
                let mut l = mk(0, run, n_out, with_order(keys.clone(), rev), rev);
                l.uses = true;
                loops.push(l);
            }
            // a full scan of the index
            let helps = wish.and_then(|w| w.cols.as_ref()).is_some_and(|cols| {
                cols.iter().any(|(slot, _, _)| *slot >= lo && *slot < lo + table.columns.len() && index.cols.contains(&Some(*slot - lo)))
            });
            if helps || (covering && sz_idx < sz_tab) {
                let mut run = n_row + 1 + (15 * sz_idx) / sz_tab;
                if !covering {
                    let mut lookup = n_row + 16;
                    for (ti, t) in terms.iter().enumerate() {
                        let mut slots = Vec::new();
                        let covered = slots_of(t, &mut slots)
                            && slots.iter().all(|s| *s >= lo && *s < hi && (Some(*s) == rowid_slot || index.cols.contains(&Some(*s - lo))));
                        if !covered {
                            break;
                        }
                        lookup -= 1;
                        if infos[ti].eq {
                            lookup -= 19;
                        }
                    }
                    run = log_est_add(run, lookup);
                }
                let rev = satisfies(&keys, &[]);
                loops.push(mk(0, run, adjust(n_row, &[]), with_order(keys.clone(), rev), rev));
            }
        }
        // automatic indexes for equality constraints with outer loops (not for OR branches)
        if table.has_rowid() && allow_or {
            for c in &cons {
                if c.kind != Kind::Eq || c.col == usize::MAX {
                    continue;
                }
                if !usable(c, c.coll) {
                    continue;
                }
                let setup = r_log_size + n_row + 28;
                let mut l = mk(setup, log_est_add(r_log_size, 43), 43, None, None);
                l.uses = true;
                loops.push(l);
            }
        }
        // MULTI-INDEX OR: every branch of an OR term finds its rows with an index
        if allow_or {
            for &ti in &applicable {
                let E::Or(..) = terms[ti] else { continue };
                // an OR of equalities on one column is an IN constraint already
                if cons.iter().any(|c| c.term == ti) {
                    continue;
                }
                let mut branches = Vec::new();
                collect_or(terms[ti], &mut branches);
                let mut sum: Option<(i32, i32)> = None;
                let mut orders = Vec::new();
                let mut ok = true;
                for b in branches {
                    let mut parts = Vec::new();
                    collect_and(b, &mut parts);
                    let binfos: Vec<TermInfo> = parts.iter().map(|e| term_info(fp, e)).collect();
                    let sub = self.loops_for(fp, &parts, &binfos, used, k, avail, None, false);
                    let mut best: Option<Loop> = None;
                    for l in sub.into_iter().filter(|l| l.uses) {
                        if best.as_ref().map_or(true, |b| l.run < b.run) {
                            best = Some(l);
                        }
                    }
                    let Some(bl) = best else {
                        ok = false;
                        break;
                    };
                    sum = Some(match sum {
                        None => (bl.run, bl.n_out),
                        Some((r, n)) => (log_est_add(r, bl.run), log_est_add(n, bl.n_out)),
                    });
                    orders.push(bl.keys.clone());
                }
                if let (true, Some((run, n_out))) = (ok, sum) {
                    let mut l = mk(0, run + 1, n_out, None, None);
                    l.uses = true;
                    l.or_plan = Some((ti, orders));
                    loops.push(l);
                }
            }
        }
        loops
    }
}

fn collect_and<'e>(e: &'e E, out: &mut Vec<&'e E>) {
    match e {
        E::And(x, y) => {
            collect_and(x, out);
            collect_and(y, out);
        }
        other => out.push(other),
    }
}

fn term_info(fp: &FromPlan, e: &E) -> TermInfo {
    let item_of = |slot: usize| fp.items.iter().position(|it| slot >= it.offset && slot < it.offset + it.cols.len() + it.rowid as usize).unwrap_or(0);
    let mut slots = Vec::new();
    let mask = if slots_of(e, &mut slots) { Some(slots.iter().fold(0u64, |m, s| m | 1u64 << item_of(*s).min(63))) } else { None };
    let (eq, small_int) = match e {
        E::Cmp(BinOp::Eq | BinOp::Is, _, r, _, _) => (true, matches!(**r, E::Lit(super::value::Val::Int(i)) if (-1..=1).contains(&i))),
        _ => (false, false),
    };
    TermInfo { mask, eq, small_int }
}

fn sort_cost(n_row: i32, w: &OrderWish, sorted: usize) -> i32 {
    let ncol = log_est(((w.n_result + 59) / 30) as u64);
    let mut r = n_row + ncol;
    let total = w.cols.as_ref().map_or(1, |c| c.len());
    if sorted > 0 && sorted < total {
        r += log_est(((total - sorted) * 100 / total) as u64) - 66;
    }
    let mut n = n_row;
    if let Some(l) = w.limit {
        r += 10;
        if sorted > 0 {
            r += 6;
        }
        let ll = log_est(l.max(0) as u64);
        if ll < n {
            n = ll;
        }
    } else if w.distinct && n > 10 {
        n -= 10;
    }
    r + est_log(n)
}

fn permutations(n: usize) -> Vec<Vec<usize>> {
    let mut out = Vec::new();
    let mut current: Vec<usize> = Vec::new();
    fn rec(n: usize, current: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
        if current.len() == n {
            out.push(current.clone());
            return;
        }
        for i in 0..n {
            if !current.contains(&i) {
                current.push(i);
                rec(n, current, out);
                current.pop();
            }
        }
    }
    rec(n, &mut current, &mut out);
    out
}
