//! Port of `refinery.lib.qr.finders`: finds the finder patterns of codes in a picture.

use std::cell::{OnceCell, RefCell};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::OnceLock;

use super::binarize::rows_of;
use super::pymath::{hypot, sum};
use super::tables::FINDER_SIZE;
use crate::image::ops::{self, Filter, Method};
use crate::image::Image;

pub const STRONG_SUPPORT: f64 = 0.34;
const FAINT_SUPPORT: f64 = 0.12;
const SLANT: f64 = 4.5;
const SKEW: f64 = 1.6;
const LEAST_WIDTH: i64 = 7;
const LEAST_MIDDLE: f64 = 1.5;
const WEAK_KEPT: usize = 2000;
const LOOKS: usize = 240;
const GRID: usize = 21;
const FIRST_LOOK_SCORE: f64 = 0.5;
const SECOND_LOOK_SCORE: f64 = 0.6;
pub const CLEAR_SUPPORT: f64 = 0.5;
const CLEAR_SKEW: f64 = 1.15;
const FS: f64 = FINDER_SIZE as f64;

/// Python's comparison of tuples of floats.
pub fn cmp_tuple(a: &[f64], b: &[f64]) -> Ordering {
    for (x, y) in a.iter().zip(b) {
        if x != y {
            return if x < y { Ordering::Less } else { Ordering::Greater };
        }
    }
    a.len().cmp(&b.len())
}

/// The center of a finder pattern, the width of its modules, and the share of clean lines.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Finder {
    pub x: f64,
    pub y: f64,
    pub module: f64,
    pub support: f64,
}

impl Finder {
    pub fn tuple(&self) -> [f64; 4] {
        [self.x, self.y, self.module, self.support]
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Crossing {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub support: f64,
}

impl Crossing {
    pub fn scaled(&self, factor: usize) -> Crossing {
        let f = factor as f64;
        Crossing { x: self.x * f, y: self.y * f, width: self.width * f, support: self.support }
    }

    fn tuple(&self) -> [f64; 4] {
        [self.x, self.y, self.width, self.support]
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Seed {
    pub support: f64,
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl Seed {
    fn tuple(&self) -> [f64; 5] {
        [self.support, self.x, self.y, self.width, self.height]
    }

    fn key(&self) -> [u64; 5] {
        let t = self.tuple();
        let norm = |v: f64| if v == 0.0 { 0u64 } else { v.to_bits() };
        [norm(t[0]), norm(t[1]), norm(t[2]), norm(t[3]), norm(t[4])]
    }
}

/// The middle of the third run, the width of all five, and the width of the third.
type Hit = (f64, i64, i64);

fn find(pixels: &[u8], value: u8, start: usize) -> Option<usize> {
    pixels.get(start..)?.iter().position(|&v| v == value).map(|p| p + start)
}

fn patterns_in_line(pixels: &[u8]) -> (Vec<Hit>, Vec<Hit>) {
    let mut edges: Vec<i64> = if pixels.first() == Some(&0xFF) { Vec::new() } else { vec![0, 0] };
    let mut position = find(pixels, 255, 0);
    while let Some(p) = position {
        edges.push(p as i64);
        match find(pixels, 0, p) {
            None => break,
            Some(q) => {
                edges.push(q as i64);
                position = find(pixels, 255, q);
            }
        }
    }
    if edges.len() < 5 {
        return (Vec::new(), Vec::new());
    }
    edges.push(pixels.len() as i64);
    let (mut even, mut odd) = (Vec::new(), Vec::new());
    for k in 0..edges.len().saturating_sub(5) {
        let (a, b, c, d, e, f) = (edges[k], edges[k + 1], edges[k + 2], edges[k + 3], edges[k + 4], edges[k + 5]);
        let total = f - a;
        let least = 3 * total;
        let most = 17 * total;
        let within = |v: i64| least < 70 * v && 70 * v < most;
        if within(b - a)
            && within(c - b)
            && within(e - d)
            && within(f - e)
            && 3 * least < 70 * (d - c)
            && 70 * (d - c) < 3 * most
            && total >= LEAST_WIDTH
        {
            let hit = ((c + d) as f64 / 2.0, total, d - c);
            if k & 1 == 0 {
                even.push(hit);
            } else {
                odd.push(hit);
            }
        }
    }
    (even, odd)
}

struct Group {
    place: f64,
    width: i64,
    places: f64,
    lines: Vec<i64>,
    widths: i64,
    middle: i64,
    until: f64,
}

impl Group {
    fn new(hit: Hit, lines: (i64, i64), until: f64) -> Group {
        let n = lines.1 - lines.0;
        Group {
            place: hit.0,
            width: hit.1,
            middle: hit.2,
            places: hit.0 * n as f64,
            widths: hit.1 * n,
            lines: (lines.0..lines.1).collect(),
            until,
        }
    }

    fn add(&mut self, hit: Hit, lines: (i64, i64), until: f64) {
        let n = lines.1 - lines.0;
        self.place = hit.0;
        self.width = hit.1;
        self.places += self.place * n as f64;
        self.lines.extend(lines.0..lines.1);
        self.widths += self.width * n;
        self.middle = self.middle.max(hit.2);
        self.until = until;
    }
}

fn clean_lines_c(c: &Crossing) -> f64 {
    c.support * c.width
}

fn clean_lines_s(s: &Seed) -> f64 {
    s.support * s.width
}

fn sort_desc_by<T>(v: &mut [T], key: impl Fn(&T) -> f64) {
    v.sort_by(|a, b| {
        let (ka, kb) = (key(a), key(b));
        if kb < ka {
            Ordering::Less
        } else if ka < kb {
            Ordering::Greater
        } else {
            Ordering::Equal
        }
    });
}

fn sort_asc_by<T>(v: &mut [T], key: impl Fn(&T) -> f64) {
    v.sort_by(|a, b| {
        let (ka, kb) = (key(a), key(b));
        if ka < kb {
            Ordering::Less
        } else if kb < ka {
            Ordering::Greater
        } else {
            Ordering::Equal
        }
    });
}

struct Crossings {
    turned: bool,
    least: f64,
    strong: Vec<Crossing>,
    weak: Vec<Crossing>,
    live: Vec<Group>,
}

impl Crossings {
    fn new(turned: bool, least: f64) -> Self {
        Crossings { turned, least, strong: Vec::new(), weak: Vec::new(), live: Vec::new() }
    }

    fn finish(&mut self, group: &Group) {
        let count = group.lines.len() as i64;
        let support = (count * count * FINDER_SIZE as i64) as f64 / count.max(3 * group.widths) as f64;
        if support < self.least || ((group.middle * FINDER_SIZE as i64 * count) as f64) < LEAST_MIDDLE * group.widths as f64 {
            return;
        }
        let n = count as usize;
        let mut x = group.places / count as f64;
        let mut y = (group.lines[(n - 1) / 2] + group.lines[n / 2] + 1) as f64 / 2.0;
        if self.turned {
            std::mem::swap(&mut x, &mut y);
        }
        let crossing = Crossing { x, y, width: group.widths as f64 / count as f64, support };
        if support >= STRONG_SUPPORT {
            self.strong.push(crossing);
            return;
        }
        self.weak.push(crossing);
        if self.weak.len() >= 2 * WEAK_KEPT {
            sort_desc_by(&mut self.weak, clean_lines_c);
            self.weak.truncate(WEAK_KEPT);
        }
    }

    fn add(&mut self, lines: (i64, i64), hits: &[Hit]) {
        let mut live = Vec::new();
        for group in std::mem::take(&mut self.live) {
            if group.until >= lines.0 as f64 {
                live.push(group);
            } else {
                self.finish(&group);
            }
        }
        sort_asc_by(&mut live, |g| g.place);
        let places: Vec<f64> = live.iter().map(|g| g.place).collect();
        let mut fresh = Vec::new();
        let last_line = lines.1 - 1;
        for &hit in hits {
            let (x, width, _) = hit;
            let (reach, close) = if width > 10 { (width as f64 / 7.0, width as f64 / 5.0) } else { (1.5, 2.0) };
            let until = last_line as f64 + if width > 7 { width as f64 / 3.5 } else { 2.0 };
            let first = places.partition_point(|&p| p < x - reach);
            let end = places.partition_point(|&p| p <= x + reach).max(first);
            let mut matched = false;
            for group in live[first..end].iter_mut() {
                let dw = (group.width - width) as f64;
                if *group.lines.last().unwrap() < lines.0 && -close <= dw && dw <= close {
                    group.add(hit, lines, until);
                    matched = true;
                    break;
                }
            }
            if !matched {
                fresh.push(Group::new(hit, lines, until));
            }
        }
        live.extend(fresh);
        self.live = live;
    }

    fn all(mut self) -> Vec<Crossing> {
        for group in std::mem::take(&mut self.live) {
            self.finish(&group);
        }
        let mut out = self.strong;
        out.extend(self.weak);
        out
    }
}

/// `crossings(dark, turned, least)`: for dark patterns and for light ones.
pub fn crossings(dark: &Image, turned: bool, least: f64) -> (Vec<Crossing>, Vec<Crossing>) {
    let mut both = [Crossings::new(turned, least), Crossings::new(turned, least)];
    let rows = rows_of(dark);
    let mut end = 0i64;
    let mut k = 0;
    while k < rows.len() {
        let mut j = k + 1;
        while j < rows.len() && rows[j] == rows[k] {
            j += 1;
        }
        let start = end;
        end += (j - k) as i64;
        let (dark_hits, light_hits) = patterns_in_line(rows[k]);
        if !dark_hits.is_empty() {
            both[0].add((start, end), &dark_hits);
        }
        if !light_hits.is_empty() {
            both[1].add((start, end), &light_hits);
        }
        k = j;
    }
    let [a, b] = both;
    (a.all(), b.all())
}

struct Ring {
    pick: Vec<usize>,
    columns: Vec<f64>,
    rows: Vec<f64>,
}

impl Ring {
    fn new(least: f64, most: f64) -> Ring {
        let middle = (GRID - 1) as f64 / 2.0;
        let mut ring = Ring { pick: Vec::new(), columns: Vec::new(), rows: Vec::new() };
        for row in 0..GRID {
            for column in 0..GRID {
                let (c, r) = (column as f64 - middle, row as f64 - middle);
                let d = FS / GRID as f64 * hypot(c, r);
                if least <= d && d <= most {
                    ring.pick.push(row * GRID + column);
                    ring.columns.push(c);
                    ring.rows.push(r);
                }
            }
        }
        ring
    }

    fn sum(&self, values: &[u8]) -> u64 {
        self.pick.iter().map(|&k| values[k] as u64).sum()
    }
}

struct Shape {
    dark: Ring,
    light: Ring,
    core: Ring,
}

fn shapes() -> &'static [Shape; 3] {
    static S: OnceLock<[Shape; 3]> = OnceLock::new();
    S.get_or_init(|| {
        [1.0, 0.85, 0.72].map(|scale: f64| Shape {
            dark: Ring::new(0.0, 1.5 * scale),
            light: Ring::new(2.05 * scale, 2.55 * scale),
            core: Ring::new(0.0, 2.3 * scale),
        })
    })
}

/// The ring cells for the tests: for each shape, the picked indices of dark, light and core.
pub fn ring_indices() -> Vec<Vec<usize>> {
    shapes().iter().flat_map(|s| [s.dark.pick.clone(), s.light.pick.clone(), s.core.pick.clone()]).collect()
}

fn look(gray: &Image, x: f64, y: f64, width: f64, height: f64) -> Option<(f64, f64, f64)> {
    let (left, top, right, bottom) = (x - width / 2.0, y - height / 2.0, x + width / 2.0, y + height / 2.0);
    let cells = if left >= 0.0 && top >= 0.0 && right <= gray.width as f64 && bottom <= gray.height as f64 {
        ops::resize(gray, GRID, GRID, Filter::Box, Some([left, top, right, bottom])).ok()?.data
    } else {
        let bx = [width / GRID as f64, 0.0, left, 0.0, height / GRID as f64, top];
        ops::transform(gray, GRID, GRID, &Method::Affine(bx), Filter::Bilinear, 255).ok()?.data
    };
    let mut order = cells.clone();
    order.sort_unstable();
    let n = order.len() as i64;
    let dark = order[(n / 8) as usize] as i64;
    let light = order[(n + (-n).div_euclid(8)) as usize] as i64;
    let span = light - dark;
    if span == 0 {
        return None;
    }
    let darkness: Vec<u8> = cells.iter().map(|&v| (light - v as i64).clamp(0, span) as u8).collect();
    let mut score = 0.0f64;
    let all = shapes();
    let mut core = &all[0].core;
    for shape in all.iter() {
        let inner = shape.dark.sum(&darkness) as f64 / (span * shape.dark.pick.len() as i64) as f64;
        let outer = shape.light.sum(&darkness) as f64 / (span * shape.light.pick.len() as i64) as f64;
        let value = inner.min(1.0 - outer);
        if value > score {
            score = value;
            core = &shape.core;
        }
    }
    if score < FIRST_LOOK_SCORE {
        return None;
    }
    let weights: Vec<f64> = core.pick.iter().map(|&k| darkness[k] as f64).collect();
    let mass: f64 = core.pick.iter().map(|&k| darkness[k] as u64).sum::<u64>() as f64;
    let dx = sum(weights.iter().zip(&core.columns).map(|(w, c)| w * c)) / mass;
    let dy = sum(weights.iter().zip(&core.rows).map(|(w, r)| w * r)) / mass;
    Some((score, x + dx * width / GRID as f64, y + dy * height / GRID as f64))
}

/// `settle(gray, seed)`.
pub fn settle(gray: &Image, seed: &Seed) -> Option<Finder> {
    let Seed { support, mut x, mut y, width, height } = *seed;
    let first = look(gray, x, y, width, height);
    let again = match first {
        Some((_, fx, fy)) => look(gray, fx, fy, width, height),
        None => None,
    };
    let found = if let Some((likeness, ax, ay)) = again {
        x = ax;
        y = ay;
        likeness >= SECOND_LOOK_SCORE || support > CLEAR_SUPPORT
    } else {
        support > CLEAR_SUPPORT && width.max(height) <= CLEAR_SKEW * width.min(height)
    };
    if found {
        Some(Finder { x, y, module: (width * height).sqrt() / FS, support })
    } else {
        None
    }
}

fn py_max(a: f64, b: f64) -> f64 {
    // max(a, b) returns the first of equal values; a is kept unless b is larger
    if b > a {
        b
    } else {
        a
    }
}

fn py_min(a: f64, b: f64) -> f64 {
    if b < a {
        b
    } else {
        a
    }
}

/// The seed lists of a search.
#[derive(Clone, Copy)]
pub enum Seeds {
    Crossed,
    Slanted,
    All,
}

/// The dark finder patterns of one picture, given what its rows and its columns crossed.
pub struct FinderSearch {
    pub gray: Rc<Image>,
    rows: Vec<Crossing>,
    columns: Vec<Crossing>,
    settled: RefCell<HashMap<[u64; 5], Option<Finder>>>,
    crossed: OnceCell<Rc<Vec<Seed>>>,
    slanted: OnceCell<Rc<Vec<Seed>>>,
    all: OnceCell<Rc<Vec<Seed>>>,
}

fn sort_seeds_reverse(v: &mut [Seed]) {
    v.sort_by(|a, b| cmp_tuple(&b.tuple(), &a.tuple()));
}

impl FinderSearch {
    pub fn new(gray: Rc<Image>, rows: Vec<Crossing>, columns: Vec<Crossing>) -> Self {
        FinderSearch {
            gray,
            rows,
            columns,
            settled: RefCell::new(HashMap::new()),
            crossed: OnceCell::new(),
            slanted: OnceCell::new(),
            all: OnceCell::new(),
        }
    }

    pub fn seeds(&self, which: Seeds) -> Rc<Vec<Seed>> {
        match which {
            Seeds::Crossed => self
                .crossed
                .get_or_init(|| {
                    let mut v = self.pairs(STRONG_SUPPORT, SKEW, false);
                    sort_seeds_reverse(&mut v);
                    Rc::new(v)
                })
                .clone(),
            Seeds::Slanted => self
                .slanted
                .get_or_init(|| {
                    let mut v = self.pairs(FAINT_SUPPORT, SLANT, true);
                    sort_seeds_reverse(&mut v);
                    Rc::new(v)
                })
                .clone(),
            Seeds::All => {
                if let Some(v) = self.all.get() {
                    return v.clone();
                }
                let crossed = self.seeds(Seeds::Crossed);
                let mut v: Vec<Seed> = crossed.iter().copied().collect();
                for c in self.rows.iter().chain(self.columns.iter()) {
                    v.push(Seed { support: py_min(1.0, c.support) / 2.0, x: c.x, y: c.y, width: c.width, height: c.width });
                }
                sort_desc_by(&mut v, clean_lines_s);
                self.all.get_or_init(|| Rc::new(v)).clone()
            }
        }
    }

    fn pairs(&self, least: f64, skew: f64, slanted: bool) -> Vec<Seed> {
        let mut columns: Vec<Crossing> = self.columns.iter().filter(|c| c.support >= least).copied().collect();
        columns.sort_by(|a, b| cmp_tuple(&a.tuple(), &b.tuple()));
        let places: Vec<f64> = columns.iter().map(|c| c.x).collect();
        let mut out = Vec::new();
        for row in &self.rows {
            if row.support < least {
                continue;
            }
            let reach = py_max(1.5, row.width * 0.28);
            let lo = places.partition_point(|&p| p < row.x - reach);
            let hi = places.partition_point(|&p| p <= row.x + reach);
            for column in columns.iter().take(hi.max(lo)).skip(lo) {
                let (mut width, mut height) = (row.width, column.width);
                if !slanted {
                    width = (width + height) / 2.0;
                    height = width;
                }
                if (column.y - row.y).abs() <= py_max(1.5, height * 3.0 / 14.0)
                    && (column.x - row.x).abs() <= py_max(1.5, width * 3.0 / 14.0)
                    && py_max(row.width, column.width) <= skew * py_min(row.width, column.width)
                {
                    let support = (row.support * column.support).sqrt();
                    if support >= STRONG_SUPPORT {
                        out.push(Seed { support: py_min(1.0, support), x: row.x, y: column.y, width: row.width, height: column.width });
                    }
                }
            }
        }
        out
    }

    /// Whether there is a finder pattern that is not at a place to `skip`.
    pub fn any_finder(&self, skip: &dyn Fn(f64, f64) -> bool) -> bool {
        [Seeds::All, Seeds::Slanted].into_iter().any(|which| !self.finders(which, skip, Some(1)).is_empty())
    }

    /// The finder patterns at the places of a seed list, except at places to `skip`.
    pub fn finders(&self, which: Seeds, skip: &dyn Fn(f64, f64) -> bool, limit: Option<usize>) -> Vec<Finder> {
        let seeds = self.seeds(which);
        let mut found: Vec<Finder> = Vec::new();
        let mut places: Vec<(f64, Finder)> = Vec::new();
        let mut looks = 0usize;
        for seed in seeds.iter() {
            if let Some(limit) = limit {
                if found.len() >= limit || looks >= LOOKS {
                    break;
                }
            }
            let (x, y) = (seed.x, seed.y);
            let size = (seed.width * seed.height).sqrt() / FS;
            let lo = places.partition_point(|p| p.0 < x - 3.0 * size);
            let hi = places.partition_point(|p| p.0 < x + 3.0 * size).max(lo);
            if places[lo..hi].iter().any(|(_, other)| {
                hypot(other.x - x, other.y - y) < 2.0 * other.module && size < 1.5 * other.module && other.module < 1.5 * size
            }) {
                continue;
            }
            if skip(x, y) {
                continue;
            }
            looks += 1;
            let key = seed.key();
            let cached = self.settled.borrow().get(&key).copied();
            let finder = match cached {
                Some(f) => f,
                None => {
                    let f = settle(&self.gray, seed);
                    self.settled.borrow_mut().insert(key, f);
                    f
                }
            };
            if let Some(finder) = finder {
                found.push(finder);
                let entry = [finder.x, finder.x, finder.y, finder.module, finder.support];
                let at = places.partition_point(|p| {
                    let t = [p.0, p.1.x, p.1.y, p.1.module, p.1.support];
                    cmp_tuple(&t, &entry) != Ordering::Greater
                });
                places.insert(at, (finder.x, finder));
            }
        }
        found
    }
}
