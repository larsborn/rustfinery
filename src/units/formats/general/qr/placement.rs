//! Port of `refinery.lib.qr.placement`: guesses where the modules of a code lie, and reads them.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use super::grouping::Corners;
use super::pymath::sum;
use super::tables::{alignment_positions, function_modules, size_version, version_size, FINDER_SIZE, LARGEST_VERSION, TIMING_LINE};
use crate::error::Result;
use crate::image::ops::{self, Filter, Method};
use crate::image::Image;

pub type Weights = (f64, f64, f64);
pub const UPRIGHT: Weights = (1.0, 1.0, 1.0);

const FINDER_CENTER: f64 = FINDER_SIZE as f64 / 2.0;
const FS: f64 = FINDER_SIZE as f64;
const LEAST_WARPED_VERSION: usize = 7;
const VERSION_REACH: f64 = 0.12;
const VERSIONS_KEPT: usize = 2;
const POINTS: usize = 5;
const AREA: usize = 15;
const PHASES: usize = 4;
const ALIGNMENT_SCALE: f64 = 34.0;
const ALIGNMENT_LEAST: u8 = 185;
const ALIGNMENT_CLEAR: f64 = 215.0;
const ALIGNMENT_TIE: f64 = 6.0;
const FIT_SHIFTS: [f64; 3] = [0.0, -0.3, 0.3];
pub const EDGE: usize = 64;

fn least_module() -> f64 {
    POINTS as f64 / 3.0
}

fn alignment_weights() -> Vec<f64> {
    let mut w = Vec::with_capacity(25);
    for row in -2i32..3 {
        for column in -2i32..3 {
            w.push(if row.abs().max(column.abs()) != 1 { 1.0 } else { -2.0 });
        }
    }
    w
}

fn area_place(index: usize) -> Option<(f64, f64)> {
    let side = AREA * PHASES;
    let (row, column) = (index / side, index % side);
    if (2..AREA - 2).contains(&(column % AREA)) && (2..AREA - 2).contains(&(row % AREA)) {
        Some((
            (column % AREA) as f64 + ((column / AREA) as f64 + 0.5) / PHASES as f64,
            (row % AREA) as f64 + ((row / AREA) as f64 + 0.5) / PHASES as f64,
        ))
    } else {
        None
    }
}

/// `with_repeated_edges(gray, count)`.
pub fn with_repeated_edges(gray: &Image, count: usize) -> Result<Image> {
    let parts = |side: usize| -> [(i64, i64, i64, usize); 3] {
        let (s, c) = (side as i64, count as i64);
        [(0, 1, 0, count), (0, s, c, side), (s - 1, s, s + c, count)]
    };
    let across = parts(gray.width);
    let down = parts(gray.height);
    let mut result = Image::new(crate::image::Mode::L, gray.width + 2 * count, gray.height + 2 * count);
    for &(left, right, x, width) in &across {
        for &(top, bottom, y, height) in &down {
            let piece = ops::crop(gray, left, top, right, bottom)?;
            let piece = ops::resize(&piece, width, height, Filter::Bicubic, None)?;
            ops::paste(&mut result, &piece, x, y)?;
        }
    }
    Ok(result)
}

/// `_projected(image, size, rows, resample)`.
fn projected(image: &Image, size: (usize, usize), rows: [[f64; 3]; 3], filter: Filter) -> Option<Image> {
    let [[a, b, c], [d, e, f], [g, h, i]] = rows;
    if i <= 0.0 {
        return None;
    }
    let flat = [a / i, b / i, c / i, d / i, e / i, f / i];
    let method = if g == h && h == 0.0 {
        Method::Affine(flat)
    } else {
        Method::Perspective([flat[0], flat[1], flat[2], flat[3], flat[4], flat[5], g / i, h / i])
    };
    ops::transform(image, size.0, size.1, &method, filter, 0).ok()
}

/// What the readers of a layout need: its corners and size, and the code alone with `POINTS`
/// pixels per module.
pub trait Layout {
    fn corners(&self) -> &Corners;
    fn size(&self) -> usize;
    fn straightened(&self, image: &Image, filter: Filter, edge: usize) -> Image;
    fn means_cache(&mut self) -> &mut Option<Image>;

    /// `Layout.sampled(dark)`.
    fn sampled(&self, dark: &Image) -> Result<Vec<u8>> {
        let size = self.size();
        let points = self.straightened(dark, Filter::Nearest, 0);
        if sum(self.corners().all().iter().map(|f| f.module)) < 3.0 * least_module() {
            return Ok(ops::resize(&points, size, size, Filter::Nearest, None)?.data);
        }
        let reduced = ops::reduce(&ops::darker(&points, &middles(size))?, POINTS)?;
        Ok(reduced.data.iter().map(|&v| (v >= 46) as u8).collect())
    }

    /// `Layout.shaded(gray, sharpen)`.
    fn shaded(&mut self, gray: &Image, sharpen: bool) -> Result<Vec<u8>> {
        let size = self.size();
        let mut means = self.mean_shades(gray)?;
        if sharpen {
            let mut framed = with_repeated_edges(&ops::max_filter(&means, 5)?, 1)?;
            ops::paste(&mut framed, &means, 1, 1)?;
            let framed = ops::kernel(&framed, 3, &[-1.0, -3.0, -1.0, -3.0, 32.0, -3.0, -1.0, -3.0, -1.0], 16.0, 0.0)?;
            means = ops::crop(&framed, 1, 1, size as i64 + 1, size as i64 + 1)?;
        }
        let darkest = ops::min_filter(&means, 5)?;
        let lightest = ops::max_filter(&means, 5)?;
        let middle = ops::add(&darkest, &lightest, 2.0, 0)?;
        Ok(ops::subtract(&middle, &means, 1.0, 0)?.data.iter().map(|&v| (v != 0) as u8).collect())
    }

    fn mean_shades(&mut self, gray: &Image) -> Result<Image> {
        if let Some(m) = self.means_cache() {
            return Ok(m.clone());
        }
        let size = self.size();
        let points = self.straightened(gray, Filter::Bilinear, EDGE);
        let points = ops::kernel(&points, 3, &[1.0; 9], 9.0, 0.0)?;
        let means = ops::resize(&points, size, size, Filter::Nearest, None)?;
        *self.means_cache() = Some(means.clone());
        Ok(means)
    }
}

/// `_middles(size)`: white at the nine points in the middle of each module.
fn middles(size: usize) -> Image {
    let mut row = Vec::with_capacity(size * POINTS);
    for _ in 0..size {
        row.extend_from_slice(b"\0\xFF\xFF\xFF\0");
    }
    let edge = vec![0u8; row.len()];
    let mut data = Vec::with_capacity(row.len() * POINTS * size);
    for _ in 0..size {
        data.extend_from_slice(&edge);
        for _ in 0..3 {
            data.extend_from_slice(&row);
        }
        data.extend_from_slice(&edge);
    }
    ops::frombytes_l(size * POINTS, size * POINTS, &data).unwrap()
}

/// A placement on the plane given by the three finders with a weight each.
#[derive(Clone, Debug)]
pub struct Placement {
    pub corners: Corners,
    pub size: usize,
    pub best_agreement: f64,
    pub rows: [[f64; 3]; 3],
    pub valid: bool,
    means: Option<Image>,
}

impl Placement {
    pub fn new(corners: Corners, size: usize, weights: Weights) -> Placement {
        let (a, b, c) = (corners.shared, corners.right, corners.below);
        let (u, v, w) = weights;
        let span = size as f64 - FS;
        let start = FINDER_CENTER / span;
        let row = |p: f64, q: f64, r: f64| [(q - p) / span, (r - p) / span, p - (q - p) * start - (r - p) * start];
        let rows = [row(a.x * u, b.x * v, c.x * w), row(a.y * u, b.y * v, c.y * w), row(u, v, w)];
        Placement { corners, size, best_agreement: 0.0, rows, valid: rows[2][2] > 1e-6, means: None }
    }

    pub fn at(&self, column: f64, row: f64) -> (f64, f64) {
        let [[a, b, c], [d, e, f], [g, h, i]] = self.rows;
        let w = g * column + h * row + i;
        ((a * column + b * row + c) / w, (d * column + e * row + f) / w)
    }

    /// `through(x, y, module)`.
    pub fn through(&self, x: f64, y: f64, module: f64) -> Option<Placement> {
        let (a, b, c) = (self.corners.shared, self.corners.right, self.corners.below);
        let det = (b.x - a.x) * (c.y - a.y) - (c.x - a.x) * (b.y - a.y);
        if det == 0.0 {
            return None;
        }
        let q = ((x - a.x) * (c.y - a.y) - (c.x - a.x) * (y - a.y)) / det;
        let r = ((b.x - a.x) * (y - a.y) - (x - a.x) * (b.y - a.y)) / det;
        let s = (module - FINDER_CENTER) / (self.size as f64 - FS);
        let weights = ((1.0 - q - r) / (1.0 - 2.0 * s), q / s, r / s);
        let least = [weights.1, weights.2].iter().fold(weights.0, |m, &v| if v < m { v } else { m });
        if least <= 0.0 {
            return None;
        }
        let placed = Placement::new(self.corners, self.size, weights);
        if placed.valid {
            Some(placed)
        } else {
            None
        }
    }

    fn outline(&self) -> ([(f64, f64); 4], [f64; 4]) {
        let s = self.size as f64;
        let corners = [self.at(0.0, 0.0), self.at(s, 0.0), self.at(s, s), self.at(0.0, s)];
        let mut bx = [corners[0].0, corners[0].1, corners[0].0, corners[0].1];
        for &(x, y) in &corners[1..] {
            if x < bx[0] {
                bx[0] = x;
            }
            if y < bx[1] {
                bx[1] = y;
            }
            if x > bx[2] {
                bx[2] = x;
            }
            if y > bx[3] {
                bx[3] = y;
            }
        }
        (corners, bx)
    }

    /// Whether a point of the picture lies on the code.
    pub fn covers(&self, x: f64, y: f64) -> bool {
        let (corners, [left, top, right, bottom]) = self.outline();
        if !(left <= x && x <= right && top <= y && y <= bottom) {
            return false;
        }
        let mut sides = [false; 2];
        for k in 0..4 {
            let (a, b) = (corners[k], corners[(k + 1) % 4]);
            let side = (b.0 - a.0) * (y - a.1) > (b.1 - a.1) * (x - a.0);
            sides[side as usize] = true;
        }
        !(sides[0] && sides[1])
    }

    /// `seen(image, side, density, left, top, resample, shift)`.
    #[allow(clippy::too_many_arguments)]
    pub fn seen(&self, image: &Image, side: usize, density: usize, left: f64, top: f64, filter: Filter, shift: (f64, f64)) -> Option<Image> {
        let [[a, b, c], [d, e, f], [g, h, i]] = self.rows;
        let (x, y) = shift;
        let dn = density as f64;
        let row = |u: f64, v: f64, w: f64| [u / dn, v / dn, u * left + v * top + w];
        let rows = [
            row(a + x * g, b + x * h, c + x * i),
            row(d + y * g, e + y * h, f + y * i),
            row(g, h, i),
        ];
        projected(image, (side * density, side * density), rows, filter)
    }
}

impl Layout for Placement {
    fn corners(&self) -> &Corners {
        &self.corners
    }

    fn size(&self) -> usize {
        self.size
    }

    fn straightened(&self, image: &Image, filter: Filter, edge: usize) -> Image {
        let e = edge as f64;
        self.seen(image, self.size, POINTS, 0.0, 0.0, filter, (e, e))
            .unwrap_or_else(|| Image::new(crate::image::Mode::L, self.size * POINTS, self.size * POINTS))
    }

    fn means_cache(&mut self) -> &mut Option<Image> {
        &mut self.means
    }
}

fn tolerance(count: usize) -> f64 {
    0.3 + 0.5 / (count as f64).sqrt()
}

fn timing_count(size: i64) -> i64 {
    size - 2 * (FINDER_SIZE as i64 + 1)
}

fn timing_rows(dark: &Image, corner: [f64; 3], other: [f64; 3], third: [f64; 3], sizes: &[i64]) -> Vec<u8> {
    let span = (sizes[0] - FINDER_SIZE as i64) as f64;
    let first = (FINDER_SIZE + 1) as f64 - FINDER_CENTER;
    let aside = TIMING_LINE as f64 + 0.5 - FINDER_CENTER;
    let mut rows = [[0.0; 3]; 3];
    for k in 0..3 {
        let (p, q, r) = (corner[k], other[k], third[k]);
        rows[k] = [q - p, 4.0 * p, p * (span - 2.0) + first * (q - p) + aside * (r - p)];
    }
    let width = timing_count(*sizes.last().unwrap()).max(0) as usize;
    match projected(dark, (width, sizes.len()), rows, Filter::Nearest) {
        Some(im) => im.data,
        None => Vec::new(),
    }
}

fn slice(data: &[u8], start: usize, end: usize) -> &[u8] {
    let s = start.min(data.len());
    let e = end.min(data.len()).max(s);
    &data[s..e]
}

fn timing_errors(dark: &Image, corners: &Corners, sizes: &[i64], weights: Weights) -> Vec<f64> {
    let ws = [weights.0, weights.1, weights.2];
    let fs = corners.all();
    let t: Vec<[f64; 3]> = (0..3).map(|k| [fs[k].x * ws[k], fs[k].y * ws[k], ws[k]]).collect();
    let across = timing_rows(dark, t[0], t[1], t[2], sizes);
    let down = timing_rows(dark, t[0], t[2], t[1], sizes);
    let width = timing_count(*sizes.last().unwrap()).max(0) as usize;
    let mut result = Vec::new();
    for (k, &size) in sizes.iter().enumerate() {
        let count = timing_count(size) as usize;
        let mut errors: i64 = 0;
        for seen in [&across, &down] {
            let line = slice(seen, k * width, k * width + count);
            let even = line.iter().step_by(2).filter(|&&v| v == 0).count() as i64;
            let odd = line.iter().skip(1).step_by(2).filter(|&&v| v == 0).count() as i64;
            errors += even + (count / 2) as i64 - odd;
        }
        let count = count * 2;
        result.push(if (errors as f64) < count as f64 * tolerance(count) { errors as f64 / count as f64 } else { 1.0 });
    }
    result
}

fn py_floor(v: f64) -> i64 {
    v.floor() as i64
}

fn py_ceil(v: f64) -> i64 {
    v.ceil() as i64
}

fn of_likely_sizes(dark: &Image, corners: &Corners, weights: Weights, timed: bool) -> Vec<Placement> {
    let (a, b, c) = (corners.shared, corners.right, corners.below);
    let area = ((b.x - a.x) * (c.y - a.y) - (b.y - a.y) * (c.x - a.x)).abs();
    let module = (a.module * b.module * c.module).powf(1.0 / 3.0);
    let estimate = (area.sqrt() / module - version_size(0) as f64 + FS) / 4.0;
    let r = VERSION_REACH * (estimate + 4.0);
    let reach = if r > 1.0 { r } else { 1.0 };
    // math.floor and math.ceil raise for NaN and infinity
    if !(estimate - reach).is_finite() || !(estimate + reach).is_finite() {
        return Vec::new();
    }
    let first = 1.max(py_floor(estimate - reach));
    let last = LARGEST_VERSION.min(py_ceil(estimate + reach));
    let valid: Vec<i64> =
        (first..=last).map(version_size).filter(|&s| Placement::new(*corners, s as usize, weights).valid).collect();
    if valid.is_empty() {
        return Vec::new();
    }
    let sizes: Vec<i64> = (valid[0]..=*valid.last().unwrap()).step_by(4).collect();
    let distance = |size: i64| ((size - version_size(0)) as f64 / 4.0 - estimate).abs();
    if !timed {
        let mut best = sizes[0];
        let mut best_d = distance(best);
        for &s in &sizes[1..] {
            let d = distance(s);
            if d < best_d {
                best = s;
                best_d = d;
            }
        }
        return vec![Placement::new(*corners, best as usize, weights)];
    }
    let errors = timing_errors(dark, corners, &sizes, weights);
    let mut ranked: Vec<[f64; 3]> = sizes
        .iter()
        .zip(errors)
        .filter(|(_, e)| *e < 1.0)
        .map(|(&s, e)| [e, distance(s), s as f64])
        .collect();
    ranked.sort_by(|x, y| super::finders::cmp_tuple(x, y));
    ranked.iter().take(VERSIONS_KEPT).map(|r| Placement::new(*corners, r[2] as usize, weights)).collect()
}

/// `placements(dark, corners, tilted, timed)`.
pub fn placements(dark: &Image, corners: &Corners, tilted: bool, timed: bool) -> Vec<Placement> {
    let mut weights = UPRIGHT;
    if tilted {
        let m = corners.shared.module;
        let w = |f: f64| (f / m).powf(-2.0 / 3.0);
        weights = (w(corners.shared.module), w(corners.right.module), w(corners.below.module));
    }
    let mut result = Vec::new();
    for place in of_likely_sizes(dark, corners, weights, timed) {
        if let Some(better) = aligned(dark, &place) {
            result.push(better);
        }
        result.push(place);
    }
    result
}

#[derive(Clone, Copy, Debug)]
struct Match {
    score: f64,
    column: f64,
    row: f64,
}

thread_local! {
    static WEIGHTS: Vec<f64> = alignment_weights();
}

fn alignment_patterns(dark: &Image, place: &Placement, column: f64, row: f64, shift: (f64, f64)) -> Vec<Match> {
    let (left, top) = (column - AREA as f64 / 2.0, row - AREA as f64 / 2.0);
    let side = AREA * PHASES;
    let Some(area) = place.seen(dark, AREA, PHASES, left, top, Filter::Bilinear, shift) else {
        return Vec::new();
    };
    let Ok(blurred) = ops::box_blur(&area, 1.0) else { return Vec::new() };
    let pixels = &blurred.data;
    let mut tiles = Vec::with_capacity(side * side);
    for down in 0..PHASES {
        for line in (down..side).step_by(PHASES) {
            for across in 0..PHASES {
                tiles.extend(pixels[line * side + across..(line + 1) * side].iter().step_by(PHASES));
            }
        }
    }
    let tiles = ops::frombytes_l(side, side, &tiles).unwrap();
    let scores = WEIGHTS.with(|w| ops::kernel(&tiles, 5, w, ALIGNMENT_SCALE, 128.0)).unwrap();
    let mut out = Vec::new();
    for (k, &s) in scores.data.iter().enumerate() {
        if s >= ALIGNMENT_LEAST {
            if let Some(at) = area_place(k) {
                out.push(Match { score: s as f64, column: left + at.0, row: top + at.1 });
            }
        }
    }
    out
}

fn nearest_alignment_pattern(matches: &[Match], column: f64, row: f64, pull: f64) -> Option<Match> {
    if matches.is_empty() {
        return None;
    }
    let key = |m: &Match| [m.score - pull * cheb(m.column - column, m.row - row), m.score, m.column, m.row];
    let mut best = matches[0];
    let mut best_key = key(&best);
    for m in &matches[1..] {
        let k = key(m);
        if super::finders::cmp_tuple(&k, &best_key) == std::cmp::Ordering::Greater {
            best = *m;
            best_key = k;
        }
    }
    let near: Vec<&Match> = matches
        .iter()
        .filter(|m| m.score >= best.score - ALIGNMENT_TIE && cheb(m.column - best.column, m.row - best.row) < 1.0)
        .collect();
    let n = near.len() as f64;
    Some(Match {
        score: best.score,
        column: sum(near.iter().map(|m| m.column)) / n,
        row: sum(near.iter().map(|m| m.row)) / n,
    })
}

fn cheb(a: f64, b: f64) -> f64 {
    let (a, b) = (a.abs(), b.abs());
    if b > a {
        b
    } else {
        a
    }
}

fn aligned(dark: &Image, place: &Placement) -> Option<Placement> {
    let centers = alignment_positions(size_version(place.size));
    let last = *centers.last()?;
    let center = last as f64 + 0.5;
    let m = nearest_alignment_pattern(&alignment_patterns(dark, place, center, center, (0.0, 0.0)), center, center, 2.0)?;
    let (x, y) = place.at(m.column, m.row);
    place.through(x, y, center)
}

/// A placement whose modules are moved so that each alignment pattern lies where it was found.
pub struct Warp {
    pub place: Placement,
    lines: Vec<f64>,
    moved: HashMap<(i64, i64), (f64, f64)>,
    pub searched: usize,
    pub wanted: usize,
    pub found: usize,
    means: Option<Image>,
}

impl Warp {
    pub fn new(dark: &Image, place: &Placement) -> Warp {
        let lines: Vec<f64> = alignment_positions(size_version(place.size)).iter().map(|&c| c as f64 + 0.5).collect();
        let last = lines.len() as i64 - 1;
        let mut moved = HashMap::new();
        moved.insert((0, 0), (0.0, 0.0));
        moved.insert((last, 0), (0.0, 0.0));
        moved.insert((0, last), (0.0, 0.0));
        let searched = ((last + 1) * (last + 1)) as usize;
        let wanted = searched - moved.len();
        let mut warp = Warp { place: place.clone(), lines, moved, searched, wanted, found: 0, means: None };
        let mut order: Vec<(i64, i64)> = Vec::new();
        for i in 0..=last {
            for j in 0..=last {
                order.push((i, j));
            }
        }
        order.sort_by_key(|&(i, j)| i + j);
        for (i, j) in order {
            if !warp.moved.contains_key(&(i, j)) {
                let m = warp.search(dark, i, j);
                warp.moved.insert((i, j), m);
            }
        }
        warp
    }

    fn guesses(&self, i: i64, j: i64) -> Vec<(f64, f64)> {
        let moved = &self.moved;
        let mut guesses = Vec::new();
        if i != 0 && j != 0 {
            let (a, b) = moved[&(i - 1, j)];
            let (c, d) = moved[&(i, j - 1)];
            let (e, f) = moved[&(i - 1, j - 1)];
            guesses.push((a + c - e, b + d - f));
        }
        for (before, second) in [((i - 1, j), (i - 2, j)), ((i, j - 1), (i, j - 2))] {
            if let Some(&(c, d)) = moved.get(&second) {
                let (a, b) = moved[&before];
                guesses.push((2.0 * a - c, 2.0 * b - d));
            }
        }
        for before in [(i - 1, j), (i, j - 1)] {
            if let Some(&m) = moved.get(&before) {
                guesses.push(m);
            }
        }
        guesses.truncate(3);
        guesses
    }

    fn search(&mut self, dark: &Image, i: i64, j: i64) -> (f64, f64) {
        let (column, row) = (self.lines[i as usize], self.lines[j as usize]);
        let guesses = self.guesses(i, j);
        let (u, v) = self.place.at(column, row);
        let mut best = None;
        let mut score = ALIGNMENT_CLEAR - 1.0;
        for &shift in &guesses {
            let matches = alignment_patterns(dark, &self.place, column, row, shift);
            let Some(m) = nearest_alignment_pattern(&matches, column, row, 8.0) else { continue };
            if m.score <= score {
                continue;
            }
            let (x, y) = self.place.at(m.column, m.row);
            best = Some((x + shift.0 - u, y + shift.1 - v));
            score = m.score;
        }
        match best {
            None => guesses[0],
            Some(b) => {
                self.found += 1;
                b
            }
        }
    }

    pub fn at(&self, column: f64, row: f64) -> (f64, f64) {
        let lines = &self.lines;
        let n = lines.len() as i64;
        let idx = |v: f64| (lines.partition_point(|&l| l <= v) as i64 - 1).max(0).min(n - 2);
        let i = idx(column);
        let j = idx(row);
        let (iu, ju) = (i as usize, j as usize);
        let u = (column - lines[iu]) / (lines[iu + 1] - lines[iu]);
        let v = (row - lines[ju]) / (lines[ju + 1] - lines[ju]);
        let (mut x, mut y) = self.place.at(column, row);
        for (share, key) in [
            ((1.0 - u) * (1.0 - v), (i, j)),
            (u * (1.0 - v), (i + 1, j)),
            ((1.0 - u) * v, (i, j + 1)),
            (u * v, (i + 1, j + 1)),
        ] {
            let (dx, dy) = self.moved[&key];
            x += share * dx;
            y += share * dy;
        }
        (x, y)
    }
}

impl Layout for Warp {
    fn corners(&self) -> &Corners {
        &self.place.corners
    }

    fn size(&self) -> usize {
        self.place.size
    }

    fn straightened(&self, image: &Image, filter: Filter, edge: usize) -> Image {
        let size = self.place.size;
        let mut lines: Vec<usize> = (0..size).step_by(6).collect();
        lines.push(size);
        let e = edge as f64;
        let mut nodes = HashMap::new();
        for &u in &lines {
            for &v in &lines {
                let (x, y) = self.at(u as f64, v as f64);
                nodes.insert((u, v), (x + e, y + e));
            }
        }
        let mut mesh = Vec::new();
        for w in lines.windows(2) {
            let (left, right) = (w[0], w[1]);
            for h in lines.windows(2) {
                let (top, bottom) = (h[0], h[1]);
                let p = |a: usize, b: usize| nodes[&(a, b)];
                let (nw, sw, se, ne) = (p(left, top), p(left, bottom), p(right, bottom), p(right, top));
                mesh.push((
                    [(left * POINTS) as i64, (top * POINTS) as i64, (right * POINTS) as i64, (bottom * POINTS) as i64],
                    [nw.0, nw.1, sw.0, sw.1, se.0, se.1, ne.0, ne.1],
                ));
            }
        }
        let side = size * POINTS;
        ops::transform(image, side, side, &Method::Mesh(mesh), filter, 0)
            .unwrap_or_else(|_| Image::new(crate::image::Mode::L, side, side))
    }

    fn means_cache(&mut self) -> &mut Option<Image> {
        &mut self.means
    }
}

/// `can_warp(place)`.
pub fn can_warp(place: &Placement) -> bool {
    size_version(place.size) >= LEAST_WARPED_VERSION
}

/// The modules that are the same in every code of a size, and whether each is dark.
struct Fixed {
    picks: Vec<usize>,
    shades: Vec<bool>,
}

thread_local! {
    static FIXED: RefCell<HashMap<usize, Rc<Fixed>>> = RefCell::new(HashMap::new());
}

fn fixed(size: usize) -> Rc<Fixed> {
    FIXED.with(|cache| {
        if let Some(f) = cache.borrow().get(&size) {
            return f.clone();
        }
        let modules = function_modules(size);
        let mut picks = Vec::new();
        let mut shades = Vec::new();
        for (k, m) in modules.iter().enumerate() {
            if let Some(Some(dark)) = m {
                picks.push(k);
                shades.push(*dark);
            }
        }
        let f = Rc::new(Fixed { picks, shades });
        cache.borrow_mut().insert(size, f.clone());
        f
    })
}

fn mismatches(grid: &[u8], fixed: &Fixed) -> usize {
    fixed.picks.iter().zip(&fixed.shades).filter(|(&p, &s)| (grid[p] != 0) != s).count()
}

/// `agreement(grid, size)`.
pub fn agreement(grid: &[u8], size: usize) -> f64 {
    let f = fixed(size);
    1.0 - mismatches(grid, &f) as f64 / f.picks.len() as f64
}

fn matching_spots(dark: &Image, place: &Placement, least: i64) -> i64 {
    let size = place.size;
    let f = fixed(size);
    let mut left = (FIT_SHIFTS.len() * f.picks.len()) as i64 - least;
    for shift in FIT_SHIFTS {
        let seen = place.seen(dark, size, 1, shift, shift, Filter::Nearest, (0.0, 0.0));
        match seen {
            None => return 0,
            Some(im) => {
                left -= mismatches(&im.data, &f) as i64;
                if left <= 0 {
                    return 0;
                }
            }
        }
    }
    left + least
}

/// `fitted(dark, place)`.
pub fn fitted(dark: &Image, place: &Placement) -> Option<Placement> {
    let first = matching_spots(dark, place, 0);
    let mut best = first;
    let mut place = place.clone();
    let module = place.corners.shared.module;
    let far = place.size as f64 - FINDER_CENTER;
    let mut points: Vec<(f64, f64)> = place.corners.all().iter().map(|f| (f.x, f.y)).collect();
    points.push(place.at(far, far));
    for step in [0.4, 0.2, 0.1] {
        let reach = step * module;
        for k in 0..points.len() {
            for (dx, dy) in [(reach, 0.0), (-reach, 0.0), (0.0, reach), (0.0, -reach)] {
                let mut moved = points.clone();
                moved[k] = (points[k].0 + dx, points[k].1 + dy);
                let cs = place.corners.all();
                let mv = |n: usize| super::finders::Finder { x: moved[n].0, y: moved[n].1, ..cs[n] };
                let corners = Corners { shared: mv(0), right: mv(1), below: mv(2) };
                let last = moved[moved.len() - 1];
                let trial = Placement::new(corners, place.size, UPRIGHT).through(last.0, last.1, far);
                if let Some(trial) = trial {
                    let value = matching_spots(dark, &trial, best);
                    if value > best {
                        best = value;
                        place = trial;
                        points = moved;
                    }
                }
            }
        }
    }
    if best > first {
        Some(place)
    } else {
        None
    }
}
