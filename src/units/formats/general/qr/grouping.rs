//! Port of `refinery.lib.qr.grouping`: which three finder patterns may be the corners of a code.

use std::cmp::Ordering;
use std::collections::HashSet;

use super::finders::{settle, Finder, Seed};
use super::pymath::{hypot, sum};
use super::tables::FINDER_SIZE;
use crate::image::Image;

const BEST: usize = 12;
const NEAR: usize = 10;
const IMPLYING: usize = 8;
const NEAR_SIZE_RATIO: f64 = 1.7;
const SIZE_RATIO: f64 = 2.4;
const LEAST_SIDE: f64 = 1.2;
const FS: f64 = FINDER_SIZE as f64;

/// The finder in the shared corner, and those at the ends of the two sides.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Corners {
    pub shared: Finder,
    pub right: Finder,
    pub below: Finder,
}

impl Corners {
    pub fn all(&self) -> [Finder; 3] {
        [self.shared, self.right, self.below]
    }
}

struct Shape {
    ratio: f64,
    sine: f64,
}

const UPRIGHT: Shape = Shape { ratio: 1.7, sine: 0.87 };
const SKEWED: Shape = Shape { ratio: 2.6, sine: 0.55 };

fn combinations3(n: usize) -> Vec<[usize; 3]> {
    let mut out = Vec::new();
    for i in 0..n {
        for j in i + 1..n {
            for k in j + 1..n {
                out.push([i, j, k]);
            }
        }
    }
    out
}

fn neighbours(finders: &[Finder]) -> Vec<[usize; 3]> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let n = finders.len();
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by(|&a, &b| {
        let (ka, kb) = (-finders[a].support, -finders[b].support);
        if ka < kb {
            Ordering::Less
        } else if kb < ka {
            Ordering::Greater
        } else {
            Ordering::Equal
        }
    });
    let mut best: Vec<usize> = order.into_iter().take(BEST).collect();
    best.sort_unstable();
    for c in combinations3(best.len()) {
        let key = [best[c[0]], best[c[1]], best[c[2]]];
        seen.insert(key);
        out.push(key);
    }
    if n <= best.len() {
        return out;
    }
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by(|&a, &b| finders[a].x.partial_cmp(&finders[b].x).unwrap_or(Ordering::Equal));
    for (at, &i) in order.iter().enumerate() {
        let finder = finders[i];
        let mut near: Vec<(f64, usize)> = Vec::new();
        let ways: [Box<dyn Iterator<Item = usize>>; 2] = [Box::new((0..at).rev()), Box::new(at + 1..n)];
        for way in ways {
            for m in way {
                let other = finders[order[m]];
                let dx = (other.x - finder.x).abs();
                if near.len() == NEAR && dx > near[near.len() - 1].0 {
                    break;
                }
                if other.module < NEAR_SIZE_RATIO * finder.module && finder.module < NEAR_SIZE_RATIO * other.module {
                    let item = (hypot(dx, other.y - finder.y), order[m]);
                    let pos = near.partition_point(|e| {
                        e.0 < item.0 || (e.0 == item.0 && e.1 <= item.1)
                    });
                    near.insert(pos, item);
                    near.truncate(NEAR);
                }
            }
        }
        for a in 0..near.len() {
            for b in a + 1..near.len() {
                let (j, k) = (near[a].1, near[b].1);
                let mut key = [i, j, k];
                key.sort_unstable();
                if seen.insert(key) {
                    out.push(key);
                }
            }
        }
    }
    out
}

fn corners(three: [Finder; 3], shape: &Shape, out: &mut Vec<(f64, Corners)>) {
    let sizes = three.map(|f| f.module);
    let smallest = sizes[1..].iter().fold(sizes[0], |m, &v| if v < m { v } else { m });
    let largest = sizes[1..].iter().fold(sizes[0], |m, &v| if v > m { v } else { m });
    if largest > SIZE_RATIO * smallest {
        return;
    }
    let support = sum(three.iter().map(|f| f.support));
    for k in 0..3 {
        let shared = three[k];
        let mut right = three[(k + 1) % 3];
        let mut below = three[(k + 2) % 3];
        let (mut ax, mut ay) = (right.x - shared.x, right.y - shared.y);
        let (mut bx, mut by) = (below.x - shared.x, below.y - shared.y);
        let mut cross = ax * by - ay * bx;
        if cross < 0.0 {
            std::mem::swap(&mut right, &mut below);
            std::mem::swap(&mut ax, &mut bx);
            std::mem::swap(&mut ay, &mut by);
            cross = -cross;
        }
        let (a, b) = (hypot(ax, ay), hypot(bx, by));
        let (lo, hi) = if b < a { (b, a) } else { (a, b) };
        if lo < LEAST_SIDE * FS * smallest || hi > shape.ratio * lo || cross < shape.sine * a * b {
            continue;
        }
        let (mut across, mut down) = ((ax, ay), (bx, by));
        if (ax * by).abs() <= (bx * ay).abs() {
            std::mem::swap(&mut across, &mut down);
        }
        let slant = (1.0 - across.1 / across.0 * down.0 / down.1).sqrt();
        let penalty = (largest / smallest).ln() + (a / b).ln().abs() + (ax * bx + ay * by).abs() / (a * b);
        let scale = |f: Finder| Finder { module: f.module / slant, ..f };
        out.push((penalty - support / 2.0, Corners { shared: scale(shared), right: scale(right), below: scale(below) }));
    }
}

/// `groups(finders, skewed)`: every three finders in each order in which they may be the corners
/// of a code, the least skewed first.
pub fn groups(finders: &[Finder], skewed: bool) -> Vec<Corners> {
    let shape = if skewed { &SKEWED } else { &UPRIGHT };
    let mut found = Vec::new();
    for key in neighbours(finders) {
        corners([finders[key[0]], finders[key[1]], finders[key[2]]], shape, &mut found);
    }
    found.sort_by(|a, b| {
        if a.0 < b.0 {
            Ordering::Less
        } else if b.0 < a.0 {
            Ordering::Greater
        } else {
            Ordering::Equal
        }
    });
    found.into_iter().map(|(_, c)| c).collect()
}

/// `implied_groups(gray, finders)`.
pub fn implied_groups(gray: &Image, finders: &[Finder]) -> Vec<Corners> {
    let mut out = Vec::new();
    let first = &finders[..finders.len().min(IMPLYING)];
    for i in 0..first.len() {
        for j in i + 1..first.len() {
            let (p, q) = (first[i], first[j]);
            let (mx, mn) = if q.module > p.module { (q.module, p.module) } else { (p.module, q.module) };
            if mx > NEAR_SIZE_RATIO * mn {
                continue;
            }
            let (dx, dy) = (q.x - p.x, q.y - p.y);
            let width = FS * (p.module * q.module).sqrt();
            for (ex, ey) in [(-dy, dx), (dy, -dx)] {
                for (x, y) in [(p.x + ex, p.y + ey), (q.x + ex, q.y + ey), ((p.x + q.x + ex) / 2.0, (p.y + q.y + ey) / 2.0)] {
                    if let Some(third) = settle(gray, &Seed { support: 0.0, x, y, width, height: width }) {
                        out.extend(groups(&[p, q, third], false));
                    }
                }
            }
        }
    }
    out
}
