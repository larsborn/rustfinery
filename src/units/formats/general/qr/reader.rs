//! Port of `refinery.lib.qr.reader`: reads the codes in a picture.

use std::collections::HashSet;
use std::rc::Rc;

use super::binarize::{binarize, binarize_by_small_areas, enlarged, in_blocks, shades_of, smoothed};
use super::decode::{decode, Code};
use super::finders::{cmp_tuple, crossings, Crossing, Finder, FinderSearch, Seeds, CLEAR_SUPPORT, STRONG_SUPPORT};
use super::grouping::{groups, implied_groups, Corners};
use super::placement::{agreement, can_warp, fitted, placements, with_repeated_edges, Layout, Placement, Warp, EDGE};
use super::pymath::{hash_tuple, hypot, round1};
use crate::error::Result;
use crate::image::ops;
use crate::image::transform::{transpose, Transpose};
use crate::image::Image;

const WEAK_FINDERS: usize = 24;
const SLANTED_FINDERS: usize = 96;
const LEAST_AGREEMENT: f64 = 0.6;
const GOOD_AGREEMENT: f64 = 0.75;
const FIT_AGREEMENT: f64 = 0.7;
const WORTHY: usize = 2;
const GROUPS: usize = 20000;
const FINDER_REACH: f64 = 40.0;
const WARP_COST: i64 = 1000;
const FIT_COST: i64 = 8_333;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Guess {
    Plain = 0,
    Tilted = 1,
    Untimed = 2,
    Shaded = 3,
    Warped = 4,
    Fitted = 5,
}

impl Guess {
    fn limit(self) -> i64 {
        if self == Guess::Plain {
            1_000_000
        } else {
            500_000
        }
    }

    const ALL: [Guess; 6] = [Guess::Plain, Guess::Tilted, Guess::Untimed, Guess::Shaded, Guess::Warped, Guess::Fitted];
}

struct Candidate {
    corners: Corners,
    places: Vec<Placement>,
}

/// What was decoded in a picture and what was tried.
pub struct Progress {
    pub codes: Vec<Code>,
    failed: HashSet<Vec<u8>>,
    left: [i64; 6],
    places: Vec<Placement>,
    finders: Vec<Finder>,
}

impl Progress {
    fn new() -> Self {
        Progress { codes: Vec::new(), failed: HashSet::new(), left: [0; 6], places: Vec::new(), finders: Vec::new() }
    }

    fn add(&mut self, code: Code, place: &Placement) {
        self.codes.push(code);
        self.places.push(place.clone());
        self.finders.extend(place.corners.all());
        self.finders.sort_by(|a, b| cmp_tuple(&a.tuple(), &b.tuple()));
    }

    fn used(&self, x: f64, y: f64) -> bool {
        let f = &self.finders;
        let first = f.partition_point(|g| g.x < x - FINDER_REACH);
        let end = f.partition_point(|g| g.x < x + FINDER_REACH).max(first);
        f[first..end].iter().any(|g| hypot(g.x - x, g.y - y) < 3.0 * g.module)
    }

    fn covered(&self, x: f64, y: f64) -> bool {
        self.places.iter().any(|p| p.covers(x, y))
    }

    fn explained(&self, x: f64, y: f64) -> bool {
        self.used(x, y) || self.covered(x, y)
    }
}

struct Reading {
    gray: Rc<Image>,
    picture: Rc<Image>,
    side: usize,
    light: bool,
    search: FinderSearch,
    known: HashSet<u64>,
    finders: Vec<Finder>,
    dark: Option<Rc<Image>>,
    shades: Option<Rc<Image>>,
}

fn decodes(guess: Guess, place: &mut Placement, grid: Vec<u8>, progress: &mut Progress) -> bool {
    progress.left[guess as usize] -= grid.len() as i64;
    let share = agreement(&grid, place.size);
    if share > place.best_agreement {
        place.best_agreement = share;
    }
    if share < LEAST_AGREEMENT || progress.failed.contains(&grid) {
        return false;
    }
    match decode(&grid, place.size) {
        None => {
            progress.failed.insert(grid);
            false
        }
        Some(code) => {
            progress.add(code, place);
            true
        }
    }
}

fn worthy(candidate: &Candidate) -> Vec<usize> {
    let mut order: Vec<usize> = (0..candidate.places.len()).collect();
    order.sort_by(|&a, &b| {
        let (ka, kb) = (-candidate.places[a].best_agreement, -candidate.places[b].best_agreement);
        ka.partial_cmp(&kb).unwrap_or(std::cmp::Ordering::Equal)
    });
    order.truncate(WORTHY);
    order
}

impl Reading {
    #[allow(clippy::too_many_arguments)]
    fn new(
        gray: Rc<Image>,
        dark: Rc<Image>,
        rows: &[Crossing],
        columns: &[Crossing],
        light: bool,
        progress: &Progress,
        side: usize,
    ) -> Reading {
        let search = FinderSearch::new(
            gray.clone(),
            rows.iter().map(|r| r.scaled(side)).collect(),
            columns.iter().map(|c| c.scaled(side)).collect(),
        );
        let finders = search.finders(Seeds::Crossed, &|x, y| progress.used(x, y), None);
        Reading { gray, picture: dark, side, light, search, known: HashSet::new(), finders, dark: None, shades: None }
    }

    fn dark(&mut self) -> Result<Rc<Image>> {
        if let Some(d) = &self.dark {
            return Ok(d.clone());
        }
        let d = enlarged(&self.picture, self.side, self.gray.size())?;
        let d = Rc::new(if self.light { ops::invert(&d) } else { d });
        self.dark = Some(d.clone());
        Ok(d)
    }

    fn shades(&mut self) -> Result<Rc<Image>> {
        if let Some(s) = &self.shades {
            return Ok(s.clone());
        }
        let s = Rc::new(with_repeated_edges(&self.gray, EDGE)?);
        self.shades = Some(s.clone());
        Ok(s)
    }

    fn shows_finder(&self) -> bool {
        self.search.any_finder(&|_, _| false)
    }

    fn unexplained(&self, progress: &Progress) -> bool {
        if self.finders.iter().any(|f| !progress.explained(f.x, f.y)) {
            return true;
        }
        self.search.any_finder(&|x, y| progress.explained(x, y))
    }

    fn read(&mut self, progress: &mut Progress) -> Result<()> {
        let fresh: Vec<Finder> = self.finders.iter().filter(|f| !progress.used(f.x, f.y)).copied().collect();
        self.read_candidates(groups(&fresh, false), progress)?;
        let left: Vec<Finder> = self.finders.iter().filter(|f| !progress.explained(f.x, f.y)).copied().collect();
        if !left.is_empty() {
            let implied = implied_groups(&self.gray, &left);
            self.read_candidates(implied, progress)?;
        }
        Ok(())
    }

    fn read_slanted(&mut self, progress: &mut Progress) -> Result<()> {
        self.read_best(Seeds::Slanted, SLANTED_FINDERS, true, progress)
    }

    fn read_weak(&mut self, progress: &mut Progress) -> Result<()> {
        self.read_best(Seeds::All, WEAK_FINDERS, false, progress)
    }

    fn read_best(&mut self, which: Seeds, limit: usize, skewed: bool, progress: &mut Progress) -> Result<()> {
        let mut count: i64 = -1;
        while count < progress.codes.len() as i64 {
            count = progress.codes.len() as i64;
            let best = {
                let p: &Progress = progress;
                self.search.finders(which, &|x, y| p.explained(x, y), Some(limit))
            };
            self.read_candidates(groups(&best, skewed), progress)?;
        }
        Ok(())
    }

    fn read_candidates(&mut self, candidates: Vec<Corners>, progress: &mut Progress) -> Result<()> {
        let mut work = Vec::new();
        for corners in candidates {
            let mut values = Vec::with_capacity(9);
            for f in corners.all() {
                values.push(round1(f.x));
                values.push(round1(f.y));
                values.push(round1(f.module));
            }
            let key = hash_tuple(&values);
            if self.known.insert(key) {
                work.push(Candidate { corners, places: Vec::new() });
            }
        }
        progress.left[Guess::Plain as usize] = Guess::Plain.limit();
        let mut work = self.attempt_all(Guess::Plain, work, progress)?;
        work.sort_by_key(|c| !c.places.is_empty());
        for guess in [Guess::Tilted, Guess::Untimed, Guess::Shaded, Guess::Warped, Guess::Fitted] {
            work = self.attempt_all(guess, work, progress)?;
        }
        Ok(())
    }

    fn attempt_all(&mut self, guess: Guess, candidates: Vec<Candidate>, progress: &mut Progress) -> Result<Vec<Candidate>> {
        let mut remaining = Vec::new();
        let mut tries = 0usize;
        for mut candidate in candidates {
            let skipped = candidate.corners.all().iter().any(|f| {
                if guess == Guess::Plain {
                    progress.used(f.x, f.y)
                } else {
                    progress.explained(f.x, f.y)
                }
            });
            if skipped {
                continue;
            }
            if progress.left[guess as usize] > 0 && tries <= GROUPS {
                if self.attempt(guess, &mut candidate, progress)? {
                    progress.left[guess as usize] = guess.limit();
                    tries = 0;
                    continue;
                }
                tries += 1;
            } else if guess == Guess::Plain {
                break;
            }
            remaining.push(candidate);
        }
        Ok(remaining)
    }

    fn attempt(&mut self, guess: Guess, candidate: &mut Candidate, progress: &mut Progress) -> Result<bool> {
        let dark = self.dark()?;
        match guess {
            Guess::Plain => {
                candidate.places.extend(placements(&dark, &candidate.corners, false, true));
                for k in 0..candidate.places.len() {
                    let grid = candidate.places[k].sampled(&dark)?;
                    if decodes(guess, &mut candidate.places[k], grid, progress) {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Guess::Tilted => {
                let start = candidate.places.len();
                candidate.places.extend(placements(&dark, &candidate.corners, true, true));
                for k in start..candidate.places.len() {
                    let grid = candidate.places[k].sampled(&dark)?;
                    if decodes(guess, &mut candidate.places[k], grid, progress) {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Guess::Untimed => {
                if candidate.corners.all().iter().any(|f| f.support <= CLEAR_SUPPORT) {
                    return Ok(false);
                }
                let timed: HashSet<usize> = candidate.places.iter().map(|p| p.size).collect();
                for tilted in [false, true] {
                    for mut place in placements(&dark, &candidate.corners, tilted, false) {
                        if timed.contains(&place.size) {
                            continue;
                        }
                        let grid = place.sampled(&dark)?;
                        if decodes(guess, &mut place, grid, progress) {
                            return Ok(true);
                        }
                    }
                }
                Ok(false)
            }
            Guess::Shaded => {
                let likely: Vec<usize> =
                    worthy(candidate).into_iter().filter(|&k| candidate.places[k].best_agreement >= GOOD_AGREEMENT).collect();
                let shades = self.shades()?;
                for sharpen in [false, true] {
                    for &k in &likely {
                        let grid = candidate.places[k].shaded(&shades, sharpen)?;
                        if decodes(guess, &mut candidate.places[k], grid, progress) {
                            return Ok(true);
                        }
                    }
                }
                Ok(false)
            }
            Guess::Warped => {
                for k in worthy(candidate) {
                    if progress.left[guess as usize] <= 0 {
                        break;
                    }
                    if !can_warp(&candidate.places[k]) {
                        continue;
                    }
                    let mut warp = Warp::new(&dark, &candidate.places[k]);
                    progress.left[guess as usize] -= WARP_COST * warp.searched as i64;
                    if warp.found * 2 < warp.wanted {
                        continue;
                    }
                    let grid = warp.sampled(&dark)?;
                    if decodes(guess, &mut candidate.places[k], grid, progress) {
                        return Ok(true);
                    }
                    let shades = self.shades()?;
                    for sharpen in [false, true] {
                        let grid = warp.shaded(&shades, sharpen)?;
                        if decodes(guess, &mut candidate.places[k], grid, progress) {
                            return Ok(true);
                        }
                    }
                }
                Ok(false)
            }
            Guess::Fitted => {
                for k in 0..candidate.places.len() {
                    if progress.left[guess as usize] <= 0 {
                        break;
                    }
                    if candidate.places[k].best_agreement < FIT_AGREEMENT {
                        continue;
                    }
                    progress.left[guess as usize] -= FIT_COST;
                    let Some(mut better) = fitted(&dark, &candidate.places[k]) else { continue };
                    let grid = better.sampled(&dark)?;
                    if decodes(guess, &mut better, grid, progress) {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
        }
    }
}

type Grays = (Rc<Image>, Rc<Image>);

fn read_dark_and_light(grays: &Grays, dark: Image, progress: &mut Progress, side: usize, least: f64) -> Result<Vec<Reading>> {
    let rows = crossings(&dark, false, least);
    let columns = crossings(&transpose(&dark, Transpose::Transpose), true, least);
    let dark = Rc::new(dark);
    let mut readings = Vec::new();
    for light in [false, true] {
        let (gray, r, c) = if light { (&grays.1, &rows.1, &columns.1) } else { (&grays.0, &rows.0, &columns.0) };
        let mut reading = Reading::new(gray.clone(), dark.clone(), r, c, light, progress, side);
        reading.read(progress)?;
        readings.push(reading);
    }
    Ok(readings)
}

fn read_picture(gray: Image, progress: &mut Progress) -> Result<()> {
    for g in Guess::ALL {
        progress.left[g as usize] = g.limit();
    }
    let grays: Grays = (Rc::new(gray.clone()), Rc::new(ops::invert(&gray)));
    let dark = binarize(&gray)?;
    let mut readings = read_dark_and_light(&grays, dark.clone(), progress, 1, 0.0)?;
    let two_shades = ops::getcolors_count(&gray, 2).is_some();
    if !two_shades {
        read_dark_and_light(&grays, binarize_by_small_areas(&gray)?, progress, 1, STRONG_SUPPORT)?;
    }
    for (side, blocks) in in_blocks(&dark)? {
        read_dark_and_light(&grays, blocks, progress, side, STRONG_SUPPORT)?;
    }
    let done = |readings: &[Reading], progress: &Progress| -> bool {
        readings.iter().any(|r| r.shows_finder()) && !readings.iter().any(|r| r.unexplained(progress))
    };
    if done(&readings, progress) {
        return Ok(());
    }
    read_dark_and_light(&grays, smoothed(&dark)?, progress, 1, STRONG_SUPPORT)?;
    if two_shades && !done(&readings, progress) {
        read_dark_and_light(&grays, binarize_by_small_areas(&gray)?, progress, 1, STRONG_SUPPORT)?;
    }
    for slanted in [true, false] {
        if done(&readings, progress) {
            return Ok(());
        }
        for reading in readings.iter_mut() {
            if slanted {
                reading.read_slanted(progress)?;
            } else {
                reading.read_weak(progress)?;
            }
        }
    }
    Ok(())
}

/// `codes(image)`: all codes in a picture in the order in which they are found.
pub fn codes(image: &Image) -> Result<Vec<Code>> {
    if image.width == 0 || image.height == 0 {
        return Ok(Vec::new());
    }
    let mut progress = Progress::new();
    for gray in shades_of(image)? {
        read_picture(gray, &mut progress)?;
    }
    Ok(progress.codes)
}
