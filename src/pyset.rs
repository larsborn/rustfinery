//! The iteration order of a CPython 3.13 `set`, and the hashes of the objects whose hash does
//! not depend on the hash seed of the process.
//!
//! A set iterates over its hash table, so the order of its items follows from their hashes and
//! from the order in which they were added. This models `Objects/setobject.c` (open addressing
//! with linear probing and perturbation, dummy slots for deleted keys, resizing), and the hashes
//! of `int`, `float`, `None`, `tuple` (xxHash, `Objects/tupleobject.c`) and `frozenset`. The hashes
//! of `str` and `bytes` are randomized per process unless they are empty, so a set of such items
//! has no reproducible order.
//!
//! Used by smda (`FunctionAnalysisState.code_refs`, a set of integer pairs) and by `xtrpa`
//! (sets in a pickled index). The model is checked against the interpreter by `tests/smda.rs`.

use num_bigint::{BigInt, Sign};
use num_traits::ToPrimitive;

const LINEAR_PROBES: usize = 9;
const PERTURB_SHIFT: u32 = 5;
const MINSIZE: usize = 8;

const HASH_BITS: u32 = 61;
const MODULUS: u64 = (1 << HASH_BITS) - 1;

/// Python never returns -1 as a hash.
fn fix(h: i64) -> i64 {
    if h == -1 {
        -2
    } else {
        h
    }
}

/// `hash(int)` for a small integer.
pub fn hash_i128(v: i128) -> i64 {
    const P: i128 = (1 << 61) - 1;
    let h = if v >= 0 { v % P } else { -((-v) % P) };
    fix(h as i64)
}

/// `hash(int)`.
pub fn hash_int(v: &BigInt) -> i64 {
    let magnitude = (v.magnitude() % MODULUS).to_u64().unwrap_or(0) as i64;
    fix(if v.sign() == Sign::Minus { -magnitude } else { magnitude })
}

/// `hash(None)` in CPython 3.12 and later.
pub const HASH_NONE: i64 = 0xFCA86420;

/// `hash(float)`; `None` for NaN, whose hash is the identity of the object.
pub fn hash_float(v: f64) -> Option<i64> {
    if v.is_nan() {
        return None;
    }
    if v.is_infinite() {
        return Some(if v > 0.0 { 314159 } else { -314159 });
    }
    if v == 0.0 {
        return Some(0);
    }
    // frexp
    let (mut m, mut e) = {
        let bits = v.abs().to_bits();
        let exponent = ((bits >> 52) & 0x7FF) as i32;
        if exponent == 0 {
            // subnormal: scale up first
            let scaled = v.abs() * 2f64.powi(64);
            let bits = scaled.to_bits();
            let exponent = ((bits >> 52) & 0x7FF) as i32;
            (f64::from_bits((bits & !(0x7FFu64 << 52)) | (1022u64 << 52)), exponent - 1022 - 64)
        } else {
            (f64::from_bits((bits & !(0x7FFu64 << 52)) | (1022u64 << 52)), exponent - 1022)
        }
    };
    let sign: i64 = if v < 0.0 { -1 } else { 1 };
    let mut x: u64 = 0;
    while m != 0.0 {
        x = ((x << 28) & MODULUS) | x >> (HASH_BITS - 28);
        m *= 268435456.0;
        e -= 28;
        let y = m as u64;
        m -= y as f64;
        x += y;
        if x >= MODULUS {
            x -= MODULUS;
        }
    }
    let bits = HASH_BITS as i32;
    let e = if e >= 0 { e % bits } else { bits - 1 - ((-1 - e) % bits) } as u32;
    x = ((x << e) & MODULUS) | x >> (HASH_BITS - e);
    Some(fix((x as i64).wrapping_mul(sign)))
}

/// `hash(tuple)` for the hashes of its items.
pub fn hash_tuple(items: &[i64]) -> i64 {
    const PRIME1: u64 = 11400714785074694791;
    const PRIME2: u64 = 14029467366897019727;
    const PRIME5: u64 = 2870177450012600261;
    let mut acc = PRIME5;
    for lane in items {
        acc = acc.wrapping_add((*lane as u64).wrapping_mul(PRIME2));
        acc = acc.rotate_left(31);
        acc = acc.wrapping_mul(PRIME1);
    }
    acc = acc.wrapping_add((items.len() as u64) ^ (PRIME5 ^ 3527539));
    if acc == u64::MAX {
        return 1546275796;
    }
    acc as i64
}

/// `hash(frozenset)` for the hashes of its (distinct) items; the set has no dummy slots.
pub fn hash_frozenset(items: &[i64]) -> i64 {
    fn shuffle(h: u64) -> u64 {
        ((h ^ 89869747) ^ (h << 16)).wrapping_mul(3644798167)
    }
    let mut hash: u64 = 0;
    for h in items {
        hash ^= shuffle(*h as u64);
    }
    hash ^= (items.len() as u64 + 1).wrapping_mul(1927868237);
    hash ^= (hash >> 11) ^ (hash >> 25);
    hash = hash.wrapping_mul(69069).wrapping_add(907133923);
    if hash == u64::MAX {
        return 590923713;
    }
    hash as i64
}

/// `hash((a, b))` for two integers.
pub fn hash_pair(a: i128, b: i128) -> i64 {
    hash_tuple(&[hash_i128(a), hash_i128(b)])
}

#[derive(Clone, PartialEq, Eq)]
enum Slot<K> {
    Unused,
    Dummy,
    Active(i64, K),
}

/// A set that iterates in the order of CPython. The caller supplies the hash of each key; keys
/// are equal if they compare equal with `==`.
#[derive(Clone)]
pub struct PySet<K> {
    table: Vec<Slot<K>>,
    fill: usize,
    used: usize,
}

impl<K: Clone + PartialEq> Default for PySet<K> {
    fn default() -> Self {
        PySet { table: vec![Slot::Unused; MINSIZE], fill: 0, used: 0 }
    }
}

impl<K: Clone + PartialEq> PySet<K> {
    fn mask(&self) -> usize {
        self.table.len() - 1
    }

    pub fn len(&self) -> usize {
        self.used
    }

    pub fn is_empty(&self) -> bool {
        self.used == 0
    }

    pub fn contains(&self, hash: i64, key: &K) -> bool {
        self.lookup(hash, key).is_some()
    }

    fn lookup(&self, hash: i64, key: &K) -> Option<usize> {
        let mask = self.mask();
        let mut perturb = hash as u64;
        let mut i = (hash as u64 as usize) & mask;
        loop {
            let mut probes = if i + LINEAR_PROBES <= mask { LINEAR_PROBES } else { 0 };
            let mut j = i;
            loop {
                match &self.table[j] {
                    Slot::Unused => return None,
                    Slot::Active(h, k) if *h == hash && k == key => return Some(j),
                    _ => {}
                }
                if probes == 0 {
                    break;
                }
                probes -= 1;
                j += 1;
            }
            perturb >>= PERTURB_SHIFT;
            i = (i.wrapping_mul(5).wrapping_add(1).wrapping_add(perturb as usize)) & mask;
        }
    }

    /// `set.add(key)`.
    pub fn insert(&mut self, hash: i64, key: K) {
        let mask = self.mask();
        let mut perturb = hash as u64;
        let mut i = (hash as u64 as usize) & mask;
        let mut freeslot: Option<usize> = None;
        let found_unused;
        'outer: loop {
            let mut probes = if i + LINEAR_PROBES <= mask { LINEAR_PROBES } else { 0 };
            let mut j = i;
            loop {
                match &self.table[j] {
                    Slot::Unused => {
                        found_unused = j;
                        break 'outer;
                    }
                    Slot::Active(h, k) if *h == hash && *k == key => return,
                    // CPython 3.13 reuses the last dummy slot on the probe path (verified
                    // against the interpreter; see the module documentation)
                    Slot::Dummy => freeslot = Some(j),
                    _ => {}
                }
                if probes == 0 {
                    break;
                }
                probes -= 1;
                j += 1;
            }
            perturb >>= PERTURB_SHIFT;
            i = (i.wrapping_mul(5).wrapping_add(1).wrapping_add(perturb as usize)) & mask;
        }
        if let Some(slot) = freeslot {
            self.used += 1;
            self.table[slot] = Slot::Active(hash, key);
            return;
        }
        self.fill += 1;
        self.used += 1;
        self.table[found_unused] = Slot::Active(hash, key);
        if self.fill * 5 < mask * 3 {
            return;
        }
        let minused = if self.used > 50000 { self.used * 2 } else { self.used * 4 };
        self.resize(minused);
    }

    fn resize(&mut self, minused: usize) {
        let mut newsize = MINSIZE;
        while newsize <= minused {
            newsize <<= 1;
        }
        let old = std::mem::replace(&mut self.table, vec![Slot::Unused; newsize]);
        self.fill = self.used;
        let mask = newsize - 1;
        for slot in old {
            if let Slot::Active(hash, key) = slot {
                let mut perturb = hash as u64;
                let mut i = (hash as u64 as usize) & mask;
                'probe: loop {
                    if matches!(self.table[i], Slot::Unused) {
                        self.table[i] = Slot::Active(hash, key);
                        break;
                    }
                    if i + LINEAR_PROBES <= mask {
                        for j in 1..=LINEAR_PROBES {
                            if matches!(self.table[i + j], Slot::Unused) {
                                self.table[i + j] = Slot::Active(hash, key);
                                break 'probe;
                            }
                        }
                    }
                    perturb >>= PERTURB_SHIFT;
                    i = (i.wrapping_mul(5).wrapping_add(1).wrapping_add(perturb as usize)) & mask;
                }
            }
        }
    }

    /// `set.discard(key)`.
    pub fn remove(&mut self, hash: i64, key: &K) {
        if let Some(j) = self.lookup(hash, key) {
            self.table[j] = Slot::Dummy;
            self.used -= 1;
        }
    }

    /// The elements in iteration order.
    pub fn iter(&self) -> impl Iterator<Item = &K> + '_ {
        self.table.iter().filter_map(|s| match s {
            Slot::Active(_, k) => Some(k),
            _ => None,
        })
    }
}

/// A set of integer pairs that iterates in the order of CPython.
#[derive(Clone, Default)]
pub struct PairSet(PySet<(i128, i128)>);

impl PairSet {
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn contains(&self, key: (i128, i128)) -> bool {
        self.0.contains(hash_pair(key.0, key.1), &key)
    }

    /// `set.add(key)`.
    pub fn insert(&mut self, key: (i128, i128)) {
        self.0.insert(hash_pair(key.0, key.1), key)
    }

    /// `set.discard(key)`.
    pub fn remove(&mut self, key: (i128, i128)) {
        self.0.remove(hash_pair(key.0, key.1), &key)
    }

    /// The elements in iteration order.
    pub fn iter(&self) -> impl Iterator<Item = (i128, i128)> + '_ {
        self.0.iter().copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_of_the_interpreter() {
        // values from CPython 3.13
        assert_eq!(hash_float(1.5), Some(1152921504606846977));
        assert_eq!(hash_float(-0.5), Some(-1152921504606846976));
        assert_eq!(hash_float(f64::INFINITY), Some(314159));
        assert_eq!(hash_pair(1, 2), -3550055125485641917);
        assert_eq!(hash_frozenset(&[1, 2]), -1826646154956904602);
        assert_eq!(hash_frozenset(&[]), 133146708735736);
        assert_eq!(hash_tuple(&[]), 5740354900026072187);
    }
}
