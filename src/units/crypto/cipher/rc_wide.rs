//! RC5 and RC6 with words of more than 128 bits, where the words are big integers as in the
//! reference implementation.

use num_bigint::BigUint;
use num_traits::{One, ToPrimitive, Zero};

use super::super::core::BlockAlgo;

/// `rc5constants(w)` of the reference: the odd integers nearest below `(e - 2) * 2^w` and
/// `(phi - 1) * 2^w`. The reference computes them with `decimal` at a precision of `w` digits,
/// which is exact for these sizes; here they are computed with integers.
fn constants(w: u32) -> (BigUint, BigUint) {
    // (e - 2) = sum of 1/k! for k >= 2, in fixed point with 64 guard bits.
    let bits = w as usize + 64;
    let one = BigUint::one() << bits;
    let mut term = one.clone();
    let mut e = BigUint::zero();
    let mut k = 1u32;
    loop {
        term /= k;
        if term.is_zero() {
            break;
        }
        if k >= 2 {
            e += &term;
        }
        k += 1;
    }
    let p = e >> 64usize;
    // floor((sqrt(5) - 1) / 2 * 2^w) = (isqrt(5 * 4^w) - 2^w) >> 1
    let root = (BigUint::from(5u32) << (2 * w as usize)).sqrt();
    let q = (root - (BigUint::one() << w as usize)) >> 1usize;
    let odd = |x: BigUint| if x.bit(0) { x } else { x + 1u32 };
    (odd(p), odd(q))
}

pub struct RcWide {
    s: Vec<BigUint>,
    w: u32,
    u: usize,
    r: usize,
    last: usize,
    mask: BigUint,
    six: bool,
}

impl RcWide {
    /// The key schedule; the arguments are already validated by the caller.
    pub fn new(key: &[u8], w: u32, rounds: i64, six: bool) -> Option<RcWide> {
        let u = (w / 8) as usize;
        let last = usize::try_from(2 * rounds + 2).ok()?;
        let r = rounds.max(0) as usize;
        let mask = (BigUint::one() << w as usize) - 1u32;
        let mut padded = key.to_vec();
        while padded.len() % u != 0 {
            padded.push(0);
        }
        let mut l: Vec<BigUint> = padded.chunks(u).map(BigUint::from_bytes_le).collect();
        let c = l.len();
        if c == 0 {
            return None;
        }
        let t = if six { last + 2 } else { last };
        let (p, q) = constants(w);
        let mut s = vec![p];
        for i in 1..t {
            let next = (&s[i - 1] + &q) & &mask;
            s.push(next);
        }
        let mut this = RcWide { s: Vec::new(), w, u, r, last, mask, six };
        let (mut i, mut j) = (0usize, 0usize);
        let (mut a, mut b) = (BigUint::zero(), BigUint::zero());
        for _ in 0..3 * t.max(c) {
            a = this.rotl(&((&s[i] + &a + &b) & &this.mask), &BigUint::from(3u32));
            s[i] = a.clone();
            let shift = &a + &b;
            b = this.rotl(&((&l[j] + &a + &b) & &this.mask), &shift);
            l[j] = b.clone();
            i = (i + 1) % t;
            j = (j + 1) % c;
        }
        this.s = s;
        Some(this)
    }

    /// `rotl(n, x, c)` of the reference.
    fn rotl(&self, x: &BigUint, c: &BigUint) -> BigUint {
        let c = (c % self.w).to_usize().unwrap_or(0);
        ((x >> (self.w as usize - c)) | ((x << c) & &self.mask)) & &self.mask
    }

    /// `rotr(n, x, c)` of the reference.
    fn rotr(&self, x: &BigUint, c: &BigUint) -> BigUint {
        let c = (c % self.w).to_usize().unwrap_or(0);
        ((x >> c) | ((x << (self.w as usize - c)) & &self.mask)) & &self.mask
    }

    fn add(&self, a: &BigUint, b: &BigUint) -> BigUint {
        (a + b) & &self.mask
    }

    fn sub(&self, a: &BigUint, b: &BigUint) -> BigUint {
        // (a - b) & mask in Python, with a negative difference in two's complement
        let modulus = &self.mask + 1u32;
        ((a + &modulus) - (b % &modulus)) & &self.mask
    }

    fn quad(&self, x: &BigUint) -> BigUint {
        let g = BigUint::from((self.w as f64).log2() as u32);
        let product = (x * ((x << 1usize) + 1u32)) & &self.mask;
        self.rotl(&product, &g)
    }

    fn load(&self, block: &[u8]) -> Vec<BigUint> {
        let count = if self.six { 4 } else { 2 };
        (0..count)
            .map(|k| BigUint::from_bytes_le(block.get(k * self.u..((k + 1) * self.u).min(block.len())).unwrap_or(&[])))
            .collect()
    }

    fn store(&self, words: &[BigUint], block: &mut [u8]) {
        for (word, chunk) in words.iter().zip(block.chunks_mut(self.u)) {
            let mut bytes = word.to_bytes_le();
            bytes.resize(self.u, 0);
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
}

impl BlockAlgo for RcWide {
    fn block_size(&self) -> usize {
        self.u * if self.six { 4 } else { 2 }
    }

    fn tolerates_short_blocks(&self) -> bool {
        !self.six
    }

    fn encrypt_block(&self, block: &mut [u8]) {
        let s = &self.s;
        let v = self.load(block);
        if self.six {
            let [mut a, mut b, mut c, mut d]: [BigUint; 4] = v.try_into().unwrap();
            b = self.add(&b, &s[0]);
            d = self.add(&d, &s[1]);
            for i in 1..=self.r {
                let t = self.quad(&b);
                let x = self.quad(&d);
                a = self.add(&self.rotl(&(&a ^ &t), &x), &s[2 * i]);
                c = self.add(&self.rotl(&(&c ^ &x), &t), &s[2 * i + 1]);
                (a, b, c, d) = (b, c, d, a);
            }
            a = self.add(&a, &s[self.last]);
            c = self.add(&c, &s[self.last + 1]);
            self.store(&[a, b, c, d], block);
        } else {
            let mut a = self.add(&v[0], &s[0]);
            let mut b = self.add(&v[1], &s[1]);
            for i in 1..=self.r {
                a = self.add(&self.rotl(&(&a ^ &b), &b), &s[2 * i]);
                b = self.add(&self.rotl(&(&b ^ &a), &a), &s[2 * i + 1]);
            }
            self.store(&[a, b], block);
        }
    }

    fn decrypt_block(&self, block: &mut [u8]) {
        let s = &self.s;
        let v = self.load(block);
        if self.six {
            let [mut a, mut b, mut c, mut d]: [BigUint; 4] = v.try_into().unwrap();
            c = self.sub(&c, &s[self.last + 1]);
            a = self.sub(&a, &s[self.last]);
            for i in (1..=self.r).rev() {
                (a, b, c, d) = (d, a, b, c);
                let t = self.quad(&b);
                let x = self.quad(&d);
                c = self.rotr(&self.sub(&c, &s[2 * i + 1]), &t) ^ &x;
                a = self.rotr(&self.sub(&a, &s[2 * i]), &x) ^ &t;
            }
            d = self.sub(&d, &s[1]);
            b = self.sub(&b, &s[0]);
            self.store(&[a, b, c, d], block);
        } else {
            let (mut a, mut b) = (v[0].clone(), v[1].clone());
            for i in (1..=self.r).rev() {
                b = self.rotr(&self.sub(&b, &s[2 * i + 1]), &a) ^ &a;
                a = self.rotr(&self.sub(&a, &s[2 * i]), &b) ^ &b;
            }
            b = self.sub(&b, &s[1]);
            a = self.sub(&a, &s[0]);
            self.store(&[a, b], block);
        }
    }
}
