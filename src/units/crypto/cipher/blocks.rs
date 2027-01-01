//! The block ciphers that the reference implementation builds on `refinery.lib.crypto`.

use cipher::KeyInit;
use num_traits::ToPrimitive;

use crate::args::Args;
use crate::error::{Error, Result};

use super::core::{int_or, BlockAlgo, BlockSpec, KeySizes, Wrapped};
use super::streams::{serpent_linear, serpent_sbox};

fn key_size_error(name: &str, len: usize) -> Error {
    Error::Value(format!("The key size {} is not supported by {}.", len, name))
}

fn bad<E>(len: usize) -> impl Fn(E) -> Error {
    move |_| Error::Value(format!("The key size {} is not supported.", len))
}

fn usize_arg(args: &Args, name: &str, default: i64) -> Result<usize> {
    int_or(args, name, default)?.to_usize().ok_or_else(|| Error::Value(format!("invalid value for {}", name)))
}

/// A number of rounds: a negative number means none.
fn rounds_arg(args: &Args, default: i64) -> Result<usize> {
    Ok(int_or(args, "rounds", default)?.to_usize().unwrap_or(0))
}

fn load32(data: &[u8], big: bool) -> Vec<u32> {
    data.chunks_exact(4)
        .map(|c| {
            let b = [c[0], c[1], c[2], c[3]];
            if big {
                u32::from_be_bytes(b)
            } else {
                u32::from_le_bytes(b)
            }
        })
        .collect()
}

fn store32(words: &[u32], big: bool, out: &mut [u8]) {
    for (w, c) in words.iter().zip(out.chunks_exact_mut(4)) {
        c.copy_from_slice(&if big { w.to_be_bytes() } else { w.to_le_bytes() });
    }
}

const SIZES_16_24_32: KeySizes = KeySizes::List(&[16, 24, 32]);

macro_rules! wrapped_unit {
    ($(#[$doc:meta])* $name:ident, $unit:literal, $class:literal, $sizes:expr, $key:ident => $build:expr) => {
        $(#[$doc])*
        #[derive(Default)]
        pub struct $name;

        impl BlockSpec for $name {
            const NAME: &'static str = $unit;
            const BLOCK: Option<usize> = Some(16);

            fn key_sizes(&self) -> Option<KeySizes> {
                Some($sizes)
            }

            fn cipher(&self, $key: &[u8], _args: &Args) -> Result<Box<dyn BlockAlgo>> {
                let _ = $class;
                $build
            }
        }
    };
}

wrapped_unit!(
    /// ARIA encryption and decryption.
    Aria, "aria", "aria", SIZES_16_24_32, key => Ok(match key.len() {
        16 => Box::new(Wrapped(aria::Aria128::new_from_slice(key).map_err(bad(key.len()))?)),
        24 => Box::new(Wrapped(aria::Aria192::new_from_slice(key).map_err(bad(key.len()))?)),
        32 => Box::new(Wrapped(aria::Aria256::new_from_slice(key).map_err(bad(key.len()))?)),
        n => return Err(key_size_error("aria", n)),
    })
);

wrapped_unit!(
    /// Camellia encryption and decryption.
    Camellia, "camellia", "camellia", SIZES_16_24_32, key => Ok(match key.len() {
        16 => Box::new(Wrapped(camellia::Camellia128::new_from_slice(key).map_err(bad(key.len()))?)),
        24 => Box::new(Wrapped(camellia::Camellia192::new_from_slice(key).map_err(bad(key.len()))?)),
        32 => Box::new(Wrapped(camellia::Camellia256::new_from_slice(key).map_err(bad(key.len()))?)),
        n => return Err(key_size_error("camellia", n)),
    })
);

wrapped_unit!(
    /// The SM4 block cipher.
    Sm4, "sm4", "sm4", KeySizes::List(&[16]), key => {
        Ok(Box::new(Wrapped(sm4::Sm4::new_from_slice(key).map_err(bad(key.len()))?)))
    }
);

wrapped_unit!(
    /// Twofish encryption and decryption.
    Twofish, "twofish", "twofish", SIZES_16_24_32, key => {
        if !matches!(key.len(), 16 | 24 | 32) {
            return Err(key_size_error("twofish", key.len()));
        }
        Ok(Box::new(Wrapped(twofish::Twofish::new_from_slice(key).map_err(bad(key.len()))?)))
    }
);

const SERPENT_TABLES: [[u8; 16]; 8] = [
    [3, 8, 15, 1, 10, 6, 5, 11, 14, 13, 4, 2, 7, 0, 9, 12],
    [15, 12, 2, 7, 9, 0, 5, 10, 1, 11, 14, 8, 6, 13, 3, 4],
    [8, 6, 7, 9, 3, 12, 10, 15, 13, 1, 14, 4, 0, 11, 5, 2],
    [0, 15, 11, 8, 12, 9, 6, 3, 13, 1, 2, 4, 10, 7, 5, 14],
    [1, 15, 8, 3, 12, 0, 11, 6, 2, 5, 4, 10, 9, 14, 7, 13],
    [15, 5, 2, 11, 4, 10, 9, 12, 0, 3, 14, 8, 13, 6, 7, 1],
    [7, 2, 12, 5, 8, 4, 6, 11, 14, 9, 1, 15, 13, 3, 10, 0],
    [1, 13, 15, 0, 14, 8, 2, 11, 7, 4, 12, 10, 9, 3, 5, 6],
];

fn inverse_table(table: &[u8; 16]) -> [u8; 16] {
    let mut inverse = [0u8; 16];
    for (k, v) in table.iter().enumerate() {
        inverse[*v as usize] = k as u8;
    }
    inverse
}

fn serpent_linear_inverse(x: &mut [u32; 4]) {
    x[2] = x[2].rotate_right(22);
    x[0] = x[0].rotate_right(5);
    x[2] ^= x[3] ^ (x[1] << 7);
    x[0] ^= x[1] ^ x[3];
    x[3] = x[3].rotate_right(7);
    x[1] = x[1].rotate_right(1);
    x[3] ^= x[2] ^ (x[0] << 3);
    x[1] ^= x[0] ^ x[2];
    x[2] = x[2].rotate_right(3);
    x[0] = x[0].rotate_right(13);
}

struct SerpentAlgo {
    subkeys: Vec<u32>,
    inverse: [[u8; 16]; 8],
    swap: bool,
}

impl SerpentAlgo {
    fn new(key: &[u8], swap: bool) -> SerpentAlgo {
        let mut k = vec![0u32; 140];
        let count = key.len() / 4;
        for (i, c) in key.rchunks_exact(4).enumerate() {
            k[i] = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
        }
        if count < 8 {
            k[count] = 1;
        }
        for i in 8..140 {
            k[i] = (k[i - 8] ^ k[i - 5] ^ k[i - 3] ^ k[i - 1] ^ 0x9E3779B9 ^ (i as u32 - 8)).rotate_left(11);
        }
        let w = &k[8..];
        let mut subkeys = vec![0u32; 132];
        for i in 0..33 {
            let table = &SERPENT_TABLES[(3 + 40 - i) % 8];
            let y = serpent_sbox(table, [w[4 * i], w[4 * i + 1], w[4 * i + 2], w[4 * i + 3]]);
            subkeys[4 * i..4 * i + 4].copy_from_slice(&y);
        }
        let mut inverse = [[0u8; 16]; 8];
        for (inv, table) in inverse.iter_mut().zip(SERPENT_TABLES.iter()) {
            *inv = inverse_table(table);
        }
        SerpentAlgo { subkeys, inverse, swap }
    }

    fn load(&self, block: &[u8]) -> [u32; 4] {
        let mut bytes = block.to_vec();
        if !self.swap {
            bytes.reverse();
        }
        let w = load32(&bytes, false);
        [w[0], w[1], w[2], w[3]]
    }

    fn store(&self, x: [u32; 4], block: &mut [u8]) {
        store32(&x, false, block);
        if !self.swap {
            block.reverse();
        }
    }

    fn mix(&self, x: &mut [u32; 4], round: usize) {
        for k in 0..4 {
            x[k] ^= self.subkeys[4 * round + k];
        }
    }
}

impl BlockAlgo for SerpentAlgo {
    fn block_size(&self) -> usize {
        16
    }

    fn encrypt_block(&self, block: &mut [u8]) {
        let mut x = self.load(block);
        for round in 0..31 {
            self.mix(&mut x, round);
            x = serpent_sbox(&SERPENT_TABLES[round % 8], x);
            serpent_linear(&mut x);
        }
        self.mix(&mut x, 31);
        x = serpent_sbox(&SERPENT_TABLES[7], x);
        self.mix(&mut x, 32);
        self.store(x, block);
    }

    fn decrypt_block(&self, block: &mut [u8]) {
        let mut x = self.load(block);
        self.mix(&mut x, 32);
        x = serpent_sbox(&self.inverse[7], x);
        self.mix(&mut x, 31);
        for round in (0..31).rev() {
            serpent_linear_inverse(&mut x);
            x = serpent_sbox(&self.inverse[round % 8], x);
            self.mix(&mut x, round);
        }
        self.store(x, block);
    }
}

/// Serpent encryption and decryption.
#[derive(Default)]
pub struct Serpent;

const SERPENT_KEYS: &[usize] = &{
    let mut sizes = [0usize; 64];
    let mut k = 0;
    while k < 64 {
        sizes[k] = 4 * (k + 1);
        k += 1;
    }
    sizes
};

impl BlockSpec for Serpent {
    const NAME: &'static str = "serpent";
    const BLOCK: Option<usize> = Some(16);

    fn key_sizes(&self) -> Option<KeySizes> {
        Some(KeySizes::List(SERPENT_KEYS))
    }

    fn cipher(&self, key: &[u8], args: &Args) -> Result<Box<dyn BlockAlgo>> {
        if !SERPENT_KEYS.contains(&key.len()) {
            return Err(key_size_error("serpent", key.len()));
        }
        if key.len() > 32 {
            // The reference accepts these keys but fails when it derives the sub keys.
            return Err(Error::Value(String::new()));
        }
        Ok(Box::new(SerpentAlgo::new(key, args.flag("swap"))))
    }
}

struct ChaskeyAlgo {
    key: [u32; 4],
    big: bool,
    rounds: usize,
}

impl BlockAlgo for ChaskeyAlgo {
    fn block_size(&self) -> usize {
        16
    }

    fn encrypt_block(&self, block: &mut [u8]) {
        let mut v = load32(block, self.big);
        for k in 0..4 {
            v[k] ^= self.key[k];
        }
        for _ in 0..self.rounds {
            v[0] = v[0].wrapping_add(v[1]);
            v[1] = v[1].rotate_left(5) ^ v[0];
            v[0] = v[0].rotate_left(16);
            v[2] = v[2].wrapping_add(v[3]);
            v[3] = v[3].rotate_left(8) ^ v[2];
            v[0] = v[0].wrapping_add(v[3]);
            v[3] = v[3].rotate_left(13) ^ v[0];
            v[2] = v[2].wrapping_add(v[1]);
            v[1] = v[1].rotate_left(7) ^ v[2];
            v[2] = v[2].rotate_left(16);
        }
        for k in 0..4 {
            v[k] ^= self.key[k];
        }
        store32(&v, self.big, block);
    }

    fn decrypt_block(&self, block: &mut [u8]) {
        let mut v = load32(block, self.big);
        for k in 0..4 {
            v[k] ^= self.key[k];
        }
        for _ in 0..self.rounds {
            v[2] = v[2].rotate_right(16);
            v[1] = (v[1] ^ v[2]).rotate_right(7);
            v[2] = v[2].wrapping_sub(v[1]);
            v[3] = (v[3] ^ v[0]).rotate_right(13);
            v[0] = v[0].wrapping_sub(v[3]);
            v[3] = (v[3] ^ v[2]).rotate_right(8);
            v[2] = v[2].wrapping_sub(v[3]);
            v[0] = v[0].rotate_right(16);
            v[1] = (v[1] ^ v[0]).rotate_right(5);
            v[0] = v[0].wrapping_sub(v[1]);
        }
        for k in 0..4 {
            v[k] ^= self.key[k];
        }
        store32(&v, self.big, block);
    }
}

/// The Chaskey block cipher.
#[derive(Default)]
pub struct Chaskey;

impl BlockSpec for Chaskey {
    const NAME: &'static str = "chaskey";
    const BLOCK: Option<usize> = Some(16);

    fn key_sizes(&self) -> Option<KeySizes> {
        Some(KeySizes::List(&[16]))
    }

    fn cipher(&self, key: &[u8], args: &Args) -> Result<Box<dyn BlockAlgo>> {
        if key.len() != 16 {
            return Err(key_size_error("chaskey", key.len()));
        }
        let big = args.flag("swap");
        let k = load32(key, big);
        Ok(Box::new(ChaskeyAlgo { key: [k[0], k[1], k[2], k[3]], big, rounds: rounds_arg(args, 12)? }))
    }
}

const GOST_CBR: [u8; 128] = [
    0x4, 0xA, 0x9, 0x2, 0xD, 0x8, 0x0, 0xE, 0x6, 0xB, 0x1, 0xC, 0x7, 0xF, 0x5, 0x3, 0xE, 0xB, 0x4, 0xC, 0x6, 0xD, 0xF, 0xA,
    0x2, 0x3, 0x8, 0x1, 0x0, 0x7, 0x5, 0x9, 0x5, 0x8, 0x1, 0xD, 0xA, 0x3, 0x4, 0x2, 0xE, 0xF, 0xC, 0x7, 0x6, 0x0, 0x9, 0xB,
    0x7, 0xD, 0xA, 0x1, 0x0, 0x8, 0x9, 0xF, 0xE, 0x4, 0x6, 0xC, 0xB, 0x2, 0x5, 0x3, 0x6, 0xC, 0x7, 0x1, 0x5, 0xF, 0xD, 0x8,
    0x4, 0xA, 0x9, 0xE, 0x0, 0x3, 0xB, 0x2, 0x4, 0xB, 0xA, 0x0, 0x7, 0x2, 0x1, 0xD, 0x3, 0x6, 0x8, 0x5, 0x9, 0xC, 0xF, 0xE,
    0xD, 0xB, 0x4, 0x1, 0x3, 0xF, 0x5, 0x9, 0x0, 0xA, 0xE, 0x7, 0x6, 0x8, 0x2, 0xC, 0x1, 0xF, 0xD, 0x0, 0x5, 0x7, 0xA, 0x4,
    0x9, 0x2, 0x3, 0xE, 0x6, 0xB, 0x8, 0xC,
];

const GOST_R34: [u8; 128] = [
    0xC, 0x4, 0x6, 0x2, 0xA, 0x5, 0xB, 0x9, 0xE, 0x8, 0xD, 0x7, 0x0, 0x3, 0xF, 0x1, 0x6, 0x8, 0x2, 0x3, 0x9, 0xA, 0x5, 0xC,
    0x1, 0xE, 0x4, 0x7, 0xB, 0xD, 0x0, 0xF, 0xB, 0x3, 0x5, 0x8, 0x2, 0xF, 0xA, 0xD, 0xE, 0x1, 0x7, 0x4, 0xC, 0x9, 0x6, 0x0,
    0xC, 0x8, 0x2, 0x1, 0xD, 0x4, 0xF, 0x6, 0x7, 0x0, 0xA, 0x5, 0x3, 0xE, 0x9, 0xB, 0x7, 0xF, 0x5, 0xA, 0x8, 0x1, 0x6, 0xD,
    0x0, 0x9, 0x3, 0xE, 0xB, 0x4, 0x2, 0xC, 0x5, 0xD, 0xF, 0x6, 0x9, 0x2, 0xC, 0xA, 0xB, 0x7, 0x8, 0x1, 0x4, 0x3, 0xE, 0x0,
    0x8, 0xE, 0x2, 0x5, 0x6, 0x9, 0x1, 0xC, 0xF, 0x4, 0xB, 0x0, 0xD, 0xA, 0x3, 0x7, 0x1, 0x7, 0xE, 0xD, 0x0, 0x5, 0x8, 0x3,
    0x4, 0xF, 0xA, 0x6, 0x9, 0xC, 0xB, 0x2,
];

struct GostAlgo {
    key: Vec<u32>,
    sbox: Vec<[u32; 256]>,
    big: bool,
}

impl GostAlgo {
    fn f(&self, a: u32, k: u32) -> u32 {
        let v = a.wrapping_add(k).to_le_bytes();
        self.sbox[0][v[0] as usize] ^ self.sbox[1][v[1] as usize] ^ self.sbox[2][v[2] as usize] ^ self.sbox[3][v[3] as usize]
    }
}

impl BlockAlgo for GostAlgo {
    fn block_size(&self) -> usize {
        8
    }

    fn encrypt_block(&self, block: &mut [u8]) {
        let w = load32(block, self.big);
        let (mut a, mut b) = (w[0], w[1]);
        for i in 0..24 {
            (b, a) = (a, b ^ self.f(a, self.key[i % 8]));
        }
        for i in (0..8).rev() {
            (b, a) = (a, b ^ self.f(a, self.key[i]));
        }
        store32(&[b, a], self.big, block);
    }

    fn decrypt_block(&self, block: &mut [u8]) {
        let w = load32(block, self.big);
        let (mut a, mut b) = (w[0], w[1]);
        for i in 0..8 {
            (b, a) = (a, b ^ self.f(a, self.key[i]));
        }
        for i in (0..24).rev() {
            (b, a) = (a, b ^ self.f(a, self.key[i % 8]));
        }
        store32(&[b, a], self.big, block);
    }
}

/// GOST encryption and decryption.
#[derive(Default)]
pub struct Gost;

impl BlockSpec for Gost {
    const NAME: &'static str = "gost";
    const BLOCK: Option<usize> = Some(8);

    fn key_sizes(&self) -> Option<KeySizes> {
        Some(KeySizes::List(&[32]))
    }

    fn cipher(&self, key: &[u8], args: &Args) -> Result<Box<dyn BlockAlgo>> {
        if key.len() != 32 {
            return Err(key_size_error("gost", key.len()));
        }
        let name = args.opt_str("sbox")?.unwrap_or("R34").to_ascii_uppercase();
        let table: &[u8; 128] = match name.as_str() {
            "CBR" => &GOST_CBR,
            "R34" => &GOST_R34,
            other => return Err(Error::Value(format!("unknown SBOX {}", other))),
        };
        let mut sbox = Vec::with_capacity(4);
        for i in 0..4usize {
            let mut row = [0u32; 256];
            for (j, item) in row.iter_mut().enumerate() {
                let (q, r) = (j / 16, j % 16);
                let t = table[r + 2 * i * 16] as u32 | ((table[q + (2 * i + 1) * 16] as u32) << 4);
                *item = t.rotate_left(((11 + 8 * i) % 32) as u32);
            }
            sbox.push(row);
        }
        let big = args.flag("swap");
        Ok(Box::new(GostAlgo { key: load32(key, big), sbox, big }))
    }
}

#[path = "rc_wide.rs"]
mod rc_wide;

/// The fractional bits of e and of the golden ratio, from which the constants of RC5 and RC6
/// are taken for each word size.
const RC5_P: u128 = 0xB7E151628AED2A6ABF7158809CF4F3C7;
const RC5_Q: u128 = 0x9E3779B97F4A7C15F39CC0605CEDC834;

fn rotl(w: u32, x: u128, c: u128, mask: u128) -> u128 {
    let c = (c % w as u128) as u32;
    if c == 0 {
        x
    } else {
        ((x << c) | (x >> (w - c))) & mask
    }
}

fn rotr(w: u32, x: u128, c: u128, mask: u128) -> u128 {
    let c = (c % w as u128) as u32;
    if c == 0 {
        x
    } else {
        ((x >> c) | (x << (w - c))) & mask
    }
}

fn load_words(data: &[u8], u: usize) -> Vec<u128> {
    data.chunks(u)
        .map(|c| {
            let mut b = [0u8; 16];
            b[..c.len()].copy_from_slice(c);
            u128::from_le_bytes(b)
        })
        .collect()
}

fn store_words(words: &[u128], u: usize, out: &mut [u8]) {
    for (w, c) in words.iter().zip(out.chunks_mut(u)) {
        c.copy_from_slice(&w.to_le_bytes()[..u]);
    }
}

struct RcAlgo {
    s: Vec<u128>,
    w: u32,
    u: usize,
    r: usize,
    /// The index of the first of the two table words that RC6 adds at the end.
    last: usize,
    mask: u128,
    six: bool,
}

impl RcAlgo {
    fn new(key: &[u8], word_size: &num_bigint::BigInt, rounds: &num_bigint::BigInt, six: bool) -> Result<Box<dyn BlockAlgo>> {
        let w = word_size.to_i64().unwrap_or(-1);
        let low = if six { 8 } else { 0 };
        if w < low || w % 8 != 0 {
            return Err(Error::Value(format!("Invalid word size: {}", word_size)));
        }
        if w == 0 {
            return Err(Error::ZeroDivision("integer modulo by zero".into()));
        }
        if key.len() >= 256 {
            return Err(key_size_error(if six { "rc6" } else { "rc5" }, key.len()));
        }
        let w = w as u32;
        let u = (w / 8) as usize;
        // RC6 with -1 rounds still has the two words of its table that the whitening uses.
        let lowest = if six { -1 } else { 0 };
        let rounds = rounds.to_i64().filter(|r| *r >= lowest && *r < (1 << 32));
        let rounds = rounds.ok_or_else(|| Error::Value("invalid number of rounds".into()))?;
        if w > 128 {
            let wide = rc_wide::RcWide::new(key, w, rounds, six);
            return wide.map(|a| Box::new(a) as Box<dyn BlockAlgo>).ok_or_else(|| Error::ZeroDivision("integer modulo by zero".into()));
        }
        let last = (2 * rounds + 2) as usize;
        let r = rounds.max(0) as usize;
        let mask = if w == 128 { u128::MAX } else { (1u128 << w) - 1 };
        let mut padded = key.to_vec();
        while padded.len() % u != 0 {
            padded.push(0);
        }
        let mut l = load_words(&padded, u);
        let c = l.len();
        if c == 0 {
            return Err(Error::ZeroDivision("integer modulo by zero".into()));
        }
        let t = if six { last + 2 } else { last };
        let p = (RC5_P >> (128 - w)) | 1;
        let q = (RC5_Q >> (128 - w)) | 1;
        let mut s = vec![p];
        for i in 1..t {
            s.push(s[i - 1].wrapping_add(q) & mask);
        }
        let (mut i, mut j) = (0usize, 0usize);
        let (mut a, mut b) = (0u128, 0u128);
        for _ in 0..3 * t.max(c) {
            a = rotl(w, s[i].wrapping_add(a).wrapping_add(b) & mask, 3, mask);
            s[i] = a;
            let shift = (a % w as u128 + b % w as u128) % w as u128;
            b = rotl(w, l[j].wrapping_add(a).wrapping_add(b) & mask, shift, mask);
            l[j] = b;
            i = (i + 1) % t;
            j = (j + 1) % c;
        }
        Ok(Box::new(RcAlgo { s, w, u, r, last, mask, six }))
    }

    fn add(&self, a: u128, b: u128) -> u128 {
        a.wrapping_add(b) & self.mask
    }

    fn sub(&self, a: u128, b: u128) -> u128 {
        a.wrapping_sub(b) & self.mask
    }

    fn quad(&self, x: u128) -> u128 {
        let g = (self.w as f64).log2() as u128;
        rotl(self.w, x.wrapping_mul(x.wrapping_mul(2).wrapping_add(1)) & self.mask, g, self.mask)
    }
}

impl BlockAlgo for RcAlgo {
    fn block_size(&self) -> usize {
        self.u * if self.six { 4 } else { 2 }
    }

    fn tolerates_short_blocks(&self) -> bool {
        // RC5 reads its two words with `int.from_bytes`, which accepts any number of bytes.
        !self.six
    }

    fn encrypt_block(&self, block: &mut [u8]) {
        let (w, m, s, r) = (self.w, self.mask, &self.s, self.r);
        let v = load_words(block, self.u);
        if self.six {
            let (mut a, mut b, mut c, mut d) = (v[0], v[1], v[2], v[3]);
            b = self.add(b, s[0]);
            d = self.add(d, s[1]);
            for i in 1..=r {
                let t = self.quad(b);
                let x = self.quad(d);
                a = self.add(rotl(w, a ^ t, x, m), s[2 * i]);
                c = self.add(rotl(w, c ^ x, t, m), s[2 * i + 1]);
                (a, b, c, d) = (b, c, d, a);
            }
            a = self.add(a, s[self.last]);
            c = self.add(c, s[self.last + 1]);
            store_words(&[a, b, c, d], self.u, block);
        } else {
            let mut a = self.add(v[0], s[0]);
            let mut b = self.add(v[1], s[1]);
            for i in 1..=r {
                a = self.add(rotl(w, a ^ b, b, m), s[2 * i]);
                b = self.add(rotl(w, b ^ a, a, m), s[2 * i + 1]);
            }
            store_words(&[a, b], self.u, block);
        }
    }

    fn decrypt_block(&self, block: &mut [u8]) {
        let (w, m, s, r) = (self.w, self.mask, &self.s, self.r);
        let v = load_words(block, self.u);
        if self.six {
            let (mut a, mut b, mut c, mut d) = (v[0], v[1], v[2], v[3]);
            c = self.sub(c, s[self.last + 1]);
            a = self.sub(a, s[self.last]);
            for i in (1..=r).rev() {
                (a, b, c, d) = (d, a, b, c);
                let t = self.quad(b);
                let x = self.quad(d);
                c = rotr(w, self.sub(c, s[2 * i + 1]), t, m) ^ x;
                a = rotr(w, self.sub(a, s[2 * i]), x, m) ^ t;
            }
            d = self.sub(d, s[1]);
            b = self.sub(b, s[0]);
            store_words(&[a, b, c, d], self.u, block);
        } else {
            let (mut a, mut b) = (v[0], v[1]);
            for i in (1..=r).rev() {
                b = rotr(w, self.sub(b, s[2 * i + 1]), a, m) ^ a;
                a = rotr(w, self.sub(a, s[2 * i]), b, m) ^ b;
            }
            b = self.sub(b, s[1]);
            a = self.sub(a, s[0]);
            store_words(&[a, b], self.u, block);
        }
    }
}

fn floor_div(args: &Args, name: &str, default: i64, by: i64) -> Result<usize> {
    use num_integer::Integer;
    let value = int_or(args, name, default)?;
    value
        .div_floor(&num_bigint::BigInt::from(by))
        .to_usize()
        .ok_or_else(|| Error::Value(format!("Invalid word size: {}", value)))
}

/// RC5 encryption and decryption.
#[derive(Default)]
pub struct Rc5;

impl BlockSpec for Rc5 {
    const NAME: &'static str = "rc5";
    const BLOCK: Option<usize> = None;

    fn key_sizes(&self) -> Option<KeySizes> {
        Some(KeySizes::Range(0, 256))
    }

    fn block_size(&self, args: &Args) -> Result<usize> {
        floor_div(args, "word_size", 32, 4)
    }

    fn cipher(&self, key: &[u8], args: &Args) -> Result<Box<dyn BlockAlgo>> {
        RcAlgo::new(key, &int_or(args, "word_size", 32)?, &int_or(args, "rounds", 12)?, false)
    }
}

/// RC6 encryption and decryption.
#[derive(Default)]
pub struct Rc6;

impl BlockSpec for Rc6 {
    const NAME: &'static str = "rc6";
    const BLOCK: Option<usize> = None;

    fn key_sizes(&self) -> Option<KeySizes> {
        Some(KeySizes::Range(0, 256))
    }

    fn block_size(&self, args: &Args) -> Result<usize> {
        floor_div(args, "word_size", 32, 2)
    }

    fn cipher(&self, key: &[u8], args: &Args) -> Result<Box<dyn BlockAlgo>> {
        RcAlgo::new(key, &int_or(args, "word_size", 32)?, &int_or(args, "rounds", 20)?, true)
    }
}

const DELTA: u32 = 0x9E3779B9;

#[derive(Clone, Copy, PartialEq)]
pub enum TeaKind {
    Tea,
    Xtea,
    Xxtea,
}

pub struct TeaAlgo {
    pub kind: TeaKind,
    pub key: Vec<u32>,
    pub big: bool,
    /// The number of rounds as given: it also enters the initial sum of the decryption.
    pub rounds: i64,
    pub block: usize,
}

impl TeaAlgo {
    pub fn new(kind: TeaKind, key: &[u8], big: bool, rounds: i64, block: usize) -> Result<TeaAlgo> {
        if key.len() != 16 {
            let name = match kind {
                TeaKind::Tea => "tea",
                TeaKind::Xtea => "xtea",
                TeaKind::Xxtea => "xxtea",
            };
            return Err(key_size_error(name, key.len()));
        }
        Ok(TeaAlgo { kind, key: load32(key, big), big, rounds, block })
    }

    fn count(&self) -> usize {
        self.rounds.max(0) as usize
    }

    fn start(&self) -> u32 {
        (DELTA as i128 * self.rounds as i128).rem_euclid(1 << 32) as u32
    }
}

fn mx(key: &[u32], y: u32, z: u32, s: u32, p: usize, e: u32) -> u32 {
    let k = ((p & 3) as u32 ^ e) as usize;
    (((z >> 5) ^ (y << 2)).wrapping_add((y >> 3) ^ (z << 4))) ^ ((s ^ y).wrapping_add(key[k] ^ z))
}

impl BlockAlgo for TeaAlgo {
    fn block_size(&self) -> usize {
        self.block
    }

    fn encrypt_block(&self, block: &mut [u8]) {
        let mut v = load32(block, self.big);
        let key = &self.key;
        match self.kind {
            TeaKind::Tea => {
                let (mut v0, mut v1) = (v[0], v[1]);
                let mut carry = 0u32;
                for _ in 0..self.count() {
                    carry = carry.wrapping_add(DELTA);
                    v0 = v0.wrapping_add(
                        ((v1 << 4).wrapping_add(key[0])) ^ v1.wrapping_add(carry) ^ ((v1 >> 5).wrapping_add(key[1])),
                    );
                    v1 = v1.wrapping_add(
                        ((v0 << 4).wrapping_add(key[2])) ^ v0.wrapping_add(carry) ^ ((v0 >> 5).wrapping_add(key[3])),
                    );
                }
                v = vec![v0, v1];
            }
            TeaKind::Xtea => {
                let (mut v0, mut v1) = (v[0], v[1]);
                let mut carry = 0u32;
                for _ in 0..self.count() {
                    v0 = v0.wrapping_add(
                        (((v1 << 4) ^ (v1 >> 5)).wrapping_add(v1)) ^ carry.wrapping_add(key[(carry & 3) as usize]),
                    );
                    carry = carry.wrapping_add(DELTA);
                    let shift = carry >> 11;
                    v1 = v1.wrapping_add(
                        (((v0 << 4) ^ (v0 >> 5)).wrapping_add(v0)) ^ carry.wrapping_add(key[(shift & 3) as usize]),
                    );
                }
                v = vec![v0, v1];
            }
            TeaKind::Xxtea => {
                let n = v.len();
                if n == 0 {
                    return;
                }
                let r = 6 + 52 / n;
                let mut s = 0u32;
                let mut z = v[n - 1];
                for _ in 0..r {
                    s = s.wrapping_add(DELTA);
                    let e = (s >> 2) & 3;
                    for p in 0..n {
                        let y = v[(p + 1) % n];
                        z = v[p].wrapping_add(mx(key, y, z, s, p, e));
                        v[p] = z;
                    }
                }
            }
        }
        store32(&v, self.big, block);
    }

    fn decrypt_block(&self, block: &mut [u8]) {
        let mut v = load32(block, self.big);
        let key = &self.key;
        match self.kind {
            TeaKind::Tea => {
                let (mut v0, mut v1) = (v[0], v[1]);
                let mut carry = self.start();
                for _ in 0..self.count() {
                    v1 = v1.wrapping_sub(
                        ((v0 << 4).wrapping_add(key[2])) ^ v0.wrapping_add(carry) ^ ((v0 >> 5).wrapping_add(key[3])),
                    );
                    v0 = v0.wrapping_sub(
                        ((v1 << 4).wrapping_add(key[0])) ^ v1.wrapping_add(carry) ^ ((v1 >> 5).wrapping_add(key[1])),
                    );
                    carry = carry.wrapping_sub(DELTA);
                }
                v = vec![v0, v1];
            }
            TeaKind::Xtea => {
                let (mut v0, mut v1) = (v[0], v[1]);
                let mut carry = self.start();
                for _ in 0..self.count() {
                    let shift = carry >> 11;
                    v1 = v1.wrapping_sub(
                        (((v0 << 4) ^ (v0 >> 5)).wrapping_add(v0)) ^ carry.wrapping_add(key[(shift & 3) as usize]),
                    );
                    carry = carry.wrapping_sub(DELTA);
                    v0 = v0.wrapping_sub(
                        (((v1 << 4) ^ (v1 >> 5)).wrapping_add(v1)) ^ carry.wrapping_add(key[(carry & 3) as usize]),
                    );
                }
                v = vec![v0, v1];
            }
            TeaKind::Xxtea => {
                let n = v.len();
                if n == 0 {
                    return;
                }
                let r = 6 + 52 / n;
                let mut s = (r as u32).wrapping_mul(DELTA);
                let mut y = v[0];
                for _ in 0..r {
                    let e = (s >> 2) & 3;
                    for p in (0..n).rev() {
                        let z = v[(p + n - 1) % n];
                        y = v[p].wrapping_sub(mx(key, y, z, s, p, e));
                        v[p] = y;
                    }
                    s = s.wrapping_sub(DELTA);
                }
            }
        }
        store32(&v, self.big, block);
    }
}

fn tea_rounds(args: &Args) -> Result<i64> {
    Ok(int_or(args, "rounds", 32)?.to_i64().unwrap_or(0).clamp(-(1 << 40), 1 << 40))
}

/// TEA encryption and decryption.
#[derive(Default)]
pub struct Tea;

impl BlockSpec for Tea {
    const NAME: &'static str = "tea";
    const BLOCK: Option<usize> = Some(8);

    fn key_sizes(&self) -> Option<KeySizes> {
        Some(KeySizes::List(&[16]))
    }

    fn cipher(&self, key: &[u8], args: &Args) -> Result<Box<dyn BlockAlgo>> {
        Ok(Box::new(TeaAlgo::new(TeaKind::Tea, key, args.flag("swap"), tea_rounds(args)?, 8)?))
    }
}

/// XTEA encryption and decryption.
#[derive(Default)]
pub struct Xtea;

impl BlockSpec for Xtea {
    const NAME: &'static str = "xtea";
    const BLOCK: Option<usize> = Some(8);

    fn key_sizes(&self) -> Option<KeySizes> {
        Some(KeySizes::List(&[16]))
    }

    fn cipher(&self, key: &[u8], args: &Args) -> Result<Box<dyn BlockAlgo>> {
        Ok(Box::new(TeaAlgo::new(TeaKind::Xtea, key, args.flag("swap"), tea_rounds(args)?, 8)?))
    }
}

/// The constant sequences of SIMON: bit `i` is the element `i` of the sequence.
const SIMON_Z: [u64; 5] =
    [0x19C3522FB386A45F, 0x16864FB8AD0C9F71, 0x3369F885192C0EF5, 0x3C2CE51207A635DB, 0x3DC94C3A046D678B];

struct SimonAlgo {
    bits: u32,
    mask: u64,
    keys: Vec<u64>,
}

impl SimonAlgo {
    fn rol(&self, x: u64, c: u32) -> u64 {
        ((x << c) | (x >> (self.bits - c))) & self.mask
    }

    fn ror(&self, x: u64, c: u32) -> u64 {
        ((x >> c) | (x << (self.bits - c))) & self.mask
    }

    fn words(&self, block: &[u8]) -> (u64, u64) {
        let u = (self.bits / 8) as usize;
        let read = |c: &[u8]| {
            let mut b = [0u8; 8];
            b[..u].copy_from_slice(c);
            u64::from_le_bytes(b)
        };
        (read(&block[u..2 * u]), read(&block[..u]))
    }

    fn store(&self, x: u64, y: u64, block: &mut [u8]) {
        let u = (self.bits / 8) as usize;
        block[..u].copy_from_slice(&y.to_le_bytes()[..u]);
        block[u..2 * u].copy_from_slice(&x.to_le_bytes()[..u]);
    }
}

impl BlockAlgo for SimonAlgo {
    fn block_size(&self) -> usize {
        (self.bits / 4) as usize
    }

    fn encrypt_block(&self, block: &mut [u8]) {
        let (mut x, mut y) = self.words(block);
        for k in &self.keys {
            let tmp = (self.rol(x, 1) & self.rol(x, 8)) ^ y ^ self.rol(x, 2);
            (x, y) = ((tmp ^ k) & self.mask, x);
        }
        self.store(x, y, block);
    }

    fn decrypt_block(&self, block: &mut [u8]) {
        let (mut x, mut y) = self.words(block);
        for k in self.keys.iter().rev() {
            let tmp = (self.rol(y, 1) & self.rol(y, 8)) ^ x ^ self.rol(y, 2);
            (x, y) = (y, (tmp ^ k) & self.mask);
        }
        self.store(x, y, block);
    }
}

fn block_arg(args: &Args) -> Result<usize> {
    usize_arg(args, "block_size", 16)
}

/// SIMON encryption and decryption.
#[derive(Default)]
pub struct Simon;

impl BlockSpec for Simon {
    const NAME: &'static str = "simon";
    const BLOCK: Option<usize> = None;

    fn key_sizes(&self) -> Option<KeySizes> {
        Some(KeySizes::List(&[8, 9, 12, 16, 18, 24, 32]))
    }

    fn block_size(&self, args: &Args) -> Result<usize> {
        block_arg(args)
    }

    fn cipher(&self, key: &[u8], args: &Args) -> Result<Box<dyn BlockAlgo>> {
        let block = block_arg(args)?;
        if ![8, 9, 12, 16, 18, 24, 32].contains(&key.len()) {
            return Err(key_size_error("simon", key.len()));
        }
        // block size, key size: rounds, z sequence
        let (rounds, z) = match (block, key.len()) {
            (4, 8) => (32, 0),
            (6, 9) => (36, 0),
            (6, 12) => (36, 1),
            (8, 12) => (42, 2),
            (8, 16) => (44, 3),
            (12, 12) => (52, 2),
            (12, 18) => (54, 3),
            (16, 16) => (68, 2),
            (16, 24) => (69, 3),
            (16, 32) => (72, 4),
            _ => return Err(Error::Key(format!("{}", key.len()))),
        };
        let bits = (block * 4) as u32;
        let u = block / 2;
        let m = key.len() / u;
        let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
        let mut algo = SimonAlgo { bits, mask, keys: Vec::with_capacity(rounds) };
        for c in key.chunks(u) {
            let mut b = [0u8; 8];
            b[..u].copy_from_slice(c);
            algo.keys.push(u64::from_le_bytes(b));
        }
        for i in m..rounds {
            let mut tmp = algo.ror(algo.keys[i - 1], 3);
            if m == 4 {
                tmp ^= algo.keys[i - 3];
            }
            tmp ^= algo.ror(tmp, 1);
            let bit = (SIMON_Z[z] >> ((i - m) % 62)) & 1;
            algo.keys.push((!algo.keys[i - m] ^ tmp ^ bit ^ 3) & mask);
        }
        Ok(Box::new(algo))
    }
}

struct SpeckAlgo {
    wide: bool,
    keys: Vec<u64>,
}

impl SpeckAlgo {
    fn forward(&self, x: u64, y: u64, k: u64) -> (u64, u64) {
        if self.wide {
            let x = x.rotate_right(8).wrapping_add(y) ^ k;
            (x, y.rotate_left(3) ^ x)
        } else {
            let (x, y, k) = (x as u32, y as u32, k as u32);
            let x = x.rotate_right(8).wrapping_add(y) ^ k;
            (x as u64, (y.rotate_left(3) ^ x) as u64)
        }
    }

    fn backward(&self, x: u64, y: u64, k: u64) -> (u64, u64) {
        if self.wide {
            let y = (y ^ x).rotate_right(3);
            ((x ^ k).wrapping_sub(y).rotate_left(8), y)
        } else {
            let (x, y, k) = (x as u32, y as u32, k as u32);
            let y = (y ^ x).rotate_right(3);
            ((x ^ k).wrapping_sub(y).rotate_left(8) as u64, y as u64)
        }
    }

    fn unit(&self) -> usize {
        if self.wide {
            8
        } else {
            4
        }
    }

    fn words(&self, data: &[u8]) -> Vec<u64> {
        let u = self.unit();
        data.chunks_exact(u)
            .map(|c| {
                let mut b = [0u8; 8];
                b[..u].copy_from_slice(c);
                u64::from_le_bytes(b)
            })
            .collect()
    }
}

impl BlockAlgo for SpeckAlgo {
    fn block_size(&self) -> usize {
        2 * self.unit()
    }

    fn encrypt_block(&self, block: &mut [u8]) {
        let u = self.unit();
        let w = self.words(block);
        let (mut x, mut y) = (w[1], w[0]);
        for k in &self.keys {
            (x, y) = self.forward(x, y, *k);
        }
        block[..u].copy_from_slice(&y.to_le_bytes()[..u]);
        block[u..].copy_from_slice(&x.to_le_bytes()[..u]);
    }

    fn decrypt_block(&self, block: &mut [u8]) {
        let u = self.unit();
        let w = self.words(block);
        let (mut x, mut y) = (w[1], w[0]);
        for k in self.keys.iter().rev() {
            (x, y) = self.backward(x, y, *k);
        }
        block[..u].copy_from_slice(&y.to_le_bytes()[..u]);
        block[u..].copy_from_slice(&x.to_le_bytes()[..u]);
    }
}

/// SPECK encryption and decryption.
#[derive(Default)]
pub struct Speck;

impl BlockSpec for Speck {
    const NAME: &'static str = "speck";
    const BLOCK: Option<usize> = None;

    fn key_sizes(&self) -> Option<KeySizes> {
        Some(KeySizes::List(&[12, 16, 24, 32]))
    }

    fn block_size(&self, args: &Args) -> Result<usize> {
        block_arg(args)
    }

    fn cipher(&self, key: &[u8], args: &Args) -> Result<Box<dyn BlockAlgo>> {
        let block = block_arg(args)?;
        if ![12, 16, 24, 32].contains(&key.len()) {
            return Err(key_size_error("speck", key.len()));
        }
        let rounds = match (block, key.len()) {
            (8, 12) => 26,
            (8, 16) => 27,
            (16, 16) => 32,
            (16, 24) => 33,
            (16, 32) => 34,
            _ => return Err(Error::Key(format!("{}", key.len()))),
        };
        let mut algo = SpeckAlgo { wide: block == 16, keys: Vec::with_capacity(rounds) };
        let mut words = algo.words(key);
        let mut a = words.remove(0);
        let m = words.len();
        algo.keys.push(a);
        for i in 0..rounds - 1 {
            let (l, next) = algo.forward(words[i % m], a, i as u64);
            words[i % m] = l;
            a = next;
            algo.keys.push(a);
        }
        Ok(Box::new(algo))
    }
}

fn xtime(x: u8) -> u8 {
    (x << 1) ^ if x & 0x80 != 0 { 0x1B } else { 0 }
}

fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0;
    while b != 0 {
        if b & 1 != 0 {
            r ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    r
}

struct RijndaelAlgo {
    sbox: [u8; 256],
    inverse: [u8; 256],
    /// The round keys, each as long as a block.
    keys: Vec<Vec<u8>>,
    columns: usize,
    shifts: [usize; 4],
}

impl RijndaelAlgo {
    fn new(key: &[u8], block: usize) -> RijndaelAlgo {
        let mut sbox = [0u8; 256];
        let mut inverse = [0u8; 256];
        for x in 0..256usize {
            let mut inv = 0u8;
            if x != 0 {
                for y in 1..=255u8 {
                    if gmul(x as u8, y) == 1 {
                        inv = y;
                        break;
                    }
                }
            }
            let s = inv ^ inv.rotate_left(1) ^ inv.rotate_left(2) ^ inv.rotate_left(3) ^ inv.rotate_left(4) ^ 0x63;
            sbox[x] = s;
            inverse[s as usize] = x as u8;
        }
        let nk = key.len() / 4;
        let nb = block / 4;
        let rounds = nk.max(nb) + 6;
        let total = (rounds + 1) * nb;
        let mut w: Vec<[u8; 4]> = key.chunks(4).map(|c| [c[0], c[1], c[2], c[3]]).collect();
        let mut rcon = 1u8;
        for i in nk..total {
            let mut t = w[i - 1];
            if i % nk == 0 {
                t = [sbox[t[1] as usize] ^ rcon, sbox[t[2] as usize], sbox[t[3] as usize], sbox[t[0] as usize]];
                rcon = xtime(rcon);
            } else if nk > 6 && i % nk == 4 {
                t = [sbox[t[0] as usize], sbox[t[1] as usize], sbox[t[2] as usize], sbox[t[3] as usize]];
            }
            let p = w[i - nk];
            w.push([p[0] ^ t[0], p[1] ^ t[1], p[2] ^ t[2], p[3] ^ t[3]]);
        }
        let keys = w.chunks(nb).map(|round| round.iter().flatten().copied().collect()).collect();
        let shifts = if nb == 8 { [0, 1, 3, 4] } else { [0, 1, 2, 3] };
        RijndaelAlgo { sbox, inverse, keys, columns: nb, shifts }
    }

    fn add(&self, state: &mut [u8], round: usize) {
        for (s, k) in state.iter_mut().zip(&self.keys[round]) {
            *s ^= *k;
        }
    }
}

impl BlockAlgo for RijndaelAlgo {
    fn block_size(&self) -> usize {
        4 * self.columns
    }

    fn encrypt_block(&self, block: &mut [u8]) {
        let nb = self.columns;
        let rounds = self.keys.len() - 1;
        self.add(block, 0);
        let mut next = vec![0u8; block.len()];
        for round in 1..=rounds {
            for c in 0..nb {
                for r in 0..4 {
                    next[4 * c + r] = self.sbox[block[4 * ((c + self.shifts[r]) % nb) + r] as usize];
                }
            }
            if round < rounds {
                for col in next.chunks_mut(4) {
                    let [a, b, c, d] = [col[0], col[1], col[2], col[3]];
                    col[0] = gmul(a, 2) ^ gmul(b, 3) ^ c ^ d;
                    col[1] = a ^ gmul(b, 2) ^ gmul(c, 3) ^ d;
                    col[2] = a ^ b ^ gmul(c, 2) ^ gmul(d, 3);
                    col[3] = gmul(a, 3) ^ b ^ c ^ gmul(d, 2);
                }
            }
            block.copy_from_slice(&next);
            self.add(block, round);
        }
    }

    fn decrypt_block(&self, block: &mut [u8]) {
        let nb = self.columns;
        let rounds = self.keys.len() - 1;
        let mut next = vec![0u8; block.len()];
        for round in (1..=rounds).rev() {
            self.add(block, round);
            if round < rounds {
                for col in block.chunks_mut(4) {
                    let [a, b, c, d] = [col[0], col[1], col[2], col[3]];
                    col[0] = gmul(a, 14) ^ gmul(b, 11) ^ gmul(c, 13) ^ gmul(d, 9);
                    col[1] = gmul(a, 9) ^ gmul(b, 14) ^ gmul(c, 11) ^ gmul(d, 13);
                    col[2] = gmul(a, 13) ^ gmul(b, 9) ^ gmul(c, 14) ^ gmul(d, 11);
                    col[3] = gmul(a, 11) ^ gmul(b, 13) ^ gmul(c, 9) ^ gmul(d, 14);
                }
            }
            for c in 0..nb {
                for r in 0..4 {
                    next[4 * ((c + self.shifts[r]) % nb) + r] = self.inverse[block[4 * c + r] as usize];
                }
            }
            block.copy_from_slice(&next);
        }
        self.add(block, 0);
    }
}

/// Rijndael encryption and decryption.
#[derive(Default)]
pub struct Rijndael;

impl BlockSpec for Rijndael {
    const NAME: &'static str = "rijndael";
    const BLOCK: Option<usize> = None;

    fn key_sizes(&self) -> Option<KeySizes> {
        Some(SIZES_16_24_32)
    }

    fn block_size(&self, args: &Args) -> Result<usize> {
        block_arg(args)
    }

    fn cipher(&self, key: &[u8], args: &Args) -> Result<Box<dyn BlockAlgo>> {
        let block = block_arg(args)?;
        if !matches!(key.len(), 16 | 24 | 32) {
            return Err(key_size_error("rijndael", key.len()));
        }
        if !matches!(block, 16 | 24 | 32) {
            return Err(Error::Key(format!("{}", block)));
        }
        Ok(Box::new(RijndaelAlgo::new(key, block)))
    }
}
