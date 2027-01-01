//! The classic Unix crypt algorithm: a port of `refinery.units.crypto.keyderive.unixcrypt`.

use super::unixcrypt_tables::{CON_SALT, COV_ALPHABET, SHIFTSWITCH, SKBC, SKBD, SPT};
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::{Out, Unit};

const ITERATIONS: usize = 16;

fn hperm(a: u32) -> u32 {
    let t = ((a << 18) ^ a) & 0xCCCC0000;
    a ^ t ^ ((t >> 18) & 0x3FFF)
}

fn perm(mut a: u32, mut b: u32, n: u32, m: u32) -> (u32, u32) {
    let t = ((a >> n) ^ b) & m;
    a ^= t << n;
    b ^= t;
    (a, b)
}

fn schedule(key: &[u8]) -> Vec<u32> {
    let mut padded = [0u8; 8];
    let size = key.len().min(8);
    padded[..size].copy_from_slice(&key[..size]);
    let mut c = u32::from_le_bytes([padded[0], padded[1], padded[2], padded[3]]);
    let mut d = u32::from_le_bytes([padded[4], padded[5], padded[6], padded[7]]);
    c = (c & 0x7F7F7F7F) << 1;
    d = (d & 0x7F7F7F7F) << 1;
    (d, c) = perm(d, c, 4, 0x0F0F0F0F);
    d = hperm(d);
    c = hperm(c);
    (d, c) = perm(d, c, 1, 0x55555555);
    (c, d) = perm(c, d, 8, 0x00FF00FF);
    (d, c) = perm(d, c, 1, 0x55555555);
    d = (0x0000FF00 & d) | ((0x000000FF & d) << 0x10) | ((0x00FF0000 & d) >> 0x10) | (0x0F000000 & (c >> 4));
    c &= 0x0FFFFFFF;

    let mut schedule = Vec::with_capacity(2 * ITERATIONS);
    for round in 0..ITERATIONS {
        if SHIFTSWITCH[round % SHIFTSWITCH.len()] {
            c = (c >> 2) | (c << 26);
            d = (d >> 2) | (d << 26);
        } else {
            c = (c >> 1) | (c << 27);
            d = (d >> 1) | (d << 27);
        }
        c &= 0x0FFFFFFF;
        d &= 0x0FFFFFFF;
        let c_ = c as usize;
        let d_ = d as usize;
        let mut s = SKBC[0][c_ & 0x3F]
            | SKBC[1][((c_ >> 0x06) & 0x03) | ((c_ >> 0x07) & 0x3C)]
            | SKBC[2][((c_ >> 0x0D) & 0x0F) | ((c_ >> 0x0E) & 0x30)]
            | SKBC[3][((c_ >> 0x14) & 0x01) | ((c_ >> 0x15) & 0x06) | ((c_ >> 0x16) & 0x38)];
        let t = SKBD[0][d_ & 0x3F]
            | SKBD[2][(d_ >> 0x0F) & 0x3F]
            | SKBD[1][((d_ >> 0x07) & 0x03) | ((d_ >> 0x08) & 0x3C)]
            | SKBD[3][((d_ >> 0x15) & 0x0F) | ((d_ >> 0x16) & 0x30)];
        schedule.push((t << 16) | (s & 0x0000FFFF));
        s = (s >> 0x10) | (t & 0xFFFF0000);
        s = (s << 0x04) | ((s >> 0x1C) & 0x0F);
        schedule.push(s);
    }
    schedule
}

fn encrypt(l: u32, r: u32, k0: u32, k1: u32, e0: u32, e1: u32) -> u32 {
    let v = r ^ (r >> 0x10);
    let u = v & e0;
    let v = v & e1;
    let u = (u ^ (u << 0x10) ^ r ^ k0) as usize;
    let t = v ^ (v << 0x10) ^ r ^ k1;
    let t = t.rotate_right(4) as usize;
    l ^ (SPT[1][t & 0x3F]
        | SPT[3][(t >> 0x08) & 0x3F]
        | SPT[5][(t >> 0x10) & 0x3F]
        | SPT[7][(t >> 0x18) & 0x3F]
        | SPT[0][u & 0x3F]
        | SPT[2][(u >> 0x08) & 0x3F]
        | SPT[4][(u >> 0x10) & 0x3F]
        | SPT[6][(u >> 0x18) & 0x3F])
}

fn body(schedule: &[u32], e0: u32, e1: u32) -> (u32, u32) {
    let (mut l, mut r) = (0u32, 0u32);
    for _ in 0..25 {
        (l, r) = (r, l);
        for i in (0..2 * ITERATIONS).step_by(2) {
            (l, r) = (r, encrypt(l, r, schedule[i], schedule[i + 1], e0, e1));
        }
    }
    l = (l >> 1) | ((l & 1) << 31);
    r = (r >> 1) | ((r & 1) << 31);
    (r, l) = perm(r, l, 0x01, 0x55555555);
    (l, r) = perm(l, r, 0x08, 0x00FF00FF);
    (r, l) = perm(r, l, 0x02, 0x33333333);
    (l, r) = perm(l, r, 0x10, 0x0000FFFF);
    (r, l) = perm(r, l, 0x04, 0x0F0F0F0F);
    (l, r)
}

/// The 13 characters that `crypt` computes for a password and a salt.
pub(crate) fn unix_crypt(key: &[u8], salt: &[u8]) -> Vec<u8> {
    let salt = [salt.first().copied().unwrap_or(b'A'), salt.get(1).copied().unwrap_or(b'A')];
    let schedule = schedule(key);
    let es0 = CON_SALT[(salt[0] & 0x7F) as usize];
    let es1 = CON_SALT[(salt[1] & 0x7F) as usize] << 4;
    let (l, r) = body(&schedule, es0, es1);
    let a = ((l << 0x10) & 0xFF0000) | ((l >> 0x10) & 0x000000FF) | (l & 0x0000FF00);
    let b = ((l >> 0x08) & 0xFF0000) | ((r << 0x08) & 0x0000FF00) | ((r >> 0x08) & 0x000000FF);
    let c = (r & 0xFF0000) | ((r >> 16) & 0xFF00);
    let sixbit = [
        (a >> 18) & 0x3F,
        (a >> 12) & 0x3F,
        (a >> 6) & 0x3F,
        a & 0x3F,
        (b >> 18) & 0x3F,
        (b >> 12) & 0x3F,
        (b >> 6) & 0x3F,
        b & 0x3F,
        (c >> 18) & 0x3F,
        (c >> 12) & 0x3F,
        (c >> 6) & 0x3F,
    ];
    let mut out = salt.to_vec();
    out.extend(sixbit.iter().map(|&x| COV_ALPHABET[x as usize]));
    out
}

/// Implements the classic Unix crypt algorithm. A DES-based password hashing scheme used in
/// traditional Unix /etc/passwd files.
#[derive(Default)]
pub struct Ucrypt;

impl Unit for Ucrypt {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        super::from_buffer(args, out, unix_crypt(&data.data, args.bytes("salt")?))
    }
}
