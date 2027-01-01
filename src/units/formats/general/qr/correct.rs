//! Port of `refinery.lib.qr.correct`: Reed-Solomon error correction over GF(256).

use std::sync::OnceLock;

struct Tables {
    exp: [u8; 256],
    log: [u32; 256],
}

fn tables() -> &'static Tables {
    static T: OnceLock<Tables> = OnceLock::new();
    T.get_or_init(|| {
        let mut exp = [0u8; 256];
        let mut log = [0u32; 256];
        let mut x: u32 = 1;
        for i in 0..256 {
            exp[i] = x as u8;
            log[x as usize] = i as u32;
            x <<= 1;
            if x >= 256 {
                x ^= 0x11D;
            }
        }
        Tables { exp, log }
    })
}

fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let t = tables();
    t.exp[((t.log[a as usize] + t.log[b as usize]) % 255) as usize]
}

fn gf_div(a: u8, b: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    let t = tables();
    t.exp[((t.log[a as usize] as i64 - t.log[b as usize] as i64).rem_euclid(255)) as usize]
}

fn gf_pow(a: u8, n: usize) -> u8 {
    if a == 0 {
        return 0;
    }
    let t = tables();
    t.exp[((t.log[a as usize] as usize * n) % 255) as usize]
}

fn poly_eval(poly: impl IntoIterator<Item = u8>, x: u8) -> u8 {
    let mut result = 0u8;
    for c in poly {
        result = gf_mul(result, x) ^ c;
    }
    result
}

fn poly_mul(p: &[u8], q: &[u8]) -> Vec<u8> {
    let mut r = vec![0u8; p.len() + q.len() - 1];
    for (i, &a) in p.iter().enumerate() {
        for (j, &b) in q.iter().enumerate() {
            r[i + j] ^= gf_mul(a, b);
        }
    }
    r
}

fn poly_scale(p: &[u8], s: u8) -> Vec<u8> {
    p.iter().map(|&c| gf_mul(c, s)).collect()
}

fn poly_add(p: &[u8], q: &[u8]) -> Vec<u8> {
    let n = p.len().max(q.len());
    let mut r = vec![0u8; n];
    for (i, &c) in p.iter().enumerate() {
        r[i + n - p.len()] = c;
    }
    for (i, &c) in q.iter().enumerate() {
        r[i + n - q.len()] ^= c;
    }
    r
}

fn syndromes(data: &[u8], nsym: usize) -> Vec<u8> {
    (0..nsym).map(|i| poly_eval(data.iter().copied(), gf_pow(2, i))).collect()
}

fn error_locator(s: &[u8], nsym: usize) -> Vec<u8> {
    let mut loc = vec![1u8];
    let mut old = vec![1u8];
    for i in 0..nsym {
        let mut delta = s[i];
        for j in 1..loc.len() {
            // syndromes[i - j] with Python's negative indices
            let idx = (i as i64 - j as i64).rem_euclid(s.len() as i64) as usize;
            delta ^= gf_mul(loc[loc.len() - (j + 1)], s[idx]);
        }
        old.push(0);
        if delta != 0 {
            if old.len() > loc.len() {
                let new = poly_scale(&old, delta);
                old = poly_scale(&loc, gf_div(1, delta));
                loc = new;
            }
            loc = poly_add(&loc, &poly_scale(&old, delta));
        }
    }
    loc
}

/// `rs_correct`: the corrected data without the correction codewords, or `None` where Python
/// raises `ValueError`.
pub fn rs_correct(data: &[u8], nsym: usize, capacity: usize) -> Option<Vec<u8>> {
    let mut out = data.to_vec();
    let n = out.len();
    let s = syndromes(&out, nsym);
    if s.iter().copied().max().unwrap_or(0) == 0 {
        out.truncate(n - nsym);
        return Some(out);
    }
    let loc = error_locator(&s, nsym);
    if loc.len() - 1 > capacity {
        return None;
    }
    let rev: Vec<u8> = loc.iter().rev().copied().collect();
    let errs = rev.len() - 1;
    let mut positions = Vec::new();
    for i in 0..n {
        if poly_eval(rev.iter().copied(), gf_pow(2, i)) == 0 {
            positions.push(n - 1 - i);
        }
    }
    if positions.len() != errs {
        return None;
    }
    let mut evaluator = poly_mul(&s, &rev);
    evaluator.truncate(nsym);
    let xs: Vec<u8> = positions.iter().map(|&p| gf_pow(2, n - 1 - p)).collect();
    for (i, &xi) in xs.iter().enumerate() {
        let xi_inv = gf_div(1, xi);
        let e = poly_eval(evaluator.iter().rev().copied(), xi_inv);
        let mut prime = 1u8;
        for (j, &xj) in xs.iter().enumerate() {
            if j != i {
                prime = gf_mul(prime, 1 ^ gf_mul(xi_inv, xj));
            }
        }
        let magnitude = gf_div(e, prime);
        out[positions[i]] ^= magnitude;
    }
    if syndromes(&out, nsym).iter().any(|&v| v != 0) {
        return None;
    }
    out.truncate(n - nsym);
    Some(out)
}
