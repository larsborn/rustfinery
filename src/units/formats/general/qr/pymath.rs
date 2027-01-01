//! Python's float arithmetic where it is not the plain IEEE operation: `math.hypot`, `sum` of
//! floats (compensated since Python 3.12), `round(x, 1)`, and the hash of a tuple of floats.

/// `frexp` for finite non-zero numbers.
fn frexp(v: f64) -> (f64, i32) {
    if v == 0.0 || !v.is_finite() {
        return (v, 0);
    }
    let bits = v.to_bits();
    let exp = ((bits >> 52) & 0x7ff) as i32;
    if exp == 0 {
        // subnormal: scale into the normal range first
        let (m, e) = frexp(v * f64::from_bits(0x4350000000000000)); // 2**54
        return (m, e - 54);
    }
    let m = f64::from_bits((bits & !(0x7ffu64 << 52)) | (1022u64 << 52));
    (m, exp - 1022)
}

fn ldexp1(e: i32) -> f64 {
    // 2**e for the exponents that vector_norm uses
    let mut r = 1.0f64;
    let mut e = e;
    while e > 1000 {
        r *= f64::from_bits(((1023 + 1000) as u64) << 52);
        e -= 1000;
    }
    while e < -1000 {
        r *= f64::from_bits(((1023 - 1000) as u64) << 52);
        e += 1000;
    }
    r * f64::from_bits(((1023 + e) as u64) << 52)
}

#[inline]
fn dl_fast_sum(a: f64, b: f64) -> (f64, f64) {
    let x = a + b;
    let y = (a - x) + b;
    (x, y)
}

#[inline]
fn dl_mul(x: f64, y: f64) -> (f64, f64) {
    let z = x * y;
    let zz = x.mul_add(y, -z);
    (z, zz)
}

fn vector_norm(vec: &mut [f64], max: f64, found_nan: bool) -> f64 {
    if max.is_infinite() {
        return max;
    }
    if found_nan {
        return f64::NAN;
    }
    if max == 0.0 || vec.len() <= 1 {
        return max;
    }
    let (_, max_e) = frexp(max);
    if max_e < -1023 {
        for v in vec.iter_mut() {
            *v /= f64::MIN_POSITIVE;
        }
        return f64::MIN_POSITIVE * vector_norm(vec, max / f64::MIN_POSITIVE, found_nan);
    }
    let scale = ldexp1(-max_e);
    let mut csum = 1.0f64;
    let mut frac1 = 0.0f64;
    let mut frac2 = 0.0f64;
    for &x in vec.iter() {
        let x = x * scale;
        let pr = dl_mul(x, x);
        let sm = dl_fast_sum(csum, pr.0);
        csum = sm.0;
        frac1 += pr.1;
        frac2 += sm.1;
    }
    let mut h = (csum - 1.0 + (frac1 + frac2)).sqrt();
    let pr = dl_mul(-h, h);
    let sm = dl_fast_sum(csum, pr.0);
    csum = sm.0;
    frac1 += pr.1;
    frac2 += sm.1;
    let x = csum - 1.0 + (frac1 + frac2);
    h += x / (2.0 * h);
    h / scale
}

/// `math.hypot(x, y)` of CPython 3.13.
pub fn hypot(x: f64, y: f64) -> f64 {
    let mut v = [x.abs(), y.abs()];
    let mut max = 0.0f64;
    let mut nan = false;
    for &a in &v {
        nan |= a.is_nan();
        if a > max {
            max = a;
        }
    }
    vector_norm(&mut v, max, nan)
}

/// `sum(values)` of floats: Neumaier's compensated summation of CPython 3.12 and later. The
/// first value is added to the integer start 0.
pub fn sum(values: impl IntoIterator<Item = f64>) -> f64 {
    let mut it = values.into_iter();
    let Some(first) = it.next() else {
        return 0.0;
    };
    let mut f = 0.0 + first;
    let mut c = 0.0f64;
    for x in it {
        let t = f + x;
        if f.abs() >= x.abs() {
            c += (f - t) + x;
        } else {
            c += (x - t) + f;
        }
        f = t;
    }
    if c != 0.0 && c.is_finite() {
        f += c;
    }
    f
}

/// `round(x, 1)`: the nearest number with one decimal, ties to even on the exact value.
pub fn round1(x: f64) -> f64 {
    if !x.is_finite() {
        return x;
    }
    let text = format!("{:.1}", x);
    let r: f64 = text.parse().unwrap_or(x);
    if r == 0.0 {
        // Python keeps the sign of zero: round(-0.04, 1) == -0.0
        return if x.is_sign_negative() { -0.0 } else { 0.0 };
    }
    r
}

const HASH_BITS: u32 = 61;
const HASH_MODULUS: u64 = (1u64 << HASH_BITS) - 1;

/// `hash(float)` (`_Py_HashDouble`) for finite values.
pub fn hash_float(v: f64) -> u64 {
    if !v.is_finite() {
        return if v.is_nan() { 0 } else if v > 0.0 { 314159 } else { (-314159i64) as u64 };
    }
    let (mut m, mut e) = frexp(v);
    let mut sign: i64 = 1;
    if m < 0.0 {
        sign = -1;
        m = -m;
    }
    let mut x: u64 = 0;
    while m != 0.0 {
        x = ((x << 28) & HASH_MODULUS) | (x >> (HASH_BITS - 28));
        m *= 268435456.0;
        e -= 28;
        let y = m as u64;
        m -= y as f64;
        x += y;
        if x >= HASH_MODULUS {
            x -= HASH_MODULUS;
        }
    }
    let e = if e >= 0 { e % HASH_BITS as i32 } else { HASH_BITS as i32 - 1 - ((-1 - e) % HASH_BITS as i32) } as u32;
    x = ((x << e) & HASH_MODULUS) | (x >> (HASH_BITS - e));
    let mut x = (x as i64).wrapping_mul(sign) as u64;
    if x == u64::MAX {
        x = u64::MAX - 1;
    }
    x
}

/// `hash(tuple)` of a tuple of floats (the xxHash based tuple hash of CPython 3.8 and later).
pub fn hash_tuple(values: &[f64]) -> u64 {
    const P1: u64 = 11400714785074694791;
    const P2: u64 = 14029467366897019727;
    const P5: u64 = 2870177450012600261;
    let mut acc = P5;
    for &v in values {
        let lane = hash_float(v);
        acc = acc.wrapping_add(lane.wrapping_mul(P2));
        acc = acc.rotate_left(31);
        acc = acc.wrapping_mul(P1);
    }
    acc = acc.wrapping_add(values.len() as u64 ^ (P5 ^ 3527539));
    if acc == u64::MAX {
        return 1546275796;
    }
    acc
}
