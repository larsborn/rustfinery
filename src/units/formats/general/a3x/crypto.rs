//! The ciphers and the decompressor of compiled AutoIt scripts: a port of
//! `refinery.lib.fast.a3x`. The reference runs the Cython variant (`a3x.pyx`); where it differs
//! from the pure Python fallback, this follows the Cython code.

use crate::error::{Error, Result};

/// `a3x_decrypt_current`: the cipher of the format EA06.
pub fn decrypt_current(data: &[u8], key: u32) -> Vec<u8> {
    let mut t = [0u32; 17];
    let mut key = key;
    for slot in t.iter_mut() {
        key = 1u32.wrapping_sub(key.wrapping_mul(0x53A9B4FB));
        *slot = key;
    }
    t.reverse();
    let (mut a, mut b) = (16usize, 6usize);
    let step = |t: &mut [u32; 17], a: &mut usize, b: &mut usize| -> u32 {
        let r = t[*a].rotate_left(9).wrapping_add(t[*b].rotate_left(13));
        t[*a] = r;
        *a = (*a + 1) % 17;
        *b = (*b + 1) % 17;
        r
    };
    for _ in 0..9 {
        step(&mut t, &mut a, &mut b);
    }
    data.iter()
        .map(|v| {
            step(&mut t, &mut a, &mut b);
            let r = step(&mut t, &mut a, &mut b);
            ((r >> 24) as u8) ^ v
        })
        .collect()
}

fn refactor_state(t: &mut [u32; 624]) {
    let twist = |t: &[u32; 624], i: usize, other: u32| -> u32 {
        let mut x = t[i] ^ t[i + 1];
        x &= 0x7FFFFFFE;
        x ^= t[i];
        x >>= 1;
        if t[i + 1] & 1 != 0 {
            x ^= 0x9908B0DF;
        }
        x ^ other
    };
    for i in 0..0xE3 {
        t[i] = twist(t, i, t[i + 397]);
    }
    for i in 0xE3..0x26F {
        t[i] = twist(t, i, t[i - 227]);
    }
    let x = t[0];
    let mut y = t[0x26F] ^ x;
    y &= 0x7FFFFFFE;
    y ^= t[0x26F];
    y >>= 1;
    if x & 1 != 0 {
        y ^= 0x9908B0DF;
    }
    y ^= t[0x26F - 227];
    t[0x26F] = y;
}

/// `a3x_decrypt_legacy`: the cipher of the format EA05, a variant of the Mersenne twister.
pub fn decrypt_legacy(data: &[u8], key: u32) -> Vec<u8> {
    let mut t = [0u32; 624];
    let mut key = key;
    t[0] = key;
    for (i, slot) in t.iter_mut().enumerate().skip(1) {
        key = (key ^ (key >> 30)).wrapping_mul(0x6C078965).wrapping_add(i as u32);
        *slot = key;
    }
    let (mut a, mut b) = (1i32, 0usize);
    data.iter()
        .map(|v| {
            a -= 1;
            b += 1;
            if a == 0 {
                a = 0x270;
                b = 0;
                refactor_state(&mut t);
            }
            let mut x = t[b];
            x ^= x >> 11;
            x ^= (x & 0xFF3A58AD) << 7;
            x ^= (x & 0xFFFFDF8C) << 15;
            let y = x ^ (x >> 18);
            ((y >> 1) as u8) ^ v
        })
        .collect()
}

/// `a3x_decrypt`
pub fn decrypt(data: &[u8], key: u32, current: bool) -> Vec<u8> {
    if current {
        decrypt_current(data, key)
    } else {
        decrypt_legacy(data, key)
    }
}

struct Bits<'a> {
    src: &'a [u8],
    pos: usize,
    buffer: u32,
    count: u32,
}

impl Bits<'_> {
    fn take(&mut self, n: u32) -> Result<u32> {
        while self.count < n {
            let Some(byte) = self.src.get(self.pos) else {
                return Err(Error::Value("EOFError".into()));
            };
            self.buffer = (self.buffer << 8) | *byte as u32;
            self.pos += 1;
            self.count += 8;
        }
        self.count -= n;
        let result = (self.buffer >> self.count) & ((1u32 << n) - 1);
        self.buffer &= (1u32 << self.count).wrapping_sub(1);
        Ok(result)
    }
}

/// `a3x_decompress`: the output has exactly the size that the header gives.
pub fn decompress(data: &[u8], current: bool) -> Result<Vec<u8>> {
    // bugs/formats3.md: the Cython code reads the size field without a bounds check; a
    // buffer of less than eight bytes is an error here.
    if data.len() < 8 {
        return Err(Error::Value("EOFError: the compressed data has no header".into()));
    }
    let size = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize;
    let mut bits = Bits { src: &data[8..], pos: 0, buffer: 0, count: 0 };
    let mut out: Vec<u8> = Vec::new();
    while out.len() < size {
        let check = bits.take(1)?;
        if check == current as u32 {
            out.push(bits.take(8)? as u8);
            continue;
        }
        let offset = bits.take(15)? as usize;
        let mut length = bits.take(2)?;
        let mut delta = 0u32;
        if length == 3 {
            delta = 3;
            length = bits.take(3)?;
            if length == 7 {
                delta = 0x0A;
                length = bits.take(5)?;
                if length == 0x1F {
                    delta = 0x29;
                    length = bits.take(8)?;
                    if length == 0xFF {
                        delta = 0x128;
                        length = bits.take(8)?;
                    }
                }
            }
        }
        while length == 0xFF {
            delta = delta.wrapping_add(0xFF);
            length = bits.take(8)?;
        }
        let length = length.wrapping_add(delta).wrapping_add(3) as usize;
        let cursor = out.len();
        if offset == 0 || offset > cursor {
            return Err(Error::Value(format!("Invalid back-reference: offset={}, output_size={}", offset, cursor)));
        }
        let length = length.min(size - cursor);
        let start = cursor - offset;
        for k in 0..length {
            let byte = out[start + k];
            out.push(byte);
        }
    }
    Ok(out)
}
