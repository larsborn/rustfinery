//! Sources of randomness.

use num_bigint::BigInt;
use num_traits::Signed;

/// Cryptographically secure random bytes from the operating system.
pub fn secure_bytes(count: usize) -> Vec<u8> {
    let mut out = vec![0u8; count];
    getrandom::fill(&mut out).expect("the operating system provides random bytes");
    out
}

const N: usize = 624;
const M: usize = 397;

/// The Mersenne Twister as Python's `random` module uses it, so that a seeded generator
/// produces the same bytes as the reference implementation.
pub struct MersenneTwister {
    state: [u32; N],
    index: usize,
}

impl MersenneTwister {
    fn init_genrand(seed: u32) -> MersenneTwister {
        let mut state = [0u32; N];
        state[0] = seed;
        for i in 1..N {
            state[i] = 1812433253u32.wrapping_mul(state[i - 1] ^ (state[i - 1] >> 30)).wrapping_add(i as u32);
        }
        MersenneTwister { state, index: N }
    }

    fn init_by_array(key: &[u32]) -> MersenneTwister {
        let mut mt = MersenneTwister::init_genrand(19650218);
        let state = &mut mt.state;
        let mut i = 1usize;
        let mut j = 0usize;
        for _ in 0..N.max(key.len()) {
            state[i] = (state[i] ^ (state[i - 1] ^ (state[i - 1] >> 30)).wrapping_mul(1664525))
                .wrapping_add(key[j])
                .wrapping_add(j as u32);
            i += 1;
            j += 1;
            if i >= N {
                state[0] = state[N - 1];
                i = 1;
            }
            if j >= key.len() {
                j = 0;
            }
        }
        for _ in 0..N - 1 {
            state[i] = (state[i] ^ (state[i - 1] ^ (state[i - 1] >> 30)).wrapping_mul(1566083941)).wrapping_sub(i as u32);
            i += 1;
            if i >= N {
                state[0] = state[N - 1];
                i = 1;
            }
        }
        state[0] = 0x8000_0000;
        mt
    }

    /// `random.seed(n)` for an integer: the magnitude of the seed, as 32-bit words.
    pub fn from_int(seed: &BigInt) -> MersenneTwister {
        let (_, mut key) = seed.abs().to_u32_digits();
        if key.is_empty() {
            key.push(0);
        }
        MersenneTwister::init_by_array(&key)
    }

    /// `random.seed(b)` for a byte string: the bytes followed by their SHA-512 digest, read as
    /// one big-endian integer.
    pub fn from_bytes(seed: &[u8]) -> MersenneTwister {
        let mut material = seed.to_vec();
        material.extend(crate::digest::sha512(seed));
        MersenneTwister::from_int(&BigInt::from_bytes_be(num_bigint::Sign::Plus, &material))
    }

    fn next_u32(&mut self) -> u32 {
        if self.index >= N {
            let s = &mut self.state;
            for k in 0..N {
                let y = (s[k] & 0x8000_0000) | (s[(k + 1) % N] & 0x7FFF_FFFF);
                let mut next = s[(k + M) % N] ^ (y >> 1);
                if y & 1 != 0 {
                    next ^= 0x9908_B0DF;
                }
                s[k] = next;
            }
            self.index = 0;
        }
        let mut y = self.state[self.index];
        self.index += 1;
        y ^= y >> 11;
        y ^= (y << 7) & 0x9D2C_5680;
        y ^= (y << 15) & 0xEFC6_0000;
        y ^= y >> 18;
        y
    }

    /// `random.randbytes(count)`.
    pub fn randbytes(&mut self, count: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(count + 4);
        let mut bits = count * 8;
        while bits > 0 {
            let mut word = self.next_u32();
            if bits < 32 {
                word >>= 32 - bits;
                bits = 0;
            } else {
                bits -= 32;
            }
            out.extend_from_slice(&word.to_le_bytes());
        }
        out.truncate(count);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(data: &[u8]) -> String {
        data.iter().map(|b| format!("{:02x}", b)).collect()
    }

    /// The expected values are the output of `random.seed(s); random.randbytes(n).hex()` in
    /// CPython 3.13.
    #[test]
    fn seeded_bytes_equal_those_of_python() {
        let int = |text: &str| text.parse::<BigInt>().unwrap();
        assert_eq!(hex(&MersenneTwister::from_int(&int("0")).randbytes(11)), "cd072cd8be6f9f624c09c2");
        assert_eq!(hex(&MersenneTwister::from_int(&int("1")).randbytes(11)), "f5b165224a58b7916af1d8");
        assert_eq!(hex(&MersenneTwister::from_int(&int("12345")).randbytes(11)), "8799a76a3a4391bb729a02");
        assert_eq!(
            hex(&MersenneTwister::from_int(&int("1180591620717411303429")).randbytes(11)),
            "ab2c8077bb90d063199179"
        );
        assert_eq!(hex(&MersenneTwister::from_int(&int("-7")).randbytes(11)), "38b4e652e44da7f20d9e26");
        assert_eq!(hex(&MersenneTwister::from_bytes(b"key").randbytes(6)), "afcfa9ddc38f");
    }
}
