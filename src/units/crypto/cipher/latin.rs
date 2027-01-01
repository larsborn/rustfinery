//! The "latin dance" stream ciphers: Salsa, ChaCha, their extended nonce variants, and BlaBla.
//!
//! `salsa`, `chacha`, `xsalsa` and `xchacha` port the pure Python `LatinCipher`; `salsa20`,
//! `chacha20` and `chacha20poly1305` behave like the PyCryptodome ciphers that the reference
//! implementation wraps.

use num_bigint::{BigInt, BigUint};
use num_integer::Integer;
use num_traits::{One, ToPrimitive, Zero};

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};
use crate::value::Value;

use super::core::{check_key_size, int_or, opt_bytes, tag_arg, KeySizes, Tag};
use super::stream::{Source, StreamSpec};

pub struct Layout {
    magic: [usize; 4],
    key16: [usize; 4],
    key32: [usize; 4],
    nonce: &'static [usize],
    count: &'static [usize],
    pattern: [[usize; 4]; 8],
    quarter: fn(&mut [u32; 16], usize, usize, usize, usize),
}

fn salsa_quarter(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    x[b] ^= x[a].wrapping_add(x[d]).rotate_left(7);
    x[c] ^= x[b].wrapping_add(x[a]).rotate_left(9);
    x[d] ^= x[c].wrapping_add(x[b]).rotate_left(13);
    x[a] ^= x[d].wrapping_add(x[c]).rotate_left(18);
}

fn chacha_quarter(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    x[a] = x[a].wrapping_add(x[b]);
    x[d] = (x[d] ^ x[a]).rotate_left(16);
    x[c] = x[c].wrapping_add(x[d]);
    x[b] = (x[b] ^ x[c]).rotate_left(12);
    x[a] = x[a].wrapping_add(x[b]);
    x[d] = (x[d] ^ x[a]).rotate_left(8);
    x[c] = x[c].wrapping_add(x[d]);
    x[b] = (x[b] ^ x[c]).rotate_left(7);
}

pub static SALSA: Layout = Layout {
    magic: [0, 5, 10, 15],
    key16: [1, 2, 3, 4],
    key32: [11, 12, 13, 14],
    nonce: &[6, 7],
    count: &[8, 9],
    pattern: [
        [0x0, 0x4, 0x8, 0xC],
        [0x5, 0x9, 0xD, 0x1],
        [0xA, 0xE, 0x2, 0x6],
        [0xF, 0x3, 0x7, 0xB],
        [0x0, 0x1, 0x2, 0x3],
        [0x5, 0x6, 0x7, 0x4],
        [0xA, 0xB, 0x8, 0x9],
        [0xF, 0xC, 0xD, 0xE],
    ],
    quarter: salsa_quarter,
};

const CHACHA_PATTERN: [[usize; 4]; 8] = [
    [0x0, 0x4, 0x8, 0xC],
    [0x1, 0x5, 0x9, 0xD],
    [0x2, 0x6, 0xA, 0xE],
    [0x3, 0x7, 0xB, 0xF],
    [0x0, 0x5, 0xA, 0xF],
    [0x1, 0x6, 0xB, 0xC],
    [0x2, 0x7, 0x8, 0xD],
    [0x3, 0x4, 0x9, 0xE],
];

pub static CHACHA: Layout = Layout {
    magic: [0, 1, 2, 3],
    key16: [4, 5, 6, 7],
    key32: [8, 9, 10, 11],
    count: &[12, 13],
    nonce: &[14, 15],
    pattern: CHACHA_PATTERN,
    quarter: chacha_quarter,
};

pub static CHACHA_IETF: Layout = Layout {
    magic: [0, 1, 2, 3],
    key16: [4, 5, 6, 7],
    key32: [8, 9, 10, 11],
    count: &[12],
    nonce: &[13, 14, 15],
    pattern: CHACHA_PATTERN,
    quarter: chacha_quarter,
};

fn words(data: &[u8]) -> Vec<u32> {
    data.chunks(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect()
}

pub struct Latin {
    layout: &'static Layout,
    pub state: [u32; 16],
    /// The number of double rounds.
    rounds: usize,
}

impl Latin {
    /// A port of `LatinCipher.__init__`. The magic constant is chosen by the caller when the
    /// one given is empty.
    pub fn new(
        layout: &'static Layout,
        key: &[u8],
        nonce: &[u8],
        magic: &[u8],
        rounds: &BigInt,
        counter: &BigInt,
    ) -> Result<Latin> {
        let nonce_size = 4 * layout.nonce.len();
        let key: Vec<u8> = match key.len() {
            16 => [key, key].concat(),
            32 => key.to_vec(),
            _ => return Err(Error::Value("The key must be of length 16 or 32.".into())),
        };
        if !rounds.mod_floor(&BigInt::from(2)).is_zero() {
            return Err(Error::Value("The number of rounds has to be even.".into()));
        }
        let nonce: Vec<u8> = if nonce.is_empty() {
            vec![0u8; nonce_size]
        } else if nonce.len() != nonce_size {
            return Err(Error::Value(format!("The nonce must be of length {}.", nonce_size)));
        } else {
            nonce.to_vec()
        };
        // PYTHON_BUGS.md: the default magic is derived from the key after a 16 byte key was
        // doubled, so it is always the constant for 32 byte keys.
        let magic: Vec<u8> = if magic.is_empty() {
            b"expand 32-byte k".to_vec()
        } else if magic.len() != 16 {
            return Err(Error::Value("The initialization magic must be 16 bytes in length.".into()));
        } else {
            magic.to_vec()
        };
        let key = words(&key);
        let magic = words(&magic);
        let nonce = words(&nonce);
        let mut state = [0u32; 16];
        for k in 0..4 {
            state[layout.magic[k]] = magic[k];
            state[layout.key16[k]] = key[k];
            state[layout.key32[k]] = key[4 + k];
        }
        for (k, index) in layout.nonce.iter().enumerate() {
            state[*index] = nonce[k];
        }
        let mask = BigInt::from(0xFFFF_FFFFu32);
        for (k, index) in layout.count.iter().enumerate() {
            let word: BigInt = (counter >> (32 * k)) & &mask;
            state[*index] = word.to_u32().unwrap_or(0);
        }
        let rounds = rounds.div_floor(&BigInt::from(2)).to_usize().unwrap_or(0);
        Ok(Latin { layout, state, rounds })
    }

    pub fn from_state(layout: &'static Layout, state: &[u8]) -> Result<Latin> {
        let state = words(state);
        let pick = |indices: &[usize]| -> Vec<u8> { indices.iter().flat_map(|i| state[*i].to_le_bytes()).collect() };
        let key = [pick(&layout.key16), pick(&layout.key32)].concat();
        let nonce = pick(layout.nonce);
        let magic = pick(&layout.magic);
        let count = BigInt::from_bytes_le(num_bigint::Sign::Plus, &pick(layout.count));
        Latin::new(layout, &key, &nonce, &magic, &BigInt::from(20), &count)
    }

    pub fn permute(&self, x: &mut [u32; 16]) {
        for _ in 0..self.rounds {
            for [a, b, c, d] in self.layout.pattern {
                (self.layout.quarter)(x, a, b, c, d);
            }
        }
    }

    fn count(&mut self) {
        for index in self.layout.count {
            let value = self.state[*index].wrapping_add(1);
            self.state[*index] = value;
            if value != 0 {
                break;
            }
        }
    }

    pub fn block(&mut self, out: &mut Vec<u8>) {
        let mut x = self.state;
        self.permute(&mut x);
        for (a, b) in x.iter().zip(self.state.iter()) {
            out.extend_from_slice(&a.wrapping_add(*b).to_le_bytes());
        }
        self.count();
    }

    pub fn source(mut self) -> Source {
        Source::new(move |out| {
            self.block(out);
            Ok(())
        })
    }
}

/// A port of `LatinX`: derives the key of the extended nonce variants.
fn latin_x(
    layout: &'static Layout,
    blocks: [usize; 8],
    key: &[u8],
    kdn: &[u8],
    kdp: &[u8],
    nonce: &[u8],
    magic: &[u8],
    rounds: &BigInt,
    offset: &BigInt,
) -> Result<Latin> {
    let kdp = BigInt::from_bytes_le(num_bigint::Sign::Plus, kdp);
    let mut kd = Latin::new(layout, key, kdn, magic, rounds, &kdp)?;
    let mut state = kd.state;
    kd.permute(&mut state);
    kd.state = state;
    let key: Vec<u8> = blocks.iter().flat_map(|i| kd.state[*i].to_le_bytes()).collect();
    Latin::new(layout, &key, nonce, magic, rounds, offset)
}

const LATIN_KEYS: KeySizes = KeySizes::List(&[16, 32, 64]);

fn latin_args(args: &Args) -> Result<(BigInt, BigInt)> {
    Ok((int_or(args, "rounds", 20)?, int_or(args, "offset", 0)?))
}

/// Salsa encryption and decryption.
#[derive(Default)]
pub struct Salsa;

impl StreamSpec for Salsa {
    const NAME: &'static str = "salsa";

    fn key_sizes(&self) -> Option<KeySizes> {
        Some(LATIN_KEYS)
    }

    fn keystream(&self, args: &Args) -> Result<Source> {
        let key = args.bytes("key")?;
        if key.len() == 64 {
            return Ok(Latin::from_state(&SALSA, key)?.source());
        }
        let (rounds, offset) = latin_args(args)?;
        Ok(Latin::new(&SALSA, key, opt_bytes(args, "nonce"), opt_bytes(args, "magic"), &rounds, &offset)?.source())
    }
}

/// ChaCha encryption and decryption.
#[derive(Default)]
pub struct ChaCha;

impl StreamSpec for ChaCha {
    const NAME: &'static str = "chacha";

    fn key_sizes(&self) -> Option<KeySizes> {
        Some(LATIN_KEYS)
    }

    fn keystream(&self, args: &Args) -> Result<Source> {
        let key = args.bytes("key")?;
        if key.len() == 64 {
            return Ok(Latin::from_state(&CHACHA, key)?.source());
        }
        let nonce = opt_bytes(args, "nonce");
        let layout = match nonce.len() {
            8 => &CHACHA,
            12 => &CHACHA_IETF,
            n => return Err(Error::Value(format!("The nonce must be 8 or 12 bytes long, got {}.", n))),
        };
        let (rounds, offset) = latin_args(args)?;
        Ok(Latin::new(layout, key, nonce, opt_bytes(args, "magic"), &rounds, &offset)?.source())
    }
}

fn split24(nonce: &[u8]) -> Result<(&[u8], &[u8], &[u8])> {
    if nonce.len() != 24 {
        return Err(Error::Value("unpack requires a buffer of 24 bytes".into()));
    }
    Ok((&nonce[..8], &nonce[8..16], &nonce[16..]))
}

/// XChaCha encryption and decryption.
#[derive(Default)]
pub struct XChaCha;

impl StreamSpec for XChaCha {
    const NAME: &'static str = "xchacha";

    fn key_sizes(&self) -> Option<KeySizes> {
        Some(LATIN_KEYS)
    }

    fn keystream(&self, args: &Args) -> Result<Source> {
        let (kdp, kdn, nonce) = split24(opt_bytes(args, "nonce"))?;
        let (rounds, offset) = latin_args(args)?;
        let key = args.bytes("key")?;
        let magic = opt_bytes(args, "magic");
        Ok(latin_x(&CHACHA, [0, 1, 2, 3, 12, 13, 14, 15], key, kdn, kdp, nonce, magic, &rounds, &offset)?.source())
    }
}

/// XSalsa encryption and decryption.
#[derive(Default)]
pub struct XSalsa;

impl StreamSpec for XSalsa {
    const NAME: &'static str = "xsalsa";

    fn key_sizes(&self) -> Option<KeySizes> {
        Some(LATIN_KEYS)
    }

    fn keystream(&self, args: &Args) -> Result<Source> {
        let (kdn, kdp, nonce) = split24(opt_bytes(args, "nonce"))?;
        let (rounds, offset) = latin_args(args)?;
        let key = args.bytes("key")?;
        let magic = opt_bytes(args, "magic");
        Ok(latin_x(&SALSA, [0, 5, 10, 15, 6, 7, 8, 9], key, kdn, kdp, nonce, magic, &rounds, &offset)?.source())
    }
}

/// The BlaBla cipher.
#[derive(Default)]
pub struct BlaBla;

impl StreamSpec for BlaBla {
    const NAME: &'static str = "blabla";

    fn key_sizes(&self) -> Option<KeySizes> {
        Some(KeySizes::List(&[32]))
    }

    fn keystream(&self, args: &Args) -> Result<Source> {
        let rounds = int_or(args, "rounds", 10)?.to_usize().unwrap_or(0);
        let nonce = opt_bytes(args, "nonce");
        let key = args.bytes("key")?;
        if key.len() != 32 {
            return Err(Error::Value("unpack requires a buffer of 32 bytes".into()));
        }
        if nonce.len() != 16 {
            return Err(Error::Value(format!(
                "The given nonce has invalid length of {}, it must be 16 bytes in size.",
                nonce.len()
            )));
        }
        let q64 = |data: &[u8]| -> Vec<u64> {
            data.chunks(8).map(|c| u64::from_le_bytes(c.try_into().unwrap())).collect()
        };
        let k = q64(key);
        let n = q64(nonce);
        let mut q: [u64; 16] = [
            0x6170786593810fab,
            0x3320646ec7398aee,
            0x79622d3217318274,
            0x6b206574babadada,
            k[0],
            k[1],
            k[2],
            k[3],
            0x2ae36e593e46ad5f,
            0xb68f143029225fc9,
            0x8da1e08468303aa6,
            0xa48a209acd50a4a7,
            0x7fdc12f23f90778c,
            1,
            n[0],
            n[1],
        ];
        Ok(Source::new(move |out| {
            let mut v = q;
            for _ in 0..rounds {
                for [a, b, c, d] in CHACHA_PATTERN {
                    v[a] = v[a].wrapping_add(v[b]);
                    v[d] = (v[d] ^ v[a]).rotate_right(32);
                    v[c] = v[c].wrapping_add(v[d]);
                    v[b] = (v[b] ^ v[c]).rotate_right(24);
                    v[a] = v[a].wrapping_add(v[b]);
                    v[d] = (v[d] ^ v[a]).rotate_right(16);
                    v[c] = v[c].wrapping_add(v[d]);
                    v[b] = (v[b] ^ v[c]).rotate_right(63);
                }
            }
            for (x, y) in q.iter().zip(v.iter()) {
                out.extend_from_slice(&x.wrapping_add(*y).to_le_bytes());
            }
            q[0xD] = q[0xD].wrapping_add(1);
            Ok(())
        }))
    }
}

fn twenty() -> BigInt {
    BigInt::from(20)
}

/// The ChaCha20 cipher of PyCryptodome for the given nonce, positioned at the given block.
fn chacha20(key: &[u8], nonce: &[u8], block: u64) -> Result<Latin> {
    if key.len() != 32 {
        return Err(Error::Value("ChaCha20/XChaCha20 key must be 32 bytes long".into()));
    }
    let block = BigInt::from(block);
    match nonce.len() {
        8 => Latin::new(&CHACHA, key, nonce, b"", &twenty(), &block),
        12 => Latin::new(&CHACHA_IETF, key, nonce, b"", &twenty(), &block),
        24 => {
            let mut derive = Latin::new(&CHACHA, key, &nonce[8..16], b"", &twenty(), &BigInt::zero())?;
            derive.state[12] = u32::from_le_bytes(nonce[0..4].try_into().unwrap());
            derive.state[13] = u32::from_le_bytes(nonce[4..8].try_into().unwrap());
            let mut state = derive.state;
            derive.permute(&mut state);
            let key: Vec<u8> = [0, 1, 2, 3, 12, 13, 14, 15].iter().flat_map(|i| state[*i].to_le_bytes()).collect();
            let mut short = vec![0u8; 4];
            short.extend_from_slice(&nonce[16..]);
            Latin::new(&CHACHA_IETF, &key, &short, b"", &twenty(), &block)
        }
        _ => Err(Error::Value("Nonce must be 8/12 bytes(ChaCha20) or 24 bytes (XChaCha20)".into())),
    }
}

fn keystream_xor(mut cipher: Latin, data: &[u8]) -> Vec<u8> {
    let mut stream = Vec::with_capacity(data.len() + 64);
    while stream.len() < data.len() {
        cipher.block(&mut stream);
    }
    data.iter().zip(stream).map(|(d, k)| d ^ k).collect()
}

/// ChaCha20 and XChaCha20 encryption and decryption.
#[derive(Default)]
pub struct ChaCha20;

impl ChaCha20 {
    fn crypt(&self, data: &Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let cipher = chacha20(args.bytes("key")?, opt_bytes(args, "nonce"), 0)?;
        out.emit(keystream_xor(cipher, &data.data));
        Ok(())
    }
}

impl Unit for ChaCha20 {
    fn handles(&self, _data: &[u8]) -> Option<bool> {
        Some(true)
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        check_key_size("chacha20", args.bytes("key")?.len(), &KeySizes::List(&[32]))?;
        self.crypt(data, args, out)
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        self.crypt(data, args, out)
    }
}

/// Salsa20 encryption and decryption.
#[derive(Default)]
pub struct Salsa20;

impl Salsa20 {
    fn crypt(&self, data: &Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let key = args.bytes("key")?;
        let nonce = opt_bytes(args, "nonce");
        let magic: &[u8] = match key.len() {
            16 => b"expand 16-byte k",
            32 => b"expand 32-byte k",
            n => return Err(Error::Value(format!("Incorrect key length for Salsa20 ({} bytes)", n))),
        };
        if nonce.len() != 8 {
            return Err(Error::Value(format!("Incorrect nonce length for Salsa20 ({} bytes)", nonce.len())));
        }
        let cipher = Latin::new(&SALSA, key, nonce, magic, &twenty(), &BigInt::zero())?;
        out.emit(keystream_xor(cipher, &data.data));
        Ok(())
    }
}

impl Unit for Salsa20 {
    fn handles(&self, _data: &[u8]) -> Option<bool> {
        Some(true)
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        check_key_size("salsa20", args.bytes("key")?.len(), &KeySizes::List(&[16, 32]))?;
        self.crypt(data, args, out)
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        self.crypt(data, args, out)
    }
}

fn poly1305(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut r = key[..16].to_vec();
    for k in [3, 7, 11, 15] {
        r[k] &= 15;
    }
    for k in [4, 8, 12] {
        r[k] &= 252;
    }
    let r = BigUint::from_bytes_le(&r);
    let s = BigUint::from_bytes_le(&key[16..32]);
    let p = (BigUint::one() << 130u32) - BigUint::from(5u32);
    let mut acc = BigUint::zero();
    for block in message.chunks(16) {
        let mut bytes = block.to_vec();
        bytes.push(1);
        acc = (acc + BigUint::from_bytes_le(&bytes)) * &r % &p;
    }
    let mut tag = (acc + s).to_bytes_le();
    tag.resize(17, 0);
    tag.truncate(16);
    tag
}

/// ChaCha20-Poly1305 and XChaCha20-Poly1305 encryption and decryption.
#[derive(Default)]
pub struct ChaCha20Poly1305;

impl ChaCha20Poly1305 {
    /// Returns the result and the authentication tag.
    fn crypt(&self, data: &[u8], args: &Args, encrypt: bool) -> Result<(Vec<u8>, Vec<u8>)> {
        let key = args.bytes("key")?;
        if key.len() != 32 {
            return Err(Error::Value("Key must be 32 bytes long".into()));
        }
        let nonce = opt_bytes(args, "nonce");
        if !matches!(nonce.len(), 8 | 12 | 24) {
            return Err(Error::Value("Nonce must be 8, 12 or 24 bytes long".into()));
        }
        let aad = opt_bytes(args, "aad");
        let mut first = Vec::new();
        chacha20(key, nonce, 0)?.block(&mut first);
        let result = keystream_xor(chacha20(key, nonce, 1)?, data);
        let ciphertext: &[u8] = if encrypt { &result } else { data };
        let mut message = Vec::with_capacity(aad.len() + ciphertext.len() + 48);
        message.extend_from_slice(aad);
        message.resize(message.len() + (16 - aad.len() % 16) % 16, 0);
        message.extend_from_slice(ciphertext);
        message.resize(message.len() + (16 - ciphertext.len() % 16) % 16, 0);
        message.extend_from_slice(&(aad.len() as u64).to_le_bytes());
        message.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
        let tag = poly1305(&first[..32], &message);
        Ok((result, tag))
    }
}

impl Unit for ChaCha20Poly1305 {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        check_key_size("chacha20poly1305", args.bytes("key")?.len(), &KeySizes::List(&[32]))?;
        let (result, computed) = self.crypt(&data.data, args, false)?;
        match tag_arg(args) {
            Tag::Empty => {}
            Tag::Bytes(tag) if tag == computed => {}
            Tag::Bytes(_) => return Err(Error::Value("MAC check failed".into())),
            _ => return Err(Error::Value("The tag must be a binary string during decryption.".into())),
        }
        out.emit(result);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let (result, tag) = self.crypt(&data.data, args, true)?;
        if !matches!(tag_arg(args), Tag::Empty) || !opt_bytes(args, "aad").is_empty() {
            out.emit_labelled(result, [("tag", Value::Bytes(tag))]);
        } else {
            out.emit(result);
        }
        Ok(())
    }
}
