//! What all cipher units share: the key size check, padding, the block cipher modes of
//! operation, and the generic block cipher unit.
//!
//! The reference implementation has two families of block cipher units. One wraps PyCryptodome
//! (`aes`, `des`, `des3`, `blowfish`, `cast`, `rc2`); the other one uses the pure Python block
//! cipher framework in `refinery.lib.crypto`. Their modes of operation differ in the details,
//! so both are ported here: `pycrypto_crypt` and `refinery_crypt`.

use num_bigint::BigInt;
use num_traits::{ToPrimitive, Zero};

use crate::args::multibin::NumSeq;
use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};
use crate::value::Value;

/// The key sizes that a cipher accepts.
pub enum KeySizes {
    List(&'static [usize]),
    /// A half-open range like Python's `range(a, b)`.
    Range(usize, usize),
}

impl KeySizes {
    pub fn contains(&self, n: usize) -> bool {
        match self {
            KeySizes::List(items) => items.contains(&n),
            KeySizes::Range(a, b) => (*a..*b).contains(&n),
        }
    }
}

/// The check that `CipherUnit.process` makes before it decrypts.
pub fn check_key_size(name: &str, len: usize, sizes: &KeySizes) -> Result<()> {
    if sizes.contains(len) {
        return Ok(());
    }
    let (options, more, stop): (Vec<String>, bool, Option<usize>) = match sizes {
        KeySizes::List(items) => (items.iter().take(5).map(|k| k.to_string()).collect(), items.len() > 5, None),
        KeySizes::Range(a, b) => ((*a..*b).take(5).map(|k| k.to_string()).collect(), b.saturating_sub(*a) > 5, Some(*b)),
    };
    if options.is_empty() {
        return Ok(());
    }
    let mut pt = String::from(".");
    if more {
        pt = String::from(", ...");
        if let Some(stop) = stop {
            pt = format!("{}, {}", pt, stop - 1);
        }
    }
    let msg = if options.len() == 1 {
        format!("{} requires a key size of {}", name, options[0])
    } else {
        format!("possible key sizes for {} are: {}", name, options.join(", "))
    };
    Err(Error::Value(format!("the given key has an invalid length of {} bytes; {}{}", len, msg, pt)))
}

pub const PADDINGS_LIB: [&str; 3] = ["pkcs7", "iso7816", "x923"];

pub fn pad(data: &mut Vec<u8>, block_size: usize, method: &str) -> Result<()> {
    if block_size == 0 {
        return Err(Error::ZeroDivision("integer modulo by zero".into()));
    }
    match method {
        "pkcs7" => {
            let p = block_size - data.len() % block_size;
            data.extend(std::iter::repeat(p as u8).take(p));
        }
        "x923" => {
            let p = block_size - data.len() % block_size;
            data.extend(std::iter::repeat(0u8).take(p - 1));
            data.push(p as u8);
        }
        "iso7816" => {
            data.push(0x80);
            while data.len() % block_size != 0 {
                data.push(0);
            }
        }
        other => return Err(Error::Value(other.to_string())),
    }
    Ok(())
}

/// Why a padding could not be removed: a `ValueError` lets the unit try the next padding, an
/// `IndexError` (the data is too short) ends it.
pub enum UnpadError {
    Value,
    Index,
}

pub fn unpad(data: &mut Vec<u8>, block_size: usize, method: &str) -> std::result::Result<(), UnpadError> {
    let n = data.len();
    match method {
        "pkcs7" | "x923" => {
            let Some(&last) = data.last() else { return Err(UnpadError::Index) };
            let p = last as usize;
            if p < 1 || p > block_size {
                return Err(UnpadError::Value);
            }
            let first = if method == "pkcs7" { 1 } else { 2 };
            for k in first..=p {
                if k > n {
                    return Err(UnpadError::Index);
                }
                let b = data[n - k];
                let good = if method == "pkcs7" { b == last } else { b == 0 };
                if !good {
                    return Err(UnpadError::Value);
                }
            }
            data.truncate(n.saturating_sub(p));
            Ok(())
        }
        "iso7816" => {
            for k in 1..=block_size {
                if k > n {
                    return Err(UnpadError::Index);
                }
                match data[n - k] {
                    0x80 => {
                        data.truncate(n - k);
                        return Ok(());
                    }
                    0x00 => {}
                    _ => return Err(UnpadError::Value),
                }
            }
            Ok(())
        }
        _ => Err(UnpadError::Value),
    }
}

/// A block cipher primitive with a fixed key.
pub trait BlockAlgo {
    fn block_size(&self) -> usize;
    fn encrypt_block(&self, block: &mut [u8]);
    fn decrypt_block(&self, block: &mut [u8]);

    /// Whether the Python implementation of the cipher encrypts a block that is too short
    /// instead of raising an error; see the CFB mode of `refinery_crypt`.
    fn tolerates_short_blocks(&self) -> bool {
        false
    }
}

fn xor(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= *s;
    }
}

/// The value of the `tag` argument.
pub enum Tag {
    Empty,
    Int(BigInt),
    Bytes(Vec<u8>),
    Other,
}

pub fn tag_arg(args: &Args) -> Tag {
    match args.get("tag") {
        Arg::None => Tag::Empty,
        Arg::Int(i) | Arg::Seq(NumSeq::Repeat(i)) => {
            if i.is_zero() {
                Tag::Empty
            } else {
                Tag::Int(i.clone())
            }
        }
        Arg::Bytes(b) | Arg::Seq(NumSeq::Bytes(b)) | Arg::Val(Value::Bytes(b)) => {
            if b.is_empty() {
                Tag::Empty
            } else {
                Tag::Bytes(b.clone())
            }
        }
        Arg::Str(s) => {
            if s.is_empty() {
                Tag::Empty
            } else {
                Tag::Bytes(s.as_bytes().to_vec())
            }
        }
        Arg::List(items) if items.is_empty() => Tag::Empty,
        Arg::Seq(NumSeq::List(items)) if items.is_empty() => Tag::Empty,
        _ => Tag::Other,
    }
}

pub fn opt_bytes<'a>(args: &'a Args, name: &str) -> &'a [u8] {
    match args.get(name) {
        Arg::Bytes(b) => b,
        Arg::Str(s) => s.as_bytes(),
        Arg::Seq(NumSeq::Bytes(b)) => b,
        _ => &[],
    }
}

pub fn int_or(args: &Args, name: &str, default: i64) -> Result<BigInt> {
    Ok(args.opt_int(name)?.unwrap_or_else(|| BigInt::from(default)))
}

/// What `StandardBlockCipherUnit._new_cipher` works out before it builds the cipher.
pub struct Prepared {
    pub mode: String,
    /// The initialization vector or nonce; empty for ECB.
    pub iv: Vec<u8>,
    /// The big endian bytes of the initial counter value, as long as a block.
    pub counter: Vec<u8>,
    pub little_endian: bool,
    /// The segment size of CFB in bytes.
    pub segment: usize,
    pub mac_len: Option<usize>,
    pub aad: Vec<u8>,
}

pub fn prepare(args: &Args, block_size: usize, reverse: bool) -> Result<Prepared> {
    let mode = args.str("mode")?.to_string();
    let given = opt_bytes(args, "iv");
    let mut prepared = Prepared {
        mode: mode.clone(),
        iv: Vec::new(),
        counter: Vec::new(),
        little_endian: args.flag("little_endian"),
        segment: 0,
        mac_len: None,
        aad: opt_bytes(args, "aad").to_vec(),
    };
    if mode == "ECB" {
        return Ok(prepared);
    }
    let mut iv = if given.is_empty() { vec![0u8; block_size] } else { given.to_vec() };
    match mode.as_str() {
        "CTR" => {
            let mut value: Vec<u8> = iv.clone();
            if prepared.little_endian {
                value.reverse();
            }
            let skip = value.iter().take_while(|b| **b == 0).count();
            let value = &value[skip..];
            if value.len() > block_size {
                return Err(Error::Value("Initial counter value is too large".into()));
            }
            let mut counter = vec![0u8; block_size - value.len()];
            counter.extend_from_slice(value);
            prepared.counter = counter;
        }
        "CCM" | "EAX" | "GCM" | "SIV" | "OCB" => {
            if reverse {
                match tag_arg(args) {
                    Tag::Empty => {}
                    Tag::Int(t) if t >= BigInt::from(4) && t <= BigInt::from(16) => {
                        prepared.mac_len = t.to_usize();
                    }
                    _ => {
                        return Err(Error::Value(
                            "For encryption, the tag paramter must be an integer in range [4,16].".into(),
                        ))
                    }
                }
            }
            let bounds = match mode.as_str() {
                "CCM" => Some((7, block_size.saturating_sub(2))),
                "OCB" => Some((1, block_size)),
                _ => None,
            };
            if let Some((a, b)) = bounds {
                if !(a..b).contains(&iv.len()) {
                    return Err(Error::Value(format!("Invalid nonce length, must be in ({}, {}) for {}.", a, b, mode)));
                }
            }
        }
        "PCBC" | "CBC" | "CFB" | "OFB" | "OPENPGP" => {
            if mode == "CFB" {
                let sz = int_or(args, "segment_size", 0)?;
                if !(&sz % BigInt::from(8)).is_zero() {
                    return Err(Error::Value(format!("The given segment size {} is not a multiple of 8.", sz)));
                }
                let bits = if sz.is_zero() {
                    block_size * 8
                } else {
                    sz.to_usize().ok_or_else(|| Error::Value("invalid segment size".into()))?
                };
                prepared.segment = bits / 8;
            }
            if iv.len() > block_size {
                iv.truncate(block_size);
            } else if iv.len() < block_size {
                return Err(Error::Value(format!(
                    "The IV has length {} but the block size is {}.",
                    given.len(),
                    block_size
                )));
            }
        }
        _ => {}
    }
    prepared.iv = iv;
    Ok(prepared)
}

fn increment(counter: &mut [u8]) {
    for byte in counter.iter_mut().rev() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
}

/// Counter mode with a counter that fills the block, starting at the big endian value given.
fn ctr_stream(algo: &dyn BlockAlgo, counter: &[u8], little: bool, data: &mut [u8]) {
    let bs = algo.block_size();
    let mut counter = counter.to_vec();
    let mut block = vec![0u8; bs];
    for piece in data.chunks_mut(bs) {
        block.copy_from_slice(&counter);
        if little {
            block.reverse();
        }
        algo.encrypt_block(&mut block);
        xor(piece, &block);
        increment(&mut counter);
    }
}

fn unaligned(bs: usize, len: usize) -> Error {
    let missing = (bs - len % bs) % bs;
    Error::Value(format!("Data not aligned to block size {}, with {} missing bytes to complete the block.", bs, missing))
}

/// The modes of `refinery.lib.crypto`.
pub fn refinery_crypt(algo: &dyn BlockAlgo, p: &Prepared, encrypt: bool, data: &[u8]) -> Result<Vec<u8>> {
    let bs = algo.block_size();
    let mut out = data.to_vec();
    let aligned = matches!(p.mode.as_str(), "ECB" | "CBC" | "PCBC");
    if bs == 0 {
        return Err(Error::ZeroDivision("integer modulo by zero".into()));
    }
    if aligned && data.len() % bs != 0 {
        return Err(unaligned(bs, data.len()));
    }
    match p.mode.as_str() {
        "ECB" => {
            for block in out.chunks_mut(bs) {
                if encrypt {
                    algo.encrypt_block(block)
                } else {
                    algo.decrypt_block(block)
                }
            }
        }
        "CBC" => {
            let mut state = p.iv.clone();
            for block in out.chunks_mut(bs) {
                if encrypt {
                    xor(block, &state);
                    algo.encrypt_block(block);
                    state.copy_from_slice(block);
                } else {
                    let saved = block.to_vec();
                    algo.decrypt_block(block);
                    xor(block, &state);
                    state = saved;
                }
            }
        }
        "PCBC" => {
            let mut state = p.iv.clone();
            for block in out.chunks_mut(bs) {
                let input = block.to_vec();
                if encrypt {
                    xor(block, &state);
                    algo.encrypt_block(block);
                } else {
                    algo.decrypt_block(block);
                    xor(block, &state);
                }
                state = input;
                xor(&mut state, block);
            }
        }
        "CFB" => {
            let s = p.segment;
            if s == 0 || p.iv.len() % s != 0 {
                return Err(Error::Value(format!(
                    "the block size {} is not an even multiple of the segment size {}; this is currently not supported.",
                    p.iv.len() * 8,
                    s * 8
                )));
            }
            // PYTHON_BUGS.md: when the data ends inside a block and segments are shorter than a
            // block, the shift register of the reference shrinks; unless the incomplete segment
            // is the last one of its block, the cipher is then called with a short block and
            // fails (or, for a few ciphers, the data is decrypted twice).
            let rest = data.len() % bs;
            if s > 1 && s < bs && rest != 0 && rest <= bs - s && !algo.tolerates_short_blocks() {
                return Err(Error::Type("the block cipher was called with an incomplete block".into()));
            }
            let mut state = p.iv.clone();
            let mut pad = vec![0u8; bs];
            for segment in out.chunks_mut(s) {
                pad.copy_from_slice(&state);
                algo.encrypt_block(&mut pad);
                let cipher: Vec<u8> = if encrypt {
                    xor(segment, &pad);
                    segment.to_vec()
                } else {
                    let c = segment.to_vec();
                    xor(segment, &pad);
                    c
                };
                state.drain(..cipher.len());
                state.extend_from_slice(&cipher);
            }
        }
        "OFB" => {
            let mut state = p.iv.clone();
            for block in out.chunks_mut(bs) {
                algo.encrypt_block(&mut state);
                xor(block, &state);
            }
        }
        "CTR" => ctr_stream(algo, &p.counter, p.little_endian, &mut out),
        other => return Err(Error::Value(format!("unsupported mode {}", other))),
    }
    Ok(out)
}

fn double(block: &mut [u8]) {
    let carry = block[0] >> 7;
    let n = block.len();
    for k in 0..n {
        let next = if k + 1 < n { block[k + 1] >> 7 } else { 0 };
        block[k] = (block[k] << 1) | next;
    }
    if carry == 1 {
        block[n - 1] ^= if n == 8 { 0x1B } else { 0x87 };
    }
}

fn cmac(algo: &dyn BlockAlgo, message: &[u8]) -> Vec<u8> {
    let bs = algo.block_size();
    let mut k1 = vec![0u8; bs];
    algo.encrypt_block(&mut k1);
    double(&mut k1);
    let mut k2 = k1.clone();
    double(&mut k2);
    let mut state = vec![0u8; bs];
    let full = if message.is_empty() { 0 } else { (message.len() - 1) / bs };
    for block in message[..full * bs].chunks(bs) {
        xor(&mut state, block);
        algo.encrypt_block(&mut state);
    }
    let rest = &message[full * bs..];
    let mut last = vec![0u8; bs];
    last[..rest.len()].copy_from_slice(rest);
    if rest.len() == bs {
        xor(&mut last, &k1);
    } else {
        last[rest.len()] = 0x80;
        xor(&mut last, &k2);
    }
    xor(&mut state, &last);
    algo.encrypt_block(&mut state);
    state
}

fn omac(algo: &dyn BlockAlgo, tweak: u8, message: &[u8]) -> Vec<u8> {
    let bs = algo.block_size();
    let mut input = vec![0u8; bs];
    input[bs - 1] = tweak;
    input.extend_from_slice(message);
    cmac(algo, &input)
}

fn gf_mul(x: u128, h: u128) -> u128 {
    let mut z = 0u128;
    let mut v = h;
    for i in 0..128 {
        if (x >> (127 - i)) & 1 == 1 {
            z ^= v;
        }
        let lsb = v & 1;
        v >>= 1;
        if lsb == 1 {
            v ^= 0xE1u128 << 120;
        }
    }
    z
}

fn ghash(h: u128, parts: &[&[u8]]) -> u128 {
    let mut y = 0u128;
    for part in parts {
        for block in part.chunks(16) {
            let mut b = [0u8; 16];
            b[..block.len()].copy_from_slice(block);
            y = gf_mul(y ^ u128::from_be_bytes(b), h);
        }
    }
    y
}

fn mac_error() -> Error {
    Error::Value("MAC check failed".into())
}

/// The outcome of a PyCryptodome cipher: the data and, for the modes that authenticate, the
/// tag that `digest` returns.
pub struct Crypted {
    pub data: Vec<u8>,
    pub tag: Option<Vec<u8>>,
}

/// The modes of PyCryptodome.
pub fn pycrypto_crypt(algo: &dyn BlockAlgo, p: &Prepared, encrypt: bool, data: &[u8]) -> Result<Crypted> {
    let bs = algo.block_size();
    let mode = p.mode.as_str();
    let aead = matches!(mode, "EAX" | "GCM" | "CCM" | "OCB");
    if !aead && !p.aad.is_empty() {
        return Err(Error::Type(format!("the cipher object of mode {} has no attribute 'update'", mode)));
    }
    let mut out = data.to_vec();
    let mut tag = None;
    match mode {
        "ECB" | "CBC" => {
            if data.len() % bs != 0 {
                return Err(Error::Value(format!("Data must be padded to {} byte boundary in {} mode", bs, mode)));
            }
            let mut state = p.iv.clone();
            for block in out.chunks_mut(bs) {
                match (mode, encrypt) {
                    ("ECB", true) => algo.encrypt_block(block),
                    ("ECB", false) => algo.decrypt_block(block),
                    (_, true) => {
                        xor(block, &state);
                        algo.encrypt_block(block);
                        state.copy_from_slice(block);
                    }
                    (_, false) => {
                        let saved = block.to_vec();
                        algo.decrypt_block(block);
                        xor(block, &state);
                        state = saved;
                    }
                }
            }
        }
        "CFB" => {
            let s = p.segment;
            if s == 0 || s > bs {
                return Err(Error::Value(
                    "'segment_size' must be positive and multiple of 8 bits".into(),
                ));
            }
            let mut state = p.iv.clone();
            let mut pad = vec![0u8; bs];
            for segment in out.chunks_mut(s) {
                pad.copy_from_slice(&state);
                algo.encrypt_block(&mut pad);
                let cipher: Vec<u8> = if encrypt {
                    xor(segment, &pad);
                    segment.to_vec()
                } else {
                    let c = segment.to_vec();
                    xor(segment, &pad);
                    c
                };
                if cipher.len() == s {
                    state.drain(..s);
                    state.extend_from_slice(&cipher);
                }
            }
        }
        "OFB" => {
            let mut state = p.iv.clone();
            for block in out.chunks_mut(bs) {
                algo.encrypt_block(&mut state);
                xor(block, &state);
            }
        }
        "CTR" => ctr_stream(algo, &p.counter, p.little_endian, &mut out),
        "EAX" => {
            let mac_len = p.mac_len.unwrap_or(bs);
            if mac_len < 2 || mac_len > bs {
                return Err(Error::Value(format!(
                    "'mac_len' must be at least 2 and not larger than {}",
                    bs
                )));
            }
            if p.iv.is_empty() {
                return Err(Error::Value("Nonce cannot be empty in EAX mode".into()));
            }
            let n = omac(algo, 0, &p.iv);
            let h = omac(algo, 1, &p.aad);
            let c = if encrypt {
                ctr_stream(algo, &n, false, &mut out);
                omac(algo, 2, &out)
            } else {
                let c = omac(algo, 2, data);
                ctr_stream(algo, &n, false, &mut out);
                c
            };
            let mut t = n;
            xor(&mut t, &h);
            xor(&mut t, &c);
            t.truncate(mac_len);
            tag = Some(t);
        }
        "GCM" => {
            if bs != 16 {
                return Err(Error::Value("GCM mode is only available for ciphers that operate on 128 bits blocks".into()));
            }
            let mac_len = p.mac_len.unwrap_or(16);
            if !(4..=16).contains(&mac_len) {
                return Err(Error::Value("Parameter 'mac_len' must be in the range 4..16".into()));
            }
            if p.iv.is_empty() {
                return Err(Error::Value("Nonce cannot be empty".into()));
            }
            let mut hb = [0u8; 16];
            algo.encrypt_block(&mut hb);
            let h = u128::from_be_bytes(hb);
            let j0: [u8; 16] = if p.iv.len() == 12 {
                let mut j = [0u8; 16];
                j[..12].copy_from_slice(&p.iv);
                j[15] = 1;
                j
            } else {
                let fill = (16 - p.iv.len() % 16) % 16 + 8;
                let mut input = p.iv.clone();
                input.extend(std::iter::repeat(0u8).take(fill));
                input.extend_from_slice(&((p.iv.len() as u64) * 8).to_be_bytes());
                ghash(h, &[&input]).to_be_bytes()
            };
            let crypt = |out: &mut [u8]| {
                let mut counter = u32::from_be_bytes([j0[12], j0[13], j0[14], j0[15]]);
                let mut block = [0u8; 16];
                for piece in out.chunks_mut(16) {
                    counter = counter.wrapping_add(1);
                    block[..12].copy_from_slice(&j0[..12]);
                    block[12..].copy_from_slice(&counter.to_be_bytes());
                    algo.encrypt_block(&mut block);
                    xor(piece, &block);
                }
            };
            let authenticate = |ct: &[u8]| -> Vec<u8> {
                let mut lengths = Vec::with_capacity(16);
                lengths.extend_from_slice(&((p.aad.len() as u64) * 8).to_be_bytes());
                lengths.extend_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
                let s = ghash(h, &[&p.aad, ct, &lengths]);
                let mut t = j0;
                algo.encrypt_block(&mut t);
                let mut t = t.to_vec();
                xor(&mut t, &s.to_be_bytes());
                t.truncate(mac_len);
                t
            };
            if encrypt {
                crypt(&mut out);
                tag = Some(authenticate(&out));
            } else {
                tag = Some(authenticate(data));
                crypt(&mut out);
            }
        }
        "CCM" => {
            if bs != 16 {
                return Err(Error::Value("CCM mode is only available for ciphers that operate on 128 bits blocks".into()));
            }
            let mac_len = p.mac_len.unwrap_or(16);
            if !matches!(mac_len, 4 | 6 | 8 | 10 | 12 | 14 | 16) {
                return Err(Error::Value("Parameter 'mac_len' must be even and in the range 4..16".into()));
            }
            let nonce = &p.iv;
            if !(7..=13).contains(&nonce.len()) {
                return Err(Error::Value("Length of parameter 'nonce' must be in the range 7..13 bytes".into()));
            }
            let q = 15 - nonce.len();
            if q < 8 && (data.len() as u64) >> (8 * q) != 0 {
                return Err(Error::Value("Message too long for the given nonce".into()));
            }
            let mut b0 = vec![0u8; 16];
            b0[0] = (if p.aad.is_empty() { 0 } else { 64 }) + 8 * ((mac_len as u8 - 2) / 2) + (q as u8 - 1);
            b0[1..1 + nonce.len()].copy_from_slice(nonce);
            let length = (data.len() as u64).to_be_bytes();
            for k in 0..q.min(8) {
                b0[15 - k] = length[7 - k];
            }
            let mut blocks = b0;
            if !p.aad.is_empty() {
                let a = p.aad.len() as u64;
                if a < 0xFF00 {
                    blocks.extend_from_slice(&(a as u16).to_be_bytes());
                } else if a < (1u64 << 32) {
                    blocks.extend_from_slice(&[0xFF, 0xFE]);
                    blocks.extend_from_slice(&(a as u32).to_be_bytes());
                } else {
                    blocks.extend_from_slice(&[0xFF, 0xFF]);
                    blocks.extend_from_slice(&a.to_be_bytes());
                }
                blocks.extend_from_slice(&p.aad);
                while blocks.len() % 16 != 0 {
                    blocks.push(0);
                }
            }
            let mut a0 = vec![0u8; 16];
            a0[0] = q as u8 - 1;
            a0[1..1 + nonce.len()].copy_from_slice(nonce);
            let mut s0 = a0.clone();
            algo.encrypt_block(&mut s0);
            let mut a1 = a0.clone();
            increment(&mut a1);
            ctr_stream(algo, &a1, false, &mut out);
            let plain: &[u8] = if encrypt { data } else { &out };
            blocks.extend_from_slice(plain);
            while blocks.len() % 16 != 0 {
                blocks.push(0);
            }
            let mut state = vec![0u8; 16];
            for block in blocks.chunks(16) {
                xor(&mut state, block);
                algo.encrypt_block(&mut state);
            }
            xor(&mut state, &s0);
            state.truncate(mac_len);
            tag = Some(state);
        }
        "OCB" => {
            if bs != 16 {
                return Err(Error::Value("OCB mode is only available for ciphers that operate on 128 bits blocks".into()));
            }
            let mac_len = p.mac_len.unwrap_or(16);
            if !(8..=16).contains(&mac_len) {
                return Err(Error::Value("MAC tag must be between 8 and 16 bytes long".into()));
            }
            let nonce = &p.iv;
            if nonce.is_empty() || nonce.len() > 15 {
                return Err(Error::Value("Nonce must be at most 15 bytes long".into()));
            }
            let mut l = vec![0u8; 16];
            algo.encrypt_block(&mut l);
            double(&mut l);
            let mut ls: Vec<Vec<u8>> = Vec::new();
            let mut full = [0u8; 16];
            full[0] = (((mac_len * 8) % 128) << 1) as u8;
            full[16 - nonce.len()..].copy_from_slice(nonce);
            full[15 - nonce.len()] |= 1;
            let bottom = (full[15] & 0x3F) as usize;
            full[15] &= 0xC0;
            let mut ktop = full;
            algo.encrypt_block(&mut ktop);
            let mut stretch = ktop.to_vec();
            for k in 0..8 {
                stretch.push(ktop[k] ^ ktop[k + 1]);
            }
            let mut offset = [0u8; 16];
            for (k, byte) in offset.iter_mut().enumerate() {
                let position = bottom + 8 * k;
                let (q, r) = (position / 8, position % 8);
                *byte = if r == 0 { stretch[q] } else { (stretch[q] << r) | (stretch[q + 1] >> (8 - r)) };
            }
            // PyCryptodome holds back an incomplete last block until the cipher is finalized,
            // which the unit never does.
            let whole = data.len() - data.len() % 16;
            out.truncate(whole);
            for (k, block) in out.chunks_mut(16).enumerate() {
                let ntz = (k as u64 + 1).trailing_zeros() as usize;
                while ls.len() <= ntz {
                    double(&mut l);
                    ls.push(l.clone());
                }
                xor(&mut offset, &ls[ntz]);
                xor(block, &offset);
                if encrypt {
                    algo.encrypt_block(block);
                } else {
                    algo.decrypt_block(block);
                }
                xor(block, &offset);
            }
            // The tag is not available: `digest() cannot be called now for this cipher`.
        }
        other => {
            return Err(Error::Type(format!("the cipher object of mode {} has no attribute 'encrypt'", other)));
        }
    }
    Ok(Crypted { data: out, tag })
}

/// The properties of a block cipher unit.
pub trait BlockSpec: Default {
    const NAME: &'static str;
    /// Whether the unit wraps PyCryptodome in the reference implementation.
    const PYCRYPTO: bool = false;
    /// The block size, when it does not depend on the arguments.
    const BLOCK: Option<usize>;

    fn key_sizes(&self) -> Option<KeySizes>;

    fn block_size(&self, _args: &Args) -> Result<usize> {
        Self::BLOCK.ok_or_else(|| Error::Critical("the block size is not known".into()))
    }

    fn setup(&self, _args: &mut Args) -> Result<()> {
        Ok(())
    }

    fn cipher(&self, key: &[u8], args: &Args) -> Result<Box<dyn BlockAlgo>>;
}

/// The constructors of `BlockCipherUnitBase` and `StandardBlockCipherUnit`.
pub fn block_setup(args: &mut Args) -> Result<()> {
    if args.opt_str("padding")?.map_or(true, str::is_empty) && args.flag("raw") {
        args.set("padding", Arg::Str("raw".into()));
    }
    let has_iv = !args.get("iv").is_empty();
    let mode = match args.get("mode") {
        Arg::Str(m) if !m.is_empty() => m.to_uppercase(),
        _ => String::from(if has_iv { "CBC" } else { "ECB" }),
    };
    if has_iv && mode == "ECB" {
        return Err(Error::Value("No initialization vector can be specified for ECB mode.".into()));
    }
    args.set("mode", Arg::Str(mode));
    Ok(())
}

pub fn default_padding(args: &Args) -> Result<Option<String>> {
    if let Some(p) = args.opt_str("padding")? {
        if !p.is_empty() {
            return Ok(Some(p.to_string()));
        }
    }
    Ok(match args.str("mode")? {
        "ECB" | "CBC" | "PCBC" => Some(PADDINGS_LIB[0].to_string()),
        _ => None,
    })
}

/// `BlockCipherUnitBase.process` after decryption: removes the padding.
pub fn finish_decryption(mut result: Vec<u8>, block_size: usize, padding: Option<String>) -> Result<Vec<u8>> {
    let Some(padding) = padding else { return Ok(result) };
    let mut order: Vec<&str> = vec![padding.as_str()];
    order.extend(PADDINGS_LIB.iter().filter(|p| **p != padding));
    for p in &order {
        if *p == "raw" {
            return Ok(result);
        }
        match unpad(&mut result, block_size, p) {
            Ok(()) => return Ok(result),
            Err(UnpadError::Value) => continue,
            Err(UnpadError::Index) => return Err(Error::Index("bytearray index out of range".into())),
        }
    }
    Err(Error::Partial { message: format!("None of these paddings worked: {}", order.join(", ")), partial: result })
}

#[derive(Default)]
pub struct BlockUnit<S: BlockSpec> {
    spec: S,
}

impl<S: BlockSpec> BlockUnit<S> {
    fn crypt(&self, args: &Args, data: &[u8], encrypt: bool) -> Result<Crypted> {
        let bs = self.spec.block_size(args)?;
        let prepared = prepare(args, bs, args.generic.reverse)?;
        let algo = self.spec.cipher(args.bytes("key")?, args)?;
        if S::PYCRYPTO {
            pycrypto_crypt(algo.as_ref(), &prepared, encrypt, data)
        } else {
            Ok(Crypted { data: refinery_crypt(algo.as_ref(), &prepared, encrypt, data)?, tag: None })
        }
    }
}

impl<S: BlockSpec> Unit for BlockUnit<S> {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        block_setup(args)?;
        self.spec.setup(args)
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        match S::BLOCK {
            Some(bs) if bs > 0 && data.len() % bs == 0 => Some(true),
            _ => None,
        }
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let padding = default_padding(args)?;
        if let Some(sizes) = self.spec.key_sizes() {
            check_key_size(S::NAME, args.bytes("key")?.len(), &sizes)?;
        }
        let crypted = match self.crypt(args, &data.data, false) {
            Err(Error::Value(message)) => {
                let bs = self.spec.block_size(args)?;
                let overlap = if bs == 0 { 0 } else { data.data.len() % bs };
                if overlap == 0 {
                    return Err(Error::Value(message));
                }
                let keep = data.data.len() - overlap;
                self.crypt(args, &data.data[..keep], false)?
            }
            other => other?,
        };
        match tag_arg(args) {
            Tag::Empty => {}
            Tag::Bytes(tag) => match &crypted.tag {
                Some(computed) if *computed == tag => {}
                Some(_) => return Err(mac_error()),
                None => return Err(Error::Type("verify() cannot be called now for this cipher".into())),
            },
            _ => return Err(Error::Value("The tag must be a binary string during decryption.".into())),
        }
        let bs = self.spec.block_size(args)?;
        out.emit(finish_decryption(crypted.data, bs, padding)?);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let mut input = data.data.clone();
        if let Some(padding) = default_padding(args)? {
            if PADDINGS_LIB.contains(&padding.as_str()) {
                pad(&mut input, self.spec.block_size(args)?, &padding)?;
            }
        }
        let crypted = self.crypt(args, &input, true)?;
        let wants_tag = !matches!(tag_arg(args), Tag::Empty) || !opt_bytes(args, "aad").is_empty();
        if wants_tag {
            let tag = crypted
                .tag
                .ok_or_else(|| Error::Type("digest() cannot be called now for this cipher".into()))?;
            out.emit_labelled(crypted.data, [("tag", Value::Bytes(tag))]);
        } else {
            out.emit(crypted.data);
        }
        Ok(())
    }
}

/// Wraps a block cipher of the RustCrypto project.
pub struct Wrapped<C>(pub C);

impl<C> BlockAlgo for Wrapped<C>
where
    C: cipher::BlockCipherEncrypt + cipher::BlockCipherDecrypt,
{
    fn block_size(&self) -> usize {
        C::block_size()
    }

    fn encrypt_block(&self, block: &mut [u8]) {
        if let Ok(block) = <&mut cipher::Block<C>>::try_from(block) {
            self.0.encrypt_block(block);
        }
    }

    fn decrypt_block(&self, block: &mut [u8]) {
        if let Ok(block) = <&mut cipher::Block<C>>::try_from(block) {
            self.0.decrypt_block(block);
        }
    }
}

pub fn key_error(name: &str, len: usize) -> Error {
    Error::Value(format!("Incorrect {} key length ({} bytes)", name, len))
}
