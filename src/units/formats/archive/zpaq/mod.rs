//! ZPAQ decompression: a port of the library part of `refinery/units/formats/archive/xtzpaq.py`,
//! which is itself a port of `unzpaq.cpp`: the ZPAQL virtual machine, the context mixing
//! predictor with its components, the arithmetic decoder and the post-processor.
//!
//! The port follows the Python code, including its validation and the order of its checks. In
//! a few places, the Python code crashes or computes wrong data for valid archives; there, this
//! port does what libzpaq and the ZPAQ specification do, and the place is marked with a comment
//! that names `temp/arc1/zpaq/bugs.md`.

use std::sync::OnceLock;

use sha1::{Digest, Sha1};

use crate::error::{Error, Result};

fn fail(message: &str) -> Error {
    Error::Value(message.to_string())
}

fn assertion() -> Error {
    Error::Value("AssertionError".to_string())
}

fn eof() -> Error {
    Error::Value("unexpected end of data".to_string())
}

fn index_error() -> Error {
    Error::Index("index out of range".to_string())
}

/// The number of bytes that describe a component of each type, including the type byte.
pub const COMP_SIZE: [usize; 10] = [0, 2, 3, 2, 3, 4, 6, 6, 3, 5];

pub fn comp_size(t: u8) -> usize {
    COMP_SIZE.get(t as usize).copied().unwrap_or(0)
}

pub const CONS: u8 = 1;
pub const CM: u8 = 2;
pub const ICM: u8 = 3;
pub const MATCH: u8 = 4;
pub const AVG: u8 = 5;
pub const MIX2: u8 = 6;
pub const MIX: u8 = 7;
pub const ISSE: u8 = 8;
pub const SSE: u8 = 9;

/// A zeroed vector of `scale << bits` elements; fails where Python would raise a `MemoryError`
/// instead of aborting the process.
fn zeroed<T: Clone + Default>(scale: usize, bits: u32) -> Result<Vec<T>> {
    let too_big = || Error::Value("MemoryError: cannot allocate the model".to_string());
    if bits > 40 {
        return Err(too_big());
    }
    let n = scale.checked_mul(1usize << bits).ok_or_else(too_big)?;
    let mut v = Vec::new();
    v.try_reserve_exact(n).map_err(|_| too_big())?;
    v.resize(n, T::default());
    Ok(v)
}

/// A reader over the archive with the semantics of the `StructReader` methods that the Python
/// code uses.
pub struct Src<'a> {
    pub data: &'a [u8],
    pub pos: usize,
}

impl<'a> Src<'a> {
    pub fn new(data: &'a [u8]) -> Src<'a> {
        Src { data, pos: 0 }
    }

    pub fn eof(&self) -> bool {
        self.pos >= self.data.len()
    }

    pub fn tell(&self) -> usize {
        self.pos
    }

    /// `u8fast` and `u8`: one byte, an error at the end of the data.
    pub fn u8(&mut self) -> Result<u8> {
        let b = *self.data.get(self.pos).ok_or_else(index_error)?;
        self.pos += 1;
        Ok(b)
    }

    fn exactly(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.saturating_add(n).min(self.data.len());
        let chunk = &self.data[self.pos..end];
        self.pos = end;
        if chunk.len() < n {
            return Err(eof());
        }
        Ok(chunk)
    }

    pub fn u16le(&mut self) -> Result<u16> {
        let b = self.exactly(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    pub fn u32be(&mut self) -> Result<u32> {
        let b = self.exactly(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// `read(n)`: at most `n` bytes.
    pub fn read(&mut self, n: usize) -> &'a [u8] {
        let end = self.pos.saturating_add(n).min(self.data.len());
        let chunk = &self.data[self.pos..end];
        self.pos = end;
        chunk
    }

    /// `read_c_string('utf8')`.
    pub fn c_string(&mut self) -> Result<String> {
        let rest = &self.data[self.pos.min(self.data.len())..];
        let end = rest.iter().position(|&b| b == 0).ok_or_else(eof)?;
        let text = std::str::from_utf8(&rest[..end])
            .map_err(|e| Error::Value(format!("UnicodeDecodeError: {}", e)))?
            .to_string();
        self.pos += end + 1;
        Ok(text)
    }
}

/// The output of a segment: a `MemoryFile` with an optional size limit.
pub struct Sink {
    pub data: Vec<u8>,
    pub limit: Option<u128>,
}

impl Sink {
    pub fn new(limit: Option<u128>) -> Sink {
        Sink { data: Vec::new(), limit }
    }

    fn put(&mut self, c: u8) -> Result<()> {
        if let Some(limit) = self.limit {
            if self.data.len() as u128 >= limit {
                return Err(fail("LimitExceeded: the output exceeds the size given in the comment"));
            }
        }
        self.data.push(c);
        Ok(())
    }

    pub fn sha1(&self) -> [u8; 20] {
        Sha1::digest(&self.data).into()
    }
}

/// The ZPAQL virtual machine.
#[derive(Default)]
pub struct Zpaql {
    /// hsize[2] hh hm ph pm n COMP (guard) HCOMP (guard)
    pub header: Vec<u8>,
    pub cend: usize,
    pub hbegin: usize,
    pub hend: usize,
    m: Vec<u8>,
    pub h: Vec<u32>,
    r: Vec<u32>,
    a: u32,
    b: u32,
    c: u32,
    d: u32,
    f: bool,
    pc: usize,
}

impl Zpaql {
    pub fn clear(&mut self) {
        *self = Zpaql::default();
    }

    fn put_header(&mut self, at: usize, value: u8) -> Result<()> {
        *self.header.get_mut(at).ok_or_else(index_error)? = value;
        Ok(())
    }

    /// Reads the block header from the archive.
    pub fn read(&mut self, src: &mut Src) -> Result<usize> {
        let hsize = src.u16le()? as usize;
        self.header = vec![0u8; hsize + 300];
        self.header[0] = (hsize & 255) as u8;
        self.header[1] = (hsize >> 8) as u8;
        let mut cend = 2;
        while cend < 7 {
            self.header[cend] = src.u8()?;
            cend += 1;
        }
        let n = self.header[cend - 1];
        for _ in 0..n {
            let t = src.u8()?;
            self.put_header(cend, t)?;
            cend += 1;
            for _ in 1..comp_size(t) {
                let b = src.u8()?;
                self.put_header(cend, b)?;
                cend += 1;
            }
        }
        let end = src.u8()?;
        self.put_header(cend, end)?;
        cend += 1;
        if end != 0 {
            return Err(fail("missing COMP END"));
        }
        let hbegin = cend + 128;
        let mut hend = hbegin;
        if hend > hsize + 129 {
            return Err(fail("missing HCOMP"));
        }
        while hend < hsize + 129 {
            self.header[hend] = src.u8()?;
            hend += 1;
        }
        let end = src.u8()?;
        self.header[hend] = end;
        hend += 1;
        self.cend = cend;
        self.hend = hend;
        self.hbegin = hbegin;
        if end != 0 {
            return Err(fail("missing HCOMP END"));
        }
        Ok(cend + hend - hbegin)
    }

    fn header_size(&self) -> usize {
        self.header[0] as usize + 256 * self.header[1] as usize
    }

    fn init(&mut self, hbits: u8, mbits: u8) -> Result<()> {
        if self.header.is_empty()
            || self.cend < 7
            || self.hbegin < self.cend + 128
            || self.hend < self.hbegin
            || self.hend + 130 >= self.header.len()
            || self.header_size() != self.cend - 2 + self.hend - self.hbegin
        {
            return Err(assertion());
        }
        // The Python code keeps the old contents of M, H and R when the sizes do not change, so
        // that a block starts with the memory of the block before it; libzpaq and the
        // specification clear them (temp/arc1/zpaq/bugs.md, B3).
        self.m = zeroed(1, mbits as u32)?;
        self.h = zeroed(1, hbits as u32)?;
        self.r = vec![0; 256];
        self.a = 0;
        self.b = 0;
        self.c = 0;
        self.d = 0;
        self.f = false;
        self.pc = 0;
        Ok(())
    }

    pub fn inith(&mut self) -> Result<()> {
        let (hh, hm) = (self.header[2], self.header[3]);
        self.init(hh, hm)
    }

    pub fn initp(&mut self) -> Result<()> {
        let (ph, pm) = (self.header[4], self.header[5]);
        self.init(ph, pm)
    }

    fn fetch(&mut self) -> Result<u8> {
        let op = *self.header.get(self.pc).ok_or_else(index_error)?;
        self.pc += 1;
        Ok(op)
    }

    /// A relative jump whose offset is at the program counter.
    fn jump(&mut self) -> Result<()> {
        let n = *self.header.get(self.pc).ok_or_else(index_error)? as usize;
        let target = (self.pc + ((n + 128) & 255) + 1).checked_sub(128).ok_or_else(index_error)?;
        self.pc = target;
        Ok(())
    }

    /// Runs the program once with the given input in A. Output instructions write to `out`.
    ///
    /// The Python code compiles basic blocks and caches them by address for the lifetime of the
    /// machine, so a later block with a different program at the same address runs the old code
    /// (temp/arc1/zpaq/bugs.md, B2); this interpreter always runs the current program.
    pub fn run(&mut self, input: u32, mut out: Option<&mut Sink>) -> Result<()> {
        if !(self.cend > 6
            && self.hbegin >= self.cend + 128
            && self.hend >= self.hbegin
            && self.hend + 130 < self.header.len()
            && !self.m.is_empty()
            && !self.h.is_empty()
            && self.header_size() == self.cend + self.hend - self.hbegin - 2)
        {
            return Err(assertion());
        }
        self.pc = self.hbegin;
        self.a = input;
        let mmask = self.m.len() - 1;
        let hmask = self.h.len() - 1;
        loop {
            let op = self.fetch()?;
            let mb = self.b as usize & mmask;
            let mc = self.c as usize & mmask;
            let hd = self.d as usize & hmask;
            match op {
                0x01 => self.a = self.a.wrapping_add(1),
                0x02 => self.a = self.a.wrapping_sub(1),
                0x03 => self.a = !self.a,
                0x04 => self.a = 0,
                0x07 => {
                    let n = self.fetch()?;
                    self.a = self.r[n as usize];
                }
                0x08 => std::mem::swap(&mut self.a, &mut self.b),
                0x09 => self.b = self.b.wrapping_add(1),
                0x0A => self.b = self.b.wrapping_sub(1),
                0x0B => self.b = !self.b,
                0x0C => self.b = 0,
                0x0F => {
                    let n = self.fetch()?;
                    self.b = self.r[n as usize];
                }
                0x10 => std::mem::swap(&mut self.a, &mut self.c),
                0x11 => self.c = self.c.wrapping_add(1),
                0x12 => self.c = self.c.wrapping_sub(1),
                0x13 => self.c = !self.c,
                0x14 => self.c = 0,
                0x17 => {
                    let n = self.fetch()?;
                    self.c = self.r[n as usize];
                }
                0x18 => std::mem::swap(&mut self.a, &mut self.d),
                0x19 => self.d = self.d.wrapping_add(1),
                0x1A => self.d = self.d.wrapping_sub(1),
                0x1B => self.d = !self.d,
                0x1C => self.d = 0,
                0x1F => {
                    let n = self.fetch()?;
                    self.d = self.r[n as usize];
                }
                // The Python code raises for a byte that over- or underflows and for a swap with
                // A > 255; libzpaq wraps around and swaps the low byte (bugs.md, B4).
                0x20 | 0x28 => {
                    let k = if op == 0x20 { mb } else { mc };
                    let x = self.m[k];
                    self.m[k] = self.a as u8;
                    self.a = (self.a & !0xFF) | x as u32;
                }
                0x21 => self.m[mb] = self.m[mb].wrapping_add(1),
                0x22 => self.m[mb] = self.m[mb].wrapping_sub(1),
                0x23 => self.m[mb] = !self.m[mb],
                0x24 => self.m[mb] = 0,
                0x27 => {
                    if self.f {
                        self.jump()?;
                    } else {
                        self.pc += 1;
                    }
                }
                0x29 => self.m[mc] = self.m[mc].wrapping_add(1),
                0x2A => self.m[mc] = self.m[mc].wrapping_sub(1),
                0x2B => self.m[mc] = !self.m[mc],
                0x2C => self.m[mc] = 0,
                0x2F => {
                    if self.f {
                        self.pc += 1;
                    } else {
                        self.jump()?;
                    }
                }
                0x30 => std::mem::swap(&mut self.a, &mut self.h[hd]),
                // bugs.md, B4: the Python code raises for these on overflow, and always for `!`.
                0x31 => self.h[hd] = self.h[hd].wrapping_add(1),
                0x32 => self.h[hd] = self.h[hd].wrapping_sub(1),
                0x33 => self.h[hd] = !self.h[hd],
                0x34 => self.h[hd] = 0,
                0x37 => {
                    let n = self.fetch()?;
                    self.r[n as usize] = self.a;
                }
                0x38 => return Ok(()),
                0x39 => {
                    if let Some(sink) = out.as_deref_mut() {
                        sink.put(self.a as u8)?;
                    }
                }
                0x3B => {
                    self.a = self.a.wrapping_add(self.m[mb] as u32).wrapping_add(512).wrapping_mul(773);
                }
                0x3C => {
                    self.h[hd] = self.h[hd].wrapping_add(self.a).wrapping_add(512).wrapping_mul(773);
                }
                0x3F => self.jump()?,
                0x40..=0x77 => {
                    let dst = (op - 0x40) >> 3;
                    let src = op & 7;
                    if dst != src {
                        let v = self.operand(src, mb, mc, hd)?;
                        match dst {
                            0 => self.a = v,
                            1 => self.b = v,
                            2 => self.c = v,
                            3 => self.d = v,
                            4 => self.m[mb] = v as u8,
                            5 => self.m[mc] = v as u8,
                            _ => self.h[hd] = v,
                        }
                    }
                }
                0x80..=0xEF => {
                    let v = self.operand(op & 7, mb, mc, hd)?;
                    let a = self.a;
                    match (op - 0x80) >> 3 {
                        0 => self.a = a.wrapping_add(v),
                        1 => self.a = a.wrapping_sub(v),
                        2 => self.a = a.wrapping_mul(v),
                        3 => self.a = if v != 0 { a / v } else { 0 },
                        4 => self.a = if v != 0 { a % v } else { 0 },
                        5 => self.a = a & v,
                        6 => self.a = a & !v,
                        7 => self.a = a | v,
                        8 => self.a = a ^ v,
                        9 => self.a = a << (v & 31),
                        10 => self.a = a >> (v & 31),
                        11 => self.f = a == v,
                        12 => self.f = a < v,
                        _ => self.f = a > v,
                    }
                }
                0xFF => {
                    let lo = *self.header.get(self.pc).ok_or_else(index_error)? as usize;
                    let hi = *self.header.get(self.pc + 1).ok_or_else(index_error)? as usize;
                    self.pc = self.hbegin + lo + 256 * hi;
                    if self.pc >= self.hend {
                        return Err(fail("long jump out of range"));
                    }
                }
                _ => return Err(Error::Value(format!("invalid opcode: 0x{:02X}", op))),
            }
        }
    }

    fn operand(&mut self, src: u8, mb: usize, mc: usize, hd: usize) -> Result<u32> {
        Ok(match src {
            0 => self.a,
            1 => self.b,
            2 => self.c,
            3 => self.d,
            4 => self.m[mb] as u32,
            5 => self.m[mc] as u32,
            6 => self.h[hd],
            _ => self.fetch()? as u32,
        })
    }
}

/// The constant tables of the predictor and the state table of the bit histories.
pub struct Tables {
    ns: [u8; 1024],
    dt2k: [i32; 256],
    dt: [i32; 1024],
    squasht: Vec<i32>,
    stretcht: Vec<i32>,
}

fn num_states(n0: i32, n1: i32) -> i32 {
    const BOUND: [i32; 6] = [20, 48, 15, 8, 6, 5];
    if n0 < n1 {
        return num_states(n1, n0);
    }
    if n0 < 0 || n1 < 0 || n1 >= BOUND.len() as i32 || n0 > BOUND[n1 as usize] {
        return 0;
    }
    1 + (n1 > 0 && n0 + n1 <= 17) as i32
}

fn discount(n0: i32) -> i32 {
    [1, 2, 3, 4, 5, 7, 8].iter().filter(|&&k| n0 >= k).count() as i32
}

fn next_state(n0: i32, n1: i32, y: i32) -> (i32, i32) {
    if n0 < n1 {
        let (a, b) = next_state(n1, n0, 1 - y);
        return (b, a);
    }
    let (mut n0, mut n1) = (n0, n1);
    if y != 0 {
        n1 += 1;
        n0 = discount(n0);
    } else {
        n0 += 1;
        n1 = discount(n1);
    }
    while num_states(n0, n1) == 0 {
        if n1 < 2 {
            n0 -= 1;
        } else {
            n0 = (n0 * (n1 - 1) + (n1 / 2)) / n1;
            n1 -= 1;
        }
    }
    (n0, n1)
}

impl Tables {
    fn new() -> Tables {
        const N: usize = 50;
        let mut t = vec![[[0u8; N]; N]; 2];
        let mut state = 0usize;
        for i in 0..N {
            for n1 in 0..=i {
                let n0 = i - n1;
                let n = num_states(n0 as i32, n1 as i32) as usize;
                if n == 0 {
                    continue;
                }
                t[0][n0][n1] = state as u8;
                t[1][n0][n1] = (state + n - 1) as u8;
                state += n;
            }
        }
        let mut ns = [0u8; 1024];
        for n0 in 0..N {
            for n1 in 0..N {
                for y in 0..num_states(n0 as i32, n1 as i32) as usize {
                    let s = t[y][n0][n1] as usize;
                    let (s0, s1) = next_state(n0 as i32, n1 as i32, 0);
                    ns[s * 4] = t[0][s0 as usize][s1 as usize];
                    let (s0, s1) = next_state(n0 as i32, n1 as i32, 1);
                    ns[s * 4 + 1] = t[1][s0 as usize][s1 as usize];
                    ns[s * 4 + 2] = n0 as u8;
                    ns[s * 4 + 3] = n1 as u8;
                }
            }
        }
        let mut dt2k = [0i32; 256];
        for (i, v) in dt2k.iter_mut().enumerate().skip(1) {
            *v = 2048 / i as i32;
        }
        let mut dt = [0i32; 1024];
        for (i, v) in dt.iter_mut().enumerate() {
            *v = ((1 << 17) / (i as i32 * 2 + 3)) * 2;
        }
        let stretcht: Vec<i32> = (0..32768)
            .map(|i| {
                let l = ((i as f64 + 0.5) / (32767.5 - i as f64)).ln() * 64.0 + 0.5;
                (l + 100000.0) as i64 as i32 - 100000
            })
            .collect();
        let squasht: Vec<i32> = (0..4096)
            .map(|i| {
                let e = ((i - 2048) as f64 * (-1.0 / 64.0)).exp() + 1.0;
                (32768.0 / e) as i32
            })
            .collect();
        Tables { ns, dt2k, dt, squasht, stretcht }
    }

    /// The checksums that the Python code verifies after computing the tables.
    fn verify(&self) -> Result<()> {
        let mut stsum = 0u32;
        let mut sqsum = 0u32;
        for &v in self.stretcht.iter().rev() {
            stsum = stsum.wrapping_mul(3).wrapping_add(v as u32);
        }
        for &v in self.squasht.iter().rev() {
            sqsum = sqsum.wrapping_mul(3).wrapping_add(v as u32);
        }
        if stsum != 3887533746 {
            return Err(Error::Value(format!("checksum failure for stretch {}", stsum)));
        }
        if sqsum != 2278286169 {
            return Err(Error::Value(format!("checksum failure for squash {}", sqsum)));
        }
        Ok(())
    }

    fn next(&self, state: u8, y: u32) -> u8 {
        self.ns[state as usize * 4 + y as usize]
    }

    fn cminit(&self, state: usize) -> u32 {
        let a = ((self.ns[state * 4 + 3] as u32) * 2 + 1) << 22;
        let b = self.ns[state * 4 + 2] as u32 + self.ns[state * 4 + 3] as u32 + 1;
        a / b
    }

    fn squash(&self, x: i32) -> Result<i32> {
        if !(-2048..=2047).contains(&x) {
            return Err(assertion());
        }
        Ok(self.squasht[(x + 2048) as usize])
    }

    fn stretch(&self, x: u32) -> Result<i32> {
        self.stretcht.get(x as usize).copied().ok_or_else(assertion)
    }
}

fn tables() -> &'static Tables {
    static TABLES: OnceLock<Tables> = OnceLock::new();
    TABLES.get_or_init(Tables::new)
}

fn clamp2k(x: i64) -> i32 {
    x.clamp(-2048, 2047) as i32
}

fn clamp512k(x: i64) -> u32 {
    x.clamp(-(1 << 19), (1 << 19) - 1) as i32 as u32
}

#[derive(Default, Clone)]
struct Component {
    limit: u32,
    cxt: u32,
    a: u32,
    b: u32,
    c: u64,
    ht: Vec<u8>,
    cm: Vec<u32>,
    a16: Vec<u32>,
}

/// The context mixing model of a block.
pub struct Predictor {
    c8: u32,
    hmap4: u32,
    p: [i32; 256],
    h: [u32; 256],
    comp: Vec<Component>,
    st: &'static Tables,
    /// The machine that computes the contexts: HCOMP.
    pub z: Zpaql,
}

fn find(ht: &mut [u8], sizebits: u32, cxt: u32) -> Result<u32> {
    if ht.len() as u64 != 16u64 << sizebits {
        return Err(assertion());
    }
    let chk = ((cxt >> sizebits) & 255) as u8;
    let h0 = (cxt.wrapping_mul(16) as usize) & (ht.len() - 16);
    if ht[h0] == chk {
        return Ok(h0 as u32);
    }
    let h1 = h0 ^ 16;
    if ht[h1] == chk {
        return Ok(h1 as u32);
    }
    let h2 = h0 ^ 32;
    if ht[h2] == chk {
        return Ok(h2 as u32);
    }
    let pick = if ht[h0 + 1] <= ht[h1 + 1] && ht[h0 + 1] <= ht[h2 + 1] {
        h0
    } else if ht[h1 + 1] < ht[h2 + 1] {
        h1
    } else {
        h2
    };
    ht[pick..pick + 16].fill(0);
    ht[pick] = chk;
    Ok(pick as u32)
}

impl Predictor {
    pub fn new() -> Result<Predictor> {
        let st = tables();
        st.verify()?;
        Ok(Predictor {
            c8: 1,
            hmap4: 1,
            p: [0; 256],
            h: [0; 256],
            comp: vec![Component::default(); 256],
            st,
            z: Zpaql::default(),
        })
    }

    pub fn is_modeled(&self) -> bool {
        self.z.header[6] != 0
    }

    pub fn init(&mut self) -> Result<()> {
        self.z.inith()?;
        self.h = [0; 256];
        self.p = [0; 256];
        for c in self.comp.iter_mut() {
            *c = Component::default();
        }
        let n = self.z.header[6] as usize;
        let mut cp = 7usize;
        let st = self.st;
        for i in 0..n {
            if cp >= self.z.cend {
                return Err(assertion());
            }
            let hd = &self.z.header;
            let arg = |k: usize| hd.get(cp + k).copied().unwrap_or(0) as u32;
            let ct = hd[cp];
            let cr = &mut self.comp[i];
            let i32_ = i as u32;
            match ct {
                CONS => self.p[i] = (arg(1) as i32 - 128) * 4,
                CM => {
                    if arg(1) > 32 {
                        return Err(fail("max size for CM is 32"));
                    }
                    cr.cm = zeroed(1, arg(1))?;
                    cr.limit = arg(2) * 4;
                    cr.cm.fill(0x80000000);
                }
                ICM => {
                    if arg(1) > 26 {
                        return Err(fail("max size for ICM is 26"));
                    }
                    cr.limit = 1023;
                    cr.cm = (0..256).map(|j| st.cminit(j)).collect();
                    cr.ht = zeroed(64, arg(1))?;
                }
                MATCH => {
                    if arg(1) > 32 || arg(2) > 32 {
                        return Err(fail("max size for MATCH is 32/32"));
                    }
                    cr.cm = zeroed(1, arg(1))?;
                    cr.ht = zeroed(1, arg(2))?;
                    cr.ht[0] = 1;
                }
                AVG => {
                    if arg(1) >= i32_ {
                        return Err(fail("AVG j >= i"));
                    }
                    if arg(2) >= i32_ {
                        return Err(fail("AVG k >= i"));
                    }
                }
                MIX2 => {
                    if arg(1) > 32 {
                        return Err(fail("max size for MIX2 is 32"));
                    }
                    if arg(3) >= i32_ {
                        return Err(fail("MIX2 k >= i"));
                    }
                    if arg(2) >= i32_ {
                        return Err(fail("MIX2 j >= i"));
                    }
                    cr.c = 1u64 << arg(1);
                    cr.a16 = zeroed(1, arg(1))?;
                    cr.a16.fill(32768);
                }
                MIX => {
                    if arg(1) > 32 {
                        return Err(fail("max size for MIX is 32"));
                    }
                    if arg(2) >= i32_ {
                        return Err(fail("MIX j >= i"));
                    }
                    if arg(3) < 1 || arg(3) > i32_ - arg(2) {
                        return Err(fail("MIX m not in 1..i-j"));
                    }
                    let m = arg(3);
                    cr.c = 1u64 << arg(1);
                    cr.cm = zeroed(m as usize, arg(1))?;
                    cr.cm.fill(65536 / m);
                }
                ISSE => {
                    if arg(1) > 32 {
                        return Err(fail("max size for ISSE is 32"));
                    }
                    if arg(2) >= i32_ {
                        return Err(fail("ISSE j >= i"));
                    }
                    cr.ht = zeroed(64, arg(1))?;
                    cr.cm = vec![0; 512];
                    for j in 0..256 {
                        let s = st.stretch(st.cminit(j) >> 8)?;
                        cr.cm[j * 2] = 1 << 15;
                        cr.cm[j * 2 + 1] = clamp512k(s as i64 * 1024);
                    }
                }
                SSE => {
                    if arg(1) > 32 {
                        return Err(fail("max size for SSE is 32"));
                    }
                    if arg(2) >= i32_ {
                        return Err(fail("SSE j >= i"));
                    }
                    if arg(3) > arg(4) * 4 {
                        return Err(fail("SSE start > limit*4"));
                    }
                    cr.cm = zeroed(32, arg(1))?;
                    cr.limit = arg(4) * 4;
                    let start = arg(3);
                    for (j, v) in cr.cm.iter_mut().enumerate() {
                        *v = (st.squash((j as i32 & 31) * 64 - 992)? as u32) << 17 | start;
                    }
                }
                _ => return Err(fail("unknown component type")),
            }
            cp += comp_size(ct);
        }
        Ok(())
    }

    pub fn predict(&mut self) -> Result<u32> {
        let n = self.z.header[6] as usize;
        let st = self.st;
        let hmap4 = self.hmap4;
        let c8 = self.c8;
        let mut cp = 7usize;
        for i in 0..n {
            let hd = &self.z.header;
            let arg = |k: usize| hd.get(cp + k).copied().unwrap_or(0) as u32;
            let ct = hd[cp];
            let cr = &mut self.comp[i];
            let hi = self.h[i];
            match ct {
                CONS => {}
                CM => {
                    // The Python code indexes without the mask and raises (bugs.md, B5).
                    cr.cxt = hi ^ hmap4;
                    let k = cr.cxt as usize & (cr.cm.len() - 1);
                    self.p[i] = st.stretch(cr.cm[k] >> 17)?;
                }
                ICM => {
                    if c8 == 1 || (c8 & 0xF0) == 16 {
                        // The Python code does not wrap the sum to 32 bits (bugs.md, B9).
                        cr.c = find(&mut cr.ht, arg(1) + 2, hi.wrapping_add(16 * c8))? as u64;
                    }
                    cr.cxt = cr.ht[cr.c as usize + (hmap4 as usize & 15)] as u32;
                    self.p[i] = st.stretch(cr.cm[cr.cxt as usize] >> 8)?;
                }
                MATCH => {
                    if cr.a == 0 {
                        self.p[i] = 0;
                    } else {
                        // The Python code raises where the index leaves the buffer (bugs.md, B6).
                        let mask = cr.ht.len() - 1;
                        let k = cr.limit.wrapping_sub(cr.b) as usize & mask;
                        cr.c = ((cr.ht[k] >> (7 - cr.cxt)) & 1) as u64;
                        let v = (st.dt2k[cr.a as usize] * (cr.c as i32 * -2 + 1)) & 32767;
                        self.p[i] = st.stretch(v as u32)?;
                    }
                }
                AVG => {
                    let (j, k, wt) = (arg(1) as usize, arg(2) as usize, arg(3) as i32);
                    self.p[i] = (self.p[j] * wt + self.p[k] * (256 - wt)) >> 8;
                }
                MIX2 => {
                    cr.cxt = (hi.wrapping_add(c8 & arg(5)) as u64 & (cr.c - 1)) as u32;
                    let w = cr.a16[cr.cxt as usize] as i64;
                    let (j, k) = (arg(2) as usize, arg(3) as usize);
                    let v = (w * self.p[j] as i64 + (65536 - w) * self.p[k] as i64) >> 16;
                    if !(-2048..2048).contains(&v) {
                        return Err(assertion());
                    }
                    self.p[i] = v as i32;
                }
                MIX => {
                    let m = arg(3) as usize;
                    let j0 = arg(2) as usize;
                    let cxt = hi.wrapping_add(c8 & arg(5)) as u64 & (cr.c - 1);
                    cr.cxt = (cxt as usize * m) as u32;
                    let w = cr.cxt as usize;
                    let mut sum = 0i64;
                    for j in 0..m {
                        sum += ((cr.cm[w + j] as i32 >> 8) as i64) * self.p[j0 + j] as i64;
                    }
                    self.p[i] = clamp2k(sum >> 8);
                }
                ISSE => {
                    if c8 == 1 || (c8 & 0xF0) == 16 {
                        // bugs.md, B9.
                        cr.c = find(&mut cr.ht, arg(1) + 2, hi.wrapping_add(16 * c8))? as u64;
                    }
                    cr.cxt = cr.ht[cr.c as usize + (hmap4 as usize & 15)] as u32;
                    let wt0 = cr.cm[cr.cxt as usize * 2] as i32 as i64;
                    let wt1 = cr.cm[cr.cxt as usize * 2 + 1] as i32 as i64;
                    self.p[i] = clamp2k((wt0 * self.p[arg(2) as usize] as i64 + wt1 * 64) >> 16);
                }
                SSE => {
                    // bugs.md, B5: the Python code indexes without the mask.
                    cr.cxt = hi.wrapping_add(c8).wrapping_mul(32);
                    let mut pq = (self.p[arg(2) as usize] + 992).clamp(0, 1983);
                    let wt = pq & 63;
                    pq >>= 6;
                    cr.cxt = cr.cxt.wrapping_add(pq as u32);
                    let mask = cr.cm.len() - 1;
                    let x0 = (cr.cm[cr.cxt as usize & mask] >> 10) as i64;
                    let x1 = (cr.cm[cr.cxt.wrapping_add(1) as usize & mask] >> 10) as i64;
                    self.p[i] = st.stretch(((x0 * (64 - wt) as i64 + x1 * wt as i64) >> 13) as u32)?;
                    cr.cxt = cr.cxt.wrapping_add((wt >> 5) as u32);
                }
                _ => return Err(fail("component predict not implemented")),
            }
            cp += comp_size(ct);
        }
        if n == 0 {
            return Err(assertion());
        }
        Ok(st.squash(self.p[n - 1])? as u32)
    }

    fn train(st: &Tables, cr: &mut Component, y: u32) {
        let k = cr.cxt as usize & (cr.cm.len() - 1);
        let pn = cr.cm[k];
        let count = pn & 0x3FF;
        let error = y as i64 * 32767 - (pn >> 17) as i64;
        let delta = ((error * st.dt[count as usize] as i64) & -1024) + (count < cr.limit) as i64;
        cr.cm[k] = (pn as i64 + delta) as u32;
    }

    pub fn update(&mut self, y: u32) -> Result<()> {
        let n = self.z.header[6] as usize;
        let st = self.st;
        let hmap4 = self.hmap4;
        let mut cp = 7usize;
        for i in 0..n {
            let hd = &self.z.header;
            let arg = |k: usize| hd.get(cp + k).copied().unwrap_or(0) as u32;
            let ct = hd[cp];
            let pi = self.p[i];
            let cr = &mut self.comp[i];
            match ct {
                CONS | AVG => {}
                CM | SSE => Self::train(st, cr, y),
                ICM => {
                    let k = cr.c as usize + (hmap4 as usize & 15);
                    cr.ht[k] = st.next(cr.ht[k], y);
                    let pn = cr.cm[cr.cxt as usize] as i64;
                    cr.cm[cr.cxt as usize] = (pn + ((y as i64 * 32767 - (pn >> 8)) >> 2)) as u32;
                }
                MATCH => {
                    if cr.c != y as u64 {
                        cr.a = 0;
                    }
                    let lim = cr.limit as usize;
                    cr.ht[lim] = (cr.ht[lim] << 1).wrapping_add(y as u8);
                    cr.cxt += 1;
                    if cr.cxt == 8 {
                        cr.cxt = 0;
                        let mask = cr.ht.len() - 1;
                        cr.limit = ((cr.limit as usize + 1) & mask) as u32;
                        let hi = self.h[i] as usize % cr.cm.len();
                        if cr.a != 0 {
                            cr.a += (cr.a < 255) as u32;
                        } else {
                            // bugs.md, B6: indices are masked like in libzpaq.
                            cr.b = cr.limit.wrapping_sub(cr.cm[hi]);
                            if cr.b as usize & mask != 0 {
                                while cr.a < 255 {
                                    let x = cr.limit.wrapping_sub(cr.a).wrapping_sub(1) as usize & mask;
                                    let z = cr.limit.wrapping_sub(cr.a).wrapping_sub(cr.b).wrapping_sub(1)
                                        as usize
                                        & mask;
                                    if cr.ht[x] != cr.ht[z] {
                                        break;
                                    }
                                    cr.a += 1;
                                }
                            }
                        }
                        cr.cm[hi] = cr.limit;
                    }
                }
                MIX2 => {
                    let err = ((y as i64 * 32767 - st.squash(pi)? as i64) * arg(4) as i64) >> 5;
                    let (j, k) = (arg(2) as usize, arg(3) as usize);
                    let mut w = cr.a16[cr.cxt as usize] as i64;
                    w += (err * (self.p[j] - self.p[k]) as i64 + (1 << 12)) >> 13;
                    cr.a16[cr.cxt as usize] = w.clamp(0, 65535) as u32;
                }
                MIX => {
                    let m = arg(3) as usize;
                    let j0 = arg(2) as usize;
                    let err = ((y as i64 * 32767 - st.squash(pi)? as i64) * arg(4) as i64) >> 4;
                    let w = cr.cxt as usize;
                    for j in 0..m {
                        let old = cr.cm[w + j] as i32 as i64;
                        cr.cm[w + j] = clamp512k(old + ((err * self.p[j0 + j] as i64 + (1 << 12)) >> 13));
                    }
                }
                ISSE => {
                    let err = y as i64 * 32767 - st.squash(pi)? as i64;
                    let w = cr.cxt as usize * 2;
                    let wt0 = cr.cm[w] as i32 as i64;
                    let wt1 = cr.cm[w + 1] as i32 as i64;
                    cr.cm[w] = clamp512k(wt0 + ((err * self.p[arg(2) as usize] as i64 + (1 << 12)) >> 13));
                    cr.cm[w + 1] = clamp512k(wt1 + ((err + 16) >> 5));
                    let k = cr.c as usize + (hmap4 as usize & 15);
                    cr.ht[k] = st.next(cr.cxt as u8, y);
                }
                _ => return Err(fail("unknown component type")),
            }
            cp += comp_size(ct);
        }
        self.c8 = self.c8 * 2 + y;
        if self.c8 >= 256 {
            self.z.run(self.c8 - 256, None)?;
            self.hmap4 = 1;
            self.c8 = 1;
            // The Python code assigns the slice `h[:n] = z.h[:n]`, which shrinks the array when H
            // has fewer than n elements; libzpaq reads H with the mask (bugs.md, B7).
            let mask = self.z.h.len() - 1;
            for i in 0..n {
                self.h[i] = self.z.h[i & mask];
            }
        } else if (16..32).contains(&self.c8) {
            self.hmap4 = ((self.hmap4 & 15) << 5) | (y << 4) | 1;
        } else {
            self.hmap4 = (self.hmap4 & 0x1F0) | (((self.hmap4 & 15) * 2 + y) & 15);
        }
        Ok(())
    }
}

/// The arithmetic decoder.
pub struct Decoder {
    low: u32,
    high: u32,
    curr: u32,
    pub pr: Predictor,
}

impl Decoder {
    pub fn new() -> Result<Decoder> {
        Ok(Decoder { low: 1, high: 0xFFFFFFFF, curr: 0, pr: Predictor::new()? })
    }

    pub fn init(&mut self) -> Result<()> {
        self.pr.init()?;
        if self.pr.is_modeled() {
            (self.low, self.high, self.curr) = (1, 0xFFFFFFFF, 0);
        } else {
            (self.low, self.high, self.curr) = (0, 0, 0);
        }
        Ok(())
    }

    fn decode(&mut self, p: u32, src: &mut Src) -> Result<u32> {
        if !(0 < self.low && self.low < self.high) {
            return Err(assertion());
        }
        if self.curr < self.low || self.high < self.curr {
            return Err(fail("archive corrupted"));
        }
        let mid = self.low + (((self.high - self.low) as u64 * p as u64) >> 16) as u32;
        let rv = self.curr <= mid;
        if rv {
            self.high = mid;
        } else {
            self.low = mid.wrapping_add(1);
        }
        while (self.high ^ self.low) < 0x1000000 {
            self.high = (self.high << 8) | 0xFF;
            self.low <<= 8;
            if self.low == 0 {
                self.low = 1;
            }
            self.curr = (self.curr << 8) | src.u8()? as u32;
        }
        Ok(rv as u32)
    }

    /// The next byte of the segment, or `None` at its end.
    pub fn decompress(&mut self, src: &mut Src) -> Result<Option<u8>> {
        if self.pr.is_modeled() {
            if self.curr == 0 {
                self.curr = src.u32be()?;
            }
            if self.decode(0, src)? != 0 {
                if self.curr != 0 {
                    return Err(fail("decoding end of input"));
                }
                return Ok(None);
            }
            let mut c = 1u32;
            while c < 256 {
                let p = self.pr.predict()? * 2 + 1;
                c = c * 2 + self.decode(p, src)?;
                self.pr.update(c & 1)?;
            }
            Ok(Some((c - 256) as u8))
        } else {
            if self.curr == 0 {
                self.curr = src.u32be()?;
            }
            if self.curr == 0 {
                return Ok(None);
            }
            self.curr -= 1;
            if src.eof() {
                return Ok(None);
            }
            Ok(Some(src.u8()?))
        }
    }
}

/// The post-processor: either passes the data on or runs it through the PCOMP program.
pub struct PostProcessor {
    pub state: u32,
    hsize: usize,
    ph: u8,
    pm: u8,
    pub z: Zpaql,
}

impl PostProcessor {
    pub fn new() -> PostProcessor {
        PostProcessor { state: 0, hsize: 0, ph: 0, pm: 0, z: Zpaql::default() }
    }

    pub fn init(&mut self, h: u8, m: u8) {
        self.state = 0;
        self.hsize = 0;
        self.ph = h;
        self.pm = m;
        self.z.clear();
    }

    pub fn write(&mut self, c: Option<u8>, sink: &mut Sink) -> Result<u32> {
        let s = self.state;
        let Some(c) = c else {
            if s == 5 {
                // The Python code never runs PCOMP at the end of a segment, but the end has to
                // reach the program with A = 2^32-1 (bugs.md, B1).
                self.z.run(0xFFFFFFFF, Some(sink))?;
            } else if s != 1 {
                return Err(fail("Unexpected EOS"));
            }
            return Ok(self.state);
        };
        match s {
            0 => {
                self.state = c as u32 + 1;
                if self.state > 2 {
                    return Err(fail("unknown post processing type"));
                }
                if self.state == 1 {
                    self.z.clear();
                }
            }
            1 => sink.put(c)?,
            2 => {
                self.hsize = c as usize;
                self.state = 3;
            }
            3 => {
                self.hsize += c as usize * 256;
                if self.hsize < 1 {
                    return Err(fail("Empty PCOMP"));
                }
                let z = &mut self.z;
                z.header.resize(self.hsize + 300, 0);
                z.cend = 8;
                z.hbegin = z.cend + 128;
                z.hend = z.hbegin;
                z.header[4] = self.ph;
                z.header[5] = self.pm;
                self.state = 4;
            }
            4 => {
                let z = &mut self.z;
                *z.header.get_mut(z.hend).ok_or_else(index_error)? = c;
                z.hend += 1;
                if z.hend - z.hbegin == self.hsize {
                    self.hsize = z.cend - 2 + z.hend - z.hbegin;
                    if self.hsize >> 8 > 255 {
                        return Err(fail("byte must be in range(0, 256)"));
                    }
                    z.header[0] = (self.hsize & 255) as u8;
                    z.header[1] = (self.hsize >> 8) as u8;
                    z.initp()?;
                    self.state = 5;
                }
            }
            _ => self.z.run(c as u32, Some(sink))?,
        }
        Ok(self.state)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Block,
    Filename,
    Comment,
    Data,
    SegEnd,
}

/// Reads the blocks and segments of a ZPAQ stream.
pub struct Decompressor<'a> {
    pub src: Src<'a>,
    dec: Decoder,
    pp: PostProcessor,
    state: State,
    first_seg: bool,
}

impl<'a> Decompressor<'a> {
    pub fn new(data: &'a [u8]) -> Result<Decompressor<'a>> {
        Ok(Decompressor {
            src: Src::new(data),
            dec: Decoder::new()?,
            pp: PostProcessor::new(),
            state: State::Block,
            first_seg: true,
        })
    }

    fn invalid_state() -> Error {
        fail("invalid state")
    }

    /// Finds the next block and reads its header; `false` at the end of the data.
    pub fn read_block(&mut self) -> Result<bool> {
        if self.state != State::Block {
            return Err(Self::invalid_state());
        }
        let (mut h1, mut h2, mut h3, mut h4) = (0x3D49B113u32, 0x29EB7F93u32, 0x2614BE13u32, 0x3828EB13u32);
        let ip = &mut self.src;
        while !ip.eof() {
            let c = ip.u8()? as u32;
            h1 = h1.wrapping_mul(12).wrapping_add(c);
            h2 = h2.wrapping_mul(20).wrapping_add(c);
            h3 = h3.wrapping_mul(28).wrapping_add(c);
            h4 = h4.wrapping_mul(44).wrapping_add(c);
            if h1 == 0xB16B88F1 && h2 == 0xFF5376F1 && h3 == 0x72AC5BF1 && h4 == 0x2F909AF1 {
                break;
            }
        }
        if ip.eof() {
            return Ok(false);
        }
        let level = ip.u8()?;
        if level != 1 && level != 2 {
            return Err(fail("unsupported ZPAQ level"));
        }
        if ip.u8()? != 1 {
            return Err(fail("unsupported ZPAQ type"));
        }
        let z = &mut self.dec.pr.z;
        z.read(ip)?;
        if level == 1 && z.header.len() > 6 && z.header[6] == 0 {
            return Err(fail("ZPAQ level 1 requires at least 1 component"));
        }
        self.state = State::Filename;
        self.first_seg = true;
        Ok(true)
    }

    /// The name of the next segment, or `None` at the end of the block.
    pub fn read_filename(&mut self) -> Result<Option<String>> {
        if self.state != State::Filename {
            return Err(Self::invalid_state());
        }
        match self.src.u8()? {
            1 => {
                self.state = State::Comment;
                Ok(Some(self.src.c_string()?))
            }
            0xFF => {
                self.state = State::Block;
                Ok(None)
            }
            _ => Err(fail("missing segment or end of block")),
        }
    }

    pub fn read_comment(&mut self) -> Result<Option<String>> {
        if self.state == State::Block {
            return Ok(None);
        }
        if self.state != State::Comment {
            return Err(Self::invalid_state());
        }
        let comment = self.src.c_string()?;
        if self.src.u8()? != 0 {
            return Err(fail("missing reserved byte"));
        }
        self.state = State::Data;
        Ok(Some(comment))
    }

    /// Decompresses the data of the current segment into the sink.
    pub fn decompress_data(&mut self, sink: &mut Sink) -> Result<()> {
        if self.state != State::Data {
            return Err(Self::invalid_state());
        }
        if self.first_seg {
            self.dec.init()?;
            let (ph, pm) = (self.dec.pr.z.header[4], self.dec.pr.z.header[5]);
            self.pp.init(ph, pm);
            self.first_seg = false;
        }
        while self.pp.state & 3 != 1 {
            let c = self.dec.decompress(&mut self.src)?;
            self.pp.write(c, sink)?;
        }
        loop {
            let c = self.dec.decompress(&mut self.src)?;
            self.pp.write(c, sink)?;
            if c.is_none() {
                self.state = State::SegEnd;
                return Ok(());
            }
        }
    }

    /// The SHA-1 checksum at the end of the segment, if there is one.
    pub fn read_segment_end(&mut self) -> Result<Option<Vec<u8>>> {
        if self.state != State::SegEnd {
            return Err(Self::invalid_state());
        }
        let checksum = match self.src.u8()? {
            254 => None,
            253 => Some(self.src.read(20).to_vec()),
            _ => return Err(fail("missing end of segment marker")),
        };
        self.state = State::Filename;
        Ok(checksum)
    }
}
