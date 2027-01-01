//! Stream ciphers: RC4 and its modified variant, HC-128, HC-256, ISAAC, Rabbit, SEAL and
//! Sosemanuk.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use num_traits::ToPrimitive;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

use super::core::{check_key_size, int_or, opt_bytes, KeySizes};
use super::stream::{Source, StreamSpec};

/// RC4 encryption and decryption.
#[derive(Default)]
pub struct Rc4;

impl Rc4 {
    fn crypt(&self, data: &Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let key = args.bytes("key")?;
        if key.is_empty() || key.len() > 256 {
            return Err(Error::Value(format!("Incorrect ARC4 key length ({} bytes)", key.len())));
        }
        let drop = int_or(args, "discard", 0)?.to_usize().unwrap_or(0);
        let mut s: Vec<u8> = (0..=255).collect();
        let mut j = 0u8;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, j as usize);
        }
        let (mut i, mut j) = (0u8, 0u8);
        let mut next = move || {
            i = i.wrapping_add(1);
            j = j.wrapping_add(s[i as usize]);
            s.swap(i as usize, j as usize);
            s[s[i as usize].wrapping_add(s[j as usize]) as usize]
        };
        for _ in 0..drop {
            next();
        }
        out.emit(data.data.iter().map(|b| b ^ next()).collect::<Vec<u8>>());
        Ok(())
    }
}

impl Unit for Rc4 {
    fn handles(&self, _data: &[u8]) -> Option<bool> {
        Some(true)
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        check_key_size("rc4", args.bytes("key")?.len(), &KeySizes::Range(1, 257))?;
        self.crypt(data, args, out)
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        self.crypt(data, args, out)
    }
}

/// A small evaluator for the `--body` expression of `rc4mod`: integer arithmetic over the table
/// `T` and the indices `A` and `B`, where the result of every operation that can leave the
/// table range is reduced by the table size, as `PythonExpression(..., modulus=size)` does.
mod body {
    use crate::error::{Error, Result};

    #[derive(Debug, Clone)]
    pub enum Node {
        Num(i128),
        T,
        A,
        B,
        Index(Box<Node>, Box<Node>),
        Unary(char, Box<Node>),
        Binary(&'static str, Box<Node>, Box<Node>),
    }

    struct Parser<'a> {
        text: &'a [u8],
        pos: usize,
    }

    fn syntax(message: &str) -> Error {
        Error::Syntax(format!("The provided expression could not be parsed: {}", message))
    }

    const LEVELS: [&[&str]; 6] = [&["|"], &["^", "@"], &["&"], &["<<", ">>"], &["+", "-"], &["*", "//", "%"]];

    impl<'a> Parser<'a> {
        fn skip(&mut self) {
            while self.pos < self.text.len() && self.text[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
        }

        fn eat(&mut self, token: &str) -> bool {
            self.skip();
            let t = token.as_bytes();
            if !self.text[self.pos..].starts_with(t) {
                return false;
            }
            let rest = &self.text[self.pos + t.len()..];
            // do not mistake `**`, `//`, `<<` and `>>` for their one character prefixes
            if (token == "*" && rest.starts_with(b"*")) || (token == "/" && rest.starts_with(b"/")) {
                return false;
            }
            self.pos += t.len();
            true
        }

        fn level(&mut self, depth: usize) -> Result<Node> {
            if depth == LEVELS.len() {
                return self.unary();
            }
            let mut node = self.level(depth + 1)?;
            'outer: loop {
                for op in LEVELS[depth] {
                    if self.eat(op) {
                        let right = self.level(depth + 1)?;
                        let op = if *op == "@" { "^" } else { op };
                        node = Node::Binary(op, Box::new(node), Box::new(right));
                        continue 'outer;
                    }
                }
                return Ok(node);
            }
        }

        fn unary(&mut self) -> Result<Node> {
            for op in ['-', '+', '~'] {
                if self.eat(&op.to_string()) {
                    return Ok(Node::Unary(op, Box::new(self.unary()?)));
                }
            }
            self.power()
        }

        fn power(&mut self) -> Result<Node> {
            let base = self.postfix()?;
            if self.eat("**") {
                let exponent = self.unary()?;
                return Ok(Node::Binary("**", Box::new(base), Box::new(exponent)));
            }
            Ok(base)
        }

        fn postfix(&mut self) -> Result<Node> {
            let mut node = self.atom()?;
            while self.eat("[") {
                let index = self.level(0)?;
                if !self.eat("]") {
                    return Err(syntax("expected ]"));
                }
                node = Node::Index(Box::new(node), Box::new(index));
            }
            Ok(node)
        }

        fn atom(&mut self) -> Result<Node> {
            self.skip();
            if self.eat("(") {
                let node = self.level(0)?;
                if !self.eat(")") {
                    return Err(syntax("expected )"));
                }
                return Ok(node);
            }
            let start = self.pos;
            while self.pos < self.text.len() && (self.text[self.pos].is_ascii_alphanumeric() || self.text[self.pos] == b'_') {
                self.pos += 1;
            }
            let word = std::str::from_utf8(&self.text[start..self.pos]).unwrap_or("");
            match word {
                "T" => Ok(Node::T),
                "A" => Ok(Node::A),
                "B" => Ok(Node::B),
                "" => Err(syntax("unexpected token")),
                _ => {
                    let clean = word.replace('_', "").to_ascii_lowercase();
                    let parsed = if let Some(hex) = clean.strip_prefix("0x") {
                        i128::from_str_radix(hex, 16)
                    } else if let Some(bin) = clean.strip_prefix("0b") {
                        i128::from_str_radix(bin, 2)
                    } else if let Some(oct) = clean.strip_prefix("0o") {
                        i128::from_str_radix(oct, 8)
                    } else {
                        clean.parse::<i128>()
                    };
                    parsed.map(Node::Num).map_err(|_| Error::VariableMissing(format!("the following variable names are unknown: {}", word)))
                }
            }
        }
    }

    pub fn parse(text: &str) -> Result<Node> {
        let mut parser = Parser { text: text.trim().as_bytes(), pos: 0 };
        let node = parser.level(0)?;
        parser.skip();
        if parser.pos != parser.text.len() {
            return Err(syntax("unexpected trailing input"));
        }
        Ok(node)
    }

    fn overflow() -> Error {
        Error::Overflow("the value of the expression is too large".into())
    }

    pub fn eval(node: &Node, table: &[u8], a: i128, b: i128, modulus: i128) -> Result<i128> {
        let reduce = |v: i128| v.rem_euclid(modulus);
        Ok(match node {
            Node::Num(n) => *n,
            Node::A => a,
            Node::B => b,
            Node::T => return Err(Error::Type("unsupported operand type(s): 'bytearray' and 'int'".into())),
            Node::Index(base, index) => {
                if !matches!(**base, Node::T) {
                    return Err(Error::Type("'int' object is not subscriptable".into()));
                }
                let mut k = eval(index, table, a, b, modulus)?;
                if k < 0 {
                    k += table.len() as i128;
                }
                if k < 0 || k >= table.len() as i128 {
                    return Err(Error::Index("bytearray index out of range".into()));
                }
                table[k as usize] as i128
            }
            Node::Unary(op, inner) => {
                let v = eval(inner, table, a, b, modulus)?;
                reduce(match op {
                    '-' => v.checked_neg().ok_or_else(overflow)?,
                    '~' => !v,
                    _ => v,
                })
            }
            Node::Binary(op, left, right) => {
                let x = eval(left, table, a, b, modulus)?;
                let y = eval(right, table, a, b, modulus)?;
                match *op {
                    "+" => reduce(x.checked_add(y).ok_or_else(overflow)?),
                    "-" => reduce(x.checked_sub(y).ok_or_else(overflow)?),
                    "*" => reduce(x.checked_mul(y).ok_or_else(overflow)?),
                    "<<" => {
                        if y < 0 {
                            return Err(Error::Value("negative shift count".into()));
                        }
                        if y > 100 || (x != 0 && x.unsigned_abs().leading_zeros() as i128 <= y + 1) {
                            return Err(overflow());
                        }
                        reduce(x << y)
                    }
                    "**" => {
                        if y < 0 {
                            return Err(Error::Type("unsupported operand type(s) for %: 'float' and 'int'".into()));
                        }
                        let mut result: i128 = 1 % modulus;
                        let mut base = x.rem_euclid(modulus);
                        let mut e = y;
                        while e > 0 {
                            if e & 1 == 1 {
                                result = result.checked_mul(base).ok_or_else(overflow)? % modulus;
                            }
                            base = base.checked_mul(base).ok_or_else(overflow)? % modulus;
                            e >>= 1;
                        }
                        result
                    }
                    ">>" => {
                        if y < 0 {
                            return Err(Error::Value("negative shift count".into()));
                        }
                        if y > 126 {
                            if x < 0 {
                                -1
                            } else {
                                0
                            }
                        } else {
                            x >> y
                        }
                    }
                    "|" => x | y,
                    "^" => x ^ y,
                    "&" => x & y,
                    "//" | "%" => {
                        if y == 0 {
                            return Err(Error::ZeroDivision("integer division or modulo by zero".into()));
                        }
                        let q = x.div_euclid(y);
                        let r = x.rem_euclid(y);
                        // Python rounds the quotient down and gives the remainder the sign of
                        // the divisor.
                        let (q, r) = if y < 0 && r != 0 { (q - 1, r + y) } else { (q, r) };
                        if *op == "%" {
                            r
                        } else {
                            q
                        }
                    }
                    _ => return Err(Error::Value("unsupported operator".into())),
                }
            }
        })
    }
}

/// A modified version of the RC4 stream cipher.
#[derive(Default)]
pub struct Rc4Mod;

impl StreamSpec for Rc4Mod {
    const NAME: &'static str = "rc4mod";

    fn keystream(&self, args: &Args) -> Result<Source> {
        let size = int_or(args, "size", 0x100)?.to_usize().ok_or_else(|| Error::Value("invalid table size".into()))?;
        let step = int_or(args, "step", 1)?.to_usize().ok_or_else(|| Error::Value("invalid step".into()))?;
        let text = args.opt_str("body")?.unwrap_or("T[T[A]+T[B]]").to_string();
        let expression = body::parse(&text)?;
        let plain = text.replace(' ', "") == "T[T[A]+T[B]]";
        let key = args.bytes("key")?.to_vec();
        if size == 0 {
            return Err(Error::ZeroDivision("integer modulo by zero".into()));
        }
        let range = size.max(0x100);
        let mut table: Vec<u8> = (0..range).map(|k| (k & 0xFF) as u8).collect();
        let mut b = 0usize;
        if !key.is_empty() {
            for a in 0..range {
                let t = table[a];
                b = (b + key[a % key.len()] as usize + t as usize) % size;
                table[a] = table[b];
                table[b] = t;
            }
        }
        let (mut a, mut b) = (0usize, 0usize);
        // An expression given by the user can fail, and it must not do so before the byte that
        // it fails for is needed.
        let batch = if plain { 256 } else { 1 };
        Ok(Source::new(move |out| {
            for _ in 0..batch {
                a = (a + step) % size;
                let t = table[a];
                b = (b + t as usize) % size;
                table[a] = table[b];
                table[b] = t;
                let value = if plain {
                    table[(table[a] as usize + table[b] as usize) % size] as i128
                } else {
                    body::eval(&expression, &table, a as i128, b as i128, size as i128)?
                };
                if !(0..256).contains(&value) {
                    return Err(Error::Overflow(format!("Python integer {} out of bounds for uint8", value)));
                }
                out.push(value as u8);
            }
            Ok(())
        }))
    }
}

/// HC-128 encryption and decryption.
#[derive(Default)]
pub struct Hc128;

impl StreamSpec for Hc128 {
    const NAME: &'static str = "hc128";
    const EAGER: bool = true;

    fn key_sizes(&self) -> Option<KeySizes> {
        Some(KeySizes::List(&[32]))
    }

    fn keystream(&self, args: &Args) -> Result<Source> {
        let key = args.bytes("key")?;
        if key.len() < 32 {
            return Err(Error::Index("index out of range".into()));
        }
        let word = |i: usize| u32::from_le_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
        let mut w = vec![0u32; 0x500];
        for i in 0..4 {
            w[i] = word(i);
            w[i + 4] = word(i);
        }
        for i in 4..8 {
            w[i + 4] = word(i);
            w[i + 8] = word(i);
        }
        for i in 16..1280 {
            let f2 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            let f1 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            w[i] = f1.wrapping_add(f2).wrapping_add(w[i - 7]).wrapping_add(w[i - 16]).wrapping_add(i as u32);
        }
        let mut p: Vec<u32> = w[0x100..0x300].to_vec();
        let mut q: Vec<u32> = w[0x300..0x500].to_vec();
        let at = |i: usize, d: usize| (i + 512 - d) & 511;
        for i in 0..512 {
            let g1 = (p[at(i, 3)].rotate_right(10) ^ p[at(i, 511)].rotate_right(23)).wrapping_add(p[at(i, 10)].rotate_right(8));
            let x = p[at(i, 12)];
            let h1 = q[(x & 0xFF) as usize].wrapping_add(q[256 + ((x >> 16) & 0xFF) as usize]);
            p[i] = p[i].wrapping_add(g1) ^ h1;
        }
        for i in 0..512 {
            let g2 = (q[at(i, 3)].rotate_left(10) ^ q[at(i, 511)].rotate_left(23)).wrapping_add(q[at(i, 10)].rotate_left(8));
            let x = q[at(i, 12)];
            let h2 = p[(x & 0xFF) as usize].wrapping_add(p[256 + ((x >> 16) & 0xFF) as usize]);
            q[i] = q[i].wrapping_add(g2) ^ h2;
        }
        // One word is computed for each call, so that the tables are exactly as far as the key
        // stream was used. A new iteration starts at the first table entry again.
        let position = Rc::new(Cell::new(0usize));
        let restart = position.clone();
        Ok(Source::new(move |out| {
            let j = position.get();
            position.set((j + 1) % 1024);
            {
                let si = if j < 512 {
                    let i = j;
                    let g1 = (p[at(i, 3)].rotate_right(10) ^ p[at(i, 511)].rotate_right(23))
                        .wrapping_add(p[at(i, 10)].rotate_right(8));
                    p[i] = p[i].wrapping_add(g1);
                    let x = p[at(i, 12)];
                    let h1 = q[(x & 0xFF) as usize].wrapping_add(q[256 + ((x >> 16) & 0xFF) as usize]);
                    p[i] ^ h1
                } else {
                    let i = j % 512;
                    let g2 = (q[at(i, 3)].rotate_left(10) ^ q[at(i, 511)].rotate_left(23))
                        .wrapping_add(q[at(i, 10)].rotate_left(8));
                    q[i] = q[i].wrapping_add(g2);
                    let x = q[at(i, 12)];
                    let h2 = p[(x & 0xFF) as usize].wrapping_add(p[256 + ((x >> 16) & 0xFF) as usize]);
                    q[i] ^ h2
                };
                out.extend_from_slice(&si.to_le_bytes());
            }
            Ok(())
        })
        .with_restart(move || restart.set(0)))
    }
}

/// HC-256 encryption and decryption.
#[derive(Default)]
pub struct Hc256;

struct Hc256State {
    p: Vec<u32>,
    q: Vec<u32>,
    c: usize,
}

impl Hc256State {
    fn next(&mut self) -> u32 {
        let k = self.c & 0x3FF;
        let a = k.wrapping_sub(0x3) & 0x3FF;
        let b = k.wrapping_sub(0xA) & 0x3FF;
        let c = k.wrapping_sub(0xC) & 0x3FF;
        let d = (k + 1) & 0x3FF;
        let (p, q) = if self.c >= 0x400 { (&mut self.q, &self.p) } else { (&mut self.p, &self.q) };
        let prot = p[a].rotate_right(10) ^ p[d].rotate_right(23);
        let qpos = ((p[a] ^ p[d]) & 0x3FF) as usize;
        p[k] = p[k].wrapping_add(p[b]).wrapping_add(prot).wrapping_add(q[qpos]);
        self.c = (self.c + 1) & 0x7FF;
        let u = p[c];
        let h = q[(u & 0xFF) as usize]
            .wrapping_add(q[0x100 + ((u >> 8) & 0xFF) as usize])
            .wrapping_add(q[0x200 + ((u >> 16) & 0xFF) as usize])
            .wrapping_add(q[0x300 + ((u >> 24) & 0xFF) as usize]);
        h ^ p[k]
    }
}

impl StreamSpec for Hc256 {
    const NAME: &'static str = "hc256";

    fn key_sizes(&self) -> Option<KeySizes> {
        Some(KeySizes::List(&[32]))
    }

    fn keystream(&self, args: &Args) -> Result<Source> {
        let key = args.bytes("key")?;
        let iv = opt_bytes(args, "iv");
        if key.len() != 0x20 {
            return Err(Error::Value("invalid key length".into()));
        }
        if iv.len() != 0x20 {
            return Err(Error::Value("invalid iv length".into()));
        }
        let mut w = vec![0u32; 0xA00];
        for (k, c) in key.chunks(4).chain(iv.chunks(4)).enumerate() {
            w[k] = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        }
        for k in 0x10..0xA00 {
            let x = w[k - 2];
            let a = x.rotate_right(0x11) ^ x.rotate_right(0x13) ^ (x >> 0xA);
            let y = w[k - 0xF];
            let b = y.rotate_right(0x07) ^ y.rotate_right(0x12) ^ (y >> 0x3);
            w[k] = a.wrapping_add(w[k - 7]).wrapping_add(b).wrapping_add(w[k - 16]).wrapping_add(k as u32);
        }
        let mut state = Hc256State { p: w[0x200..0x600].to_vec(), q: w[0x600..0xA00].to_vec(), c: 0 };
        for _ in 0..0x1000 {
            state.next();
        }
        Ok(Source::new(move |out| {
            for _ in 0..256 {
                out.extend_from_slice(&state.next().to_le_bytes());
            }
            Ok(())
        }))
    }
}

/// The ISAAC cipher.
#[derive(Default)]
pub struct Isaac;

fn isaac_mix(s: &mut [u32; 8]) {
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *s;
    a ^= b << 0x0B;
    d = d.wrapping_add(a);
    b = b.wrapping_add(c);
    b ^= c >> 0x02;
    e = e.wrapping_add(b);
    c = c.wrapping_add(d);
    c ^= d << 0x08;
    f = f.wrapping_add(c);
    d = d.wrapping_add(e);
    d ^= e >> 0x10;
    g = g.wrapping_add(d);
    e = e.wrapping_add(f);
    e ^= f << 0x0A;
    h = h.wrapping_add(e);
    f = f.wrapping_add(g);
    f ^= g >> 0x04;
    a = a.wrapping_add(f);
    g = g.wrapping_add(h);
    g ^= h << 0x08;
    b = b.wrapping_add(g);
    h = h.wrapping_add(a);
    h ^= a >> 0x09;
    c = c.wrapping_add(h);
    a = a.wrapping_add(b);
    *s = [a, b, c, d, e, f, g, h];
}

impl StreamSpec for Isaac {
    const NAME: &'static str = "isaac";

    fn keystream(&self, args: &Args) -> Result<Source> {
        let key = args.bytes("key")?;
        if key.len() > 0x400 {
            return Err(Error::Value("negative count".into()));
        }
        let mut padded = key.to_vec();
        padded.resize(0x400, 0);
        let mut k: Vec<u32> = padded.chunks(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
        let mut s = [0x9E3779B9u32; 8];
        let mut t = vec![0u32; 0x100];
        for _ in 0..4 {
            isaac_mix(&mut s);
        }
        for i in (0..0x100).step_by(8) {
            for (j, x) in s.iter_mut().enumerate() {
                *x = x.wrapping_add(k[i + j]);
            }
            isaac_mix(&mut s);
            t[i..i + 8].copy_from_slice(&s);
        }
        for i in (0..0x100).step_by(8) {
            for (j, x) in s.iter_mut().enumerate() {
                *x = x.wrapping_add(t[i + j]);
            }
            isaac_mix(&mut s);
            t[i..i + 8].copy_from_slice(&s);
        }
        let (mut a, mut b, mut c) = (0u32, 0u32, 0u32);
        Ok(Source::new(move |out| {
            c = c.wrapping_add(1);
            b = b.wrapping_add(c);
            for i in 0..0x100usize {
                let x = t[i];
                a ^= match i % 4 {
                    0 => a << 0x0D,
                    1 => a >> 0x06,
                    2 => a << 0x02,
                    _ => a >> 0x10,
                };
                a = a.wrapping_add(t[i ^ 0x80]);
                let y = t[((x / 4) & 0xFF) as usize].wrapping_add(a).wrapping_add(b);
                t[i] = y;
                b = x.wrapping_add(t[((y / 1024) & 0xFF) as usize]);
                k[255 - i] = b;
            }
            for word in &k {
                out.extend_from_slice(&word.to_be_bytes());
            }
            Ok(())
        }))
    }
}

/// RABBIT encryption and decryption.
#[derive(Default)]
pub struct Rabbit;

struct RabbitState {
    c: [u32; 8],
    x: [u32; 8],
    b: u64,
}

impl RabbitState {
    fn hop(&mut self) {
        const COUNTER: [u64; 3] = [0x4D34D34D, 0xD34D34D3, 0x34D34D34];
        for k in 0..8 {
            self.b += self.c[k] as u64 + COUNTER[k % 3];
            self.c[k] = self.b as u32;
            self.b >>= 32;
        }
        let mut g = [0u32; 8];
        for k in 0..8 {
            let t = (self.x[k].wrapping_add(self.c[k]) as u64).pow(2);
            g[k] = (t ^ (t >> 32)) as u32;
        }
        let mut x = g;
        for j in 0..8 {
            if j % 2 == 1 {
                x[(j + 1) & 7] = x[(j + 1) & 7].wrapping_add(g[j].rotate_left(16));
                x[(j + 2) & 7] = x[(j + 2) & 7].wrapping_add(g[j]);
            } else {
                x[(j + 1) & 7] = x[(j + 1) & 7].wrapping_add(g[j].rotate_left(8));
                x[(j + 2) & 7] = x[(j + 2) & 7].wrapping_add(g[j].rotate_left(16));
            }
        }
        self.x = x;
    }

    fn hop4(&mut self) {
        for _ in 0..4 {
            self.hop();
        }
    }
}

impl StreamSpec for Rabbit {
    const NAME: &'static str = "rabbit";
    const EAGER: bool = true;

    fn key_sizes(&self) -> Option<KeySizes> {
        Some(KeySizes::List(&[16]))
    }

    fn keystream(&self, args: &Args) -> Result<Source> {
        let iv = opt_bytes(args, "iv");
        if !iv.is_empty() && iv.len() != 8 {
            return Err(Error::Value("The IV length must be exactly 8 bytes.".into()));
        }
        let key = args.bytes("key")?;
        if key.len() != 16 {
            return Err(Error::Value("unpack requires a buffer of 16 bytes".into()));
        }
        let k: Vec<u32> = key.chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]]) as u32).collect();
        let mut state = RabbitState { c: [0; 8], x: [0; 8], b: 0 };
        for j in 0..8 {
            let (v1, v2, w1, w2) = (k[j & 7], k[(j + 1) & 7], k[(j + 4) & 7], k[(j + 5) & 7]);
            if j % 2 == 0 {
                state.c[j] = (w1 << 16) | w2;
                state.x[j] = (v2 << 16) | v1;
            } else {
                state.c[j] = (v1 << 16) | v2;
                state.x[j] = (w2 << 16) | w1;
            }
        }
        state.hop4();
        for j in 0..8 {
            state.c[j] ^= state.x[(j + 4) & 7];
        }
        if !iv.is_empty() {
            let i0 = u32::from_le_bytes([iv[0], iv[1], iv[2], iv[3]]);
            let i2 = u32::from_le_bytes([iv[4], iv[5], iv[6], iv[7]]);
            let i1 = (i0 >> 16) | (i2 & 0xFFFF0000);
            let i3 = (i2 << 16) | (i0 & 0x0000FFFF);
            let v = [i0, i1, i2, i3];
            for j in 0..8 {
                state.c[j] ^= v[j % 4];
            }
            state.hop4();
        }
        Ok(Source::new(move |out| {
            state.hop();
            let x = &state.x;
            for (a, b) in [(0, 5), (3, 0), (2, 7), (5, 2), (4, 1), (7, 4), (6, 3), (1, 6)] {
                let s = ((x[a] & 0xFFFF) ^ (x[b] >> 16)) as u16;
                out.extend_from_slice(&s.to_le_bytes());
            }
            Ok(())
        })
        // A new iteration only loses the rest of the current block of 16 bytes.
        .with_restart(|| ()))
    }
}

/// SEAL encryption and decryption.
#[derive(Default)]
pub struct Seal;

fn seal_gamma(h: &[u32; 5], index: u32) -> [u32; 5] {
    let mut w = [0u32; 80];
    w[0] = index;
    for t in 16..80 {
        w[t] = (w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]).rotate_left(1);
    }
    let [mut a, mut b, mut c, mut d, mut e] = *h;
    for (t, word) in w.iter().enumerate() {
        let (k, f) = if t < 20 {
            (0x5A827999u32, d ^ (b & (c ^ d)))
        } else if t < 40 {
            (0x6ED9EBA1, b ^ c ^ d)
        } else if t < 60 {
            (0x8F1BBCDC, (b & c) | (b & d) | (c & d))
        } else {
            (0xCA62C1D6, b ^ c ^ d)
        };
        let next = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(*word).wrapping_add(k);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = next;
    }
    [h[0].wrapping_add(a), h[1].wrapping_add(b), h[2].wrapping_add(c), h[3].wrapping_add(d), h[4].wrapping_add(e)]
}

/// The `rotr9` of the reference, which drops the four highest bits of the rotated value.
fn seal_rotr9(n: u32) -> u32 {
    // PYTHON_BUGS.md: the mask 0xFFFFFFF has only 28 bits.
    ((n & 0x0FFF_FFFF) >> 9) | (n << 23)
}

/// A block of 64 rounds that the cipher is in the middle of.
struct SealBlock {
    a: u32,
    b: u32,
    c: u32,
    d: u32,
    n: [u32; 4],
    /// The index of the next round, or of the last one while its end is still `pending`.
    i: usize,
    pending: bool,
}

struct SealRun {
    inside: usize,
    outside: u64,
    block: Option<SealBlock>,
}

impl StreamSpec for Seal {
    const NAME: &'static str = "seal";
    const EAGER: bool = true;

    fn key_sizes(&self) -> Option<KeySizes> {
        Some(KeySizes::List(&[20]))
    }

    fn keystream(&self, args: &Args) -> Result<Source> {
        let key = args.bytes("key")?;
        if key.len() != 20 {
            return Err(Error::Value("unpack requires a buffer of 20 bytes".into()));
        }
        let mut h = [0u32; 5];
        for (k, c) in key.chunks(4).enumerate() {
            h[k] = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
        }
        let gamma = |i: u32| seal_gamma(&h, i / 5)[(i % 5) as usize];
        let t: Vec<u32> = (0..512).map(gamma).collect();
        let s: Vec<u32> = (0..256).map(|i| gamma(i + 0x1000)).collect();
        let r: Vec<u32> = (0..16).map(|i| gamma(i + 0x2000)).collect();
        // Each call computes one round of 16 bytes, so that the counters are exactly as far as
        // the key stream was used: the reference only advances them when the byte after a
        // block of 1024 bytes is asked for, and a new iteration starts its block again.
        let run = Rc::new(RefCell::new(SealRun { inside: 0, outside: 0, block: None }));
        let restart = run.clone();
        Ok(Source::new(move |out| {
            let mut guard = run.borrow_mut();
            let run = &mut *guard;
            let tab = |p: u32| t[(p >> 2) as usize];
            // Finish the round that the generator of the reference is suspended in.
            let mut finished = false;
            if let Some(block) = run.block.as_mut() {
                if block.pending {
                    let [w, x, y, z] = block.n;
                    if block.i & 1 == 1 {
                        block.a = block.a.wrapping_add(y);
                        block.b = block.b.wrapping_add(z);
                        block.c ^= y;
                        block.d ^= z;
                    } else {
                        block.a = block.a.wrapping_add(w);
                        block.b = block.b.wrapping_add(x);
                        block.c ^= w;
                        block.d ^= x;
                    }
                    block.i += 1;
                    block.pending = false;
                }
                finished = block.i == 64;
            }
            if finished {
                run.block = None;
                run.inside = (run.inside + 1) % 4;
                if run.inside == 0 {
                    run.outside += 1;
                }
            }
            if run.block.is_none() {
                let (inside, outside) = (run.inside, run.outside);
                // PYTHON_BUGS.md: the arguments of rotr32 are swapped, so the constants 8, 16 and
                // 24 are rotated by the counter instead of the counter by them.
                if outside > 32 {
                    return Err(Error::Value("negative shift count".into()));
                }
                let swapped =
                    |x: u64| -> u32 { ((((x << (32 - outside)) & 0xFFFF_FFFF) | (x >> outside)) & 0xFFFF_FFFF) as u32 };
                let mut a = (outside as u32) ^ r[4 * inside];
                let mut b = swapped(0x08) ^ r[4 * inside + 1];
                let mut c = swapped(0x10) ^ r[4 * inside + 2];
                let mut d = swapped(0x18) ^ r[4 * inside + 3];
                macro_rules! warp {
                () => {
                    let p = a & 0x7FC;
                    b = b.wrapping_add(tab(p));
                    a = seal_rotr9(a);
                    let p = b & 0x7FC;
                    c = c.wrapping_add(tab(p));
                    b = seal_rotr9(b);
                    let p = c & 0x7FC;
                    d = d.wrapping_add(tab(p));
                    c = seal_rotr9(c);
                    let p = d & 0x7FC;
                    a = a.wrapping_add(tab(p));
                    d = seal_rotr9(d);
                };
            }
                warp!();
                warp!();
                let (w, x, y, z) = (d, b, a, c);
                warp!();
                run.block = Some(SealBlock { a, b, c, d, n: [w, x, y, z], i: 0, pending: false });
            }
            let Some(block) = run.block.as_mut() else { return Ok(()) };
            let i = block.i;
            let (mut a, mut b, mut c, mut d) = (block.a, block.b, block.c, block.d);
            {
                let mut p = a & 0x7FC;
                a = seal_rotr9(a);
                b = b.wrapping_add(tab(p));
                b ^= a;

                let mut q = b & 0x7FC;
                b = seal_rotr9(b);
                c ^= tab(q);
                c = c.wrapping_add(b);

                p = p.wrapping_add(c) & 0x7FC;
                c = seal_rotr9(c);
                d = d.wrapping_add(tab(p));
                d ^= c;

                q = q.wrapping_add(d) & 0x7FC;
                d = seal_rotr9(d);
                a ^= tab(q);
                a = a.wrapping_add(d);

                p = p.wrapping_add(a) & 0x7FC;
                b ^= tab(p);
                a = seal_rotr9(a);

                q = q.wrapping_add(b) & 0x7FC;
                c = c.wrapping_add(tab(q));
                b = seal_rotr9(b);

                p = p.wrapping_add(c) & 0x7FC;
                d ^= tab(p);
                c = seal_rotr9(c);

                q = q.wrapping_add(d) & 0x7FC;
                d = seal_rotr9(d);
                a = a.wrapping_add(tab(q));

                out.extend_from_slice(&b.wrapping_add(s[4 * i]).to_le_bytes());
                out.extend_from_slice(&(c ^ s[4 * i + 1]).to_le_bytes());
                out.extend_from_slice(&d.wrapping_add(s[4 * i + 2]).to_le_bytes());
                out.extend_from_slice(&(a ^ s[4 * i + 3]).to_le_bytes());
            }
            (block.a, block.b, block.c, block.d) = (a, b, c, d);
            block.pending = true;
            Ok(())
        })
        .with_restart(move || restart.borrow_mut().block = None))
    }
}

/// Sosemanuk encryption and decryption.
#[derive(Default)]
pub struct Sosemanuk;

const SERPENT_SBOXES: [[u8; 16]; 8] = [
    [3, 8, 15, 1, 10, 6, 5, 11, 14, 13, 4, 2, 7, 0, 9, 12],
    [15, 12, 2, 7, 9, 0, 5, 10, 1, 11, 14, 8, 6, 13, 3, 4],
    [8, 6, 7, 9, 3, 12, 10, 15, 13, 1, 14, 4, 0, 11, 5, 2],
    [0, 15, 11, 8, 12, 9, 6, 3, 13, 1, 2, 4, 10, 7, 5, 14],
    [1, 15, 8, 3, 12, 0, 11, 6, 2, 5, 4, 10, 9, 14, 7, 13],
    [15, 5, 2, 11, 4, 10, 9, 12, 0, 3, 14, 8, 13, 6, 7, 1],
    [7, 2, 12, 5, 8, 4, 6, 11, 14, 9, 1, 15, 13, 3, 10, 0],
    [1, 13, 15, 0, 14, 8, 2, 11, 7, 4, 12, 10, 9, 3, 5, 6],
];

/// Applies a Serpent S-box to four words in bit slice mode.
pub fn serpent_sbox(table: &[u8; 16], x: [u32; 4]) -> [u32; 4] {
    let mut y = [0u32; 4];
    for bit in 0..32 {
        let index = ((x[0] >> bit) & 1) | (((x[1] >> bit) & 1) << 1) | (((x[2] >> bit) & 1) << 2) | (((x[3] >> bit) & 1) << 3);
        let value = table[index as usize] as u32;
        for (k, word) in y.iter_mut().enumerate() {
            *word |= ((value >> k) & 1) << bit;
        }
    }
    y
}

pub fn serpent_linear(x: &mut [u32; 4]) {
    x[0] = x[0].rotate_left(13);
    x[2] = x[2].rotate_left(3);
    x[1] ^= x[0] ^ x[2];
    x[3] ^= x[2] ^ (x[0] << 3);
    x[1] = x[1].rotate_left(1);
    x[3] = x[3].rotate_left(7);
    x[0] ^= x[1] ^ x[3];
    x[2] ^= x[3] ^ (x[1] << 7);
    x[0] = x[0].rotate_left(5);
    x[2] = x[2].rotate_left(22);
}

impl StreamSpec for Sosemanuk {
    const NAME: &'static str = "sosemanuk";

    fn keystream(&self, args: &Args) -> Result<Source> {
        let key = args.bytes("key")?;
        let nonce = opt_bytes(args, "nonce");
        let mut expb = [0u8; 256];
        let mut logb = [0u8; 256];
        let mut x = 1u32;
        for item in expb.iter_mut().take(0xFF) {
            *item = x as u8;
            x <<= 1;
            if x > 0xFF {
                x ^= 0x1A9;
            }
        }
        for i in 0..256 {
            logb[expb[i] as usize] = i as u8;
        }
        let mut mul_alpha = [0u32; 256];
        let mut div_alpha = [0u32; 256];
        for x in 1..256usize {
            let ex = logb[x] as usize;
            let e = |d: usize| expb[(ex + d) % 255] as u32;
            mul_alpha[x] = (e(0x17) << 24) | (e(0xF5) << 16) | (e(0x30) << 8) | e(0xEF);
            div_alpha[x] = (e(0x10) << 24) | (e(0x27) << 16) | (e(0x06) << 8) | e(0x40);
        }
        let n = key.len();
        if !(1..=32).contains(&n) {
            return Err(Error::Value("bad key length".into()));
        }
        let mut lkey = [0u8; 32];
        lkey[..n].copy_from_slice(key);
        if n < 32 {
            lkey[n] = 0x01;
        }
        let mut w: Vec<u32> = lkey.chunks(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
        for i in 0..100u32 {
            let k = w.len();
            let tt = w[k - 8] ^ w[k - 5] ^ w[k - 3] ^ w[k - 1] ^ 0x9E3779B9 ^ i;
            w.push(tt.rotate_left(11));
        }
        let w = &w[8..];
        let mut subkeys = [0u32; 100];
        for j in 0..25 {
            let table = &SERPENT_SBOXES[(3 + 8 * 4 - j) % 8];
            let y = serpent_sbox(table, [w[4 * j], w[4 * j + 1], w[4 * j + 2], w[4 * j + 3]]);
            subkeys[4 * j..4 * j + 4].copy_from_slice(&y);
        }
        if nonce.len() > 16 {
            return Err(Error::Value("bad IV length".into()));
        }
        let mut pnonce = [0u8; 16];
        pnonce[..nonce.len()].copy_from_slice(nonce);
        let mut r = [0u32; 4];
        for (k, c) in pnonce.chunks(4).enumerate() {
            r[k] = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        }
        let mut s = [0u32; 10];
        let (mut r1, mut r2) = (0u32, 0u32);
        for round in 0..24 {
            for k in 0..4 {
                r[k] ^= subkeys[4 * round + k];
            }
            r = serpent_sbox(&SERPENT_SBOXES[round % 8], r);
            serpent_linear(&mut r);
            match round {
                11 => {
                    s[9] = r[0];
                    s[8] = r[1];
                    s[7] = r[2];
                    s[6] = r[3];
                }
                17 => {
                    r1 = r[0];
                    s[4] = r[1];
                    r2 = r[2];
                    s[5] = r[3];
                }
                23 => {
                    for k in 0..4 {
                        r[k] ^= subkeys[96 + k];
                    }
                    s[3] = r[0];
                    s[2] = r[1];
                    s[1] = r[2];
                    s[0] = r[3];
                }
                _ => {}
            }
        }
        let mut k = 0usize;
        Ok(Source::new(move |out| {
            let mut f = [0u32; 4];
            let mut v = [0u32; 4];
            for step in 0..4 {
                let tt = r1;
                let choice = if r1 & 1 == 1 { s[(k + 8) % 10] } else { 0 };
                r1 = r2.wrapping_add(s[(k + 1) % 10] ^ choice);
                r2 = tt.wrapping_mul(0x54655307).rotate_left(7);
                v[step] = s[k];
                let s3 = s[(k + 3) % 10];
                s[k] = ((s[k] << 8) ^ mul_alpha[(s[k] >> 24) as usize])
                    ^ ((s3 >> 8) ^ div_alpha[(s3 & 0xFF) as usize])
                    ^ s[(k + 9) % 10];
                f[step] = s[(k + 9) % 10].wrapping_add(r1) ^ r2;
                k = (k + 1) % 10;
            }
            let f = serpent_sbox(&SERPENT_SBOXES[2], f);
            for step in 0..4 {
                out.extend_from_slice(&(f[step] ^ v[step]).to_le_bytes());
            }
            Ok(())
        }))
    }
}
