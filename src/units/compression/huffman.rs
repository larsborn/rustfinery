use std::collections::HashMap;

use num_traits::ToPrimitive;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};
use crate::value::Value;

/// Maps a symbol to its code length and code.
type Codes = HashMap<usize, (u32, u128)>;

fn critical(message: impl Into<String>) -> Error {
    Error::Critical(message.into())
}

fn parse_lengths(table: &[u8], pairs: bool) -> Result<Vec<(usize, u32)>> {
    if !pairs {
        return Ok(table.iter().enumerate().filter(|(_, l)| **l > 0).map(|(s, l)| (s, *l as u32)).collect());
    }
    if table.len() % 2 != 0 {
        return Err(critical("a table in pairs layout must have an even number of bytes"));
    }
    Ok(table.chunks(2).filter(|p| p[1] > 0).map(|p| (p[0] as usize, p[1] as u32)).collect())
}

fn canonical_codes(lengths: &[(usize, u32)]) -> Result<Codes> {
    let mut codes = Codes::new();
    if lengths.is_empty() {
        return Ok(codes);
    }
    let max_len = lengths.iter().map(|p| p.1).max().unwrap();
    if max_len > 64 {
        return Err(critical("a code length of more than 64 bits is not supported"));
    }
    let mut kraft = 0u128;
    for (_, length) in lengths {
        kraft = kraft.saturating_add(1u128 << (max_len - length));
    }
    if kraft > 1u128 << max_len {
        return Err(critical("the code length table is over-subscribed"));
    }
    let mut sorted: Vec<(usize, u32)> = lengths.to_vec();
    sorted.sort_by_key(|p| (p.1, p.0));
    let mut code: u128 = 0;
    let mut first = true;
    let mut prev = 0;
    for (symbol, length) in sorted {
        let base = if first { 0 } else { code + 1 };
        code = base << (length - prev);
        first = false;
        codes.insert(symbol, (length, code));
        prev = length;
    }
    Ok(codes)
}

type Tree = (u64, i64, Vec<usize>);

// The following three functions are ports of the module heapq of the Python standard library.
fn sift_down(heap: &mut [Tree], start: usize, mut pos: usize) {
    let item = heap[pos].clone();
    while pos > start {
        let parent = (pos - 1) >> 1;
        if item < heap[parent] {
            heap[pos] = heap[parent].clone();
            pos = parent;
            continue;
        }
        break;
    }
    heap[pos] = item;
}

fn sift_up(heap: &mut [Tree], mut pos: usize) {
    let end = heap.len();
    let start = pos;
    let item = heap[pos].clone();
    let mut child = 2 * pos + 1;
    while child < end {
        let right = child + 1;
        if right < end && !(heap[child] < heap[right]) {
            child = right;
        }
        heap[pos] = heap[child].clone();
        pos = child;
        child = 2 * pos + 1;
    }
    heap[pos] = item;
    sift_down(heap, start, pos);
}

fn heap_pop(heap: &mut Vec<Tree>) -> Tree {
    let last = heap.pop().unwrap();
    if heap.is_empty() {
        return last;
    }
    let item = std::mem::replace(&mut heap[0], last);
    sift_up(heap, 0);
    item
}

fn optimal_lengths(data: &[u8]) -> Result<Codes> {
    let mut order: Vec<usize> = Vec::new();
    let mut frequency = [0u64; 256];
    for byte in data {
        if frequency[*byte as usize] == 0 {
            order.push(*byte as usize);
        }
        frequency[*byte as usize] += 1;
    }
    if order.is_empty() {
        return Ok(Codes::new());
    }
    if order.len() == 1 {
        return Ok(Codes::from([(order[0], (1, 0))]));
    }
    let mut forest: Vec<Tree> = order.iter().enumerate().map(|(k, s)| (frequency[*s], k as i64, vec![*s])).collect();
    for i in (0..forest.len() / 2).rev() {
        sift_up(&mut forest, i);
    }
    let mut depth = [0u32; 256];
    while forest.len() > 1 {
        let (weight_a, _, mut a) = heap_pop(&mut forest);
        let (weight_b, _, b) = heap_pop(&mut forest);
        a.extend(b);
        for symbol in &a {
            depth[*symbol] += 1;
        }
        // The reference appends here instead of pushing onto the heap; this decides the code
        // lengths and is reproduced as it is.
        forest.push((weight_a + weight_b, -1, a));
    }
    let lengths: Vec<(usize, u32)> = order.iter().map(|s| (*s, depth[*s])).collect();
    canonical_codes(&lengths)
}

fn reversed(data: &[u8]) -> Vec<u8> {
    data.iter().map(|b| b.reverse_bits()).collect()
}

fn decode(data: &[u8], codes: &Codes, count: i64, lsb: bool) -> Result<(Vec<u8>, usize)> {
    if codes.is_empty() {
        return Ok((Vec::new(), 0));
    }
    let max_len = codes.values().map(|c| c.0).max().unwrap() as usize;
    let min_len = codes.values().map(|c| c.0).min().unwrap() as usize;
    let flipped;
    let data = if lsb {
        flipped = reversed(data);
        &flipped[..]
    } else {
        data
    };
    let total = data.len() * 8;
    let size = data.len();
    let mut fast: Option<Vec<i64>> = None;
    if max_len <= 16 {
        let mut table = vec![-1i64; 1 << max_len];
        for (symbol, (length, code)) in codes {
            let shift = max_len - *length as usize;
            let code = *code as usize;
            for index in code << shift..(code + 1) << shift {
                table[index] = *symbol as i64;
            }
        }
        fast = Some(table);
    }
    let lookup: HashMap<(u32, u128), usize> = codes.iter().map(|(s, c)| (*c, *s)).collect();
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut decoded = 0usize;
    loop {
        if count != 0 && decoded as i64 >= count {
            break;
        }
        if pos + min_len > total {
            break;
        }
        let mut symbol: Option<usize> = None;
        match &fast {
            Some(table) if pos + max_len <= total && (pos >> 3) + 3 <= size => {
                let offset = pos >> 3;
                let window = (data[offset] as usize) << 16 | (data[offset + 1] as usize) << 8 | data[offset + 2] as usize;
                let index = (window >> (24 - (pos & 7) - max_len)) & ((1 << max_len) - 1);
                if table[index] >= 0 {
                    let s = table[index] as usize;
                    symbol = Some(s);
                    pos += codes[&s].0 as usize;
                }
            }
            _ => {
                let mut code = 0u128;
                let mut length = 0;
                while length < max_len && pos < total {
                    let bit = data[pos >> 3] >> (7 - (pos & 7)) & 1;
                    code = code << 1 | bit as u128;
                    pos += 1;
                    length += 1;
                    symbol = lookup.get(&(length as u32, code)).copied();
                    if symbol.is_some() {
                        break;
                    }
                }
            }
        }
        let Some(symbol) = symbol else { break };
        decoded += 1;
        if symbol > 255 {
            return Err(Error::Value("byte must be in range(0, 256)".into()));
        }
        out.push(symbol as u8);
    }
    Ok((out, decoded))
}

fn encode(data: &[u8], codes: &Codes, lsb: bool) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut accumulator = 0u128;
    let mut bits = 0u32;
    for symbol in data {
        let Some((length, code)) = codes.get(&(*symbol as usize)) else {
            return Err(critical(format!("the symbol {:#04x} is not in the alphabet", symbol)));
        };
        accumulator = accumulator << length | code;
        bits += length;
        while bits >= 8 {
            bits -= 8;
            let byte = (accumulator >> bits) as u8;
            out.push(if lsb { byte.reverse_bits() } else { byte });
        }
        accumulator &= (1 << bits) - 1;
    }
    if bits > 0 {
        let byte = (accumulator << (8 - bits)) as u8;
        out.push(if lsb { byte.reverse_bits() } else { byte });
    }
    Ok(out)
}

/// Compresses and decompresses data with a canonical Huffman code.
#[derive(Default)]
pub struct Huffman;

impl Unit for Huffman {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let mut lens: Vec<u8> = args.opt_bytes("lens")?.unwrap_or_default().to_vec();
        if lens.is_empty() {
            if let Some(Value::Bytes(b)) = data.var("lens") {
                lens = b;
            }
        }
        if lens.is_empty() {
            return Err(critical("no code length table was provided, neither as an argument nor as a meta variable"));
        }
        let codes = canonical_codes(&parse_lengths(&lens, args.flag("pairs"))?)?;
        let mut count = Value::Int(args.int("count")?);
        if !count.truthy() {
            count = data.var("count").unwrap_or(Value::int(0));
        }
        let count = match &count {
            Value::Int(i) => i.to_i64().unwrap_or(if i.sign() == num_bigint::Sign::Minus { -1 } else { i64::MAX }),
            Value::Bool(b) => *b as i64,
            other => {
                return Err(critical(format!(
                    "the specified code count was not an integer but an instance of type {}",
                    other.type_name()
                )))
            }
        };
        let (result, decoded) = decode(&data.data, &codes, count, args.flag("lsb"))?;
        out.emit_labelled(result, [("count", Value::int(decoded))]);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let table = args.opt_bytes("lens")?.unwrap_or_default();
        let codes = if !table.is_empty() {
            canonical_codes(&parse_lengths(table, args.flag("pairs"))?)?
        } else {
            optimal_lengths(&data.data)?
        };
        let lens: Vec<u8> = (0..256).map(|s| codes.get(&s).map_or(0, |c| c.0 as u8)).collect();
        let chunk = encode(&data.data, &codes, args.flag("lsb"))?;
        out.emit_labelled(chunk, [("count", Value::int(data.data.len())), ("lens", Value::Bytes(lens))]);
        Ok(())
    }
}
