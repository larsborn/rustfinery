use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

const MAX_CPY: usize = 0x20;
const MAX_LEN: usize = 0x100 + 8;
const MAX_LEN_M2: usize = MAX_LEN - 2;
const MAX_L1_DISTANCE: usize = 0x2000;
const MAX_L2_DISTANCE: usize = 0x1FFF;
const MAX_FARDISTANCE: usize = 0xFFFF + MAX_L2_DISTANCE - 1;
const HASH_BITS: u32 = 13;
const HASH_SIZE: usize = 1 << HASH_BITS;

fn flz_hash(v: u32) -> usize {
    (v.wrapping_mul(0x9E3779B9) >> (32 - HASH_BITS)) as usize & (HASH_SIZE - 1)
}

/// One more than the length of the common prefix of `p` and `q`.
fn flz_cmp(p: &[u8], q: &[u8]) -> Result<usize> {
    if q.is_empty() || q.len() > p.len() {
        return Err(Error::Value(String::new()));
    }
    Ok(p.iter().zip(q).take_while(|(a, b)| a == b).count() + 1)
}

fn literals(mut runs: usize, mut src: &[u8], dst: &mut Vec<u8>) {
    while runs >= MAX_CPY {
        dst.push((MAX_CPY - 1) as u8);
        dst.extend_from_slice(&src[..MAX_CPY]);
        src = &src[MAX_CPY..];
        runs -= MAX_CPY;
    }
    if runs > 0 {
        dst.push((runs - 1) as u8);
        dst.extend_from_slice(&src[..runs]);
    }
}

fn flz1_match(mut nc: usize, distance: usize, op: &mut Vec<u8>) {
    let distance = distance - 1;
    while nc > MAX_LEN_M2 {
        op.push(((7 << 5) + (distance >> 8)) as u8);
        op.push((MAX_LEN_M2 - 7 - 2) as u8);
        op.push(distance as u8);
        nc -= MAX_LEN_M2;
    }
    if nc < 7 {
        op.push(((nc << 5) + (distance >> 8)) as u8);
        op.push(distance as u8);
    } else {
        op.push(((7 << 5) + (distance >> 8)) as u8);
        op.push((nc - 7) as u8);
        op.push(distance as u8);
    }
}

fn flz2_match(mut nc: usize, distance: usize, op: &mut Vec<u8>) {
    let mut distance = distance - 1;
    if distance < MAX_L2_DISTANCE {
        if nc < 7 {
            op.push(((nc << 5) + (distance >> 8)) as u8);
            op.push(distance as u8);
        } else {
            op.push(((7 << 5) + (distance >> 8)) as u8);
            nc -= 7;
            while nc > 0xFF {
                nc -= 0xFF;
                op.push(0xFF);
            }
            op.push(nc as u8);
            op.push(distance as u8);
        }
    } else if nc < 7 {
        distance -= MAX_L2_DISTANCE;
        op.push(((nc << 5) + 31) as u8);
        op.push(255);
        op.push((distance >> 8) as u8);
        op.push(distance as u8);
    } else {
        distance -= MAX_L2_DISTANCE;
        op.push((7 << 5) + 31);
        nc -= 7;
        while nc > 0xFF {
            nc -= 0xFF;
            op.push(0xFF);
        }
        op.push(nc as u8);
        op.push(255);
        op.push((distance >> 8) as u8);
        op.push(distance as u8);
    }
}

fn le(bytes: &[u8]) -> u32 {
    bytes.iter().rev().fold(0u32, |a, b| a << 8 | *b as u32)
}

fn tail(input: &[u8], start: usize) -> &[u8] {
    &input[start.min(input.len())..]
}

fn part(input: &[u8], start: usize, end: usize) -> &[u8] {
    let end = end.min(input.len());
    let start = start.min(end);
    &input[start..end]
}

fn compress(input: &[u8], op: &mut Vec<u8>, level: usize) -> Result<()> {
    let lim = if level > 0 { MAX_FARDISTANCE } else { MAX_L1_DISTANCE };
    let total = input.len();
    let ip_bound = total as i64 - 4;
    let ip_limit = total as i64 - 12 - 1;
    let mut tab = vec![0u32; HASH_SIZE];
    let mut ip = 2usize;
    let mut anchor = 0usize;
    while (ip as i64) < ip_limit {
        let mut rp;
        let mut distance;
        loop {
            let sb = part(input, ip, ip + 3);
            let hv = flz_hash(le(sb));
            rp = tab[hv] as usize;
            tab[hv] = ip as u32;
            distance = ip - rp;
            if (ip as i64) < ip_limit {
                ip += 1;
            } else {
                break;
            }
            if distance < lim && sb == part(input, rp, rp + 3) {
                break;
            }
        }
        if ip as i64 >= ip_limit {
            break;
        }
        if level > 0 && distance >= MAX_L2_DISTANCE && part(input, rp + 3, rp + 5) != part(input, ip + 3, ip + 5) {
            continue;
        } else {
            ip -= 1;
        }
        if ip > anchor {
            literals(ip - anchor, &input[anchor..], op);
        }
        let nc = flz_cmp(tail(input, rp + 3), part(input, ip + 3, ip_bound.max(0) as usize))?;
        if level > 0 {
            flz2_match(nc, distance, op);
        } else {
            flz1_match(nc, distance, op);
        }
        ip += nc;
        let sq = le(part(input, ip, ip + 4));
        tab[flz_hash(sq & 0xFFFFFF)] = ip as u32;
        ip += 1;
        tab[flz_hash((sq >> 8) & 0xFFFFFF)] = ip as u32;
        ip += 1;
        anchor = ip;
    }
    if total > anchor {
        literals(total - anchor, &input[anchor..], op);
    }
    match op.first_mut() {
        Some(first) => *first |= (level << 5) as u8,
        None => return Err(Error::Index("bytearray index out of range".into())),
    }
    Ok(())
}

fn index_error() -> Error {
    Error::Index("index out of bounds on dimension 1".into())
}

fn decompress(input: &[u8], level: i64) -> Result<Vec<u8>> {
    if level != 0 && level != 1 {
        return Err(Error::Value(format!("Invalid level {}, may only be 0 or 1.", level)));
    }
    let ip_bound = input.len() as i64 - 2;
    let bound_checked = &input[..input.len().saturating_sub(2)];
    let mut ctrl = (input[0] & 0x1F) as usize;
    let mut ip = 1usize;
    let mut op: Vec<u8> = Vec::new();
    loop {
        if ctrl >= 0x20 {
            let mut length = ctrl >> 5;
            let offset = (ctrl & 31) << 8;
            let mut reference = offset + 1;
            if length == 7 {
                loop {
                    let inc = *bound_checked.get(ip).ok_or_else(index_error)? as usize;
                    ip += 1;
                    length += inc;
                    if level == 0 || inc != 0xFF {
                        break;
                    }
                }
            }
            let inc = *input.get(ip).ok_or_else(index_error)? as usize;
            ip += 1;
            reference += inc;
            length += 2;
            if level > 0 && inc == 0xFF && offset == 0x1F00 {
                let hi = *bound_checked.get(ip).ok_or_else(index_error)? as usize;
                let lo = *input.get(ip + 1).ok_or_else(index_error)? as usize;
                ip += 2;
                reference = (hi << 8) + lo + MAX_L2_DISTANCE + 1;
            }
            if reference > op.len() {
                return Err(Error::Value(format!(
                    "The supplied delta {} is not in the valid range [0,{}].",
                    reference,
                    op.len()
                )));
            }
            let start = op.len() - reference;
            for k in 0..length {
                let b = op[start + k];
                op.push(b);
            }
        } else {
            ctrl += 1;
            let t = part(input, ip, ip + ctrl);
            ip += ctrl;
            if t.len() != ctrl {
                return Err(Error::Value("input out of bounds".into()));
            }
            op.extend_from_slice(t);
        }
        if ip as i64 > ip_bound {
            break;
        }
        ctrl = input[ip] as usize;
        ip += 1;
    }
    Ok(op)
}

/// FastLZ compression and decompression.
#[derive(Default)]
pub struct Flz;

impl Unit for Flz {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let Some(first) = data.data.first() else {
            out.emit(Vec::new());
            return Ok(());
        };
        let hl = 1 + (first >> 5) as i64;
        let mut level = args.i64("level")?;
        if level == 0 {
            level = hl;
        }
        out.emit(decompress(&data.data, level - 1)?);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        if data.data.is_empty() {
            out.pass(data);
            return Ok(());
        }
        let mut level = args.i64("level")?;
        if level <= 0 {
            level = 1 + (data.data.len() >= 0x10000) as i64;
        }
        if level != 1 && level != 2 {
            return Err(Error::Value(format!("Invalid level {}, may only be 0 or 1.", level - 1)));
        }
        let mut output = Vec::new();
        compress(&data.data, &mut output, level as usize - 1)?;
        out.emit(output);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        match data.first() {
            Some(b) if b >> 5 > 1 => Some(false),
            _ => None,
        }
    }
}
