//! Argon2 as specified in RFC 9106: a port of `refinery.lib.fast.argon2`, which accepts more
//! parameters than the specification allows (short salts, less memory than 8 blocks per lane).

use blake2::digest::{Update, VariableOutput};
use blake2::Blake2bVar;
use num_bigint::BigInt;
use num_traits::ToPrimitive;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

const ARGON2D: u32 = 0;
const ARGON2I: u32 = 1;
const ARGON2ID: u32 = 2;

const BLOCK_SIZE: usize = 1024;
const QWORDS: usize = 128;
const SYNC_POINTS: usize = 4;
const VERSION: u32 = 0x13;

type Block = [u64; QWORDS];

fn blake2b(parts: &[&[u8]], digest_size: usize) -> Vec<u8> {
    let mut hasher = Blake2bVar::new(digest_size).expect("the digest size is between 1 and 64");
    for part in parts {
        hasher.update(part);
    }
    let mut digest = vec![0u8; digest_size];
    hasher.finalize_variable(&mut digest).expect("the buffer has the size of the digest");
    digest
}

/// The variable-length hash H' of RFC 9106, section 3.3.
fn blake2b_long(data: &[u8], digest_size: usize) -> Vec<u8> {
    let prefix = (digest_size as u32).to_le_bytes();
    if digest_size <= 64 {
        return blake2b(&[&prefix, data], digest_size);
    }
    let mut result = Vec::with_capacity(digest_size + 64);
    let mut vi = blake2b(&[&prefix, data], 64);
    result.extend_from_slice(&vi[..32]);
    let mut todo = digest_size - 32;
    while todo > 64 {
        vi = blake2b(&[&vi], 64);
        result.extend_from_slice(&vi[..32]);
        todo -= 32;
    }
    vi = blake2b(&[&vi], todo);
    result.extend_from_slice(&vi);
    result.truncate(digest_size);
    result
}

fn bytes_to_block(data: &[u8]) -> Block {
    let mut block = [0u64; QWORDS];
    for (word, bytes) in block.iter_mut().zip(data.chunks_exact(8)) {
        let mut buffer = [0u8; 8];
        buffer.copy_from_slice(bytes);
        *word = u64::from_le_bytes(buffer);
    }
    block
}

fn xor_blocks(a: &Block, b: &Block) -> Block {
    let mut out = [0u64; QWORDS];
    for k in 0..QWORDS {
        out[k] = a[k] ^ b[k];
    }
    out
}

fn mul(x: u64, y: u64) -> u64 {
    2u64.wrapping_mul(x & 0xFFFF_FFFF).wrapping_mul(y & 0xFFFF_FFFF)
}

fn gb(v: &mut Block, a: usize, b: usize, c: usize, d: usize) {
    let (mut va, mut vb, mut vc, mut vd) = (v[a], v[b], v[c], v[d]);

    va = va.wrapping_add(vb).wrapping_add(mul(va, vb));
    vd = (vd ^ va).rotate_right(32);
    vc = vc.wrapping_add(vd).wrapping_add(mul(vc, vd));
    vb = (vb ^ vc).rotate_right(24);

    va = va.wrapping_add(vb).wrapping_add(mul(va, vb));
    vd = (vd ^ va).rotate_right(16);
    vc = vc.wrapping_add(vd).wrapping_add(mul(vc, vd));
    vb = (vb ^ vc).rotate_right(63);

    v[a] = va;
    v[b] = vb;
    v[c] = vc;
    v[d] = vd;
}

fn permute(v: &mut Block, i: [usize; 16]) {
    gb(v, i[0], i[4], i[8], i[12]);
    gb(v, i[1], i[5], i[9], i[13]);
    gb(v, i[2], i[6], i[10], i[14]);
    gb(v, i[3], i[7], i[11], i[15]);
    gb(v, i[0], i[5], i[10], i[15]);
    gb(v, i[1], i[6], i[11], i[12]);
    gb(v, i[2], i[7], i[8], i[13]);
    gb(v, i[3], i[4], i[9], i[14]);
}

/// The compression function G of RFC 9106, section 3.5.
fn compress(x: &Block, y: &Block) -> Block {
    let r = xor_blocks(x, y);
    let mut z = r;
    for row in 0..8 {
        let base = row * 16;
        permute(&mut z, std::array::from_fn(|k| base + k));
    }
    for col in 0..8 {
        let base = col * 2;
        permute(&mut z, std::array::from_fn(|k| base + 16 * (k / 2) + k % 2));
    }
    xor_blocks(&r, &z)
}

struct Layout {
    lanes: usize,
    segment_length: usize,
    lane_length: usize,
    total_passes: u32,
    m_prime: usize,
    variant: u32,
}

fn generate_addresses(layout: &Layout, pass: usize, lane: usize, slice: usize) -> Vec<(u64, u64)> {
    let zero = [0u64; QWORDS];
    let mut pairs = Vec::with_capacity(layout.segment_length + QWORDS);
    let mut counter = 0u64;
    while pairs.len() < layout.segment_length {
        counter += 1;
        let mut input = [0u64; QWORDS];
        input[0] = pass as u64;
        input[1] = lane as u64;
        input[2] = slice as u64;
        input[3] = layout.m_prime as u64;
        input[4] = layout.total_passes as u64;
        input[5] = layout.variant as u64;
        input[6] = counter;
        let addresses = compress(&zero, &compress(&zero, &input));
        for qw in addresses {
            pairs.push((qw & 0xFFFF_FFFF, qw >> 32));
        }
    }
    pairs.truncate(layout.segment_length);
    pairs
}

fn fill_segment(memory: &mut [Block], layout: &Layout, pass: usize, lane: usize, slice: usize) {
    let first_pass = pass == 0;
    let segment_length = layout.segment_length as i64;
    let lane_length = layout.lane_length as i64;
    let data_independent = layout.variant == ARGON2I || (layout.variant == ARGON2ID && pass == 0 && slice <= 1);
    let pseudo_rands = if data_independent { generate_addresses(layout, pass, lane, slice) } else { Vec::new() };
    let lane_base = lane * layout.lane_length;

    for index in 0..layout.segment_length {
        let j = slice * layout.segment_length + index;
        if first_pass && j < 2 {
            continue;
        }
        let prev_j = (j + layout.lane_length - 1) % layout.lane_length;
        let (j1, j2) = if data_independent {
            pseudo_rands[index]
        } else {
            let word = memory[lane_base + prev_j][0];
            (word & 0xFFFF_FFFF, word >> 32)
        };
        let mut ref_lane = (j2 % layout.lanes as u64) as usize;
        if first_pass && slice == 0 {
            ref_lane = lane;
        }
        let same_lane = ref_lane == lane;
        let (j, index, slice) = (j as i64, index as i64, slice as i64);
        let ref_area_size: i64 = if first_pass {
            if slice == 0 || same_lane {
                j - 1
            } else if index == 0 {
                slice * segment_length - 1
            } else {
                slice * segment_length
            }
        } else if same_lane {
            lane_length - segment_length + index - 1
        } else if index == 0 {
            lane_length - segment_length - 1
        } else {
            lane_length - segment_length
        };
        // With less memory than the specification demands, the reference area can be empty;
        // the index is then reduced like the reference implementation does.
        let x = ((j1 * j1) >> 32) as i128;
        let ref_index = ref_area_size as i128 - 1 - ((ref_area_size as i128 * x) >> 32);
        let start_pos = if first_pass || slice == 3 { 0 } else { (slice + 1) * segment_length };
        let ref_index = (start_pos as i128 + ref_index).rem_euclid(lane_length as i128) as usize;

        let mut new_block = compress(&memory[lane_base + prev_j], &memory[ref_lane * layout.lane_length + ref_index]);
        let target = lane_base + j as usize;
        if pass > 0 {
            new_block = xor_blocks(&new_block, &memory[target]);
        }
        memory[target] = new_block;
    }
}

#[allow(clippy::too_many_arguments)]
fn argon2hash(
    password: &[u8],
    salt: &[u8],
    time_cost: &BigInt,
    memory_cost: &BigInt,
    parallelism: &BigInt,
    tag_length: &BigInt,
    variant: u32,
    secret: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>> {
    let one = BigInt::from(1);
    if time_cost < &one {
        return Err(Error::Value(format!("time_cost must be at least 1, got {}", time_cost)));
    }
    if parallelism < &one {
        return Err(Error::Value(format!("parallelism must be at least 1, got {}", parallelism)));
    }
    if tag_length < &BigInt::from(4) {
        return Err(Error::Value(format!("tag_length must be at least 4, got {}", tag_length)));
    }
    // Each of these is written as a 32-bit integer into the first hash.
    let word = |value: &BigInt| {
        value.to_u32().ok_or_else(|| Error::Value("'I' format requires 0 <= number <= 4294967295".into()))
    };
    let parallelism = word(parallelism)?;
    let tag_length = word(tag_length)?;
    let memory_cost = word(memory_cost)?;
    let time_cost = word(time_cost)?;

    let lanes = parallelism as usize;
    let mut m_prime = (memory_cost as usize / (4 * lanes)) * (4 * lanes);
    let mut lane_length = m_prime / lanes;
    let mut segment_length = lane_length / 4;
    if segment_length < 1 {
        segment_length = 1;
        lane_length = 4;
        m_prime = lane_length * lanes;
    }

    let size = |data: &[u8]| (data.len() as u32).to_le_bytes();
    let h0 = blake2b(
        &[
            &parallelism.to_le_bytes(),
            &tag_length.to_le_bytes(),
            &memory_cost.to_le_bytes(),
            &time_cost.to_le_bytes(),
            &VERSION.to_le_bytes(),
            &variant.to_le_bytes(),
            &size(password),
            password,
            &size(salt),
            salt,
            &size(secret),
            secret,
            &size(associated_data),
            associated_data,
        ],
        64,
    );

    let total_blocks = lane_length * lanes;
    let mut memory: Vec<Block> = vec![[0u64; QWORDS]; total_blocks];
    for lane in 0..lanes {
        for start in 0..2u32 {
            let mut input = h0.clone();
            input.extend_from_slice(&start.to_le_bytes());
            input.extend_from_slice(&(lane as u32).to_le_bytes());
            memory[lane * lane_length + start as usize] = bytes_to_block(&blake2b_long(&input, BLOCK_SIZE));
        }
    }

    let layout = Layout { lanes, segment_length, lane_length, total_passes: time_cost, m_prime, variant };
    for pass in 0..time_cost as usize {
        for slice in 0..SYNC_POINTS {
            for lane in 0..lanes {
                fill_segment(&mut memory, &layout, pass, lane, slice);
            }
        }
    }

    let mut last = memory[lane_length - 1];
    for lane in 1..lanes {
        last = xor_blocks(&last, &memory[lane * lane_length + lane_length - 1]);
    }
    let bytes: Vec<u8> = last.iter().flat_map(|word| word.to_le_bytes()).collect();
    Ok(blake2b_long(&bytes, tag_length as usize))
}

/// Implements Argon2-based key derivation. A memory-hard password hashing and key derivation
/// function, winner of the Password Hashing Competition.
#[derive(Default)]
pub struct Argon2;

impl Unit for Argon2 {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let jobs = args.int("jobs")?;
        let mut cost = args.int("cost")?;
        if cost == BigInt::from(0) {
            cost = BigInt::from(8192) * &jobs;
        }
        // When both variants are requested, neither is used.
        let variant = match (args.flag("resist_tmto"), args.flag("resist_side")) {
            (true, false) => ARGON2I,
            (false, true) => ARGON2D,
            _ => ARGON2ID,
        };
        let tag = argon2hash(
            &data.data,
            args.bytes("salt")?,
            &args.int("iter")?,
            &cost,
            &jobs,
            &args.int("size")?,
            variant,
            args.opt_bytes("skey")?.unwrap_or(&[]),
            args.opt_bytes("more")?.unwrap_or(&[]),
        )?;
        out.emit(tag);
        Ok(())
    }
}
