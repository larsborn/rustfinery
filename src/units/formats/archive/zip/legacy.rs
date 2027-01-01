//! The ZIP compression methods Shrink, Reduce and Implode: a port of `refinery.lib.zip.legacy`.
//! None of these streams has an end marker, so each decoder needs the size of the output.

use super::deflate64::{replay, BitLDecoder, BitSource, HuffmanDecoder};

/// Why a legacy decoder failed: the stream ended (`EOFError`) or it is invalid.
#[derive(Debug)]
pub enum LegacyError {
    Truncated(String),
    Invalid(String),
}

const SHRINK_CODES: usize = 0x2000;
const SHRINK_CONTROL: u32 = 0x100;
const SHRINK_FIRST_CODE: usize = 0x101;
const SHRINK_UNUSED: i32 = -1;

fn truncated(method: &str, output: &[u8], size: usize) -> LegacyError {
    LegacyError::Truncated(format!("The {} stream ended after {} of {} bytes.", method, output.len(), size))
}

fn copy(output: &mut Vec<u8>, distance: usize, mut length: usize) {
    if distance > output.len() {
        let zeros = (distance - output.len()).min(length);
        output.resize(output.len() + zeros, 0);
        length -= zeros;
    }
    if length > 0 {
        replay(output, distance, length);
    }
}

/// Decompresses the Shrink method, a variant of LZW with codes of 9 to 13 bits.
pub fn unshrink(data: &[u8], size: usize) -> Result<Vec<u8>, LegacyError> {
    let mut bits = BitLDecoder::new(data);
    let mut parents = vec![SHRINK_UNUSED; SHRINK_CODES];
    let mut suffixes = vec![0u8; SHRINK_CODES];
    let mut output: Vec<u8> = Vec::new();
    let mut width = 9;
    let mut free = SHRINK_FIRST_CODE;
    let mut last_code: Option<u32> = None;
    let mut last_head = 0u8;
    let mut string: Vec<u8> = Vec::new();
    while output.len() < size {
        let code = bits.read_bits(width);
        if code == SHRINK_CONTROL {
            let control = bits.read_bits(width);
            if bits.extra_bits_were_read() {
                return Err(truncated("Shrink", &output, size));
            }
            if control == 1 && width < 13 {
                width += 1;
            } else if control == 2 {
                let mut prefixes = vec![false; SHRINK_CODES];
                for parent in &parents {
                    if *parent >= 0 {
                        prefixes[*parent as usize] = true;
                    }
                }
                for code in SHRINK_FIRST_CODE..SHRINK_CODES {
                    if !prefixes[code] {
                        parents[code] = SHRINK_UNUSED;
                    }
                }
                free = SHRINK_FIRST_CODE;
            } else {
                return Err(LegacyError::Invalid(format!(
                    "Invalid Shrink control code {} at code width {}.",
                    control, width
                )));
            }
            continue;
        }
        if bits.extra_bits_were_read() {
            return Err(truncated("Shrink", &output, size));
        }
        let mut new_code = None;
        if let Some(last) = last_code {
            while free < SHRINK_CODES && parents[free] != SHRINK_UNUSED {
                free += 1;
            }
            if free < SHRINK_CODES {
                new_code = Some(free);
                parents[free] = last as i32;
                suffixes[free] = last_head;
                free += 1;
            }
        }
        string.clear();
        let mut node = code as i32;
        while node >= SHRINK_FIRST_CODE as i32 {
            string.push(suffixes[node as usize]);
            node = parents[node as usize];
            if node == SHRINK_UNUSED || string.len() >= SHRINK_CODES {
                return Err(LegacyError::Invalid(format!("The Shrink code {} does not belong to any string.", code)));
            }
        }
        if node > 0xFF {
            // The control code as the head of a string; Python fails to append it to a buffer.
            return Err(LegacyError::Invalid("byte must be in range(0, 256)".into()));
        }
        string.push(node as u8);
        if let Some(new_code) = new_code {
            suffixes[new_code] = node as u8;
        }
        output.extend(string.iter().rev());
        last_code = Some(code);
        last_head = node as u8;
    }
    output.truncate(size);
    Ok(output)
}

struct ReduceSymbols<'a> {
    bits: BitLDecoder<'a>,
    followers: Option<Vec<Vec<u8>>>,
    last: usize,
}

impl ReduceSymbols<'_> {
    fn next(&mut self, output: &[u8], size: usize) -> Result<u8, LegacyError> {
        let bits = &mut self.bits;
        let followers = self.followers.get_or_insert_with(|| {
            let mut followers = vec![Vec::new(); 0x100];
            for byte in (0..0x100).rev() {
                let count = bits.read_bits(6);
                followers[byte] = (0..count).map(|_| bits.read_bits(8) as u8).collect();
            }
            followers
        });
        let follower = &followers[self.last];
        if follower.is_empty() || bits.read_bits(1) != 0 {
            self.last = bits.read_bits(8) as usize;
        } else {
            let width = (usize::BITS - (follower.len() - 1).leading_zeros()).max(1);
            let index = bits.read_bits(width) as usize;
            if index >= follower.len() {
                return Err(LegacyError::Invalid(format!(
                    "The Reduce stream references follower {} of {}.",
                    index,
                    follower.len()
                )));
            }
            self.last = follower[index] as usize;
        }
        if bits.extra_bits_were_read() {
            return Err(truncated("Reduce", output, size));
        }
        Ok(self.last as u8)
    }
}

/// Decompresses the Reduce method with the given compression factor from 1 to 4.
pub fn unreduce(data: &[u8], size: usize, factor: u32) -> Result<Vec<u8>, LegacyError> {
    const ESCAPE: u8 = 0x90;
    let mut symbols = ReduceSymbols { bits: BitLDecoder::new(data), followers: None, last: 0 };
    let mut output: Vec<u8> = Vec::new();
    let length_mask = 0xFFusize >> factor;
    while output.len() < size {
        let byte = symbols.next(&output, size)?;
        if byte != ESCAPE {
            output.push(byte);
            continue;
        }
        let reference = symbols.next(&output, size)? as usize;
        if reference == 0 {
            output.push(ESCAPE);
            continue;
        }
        let mut length = reference & length_mask;
        if length == length_mask {
            length += symbols.next(&output, size)? as usize;
        }
        let distance = ((reference >> (8 - factor)) << 8) + symbols.next(&output, size)? as usize + 1;
        copy(&mut output, distance, length + 3);
    }
    output.truncate(size);
    Ok(output)
}

/// The view of a bit stream in which every bit is complemented.
struct ComplementedBits<'r, 'a>(&'r mut BitLDecoder<'a>);

impl BitSource for ComplementedBits<'_, '_> {
    fn get_value(&mut self, num_bits: u32) -> u32 {
        self.0.get_value(num_bits) ^ ((1 << num_bits) - 1)
    }

    fn move_position(&mut self, num_bits: u32) {
        self.0.move_position(num_bits);
    }
}

fn shannon_fano_tree(bits: &mut BitLDecoder, count: usize) -> Result<HuffmanDecoder, LegacyError> {
    let mut lengths: Vec<u8> = Vec::new();
    for _ in 0..bits.read_aligned_byte() as usize + 1 {
        let record = bits.read_aligned_byte();
        lengths.extend(std::iter::repeat_n((record & 0xF) + 1, (record >> 4) as usize + 1));
    }
    if lengths.len() != count {
        return Err(LegacyError::Invalid(format!(
            "The Implode stream has a tree with {} instead of {} codes.",
            lengths.len(),
            count
        )));
    }
    if lengths.iter().map(|length| 1u64 << (16 - length)).sum::<u64>() != 1 << 16 {
        return Err(LegacyError::Invalid("The Implode stream has an incomplete or oversubscribed tree.".into()));
    }
    let mut tree = HuffmanDecoder::new(16, count);
    tree.build(&lengths).map_err(|_| LegacyError::Invalid("The Implode stream has an invalid tree.".into()))?;
    Ok(tree)
}

/// Decompresses the Implode method.
pub fn explode(
    data: &[u8],
    size: usize,
    large_window: bool,
    literal_tree: bool,
    pkzip101: bool,
) -> Result<Vec<u8>, LegacyError> {
    let mut bits = BitLDecoder::new(data);
    let mut output: Vec<u8> = Vec::new();
    let literals = if literal_tree { Some(shannon_fano_tree(&mut bits, 0x100)?) } else { None };
    let lengths = shannon_fano_tree(&mut bits, 0x40)?;
    let distances = shannon_fano_tree(&mut bits, 0x40)?;
    if bits.extra_bits_were_read() {
        return Err(truncated("Implode", &output, size));
    }
    let low_distance_bits = if large_window { 7 } else { 6 };
    let min_length = if if pkzip101 { large_window } else { literal_tree } { 3 } else { 2 };
    while output.len() < size {
        if bits.read_bits(1) != 0 {
            let byte = match &literals {
                Some(literals) => literals.decode(&mut ComplementedBits(&mut bits)),
                None => bits.read_bits(8),
            };
            output.push(byte as u8);
        } else {
            let mut distance = bits.read_bits(low_distance_bits) as usize;
            distance |= (distances.decode(&mut ComplementedBits(&mut bits)) as usize) << low_distance_bits;
            let mut length = lengths.decode(&mut ComplementedBits(&mut bits)) as usize;
            if length == 0x3F {
                length += bits.read_bits(8) as usize;
            }
            copy(&mut output, distance + 1, length + min_length);
        }
        if bits.extra_bits_were_read() {
            return Err(truncated("Implode", &output, size));
        }
    }
    output.truncate(size);
    Ok(output)
}
