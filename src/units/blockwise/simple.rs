//! The units `rev`, `byteswap`, `bitrev` and `terminate`.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::{Out, Unit};

use super::base;

/// Reverse the bytes (or optionally blocks) of the input data.
#[derive(Default)]
pub struct Rev;

impl Unit for Rev {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let size = base::blocksize(args)?;
        if size == 1 {
            data.data.reverse();
        } else {
            // the blocks change places; excess bytes at the end are dropped
            let whole = data.data.len() / size * size;
            let reversed: Vec<u8> = data.data[..whole].rchunks(size).flatten().copied().collect();
            if matches!(size, 2 | 4 | 8) {
                // the reference implementation, where numpy is available, returns new data for
                // these block sizes and reverses the input chunk in place for all other ones
                out.emit(reversed);
                return Ok(());
            }
            data.data = reversed;
        }
        out.pass(data);
        Ok(())
    }
}

/// Reverses the order of bytes in each block.
#[derive(Default)]
pub struct Byteswap;

impl Unit for Byteswap {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let size = base::blocksize_of(args, "size")?;
        let whole = data.data.len() / size * size;
        data.data.truncate(whole);
        if size > 1 {
            for block in data.data.chunks_mut(size) {
                block.reverse();
            }
        }
        out.pass(data);
        Ok(())
    }
}

/// Reverse the bits of every block.
#[derive(Default)]
pub struct Bitrev;

impl Unit for Bitrev {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let size = base::blocksize(args)?;
        let mut result = data.data.clone();
        let whole = result.len() / size * size;
        // Reversing the bits of an integer reverses its bytes and the bits of each byte, whatever
        // the byte order is. Excess bytes at the end are left as they are.
        for block in result[..whole].chunks_mut(size) {
            block.reverse();
            for b in block.iter_mut() {
                *b = b.reverse_bits();
            }
        }
        out.emit(result);
        Ok(())
    }
}

fn find(data: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if start > data.len() {
        return None;
    }
    if needle.is_empty() {
        return Some(start);
    }
    if needle.len() > data.len() - start {
        return None;
    }
    let first = needle[0];
    let last = data.len() - needle.len();
    let mut k = start;
    while k <= last {
        match data[k..=last].iter().position(|b| *b == first) {
            None => return None,
            Some(offset) => {
                k += offset;
                if &data[k..k + needle.len()] == needle {
                    return Some(k);
                }
                k += 1;
            }
        }
    }
    None
}

/// Split the input data at a termination sequence and return only the first half.
#[derive(Default)]
pub struct Terminate;

impl Unit for Terminate {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let sentinel = args.bytes("sentinel")?;
        let size = base::blocksize(args)?;
        let mut position = 0;
        while let Some(found) = find(&data.data, sentinel, position) {
            if found % size == 0 {
                data.data.truncate(found);
                break;
            }
            position = (found / size + 1) * size;
        }
        out.pass(data);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let sentinel = args.bytes("sentinel")?;
        let size = base::blocksize(args)?;
        let mut position = 0;
        loop {
            match find(&data.data, sentinel, position) {
                None => {
                    data.data.extend_from_slice(sentinel);
                    break;
                }
                Some(found) if found % size == 0 => break,
                Some(found) => position = found + 1,
            }
        }
        out.pass(data);
        Ok(())
    }
}
