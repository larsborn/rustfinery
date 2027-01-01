//! The unit `trim`.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::{Out, Unit};

/// Removes byte sequences at beginning and end of input data.
#[derive(Default)]
pub struct Trim;

/// The part of the view from `a` to `b`, clipped like a Python slice.
fn part(view: &[u8], a: usize, b: usize) -> &[u8] {
    let a = a.min(view.len());
    let b = b.min(view.len()).max(a);
    &view[a..b]
}

/// A port of `trim._trimfast`: the number of bytes to remove from the start of the view.
fn trimfast(view: &[u8], junks: &[Vec<u8>], right: bool, unpad: bool) -> usize {
    let mut done = false;
    let mut pos = 0;
    while !done {
        done = true;
        for junk in junks {
            let mut size = junk.len();
            if size == 0 {
                // The reference implementation never returns for an empty junk string; see
                // PYTHON_BUGS.md.
                continue;
            }
            let mut temp = junk.clone();
            if right && unpad {
                for k in 0..size {
                    let n = size - k;
                    if part(view, pos, pos + n) == &junk[k..] {
                        pos += n;
                        done = false;
                        break;
                    }
                }
            }
            if part(view, pos, pos + size) == &temp[..] {
                let mut m = temp.len();
                loop {
                    let mm = m << 1;
                    if part(view, pos + m, pos + mm) != &temp[..] {
                        break;
                    }
                    temp.extend_from_within(..);
                    m = mm;
                }
                while m >= size {
                    if part(view, pos, pos + m) == &temp[..m] {
                        done = false;
                        pos += m;
                    }
                    m /= 2;
                }
            }
            if right || !unpad {
                continue;
            }
            while size > 0 {
                if part(view, pos, pos + size) == &temp[..size] {
                    done = false;
                    pos += size;
                    break;
                }
                size -= 1;
            }
        }
    }
    pos
}

impl Unit for Trim {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let mut junk: Vec<Vec<u8>> = Vec::new();
        for item in args.list("junk") {
            match item {
                crate::args::Arg::Bytes(b) => junk.push(b.clone()),
                crate::args::Arg::Str(s) => junk.push(s.as_bytes().to_vec()),
                other => return Err(crate::Error::Type(format!("the junk is not a byte string: {:?}", other))),
            }
        }
        if junk.is_empty() {
            // The reference implementation leaves out the last whitespace character, the form
            // feed; see PYTHON_BUGS.md.
            junk = b" \t\n\r\x0b".iter().map(|b| vec![*b]).collect();
        }
        let (mut left, mut right) = (args.flag("left"), args.flag("right"));
        if !left && !right {
            left = true;
            right = true;
        }
        let unpad = args.flag("unpad");
        let mut work = data.data.clone();
        if args.flag("nocase") {
            work.make_ascii_lowercase();
            for j in junk.iter_mut() {
                j.make_ascii_lowercase();
            }
        }
        let mut lpos = 0;
        let mut rpos = 0;
        if left {
            lpos = trimfast(&work, &junk, false, unpad);
        }
        if right {
            work.reverse();
            for j in junk.iter_mut() {
                j.reverse();
            }
            rpos = trimfast(&work, &junk, true, unpad);
        }
        let view = &data.data[lpos.min(data.data.len())..];
        let view = &view[..view.len().saturating_sub(rpos)];
        out.emit(view.to_vec());
        Ok(())
    }
}
