use num_bigint::BigInt;

use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::format::{Formatter, Positional};
use crate::meta;
use crate::random::MersenneTwister;
use crate::unit::{Out, Unit};
use crate::value::Value;

use super::term;

const BACKGROUNDS: [&str; 8] =
    ["\x1b[40m", "\x1b[47m", "\x1b[43m", "\x1b[46m", "\x1b[44m", "\x1b[42m", "\x1b[101m", "\x1b[45m"];
const FOREGROUNDS: [&str; 8] =
    ["\x1b[90m", "\x1b[97m", "\x1b[93m", "\x1b[96m", "\x1b[94m", "\x1b[92m", "\x1b[91m", "\x1b[95m"];

/// The information entropy map displays a colored bar on the terminal visualizing the file's
/// local entropy from beginning to end.
#[derive(Default)]
pub struct Iemap {
    /// Whether a chunk was processed before.
    wrapped: bool,
}

/// `random.shuffle` for a generator that was seeded like `random.seed` does it.
fn shuffle(items: &mut [usize], generator: &mut MersenneTwister) {
    let mut bits = |k: u32| -> u64 {
        let word = generator.randbytes(4);
        (u32::from_le_bytes([word[0], word[1], word[2], word[3]]) >> (32 - k)) as u64
    };
    for i in (1..items.len()).rev() {
        let n = i as u64 + 1;
        let k = 64 - n.leading_zeros();
        let mut r = bits(k);
        while r >= n {
            r = bits(k);
        }
        items.swap(i, r as usize);
    }
}

impl Iemap {
    /// Everything that the unit writes to the standard error stream for one chunk, as the
    /// pieces that it writes one after the other.
    fn render(data: &Chunk, args: &Args) -> Result<Vec<String>> {
        let nobg = !args.flag("bgfill");
        let parts: Vec<&str> = args
            .list("label")
            .iter()
            .filter_map(|part| match part {
                Arg::Str(text) => Some(text.as_str()),
                _ => None,
            })
            .collect();
        let label = Formatter::new(data, vec![Positional::Chunk(data)], false).format(&parts.join(" "), false)?;
        let mut label =
            String::from_utf8(label).map_err(|_| Error::Value("the label is not valid UTF-8".to_string()))?;
        if !label.is_empty() {
            if !label.ends_with(' ') {
                label.push(' ');
            }
            if !label.starts_with(' ') {
                label.insert(0, ' ');
            }
        }

        let reset = format!("{}{}{}", BACKGROUNDS[0], term::FG_WHITE, term::RESET_ALL);
        let colors = if nobg { FOREGROUNDS } else { BACKGROUNDS };
        let mut header = "[".to_string();
        let mut header_length = 1i64;
        let footer_length = 4 + 7i64;

        if args.flag("legend") {
            let legend: String = colors.iter().enumerate().map(|(k, color)| format!("{}{}", color, k + 1)).collect();
            header = format!("[{}{}] {}", legend, reset, header);
            header_length += 3 + colors.len() as i64;
        }

        let terminal = term::terminal_size();
        let width = terminal - header_length - footer_length;
        if width < 16 {
            return Err(Error::Value(format!("computed terminal width {} is too small for heatmap", terminal)));
        }
        let width = width as usize;

        let size = data.data.len();
        let mut block_size = 1;
        let mut block_count = width;
        let mut chunk_size = 0;
        for candidate in 1..=width {
            block_size = candidate;
            block_count = width / block_size;
            chunk_size = size / block_count;
            if chunk_size > 1024 {
                break;
            }
        }

        let (q, remainder) = (width / block_size, width % block_size);
        let mut indices: Vec<usize> = (0..q).collect();
        let seed: u64 = data.data.iter().take(1024).map(|b| *b as u64).sum();
        shuffle(&mut indices, &mut MersenneTwister::from_int(&BigInt::from(seed)));

        let mut block_sizes = vec![block_size; q];
        let (q, r) = (remainder / block_count, remainder % block_count);
        for i in &indices {
            block_sizes[*i] += q;
        }
        for i in indices.iter().take(r) {
            block_sizes[*i] += 1;
        }

        let remainder = size % block_count;
        let mut chunk_sizes = vec![chunk_size; block_count];
        for i in indices.iter().take(remainder) {
            chunk_sizes[*i] += 1;
        }

        let filler = if nobg { args.str("fgchar")?.to_string() } else { " ".to_string() };
        let mut pieces = vec![header, term::FG_WHITE.to_string()];

        // The bar is filled with three fillers, the characters of the label, and then the
        // characters of the filler again and again.
        let mut prefix: Vec<String> = std::iter::repeat(filler.clone()).take(3).collect();
        prefix.extend(label.chars().map(String::from));
        let cycle: Vec<String> = filler.chars().map(String::from).collect();
        let mut taken = 0usize;
        let mut take = |count: usize| -> String {
            let mut out = String::new();
            for _ in 0..count {
                if taken < prefix.len() {
                    out.push_str(&prefix[taken]);
                } else if !cycle.is_empty() {
                    out.push_str(&cycle[(taken - prefix.len()) % cycle.len()]);
                } else {
                    break;
                }
                taken += 1;
            }
            out
        };

        let mut position = 0;
        let mut previous: Option<&str> = None;
        for (chunk_size, block_size) in chunk_sizes.iter().zip(&block_sizes) {
            let end = (position + chunk_size).min(size);
            let chunk = &data.data[position..end];
            position = end;
            let value = meta::entropy(chunk);
            let index = ((value * colors.len() as f64).floor() as usize).min(colors.len() - 1);
            let color = colors[index];
            let mut string = take(*block_size);
            if previous != Some(color) {
                string = format!("{}{}", color, string);
            }
            previous = Some(color);
            pieces.push(string);
        }

        pieces.push(format!("{}] [---.--%]", reset));
        let entropy = match data.meta.stored("entropy") {
            Some(Value::Float(value)) => *value,
            Some(other) => other.as_f64().unwrap_or(0.0),
            None => meta::entropy(&data.data),
        };
        pieces.push("\x08".repeat(footer_length as usize));
        pieces.push(format!("] [{:>7}]\n", format!("{:05.2}%", entropy * 100.0)));
        Ok(pieces)
    }
}

impl Unit for Iemap {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        term::enable_colors();
        // PYTHON_BUGS.md: the reference implementation takes hold of the standard error stream
        // before it lets `colorama` wrap it. The bar of the first chunk is therefore written
        // as it is, and only later bars lose their colour sequences when the stream is no
        // terminal.
        let colored = !self.wrapped || term::stderr_is_terminal();
        let pieces = Self::render(data, args);
        self.wrapped = true;
        for piece in pieces? {
            if colored {
                term::stderr(&piece);
            } else {
                term::stderr(&term::strip_ansi(&piece));
            }
        }
        if !term::isatty() {
            out.pass(data);
        }
        Ok(())
    }
}
