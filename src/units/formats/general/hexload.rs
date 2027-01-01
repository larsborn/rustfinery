//! `hexload`: converts hex dumps back to the original data and vice versa.
//!
//! The reverse operation is the hex viewer of `refinery.units.sinks`; the part of it that this
//! unit uses is ported here, so that the unit does not depend on the group of the sinks.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::pyre::{Flags, Regex};
use crate::unit::{Out, Unit};

/// Convert hex dumps back to the original data and vice versa.
#[derive(Default)]
pub struct HexLoad;

/// The pattern `_ENCODED_BYTES` of the reference implementation.
const ENCODED_BYTES: &str = r"(?ix)(?:^|(?<=\s))                      # encoded byte patches must be prefixed by white space
(?:
    (?:                                 # separated chunks of hex data
        [a-f0-9]{2}                     # hexadecimal chunk; single byte (two hexadecimal letters)
        \s{1,2}                         # encoded byte followed by whitespace
        (?:                             # at least one more encoded byte
            [a-f0-9]{2}                 # followed by more encoded bytes
            (?:\s{1,2}[a-f0-9]{2})*     # unless it was just a single byte
        )?
    )
    | (?:[a-f0-9]{4}\s{1,2}             # 2-byte chunks
      (?:[a-f0-9]{4}
      (?:\s{1,2}[a-f0-9]{4})*)?)
    | (?:[a-f0-9]{8}\s{1,2}             # 4-byte chunks
      (?:[a-f0-9]{8}
      (?:\s{1,2}[a-f0-9]{8})*)?)
    | (?:(?:[a-f0-9]{2})+)              # continuous line of hexadecimal characters
)(?=\s|$)                               # terminated by a whitespace or line end
";

/// `str.isspace` for one character, which is also what `\s` matches in a pattern for text.
fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

/// `str.splitlines` without the line ends.
fn splitlines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut chars = text.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        if !matches!(c, '\n' | '\r' | '\x0B' | '\x0C' | '\x1C' | '\x1D' | '\x1E' | '\u{85}' | '\u{2028}' | '\u{2029}') {
            continue;
        }
        lines.push(&text[start..at]);
        start = at + c.len_utf8();
        if c == '\r' {
            if let Some((_, '\n')) = chars.peek() {
                chars.next();
                start += 1;
            }
        }
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}

/// The order in which CPython iterates over a set of small integers that were added to it in
/// the given order: a port of `set_add_entry` and `set_table_resize`. The unit of the reference
/// implementation chooses among columns of equal width by this order.
fn set_order(keys: &[usize]) -> Vec<usize> {
    const LINEAR_PROBES: usize = 9;
    const PERTURB_SHIFT: u32 = 5;
    fn insert(table: &mut [Option<usize>], key: usize) {
        let mask = table.len() - 1;
        let mut perturb = key;
        let mut i = key & mask;
        loop {
            let probes = if i + LINEAR_PROBES <= mask { LINEAR_PROBES } else { 0 };
            if let Some(free) = (i..=i + probes).find(|k| table[*k].is_none()) {
                table[free] = Some(key);
                return;
            }
            perturb >>= PERTURB_SHIFT;
            i = (i.wrapping_mul(5).wrapping_add(1).wrapping_add(perturb)) & mask;
        }
    }
    let mut table: Vec<Option<usize>> = vec![None; 8];
    let mut used = 0usize;
    for key in keys {
        insert(&mut table, *key);
        used += 1;
        let mask = table.len() - 1;
        if used * 5 >= mask * 3 {
            let minused = if used > 50000 { used * 2 } else { used * 4 };
            let mut size = 8;
            while size <= minused {
                size <<= 1;
            }
            let mut grown = vec![None; size];
            for key in table.iter().flatten() {
                insert(&mut grown, *key);
            }
            table = grown;
        }
    }
    table.into_iter().flatten().collect()
}

/// `bytes.fromhex`: pairs of hexadecimal digits, with ASCII whitespace between them.
fn fromhex(text: &[char]) -> Result<Vec<u8>> {
    let fail = |at: usize| Error::Value(format!("non-hexadecimal number found in fromhex() arg at position {}", at));
    if let Some(at) = text.iter().position(|c| !c.is_ascii()) {
        return Err(fail(at));
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let mut k = 0;
    while k < text.len() {
        if matches!(text[k], ' ' | '\t' | '\n' | '\r' | '\x0B' | '\x0C') {
            k += 1;
            continue;
        }
        let high = text[k].to_digit(16).ok_or_else(|| fail(k))?;
        let low = text.get(k + 1).and_then(|c| c.to_digit(16)).ok_or_else(|| fail(k + 1))?;
        out.push((high << 4 | low) as u8);
        k += 2;
    }
    Ok(out)
}

/// Whether the decoded bytes are shown somewhere in the text preview of their line: every
/// printable byte has to be there, and any character can stand for another byte.
fn preview_matches(decoded: &[u8], preview: &[char]) -> bool {
    if decoded.len() > preview.len() {
        return false;
    }
    (0..=preview.len() - decoded.len()).any(|start| {
        decoded.iter().zip(&preview[start..]).all(|(byte, c)| match byte {
            0x21..=0x7E => *c == *byte as char,
            _ => true,
        })
    })
}

// ---------------------------------------------------------------------------------------------
// The hex viewer.

/// The width of the terminal as `refinery.lib.tools.get_terminal_size` reports it.
fn terminal_size() -> i64 {
    #[cfg(feature = "sinks")]
    {
        crate::units::sinks::term::terminal_size()
    }
    #[cfg(not(feature = "sinks"))]
    {
        // Without the sinks, the size of an attached terminal is not queried.
        std::env::var("REFINERY_TERM_SIZE")
            .ok()
            .and_then(|value| crate::pyexpr::parse_int(value.trim(), 0).ok())
            .and_then(|value| num_traits::ToPrimitive::to_i64(&value))
            .filter(|size| *size > 0)
            .unwrap_or(99)
    }
}

/// The class `HexDumpMetrics`.
struct Metrics {
    hex_columns: i64,
    address_width: i64,
    block_size: i64,
    expand: bool,
    max_width: i64,
    hex_char_spacer: &'static str,
}

const TXT_SEPARATOR: &str = "  ";
const TXT_CHAR_SPACER: &str = " ";
const HEX_ADDR_SPACER: &str = ": ";

impl Metrics {
    /// `HexViewer._get_metrics`.
    fn new(args: &Args, data_size: usize) -> Result<Metrics> {
        let mut metrics = Metrics {
            hex_columns: args.i64("width")?,
            address_width: 0,
            block_size: args.i64("blocks")?,
            expand: args.flag("expand"),
            max_width: 0,
            hex_char_spacer: if args.flag("dense") { "" } else { " " },
        };
        if !args.flag("narrow") {
            metrics.address_width = format!("{:X}", data_size).len() as i64;
        }
        if metrics.hex_columns == 0 {
            metrics.fit_to_width(false)?;
        }
        Ok(metrics)
    }

    fn hex_column_width(&self) -> Result<i64> {
        if self.block_size < 0 {
            return Err(Error::Value("Invalid format specifier".into()));
        }
        // A field that is narrower than the number that it shows grows to fit it.
        Ok((2 * self.block_size).max(1) + self.hex_char_spacer.len() as i64)
    }

    fn txt_column_width(&self) -> i64 {
        self.block_size + if self.block_size > 1 { TXT_CHAR_SPACER.len() as i64 } else { 0 }
    }

    fn fit_to_width(&mut self, allow_increase: bool) -> Result<()> {
        let mut padding = TXT_SEPARATOR.len() as i64;
        if self.address_width != 0 {
            padding += self.address_width + HEX_ADDR_SPACER.len() as i64;
        }
        if self.max_width == 0 {
            self.max_width = terminal_size();
        }
        let width_max = self.max_width;
        let available = width_max - padding;
        let required = self.hex_column_width()? + self.txt_column_width();
        if required == 0 {
            return Err(Error::ZeroDivision("integer division or modulo by zero".into()));
        }
        let (mut limit, r) = (available.div_euclid(required), available.rem_euclid(required));
        if r + self.hex_char_spacer.len() as i64 >= required {
            limit += 1;
        }
        if allow_increase || self.hex_columns == 0 || limit < self.hex_columns {
            self.hex_columns = limit;
        }
        if self.address_width != 0 {
            let gap = width_max - self.hexdump_width()?;
            self.address_width += gap;
        }
        Ok(())
    }

    fn hexdump_width(&self) -> Result<i64> {
        let mut width = self.hex_columns * (self.hex_column_width()? + self.txt_column_width());
        width -= self.hex_char_spacer.len() as i64;
        width += TXT_SEPARATOR.len() as i64;
        if self.address_width != 0 {
            width += self.address_width + HEX_ADDR_SPACER.len() as i64;
        }
        if self.block_size > 1 {
            width -= 1;
        }
        Ok(width)
    }
}

/// Pads text on the right with spaces to the given number of characters.
fn ljust(text: &mut String, width: i64) {
    let length = text.chars().count() as i64;
    for _ in length..width {
        text.push(' ');
    }
}

/// The lines of a hex dump without colours: a port of the function `hexdump`. The lines are
/// passed to the callback one by one, since an error can follow lines that were already shown.
fn hexdump(data: &[u8], metrics: &Metrics, mut emit: impl FnMut(String)) -> Result<()> {
    let hex_separator = metrics.hex_char_spacer;
    let hex_width = metrics.hex_column_width()?;
    let addr_width = metrics.address_width;
    let columns = metrics.hex_columns;
    let block_size = metrics.block_size;

    if columns <= 0 {
        return Err(Error::Value("Requested width is too small.".into()));
    }
    if block_size <= 0 {
        return Err(Error::Value("range() arg 3 must not be zero".into()));
    }
    let negative_width = || Error::Value("Sign not allowed in string format specifier".into());

    let step = (columns * block_size) as usize;
    let block = block_size as usize;
    let digits = 2 * block;
    let total = data.len().div_ceil(step);
    let mut previous: Option<&[u8]> = None;
    let mut repetitions: i64 = 0;

    for lno in 0..total {
        let last = lno + 1 == total;
        let offset = lno * step;
        let chunk = &data[offset..(offset + step).min(data.len())];
        if !metrics.expand {
            if previous == Some(chunk) && !last {
                repetitions += 1;
                continue;
            } else if repetitions > 0 {
                let format_length = " {} repetitions".len() as i64;
                let message = format!(" {} repetitions", repetitions);
                let pad = (hex_width * columns - format_length + 1).div_euclid(2);
                let pad = pad - message.len() as i64 + format_length;
                let mut line = format!("{}{}", " ".repeat(pad.max(0) as usize), message);
                if addr_width != 0 {
                    let width = usize::try_from(addr_width).map_err(|_| negative_width())?;
                    line = format!("{}{}{}", ".".repeat(width.max(1)), HEX_ADDR_SPACER, line);
                }
                emit(line);
                repetitions = 0;
            }
        }

        let dump: Vec<String> = crate::chunks::unpack(chunk, block, true, 0, false)
            .iter()
            .map(|b| format!("{:0width$X}", b, width = digits))
            .collect();
        let mut line = dump.join(hex_separator);
        ljust(&mut line, hex_width * columns - hex_separator.len() as i64);
        line.push_str(TXT_SEPARATOR);
        let preview: Vec<char> = chunk.iter().map(|b| if (0x21..0x7F).contains(b) { *b as char } else { '.' }).collect();
        let mut preview: String = if block > 1 {
            let groups: Vec<String> = preview.chunks(block).map(|g| g.iter().collect()).collect();
            groups.join(TXT_CHAR_SPACER)
        } else {
            preview.into_iter().collect()
        };
        ljust(&mut preview, columns);
        line.push_str(&preview);

        if addr_width != 0 {
            let width = usize::try_from(addr_width).map_err(|_| negative_width())?;
            line = format!("{:0width$X}: {}", lno as i64 * columns, line, width = width);
        }
        emit(line);

        if !metrics.expand {
            previous = Some(chunk);
        }
    }
    Ok(())
}

impl Unit for HexLoad {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let text = crate::structures::decode_utf8(&data.data)?;
        let lines: Vec<Vec<char>> = splitlines(&text)
            .into_iter()
            .filter(|line| !line.chars().all(is_space))
            .map(|line| line.chars().collect())
            .collect();
        if lines.is_empty() {
            // The reference implementation is a generator that ends here.
            return Ok(());
        }

        // The pattern is written for text, where it sees one character at a time and where all
        // Unicode spaces are white space. It is used on bytes here: one byte for each
        // character, a space for every kind of white space and a byte that matches nothing in
        // the pattern for every other character outside of ASCII.
        let pattern = Regex::new(ENCODED_BYTES.as_bytes(), Flags::NONE)?;
        let mut encoded_byte_matches: Vec<Vec<(usize, usize)>> = Vec::with_capacity(lines.len());
        for line in &lines {
            let subject: Vec<u8> = line
                .iter()
                .map(|c| match *c {
                    '\t' => b'\t',
                    c if is_space(c) => b' ',
                    c if c.is_ascii() => c as u8,
                    _ => 0x80,
                })
                .collect();
            let matches = pattern.find_iter(&subject, 0, usize::MAX).map(|m| (m.start(), m.end() - m.start())).collect();
            encoded_byte_matches.push(matches);
        }

        // The offsets at which every line has a match, in the order of the last line.
        let length_at = |matches: &[(usize, usize)], offset: usize| {
            matches.binary_search_by_key(&offset, |(start, _)| *start).ok().map(|at| matches[at].1)
        };
        let mut offsets: Vec<usize> = encoded_byte_matches[0].iter().map(|(start, _)| *start).collect();
        for matches in &encoded_byte_matches[1..] {
            let known = offsets;
            offsets = matches.iter().map(|(start, _)| *start).filter(|o| known.binary_search(o).is_ok()).collect();
        }
        if offsets.is_empty() {
            return Err(Error::Value("unable to determine the position of the hex bytes in this dump".into()));
        }
        let midpoint = encoded_byte_matches.len() / 2;
        let mut best: Option<(usize, usize)> = None;
        for offset in set_order(&offsets) {
            let mut lengths: Vec<usize> =
                encoded_byte_matches.iter().filter_map(|matches| length_at(matches, offset)).collect();
            lengths.sort_unstable();
            let length = lengths[midpoint];
            // Among columns of the same width, the first one in the order of the set is chosen.
            match best {
                Some((_, longest)) if length <= longest => {}
                _ => best = Some((offset, length)),
            }
        }
        let (offset, length) = best.unwrap_or((0, 0));
        let end = offset + length;

        let mut result: Vec<u8> = Vec::new();
        // The decoded length, the length of the preview and whether the preview shows the bytes.
        let mut line_checks: Vec<(usize, usize, bool)> = Vec::new();
        for (k, check) in lines.iter().enumerate() {
            let shown = || check.iter().collect::<String>();
            let mut encoded = &check[offset.min(check.len())..end.min(check.len())];
            let onlyhex = encoded.iter().take_while(|c| is_space(**c) || c.is_ascii_hexdigit()).count();
            if onlyhex == 0 {
                args.log_warn(format!("ignoring line without hexadecimal data: {}", shown()));
                continue;
            }
            if onlyhex != encoded.len() {
                if k + 1 != lines.len() {
                    args.log_warn(format!("ignoring line with mismatching hex data length: {}", shown()));
                    continue;
                }
                encoded = &encoded[..onlyhex];
            }
            let decoded = fromhex(encoded)?;
            result.extend_from_slice(&decoded);
            let preview = &check[end.min(check.len())..];
            let matched = preview.is_empty() || preview_matches(&decoded, preview);
            line_checks.push((decoded.len(), preview.len(), matched));
        }

        // All lines but the last one have to decode to the same number of bytes.
        let mut sizes: Vec<usize> = Vec::new();
        for (decoded_length, _, _) in line_checks.iter().rev().skip(1).rev() {
            if !sizes.contains(decoded_length) {
                sizes.push(*decoded_length);
            }
            if sizes.len() > 1 {
                return Err(Error::Partial { message: "inconsistent text preview sizes".into(), partial: result });
            }
        }

        for (k, (_, preview_length, matched)) in line_checks.iter().enumerate() {
            if *preview_length != 0 && !matched {
                // The reference implementation numbers the lines that it decoded, but shows the
                // line with that number among all lines, see PYTHON_BUGS.md.
                let shown: String = lines[k].iter().collect();
                args.log_warn(format!("preview mismatch in line {}: {}", k + 1, shown));
            }
        }

        if !result.is_empty() {
            out.emit(result);
        }
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let mut metrics = Metrics::new(args, data.data.len())?;
        if args.i64("width")? == 0 {
            metrics.fit_to_width(true)?;
        }
        hexdump(&data.data, &metrics, |line| out.emit(line.into_bytes()))
    }
}
