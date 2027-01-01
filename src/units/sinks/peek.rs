use std::cell::Cell;
use std::collections::VecDeque;
use std::rc::Rc;

use num_bigint::BigInt;
use num_traits::Signed;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::format::{size_repr, wrapped_repr};
use crate::frame::ChunkIter;
use crate::meta;
use crate::unit::{Out, Shared, Unit};
use crate::value::{self, Value};

use super::hexdump::{hexdump, Metrics};
use super::{term, text};

/// The width of the representation of a size, as `SizeInt.width`.
const SIZE_WIDTH: i64 = 9;

/// Preview data as a hex dump on standard error; use this as the last unit in a pipeline for
/// testing.
///
/// The filter looks one chunk ahead to tell `process` whether the chunk that it previews is the
/// last one of the frame, which is closed with a separator line.
#[derive(Default)]
pub struct Peek {
    last: Rc<Cell<bool>>,
}

/// The number of preview lines: `None` stands for no limit.
fn line_limit(args: &Args) -> Result<Option<i64>> {
    Ok(if args.flag("brief") {
        Some(1)
    } else if args.flag("all") {
        None
    } else {
        Some(args.i64("lines")?)
    })
}

fn gray(args: &Args) -> bool {
    args.flag("gray") || term::colorless()
}

fn text_of(value: &Value) -> Option<Vec<u8>> {
    match value {
        Value::Bytes(b) => Some(b.clone()),
        Value::Str(s) => Some(s.as_bytes().to_vec()),
        _ => None,
    }
}

fn percentage(value: f64) -> String {
    format!("{:05.2}%", value * 100.0)
}

/// The string that `_peekmeta` shows for the value of a variable. The value is wrapped by its
/// name as `LazyMetaOracle.autowrap` does it.
fn display(name: &str, value: &Value) -> Option<String> {
    let size = name == "size";
    let percent = name == "entropy" || name == "ic";
    Some(match value {
        Value::None => return None,
        Value::Bytes(_) | Value::Str(_) => wrapped_repr(&text_of(value).unwrap()).trim().to_string(),
        Value::Bool(b) if size => size_repr(&BigInt::from(*b as u8)).trim().to_string(),
        Value::Bool(b) if percent => percentage(*b as u8 as f64),
        Value::Bool(b) => if *b { "True" } else { "False" }.to_string(),
        Value::Int(i) if size => size_repr(i).trim().to_string(),
        Value::Int(i) if percent => percentage(value::bigint_to_f64(i)),
        Value::Int(i) => {
            if *i > BigInt::from(-1000) && *i < BigInt::from(1000) {
                i.to_string()
            } else if i.is_positive() {
                format!("0x{:X}", i)
            } else {
                format!("-0x{:X}", i.abs())
            }
        }
        Value::Float(f) if percent => percentage(*f),
        Value::Float(f) if size && f.is_finite() => {
            let truncated: BigInt = num_traits::FromPrimitive::from_f64(f.trunc()).unwrap_or_default();
            size_repr(&truncated).trim().to_string()
        }
        Value::Float(f) => format!("{:.4}", f),
        other => other.to_py_str(),
    })
}

fn clip(line: String, width: i64) -> String {
    let length = line.chars().count() as i64;
    if length <= width {
        return line;
    }
    // A slice that ends at a negative index counts from the end.
    let end = width - 3;
    let end = if end < 0 { (length + end).max(0) } else { end.min(length) };
    let mut clipped: String = line.chars().take(end as usize).collect();
    clipped.push_str("...");
    clipped
}

/// A variable that is derived from the data unless the chunk carries a value for it.
fn derived(data: &Chunk, name: &str) -> Result<Value> {
    if let Some(value) = data.meta.stored(name) {
        return Ok(value.clone());
    }
    meta::derive(name, &data.data).ok_or_else(|| Error::NotImplemented(format!("the meta variable {}", name)))
}

impl Peek {
    /// The lines that show the meta variables of the chunk: a port of `peek._peekmeta`.
    fn peekmeta(args: &Args, linewidth: i64, separator: String, data: &Chunk, peek: Option<String>) -> Vec<String> {
        let mut out = Vec::new();
        let meta = &data.meta;
        if meta.current.is_empty() && meta.tempval.is_empty() && peek.is_none() {
            return out;
        }
        let mut names: Vec<&str> = vec![meta::INDEX];
        names.extend(meta.tempval.keys().map(String::as_str));
        names.extend(meta.current.keys().map(String::as_str));
        let width = names.iter().map(|n| n.chars().count()).max().unwrap_or(0);
        let mut separator = Some(separator);
        if let Some(peek) = peek {
            out.extend(separator.take());
            out.push(clip(peek, linewidth));
        }
        names.sort_by(|a, b| (a.chars().count() <= 3, *a).cmp(&(b.chars().count() <= 3, *b)));
        for name in names {
            let value = if name == meta::INDEX {
                if !args.flag("index") {
                    continue;
                }
                match meta.index {
                    Some(index) => Value::int(index),
                    None => continue,
                }
            } else {
                match meta.current.get(name).or_else(|| meta.tempval.get(name)) {
                    Some(value) => value.clone(),
                    None => continue,
                }
            };
            let Some(value) = display(name, &value) else { continue };
            let metavar = format!("{:>width$} = {}", name, value, width = width + 2);
            out.extend(separator.take());
            out.push(clip(metavar, linewidth));
        }
        out
    }

    /// A port of `peek._trydecode`; `None` if the data cannot be shown as text in the codec.
    fn trydecode(
        args: &Args,
        data: &[u8],
        codec: Option<&str>,
        width: i64,
        linecount: Option<i64>,
    ) -> Result<Option<Vec<String>>> {
        // The reference computes `items[:abs(linecount)]`, which is everything without a limit.
        let limited = |mut lines: Vec<String>| {
            if let Some(count) = linecount {
                lines.truncate(count.unsigned_abs() as usize);
            }
            lines
        };
        let Some(codec) = codec else {
            let end = match linecount {
                Some(count) => (width * count).unsigned_abs().min(data.len() as u64) as usize,
                None => data.len(),
            };
            // The data is escaped like the unit `esc` does it in reverse and without quotes.
            let mut decoded: Vec<char> = Vec::new();
            for b in &data[..end] {
                let escape = match b {
                    0x07 => "\\a",
                    0x08 => "\\b",
                    0x0C => "\\f",
                    0x0A => "\\n",
                    0x0D => "\\r",
                    0x09 => "\\t",
                    0x0B => "\\v",
                    0x5C => "\\\\",
                    0x00..=0x1F | 0x7F..=0xFF => {
                        decoded.extend(format!("\\x{:02x}", b).chars());
                        continue;
                    }
                    _ => {
                        decoded.push(*b as char);
                        continue;
                    }
                };
                decoded.extend(escape.chars());
            }
            let length = decoded.len() as i64;
            let limit = match linecount {
                Some(count) => (count * width).min(length).abs(),
                None => length,
            };
            if width == 0 {
                return Err(Error::Value("range() arg 3 must not be zero".into()));
            }
            let mut result = Vec::new();
            let mut k = 0;
            while width > 0 && k < limit {
                let a = k.min(length) as usize;
                let b = (k + width).min(length) as usize;
                result.push(decoded[a..b].iter().collect());
                k += width;
            }
            return Ok(Some(result));
        };
        let Some(decoded) = text::decode(data, codec) else { return Ok(None) };
        let total = decoded.chars().count();
        if total == 0 {
            // No data decodes to an empty text with these codecs in this order; the reference
            // implementation would divide by zero here.
            return Ok(None);
        }
        // PYTHON_BUGS.md: line breaks and tabs count as unprintable characters.
        let count = decoded.chars().filter(|c| !text::is_unprintable(*c)).count();
        if (count as f64) / (total as f64) < 0.8 {
            return Ok(None);
        }
        let mut decoded = text::splitlines(&decoded);
        if args.count("decode") <= 1 {
            for line in decoded.iter_mut() {
                // PYTHON_BUGS.md: a tab is only expanded in a line that is cut off, and the
                // marker of the cut is coloured even in output that is otherwise not.
                let expanded = line.replace('\t', "    ");
                if text::display_length(&expanded) <= width {
                    continue;
                }
                let clipped = text::truncate(&expanded, width - 3);
                let (color, reset) = if gray(args) { ("", "") } else { (term::FG_LIGHTRED, term::RESET_ALL) };
                *line = format!("{}{}...{}", clipped, color, reset);
            }
            return Ok(Some(limited(decoded)));
        }
        let mut remaining = linecount;
        let mut result = Vec::new();
        for paragraph in decoded {
            if remaining == Some(0) {
                break;
            }
            let max_lines = remaining.map(|r| (r + 1).abs());
            let wrapped: Vec<String> = text::wrap(&text::bleach(&paragraph), width, max_lines)?
                .iter()
                .flat_map(|line| text::splitlines(line))
                .collect();
            remaining = remaining.map(|r| r - wrapped.len() as i64);
            result.extend(wrapped);
        }
        Ok(Some(limited(result)))
    }

    /// The lines of the preview: a port of `peek._peeklines`.
    fn peeklines(&self, data: &mut Chunk, args: &Args, colorize: bool) -> Result<Vec<String>> {
        let brief = args.flag("brief");
        let bare = args.flag("bare");
        let limit = line_limit(args)?;
        let mut codec: Option<&str> = None;
        let mut lines: Option<Vec<String>> = None;
        let mut last = self.last.get();
        let mut empty = true;
        let mut out = Vec::new();

        let index = if args.flag("index") { data.meta.index } else { None };
        let padding = match (brief, index) {
            (false, _) => 0,
            (true, None) => SIZE_WIDTH + 2,
            (true, Some(_)) => SIZE_WIDTH + 2 + 6,
        };

        let mut viewer = args.clone();
        if brief {
            viewer.set("narrow", crate::args::Arg::Bool(true));
        }
        let mut metrics = Metrics::for_viewer(&viewer, data.data.len(), limit, padding)?;
        if brief {
            metrics.address_width = 0;
            metrics.fit_to_width(0, true)?;
        }

        let mut sepsize = metrics.hexdump_width();
        let width = args.i64("width")?;
        let txtsize = if width != 0 { width } else { sepsize };

        if limit != Some(0) && !data.data.is_empty() {
            if args.flag("escape") {
                lines = Self::trydecode(args, &data.data, None, txtsize, metrics.line_count)?;
            }
            if args.count("decode") > 0 {
                for candidate in text::CODECS {
                    lines = Self::trydecode(args, &data.data, Some(candidate), txtsize, metrics.line_count)?;
                    if lines.as_ref().is_some_and(|l| !l.is_empty()) {
                        codec = Some(candidate);
                        break;
                    }
                }
            }
            match lines {
                None => lines = Some(hexdump(&data.data, &metrics, colorize)?),
                Some(_) => sepsize = txtsize,
            }
        }

        let separator = |title: Option<&str>| -> String {
            let dashes = |n: i64| "-".repeat(n.max(0) as usize);
            match title {
                Some(title) if sepsize > title.chars().count() as i64 + 8 => {
                    format!("{}[{}]---", dashes(sepsize - title.chars().count() as i64 - 5), title)
                }
                _ => dashes(sepsize),
            }
        };

        if brief {
            last = false;
        } else if !bare {
            let level = args.count("meta");
            let mut line = separator(None);
            let mut peek = None;
            if data.data.is_empty() {
                if limit != Some(0) {
                    line = separator(Some("empty chunk"));
                }
            } else if limit != Some(0) && level == 0 {
                let show = |name: &str, value: Value| display(name, &value).unwrap_or_default();
                let mut text = show("size", derived(data, "size")?);
                if data.data.len() <= 5_000_000 {
                    text = format!("{}; {} entropy", text, show("entropy", derived(data, "entropy")?));
                }
                let magic = derived(data, "magic")?;
                let magic = match text_of(&magic) {
                    Some(bytes) => String::from_utf8_lossy(&bytes).to_string(),
                    None => magic.to_py_str(),
                };
                peek = Some(format!("{}; {}", text, magic));
            }
            if level > 0 {
                for name in ["size", "magic", "entropy"] {
                    let value = derived(data, name)?;
                    data.meta.set(name, value);
                }
            }
            if level > 1 {
                for name in ["crc32", "sha256"] {
                    let value = derived(data, name)?;
                    data.meta.set(name, value);
                }
            }
            // PYTHON_BUGS.md: a third level only computes the remaining variables in the
            // reference and does not show them, so there is nothing to do for it.
            for line in Self::peekmeta(args, metrics.hexdump_width(), line, data, peek) {
                empty = false;
                out.push(line);
            }
        }

        if let Some(lines) = lines.filter(|l| !l.is_empty()) {
            empty = false;
            if !brief {
                out.push(separator(codec));
                out.extend(lines);
            } else {
                let size = size_repr(&BigInt::from(data.data.len()));
                let mut line = format!("{}: {}", size, lines[0]);
                if let Some(index) = index {
                    line = format!("#{:03}: {}", index, line);
                }
                out.push(line);
            }
        }

        if last && (bare || !empty) {
            out.push(separator(None));
        }
        Ok(out)
    }
}

impl Unit for Peek {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        if args.count("decode") > 0 && args.flag("escape") {
            return Err(Error::Value("The decode and esc options are exclusive.".into()));
        }
        Ok(())
    }

    fn filter(&mut self, mut chunks: ChunkIter, args: &Shared) -> ChunkIter {
        term::enable_colors();
        let last = self.last.clone();
        let brief = args.get().flag("brief");
        let mut discarded = 0usize;
        let mut buffer: VecDeque<Chunk> = VecDeque::new();
        let mut started = false;
        let mut done = false;
        let report = move |discarded: usize| {
            if discarded > 0 {
                term::stderr(&format!(
                    "warning in peek: discarded {} invisible chunks to prevent them from leaking into the terminal.\n",
                    discarded
                ));
            }
        };
        Box::new(std::iter::from_fn(move || {
            if done {
                return None;
            }
            macro_rules! pull {
                () => {
                    match chunks.next() {
                        Some(Ok(chunk)) => Some(chunk),
                        Some(Err(error)) => {
                            done = true;
                            return Some(Err(error));
                        }
                        None => None,
                    }
                };
            }
            if brief {
                loop {
                    let Some(chunk) = pull!() else {
                        done = true;
                        report(discarded);
                        return None;
                    };
                    if !chunk.visible() && term::isatty() {
                        discarded += 1;
                        continue;
                    }
                    last.set(false);
                    return Some(Ok(chunk));
                }
            }
            // The buffer holds the chunk to show at its back and the one after it at its front.
            if !started {
                started = true;
                for _ in 0..2 {
                    if let Some(chunk) = pull!() {
                        buffer.push_front(chunk);
                    }
                }
            } else if let Some(chunk) = pull!() {
                buffer.push_front(chunk);
            }
            loop {
                if buffer.is_empty() {
                    done = true;
                    report(discarded);
                    return None;
                }
                let tty = term::isatty();
                let mut result = None;
                if tty && !buffer[0].visible() {
                    buffer.pop_front();
                    discarded += 1;
                } else {
                    let item = buffer.pop_back().unwrap();
                    if !item.visible() && tty {
                        discarded += 1;
                    } else {
                        last.set(buffer.is_empty());
                        result = Some(item);
                    }
                }
                if let Some(item) = result {
                    return Some(Ok(item));
                }
                if let Some(chunk) = pull!() {
                    buffer.push_front(chunk);
                }
            }
        }))
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let stdout = args.flag("stdout");
        let colorize = !gray(args) && !stdout;
        let lines = self.peeklines(data, args, colorize)?;
        if stdout {
            let mut output = Vec::new();
            for line in lines {
                output.extend_from_slice(line.as_bytes());
                output.push(b'\n');
            }
            out.emit(output);
            return Ok(());
        }
        for line in lines {
            // Each line is written on its own, so that no sequence continues on the next one.
            if colorize {
                term::stderr_colored(&line);
                term::stderr("\n");
            } else {
                term::stderr(&format!("{}\n", line));
            }
        }
        if term::isatty() {
            // Nothing is forwarded to a terminal.
            out.emit(Vec::new());
        } else {
            out.pass(data);
        }
        Ok(())
    }
}
