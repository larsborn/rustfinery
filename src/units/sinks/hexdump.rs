//! Hex dumps: a port of `HexDumpMetrics`, `hexdump` and `HexViewer` in `refinery.units.sinks`.

use crate::args::Args;
use crate::error::{Error, Result};

use super::term;

/// Floor division and modulus as Python computes them.
fn divmod(a: i64, b: i64) -> (i64, i64) {
    (a.div_euclid(b), a.rem_euclid(b))
}

#[derive(Clone, Debug)]
pub struct Metrics {
    pub hex_columns: i64,
    pub address_width: i64,
    /// The number of lines to show; `None` is no limit.
    pub line_count: Option<i64>,
    pub block_size: i64,
    pub big_endian: bool,
    pub padding: i64,
    pub expand: bool,
    pub max_width: i64,
    pub txt_separator: &'static str,
    pub hex_char_prefix: &'static str,
    pub hex_char_spacer: &'static str,
    pub txt_char_spacer: &'static str,
    pub hex_addr_spacer: &'static str,
}

impl Default for Metrics {
    fn default() -> Metrics {
        Metrics {
            hex_columns: 0,
            address_width: 0,
            line_count: Some(0),
            block_size: 1,
            big_endian: true,
            padding: 0,
            expand: false,
            max_width: 0,
            txt_separator: "  ",
            hex_char_prefix: "",
            hex_char_spacer: " ",
            txt_char_spacer: " ",
            hex_addr_spacer: ": ",
        }
    }
}

impl Metrics {
    /// The metrics that the options of a hex viewer ask for: a port of `HexViewer._get_metrics`.
    pub fn for_viewer(args: &Args, data_size: usize, line_count: Option<i64>, padding: i64) -> Result<Metrics> {
        let mut metrics = Metrics {
            hex_columns: args.i64("width")?,
            line_count,
            padding,
            expand: args.flag("expand"),
            block_size: args.i64("blocks")?,
            ..Metrics::default()
        };
        if !args.flag("narrow") {
            metrics.address_width = format!("{:X}", data_size).len() as i64;
        }
        if args.flag("dense") {
            metrics.hex_char_spacer = "";
        }
        if metrics.hex_columns == 0 {
            metrics.fit_to_width(0, false)?;
        }
        Ok(metrics)
    }

    pub fn hex_column_width(&self) -> i64 {
        // A field that is narrower than the number that it shows grows to fit it.
        let digits = (2 * self.block_size).max(1);
        self.hex_char_prefix.len() as i64 + digits + self.hex_char_spacer.len() as i64
    }

    pub fn txt_column_width(&self) -> i64 {
        self.block_size + if self.block_size > 1 { self.txt_char_spacer.len() as i64 } else { 0 }
    }

    fn get_max_width(&mut self) -> i64 {
        if self.max_width == 0 {
            self.max_width = term::terminal_size();
        }
        self.max_width
    }

    pub fn fit_to_width(&mut self, width: i64, allow_increase: bool) -> Result<()> {
        let mut padding = self.padding + self.txt_separator.len() as i64;
        if self.address_width != 0 {
            padding += self.address_width + self.hex_addr_spacer.len() as i64;
        }
        let width_max = if width != 0 { width } else { self.get_max_width() };
        let available = width_max - padding;
        let required = self.hex_column_width() + self.txt_column_width();
        if required == 0 {
            return Err(Error::ZeroDivision("integer division or modulo by zero".into()));
        }
        let (mut limit, r) = divmod(available, required);
        if r + self.hex_char_spacer.len() as i64 >= required {
            limit += 1;
        }
        if allow_increase || self.hex_columns == 0 || limit < self.hex_columns {
            self.hex_columns = limit;
        }
        if self.address_width != 0 {
            let gap = width_max - self.hexdump_width();
            self.address_width += gap;
        }
        Ok(())
    }

    pub fn hexdump_width(&self) -> i64 {
        let mut width = self.hex_columns * (self.hex_column_width() + self.txt_column_width());
        width -= self.hex_char_spacer.len() as i64;
        width += self.txt_separator.len() as i64;
        if self.address_width != 0 {
            width += self.address_width + self.hex_addr_spacer.len() as i64;
        }
        if self.block_size > 1 {
            width -= 1;
        }
        width
    }
}

/// Pads text on the right with spaces to the given number of characters.
fn ljust(text: &str, width: i64) -> String {
    let length = text.chars().count() as i64;
    let mut out = text.to_string();
    for _ in length..width {
        out.push(' ');
    }
    out
}

fn spaces(count: i64) -> String {
    " ".repeat(count.max(0) as usize)
}

fn printable(byte: u8) -> bool {
    (0x21..0x7F).contains(&byte)
}

/// The lines of a hex dump: a port of the function `hexdump`.
pub fn hexdump(data: &[u8], metrics: &Metrics, colorize: bool) -> Result<Vec<String>> {
    let hex_separator = metrics.hex_char_spacer;
    let txt_separator = metrics.txt_char_spacer;
    let hex_width = metrics.hex_column_width();
    let addr_width = metrics.address_width;
    let columns = metrics.hex_columns;
    let block_size = metrics.block_size;
    let color_reset = term::FG_RESET;

    if columns <= 0 {
        return Err(Error::Value("Requested width is too small.".into()));
    }
    if block_size <= 0 {
        // The reference implementation fails here in one of several ways, depending on the value.
        return Err(Error::Value("range() arg 3 must not be zero".into()));
    }
    if addr_width < 0 {
        return Err(Error::Value("Sign not allowed in string format specifier".into()));
    }

    let step = (columns * block_size) as usize;
    let block = block_size as usize;
    let digits = 2 * block;
    // PYTHON_BUGS.md: the address is the number of blocks before the line, not of bytes.
    let address = |lno: usize| format!("{:0width$X}", lno as i64 * columns, width = addr_width as usize);
    let total = data.len().div_ceil(step);
    let mut lines = Vec::new();
    let mut previous: Option<&[u8]> = None;
    let mut repetitions: i64 = 0;
    let mut skipped: i64 = 0;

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
                let mut line = format!("{}{}", spaces(pad), message);
                if colorize {
                    line = format!("{}{}{}", term::FG_LIGHTBLACK, line, color_reset);
                }
                if addr_width != 0 {
                    line = format!("{}{}{}", ".".repeat(addr_width as usize), metrics.hex_addr_spacer, line);
                }
                lines.push(line);
                skipped += repetitions - 1;
                repetitions = 0;
            }
        }

        if let Some(count) = metrics.line_count {
            if 0 < count && count <= lno as i64 - skipped {
                break;
            }
        }

        let mut line;
        let color_prefix;
        if !colorize {
            color_prefix = "";
            let dump: Vec<String> = crate::chunks::unpack(chunk, block, metrics.big_endian, 0, false)
                .iter()
                .map(|b| format!("{}{:0width$X}", metrics.hex_char_prefix, b, width = digits))
                .collect();
            let dump = dump.join(hex_separator);
            let preview: Vec<char> = chunk.iter().map(|b| if printable(*b) { *b as char } else { '.' }).collect();
            let preview: String = if block > 1 {
                let groups: Vec<String> = preview.chunks(block).map(|g| g.iter().collect()).collect();
                groups.join(txt_separator)
            } else {
                preview.into_iter().collect()
            };
            line = format!(
                "{}{}{}",
                ljust(&dump, hex_width * columns - hex_separator.len() as i64),
                metrics.txt_separator,
                ljust(&preview, columns)
            );
        } else {
            let byte_color = |value: u8| {
                if value == 0 {
                    term::FG_LIGHTBLACK
                } else if b" \t\n\r".contains(&value) {
                    term::FG_CYAN
                } else if !printable(value) {
                    term::FG_LIGHTRED
                } else {
                    color_reset
                }
            };
            color_prefix = color_reset;
            let mut current_color = color_reset;
            let mut hex = String::new();
            let mut asc = String::new();
            let prefix = metrics.hex_char_prefix;
            let mut remaining = hex_width * columns - hex_separator.len() as i64;
            for (k, b) in chunk.iter().enumerate() {
                if k % block == 0 {
                    if block > 1 && k != 0 {
                        asc.push_str(txt_separator);
                    }
                    if k != 0 {
                        hex.push_str(hex_separator);
                        remaining -= hex_separator.len() as i64;
                    }
                    if !prefix.is_empty() {
                        hex.push_str(prefix);
                        remaining -= prefix.len() as i64;
                    }
                }
                let color = byte_color(*b);
                if color != current_color {
                    hex.push_str(color);
                    asc.push_str(color);
                    current_color = color;
                }
                hex.push_str(&format!("{:02X}", b));
                remaining -= 2;
                asc.push(if printable(*b) { *b as char } else { '.' });
            }
            hex.push_str(color_reset);
            hex.push_str(&spaces(remaining));
            asc.push_str(color_reset);
            // PYTHON_BUGS.md: the colour sequences count towards the width that the text column
            // is padded to, so that it is not padded at all.
            line = format!("{}{}{}", hex, metrics.txt_separator, ljust(&asc, columns));
        }

        if addr_width != 0 {
            line = format!("{}{}: {}", color_prefix, address(lno), line);
        }

        lines.push(line);

        if !metrics.expand {
            previous = Some(chunk);
        }
    }
    Ok(lines)
}
