//! Port of `refinery.lib.inno.delphi.strings`: the functions of Delphi's `SysUtils` that trim
//! texts.

fn blank(c: char) -> bool {
    c <= ' '
}

/// Delphi's `Trim`: removes every character up to the space from both ends.
pub fn trim(text: &str) -> &str {
    text.trim_matches(blank)
}

/// Delphi's `TrimLeft`: removes every character up to the space from the start.
pub fn trim_left(text: &str) -> &str {
    text.trim_start_matches(blank)
}

/// Delphi's `TrimRight`: removes every character up to the space from the end.
pub fn trim_right(text: &str) -> &str {
    text.trim_end_matches(blank)
}
