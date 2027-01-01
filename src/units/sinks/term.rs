//! The terminal as sinks see it: its width, whether output goes to it, and the standard error
//! stream that previews are written to.
//!
//! A port of `get_terminal_size` in `refinery.lib.tools`, of the settings in
//! `refinery.lib.environment` that sinks read, and of the `colorama` constants they use.

use std::cell::RefCell;
use std::io::{IsTerminal, Write};

pub const RESET_ALL: &str = "\x1b[0m";
pub const FG_RESET: &str = "\x1b[39m";
pub const FG_CYAN: &str = "\x1b[36m";
pub const FG_WHITE: &str = "\x1b[37m";
pub const FG_LIGHTBLACK: &str = "\x1b[90m";
pub const FG_LIGHTRED: &str = "\x1b[91m";

thread_local! {
    /// What was written to the standard error stream while it is captured.
    static CAPTURE: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
}

/// Starts to collect what sinks write to the standard error stream on this thread instead of
/// writing it. While that is so, no terminal is attached: the width is the default and output
/// is never held back.
pub fn capture() {
    CAPTURE.with(|c| *c.borrow_mut() = Some(Vec::new()));
}

/// Ends the capture and returns what was written.
pub fn captured() -> Vec<u8> {
    CAPTURE.with(|c| c.borrow_mut().take()).unwrap_or_default()
}

fn capturing() -> bool {
    CAPTURE.with(|c| c.borrow().is_some())
}

/// Writes text to the standard error stream.
pub fn stderr(text: &str) {
    let captured = CAPTURE.with(|c| match c.borrow_mut().as_mut() {
        Some(buffer) => {
            buffer.extend_from_slice(text.as_bytes());
            true
        }
        None => false,
    });
    if !captured {
        let stream = std::io::stderr();
        let mut lock = stream.lock();
        let _ = lock.write_all(text.as_bytes());
        let _ = lock.flush();
    }
}

/// Removes ANSI sequences like `colorama.AnsiToWin32` does it when it strips them.
pub fn strip_ansi(text: &str) -> String {
    const SOH: char = '\x01';
    const STX: char = '\x02';
    const ESC: char = '\x1b';
    const BEL: char = '\x07';
    let mut chars: Vec<char> = text.chars().collect();
    // Operating system commands. The reference removes the span of each match from the text
    // that earlier removals have already shortened; this is kept.
    let mut spans = Vec::new();
    let mut k = 0;
    while k < chars.len() {
        let start = if chars[k] == SOH && chars.get(k + 1) == Some(&ESC) { k + 1 } else { k };
        if chars[start] == ESC && chars.get(start + 1) == Some(&']') {
            if let Some(bell) = chars[start + 2..].iter().position(|c| *c == BEL) {
                let mut end = start + 2 + bell + 1;
                if chars.get(end) == Some(&STX) {
                    end += 1;
                }
                spans.push((k, end));
                k = end;
                continue;
            }
        }
        k += 1;
    }
    for (start, end) in spans {
        let start = start.min(chars.len());
        let end = end.min(chars.len());
        chars.drain(start..end);
    }
    // Control sequences.
    let mut out = String::new();
    let mut k = 0;
    while k < chars.len() {
        let start = if chars[k] == SOH && chars.get(k + 1) == Some(&ESC) { k + 1 } else { k };
        if chars[start] == ESC && chars.get(start + 1) == Some(&'[') {
            let mut end = start + 2;
            while chars.get(end).is_some_and(|c| *c == ';' || super::text::is_decimal(*c)) {
                end += 1;
            }
            if chars.get(end).is_some_and(|c| c.is_ascii_alphabetic()) {
                end += 1;
                if chars.get(end) == Some(&STX) {
                    end += 1;
                }
                k = end;
                continue;
            }
        }
        out.push(chars[k]);
        k += 1;
    }
    out
}

/// Whether the standard error stream is a terminal.
pub fn stderr_is_terminal() -> bool {
    !capturing() && std::io::stderr().is_terminal()
}

/// Whether text with ANSI colour sequences reaches the standard error stream as it is. On
/// Windows, the reference implementation writes through `colorama.AnsiToWin32`, which removes
/// the sequences unless the stream is a terminal; elsewhere they are always written.
pub fn stderr_keeps_colors() -> bool {
    !cfg!(windows) || (!capturing() && std::io::stderr().is_terminal())
}

/// Writes text with ANSI colour sequences to the standard error stream.
pub fn stderr_colored(text: &str) {
    if stderr_keeps_colors() {
        stderr(text);
    } else {
        stderr(&strip_ansi(text));
    }
}

/// Prepares the terminal behind the standard error stream for ANSI colour sequences.
pub fn enable_colors() {
    if !capturing() && std::io::stderr().is_terminal() {
        sys::enable_ansi();
    }
}

/// Whether the output of the unit goes to a terminal: a port of `Unit.isatty`.
///
/// Only the last unit of a shell pipeline can write to a terminal, and that is a process whose
/// program is the command line tool. A unit that runs inside a pipeline of this library hands
/// its output to the next unit or to the caller.
pub fn isatty() -> bool {
    if capturing() || !std::io::stdout().is_terminal() {
        return false;
    }
    // The unit is not told whether it is the one that writes to the standard output of the
    // process, so this is derived from the name of the program.
    std::env::current_exe()
        .ok()
        .and_then(|path| path.file_stem().map(|stem| stem.to_string_lossy().to_string()))
        .map(|stem| stem == "rf" || crate::unit::exists(&stem))
        .unwrap_or(false)
}

fn setting(name: &str) -> Option<String> {
    std::env::var(format!("REFINERY_{}", name)).ok()
}

/// An integer setting: a port of `EVInt`, which reads the value like `int(value, 0)`.
fn integer_setting(name: &str) -> Option<i64> {
    let value = setting(name)?;
    crate::pyexpr::parse_int(value.trim(), 0).ok().and_then(|n| num_traits::ToPrimitive::to_i64(&n))
}

/// A boolean setting: a port of `EVBool`.
fn boolean_setting(name: &str) -> Option<bool> {
    let value = setting(name)?.to_lowercase();
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    if value.chars().all(|c| c.is_ascii_digit()) {
        return Some(value.chars().any(|c| c != '0'));
    }
    match value {
        "no" | "off" | "false" | "disable" | "disabled" => Some(false),
        "yes" | "on" | "true" | "enable" | "enabled" | "active" => Some(true),
        _ => None,
    }
}

/// Whether the environment asks for output without colours.
pub fn colorless() -> bool {
    boolean_setting("COLORLESS").unwrap_or(false)
}

/// The width that output may have: the setting `REFINERY_TERM_SIZE` if it is positive, and
/// otherwise one less than the width of the terminal behind the standard error or the standard
/// output stream. Without a terminal the width is 99.
pub fn terminal_size() -> i64 {
    const DEFAULT: i64 = 100;
    if let Some(size) = integer_setting("TERM_SIZE") {
        if size > 0 {
            return size;
        }
    }
    let mut width = DEFAULT;
    if !capturing() {
        if std::io::stderr().is_terminal() {
            width = sys::columns(true).unwrap_or(DEFAULT);
        } else if std::io::stdout().is_terminal() {
            width = sys::columns(false).unwrap_or(DEFAULT);
        }
    }
    if width < 5 {
        DEFAULT
    } else {
        width - 1
    }
}

#[cfg(windows)]
mod sys {
    use std::ffi::c_void;

    #[repr(C)]
    #[derive(Default)]
    struct Coord {
        x: i16,
        y: i16,
    }

    #[repr(C)]
    #[derive(Default)]
    struct SmallRect {
        left: i16,
        top: i16,
        right: i16,
        bottom: i16,
    }

    #[repr(C)]
    #[derive(Default)]
    struct ScreenBufferInfo {
        size: Coord,
        cursor: Coord,
        attributes: u16,
        window: SmallRect,
        maximum: Coord,
    }

    extern "system" {
        fn GetStdHandle(which: u32) -> *mut c_void;
        fn GetConsoleScreenBufferInfo(handle: *mut c_void, info: *mut ScreenBufferInfo) -> i32;
        fn GetConsoleMode(handle: *mut c_void, mode: *mut u32) -> i32;
        fn SetConsoleMode(handle: *mut c_void, mode: u32) -> i32;
    }

    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    const STD_ERROR_HANDLE: u32 = -12i32 as u32;
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 4;

    fn handle(stderr: bool) -> *mut c_void {
        // SAFETY: the function takes no pointers and only returns a handle.
        unsafe { GetStdHandle(if stderr { STD_ERROR_HANDLE } else { STD_OUTPUT_HANDLE }) }
    }

    pub fn columns(stderr: bool) -> Option<i64> {
        let mut info = ScreenBufferInfo::default();
        // SAFETY: `info` is a valid, writable structure of the layout that the function fills.
        let ok = unsafe { GetConsoleScreenBufferInfo(handle(stderr), &mut info) };
        (ok != 0).then(|| info.window.right as i64 - info.window.left as i64 + 1)
    }

    pub fn enable_ansi() {
        let handle = handle(true);
        let mut mode = 0u32;
        // SAFETY: `mode` is a valid, writable integer; a handle that is no console is refused.
        unsafe {
            if GetConsoleMode(handle, &mut mode) != 0 {
                SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
            }
        }
    }
}

#[cfg(all(unix, any(target_os = "linux", target_os = "android", target_os = "macos")))]
mod sys {
    #[repr(C)]
    #[derive(Default)]
    struct WinSize {
        rows: u16,
        columns: u16,
        xpixel: u16,
        ypixel: u16,
    }

    extern "C" {
        fn ioctl(fd: i32, request: std::ffi::c_ulong, ...) -> i32;
    }

    #[cfg(target_os = "macos")]
    const TIOCGWINSZ: std::ffi::c_ulong = 0x4008_7468;
    #[cfg(not(target_os = "macos"))]
    const TIOCGWINSZ: std::ffi::c_ulong = 0x5413;

    pub fn columns(stderr: bool) -> Option<i64> {
        let mut size = WinSize::default();
        // SAFETY: `size` is a valid, writable structure of the layout that the request fills.
        let result = unsafe { ioctl(if stderr { 2 } else { 1 }, TIOCGWINSZ, &mut size as *mut WinSize) };
        (result == 0).then_some(size.columns as i64)
    }

    pub fn enable_ansi() {}
}

#[cfg(not(any(windows, all(unix, any(target_os = "linux", target_os = "android", target_os = "macos")))))]
mod sys {
    pub fn columns(_stderr: bool) -> Option<i64> {
        None
    }

    pub fn enable_ansi() {}
}
