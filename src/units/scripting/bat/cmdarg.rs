//! The unit `cmdarg`.

use std::cell::RefCell;
use std::rc::Rc;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::scripts::bat::model::{BatError, Parsed, Part, Statement};
use crate::scripts::bat::pystr::{self, ntpath};
use crate::scripts::bat::util::{cmd_unquote, parse_start_arguments, split_arguments};
use crate::scripts::bat::{with_large_stack, BatchParser, BatchState, StateOptions};
use crate::unit::{Out, Unit};

/// A byte that is not valid UTF-8 is kept as a character of this range, like the error
/// handler `surrogateescape` of Python keeps it as a lone surrogate.
const ESCAPE: u32 = 0x10FF00;

fn decode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len());
    let mut rest = data;
    loop {
        match std::str::from_utf8(rest) {
            Ok(text) => {
                out.push_str(text);
                return out;
            }
            Err(error) => {
                let valid = error.valid_up_to();
                out.push_str(&String::from_utf8_lossy(&rest[..valid]));
                let bad = error.error_len().unwrap_or(rest.len() - valid);
                for b in &rest[valid..valid + bad] {
                    out.extend(char::from_u32(ESCAPE + *b as u32));
                }
                rest = &rest[valid + bad..];
            }
        }
    }
}

fn escaped(c: char) -> bool {
    (ESCAPE + 0x80..=ESCAPE + 0xFF).contains(&(c as u32))
}

fn encode(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut buffer = [0u8; 4];
    for c in text.chars() {
        if escaped(c) {
            out.push((c as u32 - ESCAPE) as u8);
        } else {
            out.extend_from_slice(c.encode_utf8(&mut buffer).as_bytes());
        }
    }
    out
}

/// Splits a command line into argv using MSVC CRT rules.
fn split_argv(cmdline: &str) -> Vec<String> {
    let chars: Vec<char> = cmdline.chars().collect();
    let n = chars.len();
    let mut args = Vec::new();
    let mut buf = String::new();
    let mut i = 0;
    let mut quoted = false;
    while i < n {
        let c = chars[i];
        if c == '\\' {
            let mut bs = 0;
            while i < n && chars[i] == '\\' {
                bs += 1;
                i += 1;
            }
            if i < n && chars[i] == '"' {
                buf.extend(std::iter::repeat('\\').take(bs / 2));
                if bs % 2 == 1 {
                    buf.push('"');
                } else {
                    quoted = !quoted;
                }
                i += 1;
            } else {
                buf.extend(std::iter::repeat('\\').take(bs));
            }
        } else if c == '"' {
            quoted = !quoted;
            i += 1;
        } else if (c == ' ' || c == '\t') && !quoted {
            if !buf.is_empty() {
                args.push(std::mem::take(&mut buf));
            }
            i += 1;
        } else {
            buf.push(c);
            i += 1;
        }
    }
    if !buf.is_empty() {
        args.push(buf);
    }
    args
}

/// Splits a command line into the name of the program and the text of its arguments.
fn split_program(cmdline: &str) -> (String, String) {
    if let Some(rest) = cmdline.strip_prefix('"') {
        let (program, _, arguments) = pystr::partition(rest, "\"");
        return (program.to_string(), pystr::lstrip(arguments).to_string());
    }
    let parts = pystr::split_max(cmdline, 1);
    (parts.first().copied().unwrap_or("").to_string(), parts.get(1).copied().unwrap_or("").to_string())
}

/// The command line that cmd hands to the program when it runs the given text: its escapes
/// are removed and variable references stay as written. The result is `None` unless the text
/// is one command without redirected streams.
fn command_as_run(command: &str) -> std::result::Result<Option<String>, BatError> {
    for line in pystr::splitlines(command, false) {
        // The reference cannot encode such text for the lexer.
        let line: Vec<char> = line.chars().collect();
        if let Some(first) = line.iter().position(|c| escaped(*c)) {
            let count = line[first..].iter().take_while(|c| escaped(**c)).count();
            let what = if count == 1 {
                format!("character '\\udc{:02x}' in position {}", line[first] as u32 - ESCAPE, first)
            } else {
                format!("characters in position {}-{}", first, first + count - 1)
            };
            return Err(BatError::Python(
                "UnicodeEncodeError",
                format!("'utf-16-le' codec can't encode {}: surrogates not allowed", what),
            ));
        }
    }
    let mut state = BatchState::new(StateOptions { cmdline: true, ..StateOptions::default() })?;
    state.undefined_variables = true;
    let mut parser = BatchParser::new(command, Some(Rc::new(RefCell::new(state))))?;
    let statements = match parser.parse_all(0) {
        Ok(statements) => statements,
        Err(error) if error.is_emulator_exception() => return Ok(None),
        Err(error) => return Err(error),
    };
    let [Parsed::Sequence(sequence)] = statements.as_slice() else { return Ok(None) };
    if !sequence.tail.is_empty() {
        return Ok(None);
    }
    let Statement::Pipeline(pipeline) = &sequence.head else { return Ok(None) };
    let [Part::Command(part)] = pipeline.parts.as_slice() else { return Ok(None) };
    if !part.redirects.is_empty() {
        return Ok(None);
    }
    Ok(Some(part.fragments.iter().map(|f| f.text.as_str()).collect()))
}

const PARAM_WITH_NEXT_ARG: &[&str] = &[
    "executionpolicy",
    "ep",
    "windowstyle",
    "configurationname",
    "custompipename",
    "settingsfile",
    "workingdirectory",
    "encodedarguments",
    "encodedargument",
    "outputformat",
    "inputformat",
];

const KNOWN_SWITCHES: &[(&str, &str)] = &[
    ("command", "c"),
    ("encodedcommand", "e"),
    ("file", "f"),
    ("executionpolicy", "ex"),
    ("ep", "ep"),
    ("windowstyle", "w"),
    ("noprofile", "nop"),
    ("noninteractive", "noni"),
    ("nologo", "nol"),
    ("noexit", "noe"),
    ("sta", "s"),
    ("mta", "m"),
    ("outputformat", "o"),
    ("inputformat", "inp"),
    ("configurationname", "con"),
    ("custompipename", "cu"),
    ("settingsfile", "se"),
    ("workingdirectory", "wo"),
    ("encodedarguments", "encodeda"),
    ("encodedargument", "encodeda"),
    ("version", "v"),
    ("login", "l"),
    ("help", "h"),
];

/// Matches a PowerShell command-line switch by its prefix, respecting the minimum length of
/// the prefix that makes it unique.
fn match_switch(key: &str) -> Option<&'static str> {
    let key = pystr::lower(key.trim_start_matches(['-', '/']));
    if key.is_empty() {
        return None;
    }
    let size = pystr::len(&key);
    KNOWN_SWITCHES.iter().find(|(param, min_prefix)| param.starts_with(&key) && size >= min_prefix.len()).map(|(p, _)| *p)
}

fn executable_name(program: &str) -> String {
    pystr::lower(ntpath::basename(program.trim_matches('\'')))
}

fn strip_outer_quotes(text: &str) -> &str {
    let text = pystr::strip(text);
    if text.len() < 2 || !text.starts_with('"') || !text.ends_with('"') {
        return text;
    }
    let inner = &text[1..text.len() - 1];
    let bs = inner.len() - inner.trim_end_matches('\\').len();
    if bs % 2 == 0 {
        inner
    } else {
        text
    }
}

/// `base64.b64decode` of text: characters outside of the alphabet are ignored.
fn b64decode(blob: &str) -> Result<Vec<u8>> {
    if !blob.is_ascii() {
        return Err(Error::Value("string argument should contain only ASCII characters".into()));
    }
    let mut out = Vec::with_capacity(blob.len() * 3 / 4);
    let mut quad_pos = 0;
    let mut leftchar = 0u8;
    let mut pads = 0;
    let mut count = 0;
    for c in blob.bytes() {
        if c == b'=' {
            if quad_pos >= 2 {
                pads += 1;
                if quad_pos + pads >= 4 {
                    return Ok(out);
                }
            }
            continue;
        }
        let this = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        pads = 0;
        count += 1;
        match quad_pos {
            0 => {
                quad_pos = 1;
                leftchar = this;
            }
            1 => {
                quad_pos = 2;
                out.push((leftchar << 2) | (this >> 4));
                leftchar = (this & 0x0F) << 4;
            }
            2 => {
                quad_pos = 3;
                out.push(leftchar | (this >> 2));
                leftchar = (this & 0x03) << 6;
            }
            _ => {
                quad_pos = 0;
                out.push(leftchar | this);
                leftchar = 0;
            }
        }
    }
    match quad_pos {
        0 => Ok(out),
        1 => Err(Error::Value(format!(
            "Invalid base64-encoded string: number of data characters ({}) cannot be 1 more than a multiple of 4",
            count
        ))),
        _ => Err(Error::Value("Incorrect padding".into())),
    }
}

/// `codecs.decode(raw, 'utf-16-le')`.
fn decode_utf16(raw: &[u8]) -> Result<String> {
    let units: Vec<u16> = raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let fail = |start: usize, end: usize, reason: &str| {
        Err(Error::Value(format!("'utf-16-le' codec can't decode bytes in position {}-{}: {}", start, end, reason)))
    };
    let mut out = String::with_capacity(units.len());
    let mut k = 0;
    while k < units.len() {
        let unit = units[k];
        match unit {
            0xD800..=0xDBFF => match units.get(k + 1) {
                None => return fail(2 * k, raw.len() - 1, "unexpected end of data"),
                Some(low @ 0xDC00..=0xDFFF) => {
                    let code = 0x10000 + (((unit as u32) - 0xD800) << 10) + (*low as u32 - 0xDC00);
                    out.extend(char::from_u32(code));
                    k += 2;
                }
                Some(_) => return fail(2 * k, 2 * k + 1, "illegal UTF-16 surrogate"),
            },
            0xDC00..=0xDFFF => return fail(2 * k, 2 * k + 1, "illegal encoding"),
            _ => {
                out.extend(char::from_u32(unit as u32));
                k += 1;
            }
        }
    }
    if raw.len() % 2 != 0 {
        return Err(Error::Value(format!(
            "'utf-16-le' codec can't decode byte 0x{:02x} in position {}: truncated data",
            raw[raw.len() - 1],
            raw.len() - 1
        )));
    }
    Ok(out)
}

/// The pattern of the reference for `wmic [/switch ...] [path] process call create`, matched
/// at the start of the text; returns the offset at which the match ends. The pattern is
/// matched by hand because it is a pattern for text, where `\s` is any Unicode whitespace.
fn match_wmic_create(text: &str) -> Option<usize> {
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let at = |k: usize| chars.get(k).map(|c| c.1);
    let spaces = |mut k: usize| {
        while at(k).is_some_and(pystr::is_space) {
            k += 1;
        }
        k
    };
    // a word, optionally between two equal quotes
    let word = |k: usize, word: &str| -> Option<usize> {
        let quote = at(k).filter(|c| *c == '"' || *c == '\'');
        let mut k = k + usize::from(quote.is_some());
        for expected in word.chars() {
            if !at(k).is_some_and(|c| c.eq_ignore_ascii_case(&expected)) {
                return None;
            }
            k += 1;
        }
        match quote {
            Some(q) if at(k) != Some(q) => None,
            Some(_) => Some(k + 1),
            None => Some(k),
        }
    };
    // a word that is followed by whitespace
    let spaced = |k: usize, w: &str| -> Option<usize> {
        let end = word(k, w)?;
        let after = spaces(end);
        (after > end).then_some(after)
    };
    let create = |k: usize| -> Option<usize> {
        let end = spaced(k, "process").and_then(|k| spaced(k, "call")).and_then(|k| word(k, "create"))?;
        Some(spaces(end))
    };
    let mut k = 0;
    // (?:/\S+\s+)*
    while at(k) == Some('/') {
        let mut e = k + 1;
        while at(e).is_some_and(|c| !pystr::is_space(c)) {
            e += 1;
        }
        let after = spaces(e);
        if e == k + 1 || after == e {
            break;
        }
        k = after;
    }
    let end = spaced(k, "path").and_then(create).or_else(|| create(k))?;
    Some(chars.get(end).map(|c| c.0).unwrap_or(text.len()))
}

/// The pattern of the reference for the switches of cmd up to `/c` or `/k`, matched at the
/// start of the text; returns the switches before it and the offset at which the match ends.
fn match_cmd_run(text: &str) -> Option<(&str, usize)> {
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let at = |k: usize| chars.get(k).map(|c| c.1);
    let offset = |k: usize| chars.get(k).map(|c| c.0).unwrap_or(text.len());
    let mut k = 0;
    loop {
        if at(k) != Some('/') {
            return None;
        }
        let letter = at(k + 1)?;
        // /[ck](?=[\s"])\s*
        if matches!(letter, 'c' | 'C' | 'k' | 'K') && at(k + 2).is_some_and(|c| pystr::is_space(c) || c == '"') {
            let mut end = k + 2;
            while at(end).is_some_and(pystr::is_space) {
                end += 1;
            }
            return Some((&text[..offset(k)], offset(end)));
        }
        // /[a-z](?::\w+)?\s*
        if !letter.is_ascii_alphabetic() {
            return None;
        }
        let mut e = k + 2;
        if at(e) == Some(':') && at(e + 1).is_some_and(pystr::is_word) {
            e += 1;
            while at(e).is_some_and(pystr::is_word) {
                e += 1;
            }
        }
        while at(e).is_some_and(pystr::is_space) {
            e += 1;
        }
        k = e;
    }
}

/// `re.search(r'(?i)/s\b', switches)`.
fn has_strip_switch(switches: &str) -> bool {
    let chars: Vec<char> = switches.chars().collect();
    (0..chars.len()).any(|k| {
        chars[k] == '/' && matches!(chars.get(k + 1), Some('s' | 'S')) && !chars.get(k + 2).is_some_and(|c| pystr::is_word(*c))
    })
}

struct Layer {
    payload: String,
    last: bool,
}

fn layer(payload: String) -> Result<Option<Layer>> {
    Ok(Some(Layer { payload, last: false }))
}

fn extract_powershell(argv: &[String], log: &mut Vec<String>) -> Result<String> {
    let mut i = 0;
    let mut command_args: Vec<&str> = Vec::new();
    while i < argv.len() {
        let arg = argv[i].as_str();
        if !command_args.is_empty() || !arg.starts_with(['-', '/']) {
            command_args.push(arg);
            i += 1;
            continue;
        }
        let switch = match_switch(arg);
        log.push(switch.unwrap_or("None").to_string());
        match switch {
            Some("command") => return Ok(argv[i + 1..].join(" ")),
            Some("encodedcommand") => {
                i += 1;
                if i >= argv.len() {
                    return Err(Error::Value("-EncodedCommand requires an argument".into()));
                }
                let mut blob = argv[i].clone();
                let padding = (4 - pystr::len(&blob) % 4) % 4;
                blob.extend(std::iter::repeat('=').take(padding));
                let raw = b64decode(&blob)?;
                return decode_utf16(&raw);
            }
            Some("file") => {
                return Err(Error::Value("-File parameter found; code is in a file, not in the command line".into()));
            }
            Some(switch) if PARAM_WITH_NEXT_ARG.contains(&switch) => i += 2,
            Some(_) => i += 1,
            None => {
                command_args.push(arg);
                i += 1;
            }
        }
    }
    if !command_args.is_empty() {
        return Ok(command_args.join(" "));
    }
    Err(Error::Value("no PowerShell code found in command line".into()))
}

fn extract_wmic(arguments: &str) -> Result<String> {
    match match_wmic_create(arguments) {
        Some(end) => Ok(strip_outer_quotes(&arguments[end..]).to_string()),
        None => Err(Error::Value("not a recognized WMIC process create command".into())),
    }
}

fn extract_cmd(arguments: &str) -> Result<Layer> {
    let Some((switches, end)) = match_cmd_run(arguments) else {
        return Err(Error::Value("CMD command line missing /c or /k switch".into()));
    };
    let strip = has_strip_switch(switches);
    let state = BatchState::new(StateOptions { cmdline: true, ..StateOptions::default() })?;
    let command = cmd_unquote(&arguments[end..], strip, &|name| state.names_executable(name));
    match command_as_run(&command)? {
        None => Ok(Layer { payload: command, last: true }),
        Some(run) => Ok(Layer { payload: run, last: false }),
    }
}

fn extract_start(arguments: &str) -> Result<String> {
    let pieces = split_arguments(arguments);
    match parse_start_arguments(&pieces) {
        Some(start) => Ok(pieces[start.program..].concat()),
        None => Err(Error::Value("no command found after start".into())),
    }
}

fn dispatch(text: &str, log: &mut Vec<String>) -> Result<Option<Layer>> {
    let (program, arguments) = split_program(text);
    let name = executable_name(&program);
    match name.as_str() {
        "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe" => layer(extract_powershell(&split_argv(&arguments), log)?),
        "wmic" | "wmic.exe" => layer(extract_wmic(&arguments)?),
        "%comspec%" | "cmd" | "cmd.exe" => extract_cmd(&arguments).map(Some),
        "start" => layer(extract_start(&arguments)?),
        _ if program.starts_with(['-', '/']) => layer(extract_powershell(&split_argv(text), log)?),
        _ => Ok(None),
    }
}

fn unwrap(data: &[u8], log: &mut Vec<String>) -> Result<Vec<u8>> {
    let mut text = decode(data);
    let mut last = false;
    for _ in 0..10 {
        text = pystr::strip(&text).to_string();
        if text.is_empty() {
            return Err(Error::Value("empty command line".into()));
        }
        if last {
            return Ok(encode(&text));
        }
        match dispatch(&text, log)? {
            None => return Ok(encode(&text)),
            Some(layer) => {
                text = layer.payload;
                last = layer.last;
            }
        }
        log.push(format!("unwrapped a layer, continuing with: {}", text));
    }
    Err(Error::Value("command chain exceeds maximum nesting depth".into()))
}

/// Extracts and unescapes arguments passed to wmic, cmd, start, or powershell commands.
#[derive(Default)]
pub struct CmdArg;

impl Unit for CmdArg {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        // The command of cmd is parsed as a batch script, which may be nested deeply.
        let (result, log) = with_large_stack(|| {
            let mut log = Vec::new();
            let result = unwrap(&data.data, &mut log);
            (result, log)
        })?;
        for message in log {
            args.log_info(message);
        }
        out.emit(result?);
        Ok(())
    }
}
