//! `xtnode`: extracts files from compiled Node.js applications made with nexe or pkg.

use num_bigint::BigInt;
use num_traits::ToPrimitive;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{log_info, Item, PathExtractor};
use crate::json::Json;
use crate::pyre::{Flags, Regex};
use crate::structures::{find, StructReader};

/// Extract and decompile files from compiled Node.js applications.
#[derive(Default)]
pub struct XtNode;

const NEXE_SENTINEL: &[u8] = b"<nexe~~sentinel>";
const PKG_PAYLOAD_P: &[u8] = b"PAYLOAD_POSITION";
const PKG_PAYLOAD_S: &[u8] = b"PAYLOAD_SIZE";
const PKG_PRELUDE_P: &[u8] = b"PRELUDE_POSITION";
const PKG_PRELUDE_S: &[u8] = b"PRELUDE_SIZE";
const PKG_COMMON_JS: &[u8] = b"sourceMappingURL=common.js.map";

fn contains(data: &[u8], needle: &[u8]) -> bool {
    find(data, needle, 0).is_some()
}

fn is_nexe(data: &[u8]) -> bool {
    contains(data, NEXE_SENTINEL)
}

fn is_pkg(data: &[u8]) -> bool {
    [PKG_PAYLOAD_P, PKG_PAYLOAD_S, PKG_PRELUDE_P, PKG_PRELUDE_S, PKG_COMMON_JS].iter().all(|n| contains(data, n))
}

fn type_error(message: &str) -> Error {
    Error::Type(message.to_string())
}

// ---------------------------------------------------------------------------------------------
// The minimum of `esc` (unit `refinery.units.encoding.esc`) with its default arguments.
// ---------------------------------------------------------------------------------------------

fn hex(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|v| v as u8)
}

fn is_octal(b: u8) -> bool {
    (b'0'..=b'7').contains(&b)
}

fn has_bare_quote(data: &[u8], quote: &[u8]) -> bool {
    (0..data.len()).any(|k| data[k..].starts_with(quote) && (k == 0 || data[k - 1] != b'\\'))
}

/// `data | esc` (or `esc(quoted=True)`) with the other arguments at their defaults.
fn esc(data: &[u8], quoted: bool) -> Result<Vec<u8>> {
    let mut data = data;
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let rawstring = matches!(data[0], b'r' | b'R') && matches!(data.get(1), Some(b'"' | b'\''));
    let skip = rawstring as usize;
    let head = &data[skip..data.len().min(skip + 3)];
    let quote = if head == b"\"\"\"" || head == b"'''" { head } else { &head[..head.len().min(1)] };
    let is_quoted =
        matches!(quote.first(), Some(b'"' | b'\'')) && data.len() >= skip + 2 * quote.len() && data.ends_with(quote);
    if is_quoted {
        let strip = &data[skip + quote.len()..data.len() - quote.len()];
        if rawstring {
            return Ok(strip.to_vec());
        }
        if !has_bare_quote(strip, quote) {
            data = strip;
        }
    } else if quoted {
        return Err(Error::Value("string is not correctly quoted".into()));
    }
    let mut result = Vec::with_capacity(data.len());
    let mut k = 0;
    while k < data.len() {
        let c = data[k];
        let Some(&e) = data.get(k + 1).filter(|e| c == b'\\' && **e != b'\n') else {
            result.push(c);
            k += 1;
            continue;
        };
        k += 2;
        if e == b'u' && data.len() >= k + 4 && data[k..k + 4].iter().all(|b| hex(*b).is_some()) {
            let lower = hex(data[k + 2]).unwrap_or(0) << 4 | hex(data[k + 3]).unwrap_or(0);
            k += 4;
            result.push(lower);
        } else if e == b'x' && data.get(k).is_some_and(|b| hex(*b).is_some()) {
            let mut value = hex(data[k]).unwrap_or(0);
            k += 1;
            if let Some(low) = data.get(k).and_then(|b| hex(*b)) {
                value = value << 4 | low;
                k += 1;
            }
            result.push(value);
        } else if is_octal(e) {
            let mut value = (e - b'0') as u32;
            let mut count = 1;
            while count < 3 && data.get(k).is_some_and(|b| is_octal(*b)) {
                value = value << 3 | (data[k] - b'0') as u32;
                k += 1;
                count += 1;
            }
            if count > 1 {
                result.push((value & 0xFF) as u8);
            } else if e == b'0' {
                result.push(0);
            } else {
                result.push(e);
            }
        } else if e == b'u' || e == b'x' {
            result.push(b'\\');
            result.push(e);
        } else {
            result.push(match e {
                b'a' => 0x07,
                b'b' => 0x08,
                b'f' => 0x0C,
                b'n' => 0x0A,
                b'r' => 0x0D,
                b't' => 0x09,
                b'v' => 0x0B,
                other => other,
            });
        }
    }
    Ok(result)
}

/// `str(chunk)`: the data decoded as UTF-8, or its hex representation.
fn chunk_str(data: &[u8]) -> String {
    match std::str::from_utf8(data) {
        Ok(text) => text.to_string(),
        Err(_) => data.iter().map(|b| format!("{:02x}", b)).collect(),
    }
}

// ---------------------------------------------------------------------------------------------
// JSONReader
// ---------------------------------------------------------------------------------------------

const MAX_PARSE_DEPTH: usize = 200;

/// `JSONCarver.find_end`: the position behind the bracket that closes the one at `start`.
fn find_end(data: &[u8], start: usize) -> Option<usize> {
    let terminator = |token: u8| match token {
        b'[' => Some(b']'),
        b'{' => Some(b'}'),
        _ => None,
    };
    let mut scope = vec![terminator(*data.get(start)?)?];
    let mut cursor = start;
    while let Some(&expected) = scope.last() {
        if scope.len() >= MAX_PARSE_DEPTH {
            return None;
        }
        cursor = cursor + 1 + data.get(cursor + 1..)?.iter().position(|b| matches!(b, b'[' | b']' | b'{' | b'}' | b'"'))?;
        let token = data[cursor];
        if token == b'"' {
            loop {
                cursor = cursor + 1 + data[cursor + 1..].iter().position(|b| *b == b'"')?;
                if data[cursor - 1] != b'\\' {
                    break;
                }
            }
            continue;
        }
        if token == expected {
            scope.pop();
        } else {
            scope.push(terminator(token)?);
        }
    }
    Some(cursor + 1)
}

struct JsonReader<'a> {
    reader: StructReader<'a>,
}

impl<'a> JsonReader<'a> {
    fn new(data: &'a [u8]) -> JsonReader<'a> {
        JsonReader { reader: StructReader::new(data) }
    }

    /// `read_string`. The comparison of a byte with the backslash in the reference never
    /// succeeds, so that escaped quotes end the string: see bugs/installers.md.
    fn read_string(&mut self) -> Result<String> {
        let quote = self.reader.u8()?;
        if quote != b'"' && quote != b'\'' {
            return Err(Error::Value("trying to read a string, but no quote character was found".into()));
        }
        let mut value = Vec::new();
        loop {
            let char = self.reader.u8()?;
            if char == quote {
                break;
            }
            value.push(char);
        }
        Ok(chunk_str(&esc(&value, false)?))
    }

    /// `read_json`: `None` if the end of the document cannot be found.
    fn read_json(&mut self) -> Result<Option<Json>> {
        loop {
            let b = self.reader.u8()?;
            if b == b'[' || b == b'{' {
                break;
            }
        }
        self.reader.seekrel(-1);
        let data = self.reader.getvalue();
        let cursor = self.reader.tell();
        let Some(end) = find_end(data, cursor) else { return Ok(None) };
        let document = &data[cursor..end];
        self.reader.seekset(end as i64);
        Ok(Some(crate::json::loads(document)?))
    }

    fn skip_comma(&mut self) -> Result<&mut Self> {
        loop {
            let b = self.reader.u8()?;
            if !b"\n\t\r\x0c\x0b\x20,".contains(&b) {
                break;
            }
        }
        self.reader.seekrel(-1);
        Ok(self)
    }
}

// ---------------------------------------------------------------------------------------------
// Python values that the reference does arithmetic with
// ---------------------------------------------------------------------------------------------

/// A JSON value as an integer for slicing, where `bool` counts as an integer.
fn as_index(value: &Json) -> Result<BigInt> {
    match value {
        Json::Int(i) => Ok(i.clone()),
        Json::Bool(b) => Ok(BigInt::from(*b as u8)),
        _ => Err(type_error("slice indices must be integers or None or have an __index__ method")),
    }
}

/// Whether `a + b` succeeds in Python for two JSON values.
fn can_add(a: &Json, b: &Json) -> bool {
    let numeric = |v: &Json| matches!(v, Json::Int(_) | Json::Bool(_) | Json::Float(_));
    (numeric(a) && numeric(b))
        || matches!((a, b), (Json::Str(_), Json::Str(_)))
        || matches!((a, b), (Json::Array(_), Json::Array(_)))
}

/// Unpacks a value into two values like `a, b = value`.
fn pair(value: &Json) -> Result<(Json, Json)> {
    let items: Vec<Json> = match value {
        Json::Array(items) => items.clone(),
        Json::Str(s) => s.chars().map(|c| Json::Str(c.to_string())).collect(),
        Json::Object(items) => items.iter().map(|(k, _)| Json::Str(k.clone())).collect(),
        _ => return Err(type_error("cannot unpack non-iterable object")),
    };
    match <[Json; 2]>::try_from(items) {
        Ok([a, b]) => Ok((a, b)),
        Err(items) => Err(Error::Value(format!("expected 2 values to unpack, got {}", items.len()))),
    }
}

fn clamp(value: &BigInt) -> i128 {
    value.to_i128().unwrap_or(if value.sign() == num_bigint::Sign::Minus { i128::MIN / 2 } else { i128::MAX / 2 })
}

/// `data[offset:offset + length]` for JSON values.
fn slice<'a>(data: &'a [u8], offset: &Json, length: &Json) -> Result<&'a [u8]> {
    if !can_add(offset, length) {
        return Err(type_error("unsupported operand type(s) for +"));
    }
    let start = as_index(offset)?;
    let stop = &start + as_index(length)?;
    Ok(crate::executable::py_slice(data, clamp(&start), clamp(&stop)))
}

fn object(value: Json, what: &str) -> Result<Vec<(String, Json)>> {
    match value {
        Json::Object(items) => Ok(items),
        _ => Err(Error::Type(format!("'{}' object has no attribute 'items'", what))),
    }
}

fn py_type(value: &Json) -> &'static str {
    match value {
        Json::Null => "NoneType",
        Json::Bool(_) => "bool",
        Json::Int(_) => "int",
        Json::Float(_) => "float",
        Json::Str(_) => "str",
        Json::Bytes(_) => "bytes",
        Json::Array(_) => "list",
        Json::Object(_) => "dict",
    }
}

fn dict_set(dict: &mut Vec<(String, Json)>, key: String, value: Json) {
    match dict.iter_mut().find(|(k, _)| *k == key) {
        Some(slot) => slot.1 = value,
        None => dict.push((key, value)),
    }
}

fn chars_from(text: &str, skip: usize) -> String {
    text.chars().skip(skip).collect()
}

// ---------------------------------------------------------------------------------------------
// nexe
// ---------------------------------------------------------------------------------------------

fn unpack_nexe<'a>(data: &'a [u8], args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
    let string = crate::patterns::formats()
        .get("string")
        .ok_or_else(|| Error::Critical("the pattern string is missing".into()))?;
    let mut pattern = b"entry\\s*=\\s*path\\.resolve\\(path\\.dirname\\(process\\.execPath\\),\\s*(".to_vec();
    pattern.extend_from_slice(string.bin_pattern());
    pattern.extend_from_slice(b")\\)");
    let regex = Regex::new(&pattern, Flags::NONE)?;
    let matches: Vec<_> = regex.find_iter(data, 0, usize::MAX).collect();
    let ep = if matches.len() == 1 {
        let literal = matches[0].group(1).unwrap_or_default();
        let ep = chunk_str(&esc(literal, true)?);
        log_info(args, format!("entry point: {}", ep));
        Some(ep)
    } else {
        log_info(args, "could not identify entry point");
        None
    };
    let only_entry = args.flag("entry");
    let markers = Regex::new(&crate::pyre::escape(NEXE_SENTINEL), Flags::NONE)?;
    let rsrc_regex = Regex::new(b"process\\.__nexe\\s*=", Flags::NONE)?;
    for marker in markers.find_iter(data, 0, usize::MAX) {
        let end = marker.end() + 16;
        let sizes = &data[marker.end()..end.min(data.len())];
        if sizes.starts_with(b"')") {
            continue;
        }
        let mut reader = StructReader::new(sizes);
        let code_size = float_to_int(reader.f64()?)?;
        let blob_size = float_to_int(reader.f64()?)?;
        let start = marker.start() as i128 - code_size - blob_size;
        let view = crate::executable::py_slice(data, start, end as i128);
        let mut reader = StructReader::new(view);
        let read_exactly = |reader: &mut StructReader<'a>, size: i128| -> Option<&'a [u8]> {
            if size < 0 {
                return Some(reader.read(None));
            }
            reader.read_exactly(usize::try_from(size).unwrap_or(usize::MAX)).ok()
        };
        let Some(code) = read_exactly(&mut reader, code_size) else {
            continue;
        };
        let Some(blob) = read_exactly(&mut reader, blob_size) else {
            continue;
        };
        for rsrc in rsrc_regex.find_iter(code, 0, usize::MAX) {
            let mut reader = JsonReader::new(&code[rsrc.end()..]);
            let rsrc = reader.read_json()?;
            let Some(mut rsrc) = rsrc else {
                return Err(type_error("object of type 'NoneType' has no len()"));
            };
            let length = match &rsrc {
                Json::Object(items) => items.len(),
                Json::Array(items) => items.len(),
                Json::Str(s) => s.chars().count(),
                other => return Err(type_error(&format!("object of type '{}' has no len()", py_type(other)))),
            };
            if length == 1 {
                rsrc = match rsrc {
                    Json::Object(mut items) => items.pop().map(|(_, v)| v).unwrap_or(Json::Null),
                    other => {
                        return Err(Error::Type(format!("'{}' object has no attribute 'popitem'", py_type(&other))))
                    }
                };
            }
            let what = py_type(&rsrc);
            for (path, location) in object(rsrc, what)? {
                let (offset, length) = pair(&location)?;
                if !can_add(&offset, &length) {
                    return Err(type_error("unsupported operand type(s) for +"));
                }
                if let Some(ep) = &ep {
                    if !ep.is_empty() && only_entry && path != *ep {
                        continue;
                    }
                }
                let content = slice(blob, &offset, &length)?;
                items.push(Item::new(path, content));
            }
        }
    }
    Ok(())
}

/// `int(value)` for a float.
fn float_to_int(value: f64) -> Result<i128> {
    if value.is_nan() {
        return Err(Error::Value("cannot convert float NaN to integer".into()));
    }
    if value.is_infinite() {
        return Err(Error::Overflow("cannot convert float infinity to integer".into()));
    }
    let t = value.trunc();
    if t.abs() >= 1e36 {
        return Ok(if t < 0.0 { i128::MIN / 4 } else { i128::MAX / 4 });
    }
    Ok(t as i128)
}

// ---------------------------------------------------------------------------------------------
// pkg
// ---------------------------------------------------------------------------------------------

/// Python's `int(text, 0)` for a string of digits and white space.
fn int_base0(text: &str) -> Option<BigInt> {
    let text = text.trim();
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if text.len() > 1 && text.starts_with('0') && text.bytes().any(|b| b != b'0') {
        return None;
    }
    text.parse().ok()
}

fn unpack_pkg<'a>(data: &'a [u8], args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
    let coordinate = |name: &[u8]| -> Option<BigInt> {
        let mut pattern = name.to_vec();
        pattern.extend_from_slice(b"\\s{0,3}=\\s{0,3}(['\"])([\\s\\d]+)\\1");
        let regex = Regex::new(&pattern, Flags::NONE).ok()?;
        let matches: Vec<_> = regex.find_iter(data, 0, usize::MAX).collect();
        if matches.len() != 1 {
            return None;
        }
        let digits = std::str::from_utf8(matches[0].group(2)?).ok()?;
        int_base0(digits)
    };
    let extract = |position: &[u8], size: &[u8]| -> Option<&'a [u8]> {
        let offset = coordinate(position)?;
        let length = coordinate(size)?;
        let stop = &offset + &length;
        Some(crate::executable::py_slice(data, clamp(&offset), clamp(&stop)))
    };
    let payload = extract(PKG_PAYLOAD_P, PKG_PAYLOAD_S).unwrap_or_default();
    if payload.is_empty() {
        return Err(Error::Value("unable to extract payload".into()));
    }
    let prelude = extract(PKG_PRELUDE_P, PKG_PRELUDE_S).unwrap_or_default();
    if prelude.is_empty() {
        return Err(Error::Value("unable to extract prelude".into()));
    }
    let mut pattern = crate::pyre::escape(PKG_COMMON_JS);
    pattern.extend_from_slice(b"\\s*\\},\\s*\\{");
    let regex = Regex::new(&pattern, Flags::NONE)?;
    let Some(mapping) = regex.search(prelude, 0, usize::MAX) else {
        return Err(Error::Value("unable to find common.js mapping".into()));
    };
    let mut reader = JsonReader::new(&prelude[mapping.end() - 1..]);
    let Some(files) = reader.read_json()? else {
        return Err(Error::Value("failed to read file list".into()));
    };
    let entry = reader.skip_comma()?.read_string()?;
    let links = reader.skip_comma()?.read_json()?;

    let mut files = match files {
        Json::Object(files) => files,
        Json::Array(_) => return Err(type_error("files is not a mapping")),
        other => return Err(type_error(&format!("'{}' object is not iterable", py_type(&other)))),
    };
    let Some((root, _)) = files.first() else {
        return Err(Error::Value("generator raised StopIteration".into()));
    };
    let root: Vec<char> = root.chars().collect();
    let mut skip = 0usize;
    let mut root_text: String = root.iter().collect();
    for k in 0..=root.len() {
        let prefix: String = root[..k].iter().collect();
        let test = prefix.trim_end_matches('/').trim_end_matches('\\').to_string();
        if !files.iter().all(|(path, _)| path.starts_with(&test)) {
            let mut t: Vec<char> = test.chars().collect();
            t.pop();
            root_text = t.into_iter().collect();
            skip = k - 1;
            break;
        }
    }
    let entry = chars_from(&entry, skip);
    log_info(args, format!("detected root directory {}, entry point is {}", root_text, entry));

    let links = match links {
        Some(links) => {
            let what = py_type(&links);
            object(links, what)?
        }
        None => return Err(Error::Type("'NoneType' object has no attribute 'items'".into())),
    };
    for (src, dst) in links {
        let mut new_files: Vec<(String, Json)> = Vec::new();
        log_info(args, format!("link src: {}", chars_from(&src, skip)));
        // The argument of the log message is computed in any case; only strings and lists can
        // be sliced.
        match &dst {
            Json::Str(dst) => log_info(args, format!("link dst: {}", chars_from(dst, skip))),
            Json::Array(_) => {}
            other => return Err(type_error(&format!("'{}' object is not subscriptable", py_type(other)))),
        }
        for (path, location) in &files {
            let Some(rest) = path.strip_prefix(src.as_str()) else { continue };
            let Json::Str(dst) = &dst else {
                return Err(type_error("can only concatenate str to str"));
            };
            dict_set(&mut new_files, format!("{}{}", dst, rest), location.clone());
        }
        for (path, location) in new_files {
            dict_set(&mut files, path, location);
        }
    }

    let only_entry = args.flag("entry");
    for (path, location) in files {
        let path = chars_from(&path, skip);
        if !entry.is_empty() && only_entry && path != entry {
            continue;
        }
        let what = py_type(&location);
        let mut content: Option<&'a [u8]> = None;
        for (kind, value) in object(location, what)? {
            let (offset, length) = pair(&value)?;
            if !can_add(&offset, &length) {
                return Err(type_error("unsupported operand type(s) for +"));
            }
            if kind == "3" || kind == "2" {
                continue;
            }
            if "01".contains(kind.as_str()) {
                content = Some(slice(payload, &offset, &length)?);
            }
        }
        if let Some(content) = content {
            items.push(Item::new(path, content));
        }
    }
    Ok(())
}

impl PathExtractor for XtNode {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let data = &data.data[..];
        if is_nexe(data) {
            log_info(args, "unpacking as nexe");
            return unpack_nexe(data, args, items);
        }
        if is_pkg(data) {
            log_info(args, "unpacking as pkg");
            return unpack_pkg(data, args, items);
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(is_nexe(data) || is_pkg(data))
    }
}
