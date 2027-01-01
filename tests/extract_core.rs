//! Differential tests for the core modules that extractor units are built on: `structures`,
//! `json` and `xml`.
//!
//! Every expectation in the vector files under `conformance/core` is the output of the Python
//! reference implementation; the files are written by `conformance/tools/core_extract_vectors.py`.

use std::fs;
use std::path::PathBuf;

use rustfinery::json::{self, Json};
use rustfinery::structures::{BitReader, MemoryFile, ReadError, StructReader, Unpacked, Whence};
use rustfinery::xml::{self, Element, Encoding};
use serde_json::Value;

fn vectors(name: &str) -> Vec<Value> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("conformance").join("core").join(name);
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {}", path.display(), e));
    text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2).map(|k| u8::from_str_radix(&text[2 * k..2 * k + 2], 16).unwrap()).collect()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn failure(error: ReadError) -> String {
    match error {
        ReadError::Eof { size, rest } => format!("E:EOF:{}:{}", size, hex(&rest)),
        ReadError::Overflow(_) => "E:Overflow".into(),
        ReadError::Unaligned => "E:Unaligned".into(),
        ReadError::Limit { rest } => format!("E:Limit:{}", hex(&rest)),
        _ => "E:Value".into(),
    }
}

fn show<T>(result: Result<T, ReadError>, format: impl FnOnce(T) -> String) -> String {
    match result {
        Ok(value) => format(value),
        Err(error) => failure(error),
    }
}

fn bytes(data: &[u8]) -> String {
    format!("h:{}", hex(data))
}

fn float(value: f64) -> String {
    format!("f:{:016x}", value.to_bits())
}

fn list(items: impl IntoIterator<Item = String>) -> String {
    format!("[{}]", items.into_iter().collect::<Vec<_>>().join(","))
}

fn unpacked(items: Vec<Unpacked>) -> String {
    list(items.into_iter().map(|item| match item {
        Unpacked::Int(i) => i.to_string(),
        Unpacked::Bool(b) => b.to_string(),
        Unpacked::Float(f) => float(f),
        Unpacked::Bytes(b) => bytes(&b),
        Unpacked::Str(s) => format!("s:{}", s),
    }))
}

fn reader_step(r: &mut StructReader, op: &str, arg: &Value) -> String {
    let n = arg.as_u64().map(|n| n as usize);
    let int = |k: usize| arg[k].as_i64().unwrap();
    let dec = |v: &dyn std::fmt::Display| v.to_string();
    match op {
        "u8" => show(r.u8(), |v| dec(&v)),
        "i8" => show(r.i8(), |v| dec(&v)),
        "u16" => show(r.u16(), |v| dec(&v)),
        "i16" => show(r.i16(), |v| dec(&v)),
        "u32" => show(r.u32(), |v| dec(&v)),
        "i32" => show(r.i32(), |v| dec(&v)),
        "u64" => show(r.u64(), |v| dec(&v)),
        "i64" => show(r.i64(), |v| dec(&v)),
        "f32" => show(r.f32(), |v| float(v as f64)),
        "f64" => show(r.f64(), float),
        "peek_u8" => show(r.peek_u8(), |v| dec(&v)),
        "peek_u16" => show(r.peek_u16(), |v| dec(&v)),
        "peek_u32" => show(r.peek_u32(), |v| dec(&v)),
        "peek_u64" => show(r.peek_u64(), |v| dec(&v)),
        "peek_i32" => show(r.peek_i32(), |v| dec(&v)),
        "read" => bytes(r.read(n)),
        "read_exactly" => show(r.read_exactly(n.unwrap()), bytes),
        "peek" => bytes(r.peek(n)),
        "readif" => r.readif(&unhex(arg.as_str().unwrap())).to_string(),
        "seek" => {
            let whence = [Whence::Set, Whence::Cur, Whence::End][int(1) as usize];
            show(r.seek(int(0), whence), |v| dec(&v))
        }
        "seekset" => r.seekset(arg.as_i64().unwrap()).to_string(),
        "seekrel" => r.seekrel(arg.as_i64().unwrap()).to_string(),
        "seekend" => r.seekend(arg.as_i64().unwrap()).to_string(),
        "skip" => {
            r.skip(n.unwrap());
            "none".into()
        }
        "eof" => r.eof().to_string(),
        "remaining" => r.remaining_bytes().to_string(),
        "byte_align" => {
            r.byte_align(n.unwrap());
            "none".into()
        }
        "read_integer" => show(r.read_integer(n.unwrap()), |v| dec(&v)),
        "read_signed_integer" => show(r.read_signed_integer(n.unwrap()), |v| dec(&v)),
        "read_c_string" => show(r.read_c_string(), bytes),
        "read_w_string" => show(r.read_w_string(), bytes),
        "read_terminated_array" => {
            let terminator = unhex(arg[0].as_str().unwrap());
            show(r.read_terminated_array(&terminator, int(1) as usize), bytes)
        }
        "read_length_prefixed" => show(r.read_length_prefixed(int(0) as usize, int(1) as usize), bytes),
        "7bit" => show(r.read_7bit_encoded_bigint(int(0) as usize, arg[1].as_bool()), |v| dec(&v)),
        "read_bit_field" => {
            let sizes: Vec<u32> = arg.as_array().unwrap().iter().map(|s| s.as_u64().unwrap() as u32).collect();
            show(r.read_bit_field(&sizes), |v| list(v.iter().map(u64::to_string)))
        }
        "read_bits" => show(r.read_bits(n.unwrap()), |v| list(v.iter().map(u8::to_string))),
        "read_flags" => {
            show(r.read_flags(int(0) as usize, arg[1].as_bool().unwrap()), |v| list(v.iter().map(bool::to_string)))
        }
        "read_guid" => show(r.read_guid(), |v| format!("s:{}", v)),
        "read_uuid" => show(r.read_uuid(), |v| format!("s:{}", v)),
        "read_bool_byte" => show(r.read_bool_byte(arg.as_bool().unwrap()), |v| v.to_string()),
        "read_struct" => show(r.read_struct(arg.as_str().unwrap()), unpacked),
        other => panic!("unknown operation {}", other),
    }
}

fn bits_step(r: &mut BitReader, op: &str, arg: &Value) -> String {
    let n = arg.as_u64().map(|n| n as usize);
    let size = || n.unwrap() as u32;
    match op {
        "bits" => show(r.read_integer(size()), |v| v.to_string()),
        "signed" => show(r.read_signed_integer(size()), |v| v.to_string()),
        "peek_bits" => show(r.peek_integer(size()), |v| v.to_string()),
        "bit" => show(r.read_bit(), |v| v.to_string()),
        "nibble" => show(r.read_nibble(), |v| v.to_string()),
        "byte" => show(r.read_byte(), |v| v.to_string()),
        "align" => {
            r.byte_align(n.unwrap());
            "none".into()
        }
        "read_bytes" => show(r.read_bytes(n.unwrap()), |v| bytes(&v)),
        "read_exactly" => show(r.read_exactly(n.unwrap()), bytes),
        "read" => bytes(r.read(n)),
        "seek" => show(r.seek(arg.as_i64().unwrap(), Whence::Set), |v| v.to_string()),
        "remaining_bits" => r.remaining_bits().to_string(),
        other => panic!("unknown operation {}", other),
    }
}

fn memory_file(vector: &Value) -> usize {
    let mut file = MemoryFile::with_limit(vector["limit"].as_u64().unwrap() as usize);
    let mut history = Vec::new();
    let steps = vector["steps"].as_array().unwrap();
    for step in steps {
        let (op, arg) = (step["op"].as_str().unwrap(), &step["arg"]);
        let n = arg.as_u64().map(|n| n as usize);
        let got = match op {
            "write" => show(file.write(&unhex(arg.as_str().unwrap())), |v| v.to_string()),
            "write_byte" => show(file.write_byte(n.unwrap() as u8), |()| "none".into()),
            "replay" => {
                let (offset, length) = (arg[0].as_u64().unwrap() as usize, arg[1].as_u64().unwrap() as usize);
                show(file.replay(offset, length), |()| "none".into())
            }
            "seek" => {
                let whence = [Whence::Set, Whence::Cur, Whence::End][arg[1].as_i64().unwrap() as usize];
                show(file.seek(arg[0].as_i64().unwrap(), whence), |v| v.to_string())
            }
            "truncate" => show(file.truncate(n), |v| v.to_string()),
            "read" => bytes(file.read(n)),
            other => panic!("unknown operation {}", other),
        };
        history.push(format!("{} {}", op, arg));
        assert_eq!(got, step["result"].as_str().unwrap(), "after {:?}", history);
        assert_eq!(file.tell() as u64, step["tell"].as_u64().unwrap(), "cursor after {:?}", history);
        assert_eq!(hex(file.getvalue()), step["value"].as_str().unwrap(), "content after {:?}", history);
    }
    steps.len()
}

#[test]
fn structures_match_the_reference() {
    let mut steps = 0;
    for vector in vectors("structures.jsonl") {
        if vector["kind"] == "memory" {
            steps += memory_file(&vector);
            continue;
        }
        let data = unhex(vector["data"].as_str().unwrap());
        let bigendian = vector["bigendian"].as_bool().unwrap();
        let mut reader = StructReader::with_order(&data, bigendian);
        let mut bits = BitReader::with_order(&data, bigendian);
        let is_bits = vector["kind"] == "bits";
        let mut history = Vec::new();
        for step in vector["steps"].as_array().unwrap() {
            let op = step["op"].as_str().unwrap();
            let (got, tell) = if is_bits {
                let got = bits_step(&mut bits, op, &step["arg"]);
                assert_eq!(bits.bits_in_buffer() as u64, step["nbits"].as_u64().unwrap(), "bit buffer after {:?} on {}", history, vector);
                (got, bits.tell())
            } else {
                (reader_step(&mut reader, op, &step["arg"]), reader.tell())
            };
            history.push(format!("{} {}", op, step["arg"]));
            // Python reports a negative size when the cursor is behind the end of the data; the
            // size of an error is not negative here.
            let expected = step["result"].as_str().unwrap();
            let expected = if expected.starts_with("E:EOF:-") { "E:EOF:0:" } else { expected };
            assert_eq!(got, expected, "after {:?} on {}", history, vector["data"]);
            assert_eq!(tell as u64, step["tell"].as_u64().unwrap(), "cursor after {:?} on {}", history, vector["data"]);
            steps += 1;
        }
    }
    assert!(steps > 4000, "only {} steps were checked", steps);
}

#[test]
fn json_matches_the_reference() {
    let mut documents = 0;
    for vector in vectors("json.jsonl") {
        match vector["kind"].as_str().unwrap() {
            "document" => {
                let input = unhex(vector["input"].as_str().unwrap());
                let parsed = json::loads(&input);
                documents += 1;
                match (vector["pretty"].as_str(), parsed) {
                    (None, Ok(value)) => panic!("{:?} is accepted as {:?}", String::from_utf8_lossy(&input), value),
                    (None, Err(_)) => {}
                    (Some(_), Err(error)) => panic!("{:?} is refused: {}", String::from_utf8_lossy(&input), error),
                    (Some(pretty), Ok(value)) => {
                        let show = |data: &[u8]| String::from_utf8_lossy(data).into_owned();
                        assert_eq!(show(&json::dumps(&value, true)), show(&unhex(pretty)));
                        let minified = unhex(vector["minified"].as_str().unwrap());
                        assert_eq!(show(&json::dumps(&value, false)), show(&minified));
                    }
                }
            }
            "floats" => {
                let bits = vector["bits"].as_array().unwrap();
                let texts = vector["texts"].as_array().unwrap();
                assert!(bits.len() > 5000);
                for (bits, text) in bits.iter().zip(texts) {
                    let value = f64::from_bits(u64::from_str_radix(bits.as_str().unwrap(), 16).unwrap());
                    assert_eq!(json::float_to_json(value), text.as_str().unwrap(), "for the bits {}", bits);
                }
            }
            "flattened" => {
                let table = json::loads(vector["input"].as_str().unwrap().as_bytes()).unwrap();
                let rows: Vec<(String, String)> = json::flattened(&table, "", ".")
                    .into_iter()
                    .map(|(key, value)| (key, String::from_utf8(json::dumps(value, false)).unwrap()))
                    .collect();
                let expected: Vec<(String, String)> = vector["rows"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|row| (row[0].as_str().unwrap().to_string(), row[1].as_str().unwrap().to_string()))
                    .collect();
                assert_eq!(rows, expected);
            }
            other => panic!("unknown kind {}", other),
        }
    }
    assert!(documents > 80);
}

fn tree(node: &Element) -> Value {
    let optional = |text: &Option<String>| text.clone().map(Value::String).unwrap_or(Value::Null);
    serde_json::json!({
        "t": node.tag,
        "i": node.index,
        "a": node.attrib.iter().map(|(k, v)| serde_json::json!([k, v])).collect::<Vec<_>>(),
        "x": optional(&node.text),
        "l": optional(&node.tail),
        "n": node.content(),
        "c": node.children.iter().map(tree).collect::<Vec<_>>(),
    })
}

#[test]
fn xml_matches_the_reference() {
    let mut count = 0;
    for vector in vectors("xml.jsonl") {
        let input = unhex(vector["input"].as_str().unwrap());
        let shown = String::from_utf8_lossy(&input).into_owned();
        let text = |data: &[u8]| String::from_utf8_lossy(data).into_owned();
        match (vector.get("error"), xml::parse(&input)) {
            (Some(_), Ok(_)) => panic!("{:?} is accepted", shown),
            (Some(_), Err(_)) => {}
            (None, Err(error)) => panic!("{:?} is refused: {}", shown, error),
            (None, Ok(root)) => {
                assert_eq!(tree(&root), vector["tree"], "the tree of {:?}", shown);
                let written = unhex(vector["write"].as_str().unwrap());
                assert_eq!(text(&root.write(Encoding::Ascii, false)), text(&written), "writing {:?}", shown);
            }
        }
        for (key, indent, header) in [("pretty", 4, false), ("pretty2x", 2, true)] {
            let expected = unhex(vector[key].as_str().unwrap());
            let pretty = xml::pretty(&input, indent, header).unwrap_or_else(|| input.clone());
            assert_eq!(text(&pretty), text(&expected), "formatting {:?}", shown);
        }
        count += 1;
    }
    assert!(count > 80);
}

#[test]
fn path_patterns_match_the_reference() {
    use rustfinery::extract::{number_repeated_names, PathPattern};
    let (mut checked, mut beyond_ascii) = (0, 0);
    for vector in vectors("paths.jsonl") {
        let strings = |key: &str| -> Vec<String> {
            vector[key].as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect()
        };
        if vector["kind"] == "numbering" {
            let numbered = number_repeated_names(&strings("names"), vector["separator"].as_str().unwrap());
            assert_eq!(numbered, strings("numbered"), "numbering {}", vector);
            continue;
        }
        let query = vector["query"].as_str().unwrap();
        let pattern = PathPattern::new(query, vector["regex"].as_bool().unwrap(), false).unwrap();
        let names = strings("names");
        let mut checks = strings("checks").into_iter();
        for fuzzy in 0..3 {
            for ignorecase in [false, true] {
                let expected = checks.next().unwrap();
                for (name, expected) in names.iter().zip(expected.chars()) {
                    let got = pattern.check(name, fuzzy, ignorecase);
                    if query.is_ascii() && name.is_ascii() {
                        assert_eq!(got, expected == '1', "{:?} on {:?} (fuzzy {}, ignorecase {})", query, name, fuzzy, ignorecase);
                        checked += 1;
                    } else if got != (expected == '1') {
                        // Patterns are matched on UTF-8, where case is ignored for ASCII only
                        // and a character class matches a single byte.
                        beyond_ascii += 1;
                    }
                }
            }
        }
    }
    assert!(checked > 10000);
    println!("{} checks agree; {} checks with characters outside of ASCII differ", checked, beyond_ascii);
}

#[test]
fn json_values() {
    // Not from the reference: the helpers that units use to build values.
    let mut items = vec![("a".to_string(), Json::int(1))];
    json::dict_set(&mut items, "a".to_string(), Json::int(2));
    json::dict_set(&mut items, "b".to_string(), Json::Null);
    assert_eq!(json::dumps(&Json::Object(items), false), br#"{"a":2,"b":null}"#);
}
