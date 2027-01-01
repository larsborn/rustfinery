//! The unit `dns` and the parser for DNS messages in wire format, with name compression, the
//! common record types, and EDNS(0): a port of `refinery.lib.dns`.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::extract::table;
use crate::json::Json;
use crate::unit::{Out, Unit};

const MAX_NAME_LENGTH: usize = 255;
const MAX_SECTION_COUNT: usize = 256;
const HEADER_LENGTH: usize = 12;

const TYPE_A: u16 = 1;
const TYPE_NS: u16 = 2;
const TYPE_CNAME: u16 = 5;
const TYPE_SOA: u16 = 6;
const TYPE_PTR: u16 = 12;
const TYPE_MX: u16 = 15;
const TYPE_TXT: u16 = 16;
const TYPE_AAAA: u16 = 28;
const TYPE_SRV: u16 = 33;
const TYPE_OPT: u16 = 41;

fn type_name(value: u16) -> String {
    match value {
        TYPE_A => "A",
        TYPE_NS => "NS",
        TYPE_CNAME => "CNAME",
        TYPE_SOA => "SOA",
        TYPE_PTR => "PTR",
        TYPE_MX => "MX",
        TYPE_TXT => "TXT",
        TYPE_AAAA => "AAAA",
        TYPE_SRV => "SRV",
        TYPE_OPT => "OPT",
        other => return format!("TYPE{}", other),
    }
    .to_string()
}

fn class_name(value: u16) -> String {
    match value {
        1 => "IN",
        2 => "CS",
        3 => "CH",
        4 => "HS",
        255 => "ANY",
        other => return format!("CLASS{}", other),
    }
    .to_string()
}

fn opcode_name(value: u16) -> String {
    match value {
        0 => "QUERY",
        1 => "IQUERY",
        2 => "STATUS",
        4 => "NOTIFY",
        5 => "UPDATE",
        other => return format!("OPCODE{}", other),
    }
    .to_string()
}

fn rcode_name(value: u16) -> String {
    const NAMES: [&str; 11] = [
        "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "YXDOMAIN", "YXRRSET", "NXRRSET",
        "NOTAUTH", "NOTZONE",
    ];
    match NAMES.get(value as usize) {
        Some(name) => name.to_string(),
        None => format!("RCODE{}", value),
    }
}

/// The flags of the header, from the most significant bit down.
const HEADER_FLAGS: [(u16, &str); 6] =
    [(1 << 10, "aa"), (1 << 9, "tc"), (1 << 8, "rd"), (1 << 7, "ra"), (1 << 5, "ad"), (1 << 4, "cd")];

/// The data ended before a field was complete.
struct Eof;

/// A cursor into the message that reads integers in network byte order.
struct Reader<'a> {
    data: &'a [u8],
    position: usize,
}

impl Reader<'_> {
    fn uint(&mut self, size: usize) -> std::result::Result<u32, Eof> {
        let end = self.position + size;
        if end > self.data.len() {
            self.position = self.data.len();
            return Err(Eof);
        }
        let value = self.data[self.position..end].iter().fold(0u32, |value, b| value << 8 | *b as u32);
        self.position = end;
        Ok(value)
    }

    fn u16(&mut self) -> std::result::Result<u16, Eof> {
        Ok(self.uint(2)? as u16)
    }

    /// Moves the cursor forward; it stops at the end of the data.
    fn skip(&mut self, count: usize) {
        self.position = (self.position + count).min(self.data.len());
    }
}

/// Reads the domain name at the given offset and follows compression pointers. Returns the
/// dotted name and the number of bytes that the name takes up at the offset.
fn read_name(msg: &[u8], start: usize) -> (String, usize) {
    let mut labels: Vec<String> = Vec::new();
    let mut offset = start;
    let mut jumped = false;
    let mut consumed = 0usize;
    let mut visited: Vec<usize> = Vec::new();
    let mut total_length = 0usize;

    loop {
        if offset >= msg.len() || visited.contains(&offset) {
            break;
        }
        visited.push(offset);
        let length = msg[offset] as usize;
        if length == 0 {
            if !jumped {
                consumed = offset - start + 1;
            }
            break;
        } else if length & 0xC0 == 0xC0 {
            if offset + 1 >= msg.len() {
                if !jumped {
                    consumed = offset - start + 2;
                }
                break;
            }
            let pointer = ((length & 0x3F) << 8) | msg[offset + 1] as usize;
            if !jumped {
                consumed = offset - start + 2;
                jumped = true;
            }
            offset = pointer;
        } else if length & 0xC0 != 0 {
            if !jumped {
                consumed = offset - start + 1;
            }
            break;
        } else {
            offset += 1;
            let end = offset + length;
            if end > msg.len() {
                if !jumped {
                    consumed = end - start;
                }
                break;
            }
            total_length += length + 1;
            if total_length > MAX_NAME_LENGTH {
                break;
            }
            labels.push(msg[offset..end].iter().map(|b| if b.is_ascii() { *b as char } else { '\u{FFFD}' }).collect());
            offset = end;
        }
    }
    if consumed == 0 {
        // A pointer can lead to an offset before the start of the name.
        consumed = offset.wrapping_sub(start);
    }
    (labels.join("."), consumed)
}

fn be(data: &[u8]) -> Json {
    Json::int(data.iter().fold(0u64, |value, b| value << 8 | *b as u64))
}

fn object(items: Vec<(&str, Json)>) -> Json {
    Json::Object(items.into_iter().map(|(key, value)| (key.to_string(), value)).collect())
}

/// The data of a record, in the form that the unit shows it.
fn parse_rdata(msg: &[u8], rtype: u16, offset: usize, rdlength: usize) -> Json {
    let rdlength = rdlength.min(msg.len() - offset);
    let rdata = &msg[offset..offset + rdlength];
    match rtype {
        TYPE_A if rdlength >= 4 => {
            return Json::str(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string());
        }
        TYPE_AAAA if rdlength >= 16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&rdata[..16]);
            return Json::str(Ipv6Addr::from(octets).to_string());
        }
        TYPE_CNAME | TYPE_NS | TYPE_PTR => return Json::str(read_name(msg, offset).0),
        TYPE_MX if rdlength >= 3 => {
            return object(vec![("preference", be(&rdata[..2])), ("exchange", Json::str(read_name(msg, offset + 2).0))]);
        }
        TYPE_SOA => {
            let (mname, consumed) = read_name(msg, offset);
            let (rname, consumed2) = read_name(msg, offset.wrapping_add(consumed));
            let numbers = consumed.wrapping_add(consumed2);
            if numbers.checked_add(20).is_some_and(|end| rdlength >= end) {
                let tail = &rdata[numbers..];
                return object(vec![
                    ("mname", Json::str(mname)),
                    ("rname", Json::str(rname)),
                    ("serial", be(&tail[0..4])),
                    ("refresh", be(&tail[4..8])),
                    ("retry", be(&tail[8..12])),
                    ("expire", be(&tail[12..16])),
                    ("minimum", be(&tail[16..20])),
                ]);
            }
        }
        TYPE_TXT => {
            let mut strings = Vec::new();
            let mut pos = 0;
            while pos < rdlength {
                let length = rdata[pos] as usize;
                pos += 1;
                let end = (pos + length).min(rdlength);
                strings.push(Json::str(rdata[pos..end].iter().map(|b| *b as char).collect::<String>()));
                pos = end;
            }
            return Json::Array(strings);
        }
        TYPE_SRV if rdlength >= 7 => {
            return object(vec![
                ("priority", be(&rdata[0..2])),
                ("weight", be(&rdata[2..4])),
                ("port", be(&rdata[4..6])),
                ("target", Json::str(read_name(msg, offset + 6).0)),
            ]);
        }
        _ => {}
    }
    Json::str(crate::meta::hex(rdata))
}

fn read_record(msg: &[u8], reader: &mut Reader) -> std::result::Result<Json, Eof> {
    let (name, consumed) = read_name(msg, reader.position);
    reader.skip(consumed);
    let rtype = reader.u16()?;
    if rtype == TYPE_OPT {
        let udp_size = reader.u16()?;
        let ttl_field = reader.uint(4)?;
        let rdlength = reader.u16()?;
        reader.skip(rdlength as usize);
        let flags = if (ttl_field >> 15) & 1 != 0 { vec![Json::str("do")] } else { Vec::new() };
        return Ok(object(vec![
            ("type", Json::str("OPT")),
            ("udp_size", Json::int(udp_size)),
            ("extended_rcode", Json::int((ttl_field >> 24) & 0xFF)),
            ("version", Json::int((ttl_field >> 16) & 0xFF)),
            ("flags", Json::Array(flags)),
        ]));
    }
    let rclass = reader.u16()?;
    let ttl = reader.uint(4)? as i32;
    let rdlength = reader.u16()? as usize;
    let offset = reader.position;
    reader.skip(rdlength);
    let data = parse_rdata(msg, rtype, offset, rdlength);
    Ok(object(vec![
        ("name", Json::str(name)),
        ("type", Json::str(type_name(rtype))),
        ("class", Json::str(class_name(rclass))),
        ("ttl", Json::int(ttl)),
        ("data", data),
    ]))
}

fn read_section(msg: &[u8], reader: &mut Reader, count: u16) -> Vec<Json> {
    let mut records = Vec::new();
    for _ in 0..(count as usize).min(MAX_SECTION_COUNT) {
        match read_record(msg, reader) {
            Ok(record) => records.push(record),
            Err(Eof) => break,
        }
    }
    records
}

/// Parses a DNS message into the dictionary that the unit shows; `None` if the data is too
/// short to contain a header.
pub fn parse(msg: &[u8]) -> Option<Json> {
    if msg.len() < HEADER_LENGTH {
        return None;
    }
    let mut reader = Reader { data: msg, position: 0 };
    let id = reader.u16().ok()?;
    let flags = reader.u16().ok()?;
    let qdcount = reader.u16().ok()?;
    let ancount = reader.u16().ok()?;
    let nscount = reader.u16().ok()?;
    let arcount = reader.u16().ok()?;

    let mut questions = Vec::new();
    for _ in 0..(qdcount as usize).min(MAX_SECTION_COUNT) {
        let (name, consumed) = read_name(msg, reader.position);
        reader.skip(consumed);
        let Ok(qtype) = reader.u16() else { break };
        let Ok(qclass) = reader.u16() else { break };
        questions.push(object(vec![
            ("name", Json::str(name)),
            ("type", Json::str(type_name(qtype))),
            ("class", Json::str(class_name(qclass))),
        ]));
    }
    let answer = read_section(msg, &mut reader, ancount);
    let authority = read_section(msg, &mut reader, nscount);
    let additional = read_section(msg, &mut reader, arcount);

    let names: Vec<Json> =
        HEADER_FLAGS.iter().filter(|(bit, _)| flags & bit != 0).map(|(_, name)| Json::str(*name)).collect();
    let mut result = vec![
        ("id", Json::int(id)),
        ("qr", Json::str(if flags >> 15 & 1 != 0 { "response" } else { "query" })),
        ("opcode", Json::str(opcode_name(flags >> 11 & 0xF))),
        ("flags", Json::Array(names)),
        ("rcode", Json::str(rcode_name(flags & 0xF))),
    ];
    if !questions.is_empty() {
        result.push(("question", Json::Array(questions)));
    }
    if !additional.is_empty() {
        result.push(("additional", Json::Array(additional)));
    }
    if !answer.is_empty() {
        result.push(("answer", Json::Array(answer)));
    }
    if !authority.is_empty() {
        result.push(("authority", Json::Array(authority)));
    }
    Some(object(result))
}

/// Parse DNS wire-format messages and produce a JSON representation of the query or response.
#[derive(Default)]
pub struct Dns;

impl Unit for Dns {
    fn handles(&self, data: &[u8]) -> Option<bool> {
        if data.len() < 12 {
            return None;
        }
        let flags = u16::from_be_bytes([data[2], data[3]]);
        if (flags >> 11) & 0xF > 5 || (flags >> 6) & 1 != 0 {
            return None;
        }
        if u16::from_be_bytes([data[4], data[5]]) > 128 {
            return None;
        }
        Some(true)
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let parsed = parse(&data.data);
        table::emit(args, parsed.as_ref(), out);
        Ok(())
    }
}
