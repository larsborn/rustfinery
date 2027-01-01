//! Unit `xtmail`.
#![cfg(any(not(office_only), office_mail))]

pub mod mime;
pub mod words;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{Item, PathExtractor};
use crate::json::Json;
use crate::ole::file::OleDateTime;
use crate::ole::outlook::{codecs, AttachmentData, MsgFile};

use mime::{py_isspace, py_strip};

const CDFV2_MARKER: &[u8] = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1";

/// Extract files and body from EMail messages. The unit supports both the Outlook message
/// format and regular MIME documents.
#[derive(Default)]
pub struct XtMail;

/// `str(rawbytes, charset, 'replace')`: `None` for a `LookupError`.
pub(crate) fn decode_replace(charset: &str, raw: &[u8]) -> Result<Option<String>> {
    let codec = match codecs::lookup(charset) {
        Ok(c) => c,
        Err(e @ Error::NotImplemented(_)) => return Err(e),
        Err(_) => return Ok(None),
    };
    match codecs::decode(codec, raw, codecs::Handler::Replace) {
        Ok(text) => Ok(Some(text_to_string(&text))),
        Err(e @ Error::NotImplemented(_)) => Err(e),
        Err(_) => Ok(None),
    }
}

/// Text with surrogates as a string; a lone surrogate is kept the way `crate::json` keeps it,
/// as the character U+10F800 + (code & 0x7FF).
fn text_to_string(text: &[u32]) -> String {
    text.iter().map(|&c| char::from_u32(c).unwrap_or_else(|| char::from_u32(0x10F800 + (c & 0x7FF)).unwrap())).collect()
}

/// `xtmail._replace_surrogates`: the replacement character for each lone surrogate.
fn replace_surrogates(text: &[u32]) -> String {
    text.iter().map(|&c| char::from_u32(c).unwrap_or('\u{FFFD}')).collect()
}

/// `str.splitlines()`
fn splitlines(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut chars = s.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        let boundary = matches!(c, '\n' | '\r' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}');
        if boundary {
            out.push(&s[start..i]);
            let mut next = i + c.len_utf8();
            if c == '\r' {
                if let Some(&(j, '\n')) = chars.peek() {
                    chars.next();
                    next = j + 1;
                }
            }
            start = next;
        }
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

/// `normalize_spaces` of `_get_headparts`
fn normalize_spaces(value: &str) -> String {
    let mut out = String::new();
    for line in splitlines(value) {
        let trimmed = line.trim_start_matches(py_isspace);
        if trimmed.len() != line.len() {
            out.push(' ');
        }
        out.push_str(trimmed);
    }
    out
}

/// `str.partition(sep)[0]` and the rest after the separator.
fn partition<'a>(s: &'a str, sep: &str) -> (&'a str, &'a str) {
    match s.find(sep) {
        Some(i) => (&s[..i], &s[i + sep.len()..]),
        None => (s, ""),
    }
}

fn headparts<'a>(head: &[(String, String)], items: &mut Vec<Item<'a>>) -> Result<()> {
    let mut grouped: Vec<(String, Vec<String>)> = Vec::new();
    for (key, value) in head {
        let converted = text_to_string(&words::convert(&normalize_spaces(value))?);
        match grouped.iter_mut().find(|(k, _)| k == key) {
            Some((_, list)) => list.push(converted),
            None => grouped.push((key.clone(), vec![converted])),
        }
    }
    let text = head.iter().map(|(k, v)| format!("{}: {}", k, v)).collect::<Vec<_>>().join("\n");
    items.push(Item::new("headers.txt", text.into_bytes()));

    let mut headers: Vec<(String, Json)> = Vec::new();
    let mut received_list: Option<Vec<String>> = None;
    for (key, values) in grouped {
        let json = if values.len() == 1 {
            Json::Str(values[0].clone())
        } else {
            let kept: Vec<String> = values.into_iter().filter(|t| !t.is_empty()).collect();
            if key == "Received" {
                received_list = Some(kept.clone());
            }
            Json::Array(kept.into_iter().map(Json::Str).collect())
        };
        headers.push((key, json));
    }
    // A single `Received` header is a string, and iterating it yields characters, none of
    // which starts with 'from ': the trace is only made for several headers.
    if let Some(list) = received_list {
        let mut received = Vec::new();
        let mut valid = true;
        for recv in &list {
            let Some(rest) = recv.strip_prefix("from ") else {
                valid = false;
                break;
            };
            let (src, rest) = partition(rest, " by ");
            let (dst, _) = partition(rest, " with ");
            received.push(Json::Object(vec![
                ("Source".into(), Json::Str(partition(src, " ").0.to_string())),
                ("Target".into(), Json::Str(partition(dst, " ").0.to_string())),
            ]));
        }
        if valid && !received.is_empty() {
            received.reverse();
            crate::json::dict_set(&mut headers, "ReceivedTrace".to_string(), Json::Array(received));
        }
    }
    items.push(Item::new("headers.json", crate::json::dumps(&Json::Object(headers), true)));
    Ok(())
}

/// `email.utils.format_datetime` for a time in UTC.
fn format_datetime(t: &OleDateTime) -> String {
    let days = t.timestamp().div_euclid(86400);
    // 1970-01-01 was a Thursday.
    let weekday = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][days.rem_euclid(7) as usize];
    let month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][t.month as usize - 1];
    format!("{}, {:02} {} {:04} {:02}:{:02}:{:02} +0000", weekday, t.day, month, t.year, t.hour, t.minute, t.second)
}

/// `datetime.isoformat(' ', 'seconds')` for a time in UTC.
fn isoformat_seconds(t: &OleDateTime) -> String {
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}+00:00", t.year, t.month, t.day, t.hour, t.minute, t.second)
}

fn make_message<'a>(name: &str, msg: &MsgFile, items: &mut Vec<Item<'a>>) -> Result<()> {
    if let Some(html) = msg.html_body()? {
        items.push(Item::new(format!("{}.htm", name), html));
    }
    if let Some(body) = msg.body()? {
        items.push(Item::new(format!("{}.txt", name), body.into_bytes()));
    }
    if let Some(rtf) = msg.rtf_body()? {
        items.push(Item::new(format!("{}.rtf", name), rtf));
    }
    Ok(())
}

fn non_empty(s: Option<String>) -> Option<String> {
    s.filter(|s| !s.is_empty())
}

fn opt_json(s: Option<String>) -> Json {
    s.map_or(Json::Null, Json::Str)
}

fn walk_attachments<'a>(msg: &MsgFile, msgcount: &mut usize, items: &mut Vec<Item<'a>>) -> Result<()> {
    for attachment in msg.attachments()? {
        match attachment.data()? {
            AttachmentData::Message(embedded) => {
                *msgcount += 1;
                make_message(&format!("attachments/msg_{}", msgcount), &embedded, items)?;
                walk_attachments(&embedded, msgcount, items)?;
            }
            AttachmentData::Bytes(data) => {
                let path = match non_empty(attachment.long_filename()?) {
                    Some(p) => p,
                    None => non_empty(attachment.short_filename()?).unwrap_or_else(|| "unnamed".into()),
                };
                let path = path.trim_end_matches('\0');
                items.push(Item::new(format!("attachments/{}", path), data));
            }
        }
    }
    Ok(())
}

fn parts_outlook<'a>(data: &[u8], items: &mut Vec<Item<'a>>) -> Result<()> {
    let msg = MsgFile::new(data)?;
    let mut header: Vec<(String, String)> = Vec::new();
    if let Some(raw) = non_empty(msg.transport_headers()?) {
        let tree = mime::parse(&raw, true)?;
        for (k, v) in tree.items(0) {
            crate::json::dict_set(&mut header, k, v);
        }
    }
    let mc = msg.message_class()?;
    if !mc.is_empty() {
        crate::json::dict_set(&mut header, "X-Message-Class".into(), mc.clone());
    }
    if let Some(date) = msg.date() {
        crate::json::dict_set(&mut header, "Date".into(), format_datetime(&date));
    }
    let fields: [(&str, Option<String>); 6] = [
        ("From", msg.sender()?),
        ("To", msg.to()?),
        ("Cc", msg.cc()?),
        ("Bcc", msg.bcc()?),
        ("Message-Id", msg.message_id()?),
        ("Subject", msg.subject()?),
    ];
    for (key, value) in fields {
        if let Some(value) = non_empty(value) {
            crate::json::dict_set(&mut header, key.into(), value);
        }
    }
    let header: Vec<(String, String)> = header
        .into_iter()
        .filter_map(|(k, v)| {
            let v = py_strip(&v).replace('\0', "");
            if v.is_empty() {
                None
            } else {
                Some((k, v))
            }
        })
        .collect();
    headparts(&header, items)?;
    make_message("body", &msg, items)?;

    let mut item: Vec<(String, Json)> = Vec::new();
    if mc.contains("CONTACT") {
        item.push(("name".into(), opt_json(msg.display_name()?)));
        item.push(("company".into(), opt_json(msg.company()?)));
        item.push(("title".into(), opt_json(msg.job_title()?)));
        let mut phone = Vec::new();
        if let Some(p) = non_empty(msg.home_phone()?) {
            phone.push(("home".to_string(), Json::Str(p)));
        }
        if let Some(p) = non_empty(msg.business_phone()?) {
            phone.push(("business".to_string(), Json::Str(p)));
        }
        if let Some(p) = non_empty(msg.mobile_phone()?) {
            phone.push(("mobile".to_string(), Json::Str(p)));
        }
        if !phone.is_empty() {
            item.push(("phone".into(), Json::Object(phone)));
        }
    } else if mc.contains("APPOINTMENT") || mc.contains("MEETING") || mc.contains("SCHEDULE") {
        if let Some(t) = msg.start_time() {
            item.push(("start".into(), Json::Str(isoformat_seconds(&t))));
        }
        if let Some(t) = msg.end_time() {
            item.push(("end".into(), Json::Str(isoformat_seconds(&t))));
        }
        if let Some(l) = non_empty(msg.location()?) {
            item.push(("location".into(), Json::Str(l)));
        }
    }
    if !item.is_empty() {
        items.push(Item::new(format!("{}.json", mc.to_lowercase()), crate::json::dumps(&Json::Object(item), true)));
    }
    let mut msgcount = 0;
    walk_attachments(&msg, &mut msgcount, items)
}

/// `_FIRST_LINE.match(data)`: the message starts with `From ` or with the name of a header.
fn first_line(data: &[u8]) -> bool {
    if data.starts_with(b"From ") {
        return true;
    }
    let name = data.iter().take_while(|b| matches!(b, b'!'..=b'9' | b';'..=b'~')).count();
    name > 0 && data.get(name) == Some(&b':')
}

/// `_detect_codec`: ASCII or UTF-8 if the data decodes as such. Otherwise the reference asks
/// chardet, a statistical detector that is not ported.
fn detect_codec(data: &[u8]) -> Result<&'static str> {
    if data.is_ascii() {
        return Ok("ascii");
    }
    if std::str::from_utf8(data).is_ok() {
        return Ok("utf8");
    }
    Err(Error::NotImplemented("xtmail: detecting the encoding of a message that is neither ASCII nor UTF-8 (chardet)".into()))
}

/// `_normalize_encoding`: a message in UTF-16 or UTF-32 becomes UTF-8; any other message keeps
/// its bytes, without a byte order mark.
fn normalize_encoding(data: &[u8]) -> Result<std::borrow::Cow<'_, [u8]>> {
    let data = data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data);
    if first_line(data) {
        return Ok(data.into());
    }
    if let Some(text) = crate::id::guess_text_encoding(data).filter(|t| t.step > 1) {
        let codec = codecs::lookup(text.codec)?;
        let text = codecs::decode(codec, &data[text.bom..], codecs::Handler::Replace)?;
        return Ok(text_to_string(&text).into_bytes().into());
    }
    // Both codecs that `detect_codec` can name extend ASCII.
    detect_codec(data)?;
    Ok(data.into())
}

/// `_detect_header_codec`, as far as it gets without chardet: every way that does not ask it
/// ends with ASCII or UTF-8, and both read the header values like the policy `DecodedUtf8`.
fn detect_header_codec(data: &[u8], tree: &mime::Tree) -> Result<&'static str> {
    let values: Vec<Vec<u8>> =
        tree.walk().into_iter().flat_map(|part| tree.messages[part].headers.iter().map(|(_, v)| mime::to_raw(v))).collect();
    if detect_codec(&values.join(&b'\n'))? == "ascii" {
        return Ok("ascii");
    }
    // The values are UTF-8; `_encodes_ideographs('utf8')` holds, and whether the values or the
    // message give the answer, it is UTF-8.
    detect_codec(data)?;
    Ok("utf8")
}

fn parts_regular<'a>(data: &[u8], items: &mut Vec<Item<'a>>) -> Result<()> {
    let data = normalize_encoding(data)?;
    let data = data.as_ref();
    let mut tree = mime::parse(&mime::from_raw(data), false)?;
    detect_header_codec(data, &tree)?;
    tree.policy = mime::Policy::DecodedUtf8;
    headparts(&tree.items(0), items)?;
    for part in tree.walk() {
        let path = match tree.get_filename(part)? {
            None => {
                let ctype = tree.get_content_type(part);
                format!("body.{}", crate::id::file_extension(&ctype, "txt"))
            }
            Some(name) => format!("attachments/{}", replace_surrogates(&words::convert(&name)?)),
        };
        // `get_payload(decode=True)` does not raise for a message parsed from bytes, so the
        // reference's fallback that carves base64 manually is never reached.
        if let Some(result) = tree.get_payload_decoded(part).filter(|r| !r.is_empty()) {
            items.push(Item::new(path, result));
        }
    }
    Ok(())
}

impl PathExtractor for XtMail {
    fn unpack<'a>(&mut self, data: &'a Chunk, _args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        if data.data.starts_with(CDFV2_MARKER) {
            parts_outlook(&data.data, items)
        } else {
            parts_regular(&data.data, items)
        }
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(crate::id::is_likely_email(data))
    }
}
