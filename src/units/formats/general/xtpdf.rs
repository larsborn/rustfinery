//! `xtpdf`: extracts the objects, streams and embedded files of a PDF document.
//!
//! The Python unit (`refinery/units/formats/pdf.py`) reads the document twice: with pikepdf
//! (qpdf), whose objects it walks from the trailer to list them as `raw/...`, and with pymupdf
//! (MuPDF), which provides the metadata, the text of every page and the images of every page as
//! `parsed/...`. The page text needs the layout engine of MuPDF and most images its image
//! decoders and PNG writer; those items are listed, but extracting them reports that they are
//! not implemented.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{Item, PathExtractor};
use crate::json::Json;
use crate::pdf::mupdf;
use crate::pdf::qpdf::{self, DecodeLevel, Obj, ObjGen, QpdfError};
use crate::pdf::text;

/// Extract objects from PDF documents.
#[derive(Default)]
pub struct XtPdf;

/// A stream whose data is read when it is first extracted and then kept: `_Deferred`.
type Deferred = Rc<RefCell<Option<Vec<u8>>>>;

/// What the walk has seen of an indirect object: nothing to hand out again, or the reader of
/// its stream.
type Memo = HashMap<ObjGen, Option<(ObjGen, Deferred)>>;

fn qpdf_error(e: QpdfError) -> Error {
    match e {
        QpdfError::Password => Error::Value("invalid password".into()),
        other => Error::Value(other.to_string()),
    }
}

struct Walker<'d> {
    doc: Rc<RefCell<qpdf::Document>>,
    memo: Memo,
    items: Vec<(String, Payload)>,
    _marker: std::marker::PhantomData<&'d ()>,
}

enum Payload {
    Data(Vec<u8>),
    Stream(ObjGen, Deferred),
}

/// The decoded data of a stream, or its raw data if it cannot be decoded: `_stream_contents`.
fn stream_contents(doc: &Rc<RefCell<qpdf::Document>>, og: ObjGen) -> Result<Vec<u8>> {
    let mut doc = doc.borrow_mut();
    let value = doc.value_of(og).map_err(qpdf_error)?;
    let Obj::Stream(stream) = value.as_ref() else {
        return Err(Error::Value("not a stream".into()));
    };
    let stream = stream.as_ref().clone();
    match doc.stream_data(&stream, DecodeLevel::Generalized) {
        Ok(data) => Ok(data),
        Err(_) => doc.stream_data(&stream, DecodeLevel::None).map_err(qpdf_error),
    }
}

/// `re.sub('#([0-9a-fA-F]{2})', ...)` with the byte as a Latin-1 character.
fn unhex(name: &str) -> String {
    let chars: Vec<char> = name.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '#' && i + 2 < chars.len() {
            let (a, b) = (chars[i + 1], chars[i + 2]);
            if a.is_ascii_hexdigit() && b.is_ascii_hexdigit() {
                let v = (a.to_digit(16).unwrap() * 16 + b.to_digit(16).unwrap()) as u8;
                out.push(v as char);
                i += 3;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Python's `str(Decimal(text))` for the text of a real number of qpdf.
fn decimal_str(text: &[u8]) -> String {
    let s = String::from_utf8_lossy(text);
    let (negative, body) = match s.strip_prefix('-') {
        Some(rest) => (true, rest.to_string()),
        None => (false, s.strip_prefix('+').unwrap_or(&s).to_string()),
    };
    let (int_part, frac_part) = match body.split_once('.') {
        Some((a, b)) => (a.to_string(), b.to_string()),
        None => (body.clone(), String::new()),
    };
    let mut digits: String = format!("{}{}", int_part, frac_part);
    let exp = -(frac_part.len() as i64);
    let trimmed = digits.trim_start_matches('0').to_string();
    digits = if trimmed.is_empty() { "0".into() } else { trimmed };
    let adjusted = exp + digits.len() as i64 - 1;
    let mut out = String::new();
    if negative {
        out.push('-');
    }
    if exp <= 0 && adjusted >= -6 {
        if exp == 0 {
            out.push_str(&digits);
        } else {
            let point = digits.len() as i64 + exp;
            if point > 0 {
                out.push_str(&digits[..point as usize]);
                out.push('.');
                out.push_str(&digits[point as usize..]);
            } else {
                out.push_str("0.");
                out.extend(std::iter::repeat('0').take((-point) as usize));
                out.push_str(&digits);
            }
        }
    } else {
        out.push_str(&digits[..1]);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('E');
        if adjusted >= 0 {
            out.push('+');
        }
        out.push_str(&adjusted.to_string());
    }
    out
}

/// A name or key of qpdf as a Python string; pybind11 fails for bytes that are not UTF-8.
fn py_str(bytes: &[u8]) -> Result<String> {
    String::from_utf8(bytes.to_vec())
        .map_err(|_| Error::Value("'utf-8' codec can't decode bytes".into()))
}

impl Walker<'_> {
    fn indirect(obj: &Obj) -> Option<ObjGen> {
        match obj {
            Obj::Ref(n, g) => Some((*n, *g)),
            _ => None,
        }
    }

    /// `blob[key]` of pikepdf: the value under the key of a dictionary or stream, if it is not
    /// null.
    fn lookup(&self, blob: &Obj, key: &str) -> Option<Obj> {
        let mut doc = self.doc.borrow_mut();
        let value = doc.deref(blob);
        let dict = match &value {
            Obj::Dict(d) => d,
            Obj::Stream(s) => &s.dict,
            _ => return None,
        };
        let item = dict.get(key.as_bytes())?.clone();
        if matches!(doc.deref(&item), Obj::Null) {
            return None;
        }
        Some(item)
    }

    /// `str(blob['/F'])` for the name of an embedded file.
    fn file_name(&self, name: &Obj) -> Result<String> {
        let value = self.doc.borrow_mut().deref(name);
        Ok(match value {
            Obj::Str(s) => py_str(&text::string_to_utf8(&s))?,
            Obj::Name(n) => py_str(&n)?,
            Obj::Int(v) => v.to_string(),
            Obj::Bool(b) => if b { "True".into() } else { "False".into() },
            Obj::Real(r) => decimal_str(&r),
            _ => return Err(Error::NotImplemented("xtpdf: a file specification whose /F is a container".into())),
        })
    }

    fn walk(&mut self, blob: Obj, keys: &mut Vec<String>) -> Result<()> {
        let mut blob = blob;
        if let Some(og) = Self::indirect(&blob) {
            if self.memo.contains_key(&og) {
                return Ok(());
            }
            self.memo.insert(og, None);
        }
        let pushed;
        let name = self.lookup(&blob, "/F");
        let embedded = match &name {
            Some(_) => self.lookup(&blob, "/EF").and_then(|ef| self.lookup(&ef, "/F")),
            None => None,
        };
        if let (Some(name), Some(embedded)) = (name, embedded) {
            let name = unhex(&self.file_name(&name)?);
            keys.push(format!("/{}", name));
            pushed = true;
            if let Some(og) = Self::indirect(&embedded) {
                if let Some(seen) = self.memo.get(&og) {
                    if let Some((sog, contents)) = seen.clone() {
                        self.items.push((keys.concat(), Payload::Stream(sog, contents)));
                    }
                    keys.pop();
                    return Ok(());
                }
                self.memo.insert(og, None);
            }
            blob = embedded;
        } else {
            pushed = false;
        }
        let path = keys.concat();
        let value = self.doc.borrow_mut().deref(&blob);
        match &value {
            Obj::Array(items) => {
                for (k, item) in items.iter().enumerate() {
                    let resolved = self.doc.borrow_mut().deref(item);
                    if matches!(resolved, Obj::Null | Obj::Bool(_) | Obj::Int(_) | Obj::Real(_)) {
                        continue;
                    }
                    keys.push(format!("/{}", k));
                    self.walk(item.clone(), keys)?;
                    keys.pop();
                }
            }
            Obj::Stream(stream) => {
                let contents: Deferred = Rc::new(RefCell::new(None));
                let sog = stream.og;
                if let Some(og) = Self::indirect(&blob) {
                    self.memo.insert(og, Some((sog, contents.clone())));
                }
                self.items.push((path, Payload::Stream(sog, contents)));
            }
            Obj::Str(s) => {
                self.items.push((path, Payload::Data(s.clone())));
            }
            Obj::Null | Obj::Bool(_) | Obj::Int(_) | Obj::Real(_) => {}
            _ => {
                if let Obj::Dict(d) = &value {
                    for (key, item) in d.iter() {
                        let resolved = self.doc.borrow_mut().deref(item);
                        if matches!(resolved, Obj::Null | Obj::Bool(_) | Obj::Int(_) | Obj::Real(_) | Obj::Name(_)) {
                            continue;
                        }
                        keys.push(py_str(key)?);
                        self.walk(item.clone(), keys)?;
                        keys.pop();
                    }
                }
                let json = {
                    let mut doc = self.doc.borrow_mut();
                    qpdf::json::to_json(&mut doc, &blob).map_err(qpdf_error)?
                };
                self.items.push((format!("{}.json", path), Payload::Data(json)));
            }
        }
        if pushed {
            keys.pop();
        }
        Ok(())
    }
}

impl PathExtractor for XtPdf {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let pwd = args.opt_bytes("pwd")?.unwrap_or_default().to_vec();
        let (mut password, mut password_raw, mut password_str) = if pwd.is_empty() {
            (false, Vec::new(), String::new())
        } else {
            let text = String::from_utf8(pwd.clone())
                .map_err(|_| Error::Value("'utf-8' codec can't decode the password".into()))?;
            (true, pwd, text)
        };

        let mut mu = mupdf::Document::open(&data.data).ok();
        if let Some(doc) = mu.as_mut() {
            if password {
                if doc.needs_password() {
                    doc.authenticate(&password_str);
                } else {
                    args.log_warn("This PDF document is not protected; ignoring password argument.");
                    password = false;
                    password_str.clear();
                    password_raw.clear();
                }
            } else if doc.needs_password() {
                return Err(Error::Value("This PDF is password protected.".into()));
            }
        }
        let _ = (password, password_str);

        let doc = qpdf::Document::open(&data.data, &password_raw).map_err(qpdf_error)?;
        let doc = Rc::new(RefCell::new(doc));
        let trailer = doc.borrow().trailer();
        let mut walker = Walker { doc: doc.clone(), memo: HashMap::new(), items: Vec::new(), _marker: Default::default() };
        walker.walk(trailer, &mut vec!["raw".to_string()])?;
        for (path, payload) in walker.items {
            match payload {
                Payload::Data(bytes) => items.push(Item::new(path, bytes)),
                Payload::Stream(og, contents) => {
                    let doc = doc.clone();
                    items.push(Item::lazy(path, move || {
                        if let Some(data) = contents.borrow().as_ref() {
                            return Ok(data.clone());
                        }
                        let data = stream_contents(&doc, og)?;
                        *contents.borrow_mut() = Some(data.clone());
                        Ok(data)
                    }));
                }
            }
        }

        let Some(mut mu) = mu else {
            return Ok(());
        };
        let metadata = mu.metadata()?;
        let present: Vec<(String, Json)> = metadata
            .into_iter()
            .filter_map(|(k, v)| v.filter(|v| !v.is_empty()).map(|v| (k.to_string(), Json::Str(v))))
            .collect();
        if !present.is_empty() {
            let json = crate::json::dumps(&Json::Object(present), true);
            items.push(Item::new("parsed/meta.json", json));
        }
        let pages = mu.page_count()?;
        let mu = Rc::new(RefCell::new(mu));
        for k in 0..pages {
            for extension in ["html", "json", "txt"] {
                items.push(Item::lazy(format!("parsed/page{}.{}", k, extension), move || {
                    Err(Error::NotImplemented(format!(
                        "xtpdf: the {} text of a page needs the layout engine of MuPDF",
                        extension
                    )))
                }));
            }
            let images = mu.borrow_mut().page_images(k);
            let images = match images {
                Ok(images) => images,
                Err(Error::NotImplemented(m)) => return Err(Error::NotImplemented(m)),
                Err(error) => {
                    args.log_warn(format!("failed to list the images of page {}: {}", k, error));
                    continue;
                }
            };
            for (j, (xref, extension)) in images.into_iter().enumerate() {
                let mu = mu.clone();
                items.push(Item::lazy(format!("parsed/page{}/img{}.{}", k, j + 1, extension), move || {
                    mu.borrow_mut().extract_image(xref)
                }));
            }
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(data.starts_with(b"%PDF-"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_strings() {
        assert_eq!(decimal_str(b"1.50"), "1.50");
        assert_eq!(decimal_str(b".5"), "0.5");
        assert_eq!(decimal_str(b"-.5"), "-0.5");
        assert_eq!(decimal_str(b"5."), "5");
        assert_eq!(decimal_str(b"0.0000001"), "1E-7");
        assert_eq!(decimal_str(b"007.5"), "7.5");
    }

    #[test]
    fn unhex_names() {
        assert_eq!(unhex("a#20b#4"), "a b#4");
        assert_eq!(unhex("#41#"), "A#");
    }
}
