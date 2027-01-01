//! The document model of MuPDF 1.28 as pymupdf 2.3 uses it: opening and authenticating a
//! document, its metadata, its pages and the images that they use, and writing it decrypted or
//! encrypted.

pub mod crypt;
pub mod document;
pub mod object;
pub mod parse;
pub mod print;
pub mod write;

use crate::error::{Error, Result};
use document::MuError;
use object::MObj;

impl From<MuError> for Error {
    fn from(e: MuError) -> Error {
        Error::Value(e.0)
    }
}

/// A document opened with pymupdf.
pub struct Document {
    pub doc: document::Document,
    /// `Document.is_encrypted`: a password is needed and was not given yet.
    encrypted: bool,
}

const PAGE_TREE_DEPTH: usize = 1000;

impl Document {
    /// `pymupdf.open(stream=data, filetype='pdf')`.
    pub fn open(data: &[u8]) -> Result<Document> {
        if data.is_empty() {
            return Err(Error::Value("Cannot open empty stream.".into()));
        }
        let mut doc = document::Document::open(data).map_err(|_| Error::Value("Failed to open stream".into()))?;
        let encrypted = doc.needs_password();
        Ok(Document { doc, encrypted })
    }

    /// `Document.is_encrypted`.
    pub fn needs_password(&self) -> bool {
        self.encrypted
    }

    /// `Document.authenticate(password)`.
    pub fn authenticate(&mut self, password: &str) -> bool {
        let ok = self.doc.authenticate(password);
        if ok {
            self.encrypted = false;
        }
        ok
    }

    /// `pdf_version`: the version of the header or of `/Root/Version`.
    fn version(&mut self) -> i32 {
        let trailer = self.doc.trailer();
        let root = self.doc.dict_get(&trailer, "Root");
        let v = self.doc.dict_get(&root, "Version");
        if let MObj::Name(n) = v {
            if !n.is_empty() {
                return (10.0 * (parse::fz_atof(&n) + 0.05f32)) as i32;
            }
        }
        self.doc.version
    }

    /// `pdf_lookup_metadata`.
    fn lookup_metadata(&mut self, key: &str) -> Option<String> {
        if key == "format" {
            let v = self.version();
            return Some(format!("PDF {}.{}", v / 10, v % 10));
        }
        if key == "encryption" {
            return Some(match &self.doc.crypt {
                Some(c) => c.description(),
                None => "None".into(),
            });
        }
        let name = key.strip_prefix("info:")?;
        let trailer = self.doc.trailer();
        let info = self.doc.dict_get(&trailer, "Info");
        let MObj::Dict(d) = info else { return None };
        let value = d.get(name).cloned()?;
        let value = self.doc.resolve(&value);
        let MObj::Str(s) = value else { return None };
        let text = utf8_from_pdf_string(&s);
        if text.is_empty() {
            return None;
        }
        Some(text)
    }

    /// `Document.metadata` after `init_doc`, in the order of pymupdf; empty if the document is
    /// still encrypted.
    pub fn metadata(&mut self) -> Result<Vec<(&'static str, Option<String>)>> {
        if self.encrypted {
            return Ok(Vec::new());
        }
        let keys = [
            ("format", "format"),
            ("title", "info:Title"),
            ("author", "info:Author"),
            ("subject", "info:Subject"),
            ("keywords", "info:Keywords"),
            ("creator", "info:Creator"),
            ("producer", "info:Producer"),
            ("creationDate", "info:CreationDate"),
            ("modDate", "info:ModDate"),
            ("trapped", "info:Trapped"),
        ];
        let mut out = Vec::new();
        for (name, key) in keys {
            out.push((name, Some(self.lookup_metadata(key).unwrap_or_default())));
        }
        let encryption = self.lookup_metadata("encryption").unwrap_or_default();
        out.push(("encryption", if encryption == "None" { None } else { Some(encryption) }));
        Ok(out)
    }

    /// `pdf_count_pages`.
    pub fn count_pages(&mut self) -> std::result::Result<i64, MuError> {
        let trailer = self.doc.trailer();
        let root = self.doc.dict_get(&trailer, "Root");
        let pages = self.doc.dict_get(&root, "Pages");
        let count = self.doc.dict_get(&pages, "Count").to_int();
        if count < 0 || count >= self.doc.xref_len() as i64 {
            return Err(MuError("Invalid number of pages".into()));
        }
        Ok(count)
    }

    /// `len(Document)`.
    pub fn page_count(&mut self) -> Result<usize> {
        Ok(self.count_pages()? as usize)
    }

    /// `pdf_load_page_tree_imp` from the root of the page tree: the page objects, or an error.
    fn load_page_tree(&mut self, node: &MObj, idx: usize, count: usize, out: &mut Vec<MObj>, cycle: &mut Vec<i32>, depth: usize) -> std::result::Result<usize, MuError> {
        if depth > PAGE_TREE_DEPTH {
            return Err(MuError("cycle in page tree".into()));
        }
        let ty = self.doc.dict_get(node, "Type");
        if ty.is_name("Pages") {
            if let MObj::Ref(n, _) = node {
                if cycle.contains(n) {
                    return Err(MuError("cycle in page tree".into()));
                }
            }
            let kids = self.doc.dict_get(node, "Kids");
            let items = match kids {
                MObj::Array(a) => a,
                _ => Vec::new(),
            };
            if let MObj::Ref(n, _) = node {
                cycle.push(*n);
            }
            let mut idx = idx;
            for kid in items {
                idx = self.load_page_tree(&kid, idx, count, out, cycle, depth + 1)?;
            }
            if let MObj::Ref(_, _) = node {
                cycle.pop();
            }
            Ok(idx)
        } else if ty.is_name("Page") {
            if idx >= count {
                return Err(MuError("too many kids in page tree".into()));
            }
            out.push(node.clone());
            Ok(idx + 1)
        } else {
            Err(MuError("non-page object in page tree".into()))
        }
    }

    /// `pdf_lookup_page_loc_imp`: the slow lookup of a page.
    fn lookup_page_slow(&mut self, needle: i64) -> std::result::Result<MObj, MuError> {
        let trailer = self.doc.trailer();
        let root = self.doc.dict_get(&trailer, "Root");
        let Some(mut node) = self.doc.dict_get_raw(&root, "Pages") else {
            return Err(MuError("cannot find page tree".into()));
        };
        let mut skip = needle;
        let mut marks: Vec<i32> = Vec::new();
        loop {
            let kids = match self.doc.dict_get(&node, "Kids") {
                MObj::Array(a) => a,
                _ => Vec::new(),
            };
            if kids.is_empty() {
                return Err(MuError("malformed page tree".into()));
            }
            if let MObj::Ref(n, _) = node {
                if marks.contains(&n) {
                    return Err(MuError("cycle in page tree".into()));
                }
                marks.push(n);
            }
            let mut descended = false;
            for kid in kids.iter() {
                let ty = self.doc.dict_get(kid, "Type");
                let is_pages = if !matches!(ty, MObj::Null) {
                    ty.is_name("Pages")
                } else {
                    !matches!(self.doc.dict_get(kid, "Kids"), MObj::Null)
                        && matches!(self.doc.dict_get(kid, "MediaBox"), MObj::Null)
                };
                if is_pages {
                    let count = self.doc.dict_get(kid, "Count").to_int();
                    if skip < count {
                        node = kid.clone();
                        descended = true;
                        break;
                    } else {
                        skip -= count;
                    }
                } else {
                    if skip == 0 {
                        return Ok(kid.clone());
                    }
                    skip -= 1;
                }
            }
            if !descended {
                return Err(MuError(format!("cannot find page {} in page tree", needle + 1)));
            }
        }
    }

    /// `pdf_lookup_page_obj`.
    fn lookup_page(&mut self, needle: i64) -> std::result::Result<MObj, MuError> {
        let count = self.count_pages();
        let mut map: Option<Vec<MObj>> = None;
        if let Ok(count) = count {
            let trailer = self.doc.trailer();
            let root = self.doc.dict_get(&trailer, "Root");
            let pages = self.doc.dict_get_raw(&root, "Pages").unwrap_or(MObj::Null);
            let mut out = Vec::new();
            match self.load_page_tree(&pages, 0, count as usize, &mut out, &mut Vec::new(), 0) {
                Ok(idx) => {
                    if idx < count as usize {
                        // The document claims more pages than it has: MuPDF fixes /Count.
                        self.set_page_count(idx as i64);
                    }
                    map = Some(out);
                }
                Err(_) => {}
            }
        }
        if let Some(map) = map {
            if needle < 0 || needle as usize >= map.len() {
                return Err(MuError(format!("cannot find page {} in page tree", needle + 1)));
            }
            return Ok(map[needle as usize].clone());
        }
        self.lookup_page_slow(needle)
    }

    fn set_page_count(&mut self, count: i64) {
        let trailer = self.doc.trailer();
        let root = self.doc.dict_get(&trailer, "Root");
        let pages_ref = self.doc.dict_get_raw(&root, "Pages");
        if let Some(MObj::Ref(n, _)) = pages_ref {
            if let Some(Some(MObj::Dict(d))) = self.doc.entry_mut(n).map(|e| e.obj.as_mut()) {
                d.put(b"Count", MObj::Int(count));
            }
        }
    }

    /// `pdf_dict_get_inheritable`.
    fn get_inheritable(&mut self, node: &MObj, key: &str) -> MObj {
        let mut node = node.clone();
        for _ in 0..PAGE_TREE_DEPTH {
            if let Some(v) = self.doc.dict_get_raw(&node, key) {
                return v;
            }
            match self.doc.dict_get_raw(&node, "Parent") {
                Some(p) => node = p,
                None => return MObj::Null,
            }
        }
        MObj::Null
    }

    /// `Document.get_page_images(page)` with the extension of each image as xtpdf computes it.
    pub fn page_images(&mut self, page: usize) -> Result<Vec<(u32, String)>> {
        let count = self.count_pages()?;
        if page as i64 >= count {
            return Err(Error::Value("bad page number(s)".into()));
        }
        let pageref = self.lookup_page(page as i64)?;
        let rsrc = self.get_inheritable(&pageref, "Resources");
        let mut list: Vec<i32> = Vec::new();
        if !matches!(self.doc.resolve(&rsrc), MObj::Null) {
            let mut tracer: Vec<i32> = Vec::new();
            let mut marked: Vec<i32> = Vec::new();
            self.scan_resources(&rsrc, &mut list, &mut tracer, &mut marked);
        }
        let mut out = Vec::new();
        for xref in list {
            let ext = self.image_extension(xref)?;
            out.push((xref as u32, ext));
        }
        Ok(out)
    }

    fn scan_resources(&mut self, rsrc: &MObj, list: &mut Vec<i32>, tracer: &mut Vec<i32>, marked: &mut Vec<i32>) {
        if let MObj::Ref(n, _) = rsrc {
            if marked.contains(n) {
                return;
            }
            marked.push(*n);
        }
        let xobj = self.doc.dict_get(rsrc, "XObject");
        let entries = match &xobj {
            MObj::Dict(d) => d.items.clone(),
            _ => Vec::new(),
        };
        for (_, value) in &entries {
            let imagedict = self.doc.resolve(value);
            if !matches!(imagedict, MObj::Dict(_)) {
                continue;
            }
            if !self.doc.dict_get(&imagedict, "Subtype").is_name("Image") {
                continue;
            }
            let xref = match value {
                MObj::Ref(n, _) => *n,
                _ => 0,
            };
            list.push(xref);
        }
        for (_, value) in &entries {
            let sxref = match value {
                MObj::Ref(n, _) if self.doc.is_stream(*n) => *n,
                _ => 0,
            };
            let sub = self.doc.dict_get_raw(value, "Resources");
            if let Some(sub) = sub {
                if !tracer.contains(&sxref) {
                    tracer.push(sxref);
                    self.scan_resources(&sub, list, tracer, marked);
                } else {
                    break;
                }
            }
        }
        if let MObj::Ref(n, _) = rsrc {
            marked.retain(|m| m != n);
        }
    }

    /// `xref_get_key(xref, key)` of pymupdf: the kind and text of the value.
    fn xref_get_key(&mut self, xref: i32, key: &str) -> Result<(String, String)> {
        let len = self.doc.xref_len();
        if !(1..len).contains(&xref) {
            return Err(Error::Value("bad xref".into()));
        }
        let obj = self.doc.load_object(xref);
        let Some(sub) = self.doc.dict_get_raw(&obj, key) else {
            return Ok(("null".into(), "null".into()));
        };
        Ok(match &sub {
            MObj::Ref(n, _) => ("xref".into(), format!("{} 0 R", n)),
            MObj::Array(_) => ("array".into(), String::from_utf8_lossy(&print::print_obj(&sub, None)).into_owned()),
            MObj::Dict(_) => ("dict".into(), String::from_utf8_lossy(&print::print_obj(&sub, None)).into_owned()),
            MObj::Int(v) => ("int".into(), (*v as i32).to_string()),
            MObj::Real(_) => ("float".into(), String::from_utf8_lossy(&print::print_obj(&sub, None)).into_owned()),
            MObj::Null => ("null".into(), "null".into()),
            MObj::Bool(b) => ("bool".into(), if *b { "true" } else { "false" }.into()),
            MObj::Name(n) => ("name".into(), format!("/{}", String::from_utf8_lossy(n))),
            MObj::Str(s) => ("string".into(), utf8_from_pdf_string(s)),
        })
    }

    /// `xref_object(n, compressed=True)`.
    fn xref_object(&mut self, xref: i32) -> Result<String> {
        let len = self.doc.xref_len();
        if !(1..len).contains(&xref) {
            return Err(Error::Value("bad xref".into()));
        }
        let obj = self.doc.load_object(xref);
        Ok(String::from_utf8_lossy(&print::print_obj(&obj, None)).into_owned())
    }

    /// `_image_filters` of `refinery/units/formats/pdf.py`.
    fn image_filters(&mut self, xref: i32) -> Result<Vec<String>> {
        let len = self.doc.xref_len();
        let mut kind = String::new();
        let mut value = String::new();
        for key in ["F", "Filter"] {
            let (k, v) = self.xref_get_key(xref, key)?;
            kind = k;
            value = v;
            if kind != "null" {
                break;
            }
        }
        let resolved = |me: &mut Document, number: &str| -> Result<String> {
            let n: i64 = number.parse().unwrap_or(0);
            if !(0 < n && n < len as i64) {
                return Ok("null".into());
            }
            me.xref_object(n as i32)
        };
        if kind == "xref" {
            let first = value.split_whitespace().next().unwrap_or("0").to_string();
            value = resolved(self, &first)?;
        } else if kind != "name" && kind != "array" {
            return Ok(Vec::new());
        }
        if !(value.starts_with('/') || value.starts_with('[')) {
            return Ok(Vec::new());
        }
        let pattern = crate::pyre::Regex::new(br"/([^\s/\[\]<>(){}%]+)|(\d+)\s+\d+\s+R", crate::pyre::Flags::NONE)?;
        let mut out = Vec::new();
        let matches: Vec<(Option<Vec<u8>>, Option<Vec<u8>>)> = pattern
            .find_iter(value.as_bytes(), 0, usize::MAX)
            .map(|m| (m.group(1).map(|g| g.to_vec()), m.group(2).map(|g| g.to_vec())))
            .collect();
        for (name, number) in matches {
            let name = name.map(|n| String::from_utf8_lossy(&n).into_owned()).unwrap_or_default();
            if !name.is_empty() {
                out.push(name);
            } else {
                let number = number.map(|n| String::from_utf8_lossy(&n).into_owned()).unwrap_or_default();
                let item = resolved(self, &number)?;
                out.push(item.strip_prefix('/').map(|s| s.to_string()).unwrap_or_default());
            }
        }
        Ok(out)
    }

    /// `_image_extension` of `refinery/units/formats/pdf.py`.
    fn image_extension(&mut self, xref: i32) -> Result<String> {
        let filters = self.image_filters(xref)?;
        if filters.iter().any(|f| f == "JPXDecode") {
            return Ok("jp2".into());
        }
        if matches!(filters.last().map(|s| s.as_str()), Some("DCTDecode") | Some("DCT")) {
            return Ok("jpg".into());
        }
        Ok("png".into())
    }

    /// `doc.extract_image(xref)['image']`. Only a JPEG image whose compressed data MuPDF hands
    /// out unchanged is supported: every other image is decoded and written as PNG (or as a new
    /// JPEG for CMYK) by MuPDF, which needs its image decoders, colour management and encoders.
    pub fn extract_image(&mut self, xref: u32) -> Result<Vec<u8>> {
        let not_ported = || {
            Error::NotImplemented(
                "xtpdf: this image is decoded and re-encoded by MuPDF, which needs its image codecs and colour management".into(),
            )
        };
        if self.encrypted {
            return Err(Error::Value("document closed or encrypted".into()));
        }
        let xref = xref as i32;
        if !(1..self.doc.xref_len()).contains(&xref) {
            return Err(Error::Value("bad xref".into()));
        }
        let obj = MObj::Ref(xref, 0);
        if !self.doc.dict_get(&obj, "Subtype").is_name("Image") {
            return Err(Error::Value("not an image".into()));
        }
        let filters = self.filter_names(&obj);
        if filters.iter().any(|f| f == "JPXDecode") {
            return Err(not_ported());
        }
        let has_mask = self.check_image(&obj, false)?;
        let n = match self.image_components(&obj)? {
            Some(n) => n,
            None => return Err(not_ported()),
        };
        if !matches!(filters.last().map(|s| s.as_str()), Some("DCTDecode") | Some("DCT")) {
            return Err(not_ported());
        }
        if n == 4 && !has_mask {
            return Err(not_ported());
        }
        let e = self.doc.entry(xref).cloned().ok_or_else(|| Error::Value("object is not a stream".into()))?;
        if e.stm_ofs == 0 {
            return Err(Error::Value("object is not a stream".into()));
        }
        let mut dict = e.obj.as_ref().and_then(|o| o.as_dict()).cloned().unwrap_or_default();
        // The data before the last filter is the compressed buffer of the JPEG image.
        let raw = self.doc.raw_stream(&dict, e.num, e.gen, e.stm_ofs, false);
        let key_f = if dict.get("Filter").is_some() { "Filter" } else { "F" };
        let key_p = if dict.get("DecodeParms").is_some() { "DecodeParms" } else { "DP" };
        let fobj = dict.get(key_f).cloned().map(|v| self.doc.resolve(&v));
        match fobj {
            Some(MObj::Array(mut items)) => {
                items.pop();
                dict.put(key_f.as_bytes(), MObj::Array(items));
                if let Some(MObj::Array(mut ps)) = dict.get(key_p).cloned().map(|v| self.doc.resolve(&v)) {
                    ps.truncate(filters.len().saturating_sub(1));
                    dict.put(key_p.as_bytes(), MObj::Array(ps));
                }
            }
            _ => {
                dict.del(key_f);
            }
        }
        dict.del(if key_f == "Filter" { "F" } else { "Filter" });
        Ok(self.doc.decode_with(&dict, raw)?)
    }

    /// The names of the filters of a stream, references resolved.
    fn filter_names(&mut self, obj: &MObj) -> Vec<String> {
        let f = match self.doc.dict_get_raw(obj, "Filter") {
            Some(v) => Some(v),
            None => self.doc.dict_get_raw(obj, "F"),
        };
        match f.map(|v| self.doc.resolve(&v)) {
            Some(MObj::Name(n)) => vec![String::from_utf8_lossy(&n).into_owned()],
            Some(MObj::Array(items)) => items
                .iter()
                .map(|i| match self.doc.resolve(i) {
                    MObj::Name(n) => String::from_utf8_lossy(&n).into_owned(),
                    _ => String::new(),
                })
                .collect(),
            _ => Vec::new(),
        }
    }

    fn geta(&mut self, obj: &MObj, a: &str, b: &str) -> MObj {
        match self.doc.dict_get_raw(obj, a) {
            Some(v) => self.doc.resolve(&v),
            None => self.doc.dict_get(obj, b),
        }
    }

    /// The checks of `pdf_load_image_imp`; whether the image has a mask image.
    fn check_image(&mut self, obj: &MObj, forcemask: bool) -> Result<bool> {
        let w = self.geta(obj, "Width", "W").to_int();
        let h = self.geta(obj, "Height", "H").to_int();
        let mut bpc = self.geta(obj, "BitsPerComponent", "BPC").to_int();
        if bpc == 0 {
            bpc = 8;
        }
        if matches!(self.geta(obj, "ImageMask", "IM"), MObj::Bool(true)) {
            bpc = 1;
        }
        if w <= 0 {
            return Err(Error::Value("image width is zero (or less)".into()));
        }
        if h <= 0 {
            return Err(Error::Value("image height is zero (or less)".into()));
        }
        if bpc <= 0 {
            return Err(Error::Value("image depth is zero (or less)".into()));
        }
        if bpc > 16 {
            return Err(Error::Value("image depth is too large".into()));
        }
        if forcemask {
            return Ok(false);
        }
        let mut mask = self.doc.dict_get(obj, "SMask");
        let mut mask_ref = self.doc.dict_get_raw(obj, "SMask");
        if !matches!(mask, MObj::Dict(_)) {
            mask = self.doc.dict_get(obj, "Mask");
            mask_ref = self.doc.dict_get_raw(obj, "Mask");
        }
        if matches!(mask, MObj::Dict(_)) {
            let target = mask_ref.unwrap_or(MObj::Null);
            let filters = self.filter_names(&target);
            if filters.iter().any(|f| f == "JPXDecode") {
                return Err(Error::NotImplemented("xtpdf: a JPEG 2000 image mask needs the JPX decoder of MuPDF".into()));
            }
            self.check_image(&target, true)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// The number of colour components of an image (`fz_colorspace_n`), if it is clear
    /// without loading the colour space.
    fn image_components(&mut self, obj: &MObj) -> Result<Option<i64>> {
        if matches!(self.geta(obj, "ImageMask", "IM"), MObj::Bool(true)) {
            return Ok(Some(1));
        }
        let cs = self.geta(obj, "ColorSpace", "CS");
        Ok(self.colorspace_components(&cs, 0))
    }

    fn colorspace_components(&mut self, cs: &MObj, depth: usize) -> Option<i64> {
        if depth > 8 {
            return None;
        }
        match cs {
            MObj::Null => Some(1),
            MObj::Name(n) => match n.as_slice() {
                b"DeviceGray" | b"G" | b"CalGray" => Some(1),
                b"DeviceRGB" | b"RGB" | b"CalRGB" => Some(3),
                b"DeviceCMYK" | b"CMYK" | b"CalCMYK" => Some(4),
                _ => None,
            },
            MObj::Array(items) => {
                let first = items.first().map(|i| self.doc.resolve(i))?;
                let MObj::Name(n) = first else { return None };
                match n.as_slice() {
                    b"Indexed" | b"I" | b"Separation" | b"CalGray" => Some(1),
                    b"CalRGB" | b"Lab" => Some(3),
                    b"CalCMYK" => Some(4),
                    b"DeviceGray" | b"DeviceRGB" | b"DeviceCMYK" | b"G" | b"RGB" | b"CMYK" if items.len() == 1 => {
                        self.colorspace_components(&MObj::Name(n), depth + 1)
                    }
                    b"ICCBased" => {
                        let stream = items.get(1).cloned()?;
                        match self.doc.dict_get(&stream, "N") {
                            MObj::Int(k) if matches!(k, 1 | 3 | 4) => Some(k),
                            _ => None,
                        }
                    }
                    b"DeviceN" => match items.get(1).map(|i| self.doc.resolve(i)) {
                        Some(MObj::Array(names)) if !names.is_empty() && names.len() <= 32 => Some(names.len() as i64),
                        _ => None,
                    },
                    _ => None,
                }
            }
            _ => None,
        }
    }
}

/// `pdf_new_utf8_from_pdf_string`: UTF-16 with a byte order mark, explicit UTF-8, text that is
/// valid UTF-8, or PDFDocEncoding.
pub fn utf8_from_pdf_string(s: &[u8]) -> String {
    let mut out = String::new();
    let push = |out: &mut String, c: u32| {
        // fz_runetochar: NUL as an overlong sequence, values out of range as U+FFFD.
        match char::from_u32(c) {
            Some(ch) => out.push(ch),
            None => out.push('\u{fffd}'),
        }
    };
    if s.len() >= 2 && (s[0] == 0xfe && s[1] == 0xff || s[0] == 0xff && s[1] == 0xfe) {
        let be = s[0] == 0xfe;
        let mut i = 2;
        while i + 2 <= s.len() {
            let w = |k: usize| -> u32 {
                if be {
                    (s[k] as u32) << 8 | s[k + 1] as u32
                } else {
                    (s[k + 1] as u32) << 8 | s[k] as u32
                }
            };
            let esc = |k: usize| -> bool { if be { s[k] == 0 && s[k + 1] == 27 } else { s[k + 1] == 0 && s[k] == 27 } };
            if i + 6 <= s.len() && esc(i) && esc(i + 4) {
                i += 6;
                continue;
            }
            if i + 8 <= s.len() && esc(i) && esc(i + 6) {
                i += 8;
                continue;
            }
            let a = w(i);
            if (0xd800..=0xdfff).contains(&a) && i + 4 <= s.len() {
                let b = w(i + 2);
                let c = ((a as i64 - 0xd800) << 10) + (b as i64 - 0xdc00) + 0x10000;
                push(&mut out, c as u32);
                i += 4;
            } else {
                push(&mut out, a);
                i += 2;
            }
        }
        return out;
    }
    if s.len() >= 3 && s[0] == 239 && s[1] == 187 && s[2] == 191 {
        let mut bytes = Vec::new();
        let mut i = 3;
        while i < s.len() {
            if i + 4 <= s.len() && s[i] == 27 && s[i + 3] == 27 {
                i += 4;
            } else if i + 6 <= s.len() && s[i] == 27 && s[i + 5] == 27 {
                i += 6;
            } else {
                bytes.push(s[i]);
                i += 1;
            }
        }
        return String::from_utf8_lossy(&bytes).into_owned();
    }
    if is_valid_utf8(s) {
        return String::from_utf8_lossy(s).into_owned();
    }
    for &b in s {
        push(&mut out, crypt::PDF_DOC[b as usize] as u32);
    }
    out
}

fn is_valid_utf8(s: &[u8]) -> bool {
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        let skip: i32 = if c < 0x80 {
            0
        } else if c < 0xC0 {
            -1
        } else if c < 0xE0 {
            1
        } else if c < 0xF0 {
            2
        } else if c < 0xF5 {
            3
        } else {
            -1
        };
        if (0x18..=0x1f).contains(&c) {
            return false;
        }
        if skip == -1 {
            return false;
        }
        for _ in 0..skip {
            i += 1;
            if i >= s.len() || s[i] & 0xC0 != 0x80 {
                return false;
            }
        }
        i += 1;
    }
    true
}
