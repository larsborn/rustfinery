//! `pdf-crypt.c` of MuPDF: the standard security handler as MuPDF reads and writes it.

use super::document::{fail, Document, MResult};
use super::object::{MDict, MObj};
use crate::pdf::crypt as prim;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Unknown,
    None,
    Rc4,
    AesV2,
    AesV3,
}

#[derive(Clone, Copy, Debug)]
pub struct Filter {
    pub method: Method,
    pub length: i64,
}

#[derive(Clone, Debug)]
pub struct Crypt {
    pub id: Option<Vec<u8>>,
    pub v: i64,
    pub length: i64,
    pub cf: Option<MDict>,
    pub stmf: Filter,
    pub strf: Filter,
    pub r: i64,
    pub o: [u8; 48],
    pub u: [u8; 48],
    pub oe: [u8; 32],
    pub ue: [u8; 32],
    pub perms: [u8; 16],
    pub p: i32,
    pub encrypt_metadata: bool,
    pub access: i32,
    pub key: [u8; 32],
}

/// PDFDocEncoding as MuPDF decodes it (`fz_unicode_from_pdf_doc_encoding`).
pub const PDF_DOC: [u16; 256] = {
    let mut t = [0u16; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = i as u16;
        i += 1;
    }
    let low = [0x02d8, 0x02c7, 0x02c6, 0x02d9, 0x02dd, 0x02db, 0x02da, 0x02dc];
    let mut k = 0;
    while k < 8 {
        t[0x18 + k] = low[k];
        k += 1;
    }
    t[0x7f] = 0;
    let high = [
        0x2022, 0x2020, 0x2021, 0x2026, 0x2014, 0x2013, 0x0192, 0x2044, 0x2039, 0x203a, 0x2212, 0x2030, 0x201e,
        0x201c, 0x201d, 0x2018, 0x2019, 0x201a, 0x2122, 0xfb01, 0xfb02, 0x0141, 0x0152, 0x0160, 0x0178, 0x017d,
        0x0131, 0x0142, 0x0153, 0x0161, 0x017e, 0x0000, 0x20ac,
    ];
    let mut k = 0;
    while k < 33 {
        t[0x80 + k] = high[k];
        k += 1;
    }
    t[0xad] = 0;
    t
};

impl Crypt {
    /// `pdf_new_crypt`.
    pub fn new(doc: &mut Document, dict: &MDict, id: &MObj) -> MResult<Crypt> {
        let get = |doc: &mut Document, key: &str| -> Option<MObj> { dict.get(key).map(|v| doc.resolve(v)) };
        match get(doc, "Filter") {
            Some(MObj::Name(n)) if n == b"Standard" => {}
            Some(MObj::Name(_)) => return fail("unknown encryption handler"),
            _ => return fail("unspecified encryption handler"),
        }
        let v = match get(doc, "V") {
            Some(MObj::Int(v)) => v as i32 as i64,
            Some(MObj::Real(f)) => f as i32 as i64,
            _ => 0,
        };
        if !matches!(v, 0 | 1 | 2 | 4 | 5) {
            return fail("unknown encryption version");
        }
        let r = match get(doc, "R") {
            Some(MObj::Int(r)) => r as i32 as i64,
            _ if v <= 4 => {
                if v < 2 {
                    2
                } else if v == 2 {
                    3
                } else {
                    4
                }
            }
            _ => return fail("encryption dictionary missing version and revision value"),
        };
        if !(1..=6).contains(&r) {
            return fail("unknown crypt revision");
        }
        let mut c = Crypt {
            id: None,
            v,
            length: 40,
            cf: None,
            stmf: Filter { method: Method::None, length: 40 },
            strf: Filter { method: Method::None, length: 40 },
            r,
            o: [0; 48],
            u: [0; 48],
            oe: [0; 32],
            ue: [0; 32],
            perms: [0; 16],
            p: 0,
            encrypt_metadata: true,
            access: 0,
            key: [0; 32],
        };
        match get(doc, "O") {
            Some(MObj::Str(s)) if s.len() == 32 => c.o[..32].copy_from_slice(&s),
            Some(MObj::Str(s)) if r >= 5 && s.len() >= 48 => c.o.copy_from_slice(&s[..48]),
            _ => return fail("encryption dictionary missing owner password"),
        }
        match get(doc, "U") {
            Some(MObj::Str(s)) if s.len() == 32 => c.u[..32].copy_from_slice(&s),
            Some(MObj::Str(s)) if r >= 5 && s.len() >= 48 => c.u.copy_from_slice(&s[..48]),
            Some(MObj::Str(s)) if s.len() < 32 => c.u[..s.len()].copy_from_slice(&s),
            _ => return fail("encryption dictionary missing user password"),
        }
        c.p = match get(doc, "P") {
            Some(MObj::Int(p)) => p as i32,
            _ => 0xfffffffcu32 as i32,
        };
        if r == 5 || r == 6 {
            match get(doc, "OE") {
                Some(MObj::Str(s)) if s.len() == 32 => c.oe.copy_from_slice(&s),
                _ => return fail("encryption dictionary missing owner encryption key"),
            }
            match get(doc, "UE") {
                Some(MObj::Str(s)) if s.len() == 32 => c.ue.copy_from_slice(&s),
                _ => return fail("encryption dictionary missing user encryption key"),
            }
        }
        c.encrypt_metadata = match get(doc, "EncryptMetadata") {
            Some(MObj::Bool(b)) => b,
            _ => true,
        };
        if let MObj::Array(items) = id {
            if items.len() == 2 {
                if let MObj::Str(s) = &items[0] {
                    c.id = Some(s.clone());
                }
            }
        }
        c.length = 40;
        if v == 2 || v == 4 {
            c.length = match get(doc, "Length") {
                Some(MObj::Int(l)) => l as i32 as i64,
                Some(MObj::Real(f)) => f as i32 as i64,
                _ => c.length,
            };
            if c.length < 40 {
                c.length *= 8;
            }
            if c.length % 8 != 0 || c.length < 40 || c.length > 128 {
                return fail("invalid encryption key length");
            }
        }
        if v == 5 {
            c.length = 256;
        }
        if v <= 2 {
            c.stmf = Filter { method: Method::Rc4, length: c.length };
            c.strf = Filter { method: Method::Rc4, length: c.length };
        }
        if v == 4 || v == 5 {
            c.stmf = Filter { method: Method::None, length: c.length };
            c.strf = Filter { method: Method::None, length: c.length };
            c.cf = match get(doc, "CF") {
                Some(MObj::Dict(d)) => Some(d),
                _ => None,
            };
            if let Some(MObj::Name(n)) = get(doc, "StmF") {
                c.stmf = c.parse_filter(doc, &n)?;
            }
            if let Some(MObj::Name(n)) = get(doc, "StrF") {
                c.strf = c.parse_filter(doc, &n)?;
            }
            if c.strf.method != Method::None {
                c.length = c.stmf.length;
            }
        }
        Ok(c)
    }

    fn parse_filter(&self, doc: &mut Document, name: &[u8]) -> MResult<Filter> {
        let is_identity = name == b"Identity";
        let is_stdcf = !is_identity && name == b"StdCF";
        if !is_identity && !is_stdcf {
            return fail("Crypt Filter not Identity or StdCF");
        }
        let mut cf = Filter { method: Method::None, length: self.length };
        let Some(cfd) = &self.cf else {
            cf.method = if is_identity { Method::None } else { Method::Rc4 };
            return Ok(cf);
        };
        let dict = cfd.get_bytes(name).map(|v| doc.resolve(v));
        if let Some(MObj::Dict(d)) = dict {
            if let Some(MObj::Name(m)) = d.get("CFM").map(|v| doc.resolve(v)) {
                match m.as_slice() {
                    b"None" => cf.method = Method::None,
                    b"V2" => cf.method = Method::Rc4,
                    b"AESV2" => {
                        cf.method = Method::AesV2;
                        cf.length = 128;
                    }
                    b"AESV3" => {
                        cf.method = Method::AesV3;
                        cf.length = 256;
                    }
                    _ => {}
                }
            }
            if let Some(v) = d.get("Length").map(|v| doc.resolve(v)) {
                match v {
                    MObj::Int(l) => cf.length = l as i32 as i64,
                    MObj::Real(f) => cf.length = f as i32 as i64,
                    _ => {}
                }
            }
        } else if !is_identity {
            return fail("cannot parse crypt filter");
        }
        if cf.method != Method::None && self.r >= 5 && cf.method != Method::AesV3 {
            cf.method = Method::AesV3;
        }
        if cf.length < 40 {
            cf.length *= 8;
        }
        if cf.length % 8 != 0 {
            return fail("invalid key length");
        }
        if (1..=4).contains(&self.r) && (cf.length < 40 || cf.length > 128) {
            return fail("invalid key length");
        }
        if (self.r == 5 || self.r == 6) && cf.length != 256 {
            cf.length = 256;
        }
        Ok(cf)
    }

    fn n(&self) -> usize {
        (self.length / 8).clamp(0, 16) as usize
    }

    fn id(&self) -> &[u8] {
        self.id.as_deref().unwrap_or(&[])
    }

    fn compute_encryption_key(&self, password: &[u8]) -> [u8; 16] {
        let n = self.n();
        let pad = prim::pad_password(password);
        let mut parts: Vec<&[u8]> = vec![&pad, &self.o[..32]];
        let p = (self.p as u32).to_le_bytes();
        parts.push(&p);
        parts.push(self.id());
        let ff = [0xffu8; 4];
        if self.r >= 4 && !self.encrypt_metadata {
            parts.push(&ff);
        }
        let mut buf = prim::md5(&parts);
        if self.r >= 3 {
            for _ in 0..50 {
                buf = prim::md5(&[&buf[..n]]);
            }
        }
        buf
    }

    /// `pdf_compute_user_password`: the value to compare with /U; also sets the key.
    fn compute_user_password(&mut self, password: &[u8]) -> [u8; 32] {
        let n = self.n();
        let mut output = [0u8; 32];
        match self.r {
            2 => {
                let key = self.compute_encryption_key(password);
                self.key[..16].copy_from_slice(&key);
                let out = prim::rc4(&self.key[..n], &prim::PADDING);
                output.copy_from_slice(&out);
            }
            3 | 4 => {
                let key = self.compute_encryption_key(password);
                self.key[..16].copy_from_slice(&key);
                let digest = prim::md5(&[&prim::PADDING, self.id()]);
                let mut out = prim::rc4(&self.key[..n], &digest);
                for x in 1..=19u8 {
                    let k: Vec<u8> = self.key[..n].iter().map(|b| b ^ x).collect();
                    out = prim::rc4(&k, &out);
                }
                output[..16].copy_from_slice(&out);
                output[16..].copy_from_slice(&prim::PADDING[..16]);
            }
            5 | 6 => {
                let v = self.compute_key_r56(password, false);
                output.copy_from_slice(&v);
            }
            _ => {}
        }
        output
    }

    /// `pdf_compute_encryption_key_r5/r6`: the validation hash; also sets the key from /OE
    /// or /UE.
    fn compute_key_r56(&mut self, password: &[u8], owner: bool) -> [u8; 32] {
        let pw = &password[..password.len().min(127)];
        let (src, udata): (&[u8; 48], &[u8]) = if owner { (&self.o, &self.u[..48]) } else { (&self.u, b"") };
        let validation = prim::hash_v5(self.r, pw, &src[32..40], udata);
        let hash = prim::hash_v5(self.r, pw, &src[40..48], udata);
        let encrypted = if owner { self.oe } else { self.ue };
        let aes = prim::Aes::new(&hash);
        let key = aes.cbc_decrypt(&[0u8; 16], &encrypted);
        self.key.copy_from_slice(&key[..32]);
        let mut out = [0u8; 32];
        out.copy_from_slice(&validation[..32]);
        out
    }

    fn authenticate_user(&mut self, password: &[u8]) -> bool {
        let output = self.compute_user_password(password);
        match self.r {
            2 | 5 | 6 => output[..32] == self.u[..32],
            3 | 4 => output[..16] == self.u[..16],
            _ => false,
        }
    }

    fn authenticate_owner(&mut self, ownerpass: &[u8]) -> bool {
        let n = self.n();
        match self.r {
            2 => {
                let key = prim::md5(&[&prim::pad_password(ownerpass)]);
                let userpass = prim::rc4(&key[..n], &self.o[..32]);
                self.authenticate_user(&userpass)
            }
            3 | 4 => {
                let mut key = prim::md5(&[&prim::pad_password(ownerpass)]);
                for _ in 0..50 {
                    key = prim::md5(&[&key[..n]]);
                }
                let mut userpass = self.o[..32].to_vec();
                for x in 0..20u8 {
                    let k: Vec<u8> = key[..n].iter().map(|b| b ^ (19 - x)).collect();
                    userpass = prim::rc4(&k, &userpass);
                }
                self.authenticate_user(&userpass)
            }
            5 | 6 => {
                let key = self.compute_key_r56(ownerpass, true);
                key[..32] == self.o[..32]
            }
            _ => false,
        }
    }

    /// `pdf_authenticate_password`: the access level (2 user, 4 owner), 0 if the password fails.
    pub fn authenticate(&mut self, password: &str) -> i32 {
        let pw: Vec<u8> = if self.r <= 4 {
            docenc_from_utf8(password)
        } else {
            password.as_bytes().to_vec()
        };
        // A C string ends at the first NUL; the buffer holds 2047 bytes.
        let mut pw = match pw.iter().position(|b| *b == 0) {
            Some(n) => pw[..n].to_vec(),
            None => pw,
        };
        pw.truncate(2047);
        self.access = 0;
        if self.authenticate_user(&pw) {
            self.access = 2;
        }
        if self.authenticate_owner(&pw) {
            self.access |= 4;
        } else if self.access & 2 != 0 {
            self.authenticate_user(&pw);
        }
        if pw.is_empty() && self.access == 4 {
            self.access = 0;
        }
        self.access
    }

    /// `pdf_compute_object_key`.
    pub fn object_key(&self, filter: &Filter, num: i32, gen: i32) -> Vec<u8> {
        let key_len = ((self.length / 8) as usize).min(32);
        if self.v == 0 || filter.method == Method::AesV3 {
            return self.key[..key_len].to_vec();
        }
        let message = [num as u8, (num >> 8) as u8, (num >> 16) as u8, gen as u8, (gen >> 8) as u8];
        let mut parts: Vec<&[u8]> = vec![&self.key[..key_len], &message];
        if filter.method == Method::AesV2 {
            parts.push(b"sAlT");
        }
        let digest = prim::md5(&parts);
        let n = (key_len + 5).min(16);
        digest[..n].to_vec()
    }

    /// `pdf_crypt_obj`: decrypts the strings of an object in place.
    pub fn decrypt_obj(&self, obj: &mut MObj, num: i32, gen: i32) {
        let key = self.object_key(&self.strf, num, gen);
        self.crypt_obj_imp(obj, &key);
    }

    fn crypt_obj_imp(&self, obj: &mut MObj, key: &[u8]) {
        match obj {
            MObj::Str(s) => {
                if self.strf.method == Method::Rc4 {
                    *s = prim::rc4(key, s);
                }
                if matches!(self.strf.method, Method::AesV2 | Method::AesV3) {
                    let n = s.len();
                    if n == 0 || n & 15 != 0 || n < 32 {
                        return;
                    }
                    let iv: [u8; 16] = s[..16].try_into().unwrap();
                    let aes = prim::Aes::new(key);
                    let plain = aes.cbc_decrypt(&iv, &s[16..]);
                    let pad = plain[n - 17];
                    if (1..=16).contains(&pad) {
                        *s = plain[..n - 16 - pad as usize].to_vec();
                    } else {
                        // The data is decrypted in place; the length stays.
                        let mut out = plain;
                        out.extend_from_slice(&s[n - 16..]);
                        *s = out;
                    }
                }
            }
            MObj::Array(items) => {
                for item in items.iter_mut() {
                    self.crypt_obj_imp(item, key);
                }
            }
            MObj::Dict(d) => {
                let sig = is_signature(d);
                for (k, v) in d.items.iter_mut() {
                    if sig && k == b"Contents" {
                        continue;
                    }
                    self.crypt_obj_imp(v, key);
                }
            }
            _ => {}
        }
    }

    /// Decrypts the data of a stream with the stream filter.
    pub fn decrypt_stream(&self, data: &[u8], num: i32, gen: i32) -> Vec<u8> {
        let key = self.object_key(&self.stmf, num, gen);
        match self.stmf.method {
            Method::Rc4 => prim::rc4(&key, data),
            Method::AesV2 | Method::AesV3 => aesd(&key, data),
            _ => data.to_vec(),
        }
    }

    /// The text of `fz_lookup_metadata(doc, "encryption")`.
    pub fn description(&self) -> String {
        let method = |m: Method| match m {
            Method::Unknown => "Unknown",
            Method::None => "None",
            Method::Rc4 => "RC4",
            Method::AesV2 | Method::AesV3 => "AES",
        };
        let (stm, st) = (method(self.stmf.method), method(self.strf.method));
        if stm == st {
            format!("Standard V{} R{} {}-bit {}", self.v, self.r, self.length, st)
        } else {
            format!("Standard V{} R{} {}-bit streams: {} strings: {}", self.v, self.r, self.length, stm, st)
        }
    }
}

fn is_signature(d: &MDict) -> bool {
    d.get("Type").is_some_and(|t| t.is_name("Sig"))
        && d.get("Contents").is_some()
        && d.get("ByteRange").is_some()
        && d.get("Filter").is_some()
}

/// `fz_open_aesd` read to the end: the first 16 bytes are the IV, and the padding of the last
/// block is removed. The filter hands out at most 256 bytes per call; an error (a partial
/// block, or padding out of range) loses the bytes of that call, and reading ends there
/// ("read error; treating as end of file").
pub fn aesd(key: &[u8], data: &[u8]) -> Vec<u8> {
    if data.len() < 16 {
        return Vec::new();
    }
    let mut iv: [u8; 16] = data[..16].try_into().unwrap();
    let body = &data[16..];
    let aes = prim::Aes::new(key);
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let mut chunk: Vec<u8> = Vec::with_capacity(256);
        while chunk.len() < 256 {
            if pos == body.len() {
                break;
            }
            if body.len() - pos < 16 {
                return out;
            }
            let block: [u8; 16] = body[pos..pos + 16].try_into().unwrap();
            let mut plain = aes.cbc_decrypt(&iv, &block);
            iv = block;
            pos += 16;
            if pos == body.len() {
                let pad = plain[15];
                if !(1..=16).contains(&pad) {
                    return out;
                }
                plain.truncate(16 - pad as usize);
            }
            chunk.extend_from_slice(&plain);
        }
        if chunk.is_empty() {
            return out;
        }
        out.extend_from_slice(&chunk);
    }
}

/// `pdf_docenc_from_utf8`: characters without a PDFDocEncoding are dropped.
fn docenc_from_utf8(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for ch in text.chars() {
        let c = ch as u32;
        if let Some(k) = PDF_DOC.iter().position(|u| *u as u32 == c) {
            out.push(k as u8);
        }
    }
    out
}
