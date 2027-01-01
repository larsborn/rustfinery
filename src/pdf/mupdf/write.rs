//! `pdf-write.c` of MuPDF: `pdf_write_document` with the options of `Document.save` in pymupdf
//! (no garbage collection, no compression changes, no object streams, not incremental), either
//! without encryption or with AES-256 (revision 6).
//!
//! MuPDF replaces the second element of the /ID array with random bytes on every save, and
//! encryption uses a random key, salts and IVs, so the output differs between runs.

use super::crypt::{Crypt, Filter, Method};
use super::document::{Document, MResult};
use super::object::{MDict, MObj};
use super::print::print_obj;
use crate::pdf::crypt as prim;

const VERSION: &str = "1.28.7";

fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    // A failure of the system source leaves zeros; the output is random by design anyway.
    let _ = getrandom::fill(&mut buf);
    buf
}

/// The encryption of the output: `pdf_new_encrypt` for `PDF_ENCRYPT_AES_256`.
pub struct NewEncryption {
    crypt: Crypt,
}

impl NewEncryption {
    pub fn aes256(owner: &str, user: &str, id1: Option<Vec<u8>>, permissions: i32) -> NewEncryption {
        let key: [u8; 32] = random_bytes(32).try_into().unwrap();
        let mut crypt = Crypt {
            id: id1,
            v: 5,
            length: 256,
            cf: None,
            stmf: Filter { method: Method::AesV3, length: 256 },
            strf: Filter { method: Method::AesV3, length: 256 },
            r: 6,
            o: [0; 48],
            u: [0; 48],
            oe: [0; 32],
            ue: [0; 32],
            perms: [0; 16],
            p: (permissions & 0xf3c) | 0xfffff0c0u32 as i32,
            encrypt_metadata: true,
            access: 0,
            key,
        };
        // pdf_saslprep_from_utf8 copies the UTF-8 bytes; a C string ends at a NUL.
        let cut = |s: &str| -> Vec<u8> {
            let b = s.as_bytes();
            let b = match b.iter().position(|c| *c == 0) {
                Some(n) => &b[..n],
                None => b,
            };
            b[..b.len().min(2047)].to_vec()
        };
        let (upwd, opwd) = (cut(user), cut(owner));
        let aes_key = prim::Aes::new(&crypt.key);
        // Algorithm 8: the user password.
        let salts = random_bytes(16);
        let validation = prim::hash_v5(6, &upwd[..upwd.len().min(127)], &salts[..8], b"");
        crypt.u[..32].copy_from_slice(&validation[..32]);
        crypt.u[32..48].copy_from_slice(&salts);
        let hash = prim::hash_v5(6, &upwd[..upwd.len().min(127)], &salts[8..16], b"");
        let ue = prim::Aes::new(&hash).cbc_encrypt(&[0u8; 16], &crypt.key);
        crypt.ue.copy_from_slice(&ue[..32]);
        // Algorithm 9: the owner password.
        let salts = random_bytes(16);
        let u = crypt.u;
        let validation = prim::hash_v5(6, &opwd[..opwd.len().min(127)], &salts[..8], &u);
        crypt.o[..32].copy_from_slice(&validation[..32]);
        crypt.o[32..48].copy_from_slice(&salts);
        let hash = prim::hash_v5(6, &opwd[..opwd.len().min(127)], &salts[8..16], &u);
        let oe = prim::Aes::new(&hash).cbc_encrypt(&[0u8; 16], &crypt.key);
        crypt.oe.copy_from_slice(&oe[..32]);
        // Algorithm 10: the permissions.
        let mut buf = [0u8; 16];
        buf[..4].copy_from_slice(&crypt.p.to_le_bytes());
        buf[4..8].copy_from_slice(&[0xff; 4]);
        buf[8] = b'T';
        buf[9..12].copy_from_slice(b"adb");
        buf[12..16].copy_from_slice(&random_bytes(4));
        let perms = aes_key.cbc_encrypt(&[0u8; 16], &buf);
        crypt.perms.copy_from_slice(&perms[..16]);
        NewEncryption { crypt }
    }

    /// `create_encryption_dictionary` for revision 6.
    fn dictionary(&self) -> MObj {
        let c = &self.crypt;
        let mut d = MDict::new();
        d.put(b"Filter", MObj::name("Standard"));
        d.put(b"R", MObj::Int(c.r));
        d.put(b"V", MObj::Int(c.v));
        d.put(b"Length", MObj::Int(c.length));
        d.put(b"P", MObj::Int(c.p as i64));
        d.put(b"EncryptMetadata", MObj::Bool(c.encrypt_metadata));
        d.put(b"StmF", MObj::name("StdCF"));
        d.put(b"StrF", MObj::name("StdCF"));
        let mut std = MDict::new();
        std.put(b"AuthEvent", MObj::name("DocOpen"));
        std.put(b"CFM", MObj::name("AESV3"));
        std.put(b"Length", MObj::Int(32));
        let mut cf = MDict::new();
        cf.put(b"StdCF", MObj::Dict(std));
        d.put(b"CF", MObj::Dict(cf));
        d.put(b"O", MObj::Str(c.o.to_vec()));
        d.put(b"U", MObj::Str(c.u.to_vec()));
        d.put(b"OE", MObj::Str(c.oe.to_vec()));
        d.put(b"UE", MObj::Str(c.ue.to_vec()));
        d.put(b"Perms", MObj::Str(c.perms.to_vec()));
        MObj::Dict(d)
    }

    /// `pdf_encrypt_data` with AES-256: a random IV, then the data with PKCS#7 padding.
    fn encrypt(&self, data: &[u8]) -> Vec<u8> {
        if data.is_empty() {
            return Vec::new();
        }
        let iv: [u8; 16] = random_bytes(16).try_into().unwrap();
        let mut padded = data.to_vec();
        let pad = 16 - data.len() % 16;
        padded.extend(std::iter::repeat(pad as u8).take(pad));
        let mut out = iv.to_vec();
        out.extend(prim::Aes::new(&self.crypt.key).cbc_encrypt(&iv, &padded));
        out
    }
}

/// Options of the save.
pub enum Encrypt {
    None,
    Aes256 { owner: String, user: String, permissions: i32 },
}

/// `JM_embedded_clean` of pymupdf: removes an empty /Collection and sets /PageMode to
/// /UseAttachments if the document has embedded files.
pub fn embedded_clean(doc: &mut Document) {
    let trailer = doc.trailer();
    let root_ref = doc.dict_get_raw(&trailer, "Root");
    let root = doc.dict_get(&trailer, "Root");
    let coll = doc.dict_get(&root, "Collection");
    let remove_collection = matches!(&coll, MObj::Dict(d) if d.len() == 0);
    let names = doc.dict_get(&root, "Names");
    let ef = doc.dict_get(&names, "EmbeddedFiles");
    let efiles = doc.dict_get_raw(&ef, "Names").is_some();
    if !remove_collection && !efiles {
        return;
    }
    // Changing an object of the file starts an incremental section with a copy of the trailer.
    let tracked = match &root_ref {
        Some(MObj::Ref(..)) => true,
        _ => doc.sections.first().is_some_and(|s| s.from_stream),
    };
    if tracked {
        doc.incremental = true;
    }
    let edit = |d: &mut MDict| {
        if remove_collection {
            d.del("Collection");
        }
        if efiles {
            d.put(b"PageMode", MObj::name("UseAttachments"));
        }
    };
    match root_ref {
        Some(MObj::Ref(n, _)) => {
            if let Some(Some(MObj::Dict(d))) = doc.entry_mut(n).map(|e| e.obj.as_mut()) {
                edit(d);
            }
        }
        Some(MObj::Dict(_)) => {
            if let Some(t) = doc.trailer_mut() {
                if let Some(MObj::Dict(d)) = t.get_mut("Root") {
                    edit(d);
                }
            }
        }
        _ => {}
    }
}

/// `JM_ensure_identity` of pymupdf: a document without /ID gets one with two equal random
/// strings.
pub fn ensure_identity(doc: &mut Document) {
    let trailer = doc.trailer();
    if doc.dict_get_raw(&trailer, "ID").is_some() {
        return;
    }
    // The trailer of a cross-reference stream is an object of the file: the change starts an
    // incremental section whose trailer is a copy made before the change, so the new /ID is
    // lost.
    if !doc.incremental && doc.sections.first().is_some_and(|s| s.from_stream) {
        doc.incremental = true;
        return;
    }
    // pymupdf makes a str of the random bytes and hands it to MuPDF as UTF-8 with the length
    // of the str: the ID is the first 16 bytes of the UTF-8 form of the 16 random characters.
    let chars: String = random_bytes(16).iter().map(|b| *b as char).collect();
    let rnd = chars.as_bytes()[..16].to_vec();
    if let Some(t) = doc.trailer_mut() {
        t.put(b"ID", MObj::Array(vec![MObj::Str(rnd.clone()), MObj::Str(rnd)]));
    }
}

/// `pdf_write_document` as `Document.save` calls it.
pub fn save(doc: &mut Document, encrypt: Encrypt) -> MResult<Vec<u8>> {
    // pdf_check_document: load every object, which may repair the file.
    let mut num = 1;
    while num < doc.xref_len() {
        let exists = doc.entry(num).map(|e| e.kind == b'n' || e.kind == b'o').unwrap_or(false);
        if exists {
            let _ = doc.cache_object(num);
        }
        num += 1;
    }
    let xref_len = doc.xref_len();

    // change_identity: the second half of the ID array gets new random bytes.
    let trailer = doc.trailer();
    let id_raw = doc.dict_get_raw(&trailer, "ID");
    let mut id_obj = None;
    if let Some(id) = id_raw.clone() {
        let resolved = doc.resolve(&id);
        if let MObj::Array(items) = &resolved {
            if items.len() >= 2 {
                let mut items = items.clone();
                items[1] = MObj::Str(random_bytes(16));
                let new = MObj::Array(items);
                match id {
                    MObj::Ref(n, _) => {
                        if let Some(e) = doc.entry_mut(n) {
                            e.obj = Some(new.clone());
                        }
                    }
                    _ => {
                        if let Some(t) = doc.trailer_mut() {
                            t.put(b"ID", new.clone());
                        }
                    }
                }
                id_obj = Some(new);
            } else {
                id_obj = Some(resolved);
            }
        } else {
            id_obj = Some(resolved);
        }
    }

    let mut encryption: Option<NewEncryption> = None;
    match &encrypt {
        Encrypt::None => {
            if let Some(t) = doc.trailer_mut() {
                t.del("Encrypt");
            }
        }
        Encrypt::Aes256 { owner, user, permissions } => {
            if id_obj.is_none() {
                let rnd = random_bytes(32);
                let new = MObj::Array(vec![MObj::Str(rnd[..16].to_vec()), MObj::Str(rnd[16..].to_vec())]);
                if let Some(t) = doc.trailer_mut() {
                    t.put(b"ID", new.clone());
                }
                id_obj = Some(new);
            }
            let id1 = match &id_obj {
                Some(MObj::Array(items)) => match items.first().map(|i| doc.resolve(i)) {
                    Some(MObj::Str(s)) => Some(s),
                    _ => None,
                },
                _ => None,
            };
            let e = NewEncryption::aes256(owner, user, id1, *permissions);
            let dict = e.dictionary();
            if let Some(t) = doc.trailer_mut() {
                t.put(b"Encrypt", dict);
            }
            encryption = Some(e);
        }
    }
    let trailer = doc.trailer();
    let crypt_obj = doc.dict_get_raw(&trailer, "Encrypt");
    let crypt_object_number = match (&encryption, &crypt_obj) {
        (Some(_), Some(MObj::Ref(n, _))) => *n,
        _ => 0,
    };

    // preloadobjstms: objects of object streams become ordinary objects.
    let load = !doc.repair_attempted;
    let mut num = 0;
    while num < doc.xref_len() {
        let kind = doc.entry(num).map(|e| e.kind).unwrap_or(0);
        if kind == b'o' {
            let ok = if load { doc.cache_object(num).is_ok() } else { true };
            if let Some(e) = doc.entry_mut(num) {
                if ok {
                    e.kind = b'n';
                } else {
                    e.kind = b'f';
                }
                e.gen = 0;
            }
        }
        num += 1;
    }
    let xref_len = doc.xref_len().max(xref_len) as usize;
    let mut use_list = vec![1u8; xref_len + 3];
    let mut ofs_list = vec![0i64; xref_len + 3];
    let mut gen_list = vec![0i32; xref_len + 3];

    let mut out: Vec<u8> = Vec::new();
    let version = {
        let trailer = doc.trailer();
        let root = doc.dict_get(&trailer, "Root");
        match doc.dict_get(&root, "Version") {
            MObj::Name(n) if !n.is_empty() => (10.0 * (super::parse::fz_atof(&n) + 0.05f32)) as i32,
            _ => doc.version,
        }
    };
    out.extend_from_slice(format!("%PDF-{}.{}\n", version / 10, version % 10).as_bytes());
    out.extend_from_slice(b"%\xC2\xB5\xC2\xB6\n");
    out.extend_from_slice(format!("% Written by MuPDF {}\n\n", VERSION).as_bytes());

    for num in 0..xref_len as i32 {
        let Some(entry) = doc.entry(num).cloned() else {
            use_list[num as usize] = 0;
            continue;
        };
        let mut gen = gen_list[num as usize];
        if entry.kind == b'f' || entry.kind == b'n' {
            gen = entry.gen;
        }
        gen_list[num as usize] = gen;
        if entry.kind != b'n' {
            use_list[num as usize] = 0;
            continue;
        }
        ofs_list[num as usize] = out.len() as i64;
        let unenc = encryption.is_none() || num == crypt_object_number;
        doc.cache_object(num)?;
        let obj = doc.load_object(num);
        if let MObj::Dict(d) = &obj {
            if let Some(t) = d.get("Type") {
                if t.is_name("ObjStm") || t.is_name("XRef") {
                    use_list[num as usize] = 0;
                    continue;
                }
            }
        }
        let is_stream = doc.entry(num).map(|e| e.stm_ofs != 0).unwrap_or(false);
        let enc_ref = encryption.as_ref().filter(|_| !unenc);
        let encrypt_string = |s: &[u8]| -> Vec<u8> { enc_ref.unwrap().encrypt(s) };
        let printer: Option<&dyn Fn(&[u8]) -> Vec<u8>> = if enc_ref.is_some() { Some(&encrypt_string) } else { None };
        if is_stream {
            let e = doc.entry(num).cloned().unwrap();
            let dict = obj.as_dict().cloned().unwrap_or_default();
            let data = doc.raw_stream(&dict, e.num, e.gen, e.stm_ofs, false);
            let mut copy = dict.clone();
            let (payload, length) = match enc_ref {
                None => (data.clone(), data.len()),
                Some(e) => {
                    let mut len = data.len() + 16;
                    if len & 15 == 0 {
                        len += 16;
                    }
                    len = (len + 15) & !15;
                    (e.encrypt(&data), len)
                }
            };
            copy.put(b"Length", MObj::Int(length as i64));
            out.extend_from_slice(format!("{} {} obj\n", num, gen).as_bytes());
            out.extend_from_slice(&print_obj(&MObj::Dict(copy), printer));
            out.extend_from_slice(b"\nstream\n");
            out.extend_from_slice(&payload);
            out.extend_from_slice(b"\nendstream\nendobj\n\n");
        } else {
            out.extend_from_slice(format!("{} {} obj\n", num, gen).as_bytes());
            out.extend_from_slice(&print_obj(&obj, printer));
            out.extend_from_slice(b"\nendobj\n\n");
        }
    }

    // The linked list of free objects.
    let mut lastfree = 0usize;
    for num in 0..xref_len {
        if use_list[num] == 0 {
            gen_list[num] += 1;
            ofs_list[lastfree] = num as i64;
            lastfree = num;
        }
    }
    gen_list[0] = 0xffff;

    let startxref = out.len();
    out.extend_from_slice(b"xref\n");
    out.extend_from_slice(format!("{} {}\n", 0, xref_len).as_bytes());
    for num in 0..xref_len {
        let kind = if use_list[num] != 0 { 'n' } else { 'f' };
        out.extend_from_slice(format!("{:010} {:05} {} \n", ofs_list[num] as u64, gen_list[num], kind).as_bytes());
    }
    out.extend_from_slice(b"\n");
    let mut trailer = MDict::new();
    trailer.put(b"Size", MObj::Int(xref_len as i64));
    let otrailer = doc.trailer();
    let od = otrailer.as_dict().cloned().unwrap_or_default();
    if let Some(v) = od.get("Info") {
        trailer.put(b"Info", v.clone());
    }
    if let Some(v) = od.get("Root") {
        trailer.put(b"Root", v.clone());
    }
    if let Some(v) = od.get("ID") {
        trailer.put(b"ID", v.clone());
    }
    if let Some(c) = &crypt_obj {
        match c {
            MObj::Ref(..) => trailer.put(b"Encrypt", MObj::Ref(crypt_object_number, 0)),
            other => trailer.put(b"Encrypt", other.clone()),
        }
    }
    out.extend_from_slice(b"trailer\n");
    out.extend_from_slice(&print_obj(&MObj::Dict(trailer), None));
    out.extend_from_slice(b"\n");
    out.extend_from_slice(format!("startxref\n{}\n%%EOF\n", startxref).as_bytes());
    Ok(out)
}
