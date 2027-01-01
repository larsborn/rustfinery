//! The unit `meow`: a port of `refinery.units.misc.meow`.
//!
//! It extracts the key-verification material of an encrypted container and prints it in
//! hashcat's text format, the same job as `zip2john`/`office2john`/`rar2john`/`7z2john`. It
//! cracks nothing and decrypts nothing; it only reformats header fields that already exist in
//! the file. The output is byte-identical to the Python unit on the same input.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

use crate::ole::crypto::info::{
    parse_header_rc4, parse_header_rc4_cryptoapi, parseinfo, EncryptionInfo, Reader as OleReader,
};
use crate::ole::file::{is_ole_file, OleFile, OleFileLike};

use crate::pdf::mupdf::document::Document;
use crate::pdf::mupdf::object::MObj;

use crate::units::formats::archive::rar::headers::{self, CryptMethod, RarFormat, RAR_HEADER_V15, RAR_HEADER_V50};
use crate::units::formats::archive::seven::{self, coders};
use crate::units::formats::archive::seven::headers as szh;
use crate::units::formats::archive::zip::{AexCrypto, Encryption, Record, SubArchives, Zip};

/// Extract password hashes from various file types in hashcat format.
#[derive(Default)]
pub struct Meow;

/// Lowercase hexadecimal of a byte string, like Python's `bytes.hex()`.
fn hx(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for b in data {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

/// `data[start:stop]` with Python's clamping (never panics, never negative).
fn pyslice(data: &[u8], start: usize, stop: usize) -> &[u8] {
    let a = start.min(data.len());
    let b = stop.min(data.len()).max(a);
    &data[a..b]
}

fn ve(message: impl Into<String>) -> Error {
    Error::Value(message.into())
}

/// A coder arrangement of an encrypted 7z folder, as hashcat expects it.
struct SzMethod<'a> {
    data_type: u8,
    coder_attributes: &'a [u8],
    aes_properties: &'a [u8],
}

impl Unit for Meow {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let view: &[u8] = &data.data;
        if view.len() >= 5 && &view[..5] == b"%PDF-" {
            out.emit(hash_pdf(view)?);
            return Ok(());
        }
        if view.len() >= 7 && &view[..7] == RAR_HEADER_V15 {
            return hash_rar(view, RarFormat::Rar15, out);
        }
        if view.len() >= 8 && &view[..8] == RAR_HEADER_V50 {
            return hash_rar(view, RarFormat::Rar50, out);
        }
        if view.len() >= 2 && &view[..2] == b"PK" {
            return hash_zip(view, out);
        }
        if view.len() >= 6 && &view[..6] == seven::SIGNATURE {
            out.emit(hash_7z(view)?);
            return Ok(());
        }
        if is_ole_file(view) {
            out.emit(hash_office(view)?);
            return Ok(());
        }
        Err(ve("unable to identify an encrypted file format"))
    }
}

// -------------------------------------------------------------------------------------------------
// PDF
// -------------------------------------------------------------------------------------------------

fn hash_pdf(data: &[u8]) -> Result<Vec<u8>> {
    let mut doc = Document::open(data)?;
    if doc.crypt.is_none() {
        return Err(ve("this PDF is not encrypted"));
    }

    let tdict = doc.trailer().as_dict().cloned().unwrap_or_default();

    // The reference reads the /Encrypt cross-reference from the trailer, which must be an
    // indirect reference (`N G R`); a direct dictionary does not match its regular expression.
    if !matches!(tdict.get("Encrypt"), Some(MObj::Ref(..))) {
        return Err(ve("PDF trailer does not contain /Encrypt"));
    }
    let encrypt = doc.resolve(tdict.get("Encrypt").unwrap());
    let Some(edict) = encrypt.as_dict().cloned() else {
        return Err(ve("PDF trailer does not contain /Encrypt"));
    };

    let get_int = |doc: &mut Document, key: &str| -> Option<i64> {
        match edict.get(key).map(|v| doc.resolve(v)) {
            Some(MObj::Int(v)) => Some(v),
            _ => None,
        }
    };
    let get_hex = |doc: &mut Document, key: &str| -> Option<Vec<u8>> {
        match edict.get(key).map(|v| doc.resolve(v)) {
            Some(MObj::Str(s)) => Some(s),
            _ => None,
        }
    };

    let v = get_int(&mut doc, "V");
    let r = get_int(&mut doc, "R");
    let p = get_int(&mut doc, "P");
    let o = get_hex(&mut doc, "O");
    let u = get_hex(&mut doc, "U");

    let keylen = match get_int(&mut doc, "Length") {
        Some(l) if l != 0 => l,
        _ => 40,
    };

    let (Some(v), Some(r), Some(p), Some(o), Some(u)) = (v, r, p, o.clone(), u.clone()) else {
        return Err(ve("missing required PDF encryption fields"));
    };

    // The /ID array from the trailer; the first element is the document identifier.
    let id = tdict.get("ID").map(|x| doc.resolve(x));
    let doc_id: Vec<u8> = match id {
        Some(MObj::Array(items)) => match items.first().map(|x| doc.resolve(x)) {
            Some(MObj::Str(s)) => s,
            _ => return Err(ve("could not parse /ID array from trailer")),
        },
        _ => return Err(ve("could not parse /ID array from trailer")),
    };

    let enc_meta = match edict.get("EncryptMetadata").map(|x| doc.resolve(x)) {
        Some(MObj::Bool(false)) => 0,
        _ => 1,
    };

    let mut parts: Vec<String> = vec![
        format!("$pdf${}", v),
        r.to_string(),
        keylen.to_string(),
        p.to_string(),
        enc_meta.to_string(),
        doc_id.len().to_string(),
        hx(&doc_id),
        u.len().to_string(),
        hx(&u),
        o.len().to_string(),
        hx(&o),
    ];
    if r >= 5 {
        let oe = get_hex(&mut doc, "OE");
        let ue = get_hex(&mut doc, "UE");
        let (Some(oe), Some(ue)) = (oe, ue) else {
            return Err(ve("missing /OE or /UE for R>=5 encryption"));
        };
        parts.push(ue.len().to_string());
        parts.push(hx(&ue));
        parts.push(oe.len().to_string());
        parts.push(hx(&oe));
    }
    Ok(parts.join("*").into_bytes())
}

// -------------------------------------------------------------------------------------------------
// RAR
// -------------------------------------------------------------------------------------------------

fn hash_rar(data: &[u8], fmt: RarFormat, out: &mut Out) -> Result<()> {
    let h = headers::parse_headers(data, fmt, None).map_err(|e| ve(e.to_string()))?;

    if fmt == RarFormat::Rar15 {
        if let Some(main) = &h.main {
            if main.is_encrypted && data.len() >= 24 {
                let tail = &data[data.len() - 24..];
                let salt = hx(&tail[..8]);
                let crypt_data = hx(&tail[8..]);
                out.emit(format!("$RAR3$*0*{}*{}", salt, crypt_data).into_bytes());
            }
        }
        return Ok(());
    }

    if let Some(ch) = &h.crypt_header {
        if ch.use_psw_check && !ch.psw_check.is_empty() {
            let salt = hx(&ch.salt);
            let lg2 = ch.lg2_count;
            let iv = if !ch.header_iv.is_empty() { hx(&ch.header_iv) } else { hx(&[0u8; 16]) };
            let pswcheck = hx(&ch.psw_check);
            out.emit(format!("$rar5$16${}${}${}$8${}", salt, lg2, iv, pswcheck).into_bytes());
            return Ok(());
        }
    }

    for entry in &h.entries {
        if !entry.is_encrypted {
            continue;
        }
        if entry.crypt_method == CryptMethod::Rar50 && entry.use_psw_check && !entry.psw_check.is_empty() {
            let salt = hx(&entry.salt);
            let lg2 = entry.lg2_count;
            let iv = hx(&entry.init_v);
            let pswcheck = hx(&entry.psw_check);
            out.emit(format!("$rar5$16${}${}${}$8${}", salt, lg2, iv, pswcheck).into_bytes());
            return Ok(());
        }
    }
    Ok(())
}

// -------------------------------------------------------------------------------------------------
// 7-Zip
// -------------------------------------------------------------------------------------------------

fn hash_7z(data: &[u8]) -> Result<Vec<u8>> {
    let sh = szh::parse_signature_header(data)?;
    let n = data.len();
    let header_offset = (szh::SIGNATURE_HEADER_SIZE as u128 + sh.next_header_offset as u128).min(n as u128) as usize;
    let header_end = (header_offset as u128 + sh.next_header_size as u128).min(n as u128) as usize;
    let header_view = &data[header_offset..header_end.max(header_offset)];
    let crc = crc32fast::hash(header_view);
    if crc != sh.next_header_crc {
        return Err(ve("7z header CRC mismatch"));
    }

    let mut reader = szh::Reader::new(header_view);
    let prop_id = reader.u8()?;

    let header: szh::ArchiveHeader;
    if prop_id == szh::prop::ENCODED_HEADER {
        let enc = szh::parse_encoded_header(&mut reader)?;
        if enc.folders.is_empty() || enc.pack_info.is_none() {
            return Err(ve("7z encoded header has no folders or pack info"));
        }
        let folder = &enc.folders[0];
        let table = enc.packed_streams(data)?;
        let packed_streams = &table[0];
        if folder.coders.iter().any(|c| c.codec_id.as_slice() == coders::CODEC_AES256SHA256) {
            let Some(method) = hashcat_7z_method(folder) else {
                return Err(ve("7z header is encrypted with coders that hashcat cannot verify"));
            };
            return hash_7z_folder(folder, &method, packed_streams[0], None, None);
        }
        let header_data = coders::decompress_folder(folder, packed_streams, None)?;
        let mut inner = szh::Reader::new(&header_data);
        let inner_prop = inner.u8()?;
        if inner_prop != szh::prop::HEADER {
            return Err(ve("7z decoded header is not a plain header"));
        }
        header = szh::parse_header(&mut inner)?;
    } else if prop_id == szh::prop::HEADER {
        header = szh::parse_header(&mut reader)?;
    } else {
        return Err(ve("7z archive does not appear to be encrypted"));
    }

    if header.pack_info.is_none() {
        return Err(ve("7z archive has no pack info"));
    }
    let packed_by_folder = header.packed_streams(data)?;
    let mut encrypted = false;
    for (fi, folder) in header.folders.iter().enumerate() {
        if !folder.coders.iter().any(|c| c.codec_id.as_slice() == coders::CODEC_AES256SHA256) {
            continue;
        }
        encrypted = true;
        let Some(method) = hashcat_7z_method(folder) else {
            continue;
        };
        let packed = packed_by_folder[fi][0];
        let mut crc: Option<u32> = folder.crc;
        let mut crc_len: Option<u128> = None;
        if crc.is_none() && header.substreams.is_some() {
            if let Some(stream) = header.unpack_streams().find(|s| s.folder_index == fi) {
                crc = stream.crc;
                crc_len = stream.size;
            }
        }
        return hash_7z_folder(folder, &method, packed, crc, crc_len);
    }

    if encrypted {
        return Err(ve("7z archive encrypts only folders whose coders hashcat cannot verify"));
    }
    Err(ve("7z archive does not appear to be encrypted"))
}

/// `_hashcat_7z_method`: describe an encrypted folder, or `None` if hashcat cannot describe it.
fn hashcat_7z_method(folder: &szh::Folder) -> Option<SzMethod<'_>> {
    fn compressor_type(cid: &[u8]) -> Option<u8> {
        match cid {
            c if c == coders::CODEC_COPY => Some(0),
            c if c == coders::CODEC_LZMA => Some(1),
            c if c == coders::CODEC_LZMA2 => Some(2),
            c if c == coders::CODEC_PPMD => Some(3),
            c if c == coders::CODEC_BZIP2 => Some(6),
            c if c == coders::CODEC_DEFLATE => Some(7),
            _ => None,
        }
    }

    if folder.packed_indices.len() != 1 {
        return None;
    }

    let mut aes_props: Option<&[u8]> = None;
    let mut compressor: Option<u8> = None;
    let mut coder_attrs: &[u8] = b"";

    for (index, coder) in folder.coders.iter().enumerate() {
        let cid = coder.codec_id.as_slice();
        if coder.num_in_streams != 1 || coder.num_out_streams != 1 {
            return None;
        }
        if cid == coders::CODEC_AES256SHA256 {
            if aes_props.is_some() || !folder.in_streams_of(index).contains(&folder.packed_indices[0]) {
                return None;
            }
            aes_props = Some(&coder.properties);
        } else if let Some(c) = compressor_type(cid) {
            if compressor.is_none() {
                compressor = Some(c);
                coder_attrs = &coder.properties;
            } else {
                return None;
            }
        } else {
            return None;
        }
    }

    let aes_props = aes_props?;
    Some(SzMethod { data_type: compressor.unwrap_or(0), coder_attributes: coder_attrs, aes_properties: aes_props })
}

fn hash_7z_folder(
    folder: &szh::Folder,
    method: &SzMethod,
    packed_data: &[u8],
    override_crc: Option<u32>,
    override_crc_len: Option<u128>,
) -> Result<Vec<u8>> {
    let aes_props = method.aes_properties;
    let data_type = method.data_type;

    if aes_props.len() < 2 {
        return Err(ve("7z AES coder has no properties"));
    }

    let first_byte = aes_props[0] as usize;
    let num_cycles_power = first_byte & 0x3F;
    let salt_size = ((first_byte >> 7) & 1) + (aes_props[1] >> 4) as usize;
    let iv_size = ((first_byte >> 6) & 1) + (aes_props[1] & 0x0F) as usize;
    let prop_data = &aes_props[2..];
    let salt = pyslice(prop_data, 0, salt_size);
    let iv = pyslice(prop_data, salt_size, salt_size + iv_size);
    let mut iv_padded = iv.to_vec();
    if iv_padded.len() < 16 {
        iv_padded.resize(16, 0);
    }

    let crc: u32 = match override_crc {
        Some(c) => c,
        None => folder.crc.unwrap_or(0),
    };
    let data_len = packed_data.len();
    let unpack_size = folder.main_unpack_size();

    let parts: Vec<String> = vec![
        format!("$7z${}", data_type),
        num_cycles_power.to_string(),
        salt_size.to_string(),
        hx(salt),
        iv_size.to_string(),
        hx(&iv_padded),
        crc.to_string(),
        data_len.to_string(),
        unpack_size.to_string(),
        hx(packed_data),
    ];
    let mut result = parts.join("$");
    if data_type > 0 {
        let crc_len = override_crc_len.unwrap_or(unpack_size as u128);
        result.push_str(&format!("${}${}", crc_len, hx(method.coder_attributes)));
    }
    Ok(result.into_bytes())
}

// -------------------------------------------------------------------------------------------------
// ZIP
// -------------------------------------------------------------------------------------------------

const ZIP_FLAG_ENCRYPTED: u16 = 0x0001;
const ZIP_FLAG_DESCRIPTOR: u16 = 0x0008;

fn hash_zip(data: &[u8], out: &mut Out) -> Result<()> {
    let mut subs = SubArchives::new();
    let mut archive = Zip::new(data, None, &mut subs)?;

    let mut pkzip_entries: Vec<std::rc::Rc<Record>> = Vec::new();

    for index in 0..archive.directory.len() {
        let record = match archive.read(index) {
            Ok(record) => record,
            Err(_) => continue,
        };
        if record.flags & ZIP_FLAG_ENCRYPTED == 0 {
            continue;
        }
        match &record.encryption {
            Encryption::Aex(aex) => out.emit(hash_zip_aes(&record, aex)),
            Encryption::Classic { .. } => pkzip_entries.push(record.clone()),
            _ => {}
        }
    }

    if !pkzip_entries.is_empty() {
        out.emit(hash_zip_pkzip(&pkzip_entries));
    }
    Ok(())
}

fn hash_zip_aes(record: &Record, enc: &AexCrypto) -> Vec<u8> {
    let salt = hx(enc.salt);
    let pvv = hx(enc.pvv);
    let cdata = record.data.unwrap_or(b"");
    let auth_len = enc.auth_size;
    let (payload, auth): (&[u8], &[u8]) = if cdata.len() >= auth_len {
        (&cdata[..cdata.len() - auth_len], &cdata[cdata.len() - auth_len..])
    } else {
        (cdata, b"")
    };
    let mode = enc.strength;
    format!(
        "$zip2$*0*{}*0*{}*{}*{:x}*{}*{}*$/zip2$",
        mode,
        salt,
        pvv,
        payload.len(),
        hx(payload),
        hx(auth),
    )
    .into_bytes()
}

fn hash_zip_pkzip(entries: &[std::rc::Rc<Record>]) -> Vec<u8> {
    let count = entries.len();
    let mut check_bytes = 2;
    for record in entries {
        if record.version >= 20 {
            check_bytes = 1;
            break;
        }
    }
    let mut parts: Vec<String> = vec![format!("$pkzip2${}*{}", count, check_bytes)];
    for record in entries {
        let enc_header: &[u8] = match &record.encryption {
            Encryption::Classic { header, .. } => header,
            _ => b"",
        };
        let cdata = record.data.unwrap_or(b"");
        let mut full_data = enc_header.to_vec();
        full_data.extend_from_slice(cdata);
        let crc = record.crc32;
        let method = record.method_value;
        let data_len = full_data.len();
        let offex = 30 + record.name_bytes.len() + record.xtra_data.len();
        let cs = if record.flags & ZIP_FLAG_DESCRIPTOR != 0 {
            format!("{:02x}{:02x}", (record.mtime >> 8) & 0xFF, record.mtime & 0xFF)
        } else {
            format!("{:02x}{:02x}", (crc >> 24) & 0xFF, (crc >> 16) & 0xFF)
        };
        let tc = format!("{:02x}{:02x}", (record.mtime >> 8) & 0xFF, record.mtime & 0xFF);
        let entry_parts = [
            "2".to_string(),
            "0".to_string(),
            format!("{:x}", record.csize),
            format!("{:x}", record.usize_),
            format!("{:x}", crc),
            "0".to_string(),
            format!("{:x}", offex),
            method.to_string(),
            format!("{:x}", data_len),
            cs,
            tc,
            hx(&full_data),
        ];
        parts.push(entry_parts.join("*"));
    }
    parts.push("$/pkzip2$".to_string());
    parts.join("*").into_bytes()
}

// -------------------------------------------------------------------------------------------------
// Microsoft Office
// -------------------------------------------------------------------------------------------------

fn hash_office(data: &[u8]) -> Result<Vec<u8>> {
    let ole = OleFile::new(data)?;

    if ole.exists("EncryptionInfo") {
        let stream = ole.openstream("EncryptionInfo")?;
        let info = parseinfo(&stream)?;
        return match info {
            EncryptionInfo::Standard(info) => {
                let salt = hx(&info.verifier.salt);
                let enc_verifier = hx(&info.verifier.encrypted_verifier);
                let evh = hx(&info.verifier.encrypted_verifier_hash);
                let evh = &evh[..evh.len().min(64)];
                Ok(format!(
                    "$office$*2007*{}*{}*{}*{}*{}*{}",
                    info.verifier.verifier_hash_size, info.header.key_size, info.verifier.salt_size, salt, enc_verifier, evh
                )
                .into_bytes())
            }
            EncryptionInfo::Agile(info) => {
                let key_bits = info.password_key_bits;
                let year = if key_bits >= 256 { 2013 } else { 2010 };
                let salt = hx(&info.password_salt);
                let enc_verifier = hx(&info.encrypted_verifier_hash_input);
                let evh = hx(&info.encrypted_verifier_hash_value);
                let evh = &evh[..evh.len().min(64)];
                Ok(format!(
                    "$office$*{}*{}*{}*{}*{}*{}*{}",
                    year, info.spin_value, key_bits, info.password_salt.len(), salt, enc_verifier, evh
                )
                .into_bytes())
            }
        };
    }

    if ole.exists("wordDocument") {
        return hash_office_doc97(&ole);
    }
    if ole.exists("Workbook") {
        return hash_office_xls97(&ole);
    }
    if ole.exists("PowerPoint Document") {
        return hash_office_ppt97(&ole);
    }
    Err(ve("unable to identify an encrypted Office format"))
}

/// Reads a `(major, minor)` version pair, the `struct.error` of too little data otherwise.
fn read_version(r: &mut OleReader) -> Result<(u16, u16)> {
    let raw = r.read(4);
    if raw.len() < 4 {
        return Err(ve("unpack requires a buffer of 4 bytes"));
    }
    Ok((u16::from_le_bytes([raw[0], raw[1]]), u16::from_le_bytes([raw[2], raw[3]])))
}

fn hash_office_doc97(ole: &OleFile) -> Result<Vec<u8>> {
    let doc = ole.openstream("wordDocument")?;
    let fib = pyslice(&doc, 0, 32);
    if fib.len() < 12 {
        return Err(ve("unpack requires a buffer of 2 bytes"));
    }
    let bits = u16::from_le_bytes([fib[10], fib[11]]);
    if (bits >> 8) & 1 == 0 {
        return Err(ve("this Word document is not encrypted"));
    }
    let table_name = if (bits >> 9) & 1 == 1 { "1Table" } else { "0Table" };
    let table = ole.openstream(table_name)?;
    let mut r = OleReader::new(&table);
    let (v_major, v_minor) = read_version(&mut r)?;
    if v_major == 1 && v_minor == 1 {
        let rc4 = parse_header_rc4(&mut r);
        return Ok(format!(
            "$oldoffice$1*{}*{}*{}",
            hx(&rc4.salt),
            hx(&rc4.encrypted_verifier),
            hx(&rc4.encrypted_verifier_hash)
        )
        .into_bytes());
    }
    if (2..=4).contains(&v_major) && v_minor == 2 {
        let api = parse_header_rc4_cryptoapi(&mut r)?;
        let typ = if api.key_size <= 40 { 3 } else { 4 };
        return Ok(format!(
            "$oldoffice${}*{}*{}*{}",
            typ,
            hx(&api.salt),
            hx(&api.encrypted_verifier),
            hx(&api.encrypted_verifier_hash)
        )
        .into_bytes());
    }
    Err(ve("unsupported Word encryption version"))
}

fn hash_office_xls97(ole: &OleFile) -> Result<Vec<u8>> {
    let workbook = ole.openstream("Workbook")?;
    let mut wb = OleReader::new(&workbook);
    let num = wb.u16()?;
    if num != 2057 {
        return Err(ve("invalid Workbook stream"));
    }
    let size = wb.u16()?;
    wb.read(size as usize);
    let rsize = loop {
        let h = wb.read(4);
        if h.len() < 4 {
            return Err(ve("FILEPASS record not found"));
        }
        let rnum = u16::from_le_bytes([h[0], h[1]]);
        let rsize = u16::from_le_bytes([h[2], h[3]]);
        if rnum == 47 {
            break rsize;
        }
        wb.read(rsize as usize);
    };
    let enc_type = wb.u16()?;
    let enc_data = wb.read((rsize as usize).saturating_sub(2)).to_vec();
    let mut ed = OleReader::new(&enc_data);
    if enc_type == 0x0001 {
        let (v_major, v_minor) = read_version(&mut ed)?;
        if v_major == 1 && v_minor == 1 {
            let rc4 = parse_header_rc4(&mut ed);
            return Ok(format!(
                "$oldoffice$0*{}*{}*{}",
                hx(&rc4.salt),
                hx(&rc4.encrypted_verifier),
                hx(&rc4.encrypted_verifier_hash)
            )
            .into_bytes());
        }
        if (2..=4).contains(&v_major) && v_minor == 2 {
            let api = parse_header_rc4_cryptoapi(&mut ed)?;
            let typ = if api.key_size <= 40 { 3 } else { 4 };
            return Ok(format!(
                "$oldoffice${}*{}*{}*{}",
                typ,
                hx(&api.salt),
                hx(&api.encrypted_verifier),
                hx(&api.encrypted_verifier_hash)
            )
            .into_bytes());
        }
    }
    Err(ve("unsupported Excel encryption version"))
}

fn hash_office_ppt97(ole: &OleFile) -> Result<Vec<u8>> {
    use crate::ole::crypto::office97::{construct_persist_object_directory, CurrentUserAtom, RecordHeader, UserEditAtom};

    let cu_stream = ole.openstream("Current User")?;
    let ppt_stream = ole.openstream("PowerPoint Document")?;
    let pod = construct_persist_object_directory(&cu_stream, &ppt_stream)?;
    let cu = CurrentUserAtom::parse(&cu_stream)?;
    let mut r = OleReader::new(&ppt_stream);
    r.seek(cu.offset_to_current_edit as u64);
    let uea = UserEditAtom::parse(&mut r)?;
    let Some(reference) = uea.encrypt_session_persist_id_ref else {
        return Err(ve("this PowerPoint file is not encrypted"));
    };
    let Some(&crypt_offset) = pod.get(&(reference as u64)) else {
        return Err(Error::Key(reference.to_string()));
    };
    r.seek(crypt_offset as u64);
    let rh = RecordHeader::parse(r.read(8))?;
    let crypt_data = r.read(rh.rec_len as usize).to_vec();
    let mut enc_info = OleReader::new(&crypt_data);
    let (v_major, v_minor) = read_version(&mut enc_info)?;
    if (2..=4).contains(&v_major) && v_minor == 2 {
        let api = parse_header_rc4_cryptoapi(&mut enc_info)?;
        let typ = if api.key_size <= 40 { 3 } else { 4 };
        return Ok(format!(
            "$oldoffice${}*{}*{}*{}",
            typ,
            hx(&api.salt),
            hx(&api.encrypted_verifier),
            hx(&api.encrypted_verifier_hash)
        )
        .into_bytes());
    }
    Err(ve("unsupported PowerPoint encryption version"))
}
