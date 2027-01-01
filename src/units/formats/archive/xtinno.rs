//! `xtinno`: extracts files from Inno Setup installers.
//!
//! The work is done by `crate::inno::archive`, which needs the cipher, hash and PE features in
//! addition to `formats-archive`; without them the unit is not available.

use crate::args::Args;
use crate::chunk::Chunk;
#[allow(unused_imports)]
use crate::error::{Error, Result};
use crate::extract::{Item, PathExtractor};

/// Extract files from InnoSetup archives.
#[derive(Default)]
pub struct XtInno;

impl PathExtractor for XtInno {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        #[cfg(all(feature = "crypto-cipher", feature = "crypto-hash", feature = "formats-pe"))]
        return imp::unpack(data, args, items);
        #[cfg(not(all(feature = "crypto-cipher", feature = "crypto-hash", feature = "formats-pe")))]
        {
            let _ = (data, args, items);
            Err(Error::NotImplemented("xtinno needs the features crypto-cipher, crypto-hash and formats-pe".into()))
        }
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        #[cfg(all(feature = "crypto-cipher", feature = "crypto-hash", feature = "formats-pe"))]
        return Some(crate::inno::archive::is_inno_setup(data));
        #[cfg(not(all(feature = "crypto-cipher", feature = "crypto-hash", feature = "formats-pe")))]
        {
            let _ = data;
            None
        }
    }
}

#[cfg(all(feature = "crypto-cipher", feature = "crypto-hash", feature = "formats-pe"))]
mod imp {
    use std::rc::Rc;

    use crate::args::Args;
    use crate::chunk::Chunk;
    use crate::error::{Error, Result};
    use crate::extract::{archive, log_info, Item};
    use crate::inno::archive::{InnoArchive, Logger};
    use crate::json::Json;
    use crate::value::Value;

    /// `json.dumps(doc, tojson=json.bytes_as_array)`: pretty-printed.
    fn dumps(doc: &Json) -> Vec<u8> {
        crate::json::dumps(doc, true)
    }

    /// `_expand_constants`: expands the constants in every string of a document.
    fn expand(inno: &InnoArchive, doc: &Json) -> Json {
        match doc {
            Json::Object(items) => Json::Object(items.iter().map(|(k, v)| (k.clone(), expand(inno, v))).collect()),
            Json::Array(items) => Json::Array(items.iter().map(|v| expand(inno, v)).collect()),
            Json::Str(s) => match inno.expand_constants(s) {
                Ok(t) => Json::Str(t),
                Err(_) => doc.clone(),
            },
            _ => doc.clone(),
        }
    }

    fn extension(data: &[u8]) -> String {
        crate::id::FileMagicInfo::new(data).extension
    }

    fn encode(args: &Args, text: &str) -> Vec<u8> {
        let _ = args;
        text.as_bytes().to_vec()
    }

    pub fn unpack<'a>(data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        {
            let inno = Rc::new(InnoArchive::new(data.data.to_vec(), Logger { args: Some(args) })?);
            let password = archive::password(args)?;
            if inno.files.iter().any(|f| f.encrypted()) && password.is_none() {
                log_info(args, "some files are password-protected and no password was given");
            }
            if let Some(t_setup) = inno.tsetup_data().filter(|d| !d.is_empty()) {
                items.push(archive::pack(args, "meta/setup.bin", None, t_setup.to_vec())?);
                let doc = inno.setup_info.to_json();
                items.push(archive::pack(args, "meta/setup.template", None, dumps(&doc))?);
                let doc = expand(&inno, &doc);
                items.push(archive::pack(args, "meta/setup.json", None, dumps(&doc))?);
            }
            if let Some(t_data) = inno.tdata_data().filter(|d| !d.is_empty()) {
                items.push(archive::pack(args, "meta/files.bin", None, t_data.to_vec())?);
                let doc = inno.setup_data.to_json();
                items.push(archive::pack(args, "meta/files.template", None, dumps(&doc))?);
                let doc = expand(&inno, &doc);
                items.push(archive::pack(args, "meta/files.json", None, dumps(&doc))?);
            }
            {
                let inno = inno.clone();
                items.push(archive::pack_lazy(args, "embedded/uninstaller.exe", None, move || inno.uninstaller())?);
            }
            if let Some(license) = inno.setup_info.header.license.as_deref().filter(|l| !l.is_empty()) {
                items.push(archive::pack(args, "embedded/license.rtf", None, encode(args, license))?);
            }
            if let Some((script, _, _, _)) = inno.script_parameters() {
                items.push(archive::pack(args, "embedded/script.bin", None, script.to_vec())?);
                let inno = inno.clone();
                items.push(archive::pack_lazy(args, "embedded/script.ps", None, move || disassemble(&inno))?);
            }
            if let Some(dll) = inno.setup_info.decompress_dll.as_deref().filter(|d| !d.is_empty()) {
                items.push(archive::pack(args, format!("embedded/decompress.{}", extension(dll)), None, dll.to_vec())?);
            }
            if let Some(dll) = inno.setup_info.decryption_dll.as_deref().filter(|d| !d.is_empty()) {
                items.push(archive::pack(args, format!("embedded/decryption.{}", extension(dll)), None, dll.to_vec())?);
            }
            for (size, images) in [("small", &inno.setup_info.wizard_images_small), ("large", &inno.setup_info.wizard_images_large)] {
                let width = (images.len() + 1).to_string().len();
                for (k, img) in images.iter().enumerate() {
                    let path = format!("embedded/images/{}{:0width$}.{}", size, k + 1, extension(img), width = width);
                    items.push(archive::pack(args, path, None, img.clone())?);
                }
            }
            let logger_args = args.clone();
            let logger_args = Rc::new(logger_args);
            for index in 0..inno.files.len() {
                let file = &inno.files[index];
                if file.dupe {
                    continue;
                }
                // The reference creates the extractor of every file here, which reads the
                // attribute `Offset` that data entries before 4.0.1 do not have
                // (bugs/inno_C.md, entry 2).
                if !file.meta.has("Offset") {
                    return Err(Error::Value("'SetupDataEntry' object has no attribute 'Offset'".into()));
                }
                let inno = inno.clone();
                let pwd = password.clone();
                let largs = logger_args.clone();
                let tags: Vec<Value> = file.tag_names().into_iter().map(|t| Value::Str(t.to_string())).collect();
                let date = file.date();
                let path = file.path.clone();
                let mut item = Item::lazy(path, move || {
                    let log = Logger { args: Some(&largs) };
                    let file = &inno.files[index];
                    if pwd.is_none() {
                        inno.guess_password(10, &log);
                    }
                    let data = inno.read_file(file, pwd.as_deref(), &log)?;
                    inno.check_file(file, data)
                });
                if let Some(date) = date {
                    item = item.with(archive::date_variable(args)?, Value::Str(date));
                }
                item = item.with("tags", Value::List(tags));
                items.push(item);
            }
            Ok(())
        }
    }

    /// `embedded/script.ps`: the disassembly of the script (`inno.ifps.disassembly()`), empty
    /// when there is no script; an error of the parser is the error of the item.
    fn disassemble(inno: &InnoArchive) -> Result<Vec<u8>> {
        let Some((script, codec, unicode, load_flags)) = inno.script_parameters() else {
            return Ok(Vec::new());
        };
        let file = crate::inno::ifps::IFPSFile::parse(script, codec, Some(unicode), load_flags)?;
        Ok(file.disassembly(false, 12)?.into_bytes())
    }
}
