//! Unit `xtrtf`.
#![cfg(any(not(office_only), office_rtf))]

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::extract::{Item, PathExtractor};
use crate::ole::rtf::RtfObjParser;
use crate::structures::find;
use crate::value::Value;

/// Extract embedded objects in RTF documents.
#[derive(Default)]
pub struct XtRtf;

impl PathExtractor for XtRtf {
    fn unpack<'a>(&mut self, data: &'a Chunk, _args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let parser = RtfObjParser::new(&data.data);
        let width = parser.objects.len().to_string().len();
        for (k, obj) in parser.objects.into_iter().enumerate() {
            let path = match &obj.filename {
                Some(name) if !name.is_empty() => name.clone(),
                _ => format!("carve{:0width$}.bin", k, width = width),
            };
            let mut meta: Vec<(&str, Value)> = Vec::new();
            if obj.is_ole {
                if let Some(format_id) = obj.format_id {
                    meta.push(("ole_type", Value::Str(format_id.name().into())));
                }
                if obj.is_package {
                    meta.push(("src_path", obj.src_path.clone().map_or(Value::None, Value::Str)));
                    meta.push(("tmp_path", obj.temp_path.clone().map_or(Value::None, Value::Str)));
                }
                if let Some(clsid) = &obj.clsid {
                    meta.push(("ole_info", obj.clsid_desc.clone().map_or(Value::None, Value::Str)));
                    meta.push(("ole_guid", Value::Str(clsid.clone())));
                }
                meta.push(("ole_name", obj.class_name.clone().map_or(Value::None, Value::Bytes)));
            }
            let mut output = obj.rawdata.clone();
            if let Some(oledata) = obj.oledata.as_ref().filter(|d| !d.is_empty()) {
                output = oledata.clone();
                if let Some(pos) = find(&obj.rawdata, oledata, 0) {
                    if pos > 0 {
                        meta.push(("raw_header", Value::Bytes(obj.rawdata[..pos].to_vec())));
                    }
                }
                if let Some(pkg) = obj.olepkgdata.as_ref().filter(|d| !d.is_empty()) {
                    output = pkg.clone();
                    if let Some(pos) = find(oledata, pkg, 0) {
                        meta.push(("ole_header", Value::Bytes(oledata[..pos].to_vec())));
                    }
                }
            }
            let mut item = Item::new(path, output);
            for (name, value) in meta {
                item.set(name, value);
            }
            items.push(item);
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        let view = &data[..data.len().min(505)];
        let ws = view.iter().take_while(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C)).count();
        Some(ws <= 500 && view[ws..].starts_with(b"{\\rtf"))
    }
}
