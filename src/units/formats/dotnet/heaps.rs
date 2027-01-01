//! `dnhdr`, `dnblob` and `dnstr`: the header and the heaps of a .NET file.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::dotnet::header::DotNetHeader;
use crate::error::{Error, Result};
use crate::extract::encoder;
use crate::json::Json;
use crate::unit::{Out, Unit};

use super::{fail, handles_dotnet};

/// Parse header information of a .NET binary into JSON.
#[derive(Default)]
pub struct DnHdr;

impl Unit for DnHdr {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        encoder::setup(args)
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let resources = args.flag("resources");
        let dn = DotNetHeader::new(&data.data, resources).map_err(fail)?;
        let mut result = vec![
            ("Head".to_string(), dn.head.json()),
            ("Meta".to_string(), dn.meta.json().map_err(fail)?),
        ];
        if resources {
            result.push(("RSRC".to_string(), dn.resources_json()));
        }
        out.emit(encoder::to_json(args, Json::Object(result))?);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        handles_dotnet(data)
    }
}

/// Extracts all blobs defined in the `#Blob` stream of .NET executables.
#[derive(Default)]
pub struct DnBlob;

impl Unit for DnBlob {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let dn = DotNetHeader::new(&data.data, false).map_err(fail)?;
        let blob = dn.meta.streams.blob().map_err(fail)?;
        for item in blob.values() {
            out.emit(item.to_vec());
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        handles_dotnet(data)
    }
}

/// Extracts all strings defined in the `#Strings` and `#US` streams of .NET executables.
#[derive(Default)]
pub struct DnStr;

impl Unit for DnStr {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        if !args.flag("meta") && !args.flag("user") {
            return Err(Error::Value("Either ascii or utf16 strings must be enabled.".into()));
        }
        Ok(())
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let dn = DotNetHeader::new(&data.data, false).map_err(fail)?;
        if args.flag("meta") {
            for string in dn.meta.streams.stra().map_err(fail)?.values() {
                out.emit(string.as_bytes().to_vec());
            }
        }
        if args.flag("user") {
            for string in dn.meta.streams.stru().map_err(fail)?.values() {
                out.emit(string.as_bytes().to_vec());
            }
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        handles_dotnet(data)
    }
}
