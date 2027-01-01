//! `dnds`: deserializes .NET `BinaryFormatter` data and shows it as JSON.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::dotnet::deserialize::{self, Options};
use crate::error::Result;
use crate::extract::{encoder, log_debug};
use crate::json::Json;
use crate::unit::{Out, Unit};

use super::fail;

/// Deserialize .NET BinaryFormatter data and output as JSON.
#[derive(Default)]
pub struct DnDs;

impl Unit for DnDs {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        encoder::setup(args)
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        args.log_debug("initializing parser, will fail on malformed stream");
        let options =
            Options { keep_meta: true, dereference: args.flag("dereference"), ignore_errors: !log_debug(args) };
        let bf = deserialize::parse(&data.data, options).map_err(fail)?;
        for warning in &bf.warnings {
            args.log_warn(warning);
        }
        let mut records = Vec::with_capacity(bf.entries.len());
        for id in &bf.entries {
            records.push(Json::Object(vec![
                ("Type".to_string(), Json::Str(bf.type_name(*id))),
                ("Data".to_string(), bf.to_json(*id).map_err(fail)?),
            ]));
        }
        out.emit(encoder::to_json(args, Json::Array(records))?);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if data.len() >= 17 && data[0] == 0 && data[5..9] == [0xFF; 4] {
            Some(true)
        } else {
            None
        }
    }
}
