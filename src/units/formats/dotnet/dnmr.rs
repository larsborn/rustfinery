//! `dnmr`: extracts subfiles from .NET managed resources.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::dotnet::error::DnError;
use crate::dotnet::resources::{self, RsrcValue};
use crate::error::{Error, Result};
use crate::extract::{Item, PathExtractor};

use super::fail;

/// Extracts subfiles from .NET managed resources.
#[derive(Default)]
pub struct DnMr;

impl PathExtractor for DnMr {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let managed = match resources::parse(&data.data) {
            Ok(managed) => managed,
            Err(DnError::NoManagedResource) => Vec::new(),
            Err(error) => return Err(fail(error)),
        };
        if managed.is_empty() {
            return Err(Error::Partial { message: "no managed resources found".into(), partial: data.data.clone() });
        }
        let raw = args.flag("raw");
        for entry in managed {
            if let Some(error) = &entry.error {
                args.log_warn(format!("entry {} carried error message: {}", entry.name, error));
            }
            let mut output = entry.data.to_vec();
            if !raw {
                match &entry.value {
                    RsrcValue::Str(text) => output = text.as_bytes().to_vec(),
                    value => {
                        if let Some(bytes) = value.as_bytes() {
                            output = bytes.to_vec();
                        }
                    }
                }
            }
            items.push(Item::new(entry.name, output));
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(data.starts_with(b"\xCE\xCA\xEF\xBE"))
    }
}
