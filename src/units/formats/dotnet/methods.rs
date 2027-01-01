//! `dncode` and `dnrc`: method bodies and manifest resources of a .NET file.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::dotnet::codepath::is_path_element;
use crate::dotnet::header::{col, table, DotNetHeader, MethodBodyInfo};
use crate::error::Result;
use crate::extract::{Item, PathExtractor};
use crate::value::Value;

use super::{fail, handles_dotnet};

/// Extract .NET IL method bodies from a .NET PE file.
#[derive(Default)]
pub struct DnCode;

fn sanitize(name: &str) -> String {
    if name.starts_with('<') && name.ends_with('>') && name.chars().count() >= 2 {
        let inner: Vec<char> = name.chars().collect();
        return format!("[{}]", inner[1..inner.len() - 1].iter().collect::<String>());
    }
    name.to_string()
}

impl PathExtractor for DnCode {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let header = DotNetHeader::new(&data.data, false).map_err(fail)?;
        let tables = header.tables().map_err(fail)?;
        let methods = tables.table(table::METHOD_DEF);
        if methods.is_empty() {
            return Ok(());
        }
        let types = tables.table(table::TYPE_DEF);
        let mut memo: Vec<i64> =
            types.iter().map(|t| t.index(col::TYPE_DEF_METHOD_LIST).index as i64 - 1).collect();
        memo.push(methods.len() as i64);
        let count = methods.len() as i64;
        let mut owners: Vec<Option<usize>> = vec![None; methods.len()];
        for (k, window) in memo.windows(2).enumerate() {
            for index in window[0]..window[1] {
                if index < count {
                    // A negative index counts from the end, as in Python.
                    let position = if index < 0 { index + count } else { index };
                    if position >= 0 {
                        owners[position as usize] = Some(k);
                    }
                }
            }
        }
        for (index, method) in methods.iter().enumerate() {
            let rva = method.int(col::METHOD_RVA);
            let name = method.str(col::METHOD_NAME);
            if rva == 0 || method.int(col::METHOD_IMPL_FLAGS) & 3 != 0 {
                continue;
            }
            let offset = header.pe.rva_to_offset(rva as u64);
            let rest = data.data.get(offset.min(data.data.len() as u64) as usize..).unwrap_or(b"");
            let body = match MethodBodyInfo::parse(rest) {
                Ok(body) => body,
                Err(_) => {
                    args.log_warn(format!(
                        "failed to parse method body at offset 0x{:08X} for method {}",
                        offset, name
                    ));
                    continue;
                }
            };
            let mut method_name = sanitize(name);
            if !is_path_element(&method_name) {
                method_name = format!("method_{:08X}", rva);
            }
            let path = match owners[index] {
                Some(k) => {
                    let owner = &types[k];
                    let mut namespace = sanitize(owner.str(col::TYPE_DEF_NAMESPACE));
                    let mut type_name = sanitize(owner.str(col::TYPE_DEF_NAME));
                    if !is_path_element(&type_name) {
                        type_name = format!("type{}", index);
                    }
                    if !is_path_element(&namespace) {
                        namespace = format!("ns{}", index);
                    }
                    format!("{}/{}/{}", namespace.replace('.', "/"), type_name, method_name)
                }
                None => method_name,
            };
            let flags = method.int(col::METHOD_FLAGS) & !7;
            items.push(Item::new(path, body.code).with("flags", Value::int(flags)));
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        handles_dotnet(data)
    }
}

/// Extracts all .NET resources whose name matches any of the given patterns and outputs them.
#[derive(Default)]
pub struct DnRc;

impl PathExtractor for DnRc {
    fn unpack<'a>(&mut self, data: &'a Chunk, _args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let header = DotNetHeader::new(&data.data, true).map_err(fail)?;
        for resource in header.resources {
            items.push(Item::new(resource.name, resource.data));
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        handles_dotnet(data)
    }
}
