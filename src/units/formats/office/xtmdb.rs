//! Unit `xtmdb`.
#![cfg(any(not(office_only), office_mdb))]
//!
//! Extracts the records of the tables of a Microsoft Access database as items with the path
//! `table/row/column`.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::extract::{number_repeated_names, Item, PathExtractor};
use crate::ole::access::{AccessDatabase, Cell};

/// Extract data from Microsoft Access Databases.
#[derive(Default)]
pub struct XtMdb;

/// What the unit does with a value: `None` for values that it skips.
fn render(cell: &Cell) -> Option<Vec<u8>> {
    match cell {
        Cell::None => None,
        Cell::Bytes(b) => Some(b.clone()),
        Cell::Date(d) => Some(d.isoformat_seconds(' ').into_bytes()),
        other => other.to_py_str().map(String::into_bytes),
    }
}

impl PathExtractor for XtMdb {
    fn unpack<'a>(&mut self, data: &'a Chunk, _args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let db = AccessDatabase::new(&data.data)?;
        let names: Vec<String> = db.tables.iter().map(|(name, _)| name.clone()).collect();
        let names = number_repeated_names(&names, "/");
        for (name, (_, table_id)) in names.iter().zip(db.tables.iter()) {
            let Ok(table) = db.parse_table_id(table_id) else { continue };
            if table.is_empty() {
                continue;
            }
            let length = table.values().map(Vec::len).max().unwrap_or(0);
            for k in 0..length {
                for (header, column) in table.iter() {
                    let Some(entry) = column.get(k) else { continue };
                    if let Some(bytes) = render(entry) {
                        items.push(Item::new(format!("{}/{}/{}", name, k, header), bytes));
                    }
                }
            }
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        let head = &data[..data.len().min(19)];
        Some(head == b"\0\x01\0\0Standard ACE DB" || head == b"\0\x01\0\0Standard Jet DB")
    }
}
