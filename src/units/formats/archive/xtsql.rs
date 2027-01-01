//! `xtsql`: extracts the tables of SQLite 3 databases. The reader is in `super::sql`.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{log_info, log_warn, Item, PathExtractor};
use crate::json::{dumps, Json};

use super::sql::{Database, Value};

/// Extract files from SQLite3 databases.
#[derive(Default)]
pub struct XtSql;

/// `json.dumps(value, tojson=json.bytes_as_string)`: byte strings become latin-1 strings.
fn json_value(value: &Value) -> Json {
    match value {
        Value::Null => Json::Null,
        Value::Int(i) => Json::int(*i),
        Value::Float(f) => Json::Float(*f),
        Value::Text(b) | Value::Blob(b) => Json::Str(b.iter().map(|c| *c as char).collect()),
    }
}

fn row_json(names: &[String], row: &[Value]) -> Json {
    let mut items: Vec<(String, Json)> = Vec::new();
    for (name, value) in names.iter().zip(row) {
        crate::json::dict_set(&mut items, name.clone(), json_value(value));
    }
    Json::Object(items)
}

impl PathExtractor for XtSql {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let database = Database::open(&data.data)?;
        let schema = database.schema()?;
        let mut result: Vec<(String, Vec<String>, Vec<Vec<Value>>)> = Vec::new();
        for entry in schema.iter().filter(|e| e.kind == b"table") {
            let table = String::from_utf8(entry.name.clone())
                .map_err(|_| Error::Value("'utf-8' codec can't decode the name of a table".into()))?;
            if entry.is_virtual() {
                log_info(args, format!("skipping {}, which does not store its own rows", table));
                continue;
            }
            match database.select(entry) {
                Ok((names, rows)) => match result.iter_mut().find(|(t, _, _)| *t == table) {
                    Some(slot) => *slot = (table, names, rows),
                    None => result.push((table, names, rows)),
                },
                Err(error @ Error::NotImplemented(_)) => return Err(error),
                Err(error) => log_warn(args, format!("failed to read table {}: {}", table, error)),
            }
        }
        let mut all: Vec<(String, Json)> = Vec::new();
        for (table, names, rows) in &result {
            all.push((table.clone(), Json::Array(rows.iter().map(|r| row_json(names, r)).collect())));
        }
        items.push(Item::new("db", dumps(&Json::Object(all), true)));
        for (table, names, rows) in &result {
            let list = Json::Array(rows.iter().map(|r| row_json(names, r)).collect());
            items.push(Item::new(format!("db/{}", table), dumps(&list, true)));
            for (k, row) in rows.iter().enumerate() {
                let root = format!("db/{}/{}", table, k);
                items.push(Item::new(root.clone(), dumps(&row_json(names, row), true)));
                for (name, value) in names.iter().zip(row) {
                    let path = format!("{}/{}", root, name);
                    let bytes = match value {
                        Value::Null => continue,
                        Value::Int(i) => i.to_string().into_bytes(),
                        Value::Float(f) => crate::value::float_repr(*f).into_bytes(),
                        Value::Text(b) | Value::Blob(b) => b.clone(),
                    };
                    items.push(Item::new(path, bytes));
                }
            }
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(data.len() >= 15 && &data[..15] == b"SQLite format 3")
    }
}
