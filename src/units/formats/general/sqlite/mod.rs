//! `sqlite`: runs an SQL query against an SQLite 3 database and emits the rows as JSON.
//!
//! The reference hands the database to the SQLite engine (3.45 in the reference environment)
//! through the Python module `sqlite3`. This port reads the file format itself and implements
//! the SQL engine: the SQLite dialect of SELECT with expressions, the core, math and date
//! functions, joins, subqueries, views, common table expressions, aggregates, compound selects,
//! the PRAGMA statements that report on a database, and the validation of the statements that
//! would modify the in-memory copy (DELETE, UPDATE, DDL) without output. Values, affinity,
//! collation, NULL handling, the text form of numbers and the error messages follow SQLite.
//! The order of rows without ORDER BY follows the index that SQLite's planner would choose (see
//! `select::Engine::plan`).
//!
//! Not supported (the unit raises NotImplementedError): window functions, JSON functions,
//! RIGHT and FULL joins, virtual tables, generated columns, INSERT, RETURNING, EXPLAIN, ATTACH,
//! VACUUM, and the functions that depend on the clock or on randomness.

mod btree;
mod datetime;
mod expr;
mod func;
mod lex;
mod parse;
mod plan;
mod printf;
mod schema;
mod select;
mod value;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::json::{self, Json};
use crate::unit::{Out, Unit};

use btree::Db;
use expr::Env;
use parse::{Expr, Parser, PragmaArg, PragmaValue, Stmt};
use select::{Engine, Frame, Item};
use value::Val;

/// Extract data from SQLite3 databases.
#[derive(Default)]
pub struct Sqlite;

/// An error of the SQL engine; `unsupported` marks what this port does not implement.
#[derive(Debug, Clone)]
pub struct SqlError {
    pub message: String,
    pub unsupported: bool,
    /// the Python exception class, if it is not a subclass of sqlite3.Error
    pub python: Option<&'static str>,
}

impl SqlError {
    pub fn new(message: String) -> SqlError {
        SqlError { message, unsupported: false, python: None }
    }

    pub fn unsupported(what: &str) -> SqlError {
        SqlError { message: what.to_string(), unsupported: true, python: None }
    }

    fn into_error(self) -> Error {
        if self.unsupported {
            Error::NotImplemented(format!("sqlite: the query is not supported by this port ({})", self.message))
        } else {
            Error::Value(format!("Failed to process SQLite database: {}", self.message))
        }
    }
}

/// `str(UnicodeDecodeError)` for bytes that are not valid UTF-8, like CPython's decoder.
fn utf8_error(data: &[u8]) -> Option<String> {
    let e = std::str::from_utf8(data).err()?;
    let s = e.valid_up_to();
    let ch = data[s];
    let cont = |b: Option<&u8>| b.is_some_and(|b| (0x80..0xC0).contains(b));
    let n = data.len();
    // (reason, end)
    let (reason, end) = if ch < 0xC2 || ch > 0xF4 {
        ("invalid start byte", s + 1)
    } else if ch < 0xE0 {
        if n - s < 2 {
            ("unexpected end of data", n)
        } else {
            ("invalid continuation byte", s + 1)
        }
    } else if ch < 0xF0 {
        let c2 = data.get(s + 1);
        let bad2 = !cont(c2) || (if *c2.unwrap_or(&0) < 0xA0 { ch == 0xE0 } else { ch == 0xED });
        if n - s < 3 {
            if n - s < 2 || !bad2 {
                ("unexpected end of data", n)
            } else {
                ("invalid continuation byte", s + 1)
            }
        } else if bad2 {
            ("invalid continuation byte", s + 1)
        } else {
            ("invalid continuation byte", s + 2)
        }
    } else {
        let c2 = data.get(s + 1);
        let bad2 = !cont(c2) || (if *c2.unwrap_or(&0) < 0x90 { ch == 0xF0 } else { ch == 0xF4 });
        if n - s < 4 {
            if n - s < 2 {
                ("unexpected end of data", n)
            } else if bad2 {
                ("invalid continuation byte", s + 1)
            } else if n - s < 3 {
                ("unexpected end of data", n)
            } else if !cont(data.get(s + 2)) {
                ("invalid continuation byte", s + 2)
            } else {
                ("unexpected end of data", n)
            }
        } else if bad2 {
            ("invalid continuation byte", s + 1)
        } else if !cont(data.get(s + 2)) {
            ("invalid continuation byte", s + 2)
        } else {
            ("invalid continuation byte", s + 3)
        }
    };
    Some(crate::pycodecs::decode_error_message("utf-8", data, s, end, reason))
}

#[derive(PartialEq)]
enum Key {
    Index(usize),
    Name(String),
}

/// Converts the result rows to the JSON documents of the reference: a row that SQLite produced
/// is only emitted once the next one exists, because the Python module discards the current
/// row when fetching the next one fails.
struct Sink<'o> {
    out: &'o mut Out,
    names: Vec<String>,
    pending: Option<Vec<Val>>,
}

impl<'o> Sink<'o> {
    /// The Python module decodes text when it fetches the row.
    fn fetch(&self, row: &[Val]) -> std::result::Result<(), SqlError> {
        for (k, v) in row.iter().enumerate() {
            if let Val::Text(t) = v {
                if std::str::from_utf8(t).is_err() {
                    let shown: Vec<u8> = t.split(|b| *b == 0).next().unwrap_or(&[]).to_vec();
                    return Err(SqlError::new(format!(
                        "Could not decode to UTF-8 column '{}' with text '{}'",
                        self.names[k],
                        String::from_utf8_lossy(&shown)
                    )));
                }
            }
        }
        Ok(())
    }

    /// The unit converts the fetched row to JSON; blobs are decoded with the codec.
    fn emit(&mut self, row: Vec<Val>) -> Result<()> {
        let mut object: Vec<(Key, Json)> = Vec::new();
        for (k, v) in row.into_iter().enumerate() {
            let (key, value) = match v {
                Val::Null => (Key::Name(self.names[k].clone()), Json::Null),
                Val::Int(i) => (Key::Name(self.names[k].clone()), Json::int(i)),
                Val::Real(r) => (Key::Name(self.names[k].clone()), Json::Float(r)),
                Val::Text(t) => (Key::Name(self.names[k].clone()), Json::Str(String::from_utf8(t).unwrap_or_default())),
                Val::Blob(b) => match String::from_utf8(b) {
                    Ok(s) => (Key::Index(k), Json::Str(s)),
                    Err(e) => return Err(Error::Value(utf8_error(e.as_bytes()).unwrap_or_default())),
                },
            };
            json::dict_set(&mut object, key, value);
        }
        let object = object
            .into_iter()
            .map(|(k, v)| {
                (
                    match k {
                        Key::Index(i) => i.to_string(),
                        Key::Name(n) => n,
                    },
                    v,
                )
            })
            .collect();
        self.out.emit(json::dumps(&Json::Object(object), false));
        Ok(())
    }
}

enum Failure {
    Sql(SqlError),
    Unit(Error),
}

impl From<SqlError> for Failure {
    fn from(e: SqlError) -> Failure {
        Failure::Sql(e)
    }
}

fn pragma_value_text(v: &PragmaValue) -> String {
    match v {
        PragmaValue::Name(n) => n.clone(),
        PragmaValue::Str(s) => String::from_utf8_lossy(s).into_owned(),
        PragmaValue::Num(n) => String::from_utf8_lossy(&n.to_text().unwrap_or_default()).into_owned(),
    }
}

/// The statements that do not produce rows: they are validated like SQLite would before it
/// modifies the in-memory copy of the database, which is then discarded.
fn run_silent(engine: &mut Engine, stmt: &Stmt) -> std::result::Result<(), SqlError> {
    match stmt {
        Stmt::Delete { table, where_, returning, .. } | Stmt::Update { table, where_, returning, .. } => {
            if *returning {
                return Err(SqlError::unsupported("RETURNING"));
            }
            let schema = engine.schema()?;
            if ["sqlite_master", "sqlite_schema"].iter().any(|n| n.eq_ignore_ascii_case(table)) {
                return Err(SqlError::new(format!("table {} may not be modified", table)));
            }
            if schema.view(table).is_some() {
                return Err(SqlError::new(format!("cannot modify {} because it is a view", table)));
            }
            let Some(t) = schema.table(table) else { return Err(SqlError::new(format!("no such table: {}", table))) };
            if t.virtual_table || t.generated {
                return Err(SqlError::unsupported("virtual tables and generated columns"));
            }
            let t = t.clone();
            let mut sets_exprs = Vec::new();
            if let Stmt::Update { sets, from, .. } = stmt {
                if from.is_some() {
                    return Err(SqlError::unsupported("UPDATE FROM"));
                }
                for (names, e) in sets {
                    for n in names {
                        let known = t.columns.iter().any(|c| c.name.eq_ignore_ascii_case(n))
                            || (t.has_rowid() && ["rowid", "oid", "_rowid_"].iter().any(|r| r.eq_ignore_ascii_case(n)));
                        if !known {
                            return Err(SqlError::new(format!("no such column: {}", n)));
                        }
                    }
                    if names.len() > 1 {
                        return Err(SqlError::unsupported("row values in UPDATE"));
                    }
                    sets_exprs.push((names[0].clone(), e.clone()));
                }
            }
            let cols: Vec<select::ColInfo> =
                t.columns.iter().map(|c| select::ColInfo { name: c.name.clone(), aff: c.affinity, coll: c.coll }).collect();
            let width = cols.len() + 1;
            let item =
                Item { name: t.name.clone(), offset: 0, hidden: vec![false; cols.len()], cols, rowid: t.has_rowid(), rowid_alias: t.rowid_alias };
            engine.frames.push(Frame { items: vec![item], width, agg_ok: false, min_ref: usize::MAX, used: vec![false; width], ..Frame::default() });
            let compiled = (|| -> std::result::Result<_, SqlError> {
                let mut sets = Vec::new();
                for (n, e) in &sets_exprs {
                    let (x, _) = engine.compile(e)?;
                    sets.push((n.clone(), x));
                }
                let w = match where_ {
                    Some(w) => Some(engine.compile(w)?.0),
                    None => None,
                };
                Ok((sets, w))
            })();
            engine.frames.pop();
            let (sets, w) = compiled?;
            let db = engine.db.as_ref().expect("the database is open");
            let defaults: Vec<Val> = vec![Val::Null; t.columns.len()];
            let mut failure: Option<SqlError> = None;
            schema::scan(db, &t, &defaults, &mut |row| {
                let env = Env { row: &row, aggs: &[], parent: None };
                if let Some(w) = &w {
                    match engine.eval(w, &env) {
                        Ok(v) if v.truth() == Some(true) => {}
                        Ok(_) => return Ok(true),
                        Err(e) => {
                            failure = Some(e);
                            return Ok(false);
                        }
                    }
                }
                for (n, x) in &sets {
                    match engine.eval(x, &env) {
                        Ok(v) => {
                            if let Some(c) = t.columns.iter().position(|c| c.name.eq_ignore_ascii_case(n)) {
                                let column = &t.columns[c];
                                if v.is_null() && column.notnull {
                                    failure = Some(SqlError::new(format!("NOT NULL constraint failed: {}.{}", t.name, column.name)));
                                    return Ok(false);
                                }
                                if Some(c) == t.rowid_alias
                                    || t.indexes.iter().any(|i| i.unique && i.cols.contains(&Some(c)))
                                    || t.without_rowid.is_some()
                                {
                                    failure = Some(SqlError::unsupported("UPDATE of keys and indexed columns"));
                                    return Ok(false);
                                }
                            } else {
                                failure = Some(SqlError::unsupported("UPDATE of the rowid"));
                                return Ok(false);
                            }
                        }
                        Err(e) => {
                            failure = Some(e);
                            return Ok(false);
                        }
                    }
                }
                Ok(true)
            })?;
            if let Some(e) = failure {
                return Err(e);
            }
            Ok(())
        }
        Stmt::CreateTable { name, if_not_exists, def, as_select, temp } => {
            if *temp {
                return Err(SqlError::unsupported("temporary tables"));
            }
            let schema = engine.schema()?;
            if schema.table(name).is_some() || schema.view(name).is_some() {
                if *if_not_exists {
                    return Ok(());
                }
                let kind = if schema.view(name).is_some() { "view" } else { "table" };
                return Err(SqlError::new(format!("{} {} already exists", kind, name)));
            }
            if name.to_ascii_lowercase().starts_with("sqlite_") {
                return Err(SqlError::new(format!("object name reserved for internal use: {}", name)));
            }
            if let Some(sel) = as_select {
                engine.compile_select(sel)?;
            }
            if let Some(def) = def {
                let mut seen: Vec<String> = Vec::new();
                for c in &def.columns {
                    if seen.iter().any(|s| s.eq_ignore_ascii_case(&c.name)) {
                        return Err(SqlError::new(format!("duplicate column name: {}", c.name)));
                    }
                    seen.push(c.name.clone());
                }
            }
            Ok(())
        }
        Stmt::CreateIndex { name, table, if_not_exists, cols, .. } => {
            let schema = engine.schema()?;
            if schema.tables.iter().any(|t| t.indexes.iter().any(|i| i.name.eq_ignore_ascii_case(name))) {
                if *if_not_exists {
                    return Ok(());
                }
                return Err(SqlError::new(format!("index {} already exists", name)));
            }
            let Some(t) = schema.table(table) else { return Err(SqlError::new(format!("no such table: main.{}", table))) };
            for c in cols {
                if let Some(n) = &c.name {
                    if !t.columns.iter().any(|col| col.name.eq_ignore_ascii_case(n)) {
                        return Err(SqlError::new(format!("no such column: {}", n)));
                    }
                } else {
                    return Err(SqlError::unsupported("indexes on expressions"));
                }
            }
            Err(SqlError::unsupported("CREATE INDEX"))
        }
        Stmt::CreateView { name, if_not_exists, sel, temp, .. } => {
            if *temp {
                return Err(SqlError::unsupported("temporary views"));
            }
            let schema = engine.schema()?;
            if schema.table(name).is_some() || schema.view(name).is_some() {
                if *if_not_exists {
                    return Ok(());
                }
                let kind = if schema.view(name).is_some() { "view" } else { "table" };
                return Err(SqlError::new(format!("{} {} already exists", kind, name)));
            }
            let _ = sel;
            Ok(())
        }
        Stmt::Drop { kind, name, if_exists } => {
            let schema = engine.schema()?;
            match kind.as_str() {
                "TABLE" | "VIEW" => {
                    let is_view = kind == "VIEW";
                    if ["sqlite_master", "sqlite_schema"].iter().any(|n| n.eq_ignore_ascii_case(name)) {
                        return Err(SqlError::new(format!("table {} may not be dropped", name)));
                    }
                    if let Some(t) = schema.table(name) {
                        if is_view {
                            return Err(SqlError::new(format!("use DROP TABLE to delete table {}", t.name)));
                        }
                        return Err(SqlError::unsupported("DROP TABLE"));
                    }
                    if let Some(v) = schema.view(name) {
                        if !is_view {
                            return Err(SqlError::new(format!("use DROP VIEW to delete view {}", v.name)));
                        }
                        return Ok(());
                    }
                    if *if_exists {
                        return Ok(());
                    }
                    Err(SqlError::new(format!("no such {}: {}", if is_view { "view" } else { "table" }, name)))
                }
                "INDEX" => {
                    if schema.tables.iter().any(|t| t.indexes.iter().any(|i| i.name.eq_ignore_ascii_case(name))) {
                        return Err(SqlError::unsupported("DROP INDEX"));
                    }
                    if *if_exists {
                        return Ok(());
                    }
                    Err(SqlError::new(format!("no such index: {}", name)))
                }
                _ => Err(SqlError::unsupported("DROP TRIGGER")),
            }
        }
        Stmt::Begin => Ok(()),
        Stmt::Commit => Err(SqlError::new("cannot commit - no transaction is active".into())),
        Stmt::Rollback => Err(SqlError::new("cannot rollback - no transaction is active".into())),
        Stmt::Insert { .. } => Err(SqlError::unsupported("INSERT")),
        Stmt::Explain => Err(SqlError::unsupported("EXPLAIN")),
        Stmt::Other(what) => Err(SqlError::unsupported(what)),
        Stmt::CreateOther { kind, .. } => Err(SqlError::unsupported(&format!("CREATE {}", kind))),
        _ => Ok(()),
    }
}

/// PRAGMA statements: the column name and the rows.
fn run_pragma(
    engine: &mut Engine,
    schema_name: &Option<String>,
    name: &str,
    arg: &Option<PragmaArg>,
) -> std::result::Result<Option<(Vec<String>, Vec<Vec<Val>>)>, SqlError> {
    let lower = name.to_ascii_lowercase();
    let temp = match schema_name {
        None => false,
        Some(s) if s.eq_ignore_ascii_case("main") => false,
        Some(s) if s.eq_ignore_ascii_case("temp") => true,
        Some(s) => return Err(SqlError::new(format!("unknown database {}", s))),
    };
    let one = |col: &str, v: Val| Some((vec![col.to_string()], vec![vec![v]]));
    if let Some(PragmaArg::Assign(_)) = arg {
        return match lower.as_str() {
            "page_size"
            | "user_version"
            | "application_id"
            | "cache_size"
            | "foreign_keys"
            | "recursive_triggers"
            | "case_sensitive_like"
            | "legacy_file_format"
            | "automatic_index"
            | "cell_size_check"
            | "defer_foreign_keys"
            | "ignore_check_constraints"
            | "query_only"
            | "reverse_unordered_selects"
            | "short_column_names"
            | "full_column_names"
            | "count_changes"
            | "empty_result_callbacks"
            | "trusted_schema" => {
                if lower == "case_sensitive_like" || lower == "reverse_unordered_selects" {
                    return Err(SqlError::unsupported("PRAGMA settings that change the results"));
                }
                Ok(None)
            }
            _ => Err(SqlError::unsupported("PRAGMA assignments")),
        };
    }
    let header = |engine: &mut Engine, at: usize| -> std::result::Result<Val, SqlError> {
        if temp || engine.data.is_empty() {
            return Ok(Val::Int(0));
        }
        let db = Db::open(engine.data)?;
        Ok(Val::Int(db.header_u32(at) as i32 as i64))
    };
    let table_arg = || {
        arg.as_ref().map(|a| match a {
            PragmaArg::Assign(v) | PragmaArg::Call(v) => pragma_value_text(v),
        })
    };
    Ok(match lower.as_str() {
        "page_size" => one("page_size", Val::Int(4096)),
        "page_count" => {
            if temp || engine.data.is_empty() {
                one("page_count", Val::Int(0))
            } else {
                let db = Db::open(engine.data)?;
                one("page_count", Val::Int(db.pages as i64))
            }
        }
        "freelist_count" => {
            let v = header(engine, 36)?;
            one("freelist_count", v)
        }
        "user_version" => {
            let v = header(engine, 60)?;
            one("user_version", v)
        }
        "application_id" => {
            let v = header(engine, 68)?;
            one("application_id", v)
        }
        "schema_version" => {
            let v = header(engine, 40)?;
            one("schema_version", v)
        }
        "auto_vacuum" => {
            let largest = header(engine, 52)?.to_int();
            let incremental = header(engine, 64)?.to_int();
            one(
                "auto_vacuum",
                Val::Int(if largest == 0 {
                    0
                } else if incremental != 0 {
                    2
                } else {
                    1
                }),
            )
        }
        "encoding" => {
            if engine.data.is_empty() || temp {
                one("encoding", Val::text("UTF-8"))
            } else {
                let db = Db::open(engine.data)?;
                engine.schema()?;
                one("encoding", Val::text(["UTF-8", "UTF-8", "UTF-16le", "UTF-16be"][db.encoding as usize]))
            }
        }
        "journal_mode" => one("journal_mode", Val::text("memory")),
        "foreign_keys" | "recursive_triggers" | "secure_delete" | "temp_store" | "automatic_index" => {
            one(&lower, Val::Int(if lower == "automatic_index" { 1 } else { 0 }))
        }
        "cache_size" => one("cache_size", Val::Int(-2000)),
        "synchronous" => one("synchronous", Val::Int(2)),
        "locking_mode" => one("locking_mode", Val::text("normal")),
        "busy_timeout" => one("timeout", Val::Int(5000)),
        "max_page_count" => one("max_page_count", Val::Int(4294967294)),
        "database_list" => Some((vec!["seq".into(), "name".into(), "file".into()], vec![vec![Val::Int(0), Val::text("main"), Val::text("")]])),
        "collation_list" => Some((
            vec!["seq".into(), "name".into()],
            vec![vec![Val::Int(0), Val::text("RTRIM")], vec![Val::Int(1), Val::text("NOCASE")], vec![Val::Int(2), Val::text("BINARY")]],
        )),
        "table_info" | "table_xinfo" => {
            let mut cols = vec!["cid", "name", "type", "notnull", "dflt_value", "pk"].into_iter().map(String::from).collect::<Vec<_>>();
            if lower == "table_xinfo" {
                cols.push("hidden".into());
            }
            let mut rows = Vec::new();
            if let Some(t) = table_arg() {
                let schema = engine.schema()?;
                if let Some(table) = schema.table(&t) {
                    if table.virtual_table || table.generated {
                        return Err(SqlError::unsupported("virtual tables and generated columns"));
                    }
                    for (k, c) in table.columns.iter().enumerate() {
                        let pk = table.pk.iter().position(|p| *p == k).map(|p| p as i64 + 1).unwrap_or(0);
                        let mut row = vec![
                            Val::Int(k as i64),
                            Val::text(&c.name),
                            Val::text(&c.type_name),
                            Val::Int((c.notnull || (table.without_rowid.is_some() && pk > 0)) as i64),
                            match &c.default_text {
                                Some(d) => Val::text(d),
                                None => Val::Null,
                            },
                            Val::Int(pk),
                        ];
                        if lower == "table_xinfo" {
                            row.push(Val::Int(0));
                        }
                        rows.push(row);
                    }
                } else if schema.view(&t).is_some() {
                    return Err(SqlError::unsupported("PRAGMA table_info of views"));
                }
            }
            Some((cols, rows))
        }
        "index_list" => {
            let cols = vec!["seq", "name", "unique", "origin", "partial"].into_iter().map(String::from).collect::<Vec<_>>();
            let mut rows = Vec::new();
            if let Some(t) = table_arg() {
                let schema = engine.schema()?;
                if let Some(table) = schema.table(&t) {
                    for (k, i) in table.indexes.iter().enumerate() {
                        rows.push(vec![
                            Val::Int(k as i64),
                            Val::text(&i.name),
                            Val::Int(i.unique as i64),
                            Val::text(i.origin),
                            Val::Int(i.partial as i64),
                        ]);
                    }
                }
            }
            Some((cols, rows))
        }
        "index_info" | "index_xinfo" => {
            let mut cols = vec!["seqno", "cid", "name"].into_iter().map(String::from).collect::<Vec<_>>();
            if lower == "index_xinfo" {
                cols.extend(["desc", "coll", "key"].iter().map(|s| s.to_string()));
            }
            let mut rows = Vec::new();
            if let Some(n) = table_arg() {
                let schema = engine.schema()?;
                for t in &schema.tables {
                    if let Some(i) = t.indexes.iter().find(|i| i.name.eq_ignore_ascii_case(&n)) {
                        for (k, c) in i.cols.iter().enumerate() {
                            let (cid, cname) = match c {
                                Some(c) => (Val::Int(*c as i64), Val::text(&t.columns[*c].name)),
                                None => (Val::Int(-2), Val::Null),
                            };
                            let row = vec![Val::Int(k as i64), cid, cname];
                            if lower == "index_xinfo" {
                                let coll = match i.colls[k] {
                                    value::Collation::Binary => "BINARY",
                                    value::Collation::NoCase => "NOCASE",
                                    value::Collation::RTrim => "RTRIM",
                                    value::Collation::Unknown => "?",
                                };
                                let _ = coll;
                                return Err(SqlError::unsupported("PRAGMA index_xinfo"));
                            }
                            rows.push(row);
                        }
                        break;
                    }
                }
            }
            Some((cols, rows))
        }
        "compile_options" => {
            const OPTIONS: &[&str] = &[
                "ATOMIC_INTRINSICS=0",
                "COMPILER=msvc-1942",
                "DEFAULT_AUTOVACUUM",
                "DEFAULT_CACHE_SIZE=-2000",
                "DEFAULT_FILE_FORMAT=4",
                "DEFAULT_JOURNAL_SIZE_LIMIT=-1",
                "DEFAULT_MMAP_SIZE=0",
                "DEFAULT_PAGE_SIZE=4096",
                "DEFAULT_PCACHE_INITSZ=20",
                "DEFAULT_RECURSIVE_TRIGGERS",
                "DEFAULT_SECTOR_SIZE=4096",
                "DEFAULT_SYNCHRONOUS=2",
                "DEFAULT_WAL_AUTOCHECKPOINT=1000",
                "DEFAULT_WAL_SYNCHRONOUS=2",
                "DEFAULT_WORKER_THREADS=0",
                "DIRECT_OVERFLOW_READ",
                "ENABLE_FTS3",
                "ENABLE_FTS4",
                "ENABLE_FTS5",
                "ENABLE_MATH_FUNCTIONS",
                "ENABLE_RTREE",
                "MALLOC_SOFT_LIMIT=1024",
                "MAX_ATTACHED=10",
                "MAX_COLUMN=2000",
                "MAX_COMPOUND_SELECT=500",
                "MAX_DEFAULT_PAGE_SIZE=8192",
                "MAX_EXPR_DEPTH=1000",
                "MAX_FUNCTION_ARG=127",
                "MAX_LENGTH=1000000000",
                "MAX_LIKE_PATTERN_LENGTH=50000",
                "MAX_MMAP_SIZE=0x7fff0000",
                "MAX_PAGE_COUNT=0xfffffffe",
                "MAX_PAGE_SIZE=65536",
                "MAX_SQL_LENGTH=1000000000",
                "MAX_TRIGGER_DEPTH=1000",
                "MAX_VARIABLE_NUMBER=32766",
                "MAX_VDBE_OP=250000000",
                "MAX_WORKER_THREADS=8",
                "MUTEX_W32",
                "OMIT_AUTOINIT",
                "SYSTEM_MALLOC",
                "TEMP_STORE=1",
                "THREADSAFE=1",
            ];
            Some((vec!["compile_options".into()], OPTIONS.iter().map(|o| vec![Val::text(o)]).collect()))
        }
        "integrity_check"
        | "quick_check"
        | "table_list"
        | "foreign_key_list"
        | "foreign_key_check"
        | "data_version"
        | "function_list"
        | "module_list"
        | "pragma_list"
        | "stats"
        | "wal_checkpoint"
        | "optimize"
        | "incremental_vacuum"
        | "shrink_memory"
        | "mmap_size"
        | "soft_heap_limit"
        | "hard_heap_limit"
        | "threads"
        | "analysis_limit"
        | "journal_size_limit"
        | "wal_autocheckpoint"
        | "cell_size_check"
        | "checkpoint_fullfsync"
        | "fullfsync"
        | "query_only"
        | "read_uncommitted"
        | "defer_foreign_keys"
        | "ignore_check_constraints"
        | "reverse_unordered_selects"
        | "trusted_schema"
        | "writable_schema"
        | "default_cache_size"
        | "count_changes"
        | "short_column_names"
        | "full_column_names"
        | "empty_result_callbacks"
        | "lock_status"
        | "parser_trace"
        | "vdbe_trace"
        | "vdbe_listing"
        | "vdbe_debug"
        | "vdbe_addoptrace"
        | "sql_trace"
        | "index_xinfo_" => return Err(SqlError::unsupported(&format!("PRAGMA {}", lower))),
        _ => None,
    })
}

/// Runs the query and emits the rows.
fn execute(data: &[u8], query: &str, out: &mut Out) -> std::result::Result<(), Failure> {
    if data.is_empty() {
        // The reference crashes with a MemoryError before it looks at the query, see
        // temp/bugs/sqlite.md.
        return Err(Failure::Unit(Error::Value("Failed to process SQLite database: the input is empty".into())));
    }
    if query.contains('\0') {
        return Err(Failure::Sql(SqlError::new("the query contains a null character".into())));
    }
    // SQLite tokenizes while it parses: an unrecognized token only matters if the parser gets
    // there.
    let toks = lex::tokenize_prefix(query);
    let mut parser = Parser::new(query, toks);
    // leading semicolons are empty statements
    while parser.is_op_pub(";") {
        parser.skip_one();
    }
    let stmt = parser.statement()?;
    let rest_at = parser.finish()?;
    value::ENCODING.with(|e| e.set(1));
    let mut engine = Engine::new(data);
    let vars = parser.vars;
    // compile first; errors in the statement come before the check of what follows it
    let prepared: Prepared = match &stmt {
        Stmt::Select(sel) => Prepared::Select(Box::new(engine.compile_select(sel)?)),
        Stmt::Pragma { schema, name, arg } => Prepared::Pragma(run_pragma(&mut engine, schema, name, arg)?),
        Stmt::Empty => Prepared::Nothing,
        other => {
            run_silent(&mut engine, other)?;
            Prepared::Nothing
        }
    };
    if !rest_is_empty(&query[rest_at..]) {
        return Err(Failure::Sql(SqlError { message: "You can only execute one statement at a time.".into(), unsupported: false, python: None }));
    }
    if vars > 0 {
        return Err(Failure::Sql(SqlError::new(format!(
            "Incorrect number of bindings supplied. The current statement uses {}, and there are 0 supplied.",
            vars
        ))));
    }
    match prepared {
        Prepared::Nothing | Prepared::Pragma(None) => Ok(()),
        Prepared::Pragma(Some((names, rows))) => {
            let mut sink = Sink { out, names, pending: None };
            for row in rows {
                sink.fetch(&row)?;
                sink.emit(row).map_err(Failure::Unit)?;
            }
            Ok(())
        }
        Prepared::Select(q) => {
            let names: Vec<String> = q.columns.iter().map(|c| c.name.clone()).collect();
            let mut sink = Sink { out, names, pending: None };
            let mut unit_error: Option<Error> = None;
            let mut fetch_error: Option<SqlError> = None;
            let result = engine.run_query(&q, None, &mut |row| {
                if let Some(prev) = sink.pending.take() {
                    if let Err(e) = sink.emit(prev) {
                        unit_error = Some(e);
                        return Ok(false);
                    }
                }
                if let Err(e) = sink.fetch(&row) {
                    fetch_error = Some(e);
                    return Ok(false);
                }
                sink.pending = Some(row);
                Ok(true)
            });
            if let Some(e) = unit_error {
                return Err(Failure::Unit(e));
            }
            if let Some(e) = fetch_error {
                return Err(Failure::Sql(e));
            }
            result?;
            if let Some(prev) = sink.pending.take() {
                sink.emit(prev).map_err(Failure::Unit)?;
            }
            Ok(())
        }
    }
}

enum Prepared {
    Select(Box<select::Query>),
    Pragma(Option<(Vec<String>, Vec<Vec<Val>>)>),
    Nothing,
}

/// Whether the text after a statement holds only spaces and comments (`lstrip_sql`).
fn rest_is_empty(rest: &str) -> bool {
    let z = rest.as_bytes();
    let mut i = 0;
    while i < z.len() {
        match z[i] {
            b' ' | b'\t' | b'\x0c' | b'\n' | b'\r' => i += 1,
            b'-' if z.get(i + 1) == Some(&b'-') => {
                while i < z.len() && z[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if z.get(i + 1) == Some(&b'*') => match rest[i + 2..].find("*/") {
                Some(p) => i = i + 2 + p + 2,
                None => return true,
            },
            _ => return false,
        }
    }
    true
}

impl Unit for Sqlite {
    fn process(&mut self, data: &mut Chunk, args: &crate::args::Args, out: &mut Out) -> Result<()> {
        let query = args.str("query")?.to_string();
        let _: Option<&Args> = None;
        let _ = Expr::Var;
        match execute(&data.data, &query, out) {
            Ok(()) => Ok(()),
            Err(Failure::Sql(e)) => Err(e.into_error()),
            Err(Failure::Unit(e)) => Err(e),
        }
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(data.starts_with(b"SQLite format 3\0"))
    }
}
