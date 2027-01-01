//! The schema of a database: tables, indexes and views, read from `sqlite_master` the way
//! `sqlite3InitCallback` does it.

use super::btree::{malformed, Db};
use super::lex::tokenize;
use super::parse::{AutoIndex, ColumnDef, Expr, IndexCol, Parser, Select, Stmt, TableDef};
use super::value::{type_affinity, Affinity, Collation, Val};
use super::SqlError;

#[derive(Clone, Debug)]
pub struct Column {
    pub name: String,
    pub type_name: String,
    pub affinity: Affinity,
    pub coll: Collation,
    pub default: Option<Expr>,
    pub default_text: Option<String>,
    pub notnull: bool,
    /// the estimated width for the query planner
    pub sz_est: u32,
}

#[derive(Clone, Debug)]
pub struct Index {
    pub name: String,
    /// column indexes; None for an expression
    pub cols: Vec<Option<usize>>,
    pub colls: Vec<Collation>,
    pub desc: Vec<bool>,
    pub unique: bool,
    pub partial: bool,
    pub root: usize,
    /// 'c' for CREATE INDEX, 'u' for UNIQUE, 'pk' for PRIMARY KEY
    pub origin: &'static str,
    /// the row estimates from sqlite_stat1 (LogEst), if the database has them
    pub row_est: Option<Vec<i32>>,
    /// the estimated size of an entry (LogEst) from the option sz= of sqlite_stat1
    pub sz_est: Option<i32>,
    /// the primary key of a table without rowid, which is the table itself
    pub primary: bool,
}

#[derive(Clone, Debug)]
pub struct Table {
    pub name: String,
    pub columns: Vec<Column>,
    pub root: usize,
    pub rowid_alias: Option<usize>,
    /// for a table without rowid: the columns of the primary key, which come first in a record
    pub without_rowid: Option<Vec<usize>>,
    /// in the order in which SQLite considers them: the most recent first
    pub indexes: Vec<Index>,
    /// the columns of the primary key (for PRAGMA table_info)
    pub pk: Vec<usize>,
    pub virtual_table: bool,
    pub generated: bool,
    pub is_master: bool,
    /// the estimated number of rows (LogEst): 200 without statistics
    pub n_row: i32,
}

#[derive(Clone, Debug)]
pub struct View {
    pub name: String,
    pub cols: Option<Vec<String>>,
    pub sel: Select,
}

#[derive(Default)]
pub struct Schema {
    pub tables: Vec<Table>,
    pub views: Vec<View>,
    pub triggers: Vec<String>,
}

/// `sqlite3AffinityType` estimates the width of a column from its declared type.
pub fn size_estimate(declared: &str) -> u32 {
    if declared.is_empty() {
        return 1;
    }
    let upper = declared.to_ascii_uppercase();
    let bytes = upper.as_bytes();
    let mut aff = Affinity::Numeric;
    let mut z_char: Option<usize> = None;
    let mut h: u32 = 0;
    let mut k = 0;
    while k < bytes.len() {
        h = (h << 8).wrapping_add(bytes[k] as u32);
        k += 1;
        if h == u32::from_be_bytes(*b"CHAR") {
            aff = Affinity::Text;
            z_char = Some(k);
        } else if h == u32::from_be_bytes(*b"CLOB") || h == u32::from_be_bytes(*b"TEXT") {
            aff = Affinity::Text;
        } else if h == u32::from_be_bytes(*b"BLOB") && matches!(aff, Affinity::Numeric | Affinity::Real) {
            aff = Affinity::Blob;
            if bytes.get(k) == Some(&b'(') {
                z_char = Some(k);
            }
        } else if (h == u32::from_be_bytes(*b"REAL") || h == u32::from_be_bytes(*b"FLOA") || h == u32::from_be_bytes(*b"DOUB"))
            && aff == Affinity::Numeric
        {
            aff = Affinity::Real;
        } else if (h & 0x00FF_FFFF) == u32::from_be_bytes(*b"\0INT") {
            aff = Affinity::Integer;
            break;
        }
    }
    let mut v: i64 = 0;
    if matches!(aff, Affinity::Text | Affinity::Blob) {
        match z_char {
            Some(p) => {
                let rest = &bytes[p..];
                if let Some(d) = rest.iter().position(|c| c.is_ascii_digit()) {
                    let digits: Vec<u8> = rest[d..].iter().take_while(|c| c.is_ascii_digit()).copied().collect();
                    v = std::str::from_utf8(&digits).ok().and_then(|s| s.parse::<i64>().ok()).unwrap_or(i32::MAX as i64);
                }
            }
            None => v = 16,
        }
    }
    let v = v / 4 + 1;
    v.min(255) as u32
}

fn collation(name: &Option<String>) -> Result<Collation, SqlError> {
    match name {
        None => Ok(Collation::Binary),
        Some(n) => Collation::by_name(n).ok_or_else(|| SqlError::new(format!("no such collation sequence: {}", n))),
    }
}

fn find_col(columns: &[Column], name: &str) -> Option<usize> {
    columns.iter().position(|c| c.name.eq_ignore_ascii_case(name))
}

impl Table {
    pub fn master() -> Table {
        let col = |name: &str, t: &str| Column {
            name: name.to_string(),
            type_name: t.to_string(),
            affinity: type_affinity(t),
            coll: Collation::Binary,
            default: None,
            default_text: None,
            notnull: false,
            sz_est: size_estimate(t),
        };
        Table {
            name: "sqlite_master".into(),
            columns: vec![col("type", "text"), col("name", "text"), col("tbl_name", "text"), col("rootpage", "int"), col("sql", "text")],
            root: 1,
            rowid_alias: None,
            without_rowid: None,
            indexes: Vec::new(),
            pk: Vec::new(),
            virtual_table: false,
            generated: false,
            is_master: true,
            n_row: 200,
        }
    }

    fn from_def(name: &str, def: &TableDef, root: usize) -> Result<Table, SqlError> {
        let mut columns: Vec<Column> = Vec::new();
        let mut generated = false;
        for c in &def.columns {
            if find_col(&columns, &c.name).is_some() {
                return Err(SqlError::new(format!("duplicate column name: {}", c.name)));
            }
            if c.generated.is_some() {
                generated = true;
            }
            columns.push(column_of(c)?);
        }
        let mut rowid_alias = None;
        let mut pk: Vec<usize> = Vec::new();
        if let Some(cols) = &def.primary {
            for ic in cols {
                let Some(name) = &ic.name else { return Err(SqlError::new("expressions prohibited in PRIMARY KEY and UNIQUE constraints".into())) };
                let Some(k) = find_col(&columns, name) else {
                    return Err(SqlError::new(format!("no such column: {}", name)));
                };
                pk.push(k);
            }
            if cols.len() == 1 && !def.without_rowid && columns[pk[0]].type_name.eq_ignore_ascii_case("INTEGER") && !cols[0].desc {
                rowid_alias = Some(pk[0]);
            }
        }
        let mut table = Table {
            name: name.to_string(),
            columns,
            root,
            rowid_alias,
            without_rowid: None,
            indexes: Vec::new(),
            pk: pk.clone(),
            virtual_table: false,
            generated,
            is_master: false,
            n_row: 200,
        };
        if def.without_rowid {
            if pk.is_empty() {
                return Err(SqlError::new(format!("PRIMARY KEY missing on table {}", name)));
            }
            let mut order = Vec::new();
            for k in &pk {
                if !order.contains(k) {
                    order.push(*k);
                }
            }
            table.without_rowid = Some(order);
        }
        // automatic indexes, in the order of the constraints
        let mut count = 0;
        let mut created: Vec<Vec<Option<usize>>> = Vec::new();
        if let Some(order) = &table.without_rowid {
            created.push(order.iter().map(|k| Some(*k)).collect());
        }
        for auto in &def.auto_order {
            let (cols, origin, unique_cols): (&Vec<IndexCol>, &'static str, bool) = match auto {
                AutoIndex::Primary => {
                    if let Some(order) = &table.without_rowid {
                        count += 1;
                        let cols = order.iter().map(|c| Some(*c)).collect();
                        let colls = order.iter().map(|c| table.columns[*c].coll).collect();
                        let desc = def.primary.as_ref().map(|p| p.iter().map(|c| c.desc).collect()).unwrap_or_else(|| vec![false; order.len()]);
                        table.indexes.insert(
                            0,
                            Index {
                                name: format!("sqlite_autoindex_{}_{}", name, count),
                                cols,
                                colls,
                                desc,
                                unique: true,
                                partial: false,
                                root: table.root,
                                origin: "pk",
                                row_est: None,
                                sz_est: None,
                                primary: true,
                            },
                        );
                        continue;
                    }
                    if table.rowid_alias.is_some() {
                        continue;
                    }
                    (def.primary.as_ref().unwrap(), "pk", true)
                }
                AutoIndex::Unique(k) => (&def.uniques[*k], "u", true),
            };
            let _ = unique_cols;
            let mut idx_cols = Vec::new();
            let mut colls = Vec::new();
            let mut desc = Vec::new();
            for ic in cols {
                let Some(name) = &ic.name else { return Err(SqlError::new("expressions prohibited in PRIMARY KEY and UNIQUE constraints".into())) };
                let Some(k) = find_col(&table.columns, name) else {
                    return Err(SqlError::new(format!("no such column: {}", name)));
                };
                idx_cols.push(Some(k));
                colls.push(match &ic.collate {
                    Some(_) => collation(&ic.collate)?,
                    None => table.columns[k].coll,
                });
                desc.push(ic.desc);
            }
            if created.contains(&idx_cols) {
                continue;
            }
            created.push(idx_cols.clone());
            count += 1;
            let index = Index {
                name: format!("sqlite_autoindex_{}_{}", name, count),
                cols: idx_cols,
                colls,
                desc,
                unique: true,
                partial: false,
                root: 0,
                origin,
                row_est: None,
                sz_est: None,
                primary: false,
            };
            table.indexes.insert(0, index);
        }
        Ok(table)
    }

    pub fn has_rowid(&self) -> bool {
        self.without_rowid.is_none()
    }
}

fn column_of(c: &ColumnDef) -> Result<Column, SqlError> {
    let coll = collation(&c.collate)?;
    Ok(Column {
        name: c.name.clone(),
        type_name: c.type_name.clone(),
        affinity: if c.type_name.is_empty() { Affinity::Blob } else { type_affinity(&c.type_name) },
        coll,
        default: c.default.clone(),
        default_text: c.default_text.clone(),
        notnull: c.notnull,
        sz_est: size_estimate(&c.type_name),
    })
}

fn text(v: &Val) -> Option<String> {
    match v {
        Val::Text(t) => Some(String::from_utf8_lossy(t).into_owned()),
        _ => None,
    }
}

impl Schema {
    /// Loads the schema; the rows of `sqlite_master` are processed in the order of their rowid.
    pub fn load(db: &Db, master_rows: &[Vec<Val>]) -> Result<Schema, SqlError> {
        let mut schema = Schema::default();
        let mut first_error: Option<SqlError> = None;
        let corrupt = |row: &Vec<Val>, extra: Option<String>| -> SqlError {
            let name = match &row[1] {
                Val::Null => "?".to_string(),
                v => String::from_utf8_lossy(&v.to_text().unwrap_or_default()).into_owned(),
            };
            let mut msg = format!("malformed database schema ({})", name);
            if let Some(e) = extra {
                if !e.is_empty() {
                    msg = format!("{} - {}", msg, e);
                }
            }
            SqlError::new(msg)
        };
        for row in master_rows {
            let sql = &row[4];
            let rootpage = &row[3];
            let result = (|| -> Result<(), SqlError> {
                if rootpage.is_null() {
                    return Err(corrupt(row, None));
                }
                let sql_text = match sql {
                    Val::Null => None,
                    v => Some(String::from_utf8_lossy(&v.to_text().unwrap_or_default()).into_owned()),
                };
                let is_create = sql_text.as_deref().is_some_and(|s| {
                    let b = s.as_bytes();
                    b.len() >= 2 && b[0].eq_ignore_ascii_case(&b'c') && b[1].eq_ignore_ascii_case(&b'r')
                });
                if is_create {
                    let s = sql_text.unwrap();
                    let root = match rootpage {
                        Val::Int(r) if *r >= 0 && *r <= u32::MAX as i64 => *r as usize,
                        _ => 0,
                    };
                    let stmt = (|| -> Result<Stmt, SqlError> {
                        let toks = tokenize(&s)?;
                        let mut p = Parser::new(&s, toks);
                        p.statement()
                    })()
                    .map_err(|e| corrupt(row, Some(e.message)))?;
                    let needs_root = matches!(stmt, Stmt::CreateTable { .. } | Stmt::CreateIndex { .. });
                    if needs_root && (root == 0 || root > db.pages) {
                        if !matches!(&stmt, Stmt::CreateOther { kind, .. } if kind == "VIRTUAL") {
                            return Err(corrupt(row, Some("invalid rootpage".into())));
                        }
                    }
                    schema.add(stmt, root).map_err(|e| corrupt(row, Some(e.message)))?;
                } else if row[1].is_null() || sql_text.as_deref().is_some_and(|s| !s.is_empty()) {
                    return Err(corrupt(row, None));
                } else {
                    // an automatic index: record its root page
                    let name = text(&row[1]).unwrap_or_default();
                    let mut found = false;
                    for t in schema.tables.iter_mut() {
                        for idx in t.indexes.iter_mut() {
                            if idx.name.eq_ignore_ascii_case(&name) {
                                found = true;
                                match rootpage {
                                    Val::Int(r) if *r >= 2 && (*r as usize) <= db.pages => idx.root = *r as usize,
                                    _ => return Err(corrupt(row, Some("invalid rootpage".into()))),
                                }
                            }
                        }
                    }
                    if !found {
                        return Err(corrupt(row, Some("orphan index".into())));
                    }
                }
                Ok(())
            })();
            if let Err(e) = result {
                if first_error.is_none() {
                    first_error = Some(e);
                }
            }
        }
        if let Some(e) = first_error {
            return Err(e);
        }
        schema.load_statistics(db);
        Ok(schema)
    }

    /// Reads sqlite_stat1 like `sqlite3AnalysisLoad`; a damaged table is ignored.
    fn load_statistics(&mut self, db: &Db) {
        let Some(stat) = self.table("sqlite_stat1").cloned() else { return };
        if stat.columns.len() < 3 {
            return;
        }
        let defaults = vec![Val::Null; stat.columns.len()];
        let mut rows = Vec::new();
        let ok = scan(db, &stat, &defaults, &mut |row| {
            rows.push(row);
            Ok(true)
        });
        if ok.is_err() {
            return;
        }
        let log_est = super::plan::log_est;
        for row in rows {
            let (Some(tbl), Some(st)) = (row[0].to_text(), row[2].to_text()) else { continue };
            let tbl = String::from_utf8_lossy(&tbl).into_owned();
            let st = String::from_utf8_lossy(&st).into_owned();
            let Some(t) = self.tables.iter_mut().find(|t| t.name.eq_ignore_ascii_case(&tbl)) else { continue };
            let mut values = Vec::new();
            let mut sz = None;
            for word in st.split(' ') {
                if let Some(v) = word.strip_prefix("sz=") {
                    if let Ok(n) = v.parse::<u64>() {
                        sz = Some(log_est(n.max(2)));
                    }
                } else if let Ok(n) = word.parse::<u64>() {
                    values.push(log_est(n));
                }
            }
            match row[1].to_text() {
                None => {
                    if let Some(n) = values.first() {
                        t.n_row = *n;
                    }
                }
                Some(idx) => {
                    let idx = String::from_utf8_lossy(&idx).into_owned();
                    if let Some(i) = t.indexes.iter_mut().find(|i| i.name.eq_ignore_ascii_case(&idx)) {
                        let mut est = values.clone();
                        est.truncate(i.cols.len() + 1);
                        if !est.is_empty() {
                            let partial = i.partial;
                            let first = est[0];
                            i.row_est = Some(est);
                            i.sz_est = sz;
                            if !partial {
                                t.n_row = first;
                            }
                        }
                    }
                }
            }
        }
        // indexes without statistics get the defaults, which need at least 99
        for t in self.tables.iter_mut() {
            if t.indexes.iter().any(|i| i.row_est.is_none()) && t.n_row < 99 {
                t.n_row = 99;
            }
        }
    }

    fn exists(&self, name: &str) -> bool {
        self.table(name).is_some() || self.view(name).is_some()
    }

    fn add(&mut self, stmt: Stmt, root: usize) -> Result<(), SqlError> {
        match stmt {
            Stmt::CreateTable { name, def: Some(def), .. } => {
                if self.exists(&name) {
                    return Err(SqlError::new(format!("table {} already exists", name)));
                }
                if name.to_ascii_lowercase().starts_with("sqlite_")
                    && !["sqlite_sequence", "sqlite_stat1", "sqlite_stat4"].contains(&name.to_ascii_lowercase().as_str())
                {
                    return Err(SqlError::new(format!("object name reserved for internal use: {}", name)));
                }
                let table = Table::from_def(&name, &def, root)?;
                self.tables.push(table);
            }
            Stmt::CreateTable { .. } => return Err(malformed()),
            Stmt::CreateIndex { name, table, cols, unique, where_, .. } => {
                if self.tables.iter().any(|t| t.indexes.iter().any(|i| i.name.eq_ignore_ascii_case(&name))) {
                    return Err(SqlError::new(format!("index {} already exists", name)));
                }
                let Some(t) = self.tables.iter_mut().find(|t| t.name.eq_ignore_ascii_case(&table)) else {
                    return Err(SqlError::new(format!("no such table: main.{}", table)));
                };
                let mut idx_cols = Vec::new();
                let mut colls = Vec::new();
                let mut desc = Vec::new();
                for ic in &cols {
                    match &ic.name {
                        Some(n) => {
                            let k = find_col(&t.columns, n);
                            match k {
                                Some(k) => {
                                    idx_cols.push(Some(k));
                                    colls.push(match &ic.collate {
                                        Some(_) => collation(&ic.collate)?,
                                        None => t.columns[k].coll,
                                    });
                                }
                                None if n.eq_ignore_ascii_case("rowid") || n.eq_ignore_ascii_case("oid") || n.eq_ignore_ascii_case("_rowid_") => {
                                    idx_cols.push(None);
                                    colls.push(collation(&ic.collate)?);
                                }
                                None => return Err(SqlError::new(format!("no such column: {}", n))),
                            }
                        }
                        None => {
                            idx_cols.push(None);
                            colls.push(collation(&ic.collate)?);
                        }
                    }
                    desc.push(ic.desc);
                }
                let index = Index {
                    name,
                    cols: idx_cols,
                    colls,
                    desc,
                    unique,
                    partial: where_.is_some(),
                    root,
                    origin: "c",
                    row_est: None,
                    sz_est: None,
                    primary: false,
                };
                t.indexes.insert(0, index);
            }
            Stmt::CreateView { name, cols, sel, .. } => {
                if self.exists(&name) {
                    return Err(SqlError::new(format!("view {} already exists", name)));
                }
                self.views.push(View { name, cols, sel });
            }
            Stmt::CreateOther { kind, name, .. } => {
                if kind == "VIRTUAL" {
                    let mut t = Table {
                        name: name.clone(),
                        columns: Vec::new(),
                        root: 0,
                        rowid_alias: None,
                        without_rowid: None,
                        indexes: Vec::new(),
                        pk: Vec::new(),
                        virtual_table: true,
                        generated: false,
                        is_master: false,
                        n_row: 200,
                    };
                    t.name = name;
                    self.tables.push(t);
                } else {
                    self.triggers.push(name);
                }
            }
            _ => return Err(SqlError::new("near \"\": syntax error".into())),
        }
        Ok(())
    }

    pub fn table(&self, name: &str) -> Option<&Table> {
        self.tables.iter().find(|t| t.name.eq_ignore_ascii_case(name))
    }

    pub fn view(&self, name: &str) -> Option<&View> {
        self.views.iter().find(|v| v.name.eq_ignore_ascii_case(name))
    }
}

/// The values of all rows of a table with the columns in declared order, followed by the rowid
/// (or NULL for a table without rowid). `visit` returns false to stop.
pub fn scan(db: &Db, table: &Table, defaults: &[Val], visit: &mut dyn FnMut(Vec<Val>) -> Result<bool, SqlError>) -> Result<bool, SqlError> {
    let n = table.columns.len();
    db.walk(
        table.root,
        &mut |rowid, payload| {
            let stored = db.record(&payload)?;
            let mut row: Vec<Val> = Vec::with_capacity(n + 1);
            match &table.without_rowid {
                None => {
                    for k in 0..n {
                        let value = if Some(k) == table.rowid_alias {
                            match stored.get(k) {
                                Some(Val::Null) | None => Val::Int(rowid.unwrap_or(0)),
                                Some(v) => v.clone(),
                            }
                        } else {
                            stored.get(k).cloned().unwrap_or_else(|| defaults[k].clone())
                        };
                        row.push(value);
                    }
                    row.push(Val::Int(rowid.unwrap_or(0)));
                }
                Some(pk) => {
                    let mut order: Vec<usize> = pk.clone();
                    order.extend((0..n).filter(|k| !pk.contains(k)));
                    row = vec![Val::Null; n];
                    for (slot, &column) in order.iter().enumerate() {
                        row[column] = stored.get(slot).cloned().unwrap_or_else(|| defaults[column].clone());
                    }
                    row.push(Val::Null);
                }
            }
            for (k, column) in table.columns.iter().enumerate() {
                if column.affinity == Affinity::Real {
                    if let Val::Int(i) = row[k] {
                        row[k] = Val::Real(i as f64);
                    }
                }
            }
            visit(row)
        },
        0,
    )
}
