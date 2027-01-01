//! A parser for the SQL dialect of SQLite: expressions, SELECT and the statements that the unit
//! understands. Errors follow the messages of SQLite (`near "X": syntax error`, `incomplete
//! input`).

#![allow(dead_code)]

use super::lex::{Tok, T};
use super::value::Val;
use super::SqlError;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum BinOp {
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Is,
    IsNot,
    BitAnd,
    BitOr,
    Shl,
    Shr,
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Concat,
    Ptr,
    Ptr2,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum UnOp {
    Neg,
    Plus,
    BitNot,
    Not,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum LikeOp {
    Like,
    Glob,
    Regexp,
    Match,
}

#[derive(Clone, Debug)]
pub enum Expr {
    Lit(Val),
    Var,
    /// A column reference: optional schema, optional table, name, and whether the name was in
    /// double quotes (then it may be a string).
    Col(Option<String>, Option<String>, String, bool),
    Unary(UnOp, Box<Expr>),
    Binary(BinOp, Box<Expr>, Box<Expr>),
    Like {
        not: bool,
        op: LikeOp,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
        escape: Option<Box<Expr>>,
    },
    Between {
        not: bool,
        e: Box<Expr>,
        lo: Box<Expr>,
        hi: Box<Expr>,
    },
    InList {
        not: bool,
        e: Box<Expr>,
        list: Vec<Expr>,
    },
    InSelect {
        not: bool,
        e: Box<Expr>,
        sel: Box<Select>,
    },
    InTable {
        not: bool,
        e: Box<Expr>,
        table: String,
    },
    IsNull(Box<Expr>),
    NotNull(Box<Expr>),
    Case {
        base: Option<Box<Expr>>,
        whens: Vec<(Expr, Expr)>,
        default: Option<Box<Expr>>,
    },
    Cast(Box<Expr>, String),
    Func {
        name: String,
        distinct: bool,
        args: Vec<Expr>,
        star: bool,
        filter: Option<Box<Expr>>,
        over: bool,
    },
    Collate(Box<Expr>, String),
    Exists(Box<Select>),
    Subquery(Box<Select>),
    Vector(Vec<Expr>),
    /// CURRENT_TIME, CURRENT_DATE, CURRENT_TIMESTAMP
    CurrentTime(String),
    Raise,
}

#[derive(Clone, Debug)]
pub enum ResultCol {
    /// `*`
    Star,
    /// `table.*`
    TableStar(String),
    /// An expression, its alias, and the text of the expression.
    Expr(Expr, Option<String>, String),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum JoinKind {
    Inner,
    Left,
    Right,
    Full,
    Cross,
}

#[derive(Clone, Debug)]
pub enum FromItem {
    Table {
        schema: Option<String>,
        name: String,
        alias: Option<String>,
        indexed: Option<Option<String>>,
    },
    Subquery {
        sel: Box<Select>,
        alias: Option<String>,
    },
    Func {
        name: String,
        args: Vec<Expr>,
        alias: Option<String>,
    },
    /// A parenthesized join.
    Nested {
        from: Box<From>,
        alias: Option<String>,
    },
}

#[derive(Clone, Debug)]
pub struct Join {
    pub natural: bool,
    pub kind: JoinKind,
    /// whether the join operator was a comma
    pub comma: bool,
    pub item: FromItem,
    pub on: Option<Expr>,
    pub using: Option<Vec<String>>,
}

#[derive(Clone, Debug)]
pub struct From {
    pub first: FromItem,
    pub joins: Vec<Join>,
}

#[derive(Clone, Debug)]
pub struct Core {
    pub distinct: bool,
    pub cols: Vec<ResultCol>,
    pub from: Option<From>,
    pub where_: Option<Expr>,
    pub group: Vec<Expr>,
    pub having: Option<Expr>,
    /// `VALUES (...), (...)` instead of a SELECT
    pub values: Option<Vec<Vec<Expr>>>,
    pub window: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum CompoundOp {
    UnionAll,
    Union,
    Intersect,
    Except,
}

#[derive(Clone, Debug)]
pub struct OrderTerm {
    pub e: Expr,
    pub desc: bool,
    /// Some(true) for NULLS FIRST, Some(false) for NULLS LAST
    pub nulls_first: Option<bool>,
}

#[derive(Clone, Debug)]
pub struct Cte {
    pub name: String,
    pub cols: Option<Vec<String>>,
    pub sel: Select,
}

#[derive(Clone, Debug)]
pub struct Select {
    pub with: Vec<Cte>,
    pub recursive: bool,
    pub first: Core,
    pub compound: Vec<(CompoundOp, Core)>,
    pub order: Vec<OrderTerm>,
    pub limit: Option<Expr>,
    pub offset: Option<Expr>,
}

#[derive(Clone, Debug)]
pub enum Stmt {
    Select(Select),
    Pragma { schema: Option<String>, name: String, arg: Option<PragmaArg> },
    Delete { table: String, schema: Option<String>, where_: Option<Expr>, returning: bool },
    Update { table: String, schema: Option<String>, sets: Vec<(Vec<String>, Expr)>, from: Option<From>, where_: Option<Expr>, returning: bool },
    Insert { table: String, schema: Option<String>, cols: Option<Vec<String>>, source: InsertSource, returning: bool },
    CreateTable { name: String, temp: bool, if_not_exists: bool, def: Option<TableDef>, as_select: Option<Select> },
    CreateIndex { name: String, table: String, if_not_exists: bool, cols: Vec<IndexCol>, unique: bool, where_: Option<Expr> },
    CreateView { name: String, if_not_exists: bool, cols: Option<Vec<String>>, sel: Select, temp: bool },
    CreateOther { kind: String, name: String, if_not_exists: bool },
    Drop { kind: String, name: String, if_exists: bool },
    Begin,
    Commit,
    Rollback,
    Explain,
    Other(String),
    Empty,
}

#[derive(Clone, Debug)]
pub enum PragmaArg {
    Assign(PragmaValue),
    Call(PragmaValue),
}

#[derive(Clone, Debug)]
pub enum PragmaValue {
    Name(String),
    Str(Vec<u8>),
    Num(Val),
}

#[derive(Clone, Debug)]
pub enum InsertSource {
    Values(Vec<Vec<Expr>>),
    Select(Box<Select>),
    Default,
}

#[derive(Clone, Debug)]
pub struct ColumnDef {
    pub name: String,
    pub type_name: String,
    pub primary: bool,
    pub primary_desc: bool,
    pub autoincrement: bool,
    pub unique: bool,
    pub notnull: bool,
    pub default: Option<Expr>,
    /// the text of the default value as SQLite stores it for PRAGMA table_info
    pub default_text: Option<String>,
    pub collate: Option<String>,
    pub generated: Option<(Expr, bool)>,
    pub hidden: bool,
}

#[derive(Clone, Debug)]
pub struct IndexCol {
    pub name: Option<String>,
    pub expr: Option<Expr>,
    pub collate: Option<String>,
    pub desc: bool,
}

#[derive(Clone, Debug)]
pub struct TableDef {
    pub columns: Vec<ColumnDef>,
    /// PRIMARY KEY table constraint
    pub primary: Option<Vec<IndexCol>>,
    /// UNIQUE table constraints and column constraints in the order of appearance
    pub uniques: Vec<Vec<IndexCol>>,
    /// The order in which the automatic indexes are created: true for the primary key.
    pub auto_order: Vec<AutoIndex>,
    pub without_rowid: bool,
    pub strict: bool,
}

#[derive(Clone, Debug)]
pub enum AutoIndex {
    Primary,
    Unique(usize),
}

/// Keywords that cannot be used as identifiers in an expression.
const RESERVED: &[&str] = &[
    "ADD",
    "ALL",
    "ALTER",
    "AND",
    "AS",
    "AUTOINCREMENT",
    "BETWEEN",
    "CASE",
    "CHECK",
    "COLLATE",
    "COMMIT",
    "CONSTRAINT",
    "CREATE",
    "CROSS",
    "CURRENT_DATE",
    "CURRENT_TIME",
    "CURRENT_TIMESTAMP",
    "DEFAULT",
    "DEFERRABLE",
    "DELETE",
    "DISTINCT",
    "DROP",
    "ELSE",
    "ESCAPE",
    "EXCEPT",
    "EXISTS",
    "FOREIGN",
    "FROM",
    "FULL",
    "GROUP",
    "HAVING",
    "IN",
    "INDEX",
    "INDEXED",
    "INNER",
    "INSERT",
    "INTERSECT",
    "INTO",
    "IS",
    "ISNULL",
    "JOIN",
    "LEFT",
    "LIMIT",
    "NATURAL",
    "NOT",
    "NOTNULL",
    "NULL",
    "ON",
    "OR",
    "ORDER",
    "OUTER",
    "PRIMARY",
    "REFERENCES",
    "RETURNING",
    "RIGHT",
    "ROLLBACK",
    "SELECT",
    "SET",
    "TABLE",
    "THEN",
    "TO",
    "TRANSACTION",
    "UNION",
    "UNIQUE",
    "UPDATE",
    "USING",
    "VALUES",
    "WHEN",
    "WHERE",
    "WINDOW",
];

pub fn is_reserved(word: &str) -> bool {
    RESERVED.iter().any(|k| k.eq_ignore_ascii_case(word))
}

pub struct Parser<'a> {
    pub sql: &'a str,
    pub toks: Vec<Tok>,
    pub pos: usize,
    /// the number of parameters that the statement uses
    pub vars: u32,
    named: Vec<String>,
}

type R<T> = Result<T, SqlError>;

impl<'a> Parser<'a> {
    pub fn new(sql: &'a str, toks: Vec<Tok>) -> Parser<'a> {
        Parser { sql, toks, pos: 0, vars: 0, named: Vec::new() }
    }

    fn peek(&self) -> &T {
        &self.toks[self.pos].t
    }

    fn peek_at(&self, k: usize) -> &T {
        &self.toks[(self.pos + k).min(self.toks.len() - 1)].t
    }

    fn advance(&mut self) -> Tok {
        let t = self.toks[self.pos].clone();
        if self.pos < self.toks.len() - 1 {
            self.pos += 1;
        }
        t
    }

    pub fn is_op_pub(&self, op: &str) -> bool {
        self.is_op(op)
    }

    pub fn skip_one(&mut self) {
        self.advance();
    }

    pub fn error(&self) -> SqlError {
        let tok = &self.toks[self.pos];
        if let T::Illegal(msg) = &tok.t {
            return SqlError::new(msg.clone());
        }
        if tok.t == T::Eof {
            SqlError::new("incomplete input".into())
        } else {
            SqlError::new(format!("near \"{}\": syntax error", &self.sql[tok.start..tok.end]))
        }
    }

    pub fn is_kw(&self, kw: &str) -> bool {
        matches!(self.peek(), T::Id(s) if s.eq_ignore_ascii_case(kw))
    }

    fn is_kw_at(&self, k: usize, kw: &str) -> bool {
        matches!(self.peek_at(k), T::Id(s) if s.eq_ignore_ascii_case(kw))
    }

    fn eat_kw(&mut self, kw: &str) -> bool {
        if self.is_kw(kw) {
            self.advance();
            true
        } else {
            false
        }
    }

    fn expect_kw(&mut self, kw: &str) -> R<()> {
        if self.eat_kw(kw) {
            Ok(())
        } else {
            Err(self.error())
        }
    }

    fn is_op(&self, op: &str) -> bool {
        matches!(self.peek(), T::Op(o) if *o == op)
    }

    fn eat_op(&mut self, op: &str) -> bool {
        if self.is_op(op) {
            self.advance();
            true
        } else {
            false
        }
    }

    fn expect_op(&mut self, op: &str) -> R<()> {
        if self.eat_op(op) {
            Ok(())
        } else {
            Err(self.error())
        }
    }

    pub fn at_end(&self) -> bool {
        matches!(self.peek(), T::Eof)
    }

    /// A name (`nm` in the grammar): an identifier, a quoted identifier, or a string.
    fn name(&mut self) -> R<String> {
        match self.peek().clone() {
            T::Id(s)
                if !is_reserved(&s) || ["CROSS", "FULL", "INNER", "LEFT", "NATURAL", "OUTER", "RIGHT"].iter().any(|k| k.eq_ignore_ascii_case(&s)) =>
            {
                self.advance();
                Ok(s)
            }
            T::QId(s) | T::BId(s) => {
                self.advance();
                Ok(s)
            }
            T::Str(s) => {
                self.advance();
                Ok(String::from_utf8_lossy(&s).into_owned())
            }
            _ => Err(self.error()),
        }
    }

    /// An identifier that is not a string (`id` / `ids`).
    fn ident(&mut self) -> R<String> {
        match self.peek().clone() {
            T::Id(s) if !is_reserved(&s) => {
                self.advance();
                Ok(s)
            }
            T::QId(s) | T::BId(s) => {
                self.advance();
                Ok(s)
            }
            _ => Err(self.error()),
        }
    }

    fn text(&self, from: usize, to: usize) -> String {
        let a = self.toks[from].start;
        let b = if to > from { self.toks[to - 1].end } else { a };
        self.sql[a..b].to_string()
    }

    // -----------------------------------------------------------------------------------------
    // statements
    // -----------------------------------------------------------------------------------------

    pub fn statement(&mut self) -> R<Stmt> {
        if self.at_end() {
            return Ok(Stmt::Empty);
        }
        if self.is_op(";") {
            return Ok(Stmt::Empty);
        }
        let stmt = if self.is_kw("SELECT") || self.is_kw("VALUES") || self.is_kw("WITH") {
            let sel = self.select()?;
            if self.is_kw("DELETE") || self.is_kw("UPDATE") || self.is_kw("INSERT") || self.is_kw("REPLACE") {
                return self.statement_with(sel);
            }
            Stmt::Select(sel)
        } else if self.eat_kw("PRAGMA") {
            self.pragma()?
        } else if self.eat_kw("DELETE") {
            self.delete()?
        } else if self.eat_kw("UPDATE") {
            self.update()?
        } else if self.is_kw("INSERT") || self.is_kw("REPLACE") {
            self.insert()?
        } else if self.eat_kw("CREATE") {
            self.create()?
        } else if self.eat_kw("DROP") {
            let kind = match self.peek() {
                T::Id(s) if ["TABLE", "INDEX", "VIEW", "TRIGGER"].iter().any(|k| k.eq_ignore_ascii_case(s)) => s.to_ascii_uppercase(),
                _ => return Err(self.error()),
            };
            self.advance();
            let if_exists = if self.eat_kw("IF") {
                self.expect_kw("EXISTS")?;
                true
            } else {
                false
            };
            let mut name = self.name()?;
            if self.eat_op(".") {
                name = self.name()?;
            }
            Stmt::Drop { kind, name, if_exists }
        } else if self.eat_kw("BEGIN") {
            let _ = self.eat_kw("DEFERRED") || self.eat_kw("IMMEDIATE") || self.eat_kw("EXCLUSIVE");
            let _ = self.eat_kw("TRANSACTION");
            Stmt::Begin
        } else if self.eat_kw("COMMIT") || self.eat_kw("END") {
            let _ = self.eat_kw("TRANSACTION");
            Stmt::Commit
        } else if self.eat_kw("ROLLBACK") {
            let _ = self.eat_kw("TRANSACTION");
            if self.eat_kw("TO") {
                return Ok(Stmt::Other("ROLLBACK TO".into()));
            }
            Stmt::Rollback
        } else if self.eat_kw("EXPLAIN") {
            Stmt::Explain
        } else {
            match self.peek().clone() {
                T::Id(s)
                    if ["ALTER", "ANALYZE", "ATTACH", "DETACH", "VACUUM", "REINDEX", "SAVEPOINT", "RELEASE"]
                        .iter()
                        .any(|k| k.eq_ignore_ascii_case(&s)) =>
                {
                    return Ok(Stmt::Other(s.to_ascii_uppercase()));
                }
                _ => return Err(self.error()),
            }
        };
        Ok(stmt)
    }

    fn statement_with(&mut self, _sel: Select) -> R<Stmt> {
        Ok(Stmt::Other("WITH".into()))
    }

    /// After a statement: an optional semicolon. Returns the byte offset where the rest begins.
    pub fn finish(&mut self) -> R<usize> {
        if self.eat_op(";") {
            return Ok(self.toks[self.pos].start.min(self.sql.len()));
        }
        if self.at_end() {
            return Ok(self.sql.len());
        }
        Err(self.error())
    }

    fn pragma(&mut self) -> R<Stmt> {
        let mut schema = None;
        let mut name = self.name()?;
        if self.eat_op(".") {
            schema = Some(name);
            name = self.name()?;
        }
        let value = |p: &mut Parser| -> R<PragmaValue> {
            let negative = if p.eat_op("-") {
                true
            } else {
                p.eat_op("+");
                false
            };
            match p.peek().clone() {
                T::Num(n) => {
                    p.advance();
                    let v = super::expr::number_literal(&n);
                    Ok(PragmaValue::Num(if negative {
                        match v {
                            Val::Int(i) => Val::Int(i.wrapping_neg()),
                            Val::Real(r) => Val::Real(-r),
                            other => other,
                        }
                    } else {
                        v
                    }))
                }
                T::Str(s) if !negative => {
                    p.advance();
                    Ok(PragmaValue::Str(s))
                }
                T::Id(s) | T::QId(s) | T::BId(s) if !negative => {
                    p.advance();
                    Ok(PragmaValue::Name(s))
                }
                _ => Err(p.error()),
            }
        };
        let arg = if self.eat_op("=") {
            Some(PragmaArg::Assign(value(self)?))
        } else if self.eat_op("(") {
            let v = value(self)?;
            self.expect_op(")")?;
            Some(PragmaArg::Call(v))
        } else {
            None
        };
        Ok(Stmt::Pragma { schema, name, arg })
    }

    fn qualified_table(&mut self) -> R<(Option<String>, String)> {
        let mut schema = None;
        let mut name = self.name()?;
        if self.eat_op(".") {
            schema = Some(name);
            name = self.name()?;
        }
        Ok((schema, name))
    }

    fn returning(&mut self) -> R<bool> {
        if self.eat_kw("RETURNING") {
            loop {
                if self.eat_op("*") {
                } else {
                    self.expr()?;
                    if self.eat_kw("AS") {
                        self.name()?;
                    } else if matches!(self.peek(), T::Id(s) if !is_reserved(s)) || matches!(self.peek(), T::QId(_) | T::Str(_)) {
                        self.advance();
                    }
                }
                if !self.eat_op(",") {
                    break;
                }
            }
            return Ok(true);
        }
        Ok(false)
    }

    fn delete(&mut self) -> R<Stmt> {
        self.expect_kw("FROM")?;
        let (schema, table) = self.qualified_table()?;
        if self.eat_kw("AS") {
            self.name()?;
        }
        if self.eat_kw("INDEXED") {
            self.expect_kw("BY")?;
            self.name()?;
        } else if self.is_kw("NOT") && self.is_kw_at(1, "INDEXED") {
            self.advance();
            self.advance();
        }
        let where_ = if self.eat_kw("WHERE") { Some(self.expr()?) } else { None };
        let returning = self.returning()?;
        Ok(Stmt::Delete { table, schema, where_, returning })
    }

    fn update(&mut self) -> R<Stmt> {
        if self.eat_kw("OR") {
            self.name()?;
        }
        let (schema, table) = self.qualified_table()?;
        if self.eat_kw("AS") {
            self.name()?;
        }
        self.expect_kw("SET")?;
        let mut sets = Vec::new();
        loop {
            let names = if self.eat_op("(") {
                let mut names = vec![self.name()?];
                while self.eat_op(",") {
                    names.push(self.name()?);
                }
                self.expect_op(")")?;
                names
            } else {
                vec![self.name()?]
            };
            self.expect_op("=")?;
            let e = self.expr()?;
            sets.push((names, e));
            if !self.eat_op(",") {
                break;
            }
        }
        let from = if self.eat_kw("FROM") { Some(self.from()?) } else { None };
        let where_ = if self.eat_kw("WHERE") { Some(self.expr()?) } else { None };
        let returning = self.returning()?;
        Ok(Stmt::Update { table, schema, sets, from, where_, returning })
    }

    fn insert(&mut self) -> R<Stmt> {
        if self.eat_kw("REPLACE") {
        } else {
            self.expect_kw("INSERT")?;
            if self.eat_kw("OR") {
                self.name()?;
            }
        }
        self.expect_kw("INTO")?;
        let (schema, table) = self.qualified_table()?;
        if self.eat_kw("AS") {
            self.name()?;
        }
        let cols = if self.eat_op("(") {
            let mut names = vec![self.name()?];
            while self.eat_op(",") {
                names.push(self.name()?);
            }
            self.expect_op(")")?;
            Some(names)
        } else {
            None
        };
        let source = if self.eat_kw("DEFAULT") {
            self.expect_kw("VALUES")?;
            InsertSource::Default
        } else if self.is_kw("VALUES") && !self.is_compound_after_values() {
            self.advance();
            let mut rows = Vec::new();
            loop {
                self.expect_op("(")?;
                let mut row = vec![self.expr()?];
                while self.eat_op(",") {
                    row.push(self.expr()?);
                }
                self.expect_op(")")?;
                rows.push(row);
                if !self.eat_op(",") {
                    break;
                }
            }
            InsertSource::Values(rows)
        } else {
            InsertSource::Select(Box::new(self.select()?))
        };
        if self.eat_kw("ON") {
            // upsert clauses are accepted and ignored
            while !self.at_end() && !self.is_op(";") && !self.is_kw("RETURNING") {
                self.advance();
            }
        }
        let returning = self.returning()?;
        Ok(Stmt::Insert { table, schema, cols, source, returning })
    }

    fn is_compound_after_values(&self) -> bool {
        false
    }

    fn create(&mut self) -> R<Stmt> {
        let temp = self.eat_kw("TEMP") || self.eat_kw("TEMPORARY");
        let unique = self.eat_kw("UNIQUE");
        let if_not_exists = |p: &mut Parser| -> R<bool> {
            if p.eat_kw("IF") {
                p.expect_kw("NOT")?;
                p.expect_kw("EXISTS")?;
                Ok(true)
            } else {
                Ok(false)
            }
        };
        if self.eat_kw("TABLE") {
            let ine = if_not_exists(self)?;
            let (_, name) = self.qualified_table()?;
            if self.eat_kw("AS") {
                let sel = self.select()?;
                return Ok(Stmt::CreateTable { name, temp, if_not_exists: ine, def: None, as_select: Some(sel) });
            }
            let def = self.table_def()?;
            return Ok(Stmt::CreateTable { name, temp, if_not_exists: ine, def: Some(def), as_select: None });
        }
        if self.eat_kw("INDEX") {
            let ine = if_not_exists(self)?;
            let (_, name) = self.qualified_table()?;
            self.expect_kw("ON")?;
            let table = self.name()?;
            self.expect_op("(")?;
            let cols = self.index_cols()?;
            let where_ = if self.eat_kw("WHERE") { Some(self.expr()?) } else { None };
            return Ok(Stmt::CreateIndex { name, table, if_not_exists: ine, cols, unique, where_ });
        }
        if unique {
            return Err(self.error());
        }
        if self.eat_kw("VIEW") {
            let ine = if_not_exists(self)?;
            let (_, name) = self.qualified_table()?;
            let cols = if self.eat_op("(") {
                let mut names = vec![self.name()?];
                while self.eat_op(",") {
                    names.push(self.name()?);
                }
                self.expect_op(")")?;
                Some(names)
            } else {
                None
            };
            self.expect_kw("AS")?;
            let sel = self.select()?;
            return Ok(Stmt::CreateView { name, if_not_exists: ine, cols, sel, temp });
        }
        if self.eat_kw("VIRTUAL") {
            self.expect_kw("TABLE")?;
            let ine = if_not_exists(self)?;
            let (_, name) = self.qualified_table()?;
            while !self.at_end() && !self.is_op(";") {
                self.advance();
            }
            return Ok(Stmt::CreateOther { kind: "VIRTUAL".into(), name, if_not_exists: ine });
        }
        if self.eat_kw("TRIGGER") {
            let ine = if_not_exists(self)?;
            let (_, name) = self.qualified_table()?;
            // skip to the END of the trigger body
            while !self.at_end() && !self.is_kw("END") {
                self.advance();
            }
            self.expect_kw("END")?;
            return Ok(Stmt::CreateOther { kind: "TRIGGER".into(), name, if_not_exists: ine });
        }
        Err(self.error())
    }

    /// The columns of an index, after the opening parenthesis.
    fn index_cols(&mut self) -> R<Vec<IndexCol>> {
        let mut cols = Vec::new();
        loop {
            let e = self.expr()?;
            let (name, expr, mut collate) = match e {
                Expr::Col(None, None, n, _) => (Some(n), None, None),
                Expr::Lit(Val::Text(s)) => (Some(String::from_utf8_lossy(&s).into_owned()), None, None),
                Expr::Collate(inner, c) => match *inner {
                    Expr::Col(None, None, n, _) => (Some(n), None, Some(c)),
                    other => (None, Some(Expr::Collate(Box::new(other), c.clone())), None),
                },
                other => (None, Some(other), None),
            };
            if self.eat_kw("COLLATE") {
                collate = Some(self.name()?);
            }
            let desc = if self.eat_kw("DESC") {
                true
            } else {
                self.eat_kw("ASC");
                false
            };
            cols.push(IndexCol { name, expr, collate, desc });
            if self.eat_op(",") {
                continue;
            }
            self.expect_op(")")?;
            return Ok(cols);
        }
    }

    /// The column definitions and constraints of CREATE TABLE, starting at the parenthesis.
    pub fn table_def(&mut self) -> R<TableDef> {
        self.expect_op("(")?;
        let mut def =
            TableDef { columns: Vec::new(), primary: None, uniques: Vec::new(), auto_order: Vec::new(), without_rowid: false, strict: false };
        let mut constraints = false;
        loop {
            let table_constraint = self.is_kw("CONSTRAINT")
                || (self.is_kw("PRIMARY") && self.is_kw_at(1, "KEY"))
                || (self.is_kw("UNIQUE") && matches!(self.peek_at(1), T::Op("(")))
                || (self.is_kw("CHECK") && matches!(self.peek_at(1), T::Op("(")))
                || (self.is_kw("FOREIGN") && self.is_kw_at(1, "KEY"));
            if table_constraint || constraints {
                constraints = true;
                self.table_constraint(&mut def)?;
            } else {
                self.column_def(&mut def)?;
            }
            if self.eat_op(",") {
                continue;
            }
            self.expect_op(")")?;
            break;
        }
        loop {
            if self.eat_kw("WITHOUT") {
                match self.peek() {
                    T::Id(s) if s.eq_ignore_ascii_case("ROWID") => {
                        self.advance();
                        def.without_rowid = true;
                    }
                    _ => {
                        let tok = &self.toks[self.pos];
                        return Err(SqlError::new(format!("unknown table option: {}", &self.sql[tok.start..tok.end])));
                    }
                }
            } else if self.eat_kw("STRICT") {
                def.strict = true;
            } else {
                break;
            }
            if !self.eat_op(",") {
                break;
            }
        }
        Ok(def)
    }

    fn table_constraint(&mut self, def: &mut TableDef) -> R<()> {
        if self.eat_kw("CONSTRAINT") {
            self.name()?;
        }
        if self.eat_kw("PRIMARY") {
            self.expect_kw("KEY")?;
            self.expect_op("(")?;
            let cols = self.index_cols()?;
            self.conflict_clause()?;
            if self.eat_kw("AUTOINCREMENT") {}
            def.primary = Some(cols);
            def.auto_order.push(AutoIndex::Primary);
        } else if self.eat_kw("UNIQUE") {
            self.expect_op("(")?;
            let cols = self.index_cols()?;
            self.conflict_clause()?;
            def.uniques.push(cols);
            def.auto_order.push(AutoIndex::Unique(def.uniques.len() - 1));
        } else if self.eat_kw("CHECK") {
            self.expect_op("(")?;
            self.expr()?;
            self.expect_op(")")?;
        } else if self.eat_kw("FOREIGN") {
            self.expect_kw("KEY")?;
            self.expect_op("(")?;
            self.name()?;
            while self.eat_op(",") {
                self.name()?;
            }
            self.expect_op(")")?;
            self.references()?;
        } else {
            return Err(self.error());
        }
        Ok(())
    }

    fn conflict_clause(&mut self) -> R<()> {
        if self.eat_kw("ON") {
            self.expect_kw("CONFLICT")?;
            self.name()?;
        }
        Ok(())
    }

    fn references(&mut self) -> R<()> {
        self.expect_kw("REFERENCES")?;
        self.name()?;
        if self.eat_op("(") {
            self.name()?;
            while self.eat_op(",") {
                self.name()?;
            }
            self.expect_op(")")?;
        }
        loop {
            if self.eat_kw("ON") {
                self.advance();
                if self.eat_kw("SET") {
                    self.advance();
                } else if self.eat_kw("NO") {
                    self.advance();
                } else {
                    self.advance();
                }
            } else if self.eat_kw("MATCH") {
                self.name()?;
            } else if self.is_kw("NOT") && self.is_kw_at(1, "DEFERRABLE") {
                self.advance();
                self.advance();
                if self.eat_kw("INITIALLY") {
                    self.advance();
                }
            } else if self.eat_kw("DEFERRABLE") {
                if self.eat_kw("INITIALLY") {
                    self.advance();
                }
            } else {
                break;
            }
        }
        Ok(())
    }

    fn column_def(&mut self, def: &mut TableDef) -> R<()> {
        let name = self.name()?;
        // the type name: identifiers and an optional parenthesized size
        let type_start = self.pos;
        let mut type_end = self.pos;
        loop {
            match self.peek() {
                T::Id(s) if !is_reserved(s) && !(s.eq_ignore_ascii_case("GENERATED") && self.is_kw_at(1, "ALWAYS")) => {}
                T::QId(_) | T::BId(_) | T::Str(_) => {}
                _ => break,
            }
            self.advance();
            type_end = self.pos;
        }
        if type_end > type_start && self.eat_op("(") {
            let mut depth = 1;
            while depth > 0 {
                if self.at_end() {
                    return Err(self.error());
                }
                if self.is_op("(") {
                    depth += 1;
                } else if self.is_op(")") {
                    depth -= 1;
                }
                self.advance();
            }
            type_end = self.pos;
        }
        let type_name = if type_end > type_start { self.type_text(type_start, type_end) } else { String::new() };
        let mut col = ColumnDef {
            name,
            type_name,
            primary: false,
            primary_desc: false,
            autoincrement: false,
            unique: false,
            notnull: false,
            default: None,
            default_text: None,
            collate: None,
            generated: None,
            hidden: false,
        };
        loop {
            if self.eat_kw("CONSTRAINT") {
                self.name()?;
                continue;
            }
            if self.eat_kw("PRIMARY") {
                self.expect_kw("KEY")?;
                col.primary = true;
                if self.eat_kw("DESC") {
                    col.primary_desc = true;
                } else {
                    self.eat_kw("ASC");
                }
                self.conflict_clause()?;
                if self.eat_kw("AUTOINCREMENT") {
                    col.autoincrement = true;
                }
                def.auto_order.push(AutoIndex::Primary);
                def.primary = Some(vec![IndexCol { name: Some(col.name.clone()), expr: None, collate: None, desc: col.primary_desc }]);
            } else if self.eat_kw("NOT") {
                self.expect_kw("NULL")?;
                col.notnull = true;
                self.conflict_clause()?;
            } else if self.eat_kw("NULL") {
                self.conflict_clause()?;
            } else if self.eat_kw("UNIQUE") {
                self.conflict_clause()?;
                col.unique = true;
                def.uniques.push(vec![IndexCol { name: Some(col.name.clone()), expr: None, collate: None, desc: false }]);
                def.auto_order.push(AutoIndex::Unique(def.uniques.len() - 1));
            } else if self.eat_kw("CHECK") {
                self.expect_op("(")?;
                self.expr()?;
                self.expect_op(")")?;
            } else if self.eat_kw("DEFAULT") {
                let start = self.pos;
                let e = if self.is_op("(") {
                    self.advance();
                    let e = self.expr()?;
                    self.expect_op(")")?;
                    e
                } else if self.is_op("-") || self.is_op("+") {
                    let neg = self.is_op("-");
                    self.advance();
                    let e = self.primary()?;
                    if neg {
                        Expr::Unary(UnOp::Neg, Box::new(e))
                    } else {
                        e
                    }
                } else {
                    match self.peek().clone() {
                        T::Id(s) if !is_reserved(&s) || s.eq_ignore_ascii_case("NULL") || s.to_ascii_uppercase().starts_with("CURRENT_") => {
                            self.advance();
                            if s.eq_ignore_ascii_case("NULL") {
                                Expr::Lit(Val::Null)
                            } else if s.to_ascii_uppercase().starts_with("CURRENT_") {
                                Expr::CurrentTime(s.to_ascii_uppercase())
                            } else {
                                // an identifier as a default is a string
                                Expr::Lit(Val::text(&s))
                            }
                        }
                        _ => self.primary()?,
                    }
                };
                col.default_text = Some(self.text(start, self.pos));
                col.default = Some(e);
            } else if self.eat_kw("COLLATE") {
                col.collate = Some(self.name()?);
            } else if self.is_kw("REFERENCES") {
                self.references()?;
            } else if self.eat_kw("GENERATED") {
                self.expect_kw("ALWAYS")?;
                self.expect_kw("AS")?;
                col.generated = Some(self.generated()?);
            } else if self.eat_kw("AS") {
                col.generated = Some(self.generated()?);
            } else {
                break;
            }
        }
        def.columns.push(col);
        Ok(())
    }

    fn generated(&mut self) -> R<(Expr, bool)> {
        self.expect_op("(")?;
        let e = self.expr()?;
        self.expect_op(")")?;
        let stored = if self.eat_kw("STORED") {
            true
        } else {
            self.eat_kw("VIRTUAL");
            false
        };
        Ok((e, stored))
    }

    /// The text of a type name as SQLite keeps it: the tokens joined by single spaces, except
    /// inside the parentheses, which are copied.
    fn type_text(&self, from: usize, to: usize) -> String {
        let a = self.toks[from].start;
        let b = self.toks[to - 1].end;
        let raw = &self.sql[a..b];
        // SQLite keeps the original text of the type, from the first to the last token
        raw.to_string()
    }

    // -----------------------------------------------------------------------------------------
    // SELECT
    // -----------------------------------------------------------------------------------------

    pub fn select(&mut self) -> R<Select> {
        let mut with = Vec::new();
        let mut recursive = false;
        if self.eat_kw("WITH") {
            recursive = self.eat_kw("RECURSIVE");
            loop {
                let name = self.name()?;
                let cols = if self.eat_op("(") {
                    let mut names = vec![self.name()?];
                    while self.eat_op(",") {
                        names.push(self.name()?);
                    }
                    self.expect_op(")")?;
                    Some(names)
                } else {
                    None
                };
                self.expect_kw("AS")?;
                if self.eat_kw("NOT") {
                    self.expect_kw("MATERIALIZED")?;
                } else {
                    self.eat_kw("MATERIALIZED");
                }
                self.expect_op("(")?;
                let sel = self.select()?;
                self.expect_op(")")?;
                with.push(Cte { name, cols, sel });
                if !self.eat_op(",") {
                    break;
                }
            }
        }
        let first = self.core()?;
        let mut compound = Vec::new();
        loop {
            let op = if self.is_kw("UNION") {
                self.advance();
                if self.eat_kw("ALL") {
                    CompoundOp::UnionAll
                } else {
                    CompoundOp::Union
                }
            } else if self.eat_kw("INTERSECT") {
                CompoundOp::Intersect
            } else if self.eat_kw("EXCEPT") {
                CompoundOp::Except
            } else {
                break;
            };
            compound.push((op, self.core()?));
        }
        let mut order = Vec::new();
        if self.is_kw("ORDER") {
            self.advance();
            self.expect_kw("BY")?;
            order = self.order_terms()?;
        }
        let mut limit = None;
        let mut offset = None;
        if self.eat_kw("LIMIT") {
            let first = self.expr()?;
            if self.eat_kw("OFFSET") {
                limit = Some(first);
                offset = Some(self.expr()?);
            } else if self.eat_op(",") {
                offset = Some(first);
                limit = Some(self.expr()?);
            } else {
                limit = Some(first);
            }
        }
        Ok(Select { with, recursive, first, compound, order, limit, offset })
    }

    fn order_terms(&mut self) -> R<Vec<OrderTerm>> {
        let mut order = Vec::new();
        loop {
            let e = self.expr()?;
            let desc = if self.eat_kw("DESC") {
                true
            } else {
                self.eat_kw("ASC");
                false
            };
            let nulls_first = if self.eat_kw("NULLS") {
                if self.eat_kw("FIRST") {
                    Some(true)
                } else {
                    self.expect_kw("LAST")?;
                    Some(false)
                }
            } else {
                None
            };
            order.push(OrderTerm { e, desc, nulls_first });
            if !self.eat_op(",") {
                break;
            }
        }
        Ok(order)
    }

    fn core(&mut self) -> R<Core> {
        if self.eat_kw("VALUES") {
            let mut rows = Vec::new();
            loop {
                self.expect_op("(")?;
                let mut row = vec![self.expr()?];
                while self.eat_op(",") {
                    row.push(self.expr()?);
                }
                self.expect_op(")")?;
                rows.push(row);
                if !self.eat_op(",") {
                    break;
                }
            }
            return Ok(Core {
                distinct: false,
                cols: Vec::new(),
                from: None,
                where_: None,
                group: Vec::new(),
                having: None,
                values: Some(rows),
                window: false,
            });
        }
        self.expect_kw("SELECT")?;
        let distinct = if self.eat_kw("DISTINCT") {
            true
        } else {
            self.eat_kw("ALL");
            false
        };
        let mut cols = Vec::new();
        loop {
            if self.eat_op("*") {
                cols.push(ResultCol::Star);
            } else if matches!(self.peek(), T::Id(_) | T::QId(_) | T::BId(_) | T::Str(_))
                && matches!(self.peek_at(1), T::Op("."))
                && matches!(self.peek_at(2), T::Op("*"))
                && !matches!(self.peek(), T::Id(s) if is_reserved(s))
            {
                let name = self.name()?;
                self.advance();
                self.advance();
                cols.push(ResultCol::TableStar(name));
            } else {
                let start = self.pos;
                let e = self.expr()?;
                // the span reaches to the start of the next token, trailing spaces removed
                let a = self.toks[start].start;
                let b = self.toks[self.pos].start;
                let span = self.sql[a..b].trim_end_matches([' ', '\t', '\n', '\x0c', '\r']).to_string();
                let alias = if self.eat_kw("AS") {
                    Some(self.name()?)
                } else {
                    match self.peek().clone() {
                        T::Id(s) if !is_reserved(&s) && !s.eq_ignore_ascii_case("WINDOW") => {
                            self.advance();
                            Some(s)
                        }
                        T::QId(s) | T::BId(s) => {
                            self.advance();
                            Some(s)
                        }
                        T::Str(s) => {
                            self.advance();
                            Some(String::from_utf8_lossy(&s).into_owned())
                        }
                        _ => None,
                    }
                };
                cols.push(ResultCol::Expr(e, alias, span));
            }
            if !self.eat_op(",") {
                break;
            }
        }
        let from = if self.eat_kw("FROM") { Some(self.from()?) } else { None };
        let where_ = if self.eat_kw("WHERE") { Some(self.expr()?) } else { None };
        let mut group = Vec::new();
        let mut having = None;
        if self.is_kw("GROUP") {
            self.advance();
            self.expect_kw("BY")?;
            group.push(self.expr()?);
            while self.eat_op(",") {
                group.push(self.expr()?);
            }
        }
        if self.eat_kw("HAVING") {
            having = Some(self.expr()?);
        }
        let mut window = false;
        if self.is_kw("WINDOW") {
            window = true;
            self.advance();
            loop {
                self.name()?;
                self.expect_kw("AS")?;
                self.skip_parens()?;
                if !self.eat_op(",") {
                    break;
                }
            }
        }
        Ok(Core { distinct, cols, from, where_, group, having, values: None, window })
    }

    fn skip_parens(&mut self) -> R<()> {
        self.expect_op("(")?;
        let mut depth = 1;
        while depth > 0 {
            if self.at_end() {
                return Err(self.error());
            }
            if self.is_op("(") {
                depth += 1;
            } else if self.is_op(")") {
                depth -= 1;
            }
            self.advance();
        }
        Ok(())
    }

    fn alias(&mut self) -> R<Option<String>> {
        if self.eat_kw("AS") {
            return Ok(Some(self.name()?));
        }
        match self.peek().clone() {
            T::Id(s) if !is_reserved(&s) => {
                self.advance();
                Ok(Some(s))
            }
            T::QId(s) | T::BId(s) => {
                self.advance();
                Ok(Some(s))
            }
            T::Str(s) => {
                self.advance();
                Ok(Some(String::from_utf8_lossy(&s).into_owned()))
            }
            _ => Ok(None),
        }
    }

    fn from_item(&mut self) -> R<FromItem> {
        if self.eat_op("(") {
            if self.is_kw("SELECT") || self.is_kw("VALUES") || self.is_kw("WITH") {
                let sel = self.select()?;
                self.expect_op(")")?;
                let alias = self.alias()?;
                return Ok(FromItem::Subquery { sel: Box::new(sel), alias });
            }
            let inner = self.from()?;
            self.expect_op(")")?;
            let alias = self.alias()?;
            return Ok(FromItem::Nested { from: Box::new(inner), alias });
        }
        let mut schema = None;
        let mut name = self.name()?;
        if self.eat_op(".") {
            schema = Some(name);
            name = self.name()?;
        }
        if self.eat_op("(") {
            let mut args = Vec::new();
            if !self.is_op(")") {
                args.push(self.expr()?);
                while self.eat_op(",") {
                    args.push(self.expr()?);
                }
            }
            self.expect_op(")")?;
            let alias = self.alias()?;
            return Ok(FromItem::Func { name, args, alias });
        }
        let alias = self.alias()?;
        let indexed = if self.eat_kw("INDEXED") {
            self.expect_kw("BY")?;
            Some(Some(self.name()?))
        } else if self.is_kw("NOT") && self.is_kw_at(1, "INDEXED") {
            self.advance();
            self.advance();
            Some(None)
        } else {
            None
        };
        Ok(FromItem::Table { schema, name, alias, indexed })
    }

    pub fn from(&mut self) -> R<From> {
        let first = self.from_item()?;
        let mut joins = Vec::new();
        loop {
            let mut natural = false;
            let mut kind = JoinKind::Inner;
            let comma;
            if self.eat_op(",") {
                comma = true;
            } else {
                let start = self.pos;
                let mut words = Vec::new();
                while let T::Id(s) = self.peek().clone() {
                    let u = s.to_ascii_uppercase();
                    if ["NATURAL", "LEFT", "RIGHT", "FULL", "OUTER", "INNER", "CROSS"].contains(&u.as_str()) {
                        words.push(u);
                        self.advance();
                    } else {
                        break;
                    }
                }
                if !self.is_kw("JOIN") {
                    if words.is_empty() {
                        break;
                    }
                    return Err(self.error());
                }
                self.advance();
                comma = false;
                let mut outer = false;
                for w in &words {
                    match w.as_str() {
                        "NATURAL" => natural = true,
                        "LEFT" => kind = JoinKind::Left,
                        "RIGHT" => kind = JoinKind::Right,
                        "FULL" => kind = JoinKind::Full,
                        "OUTER" => outer = true,
                        "CROSS" => kind = JoinKind::Cross,
                        _ => {}
                    }
                }
                if words.len() > 3 || (outer && kind == JoinKind::Inner) {
                    let text = self.text(start, self.pos - 1);
                    return Err(SqlError::new(format!("unknown join type: {}", text)));
                }
            }
            let item = self.from_item()?;
            let mut on = None;
            let mut using = None;
            if self.eat_kw("ON") {
                on = Some(self.expr()?);
            } else if self.eat_kw("USING") {
                self.expect_op("(")?;
                let mut names = vec![self.name()?];
                while self.eat_op(",") {
                    names.push(self.name()?);
                }
                self.expect_op(")")?;
                using = Some(names);
            }
            joins.push(Join { natural, kind, comma, item, on, using });
        }
        Ok(From { first, joins })
    }

    // -----------------------------------------------------------------------------------------
    // expressions
    // -----------------------------------------------------------------------------------------

    pub fn expr(&mut self) -> R<Expr> {
        self.expr_bp(0)
    }

    fn expr_bp(&mut self, min: u8) -> R<Expr> {
        let mut lhs = self.unary()?;
        loop {
            // binding powers: OR 1, AND 2, NOT 3, equality 4, comparison 5, ESCAPE 6, bits 7,
            // additive 8, multiplicative 9, concat 10, COLLATE 11, unary 12
            let (bp, kind) = match self.peek().clone() {
                T::Id(s) => {
                    let u = s.to_ascii_uppercase();
                    match u.as_str() {
                        "OR" => (1, "OR"),
                        "AND" => (2, "AND"),
                        "IS" | "MATCH" | "LIKE" | "GLOB" | "REGEXP" | "BETWEEN" | "IN" | "ISNULL" | "NOTNULL" => (4, "WORD"),
                        "NOT" => {
                            // NOT LIKE, NOT IN, NOT BETWEEN, NOT NULL, ...
                            (4, "NOT")
                        }
                        "COLLATE" => (11, "COLLATE"),
                        _ => break,
                    }
                }
                T::Op(o) => match o {
                    "=" | "==" | "!=" | "<>" => (4, "EQ"),
                    "<" | "<=" | ">" | ">=" => (5, "CMP"),
                    "&" | "|" | "<<" | ">>" => (7, "BIT"),
                    "+" | "-" => (8, "ADD"),
                    "*" | "/" | "%" => (9, "MUL"),
                    "||" | "->" | "->>" => (10, "CAT"),
                    _ => break,
                },
                _ => break,
            };
            if bp < min {
                break;
            }
            match kind {
                "OR" | "AND" => {
                    self.advance();
                    let rhs = self.expr_bp(bp + 1)?;
                    lhs = Expr::Binary(if kind == "OR" { BinOp::Or } else { BinOp::And }, Box::new(lhs), Box::new(rhs));
                }
                "COLLATE" => {
                    self.advance();
                    let name = self.name()?;
                    lhs = Expr::Collate(Box::new(lhs), name);
                }
                "EQ" | "CMP" | "BIT" | "ADD" | "MUL" | "CAT" => {
                    let T::Op(o) = self.advance().t else { unreachable!() };
                    let op = match o {
                        "=" | "==" => BinOp::Eq,
                        "!=" | "<>" => BinOp::Ne,
                        "<" => BinOp::Lt,
                        "<=" => BinOp::Le,
                        ">" => BinOp::Gt,
                        ">=" => BinOp::Ge,
                        "&" => BinOp::BitAnd,
                        "|" => BinOp::BitOr,
                        "<<" => BinOp::Shl,
                        ">>" => BinOp::Shr,
                        "+" => BinOp::Add,
                        "-" => BinOp::Sub,
                        "*" => BinOp::Mul,
                        "/" => BinOp::Div,
                        "%" => BinOp::Rem,
                        "||" => BinOp::Concat,
                        "->" => BinOp::Ptr,
                        _ => BinOp::Ptr2,
                    };
                    let rhs = self.expr_bp(bp + 1)?;
                    lhs = Expr::Binary(op, Box::new(lhs), Box::new(rhs));
                }
                _ => {
                    // the equality level words
                    let not = if self.is_kw("NOT") {
                        // NOT NULL, NOT LIKE, NOT IN, NOT BETWEEN, NOT GLOB, ...
                        if self.is_kw_at(1, "NULL") {
                            self.advance();
                            self.advance();
                            lhs = Expr::NotNull(Box::new(lhs));
                            continue;
                        }
                        if !["LIKE", "GLOB", "REGEXP", "MATCH", "IN", "BETWEEN"].iter().any(|k| self.is_kw_at(1, k)) {
                            break;
                        }
                        self.advance();
                        true
                    } else {
                        false
                    };
                    let T::Id(word) = self.advance().t else { unreachable!() };
                    let u = word.to_ascii_uppercase();
                    match u.as_str() {
                        "ISNULL" => lhs = Expr::IsNull(Box::new(lhs)),
                        "NOTNULL" => lhs = Expr::NotNull(Box::new(lhs)),
                        "IS" => {
                            let mut negated = self.eat_kw("NOT");
                            if self.eat_kw("DISTINCT") {
                                self.expect_kw("FROM")?;
                                negated = !negated;
                            }
                            let rhs = self.expr_bp(bp + 1)?;
                            lhs = Expr::Binary(if negated { BinOp::IsNot } else { BinOp::Is }, Box::new(lhs), Box::new(rhs));
                        }
                        "LIKE" | "GLOB" | "REGEXP" | "MATCH" => {
                            let op = match u.as_str() {
                                "LIKE" => LikeOp::Like,
                                "GLOB" => LikeOp::Glob,
                                "REGEXP" => LikeOp::Regexp,
                                _ => LikeOp::Match,
                            };
                            let rhs = self.expr_bp(bp + 1)?;
                            let escape = if self.eat_kw("ESCAPE") { Some(Box::new(self.expr_bp(7)?)) } else { None };
                            lhs = Expr::Like { not, op, lhs: Box::new(lhs), rhs: Box::new(rhs), escape };
                        }
                        "BETWEEN" => {
                            let lo = self.expr_bp(bp + 1)?;
                            self.expect_kw("AND")?;
                            let hi = self.expr_bp(bp + 1)?;
                            lhs = Expr::Between { not, e: Box::new(lhs), lo: Box::new(lo), hi: Box::new(hi) };
                        }
                        "IN" => {
                            if self.eat_op("(") {
                                if self.is_kw("SELECT") || self.is_kw("VALUES") || self.is_kw("WITH") {
                                    let sel = self.select()?;
                                    self.expect_op(")")?;
                                    lhs = Expr::InSelect { not, e: Box::new(lhs), sel: Box::new(sel) };
                                } else {
                                    let mut list = Vec::new();
                                    if !self.is_op(")") {
                                        list.push(self.expr()?);
                                        while self.eat_op(",") {
                                            list.push(self.expr()?);
                                        }
                                    }
                                    self.expect_op(")")?;
                                    lhs = Expr::InList { not, e: Box::new(lhs), list };
                                }
                            } else {
                                let mut name = self.name()?;
                                if self.eat_op(".") {
                                    name = self.name()?;
                                }
                                if self.eat_op("(") {
                                    // a table-valued function
                                    return Err(SqlError::unsupported("table-valued functions"));
                                }
                                lhs = Expr::InTable { not, e: Box::new(lhs), table: name };
                            }
                        }
                        _ => return Err(self.error()),
                    }
                }
            }
        }
        Ok(lhs)
    }

    fn unary(&mut self) -> R<Expr> {
        if self.is_kw("NOT") {
            self.advance();
            let e = self.expr_bp(3)?;
            return Ok(Expr::Unary(UnOp::Not, Box::new(e)));
        }
        if self.is_op("-") || self.is_op("+") || self.is_op("~") {
            let T::Op(o) = self.advance().t else { unreachable!() };
            if o == "-" {
                if let T::Num(n) = self.peek().clone() {
                    if !n.starts_with("0x") && !n.starts_with("0X") && super::value::atoi64(n.as_bytes()).1 == 3 {
                        self.advance();
                        return Ok(Expr::Lit(Val::Int(i64::MIN)));
                    }
                    if (n.starts_with("0x") || n.starts_with("0X")) && n[2..].trim_start_matches('0').len() > 16 {
                        self.advance();
                        return Err(SqlError::new(format!("hex literal too big: -{}", n)));
                    }
                    // a negative literal is folded
                    self.advance();
                    return Ok(Expr::Lit(match super::expr::number_literal(&n) {
                        Val::Int(i) => match i.checked_neg() {
                            Some(v) => Val::Int(v),
                            None => Val::Real(-(i as f64)),
                        },
                        Val::Real(r) => Val::Real(-r),
                        other => other,
                    }));
                }
            }
            let e = self.expr_bp(12)?;
            let op = match o {
                "-" => UnOp::Neg,
                "+" => UnOp::Plus,
                _ => UnOp::BitNot,
            };
            return Ok(Expr::Unary(op, Box::new(e)));
        }
        self.primary()
    }

    fn primary(&mut self) -> R<Expr> {
        let tok = self.peek().clone();
        match tok {
            T::Num(n) => {
                self.advance();
                if (n.starts_with("0x") || n.starts_with("0X")) && n[2..].trim_start_matches('0').len() > 16 {
                    return Err(SqlError::new(format!("hex literal too big: {}", n)));
                }
                Ok(Expr::Lit(super::expr::number_literal(&n)))
            }
            T::Str(s) => {
                self.advance();
                Ok(Expr::Lit(Val::Text(s)))
            }
            T::Blob(b) => {
                self.advance();
                Ok(Expr::Lit(Val::Blob(b)))
            }
            T::Var(index, name) => {
                self.advance();
                match index {
                    Some(i) => self.vars = self.vars.max(i),
                    None if name == "?" => self.vars += 1,
                    None => {
                        if !self.named.contains(&name) {
                            self.named.push(name);
                            self.vars += 1;
                        }
                    }
                }
                Ok(Expr::Var)
            }
            T::Op("(") => {
                self.advance();
                if self.is_kw("SELECT") || self.is_kw("VALUES") || self.is_kw("WITH") {
                    let sel = self.select()?;
                    self.expect_op(")")?;
                    return Ok(Expr::Subquery(Box::new(sel)));
                }
                let e = self.expr()?;
                if self.eat_op(",") {
                    let mut list = vec![e];
                    list.push(self.expr()?);
                    while self.eat_op(",") {
                        list.push(self.expr()?);
                    }
                    self.expect_op(")")?;
                    return Ok(Expr::Vector(list));
                }
                self.expect_op(")")?;
                Ok(e)
            }
            T::QId(ref s) | T::BId(ref s) => {
                let s = s.clone();
                let quoted = matches!(tok, T::QId(_));
                self.advance();
                self.column_rest(s, quoted)
            }
            T::Id(s) => {
                let u = s.to_ascii_uppercase();
                match u.as_str() {
                    "NULL" => {
                        self.advance();
                        Ok(Expr::Lit(Val::Null))
                    }
                    "CAST" if matches!(self.peek_at(1), T::Op("(")) => {
                        self.advance();
                        self.advance();
                        let e = self.expr()?;
                        self.expect_kw("AS")?;
                        let start = self.pos;
                        while matches!(self.peek(), T::Id(_) | T::QId(_) | T::Str(_)) && !self.is_op(")") {
                            if let T::Id(w) = self.peek() {
                                if is_reserved(w) {
                                    break;
                                }
                            }
                            self.advance();
                        }
                        let mut end = self.pos;
                        if end > start && self.eat_op("(") {
                            let mut depth = 1;
                            while depth > 0 {
                                if self.at_end() {
                                    return Err(self.error());
                                }
                                if self.is_op("(") {
                                    depth += 1;
                                } else if self.is_op(")") {
                                    depth -= 1;
                                }
                                self.advance();
                            }
                            end = self.pos;
                        }
                        let type_name = if end > start { self.type_text(start, end) } else { String::new() };
                        self.expect_op(")")?;
                        Ok(Expr::Cast(Box::new(e), type_name))
                    }
                    "CASE" => {
                        self.advance();
                        let base = if self.is_kw("WHEN") { None } else { Some(Box::new(self.expr()?)) };
                        let mut whens = Vec::new();
                        while self.eat_kw("WHEN") {
                            let w = self.expr()?;
                            self.expect_kw("THEN")?;
                            let t = self.expr()?;
                            whens.push((w, t));
                        }
                        if whens.is_empty() {
                            return Err(self.error());
                        }
                        let default = if self.eat_kw("ELSE") { Some(Box::new(self.expr()?)) } else { None };
                        self.expect_kw("END")?;
                        Ok(Expr::Case { base, whens, default })
                    }
                    "EXISTS" if matches!(self.peek_at(1), T::Op("(")) => {
                        self.advance();
                        self.advance();
                        let sel = self.select()?;
                        self.expect_op(")")?;
                        Ok(Expr::Exists(Box::new(sel)))
                    }
                    "CURRENT_TIME" | "CURRENT_DATE" | "CURRENT_TIMESTAMP" => {
                        self.advance();
                        Ok(Expr::CurrentTime(u))
                    }
                    "RAISE" if matches!(self.peek_at(1), T::Op("(")) => {
                        Err(SqlError::new("RAISE() may only be used within a trigger-program".into()))
                    }
                    _ => {
                        if is_reserved(&s) {
                            return Err(self.error());
                        }
                        self.advance();
                        if self.is_op("(") {
                            return self.function(s);
                        }
                        self.column_rest(s, false)
                    }
                }
            }
            _ => Err(self.error()),
        }
    }

    fn column_rest(&mut self, first: String, quoted: bool) -> R<Expr> {
        if self.is_op(".") {
            self.advance();
            let second = self.name_after_dot()?;
            if self.is_op(".") {
                self.advance();
                let third = self.name_after_dot()?;
                return Ok(Expr::Col(Some(first), Some(second), third, false));
            }
            return Ok(Expr::Col(None, Some(first), second, false));
        }
        Ok(Expr::Col(None, None, first, quoted))
    }

    fn name_after_dot(&mut self) -> R<String> {
        match self.peek().clone() {
            T::Id(s) => {
                self.advance();
                Ok(s)
            }
            T::QId(s) | T::BId(s) => {
                self.advance();
                Ok(s)
            }
            T::Str(s) => {
                self.advance();
                Ok(String::from_utf8_lossy(&s).into_owned())
            }
            _ => Err(self.error()),
        }
    }

    fn function(&mut self, name: String) -> R<Expr> {
        self.expect_op("(")?;
        let mut distinct = false;
        let mut star = false;
        let mut args = Vec::new();
        if self.eat_op("*") {
            star = true;
        } else if !self.is_op(")") {
            if self.eat_kw("DISTINCT") {
                distinct = true;
            } else {
                self.eat_kw("ALL");
            }
            args.push(self.expr()?);
            while self.eat_op(",") {
                args.push(self.expr()?);
            }
            if self.is_kw("ORDER") {
                self.advance();
                self.expect_kw("BY")?;
                self.order_terms()?;
                return Err(SqlError::unsupported("ORDER BY in aggregate functions"));
            }
        }
        self.expect_op(")")?;
        let mut filter = None;
        if self.is_kw("FILTER") && matches!(self.peek_at(1), T::Op("(")) {
            self.advance();
            self.advance();
            self.expect_kw("WHERE")?;
            filter = Some(Box::new(self.expr()?));
            self.expect_op(")")?;
        }
        let mut over = false;
        if self.is_kw("OVER") {
            self.advance();
            over = true;
            if self.is_op("(") {
                self.skip_parens()?;
            } else {
                self.name()?;
            }
        }
        Ok(Expr::Func { name, distinct, args, star, filter, over })
    }
}
