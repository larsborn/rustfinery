//! A port of `refinery.lib.asn1.compiler`: compiles the subset of the ASN.1 module notation
//! used in cryptographic RFCs into schemas of [`Schemas`].

use std::collections::HashMap;

use num_bigint::BigInt;

use super::schema::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tt {
    Ident,
    Number,
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Assign,
    DotDot,
    Semicolon,
    Pipe,
    Eof,
}

#[derive(Clone, Debug)]
struct Token {
    tt: Tt,
    value: String,
}

fn tokenize(text: &str) -> Vec<Token> {
    let b = text.as_bytes();
    let mut tokens = Vec::new();
    let mut pos = 0;
    let tok = |tt, v: &str| Token { tt, value: v.to_string() };
    while pos < b.len() {
        let c = b[pos];
        if b[pos..].starts_with(b"--") {
            while pos < b.len() && b[pos] != b'\n' {
                pos += 1;
            }
        } else if b[pos..].starts_with(b"::=") {
            tokens.push(tok(Tt::Assign, "::="));
            pos += 3;
        } else if b[pos..].starts_with(b"..") {
            tokens.push(tok(Tt::DotDot, ".."));
            pos += if b[pos..].starts_with(b"...") { 3 } else { 2 };
        } else if c.is_ascii_digit() || (c == b'-' && pos + 1 < b.len() && b[pos + 1].is_ascii_digit()) {
            let start = pos;
            pos += 1;
            while pos < b.len() && b[pos].is_ascii_digit() {
                pos += 1;
            }
            tokens.push(tok(Tt::Number, &text[start..pos]));
        } else if c.is_ascii_alphabetic() {
            let start = pos;
            while pos < b.len() && (b[pos].is_ascii_alphanumeric() || b[pos] == b'-') {
                pos += 1;
            }
            tokens.push(tok(Tt::Ident, &text[start..pos]));
        } else if c.is_ascii_whitespace() || c == 0x0b {
            pos += 1;
        } else {
            let tt = match c {
                b'{' => Tt::LBrace,
                b'}' => Tt::RBrace,
                b'(' => Tt::LParen,
                b')' => Tt::RParen,
                b'[' => Tt::LBracket,
                b']' => Tt::RBracket,
                b',' => Tt::Comma,
                b';' => Tt::Semicolon,
                b'|' => Tt::Pipe,
                _ => panic!("unexpected character at position {}", pos),
            };
            tokens.push(Token { tt, value: (c as char).to_string() });
            pos += 1;
        }
    }
    tokens.push(tok(Tt::Eof, ""));
    tokens
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tagging {
    Implicit,
    Explicit,
}

#[derive(Clone, Debug)]
enum Ast {
    Prim(u64),
    Any,
    TypeRef(String),
    Seq(Vec<FieldAst>),
    Set(Vec<FieldAst>),
    IntNamed(Vec<(String, BigInt)>),
    SeqOf(Box<Ast>),
    SetOf(Box<Ast>),
    Choice(Vec<(String, Ast)>),
    Tagged { num: u64, tagging: Tagging, inner: Box<Ast>, class: u8 },
}

#[derive(Clone, Debug)]
struct FieldAst {
    name: String,
    ty: Ast,
    optional: bool,
    default: Option<DefaultValue>,
}

fn builtin(name: &str) -> Option<u64> {
    Some(match name {
        "BOOLEAN" => BOOLEAN,
        "INTEGER" => INTEGER,
        "NULL" => NULL,
        "ENUMERATED" => ENUMERATED,
        "UTCTime" => UTC_TIME,
        "GeneralizedTime" => GEN_TIME,
        "UTF8String" => UTF8_STRING,
        "PrintableString" => PRINTABLE_STRING,
        "IA5String" => IA5_STRING,
        "T61String" => 20,
        "TeletexString" => 20,
        "BMPString" => 30,
        "VisibleString" => 26,
        "GeneralString" => 27,
        "NumericString" => 18,
        "UniversalString" => 28,
        _ => return None,
    })
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    assignments: Vec<(String, Ast)>,
    tag_default: Tagging,
}

impl Parser {
    fn peek(&self) -> &Token {
        &self.tokens[self.pos]
    }
    fn advance(&mut self) -> Token {
        let t = self.tokens[self.pos].clone();
        self.pos += 1;
        t
    }
    fn expect_type(&mut self, tt: Tt) -> Token {
        let t = self.advance();
        assert!(t.tt == tt, "expected {:?}, got {:?} ({:?})", tt, t.tt, t.value);
        t
    }
    fn expect_ident(&mut self, value: &str) {
        let t = self.expect_type(Tt::Ident);
        assert!(t.value == value, "expected {:?}, got {:?}", value, t.value);
    }
    fn check_ident(&self, value: &str) -> bool {
        let t = self.peek();
        t.tt == Tt::Ident && t.value == value
    }
    fn check_type(&self, tt: Tt) -> bool {
        self.peek().tt == tt
    }
    fn try_consume_ident(&mut self, value: &str) -> bool {
        if self.check_ident(value) {
            self.advance();
            return true;
        }
        false
    }

    fn parse_module(&mut self) {
        self.expect_type(Tt::Ident);
        self.expect_ident("DEFINITIONS");
        if self.check_ident("IMPLICIT") {
            self.advance();
            self.expect_ident("TAGS");
            self.tag_default = Tagging::Implicit;
        } else if self.check_ident("EXPLICIT") {
            self.advance();
            self.expect_ident("TAGS");
            self.tag_default = Tagging::Explicit;
        }
        self.try_consume_ident("EXTENSIBILITY");
        self.try_consume_ident("IMPLIED");
        self.expect_type(Tt::Assign);
        self.expect_ident("BEGIN");
        if self.check_ident("EXPORTS") {
            self.advance();
            while !self.check_type(Tt::Semicolon) {
                self.advance();
            }
            self.advance();
        }
        if self.check_ident("IMPORTS") {
            self.parse_imports();
        }
        while !self.check_ident("END") {
            if self.check_type(Tt::Eof) {
                break;
            }
            self.parse_assignment();
        }
    }

    fn parse_imports(&mut self) {
        self.expect_ident("IMPORTS");
        while !self.check_type(Tt::Semicolon) {
            loop {
                self.expect_type(Tt::Ident);
                if self.check_type(Tt::Comma) {
                    self.advance();
                } else {
                    break;
                }
            }
            self.expect_ident("FROM");
            self.expect_type(Tt::Ident);
            if self.check_type(Tt::LBrace) {
                self.skip_braces();
            }
        }
        self.expect_type(Tt::Semicolon);
    }

    fn parse_assignment(&mut self) {
        let name = self.expect_type(Tt::Ident).value;
        self.expect_type(Tt::Assign);
        let schema = self.parse_type();
        if let Some(entry) = self.assignments.iter_mut().find(|(n, _)| *n == name) {
            entry.1 = schema;
        } else {
            self.assignments.push((name, schema));
        }
    }

    fn parse_of_or(&mut self, seq: bool) -> Ast {
        let wrap = |a: Ast| if seq { Ast::SeqOf(Box::new(a)) } else { Ast::SetOf(Box::new(a)) };
        let plain = if seq { SEQUENCE } else { SET };
        if self.try_consume_ident("SIZE") && self.check_type(Tt::LParen) {
            self.skip_constraint();
        }
        if self.check_type(Tt::LBrace) {
            let fields = self.parse_fields();
            return if seq { Ast::Seq(fields) } else { Ast::Set(fields) };
        } else if self.check_ident("OF") {
            self.advance();
            let element = self.parse_type();
            return wrap(element);
        } else if self.check_type(Tt::LParen) {
            self.skip_constraint();
            if self.check_ident("OF") {
                self.advance();
                let element = self.parse_type();
                return wrap(element);
            }
            return Ast::Prim(plain);
        }
        Ast::Prim(plain)
    }

    fn parse_type(&mut self) -> Ast {
        if self.check_type(Tt::LBracket) {
            return self.parse_tagged_type();
        }
        let tok = self.peek().clone();
        assert!(tok.tt == Tt::Ident, "unexpected token {:?} while parsing type", tok.value);
        let val = tok.value.as_str();
        match val {
            "SEQUENCE" => {
                self.advance();
                self.parse_of_or(true)
            }
            "SET" => {
                self.advance();
                self.parse_of_or(false)
            }
            "CHOICE" => {
                self.advance();
                self.parse_choice()
            }
            "ENUMERATED" => {
                self.advance();
                if self.check_type(Tt::LBrace) {
                    self.skip_braces();
                }
                Ast::Prim(ENUMERATED)
            }
            "BIT" => {
                self.advance();
                self.expect_ident("STRING");
                if self.check_type(Tt::LParen) {
                    self.skip_constraint();
                }
                if self.check_type(Tt::LBrace) {
                    self.skip_braces();
                }
                Ast::Prim(BIT_STRING)
            }
            "OCTET" => {
                self.advance();
                self.expect_ident("STRING");
                if self.check_type(Tt::LParen) {
                    self.skip_constraint();
                }
                Ast::Prim(OCTET_STRING)
            }
            "OBJECT" => {
                self.advance();
                self.expect_ident("IDENTIFIER");
                Ast::Prim(OID)
            }
            "ANY" => {
                self.advance();
                if self.check_ident("DEFINED") {
                    self.advance();
                    self.expect_ident("BY");
                    self.expect_type(Tt::Ident);
                }
                Ast::Any
            }
            "BOOLEAN" => {
                self.advance();
                Ast::Prim(BOOLEAN)
            }
            "INTEGER" => {
                self.advance();
                if self.check_type(Tt::LParen) {
                    self.skip_constraint();
                }
                if self.check_type(Tt::LBrace) {
                    return Ast::IntNamed(self.parse_named_numbers());
                }
                Ast::Prim(INTEGER)
            }
            "NULL" => {
                self.advance();
                Ast::Prim(NULL)
            }
            _ => {
                if let Some(number) = builtin(val) {
                    self.advance();
                    if self.check_type(Tt::LParen) {
                        self.skip_constraint();
                    }
                    return Ast::Prim(number);
                }
                let name = tok.value.clone();
                self.advance();
                if self.check_type(Tt::LParen) {
                    self.skip_constraint();
                }
                Ast::TypeRef(name)
            }
        }
    }

    fn parse_tagged_type(&mut self) -> Ast {
        self.expect_type(Tt::LBracket);
        let mut class = CLASS_CONTEXT;
        if self.check_ident("APPLICATION") {
            self.advance();
            class = CLASS_APPLICATION;
        }
        let num: u64 = self.expect_type(Tt::Number).value.parse().expect("tag number");
        self.expect_type(Tt::RBracket);
        let tagging = if self.check_ident("IMPLICIT") {
            self.advance();
            Tagging::Implicit
        } else if self.check_ident("EXPLICIT") {
            self.advance();
            Tagging::Explicit
        } else {
            self.tag_default
        };
        let inner = self.parse_type();
        Ast::Tagged { num, tagging, inner: Box::new(inner), class }
    }

    fn skip_marker(&mut self) -> bool {
        if self.check_type(Tt::DotDot) {
            self.advance();
            if self.check_type(Tt::DotDot) {
                self.advance();
            }
            if self.check_type(Tt::Comma) {
                self.advance();
            }
            return true;
        }
        false
    }

    fn parse_fields(&mut self) -> Vec<FieldAst> {
        self.expect_type(Tt::LBrace);
        let mut fields = Vec::new();
        while !self.check_type(Tt::RBrace) {
            if self.skip_marker() {
                continue;
            }
            fields.push(self.parse_field());
            if self.check_type(Tt::Comma) {
                self.advance();
            }
        }
        self.expect_type(Tt::RBrace);
        fields
    }

    fn parse_field(&mut self) -> FieldAst {
        let name = self.expect_type(Tt::Ident).value;
        let mut ty = self.parse_type();
        let mut named: Option<Vec<(String, BigInt)>> = None;
        let probe = match &ty {
            Ast::Tagged { inner, .. } => inner.as_ref(),
            other => other,
        };
        if let Ast::IntNamed(numbers) = probe {
            named = Some(numbers.clone());
            if matches!(ty, Ast::IntNamed(_)) {
                ty = Ast::Prim(INTEGER);
            }
        }
        let mut optional = false;
        let mut default = None;
        if self.check_ident("OPTIONAL") {
            self.advance();
            optional = true;
        } else if self.check_ident("DEFAULT") {
            self.advance();
            let mut value = self.parse_default_value();
            if let (Some(numbers), DefaultValue::Str(s)) = (&named, &value) {
                if let Some((_, n)) = numbers.iter().find(|(k, _)| k == s) {
                    value = DefaultValue::Int(n.clone());
                }
            }
            default = Some(value);
        }
        FieldAst { name, ty, optional, default }
    }

    fn parse_default_value(&mut self) -> DefaultValue {
        let tok = self.peek().clone();
        match tok.tt {
            Tt::Number => {
                self.advance();
                DefaultValue::Int(tok.value.parse().unwrap())
            }
            Tt::Ident => {
                self.advance();
                match tok.value.as_str() {
                    "TRUE" => DefaultValue::Bool(true),
                    "FALSE" => DefaultValue::Bool(false),
                    "NULL" => DefaultValue::Null,
                    other => DefaultValue::Str(other.to_string()),
                }
            }
            _ => {
                self.advance();
                DefaultValue::Null
            }
        }
    }

    fn parse_named_numbers(&mut self) -> Vec<(String, BigInt)> {
        self.expect_type(Tt::LBrace);
        let mut mapping: Vec<(String, BigInt)> = Vec::new();
        while !self.check_type(Tt::RBrace) && !self.check_type(Tt::Eof) {
            if self.check_type(Tt::Ident) {
                let key = self.advance().value;
                if self.check_type(Tt::LParen) {
                    self.advance();
                    if self.check_type(Tt::Number) {
                        let n: BigInt = self.advance().value.parse().unwrap();
                        if let Some(entry) = mapping.iter_mut().find(|(k, _)| *k == key) {
                            entry.1 = n;
                        } else {
                            mapping.push((key, n));
                        }
                    }
                    while !self.check_type(Tt::RParen) && !self.check_type(Tt::Eof) {
                        self.advance();
                    }
                    if self.check_type(Tt::RParen) {
                        self.advance();
                    }
                }
            } else {
                self.advance();
            }
            if self.check_type(Tt::Comma) {
                self.advance();
            }
        }
        self.expect_type(Tt::RBrace);
        mapping
    }

    fn parse_choice(&mut self) -> Ast {
        self.expect_type(Tt::LBrace);
        let mut alts = Vec::new();
        while !self.check_type(Tt::RBrace) {
            if self.skip_marker() {
                continue;
            }
            let name = self.expect_type(Tt::Ident).value;
            let ty = self.parse_type();
            alts.push((name, ty));
            if self.check_type(Tt::Comma) {
                self.advance();
            }
        }
        self.expect_type(Tt::RBrace);
        Ast::Choice(alts)
    }

    fn skip_constraint(&mut self) {
        self.expect_type(Tt::LParen);
        let mut depth = 1;
        while depth > 0 {
            let t = self.advance();
            match t.tt {
                Tt::LParen => depth += 1,
                Tt::RParen => depth -= 1,
                Tt::Eof => panic!("unexpected EOF in constraint"),
                _ => {}
            }
        }
    }

    fn skip_braces(&mut self) {
        self.expect_type(Tt::LBrace);
        let mut depth = 1;
        while depth > 0 {
            let t = self.advance();
            match t.tt {
                Tt::LBrace => depth += 1,
                Tt::RBrace => depth -= 1,
                Tt::Eof => panic!("unexpected EOF in braces"),
                _ => {}
            }
        }
    }
}

/// A compiled module: names to schemas, including the externals it was compiled with.
pub type Module = HashMap<String, SchemaId>;

#[derive(Clone, Copy)]
enum Slot {
    Resolving,
    Done(SchemaId),
}

struct Resolver<'s> {
    s: &'s mut Schemas,
    assignments: Vec<(String, Ast)>,
    resolved: HashMap<String, Slot>,
}

impl Resolver<'_> {
    fn assignment(&self, name: &str) -> Option<Ast> {
        self.assignments.iter().find(|(n, _)| n == name).map(|(_, a)| a.clone())
    }

    fn resolve(mut self) -> Module {
        let names: Vec<String> = self.assignments.iter().map(|(n, _)| n.clone()).collect();
        for name in &names {
            if !self.resolved.contains_key(name) {
                self.resolve_assignment(name);
            }
        }
        let mut seen = std::collections::HashSet::new();
        for name in &names {
            let current = match self.resolved[name] {
                Slot::Done(id) => id,
                Slot::Resolving => unreachable!(),
            };
            let target = self.deref(current);
            self.resolved.insert(name.clone(), Slot::Done(target));
            self.backpatch(target, &mut seen);
        }
        self.resolved
            .into_iter()
            .map(|(k, v)| match v {
                Slot::Done(id) => (k, id),
                Slot::Resolving => unreachable!(),
            })
            .collect()
    }

    fn reference(&mut self, name: &str) -> SchemaId {
        self.s.push(Schema::Ref(name.to_string()))
    }

    fn resolve_type(&mut self, t: &Ast) -> SchemaId {
        match t {
            Ast::Prim(n) => self.s.prim(*n),
            Ast::Any => self.s.any(),
            Ast::TypeRef(name) => {
                if let Some(slot) = self.resolved.get(name).copied() {
                    return match slot {
                        Slot::Resolving => self.reference(name),
                        Slot::Done(id) => id,
                    };
                }
                if self.assignment(name).is_some() {
                    return self.resolve_assignment(name);
                }
                if let Some(n) = builtin(name) {
                    return self.s.prim(n);
                }
                self.s.any()
            }
            Ast::Seq(fields) => {
                let ids = fields.iter().map(|f| self.resolve_field(f)).collect();
                self.s.push(Schema::Seq(ids))
            }
            Ast::Set(fields) => {
                let ids = fields.iter().map(|f| self.resolve_field(f)).collect();
                self.s.push(Schema::Set(ids))
            }
            Ast::IntNamed(_) => self.s.prim(INTEGER),
            Ast::SeqOf(e) => {
                let e = self.resolve_type(e);
                self.s.push(Schema::SeqOf(e))
            }
            Ast::SetOf(e) => {
                let e = self.resolve_type(e);
                self.s.push(Schema::SetOf(e))
            }
            Ast::Choice(alts) => {
                let ids = alts.iter().map(|(n, a)| self.resolve_alt(n, a)).collect();
                self.s.push(Schema::Choice(ids))
            }
            Ast::Tagged { inner, .. } => self.resolve_type(inner),
        }
    }

    fn resolve_inner_tags(&mut self, t: &Ast) -> SchemaId {
        if let Ast::Tagged { num, tagging, inner, class } = t {
            let inner = self.resolve_inner_tags(inner);
            let explicit = *tagging != Tagging::Implicit || self.s.is_choice(inner);
            return self.s.push(Schema::Tagged { inner, tag_num: *num, explicit, tag_class: *class });
        }
        self.resolve_type(t)
    }

    fn resolve_tags(&mut self, t: &Ast) -> (SchemaId, Option<u64>, Option<u64>, u8) {
        let mut implicit = None;
        let mut explicit = None;
        let mut class = CLASS_CONTEXT;
        let mut actual = t;
        if let Ast::Tagged { num, tagging, inner, class: c } = t {
            class = *c;
            actual = inner;
            if *tagging == Tagging::Implicit {
                implicit = Some(*num);
            } else {
                explicit = Some(*num);
            }
        }
        let resolved = if explicit.is_some() { self.resolve_inner_tags(actual) } else { self.resolve_type(actual) };
        if implicit.is_some() && self.s.is_choice(resolved) {
            explicit = implicit.take();
        }
        (resolved, implicit, explicit, class)
    }

    fn resolve_field(&mut self, f: &FieldAst) -> FieldId {
        let (ty, implicit, explicit, tag_class) = self.resolve_tags(&f.ty);
        let optional = f.optional || f.default.is_some();
        self.s.add_field(Field {
            name: f.name.clone(),
            ty,
            implicit,
            explicit,
            optional,
            default: f.default.clone(),
            tag_class,
            transform: None,
            declared: None,
            fit: (Fit::Any, 0),
        })
    }

    fn resolve_alt(&mut self, name: &str, a: &Ast) -> FieldId {
        let (ty, implicit, explicit, tag_class) = self.resolve_tags(a);
        self.s.add_field(Field {
            name: name.to_string(),
            ty,
            implicit,
            explicit,
            optional: false,
            default: None,
            tag_class,
            transform: None,
            declared: None,
            fit: (Fit::Any, 0),
        })
    }

    fn resolve_assignment(&mut self, name: &str) -> SchemaId {
        if let Some(slot) = self.resolved.get(name).copied() {
            return match slot {
                Slot::Resolving => self.reference(name),
                Slot::Done(id) => id,
            };
        }
        self.resolved.insert(name.to_string(), Slot::Resolving);
        let ast = self.assignment(name).unwrap();
        let result = self.resolve_type(&ast);
        self.resolved.insert(name.to_string(), Slot::Done(result));
        result
    }

    fn deref(&self, mut t: SchemaId) -> SchemaId {
        let mut chain = std::collections::HashSet::new();
        while let Schema::Ref(name) = self.s.get(t) {
            if !chain.insert(name.clone()) {
                return self.s.any();
            }
            t = match self.resolved.get(name) {
                Some(Slot::Done(id)) => *id,
                _ => self.s.any(),
            };
        }
        t
    }

    fn backpatch(&mut self, schema: SchemaId, seen: &mut std::collections::HashSet<SchemaId>) {
        if !seen.insert(schema) {
            return;
        }
        let fields = match self.s.get(schema).clone() {
            Schema::Seq(f) | Schema::Set(f) | Schema::Choice(f) => f,
            Schema::SeqOf(e) => {
                let e = self.deref(e);
                self.s.nodes[schema as usize] = Schema::SeqOf(e);
                self.backpatch(e, seen);
                return;
            }
            Schema::SetOf(e) => {
                let e = self.deref(e);
                self.s.nodes[schema as usize] = Schema::SetOf(e);
                self.backpatch(e, seen);
                return;
            }
            Schema::Tagged { inner, tag_num, explicit, tag_class } => {
                let inner = self.deref(inner);
                self.s.nodes[schema as usize] = Schema::Tagged { inner, tag_num, explicit, tag_class };
                self.backpatch(inner, seen);
                return;
            }
            _ => return,
        };
        for f in fields {
            let ty = self.deref(self.s.field(f).ty);
            let is_choice = self.s.is_choice(ty);
            let field = &mut self.s.fields[f as usize];
            field.ty = ty;
            if field.implicit.is_some() && is_choice {
                field.explicit = field.implicit.take();
            }
            self.backpatch(ty, seen);
        }
    }
}

/// `compile_asn1`: compiles module text into schemas of the arena, with the given externals.
pub fn compile(s: &mut Schemas, text: &str, externals: &Module) -> Module {
    let mut parser = Parser { tokens: tokenize(text), pos: 0, assignments: Vec::new(), tag_default: Tagging::Explicit };
    parser.parse_module();
    let resolved = externals.iter().map(|(k, v)| (k.clone(), Slot::Done(*v))).collect();
    Resolver { s, assignments: parser.assignments, resolved }.resolve()
}
