//! The method to which an offset of a .NET file belongs: `CodePath` of
//! `refinery.units.formats.pe.dotnet`, and the Python string predicates that the .NET units
//! apply to names from the `#Strings` heap.
//!
//! The names in that heap are decoded as Latin-1, so the predicates are exact for characters up
//! to U+00FF and approximate beyond.

use std::collections::HashMap;

use crate::dotnet::error::{DnError, DnResult};
use crate::dotnet::header::{col, table, DotNetHeader};

fn latin1_letter(c: char) -> bool {
    matches!(c, 'A'..='Z' | 'a'..='z' | '\u{aa}' | '\u{b5}' | '\u{ba}' | '\u{c0}'..='\u{d6}' | '\u{d8}'..='\u{f6}' | '\u{f8}'..='\u{ff}')
}

/// `str.isidentifier`.
pub fn is_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    let start = |c: char| c == '_' || latin1_letter(c) || (c > '\u{ff}' && c.is_alphabetic());
    let more = |c: char| start(c) || c.is_ascii_digit() || c == '\u{b7}' || (c > '\u{ff}' && c.is_alphanumeric());
    match chars.next() {
        Some(c) if start(c) => chars.all(more),
        _ => false,
    }
}

/// `str.isprintable`.
pub fn is_printable(name: &str) -> bool {
    name.chars().all(|c| match c {
        '\x20'..='\x7e' => true,
        '\u{a1}'..='\u{ff}' => c != '\u{ad}',
        c if c > '\u{ff}' => !c.is_control() && !c.is_whitespace(),
        _ => false,
    })
}

/// `checks.path_element_nospace.value.str.fullmatch(name)`, which matches
/// `[-\w+,.;~@\]\[{}^`()#=]{1,256}`.
pub fn is_path_element(name: &str) -> bool {
    let word = |c: char| match c {
        '0'..='9' | '_' => true,
        '\u{b2}' | '\u{b3}' | '\u{b9}' | '\u{bc}' | '\u{bd}' | '\u{be}' => true,
        c if c > '\u{ff}' => c.is_alphanumeric(),
        c => latin1_letter(c),
    };
    let count = name.chars().count();
    (1..=256).contains(&count) && name.chars().all(|c| word(c) || "-+,.;~@][{}^`()#=".contains(c))
}

/// The namespace, the type name and the method name; the first two are `None` if the method
/// belongs to no type.
pub type MethodInfo = (Option<String>, Option<String>, String);

/// Recovers the method to which an offset belongs, with its type and namespace.
pub struct CodePath<'h, 'a> {
    header: &'h DotNetHeader<'a>,
    ranges: Vec<(i64, i64)>,
    methods: HashMap<u64, MethodInfo>,
}

fn printable(name: &str) -> bool {
    is_identifier(&name.replace('.', ""))
}

impl<'h, 'a> CodePath<'h, 'a> {
    pub fn new(header: &'h DotNetHeader<'a>) -> DnResult<CodePath<'h, 'a>> {
        let tables = header.tables()?;
        let mut memo: Vec<i64> = tables
            .table(table::TYPE_DEF)
            .iter()
            .map(|row| row.index(col::TYPE_DEF_METHOD_LIST).index as i64 - 1)
            .collect();
        memo.push(tables.table(table::METHOD_DEF).len() as i64);
        let ranges = memo.windows(2).map(|w| (w[0], w[1])).collect();
        Ok(CodePath { header, ranges, methods: HashMap::new() })
    }

    /// `method_path`: the method as a path.
    pub fn method_path(&mut self, offset: u64) -> DnResult<String> {
        let (ns, tn, spec) = self.method(offset)?;
        Ok(match (ns, tn) {
            (Some(ns), Some(tn)) if !ns.is_empty() && !tn.is_empty() => {
                format!("{}/{}/{}", ns.replace('.', "/"), tn, spec)
            }
            _ => spec,
        })
    }

    /// `method_spec`: the method as `namespace::type.method`.
    pub fn method_spec(&mut self, offset: u64) -> DnResult<String> {
        let (ns, tn, spec) = self.method(offset)?;
        Ok(match (ns, tn) {
            (Some(ns), Some(tn)) if !ns.is_empty() && !tn.is_empty() => format!("{}::{}.{}", ns, tn, spec),
            _ => spec,
        })
    }

    pub fn method(&mut self, offset: u64) -> DnResult<MethodInfo> {
        if let Some(method) = self.methods.get(&offset) {
            return Ok(method.clone());
        }
        let method = self.compute(offset)?;
        self.methods.insert(offset, method.clone());
        Ok(method)
    }

    fn compute(&self, offset: u64) -> DnResult<MethodInfo> {
        let header = self.header;
        let tables = header.tables()?;
        // LIEF returns a relative address, from which the image base is subtracted once more;
        // see bugs/dotnet.md.
        let rva = header.pe.offset_to_virtual_address(offset) as i128 - header.pe.imagebase as i128;
        let methods = tables.table(table::METHOD_DEF);
        // `min(methods, key=lambda m: (m.RVA > rva, rva - m.RVA))`
        let mut best: Option<(usize, (bool, i128))> = None;
        for (index, method) in methods.iter().enumerate() {
            let m = method.int(col::METHOD_RVA) as i128;
            let key = (m > rva, rva - m);
            if best.map_or(true, |(_, b)| key < b) {
                best = Some((index, key));
            }
        }
        let Some((index, _)) = best else {
            return Err(DnError::Value("min() iterable argument is empty".into()));
        };
        let method = &methods[index];
        let mut method_name = method.str(col::METHOD_NAME).to_string();
        if !printable(&method_name) {
            method_name = format!("method_{:08X}", method.int(col::METHOD_RVA));
        }
        if let Some(rest) = method_name.strip_prefix('.') {
            method_name = format!("[{}]", rest);
        }
        let index = index as i64;
        for (k, (range, tr)) in self.ranges.iter().zip(tables.table(table::TYPE_DEF)).enumerate() {
            if range.0 <= index && index < range.1 {
                let k = k + 1;
                let mut namespace = tr.str(col::TYPE_DEF_NAMESPACE).to_string();
                let mut type_name = tr.str(col::TYPE_DEF_NAME).to_string();
                if !printable(&type_name) {
                    type_name = format!("type{}", k);
                }
                if !printable(&namespace) {
                    namespace = format!("ns{}", k);
                }
                return Ok((Some(namespace), Some(type_name), method_name));
            }
        }
        Ok((None, None, method_name))
    }
}
