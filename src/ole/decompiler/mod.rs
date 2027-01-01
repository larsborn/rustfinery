//! Port of `refinery.lib.ole.decompiler`: VBA p-code decompiler.
#![cfg(any(not(office_only), office_pcode))]
//!
//! `PCodeParser` turns the structured lines of `crate::ole::pcode` back into VBA source code with
//! the stack machine `ops::VBADecompiler`. Based on pcode2code by Nicolas Zilio, as rewritten for
//! Binary Refinery.

#[rustfmt::skip]
mod dispatch;
pub mod literals;
pub mod ops;

pub use literals::vba_string_literal;
pub use ops::{DecErr, VBADecompiler};

use crate::ole::pcode::repr::{is_space, strip};
use crate::ole::pcode::{PCodeLine, PCodeModule};

/// Accepts structured `PCodeModule` objects and reconstructs VBA source code.
pub struct PCodeParser {
    dc: VBADecompiler,
    output: String,
}

impl Default for PCodeParser {
    fn default() -> Self {
        Self::new()
    }
}

impl PCodeParser {
    pub fn new() -> Self {
        PCodeParser { dc: VBADecompiler::new(), output: String::new() }
    }

    /// Decompile a list of modules into VBA source code.
    pub fn decompile_modules(&mut self, modules: &[PCodeModule]) -> String {
        self.output.clear();
        for module in modules {
            self.process_structured(&module.lines);
        }
        postprocess(&self.output)
    }

    /// Decompile a single module into VBA source code.
    pub fn decompile_module(&mut self, module: &PCodeModule) -> String {
        self.output.clear();
        self.process_structured(&module.lines);
        postprocess(&self.output)
    }

    fn add_line(&mut self, line: &str, has_end: bool) {
        if strip(line).is_empty() {
            return;
        }
        self.output.push_str(line);
        if has_end {
            self.output.push('\n');
        }
    }

    fn process_structured(&mut self, lines: &[PCodeLine]) {
        let mut enum_lines = std::collections::HashSet::new();
        let mut type_stack: Vec<usize> = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            for (mnemonic, _) in &line.opcodes {
                match mnemonic.as_str() {
                    "Type" => type_stack.push(i),
                    "EndEnum" => {
                        if let Some(t) = type_stack.pop() {
                            enum_lines.insert(t);
                        }
                    }
                    "EndType" => {
                        type_stack.pop();
                    }
                    _ => {}
                }
            }
        }
        self.dc.enum_lines = enum_lines;

        for (linenum, line) in lines.iter().enumerate() {
            self.dc.current_line = linenum;
            if line.opcodes.is_empty() {
                continue;
            }
            if let Err(e) = self.process_line(line) {
                let header = match &e {
                    DecErr::PCode(m) => format!("' pcode2code, cannot process line {} : {}", linenum, m),
                    DecErr::Generic(m) => format!("' a generic exception occured at line {}: {}", linenum, m),
                };
                self.add_line(&header, true);
                for (mnemonic, args) in &line.opcodes {
                    let args: Vec<String> = args.iter().map(|a| a.py_str()).collect();
                    self.add_line(&format!("'\t# {} {}", mnemonic, args.join(" ")), true);
                }
            }
            self.dc.apply_pending_indent();
        }
    }

    fn process_line(&mut self, line: &PCodeLine) -> Result<(), DecErr> {
        let dc = &mut self.dc;
        dc.stack.clear();
        dc.has_structural_prefix = false;
        let mut bos_segments: Vec<(Vec<String>, i64)> = Vec::new();
        let mut seg_indent_level = dc.indent_level;
        for (mnemonic, args) in &line.opcodes {
            if mnemonic == "BoS" && !dc.stack.is_empty() {
                let segment = std::mem::take(&mut dc.stack);
                bos_segments.push((segment, seg_indent_level));
                dc.has_bos = true;
                dc.apply_pending_indent();
                seg_indent_level = dc.indent_level;
            } else {
                dc.execute(mnemonic, args)?;
            }
        }
        if dc.has_bos {
            let trailing = std::mem::take(&mut dc.stack);
            let mut all = bos_segments;
            if !trailing.is_empty() {
                all.push((trailing, seg_indent_level));
            }
            let mut pending: Vec<(String, bool)> = Vec::new();
            let mut first_part = true;
            let count = all.len();
            for (k, (segment, level)) in all.into_iter().enumerate() {
                let last_segment = k + 1 == count;
                let indent = "  ".repeat(level.max(0) as usize);
                let n = segment.len();
                for (j, mut part) in segment.into_iter().enumerate() {
                    let end_of_segment = j + 1 == n;
                    if first_part {
                        part = format!("{}{}", indent, part);
                        first_part = false;
                    }
                    if last_segment && end_of_segment {
                        pending.push((part, true));
                    } else if end_of_segment {
                        pending.push((format!("{}: ", part), false));
                    } else {
                        pending.push((format!("{} ", part), false));
                    }
                }
            }
            self.dc.has_bos = false;
            for (part, end) in pending {
                self.add_line(&part, end);
            }
        } else {
            let mut indent = "  ".repeat(dc.indent_level.max(0) as usize);
            if dc.has_structural_prefix && dc.stack.len() > 1 {
                let items = std::mem::take(&mut dc.stack);
                for item in items {
                    let text = format!("{}{}", indent, item);
                    self.add_line(&text, true);
                    if self.dc.indent_increase_pending {
                        self.dc.apply_pending_indent();
                        indent = "  ".repeat(self.dc.indent_level.max(0) as usize);
                    }
                }
            } else if let Some(top) = dc.stack.last() {
                let text = format!("{}{}", indent, top);
                self.add_line(&text, true);
            }
        }
        Ok(())
    }
}

/// `re.sub(r'(End\s(?:Function|Sub|Property|Type|Enum))\n(?=\S)', r'\1\n\n', result)`
fn postprocess(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 16);
    let mut rest = text;
    while !rest.is_empty() {
        if let Some(len) = end_keyword_newline(rest) {
            out.push_str(&rest[..len]);
            out.push('\n');
            rest = &rest[len..];
            continue;
        }
        let c = rest.chars().next().unwrap();
        out.push(c);
        rest = &rest[c.len_utf8()..];
    }
    out
}

/// Length of a match of `End\s(?:Function|Sub|Property|Type|Enum)\n(?=\S)` at the start of `s`.
fn end_keyword_newline(s: &str) -> Option<usize> {
    let rest = s.strip_prefix("End")?;
    let c = rest.chars().next()?;
    if !is_space(c) {
        return None;
    }
    let rest = &rest[c.len_utf8()..];
    for kw in ["Function", "Sub", "Property", "Type", "Enum"] {
        if let Some(after) = rest.strip_prefix(kw) {
            if let Some(next) = after.strip_prefix('\n') {
                if next.chars().next().is_some_and(|c| !is_space(c)) {
                    return Some(s.len() - next.len());
                }
            }
        }
    }
    None
}
