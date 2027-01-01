//! Shared utilities for PHP deobfuscation transforms: a port of
//! `refinery.lib.scripts.php.deobfuscation.helpers`.

use crate::scripts::base::pystr;

/// `escape_php_string`: escapes `value` for placement inside a PHP string literal delimited by
/// `quote`, returning the escaped body without the surrounding quotes. Single-quoted literals
/// only recognize `\'` and `\\`; double-quoted literals additionally encode the control
/// characters and the `$` sigil that would otherwise trigger interpolation.
pub fn escape_php_string(value: &str, quote: char) -> String {
    let mut out = String::with_capacity(value.len() + 8);
    if quote == '\'' {
        for c in value.chars() {
            if c == '\'' || c == '\\' {
                out.push('\\');
            }
            out.push(c);
        }
        return out;
    }
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '$' => out.push_str("\\$"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x0b' => out.push_str("\\v"),
            '\x0c' => out.push_str("\\f"),
            '\x1b' => out.push_str("\\e"),
            // `_DOUBLE_QUOTE_RESIDUE`: the control characters that have no named escape.
            '\x00'..='\x08' | '\x0e'..='\x1f' => out.push_str(&format!("\\x{:02x}", pystr::ord(c))),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::escape_php_string;

    #[test]
    fn single_and_double() {
        assert_eq!(escape_php_string("a'b\\c", '\''), "a\\'b\\\\c");
        assert_eq!(escape_php_string("a\"b$c\n\x01\x1b", '"'), "a\\\"b\\$c\\n\\x01\\e");
    }
}
