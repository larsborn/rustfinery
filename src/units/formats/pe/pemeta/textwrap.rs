//! `textwrap.wrap(text, width)` of Python 3.13 with its default options, which
//! `JSONTableUnit` uses for the values of its table. Unlike the simplified `wrap` in
//! `crate::extract::table`, this keeps runs of spaces inside a line and breaks after the hyphens
//! of compound words.

/// `textwrap._whitespace`: the only characters that count as whitespace.
fn ws(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\x0b' | '\x0c' | '\r' | ' ')
}

/// `\w` of a `str` pattern.
fn word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// `[\w!"'&.,?]`.
fn word_punct(c: char) -> bool {
    word(c) || matches!(c, '!' | '"' | '\'' | '&' | '.' | ',' | '?')
}

/// `[^\d\W]`.
fn letter(c: char) -> bool {
    word(c) && !c.is_numeric()
}

/// `str.expandtabs(8)` followed by the translation of all whitespace to spaces.
fn munge(text: &str) -> Vec<char> {
    let mut out = Vec::new();
    let mut column = 0usize;
    for c in text.chars() {
        match c {
            '\t' => {
                let n = 8 - column % 8;
                out.extend(std::iter::repeat_n(' ', n));
                column += n;
            }
            '\n' | '\r' => {
                out.push(' ');
                column = 0;
            }
            c if ws(c) => {
                out.push(' ');
                column += 1;
            }
            c => {
                out.push(c);
                column += 1;
            }
        }
    }
    out
}

/// The length of a run of at least two hyphens at `j` that is followed by a word character.
fn em_dash(c: &[char], j: usize) -> Option<usize> {
    let mut k = j;
    while k < c.len() && c[k] == '-' {
        k += 1;
    }
    (k - j >= 2 && k < c.len() && word(c[k])).then_some(k - j)
}

/// `wordsep_re.split(text)` without the empty strings.
fn split(c: &[char]) -> Vec<Vec<char>> {
    let at = |k: isize| -> Option<char> { if k < 0 { None } else { c.get(k as usize).copied() } };
    let is = |k: isize, f: fn(char) -> bool| at(k).is_some_and(f);
    let mut chunks = Vec::new();
    let mut i = 0usize;
    while i < c.len() {
        if ws(c[i]) {
            let mut j = i;
            while j < c.len() && ws(c[j]) {
                j += 1;
            }
            chunks.push(c[i..j].to_vec());
            i = j;
            continue;
        }
        if i > 0 && word_punct(c[i - 1]) {
            if let Some(n) = em_dash(c, i) {
                chunks.push(c[i..i + n].to_vec());
                i += n;
                continue;
            }
        }
        let mut j = i + 1;
        let end = loop {
            let jj = j as isize;
            // A hyphenated word: the hyphen at `j` belongs to the chunk.
            if at(jj) == Some('-')
                && ((is(jj - 2, letter) && is(jj - 1, letter))
                    || (is(jj - 3, letter) && at(jj - 2) == Some('-') && is(jj - 1, letter)))
                && is(jj + 1, letter)
                && ((at(jj + 2) == Some('-') && is(jj + 3, letter)) || is(jj + 2, letter))
            {
                break j + 1;
            }
            if j >= c.len() || ws(c[j]) {
                break j;
            }
            if word_punct(c[j - 1]) && em_dash(c, j).is_some() {
                break j;
            }
            j += 1;
        };
        chunks.push(c[i..end].to_vec());
        i = end;
    }
    chunks
}

fn blank(chunk: &[char]) -> bool {
    chunk.iter().all(|c| c.is_whitespace())
}

/// `textwrap.wrap(text, width)`; `None` where Python raises a `ValueError` for a width that is
/// not positive.
pub fn wrap(text: &str, width: isize) -> Option<Vec<String>> {
    let mut chunks = split(&munge(text));
    if width <= 0 {
        return None;
    }
    let width = width as usize;
    chunks.reverse();
    let mut lines: Vec<String> = Vec::new();
    while !chunks.is_empty() {
        let mut line: Vec<Vec<char>> = Vec::new();
        let mut length = 0usize;
        if chunks.last().is_some_and(|c| blank(c)) && !lines.is_empty() {
            chunks.pop();
        }
        while let Some(last) = chunks.last() {
            if length + last.len() <= width {
                length += last.len();
                line.push(chunks.pop().unwrap_or_default());
            } else {
                break;
            }
        }
        if chunks.last().is_some_and(|c| c.len() > width) {
            // `_handle_long_word`
            let space_left = width - length;
            let mut chunk = chunks.pop().unwrap_or_default();
            let mut end = space_left;
            if chunk.len() > space_left {
                if let Some(hyphen) = chunk[..space_left].iter().rposition(|c| *c == '-') {
                    if hyphen > 0 && chunk[..hyphen].iter().any(|c| *c != '-') {
                        end = hyphen + 1;
                    }
                }
            }
            let rest = chunk.split_off(end.min(chunk.len()));
            line.push(chunk);
            chunks.push(rest);
        }
        if line.last().is_some_and(|c| blank(c)) {
            line.pop();
        }
        if !line.is_empty() {
            lines.push(line.into_iter().flatten().collect());
        }
    }
    Some(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hyphens() {
        let text = "Look, goof-ball -- use the -b option!";
        let chunks: Vec<String> = split(&munge(text)).into_iter().map(|c| c.into_iter().collect()).collect();
        assert_eq!(chunks, ["Look,", " ", "goof-", "ball", " ", "--", " ", "use", " ", "the", " ", "-b", " ", "option!"]);
        assert_eq!(wrap("[01038170] 02   MASM Unknown", 50).unwrap(), ["[01038170] 02   MASM Unknown"]);
    }
}
