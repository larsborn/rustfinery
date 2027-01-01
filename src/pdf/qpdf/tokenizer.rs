//! `QPDFTokenizer`: a port of the state machine of qpdf, which reads one token at a time.

use super::input::Input;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Bad,
    ArrayClose,
    ArrayOpen,
    BraceClose,
    BraceOpen,
    DictClose,
    DictOpen,
    Integer,
    Name,
    Real,
    String,
    Null,
    Bool,
    Word,
    Eof,
}

#[derive(Clone, Debug)]
pub struct Token {
    pub kind: Kind,
    /// The decoded value for names and strings, the raw text otherwise.
    pub value: Vec<u8>,
    pub error: Option<&'static str>,
}

impl Token {
    pub fn is_word(&self, word: &str) -> bool {
        self.kind == Kind::Word && self.value == word.as_bytes()
    }

    pub fn is_integer(&self) -> bool {
        self.kind == Kind::Integer
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    BeforeToken,
    InComment,
    Lt,
    Gt,
    InString,
    Name,
    NameHex1,
    NameHex2,
    Number,
    Real,
    StringAfterCr,
    StringEscape,
    CharCode,
    Literal,
    InHexstring,
    InHexstring2nd,
    Sign,
    Decimal,
    TokenReady,
}

/// `QPDFTokenizer::is_delimiter`.
pub fn is_delimiter(ch: u8) -> bool {
    matches!(
        ch,
        b' ' | b'\n' | b'/' | b'(' | b')' | b'{' | b'}' | b'<' | b'>' | b'[' | b']' | b'%' | b'\t' | b'\r' | 0x0b | 0x0c | 0
    )
}

/// `QUtil::is_space`.
pub fn is_space(ch: u8) -> bool {
    matches!(ch, b' ' | b'\n' | b'\r' | b'\t' | 0x0c | 0x0b)
}

fn tokenizer_space(ch: u8) -> bool {
    ch == 0 || is_space(ch)
}

/// `QUtil::hex_decode_char`: the value of a hex digit, or 16.
pub fn hex_value(ch: u8) -> u8 {
    match ch {
        b'0'..=b'9' => ch - b'0',
        b'a'..=b'f' => ch - b'a' + 10,
        b'A'..=b'F' => ch - b'A' + 10,
        _ => 16,
    }
}

struct Machine {
    state: State,
    kind: Kind,
    val: Vec<u8>,
    raw: Vec<u8>,
    error: Option<&'static str>,
    before_token: bool,
    in_token: bool,
    string_depth: usize,
    char_code: u32,
    hex_char: u8,
    digit_count: u32,
    bad: bool,
}

impl Machine {
    fn new() -> Machine {
        Machine {
            state: State::BeforeToken,
            kind: Kind::Bad,
            val: Vec::new(),
            raw: Vec::new(),
            error: None,
            before_token: true,
            in_token: false,
            string_depth: 0,
            char_code: 0,
            hex_char: 0,
            digit_count: 0,
            bad: false,
        }
    }

    fn ready(&mut self, kind: Kind) {
        self.kind = kind;
        self.state = State::TokenReady;
    }

    /// Ends the token at a character that belongs to the next token.
    fn ready_unread(&mut self, kind: Kind) {
        self.kind = kind;
        self.in_token = false;
        self.state = State::TokenReady;
    }

    fn handle(&mut self, ch: u8) {
        match self.state {
            State::InComment => self.in_comment(ch),
            State::Lt => self.in_lt(ch),
            State::Gt => self.in_gt(ch),
            State::InString => self.in_string(ch),
            State::Name => self.in_name(ch),
            State::Number => self.in_number(ch),
            State::Real => self.in_real(ch),
            State::StringAfterCr => self.in_string_after_cr(ch),
            State::StringEscape => self.in_string_escape(ch),
            State::CharCode => self.in_char_code(ch),
            State::Literal => self.in_literal(ch),
            State::InHexstring => self.in_hexstring(ch),
            State::InHexstring2nd => self.in_hexstring_2nd(ch),
            State::NameHex1 => self.in_name_hex1(ch),
            State::NameHex2 => self.in_name_hex2(ch),
            State::Sign => self.in_sign(ch),
            State::Decimal => self.in_decimal(ch),
            State::BeforeToken => self.in_before_token(ch),
            State::TokenReady => {}
        }
    }

    fn in_before_token(&mut self, ch: u8) {
        if tokenizer_space(ch) {
            self.before_token = true;
            self.in_token = false;
        } else if ch == b'%' {
            self.before_token = true;
            self.in_token = false;
            self.state = State::InComment;
        } else {
            self.before_token = false;
            self.in_token = true;
            self.in_top(ch);
        }
    }

    fn in_top(&mut self, ch: u8) {
        match ch {
            b'(' => {
                self.string_depth = 1;
                self.state = State::InString;
            }
            b'<' => self.state = State::Lt,
            b'>' => self.state = State::Gt,
            b')' => {
                self.error = Some("unexpected )");
                self.ready(Kind::Bad);
            }
            b'[' => self.ready(Kind::ArrayOpen),
            b']' => self.ready(Kind::ArrayClose),
            b'{' => self.ready(Kind::BraceOpen),
            b'}' => self.ready(Kind::BraceClose),
            b'/' => {
                self.state = State::Name;
                self.val.push(ch);
            }
            b'0'..=b'9' => self.state = State::Number,
            b'+' | b'-' => self.state = State::Sign,
            b'.' => self.state = State::Decimal,
            _ => self.state = State::Literal,
        }
    }

    fn in_comment(&mut self, ch: u8) {
        if ch == b'\r' || ch == b'\n' {
            self.state = State::BeforeToken;
        }
    }

    fn in_string(&mut self, ch: u8) {
        match ch {
            b'\\' => self.state = State::StringEscape,
            b'(' => {
                self.val.push(ch);
                self.string_depth += 1;
            }
            b')' => {
                self.string_depth -= 1;
                if self.string_depth == 0 {
                    self.ready(Kind::String);
                    return;
                }
                self.val.push(ch);
            }
            b'\r' => {
                self.val.push(b'\n');
                self.state = State::StringAfterCr;
            }
            _ => self.val.push(ch),
        }
    }

    fn in_name(&mut self, ch: u8) {
        if is_delimiter(ch) {
            let kind = if self.bad { Kind::Bad } else { Kind::Name };
            self.ready_unread(kind);
        } else if ch == b'#' {
            self.char_code = 0;
            self.state = State::NameHex1;
        } else {
            self.val.push(ch);
        }
    }

    fn in_name_hex1(&mut self, ch: u8) {
        self.hex_char = ch;
        let h = hex_value(ch);
        if h < 16 {
            self.char_code = (h as u32) << 4;
            self.state = State::NameHex2;
        } else {
            self.error = Some("name with stray # will not work with PDF >= 1.2");
            self.val.push(0);
            self.state = State::Name;
            self.in_name(ch);
        }
    }

    fn in_name_hex2(&mut self, ch: u8) {
        let h = hex_value(ch);
        if h < 16 {
            self.char_code |= h as u32;
        } else {
            self.error = Some("name with stray # will not work with PDF >= 1.2");
            self.val.push(0);
            self.val.push(self.hex_char);
            self.state = State::Name;
            self.in_name(ch);
            return;
        }
        if self.char_code == 0 {
            self.error = Some("null character not allowed in name token");
            self.val.extend_from_slice(b"#00");
            self.state = State::Name;
            self.bad = true;
        } else {
            self.val.push(self.char_code as u8);
            self.state = State::Name;
        }
    }

    fn in_sign(&mut self, ch: u8) {
        if ch.is_ascii_digit() {
            self.state = State::Number;
        } else if ch == b'.' {
            self.state = State::Decimal;
        } else {
            self.state = State::Literal;
            self.in_literal(ch);
        }
    }

    fn in_decimal(&mut self, ch: u8) {
        if ch.is_ascii_digit() {
            self.state = State::Real;
        } else {
            self.state = State::Literal;
            self.in_literal(ch);
        }
    }

    fn in_number(&mut self, ch: u8) {
        if ch.is_ascii_digit() {
        } else if ch == b'.' {
            self.state = State::Real;
        } else if is_delimiter(ch) {
            self.ready_unread(Kind::Integer);
        } else {
            self.state = State::Literal;
        }
    }

    fn in_real(&mut self, ch: u8) {
        if ch.is_ascii_digit() {
        } else if is_delimiter(ch) {
            self.ready_unread(Kind::Real);
        } else {
            self.state = State::Literal;
        }
    }

    fn in_string_escape(&mut self, ch: u8) {
        self.state = State::InString;
        match ch {
            b'0'..=b'7' => {
                self.state = State::CharCode;
                self.char_code = 0;
                self.digit_count = 0;
                self.in_char_code(ch);
            }
            b'n' => self.val.push(b'\n'),
            b'r' => self.val.push(b'\r'),
            b't' => self.val.push(b'\t'),
            b'b' => self.val.push(0x08),
            b'f' => self.val.push(0x0c),
            b'\n' => {}
            b'\r' => self.state = State::StringAfterCr,
            _ => self.val.push(ch),
        }
    }

    fn in_string_after_cr(&mut self, ch: u8) {
        self.state = State::InString;
        if ch != b'\n' {
            self.in_string(ch);
        }
    }

    fn in_lt(&mut self, ch: u8) {
        if ch == b'<' {
            self.ready(Kind::DictOpen);
            return;
        }
        self.state = State::InHexstring;
        self.in_hexstring(ch);
    }

    fn in_gt(&mut self, ch: u8) {
        if ch == b'>' {
            self.ready(Kind::DictClose);
        } else {
            self.error = Some("unexpected >");
            self.ready_unread(Kind::Bad);
        }
    }

    fn in_literal(&mut self, ch: u8) {
        if is_delimiter(ch) {
            let kind = match self.raw.as_slice() {
                b"true" | b"false" => Kind::Bool,
                b"null" => Kind::Null,
                _ => Kind::Word,
            };
            self.ready_unread(kind);
        }
    }

    fn in_hexstring(&mut self, ch: u8) {
        let h = hex_value(ch);
        if h < 16 {
            self.char_code = (h as u32) << 4;
            self.state = State::InHexstring2nd;
        } else if ch == b'>' {
            self.ready(Kind::String);
        } else if tokenizer_space(ch) {
        } else {
            self.error = Some("invalid character in hexstring");
            self.ready(Kind::Bad);
        }
    }

    fn in_hexstring_2nd(&mut self, ch: u8) {
        let h = hex_value(ch);
        if h < 16 {
            self.val.push((self.char_code as u8) | h);
            self.state = State::InHexstring;
        } else if ch == b'>' {
            self.val.push(self.char_code as u8);
            self.ready(Kind::String);
        } else if tokenizer_space(ch) {
        } else {
            self.error = Some("invalid character in hexstring");
            self.ready(Kind::Bad);
        }
    }

    fn in_char_code(&mut self, ch: u8) {
        let mut handled = false;
        if (b'0'..=b'7').contains(&ch) {
            self.char_code = 8 * self.char_code + (ch - b'0') as u32;
            self.digit_count += 1;
            if self.digit_count < 3 {
                return;
            }
            handled = true;
        }
        self.val.push((self.char_code % 256) as u8);
        self.state = State::InString;
        if !handled {
            self.in_string(ch);
        }
    }

    fn present_eof(&mut self) {
        match self.state {
            State::Name
            | State::NameHex1
            | State::NameHex2
            | State::Number
            | State::Real
            | State::Sign
            | State::Decimal
            | State::Literal => {
                // Push any delimiter to the state machine to finish off the final token.
                self.handle(0x0c);
                if self.in_token {
                    self.raw.push(0x0c);
                }
                self.in_token = true;
            }
            State::BeforeToken => self.kind = Kind::Eof,
            State::InComment => self.kind = Kind::Bad,
            State::TokenReady => {}
            _ => {
                self.kind = Kind::Bad;
                self.error = Some("EOF while reading token");
            }
        }
        self.state = State::TokenReady;
    }
}

/// `QPDFTokenizer::readToken` with `allowEOF` set (as qpdf's own tokenizer has it) and bad
/// tokens allowed. A positive `max_len` ends a longer token as a bad one.
pub fn read_token(input: &mut Input, max_len: usize) -> Token {
    let mut m = Machine::new();
    let mut offset = input.tell();
    let mut pos = input.tell();
    let data_len = input.len();
    while m.state != State::TokenReady {
        if pos >= data_len {
            m.present_eof();
        } else {
            let ch = input.peek_at(pos).unwrap();
            pos += 1;
            m.handle(ch);
            if m.before_token {
                offset += 1;
            }
            if m.in_token {
                m.raw.push(ch);
            }
            if max_len > 0 && m.raw.len() >= max_len && m.state != State::TokenReady {
                m.kind = Kind::Bad;
                m.state = State::TokenReady;
                m.error = Some("exceeded allowable length while reading token");
            }
        }
    }
    // fastUnread: give back the character that ended the token if it belongs to the next one.
    if !m.in_token && !m.before_token && pos > 0 {
        pos -= 1;
    }
    input.seek(pos);
    if m.kind != Kind::Eof {
        input.set_last_offset(offset);
    }
    let value = match m.kind {
        Kind::Name | Kind::String => m.val,
        _ => m.raw,
    };
    Token { kind: m.kind, value, error: m.error }
}
