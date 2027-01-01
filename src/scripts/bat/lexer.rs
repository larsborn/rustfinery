//! A port of `refinery.lib.scripts.bat.lexer`.
//!
//! The lexer of the reference is a generator, and the parser changes the mode of the lexer
//! while the generator is suspended at a token. Code that follows a `yield` therefore runs
//! only when the next token is requested. This port keeps that order: a step of the lexer runs
//! up to its first token and leaves everything after it as a queue of deferred operations,
//! which are carried out when the lexer is asked to continue.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;

use super::model::{ArgVar, ArgVarFlags, BatError, BatResult, Ctrl, Redirect, RedirectIO, Target, Token};
use super::pystr::{self, ntpath};
use super::state::{BatchState, StateOptions};
use super::util::{batchint_or, clamp, uncaret, unquote};

const AMPERSAND: u16 = b'&' as u16;
const ANGLE_CLOSE: u16 = b'>' as u16;
const ANGLE_OPEN: u16 = b'<' as u16;
const ASTERIX: u16 = b'*' as u16;
const AT: u16 = b'@' as u16;
const BANG: u16 = b'!' as u16;
const CARET: u16 = b'^' as u16;
const COLON: u16 = b':' as u16;
const COMMA: u16 = b',' as u16;
const DOLLAR: u16 = b'$' as u16;
const EQUALS: u16 = b'=' as u16;
const LINEBREAK: u16 = b'\n' as u16;
const NINE: u16 = b'9' as u16;
const PAREN_CLOSE: u16 = b')' as u16;
const PAREN_OPEN: u16 = b'(' as u16;
const PERCENT: u16 = b'%' as u16;
const PIPE: u16 = b'|' as u16;
const QUOTE: u16 = b'"' as u16;
const SEMICOLON: u16 = b';' as u16;
const SLASH: u16 = b'/' as u16;
const ZERO: u16 = b'0' as u16;

fn is_whitespace(c: u16) -> bool {
    c == 0x20 || c == 0x09 || c == 0x0B
}

fn is_separator(c: u16) -> bool {
    is_whitespace(c) || c == SEMICOLON || c == COMMA || c == EQUALS
}

fn separator(c: u16) -> Option<Ctrl> {
    match c {
        AT => Some(Ctrl::At),
        COMMA => Some(Ctrl::Comma),
        EQUALS => Some(Ctrl::Equals),
        PAREN_CLOSE => Some(Ctrl::EndGroup),
        PAREN_OPEN => Some(Ctrl::NewGroup),
        SEMICOLON => Some(Ctrl::Semicolon),
        _ => None,
    }
}

fn u16s(code: &[u16]) -> String {
    String::from_utf16_lossy(code)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Text,
    Whitespace,
    Quote,
    Label,
    Gap,
    SetStarted,
    SetRegular,
    SetQuoted,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Mode::Text => "Text",
            Mode::Whitespace => "Whitespace",
            Mode::Quote => "Quote",
            Mode::Label => "Label",
            Mode::Gap => "Gap",
            Mode::SetStarted => "SetStarted",
            Mode::SetRegular => "SetRegular",
            Mode::SetQuoted => "SetQuoted",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    New,
    Env,
    Mod,
}

#[derive(Clone, Default)]
struct Cursor {
    offset: usize,
    modes: Vec<Mode>,
    token: Vec<u16>,
    subst_offset: isize,
    subst_buffer: Vec<u16>,
}

impl Cursor {
    fn eof(&self, size: usize) -> bool {
        if self.offset < size {
            return false;
        }
        let n = self.subst_buffer.len() as isize;
        n == 0 || self.subst_offset >= n
    }
}

/// What a step of the lexer leaves to do after a token it produced.
enum Op {
    Yield(Token),
    ModeReset,
    ModeFinish,
    ModeSwitch(Mode),
    SetMode(Mode),
    Consume,
    Append(u16),
    SetGroup(usize),
    /// A redirect waits for its target.
    Pending(RedirectIO),
    /// A redirect to a handle: the digit after the ampersand is still to be read.
    RedirectHandle(Redirect, u32),
    /// A colon in a command: a second colon makes it a comment, otherwise it is a label.
    Colon,
}

pub struct BatchLexer {
    pub text: Rc<str>,
    pub code: Rc<Vec<u16>>,
    pub labels: Rc<HashMap<String, usize>>,
    pub state: Rc<RefCell<BatchState>>,
    cursor: Cursor,
    resume: Option<Cursor>,
    pending_redirect: Option<RedirectIO>,
    caret: bool,
    group: usize,
    ops: VecDeque<Op>,
    tail_emitted: bool,
    finished: bool,
}

impl BatchLexer {
    pub fn new(text: &str, state: Option<Rc<RefCell<BatchState>>>) -> BatResult<BatchLexer> {
        let state = match state {
            Some(state) => state,
            None => Rc::new(RefCell::new(BatchState::new(StateOptions::default())?)),
        };
        let (code, labels) = Self::preparse(text);
        Ok(BatchLexer {
            text: Rc::from(text),
            code: Rc::new(code),
            labels: Rc::new(labels),
            state,
            cursor: Cursor::default(),
            resume: None,
            pending_redirect: None,
            caret: false,
            group: 0,
            ops: VecDeque::new(),
            tail_emitted: false,
            finished: true,
        })
    }

    /// A lexer for the same script and state, as `BatchLexer(lexer)` creates it.
    pub fn share(&self) -> BatchLexer {
        BatchLexer {
            text: self.text.clone(),
            code: self.code.clone(),
            labels: self.labels.clone(),
            state: self.state.clone(),
            cursor: Cursor::default(),
            resume: None,
            pending_redirect: None,
            caret: false,
            group: 0,
            ops: VecDeque::new(),
            tail_emitted: false,
            finished: true,
        }
    }

    pub fn parse_group(&mut self) {
        self.group += 1;
    }

    pub fn parse_label(&mut self) -> BatResult<()> {
        let m = self.mode();
        if m != Mode::Text || self.cursor.modes.len() != 1 {
            return Err(BatError::Emulator(format!("Switching to LABEL while in mode {}", m.name())));
        }
        self.mode_switch(Mode::Label);
        Ok(())
    }

    pub fn parse_set(&mut self) -> BatResult<()> {
        let m = self.mode();
        if m != Mode::Text || self.cursor.modes.len() != 1 {
            return Err(BatError::Emulator(format!("Switching to SET while in mode {}", m.name())));
        }
        self.mode_switch(Mode::SetStarted);
        Ok(())
    }

    /// The offset of the cursor in the script.
    pub fn offset(&self) -> usize {
        self.cursor.offset
    }

    /// The expansion of an argument variable such as `%1` or `%~dp0`; `None` as the number
    /// stands for `%*`.
    pub fn parse_arg_variable(&self, var: &ArgVar, star: bool) -> String {
        let state = self.state.borrow();
        let mut flags = var.flags;
        if star {
            return state.command_line().to_string();
        }
        let k = var.offset.unwrap_or(0) as usize;
        let mut argval = if k == 0 {
            match &state.name {
                Some(name) => name.clone(),
                None => return String::new(),
            }
        } else if k - 1 < state.args.len() {
            state.args[k - 1].clone()
        } else {
            return String::new();
        };
        if flags.0 == 0 {
            return argval;
        }
        let mut has_path = flags.has(ArgVarFlags::F);
        if flags.has(ArgVarFlags::Q) && argval.starts_with('"') && argval.ends_with('"') {
            let n = pystr::len(&argval);
            argval = pystr::slice(&argval, 1, n.saturating_sub(1)).to_string();
        }
        if flags.has(ArgVarFlags::S) && !has_path {
            flags.0 |= ArgVarFlags::F;
            has_path = true;
        }
        let mut out = String::new();
        if flags.has(ArgVarFlags::A) {
            out.push_str("--a--------");
        }
        if flags.has(ArgVarFlags::T) {
            out.push(' ');
            out.push_str(&state.start_time_text());
        }
        if flags.has(ArgVarFlags::Z) {
            out.push_str(&format!(" {}", state.sizeof_file(&argval)));
        }
        if has_path {
            out.push(' ');
            let full_path = state.resolve_path(&argval);
            let (drv, rest) = ntpath::splitdrive(&full_path);
            let (head, name) = ntpath::split(rest);
            let (name, ext) = ntpath::splitext(name);
            if flags.has(ArgVarFlags::D) {
                out.push_str(drv);
            }
            if flags.has(ArgVarFlags::P) {
                out.push_str(&ntpath::join(&head, &[""]));
            }
            if flags.has(ArgVarFlags::N) {
                out.push_str(name);
            }
            if flags.has(ArgVarFlags::X) {
                out.push_str(ext);
            }
        }
        pystr::lstrip(&out).to_string()
    }

    fn mode_reset(&mut self) {
        self.cursor.modes.truncate(1);
    }

    fn mode_finish(&mut self) -> BatResult<()> {
        if self.cursor.modes.len() <= 1 {
            return Err(BatError::Python("RuntimeError", "Trying to exit base mode.".into()));
        }
        self.cursor.modes.pop();
        Ok(())
    }

    fn mode_switch(&mut self, mode: Mode) {
        self.cursor.modes.push(mode);
    }

    fn mode(&self) -> Mode {
        *self.cursor.modes.last().unwrap_or(&Mode::Text)
    }

    fn set_mode(&mut self, mode: Mode) {
        if let Some(last) = self.cursor.modes.last_mut() {
            *last = mode;
        }
    }

    fn quick_save(&mut self) {
        self.resume = Some(self.cursor.clone());
    }

    fn quick_load(&mut self) -> BatResult<()> {
        match self.resume.take() {
            Some(resume) => {
                self.cursor = resume;
                Ok(())
            }
            None => Err(BatError::Python("RuntimeError", String::new())),
        }
    }

    fn current_char(&mut self) -> BatResult<u16> {
        loop {
            if self.cursor.subst_buffer.is_empty() {
                // The reference reads the script without a bounds check here, which is an
                // IndexError at the end of the script; see bugs/scripting-bat.md.
                let c = *self.code.get(self.cursor.offset).ok_or_else(BatError::index)?;
                if c == PERCENT {
                    self.cursor.offset += 1;
                    self.fill_substitution_buffer()?;
                    continue;
                }
                return Ok(c);
            }
            let n = self.cursor.subst_buffer.len() as isize;
            let offset = self.cursor.subst_offset;
            if offset >= n {
                let offset = (offset - n) as usize + self.cursor.offset;
                return self.code.get(offset).copied().ok_or_else(|| BatError::Emulator(String::new()));
            }
            if offset < 0 {
                return Ok(self.cursor.subst_buffer[(n + offset).max(0) as usize]);
            }
            return Ok(self.cursor.subst_buffer[offset as usize]);
        }
    }

    fn consume_char(&mut self) -> BatResult<()> {
        let cursor = &mut self.cursor;
        if !cursor.subst_buffer.is_empty() {
            let offset = cursor.subst_offset + 1;
            if offset >= cursor.subst_buffer.len() as isize {
                cursor.subst_buffer.clear();
                cursor.subst_offset = -1;
            } else {
                cursor.subst_offset = offset;
            }
        } else {
            let offset = cursor.offset + 1;
            if offset > self.code.len() {
                return Err(BatError::Python("EOFError", "Consumed a character beyond EOF.".into()));
            }
            cursor.offset = offset;
        }
        Ok(())
    }

    fn next_char(&mut self) -> BatResult<u16> {
        self.consume_char()?;
        self.current_char()
    }

    /// The value of the variable reference between two percent signs or exclamation marks.
    pub fn parse_env_variable(&self, var: &str) -> BatResult<String> {
        let state = self.state.borrow();
        if var.is_empty() {
            if state.cmdline {
                return Err(BatError::MissingVariable);
            }
            return Ok("%".to_string());
        }
        let (name, _, modifier) = pystr::partition(var, ":");
        let base = state.envar(name)?;
        if modifier.is_empty() || base.is_empty() {
            return Ok(base);
        }
        if modifier.contains('=') {
            let (old, _, new) = pystr::partition(modifier, "=");
            if old.is_empty() {
                return Ok(base);
            }
            if let Some(old) = old.strip_prefix('*') {
                let haystack = pystr::upper(&base);
                let Some(index) = haystack.find(&pystr::upper(old)) else { return Ok(base) };
                let index = haystack[..index].chars().count();
                return Ok(format!("{}{}", new, pystr::from(&base, index + pystr::len(old))));
            }
            return Ok(replace_ignorecase(&base, old, new));
        }
        let Some(modifier) = modifier.strip_prefix('~') else { return Err(BatError::Emulator(String::new())) };
        let (offset, _, length) = pystr::partition(modifier, ",");
        let size = pystr::len(&base) as i64;
        let mut offset = clamp(&batchint_or(offset, 0));
        if offset < 0 {
            offset = (size.saturating_add(offset)).max(0);
        }
        let end = if !length.is_empty() {
            let length = clamp(&batchint_or(length, 0));
            if length < 0 {
                (size.saturating_add(length)).max(0)
            } else {
                offset.saturating_add(length)
            }
        } else {
            size
        };
        let offset = offset.min(size) as usize;
        let end = end.min(size) as usize;
        Ok(pystr::slice(&base, offset, end).to_string())
    }

    /// Carries out what `emit_token` does before it yields; returns whether a redirect was
    /// completed.
    fn emit_token(&mut self) -> bool {
        let mut switched = false;
        if !self.cursor.token.is_empty() {
            let token = u16s(&self.cursor.token);
            if !token.is_empty() {
                if let Some(mut pr) = self.pending_redirect.take() {
                    pr.target = Target::File(unquote(&token));
                    self.mode_switch(Mode::Gap);
                    self.ops.push_back(Op::Yield(Token::Redirect(pr)));
                    switched = true;
                } else {
                    self.ops.push_back(Op::Yield(Token::Word(token)));
                }
            }
        }
        self.cursor.token.clear();
        switched
    }

    fn defer(&mut self, op: Op) {
        self.ops.push_back(op);
    }

    /// Starts lexing at an offset: the equivalent of creating the generator `tokens(offset)`.
    pub fn start(&mut self, offset: usize) {
        self.caret = false;
        self.group = 0;
        self.cursor = Cursor { offset, ..Cursor::default() };
        self.cursor.modes.push(Mode::Text);
        self.resume = None;
        self.pending_redirect = None;
        self.ops.clear();
        self.tail_emitted = false;
        self.finished = false;
    }

    /// The next token; `None` when the generator of the reference is exhausted. After an
    /// error, the lexer has no more tokens.
    pub fn next_token(&mut self) -> BatResult<Option<Token>> {
        if self.finished {
            return Ok(None);
        }
        let result = self.advance();
        if !matches!(result, Ok(Some(_))) {
            self.finished = true;
        }
        result
    }

    fn advance(&mut self) -> BatResult<Option<Token>> {
        let size = self.code.len();
        loop {
            while let Some(op) = self.ops.pop_front() {
                if let Some(token) = self.run(op)? {
                    return Ok(Some(token));
                }
            }
            if self.tail_emitted {
                return Ok(None);
            }
            if self.cursor.eof(size) {
                self.tail_emitted = true;
                self.emit_token();
                continue;
            }
            let c = self.current_char()?;
            let consumed = match self.mode() {
                Mode::Text => self.gobble_txt(c)?,
                Mode::Whitespace => self.gobble_whitespace(c)?,
                Mode::Quote => self.gobble_quote(c)?,
                Mode::Label => self.gobble_label(c)?,
                Mode::Gap => self.gobble_gap(c)?,
                Mode::SetStarted => self.gobble_set(c)?,
                Mode::SetRegular => self.gobble_set_regular(c)?,
                Mode::SetQuoted => self.gobble_quoted_set(c)?,
            };
            if consumed {
                self.defer(Op::Consume);
            }
        }
    }

    fn run(&mut self, op: Op) -> BatResult<Option<Token>> {
        match op {
            Op::Yield(token) => return Ok(Some(token)),
            Op::ModeReset => self.mode_reset(),
            Op::ModeFinish => self.mode_finish()?,
            Op::ModeSwitch(mode) => self.mode_switch(mode),
            Op::SetMode(mode) => self.set_mode(mode),
            Op::Consume => self.consume_char()?,
            Op::Append(c) => self.cursor.token.push(c),
            Op::SetGroup(g) => self.group = g,
            Op::Pending(redirect) => {
                self.pending_redirect = Some(redirect);
                self.mode_switch(Mode::Gap);
            }
            Op::RedirectHandle(how, source) => {
                let c = self.next_char()?;
                if !(ZERO..=NINE).contains(&c) {
                    return Err(BatError::unexpected(self.cursor.offset, u16s(&[c])));
                }
                self.consume_char()?;
                let target = Target::Handle((c - ZERO) as i32);
                return Ok(Some(Token::Redirect(RedirectIO { kind: how, source, target })));
            }
            Op::Colon => {
                if self.next_char()? == COLON {
                    self.ops.push_front(Op::Consume);
                    return Ok(Some(Token::Ctrl(Ctrl::Comment)));
                }
                return Ok(Some(Token::Ctrl(Ctrl::Label)));
            }
        }
        Ok(None)
    }

    fn check_line_break(&mut self, c: u16) -> bool {
        if c != LINEBREAK {
            return false;
        }
        if !self.caret {
            // caret is not reset until the next char!
            self.emit_token();
            self.defer(Op::ModeReset);
            self.defer(Op::Yield(Token::Ctrl(Ctrl::NewLine)));
        }
        self.defer(Op::Consume);
        true
    }

    fn check_caret(&mut self, c: u16) -> BatResult<bool> {
        if self.caret {
            self.cursor.token.push(c);
            self.caret = false;
            self.consume_char()?;
            Ok(true)
        } else if c == CARET {
            self.caret = true;
            self.consume_char()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn check_command_separators(&mut self, c: u16) -> bool {
        let token = if c == PAREN_CLOSE && self.group > 0 {
            let g = self.group;
            self.emit_token();
            self.defer(Op::Yield(Token::Ctrl(Ctrl::EndGroup)));
            self.defer(Op::ModeReset);
            self.defer(Op::Consume);
            self.defer(Op::SetGroup(g - 1));
            return true;
        } else if c == AMPERSAND {
            Ctrl::Ampersand
        } else if c == PIPE {
            Ctrl::Pipe
        } else {
            return false;
        };
        self.emit_token();
        self.defer(Op::ModeReset);
        self.defer(Op::Consume);
        self.defer(Op::Yield(Token::Ctrl(token)));
        true
    }

    fn check_quote_start(&mut self, c: u16) -> BatResult<bool> {
        if c != QUOTE {
            return Ok(false);
        }
        self.cursor.token.push(c);
        self.mode_switch(Mode::Quote);
        self.caret = false;
        self.consume_char()?;
        Ok(true)
    }

    fn check_redirect_io(&mut self, c: u16) -> BatResult<bool> {
        if c != ANGLE_OPEN && c != ANGLE_CLOSE {
            return Ok(false);
        }
        let output = c != ANGLE_OPEN;
        let token = &mut self.cursor.token;
        let source = if token.len() == 1 && (ZERO..=NINE).contains(&token[0]) {
            let source = (token[0] - ZERO) as u32;
            token.clear();
            source
        } else {
            u32::from(output)
        };
        let mut c = self.next_char()?;
        let how = if !output {
            Redirect::In
        } else if c == ANGLE_CLOSE {
            c = self.next_char()?;
            Redirect::OutAppend
        } else {
            Redirect::OutCreate
        };
        self.emit_token();
        if c != AMPERSAND {
            self.defer(Op::Pending(RedirectIO::new(how, source)));
        } else {
            self.defer(Op::RedirectHandle(how, source));
        }
        Ok(true)
    }

    fn fill_substitution_buffer(&mut self) -> BatResult<()> {
        if !self.cursor.subst_buffer.is_empty() {
            return Ok(());
        }
        let code = self.code.clone();
        let cmdline = self.state.borrow().cmdline;
        let start = self.cursor.offset;
        let mut var_resume: Option<usize> = None;
        let mut var_dollar: usize = 0;
        let mut var_cmdarg = Some(ArgVar::default());
        let mut variable: Option<String> = None;
        let mut phase = Phase::New;

        for current in start..code.len() {
            let c = code[current];
            if c == LINEBREAK {
                break;
            } else if c == PERCENT {
                let var_name = u16s(&code[start..current]);
                match self.parse_env_variable(&var_name) {
                    Ok(value) => variable = Some(value),
                    Err(BatError::MissingVariable) => {
                        if var_resume.is_none() && !cmdline {
                            var_resume = Some(current + 1);
                        }
                        break;
                    }
                    Err(error) => return Err(error),
                }
            } else if let (Some(arg), false) = (var_cmdarg.as_mut(), cmdline) {
                if (ZERO..=NINE).contains(&c) {
                    arg.offset = Some((c - ZERO) as u32);
                    let arg = arg.clone();
                    variable = Some(self.parse_arg_variable(&arg, false));
                } else if c == ASTERIX && start == current {
                    let arg = arg.clone();
                    variable = Some(self.parse_arg_variable(&arg, true));
                }
            }
            if let Some(value) = &variable {
                self.cursor.subst_offset = 0;
                self.cursor.subst_buffer.extend(value.encode_utf16());
                var_resume = Some(current + 1);
                break;
            }
            match phase {
                Phase::Mod => var_cmdarg = None,
                Phase::Env => {
                    if c == COLON {
                        if let Some(arg) = var_cmdarg.as_mut() {
                            arg.path = Some(u16s(&code[var_dollar..current]));
                        }
                        var_resume = Some(current + 1);
                    }
                }
                Phase::New => {
                    if c == DOLLAR {
                        var_dollar = current + 1;
                        phase = Phase::Env;
                        continue;
                    }
                    if c == COLON {
                        var_cmdarg = None;
                        var_resume = Some(current + 1);
                        phase = Phase::Mod;
                        continue;
                    }
                    let Some(arg) = var_cmdarg.as_mut() else { continue };
                    match ArgVarFlags::from_token(c as u32) {
                        Some(flag) => arg.flags.0 |= flag,
                        None => {
                            var_cmdarg = None;
                            continue;
                        }
                    }
                    if !arg.flags.has(ArgVarFlags::Q) {
                        var_cmdarg = None;
                    }
                }
            }
        }
        match var_resume {
            Some(resume) if variable.is_some() || !cmdline => self.cursor.offset = resume,
            _ if cmdline => {
                self.cursor.subst_offset = 0;
                self.cursor.subst_buffer.push(PERCENT);
            }
            _ => {}
        }
        Ok(())
    }

    fn gobble_label(&mut self, c: u16) -> BatResult<bool> {
        if self.check_line_break(c) {
            return Ok(false);
        }
        self.cursor.token.push(c);
        Ok(true)
    }

    fn gobble_quote(&mut self, c: u16) -> BatResult<bool> {
        if self.check_line_break(c) {
            return Ok(false);
        }
        self.cursor.token.push(c);
        if c == QUOTE {
            self.mode_finish()?;
        }
        Ok(true)
    }

    fn gobble_whitespace(&mut self, c: u16) -> BatResult<bool> {
        if is_whitespace(c) {
            self.cursor.token.push(c);
            return Ok(true);
        }
        self.mode_finish()?;
        let word = u16s(&self.cursor.token);
        self.cursor.token.clear();
        self.defer(Op::Yield(Token::Word(word)));
        Ok(false)
    }

    fn gobble_quoted_set(&mut self, c: u16) -> BatResult<bool> {
        if c == QUOTE {
            self.consume_char()?;
            self.cursor.token.push(QUOTE);
            self.quick_save();
            return Ok(false);
        }
        if c == LINEBREAK {
            if self.resume.is_none() {
                self.emit_token();
                self.defer(Op::ModeReset);
                self.defer(Op::Yield(Token::Ctrl(Ctrl::NewLine)));
                return Ok(true);
            } else if self.caret {
                self.caret = false;
                return Ok(true);
            } else {
                self.quick_load()?;
                self.emit_token();
                return Ok(false);
            }
        }
        if self.resume.is_some() {
            if c == CARET {
                self.caret = !self.caret;
            } else if !self.caret && ((c == PAREN_CLOSE && self.group > 0) || c == PIPE || c == AMPERSAND) {
                self.quick_load()?;
                self.emit_token();
                self.defer(Op::ModeFinish);
                // after a quick load, the ending quote was already consumed.
                return Ok(false);
            }
        }
        self.cursor.token.push(c);
        Ok(true)
    }

    fn gobble_set(&mut self, c: u16) -> BatResult<bool> {
        if self.check_line_break(c) {
            return Ok(false);
        }
        if is_whitespace(c) {
            self.emit_token();
            self.defer(Op::Append(c));
            self.defer(Op::ModeSwitch(Mode::Whitespace));
            return Ok(true);
        }
        if c == SLASH && self.pending_redirect.is_none() {
            self.emit_token();
            self.defer(Op::Append(c));
            return Ok(true);
        }
        if self.cursor.token.is_empty() && c == QUOTE {
            self.caret = false;
            self.cursor.token.push(c);
            self.set_mode(Mode::SetQuoted);
            return Ok(true);
        }
        if self.check_caret(c)? {
            return Ok(false);
        }
        if c == EQUALS {
            self.emit_token();
            self.defer(Op::Yield(Token::Ctrl(Ctrl::Equals)));
            self.defer(Op::SetMode(Mode::SetRegular));
            return Ok(true);
        }
        if self.check_quote_start(c)? {
            return Ok(false);
        }
        if self.check_command_separators(c) {
            return Ok(false);
        }
        if self.check_redirect_io(c)? {
            return Ok(false);
        }
        self.cursor.token.push(c);
        Ok(true)
    }

    fn common_token_checks(&mut self, c: u16) -> BatResult<bool> {
        Ok(self.check_line_break(c)
            || self.check_caret(c)?
            || self.check_quote_start(c)?
            || self.check_command_separators(c)
            || self.check_redirect_io(c)?)
    }

    fn gobble_set_regular(&mut self, c: u16) -> BatResult<bool> {
        if self.common_token_checks(c)? {
            return Ok(false);
        }
        if self.pending_redirect.is_some() && is_whitespace(c) {
            if let Some(mut pr) = self.pending_redirect.take() {
                pr.target = Target::File(unquote(&u16s(&self.cursor.token)));
                self.cursor.token.clear();
                self.defer(Op::Yield(Token::Redirect(pr)));
            }
        }
        self.defer(Op::Append(c));
        Ok(true)
    }

    fn gobble_gap(&mut self, c: u16) -> BatResult<bool> {
        if is_separator(c) {
            return Ok(true);
        }
        self.mode_finish()?;
        Ok(false)
    }

    fn gobble_txt(&mut self, c: u16) -> BatResult<bool> {
        if self.common_token_checks(c)? {
            return Ok(false);
        }
        if is_whitespace(c) {
            self.emit_token();
            self.defer(Op::Append(c));
            self.defer(Op::ModeSwitch(Mode::Whitespace));
            return Ok(true);
        }
        if c == SLASH && self.pending_redirect.is_none() {
            self.emit_token();
        }
        if c == COLON {
            if self.pending_redirect.is_some() {
                self.cursor.token.push(c);
                return Ok(true);
            }
            let delayexpand = self.state.borrow().delayexpand();
            if delayexpand && self.cursor.token.iter().filter(|x| **x == BANG).count() % 2 == 1 {
                self.cursor.token.push(c);
                return Ok(true);
            }
            if self.cursor.token.first() == Some(&SLASH) {
                self.cursor.token.push(c);
                return Ok(true);
            }
            if self.emit_token() {
                return Ok(false);
            }
            self.defer(Op::Colon);
            return Ok(false);
        }
        if let Some(ctrl) = separator(c) {
            if self.emit_token() {
                return Ok(false);
            }
            self.defer(Op::Yield(Token::Ctrl(ctrl)));
            return Ok(true);
        }
        self.defer(Op::Append(c));
        Ok(true)
    }

    /// The name of a label, given the text that follows the colon.
    pub fn label(text: &str, uppercase: bool) -> String {
        let text = pystr::lstrip(text);
        // re.split('([\x20\t\v])', text): parts and separators alternate
        let mut parts: Vec<String> = vec![String::new()];
        for c in text.chars() {
            if matches!(c, ' ' | '\t' | '\x0b') {
                parts.push(c.to_string());
                parts.push(String::new());
            } else if let Some(last) = parts.last_mut() {
                last.push(c);
            }
        }
        let mut k = 0;
        while k < parts.len() {
            let (trailing, part) = uncaret(&parts[k], true);
            if !trailing {
                parts[k] = part;
                parts.truncate(k + 1);
                break;
            }
            let n = pystr::len(&part);
            parts[k] = pystr::upto(&part, n.saturating_sub(1)).to_string();
            k += 2;
        }
        let label = parts.concat();
        if uppercase {
            pystr::upper(&label)
        } else {
            label
        }
    }

    fn preparse(text: &str) -> (Vec<u16>, HashMap<String, usize>) {
        let mut labels = HashMap::new();
        let mut lines = pystr::splitlines(text, false);
        let n = pystr::len(text);
        let tail = pystr::from(text, n.saturating_sub(10));
        if pystr::splitlines(tail, false) != pystr::splitlines(&format!("{}\n", tail), false) {
            // the text had a trailing line break, which is swallowed by the splitlines method
            lines.push("");
        }
        let mut utf16: Vec<u16> = Vec::with_capacity(text.len());
        for (k, line) in lines.iter().enumerate() {
            if k > 0 {
                utf16.push(LINEBREAK);
            }
            if line.is_empty() {
                continue;
            }
            let offset = utf16.len();
            // re.search('^@?[\s]*:', line)
            let rest = line.strip_prefix('@').unwrap_or(line);
            let rest = pystr::lstrip(rest);
            if let Some(after) = rest.strip_prefix(':') {
                let p = line[..line.len() - after.len()].encode_utf16().count();
                let lb = Self::label(after, true);
                if !lb.is_empty() {
                    labels.entry(lb).or_insert(offset + p - 1);
                }
            }
            utf16.extend(line.encode_utf16());
        }
        (utf16, labels)
    }
}

/// `re.sub(re.escape(old), lambda m: new, base, flags=re.IGNORECASE)`.
fn replace_ignorecase(base: &str, old: &str, new: &str) -> String {
    use super::unidata::re_fold as fold;
    let hay: Vec<char> = base.chars().collect();
    let needle: Vec<char> = old.chars().map(fold).collect();
    let mut out = String::with_capacity(base.len());
    let mut i = 0;
    while i < hay.len() {
        if i + needle.len() <= hay.len() && hay[i..i + needle.len()].iter().zip(&needle).all(|(a, b)| fold(*a) == *b) {
            out.push_str(new);
            i += needle.len();
        } else {
            out.push(hay[i]);
            i += 1;
        }
    }
    out
}
