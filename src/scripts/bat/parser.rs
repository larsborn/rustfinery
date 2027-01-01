//! A port of `refinery.lib.scripts.bat.parser`.
//!
//! The parser of the reference is a generator that yields one sequence at a time, so that the
//! emulator runs a line before the next one is read; variables are expanded by the lexer with
//! the state of that moment. `BatchParser::start` and `BatchParser::next_parsed` keep this
//! laziness.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use indexmap::IndexMap;
use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive, Zero};

use super::lexer::BatchLexer;
use super::model::*;
use super::pystr;
use super::state::BatchState;
use super::util::{batchint, batchint_or, unquote, BatchRange};

pub struct BatchParser {
    pub lexer: BatchLexer,
    preview: VecDeque<(Token, usize)>,
    done: bool,
    parsing: bool,
}

impl BatchParser {
    pub fn new(text: &str, state: Option<Rc<RefCell<BatchState>>>) -> BatResult<BatchParser> {
        Ok(BatchParser { lexer: BatchLexer::new(text, state)?, preview: VecDeque::new(), done: false, parsing: false })
    }

    /// A parser for the same script and state, as `BatchParser(parser)` creates it.
    pub fn share(&self) -> BatchParser {
        BatchParser { lexer: self.lexer.share(), preview: VecDeque::new(), done: false, parsing: false }
    }

    pub fn state(&self) -> &Rc<RefCell<BatchState>> {
        &self.lexer.state
    }

    // The class LookAhead with a scope of one token.

    fn collect(&mut self) -> BatResult<()> {
        while self.preview.is_empty() {
            match self.lexer.next_token()? {
                Some(token) => self.preview.push_back((token, self.lexer.offset())),
                None => break,
            }
        }
        Ok(())
    }

    fn offset(&self) -> usize {
        match self.preview.front() {
            Some((_, offset)) => *offset,
            None => self.lexer.code.len(),
        }
    }

    fn peek(&self) -> Token {
        match self.preview.front() {
            Some((token, _)) => token.clone(),
            None => Token::EOF,
        }
    }

    /// `next(tokens)`; running out of tokens is a `StopIteration` in the reference, which
    /// ends the emulation with a `RuntimeError` because it happens inside a generator.
    fn next(&mut self) -> BatResult<Token> {
        if self.done {
            return Err(BatError::stop_iteration());
        }
        match self.preview.pop_front() {
            Some((token, _)) => {
                self.collect()?;
                Ok(token)
            }
            None => {
                self.done = true;
                Err(BatError::stop_iteration())
            }
        }
    }

    fn pop(&mut self, values: &[Ctrl]) -> BatResult<bool> {
        let Some((token, _)) = self.preview.front() else {
            return Ok(values.contains(&Ctrl::EndOfFile));
        };
        if !values.is_empty() && !values.iter().any(|v| token.is(*v)) {
            return Ok(false);
        }
        self.next()?;
        Ok(true)
    }

    fn pop_nonspace(&mut self) -> BatResult<Option<Token>> {
        let Some((peek, _)) = self.preview.front() else { return Ok(None) };
        if peek.isspace() || peek.is_redirect() {
            return Ok(None);
        }
        Ok(Some(self.next()?))
    }

    fn pop_string(&mut self, key: &str) -> BatResult<bool> {
        let Some((peek, _)) = self.preview.front() else { return Ok(false) };
        if peek.is_redirect() || peek.upper() != key {
            return Ok(false);
        }
        self.next()?;
        Ok(true)
    }

    fn skip_space(&mut self) -> BatResult<()> {
        loop {
            let t = self.peek();
            if t.is(Ctrl::NewLine) || !t.isspace() {
                return Ok(());
            }
            self.next()?;
        }
    }

    fn consume_nonspace_words(&mut self) -> BatResult<String> {
        self.skip_space()?;
        let mut fused = String::new();
        while let Some(token) = self.pop_nonspace()? {
            fused.push_str(token.text());
        }
        Ok(fused)
    }

    fn word(&mut self) -> BatResult<Token> {
        self.skip_space()?;
        let token = self.next()?;
        if let Token::Redirect(r) = &token {
            return Err(BatError::unexpected(self.offset(), r.to_string()));
        }
        Ok(token)
    }

    fn drop_and_peek(&mut self) -> BatResult<Token> {
        self.next()?;
        Ok(self.peek())
    }

    fn token_string(token: &Token) -> String {
        match token {
            Token::Redirect(r) => r.to_string(),
            other => other.text().to_string(),
        }
    }

    fn skip_prefix(&mut self) -> BatResult<usize> {
        let mut token = self.peek();
        let mut at = 0;
        loop {
            match &token {
                Token::Word(w) => {
                    if !pystr::isspace(w) {
                        break;
                    }
                }
                Token::Ctrl(Ctrl::At) => at += 1,
                Token::Ctrl(Ctrl::Semicolon | Ctrl::Comma | Ctrl::Equals) => at = 0,
                _ => break,
            }
            token = self.drop_and_peek()?;
        }
        Ok(at)
    }

    fn command(
        &mut self,
        parent: &Rc<Link>,
        redirects: IndexMap<u32, RedirectIO>,
        in_group: bool,
        silenced: bool,
    ) -> BatResult<Rc<AstCommand>> {
        let offset = self.offset();
        let mut redirects = redirects;
        let mut tok = self.peek();
        let mut cmd: Vec<Frag> = Vec::new();

        let mut eat_token = false;
        let mut add_space = false;
        let mut nsp_merge = true;
        let mut nonspace = String::new();

        if redirects.is_empty() {
            let tok_upper = tok.upper();
            let mut first = Frag::of(&tok);
            if tok_upper.starts_with("ECHO") {
                if pystr::len(&tok_upper) > 4 && pystr::at(&tok_upper, 4) == Some('.') {
                    cmd.push(Frag::word(pystr::upto(tok.text(), 4)));
                    cmd.push(Frag::word(" "));
                    first = Frag::word(pystr::from(tok.text(), 5));
                    add_space = false;
                } else {
                    add_space = true;
                    eat_token = true;
                }
            } else if tok_upper == "SET" {
                self.lexer.parse_set()?;
                nsp_merge = false;
            } else if tok_upper == "GOTO" {
                nsp_merge = false;
            }
            if add_space || !nsp_merge {
                cmd.push(first);
            } else {
                nonspace.push_str(&first.text);
            }
            tok = self.drop_and_peek()?;
        }

        loop {
            if matches!(tok, Token::Ctrl(Ctrl::Ampersand | Ctrl::Pipe | Ctrl::NewLine | Ctrl::EndOfFile)) {
                break;
            }
            if in_group && tok.is(Ctrl::EndGroup) {
                break;
            }
            if let Token::Redirect(r) = &tok {
                redirects.insert(r.source, r.clone());
            } else if add_space {
                add_space = false;
                let mut frag = Frag::of(&tok);
                if !tok.isspace() {
                    cmd.push(Frag::word(" "));
                    if eat_token {
                        frag = Frag::word(pystr::from(tok.text(), 1));
                    }
                }
                if !frag.text.is_empty() {
                    cmd.push(frag);
                }
            } else if !nsp_merge {
                cmd.push(Frag::of(&tok));
            } else if tok.isspace() || tok.text().starts_with('/') {
                if !nonspace.is_empty() {
                    cmd.push(Frag::word(std::mem::take(&mut nonspace)));
                }
                cmd.push(Frag::of(&tok));
            } else {
                nonspace.push_str(tok.text());
            }
            tok = self.drop_and_peek()?;
        }
        if !nonspace.is_empty() {
            cmd.push(Frag::word(nonspace));
        }
        Ok(Rc::new(AstCommand {
            link: Link::new(Kind::Command, Some(parent)),
            offset,
            silenced,
            redirects,
            fragments: cmd,
            substituted: false,
        }))
    }

    fn redirects(&mut self) -> BatResult<IndexMap<u32, RedirectIO>> {
        let mut redirects = IndexMap::new();
        while let Token::Redirect(r) = self.peek() {
            redirects.insert(r.source, r);
            self.pop(&[])?;
            self.skip_space()?;
        }
        Ok(redirects)
    }

    fn pipeline(&mut self, parent: Option<&Rc<Link>>, in_group: bool, silenced: bool) -> BatResult<Option<Rc<AstPipeline>>> {
        let link = Link::new(Kind::Pipeline, parent);
        let offset = self.offset();
        let pipeline_silenced = silenced;
        let mut silenced = silenced;
        let mut parts = Vec::new();
        loop {
            let redirects = self.redirects()?;
            let part = if self.peek().is(Ctrl::NewGroup) {
                Part::Group(self.group(&link, redirects, silenced)?)
            } else {
                Part::Command(self.command(&link, redirects, in_group, silenced)?)
            };
            parts.push(part);
            if !self.pop(&[Ctrl::Pipe])? || self.peek().is(Ctrl::Pipe) {
                break;
            }
            silenced = self.skip_prefix()? > 0;
        }
        Ok(Some(Rc::new(AstPipeline { link, offset, silenced: pipeline_silenced, parts })))
    }

    fn ifthen(&mut self, parent: Option<&Rc<Link>>, in_group: bool, silenced: bool) -> BatResult<Option<Rc<AstIf>>> {
        let offset = self.offset();
        if !self.pop_string("IF")? {
            return Ok(None);
        }
        let mut casefold = false;
        let mut negated = false;
        let mut token = self.word()?;
        if token.upper() == "/I" {
            casefold = true;
            token = self.word()?;
        }
        if token.upper() == "NOT" {
            negated = true;
            token = self.word()?;
        }
        let variant = if token.is_ctrl() { None } else { AstIfVariant::parse(&token.upper()) };
        let lhs;
        let rhs;
        let cmp;
        if variant.is_none() {
            self.skip_space()?;
            lhs = token.text().to_string();
            let c = self.next()?;
            if c.is(Ctrl::Equals) {
                if self.pop(&[Ctrl::Equals])? {
                    cmp = Some(AstIfCmp::Str);
                } else {
                    return Err(BatError::unexpected(offset, Self::token_string(&self.peek())));
                }
            } else {
                let parsed = if c.is_redirect() { None } else { AstIfCmp::parse(&c.upper()) };
                let Some(parsed) = parsed else {
                    return Err(BatError::unexpected(offset, Self::token_string(&c)));
                };
                if parsed != AstIfCmp::Str && self.state().borrow().extensions_version < 1 {
                    return Err(BatError::unexpected(offset, parsed.as_str()));
                }
                cmp = Some(parsed);
            }
            rhs = Some(self.consume_nonspace_words()?);
        } else {
            lhs = unquote(&self.consume_nonspace_words()?);
            rhs = None;
            cmp = None;
        }

        let Some(then_do) = self.sequence(None, in_group)? else {
            return Err(BatError::unexpected(offset, Self::token_string(&self.peek())));
        };
        self.skip_space()?;

        let link = Link::new(Kind::If, parent);
        then_do.link.set_parent(&link);
        let mut else_do = None;
        let peek = self.peek();
        if !peek.is_redirect() && peek.upper() == "ELSE" {
            self.pop(&[])?;
            else_do = self.sequence(Some(&link), in_group)?;
        }
        Ok(Some(Rc::new(AstIf { link, offset, silenced, then_do, else_do, variant, casefold, negated, cmp, lhs, rhs })))
    }

    /// The options of `FOR /F`; `None` is the `ValueError` of the reference.
    fn forloop_options(options: &str) -> Option<AstForOptions> {
        let mut result = AstForOptions::default();
        if options.is_empty() {
            return Some(result);
        }
        let mut options = options;
        // re.search('"(.*?)"', options)
        let mut from = 0;
        while let Some(start) = options[from..].find('"').map(|k| k + from) {
            let rest = &options[start + 1..];
            match rest.find(['"', '\n']) {
                Some(end) if rest[end..].starts_with('"') => {
                    options = &rest[..end];
                    break;
                }
                _ => from = start + 1,
            }
        }
        let parts = pystr::split(options);
        let count = parts.len();
        for (k, part) in parts.iter().enumerate() {
            let (key, eq, mut value) = pystr::partition(part, "=");
            let key = pystr::lower(key);
            if key == "usebackq" {
                if eq || !value.is_empty() {
                    return None;
                }
                result.usebackq = true;
            } else if !eq {
                return None;
            } else if key == "eol" {
                if pystr::len(value) > 1 {
                    return None;
                }
                result.comment = Some(value.to_string());
            } else if key == "skip" {
                result.skip = batchint(value)?;
            } else if key == "delims" {
                if k + 1 == count {
                    value = pystr::partition(options, "delims=").2;
                }
                result.delims = value.to_string();
            } else if key == "tokens" {
                let mut tokens: Vec<usize> = Vec::new();
                if let Some(v) = value.strip_suffix('*') {
                    result.asterisk = true;
                    value = v;
                    if value.is_empty() {
                        result.tokens = Vec::new();
                        continue;
                    }
                }
                for x in value.split(',') {
                    let (x, _, y) = pystr::partition(x, "-");
                    let x: BigInt = batchint(x)? - 1;
                    if x.is_negative() {
                        return None;
                    }
                    let y = if y.is_empty() { &x + 1 } else { batchint(y)? };
                    if y > BigInt::from(31) {
                        return None;
                    }
                    let (Some(x), Some(y)) = (x.to_i64(), y.to_i64()) else { continue };
                    for t in x..y {
                        if !tokens.contains(&(t as usize)) {
                            tokens.push(t as usize);
                        }
                    }
                }
                tokens.sort();
                result.tokens = tokens;
            } else {
                return None;
            }
        }
        Some(result)
    }

    fn forloop(&mut self, parent: Option<&Rc<Link>>, in_group: bool, silenced: bool) -> BatResult<Option<Rc<AstFor>>> {
        let offset = self.offset();
        if !self.pop_string("FOR")? {
            return Ok(None);
        }
        fn isvar(token: &Token) -> bool {
            pystr::len(token.text()) == 2 && token.text().starts_with('%')
        }
        let mut path = None;
        let mut mode = AstForParserMode::FileSet;
        let mut spec: Vec<String> = Vec::new();
        let mut options = String::new();
        let variant;

        let mut variable = self.word()?;
        if isvar(&variable) {
            variant = AstForVariant::Default;
        } else if pystr::len(variable.text()) != 2 || !variable.text().starts_with('/') {
            return Err(BatError::unexpected(offset, variable.text()));
        } else {
            let letter = pystr::upper(pystr::from(variable.text(), 1));
            let Some(v) = AstForVariant::from_letter(&letter) else {
                return Err(BatError::unexpected(offset, variable.text()));
            };
            variant = v;
            variable = self.word()?;
            if !isvar(&variable) {
                if variant == AstForVariant::F {
                    options = variable.text().to_string();
                } else if variant == AstForVariant::R {
                    path = Some(unquote(variable.text()));
                } else {
                    return Err(BatError::unexpected(offset, variable.text()));
                }
                variable = self.word()?;
                if !isvar(&variable) {
                    return Err(BatError::unexpected(offset, variable.text()));
                }
            }
        }

        let t = self.word()?;
        if t.upper() != "IN" {
            return Err(BatError::unexpected(offset, t.text()));
        }
        self.skip_space()?;
        if !self.pop(&[Ctrl::NewGroup])? {
            return Err(BatError::unexpected(offset, Self::token_string(&self.peek())));
        }
        let mut fused = String::new();
        while !self.pop(&[Ctrl::EndGroup])? {
            let t = self.next()?;
            if let Token::Redirect(r) = &t {
                return Err(BatError::unexpected(offset, r.to_string()));
            }
            fused.push_str(t.text());
        }
        let spec_string = pystr::strip(&fused).to_string();
        self.skip_space()?;
        if !self.pop_string("DO")? {
            return Err(BatError::unexpected(offset, Self::token_string(&self.peek())));
        }
        let Some(body) = self.sequence(None, in_group)? else {
            return Err(BatError::unexpected(offset, Self::token_string(&self.peek())));
        };
        let Some(options) = Self::forloop_options(&options) else {
            return Err(BatError::unexpected(offset, options));
        };

        if variant == AstForVariant::F {
            let quote_literal = if options.usebackq { '\'' } else { '"' };
            let quote_command = if options.usebackq { '`' } else { '\'' };
            for (q, m) in [(quote_literal, AstForParserMode::Literal), (quote_command, AstForParserMode::Command)] {
                if spec_string.starts_with(q) {
                    if !spec_string.ends_with(q) {
                        return Err(BatError::unexpected(offset, spec_string));
                    }
                    mode = m;
                    let n = pystr::len(&spec_string);
                    spec = vec![pystr::slice(&spec_string, 1, n.saturating_sub(1)).to_string()];
                    break;
                }
            }
        }
        if spec.is_empty() {
            // re.split('[\\s,;]+', spec_string)
            let mut current = String::new();
            let mut in_separator = false;
            for c in spec_string.chars() {
                if pystr::is_space(c) || c == ',' || c == ';' {
                    if !in_separator {
                        spec.push(std::mem::take(&mut current));
                        in_separator = true;
                    }
                } else {
                    in_separator = false;
                    current.push(c);
                }
            }
            spec.push(current);
        }
        let spec = if variant == AstForVariant::L {
            if spec.len() > 3 {
                // The reference fills a list of three numbers; see bugs/scripting-bat.md.
                return Err(BatError::Python("IndexError", "list assignment index out of range".into()));
            }
            let mut init = [BigInt::zero(), BigInt::zero(), BigInt::zero()];
            for (k, v) in spec.iter().enumerate() {
                init[k] = batchint_or(v, 0);
            }
            let [start, step, stop] = init;
            ForSpec::Range(BatchRange::new(start, step, stop))
        } else {
            ForSpec::List(spec)
        };
        let link = Link::new(Kind::For, parent);
        body.link.set_parent(&link);
        Ok(Some(Rc::new(AstFor {
            link,
            offset,
            silenced,
            variant,
            variable: pystr::from(variable.text(), 1).to_string(),
            options: Rc::new(options),
            body,
            spec,
            spec_string,
            path,
            mode,
        })))
    }

    /// One round of the generator `block`: the next sequence, or `None` at the end of the block.
    fn block_item(&mut self, parent: Option<&Rc<Link>>, in_group: bool) -> BatResult<Option<Rc<AstSequence>>> {
        while self.pop(&[Ctrl::NewLine])? {}
        if in_group && self.pop(&[Ctrl::EndGroup])? {
            return Ok(None);
        }
        if self.pop(&[Ctrl::EndOfFile])? {
            return Ok(None);
        }
        self.sequence(parent, in_group)
    }

    fn group(&mut self, parent: &Rc<Link>, redirects: IndexMap<u32, RedirectIO>, silenced: bool) -> BatResult<Rc<AstGroup>> {
        let offset = self.offset();
        self.lexer.parse_group();
        self.pop(&[])?;
        let link = Link::new(Kind::Group, Some(parent));
        let mut fragments = Vec::new();
        while let Some(sequence) = self.block_item(Some(&link), true)? {
            fragments.push(sequence);
        }
        self.skip_space()?;
        let mut redirects = redirects;
        redirects.extend(self.redirects()?);
        Ok(Rc::new(AstGroup { link, offset, silenced, redirects, fragments }))
    }

    fn label(&mut self, silenced: bool) -> BatResult<Option<Rc<AstLabel>>> {
        let t = self.peek();
        let comment = if t.is(Ctrl::Comment) {
            true
        } else if t.is(Ctrl::Label) {
            false
        } else {
            return Ok(None);
        };
        let offset = self.offset();
        self.lexer.parse_label()?;
        self.pop(&[])?;
        let line = self.word()?.text().to_string();
        let label = if comment {
            line.clone()
        } else {
            let label = BatchLexer::label(&line, false);
            match self.lexer.labels.get(&pystr::upper(&label)) {
                // A label that the scan of the script did not register is a KeyError in the
                // reference; see bugs/scripting-bat.md.
                None => return Err(BatError::Python("KeyError", pystr::repr(&pystr::upper(&label)))),
                Some(x) if *x + 1 != offset => {
                    return Err(BatError::Python(
                        "RuntimeError",
                        format!("Expected offset for label {} to be {}, got {} instead.", label, offset, x),
                    ));
                }
                Some(_) => {}
            }
            label
        };
        Ok(Some(Rc::new(AstLabel { link: Link::new(Kind::Label, None), offset, silenced, line, label, comment })))
    }

    fn statement(&mut self, parent: Option<&Rc<Link>>, in_group: bool) -> BatResult<Option<Statement>> {
        let context = self.state().borrow().context.clone();
        let entered = context.borrow_mut().descend();
        let result = match entered {
            Ok(()) => self.statement_inner(parent, in_group),
            Err(error) => Err(error),
        };
        context.borrow_mut().ascend();
        result
    }

    fn statement_inner(&mut self, parent: Option<&Rc<Link>>, in_group: bool) -> BatResult<Option<Statement>> {
        let at = self.skip_prefix()?;
        let silenced = at > 0;
        if at <= 1 {
            if let Some(s) = self.label(silenced)? {
                return Ok(Some(Statement::Label(s)));
            }
        }
        if let Some(s) = self.ifthen(parent, in_group, silenced)? {
            return Ok(Some(Statement::If(s)));
        }
        if let Some(s) = self.forloop(parent, in_group, silenced)? {
            return Ok(Some(Statement::For(s)));
        }
        Ok(self.pipeline(parent, in_group, silenced)?.map(Statement::Pipeline))
    }

    fn sequence(&mut self, parent: Option<&Rc<Link>>, in_group: bool) -> BatResult<Option<Rc<AstSequence>>> {
        self.skip_space()?;
        let Some(head) = self.statement(parent, in_group)? else { return Ok(None) };
        let link = Link::new(Kind::Sequence, parent);
        head.link().set_parent(&link);
        let offset = head.offset();
        let mut tail = Vec::new();
        self.skip_space()?;
        loop {
            let condition = if self.pop(&[Ctrl::Ampersand])? {
                if self.pop(&[Ctrl::Ampersand])? {
                    AstCondition::Success
                } else {
                    AstCondition::NoCheck
                }
            } else if self.pop(&[Ctrl::Pipe])? {
                AstCondition::Failure
            } else {
                break;
            };
            self.skip_space()?;
            let Some(statement) = self.statement(Some(&link), in_group)? else {
                return Err(BatError::Emulator("Failed to parse conditional statement.".into()));
            };
            tail.push(AstConditionalStatement {
                link: Link::new(Kind::Conditional, Some(&link)),
                offset: statement.offset(),
                condition,
                statement,
            });
            self.skip_space()?;
        }
        Ok(Some(Rc::new(AstSequence { link, offset, head, tail })))
    }

    /// Starts parsing at an offset: the equivalent of the first step of `parse(offset)`.
    pub fn start(&mut self, offset: usize) -> BatResult<()> {
        self.lexer.start(offset);
        self.preview.clear();
        self.done = false;
        self.parsing = true;
        let result = self.collect();
        if result.is_err() {
            self.parsing = false;
        }
        result
    }

    /// The next item that the generator `parse` yields.
    pub fn next_parsed(&mut self) -> BatResult<Option<Parsed>> {
        if !self.parsing {
            return Ok(None);
        }
        match self.block_item(None, false) {
            Ok(Some(sequence)) => Ok(Some(Parsed::Sequence(sequence))),
            Ok(None) => {
                self.parsing = false;
                Ok(None)
            }
            Err(BatError::UnexpectedToken { offset, token, error }) => Ok(Some(Parsed::Error { offset, token, error })),
            Err(error) => {
                self.parsing = false;
                Err(error)
            }
        }
    }

    /// `list(parser.parse(offset))`.
    pub fn parse_all(&mut self, offset: usize) -> BatResult<Vec<Parsed>> {
        self.start(offset)?;
        let mut out = Vec::new();
        while let Some(item) = self.next_parsed()? {
            out.push(item);
        }
        Ok(out)
    }
}
