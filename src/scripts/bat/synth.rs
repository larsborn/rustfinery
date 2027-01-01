//! A port of `refinery.lib.scripts.bat.synth`: turns the syntax tree back into batch code.

use std::rc::Rc;

use super::model::*;
use super::pystr;
use super::util::{enquote, unquote};

const TAB: &str = "    ";

fn value_error(message: &str) -> BatError {
    BatError::Python("ValueError", message.into())
}

/// A command with its verb and arguments told apart; the class `SynCommand`.
#[derive(Clone, Debug)]
pub struct SynCommand {
    pub ast: Rc<AstCommand>,
    pub args: Vec<Frag>,
    pub verb: String,
    pub junk: bool,
    pub argument_string: String,
    pub argument_offset: usize,
    pub trailing_spaces: Vec<Frag>,
}

impl SynCommand {
    /// The error is the `ValueError` that the reference raises for a command without a verb.
    pub fn new(ast: &Rc<AstCommand>) -> BatResult<SynCommand> {
        let mut args = Vec::new();
        let mut verb = String::new();
        let mut arg_string = String::new();
        let mut arg_offset = 0;
        let mut spaces: Vec<Frag> = Vec::new();
        for (k, token) in ast.fragments.iter().enumerate() {
            if token.isspace() {
                if !verb.is_empty() {
                    arg_string.push_str(&token.text);
                }
                spaces.push(token.clone());
                continue;
            }
            if verb.is_empty() {
                verb = unquote(pystr::strip(&token.text));
                continue;
            }
            args.push(token.clone());
            arg_string.push_str(&token.text);
            if arg_offset == 0 {
                arg_offset = k;
            }
            spaces.clear();
        }
        if verb.is_empty() {
            return Err(value_error("Empty Command"));
        }
        Ok(SynCommand {
            ast: ast.clone(),
            args,
            verb,
            junk: false,
            argument_string: pystr::lstrip(&arg_string).to_string(),
            argument_offset: arg_offset,
            trailing_spaces: spaces,
        })
    }

    pub fn text(&self) -> String {
        let mut out = String::new();
        for rd in self.ast.redirects.values() {
            out.push_str(&rd.to_string());
            out.push(' ');
        }
        if self.ast.silenced {
            out.push('@');
        }
        out.push_str(&enquote(&self.verb));
        for a in self.ast.fragments.iter().skip(1) {
            out.push_str(&a.text);
        }
        out
    }
}

/// What the emulator yields: a node of the syntax tree that can be synthesized.
pub enum Syn<'a> {
    Command(&'a SynCommand),
    Label(&'a Rc<AstLabel>),
    Group(&'a Rc<AstGroup>),
    Pipeline(&'a Rc<AstPipeline>),
    For(&'a Rc<AstFor>),
    If(&'a Rc<AstIf>),
}

impl Syn<'_> {
    pub fn link(&self) -> &Rc<Link> {
        match self {
            Syn::Command(c) => &c.ast.link,
            Syn::Label(n) => &n.link,
            Syn::Group(n) => &n.link,
            Syn::Pipeline(n) => &n.link,
            Syn::For(n) => &n.link,
            Syn::If(n) => &n.link,
        }
    }

    /// `str(syn)`.
    pub fn text(&self) -> BatResult<String> {
        match self {
            Syn::Command(c) => Ok(c.text()),
            Syn::Label(n) => Ok(label_text(n)),
            Syn::Group(n) => synthesized(|out| pretty_group(n, out, 0, false)),
            Syn::Pipeline(n) => synthesized(|out| pretty_pipeline(n, out, 0, false)),
            Syn::For(n) => synthesized(|out| pretty_for(n, out, 0, false)),
            Syn::If(n) => synthesized(|out| pretty_if(n, out, 0, false)),
        }
    }
}

fn synthesized(f: impl FnOnce(&mut String) -> BatResult<bool>) -> BatResult<String> {
    let mut out = String::new();
    f(&mut out)?;
    Ok(out)
}

pub fn if_text(ast: &Rc<AstIf>) -> BatResult<String> {
    synthesized(|out| pretty_if(ast, out, 0, false))
}

fn label_text(ast: &AstLabel) -> String {
    format!("{}{}", if ast.comment { "::" } else { ":" }, ast.label)
}

fn indent_to(out: &mut String, indent: usize) {
    for _ in 0..indent {
        out.push_str(TAB);
    }
}

fn oneline_statement(statement: &Statement) -> BatResult<bool> {
    match statement {
        Statement::Label(_) => Ok(true),
        Statement::Pipeline(p) => oneline_pipeline(p),
        Statement::If(i) => {
            if !oneline_sequence(&i.then_do)? {
                return Ok(false);
            }
            match &i.else_do {
                Some(else_do) => oneline_sequence(else_do),
                None => Ok(true),
            }
        }
        Statement::For(f) => oneline_sequence(&f.body),
    }
}

fn oneline_pipeline(ast: &AstPipeline) -> BatResult<bool> {
    for part in &ast.parts {
        let oneline = match part {
            Part::Command(c) => {
                SynCommand::new(c)?;
                true
            }
            Part::Group(g) => oneline_group(g)?,
        };
        if !oneline {
            return Ok(false);
        }
    }
    Ok(true)
}

fn oneline_group(ast: &AstGroup) -> BatResult<bool> {
    let ancestor = ast.link.parent().and_then(|pl| pl.parent()).and_then(|seq| seq.parent());
    if matches!(ancestor.map(|a| a.kind), Some(Kind::For | Kind::If)) {
        return Ok(false);
    }
    match ast.fragments.len() {
        0 => Ok(true),
        1 => oneline_sequence(&ast.fragments[0]),
        _ => Ok(false),
    }
}

fn oneline_sequence(ast: &AstSequence) -> BatResult<bool> {
    if !oneline_statement(&ast.head)? {
        return Ok(false);
    }
    for cmd in &ast.tail {
        if !oneline_statement(&cmd.statement)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn pretty_statement(statement: &Statement, out: &mut String, indent: usize, indented: bool) -> BatResult<bool> {
    match statement {
        Statement::Label(l) => {
            if !indented {
                indent_to(out, indent);
            }
            out.push_str(&label_text(l));
            Ok(true)
        }
        Statement::Pipeline(p) => pretty_pipeline(p, out, indent, indented),
        Statement::If(i) => pretty_if(i, out, indent, indented),
        Statement::For(f) => pretty_for(f, out, indent, indented),
    }
}

fn pretty_group(ast: &AstGroup, out: &mut String, indent: usize, indented: bool) -> BatResult<bool> {
    if !indented {
        indent_to(out, indent);
    }
    out.push('(');
    if oneline_group(ast)? {
        // An empty group is an IndexError in the reference; see bugs/scripting-bat.md.
        let Some(first) = ast.fragments.first() else {
            return Err(BatError::Python("IndexError", "list index out of range".into()));
        };
        pretty_sequence(first, out, indent, true)?;
    } else {
        for seq in &ast.fragments {
            out.push('\n');
            pretty_sequence(seq, out, indent + 1, false)?;
        }
        out.push('\n');
        indent_to(out, indent);
    }
    out.push(')');
    for rd in ast.redirects.values() {
        out.push(' ');
        out.push_str(&rd.to_string());
    }
    Ok(true)
}

fn pretty_pipeline(ast: &AstPipeline, out: &mut String, indent: usize, indented: bool) -> BatResult<bool> {
    let mut indented = indented;
    if !indented {
        indented = true;
        indent_to(out, indent);
    }
    for (k, part) in ast.parts.iter().enumerate() {
        if k > 0 {
            out.push_str("| ");
        }
        indented = match part {
            Part::Command(c) => {
                let syn = SynCommand::new(c)?;
                if !indented {
                    indent_to(out, indent);
                }
                out.push_str(&syn.text());
                true
            }
            Part::Group(g) => pretty_group(g, out, indent, indented)?,
        };
    }
    Ok(indented)
}

fn for_options(opt: &AstForOptions) -> String {
    let mut options: Vec<String> = Vec::new();
    if opt.usebackq {
        options.push("usebackq".into());
    }
    if opt.asterisk || opt.tokens != [0] {
        let mut tokens = opt.tokens.iter().map(|t| t.to_string()).collect::<Vec<_>>().join(",");
        if opt.asterisk {
            tokens.push('*');
        }
        options.push(format!("tokens={}", tokens));
    }
    if let Some(c) = &opt.comment {
        if !c.is_empty() {
            options.push(format!("eol={}", c));
        }
    }
    if opt.skip != num_bigint::BigInt::from(0) {
        options.push(format!("skip={}", opt.skip));
    }
    if opt.delims != " \t" {
        options.push(format!("delims={}", opt.delims));
    }
    if options.is_empty() {
        return String::new();
    }
    format!(" \"{}\"", options.join(" "))
}

fn pretty_for(ast: &AstFor, out: &mut String, indent: usize, indented: bool) -> BatResult<bool> {
    if !indented {
        indent_to(out, indent);
    }
    if ast.variant != AstForVariant::Default {
        out.push_str("FOR /");
        out.push_str(ast.variant.as_str());
        if ast.variant == AstForVariant::F {
            out.push_str(&for_options(&ast.options));
        } else if ast.variant == AstForVariant::R {
            if let Some(path) = ast.path.as_deref().filter(|p| !p.is_empty()) {
                out.push(' ');
                out.push_str(path);
            }
        }
    } else {
        out.push_str("FOR");
    }
    out.push_str(" %");
    out.push_str(&ast.variable);
    out.push_str(" IN (");
    out.push_str(&ast.spec_string);
    out.push_str(") DO ");
    pretty_sequence(&ast.body, out, indent, true)
}

fn pretty_if(ast: &AstIf, out: &mut String, indent: usize, indented: bool) -> BatResult<bool> {
    if !indented {
        indent_to(out, indent);
    }
    out.push_str("IF");
    if ast.casefold {
        out.push_str(" /I");
    }
    if ast.negated {
        out.push_str(" NOT");
    }
    if let Some(variant) = ast.variant {
        out.push(' ');
        out.push_str(variant.as_str());
        out.push(' ');
        out.push_str(&ast.lhs);
    } else {
        let cmp = ast.cmp.map(|c| c.as_str()).unwrap_or("");
        out.push_str(&format!(" {} {} {}", ast.lhs, cmp, ast.rhs.as_deref().unwrap_or("None")));
    }
    out.push(' ');
    let mut indented = pretty_sequence(&ast.then_do, out, indent, true)?;
    if let Some(else_do) = &ast.else_do {
        out.push_str(" ELSE ");
        indented = pretty_sequence(else_do, out, indent, indented)?;
    }
    Ok(indented)
}

fn pretty_sequence(ast: &AstSequence, out: &mut String, indent: usize, indented: bool) -> BatResult<bool> {
    let mut indented = pretty_statement(&ast.head, out, indent, indented)?;
    for cmd in &ast.tail {
        out.push_str(cmd.condition.as_str());
        out.push(' ');
        indented = pretty_statement(&cmd.statement, out, indent, indented)?;
    }
    Ok(indented)
}
