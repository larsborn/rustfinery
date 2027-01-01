//! A port of `refinery.lib.scripts.bat.emulator`: an emulator of cmd.exe.
//!
//! The emulator executes nothing. Commands are synthesized and handed to a callback; a small
//! number of built-in commands change the emulated state, which consists of a synthetic
//! environment and a dictionary of files. No process is started and neither the file system
//! nor the environment of the machine is touched.
//!
//! The reference is built from generators that yield synthesized nodes. Here the nodes are
//! passed to a callback at the point where the reference yields them, which gives the consumer
//! the same view of the state as it has in the reference.

use std::cell::RefCell;
use std::collections::HashSet;
use std::rc::Rc;

use indexmap::IndexMap;
use num_bigint::BigInt;
use num_integer::Integer;
use num_traits::{One, ToPrimitive, Zero};

use super::help::help_output;
use super::model::*;
use super::parser::BatchParser;
use super::pystr::{self, ntpath};
use super::seta;
use super::state::{BatchState, Dict, ErrorLevel, StateOptions};
use super::synth::{if_text, Syn, SynCommand};
use super::util::{
    batchint, cmd_unquote, findstr_to_regex, parse_start_arguments, re_escape, split_arguments, uncaret, unquote,
};
use crate::pyre;

/// The callback that receives what the reference yields from `trace`.
pub type Sink<'a> = dyn FnMut(&Syn) -> BatResult<()> + 'a;

const MSG_SYNTAX_INCORRECT: &str = "The syntax of the command is incorrect.";
const MSG_MISSING_OPERAND: &str = "Missing operand.";
const MSG_NO_DRIVE: &str = "The system cannot find the drive specified.";
const MSG_NO_PATH: &str = "The system cannot find the path specified.";
const MSG_BAD_SWITCH: &str = "The filename, directory name, or volume label syntax is incorrect.";

use super::unidata::re_fold as fold;

/// A function similar to the fnmatch module, but using only Windows wildcards. A relative
/// `pattern` is anchored at `cwd`, an absolute `pattern` is matched from the root of its drive.
pub fn winfnmatch(pattern: &str, path: &str, cwd: &str) -> bool {
    let mut full: Vec<(char, bool)> = Vec::new();
    if !ntpath::isabs(pattern) {
        full.extend(cwd.trim_end_matches('\\').chars().map(|c| (c, false)));
        full.push(('\\', false));
    }
    full.extend(pattern.chars().map(|c| (c, c == '*' || c == '?')));
    let name: Vec<char> = path.chars().collect();
    // the pattern ends in `$`, which also matches before a line feed at the end
    glob(&full, &name) || matches!(name.split_last(), Some((&'\n', head)) if glob(&full, head))
}

fn glob(pattern: &[(char, bool)], name: &[char]) -> bool {
    let (mut p, mut n) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    loop {
        if p < pattern.len() && pattern[p] == ('*', true) {
            star = Some((p, n));
            p += 1;
            continue;
        }
        if n < name.len() && p < pattern.len() {
            let (c, wild) = pattern[p];
            if (wild && name[n] != '\\') || (!wild && fold(c) == fold(name[n])) {
                p += 1;
                n += 1;
                continue;
            }
        }
        if n == name.len() && p == pattern.len() {
            return true;
        }
        match star {
            Some((sp, sn)) if sn < name.len() && name[sn] != '\\' => {
                star = Some((sp, sn + 1));
                p = sp + 1;
                n = sn + 1;
            }
            _ => return false,
        }
    }
}

/// Strips one cmd.exe SET-style surrounding quote: everything up to the last quote when the
/// operand opens with one, else the tail after it.
fn dequote_set_operand(text: &str) -> &str {
    if let Some(rest) = text.strip_prefix('"') {
        let (head, _, tail) = pystr::rpartition(rest, "\"");
        return if head.is_empty() { tail } else { head };
    }
    text
}

/// A stream of the emulated shell: `io.StringIO`, or the class `DevNull`.
#[derive(Clone)]
pub struct Stream(Rc<RefCell<Option<(Vec<char>, usize)>>>);

impl Default for Stream {
    fn default() -> Stream {
        Stream::text("")
    }
}

impl Stream {
    pub fn text(data: &str) -> Stream {
        Stream(Rc::new(RefCell::new(Some((data.chars().collect(), 0)))))
    }

    pub fn null() -> Stream {
        Stream(Rc::new(RefCell::new(None)))
    }

    pub fn closed(&self) -> bool {
        self.0.borrow().is_none()
    }

    pub fn getvalue(&self) -> String {
        match &*self.0.borrow() {
            Some((data, _)) => data.iter().collect(),
            None => String::new(),
        }
    }

    pub fn write(&self, s: &str) {
        if let Some((data, pos)) = &mut *self.0.borrow_mut() {
            while data.len() < *pos {
                data.push('\0');
            }
            for c in s.chars() {
                if *pos < data.len() {
                    data[*pos] = c;
                } else {
                    data.push(c);
                }
                *pos += 1;
            }
        }
    }

    pub fn read(&self) -> String {
        match &mut *self.0.borrow_mut() {
            Some((data, pos)) => {
                let start = (*pos).min(data.len());
                *pos = data.len().max(*pos);
                data[start..].iter().collect()
            }
            None => String::new(),
        }
    }

    pub fn readline(&self) -> String {
        match &mut *self.0.borrow_mut() {
            Some((data, pos)) => {
                let start = (*pos).min(data.len());
                let mut end = start;
                while end < data.len() {
                    end += 1;
                    if data[end - 1] == '\n' {
                        break;
                    }
                }
                *pos = end.max(*pos);
                data[start..end].iter().collect()
            }
            None => String::new(),
        }
    }

    pub fn seek_start(&self) {
        if let Some((_, pos)) = &mut *self.0.borrow_mut() {
            *pos = 0;
        }
    }

    pub fn seek_end(&self) {
        if let Some((data, pos)) = &mut *self.0.borrow_mut() {
            *pos = data.len();
        }
    }
}

/// The three standard streams of a command.
#[derive(Clone, Default)]
pub struct IO {
    pub i: Stream,
    pub o: Stream,
    pub e: Stream,
}

impl IO {
    fn set(&mut self, k: u32, stream: Stream) {
        match k {
            0 => self.i = stream,
            1 => self.o = stream,
            _ => self.e = stream,
        }
    }

    fn get(&self, k: u32) -> &Stream {
        match k {
            0 => &self.i,
            1 => &self.o,
            _ => &self.e,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct BatchEmulatorConfig {
    pub show_nops: bool,
    pub show_junk: bool,
    pub show_labels: bool,
    pub show_sets: bool,
    pub show_comments: bool,
    pub skip_goto: bool,
    pub skip_call: bool,
    pub skip_exit: bool,
}

/// What a command handler returns besides nothing.
enum Outcome {
    Code(BigInt),
    /// The outcome of a built-in command that failed with a diagnostic.
    Failure(String, ErrorLevel),
}

fn code(value: i64) -> BatResult<Option<Outcome>> {
    Ok(Some(Outcome::Code(BigInt::from(value))))
}

fn failure(message: impl Into<String>, level: i64) -> BatResult<Option<Outcome>> {
    Ok(Some(Outcome::Failure(message.into(), ErrorLevel::new(level))))
}

fn failure_zero(message: &str) -> BatResult<Option<Outcome>> {
    Ok(Some(Outcome::Failure(message.into(), ErrorLevel::error_zero())))
}

#[derive(Clone, Copy)]
enum Handler {
    Findstr,
    Type,
    Find,
    Set,
    Call,
    Setlocal,
    Endlocal,
    Goto,
    Exit,
    Chdir,
    Pushd,
    Popd,
    Echo,
    Cls,
    Del,
    Start,
    Cmd,
    Where,
    Unimplemented,
    Rem,
    Help,
}

const UNIMPLEMENTED: &[&str] = &[
    // programs
    "ARP", "AT", "ATBROKER", "BGINFO", "BITSADMIN", "CERTUTIL", "CLIP", "CMSTP", "COMPACT", "CONTROL", "CSCRIPT",
    "CURL", "DEFRAG", "DISKSHADOW", "ESENTUTL", "EXPAND", "EXPLORER", "EXTRAC32", "FODHELPER", "FORFILES", "FTP",
    "HOSTNAME", "INSTALLUTIL", "IPCONFIG", "LOGOFF", "MAKECAB", "MAVINJECT", "MOUNTVOL", "MSBUILD", "MSHTA",
    "MSIEXEC", "MSTSC", "NET", "NET1", "NETSH", "NSLOOKUP", "ODBCCONF", "PATHPING", "PING", "POWERSHELL",
    "PRESENTATIONHOST", "PWSH", "REG", "REGSVR32", "ROUTE", "RUNDLL32", "SCP", "SDCLT", "SETX", "SFTP", "SHUTDOWN",
    "SSH", "SUBST", "SYNCAPPVPUBLISHINGSERVER", "SYSTEMINFO", "TAR", "TELNET", "TFTP", "TIMEOUT", "TRACERT",
    "VSSADMIN", "WBADMIN", "WHOAMI", "WINRM", "WINRS", "WSCRIPT",
    // commands
    "ASSOC", "ATTRIB", "BCDEDIT", "BREAK", "CACLS", "CHCP", "CHKDSK", "CHKNTFS", "COLOR", "COMP", "CONVERT", "COPY",
    "DATE", "DIR", "DISKPART", "DOSKEY", "DRIVERQUERY", "FC", "FORMAT", "FSUTIL", "FTYPE", "GPRESULT", "ICACLS",
    "LABEL", "MD", "MKDIR", "MKLINK", "MODE", "MORE", "MOVE", "OPENFILES", "PATH", "PAUSE", "PRINT", "PROMPT", "RD",
    "RECOVER", "REN", "RENAME", "REPLACE", "RMDIR", "ROBOCOPY", "SC", "SCHTASKS", "SHIFT", "SORT", "TASKKILL",
    "TASKLIST", "TIME", "TITLE", "TREE", "VER", "VERIFY", "VOL", "WMIC", "XCOPY",
];

fn handler_for(verb: &str) -> Option<Handler> {
    Some(match verb {
        "FINDSTR" => Handler::Findstr,
        "TYPE" => Handler::Type,
        "FIND" => Handler::Find,
        "SET" => Handler::Set,
        "CALL" => Handler::Call,
        "SETLOCAL" => Handler::Setlocal,
        "ENDLOCAL" => Handler::Endlocal,
        "GOTO" => Handler::Goto,
        "EXIT" => Handler::Exit,
        "CHDIR" | "CD" => Handler::Chdir,
        "PUSHD" => Handler::Pushd,
        "POPD" => Handler::Popd,
        "ECHO" => Handler::Echo,
        "CLS" => Handler::Cls,
        "ERASE" | "DEL" => Handler::Del,
        "START" => Handler::Start,
        "CMD" => Handler::Cmd,
        "WHERE" => Handler::Where,
        "REM" => Handler::Rem,
        "HELP" => Handler::Help,
        other if UNIMPLEMENTED.contains(&other) => Handler::Unimplemented,
        _ => return None,
    })
}

/// The pattern `indicators.wintpath`, matched against an entire string: a Windows path without
/// whitespace, either with a drive or with at least one backslash.
fn is_wintpath(text: &str) -> bool {
    fn part(c: char) -> bool {
        pystr::is_word(c) || "-+,.;~@][{}^`()#=".contains(c)
    }
    fn components(rest: &[char], sep: char) -> bool {
        // one or more parts divided by the separator, then the separator or a word boundary
        if rest.is_empty() {
            return false;
        }
        let pieces: Vec<&[char]> = rest.split(|c| *c == sep).collect();
        let (last, body) = match pieces.split_last() {
            Some((last, body)) => (*last, body),
            None => return false,
        };
        let valid = |p: &&[char]| !p.is_empty() && p.len() <= 256 && p.iter().all(|c| part(*c));
        if last.is_empty() {
            !body.is_empty() && body.len() <= 257 && body.iter().all(valid)
        } else {
            body.len() <= 256 && body.iter().all(valid) && valid(&last) && last.last().is_some_and(|c| pystr::is_word(*c))
        }
    }
    let chars: Vec<char> = text.chars().collect();
    if chars.len() >= 3 && chars[0].is_ascii_alphabetic() && chars[1] == ':' && (chars[2] == '\\' || chars[2] == '/') {
        if components(&chars[3..], chars[2]) {
            return true;
        }
    }
    match chars.iter().position(|c| *c == '\\') {
        Some(k) => {
            let head = &chars[..k];
            (head.is_empty() || (head.len() <= 256 && head.iter().all(|c| part(*c)))) && components(&chars[k + 1..], '\\')
        }
        None => false,
    }
}

/// The regular expression that finds the variables of FOR loops in a string.
enum ForVarRegex {
    Simple(Vec<char>),
    /// Variable names that are special inside of a character class are left to the engine.
    Regex(pyre::Regex),
}

impl ForVarRegex {
    fn new<'a>(vars: impl Iterator<Item = &'a String>) -> BatResult<ForVarRegex> {
        let names: String = vars.map(String::as_str).collect();
        if !names.chars().any(|c| "\\]^-[".contains(c)) {
            return Ok(ForVarRegex::Simple(names.chars().collect()));
        }
        let pattern = format!(r"%((?:~[fdpnxsatz]*)?)((?:\$\w+)?)([{}])", names);
        pyre::Regex::new(pattern.as_bytes(), pyre::Flags::NONE)
            .map(ForVarRegex::Regex)
            .map_err(|e| BatError::Python("error", e.to_string()))
    }

    fn match_at(set: &[char], chars: &[char], i: usize) -> Option<(usize, char)> {
        let n = chars.len();
        let mut ends1 = Vec::new();
        if chars.get(i + 1) == Some(&'~') {
            let mut j = i + 2;
            while j < n && "fdpnxsatz".contains(chars[j]) {
                j += 1;
            }
            ends1.extend((i + 2..=j).rev());
        }
        ends1.push(i + 1);
        for e1 in ends1 {
            let mut ends2 = Vec::new();
            if chars.get(e1) == Some(&'$') {
                let mut j = e1 + 1;
                while j < n && pystr::is_word(chars[j]) {
                    j += 1;
                }
                ends2.extend((e1 + 2..=j).rev());
            }
            ends2.push(e1);
            for e2 in ends2 {
                if let Some(c) = chars.get(e2) {
                    if set.contains(c) {
                        return Some((e2 + 1, *c));
                    }
                }
            }
        }
        None
    }

    fn search(&self, text: &str) -> bool {
        match self {
            ForVarRegex::Simple(set) => {
                let chars: Vec<char> = text.chars().collect();
                (0..chars.len()).any(|i| chars[i] == '%' && Self::match_at(set, &chars, i).is_some())
            }
            ForVarRegex::Regex(regex) => regex.search(text.as_bytes(), 0, usize::MAX).is_some(),
        }
    }

    fn sub(&self, text: &str, vars: &IndexMap<String, String>) -> BatResult<String> {
        let missing = |key: &str| BatError::Python("KeyError", pystr::repr(key));
        match self {
            ForVarRegex::Simple(set) => {
                if !text.contains('%') {
                    return Ok(text.to_string());
                }
                let chars: Vec<char> = text.chars().collect();
                let mut out = String::with_capacity(text.len());
                let mut i = 0;
                while i < chars.len() {
                    if chars[i] == '%' {
                        if let Some((end, var)) = Self::match_at(set, &chars, i) {
                            let key = var.to_string();
                            out.push_str(vars.get(&key).ok_or_else(|| missing(&key))?);
                            i = end;
                            continue;
                        }
                    }
                    out.push(chars[i]);
                    i += 1;
                }
                Ok(out)
            }
            ForVarRegex::Regex(regex) => {
                let subject = text.as_bytes();
                let mut out: Vec<u8> = Vec::new();
                let mut last = 0;
                for m in regex.find_iter(subject, 0, usize::MAX) {
                    out.extend_from_slice(&subject[last..m.start()]);
                    let key = String::from_utf8_lossy(m.group(3).unwrap_or_default()).into_owned();
                    out.extend_from_slice(vars.get(&key).ok_or_else(|| missing(&key))?.as_bytes());
                    last = m.end();
                }
                out.extend_from_slice(&subject[last..]);
                Ok(String::from_utf8_lossy(&out).into_owned())
            }
        }
    }
}

/// What `expand_ast_node` needs to know about the state.
struct Expander {
    variables: Option<IndexMap<String, String>>,
    regex: RefCell<Option<Rc<ForVarRegex>>>,
    delayexpand: bool,
}

/// How `clone_state` chooses the environment of the new state.
enum Environment {
    Copy,
    Fresh,
    Shared,
}

/// The lines of the files of a `FOR /F` loop. The reference reads them with a generator that
/// walks the dictionary of files while the body of the loop runs.
struct FileLines {
    names: Vec<String>,
    name: usize,
    position: usize,
    size: Option<usize>,
    lines: std::collections::VecDeque<String>,
    cwd: String,
}

impl FileLines {
    fn next(&mut self, fs: &Dict) -> BatResult<Option<String>> {
        loop {
            if let Some(line) = self.lines.pop_front() {
                return Ok(Some(line));
            }
            if self.name >= self.names.len() {
                return Ok(None);
            }
            let fs = fs.borrow();
            let size = *self.size.get_or_insert(fs.len());
            if size != fs.len() {
                // A script that creates or deletes a file in the body of such a loop ends the
                // emulation of the reference with this error; see bugs/scripting-bat.md.
                return Err(BatError::Python("RuntimeError", "dictionary changed size during iteration".into()));
            }
            match fs.get_index(self.position) {
                Some((path, content)) => {
                    self.position += 1;
                    if winfnmatch(&self.names[self.name], path, &self.cwd) {
                        self.lines.extend(pystr::splitlines(content, false).into_iter().map(String::from));
                    }
                }
                None => {
                    self.name += 1;
                    self.position = 0;
                    self.size = None;
                }
            }
        }
    }
}

enum Lines {
    List(std::vec::IntoIter<String>),
    Files(FileLines),
}

pub struct BatchEmulator {
    pub parser: BatchParser,
    pub std: IO,
    pub cfg: BatchEmulatorConfig,
    block_labels: HashSet<String>,
    pub capture: bool,
}

impl BatchEmulator {
    pub fn new(
        text: &str,
        state: Option<Rc<RefCell<BatchState>>>,
        cfg: BatchEmulatorConfig,
        std: Option<IO>,
    ) -> BatResult<BatchEmulator> {
        Ok(BatchEmulator {
            parser: BatchParser::new(text, state)?,
            std: std.unwrap_or_default(),
            cfg,
            block_labels: HashSet::new(),
            capture: false,
        })
    }

    fn spawn(&self, text: &str, state: Rc<RefCell<BatchState>>, std: Option<IO>) -> BatResult<BatchEmulator> {
        BatchEmulator::new(text, Some(state), self.cfg, std)
    }

    /// An emulator for the same script and state, as a CALL to a label creates it.
    fn spawn_shared(&self, std: IO) -> BatchEmulator {
        BatchEmulator { parser: self.parser.share(), std, cfg: self.cfg, block_labels: HashSet::new(), capture: false }
    }

    pub fn state(&self) -> &Rc<RefCell<BatchState>> {
        self.parser.state()
    }

    fn clone_state(
        &self,
        delayexpand: Option<bool>,
        cmdextended: Option<bool>,
        environment: Environment,
        filename: Option<Option<String>>,
        cmdline: Option<bool>,
    ) -> BatResult<Rc<RefCell<BatchState>>> {
        let state = self.state().borrow();
        let environment = match environment {
            Environment::Copy => Some(Rc::new(RefCell::new(state.environment().borrow().clone()))),
            Environment::Fresh => None,
            Environment::Shared => Some(state.environment().clone()),
        };
        let options = StateOptions {
            delayexpand: delayexpand.unwrap_or(state.delayexpand()),
            extensions_enabled: cmdextended.unwrap_or(state.cmdextended()),
            environment,
            file_system: Some(state.file_system.clone()),
            username: state.username.clone(),
            hostname: Some(state.hostname.clone()),
            now: Some(state.now),
            cwd: state.cwd().to_string(),
            filename: Some(filename.unwrap_or_else(|| state.name.clone())),
            cmdline: cmdline.unwrap_or(state.cmdline),
            context: Some(state.context.clone()),
        };
        Ok(Rc::new(RefCell::new(BatchState::new(options)?)))
    }

    fn expand_delayed_variables(&self, block: &str) -> BatResult<String> {
        if !block.contains('!') {
            return Ok(block.to_string());
        }
        // re.sub(r'!([^!\n]*)!', expansion, block)
        let chars: Vec<char> = block.chars().collect();
        let mut out = String::with_capacity(block.len());
        let mut i = 0;
        while i < chars.len() {
            if chars[i] == '!' {
                let mut j = i + 1;
                while j < chars.len() && chars[j] != '!' && chars[j] != '\n' {
                    j += 1;
                }
                if j < chars.len() && chars[j] == '!' {
                    let name: String = chars[i + 1..j].iter().collect();
                    if !name.is_empty() {
                        match self.parser.lexer.parse_env_variable(&name) {
                            Ok(value) => out.push_str(&value),
                            Err(BatError::MissingVariable) => out.push_str(pystr::partition(&name, ":").2),
                            Err(error) => return Err(error),
                        }
                    }
                    i = j + 1;
                    continue;
                }
            }
            out.push(chars[i]);
            i += 1;
        }
        Ok(out)
    }

    fn expander(&self) -> Option<Expander> {
        let state = self.state().borrow();
        let delayexpand = state.delayexpand();
        let variables = state.for_loop_variables().filter(|v| !v.is_empty()).cloned();
        if variables.is_none() && !delayexpand {
            return None;
        }
        Some(Expander { variables, regex: RefCell::new(None), delayexpand })
    }

    fn expand_string(&self, x: &Expander, token: &str) -> BatResult<String> {
        let mut token = token.to_string();
        if let Some(vars) = &x.variables {
            let regex = x.regex.borrow().clone();
            let regex = match regex {
                Some(regex) => regex,
                None => {
                    let regex = Rc::new(ForVarRegex::new(vars.keys())?);
                    *x.regex.borrow_mut() = Some(regex.clone());
                    regex
                }
            };
            token = regex.sub(&token, vars)?;
        }
        if x.delayexpand {
            token = self.expand_delayed_variables(&token)?;
        }
        Ok(token)
    }

    /// A command whose text was altered by variable substitution is re-split at whitespace into
    /// verb and arguments; operators in the substituted value stay inert. SET commands are
    /// exempt: their argument is the whole tail. The second return value is true when the verb
    /// itself was substituted.
    fn expand_command_fragments(&self, x: &Expander, fragments: &[Frag]) -> BatResult<(Vec<Frag>, bool)> {
        let mut pairs: Vec<(&Frag, Frag)> = Vec::with_capacity(fragments.len());
        for fragment in fragments {
            if fragment.ctrl {
                pairs.push((fragment, fragment.clone()));
            } else {
                pairs.push((fragment, Frag::word(self.expand_string(x, &fragment.text)?)));
            }
        }
        if !pairs.iter().any(|(original, expanded)| original.text != expanded.text) {
            return Ok((pairs.into_iter().map(|(_, e)| e).collect(), false));
        }
        let verb = pairs.iter().find(|(_, expanded)| !expanded.isspace());
        let substituted = verb.is_some_and(|(original, expanded)| original.text != expanded.text);
        let verb_upper = verb.map(|(_, expanded)| expanded.upper()).unwrap_or_default();
        if !substituted && verb_upper == "SET" {
            return Ok((pairs.into_iter().map(|(_, e)| e).collect(), false));
        }
        let mut resplit: Vec<Frag> = Vec::new();
        for (original, expanded) in pairs {
            if original.text == expanded.text {
                resplit.push(expanded);
                continue;
            }
            let pieces = split_arguments(&expanded.text);
            match pieces.first() {
                Some(first) if !pystr::isspace(first) && pystr::upper(first) == "SET" => {
                    let tail = &expanded.text[first.len()..];
                    let stripped = pystr::lstrip(tail);
                    let lead = &tail[..tail.len() - stripped.len()];
                    resplit.push(Frag::word(first.clone()));
                    if !lead.is_empty() {
                        resplit.push(Frag::word(lead));
                    }
                    if !stripped.is_empty() {
                        resplit.push(Frag::word(stripped));
                    }
                }
                _ => resplit.extend(pieces.into_iter().map(Frag::word)),
            }
        }
        let leading = resplit.iter().take_while(|f| f.isspace()).count();
        resplit.drain(..leading);
        Ok((resplit, substituted))
    }

    fn expand_command(&self, x: &Expander, cmd: &Rc<AstCommand>) -> BatResult<Rc<AstCommand>> {
        let (fragments, substituted) = self.expand_command_fragments(x, &cmd.fragments)?;
        Ok(Rc::new(AstCommand {
            link: cmd.link.copy(),
            offset: cmd.offset,
            silenced: cmd.silenced,
            redirects: cmd.redirects.clone(),
            fragments,
            substituted: substituted || cmd.substituted,
        }))
    }

    fn expand_group(&self, x: &Expander, group: &Rc<AstGroup>) -> BatResult<Rc<AstGroup>> {
        let mut fragments = Vec::with_capacity(group.fragments.len());
        for sequence in &group.fragments {
            fragments.push(self.expand_sequence(x, sequence)?);
        }
        Ok(Rc::new(AstGroup {
            link: group.link.copy(),
            offset: group.offset,
            silenced: group.silenced,
            redirects: group.redirects.clone(),
            fragments,
        }))
    }

    fn expand_statement(&self, x: &Expander, statement: &Statement) -> BatResult<Statement> {
        Ok(match statement {
            Statement::Label(label) => Statement::Label(Rc::new(AstLabel {
                link: label.link.copy(),
                offset: label.offset,
                silenced: label.silenced,
                line: self.expand_string(x, &label.line)?,
                label: self.expand_string(x, &label.label)?,
                comment: label.comment,
            })),
            Statement::Pipeline(pipeline) => {
                let mut parts = Vec::with_capacity(pipeline.parts.len());
                for part in &pipeline.parts {
                    parts.push(match part {
                        Part::Command(c) => Part::Command(self.expand_command(x, c)?),
                        Part::Group(g) => Part::Group(self.expand_group(x, g)?),
                    });
                }
                Statement::Pipeline(Rc::new(AstPipeline {
                    link: pipeline.link.copy(),
                    offset: pipeline.offset,
                    silenced: pipeline.silenced,
                    parts,
                }))
            }
            Statement::If(ast) => Statement::If(self.expand_if(x, ast)?),
            Statement::For(ast) => {
                let variable = self.expand_string(x, &ast.variable)?;
                let body = self.expand_sequence(x, &ast.body)?;
                let spec = match &ast.spec {
                    ForSpec::List(list) => {
                        let mut out = Vec::with_capacity(list.len());
                        for item in list {
                            out.push(self.expand_string(x, item)?);
                        }
                        ForSpec::List(out)
                    }
                    range => range.clone(),
                };
                let spec_string = self.expand_string(x, &ast.spec_string)?;
                let path = match &ast.path {
                    Some(path) => Some(self.expand_string(x, path)?),
                    None => None,
                };
                Statement::For(Rc::new(AstFor {
                    link: ast.link.copy(),
                    offset: ast.offset,
                    silenced: ast.silenced,
                    variant: ast.variant,
                    variable,
                    options: ast.options.clone(),
                    body,
                    spec,
                    spec_string,
                    path,
                    mode: ast.mode,
                }))
            }
        })
    }

    fn expand_sequence(&self, x: &Expander, sequence: &Rc<AstSequence>) -> BatResult<Rc<AstSequence>> {
        let head = self.expand_statement(x, &sequence.head)?;
        let mut tail = Vec::with_capacity(sequence.tail.len());
        for cs in &sequence.tail {
            tail.push(AstConditionalStatement {
                link: cs.link.copy(),
                offset: cs.offset,
                condition: cs.condition,
                statement: self.expand_statement(x, &cs.statement)?,
            });
        }
        Ok(Rc::new(AstSequence { link: sequence.link.copy(), offset: sequence.offset, head, tail }))
    }

    fn expand_if(&self, x: &Expander, ast: &Rc<AstIf>) -> BatResult<Rc<AstIf>> {
        let then_do = self.expand_sequence(x, &ast.then_do)?;
        let else_do = match &ast.else_do {
            Some(else_do) => Some(self.expand_sequence(x, else_do)?),
            None => None,
        };
        let lhs = self.expand_string(x, &ast.lhs)?;
        let rhs = match &ast.rhs {
            Some(rhs) => Some(self.expand_string(x, rhs)?),
            None => None,
        };
        Ok(Rc::new(AstIf {
            link: ast.link.copy(),
            offset: ast.offset,
            silenced: ast.silenced,
            then_do,
            else_do,
            variant: ast.variant,
            casefold: ast.casefold,
            negated: ast.negated,
            cmp: ast.cmp,
            lhs,
            rhs,
        }))
    }

    /// Whether a string of the node refers to one of the given FOR variables.
    fn contains_for_variable(regex: &ForVarRegex, sequence: &AstSequence) -> bool {
        fn statement(regex: &ForVarRegex, s: &Statement) -> bool {
            match s {
                Statement::Label(l) => regex.search(&l.line) || regex.search(&l.label),
                Statement::Pipeline(p) => p.parts.iter().any(|part| match part {
                    Part::Command(c) => c.fragments.iter().any(|f| !f.ctrl && regex.search(&f.text)),
                    Part::Group(g) => g.fragments.iter().any(|s| BatchEmulator::contains_for_variable(regex, s)),
                }),
                Statement::If(i) => {
                    BatchEmulator::contains_for_variable(regex, &i.then_do)
                        || i.else_do.as_ref().is_some_and(|e| BatchEmulator::contains_for_variable(regex, e))
                        || regex.search(&i.lhs)
                        || i.rhs.as_ref().is_some_and(|r| regex.search(r))
                }
                Statement::For(f) => {
                    regex.search(&f.variable)
                        || BatchEmulator::contains_for_variable(regex, &f.body)
                        || matches!(&f.spec, ForSpec::List(list) if list.iter().any(|s| regex.search(s)))
                        || regex.search(&f.spec_string)
                        || f.path.as_ref().is_some_and(|p| regex.search(p))
                }
            }
        }
        statement(regex, &sequence.head) || sequence.tail.iter().any(|cs| statement(regex, &cs.statement))
    }

    /// Resolves the input sources for FIND/FINDSTR: pairs of display name and data, or `None`
    /// if an explicit file does not exist.
    fn find_inputs(&self, file_args: &[String], glob: bool, std: &IO) -> Option<Vec<(Option<String>, String)>> {
        if file_args.is_empty() {
            return Some(vec![(None, std.i.read())]);
        }
        let state = self.state().borrow();
        let mut inputs = Vec::new();
        for arg in file_args {
            if glob && (arg.contains('*') || arg.contains('?')) {
                let prefix = ntpath::dirname(arg);
                let fs = state.file_system.borrow();
                let mut matches: Vec<&String> = fs.keys().filter(|path| winfnmatch(arg, path, state.cwd())).collect();
                matches.sort();
                for path in matches {
                    let display = ntpath::join(&prefix, &[ntpath::basename(path)]);
                    inputs.push((Some(display), fs[path].clone()));
                }
            } else {
                let data = state.ingest_file(arg)?;
                inputs.push((Some(arg.clone()), data));
            }
        }
        Some(inputs)
    }

    fn execute_findstr(&mut self, cmd: &mut SynCommand, std: &mut IO, sink: &mut Sink) -> BatResult<Option<Outcome>> {
        sink(&Syn::Command(cmd))?;
        let mut needles: Vec<(&str, String)> = Vec::new();
        let mut file_args: Vec<String> = Vec::new();
        let mut flags: Vec<String> = Vec::new();
        let mut have_search = false;

        for arg in &cmd.args {
            let arg = arg.text.as_str();
            if let Some(switch) = arg.strip_prefix('/') {
                let (name, has_param, value) = pystr::partition(switch, ":");
                let name = pystr::upper(name);
                if name == "OFF" || name == "OFFLINE" {
                    continue;
                }
                if pystr::len(&name) != 1 {
                    return code(1);
                }
                let _ = has_param;
                match name.as_str() {
                    "C" => {
                        needles.push(("/c", unquote(value)));
                        have_search = true;
                    }
                    "F" => {
                        let Some(p) = self.state().borrow().ingest_file(&unquote(value)) else { return code(1) };
                        file_args.extend(pystr::splitlines(&p, false).into_iter().map(String::from));
                    }
                    "G" => {
                        let Some(g) = self.state().borrow().ingest_file(&unquote(value)) else { return code(1) };
                        needles.extend(pystr::splitlines(&g, false).into_iter().map(|line| ("/g", line.to_string())));
                        have_search = true;
                    }
                    _ => {
                        if !flags.contains(&name) {
                            flags.push(name);
                        }
                    }
                }
            } else if !have_search {
                needles.extend(pystr::split(&unquote(arg)).into_iter().map(|n| ("", n.to_string())));
                have_search = true;
            } else {
                file_args.push(unquote(arg));
            }
        }
        let has = |flag: &str| flags.iter().any(|f| f == flag);
        if has("L") && has("R") {
            return failure("Specify only /L or /R.", 2);
        }
        if needles.is_empty() {
            return code(1);
        }
        if flags.iter().any(|v| !"VNIBELRSXMOPADQ".contains(v.as_str())) {
            return code(1);
        }
        let Some(inputs) = self.find_inputs(&file_args, true, std) else { return code(1) };

        let reflags = if has("I") { pyre::Flags::IGNORECASE } else { pyre::Flags::NONE };
        let mut patterns = Vec::new();
        for (origin, needle) in &needles {
            let literal = has("L") || (*origin == "/c" && !has("R"));
            let mut base = if literal { re_escape(needle) } else { findstr_to_regex(needle) };
            if has("X") {
                base = format!("^{}$", base);
            } else if has("B") {
                base = format!("^{}", base);
            } else if has("E") {
                base = format!("{}$", base);
            }
            // The expressions are matched on the UTF-8 form of the text.
            let regex = pyre::Regex::new(base.as_bytes(), reflags).map_err(|e| BatError::Python("error", e.to_string()))?;
            patterns.push(regex);
        }

        let wildcard = file_args.iter().any(|a| a.contains('*') || a.contains('?'));
        let prefix = !file_args.is_empty() && (wildcard || inputs.len() > 1);
        let mut nothing_found = true;

        for (display, data) in &inputs {
            if has("P") && !(!data.is_empty() && data.chars().all(|c| pystr::is_space(c) || ('!'..='~').contains(&c))) {
                continue;
            }
            let mut offset = 0;
            for (n, line) in pystr::splitlines(data, true).into_iter().enumerate() {
                let line_len = pystr::len(line);
                let mut content = line;
                for terminator in ["\r\n", "\n", "\r"] {
                    if let Some(stripped) = content.strip_suffix(terminator) {
                        content = stripped;
                        break;
                    }
                }
                let matched = patterns.iter().any(|p| p.search(content.as_bytes(), 0, usize::MAX).is_some());
                if matched != has("V") {
                    nothing_found = false;
                    if has("M") {
                        if let Some(display) = display {
                            std.o.write(&format!("{}\r\n", display));
                        }
                        break;
                    }
                    let mut out = line.to_string();
                    if has("O") {
                        out = format!("{}:{}", offset, out);
                    }
                    if has("N") {
                        out = format!("{}:{}", n + 1, out);
                    }
                    if let (true, Some(display)) = (prefix, display) {
                        out = format!("{}:{}", display, out);
                    }
                    std.o.write(&out);
                }
                offset += line_len;
            }
        }
        code(i64::from(nothing_found))
    }

    fn execute_type(&mut self, cmd: &mut SynCommand, std: &mut IO) -> BatResult<Option<Outcome>> {
        let path = unquote(pystr::strip(&cmd.argument_string));
        let data = self.state().borrow().ingest_file(&path);
        match data {
            None => code(1),
            Some(data) => {
                std.o.write(&data);
                code(0)
            }
        }
    }

    fn execute_find(&mut self, cmd: &mut SynCommand, std: &mut IO, sink: &mut Sink) -> BatResult<Option<Outcome>> {
        sink(&Syn::Command(cmd))?;
        let mut flags: Vec<String> = Vec::new();
        let mut search: Option<String> = None;
        let mut file_args: Vec<String> = Vec::new();
        for arg in &cmd.args {
            let arg = arg.text.as_str();
            if search.is_none() && arg.starts_with('/') {
                let name = pystr::upper(&arg[1..]);
                if name == "OFF" || name == "OFFLINE" {
                    continue;
                }
                if matches!(name.as_str(), "V" | "N" | "I" | "C") {
                    flags.push(name);
                    continue;
                }
                return code(2);
            } else if search.is_none() {
                if !arg.starts_with('"') {
                    return code(2);
                }
                search = Some(unquote(arg));
            } else {
                file_args.push(unquote(arg));
            }
        }
        let Some(search) = search else { return code(2) };
        let Some(inputs) = self.find_inputs(&file_args, false, std) else { return code(1) };
        let has = |flag: &str| flags.iter().any(|f| f == flag);
        let casefold = has("I");
        let needle = if casefold { pystr::casefold(&search) } else { search };
        let mut total = 0;
        for (display, data) in &inputs {
            if let Some(display) = display {
                std.o.write(&format!("\r\n---------- {}", pystr::upper(display)));
                if !has("C") {
                    std.o.write("\r\n");
                }
            }
            let mut count = 0;
            for (n, line) in pystr::splitlines(data, false).into_iter().enumerate() {
                let contains = if casefold {
                    !needle.is_empty() && pystr::casefold(line).contains(&needle)
                } else {
                    !needle.is_empty() && line.contains(&needle)
                };
                if contains != has("V") {
                    count += 1;
                    if !has("C") {
                        if has("N") {
                            std.o.write(&format!("[{}]{}\r\n", n + 1, line));
                        } else {
                            std.o.write(&format!("{}\r\n", line));
                        }
                    }
                }
            }
            total += count;
            if has("C") {
                if display.is_some() {
                    std.o.write(&format!(": {}\r\n", count));
                } else {
                    std.o.write(&format!("{}\r\n", count));
                }
            }
        }
        code(i64::from(total == 0))
    }

    /// The SET display command: lists the environment variables whose name starts with the
    /// first whitespace token of `operand`, or every variable when `operand` is empty.
    fn set_display(&self, std: &IO, operand: &str) -> BatResult<Option<Outcome>> {
        let operand = dequote_set_operand(operand);
        let prefix = pystr::split_max(operand, 1).first().map(|t| pystr::upper(t)).unwrap_or_default();
        let matches: Vec<(String, String)> = self
            .state()
            .borrow()
            .display_variables()
            .into_iter()
            .filter(|(name, _)| pystr::upper(name).starts_with(&prefix))
            .collect();
        if !operand.is_empty() && matches.is_empty() {
            return failure(format!("Environment variable {} not defined", operand), 1);
        }
        for (name, value) in matches {
            std.o.write(&format!("{}={}\r\n", name, value));
        }
        Ok(None)
    }

    fn execute_set(
        &mut self,
        cmd: &mut SynCommand,
        std: &mut IO,
        piped: bool,
        sink: &mut Sink,
    ) -> BatResult<Option<Outcome>> {
        if pystr::upper(&cmd.verb) != "SET" {
            // The command was found by removing a file extension from the verb; the reference
            // raises a RuntimeError without a message. See bugs/scripting-bat.md.
            return Err(BatError::Python("RuntimeError", String::new()));
        }
        // Since variables can be used in GOTO, a SET can be used to change the behavior of a GOTO.
        self.block_labels.clear();

        let args = cmd.args.clone();
        let mut it = args.iter();
        let mut tk = it.next();
        let mut prompt: Option<String> = None;

        if tk.is_some_and(|t| t.upper() == "/P") {
            tk = it.next();
            if tk.is_none() {
                sink(&Syn::Command(cmd))?;
                return failure(MSG_SYNTAX_INCORRECT, 1);
            }
            if std.i.closed() {
                prompt = Some(String::new());
            } else {
                let line = std.i.readline();
                if !line.ends_with('\n') {
                    return Err(BatError::InputLocked);
                }
                prompt = Some(line.trim_end_matches(['\r', '\n']).to_string());
            }
        } else {
            cmd.junk = !(self.cfg.show_sets || cmd.ast.substituted);
        }

        sink(&Syn::Command(cmd))?;

        if tk.is_some_and(|t| t.upper() == "/A") {
            let mut program = String::new();
            for frag in it.chain(cmd.trailing_spaces.iter()) {
                program.push_str(&frag.text);
            }
            let program = dequote_set_operand(&program);
            if program.is_empty() {
                return failure_zero(MSG_SYNTAX_INCORRECT);
            }
            let mut namespace: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
            let mut value = 0i64;
            for assignment in program.split(',') {
                let assignment = pystr::strip(assignment);
                if assignment.is_empty() {
                    return failure_zero(MSG_MISSING_OPERAND);
                }
                // re.split(r'([-*+^|/%&]|<<|>>|)=', assignment, maxsplit=1)
                let (name, operator, definition) = match assignment.find('=') {
                    Some(e) => {
                        let head = &assignment[..e];
                        let operator = if head.ends_with("<<") || head.ends_with(">>") {
                            &head[head.len() - 2..]
                        } else if head.ends_with(['-', '*', '+', '^', '|', '/', '%', '&']) {
                            &head[head.len() - 1..]
                        } else {
                            ""
                        };
                        let name = pystr::upper(pystr::strip(&head[..head.len() - operator.len()]));
                        (name, operator, &assignment[e + 1..])
                    }
                    None => (String::new(), "", assignment),
                };
                let mut definition = seta::octal_literals(definition);
                if !operator.is_empty() {
                    definition = format!("{}{}({})", name, operator, definition);
                }
                let Some(expression) = seta::parse(&definition) else {
                    return failure(MSG_MISSING_OPERAND, 1073750989);
                };
                let mut loaded = Vec::new();
                seta::names(&expression, &mut loaded);
                for var in loaded {
                    let key = pystr::upper(&var);
                    if namespace.contains_key(&key) {
                        continue;
                    }
                    let state = self.state().borrow();
                    let env = state.environment().borrow();
                    let number = env.get(&key).and_then(|text| batchint(text));
                    namespace.insert(key, number.map(|n| seta::mask(low_bits(&n))).unwrap_or(0));
                }
                value = match seta::eval(&expression, &namespace) {
                    Ok(value) => value,
                    Err(seta::EvalError::ZeroDivision) => return failure("Divide by zero error.", 1073750993),
                    Err(seta::EvalError::Unsupported) => return failure(MSG_MISSING_OPERAND, 1073750989),
                };
                if !name.is_empty() {
                    let state = self.state().borrow();
                    state.environment().borrow_mut().insert(name.clone(), value.to_string());
                    namespace.insert(name, value);
                }
            }
            if piped || self.capture || self.state().borrow().cmdline {
                std.o.write(&format!("{}\r\n", value));
            }
            return Ok(None);
        }

        let Some(tk) = tk else { return self.set_display(std, "") };
        let mut args: Vec<&Frag> = vec![tk];
        args.extend(it);
        args.extend(cmd.trailing_spaces.iter());
        let joined: String = args.iter().map(|f| f.text.as_str()).collect();

        if prompt.is_none() {
            let assigns = if args.iter().any(|f| f.text == "=") {
                true
            } else if cmd.argument_string.starts_with('"') {
                dequote_set_operand(&cmd.argument_string).contains('=')
            } else {
                joined.contains('=')
            };
            if !assigns {
                return self.set_display(std, &cmd.argument_string);
            }
        }

        let mut quote_mode = false;
        let name;
        let mut content;
        match args.iter().position(|f| f.text == "=") {
            None => {
                let assignment = if cmd.argument_string.starts_with('"') {
                    quote_mode = true;
                    dequote_set_operand(&cmd.argument_string)
                } else {
                    joined.as_str()
                };
                let (n, _, c) = pystr::partition(assignment, "=");
                name = n.to_string();
                content = c.to_string();
            }
            Some(eq) => {
                content = args[eq + 1..].iter().map(|f| f.text.as_str()).collect();
                name = if eq > 0 { args[eq - 1].text.clone() } else { String::new() };
            }
        }
        if quote_mode {
            let (trailing_caret, unescaped) = uncaret(&content, true);
            content = unescaped;
            if trailing_caret {
                content.pop();
            }
        }
        let name = pystr::upper(&name);
        if let Some(prompt) = prompt {
            let qc = pystr::strip(&content);
            if qc.starts_with('"') {
                content = dequote_set_operand(qc).to_string();
            }
            std.o.write(&content);
            content = prompt;
        }
        if !name.is_empty() {
            let state = self.state().borrow();
            let mut env = state.environment().borrow_mut();
            if !content.is_empty() {
                env.insert(name, content);
            } else {
                env.shift_remove(&name);
            }
        }
        Ok(None)
    }

    fn execute_call(&mut self, cmd: &mut SynCommand, std: &mut IO, sink: &mut Sink) -> BatResult<Option<Outcome>> {
        let cmdl = cmd.argument_string.clone();
        let (empty, colon, label) = pystr::partition(&cmdl, ":");
        let offset;
        let mut emu;
        if colon && empty.is_empty() {
            offset = match self.parser.lexer.labels.get(&pystr::upper(label)) {
                Some(offset) => *offset,
                None => return Err(BatError::InvalidLabel(label.to_string())),
            };
            emu = self.spawn_shared(std.clone());
        } else {
            offset = 0;
            let path = pystr::strip(&cmdl).to_string();
            let Some(code) = self.state().borrow().ingest_file(&path) else {
                sink(&Syn::Command(cmd))?;
                return Ok(None);
            };
            let state = self.clone_state(None, None, Environment::Shared, Some(Some(path)), None)?;
            emu = self.spawn(&code, state, Some(std.clone()))?;
        }
        if self.cfg.skip_call {
            // The reference runs the called code from the start of the script in this case and
            // not from the label; see bugs/scripting-bat.md.
            emu.execute(0, true)?;
        } else {
            emu.trace(offset, true, sink)?;
        }
        Ok(None)
    }

    fn execute_setlocal(&mut self, cmd: &mut SynCommand, sink: &mut Sink) -> BatResult<Option<Outcome>> {
        sink(&Syn::Command(cmd))?;
        let setting = pystr::upper(pystr::strip(&cmd.argument_string));
        let mut state = self.state().borrow_mut();
        let delay = match setting.as_str() {
            "DISABLEDELAYEDEXPANSION" => false,
            "ENABLEDELAYEDEXPANSION" => true,
            _ => state.delayexpand(),
        };
        let cmdxt = match setting.as_str() {
            "DISABLEEXTENSIONS" => false,
            "ENABLEEXTENSIONS" => true,
            _ => state.cmdextended(),
        };
        state.delayexpand_stack.push(delay);
        state.cmdextended_stack.push(cmdxt);
        let copy = state.environment().borrow().clone();
        state.environment_stack.push(Rc::new(RefCell::new(copy)));
        Ok(None)
    }

    fn execute_endlocal(&mut self, cmd: &mut SynCommand, sink: &mut Sink) -> BatResult<Option<Outcome>> {
        sink(&Syn::Command(cmd))?;
        let mut state = self.state().borrow_mut();
        if state.environment_stack.len() > 1 {
            state.environment_stack.pop();
            state.delayexpand_stack.pop();
            state.cmdextended_stack.pop();
        }
        Ok(None)
    }

    fn execute_goto(&mut self, cmd: &mut SynCommand, std: &mut IO, sink: &mut Sink) -> BatResult<Option<Outcome>> {
        if self.cfg.skip_goto {
            sink(&Syn::Command(cmd))?;
            return Ok(None);
        }
        let mut it = cmd.args.iter();
        let mut mark = false;
        let mut label: Option<String> = None;
        for arg in it.by_ref() {
            if !arg.ctrl {
                label = Some(arg.text.clone());
                break;
            }
            if arg.text == ":" {
                mark = true;
                label = Some(it.next().map(|f| f.text.clone()).unwrap_or_default());
                break;
            }
        }
        let Some(label) = label else {
            std.e.write("No batch label specified to GOTO command.\r\n");
            return Err(BatError::AbortExecution);
        };
        let Some(label) = pystr::split_max(&label, 1).first().map(|s| s.to_string()) else {
            // A GOTO whose label is empty fails in the reference when the label is split; see
            // bugs/scripting-bat.md.
            return Err(BatError::Python("ValueError", "not enough values to unpack (expected at least 1, got 0)".into()));
        };
        let key = pystr::upper(&label);
        if mark && key == "EOF" {
            let code = self.state().borrow().ec().code.clone();
            return Err(BatError::Exit { code, exit: false });
        }
        if !self.block_labels.contains(&key) {
            return Err(BatError::Goto(label));
        }
        // Infinite loop detected for this label: the reference yields an error message.
        Ok(None)
    }

    fn execute_exit(&mut self, cmd: &mut SynCommand, sink: &mut Sink) -> BatResult<Option<Outcome>> {
        let mut exit = true;
        let mut token: Option<&str> = None;
        for arg in &cmd.args {
            if arg.upper() == "/B" {
                exit = false;
                continue;
            }
            token = Some(&arg.text);
            break;
        }
        let code = token.and_then(|t| pystr::int(t, 10)).unwrap_or_else(BigInt::zero);
        sink(&Syn::Command(cmd))?;
        if self.cfg.skip_exit {
            return Ok(None);
        }
        Err(BatError::Exit { code, exit })
    }

    fn execute_chdir(&mut self, cmd: &mut SynCommand, std: &mut IO, sink: &mut Sink) -> BatResult<Option<Outcome>> {
        sink(&Syn::Command(cmd))?;
        let mut tail = pystr::strip(&cmd.argument_string);
        let mut drive_switch = false;
        while pystr::upper(pystr::upto(tail, 2)) == "/D" {
            drive_switch = true;
            tail = pystr::lstrip(pystr::from(tail, 2));
        }
        if tail.is_empty() {
            if drive_switch {
                return failure(MSG_BAD_SWITCH, 1);
            }
            std.o.write(&format!("{}\r\n", self.state().borrow().cwd()));
            return Ok(None);
        }
        let pieces = split_arguments(tail);
        if pieces.iter().skip(1).any(|piece| piece.starts_with('/')) {
            return failure(MSG_NO_PATH, 1);
        }
        let target = unquote(tail);
        let target_drive = ntpath::splitdrive(&target).0.to_string();
        let current_drive = ntpath::splitdrive(self.state().borrow().cwd()).0.to_string();
        if !drive_switch && !target_drive.is_empty() && pystr::upper(&target_drive) != pystr::upper(&current_drive) {
            return Ok(None);
        }
        if !self.state().borrow_mut().try_chdir(&target) {
            return failure(MSG_NO_DRIVE, 1);
        }
        Ok(None)
    }

    fn execute_pushd(&mut self, cmd: &mut SynCommand, sink: &mut Sink) -> BatResult<Option<Outcome>> {
        sink(&Syn::Command(cmd))?;
        let mut state = self.state().borrow_mut();
        let previous = state.cwd().to_string();
        let target = pystr::strip(&cmd.argument_string);
        if !target.is_empty() && !state.try_chdir(&unquote(target)) {
            return failure(MSG_NO_DRIVE, 1);
        }
        state.dirstack.push(previous);
        Ok(None)
    }

    fn execute_popd(&mut self, cmd: &mut SynCommand, sink: &mut Sink) -> BatResult<Option<Outcome>> {
        sink(&Syn::Command(cmd))?;
        let mut state = self.state().borrow_mut();
        if let Some(previous) = state.dirstack.pop() {
            state.set_cwd(&previous).map_err(|m| BatError::Python("ValueError", m))?;
        }
        Ok(None)
    }

    fn execute_echo(
        &mut self,
        cmd: &mut SynCommand,
        std: &mut IO,
        in_group: bool,
        sink: &mut Sink,
    ) -> BatResult<Option<Outcome>> {
        let mut cmdl = cmd.argument_string.clone();
        let mode = pystr::lower(pystr::strip(&cmdl));
        let current_state = self.state().borrow().echo;
        if mode == "on" {
            if self.cfg.show_nops || !current_state {
                sink(&Syn::Command(cmd))?;
            }
            self.state().borrow_mut().echo = true;
            return Ok(None);
        }
        if mode == "off" {
            if self.cfg.show_nops || current_state {
                sink(&Syn::Command(cmd))?;
            }
            self.state().borrow_mut().echo = false;
            return Ok(None);
        }
        sink(&Syn::Command(cmd))?;
        if !mode.is_empty() {
            if in_group && !cmdl.ends_with(' ') {
                cmdl.push(' ');
            }
            std.o.write(&format!("{}\r\n", cmdl));
        } else {
            let mode = if self.state().borrow().echo { "on" } else { "off" };
            std.o.write(&format!("ECHO is {}.\r\n", mode));
        }
        Ok(None)
    }

    fn execute_del(&mut self, cmd: &mut SynCommand, std: &mut IO, sink: &mut Sink) -> BatResult<Option<Outcome>> {
        if cmd.args.is_empty() {
            return code(1);
        }
        sink(&Syn::Command(cmd))?;
        let mut prompts = false;
        let mut paths: Vec<String> = Vec::new();
        let mut flags_done = false;
        for arg in &cmd.args {
            let text = arg.text.as_str();
            if !flags_done && text.starts_with('/') && pystr::len(text) > 1 {
                let flag = pystr::upper(text);
                if pystr::upto(&flag, 3) != "/A:" && pystr::at(&flag, 1) == Some('P') {
                    prompts = true;
                }
                continue;
            }
            flags_done = true;
            paths.push(unquote(text));
        }
        if paths.is_empty() {
            return failure(MSG_SYNTAX_INCORRECT, 1);
        }
        let cwd = self.state().borrow().cwd().to_string();
        for pattern in &paths {
            let listing: Vec<String> = self.state().borrow().file_system.borrow().keys().cloned().collect();
            for path in listing {
                if !winfnmatch(pattern, &path, &cwd) {
                    continue;
                }
                if prompts && self.state().borrow().exists_file(pattern) {
                    std.o.write(&format!("{}, Delete (Y/N)? ", pattern));
                    let mut decision = String::new();
                    while decision != "y" && decision != "n" {
                        let confirmation = std.i.readline();
                        if !confirmation.ends_with('\n') {
                            return Err(BatError::InputLocked);
                        }
                        decision = pystr::lower(pystr::upto(&confirmation, 1));
                    }
                    if decision == "n" {
                        continue;
                    }
                }
                self.state().borrow().remove_file(&path);
            }
        }
        code(0)
    }

    fn execute_start(&mut self, cmd: &mut SynCommand, std: &mut IO, sink: &mut Sink) -> BatResult<Option<Outcome>> {
        sink(&Syn::Command(cmd))?;
        let pieces: Vec<&str> = cmd.ast.fragments[cmd.argument_offset..].iter().map(|f| f.text.as_str()).collect();
        let Some(start) = parse_start_arguments(&pieces) else { return code(1) };
        let program = unquote(pieces[start.program]);
        if program.is_empty() {
            return Ok(None);
        }
        let batch = match self.state().borrow().ingest_file(&program) {
            Some(batch) if !batch.is_empty() => batch,
            _ => return Ok(None),
        };
        let environment = if start.inherit_environment { Environment::Copy } else { Environment::Fresh };
        let state = self.clone_state(Some(false), None, environment, Some(Some(program)), None)?;
        let directory = match &start.directory {
            Some(directory) => directory.clone(),
            None => self.state().borrow().cwd().to_string(),
        };
        if !state.borrow_mut().try_chdir(&directory) {
            return Ok(None);
        }
        let command_line = pieces[start.program + 1..].concat();
        state.borrow_mut().set_command_line(pystr::strip(&command_line));
        let mut shell = self.spawn(&batch, state, Some(std.clone()))?;
        shell.trace(0, false, sink)?;
        Ok(None)
    }

    fn execute_cmd(&mut self, cmd: &mut SynCommand, std: &mut IO, sink: &mut Sink) -> BatResult<Option<Outcome>> {
        sink(&Syn::Command(cmd))?;
        let fragments = cmd.ast.fragments.clone();
        let mut it = fragments.iter();
        let mut command: Option<String> = None;
        let mut quiet = false;
        let mut strip = false;
        let mut codec = "cp1252";
        let mut delayexpand = None;
        let mut cmdextended = None;

        while let Some(arg) = it.next() {
            let text = arg.text.as_str();
            if arg.isspace() || !text.starts_with('/') || pystr::len(text) < 2 {
                continue;
            }
            let name = pystr::upper(pystr::slice(text, 1, 2));
            let flag = |it: &mut std::slice::Iter<Frag>| -> Option<bool> {
                let flag_string = if pystr::len(text) > 2 && pystr::at(text, 2) == Some(':') {
                    pystr::from(text, 3).to_string()
                } else {
                    match it.next() {
                        None => String::new(),
                        Some(next) => next.text.strip_prefix(':').unwrap_or("").to_string(),
                    }
                };
                match pystr::upper(&flag_string).as_str() {
                    "ON" => Some(true),
                    "OFF" => Some(false),
                    _ => None,
                }
            };
            if "CKR".contains(name.as_str()) {
                let mut text = pystr::from(text, 2).to_string();
                for rest in it.by_ref() {
                    text.push_str(&rest.text);
                }
                command = Some(text);
                break;
            } else if name == "Q" {
                quiet = true;
            } else if name == "S" {
                strip = true;
            } else if name == "U" {
                codec = "utf-16le";
            } else if name == "E" {
                match flag(&mut it) {
                    Some(value) => cmdextended = Some(value),
                    None => return code(1),
                }
            } else if name == "V" {
                match flag(&mut it) {
                    Some(value) => delayexpand = Some(value),
                    None => return code(1),
                }
            }
        }
        let Some(command) = command else { return code(0) };
        let command = {
            let state = self.state().borrow();
            cmd_unquote(&command, strip, &|name| state.names_executable(name))
        };
        let state =
            self.clone_state(Some(delayexpand.unwrap_or(false)), cmdextended, Environment::Copy, Some(None), Some(true))?;
        state.borrow_mut().codec = codec.to_string();
        state.borrow_mut().echo = !quiet;
        let mut shell = self.spawn(&command, state, Some(std.clone()))?;
        if self.cfg.skip_call {
            shell.trace(0, false, &mut |_| Ok(()))?;
        } else {
            shell.trace(0, false, sink)?;
        }
        Ok(None)
    }

    fn execute_where(&mut self, cmd: &mut SynCommand, std: &mut IO, sink: &mut Sink) -> BatResult<Option<Outcome>> {
        sink(&Syn::Command(cmd))?;
        let mut quiet = false;
        let mut quoted = false;
        let mut patterns: Vec<String> = Vec::new();
        for arg in &cmd.args {
            let flag = arg.upper();
            let text = arg.text.as_str();
            if flag == "/Q" {
                quiet = true;
            } else if flag == "/F" {
                quoted = true;
            } else if text.starts_with('/') || text.contains(':') || text.contains('\\') {
                return code(0);
            } else {
                patterns.push(unquote(text));
            }
        }
        if patterns.is_empty() {
            return failure("ERROR: A search pattern must be specified.", 2);
        }
        let mut missing = false;
        for pattern in &patterns {
            let paths = self.state().borrow().locate(pattern);
            if paths.is_empty() {
                missing = true;
            }
            if quiet {
                continue;
            }
            for path in paths {
                if quoted {
                    std.o.write(&format!("\"{}\"\r\n", path));
                } else {
                    std.o.write(&format!("{}\r\n", path));
                }
            }
        }
        if missing {
            return failure("INFO: Could not find files for the given pattern(s).", 1);
        }
        code(0)
    }

    fn execute_command(
        &mut self,
        cmd: &mut SynCommand,
        std: &mut IO,
        in_group: bool,
        piped: bool,
        sink: &mut Sink,
    ) -> BatResult<()> {
        let verb = pystr::strip(&pystr::upper(&cmd.verb)).to_string();
        let mut handler = handler_for(&verb);

        if handler.is_none() {
            let (base, ext) = ntpath::splitext(ntpath::basename(&verb));
            let pathext = self.state().borrow().envar_or("PATHEXT", Some(""))?;
            if pathext.split(';').any(|pe| ext == pystr::upper(pe)) {
                handler = handler_for(base);
            }
        }

        let Some(handler) = handler else {
            if self.state().borrow().exists_file(&verb) {
                self.state().borrow_mut().set_ec(Some(ErrorLevel::new(0)));
            } else if !is_wintpath(&verb) {
                if verb.contains('\u{FFFD}') || !verb.chars().all(pystr::is_printable) {
                    self.state().borrow_mut().set_ec(Some(ErrorLevel::new(9009)));
                    cmd.junk = true;
                } else {
                    cmd.junk = !self.cfg.show_junk;
                }
            }
            return sink(&Syn::Command(cmd));
        };

        let mut paths: Vec<(u32, String)> = Vec::new();
        let redirects = cmd.ast.redirects.clone();
        for (src, r) in &redirects {
            let src = *src;
            if src > 2 || (src == 0) != r.is_input() {
                continue;
            }
            match &r.target {
                Target::File(target) => {
                    if pystr::upper(target) == "NUL" {
                        std.set(src, Stream::null());
                    } else {
                        let data = self.state().borrow().ingest_file(target);
                        if src == 0 {
                            match data {
                                None => return Ok(()),
                                Some(data) => std.i = Stream::text(&data),
                            }
                        } else {
                            let buffer = if r.is_out_append() {
                                let buffer = Stream::text(data.as_deref().unwrap_or(""));
                                buffer.seek_end();
                                buffer
                            } else {
                                Stream::default()
                            };
                            std.set(src, buffer);
                            if let Some(entry) = paths.iter_mut().find(|(k, _)| *k == src) {
                                entry.1 = target.clone();
                            } else {
                                paths.push((src, target.clone()));
                            }
                        }
                    }
                }
                Target::Handle(2) if src == 1 => std.o = std.e.clone(),
                Target::Handle(1) if src == 2 => std.e = std.o.clone(),
                Target::Handle(_) => {}
            }
        }

        if cmd.args.iter().any(|a| a.text == "/?") {
            if let Some(help_text) = help_output(&verb) {
                std.o.write(help_text);
            }
            self.state().borrow_mut().set_ec(Some(ErrorLevel::new(0)));
            return Ok(());
        }

        let result = match handler {
            Handler::Findstr => self.execute_findstr(cmd, std, sink)?,
            Handler::Type => self.execute_type(cmd, std)?,
            Handler::Find => self.execute_find(cmd, std, sink)?,
            Handler::Set => self.execute_set(cmd, std, piped, sink)?,
            Handler::Call => self.execute_call(cmd, std, sink)?,
            Handler::Setlocal => self.execute_setlocal(cmd, sink)?,
            Handler::Endlocal => self.execute_endlocal(cmd, sink)?,
            Handler::Goto => self.execute_goto(cmd, std, sink)?,
            Handler::Exit => self.execute_exit(cmd, sink)?,
            Handler::Chdir => self.execute_chdir(cmd, std, sink)?,
            Handler::Pushd => self.execute_pushd(cmd, sink)?,
            Handler::Popd => self.execute_popd(cmd, sink)?,
            Handler::Echo => self.execute_echo(cmd, std, in_group, sink)?,
            Handler::Cls => {
                sink(&Syn::Command(cmd))?;
                None
            }
            Handler::Del => self.execute_del(cmd, std, sink)?,
            Handler::Start => self.execute_start(cmd, std, sink)?,
            Handler::Cmd => self.execute_cmd(cmd, std, sink)?,
            Handler::Where => self.execute_where(cmd, std, sink)?,
            Handler::Unimplemented => {
                sink(&Syn::Command(cmd))?;
                Some(Outcome::Code(BigInt::zero()))
            }
            Handler::Rem => {
                if self.cfg.show_comments {
                    sink(&Syn::Command(cmd))?;
                }
                None
            }
            Handler::Help => {
                sink(&Syn::Command(cmd))?;
                std.o.write(help_output("HELP").unwrap_or(""));
                Some(Outcome::Code(BigInt::zero()))
            }
        };

        let result = match result {
            Some(Outcome::Failure(message, level)) => {
                std.e.write(&format!("{}\r\n", message));
                Some(level)
            }
            Some(Outcome::Code(code)) => Some(ErrorLevel::new(code)),
            None => None,
        };
        for (k, path) in &paths {
            self.state().borrow().create_file(path, &std.get(*k).getvalue());
        }
        if let Some(result) = result {
            self.state().borrow_mut().set_ec(Some(result));
        }
        Ok(())
    }

    fn trace_pipeline(&mut self, pipeline: &Rc<AstPipeline>, std: &IO, in_group: bool, sink: &mut Sink) -> BatResult<()> {
        let length = pipeline.parts.len();
        let mut streams = std.clone();
        if length > 1 {
            sink(&Syn::Pipeline(pipeline))?;
        }
        for (k, part) in pipeline.parts.iter().enumerate() {
            let k = k + 1;
            if k != 1 {
                streams.i = streams.o.clone();
                streams.i.seek_start();
            }
            if k == length {
                streams.o = std.o.clone();
            } else {
                streams.o = Stream::default();
            }
            match part {
                Part::Group(group) => self.trace_group(group, &streams, sink)?,
                Part::Command(command) => {
                    let ast = match self.expander() {
                        Some(x) => self.expand_command(&x, command)?,
                        None => command.clone(),
                    };
                    let Ok(mut cmd) = SynCommand::new(&ast) else { continue };
                    self.execute_command(&mut cmd, &mut streams, in_group, length > 1, sink)?;
                }
            }
        }
        Ok(())
    }

    fn trace_sequence(&mut self, sequence: &Rc<AstSequence>, std: &IO, in_group: bool, sink: &mut Sink) -> BatResult<()> {
        self.trace_statement(&sequence.head, std, in_group, sink)?;
        for cs in &sequence.tail {
            let truthy = self.state().borrow().ec().truthy();
            if cs.condition == AstCondition::Failure && !truthy {
                continue;
            }
            if cs.condition == AstCondition::Success && truthy {
                continue;
            }
            self.trace_statement(&cs.statement, std, in_group, sink)?;
        }
        Ok(())
    }

    fn trace_if(&mut self, raw: &Rc<AstIf>, std: &IO, in_group: bool, sink: &mut Sink) -> BatResult<()> {
        sink(&Syn::If(raw))?;
        let ast = match self.expander() {
            Some(x) => self.expand_if(&x, raw)?,
            None => raw.clone(),
        };
        self.block_labels.clear();

        let mut condition = match ast.variant {
            Some(variant @ (AstIfVariant::ErrorLevel | AstIfVariant::CmdExtVersion)) => {
                let Some(threshold) = batchint(&ast.lhs) else {
                    std.e.write(&format!("{} was unexpected at this time.\r\n", ast.lhs));
                    return Ok(());
                };
                let state = self.state().borrow();
                if variant == AstIfVariant::ErrorLevel {
                    threshold <= state.ec().code
                } else {
                    threshold <= BigInt::from(state.extensions_version)
                }
            }
            Some(AstIfVariant::Exist) => self.state().borrow().exists_file(&ast.lhs),
            Some(AstIfVariant::Defined) => {
                let state = self.state().borrow();
                let defined = state.environment().borrow().contains_key(&pystr::upper(&ast.lhs));
                defined
            }
            None => {
                let cmp = ast.cmp.unwrap_or(AstIfCmp::Str);
                let lhs = ast.lhs.as_str();
                let rhs = ast.rhs.as_deref().unwrap_or("");
                let numbers = if cmp != AstIfCmp::Str { batchint(lhs).zip(batchint(rhs)) } else { None };
                let ordering = match numbers {
                    Some((l, r)) => l.cmp(&r),
                    None if ast.casefold => pystr::casefold(lhs).cmp(&pystr::casefold(rhs)),
                    None => lhs.cmp(rhs),
                };
                match cmp {
                    AstIfCmp::Str | AstIfCmp::Equ => ordering.is_eq(),
                    AstIfCmp::Neq => ordering.is_ne(),
                    AstIfCmp::Lss => ordering.is_lt(),
                    AstIfCmp::Leq => ordering.is_le(),
                    AstIfCmp::Gtr => ordering.is_gt(),
                    AstIfCmp::Geq => ordering.is_ge(),
                }
            }
        };
        if ast.negated {
            condition = !condition;
        }
        if condition {
            self.trace_sequence(&ast.then_do, std, in_group, sink)?;
        } else if let Some(else_do) = &ast.else_do {
            self.trace_sequence(else_do, std, in_group, sink)?;
        }
        if if_text(&ast)? != if_text(raw)? {
            sink(&Syn::If(&ast))?;
        }
        Ok(())
    }

    fn trace_for(&mut self, ast: &Rc<AstFor>, std: &IO, in_group: bool, sink: &mut Sink) -> BatResult<()> {
        let cwd = self.state().borrow().cwd().to_string();
        let spec = match (&ast.spec, self.expander()) {
            (ForSpec::List(list), Some(x)) => {
                let mut out = Vec::with_capacity(list.len());
                for item in list {
                    out.push(self.expand_string(&x, item)?);
                }
                ForSpec::List(out)
            }
            (spec, _) => spec.clone(),
        };
        let name = ast.variable.clone();
        let level = {
            let mut state = self.state().borrow_mut();
            state.new_forloop();
            if let Some(vars) = state.for_loop_variables_mut() {
                vars.insert(name.clone(), String::new());
            }
            state.for_loop_depth()
        };
        let set = |emu: &BatchEmulator, key: String, value: String| {
            emu.state().borrow_mut().set_for_variable(level, key, value);
        };

        let references = {
            let state = self.state().borrow();
            let regex = ForVarRegex::new(state.for_loop_variables().into_iter().flat_map(|v| v.keys()))?;
            Self::contains_for_variable(&regex, &ast.body)
        };
        let single = match &ast.spec {
            ForSpec::List(list) => list.len() == 1,
            ForSpec::Range(range) => {
                !range.step.is_zero() && (&range.stop - &range.start).div_floor(&range.step) + BigInt::one() == BigInt::one()
            }
        };
        if references || ast.variant != AstForVariant::L || !single {
            sink(&Syn::For(ast))?;
        }

        match (&spec, ast.variant) {
            (ForSpec::List(spec), AstForVariant::F) => {
                let mut lines = match ast.mode {
                    AstForParserMode::Command => {
                        let state = self.clone_state(Some(false), None, Environment::Copy, Some(None), None)?;
                        // A command specification is always a list with one item.
                        let mut emulator = self.spawn(spec.first().map(String::as_str).unwrap_or(""), state, None)?;
                        emulator.capture = true;
                        emulator.trace(0, false, sink)?;
                        let output = emulator.std.o.getvalue();
                        let lines: Vec<String> = pystr::splitlines(&output, false).into_iter().map(String::from).collect();
                        Lines::List(lines.into_iter())
                    }
                    AstForParserMode::Literal => Lines::List(spec.clone().into_iter()),
                    AstForParserMode::FileSet => Lines::Files(FileLines {
                        names: spec.clone(),
                        name: 0,
                        position: 0,
                        size: None,
                        lines: Default::default(),
                        cwd,
                    }),
                };
                let opt = &ast.options;
                let mut tokens = opt.tokens.clone();
                tokens.sort();
                let count = tokens.last().map(|t| t + 1).unwrap_or(0);
                let first_variable = name.chars().next().map(|c| c as u32).unwrap_or(0);
                let comment = opt.comment.clone().unwrap_or_else(|| ";".to_string());
                if opt.asterisk {
                    tokens.push(count);
                }
                let delims: Vec<char> = opt.delims.chars().collect();
                let fs = self.state().borrow().file_system.clone();
                let mut n = BigInt::zero();
                loop {
                    let line = match &mut lines {
                        Lines::List(list) => list.next(),
                        Lines::Files(files) => files.next(&fs)?,
                    };
                    let Some(line) = line else { break };
                    let skipped = n < opt.skip;
                    n += 1;
                    if skipped || line.is_empty() {
                        continue;
                    }
                    let stripped = if delims.is_empty() { line.as_str() } else { line.trim_start_matches(&delims[..]) };
                    if !comment.is_empty() && stripped.starts_with(&comment) {
                        continue;
                    }
                    let tokenized: Vec<String> = if delims.is_empty() {
                        vec![line.clone()]
                    } else if stripped.is_empty() {
                        if !opt.asterisk {
                            continue;
                        }
                        vec![String::new()]
                    } else if opt.asterisk {
                        if count > 0 {
                            split_delims(stripped, &delims, count)
                        } else {
                            vec![stripped.to_string()]
                        }
                    } else {
                        split_delims(stripped, &delims, 0)
                    };
                    if !tokens.first().is_some_and(|t| *t < tokenized.len()) {
                        continue;
                    }
                    for (k, tok) in tokens.iter().enumerate() {
                        let Some(variable) = char::from_u32(first_variable + k as u32) else {
                            return Err(BatError::Python("ValueError", "chr() arg not in range(0x110000)".into()));
                        };
                        if !pystr::is_alpha(variable) {
                            break;
                        }
                        set(self, variable.to_string(), tokenized.get(*tok).cloned().unwrap_or_default());
                    }
                    self.trace_sequence(&ast.body, std, in_group, sink)?;
                }
            }
            (ForSpec::Range(range), _) if range.infinite() => {
                // Infinite loop detected in FOR /L loop: the reference yields an error message.
            }
            (ForSpec::Range(range), _) => {
                for entry in range.iter() {
                    set(self, name.clone(), entry);
                    self.trace_sequence(&ast.body, std, in_group, sink)?;
                }
            }
            (ForSpec::List(spec), _) => {
                for entry in spec {
                    set(self, name.clone(), entry.clone());
                    self.trace_sequence(&ast.body, std, in_group, sink)?;
                }
            }
        }
        self.state().borrow_mut().end_forloop();
        Ok(())
    }

    fn trace_group(&mut self, group: &Rc<AstGroup>, std: &IO, sink: &mut Sink) -> BatResult<()> {
        for sequence in &group.fragments {
            self.trace_sequence(sequence, std, true, sink)?;
        }
        sink(&Syn::Group(group))
    }

    fn trace_label(&mut self, label: &Rc<AstLabel>, sink: &mut Sink) -> BatResult<()> {
        if label.comment {
            if self.cfg.show_comments {
                sink(&Syn::Label(label))?;
            }
        } else {
            if self.cfg.show_labels {
                sink(&Syn::Label(label))?;
            }
            self.block_labels.insert(pystr::upper(&label.label));
        }
        Ok(())
    }

    fn trace_statement(&mut self, statement: &Statement, std: &IO, in_group: bool, sink: &mut Sink) -> BatResult<()> {
        self.state().borrow().count_statement()?;
        let context = self.state().borrow().context.clone();
        let entered = context.borrow_mut().descend();
        let result = match entered {
            Err(error) => Err(error),
            Ok(()) => match statement {
                Statement::Label(label) => self.trace_label(label, sink),
                Statement::Pipeline(pipeline) => self.trace_pipeline(pipeline, std, in_group, sink),
                Statement::If(ast) => self.trace_if(ast, std, in_group, sink),
                Statement::For(ast) => self.trace_for(ast, std, in_group, sink),
            },
        };
        context.borrow_mut().ascend();
        result
    }

    /// Runs the script without reporting what it does.
    pub fn execute(&mut self, offset: usize, called: bool) -> BatResult<()> {
        self.trace(offset, called, &mut |_| Ok(()))
    }

    fn run_from(&mut self, offset: usize, sink: &mut Sink) -> BatResult<()> {
        self.parser.start(offset)?;
        while let Some(parsed) = self.parser.next_parsed()? {
            match parsed {
                // The reference yields the message of the error here.
                Parsed::Error { .. } => continue,
                Parsed::Sequence(sequence) => {
                    let std = self.std.clone();
                    self.trace_sequence(&sequence, &std, false, sink)?;
                }
            }
        }
        Ok(())
    }

    /// Emulates the script from an offset and passes every synthesized node to the sink.
    pub fn trace(&mut self, offset: usize, called: bool, sink: &mut Sink) -> BatResult<()> {
        {
            let state = self.state().borrow();
            if let Some(name) = state.name.as_deref().filter(|n| !n.is_empty()) {
                state.create_file(name, &self.parser.lexer.text);
            }
        }
        let length = self.parser.lexer.code.len();
        let labels = self.parser.lexer.labels.clone();
        let mut offset = offset;
        let set_ec = |emu: &BatchEmulator, code: BigInt| emu.state().borrow_mut().set_ec(Some(ErrorLevel::new(code)));

        while offset < length {
            match self.run_from(offset, sink) {
                Ok(()) => break,
                Err(BatError::Goto(label)) => match labels.get(&pystr::upper(&label)) {
                    Some(target) => offset = *target,
                    None => return Err(BatError::InvalidLabel(label)),
                },
                Err(BatError::Exit { code, exit }) => {
                    set_ec(self, code.clone());
                    if exit && called {
                        return Err(BatError::Exit { code, exit });
                    }
                    break;
                }
                Err(BatError::AbortExecution) => {
                    set_ec(self, BigInt::one());
                    break;
                }
                Err(error @ (BatError::InvalidLabel(_) | BatError::InputLocked)) => return Err(error),
                Err(error) if error.is_emulator_exception() => {
                    // The reference yields the message of the error here.
                    set_ec(self, BigInt::one());
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

/// `re.compile('[delims]+').split(text, maxsplit)`.
fn split_delims(text: &str, delims: &[char], maxsplit: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut chars = text.chars().peekable();
    let mut splits = 0;
    while let Some(c) = chars.next() {
        if delims.contains(&c) && (maxsplit == 0 || splits < maxsplit) {
            while chars.peek().is_some_and(|n| delims.contains(n)) {
                chars.next();
            }
            out.push(std::mem::take(&mut current));
            splits += 1;
        } else {
            current.push(c);
        }
    }
    out.push(current);
    out
}

/// The low 64 bits of an integer of any size, which is all that 32-bit arithmetic looks at.
fn low_bits(value: &BigInt) -> i128 {
    let modulus = BigInt::one() << 64;
    value.mod_floor(&modulus).to_i128().unwrap_or(0)
}

/// The selection that `BatchEmulator.emulate` makes among the synthesized nodes.
#[derive(Default)]
pub struct Emulation {
    last: Option<Rc<Link>>,
    junk: Option<Rc<Link>>,
}

impl Emulation {
    /// The text to emit for a node that the emulator yields, if any.
    pub fn feed(&mut self, syn: &Syn) -> BatResult<Option<String>> {
        let ast = syn.link();
        let command = match syn {
            Syn::Command(command) => Some(command),
            _ => None,
        };
        if command.is_some_and(|c| c.junk) {
            self.junk = Some(ast.clone());
            return Ok(None);
        }
        if let Some(junk) = &self.junk {
            if junk.is_descendant_of(ast) && !self.last.as_ref().is_some_and(|last| last.is_descendant_of(ast)) {
                return Ok(None);
            }
        }
        if let Some(last) = &self.last {
            if ast.is_descendant_of(last) && !command.is_some_and(|c| c.ast.substituted) {
                // we already synthesized a parent construct, like a FOR loop or IF block.
                return Ok(None);
            }
            if last.is_descendant_of(ast) {
                // we synthesized a command and no longer need to synthesize an AST node that
                // wraps it, like a group
                return Ok(None);
            }
        }
        if let Syn::Pipeline(pipeline) = syn {
            if pipeline.parts.len() == 1 {
                return Ok(None);
            }
        }
        if self.last.as_ref().is_some_and(|last| last.id == ast.id) {
            return Err(BatError::Python("RuntimeError", "Emulator attempted to synthesize the same command twice.".into()));
        }
        self.last = Some(ast.clone());
        Ok(Some(syn.text()?))
    }
}
