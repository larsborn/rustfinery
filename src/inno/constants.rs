//! Port of `refinery.lib.inno.constants`: Inno Setup constants as Setup expands them.
//!
//! The values come from a [`ConstantHost`]. The Python expansion is a generator that yields what
//! the runner of code constants yields; here the runner is a synchronous callback
//! ([`CodeRunner`]) that the emulator gives, and that runs the script function inside the call.

use indexmap::IndexMap;

use crate::inno::emulation::{InnoError, InnoResult};
use crate::inno::expressions::recursion_error;
use crate::inno::release::SetupRelease;

/// Runs the function of the script with the given name and argument for a code constant.
pub type CodeRunner<'a> = &'a mut dyn FnMut(&str, &str) -> InnoResult<String>;

/// The custom constants that Setup passes for a text, by their names.
pub type Custom = IndexMap<String, String>;

struct Name {
    name: &'static str,
    since: &'static [u32],
    until: Option<&'static [u32]>,
}

const fn n(name: &'static str) -> Name {
    Name { name, since: &[0], until: None }
}

const fn since(name: &'static str, since: &'static [u32]) -> Name {
    Name { name, since, until: None }
}

static NAMES: &[Name] = &[
    n("app"),
    n("cmd"),
    n("commonappdata"),
    since("commoncf", &[6, 0, 0]),
    since("commoncf32", &[6, 0, 0]),
    since("commoncf64", &[6, 0, 0]),
    n("commondesktop"),
    n("commondocs"),
    n("commonfavorites"),
    since("commonfonts", &[6, 1, 0]),
    since("commonpf", &[6, 0, 0]),
    since("commonpf32", &[6, 0, 0]),
    since("commonpf64", &[6, 0, 0]),
    n("commonprograms"),
    n("commonstartmenu"),
    n("commonstartup"),
    n("commontemplates"),
    n("computername"),
    n("dao"),
    n("dotnet11"),
    n("dotnet20"),
    n("dotnet2032"),
    n("dotnet2064"),
    n("dotnet40"),
    n("dotnet4032"),
    n("dotnet4064"),
    n("group"),
    n("groupname"),
    Name { name: "hwnd", since: &[0], until: Some(&[6, 4, 0]) },
    n("language"),
    n("localappdata"),
    n("log"),
    n("sd"),
    n("src"),
    n("srcexe"),
    n("sys"),
    since("sysnative", &[6, 0, 2]),
    n("sysuserinfoname"),
    n("sysuserinfoorg"),
    n("syswow64"),
    n("tmp"),
    n("uninstallexe"),
    n("userappdata"),
    since("usercf", &[5, 5, 2]),
    n("userdesktop"),
    n("userdocs"),
    n("userfavorites"),
    since("userfonts", &[6, 1, 0]),
    n("userinfoname"),
    n("userinfoorg"),
    n("userinfoserial"),
    n("username"),
    since("userpf", &[5, 5, 2]),
    n("userprograms"),
    since("usersavedgames", &[6, 0, 4]),
    since("usersendto", &[5, 6, 1]),
    n("userstartmenu"),
    n("userstartup"),
    n("usertemplates"),
    n("win"),
    n("wizardhwnd"),
];

struct OldName {
    old: &'static str,
    name: &'static str,
    renamed: &'static [u32],
    until: Option<&'static [u32]>,
}

static OLD_NAMES: &[OldName] = &[
    OldName { old: "cf", name: "commoncf", renamed: &[6, 0, 0], until: None },
    OldName { old: "cf32", name: "commoncf32", renamed: &[6, 0, 0], until: None },
    OldName { old: "cf64", name: "commoncf64", renamed: &[6, 0, 0], until: None },
    OldName { old: "fonts", name: "commonfonts", renamed: &[6, 1, 0], until: None },
    OldName { old: "pf", name: "commonpf", renamed: &[6, 0, 0], until: None },
    OldName { old: "pf32", name: "commonpf32", renamed: &[6, 0, 0], until: None },
    OldName { old: "pf64", name: "commonpf64", renamed: &[6, 0, 0], until: None },
    OldName { old: "sendto", name: "usersendto", renamed: &[6, 0, 0], until: Some(&[5, 6, 1]) },
];

const AUTO_SINCE: &[u32] = &[6, 0, 0];

/// The names of the constants without parameters that Setup knows (any version).
pub fn known_names() -> impl Iterator<Item = &'static str> {
    NAMES.iter().map(|n| n.name)
}

/// The machine and the Setup that a constant is expanded for. A method fails with
/// `ConstantError` for a value that Setup cannot give on this machine, and with any other error
/// for a value that the host does not know.
pub trait ConstantHost {
    /// The release of Setup.
    fn release(&self) -> &SetupRelease;
    /// Whether Setup installs for all users.
    fn admin(&self) -> bool;
    /// Whether the machine runs a 64-bit Windows.
    fn win64(&self) -> bool;
    /// The value of a constant without parameters, by the name that Setup reads it as and by the
    /// name that the script wrote.
    fn constant(&self, name: &str, original: &str) -> InnoResult<String>;
    /// The value of an environment variable, empty when it is not set.
    fn environment(&self, name: &str, has_default: bool) -> InnoResult<String>;
    /// Whether the registry key opens; `view` is 32 or 64 for a forced registry view.
    fn registry(&self, root: &str, view: Option<u32>, key: &str) -> InnoResult<bool>;
    /// The text of a value in a registry key that opens, or the default.
    fn registry_value(&self, root: &str, view: Option<u32>, key: &str, value: &str, default: &str) -> InnoResult<String>;
    /// The value of a key in an INI file, or the default.
    fn ini_value(&self, file: &str, section: &str, key: &str, default: &str) -> InnoResult<String>;
    /// The value of a command line parameter `/NAME=value`, or the default.
    fn parameter(&self, name: &str, default: &str) -> InnoResult<String>;
    /// The custom message of the active language, `None` when the setup has no such message.
    fn custom_message(&self, name: &str) -> InnoResult<Option<String>>;
    /// Puts the arguments into a message as Setup's `FmtMessage` does.
    fn format_message(&self, message: &str, arguments: &[String]) -> InnoResult<String>;
    /// The drive or network share at the start of a path.
    fn drive(&self, path: &str) -> InnoResult<String>;
}

fn read_as(constant: &str, host: &dyn ConstantHost) -> InnoResult<String> {
    let release = host.release();
    if let Some(old) = OLD_NAMES.iter().find(|o| o.old == constant) {
        if release.since(old.renamed)? {
            return Ok(old.name.to_string());
        }
    }
    let mut constant = constant.to_string();
    if constant.starts_with("auto") && release.since(AUTO_SINCE)? {
        constant = constant.replace("auto", if host.admin() { "common" } else { "user" });
        if matches!(constant.as_str(), "userpf32" | "userpf64" | "usercf32" | "usercf64") {
            constant.truncate(constant.len() - 2);
        }
    }
    Ok(constant)
}

fn value_name(name: &str, release: &SetupRelease) -> InnoResult<Option<String>> {
    if let Some(entry) = NAMES.iter().find(|e| e.name == name) {
        let known = release.since(entry.since)?
            && match entry.until {
                None => true,
                Some(until) => !release.since(until)?,
            };
        return Ok(if known { Some(name.to_string()) } else { None });
    }
    if let Some(old) = OLD_NAMES.iter().find(|o| o.old == name) {
        if !release.since(old.renamed)? {
            let known = match old.until {
                None => true,
                Some(until) => !release.since(until)?,
            };
            if known {
                return Ok(Some(old.name.to_string()));
            }
        }
    }
    Ok(None)
}

fn skip_chars(string: &[char], start: usize) -> Option<usize> {
    let end = string.len();
    let mut cursor = start + 1;
    if cursor >= end {
        return None;
    }
    if string[cursor] == '{' {
        return Some(cursor + 1);
    }
    let mut level = 1;
    let mut last_open: i64 = -1;
    while cursor < end {
        match string[cursor] {
            '{' => {
                if last_open != cursor as i64 - 1 {
                    level += 1;
                    last_open = cursor as i64;
                } else {
                    level -= 1;
                }
            }
            '}' => {
                level -= 1;
                if level == 0 {
                    return Some(cursor + 1);
                }
            }
            _ => {}
        }
        cursor += 1;
    }
    None
}

/// The index after the constant whose opening brace is at the given character index, or `None`
/// when the constant is not closed.
pub fn skip_past_constant(string: &str, start: usize) -> Option<usize> {
    skip_chars(&string.chars().collect::<Vec<_>>(), start)
}

fn position_chars(character: char, string: &[char]) -> Option<usize> {
    let mut cursor = 0;
    while cursor < string.len() {
        if string[cursor] == character {
            return Some(cursor);
        }
        if string[cursor] != '{' {
            cursor += 1;
        } else {
            cursor = skip_chars(string, cursor)?;
        }
    }
    None
}

/// The character index of the first occurrence of the character outside of any constant, or -1.
pub fn constant_position(character: char, string: &str) -> i64 {
    position_chars(character, &string.chars().collect::<Vec<_>>()).map(|k| k as i64).unwrap_or(-1)
}

/// Splits the string at the first occurrence of the character outside of any constant.
pub fn split_constant_parameter(string: &str, character: char) -> (String, Option<String>) {
    let chars: Vec<char> = string.chars().collect();
    match position_chars(character, &chars) {
        None => (string.to_string(), None),
        Some(k) => (chars[..k].iter().collect(), Some(chars[k + 1..].iter().collect())),
    }
}

/// Decodes `%XX` escapes outside of constants; `None` for a bad escape or an unclosed constant.
pub fn decode_percent_escapes(string: &str) -> Option<String> {
    let chars: Vec<char> = string.chars().collect();
    let mut output = String::new();
    let mut cursor = 0;
    while cursor < chars.len() {
        let character = chars[cursor];
        if character == '{' {
            let end = skip_chars(&chars, cursor)?;
            output.extend(&chars[cursor..end]);
            cursor = end;
        } else if character == '%' {
            let digits = &chars[(cursor + 1).min(chars.len())..(cursor + 3).min(chars.len())];
            if digits.len() != 2 || !digits.iter().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            let code = u32::from_str_radix(&digits.iter().collect::<String>(), 16).unwrap();
            output.push(char::from_u32(code).unwrap());
            cursor += 3;
        } else {
            output.push(character);
            cursor += 1;
        }
    }
    Some(output)
}

fn decoded(kind: &str, parameters: &[&str]) -> InnoResult<Vec<String>> {
    parameters
        .iter()
        .map(|p| decode_percent_escapes(p).ok_or_else(|| InnoError::constant(format!("Failed to parse \"{kind}\" constant"))))
        .collect()
}

/// Setup's `FmtMessage`: `%1` to `%9` stand for the arguments and `%%` for a percent sign.
pub fn fmt_message(message: &str, arguments: &[String]) -> String {
    let chars: Vec<char> = message.chars().collect();
    let mut output = String::new();
    let mut k = 0;
    while k < chars.len() {
        if chars[k] == '%' && k + 1 < chars.len() {
            let spec = chars[k + 1];
            if spec == '%' {
                output.push('%');
                k += 2;
                continue;
            }
            if ('1'..='9').contains(&spec) {
                let index = spec as usize - '1' as usize;
                match arguments.get(index) {
                    Some(a) => output.push_str(a),
                    None => {
                        output.push('%');
                        output.push(spec);
                    }
                }
                k += 2;
                continue;
            }
        }
        output.push(chars[k]);
        k += 1;
    }
    output
}

/// The context of one expansion: the host, the custom constants and the runner of code constants.
pub struct Expansion<'h, 'r> {
    pub host: &'h dyn ConstantHost,
    pub custom: Option<&'h Custom>,
    pub run_code: Option<CodeRunner<'r>>,
    depth: usize,
}

/// How deep constants may nest in each other before the expansion fails like Python's
/// `RecursionError`.
pub const MAX_NESTING: usize = 200;

impl<'h, 'r> Expansion<'h, 'r> {
    pub fn new(host: &'h dyn ConstantHost, custom: Option<&'h Custom>, run_code: Option<CodeRunner<'r>>) -> Self {
        Expansion { host, custom, run_code, depth: 0 }
    }

    /// Expands the constants in the given string as Setup's `ExpandConstEx2` does.
    pub fn expand(&mut self, string: &str) -> InnoResult<String> {
        self.depth += 1;
        if self.depth > MAX_NESTING {
            self.depth -= 1;
            return Err(recursion_error());
        }
        let result = self.expand_inner(string);
        self.depth -= 1;
        result
    }

    fn expand_inner(&mut self, string: &str) -> InnoResult<String> {
        let chars: Vec<char> = string.chars().collect();
        let end = chars.len();
        let mut output = String::new();
        let mut cursor = 0;
        while cursor < end {
            let Some(brace) = chars[cursor..].iter().position(|&c| c == '{').map(|k| k + cursor) else {
                output.extend(&chars[cursor..]);
                break;
            };
            output.extend(&chars[cursor..brace]);
            if chars.get(brace + 1) == Some(&'{') {
                output.push('{');
                cursor = brace + 2;
                continue;
            }
            let Some(after) = skip_chars(&chars, brace) else {
                return Err(InnoError::constant("Unclosed constant"));
            };
            let constant: String = chars[brace + 1..after - 1].iter().collect();
            let value = self.expand_constant(&constant)?;
            output.push_str(&value);
            cursor = after;
            if value.ends_with('\\') && chars.get(cursor) == Some(&'\\') {
                cursor += 1;
            }
        }
        Ok(output)
    }

    fn expand_constant(&mut self, constant: &str) -> InnoResult<String> {
        let host = self.host;
        let original = constant;
        let constant = read_as(constant, host)?;
        if constant == "\\" {
            return Ok("\\".into());
        }
        if let Some(name) = value_name(&constant, host.release())? {
            return host.constant(&name, original);
        }
        if let Some(rest) = constant.strip_prefix('%') {
            let (variable, default) = split_constant_parameter(rest, '|');
            let has_default = default.is_some();
            let variable = decode_percent_escapes(&variable);
            let default = decode_percent_escapes(default.as_deref().unwrap_or(""));
            let (Some(variable), Some(default)) = (variable, default) else {
                return Ok(String::new());
            };
            let name = self.expand(&variable)?;
            let mut value = host.environment(&name, has_default)?;
            if value.is_empty() {
                value = self.expand(&default)?;
            }
            return Ok(value);
        }
        if let Some(rest) = constant.strip_prefix("reg:") {
            return self.registry_constant(rest);
        }
        if let Some(rest) = constant.strip_prefix("ini:") {
            return self.ini_constant(rest);
        }
        if let Some(rest) = constant.strip_prefix("param:") {
            let (name, default) = split_constant_parameter(rest, '|');
            let parts = decoded("param", &[&name, default.as_deref().unwrap_or("")])?;
            let name = self.expand(&parts[0])?;
            let default = self.expand(&parts[1])?;
            return host.parameter(&name, &default);
        }
        if let Some(rest) = constant.strip_prefix("code:") {
            let (function, default) = split_constant_parameter(rest, '|');
            let parts = decoded("code", &[&function, default.as_deref().unwrap_or("")])?;
            let default = self.expand(&parts[1])?;
            return match self.run_code.as_mut() {
                None => Err(InnoError::not_implemented(format!(
                    "The emulator cannot run the function {} of a code constant without the script.",
                    parts[0]
                ))),
                Some(run) => run(&parts[0], &default),
            };
        }
        if let Some(rest) = constant.strip_prefix("drive:") {
            let parts = decoded("drive", &[rest])?;
            let path = self.expand(&parts[0])?;
            return host.drive(&path);
        }
        if let Some(rest) = constant.strip_prefix("cm:") {
            return self.message_constant(rest);
        }
        if let Some(custom) = self.custom {
            if !constant.is_empty() {
                if let Some(value) = custom.get(&constant) {
                    return Ok(value.clone());
                }
            }
        }
        Err(InnoError::constant(format!("Unknown constant \"{original}\"")))
    }

    fn registry_constant(&mut self, parameter: &str) -> InnoResult<String> {
        let failed = || InnoError::constant("Failed to parse \"reg\" constant");
        let (root, rest) = split_constant_parameter(parameter, '\\');
        let Some(rest) = rest.filter(|_| !root.is_empty()) else {
            return Err(failed());
        };
        let mut root = root;
        let mut view = None;
        if root.ends_with("32") {
            root.truncate(root.len() - 2);
            view = Some(32);
        } else if root.ends_with("64") {
            if !self.host.win64() {
                return Err(InnoError::constant(
                    "Cannot access a 64-bit key in a \"reg\" constant on this version of Windows",
                ));
            }
            root.truncate(root.len() - 2);
            view = Some(64);
        }
        let root = root.to_uppercase();
        if !matches!(root.as_str(), "HKA" | "HKCR" | "HKCU" | "HKLM" | "HKU" | "HKCC") {
            return Err(failed());
        }
        let (rest, default) = split_constant_parameter(&rest, '|');
        let (key, value) = split_constant_parameter(&rest, ',');
        let Some(value) = value else {
            return Err(failed());
        };
        let parts = decoded("reg", &[&key, &value, default.as_deref().unwrap_or("")])?;
        let default = self.expand(&parts[2])?;
        let key = self.expand(&parts[0])?;
        if !self.host.registry(&root, view, &key)? {
            return Ok(default);
        }
        let value = self.expand(&parts[1])?;
        self.host.registry_value(&root, view, &key, &value, &default)
    }

    fn ini_constant(&mut self, parameter: &str) -> InnoResult<String> {
        let failed = || InnoError::constant("Failed to parse \"ini\" constant");
        let (file, rest) = split_constant_parameter(parameter, ',');
        let Some(rest) = rest.filter(|_| !file.is_empty()) else {
            return Err(failed());
        };
        let (rest, default) = split_constant_parameter(&rest, '|');
        let (section, key) = split_constant_parameter(&rest, ',');
        let Some(key) = key else {
            return Err(failed());
        };
        let parts = decoded("ini", &[&file, &section, &key, default.as_deref().unwrap_or("")])?;
        let mut expanded = Vec::new();
        for part in &parts {
            expanded.push(self.expand(part)?);
        }
        self.host.ini_value(&expanded[0], &expanded[1], &expanded[2], &expanded[3])
    }

    fn message_constant(&mut self, parameter: &str) -> InnoResult<String> {
        let (name, mut rest) = split_constant_parameter(parameter, ',');
        let mut arguments = Vec::new();
        while let Some(r) = rest.take() {
            if arguments.len() >= 9 {
                break;
            }
            let (argument, next) = split_constant_parameter(&r, ',');
            let parts = decoded("cm", &[&argument])?;
            arguments.push(self.expand(&parts[0])?);
            rest = next;
        }
        let Some(message) = self.host.custom_message(&name)? else {
            return Err(InnoError::constant(format!("Unknown custom message name \"{name}\" in \"cm\" constant")));
        };
        self.host.format_message(&message, &arguments)
    }
}

/// Expands the constants in the given string as Setup's `ExpandConstEx2` does, with the custom
/// constants and the runner of code constants. Without a runner, a code constant fails as a value
/// that the emulator does not have (`NotImplementedError`).
pub fn expand_constants(
    string: &str,
    host: &dyn ConstantHost,
    custom: Option<&Custom>,
    run_code: Option<CodeRunner<'_>>,
) -> InnoResult<String> {
    Expansion::new(host, custom, run_code).expand(string)
}
