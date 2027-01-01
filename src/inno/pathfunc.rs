//! Port of `refinery.lib.inno.pathfunc`: Setup's rules for paths (Inno Setup's `PathFunc` unit),
//! the wizard's tidying of folder and group names, and Windows' `GetFullPathName`.
//!
//! All positions count characters (code points), as in Python.

use crate::inno::delphi::strings::trim;
use crate::inno::emulation::{InnoError, InnoResult};
use crate::inno::release::SetupRelease;

fn is_slash(c: char) -> bool {
    c == '\\' || c == '/'
}

const DEVICE_DIGITS: &str = "123456789\u{b9}\u{b2}\u{b3}";

fn is_device(name: &str) -> bool {
    if matches!(name, "AUX" | "CON" | "CONIN$" | "CONOUT$" | "NUL" | "PRN") {
        return true;
    }
    for prefix in ["COM", "LPT"] {
        if let Some(rest) = name.strip_prefix(prefix) {
            let mut chars = rest.chars();
            if let (Some(c), None) = (chars.next(), chars.next()) {
                if DEVICE_DIGITS.contains(c) {
                    return true;
                }
            }
        }
    }
    false
}

fn chars(text: &str) -> Vec<char> {
    text.chars().collect()
}

fn text(chars: &[char]) -> String {
    chars.iter().collect()
}

fn find(chars: &[char], c: char, start: usize) -> Option<usize> {
    if start > chars.len() {
        return None;
    }
    chars[start..].iter().position(|&x| x == c).map(|k| k + start)
}

/// Python's `str.rstrip(set)`.
fn rstrip<'a>(text: &'a str, set: &str) -> &'a str {
    text.trim_end_matches(|c| set.contains(c))
}

/// The root of the drive or share of a full path: `C:\` or `\\server\share`.
fn drive_root(folder: &str) -> String {
    let f = chars(folder);
    if f.len() >= 2 && f[0] == '\\' && f[1] == '\\' {
        let Some(server_end) = find(&f, '\\', 2) else { return folder.to_string() };
        return match find(&f, '\\', server_end + 1) {
            None => folder.to_string(),
            Some(share_end) => text(&f[..share_end]),
        };
    }
    format!("{}\\", text(&f[..f.len().min(2)]))
}

fn components(text: &str) -> Vec<String> {
    text.split('\\').filter(|p| !p.is_empty()).map(String::from).collect()
}

/// Windows' `GetFullPathName` for the given path and current folder, which is a full path; `None`
/// where Windows fails, for a path that is empty or only spaces. Device names and the prefixes
/// `\\?\` and `\\.\` are not modelled (`NotImplementedError`).
pub fn full_path_name(name: &str, folder: &str) -> InnoResult<Option<String>> {
    if name.trim_matches(' ').is_empty() {
        return Ok(None);
    }
    let path_string = name.replace('/', "\\");
    let path = chars(&path_string);
    let n = path.len();
    if n >= 3 && path[0] == '\\' && path[1] == '\\' && (path[2] == '?' || path[2] == '.') && (n == 3 || path[3] == '\\') {
        return Err(InnoError::not_implemented(format!("The emulator does not model the path {name}.")));
    }
    let mut trailing = path_string.ends_with('\\');
    let root: String;
    let mut stack: Vec<String>;
    let rest: String;
    let f = chars(folder);
    if n >= 2 && path[0] == '\\' && path[1] == '\\' {
        let Some(server_end) = find(&path, '\\', 2) else {
            return Ok(Some(format!("\\\\{}", rstrip(&text(&path[2..]), ". "))));
        };
        let mut share_start = server_end;
        while share_start < n && path[share_start] == '\\' {
            share_start += 1;
        }
        let Some(share_end) = find(&path, '\\', share_start) else {
            let share = text(&path[share_start..]);
            return Ok(Some(format!("{}\\{}", text(&path[..server_end]), rstrip(&share, ". "))));
        };
        root = format!("{}\\{}", text(&path[..server_end]), text(&path[share_start..share_end]));
        stack = Vec::new();
        rest = text(&path[share_end..]);
    } else if n >= 2 && path[1] == ':' {
        let drive = text(&path[..2]);
        if n >= 3 && path[2] == '\\' {
            root = format!("{drive}\\");
            stack = Vec::new();
            rest = text(&path[3..]);
        } else {
            let same_drive = f.len() >= 2
                && f[1] == ':'
                && f[0].to_uppercase().collect::<String>() == path[0].to_uppercase().collect::<String>();
            if same_drive {
                root = drive_root(folder);
                stack = components(&text(&f[root.chars().count().min(f.len())..]));
            } else {
                root = format!("{drive}\\");
                stack = Vec::new();
            }
            rest = text(&path[2..]);
        }
    } else {
        root = drive_root(folder);
        if n >= 1 && path[0] == '\\' {
            stack = Vec::new();
        } else {
            stack = components(&text(&f[root.chars().count().min(f.len())..]));
        }
        rest = path_string.clone();
    }
    for part in rest.split('\\') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            stack.pop();
            continue;
        }
        stack.push(part.to_string());
    }
    let middle = if trailing { stack.len() } else { stack.len().saturating_sub(1) };
    for part in stack.iter_mut().take(middle) {
        if part.ends_with('.') && !part.ends_with("..") {
            part.pop();
        }
    }
    if !stack.is_empty() && !trailing {
        let last = rstrip(stack.last().unwrap(), ". ").to_string();
        let first = last.split('.').next().unwrap_or("");
        let first = first.split(':').next().unwrap_or("");
        let device: String = first.trim_end_matches(' ').to_uppercase();
        if is_device(&device) {
            return Err(InnoError::not_implemented(format!(
                "The emulator does not model the device name in the path {name}."
            )));
        }
        if !last.is_empty() {
            *stack.last_mut().unwrap() = last;
        } else {
            stack.pop();
            trailing = true;
        }
    }
    if stack.is_empty() {
        return Ok(Some(if root.ends_with('\\') || !trailing { root } else { format!("{root}\\") }));
    }
    let mut full = root.trim_end_matches('\\').to_string();
    for part in &stack {
        full.push('\\');
        full.push_str(part);
    }
    Ok(Some(if trailing { format!("{full}\\") } else { full }))
}

/// The functions of Inno Setup's `PathFunc` unit in one release: `inno7` selects the rules of
/// Inno Setup 7.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PathFunc {
    pub inno7: bool,
}

pub const PATH_FUNC_6: PathFunc = PathFunc { inno7: false };
pub const PATH_FUNC_7: PathFunc = PathFunc { inno7: true };

impl PathFunc {
    pub fn new(inno7: bool) -> PathFunc {
        PathFunc { inno7 }
    }

    pub fn of(release: &SetupRelease) -> InnoResult<PathFunc> {
        Ok(if release.since(&[7, 0, 0])? { PATH_FUNC_7 } else { PATH_FUNC_6 })
    }

    pub fn add_backslash(text: &str) -> String {
        match text.chars().last() {
            Some(c) if !is_slash(c) => format!("{text}\\"),
            _ => text.to_string(),
        }
    }

    pub fn remove_backslash(text: &str) -> String {
        text.trim_end_matches(is_slash).to_string()
    }

    pub fn remove_backslash_unless_root(&self, name: &str) -> String {
        let c = chars(name);
        let drive = self.drive_part_length(name, true);
        let mut end = c.len();
        while end > drive && is_slash(c[end - 1]) {
            end -= 1;
        }
        text(&c[..end])
    }

    /// `PathDrivePartLengthEx`.
    pub fn drive_part_length(&self, name: &str, significant_slash: bool) -> usize {
        let c = chars(name);
        let length = c.len();
        if length >= 2 && is_slash(c[0]) && is_slash(c[1]) {
            if self.inno7 {
                return namespace_drive_part_length(&c, significant_slash);
            }
            let mut index = 2;
            let mut separators = 0;
            while index < length {
                if is_slash(c[index]) {
                    separators += 1;
                    if separators >= 2 {
                        break;
                    }
                    index += 1;
                    while index < length && is_slash(c[index]) {
                        index += 1;
                    }
                } else {
                    index += 1;
                }
            }
            return index;
        }
        if length >= 1 && is_slash(c[0]) {
            return if significant_slash { 1 } else { 0 };
        }
        if length >= 2 && c[1] == ':' {
            if significant_slash && length >= 3 && is_slash(c[2]) {
                return 3;
            }
            return 2;
        }
        0
    }

    /// `PathPathPartLength`.
    pub fn path_part_length(&self, name: &str, slashes_after: bool) -> usize {
        let c = chars(name);
        let mut result = self.drive_part_length(name, true);
        let mut keep = result;
        let mut index = result;
        while index < c.len() {
            if is_slash(c[index]) {
                result = if slashes_after { index + 1 } else { keep };
                index += 1;
            } else {
                index += 1;
                keep = index;
            }
        }
        result
    }

    /// The index of the last dot in the last part of the name.
    pub fn extension_position(&self, name: &str) -> Option<usize> {
        let c = chars(name);
        let start = self.path_part_length(name, true);
        (start..c.len()).rev().find(|&k| c[k] == '.')
    }

    pub fn change_ext(&self, name: &str, extension: &str) -> String {
        match self.extension_position(name) {
            None => format!("{name}{extension}"),
            Some(p) => format!("{}{extension}", prefix(name, p)),
        }
    }

    pub fn extract_dir(&self, name: &str) -> String {
        prefix(name, self.path_part_length(name, false))
    }

    pub fn extract_drive(&self, name: &str) -> String {
        prefix(name, self.drive_part_length(name, false))
    }

    pub fn extract_ext(&self, name: &str) -> String {
        match self.extension_position(name) {
            None => String::new(),
            Some(p) => suffix(name, p),
        }
    }

    pub fn extract_name(&self, name: &str) -> String {
        suffix(name, self.path_part_length(name, true))
    }

    pub fn extract_path(&self, name: &str) -> String {
        prefix(name, self.path_part_length(name, true))
    }

    /// `PathNormalizeSlashes`.
    pub fn normalize_slashes(&self, value: &str) -> String {
        let mut c = chars(&value.replace('/', "\\"));
        if self.inno7 {
            let end = if c.len() >= 2 && c[0] == '\\' && c[1] == '\\' { 3 } else { 1 };
            let mut index = c.len();
            while index > end {
                index -= 1;
                if c[index] == '\\' && c[index - 1] == '\\' {
                    c.remove(index);
                }
            }
        } else {
            let mut index = 0;
            while index + 1 < c.len() {
                if c[index] == '\\' && c[index + 1] == '\\' && index > 0 {
                    c.remove(index + 1);
                } else {
                    index += 1;
                }
            }
        }
        text(&c)
    }

    /// `PathExpand`.
    pub fn expand(&self, name: &str, folder: &str) -> InnoResult<String> {
        let full = full_path_name(name, folder)?;
        if self.inno7 {
            if name.trim_matches(' ').is_empty() {
                return Ok(String::new());
            }
            let length = name.chars().count();
            match full {
                Some(full) if length <= 0x7FFE && full.chars().count() <= 0x7FFE => Ok(full),
                _ => Err(InnoError::PathFunc(format!("PathExpand: GetFullPathName failed (length: {length})"))),
            }
        } else {
            match full {
                Some(full) if full.chars().count() < 4096 => Ok(full),
                _ => Ok(name.to_string()),
            }
        }
    }

    /// Setup's `NewExtractRelativePath`.
    pub fn extract_relative_path(&self, base: &str, destination: &str) -> String {
        let base = self.normalize_slashes(base);
        let destination = self.normalize_slashes(destination);
        let base_drive = self.extract_drive(&base);
        let destination_drive = self.extract_drive(&destination);
        if base_drive.to_lowercase() != destination_drive.to_lowercase() {
            return destination;
        }
        let mut base_parts = Cursor::new(&suffix(&self.extract_path(&base), base_drive.chars().count()));
        let mut destination_parts =
            Cursor::new(&suffix(&self.extract_path(&destination), destination_drive.chars().count()));
        let mut base_part = base_parts.next();
        let mut destination_part = destination_parts.next();
        while let (Some(b), Some(d)) = (&base_part, &destination_part) {
            if b.to_lowercase() != d.to_lowercase() {
                break;
            }
            base_part = base_parts.next();
            destination_part = destination_parts.next();
        }
        let mut result = "..\\".repeat(base_parts.remaining());
        if let Some(d) = destination_part.filter(|d| !d.is_empty()) {
            result = format!("{result}{d}\\");
        }
        format!("{result}{}{}", destination_parts.rest(), self.extract_name(&destination))
    }

    /// The wizard's `TidyUpDirName`.
    pub fn tidy_up_dir_name(&self, path: &str) -> String {
        let mut path = path.to_string();
        loop {
            path = self.remove_backslash_unless_root(&self.normalize_slashes(trim(&path)));
            if path.chars().count() == trim(&path).chars().count() {
                return path;
            }
        }
    }

    /// The wizard's `TidyUpGroupName`.
    pub fn tidy_up_group_name(&self, path: &str) -> String {
        let mut path = path.to_string();
        loop {
            let trimmed = trim(&path).trim_start_matches(is_slash).to_string();
            path = PathFunc::remove_backslash(&self.normalize_slashes(&trimmed));
            if path.chars().count() == trim(&path).chars().count() {
                return path;
            }
        }
    }
}

fn prefix(name: &str, count: usize) -> String {
    name.chars().take(count).collect()
}

fn suffix(name: &str, count: usize) -> String {
    name.chars().skip(count).collect()
}

fn namespace_drive_part_length(c: &[char], significant_slash: bool) -> usize {
    let length = c.len();
    let mut namespace = false;
    let mut drive = false;
    let mut components = 2;
    let mut current = 0;
    let mut start = 2;
    let mut index = 2;
    while index < length {
        if !is_slash(c[index]) {
            index += 1;
            continue;
        }
        let size = index - start;
        if current == 0 {
            if size == 1 && (c[start] == '?' || c[start] == '.') {
                namespace = true;
            }
        } else if current == 1 && namespace {
            if size == 2 {
                if c[start + 1] == ':' {
                    drive = true;
                }
            } else if size == 3 && text(&c[start..start + 3]).to_uppercase() == "UNC" {
                components += 2;
            }
        }
        current += 1;
        if current >= components {
            if drive && significant_slash {
                index += 1;
            }
            break;
        }
        index += 1;
        while index < length && is_slash(c[index]) {
            index += 1;
        }
        start = index;
    }
    index
}

fn components_end_in_spaces(path: &str) -> bool {
    path.split('\\').any(|p| p.ends_with(' '))
}

fn components_are_dots(path: &str) -> bool {
    path.split('\\').any(|p| {
        let stripped = p.trim_matches(' ');
        !stripped.is_empty() && stripped.trim_matches('.').is_empty()
    })
}

fn has_control_characters(path: &str) -> bool {
    path.chars().any(|c| c <= '\x1F')
}

fn bad_character(c: char) -> bool {
    "/:*?\"<>|".contains(c)
}

/// The checks of the wizard's `ValidateCustomDirEdit` on a tidied folder.
pub fn valid_dir_name(path: &str, allow_unc: bool, allow_root: bool) -> bool {
    let c = chars(path);
    if c.len() > 240 {
        return false;
    }
    if c.len() >= 2 && c[0] == '\\' && c[1] == '\\' {
        if !allow_unc || find(&c, '\\', 2).map(|k| k as i64).unwrap_or(-1) <= 2 {
            return false;
        }
    } else {
        if c.len() < if allow_root { 3 } else { 4 } {
            return false;
        }
        let upper: String = c[0].to_uppercase().collect();
        if !("A" <= upper.as_str() && upper.as_str() <= "Z") || c[1] != ':' || c[2] != '\\' {
            return false;
        }
    }
    if has_control_characters(path) || components_end_in_spaces(path) || components_are_dots(path) {
        return false;
    }
    !c.iter().skip(2).any(|&x| bad_character(x))
}

/// The checks of the wizard's `ValidateGroupEdit` on a tidied group.
pub fn valid_group_name(name: &str) -> bool {
    if name.chars().count() > 120 || has_control_characters(name) || components_end_in_spaces(name) {
        return false;
    }
    !name.is_empty() && !name.chars().any(bad_character)
}

/// Walks the parts of a path between backslashes as `NewExtractRelativePath` does.
struct Cursor {
    parts: Vec<String>,
    index: Option<usize>,
}

impl Cursor {
    fn new(path: &str) -> Cursor {
        Cursor { parts: path.split('\\').map(String::from).collect(), index: if path.is_empty() { None } else { Some(0) } }
    }

    fn next(&mut self) -> Option<String> {
        let index = self.index?;
        self.index = if index + 1 < self.parts.len() { Some(index + 1) } else { None };
        Some(self.parts[index].clone())
    }

    fn remaining(&self) -> usize {
        self.index.map(|k| self.parts.len() - k).unwrap_or(0)
    }

    fn rest(&self) -> String {
        self.index.map(|k| self.parts[k..].join("\\")).unwrap_or_default()
    }
}

/// Delphi's `ExpandFileName`: the full path, or an empty text where Windows fails.
pub fn expand_file_name(name: &str, folder: &str) -> InnoResult<String> {
    Ok(full_path_name(name, folder)?.unwrap_or_default())
}
