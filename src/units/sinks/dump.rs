use std::cell::RefCell;
use std::collections::HashMap;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::format::{Formatter, Positional};
use crate::frame::ChunkIter;
use crate::log::{self, Level};
use crate::unit::{Out, Shared, Unit};

use super::term;

thread_local! {
    /// The directory that all files are written below while a test asks for that.
    static ROOT: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

/// Makes the units of this thread write all files below the given directory. A path that is
/// not below it is mapped to one that is.
pub fn confine(root: Option<PathBuf>) {
    ROOT.with(|r| *r.borrow_mut() = root);
}

/// The directory that files have to stay below, if any. The variable `RUSTFINERY_DUMP_ROOT`
/// names one. Without it, a unit that is not a command and runs under Cargo, which is what a
/// test does, is confined to `temp/sinks/dumped` of the package: recorded test pipelines name
/// files in temporary folders of the machine that recorded them and in the working directory.
fn confinement(attached: bool) -> Option<PathBuf> {
    if let Some(root) = ROOT.with(|r| r.borrow().clone()) {
        return Some(root);
    }
    if let Some(root) = std::env::var_os("RUSTFINERY_DUMP_ROOT") {
        return Some(PathBuf::from(root));
    }
    if !attached {
        if let Some(package) = std::env::var_os("CARGO_MANIFEST_DIR") {
            return Some(PathBuf::from(package).join("temp").join("sinks").join("dumped"));
        }
    }
    None
}

/// Removes the components `.` and `..` from an absolute path without asking the file system.
fn normalized(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn below(path: &Path, root: &Path) -> bool {
    let (path, root) = (normalized(path), normalized(root));
    let lower = |p: &Path| p.to_string_lossy().to_lowercase();
    if cfg!(windows) {
        Path::new(&lower(&path)).starts_with(lower(&root))
    } else {
        path.starts_with(&root)
    }
}

/// Maps a path that is not below the root to one that is.
fn confined(path: PathBuf, root: &Path) -> PathBuf {
    let root = absolute(root);
    if below(&path, &root) {
        return path;
    }
    let mut out = root.join("outside");
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => {
                let name: String =
                    prefix.as_os_str().to_string_lossy().chars().filter(|c| c.is_alphanumeric()).collect();
                out.push(name);
            }
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => out.push("__"),
            Component::Normal(name) => out.push(name),
        }
    }
    out
}

/// `Path.absolute()`: the path below the working directory, with `..` left in place.
fn absolute(path: &Path) -> PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    match std::env::current_dir() {
        Ok(cwd) => cwd.join(path),
        Err(_) => path.to_path_buf(),
    }
}

fn is_path_obstruction(path: &Path) -> bool {
    path.exists() && !path.is_dir()
}

/// The characters of the names of all fields in a format string, up to the first place where
/// the string is malformed: a port of `_format_fields`, which is built on
/// `string.Formatter.parse`.
fn format_fields(spec: &str) -> Vec<char> {
    let chars: Vec<char> = spec.chars().collect();
    let end = chars.len();
    let mut fields = Vec::new();
    let mut pos = 0;
    while pos < end {
        let mut c = '\0';
        let mut markup = false;
        while pos < end {
            c = chars[pos];
            pos += 1;
            if c == '{' || c == '}' {
                markup = true;
                break;
            }
        }
        if !markup {
            break;
        }
        let at_end = pos >= end;
        if c == '}' && (at_end || chars[pos] != '}') {
            return fields;
        }
        if at_end && c == '{' {
            return fields;
        }
        if chars[pos] == c {
            pos += 1;
            continue;
        }
        let start = pos;
        let mut stop = '\0';
        while pos < end {
            let d = chars[pos];
            pos += 1;
            match d {
                '{' => return fields,
                '[' => {
                    while pos < end && chars[pos] != ']' {
                        pos += 1;
                    }
                }
                '}' | ':' | '!' => {
                    stop = d;
                    break;
                }
                _ => {}
            }
        }
        if stop == '\0' {
            // The string ends inside the field.
            return fields;
        }
        let name = &chars[start..pos - 1];
        if stop == '!' {
            if pos >= end {
                return fields;
            }
            pos += 1;
            if pos < end {
                let d = chars[pos];
                pos += 1;
                if d == '}' {
                    fields.extend(name);
                    continue;
                }
                if d != ':' {
                    return fields;
                }
            }
            stop = ':';
        }
        if stop == ':' {
            let mut depth = 1;
            let mut closed = false;
            while pos < end {
                let d = chars[pos];
                pos += 1;
                if d == '{' {
                    depth += 1;
                } else if d == '}' {
                    depth -= 1;
                    if depth == 0 {
                        closed = true;
                        break;
                    }
                }
            }
            if !closed {
                return fields;
            }
        }
        fields.extend(name);
    }
    fields
}

/// Whether a file name has format fields: a port of `_has_format`.
fn has_format(name: &str) -> bool {
    format_fields(name).iter().any(|c| c.is_alphanumeric())
}

enum Target {
    File(std::fs::File),
    /// What is written here is lost; the reference implementation opens the null device.
    Null,
}

impl Target {
    fn write(&mut self, data: &[u8]) -> Result<()> {
        match self {
            Target::File(file) => Ok(file.write_all(data)?),
            Target::Null => Ok(()),
        }
    }

    fn flush(&mut self) {
        if let Target::File(file) = self {
            let _ = file.flush();
        }
    }
}

/// Which of the units that share this implementation is running.
#[derive(Clone, Copy, Default, PartialEq)]
enum Variant {
    #[default]
    Dump,
    /// Only paths below the working directory are allowed.
    Relative,
    /// All chunks are written to the path in their variable of that name.
    ToPath,
}

#[derive(Default)]
struct State {
    files: Vec<String>,
    formatted: bool,
    /// The position of the next file name; it wraps around when the names are formatted.
    cursor: usize,
    exhausted: bool,
    stream: Option<Target>,
    fixed_paths: HashMap<PathBuf, PathBuf>,
}

impl State {
    fn reset(&mut self, args: &Args) {
        self.exhausted = false;
        self.cursor = 0;
        self.close(args, false);
    }

    fn next_path(&mut self) -> Option<String> {
        if self.files.is_empty() {
            return None;
        }
        if self.cursor >= self.files.len() {
            if !self.formatted {
                return None;
            }
            self.cursor = 0;
        }
        self.cursor += 1;
        Some(self.files[self.cursor - 1].clone())
    }

    fn close(&mut self, args: &Args, last: bool) {
        let Some(stream) = self.stream.as_mut() else { return };
        stream.flush();
        if args.flag("stream") && !last {
            return;
        }
        self.stream = None;
    }

    fn fix_path_part(&mut self, args: &Args, base: PathBuf) -> Result<PathBuf> {
        if let Some(fixed) = self.fixed_paths.get(&base) {
            return Ok(fixed.clone());
        }
        let fixed = Self::fixed_path_part(args, base.clone())?;
        self.fixed_paths.insert(base, fixed.clone());
        Ok(fixed)
    }

    fn fixed_path_part(args: &Args, base: PathBuf) -> Result<PathBuf> {
        if !is_path_obstruction(&base) {
            return Ok(base);
        }
        if args.flag("force") {
            return match std::fs::remove_file(&base) {
                Ok(()) => {
                    log::log(args.interface.name, &args.generic, Level::Info, &format!("removed path obstruction: {}", base.display()));
                    Ok(base)
                }
                Err(_) => Err(Error::Critical(format!("Unable to remove path obstruction: {}.", base.display()))),
            };
        }
        let stem = base.with_extension("");
        let mut base = stem.clone();
        let mut counter = 0;
        while is_path_obstruction(&base) {
            base = stem.with_extension(counter.to_string());
            counter += 1;
        }
        Ok(base)
    }

    /// Replaces every part of the folder that is a file by a name that can be a folder.
    fn fix_path(&mut self, args: &Args, path: &Path) -> Result<PathBuf> {
        let mut fixed = PathBuf::new();
        if let Some(parent) = path.parent() {
            for component in parent.components() {
                fixed.push(component.as_os_str());
                if matches!(component, Component::Normal(_) | Component::ParentDir) {
                    fixed = self.fix_path_part(args, fixed)?;
                }
            }
        }
        match path.file_name() {
            Some(name) => Ok(fixed.join(name)),
            None => Ok(fixed),
        }
    }

    /// Opens the file with the given name for writing: a port of `dump._open`.
    fn open(&mut self, args: &Args, variant: Variant, name: &str) -> Result<Target> {
        let mut path = absolute(Path::new(name));
        if variant == Variant::Relative {
            let cwd = std::env::current_dir()?;
            // PYTHON_BUGS.md: the reference compares the paths as they are written, so that a
            // path with `..` in it leaves the working directory; here it is resolved first.
            if !below(&path, &cwd) {
                return Err(Error::Io(format!("the target path is not relative to {}", cwd.display())));
            }
        }
        if let Some(root) = confinement(args.generic.attached) {
            path = confined(path, &root);
        }
        let path = self.fix_path(args, &path)?;
        if let Some(base) = path.parent() {
            if let Err(error) = std::fs::create_dir_all(base) {
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    return Err(Error::Critical(format!(
                        "Unknown error while attempting to create parent directory: {}",
                        base.display()
                    )));
                }
                if !log::log(args.interface.name, &args.generic, Level::Info, &format!("opening: {}", path.display())) {
                    log::log(args.interface.name, &args.generic, Level::Warning, &format!("opening: {}", path.display()));
                }
                log::log(args.interface.name, &args.generic, Level::Warning, &format!("errored: {}", error));
                return Ok(Target::Null);
            }
        }
        log::log(args.interface.name, &args.generic, Level::Info, &format!("opening: {}", path.display()));
        let mut options = std::fs::OpenOptions::new();
        if args.flag("stream") {
            options.append(true).create(true);
        } else {
            options.write(true).create(true).truncate(true);
        }
        Ok(Target::File(options.open(&path)?))
    }
}

/// Write data to a file; supports format strings for dumping multiple chunks to file names
/// based on their metadata.
///
/// The filter opens the file for each chunk before `process` writes the chunk to it.
#[derive(Default)]
pub struct Dump {
    variant: Variant,
    state: Rc<RefCell<State>>,
}

/// The same as `dump`, except that only relative paths are allowed.
pub struct DumpRel(Dump);

impl Default for DumpRel {
    fn default() -> DumpRel {
        DumpRel(Dump { variant: Variant::Relative, ..Dump::default() })
    }
}

/// Short for "dump to path"; a shortcut for `dump` with the argument `{path}`.
pub struct D2p(Dump);

impl Default for D2p {
    fn default() -> D2p {
        D2p(Dump { variant: Variant::ToPath, ..Dump::default() })
    }
}

macro_rules! delegate {
    ($ty:ty) => {
        impl Unit for $ty {
            fn setup(&mut self, args: &mut Args) -> Result<()> {
                self.0.setup(args)
            }
            fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
                self.0.process(data, args, out)
            }
            fn filter(&mut self, chunks: ChunkIter, args: &Shared) -> ChunkIter {
                self.0.filter(chunks, args)
            }
        }
    };
}

delegate!(DumpRel);
delegate!(D2p);

impl Unit for Dump {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        let files: Vec<String> = if self.variant == Variant::ToPath {
            vec!["{path}".to_string()]
        } else {
            args.list("files")
                .iter()
                .map(|file| match file {
                    Arg::Str(name) => Ok(name.clone()),
                    other => Err(Error::Type(format!("the file name {:?} is not a string", other))),
                })
                .collect::<Result<_>>()?
        };
        if args.flag("stream") && files.len() != 1 {
            return Err(Error::Value("Can only use exactly one file in stream mode.".into()));
        }
        if files.is_empty() {
            return Err(Error::NotImplemented("copying data to the clipboard".into()));
        }
        let mut state = self.state.borrow_mut();
        state.formatted = !args.flag("plain") && files.iter().any(|f| has_format(f));
        state.files = files;
        Ok(())
    }

    fn filter(&mut self, mut chunks: ChunkIter, args: &Shared) -> ChunkIter {
        let state = self.state.clone();
        let variant = self.variant;
        let args = args.clone();
        let mut started = false;
        let mut done = false;
        let mut index = 0usize;
        Box::new(std::iter::from_fn(move || {
            if done {
                return None;
            }
            if !started {
                started = true;
                let mut state = state.borrow_mut();
                if state.exhausted {
                    state.reset(&args.get());
                }
            }
            loop {
                let mut chunk = match chunks.next() {
                    Some(Ok(chunk)) => chunk,
                    Some(Err(error)) => {
                        done = true;
                        return Some(Err(error));
                    }
                    None => {
                        done = true;
                        let mut state = state.borrow_mut();
                        state.close(&args.get(), true);
                        state.exhausted = true;
                        return None;
                    }
                };
                let position = index;
                index += 1;
                let args = args.get();
                let mut state = state.borrow_mut();
                let nostream = !args.flag("stream");
                if chunk.visible() && !state.exhausted && (nostream || state.stream.is_none()) {
                    match state.next_path() {
                        None => state.exhausted = true,
                        Some(mut path) => {
                            // PYTHON_BUGS.md: a name with format fields is formatted even when
                            // the option that turns formatting off is given.
                            if has_format(&path) {
                                chunk.meta.index = Some(position);
                                let lenient = args.generic.lenient >= 1;
                                let formatter = Formatter::new(&chunk, vec![Positional::Chunk(&chunk)], false);
                                let formatted = formatter.format(&path, lenient).and_then(|bytes| {
                                    String::from_utf8(bytes)
                                        .map_err(|_| Error::Value("the formatted file name is not valid UTF-8".into()))
                                });
                                match formatted {
                                    Ok(formatted) => path = formatted,
                                    Err(error) => {
                                        done = true;
                                        return Some(Err(error));
                                    }
                                }
                            }
                            match state.open(&args, variant, &path) {
                                Ok(target) => state.stream = Some(target),
                                Err(error) => {
                                    // PYTHON_BUGS.md: the chunk is dropped from the frame,
                                    // even when all chunks are to be forwarded.
                                    log::log(args.interface.name, &args.generic, Level::Warning, &error.to_string());
                                    continue;
                                }
                            }
                        }
                    }
                }
                return Some(Ok(chunk));
            }
        }))
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let mut forward = args.flag("tee");
        let mut state = self.state.borrow_mut();
        if !state.exhausted {
            match state.stream.as_mut() {
                Some(stream) => {
                    stream.write(&data.data)?;
                    state.close(args, false);
                }
                None => {
                    // This happens only when the unit is applied to a chunk outside a pipeline.
                    let Some(path) = state.next_path() else {
                        return Err(Error::Critical("the list of filenames was exhausted.".into()));
                    };
                    let mut target = state.open(args, self.variant, &path)?;
                    target.write(&data.data)?;
                    target.flush();
                }
            }
        } else {
            forward = forward || !term::isatty();
            if !forward {
                log::log(
                    args.interface.name,
                    &args.generic,
                    Level::Warning,
                    &format!("discarding unprocessed chunk of size {}.", data.data.len()),
                );
            }
        }
        if forward {
            out.pass(data);
        }
        Ok(())
    }
}
