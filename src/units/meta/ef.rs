//! The unit `ef`, which emits files from disk.
//!
//! Every recorded vector of `ef` reads a file that only exists while the Python tests run, so
//! they are listed in `conformance/divergences.json`. The tests of this group apply the unit to
//! files in `temp/meta/fixtures` instead and compare with the reference implementation. The file
//! times of `--meta` are dates in the local time zone of the machine, as in Python.

use std::fs;
use std::path::{Component, Path, PathBuf};

use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive, Zero};

use crate::args::multibin::{self, SliceVal};
use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};
use crate::value::Value;

use super::util;

/// Emits files matching a glob pattern from disk.
#[derive(Default)]
pub struct Ef;

/// A port of `Path(path).resolve().absolute()`: what exists of the path is resolved, the rest is
/// appended. On Windows, the result is an extended-length path as in the reference.
fn absolute(path: &Path) -> PathBuf {
    let path = if path.as_os_str().is_empty() { Path::new(".") } else { path };
    if let Ok(resolved) = fs::canonicalize(path) {
        return resolved;
    }
    let mut tail = Vec::new();
    let mut head = path.to_path_buf();
    loop {
        let Some(name) = head.file_name().map(|n| n.to_os_string()) else { break };
        tail.push(name);
        if !head.pop() {
            break;
        }
        let base = if head.as_os_str().is_empty() { Path::new(".") } else { head.as_path() };
        if let Ok(mut resolved) = fs::canonicalize(base) {
            for name in tail.iter().rev() {
                resolved.push(name);
            }
            return resolved;
        }
    }
    // Nothing of the path exists: it is made absolute without looking at the file system.
    let mut out = fs::canonicalize(".").unwrap_or_default();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn normcase(text: &str) -> String {
    if cfg!(windows) {
        text.to_lowercase().replace('/', "\\")
    } else {
        text.to_string()
    }
}

/// Whether the path is the directory or below it; both are real paths.
fn contains(directory: &Path, path: &Path) -> bool {
    let directory = normcase(&directory.to_string_lossy());
    let path = normcase(&path.to_string_lossy());
    let separator = std::path::MAIN_SEPARATOR;
    path == directory || path.starts_with(&format!("{}{}", directory.trim_end_matches(separator), separator))
}

struct Walker {
    symlinks: bool,
    quiet: bool,
    found: Vec<PathBuf>,
}

impl Walker {
    /// The entries of a directory; a directory that cannot be listed has none.
    fn entries(&self, directory: &Path) -> Vec<fs::DirEntry> {
        let listed = fs::read_dir(directory).and_then(|scan| scan.collect::<std::io::Result<Vec<_>>>());
        match listed {
            Ok(entries) => entries,
            Err(error) => {
                let ignored = cfg!(windows)
                    && directory.components().any(|p| p.as_os_str().to_string_lossy().to_lowercase() == "system volume information");
                if !ignored && !self.quiet {
                    eprintln!("warning in ef: error calling scandir, {}: {}", error, directory.display());
                }
                Vec::new()
            }
        }
    }

    /// The real path of the directory of an entry, if the walk enters it.
    fn entered(&self, entry: &fs::DirEntry, real: &Path) -> Option<PathBuf> {
        let path = entry.path();
        if !fs::metadata(&path).map(|m| m.is_dir()).unwrap_or(false) {
            return None;
        }
        let link = fs::symlink_metadata(&path).map(|m| m.file_type().is_symlink()).unwrap_or(false);
        if !link {
            return Some(real.join(entry.file_name()));
        }
        if !self.symlinks {
            return None;
        }
        let target = fs::canonicalize(&path).ok()?;
        if contains(&target, real) {
            if !self.quiet {
                eprintln!("warning in ef: file system loop at: {}", path.display());
            }
            return None;
        }
        Some(target)
    }

    /// Collects the paths below the directory that match the components of a pattern.
    fn matches(&mut self, directory: &Path, real: &Path, parts: &[String]) {
        let (head, rest) = (&parts[0], &parts[1..]);
        if head == "**" {
            if !rest.is_empty() {
                self.matches(directory, real, rest);
            }
            for entry in self.entries(directory) {
                if let Some(inner) = self.entered(&entry, real) {
                    self.matches(&directory.join(entry.file_name()), &inner, parts);
                }
            }
            return;
        }
        for entry in self.entries(directory) {
            let name = entry.file_name().to_string_lossy().to_string();
            if !multibin::fnmatch(&normcase(&name), &normcase(head)) {
                continue;
            }
            if rest.is_empty() {
                self.found.push(directory.join(entry.file_name()));
            } else if let Some(inner) = self.entered(&entry, real) {
                self.matches(&directory.join(entry.file_name()), &inner, rest);
            }
        }
    }

    fn glob(&mut self, pattern: &str) {
        let mut pattern = pattern.to_string();
        if pattern.ends_with("**") {
            pattern.push_str("/*");
        }
        let Some(k) = pattern.find(|c| matches!(c, '[' | '?' | '*')) else {
            self.found.push(absolute(Path::new(&pattern)));
            return;
        };
        let (base, tail) = pattern.split_at(k);
        let mut tail = tail.to_string();
        let mut path = absolute(Path::new(base));
        if let Some(last) = path.components().last().map(|c| c.as_os_str().to_string_lossy().to_string()) {
            if base.ends_with(&last) {
                tail = format!("{}{}", last, tail);
                path.pop();
            }
        }
        let parts: Vec<String> = tail.split(|c| c == '\\' || c == '/').filter(|p| !p.is_empty()).map(str::to_string).collect();
        if parts.is_empty() {
            return;
        }
        let real = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        self.matches(&path, &real, &parts);
    }
}

/// A port of `refinery.lib.types.BoundsType`: a range that includes its upper bound.
struct Bounds {
    min: BigInt,
    max: Option<BigInt>,
    inc: BigInt,
}

impl Bounds {
    fn new(slice: &SliceVal) -> Result<Bounds> {
        let (start, stop, step) = match slice {
            SliceVal::Int(i) => (Some(i.clone()), Some(i.clone()), None),
            SliceVal::Slice(a, b, c) => (a.clone(), b.clone(), c.clone()),
        };
        let min = start.unwrap_or_default();
        let max = stop.filter(|m| !m.is_zero());
        let inc = step.filter(|s| !s.is_zero()).unwrap_or_else(|| BigInt::from(1));
        if let Some(max) = &max {
            if max < &min {
                return Err(Error::Value(format!("The maximum {} is lesser than the minimum {}.", max, min)));
            }
        }
        if inc.is_negative() {
            return Err(Error::Value("Negative step size not supported for range expressions.".into()));
        }
        Ok(Bounds { min, max, inc })
    }

    fn contains(&self, value: &BigInt) -> bool {
        if value < &self.min {
            return false;
        }
        if self.max.as_ref().map_or(false, |max| value > max) {
            return false;
        }
        ((value - &self.min) % &self.inc).is_zero()
    }
}

/// A file time as a float like `os.stat_result.st_mtime`.
fn timestamp(time: std::io::Result<std::time::SystemTime>) -> Option<f64> {
    let time = time.ok()?;
    Some(match time.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs() as f64 + d.subsec_nanos() as f64 * 1e-9,
        Err(e) => {
            let d = e.duration();
            -(d.as_secs() as f64 + d.subsec_nanos() as f64 * 1e-9)
        }
    })
}

/// `datetime.fromtimestamp(t).isoformat(' ', 'seconds')`: the date in the local time zone.
fn local_date(t: f64) -> Option<String> {
    // `datetime._fromtimestamp` rounds the fraction to microseconds, half to even.
    let whole = t.trunc();
    let micros = ((t - whole) * 1e6).round_ties_even();
    let mut seconds = whole as i64;
    if micros >= 1e6 {
        seconds += 1;
    } else if micros < 0.0 {
        seconds -= 1;
    }
    crate::extract::date::DateTime::from_timestamp_local(seconds).map(|d| d.isoformat())
}

/// The variables that `--meta` adds: the size and the birth, access, change and modification
/// times of the file. Where Python has no birth time (Linux), it uses the change time.
fn file_times(stat: &fs::Metadata, filesize: &BigInt) -> Vec<(&'static str, Value)> {
    #[cfg(windows)]
    let ctime = timestamp(stat.created());
    #[cfg(unix)]
    let ctime = {
        use std::os::unix::fs::MetadataExt;
        Some(stat.ctime() as f64 + stat.ctime_nsec() as f64 * 1e-9)
    };
    #[cfg(not(any(windows, unix)))]
    let ctime = timestamp(stat.modified());
    #[cfg(any(windows, target_os = "macos", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd"))]
    let btime = timestamp(stat.created()).or(ctime);
    #[cfg(not(any(windows, target_os = "macos", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd")))]
    let btime = ctime;
    let date = |t: Option<f64>| Value::Str(t.and_then(local_date).unwrap_or_default());
    vec![
        ("fsize", Value::Int(filesize.clone())),
        ("btime", date(btime)),
        ("atime", date(timestamp(stat.accessed()))),
        ("ctime", date(ctime)),
        ("mtime", date(timestamp(stat.modified()))),
    ]
}

/// The lines of the data, each with its line break.
fn lines(data: &[u8]) -> Vec<&[u8]> {
    data.split_inclusive(|b| *b == b'\n').collect()
}

impl Unit for Ef {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        if args.flag("wild") && args.flag("tame") {
            return Err(Error::Value("Cannot be both wild and tame!".into()));
        }
        Ok(())
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let size = args.opt_slice("size")?.map(Bounds::new).transpose()?;
        let wild = (cfg!(windows) || args.flag("wild")) && !args.flag("tame");
        let root = absolute(Path::new("."));
        let read = args.int("read")?;
        for mask in args.list("filenames") {
            let Arg::Str(mask) = mask else {
                return Err(Error::Critical(format!("invalid file mask: {:?}", mask)));
            };
            let mask = util::format(mask, data, &mut Vec::new())?;
            let mask = String::from_utf8(mask).map_err(|_| Error::Value("the file mask is not valid utf-8".into()))?;
            let mut walker = Walker { symlinks: args.flag("symlinks"), quiet: args.generic.quiet, found: Vec::new() };
            if wild {
                walker.glob(&mask);
            } else {
                walker.found.push(absolute(Path::new(&mask)));
            }
            // The file times of the last file that could be inspected, as in the reference.
            let mut stamps: Vec<(&'static str, Value)> = Vec::new();
            for path in walker.found {
                let path = path.strip_prefix(&root).map(Path::to_path_buf).unwrap_or(path);
                if wild && !path.is_file() {
                    continue;
                }
                let mut filesize = BigInt::from(-1);
                if size.is_some() || args.flag("meta") {
                    if let Ok(stat) = fs::metadata(&path) {
                        filesize = BigInt::from(stat.len());
                        if args.flag("meta") {
                            stamps = file_times(&stat, &filesize);
                        }
                    }
                }
                if let Some(size) = &size {
                    if !size.contains(&filesize) {
                        continue;
                    }
                }
                let name = path.to_string_lossy().to_string();
                if args.flag("list") {
                    out.emit_labelled(name.into_bytes(), stamps.clone());
                    continue;
                }
                // A file that cannot be read is skipped.
                let Ok(contents) = fs::read(&path) else { continue };
                if args.flag("linewise") {
                    let count = if read.is_zero() { Some(1) } else { read.to_usize() };
                    // A negative count reads no lines at all.
                    let Some(count) = count else { continue };
                    for group in lines(&contents).chunks(count) {
                        out.emit(group.concat());
                    }
                } else if !read.is_zero() {
                    match read.to_usize() {
                        Some(step) => contents.chunks(step).for_each(|piece| out.emit(piece.to_vec())),
                        // A negative size reads the whole file at once.
                        None if contents.is_empty() => {}
                        None => out.emit(contents),
                    }
                } else {
                    let posix = if cfg!(windows) { name.replace('\\', "/") } else { name };
                    let mut meta = vec![("path", Value::Str(posix))];
                    meta.extend(stamps.iter().cloned());
                    out.emit_labelled(contents, meta);
                }
            }
        }
        Ok(())
    }
}
