//! Port of `refinery.lib.inno.release`: the release of Inno Setup that built an installer, as far
//! as the installer tells it.
//!
//! `SetupRelease.since` narrows the range of releases with lazily read sources, so a release has
//! shared mutable state: [`SetupRelease`] is a cheap handle (`Rc<RefCell<..>>`) whose clones share
//! that state, as Python's references to one object do.

use std::cell::RefCell;
use std::fmt;
use std::rc::Rc;

use crate::inno::emulation::{InnoError, InnoResult};

/// A release as a tuple of integers, compared lexicographically like Python tuples.
pub type Version = Vec<u32>;

/// The releases from the first version up to, not including, the second one.
pub type ReleaseRange = (Version, Option<Version>);

/// A part of the installer that names the releases which may have built it, read when asked.
pub type ReleaseSource = Box<dyn FnOnce() -> Option<ReleaseRange>>;

/// The release right after the given one.
pub fn next_release(release: &[u32]) -> Version {
    let get = |k: usize| release.get(k).copied().unwrap_or(0);
    vec![get(0), get(1), get(2) + 1]
}

fn dotted(version: &[u32]) -> String {
    version.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(".")
}

fn head3(version: &[u32]) -> Version {
    version.iter().take(3).copied().collect()
}

struct State {
    lowest: Version,
    below: Option<Version>,
    sources: Vec<ReleaseSource>,
}

/// The releases of Inno Setup that may have built an installer: from `lowest` up to, not
/// including, `below`.
#[derive(Clone)]
pub struct SetupRelease {
    state: Rc<RefCell<State>>,
}

const CURRENT: u32 = 0x7FFF_FFFF;

impl SetupRelease {
    pub fn new(lowest: &[u32], below: Option<Version>, sources: Vec<ReleaseSource>) -> SetupRelease {
        SetupRelease { state: Rc::new(RefCell::new(State { lowest: head3(lowest), below, sources })) }
    }

    /// The given release and no other.
    pub fn exactly(release: &[u32]) -> SetupRelease {
        SetupRelease::new(release, Some(next_release(release)), Vec::new())
    }

    /// The release that Inno Setup 7 writes into the header as the version of the compiled code.
    pub fn of_compiled_code(version: u32) -> SetupRelease {
        SetupRelease::exactly(&[version >> 24 & 0x7F, version >> 16 & 0xFF, version >> 8 & 0xFF])
    }

    /// The current Setup.
    pub fn current() -> SetupRelease {
        SetupRelease::new(&[CURRENT], None, Vec::new())
    }

    pub fn lowest(&self) -> Version {
        self.state.borrow().lowest.clone()
    }

    pub fn below(&self) -> Option<Version> {
        self.state.borrow().below.clone()
    }

    pub fn is_current(&self) -> bool {
        let s = self.state.borrow();
        s.below.is_none() && s.lowest == [CURRENT]
    }

    /// The release, when the range holds only one.
    pub fn exact(&self) -> Option<Version> {
        let s = self.state.borrow();
        match &s.below {
            Some(below) if *below == next_release(&s.lowest) => Some(s.lowest.clone()),
            _ => None,
        }
    }

    /// Whether the release is the given one or later; `NotImplementedError` when neither the range
    /// nor any source answers.
    pub fn since(&self, version: &[u32]) -> InnoResult<bool> {
        loop {
            let source = {
                let mut s = self.state.borrow_mut();
                if s.lowest.as_slice() >= version {
                    return Ok(true);
                }
                if let Some(below) = &s.below {
                    if below.as_slice() <= version {
                        return Ok(false);
                    }
                }
                if s.sources.is_empty() {
                    drop(s);
                    return Err(InnoError::not_implemented(format!(
                        "The installer was built by Inno Setup {self}, which does not tell whether it is {} or later.",
                        dotted(version)
                    )));
                }
                s.sources.remove(0)
            };
            if let Some((lowest, below)) = source() {
                self.narrow(&lowest, below);
            }
        }
    }

    fn narrow(&self, lowest: &[u32], below: Option<Version>) {
        let mut s = self.state.borrow_mut();
        let lowest = std::cmp::max(s.lowest.clone(), head3(lowest));
        let below = match (below, &s.below) {
            (None, _) => s.below.clone(),
            (Some(b), Some(own)) if *own < b => Some(own.clone()),
            (Some(b), _) => Some(b),
        };
        match &below {
            None => {
                s.lowest = lowest;
                s.below = below;
            }
            Some(b) if lowest < *b => {
                s.lowest = lowest;
                s.below = below;
            }
            _ => {}
        }
    }
}

impl fmt::Display for SetupRelease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_current() {
            return f.write_str("current");
        }
        if let Some(release) = self.exact() {
            return f.write_str(&dotted(&release));
        }
        let s = self.state.borrow();
        match &s.below {
            None => write!(f, "{} or later", dotted(&s.lowest)),
            Some(below) => write!(f, "{} up to {}, not including it", dotted(&s.lowest), dotted(below)),
        }
    }
}

impl fmt::Debug for SetupRelease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SetupRelease({self})")
    }
}
