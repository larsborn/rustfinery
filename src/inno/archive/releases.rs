//! The release of Inno Setup that built an archive (`InnoArchive.release` of archive.py with
//! `_message_list_releases`, `_setup_program_releases` and `_setup_program_release`), and the
//! cache of the constants of an installer without its script (`_constants_without_script`).

use std::cell::{OnceCell, RefCell};
use std::rc::Rc;

use super::reader::Reader;
use super::records::{TSetup, MESSAGE_LISTS};
use super::version::{self, InnoVersion};
use super::{read_stream, InnoArchive, InnoStream, StreamHeader};
use crate::inno::config::archive_config;
use crate::inno::emulation::InnoResult;
use crate::inno::host::{HostSetup, SetupConstants};
use crate::inno::release::{next_release, ReleaseRange, ReleaseSource, SetupRelease};
use crate::inno::wizard::{StandIns, WizardForm};

/// The cached properties of an archive that belong to the host model: `release` and
/// `_constants_without_script`.
#[derive(Default)]
pub struct ArchiveCache {
    release: OnceCell<SetupRelease>,
    constants: OnceCell<InnoResult<Rc<SetupConstants>>>,
}

fn find_digits(data: &[u8], start: usize, width: usize) -> (u128, usize) {
    let mut value: u128 = 0;
    let mut k = start;
    while k + width <= data.len() && data[k].is_ascii_digit() && data[k + 1..k + width].iter().all(|b| *b == 0) {
        value = value.saturating_mul(10).saturating_add((data[k] - b'0') as u128);
        k += width;
    }
    (value, k - start)
}

/// `pattern.findall(program)` for the two patterns of `_SETUP_PROGRAM_RELEASE`.
fn release_texts(program: &[u8], width: usize, releases: &mut Vec<(u32, u32, u32)>) {
    let prefix: Vec<u8> = b"Inno Setup version ".iter().flat_map(|b| {
        let mut unit = vec![*b];
        unit.resize(width, 0);
        unit
    }).collect();
    let mut dot = vec![b'.'];
    dot.resize(width, 0);
    let mut cursor = 0;
    while cursor + prefix.len() <= program.len() {
        if program[cursor..cursor + prefix.len()] != prefix[..] {
            cursor += 1;
            continue;
        }
        let mut k = cursor + prefix.len();
        let mut numbers = [0u128; 3];
        let mut ok = true;
        for (n, number) in numbers.iter_mut().enumerate() {
            if n > 0 {
                if program.get(k..k + width) != Some(&dot[..]) {
                    ok = false;
                    break;
                }
                k += width;
            }
            let (value, length) = find_digits(program, k, width);
            if length == 0 {
                ok = false;
                break;
            }
            *number = value;
            k += length;
        }
        if ok {
            let clamp = |v: u128| v.min(u32::MAX as u128) as u32;
            let release = (clamp(numbers[0]), clamp(numbers[1]), clamp(numbers[2]));
            if !releases.contains(&release) {
                releases.push(release);
            }
            cursor = k;
        } else {
            cursor += 1;
        }
    }
}

/// `_setup_program_release`: the release that the setup program at the given offset names in its
/// text `Inno Setup version`; `None` when the program cannot be read or names no single release.
pub fn setup_program_release(data: &[u8], offset: u64, version: &InnoVersion) -> Option<(u32, u32, u32)> {
    if version.lt(4, 1, 6) {
        return None;
    }
    let program = (|| -> crate::error::Result<Vec<u8>> {
        let view = data.get(offset as usize..).unwrap_or(&[]);
        let mut reader = Reader::new(view);
        let header = StreamHeader::parse(&mut reader, version)?;
        let mut blocks = Vec::new();
        let mut to_read = header.stored_size as i128;
        while to_read > 4 {
            let size = (to_read - 4).min(0x1000) as usize;
            reader.u32()?;
            let block = reader.read(size).to_vec();
            to_read -= 4 + block.len() as i128;
            blocks.push(block);
        }
        read_stream(&InnoStream { header, blocks, data: None })
    })()
    .ok()?;
    let mut releases = Vec::new();
    release_texts(&program, 1, &mut releases);
    release_texts(&program, 2, &mut releases);
    if releases.len() != 1 {
        return None;
    }
    releases.pop()
}

/// `_message_list_releases`: the releases that use the list of messages of the first language.
pub fn message_list_releases(setup_info: &TSetup) -> Option<ReleaseRange> {
    if setup_info.languages.is_empty() {
        return None;
    }
    let list = setup_info.messages(0).ok()?.list?;
    let (_, _, lowest, below, _) = &MESSAGE_LISTS[list];
    let v = |t: &(u32, u32, u32)| vec![t.0, t.1, t.2];
    Some((v(lowest), below.as_ref().map(v)))
}

impl InnoArchive {
    /// `release`: the release of Inno Setup that built the installer.
    pub fn release(&self) -> SetupRelease {
        self.host_cache
            .release
            .get_or_init(|| {
                let code = self.setup_info.header.int("CompiledCodeVersion") as u32;
                if code != 0 {
                    return SetupRelease::of_compiled_code(code);
                }
                let s = self.version.semver();
                let lowest = vec![s.0, s.1, s.2];
                let below = version::versions()
                    .iter()
                    .map(|v| {
                        let s = v.semver();
                        vec![s.0, s.1, s.2]
                    })
                    .find(|v| *v > lowest);
                let messages = message_list_releases(&self.setup_info);
                let data = Rc::clone(&self.data);
                let offset = self.meta.exe_offset;
                let version = self.version;
                let sources: Vec<ReleaseSource> = vec![
                    Box::new(move || messages),
                    Box::new(move || {
                        let release = setup_program_release(&data, offset, &version)?;
                        let r = vec![release.0, release.1, release.2];
                        Some((r.clone(), Some(next_release(&r))))
                    }),
                ];
                SetupRelease::new(&lowest, below, sources)
            })
            .clone()
    }

    /// `setup_program_release`.
    pub fn setup_program_release(&self) -> Option<(u32, u32, u32)> {
        setup_program_release(&self.data, self.meta.exe_offset, &self.version)
    }

    /// `_constants_without_script`: the constants of Setup on the machine that the archive
    /// assumes, without the script; the error that keeps them from being built.
    pub fn constants_without_script(&self) -> InnoResult<Rc<SetupConstants>> {
        self.host_cache
            .constants
            .get_or_init(|| {
                let config = archive_config();
                let setup = HostSetup::of_installer(self, &config)?;
                let uninstallable = setup.uninstallable.answer != Some(false);
                let form = WizardForm::unwalked(StandIns::of(&config), uninstallable);
                Ok(Rc::new(SetupConstants::new(setup, config, Rc::new(RefCell::new(form)), None)?))
            })
            .clone()
    }
}
