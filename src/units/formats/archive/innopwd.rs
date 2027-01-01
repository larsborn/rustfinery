//! `innopwd`: emulates an Inno Setup installer in an attempt to determine the installer password.
//!
//! The work is done by the IFPS emulator of `crate::inno::emulator` and Setup's procedure in
//! `crate::inno::installation`, which need the cipher, hash and PE features in addition to
//! `formats-archive`; without them the unit is not available.

use crate::args::Args;
use crate::chunk::Chunk;
#[allow(unused_imports)]
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

/// This unit emulates an InnoSetup installer in an attempt to determine the installer password.
///
/// This works only when the password is contained within the script, but several malware samples
/// are known to use this technique.
#[derive(Default)]
pub struct InnoPwd;

impl Unit for InnoPwd {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        #[cfg(all(feature = "crypto-cipher", feature = "crypto-hash", feature = "formats-pe"))]
        return imp::process(data, args, out);
        #[cfg(not(all(feature = "crypto-cipher", feature = "crypto-hash", feature = "formats-pe")))]
        {
            let _ = (data, args, out);
            Err(Error::NotImplemented("innopwd needs the features crypto-cipher, crypto-hash and formats-pe".into()))
        }
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        #[cfg(all(feature = "crypto-cipher", feature = "crypto-hash", feature = "formats-pe"))]
        return Some(crate::inno::archive::is_inno_setup(data));
        #[cfg(not(all(feature = "crypto-cipher", feature = "crypto-hash", feature = "formats-pe")))]
        {
            let _ = data;
            None
        }
    }
}

#[cfg(all(feature = "crypto-cipher", feature = "crypto-hash", feature = "formats-pe"))]
mod imp {
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;

    use crate::args::Args;
    use crate::chunk::Chunk;
    use crate::error::{Error, Result};
    use crate::inno::archive::{InnoArchive, Logger};
    use crate::inno::config::IFPSEmulatorConfig;
    use crate::inno::emulation::{EmulatorErrorKind, Event, InnoError};
    use crate::inno::emulator::IFPSEmulator;
    use crate::inno::ifps::IFPSFile;
    use crate::log::Level;
    use crate::unit::Out;

    fn failure(error: InnoError) -> Error {
        Error::Value(format!("{}: {}", error.class_name(), error.to_display_string()))
    }

    pub fn process(data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let info = args.logs(Level::Info);
        let debug = args.logs(Level::Debug);
        let config = IFPSEmulatorConfig {
            log_mutexes: info,
            log_passwords: true,
            log_calls: info,
            log_opcodes: debug,
            ..Default::default()
        };
        let archive;
        let mut emulator;
        let mut sample = None;
        if data.data.starts_with(IFPSFile::MAGIC) {
            let ifps = IFPSFile::parse(&data.data, "latin1", None, None)?;
            args.log_info("running in script-only mode; cannot check passwords");
            emulator = IFPSEmulator::of_script(Rc::new(ifps), config).map_err(failure)?;
            archive = None;
        } else {
            let inno = InnoArchive::new(data.data.to_vec(), Logger { args: Some(args) })?;
            let Some(file) = inno.get_encrypted_sample() else {
                args.log_info("the archive is not password-protected, password is empty");
                return Ok(());
            };
            if let Some(crypto) = &file.crypto {
                let kind = crate::inno::archive::records::PASSWORD_TYPE.name_of(crypto.password_type).unwrap_or("?");
                args.log_info(format!("password type: {kind}"));
                args.log_info(format!("password test: {}", crate::value::bytes_repr(&crypto.password_test)));
            }
            sample = Some(inno.files.iter().position(|f| std::ptr::eq(f, file)).unwrap());
            emulator = IFPSEmulator::of_archive(&inno, config).map_err(failure)?;
            archive = Some(inno);
        }
        let test_error: RefCell<Option<Error>> = RefCell::new(None);
        let password_test = |candidate: &str| -> bool {
            let (Some(inno), Some(k)) = (archive.as_ref(), sample) else { return false };
            match inno.check_password(&inno.files[k], candidate) {
                Ok(ok) => ok,
                Err(error) => {
                    test_error.borrow_mut().get_or_insert(error);
                    false
                }
            }
        };
        let testing = archive.is_some();
        let stopped = Cell::new(false);
        let mut function: Option<String> = None;
        let mut sink = |event: &Event| -> bool {
            match event {
                Event::Instruction(e) => {
                    if function.as_deref() != Some(e.function.as_str()) {
                        function = Some(e.function.clone());
                        args.log_debug(&e.function);
                    }
                    args.log_debug(format!("\x20\x20{:#08x} {}", e.offset, e.instruction));
                }
                Event::FunctionCall(e) => {
                    args.log_info(format!("calling {e}"));
                }
                Event::ScriptError(e) => {
                    args.log_warn(e.to_string());
                }
                Event::EmulationError(e) => {
                    args.log_warn(e.to_string());
                }
                Event::Mutex(m) => {
                    args.log_info(format!("mutex registered: {m}"));
                }
                Event::Password(p) => {
                    if testing && !password_test(p) {
                        args.log_info(format!("discarding password: {p}"));
                        return true;
                    }
                    out.emit(p.as_bytes().to_vec());
                    if testing {
                        args.log_info("aborting emulation after validating password");
                        stopped.set(true);
                        return false;
                    }
                }
            }
            true
        };
        let setup_info = archive.as_ref().map(|a| &a.setup_info);
        let test: Option<&dyn Fn(&str) -> bool> = if testing { Some(&password_test) } else { None };
        let result = emulator.emulate_installation(setup_info, "", None, test, &mut sink);
        if let Some(error) = test_error.into_inner() {
            return Err(error);
        }
        match result {
            Ok(()) => Ok(()),
            Err(InnoError::Emulator { kind: EmulatorErrorKind::AbortEmulation, .. }) if stopped.get() => Ok(()),
            Err(error) => Err(failure(error)),
        }
    }
}
