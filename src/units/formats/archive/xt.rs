//! `xt`: extracts files from archives and container formats with automatic format detection.
//!
//! The unit asks every handler unit in a fixed order whether it handles the input and extracts
//! with the first one that yields anything; handlers that cannot tell are tried afterwards. Most
//! handlers of the reference implementation are not ported yet. Their format checks are, in
//! `xt_handles`, so that the unit knows when one of them would have been used: it then reports
//! that this is not implemented instead of continuing with a handler that Python would not
//! have reached.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::{log_info, log_warn, Item, Join, PathExtractor};

use super::xt_handles::{self, Verdict};

/// Extract files from archives and container formats using automatic format detection.
pub struct Xt {
    separator: Option<&'static str>,
    join: Join,
}

impl Default for Xt {
    fn default() -> Xt {
        Xt { separator: None, join: Join::Below }
    }
}

type Constructor = fn() -> Box<dyn PathExtractor>;

/// The constructor of a handler that is ported.
fn ported(name: &str) -> Option<Constructor> {
    Some(match name {
        "xttar" => || Box::new(super::xttar::Tar),
        "xtasar" => || Box::new(super::xtasar::XtAsar),
        "xtgz" => || Box::new(super::xtgz::XtGz),
        "xtcpio" => || Box::new(super::xtcpio::XtCpio),
        "xtzip" => || Box::new(super::xtzip::XtZip::default()),
        "xt7z" => || Box::new(super::xt7z::Xt7z),
        "xtace" => || Box::new(super::xtace::XtAce),
        "xtcab" => || Box::new(super::xtcab::Unpacker::default()),
        "xtrar" => || Box::new(super::xtrar::XtRar),
        "xtzpaq" => || Box::new(super::xtzpaq::XtZpaq),
        "xtinno" => || Box::new(super::xtinno::XtInno),
        "xtiss" => || Box::new(super::xtiss::XtIss),
        "xtiex" => || Box::new(super::xtiex::XtIex),
        "xtmacho" => || Box::new(super::xtmacho::XtMachO),
        "xtnode" => || Box::new(super::xtnode::XtNode),
        "xtnsis" => || Box::new(super::xtnsis::XtNsis),
        "xtnuitka" => || Box::new(super::xtnuitka::XtNuitka),
        "xtpyi" => || Box::new(super::xtpyi::XtPyi),
        "xtsf" => || Box::new(super::xtsf::XtSf),
        "xtiso" => || Box::new(super::xtiso::XtIso::default()),
        "xtvhd" => || Box::new(super::xtvhd::XtVhd::default()),
        "xtdmg" => || Box::new(super::xtdmg::XtDmg::default()),
        "xtwim" => || Box::new(super::xtwim::Unpacker::default()),
        "xtchm" => || Box::new(super::xtchm::XtChm::default()),
        "xtdmp" => || Box::new(super::xtdmp::XtDmp::default()),
        "xtsql" => || Box::new(super::xtsql::XtSql::default()),
        "xtrpa" => || Box::new(super::xtrpa::XtRpa::default()),
        "xtsim" => || Box::new(super::xtsim::XtSim::default()),
        #[cfg(feature = "formats")]
        "xtjson" => || Box::new(crate::units::formats::general::xtjson::XtJson),
        #[cfg(feature = "formats")]
        "xtxml" => || Box::new(crate::units::formats::general::xtxml::XtXml),
        #[cfg(feature = "formats")]
        "xthtml" => || Box::new(crate::units::formats::general::xthtml::XtHtml::default()),
        #[cfg(feature = "formats-office")]
        "xtdoc" => || Box::new(<crate::units::formats::office::xtdoc::XtDoc>::default()),
        #[cfg(feature = "formats-office")]
        "xtmail" => || Box::new(<crate::units::formats::office::xtmail::XtMail>::default()),
        #[cfg(feature = "formats-office")]
        "xtmdb" => || Box::new(<crate::units::formats::office::xtmdb::XtMdb>::default()),
        #[cfg(feature = "formats-office")]
        "xtmsi" => || Box::new(<crate::units::formats::office::xtmsi::XtMsi>::default()),
        #[cfg(feature = "formats-office")]
        "xtrtf" => || Box::new(<crate::units::formats::office::xtrtf::XtRtf>::default()),
        #[cfg(feature = "formats")]
        "swf" => || Box::new(<crate::units::formats::general::swf::Swf>::default()),
        #[cfg(feature = "formats")]
        "a3x" => || Box::new(<crate::units::formats::general::a3x::A3x>::default()),
        #[cfg(feature = "formats")]
        "winreg" => || Box::new(<crate::units::formats::general::winreg::WinReg>::default()),
        #[cfg(feature = "formats")]
        "xtpdf" => || Box::new(crate::units::formats::general::xtpdf::XtPdf),
        #[cfg(feature = "formats-dotnet")]
        "dnsfx" => || Box::new(<crate::units::formats::dotnet::dnsfx::DnSfx>::default()),
        _ => return None,
    })
}

/// The handlers in the order in which the reference implementation tries them.
const HANDLERS: &[&str] = &[
    // units that check fixed offsets
    "xtsql", "xtdmp", "xttar", "xtiso", "xtvhd", "xtchm", "xtcab", "xtwim", "xtace", "xtmacho", "xtasar", "xtrtf",
    "xtpdf", "swf", "winreg", "xtgz", "xtcpio", "xtdmg", "xtmdb",
    // units that use fixed offsets and file magic
    "xtmsi",
    // units that search for markers
    "xt7z", "xtrar", "xtiex", "dnsfx", "xtinno", "xtiss", "xtnsis", "xtpyi", "a3x", "xtnode", "xtzpaq", "xtmail",
    "xtone", "xtdoc",
    // units that implement more complex parsing
    "xtsim", "xtsf", "xtnuitka",
    // many things can contain a zip
    "xtzip",
    // fallbacks
    "xtjson", "xtxml", "xthtml",
    // obscure formats
    "xtrpa",
];

/// What the format check of the handler returns for the data.
fn verdict(name: &str, data: &[u8]) -> Verdict {
    match ported(name) {
        Some(new) => match new().handles(data) {
            Some(true) => Verdict::Yes,
            Some(false) => Verdict::No,
            None => Verdict::Maybe,
        },
        None => xt_handles::verdict(name, data).unwrap_or(Verdict::Unknown),
    }
}

/// Whether a handler that is not ported is known to extract nothing from the data without
/// reporting an error. The handler for 7-Zip archives cannot tell whether it handles data that
/// is no executable, so it is tried for all such data that no other handler extracts; it does
/// nothing if the data does not contain the signature of the format.
fn fails_quietly(name: &str, data: &[u8]) -> bool {
    const SIGNATURE: [u8; 6] = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];
    name == "xt7z" && crate::structures::find(data, &SIGNATURE, 0).is_none()
}

/// One run of the unit over one input: a port of `_Extraction`.
struct Extraction<'x, 'a> {
    unit: &'x mut Xt,
    data: &'a Chunk,
    args: &'x Args,
    fallback: Vec<&'static str>,
    failed: bool,
}

impl<'a> Extraction<'_, 'a> {
    /// Extracts the input with the first of the given handlers that extracts anything, and
    /// returns whether one did.
    fn attempt(&mut self, handlers: &[&'static str], is_fallback: bool, items: &mut Vec<Item<'a>>) -> Result<bool> {
        for name in handlers {
            let new = ported(name);
            // The path separator of the last handler that was tried stays in effect.
            match &new {
                Some(new) => {
                    let handler = new();
                    self.unit.separator = handler.separator();
                    self.unit.join = handler.join();
                }
                None => {
                    self.unit.separator = (*name == "xtmacho").then_some(".");
                    self.unit.join = Join::Below;
                }
            }
            let verdict = if is_fallback { Verdict::Yes } else { verdict(name, &self.data.data) };
            match verdict {
                Verdict::No => continue,
                Verdict::Maybe => {
                    self.fallback.push(name);
                    continue;
                }
                Verdict::Unknown => {
                    return Err(Error::NotImplemented(format!("xt: the format check of the handler {}", name)))
                }
                Verdict::Yes => {}
            }
            let Some(new) = new else {
                if fails_quietly(name, &self.data.data) {
                    continue;
                }
                return Err(Error::NotImplemented(format!("xt: the handler {}", name)));
            };
            if !is_fallback {
                log_info(self.args, format!("accepted: {}", name));
            }
            if let Some(count) = self.extract(name, new, is_fallback, items)? {
                if count > 0 {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Extracts the input with the given handler and returns the number of extracted items,
    /// or `None` when the handler fails.
    fn extract(
        &mut self,
        name: &str,
        new: Constructor,
        is_fallback: bool,
        items: &mut Vec<Item<'a>>,
    ) -> Result<Option<usize>> {
        let mut handler = new();
        // The handler receives the arguments of this unit; the arguments that only the
        // handler has keep their defaults.
        let mut args = self.args.clone();
        let mut listed: Vec<Item<'a>> = Vec::new();
        let outcome = handler.setup(&mut args).and_then(|()| handler.unpack(self.data, &args, &mut listed));
        let mut verified = self.args.flag("list");
        let mut unverified: Vec<Item<'a>> = Vec::new();
        let mut first_failure: Option<Error> = None;
        let mut count = 0;
        for mut item in listed {
            if !verified {
                if let Err(failure) = item.get_data() {
                    first_failure.get_or_insert(failure);
                    unverified.push(item);
                    continue;
                }
                verified = true;
                count += unverified.len();
                items.append(&mut unverified);
            }
            count += 1;
            items.push(item);
        }
        let failure = match outcome {
            Err(error) => Some(error),
            Ok(()) if !verified => first_failure,
            Ok(()) => None,
        };
        match failure {
            None => Ok(Some(count)),
            Some(Error::NotImplemented(what)) => Err(Error::NotImplemented(what)),
            Some(error) => {
                if !is_fallback {
                    self.failed = true;
                }
                if error.to_string().contains("archives. Use the") {
                    log_warn(self.args, error.to_string());
                } else {
                    log_info(self.args, format!("handler unpacking failed: {}: {}", name, error));
                }
                Ok(None)
            }
        }
    }
}

impl PathExtractor for Xt {
    fn separator(&self) -> Option<&'static str> {
        self.separator
    }

    fn join(&self) -> Join {
        self.join
    }

    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let mut extraction = Extraction { unit: self, data, args, fallback: Vec::new(), failed: false };
        if extraction.attempt(HANDLERS, false, items)? {
            return Ok(());
        }
        let fallback = std::mem::take(&mut extraction.fallback);
        if extraction.attempt(&fallback, true, items)? {
            return Ok(());
        }
        if !extraction.failed {
            return Err(Error::Value("input data did not match any known archive format".into()));
        }
        Err(Error::Value("none of the available unpackers could handle this data".into()))
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        let mut out = Some(false);
        for name in HANDLERS {
            match verdict(name, data) {
                Verdict::Yes => return Some(true),
                Verdict::Maybe | Verdict::Unknown => out = None,
                Verdict::No => {}
            }
        }
        out
    }
}
