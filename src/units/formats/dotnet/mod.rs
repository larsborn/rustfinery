//! Units of `formats.pe.dotnet`, and `dnasm` of `sinks`.

pub mod dnarrays;
pub mod dnds;
pub mod dnfields;
pub mod dnmr;
pub mod dnsfx;
pub mod heaps;
pub mod methods;
pub mod opcodes;

use crate::dotnet::error::DnError;
use crate::error::Error;

crate::units::unit_entries! {
    "dnarrays" => dnarrays::DnArrays,
    "dnasm" => opcodes::DnAsm,
    "dnblob" => heaps::DnBlob,
    "dncode" => methods::DnCode,
    "dnds" => dnds::DnDs,
    "dnfields" => dnfields::DnFields,
    "dnhdr" => heaps::DnHdr,
    "dnmr" => dnmr::DnMr,
    "dnopc" => opcodes::DnOpc,
    "dnrc" => methods::DnRc,
    "dnsfx" => dnsfx::DnSfx,
    "dnstr" => heaps::DnStr,
}

/// `is_likely_pe_dotnet`, the check of most of these units.
pub(crate) fn handles_dotnet(data: &[u8]) -> Option<bool> {
    Some(crate::id::is_likely_pe_dotnet(data))
}

/// The error of the unit for a failure of the .NET parsers, with the name of the Python class.
pub(crate) fn fail(error: DnError) -> Error {
    Error::from(error)
}
