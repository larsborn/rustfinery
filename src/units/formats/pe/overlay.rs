//! `get_pe_size` and the shared behaviour of `OverlayUnit` (`refinery.units.formats.pe`).

use crate::args::Args;
use crate::error::{Error, Result};
use crate::executable::pe::{self, DirectoryType, ParserConfig};

/// `refinery.units.formats.pe.get_pe_size` on a buffer: the size of the PE file, from the
/// overlay offset, the ends of the sections, the ends of the data directories (the certificate
/// table counted as a file range), and with `memdump` the virtual ends of the sections. The
/// buffer is parsed like `load_pe_fast` does; an error where that fails.
pub fn get_pe_size(
    data: &[u8],
    overlay: bool,
    sections: bool,
    directories: bool,
    certificate: bool,
    memdump: bool,
) -> Result<i128> {
    let binary = pe::parse(data, &ParserConfig::FAST).ok_or_else(|| Error::Value(String::new()))?;
    Ok(get_pe_size_of(&binary, overlay, sections, directories, certificate, memdump))
}

/// `get_pe_size` for a file that was already parsed.
pub fn get_pe_size_of(
    binary: &pe::Binary,
    overlay: bool,
    sections: bool,
    directories: bool,
    certificate: bool,
    memdump: bool,
) -> i128 {
    let overlay_value = if overlay { binary.overlay_offset as i128 } else { 0 };
    let sections_value = if sections {
        binary.sections.iter().map(|s| s.pointerto_raw_data as i128 + s.sizeof_raw_data as i128).max().unwrap_or(0)
    } else {
        0
    };
    let memdump_value = if memdump {
        binary.sections.iter().map(|s| s.virtual_address as i128 + s.virtual_size as i128).max().unwrap_or(0)
    } else {
        0
    };
    // `data_directory` returns `None` when LIEF never read the table; the reference then
    // ignores the certificate.
    let cert_value = match binary.data_directory(DirectoryType::CertificateTable) {
        Some(entry) if certificate => entry.rva as i128 + entry.size as i128,
        _ => 0,
    };
    let directories_value = if directories {
        let value = binary
            .data_directories
            .iter()
            .filter(|d| d.kind != DirectoryType::CertificateTable)
            .map(|d| binary.rva_to_offset(d.rva as u64) as i128 + d.size as i128)
            .max()
            .unwrap_or(0);
        value.max(cert_value)
    } else {
        0
    };
    overlay_value.max(sections_value).max(directories_value).max(memdump_value)
}

/// `OverlayUnit._get_size`: the size of the PE file for the arguments `certificate`,
/// `directories` and `memdump`.
pub fn overlay_size(data: &[u8], args: &Args) -> Result<i128> {
    get_pe_size(data, true, true, args.flag("directories"), args.flag("certificate"), args.flag("memdump"))
}

/// `OverlayUnit.handles`.
pub fn handles(data: &[u8]) -> Option<bool> {
    crate::id::is_likely_pe(data).then_some(true)
}
