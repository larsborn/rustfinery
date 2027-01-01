//! The format checks (`handles` class methods) of the archive handler units that `xt` consults
//! and that are not ported yet, as pure functions over the input bytes.
//!
//! Every check is a port of the `handles` method of the unit of the same name and of everything
//! it calls outside `refinery.lib.id` (the functions of that module are taken from `crate::id`).
//! A check returns what the method returns in Python: `True` is `Yes`, `False` is `No`, `None`
//! is `Maybe`. Where the method raises an exception, the check returns `No`, because `xt` treats
//! a failed format check like a negative one. `Unknown` is returned on the paths that need
//! machinery which does not exist in this crate yet: the size of a PE file as computed by
//! `refinery.units.formats.pe.get_pe_size` (LIEF), and the overlay and the resources of a PE
//! file (`peoverlay`, `perc`).
//!
//! The input is assumed to be what `xt` passes to the handlers: a `bytearray` (a `Chunk`). This
//! matters for `xtsim` only, which answers `None` for every other kind of buffer.
#![allow(dead_code)]

use crate::id::{self, buffer_contains, buffer_offset, Fmt};

/// What `handles` of a unit returns in Python: True, False, None — or Unknown when the check could not be ported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Yes,
    No,
    Maybe,
    Unknown,
}

use Verdict::{Maybe, No, Unknown, Yes};

/// The names of the units that `verdict` knows, in the order in which `xt` asks them.
pub const UNITS: &[&str] = &[
    "xtsql", "xtdmp", "xtiso", "xtvhd", "xtchm", "xtcab", "xtwim", "xtace", "xtmacho", "xtrtf", "xtpdf", "swf",
    "winreg", "xtdmg", "xtmdb", "xtmsi", "xt7z", "xtrar", "xtiex", "dnsfx", "xtinno", "xtiss", "xtnsis", "xtpyi",
    "a3x", "xtnode", "xtzpaq", "xtmail", "xtone", "xtdoc", "xtsim", "xtsf", "xtnuitka", "xtrpa",
];

/// The verdict of the unit with the given name (e.g. "xtsql"); `None` if the name is not one of the units below.
pub fn verdict(unit: &str, data: &[u8]) -> Option<Verdict> {
    Some(match unit {
        "xtsql" => xtsql(data),
        "xtdmp" => xtdmp(data),
        "xtiso" => xtiso(data),
        "xtvhd" => xtvhd(data),
        "xtchm" => xtchm(data),
        "xtcab" => xtcab(data),
        "xtwim" => xtwim(data),
        "xtace" => xtace(data),
        "xtmacho" => xtmacho(data),
        "xtrtf" => xtrtf(data),
        "xtpdf" => xtpdf(data),
        "swf" => swf(data),
        "winreg" => winreg(data),
        "xtdmg" => xtdmg(data),
        "xtmdb" => xtmdb(data),
        "xtmsi" => xtmsi(data),
        "xt7z" => xt7z(data),
        "xtrar" => xtrar(data),
        "xtiex" => xtiex(data),
        "dnsfx" => dnsfx(data),
        "xtinno" => xtinno(data),
        "xtiss" => xtiss(data),
        "xtnsis" => xtnsis(data),
        "xtpyi" => xtpyi(data),
        "a3x" => a3x(data),
        "xtnode" => xtnode(data),
        "xtzpaq" => xtzpaq(data),
        "xtmail" => xtmail(data),
        "xtone" => xtone(data),
        "xtdoc" => xtdoc(data),
        "xtsim" => xtsim(data),
        "xtsf" => xtsf(data),
        "xtnuitka" => xtnuitka(data),
        "xtrpa" => xtrpa(data),
        _ => return None,
    })
}

// ---------------------------------------------------------------------------------------------
// Helpers.

/// The Python slice `data[start:stop]` for non-negative bounds: short beyond the end.
fn sub(data: &[u8], start: usize, stop: usize) -> &[u8] {
    let stop = stop.min(data.len());
    if start >= stop {
        return &[];
    }
    &data[start..stop]
}

/// The Python slice `data[start:]` for a non-negative start.
fn tail(data: &[u8], start: usize) -> &[u8] {
    &data[start.min(data.len())..]
}

fn yes_if(condition: bool) -> Verdict {
    if condition {
        Yes
    } else {
        No
    }
}

fn find(haystack: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if start > haystack.len() {
        return None;
    }
    buffer_offset(haystack, needle, start, None, false)
}

/// `is_likely_pe(data)` of the reference; `Err` where it raises an `IndexError` (the NT header
/// ends before the characteristics).
fn likely_pe(data: &[u8]) -> Result<bool, ()> {
    id::try_is_likely_pe(data).map_err(|_| ())
}

// ---------------------------------------------------------------------------------------------
// Units that check fixed offsets.

/// `xtsql.handles`: `memoryview(data)[:15] == B'SQLite format 3'`.
fn xtsql(data: &[u8]) -> Verdict {
    yes_if(sub(data, 0, 15) == b"SQLite format 3")
}

/// `xtdmp.handles`: `data[:4] == B'MDMP'`.
fn xtdmp(data: &[u8]) -> Verdict {
    yes_if(sub(data, 0, 4) == b"MDMP")
}

/// `refinery.lib.iso.VOLUME_STRUCTURE_IDENTIFIERS`.
const VOLUME_STRUCTURE_IDENTIFIERS: [&[u8]; 7] = [b"BEA01", b"BOOT2", b"CD001", b"CDW02", b"NSR02", b"NSR03", b"TEA01"];
/// `refinery.lib.iso.raw.USER_DATA_SIZE`.
const ISO_USER_DATA_SIZE: usize = 2048;
/// `refinery.lib.iso.raw.RAW_SECTOR_SIZES`.
const ISO_RAW_SECTOR_SIZES: [usize; 2] = [2352, 2448];
/// `refinery.lib.iso.raw.SYNC_PATTERN`.
const ISO_SYNC_PATTERN: &[u8] = b"\x00\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\x00";
/// `refinery.lib.iso.raw.HEADER_SIZE`.
const ISO_HEADER_SIZE: usize = 16;
/// `refinery.lib.iso.raw.XA_SUBHEADER_SIZE`.
const ISO_XA_SUBHEADER_SIZE: usize = 8;
/// `refinery.lib.iso.raw.FIRST_VOLUME_DESCRIPTOR_SECTOR`.
const ISO_FIRST_VOLUME_DESCRIPTOR_SECTOR: usize = 16;

/// `xtiso.handles`: `is_disc_image(data)` of `refinery.lib.iso`, with `SectorLayout.detect`.
fn xtiso(data: &[u8]) -> Verdict {
    // SectorLayout.detect: (sector_size, data_offset), COOKED when no raw sector header is found.
    let mut layout = (ISO_USER_DATA_SIZE, 0);
    for sector_size in ISO_RAW_SECTOR_SIZES {
        let start = ISO_FIRST_VOLUME_DESCRIPTOR_SECTOR * sector_size;
        let header = sub(data, start, start + ISO_HEADER_SIZE);
        if header.len() < ISO_HEADER_SIZE || &header[..ISO_SYNC_PATTERN.len()] != ISO_SYNC_PATTERN {
            continue;
        }
        match header[ISO_HEADER_SIZE - 1] {
            // SectorMode.MODE1
            1 => {
                layout = (sector_size, ISO_HEADER_SIZE);
                break;
            }
            // SectorMode.MODE2
            2 => {
                layout = (sector_size, ISO_HEADER_SIZE + ISO_XA_SUBHEADER_SIZE);
                break;
            }
            _ => {}
        }
    }
    let (sector_size, data_offset) = layout;
    for sector in ISO_FIRST_VOLUME_DESCRIPTOR_SECTOR..ISO_FIRST_VOLUME_DESCRIPTOR_SECTOR + 3 {
        let start = sector * sector_size + data_offset + 1;
        let identifier = sub(data, start, start + 5);
        if VOLUME_STRUCTURE_IDENTIFIERS.contains(&identifier) {
            return Yes;
        }
    }
    No
}

/// `refinery.lib.vhd._SECTOR`.
const VHD_SECTOR: usize = 512;
/// `refinery.lib.vhd._VHD_COOKIE`.
const VHD_COOKIE: &[u8] = b"conectix";
/// `refinery.lib.vhd._VHDX_SIGNATURE`.
const VHDX_SIGNATURE: &[u8] = b"vhdxfile";

/// `refinery.lib.vhd.is_vhd`.
fn is_vhd(data: &[u8]) -> bool {
    if data.len() < VHD_SECTOR {
        return false;
    }
    if &data[..VHD_COOKIE.len()] == VHD_COOKIE {
        return true;
    }
    let footer = &data[data.len() - VHD_SECTOR..];
    &footer[..VHD_COOKIE.len()] == VHD_COOKIE
}

/// `refinery.lib.vhd.is_vhdx`.
fn is_vhdx(data: &[u8]) -> bool {
    sub(data, 0, VHDX_SIGNATURE.len()) == VHDX_SIGNATURE
}

/// `xtvhd.handles`: `is_vhd(data) or is_vhdx(data)`; both operands are booleans.
fn xtvhd(data: &[u8]) -> Verdict {
    yes_if(is_vhd(data) || is_vhdx(data))
}

/// `refinery.lib.chm.ChmHeader.Magic`.
const CHM_MAGIC: &[u8] = b"ITSF";

/// `xtchm.handles`: `data[:4] == ChmHeader.Magic`.
fn xtchm(data: &[u8]) -> Verdict {
    yes_if(sub(data, 0, 4) == CHM_MAGIC)
}

/// `refinery.lib.cab.CabDisk.MAGIC`.
const CAB_MAGIC: &[u8] = b"MSCF";

/// `xtcab.handles`: `data[:4] == CabDisk.MAGIC`.
fn xtcab(data: &[u8]) -> Verdict {
    yes_if(sub(data, 0, 4) == CAB_MAGIC)
}

/// `refinery.lib.wim.WimHeader.MAGIC`.
const WIM_MAGIC: &[u8] = b"MSWIM\x00\x00\x00";

/// `xtwim.handles`: `data[:len(WimHeader.MAGIC)] == WimHeader.MAGIC`.
fn xtwim(data: &[u8]) -> Verdict {
    yes_if(sub(data, 0, WIM_MAGIC.len()) == WIM_MAGIC)
}

/// `xtace.handles`: `data[7:14] == b'**ACE**'`.
fn xtace(data: &[u8]) -> Verdict {
    yes_if(sub(data, 7, 14) == b"**ACE**")
}

/// `xtmacho._SIGNATURE_BE`.
const MACHO_SIGNATURE_BE: &[u8] = b"\xCA\xFE\xBA\xBE";
/// `xtmacho._SIGNATURE_LE`.
const MACHO_SIGNATURE_LE: &[u8] = b"\xBE\xBA\xFE\xCA";

/// `xtmacho.handles`: `data[:4] in (cls._SIGNATURE_BE, cls._SIGNATURE_LE)`.
fn xtmacho(data: &[u8]) -> Verdict {
    let magic = sub(data, 0, 4);
    yes_if(magic == MACHO_SIGNATURE_BE || magic == MACHO_SIGNATURE_LE)
}

/// `xtrtf.handles`: `bool(re.search(bR'^\s{0,500}\{\\rtf', memoryview(data)[:505]))`.
///
/// Without `re.MULTILINE` the pattern matches at offset zero only. The brace is no white space,
/// so the greedy run of white space has exactly one length that can be followed by it. `\s` of a
/// bytes pattern is the ASCII white space: tab, line feed, vertical tab, form feed, carriage
/// return and space.
fn xtrtf(data: &[u8]) -> Verdict {
    let window = sub(data, 0, 505);
    let space = window.iter().take(500).take_while(|b| matches!(**b, 9..=13 | 32)).count();
    yes_if(sub(window, space, space + 5) == b"{\\rtf")
}

/// `xtpdf.handles`: `data[:5] == B'%PDF-'`.
fn xtpdf(data: &[u8]) -> Verdict {
    yes_if(sub(data, 0, 5) == b"%PDF-")
}

/// `swf.handles`: `get_media_format(data) == Fmt.SWF`.
fn swf(data: &[u8]) -> Verdict {
    yes_if(id::get_media_format(data) == Some(Fmt::SWF))
}

/// `winreg.handles`: `get_reg_export_type(data) is not None`.
fn winreg(data: &[u8]) -> Verdict {
    yes_if(id::get_reg_export_type(data).is_some())
}

/// `refinery.lib.dmg.arc._KOLY_SIZE`.
const KOLY_SIZE: usize = 512;
/// `refinery.lib.dmg.arc._KOLY_SIGNATURE`.
const KOLY_SIGNATURE: &[u8] = b"koly";
/// `refinery.lib.dmg.arc._APM_SIGNATURE`.
const APM_SIGNATURE: &[u8] = b"PM";
/// `refinery.lib.dmg.arc._HFS_PLUS_SIGNATURES`.
const HFS_PLUS_SIGNATURES: [&[u8]; 2] = [b"H+", b"HX"];

/// `xtdmg.handles`: `is_dmg(data)` of `refinery.lib.dmg.arc`, with `_detect_image_type`. True for
/// UDIF and APM images, None for bare HFS+ and False otherwise.
fn xtdmg(data: &[u8]) -> Verdict {
    let n = data.len();
    // _ImageType.UDIF
    if n >= KOLY_SIZE && &data[n - KOLY_SIZE..][..4] == KOLY_SIGNATURE {
        return Yes;
    }
    // _ImageType.UDIF_FRONT: the KolyHeader reads 500 of the 512 bytes and cannot fail here,
    // because its signature was checked already.
    if n >= KOLY_SIZE && &data[..4] == KOLY_SIGNATURE {
        let version = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        let header_size = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
        if version == 4 && header_size as usize == KOLY_SIZE {
            return Yes;
        }
    }
    // _ImageType.APM
    if n >= 1024 && &data[512..514] == APM_SIGNATURE {
        return Yes;
    }
    // _ImageType.HFS
    if n >= 0x402 && HFS_PLUS_SIGNATURES.contains(&&data[0x400..0x402]) {
        return Maybe;
    }
    No
}

/// `xtmdb.handles`.
fn xtmdb(data: &[u8]) -> Verdict {
    let magic = sub(data, 0, 19);
    yes_if(magic == b"\0\x01\0\0Standard ACE DB" || magic == b"\0\x01\0\0Standard Jet DB")
}

// ---------------------------------------------------------------------------------------------
// Units that use fixed offsets and file magic.

/// `refinery.units.formats.msi._NEGATED_MSI_SIGNATURE`.
const NEGATED_MSI_SIGNATURE: &[u8] = b"\x2F\x30\xEE\x1F\x5E\x4E\xE5\x1E";

/// `xtmsi.handles`.
///
/// Unknown for a PE file that contains the start of a compound file signature or the negated
/// signature anywhere: these are found in the overlay or not, which begins at `get_pe_size`.
fn xtmsi(data: &[u8]) -> Verdict {
    if id::is_likely_msi(data) {
        return Yes;
    }
    match likely_pe(data) {
        // is_likely_pe raises an IndexError.
        Err(()) => No,
        Ok(false) => No,
        Ok(true) => {
            // is_likely_msi(overlay) needs the overlay to start with D0 CF 11 E0, the other test
            // needs it to start with the negated signature. If neither occurs in the data, the
            // answer is False, and get_pe_size raising an exception counts as the same.
            if !buffer_contains(data, b"\xD0\xCF\x11\xE0") && !buffer_contains(data, NEGATED_MSI_SIGNATURE) {
                No
            } else {
                Unknown
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Units that search for markers.

/// `refinery.lib.un7z.SIGNATURE`.
const SEVENZIP_SIGNATURE: &[u8] = b"7z\xBC\xAF\x27\x1C";

/// `xt7z.handles`.
///
/// Unknown for every PE file that does not start with the 7-Zip signature: `get_pe_size` either
/// raises an exception (False) or returns the offset of the overlay, and the method then returns
/// True for an SFX configuration that is followed by the signature and None otherwise.
fn xt7z(data: &[u8]) -> Verdict {
    if sub(data, 0, 6) == SEVENZIP_SIGNATURE {
        return Yes;
    }
    match likely_pe(data) {
        // is_likely_pe raises an IndexError.
        Err(()) => No,
        Ok(false) => Maybe,
        Ok(true) => Unknown,
    }
}

/// `refinery.lib.unrar.headers.RAR_HEADER_V15`.
const RAR_HEADER_V15: &[u8] = b"Rar!\x1A\x07\x00";
/// `refinery.lib.unrar.headers.RAR_HEADER_V50`.
const RAR_HEADER_V50: &[u8] = b"Rar!\x1A\x07\x01\x00";
/// `refinery.lib.unrar.headers.RAR_HEADER_V14`.
const RAR_HEADER_V14: &[u8] = b"RE~^";

/// `refinery.lib.unrar.detect_format(data) is not None`.
fn rar_detect_format(data: &[u8]) -> bool {
    data.starts_with(RAR_HEADER_V50) || data.starts_with(RAR_HEADER_V15) || data.starts_with(RAR_HEADER_V14)
}

/// `xtrar.handles`: `cls._find_rar_file(data) is not None`.
///
/// Unknown for a PE file that contains a RAR signature somewhere but not at its start: the
/// answer is True unless `get_pe_size` raises an exception. Whether the signature is at the
/// start of the overlay does not matter, because the search over the whole input that follows
/// finds it as well.
fn xtrar(data: &[u8]) -> Verdict {
    if rar_detect_format(data) {
        return Yes;
    }
    let anywhere = [RAR_HEADER_V50, RAR_HEADER_V15, RAR_HEADER_V14].iter().any(|s| buffer_contains(data, s));
    match id::try_get_pe_type(data) {
        // get_pe_type raises an IndexError.
        Err(_) => No,
        Ok(None) => yes_if(anywhere),
        Ok(Some(_)) => {
            if anywhere {
                Unknown
            } else {
                // Either get_pe_size raises, or nothing is found.
                No
            }
        }
    }
}

/// `xtiex.handles`.
fn xtiex(data: &[u8]) -> Verdict {
    match likely_pe(data) {
        // is_likely_pe raises an IndexError.
        Err(()) => No,
        Ok(false) => No,
        Ok(true) => yes_if(buffer_contains(data, b"CABINET")),
    }
}

/// `dnsfx._SIGNATURE`.
const DNSFX_SIGNATURE: &[u8] = &[
    0x8B, 0x12, 0x02, 0xB9, 0x6A, 0x61, 0x20, 0x38, 0x72, 0x7B, 0x93, 0x02, 0x14, 0xD7, 0xA0, 0x32, 0x13, 0xF5, 0xB9,
    0xE6, 0xEF, 0xAE, 0x33, 0x18, 0xEE, 0x3B, 0x2D, 0xCE, 0x24, 0xB3, 0x6A, 0xAE,
];

/// `dnsfx.handles`: `buffer_contains(data, cls._SIGNATURE)`.
fn dnsfx(data: &[u8]) -> Verdict {
    yes_if(buffer_contains(data, DNSFX_SIGNATURE))
}

/// `refinery.lib.inno.archive.InnoArchive.ChunkPrefix`.
const INNO_CHUNK_PREFIX: &[u8] = b"zlb\x1A";
/// The markers that `refinery.lib.inno.archive.is_inno_setup` looks for.
const INNO_MARKERS: [&[u8]; 5] = [
    b"Inno Setup Setup Data",
    b"Inno Setup Messages",
    b"<description>Inno Setup</description>",
    b"InnoSetupLdrWindow",
    b"This installation was built with Inno Setup",
];
/// The keys of `refinery.lib.inno.archive.SetupMagicToVersion`.
const INNO_SETUP_MAGICS: [&[u8]; 7] = [
    b"rDlPtS02\x87eVx",
    b"rDlPtS04\x87eVx",
    b"rDlPtS05\x87eVx",
    b"rDlPtS06\x87eVx",
    b"rDlPtS07\x87eVx",
    b"rDlPtS\xCD\xE6\xD7{\x0B*",
    b"nS5W7dT\x83\xAA\x1B\x0Fj",
];

/// `xtinno.handles`: `is_inno_setup(data)` of `refinery.lib.inno.archive`. All of its regular
/// expressions are escaped literals.
fn xtinno(data: &[u8]) -> Verdict {
    if sub(data, 0, 2) != b"MZ" {
        return No;
    }
    if !buffer_contains(data, INNO_CHUNK_PREFIX) {
        return No;
    }
    yes_if(INNO_MARKERS.iter().chain(INNO_SETUP_MAGICS.iter()).any(|m| buffer_contains(data, m)))
}

/// The keys of `refinery.units.formats.archive.xtiss.ISSReader.MAGIC`.
const ISS_MAGICS: [&[u8]; 2] = [b"InstallShield\x00", b"ISSetupStream\x00"];

/// `xtiss.handles`.
fn xtiss(data: &[u8]) -> Verdict {
    if sub(data, 0, 2) != b"MZ" {
        return No;
    }
    yes_if(ISS_MAGICS.iter().any(|m| buffer_contains(data, m)))
}

/// `refinery.lib.nsis.archive.NSArchive.MAGICS`.
const NSIS_MAGICS: [&[u8]; 4] = [
    b"\xEF\xBE\xAD\xDENullsoftInst",
    b"\xEF\xBE\xAD\xDENullSoftInst",
    b"\xED\xBE\xAD\xDENullSoftInst",
    b"\xEF\xBE\xAD\xDEnsisinstall\x00",
];

/// `xtnsis.handles`: `any(buffer_contains(data, magic) for magic in NSArchive.MAGICS)`.
fn xtnsis(data: &[u8]) -> Verdict {
    yes_if(NSIS_MAGICS.iter().any(|m| buffer_contains(data, m)))
}

/// `refinery.units.formats.archive.xtpyi.PyInstallerArchiveEpilogue.MagicSignature`.
const PYINSTALLER_MAGIC: &[u8] = b"MEI\x0C\x0B\x0A\x0B\x0E";

/// `xtpyi.handles`: `PyInstallerArchiveEpilogue.MagicSignature in data`.
fn xtpyi(data: &[u8]) -> Verdict {
    yes_if(buffer_contains(data, PYINSTALLER_MAGIC))
}

/// `refinery.units.formats.a3x.A3xScript.MAGIC`.
const A3X_SCRIPT_MAGIC: &[u8] = b"\xA3\x48\x4B\xBE\x98\x6C\x4A\xA9\x99\x4C\x53\x0A\x86\xD6\x48\x7D";
/// `refinery.units.formats.a3x.A3xRecord.MAGIC`.
const A3X_RECORD_MAGIC: &[u8] = b"\x6B\x43\xCA\x52";

/// `a3x.handles`: `buffer_contains(data, A3xScript.MAGIC) or buffer_contains(data, A3xRecord.MAGIC)`;
/// both operands are booleans.
fn a3x(data: &[u8]) -> Verdict {
    yes_if(buffer_contains(data, A3X_SCRIPT_MAGIC) || buffer_contains(data, A3X_RECORD_MAGIC))
}

/// `xtnode._NEXE_SENTINEL`.
const NEXE_SENTINEL: &[u8] = b"<nexe~~sentinel>";
/// `xtnode._PKG_PAYLOAD_P`, `_PKG_PAYLOAD_S`, `_PKG_PRELUDE_P`, `_PKG_PRELUDE_S`, `_PKG_COMMON_JS`.
const PKG_MARKERS: [&[u8]; 5] =
    [b"PAYLOAD_POSITION", b"PAYLOAD_SIZE", b"PRELUDE_POSITION", b"PRELUDE_SIZE", b"sourceMappingURL=common.js.map"];

/// `xtnode.handles`: `cls._is_nexe(data) or cls._is_pkg(data)`; both operands are booleans.
fn xtnode(data: &[u8]) -> Verdict {
    yes_if(buffer_contains(data, NEXE_SENTINEL) || PKG_MARKERS.iter().all(|m| buffer_contains(data, m)))
}

/// `xtzpaq._MAGIC`.
const ZPAQ_MAGIC: &[u8] = b"7kSt\xA0\x31\x83\xD3\x8C\xB2\x28\xB0\xD3zPQ";

/// `xtzpaq.handles`: `data[:len(cls._MAGIC)] == cls._MAGIC`.
fn xtzpaq(data: &[u8]) -> Verdict {
    yes_if(sub(data, 0, ZPAQ_MAGIC.len()) == ZPAQ_MAGIC)
}

/// `xtmail.handles`: `is_likely_email(data)`.
fn xtmail(data: &[u8]) -> Verdict {
    yes_if(id::is_likely_email(data))
}

/// The GUID that `xtone.handles` searches for; the pattern is a sequence of escaped bytes.
const ONENOTE_GUID: &[u8] = b"\xE4\x52\x5C\x7B\x8C\xD8\xA7\x4D\xAE\xB1\x53\x78\xD0\x29\x96\xD3";

/// `xtone.handles`: `re.search(<the GUID>, data) is not None`.
fn xtone(data: &[u8]) -> Verdict {
    yes_if(buffer_contains(data, ONENOTE_GUID))
}

/// `xtdoc.handles`.
fn xtdoc(data: &[u8]) -> Verdict {
    if sub(data, 0, 8) == b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1" {
        return Yes;
    }
    yes_if(id::is_likely_doc(data))
}

// ---------------------------------------------------------------------------------------------
// Units that implement more complex parsing or searching.

/// `refinery.units.formats.archive.xtsim._SIMNAME`.
const SIM_NAME: &[u8] = b"Smart Install Maker v.";
/// `refinery.units.formats.archive.xtsim._SIGBYTE`.
const SIM_SIGBYTE: u8 = 0xF1;
/// The DOS stub that `xtsim._get_offsets` searches for, after `MZ` and 78 arbitrary bytes.
const SIM_STUB: &[u8] = b"This program must be run under Win";

/// The function `sane` of `xtsim._get_offsets`, applied to the 36 bytes of `<QQQQ?BBB`:
/// strings_offset, runtime_length, runtime_offset, content_offset, three bytes and the signature.
fn sim_sane(footer: &[u8]) -> Option<u64> {
    let quad = |k: usize| u64::from_le_bytes(footer[8 * k..8 * k + 8].try_into().unwrap());
    let (strings_offset, runtime_length, runtime_offset, content_offset) = (quad(0), quad(1), quad(2), quad(3));
    if footer[35] != SIM_SIGBYTE {
        return None;
    }
    for offset in [strings_offset, runtime_offset, content_offset] {
        if !(0x1000..0x1_0000_0000).contains(&offset) {
            return None;
        }
    }
    if strings_offset >= runtime_offset {
        return None;
    }
    if content_offset as u128 >= runtime_offset as u128 + runtime_length as u128 {
        Some(strings_offset)
    } else {
        None
    }
}

/// `xtsim.handles`: `cls._get_offsets(data) is not None` for a `bytes` or `bytearray` input,
/// which is what `xt` passes. (For any other buffer the method returns None.)
fn xtsim(data: &[u8]) -> Verdict {
    let n = data.len();
    if n < 0x1000 {
        return No;
    }
    if let Some(strings_offset) = sim_sane(&data[n - 0x24..]) {
        // The offset is below 2**32 here.
        let pos = strings_offset as usize;
        if sub(data, pos, pos + SIM_NAME.len()) == SIM_NAME {
            return Yes;
        }
        // data.rfind(_SIMNAME) > 0
        if matches!(buffer_offset(data, SIM_NAME, 0, None, true), Some(p) if p > 0) {
            return Yes;
        }
    }
    // re.finditer(rb'MZ.{78}This program must be run under Win', data): matches do not overlap,
    // and the dot does not match a line feed.
    let stub_length = 2 + 78 + SIM_STUB.len();
    let mut k = 0;
    while k + stub_length <= n {
        let is_stub = &data[k..k + 2] == b"MZ"
            && !data[k + 2..k + 80].contains(&b'\n')
            && &data[k + 80..k + stub_length] == SIM_STUB;
        if !is_stub {
            k += 1;
            continue;
        }
        let pos_zero = k;
        k += stub_length;
        let Some(pos_data) = find(data, SIM_NAME, pos_zero) else {
            continue;
        };
        // re.search(re.escape(delta) + B'.{27}\xF1', view[pos_zero:]): the leftmost match only.
        let delta = ((pos_data - pos_zero) as u64).to_le_bytes();
        let view = &data[pos_zero..];
        let mut start = 0;
        while let Some(p) = find(view, &delta, start) {
            if p + 36 > view.len() {
                break;
            }
            if view[p + 35] == SIM_SIGBYTE && !view[p + 8..p + 35].contains(&b'\n') {
                if sim_sane(&view[p..p + 36]).is_some() {
                    return Yes;
                }
                break;
            }
            start = p + 1;
        }
    }
    No
}

/// `refinery.units.formats.archive.xtsf._SF6_MAGIC`; it is a prefix of `_SF7_MAGIC`.
const SF6_MAGIC: &[u8] = b"\xE0\xE1\xE2\xE3\xE4\xE5\xE6";
/// `refinery.units.formats.archive.xtsf._SF7_MAGIC`.
const SF7_MAGIC: &[u8] = b"\xE0\xE1\xE2\xE3\xE4\xE5\xE6\xE7";
/// `refinery.units.formats.archive.xtsf._SF8_MAGIC`.
const SF8_MAGIC: &[u8] = b"\xE0\xE0\xE1\xE1\xE2\xE2\xE3\xE3\xE4\xE4\xE5\xE5\xE6\xE6\xE7\xE7";

/// `xtsf.handles`.
///
/// Unknown for an input that starts with `MZ` and contains one of the Setup Factory signatures
/// anywhere: the answer depends on whether the overlay, which begins at `get_pe_size`, starts
/// with it. Without a signature the answer is False whatever `get_pe_size` does.
fn xtsf(data: &[u8]) -> Verdict {
    if sub(data, 0, 2) != b"MZ" {
        return No;
    }
    if !buffer_contains(data, SF6_MAGIC) && !buffer_contains(data, SF8_MAGIC) {
        return No;
    }
    Unknown
}

/// `xtnuitka._MAGIC`.
const NUITKA_MAGIC: &[u8] = b"KA";

/// `xtnuitka.handles`.
///
/// Unknown for every PE file: the method looks at the overlay (`peoverlay`) and at the resources
/// (`perc`) of the executable.
fn xtnuitka(data: &[u8]) -> Verdict {
    match likely_pe(data) {
        // is_likely_pe raises an IndexError.
        Err(()) => No,
        Ok(true) => Unknown,
        Ok(false) => yes_if(sub(data, 0, 2) == NUITKA_MAGIC),
    }
}

// ---------------------------------------------------------------------------------------------
// Really obscure formats.

/// `refinery.units.formats.archive.xtrpa.RPA.Signature`.
const RPA_SIGNATURE: &[u8] = b"RPA-";

/// `xtrpa.handles`: the method falls off its end, and returns None, for an input that starts
/// with a zlib header.
fn xtrpa(data: &[u8]) -> Verdict {
    if sub(data, 0, 4) == RPA_SIGNATURE {
        return Yes;
    }
    if sub(data, 0, 2) != b"\x78\x9C" {
        return No;
    }
    Maybe
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn unhex(text: &str) -> Vec<u8> {
        assert!(text.len() % 2 == 0, "odd number of hex digits");
        (0..text.len()).step_by(2).map(|k| u8::from_str_radix(&text[k..k + 2], 16).unwrap()).collect()
    }

    /// The units whose checks have paths that are not ported.
    const PARTIAL: &[&str] = &["xtmsi", "xt7z", "xtrar", "xtsf", "xtnuitka"];

    #[test]
    fn unknown_unit() {
        assert_eq!(verdict("xtzip", b""), None);
        assert_eq!(verdict("", b""), None);
        for unit in UNITS {
            assert!(verdict(unit, b"").is_some(), "{unit}");
        }
    }

    /// Every vector of `conformance/core/xt_handles.jsonl`, which records what `handles` of the
    /// reference returns (see `conformance/tools/xt_handles_vectors.py`).
    #[test]
    fn xt_handles_vectors() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/conformance/core/xt_handles.jsonl");
        let text = std::fs::read_to_string(path).expect("the vector file exists");
        let mut total = 0usize;
        let mut vectors: BTreeMap<String, usize> = BTreeMap::new();
        let mut unknown: BTreeMap<String, usize> = BTreeMap::new();
        let mut failures = Vec::new();
        for (number, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let entry: serde_json::Value = serde_json::from_str(line).expect("a line is a JSON object");
            let unit = entry["unit"].as_str().unwrap();
            let input = unhex(entry["input"].as_str().unwrap());
            let recorded = entry["verdict"].as_str().unwrap();
            let expected = match recorded {
                "yes" => Yes,
                "no" => No,
                "maybe" => Maybe,
                // A failed format check counts as a negative one.
                other if other.starts_with("raises:") => No,
                other => panic!("line {}: verdict {other:?}", number + 1),
            };
            let actual = verdict(unit, &input).unwrap_or_else(|| panic!("line {}: unit {unit}", number + 1));
            total += 1;
            *vectors.entry(unit.to_string()).or_default() += 1;
            if actual == Unknown {
                assert!(PARTIAL.contains(&unit), "line {}: {unit} is ported completely but answers Unknown", number + 1);
                *unknown.entry(unit.to_string()).or_default() += 1;
            } else if actual != expected {
                let label = entry["label"].as_str().unwrap_or("");
                failures.push(format!("line {} ({unit}, {label}): {actual:?}, the reference says {recorded}", number + 1));
            }
        }
        for unit in UNITS {
            let count = vectors.get(*unit).copied().unwrap_or(0);
            assert!(count >= 15, "{unit} has {count} vectors only");
            println!("{unit}: {count} vectors, {} unknown", unknown.get(*unit).copied().unwrap_or(0));
        }
        println!("{total} vectors, {} unknown", unknown.values().sum::<usize>());
        assert!(failures.is_empty(), "{} wrong answers:\n{}", failures.len(), failures.join("\n"));
    }
}
