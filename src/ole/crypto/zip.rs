//! `zipfile.is_zipfile` of Python 3.13 for a file object in memory.

use super::CryptoError;

const END_ARCHIVE: &[u8; 4] = b"PK\x05\x06";
const END_ARCHIVE64_LOCATOR: &[u8; 4] = b"PK\x06\x07";
const SIZE_END_CENT_DIR: usize = 22;
const SIZE_END_CENT_DIR64_LOCATOR: usize = 20;
const ZIP_MAX_COMMENT: usize = (1 << 16) - 1;

/// Whether Python's `zipfile.is_zipfile` accepts the data, for a `MemoryFile` or an `io.BytesIO`:
/// both clamp a seek relative to the end that goes before the start of the data to the start. A
/// ZIP64 locator that claims several disks raises `BadZipFile`, which `is_zipfile` does not
/// catch.
pub fn is_zipfile(data: &[u8]) -> Result<bool, CryptoError> {
    let n = data.len();
    let eocd = if n >= SIZE_END_CENT_DIR
        && &data[n - SIZE_END_CENT_DIR..n - SIZE_END_CENT_DIR + 4] == END_ARCHIVE
        && data[n - 2..] == [0, 0]
    {
        n - SIZE_END_CENT_DIR
    } else {
        if n < SIZE_END_CENT_DIR {
            return Ok(false);
        }
        let start = n.saturating_sub(ZIP_MAX_COMMENT + SIZE_END_CENT_DIR);
        let window = &data[start..];
        let Some(found) = window.windows(4).rposition(|w| w == END_ARCHIVE) else {
            return Ok(false);
        };
        if window.len() - found < SIZE_END_CENT_DIR {
            return Ok(false);
        }
        start + found
    };
    let locator = eocd.saturating_sub(SIZE_END_CENT_DIR64_LOCATOR);
    let record = &data[locator..(locator + SIZE_END_CENT_DIR64_LOCATOR).min(n)];
    if record.len() != SIZE_END_CENT_DIR64_LOCATOR || &record[..4] != END_ARCHIVE64_LOCATOR {
        return Ok(true);
    }
    let diskno = u32::from_le_bytes(record[4..8].try_into().unwrap());
    let disks = u32::from_le_bytes(record[16..20].try_into().unwrap());
    if diskno != 0 || disks > 1 {
        return Err(CryptoError::new("BadZipFile", "zipfiles that span multiple disks are not supported"));
    }
    Ok(true)
}
