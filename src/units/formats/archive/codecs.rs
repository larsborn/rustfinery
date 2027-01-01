//! The decompressors that archive units need. They are implemented by the units of the group
//! `compression`; without that feature, every function here reports that it is not available.

use crate::error::{Error, Result};

#[cfg(not(feature = "compression"))]
fn unavailable<T>(what: &str) -> Result<T> {
    Err(Error::NotImplemented(format!("{} (the feature `compression` is not enabled)", what)))
}

/// Inflates one raw deflate stream from the start of the data: `zlib.decompress(data, -15)`
/// without the check for trailing data. Returns the output and where the stream ends.
#[cfg(feature = "compression")]
pub fn inflate_raw(data: &[u8]) -> Result<(Vec<u8>, usize)> {
    use crate::units::compression::zl::{Inflater, Outcome};
    let mut inflater = Inflater::new(data, -15);
    match inflater.feed(data.len()) {
        Ok(Outcome::Eof) => {
            let end = inflater.end;
            Ok((inflater.out, end))
        }
        Ok(Outcome::More) => Err(Error::Value(
            "Error -5 while decompressing data: incomplete or truncated stream".into(),
        )),
        Err(message) => Err(Error::Value(format!("Error -3 while decompressing data: {}", message))),
    }
}

#[cfg(not(feature = "compression"))]
pub fn inflate_raw(_data: &[u8]) -> Result<(Vec<u8>, usize)> {
    unavailable("deflate")
}

/// `bz2.decompress(data)`.
pub fn bzip2(data: &[u8]) -> Result<Vec<u8>> {
    #[cfg(feature = "compression")]
    return crate::units::compression::bz2::decompress(data);
    #[cfg(not(feature = "compression"))]
    return unavailable("bzip2").map(|()| data.to_vec());
}

/// `lzma.decompress(data)`.
pub fn xz(data: &[u8]) -> Result<Vec<u8>> {
    #[cfg(feature = "compression")]
    return crate::units::compression::lzma::decompress_stdlib(data);
    #[cfg(not(feature = "compression"))]
    return unavailable("lzma").map(|()| data.to_vec());
}

/// `pyzstd.ZstdDecompressor().decompress(data)`.
pub fn zstd(data: &[u8]) -> Result<Vec<u8>> {
    #[cfg(feature = "compression")]
    return crate::units::compression::zstd::decompress(data);
    #[cfg(not(feature = "compression"))]
    return unavailable("zstd").map(|()| data.to_vec());
}

/// `zlib.crc32(data)`.
pub fn crc32(data: &[u8]) -> u32 {
    crate::digest::crc32(data)
}
