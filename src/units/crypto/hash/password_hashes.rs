//! Password hashing algorithms.

use digest::Digest;

use super::hash_units;
use crate::error::Error;

hash_units! {
    /// Returns the Windows NTLM hash of the input. An MD4-based password hash used in Windows
    /// authentication and Active Directory credential storage.
    Ntlm => |data| {
        let text = std::str::from_utf8(data).map_err(|e| {
            Error::Value(format!(
                "'utf-8' codec can't decode byte 0x{:02x} in position {}: invalid start byte",
                data[e.valid_up_to()],
                e.valid_up_to()
            ))
        })?;
        let wide: Vec<u8> = text.encode_utf16().flat_map(|unit| unit.to_le_bytes()).collect();
        Ok(md4::Md4::digest(&wide).to_vec())
    };
}
