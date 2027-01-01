//! The CRC-32C (Castagnoli) checksum of the headers and region tables of VHDX: a port of
//! `refinery.lib.vhd.crc`.

const POLYNOMIAL: u32 = 0x82F6_3B78;

const TABLE: [u32; 256] = make_table();

const fn make_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut index = 0;
    while index < 256 {
        let mut crc = index as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = (crc >> 1) ^ (POLYNOMIAL & (crc & 1).wrapping_neg());
            bit += 1;
        }
        table[index] = crc;
        index += 1;
    }
    table
}

/// The CRC-32C of the data; `crc` is the checksum of the data before it.
pub fn crc32c(data: &[u8], crc: u32) -> u32 {
    let mut crc = crc ^ 0xFFFF_FFFF;
    for byte in data {
        crc = TABLE[((crc ^ *byte as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

#[cfg(test)]
mod tests {
    #[test]
    fn check_value() {
        assert_eq!(super::crc32c(b"123456789", 0), 0xE306_9283);
    }
}
