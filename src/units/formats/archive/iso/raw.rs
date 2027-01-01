//! Physical sector layouts of optical disc images: a port of `refinery.lib.iso.raw`.
//!
//! A raw CD image stores each sector with its sync pattern, header and error correction data,
//! whereas the file system parsers expect the 2048 bytes of user data of all sectors in sequence.

pub const USER_DATA_SIZE: usize = 2048;
pub const RAW_SECTOR_SIZES: [usize; 2] = [2352, 2448];
pub const SYNC_PATTERN: &[u8] = b"\x00\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\x00";
pub const HEADER_SIZE: usize = 16;
pub const XA_SUBHEADER_SIZE: usize = 8;
pub const FIRST_VOLUME_DESCRIPTOR_SECTOR: usize = 16;

/// The mode byte in the header of a raw CD sector: `SectorMode`.
const MODE1: u8 = 1;
const MODE2: u8 = 2;

/// The size of the physical sectors of a disc image and the offset of the 2048 bytes of user data
/// within each of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectorLayout {
    pub sector_size: usize,
    pub data_offset: usize,
}

/// The layout of an image that only stores the user data of its sectors.
pub const COOKED: SectorLayout = SectorLayout { sector_size: USER_DATA_SIZE, data_offset: 0 };

impl SectorLayout {
    /// Detects a raw sector layout from the header of the sector that holds the first volume
    /// descriptor, which is sector 16 for ISO 9660 and for UDF. Mode 2 sectors are assumed to be
    /// CD-ROM XA Form 1 sectors, which carry a subheader of 8 bytes before the user data.
    pub fn detect(data: &[u8]) -> SectorLayout {
        for sector_size in RAW_SECTOR_SIZES {
            let start = FIRST_VOLUME_DESCRIPTOR_SECTOR * sector_size;
            let Some(header) = data.get(start..start + HEADER_SIZE) else {
                continue;
            };
            if &header[..SYNC_PATTERN.len()] != SYNC_PATTERN {
                continue;
            }
            match header[HEADER_SIZE - 1] {
                MODE1 => return SectorLayout { sector_size, data_offset: HEADER_SIZE },
                MODE2 => return SectorLayout { sector_size, data_offset: HEADER_SIZE + XA_SUBHEADER_SIZE },
                _ => {}
            }
        }
        COOKED
    }

    pub fn raw(&self) -> bool {
        *self != COOKED
    }

    /// The offset of the user data of the given logical sector in the disc image.
    pub fn position(&self, sector: usize) -> usize {
        sector * self.sector_size + self.data_offset
    }

    /// The user data of all sectors in sequence; a truncated last sector contributes the part of
    /// its user data that is present.
    pub fn user_data(&self, data: &[u8]) -> Vec<u8> {
        let mut user = Vec::with_capacity(data.len() / self.sector_size * USER_DATA_SIZE + USER_DATA_SIZE);
        let mut start = self.data_offset;
        while start < data.len() {
            let end = (start + USER_DATA_SIZE).min(data.len());
            user.extend_from_slice(&data[start..end]);
            start += self.sector_size;
        }
        user
    }
}
