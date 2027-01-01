//! The El Torito boot catalog of ISO 9660 images: a port of `refinery.lib.iso.eltorito`.

const PLATFORM_X86: u8 = 0;
const PLATFORM_PPC: u8 = 1;
const PLATFORM_MAC: u8 = 2;
const PLATFORM_EFI: u8 = 0xEF;

const MEDIA_NO_EMULATION: u8 = 0;
const MEDIA_12_FLOPPY: u8 = 1;
const MEDIA_144_FLOPPY: u8 = 2;
const MEDIA_288_FLOPPY: u8 = 3;
const MEDIA_HARD_DISK: u8 = 4;

const FLOPPY_12_SECTORS: usize = 2400;
const FLOPPY_144_SECTORS: usize = 2880;
const FLOPPY_288_SECTORS: usize = 5760;

const SECTOR_SIZE: usize = 0x200;
const ENTRY_SIZE: usize = 32;

#[derive(Clone, Debug, Default)]
pub struct BootEntry {
    pub is_bootable: bool,
    pub media_type: u8,
    pub load_segment: u16,
    pub system_type: u8,
    pub sector_count: u16,
    pub load_rba: u32,
    pub platform_id: u8,
    pub name: String,
}

impl BootEntry {
    /// The initial entry and the section entries have the same layout.
    fn parse(data: &[u8]) -> BootEntry {
        BootEntry {
            is_bootable: data[0] == 0x88,
            media_type: data[1],
            load_segment: u16::from_le_bytes([data[2], data[3]]),
            system_type: data[4],
            sector_count: u16::from_le_bytes([data[6], data[7]]),
            load_rba: u32::from_le_bytes([data[8], data[9], data[10], data[11]]),
            platform_id: PLATFORM_X86,
            name: String::new(),
        }
    }

    pub fn image_size(&self) -> usize {
        match self.media_type & 0x0F {
            MEDIA_12_FLOPPY => FLOPPY_12_SECTORS * SECTOR_SIZE,
            MEDIA_144_FLOPPY => FLOPPY_144_SECTORS * SECTOR_SIZE,
            MEDIA_288_FLOPPY => FLOPPY_288_SECTORS * SECTOR_SIZE,
            _ => self.sector_count as usize * SECTOR_SIZE,
        }
    }
}

fn platform_name(pid: u8) -> String {
    match pid {
        PLATFORM_X86 => "x86".into(),
        PLATFORM_PPC => "PPC".into(),
        PLATFORM_MAC => "Mac".into(),
        PLATFORM_EFI => "EFI".into(),
        _ => format!("Platform{:02X}", pid),
    }
}

fn media_name(media: u8) -> String {
    match media & 0x0F {
        MEDIA_NO_EMULATION => "NoEmul".into(),
        MEDIA_12_FLOPPY => "1.2M".into(),
        MEDIA_144_FLOPPY => "1.44M".into(),
        MEDIA_288_FLOPPY => "2.88M".into(),
        MEDIA_HARD_DISK => "HardDisk".into(),
        other => format!("Media{:02X}", other),
    }
}

pub fn generate_boot_entry_name(entry: &BootEntry, index: usize) -> String {
    let mut parts = vec!["[BOOT]".to_string(), platform_name(entry.platform_id), media_name(entry.media_type)];
    if !entry.is_bootable {
        parts.push("NotBootable".into());
    }
    parts.push(format!("Image{}", index));
    parts.join("-") + ".img"
}

#[derive(Debug, Default)]
pub struct BootCatalog {
    pub entries: Vec<BootEntry>,
    pub validation_platform_id: u8,
}

impl BootCatalog {
    /// Parses the catalog: the validation entry, the initial entry, and the sections with their
    /// entries. `None` if the validation entry is not valid.
    pub fn parse(data: &[u8]) -> Option<BootCatalog> {
        if data.len() < 2 * ENTRY_SIZE {
            return None;
        }
        let mut catalog = BootCatalog::default();
        if !catalog.parse_validation_entry(&data[..ENTRY_SIZE]) {
            return None;
        }
        let mut initial = BootEntry::parse(&data[ENTRY_SIZE..2 * ENTRY_SIZE]);
        initial.platform_id = catalog.validation_platform_id;
        catalog.entries.push(initial);
        let mut pos = 2 * ENTRY_SIZE;
        while pos + ENTRY_SIZE <= data.len() {
            let header_id = data[pos];
            if header_id != 0x90 && header_id != 0x91 {
                break;
            }
            let current_platform = data[pos + 1];
            let num_entries = u16::from_le_bytes([data[pos + 2], data[pos + 3]]);
            pos += ENTRY_SIZE;
            let mut entries_read = 0;
            while entries_read < num_entries && pos + ENTRY_SIZE <= data.len() {
                let mut entry = BootEntry::parse(&data[pos..pos + ENTRY_SIZE]);
                pos += ENTRY_SIZE;
                entries_read += 1;
                entry.platform_id = current_platform;
                let extended = entry.media_type & 0x20 != 0;
                catalog.entries.push(entry);
                if extended {
                    // Section entry extensions follow the entry.
                    while pos + ENTRY_SIZE <= data.len() && data[pos] == 0x44 {
                        let more = data[pos + 1] & 0x20;
                        pos += ENTRY_SIZE;
                        if more == 0 {
                            break;
                        }
                    }
                }
            }
            if header_id == 0x91 {
                break;
            }
        }
        for (index, entry) in catalog.entries.iter_mut().enumerate() {
            entry.name = generate_boot_entry_name(entry, index);
        }
        Some(catalog)
    }

    fn parse_validation_entry(&mut self, data: &[u8]) -> bool {
        if data[0] != 0x01 || data[30] != 0x55 || data[31] != 0xAA {
            return false;
        }
        self.validation_platform_id = data[1];
        let checksum = data.chunks_exact(2).fold(0u16, |sum, word| sum.wrapping_add(u16::from_le_bytes([word[0], word[1]])));
        checksum == 0
    }
}
