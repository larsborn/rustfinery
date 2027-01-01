//! Parsing ISO 9660 and UDF disc images: a port of `refinery.lib.iso`.
//!
//! - [`raw`]: raw CD images, which store more than the user data of each sector.
//! - [`iso9660`]: ISO 9660 with the Joliet and Rock Ridge extensions.
//! - [`eltorito`] and [`fat`]: boot images and the files of those that are FAT volumes.
//! - [`udf`]: the UDF file system.
//!
//! [`IsoArchive`] reads an image with the first file system that it has, in the order UDF,
//! Joliet, Rock Ridge, ISO 9660, and can be told to use another one.

mod digits;
pub mod eltorito;
pub mod fat;
pub mod iso9660;
pub mod raw;
pub mod udf;

use std::borrow::Cow;

use crate::error::{Error, Result};
use crate::extract::date::DateTime;

use iso9660::Iso9660Archive;
use raw::{SectorLayout, FIRST_VOLUME_DESCRIPTOR_SECTOR};
use udf::{UdfArchive, ANCHOR_SECTOR};

pub const VOLUME_STRUCTURE_IDENTIFIERS: [&[u8]; 7] = [b"BEA01", b"BOOT2", b"CD001", b"CDW02", b"NSR02", b"NSR03", b"TEA01"];

/// `data[start:end]` of Python: the bounds are clipped to the data.
pub(crate) fn sub(data: &[u8], start: usize, end: usize) -> &[u8] {
    let end = end.min(data.len());
    &data[start.min(end)..end]
}

/// `datetime.isoformat(' ', 'seconds')` for a date with an offset from UTC in minutes. `None`
/// for an offset of a day or more, which Python does not accept as a time zone.
pub(crate) fn stamp(date: DateTime, offset: i32) -> Option<String> {
    if offset.abs() >= 1440 {
        return None;
    }
    let sign = if offset < 0 { '-' } else { '+' };
    Some(format!("{}{}{:02}:{:02}", date.isoformat(), sign, offset.abs() / 60, offset.abs() % 60))
}

/// Appends zeros. Fails like Python does with a `MemoryError` when there is no room for them.
pub(crate) fn extend_zeros(buffer: &mut Vec<u8>, count: usize) -> Result<()> {
    buffer.try_reserve(count).map_err(|_| Error::Value(format!("out of memory for {} bytes of an extent", count)))?;
    buffer.resize(buffer.len() + count, 0);
    Ok(())
}

/// Whether one of the first three sectors of the volume recognition sequence holds a volume
/// structure descriptor. ISO 9660 volume descriptors carry the identifier `CD001`, and a UDF
/// volume is announced by the descriptors `BEA01`, `NSR02` or `NSR03`, and `TEA01`.
pub fn is_disc_image(data: &[u8]) -> bool {
    let layout = SectorLayout::detect(data);
    (FIRST_VOLUME_DESCRIPTOR_SECTOR..FIRST_VOLUME_DESCRIPTOR_SECTOR + 3).any(|sector| {
        let start = layout.position(sector) + 1;
        VOLUME_STRUCTURE_IDENTIFIERS.contains(&sub(data, start, start + 5))
    })
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FileSystemType {
    Auto,
    #[default]
    Iso,
    Joliet,
    Rr,
    Udf,
}

impl FileSystemType {
    /// The file system with the given name, which is the value of the option of `xtiso`.
    pub fn parse(name: &str) -> Option<FileSystemType> {
        Some(match name.to_lowercase().as_str() {
            "auto" => FileSystemType::Auto,
            "iso" => FileSystemType::Iso,
            "joliet" => FileSystemType::Joliet,
            "rr" => FileSystemType::Rr,
            "udf" => FileSystemType::Udf,
            _ => return None,
        })
    }

    pub fn value(&self) -> &'static str {
        match self {
            FileSystemType::Auto => "auto",
            FileSystemType::Iso => "iso",
            FileSystemType::Joliet => "joliet",
            FileSystemType::Rr => "rr",
            FileSystemType::Udf => "udf",
        }
    }
}

/// Where the content of a file is found: the index of its entry in one of the two parsers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Iso(usize),
    Udf(usize),
}

/// A file of a disc image.
#[derive(Clone, Debug)]
pub struct IsoFile {
    pub path: String,
    /// The date in the form `2000-01-02 03:04:05+01:00`; files from FAT boot images have no
    /// time zone.
    pub date: Option<String>,
    pub key: Key,
}

/// Reads ISO 9660 and UDF images. Raw CD images are reduced to the user data of their sectors.
pub struct IsoArchive<'a> {
    pub sector_layout: SectorLayout,
    data: Cow<'a, [u8]>,
    iso: Option<Iso9660Archive>,
    udf: Option<UdfArchive>,
    kind: FileSystemType,
}

impl<'a> IsoArchive<'a> {
    pub fn new(data: &'a [u8]) -> IsoArchive<'a> {
        let sector_layout = SectorLayout::detect(data);
        let data = match sector_layout.raw() {
            true => Cow::Owned(sector_layout.user_data(data)),
            false => Cow::Borrowed(data),
        };
        let mut archive = IsoArchive { sector_layout, data, iso: None, udf: None, kind: FileSystemType::Iso };

        let udf_found = [2048, 512, 4096]
            .into_iter()
            .any(|sector_size| udf::verify_tag(&archive.data, ANCHOR_SECTOR * sector_size) == Some(2));
        if udf_found {
            if let Some(udf) = archive.open_udf() {
                archive.udf = Some(udf);
                archive.kind = FileSystemType::Udf;
                return archive;
            }
        }

        let mut iso = Iso9660Archive::default();
        iso.open(&archive.data);
        archive.kind = iso.filesystem_type;
        archive.iso = Some(iso);
        archive
    }

    /// The UDF file system of the image if it can be read and is not empty.
    fn open_udf(&self) -> Option<UdfArchive> {
        let mut udf = UdfArchive::default();
        udf.open(&self.data).ok()?;
        (!udf.refs.is_empty()).then_some(udf)
    }

    pub fn filesystem_type(&self) -> &'static str {
        self.kind.value()
    }

    /// Selects the given file system and returns whether the image contains it. Otherwise, the
    /// previous selection remains, except that requesting Rock Ridge while ISO 9660 is selected
    /// yields the plain ISO 9660 names when the primary volume lacks these extensions.
    pub fn select_filesystem(&mut self, fs: FileSystemType) -> bool {
        if fs == FileSystemType::Udf {
            if self.udf.is_none() {
                match self.open_udf() {
                    Some(udf) => self.udf = Some(udf),
                    None => return false,
                }
            }
            self.kind = FileSystemType::Udf;
            return true;
        }
        if !matches!(fs, FileSystemType::Joliet | FileSystemType::Rr | FileSystemType::Iso) {
            return false;
        }
        let data: &[u8] = &self.data;
        let iso = self.iso.get_or_insert_with(|| {
            let mut iso = Iso9660Archive::default();
            iso.open(data);
            iso
        });
        let selected = iso.select_filesystem(data, fs);
        if selected || self.kind != FileSystemType::Udf {
            self.kind = iso.filesystem_type;
        }
        selected
    }

    /// The files of the selected file system; directories are left out.
    pub fn entries(&self) -> Vec<IsoFile> {
        let mut files = Vec::new();
        match (&self.udf, &self.iso) {
            (Some(udf), _) if self.kind == FileSystemType::Udf => {
                for (index, file) in udf.refs.iter().enumerate().filter(|(_, file)| !file.is_dir) {
                    files.push(IsoFile { path: file.path.clone(), date: file.date.clone(), key: Key::Udf(index) });
                }
            }
            (_, Some(iso)) => {
                for (index, file) in iso.refs.iter().enumerate().filter(|(_, file)| !file.is_dir) {
                    files.push(IsoFile { path: file.path.clone(), date: file.date.clone(), key: Key::Iso(index) });
                }
            }
            _ => {}
        }
        files
    }

    pub fn extract(&self, key: Key) -> Result<Vec<u8>> {
        match key {
            Key::Iso(index) => match &self.iso {
                Some(iso) => iso.extract(&self.data, &iso.refs[index]),
                None => Ok(Vec::new()),
            },
            Key::Udf(index) => match &self.udf {
                Some(udf) => udf.extract(&self.data, &udf.refs[index]),
                None => Ok(Vec::new()),
            },
        }
    }
}
