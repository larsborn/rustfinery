//! `xtvhd`: extracts files from VHD and VHDX virtual hard disk images.
//!
//! The virtual disk is rebuilt from the container and scanned for an MBR or GPT partition
//! table; the files of the FAT and NTFS file systems in its partitions are extracted. A volume
//! without a readable file system is extracted as a raw image after all files, unless the
//! container stores no data for it. The library is in `super::vhd`.

use std::rc::Rc;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::extract::{archive, Item, PathExtractor};
use crate::log::Level;
use crate::value::Value;

use super::vhd::disk::{partitions, Partition, VolumeView};
use super::vhd::fat::{is_fat, FatFile, FatVolume};
use super::vhd::ntfs::{is_ntfs, FileTime, NtfsFile, NtfsVolume};
use super::vhd::{is_vhd, is_vhdx, Source, VhdError, VhdResult, VirtualDisk};

/// Extract files from VHD and VHDX virtual hard disk images.
#[derive(Default)]
pub struct XtVhd;

type View<'a> = VolumeView<VirtualDisk<'a>>;

enum Volume<'a> {
    Fat(FatVolume<View<'a>>),
    Ntfs(NtfsVolume<View<'a>>),
}

/// `_tolerated`: whether the extraction goes on after reading a partition failed; the error
/// is logged then.
fn tolerated(args: &Args, part: &Partition, error: &VhdError) -> bool {
    if matches!(error, VhdError::Memory) {
        return false;
    }
    if args.logs(Level::Debug) && !error.is_file_system_error() {
        return false;
    }
    args.log_warn(format!("partition {}: {}", part.index, error.message()));
    true
}

/// `_volume`: the file system of a partition, if it has one that can be read.
fn volume<'a>(args: &Args, part: &Partition, view: &View<'a>) -> Result<Option<Volume<'a>>> {
    let open = || -> VhdResult<Option<Volume<'a>>> {
        let boot = view.read(0, 512)?;
        if is_ntfs(&boot) {
            return Ok(Some(Volume::Ntfs(NtfsVolume::new(view.clone())?)));
        }
        if is_fat(&boot) {
            return Ok(Some(Volume::Fat(FatVolume::new(view.clone())?)));
        }
        Ok(None)
    };
    match open() {
        Ok(Some(volume)) => Ok(Some(volume)),
        Ok(None) => {
            args.log_info(format!("partition {}: unrecognized file system", part.index));
            Ok(None)
        }
        Err(error) => {
            if !tolerated(args, part, &error) {
                return Err(error.into());
            }
            Ok(None)
        }
    }
}

/// `_names`: the names of the partitions by their index. A partition without a label is
/// named by its index, and names that occur more than once get the index appended.
fn names(parts: &[Partition]) -> Vec<(i128, String)> {
    let mut names: Vec<(i128, String)> = Vec::new();
    for part in parts {
        let name = if part.label.is_empty() { format!("partition{}", part.index) } else { part.label.clone() };
        match names.iter_mut().find(|(index, _)| *index == part.index) {
            Some(entry) => entry.1 = name,
            None => names.push((part.index, name)),
        }
    }
    loop {
        let clashes: Vec<usize> = (0..names.len())
            .filter(|k| names.iter().filter(|(_, name)| *name == names[*k].1).count() > 1)
            .collect();
        if clashes.is_empty() {
            return names;
        }
        for k in clashes {
            names[k].1 = format!("{}.{}", names[k].1, names[k].0);
        }
    }
}

fn name_of(names: &[(i128, String)], index: i128) -> &str {
    names.iter().find(|(known, _)| *known == index).map_or("", |(_, name)| name.as_str())
}

fn text(value: Option<String>) -> Value {
    value.map_or(Value::None, Value::Str)
}

/// `_metadata` for a file of a FAT volume.
fn fat_metadata(file: &FatFile, recover: bool, level: u32) -> Vec<(&'static str, Value)> {
    let mut meta = Vec::new();
    if recover {
        meta.push(("deleted", Value::Bool(file.deleted)));
    }
    if level < 1 {
        return meta;
    }
    meta.push(("btime", text(file.btime.map(|d| d.isoformat()))));
    meta.push(("ctime", text(file.ctime().map(|d| d.isoformat()))));
    meta.push(("mtime", text(file.mtime.map(|d| d.isoformat()))));
    meta.push(("atime", text(file.atime.map(|d| d.isoformat()))));
    if level < 2 {
        return meta;
    }
    meta.push(("attributes", if file.attributes != 0 { Value::int(file.attributes) } else { Value::None }));
    meta
}

/// `_metadata` for a file of an NTFS volume.
fn ntfs_metadata(file: &NtfsFile, recover: bool, level: u32) -> Vec<(&'static str, Value)> {
    let iso = |time: Option<FileTime>| text(time.map(|t| t.isoformat()));
    let mut meta = Vec::new();
    if recover {
        meta.push(("deleted", Value::Bool(file.deleted)));
    }
    if level < 1 {
        return meta;
    }
    meta.push(("btime", iso(file.btime)));
    meta.push(("ctime", iso(file.ctime)));
    meta.push(("mtime", iso(file.mtime)));
    meta.push(("atime", iso(file.atime)));
    if level < 2 {
        return meta;
    }
    meta.push(("attributes", if file.attributes != 0 { Value::int(file.attributes) } else { Value::None }));
    meta.push(("record", Value::int(file.record)));
    meta.push(("allocated", if file.allocated != 0 { Value::int(file.allocated) } else { Value::None }));
    let pairs = [
        ("fn_atime", file.atime, file.fn_atime),
        ("fn_btime", file.btime, file.fn_btime),
        ("fn_ctime", file.ctime, file.fn_ctime),
        ("fn_mtime", file.mtime, file.fn_mtime),
    ];
    for (name, si, fn_time) in pairs {
        if fn_time.is_some() && fn_time != si {
            meta.push((name, iso(fn_time)));
        }
    }
    meta
}

/// `_pack` for a file: the date is not set when the file has the variable `mtime`.
fn pack<'a>(
    args: &Args,
    path: String,
    date: Option<String>,
    meta: Vec<(&'static str, Value)>,
    data: impl FnMut() -> Result<Vec<u8>> + 'a,
) -> VhdResult<Item<'a>> {
    let dated = !meta.iter().any(|(name, _)| *name == "mtime");
    let mut item = Item::lazy(path, data);
    for (name, value) in meta {
        item.set(name, value);
    }
    if let (true, Some(date)) = (dated, date) {
        // In the reference, a name of the date variable that cannot be decoded fails here,
        // while the files of the volume are listed.
        let variable = archive::date_variable(args).map_err(|error| VhdError::Value(error.to_string()))?;
        item.set(variable, Value::Str(date));
    }
    Ok(item)
}

impl PathExtractor for XtVhd {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let recover = args.flag("recover");
        let level = args.count("meta");
        let input: &'a [u8] = &data.data;
        let disk = Rc::new(VirtualDisk::new(input)?);
        for warning in disk.warnings() {
            args.log_warn(warning);
        }
        let parts = partitions(&*disk)?;
        let names = names(&parts);
        let mut volumes: Vec<(&Partition, View<'a>, Volume<'a>)> = Vec::new();
        let mut images: Vec<(&Partition, View<'a>)> = Vec::new();
        for part in &parts {
            let view = VolumeView::new(disk.clone(), part);
            if let Some(fs) = volume(args, part, &view)? {
                volumes.push((part, view, fs));
            } else if disk.allocated(part.offset, part.size)? {
                images.push((part, view));
            } else {
                args.log_info(format!("partition {}: no data stored, skipped", part.index));
            }
        }
        let multiple = volumes.len() > 1;
        for (part, view, fs) in volumes {
            let prefix = if multiple { format!("{}/", name_of(&names, part.index)) } else { String::new() };
            let (result, warnings) = match fs {
                Volume::Fat(mut fat) => {
                    let mut files = Vec::new();
                    let mut result = fat.files(recover, &mut files);
                    let warnings = fat.warnings.clone();
                    let fat = Rc::new(fat);
                    for file in files {
                        if file.is_dir {
                            continue;
                        }
                        let path = format!("{}{}", prefix, file.path);
                        let date = file.date.map(|d| d.isoformat());
                        let meta = fat_metadata(&file, recover, level);
                        let fat = fat.clone();
                        match pack(args, path, date, meta, move || Ok(fat.extract(&file)?)) {
                            Ok(item) => items.push(item),
                            Err(error) => {
                                result = Err(error);
                                break;
                            }
                        }
                    }
                    (result, warnings)
                }
                Volume::Ntfs(ntfs) => {
                    let mut result = Ok(());
                    let warnings = ntfs.warnings.clone();
                    let files = ntfs.files(recover);
                    let ntfs = Rc::new(ntfs);
                    for file in files {
                        if file.is_dir {
                            continue;
                        }
                        let path = format!("{}{}", prefix, file.path);
                        let date = file.date.map(|d| d.isoformat());
                        let meta = ntfs_metadata(&file, recover, level);
                        let ntfs = ntfs.clone();
                        let record = file.record;
                        match pack(args, path, date, meta, move || Ok(ntfs.extract(record)?)) {
                            Ok(item) => items.push(item),
                            Err(error) => {
                                result = Err(error);
                                break;
                            }
                        }
                    }
                    (result, warnings)
                }
            };
            if let Err(error) = result {
                if !tolerated(args, part, &error) {
                    return Err(error.into());
                }
                images.push((part, view));
            }
            for warning in warnings {
                args.log_warn(format!("partition {}: {}", part.index, warning));
            }
        }
        for (part, view) in images {
            let name = if part.whole_disk { "disk" } else { name_of(&names, part.index) };
            let size = part.size;
            if size <= input.len() as i128 {
                items.push(Item::lazy(format!("{}.img", name), move || Ok(view.read(0, size)?)));
                continue;
            }
            args.log_info(format!("partition {} exceeds the input, extracting stored blocks", part.index));
            let width = format!("{:#x}", size).len();
            let mut ranges = Vec::new();
            view.stored(0, size, &mut |start, end| {
                ranges.push((start, end));
                true
            })?;
            let view = Rc::new(view);
            for (start, end) in ranges {
                let view = view.clone();
                let item = Item::lazy(format!("{}.img/{:#0w$x}", name, start, w = width), move || {
                    Ok(view.read(start, end - start)?)
                })
                .with("start", Value::int(start))
                .with("end", Value::int(end));
                items.push(item);
            }
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(is_vhd(data) || is_vhdx(data))
    }
}
