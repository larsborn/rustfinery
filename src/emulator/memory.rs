//! The memory of the emulated machine: a set of mapped regions of 4 KiB pages, with the
//! mapping rules of unicorn's `uc_mem_map`.

use std::collections::{BTreeMap, HashMap};

pub const PAGE_SIZE: u64 = 0x1000;
pub const PAGE_MASK: u64 = !(PAGE_SIZE - 1);

/// Errors of the memory API, named after unicorn's error codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemError {
    /// `UC_ERR_ARG`: misaligned or empty mapping.
    Arg,
    /// `UC_ERR_MAP`: the mapping overlaps an existing one.
    Map,
    /// `UC_ERR_NOMEM`: the mapping is too large to allocate.
    NoMem,
    /// `UC_ERR_READ_UNMAPPED`
    ReadUnmapped,
    /// `UC_ERR_WRITE_UNMAPPED`
    WriteUnmapped,
}

/// The highest physical address plus one that unicorn's x86 target can map (52 address bits).
pub const PHYS_LIMIT: u64 = 1 << 52;

#[derive(Default, Clone)]
pub struct Memory {
    /// Mapped regions: start -> end (exclusive).
    regions: BTreeMap<u64, u64>,
    /// Page contents by page number.
    pages: HashMap<u64, Box<[u8; PAGE_SIZE as usize]>>,
    /// The last page looked up, as a small cache.
    last: std::cell::Cell<(u64, bool)>,
}

impl Memory {
    pub fn new() -> Memory {
        Memory::default()
    }

    /// `uc_mem_map(address, size, UC_PROT_ALL)`.
    pub fn map(&mut self, address: u64, size: u64) -> Result<(), MemError> {
        if size == 0 || address & !PAGE_MASK != 0 || size & !PAGE_MASK != 0 {
            return Err(MemError::Arg);
        }
        let Some(end) = address.checked_add(size) else {
            return Err(MemError::Arg);
        };
        if end > PHYS_LIMIT {
            // unicorn fails to create the memory region beyond the physical address space
            return Err(MemError::NoMem);
        }
        if self.overlaps(address, end) {
            return Err(MemError::Map);
        }
        self.regions.insert(address, end);
        self.last.set((u64::MAX, false));
        Ok(())
    }

    fn overlaps(&self, start: u64, end: u64) -> bool {
        if let Some((_, &e)) = self.regions.range(..end).next_back() {
            if e > start {
                return true;
            }
        }
        false
    }

    /// `uc_mem_unmap` for a whole range that must be mapped.
    pub fn unmap(&mut self, address: u64, size: u64) -> Result<(), MemError> {
        if size == 0 || address & !PAGE_MASK != 0 || size & !PAGE_MASK != 0 {
            return Err(MemError::Arg);
        }
        let end = address.checked_add(size).ok_or(MemError::Arg)?;
        let mut a = address;
        while a < end {
            if !self.is_mapped(a) {
                return Err(MemError::Arg);
            }
            a += PAGE_SIZE;
        }
        let affected: Vec<(u64, u64)> =
            self.regions.range(..end).filter(|(_, &e)| e > address).map(|(&s, &e)| (s, e)).collect();
        for (s, e) in affected {
            self.regions.remove(&s);
            if s < address {
                self.regions.insert(s, address);
            }
            if e > end {
                self.regions.insert(end, e);
            }
        }
        let mut a = address;
        while a < end {
            self.pages.remove(&(a >> 12));
            a += PAGE_SIZE;
        }
        self.last.set((u64::MAX, false));
        Ok(())
    }

    /// The mapped regions as `(begin, end_inclusive)`, like `uc_mem_regions`.
    pub fn regions(&self) -> Vec<(u64, u64)> {
        self.regions.iter().map(|(&s, &e)| (s, e - 1)).collect()
    }

    /// Whether the byte at the given address is mapped.
    pub fn is_mapped(&self, address: u64) -> bool {
        let page = address >> 12;
        let (lp, lm) = self.last.get();
        if lp == page {
            return lm;
        }
        let mapped = match self.regions.range(..=address).next_back() {
            Some((_, &e)) => address < e,
            None => false,
        };
        self.last.set((page, mapped));
        mapped
    }

    fn page(&self, address: u64) -> Option<&[u8; PAGE_SIZE as usize]> {
        self.pages.get(&(address >> 12)).map(|b| &**b)
    }

    fn page_mut(&mut self, address: u64) -> &mut [u8; PAGE_SIZE as usize] {
        self.pages.entry(address >> 12).or_insert_with(|| Box::new([0u8; PAGE_SIZE as usize]))
    }

    /// Read bytes without any checks for mapping; unmapped bytes read as zero.
    pub fn read_raw(&self, address: u64, buf: &mut [u8]) {
        let mut a = address;
        let mut k = 0;
        while k < buf.len() {
            let off = (a & !PAGE_MASK) as usize;
            let n = (PAGE_SIZE as usize - off).min(buf.len() - k);
            match self.page(a) {
                Some(p) => buf[k..k + n].copy_from_slice(&p[off..off + n]),
                None => buf[k..k + n].fill(0),
            }
            k += n;
            a = a.wrapping_add(n as u64);
        }
    }

    /// Write bytes without any checks for mapping.
    pub fn write_raw(&mut self, address: u64, data: &[u8]) {
        let mut a = address;
        let mut k = 0;
        while k < data.len() {
            let off = (a & !PAGE_MASK) as usize;
            let n = (PAGE_SIZE as usize - off).min(data.len() - k);
            self.page_mut(a)[off..off + n].copy_from_slice(&data[k..k + n]);
            k += n;
            a = a.wrapping_add(n as u64);
        }
    }

    /// Whether every byte of the range is mapped.
    pub fn range_mapped(&self, address: u64, size: u64) -> bool {
        if size == 0 {
            return true;
        }
        let Some(last) = address.checked_add(size - 1) else {
            return false;
        };
        let mut a = address & PAGE_MASK;
        loop {
            if !self.is_mapped(a.max(address)) {
                return false;
            }
            match a.checked_add(PAGE_SIZE) {
                Some(n) if n <= last => a = n,
                _ => return true,
            }
        }
    }

    /// `uc_mem_read`.
    pub fn read(&self, address: u64, size: usize) -> Result<Vec<u8>, MemError> {
        if !self.range_mapped(address, size as u64) {
            return Err(MemError::ReadUnmapped);
        }
        let mut buf = vec![0u8; size];
        self.read_raw(address, &mut buf);
        Ok(buf)
    }

    /// `uc_mem_write`.
    pub fn write(&mut self, address: u64, data: &[u8]) -> Result<(), MemError> {
        if !self.range_mapped(address, data.len() as u64) {
            return Err(MemError::WriteUnmapped);
        }
        self.write_raw(address, data);
        Ok(())
    }
}
