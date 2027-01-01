//! Port of `memory.py`: the emulated files and memory regions the system commands touch.
//! Nothing here touches the real file system or memory of the host.

use indexmap::IndexMap;

use super::pyops::{Raise, R};

const PAGE: i128 = 4096;

/// Regions larger than this raise the `MemoryError` that `bytearray(size)` raises in the
/// reference for an allocation the host cannot hold (see bugs/office-xlm.md).
pub const REGION_LIMIT: i128 = 1 << 40;

/// `XlmFile`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XlmFile {
    pub access: String,
    pub content: String,
}

/// `XlmRegion`: the bytes are stored up to the last one ever written; the rest is zero.
#[derive(Clone, Debug)]
pub struct XlmRegion {
    pub base: i128,
    pub size: i128,
    data: Vec<u8>,
}

impl XlmRegion {
    fn new(base: i128, size: i128) -> R<XlmRegion> {
        if size < 0 {
            return Err(Raise::new("ValueError", "negative count"));
        }
        if size > REGION_LIMIT {
            return Err(Raise::Error("MemoryError: ".into()));
        }
        Ok(XlmRegion { base, size, data: Vec::new() })
    }

    fn contains(&self, address: i128) -> bool {
        self.base <= address && address <= self.base + self.size
    }

    fn store(&mut self, offset: usize, chunk: &[u8]) {
        let end = offset + chunk.len();
        if self.data.len() < end {
            self.data.resize(end, 0);
        }
        self.data[offset..end].copy_from_slice(chunk);
    }

    fn load(&self, offset: usize, size: usize) -> Vec<u8> {
        let mut out = vec![0u8; size];
        if offset < self.data.len() {
            let end = (offset + size).min(self.data.len());
            out[..end - offset].copy_from_slice(&self.data[offset..end]);
        }
        out
    }

    /// The content without its zero tail, which with `size` determines the region.
    pub fn significant(&self) -> &[u8] {
        let mut end = self.data.len();
        while end > 0 && self.data[end - 1] == 0 {
            end -= 1;
        }
        &self.data[..end]
    }
}

/// `XlmFiles`.
#[derive(Clone, Debug, Default)]
pub struct XlmFiles {
    files: IndexMap<String, XlmFile>,
}

impl XlmFiles {
    pub fn opened(&self, name: &str) -> bool {
        self.files.contains_key(name)
    }

    pub fn open(&mut self, name: &str, access: &str) {
        self.files.entry(name.to_string()).or_insert_with(|| XlmFile { access: access.to_string(), content: String::new() });
    }

    pub fn close(&mut self, name: &str) {
        self.files.shift_remove(name);
    }

    pub fn first(&self) -> String {
        self.files.keys().next().cloned().unwrap_or_else(|| "default_filename".to_string())
    }

    /// The length of the content in code points.
    pub fn size(&self, name: &str) -> Option<usize> {
        self.files.get(name).map(|f| f.content.chars().count())
    }

    pub fn write(&mut self, name: &str, text: &str) -> bool {
        match self.files.get_mut(name) {
            Some(f) => {
                f.content.push_str(text);
                true
            }
            None => false,
        }
    }

    pub fn truncate(&mut self, name: &str, length: usize) {
        if let Some(f) = self.files.get_mut(name) {
            f.content = f.content.chars().take(length).collect();
        }
    }

    pub fn snapshot(&self) -> Vec<(String, String)> {
        let mut names: Vec<&String> = self.files.keys().collect();
        names.sort_by(|a, b| crate::scripts::base::pystr::compare(a, b));
        names.into_iter().map(|n| (n.clone(), self.files[n].content.clone())).collect()
    }

    pub fn get(&self, name: &str) -> Option<&XlmFile> {
        self.files.get(name)
    }
}

/// `XlmMemory`.
#[derive(Clone, Debug, Default)]
pub struct XlmMemory {
    regions: Vec<XlmRegion>,
}

impl XlmMemory {
    /// `allocate`.
    pub fn allocate(&mut self, base: i128, size: i128) -> R<i128> {
        let mut base = base;
        if self.regions.iter().any(|r| r.contains(base)) {
            base = self.regions.iter().map(|r| r.base + r.size).max().unwrap_or(0) + PAGE;
        }
        self.regions.push(XlmRegion::new(base, size)?);
        Ok(base)
    }

    pub fn release(&mut self) {
        self.regions.pop();
    }

    /// `write`.
    pub fn write(&mut self, base: i128, data: &[u8], size: i128) -> bool {
        if size < 0 {
            return false;
        }
        for region in self.regions.iter_mut() {
            if !region.contains(base) {
                continue;
            }
            if !region.contains(base + size) {
                return false;
            }
            let offset = (base - region.base) as usize;
            let n = (size as usize).min(data.len());
            region.store(offset, &data[..n]);
            return true;
        }
        false
    }

    /// `peek`.
    pub fn peek(&self, base: i128, size: i128) -> Option<Vec<u8>> {
        if size < 0 {
            return None;
        }
        for region in &self.regions {
            if !region.contains(base) {
                continue;
            }
            if !region.contains(base + size) {
                return None;
            }
            let offset = (base - region.base) as usize;
            return Some(region.load(offset, size as usize));
        }
        None
    }

    /// `restore`.
    pub fn restore(&mut self, base: i128, data: &[u8]) {
        for region in self.regions.iter_mut() {
            if region.contains(base) {
                let offset = (base - region.base) as usize;
                region.store(offset, data);
                return;
            }
        }
    }

    /// The regions sorted by base, as `snapshot` lists them.
    pub fn regions_sorted(&self) -> Vec<&XlmRegion> {
        let mut out: Vec<&XlmRegion> = self.regions.iter().collect();
        out.sort_by_key(|r| r.base);
        out
    }

    /// `snapshot()` spelled as base, length and hex content (for the vectors).
    pub fn snapshot_hex(&self) -> Vec<(i128, i128, String)> {
        self.regions_sorted()
            .into_iter()
            .map(|r| {
                let bytes = r.load(0, r.size.min(1 << 20) as usize);
                (r.base, r.size, bytes.iter().map(|b| format!("{:02x}", b)).collect())
            })
            .collect()
    }
}
