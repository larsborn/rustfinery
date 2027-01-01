//! The palette of a `P` image: a port of `ImagingPaletteInstance` (`libImaging/Palette.c`).

/// The colour mode of a palette.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaletteMode {
    Rgb,
    Rgba,
    Cmyk,
}

/// 256 entries of four bytes each; `size` is the number of defined entries.
#[derive(Clone, Debug, PartialEq)]
pub struct Palette {
    pub mode: PaletteMode,
    pub size: usize,
    pub colors: [u8; 1024],
}

impl Palette {
    /// `ImagingPaletteNew`: no entries, all alpha bytes 255.
    pub fn new(mode: PaletteMode) -> Palette {
        let mut colors = [0u8; 1024];
        for i in 0..256 {
            colors[i * 4 + 3] = 255;
        }
        Palette { mode, size: 0, colors }
    }

    /// `ImagingPaletteNewBrowser`: a 6x6x6 colour cube starting at index 10.
    pub fn new_browser() -> Palette {
        let mut palette = Palette::new(PaletteMode::Rgb);
        let mut i = 10;
        for b in (0..256).step_by(51) {
            for g in (0..256).step_by(51) {
                for r in (0..256).step_by(51) {
                    palette.colors[i * 4] = r as u8;
                    palette.colors[i * 4 + 1] = g as u8;
                    palette.colors[i * 4 + 2] = b as u8;
                    i += 1;
                }
            }
        }
        palette.size = i;
        palette
    }

    /// `putpalette(data, rawmode)` for the raw modes `RGB` (3 bytes per entry) and `RGBA`
    /// (4 bytes per entry), as `_imaging.putpalette` does it: entries are unpacked into a fresh
    /// palette of the given mode and `size` becomes the number of complete entries.
    pub fn from_raw(mode: PaletteMode, raw: &[u8], bytes_per_entry: usize) -> Palette {
        let mut palette = Palette::new(mode);
        let n = (raw.len() / bytes_per_entry).min(256);
        for i in 0..n {
            let e = &raw[i * bytes_per_entry..(i + 1) * bytes_per_entry];
            palette.colors[i * 4] = e[0];
            palette.colors[i * 4 + 1] = e[1];
            palette.colors[i * 4 + 2] = e[2];
            palette.colors[i * 4 + 3] = if bytes_per_entry >= 4 { e[3] } else { 255 };
        }
        palette.size = n;
        palette
    }

    pub fn entry(&self, index: usize) -> [u8; 4] {
        let i = index * 4;
        [self.colors[i], self.colors[i + 1], self.colors[i + 2], self.colors[i + 3]]
    }

    /// The palette as `image.getpalette()` returns it for raw mode `RGB` (only defined entries).
    pub fn rgb_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.size * 3);
        for i in 0..self.size {
            out.extend_from_slice(&self.colors[i * 4..i * 4 + 3]);
        }
        out
    }
}

/// The colour cache of `Palette.c` (`ImagingPaletteCachePrepare`, `ImagingPaletteCacheUpdate`):
/// nearest palette entries for 4x4x4 cells, filled box by box on demand.
pub struct PaletteCache {
    cache: Vec<u16>,
}

impl PaletteCache {
    pub fn new(_palette: &Palette) -> PaletteCache {
        PaletteCache { cache: vec![0x100; 64 * 64 * 64] }
    }

    fn slot(r: i32, g: i32, b: i32) -> usize {
        ((r >> 2) + (g >> 2) * 64 + (b >> 2) * 64 * 64) as usize
    }

    /// The palette index for a colour.
    pub fn lookup(&mut self, palette: &Palette, r: u8, g: u8, b: u8) -> u8 {
        let s = Self::slot(r as i32, g as i32, b as i32);
        if self.cache[s] == 0x100 {
            self.update(palette, r as i32, g as i32, b as i32);
        }
        self.cache[s] as u8
    }

    fn update(&mut self, palette: &Palette, r: i32, g: i32, b: i32) {
        const BOX: usize = 8;
        let dist = |a: i32, b: i32| ((a - b) * (a - b)) as u32;
        let (r0, g0, b0) = (r & 0xe0, g & 0xe0, b & 0xe0);
        let (r1, g1, b1) = (r0 + 0x1f, g0 + 0x1f, b0 + 0x1f);
        let (rc, gc, bc) = ((r0 + r1) / 2, (g0 + g1) / 2, (b0 + b1) / 2);
        let mut dmin = [0u32; 256];
        let mut dmax = u32::MAX;
        for i in 0..palette.size {
            let pr = palette.colors[i * 4] as i32;
            let pg = palette.colors[i * 4 + 1] as i32;
            let pb = palette.colors[i * 4 + 2] as i32;
            let mut tmin = if pr < r0 { dist(pr, r0) } else if pr > r1 { dist(pr, r1) } else { 0 };
            let mut tmax = if pr <= rc { dist(pr, r1) } else { dist(pr, r0) };
            tmin += if pg < g0 { dist(pg, g0) } else if pg > g1 { dist(pg, g1) } else { 0 };
            tmax += if pg <= gc { dist(pg, g1) } else { dist(pg, g0) };
            tmin += if pb < b0 { dist(pb, b0) } else if pb > b1 { dist(pb, b1) } else { 0 };
            tmax += if pb <= bc { dist(pb, b1) } else { dist(pb, b0) };
            dmin[i] = tmin;
            if tmax < dmax {
                dmax = tmax;
            }
        }
        let mut d = [u32::MAX; BOX * BOX * BOX];
        let mut c = [0u8; BOX * BOX * BOX];
        const STEP: i32 = 4;
        for i in 0..palette.size {
            if dmin[i] > dmax {
                continue;
            }
            let mut ri = r0 - palette.colors[i * 4] as i32;
            let mut gi = g0 - palette.colors[i * 4 + 1] as i32;
            let mut bi = b0 - palette.colors[i * 4 + 2] as i32;
            let mut rd = ri * ri + gi * gi + bi * bi;
            ri = ri * (2 * STEP) + STEP * STEP;
            gi = gi * (2 * STEP) + STEP * STEP;
            bi = bi * (2 * STEP) + STEP * STEP;
            let mut rx = ri;
            let mut j = 0;
            for _ in 0..BOX {
                let mut gd = rd;
                let mut gx = gi;
                for _ in 0..BOX {
                    let mut bd = gd;
                    let mut bx = bi;
                    for _ in 0..BOX {
                        if (bd as u32) < d[j] {
                            d[j] = bd as u32;
                            c[j] = i as u8;
                        }
                        bd += bx;
                        bx += 2 * STEP * STEP;
                        j += 1;
                    }
                    gd += gx;
                    gx += 2 * STEP * STEP;
                }
                rd += rx;
                rx += 2 * STEP * STEP;
            }
        }
        let mut j = 0;
        let mut rr = r0;
        while rr < r1 {
            let mut gg = g0;
            while gg < g1 {
                let mut bb = b0;
                while bb < b1 {
                    self.cache[Self::slot(rr, gg, bb)] = c[j] as u16;
                    j += 1;
                    bb += 4;
                }
                gg += 4;
            }
            rr += 4;
        }
    }
}
