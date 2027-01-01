//! The lossy WebP encoder of libwebp 1.6.0 (`WebPEncode` with `config.lossless = 0`), ported
//! from the C code so that the output is byte for byte what libwebp writes.

mod alpha;
mod bitwriter;
mod csp;
mod dsp;
#[allow(non_upper_case_globals)]
mod tables;
mod vp8;

/// The fields of `WebPConfig` that the lossy path reads, with the defaults of `WebPConfigInit`.
#[derive(Clone, Debug)]
pub struct Config {
    pub quality: f32,
    pub method: i32,
    pub sns_strength: i32,
    pub filter_strength: i32,
    pub filter_sharpness: i32,
    pub filter_type: i32,
    pub partitions: i32,
    pub segments: i32,
    pub pass: i32,
    pub qmin: i32,
    pub qmax: i32,
    pub autofilter: i32,
    pub partition_limit: i32,
    pub alpha_compression: i32,
    pub alpha_filtering: i32,
    pub alpha_quality: i32,
    pub exact: bool,
    pub emulate_jpeg_size: bool,
    pub low_memory: bool,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            quality: 75.0,
            method: 4,
            sns_strength: 50,
            filter_strength: 60,
            filter_sharpness: 0,
            filter_type: 1,
            partitions: 0,
            segments: 4,
            pass: 1,
            qmin: 0,
            qmax: 100,
            autofilter: 0,
            partition_limit: 0,
            alpha_compression: 1,
            alpha_filtering: 1,
            alpha_quality: 100,
            exact: false,
            emulate_jpeg_size: false,
            low_memory: false,
        }
    }
}

impl Config {
    /// `WebPValidateConfig` for the fields above.
    pub fn validate(&self) -> bool {
        (0.0..=100.0).contains(&self.quality)
            && (0..=6).contains(&self.method)
            && (1..=4).contains(&self.segments)
            && (0..=100).contains(&self.sns_strength)
            && (0..=100).contains(&self.filter_strength)
            && (0..=7).contains(&self.filter_sharpness)
            && (0..=1).contains(&self.filter_type)
            && (0..=1).contains(&self.autofilter)
            && (1..=10).contains(&self.pass)
            && (0..=100).contains(&self.qmin)
            && (0..=100).contains(&self.qmax)
            && self.qmin <= self.qmax
            && (0..=3).contains(&self.partitions)
            && (0..=100).contains(&self.partition_limit)
            && (0..=100).contains(&self.alpha_quality)
            && (0..=1).contains(&self.alpha_compression)
            && (0..=2).contains(&self.alpha_filtering)
    }
}

fn put_le32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_le24(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes()[..3]);
}

/// `WebPEncode` for the lossy path with an ARGB picture (`0xAARRGGBB` per pixel, stride equal
/// to the width): the complete RIFF file as the writer receives it.
pub fn encode_lossy(config: &Config, argb: &[u32], width: usize, height: usize) -> Result<Vec<u8>, String> {
    if !config.validate() {
        return Err("invalid configuration".into());
    }
    if width == 0 || height == 0 || width > 16383 || height > 16383 {
        return Err("bad dimension".into());
    }
    if config.autofilter != 0 || config.pass != 1 || config.emulate_jpeg_size {
        // the paths that are not ported (the configuration of Pillow never takes them)
        return Err("unsupported encoder configuration".into());
    }
    let mut pic = csp::argb_to_yuva(argb, width, height);
    if !config.exact {
        csp::cleanup_transparent_area(&mut pic);
    }
    let alpha_data = match &pic.a {
        Some(a) => Some(alpha::encode_alpha(a, width, height, config.alpha_quality, config.alpha_compression, config.alpha_filtering, config.method)?),
        None => None,
    };
    let out = vp8::encode_vp8(config, &pic);
    // VP8EncWrite
    let size0 = out.part0.len();
    let num_parts = out.parts.len();
    let mut vp8_size = 10 + size0 + 3 * (num_parts - 1);
    for p in &out.parts {
        vp8_size += p.len();
    }
    let pad = vp8_size & 1;
    vp8_size += pad;
    let mut riff_size = 4 + 8 + vp8_size;
    if let Some(a) = &alpha_data {
        riff_size += 8 + 10;
        riff_size += 8 + a.len() + (a.len() & 1);
    }
    if riff_size > 0xfffffffe {
        return Err("file too big".into());
    }
    if size0 as u64 >= 1 << 19 {
        return Err("partition #0 is too big".into());
    }
    let mut w = Vec::with_capacity(riff_size + 8);
    w.extend_from_slice(b"RIFF");
    put_le32(&mut w, riff_size as u32);
    w.extend_from_slice(b"WEBP");
    if let Some(a) = &alpha_data {
        w.extend_from_slice(b"VP8X");
        put_le32(&mut w, 10);
        put_le32(&mut w, 0x10);
        put_le24(&mut w, (width - 1) as u32);
        put_le24(&mut w, (height - 1) as u32);
        w.extend_from_slice(b"ALPH");
        put_le32(&mut w, a.len() as u32);
        w.extend_from_slice(a);
        if a.len() & 1 != 0 {
            w.push(0);
        }
    }
    w.extend_from_slice(b"VP8 ");
    put_le32(&mut w, vp8_size as u32);
    let bits: u32 = ((out.profile as u32) << 1) | (1 << 4) | ((size0 as u32) << 5);
    w.extend_from_slice(&bits.to_le_bytes()[..3]);
    w.extend_from_slice(&[0x9d, 0x01, 0x2a]);
    w.extend_from_slice(&(width as u16).to_le_bytes());
    w.extend_from_slice(&(height as u16).to_le_bytes());
    w.extend_from_slice(&out.part0);
    for p in &out.parts[..num_parts - 1] {
        let n = p.len();
        if n >= 1 << 24 {
            return Err("partition is too big".into());
        }
        w.extend_from_slice(&(n as u32).to_le_bytes()[..3]);
    }
    for p in &out.parts {
        w.extend_from_slice(p);
    }
    if pad != 0 {
        w.push(0);
    }
    Ok(w)
}
