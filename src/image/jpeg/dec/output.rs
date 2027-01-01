//! Master control, output pass, block smoothing, upsampling and color conversion
//! (`jdmaster.c`, `jdapistd.c`, `jdcoefct.c`, `jdmainct.c`, `jdsample.c`, `jdcolor.c`).

use super::super::idct::idct_islow;
use super::{ColorSpace, Decoder, Fail, OutMode, R};

const SAVED_COEFS: usize = 10;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Up {
    Full,
    H2V1Fancy,
    H2V1,
    H1V2Fancy,
    H2V2Fancy,
    H2V2,
    Int(usize, usize),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Conv {
    Gray,
    YccRgbx,
    RgbRgbx,
    GrayRgbx,
    CmykNull,
    YcckCmyk,
}

impl<'a> Decoder<'a> {
    /// `jpeg_start_decompress` up to (and for multi-scan files including) reading all input.
    pub fn start_decompress(&mut self, out: OutMode) -> R<(Vec<Up2>, Conv2)> {
        // jpeg_calc_output_dimensions: nothing to do at scale 1/1.
        // jinit_color_deconverter
        let jcs = self.jpeg_color_space;
        let nc = self.num_components;
        match jcs {
            ColorSpace::Grayscale if nc != 1 => return Err(Fail::Broken),
            ColorSpace::Rgb | ColorSpace::YCbCr if nc != 3 => return Err(Fail::Broken),
            ColorSpace::Cmyk | ColorSpace::Ycck if nc != 4 => return Err(Fail::Broken),
            _ => {}
        }
        if self.lossless && self.data_precision > 8 {
            // 9..16-bit lossless output: Pillow only opens 8-bit files (JpegImagePlugin.SOF)
            return Err(Fail::Unsupported);
        }
        let conv = match out {
            OutMode::L => {
                if self.lossless && jcs != ColorSpace::Grayscale {
                    return Err(Fail::Broken);
                }
                match jcs {
                    ColorSpace::Grayscale | ColorSpace::YCbCr => Conv::Gray,
                    ColorSpace::Rgb => return Err(Fail::Unsupported), // rgb_gray_convert: unreachable from Pillow
                    _ => return Err(Fail::Broken),
                }
            }
            OutMode::Rgbx => {
                if self.lossless && jcs != ColorSpace::Rgb {
                    return Err(Fail::Broken);
                }
                match jcs {
                    ColorSpace::YCbCr => Conv::YccRgbx,
                    ColorSpace::Grayscale => Conv::GrayRgbx,
                    ColorSpace::Rgb => Conv::RgbRgbx,
                    _ => return Err(Fail::Broken),
                }
            }
            OutMode::CmykInverted => {
                if self.lossless && jcs != ColorSpace::Cmyk {
                    return Err(Fail::Broken);
                }
                match jcs {
                    ColorSpace::Ycck => Conv::YcckCmyk,
                    ColorSpace::Cmyk => Conv::CmykNull,
                    _ => return Err(Fail::Broken),
                }
            }
        };
        // jinit_upsampler
        let do_fancy = !self.lossless; // do_fancy_upsampling && min_DCT_scaled_size > 1
        let mut ups = Vec::with_capacity(nc);
        for c in &self.comps {
            let (hi, vi, ho, vo) = (c.h, c.v, self.max_h, self.max_v);
            let m = if hi == ho && vi == vo {
                Up::Full
            } else if hi * 2 == ho && vi == vo {
                if do_fancy && c.dw > 2 {
                    Up::H2V1Fancy
                } else {
                    Up::H2V1
                }
            } else if hi == ho && vi * 2 == vo && do_fancy {
                Up::H1V2Fancy
            } else if hi * 2 == ho && vi * 2 == vo {
                if do_fancy && c.dw > 2 {
                    Up::H2V2Fancy
                } else {
                    Up::H2V2
                }
            } else if ho % hi == 0 && vo % vi == 0 {
                Up::Int(ho / hi, vo / vi)
            } else {
                return Err(Fail::Broken); // JERR_FRACT_SAMPLE_NOTIMPL
            };
            ups.push(Up2(m));
        }
        if self.lossless {
            if self.arith {
                return Err(Fail::Broken); // JERR_ARITH_NOTIMPL
            }
            self.init_lossless()?;
        } else {
            // entropy decoder initialization
            if self.arith {
                self.entropy.fixed_bin = [113, 0, 0, 0];
            } else if !self.progressive {
                // std_huff_tables: fill in missing tables 0 and 1
                use super::*;
                if self.dc_huff[0].is_none() {
                    self.dc_huff[0] = Some(std_table(&STD_BITS_DC_LUM, &STD_VAL_DC));
                }
                if self.ac_huff[0].is_none() {
                    self.ac_huff[0] = Some(std_table(&STD_BITS_AC_LUM, &STD_VAL_AC_LUM));
                }
                if self.dc_huff[1].is_none() {
                    self.dc_huff[1] = Some(std_table(&STD_BITS_DC_CHR, &STD_VAL_DC));
                }
                if self.ac_huff[1].is_none() {
                    self.ac_huff[1] = Some(std_table(&STD_BITS_AC_CHR, &STD_VAL_AC_CHR));
                }
            }
            if self.progressive {
                self.coef_bits = vec![[-1i32; 64]; nc * 2];
            }
            self.coefs = self.comps.iter().map(|c| vec![[0i16; 64]; c.bw * c.bh]).collect();
        }
        self.last_good_imcu_row = 0;
        // start_input_pass for the first scan
        self.start_input_pass()?;
        if self.has_multiple_scans {
            self.consume_scan()?;
            while self.consume_markers()? {}
        }
        Ok((ups, Conv2(conv)))
    }

    /// The single-pass part of `jpeg_read_scanlines` (decoding the only scan).
    pub fn read_single_scan(&mut self) -> R<()> {
        if !self.has_multiple_scans {
            self.consume_scan()?;
        }
        Ok(())
    }

    /// `jpeg_finish_decompress`: read markers up to EOI.
    pub fn finish(&mut self) -> R<()> {
        while !self.eoi_reached {
            self.consume_markers()?;
        }
        Ok(())
    }

    fn dct_table(&self, ci: usize) -> [i16; 64] {
        let mut t = [0i16; 64];
        if let Some(q) = &self.comps[ci].qt {
            for i in 0..64 {
                t[i] = q[i] as i16;
            }
        }
        t
    }

    /// Whether `decompress_smooth_data` is used (`smoothing_ok`), with the latched coefficient
    /// bits.
    fn smoothing_latch(&self) -> Option<Vec<[i32; SAVED_COEFS]>> {
        if !self.has_multiple_scans || !self.progressive || self.coef_bits.is_empty() {
            return None;
        }
        let nc = self.num_components;
        let mut latch = vec![[0i32; SAVED_COEFS]; nc * 2];
        let mut useful = false;
        for ci in 0..nc {
            let q = self.comps[ci].qt?;
            for &p in &[0usize, 1, 8, 16, 9, 2, 3, 10, 17, 24] {
                if q[p] == 0 {
                    return None;
                }
            }
            let cb = &self.coef_bits[ci];
            let prev = &self.coef_bits[ci + nc];
            if cb[0] < 0 {
                return None;
            }
            latch[ci][0] = cb[0];
            for coefi in 1..SAVED_COEFS {
                latch[ci + nc][coefi] = if self.input_scan_number > 1 { prev[coefi] } else { -1 };
                latch[ci][coefi] = cb[coefi];
                if cb[coefi] != 0 {
                    useful = true;
                }
            }
        }
        if useful {
            Some(latch)
        } else {
            None
        }
    }

    /// Inverse DCT of all blocks into component planes (`decompress_onepass`,
    /// `decompress_data`, `decompress_smooth_data`).
    fn component_planes(&self) -> Vec<Vec<u8>> {
        let mut planes = Vec::with_capacity(self.num_components);
        let latch = self.smoothing_latch();
        for (ci, c) in self.comps.iter().enumerate() {
            let pw = c.wib * 8;
            let mut plane = vec![0u8; pw * c.hib * 8];
            let qt = self.dct_table(ci);
            let coefs = &self.coefs[ci];
            match &latch {
                None => {
                    for by in 0..c.hib {
                        for bx in 0..c.wib {
                            idct_islow(&coefs[by * c.bw + bx], &qt, &mut plane[by * 8 * pw + bx * 8..], pw);
                        }
                    }
                }
                Some(latch) => self.smooth_component(ci, latch, &qt, &mut plane, pw),
            }
            planes.push(plane);
        }
        planes
    }

    fn smooth_component(&self, ci: usize, latch: &[[i32; SAVED_COEFS]], qt: &[i16; 64], plane: &mut [u8], pw: usize) {
        let c = &self.comps[ci];
        let nc = self.num_components;
        let coefs = &self.coefs[ci];
        let total = self.total_imcu_rows;
        let last_imcu_row = total - 1;
        let q = c.qt.unwrap();
        let (q00, q01, q10, q20, q11, q02) =
            (q[0] as i64, q[1] as i64, q[8] as i64, q[16] as i64, q[9] as i64, q[2] as i64);
        let mut ws = [0i16; 64];
        for out_row in 0..total {
            let block_rows = if out_row < last_imcu_row {
                c.v
            } else {
                let b = c.hib % c.v;
                if b == 0 {
                    c.v
                } else {
                    b
                }
            };
            let coef_bits =
                if out_row > self.last_good_imcu_row { &latch[ci + nc] } else { &latch[ci] };
            let change_dc = (1..=9).all(|i| coef_bits[i] == -1);
            let (q03, q12, q21, q30) =
                if change_dc { (q[3] as i64, q[10] as i64, q[17] as i64, q[24] as i64) } else { (0, 0, 0, 0) };
            let image_block_rows = block_rows * total;
            let base_row = out_row * c.v; // first block row of this iMCU row in the array
            for block_row in 0..block_rows {
                let image_block_row = out_row * block_rows + block_row;
                let cur = base_row + block_row;
                let prev = if image_block_row > 0 { cur - 1 } else { cur };
                let prev_prev = if image_block_row > 1 { cur - 2 } else { prev };
                let next = if image_block_row + 1 < image_block_rows { cur + 1 } else { cur };
                let next_next = if image_block_row + 2 < image_block_rows { cur + 2 } else { next };
                let dc = |row: usize, col: usize| coefs[row * c.bw + col][0] as i64;
                let (mut dc01, mut dc02, mut dc03, mut dc04, mut dc05) =
                    (dc(prev_prev, 0), dc(prev_prev, 0), dc(prev_prev, 0), dc(prev_prev, 0), dc(prev_prev, 0));
                let (mut dc06, mut dc07, mut dc08, mut dc09, mut dc10) =
                    (dc(prev, 0), dc(prev, 0), dc(prev, 0), dc(prev, 0), dc(prev, 0));
                let (mut dc11, mut dc12, mut dc13, mut dc14, mut dc15) =
                    (dc(cur, 0), dc(cur, 0), dc(cur, 0), dc(cur, 0), dc(cur, 0));
                let (mut dc16, mut dc17, mut dc18, mut dc19, mut dc20) =
                    (dc(next, 0), dc(next, 0), dc(next, 0), dc(next, 0), dc(next, 0));
                let (mut dc21, mut dc22, mut dc23, mut dc24, mut dc25) =
                    (dc(next_next, 0), dc(next_next, 0), dc(next_next, 0), dc(next_next, 0), dc(next_next, 0));
                let last_block_column = c.wib - 1;
                for block_num in 0..c.wib {
                    ws.copy_from_slice(&coefs[cur * c.bw + block_num]);
                    if block_num == 0 && block_num < last_block_column {
                        dc04 = dc(prev_prev, block_num + 1);
                        dc05 = dc04;
                        dc09 = dc(prev, block_num + 1);
                        dc10 = dc09;
                        dc14 = dc(cur, block_num + 1);
                        dc15 = dc14;
                        dc19 = dc(next, block_num + 1);
                        dc20 = dc19;
                        dc24 = dc(next_next, block_num + 1);
                        dc25 = dc24;
                    }
                    if block_num + 1 < last_block_column {
                        dc05 = dc(prev_prev, block_num + 2);
                        dc10 = dc(prev, block_num + 2);
                        dc15 = dc(cur, block_num + 2);
                        dc20 = dc(next, block_num + 2);
                        dc25 = dc(next_next, block_num + 2);
                    }
                    // JLONG is 32 bits on Windows: all of this wraps modulo 2^32
                    let pred = |num: i64, qv: i64, al: i32| -> i16 {
                        let num = num as i32;
                        let (q7, q8) = ((qv << 7) as i32, (qv << 8) as i32);
                        let mut p;
                        if num >= 0 {
                            p = q7.wrapping_add(num).wrapping_div(q8);
                            if al > 0 && p >= (1 << al) {
                                p = (1 << al) - 1;
                            }
                        } else {
                            p = q7.wrapping_sub(num).wrapping_div(q8);
                            if al > 0 && p >= (1 << al) {
                                p = (1 << al) - 1;
                            }
                            p = -p;
                        }
                        p as i16
                    };
                    let al = coef_bits[1];
                    if al != 0 && ws[1] == 0 {
                        let num = q00
                            * if change_dc {
                                -dc01 - dc02 + dc04 + dc05 - 3 * dc06 + 13 * dc07 - 13 * dc09 + 3 * dc10 - 3 * dc11
                                    + 38 * dc12
                                    - 38 * dc14
                                    + 3 * dc15
                                    - 3 * dc16
                                    + 13 * dc17
                                    - 13 * dc19
                                    + 3 * dc20
                                    - dc21
                                    - dc22
                                    + dc24
                                    + dc25
                            } else {
                                -7 * dc11 + 50 * dc12 - 50 * dc14 + 7 * dc15
                            };
                        ws[1] = pred(num, q01, al);
                    }
                    let al = coef_bits[2];
                    if al != 0 && ws[8] == 0 {
                        let num = q00
                            * if change_dc {
                                -dc01 - 3 * dc02 - 3 * dc03 - 3 * dc04 - dc05 - dc06 + 13 * dc07 + 38 * dc08 + 13 * dc09
                                    - dc10
                                    + dc16
                                    - 13 * dc17
                                    - 38 * dc18
                                    - 13 * dc19
                                    + dc20
                                    + dc21
                                    + 3 * dc22
                                    + 3 * dc23
                                    + 3 * dc24
                                    + dc25
                            } else {
                                -7 * dc03 + 50 * dc08 - 50 * dc18 + 7 * dc23
                            };
                        ws[8] = pred(num, q10, al);
                    }
                    let al = coef_bits[3];
                    if al != 0 && ws[16] == 0 {
                        let num = q00
                            * if change_dc {
                                dc03 + 2 * dc07 + 7 * dc08 + 2 * dc09 - 5 * dc12 - 14 * dc13 - 5 * dc14
                                    + 2 * dc17
                                    + 7 * dc18
                                    + 2 * dc19
                                    + dc23
                            } else {
                                -dc03 + 13 * dc08 - 24 * dc13 + 13 * dc18 - dc23
                            };
                        ws[16] = pred(num, q20, al);
                    }
                    let al = coef_bits[4];
                    if al != 0 && ws[9] == 0 {
                        let num = q00
                            * if change_dc {
                                -dc01 + dc05 + 9 * dc07 - 9 * dc09 - 9 * dc17 + 9 * dc19 + dc21 - dc25
                            } else {
                                dc10 + dc16 - 10 * dc17 + 10 * dc19 - dc02 - dc20 + dc22 - dc24 + dc04 - dc06
                                    + 10 * dc07
                                    - 10 * dc09
                            };
                        ws[9] = pred(num, q11, al);
                    }
                    let al = coef_bits[5];
                    if al != 0 && ws[2] == 0 {
                        let num = q00
                            * if change_dc {
                                2 * dc07 - 5 * dc08 + 2 * dc09 + dc11 + 7 * dc12 - 14 * dc13 + 7 * dc14 + dc15
                                    + 2 * dc17
                                    - 5 * dc18
                                    + 2 * dc19
                            } else {
                                -dc11 + 13 * dc12 - 24 * dc13 + 13 * dc14 - dc15
                            };
                        ws[2] = pred(num, q02, al);
                    }
                    if change_dc {
                        let al = coef_bits[6];
                        if al != 0 && ws[3] == 0 {
                            let num = q00 * (dc07 - dc09 + 2 * dc12 - 2 * dc14 + dc17 - dc19);
                            ws[3] = pred(num, q03, al);
                        }
                        let al = coef_bits[7];
                        if al != 0 && ws[10] == 0 {
                            let num = q00 * (dc07 - 3 * dc08 + dc09 - dc17 + 3 * dc18 - dc19);
                            ws[10] = pred(num, q12, al);
                        }
                        let al = coef_bits[8];
                        if al != 0 && ws[17] == 0 {
                            let num = q00 * (dc07 - dc09 - 3 * dc12 + 3 * dc14 + dc17 - dc19);
                            ws[17] = pred(num, q21, al);
                        }
                        let al = coef_bits[9];
                        if al != 0 && ws[24] == 0 {
                            let num = q00 * (dc07 + 2 * dc08 + dc09 - dc17 - 2 * dc18 - dc19);
                            ws[24] = pred(num, q30, al);
                        }
                        let num = q00
                            * (-2 * dc01 - 6 * dc02 - 8 * dc03 - 6 * dc04 - 2 * dc05 - 6 * dc06 + 6 * dc07 + 42 * dc08
                                + 6 * dc09
                                - 6 * dc10
                                - 8 * dc11
                                + 42 * dc12
                                + 152 * dc13
                                + 42 * dc14
                                - 8 * dc15
                                - 6 * dc16
                                + 6 * dc17
                                + 42 * dc18
                                + 6 * dc19
                                - 6 * dc20
                                - 2 * dc21
                                - 6 * dc22
                                - 8 * dc23
                                - 6 * dc24
                                - 2 * dc25);
                        let num = num as i32;
                        let (q7, q8) = ((q00 << 7) as i32, (q00 << 8) as i32);
                        let p = if num >= 0 {
                            q7.wrapping_add(num).wrapping_div(q8)
                        } else {
                            q7.wrapping_sub(num).wrapping_div(q8).wrapping_neg()
                        };
                        ws[0] = p as i16;
                    }
                    let y0 = cur * 8;
                    idct_islow(&ws, qt, &mut plane[y0 * pw + block_num * 8..], pw);
                    dc01 = dc02;
                    dc02 = dc03;
                    dc03 = dc04;
                    dc04 = dc05;
                    dc06 = dc07;
                    dc07 = dc08;
                    dc08 = dc09;
                    dc09 = dc10;
                    dc11 = dc12;
                    dc12 = dc13;
                    dc13 = dc14;
                    dc14 = dc15;
                    dc16 = dc17;
                    dc17 = dc18;
                    dc18 = dc19;
                    dc19 = dc20;
                    dc21 = dc22;
                    dc22 = dc23;
                    dc23 = dc24;
                    dc24 = dc25;
                }
            }
        }
    }

    /// Produce the pixels as Pillow stores them after the unpacker (`L`, `RGB` with byte 3 =
    /// 255, `CMYK` inverted back from Adobe polarity).
    pub fn output(&mut self, ups: &[Up2], conv: Conv2) -> Vec<u8> {
        let planes = if self.lossless { self.lossless_planes() } else { self.component_planes() };
        let (w, h) = (self.image_width, self.image_height);
        let nc = self.num_components;
        // upsample every component to full size
        let mut full: Vec<Vec<u8>> = Vec::with_capacity(nc);
        let du = if self.lossless { 1 } else { 8 };
        for ci in 0..nc {
            let c = &self.comps[ci];
            let pw = c.wib * du;
            let plane = &planes[ci];
            let dh = c.dh;
            let dw = c.dw;
            let mut out = vec![0u8; w * h];
            let row = |r: usize| &plane[r * pw..r * pw + pw];
            match ups[ci].0 {
                Up::Full => {
                    for y in 0..h {
                        out[y * w..y * w + w].copy_from_slice(&row(y)[..w]);
                    }
                }
                Up::H2V1 => {
                    for y in 0..h {
                        let src = row(y);
                        for x in 0..w {
                            out[y * w + x] = src[x / 2];
                        }
                    }
                }
                Up::H2V2 => {
                    for y in 0..h {
                        let src = row(y / 2);
                        for x in 0..w {
                            out[y * w + x] = src[x / 2];
                        }
                    }
                }
                Up::Int(he, ve) => {
                    for y in 0..h {
                        let src = row(y / ve);
                        for x in 0..w {
                            out[y * w + x] = src[x / he];
                        }
                    }
                }
                Up::H2V1Fancy => {
                    let mut buf = vec![0u8; 2 * dw];
                    for y in 0..h {
                        let src = row(y);
                        h2v1_fancy(src, dw, &mut buf);
                        out[y * w..y * w + w].copy_from_slice(&buf[..w]);
                    }
                }
                Up::H1V2Fancy => {
                    for y in 0..h {
                        let r = y / 2;
                        let (other, bias) = if y % 2 == 0 {
                            (if r == 0 { 0 } else { r - 1 }, 1)
                        } else {
                            (if r + 1 >= dh { dh - 1 } else { r + 1 }, 2)
                        };
                        let in0 = row(r);
                        let in1 = row(other);
                        for x in 0..dw.min(w) {
                            out[y * w + x] = ((in0[x] as i32 * 3 + in1[x] as i32 + bias) >> 2) as u8;
                        }
                    }
                }
                Up::H2V2Fancy => {
                    let mut buf = vec![0u8; 2 * dw];
                    for y in 0..h {
                        let r = y / 2;
                        let other =
                            if y % 2 == 0 { if r == 0 { 0 } else { r - 1 } } else if r + 1 >= dh { dh - 1 } else { r + 1 };
                        h2v2_fancy(row(r), row(other), dw, &mut buf);
                        out[y * w..y * w + w].copy_from_slice(&buf[..w]);
                    }
                }
            }
            full.push(out);
        }
        let n = w * h;
        match conv.0 {
            Conv::Gray => full.swap_remove(0),
            Conv::GrayRgbx => {
                let mut px = vec![0u8; n * 4];
                for i in 0..n {
                    let g = full[0][i];
                    px[i * 4..i * 4 + 4].copy_from_slice(&[g, g, g, 255]);
                }
                px
            }
            Conv::RgbRgbx => {
                let mut px = vec![0u8; n * 4];
                for i in 0..n {
                    px[i * 4..i * 4 + 4].copy_from_slice(&[full[0][i], full[1][i], full[2][i], 255]);
                }
                px
            }
            Conv::YccRgbx => {
                let t = YccTables::new();
                let mut px = vec![0u8; n * 4];
                for i in 0..n {
                    let (y, cb, cr) = (full[0][i] as i32, full[1][i] as usize, full[2][i] as usize);
                    px[i * 4] = clamp(y + t.cr_r[cr]);
                    px[i * 4 + 1] = clamp(y + ((t.cb_g[cb] + t.cr_g[cr]) >> 16) as i32);
                    px[i * 4 + 2] = clamp(y + t.cb_b[cb]);
                    px[i * 4 + 3] = 255;
                }
                px
            }
            Conv::CmykNull => {
                let mut px = vec![0u8; n * 4];
                for i in 0..n {
                    for k in 0..4 {
                        px[i * 4 + k] = 255 - full[k][i];
                    }
                }
                px
            }
            Conv::YcckCmyk => {
                let t = YccTables::new();
                let mut px = vec![0u8; n * 4];
                for i in 0..n {
                    let (y, cb, cr) = (full[0][i] as i32, full[1][i] as usize, full[2][i] as usize);
                    let r = clamp(255 - (y + t.cr_r[cr]));
                    let g = clamp(255 - (y + ((t.cb_g[cb] + t.cr_g[cr]) >> 16) as i32));
                    let b = clamp(255 - (y + t.cb_b[cb]));
                    px[i * 4] = 255 - r;
                    px[i * 4 + 1] = 255 - g;
                    px[i * 4 + 2] = 255 - b;
                    px[i * 4 + 3] = 255 - full[3][i];
                }
                px
            }
        }
    }
}

/// Upsampling method of a component (opaque outside this module).
#[derive(Clone, Copy)]
pub struct Up2(Up);

/// Color conversion (opaque outside this module).
#[derive(Clone, Copy)]
pub struct Conv2(Conv);

fn clamp(v: i32) -> u8 {
    v.clamp(0, 255) as u8
}

struct YccTables {
    cr_r: [i32; 256],
    cb_b: [i32; 256],
    cr_g: [i64; 256],
    cb_g: [i64; 256],
}

impl YccTables {
    fn new() -> Self {
        fn fix(x: f64) -> i64 {
            (x * 65536.0 + 0.5) as i64
        }
        let mut t = YccTables { cr_r: [0; 256], cb_b: [0; 256], cr_g: [0; 256], cb_g: [0; 256] };
        for i in 0..256usize {
            let x = i as i64 - 128;
            t.cr_r[i] = ((fix(1.40200) * x + 32768) >> 16) as i32;
            t.cb_b[i] = ((fix(1.77200) * x + 32768) >> 16) as i32;
            t.cr_g[i] = -fix(0.71414) * x;
            t.cb_g[i] = -fix(0.34414) * x + 32768;
        }
        t
    }
}

fn h2v1_fancy(inp: &[u8], dw: usize, out: &mut [u8]) {
    let i = |k: usize| inp[k] as i32;
    let mut o = 0;
    let v = i(0);
    out[o] = v as u8;
    out[o + 1] = ((v * 3 + i(1) + 2) >> 2) as u8;
    o += 2;
    for k in 1..dw - 1 {
        let v = i(k) * 3;
        out[o] = ((v + i(k - 1) + 1) >> 2) as u8;
        out[o + 1] = ((v + i(k + 1) + 2) >> 2) as u8;
        o += 2;
    }
    let v = i(dw - 1);
    out[o] = ((v * 3 + i(dw - 2) + 1) >> 2) as u8;
    out[o + 1] = v as u8;
}

fn h2v2_fancy(in0: &[u8], in1: &[u8], dw: usize, out: &mut [u8]) {
    let cs = |k: usize| in0[k] as i32 * 3 + in1[k] as i32;
    let mut this = cs(0);
    let next = cs(1);
    out[0] = ((this * 4 + 8) >> 4) as u8;
    out[1] = ((this * 3 + next + 7) >> 4) as u8;
    let mut last = this;
    this = next;
    let mut o = 2;
    for k in 2..dw {
        let next = cs(k);
        out[o] = ((this * 3 + last + 8) >> 4) as u8;
        out[o + 1] = ((this * 3 + next + 7) >> 4) as u8;
        o += 2;
        last = this;
        this = next;
    }
    out[o] = ((this * 3 + last + 8) >> 4) as u8;
    out[o + 1] = ((this * 4 + 7) >> 4) as u8;
}
