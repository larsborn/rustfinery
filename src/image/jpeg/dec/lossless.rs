//! Lossless JPEG (SOF3) decoding: `jdlossls.c`, `jdlhuff.c`, `jddiffct.c`.

use super::{make_derived, DerivedBox, Decoder, Fail, R};

#[derive(Default, Clone)]
pub struct State {
    /// `predict_undifference[ci] == jpeg_undifference_first_row`
    first_row: Vec<bool>,
    /// `undiff_buf[ci]`: `v_samp_factor` rows of `round_up(width_in_blocks, h)` samples.
    undiff: Vec<Vec<Vec<i32>>>,
    /// `diff_buf[ci]`
    diff: Vec<Vec<Vec<i32>>>,
    restart_rows_to_go: u32,
    /// Decoded samples per component (`width_in_blocks` x `round_up(height_in_blocks, v)`).
    planes: Vec<Vec<u8>>,
}

impl<'a> Decoder<'a> {
    pub(super) fn init_lossless(&mut self) -> R<()> {
        if self.data_precision > 8 || self.data_precision < 2 {
            return Err(Fail::Broken);
        }
        let mut st = State::default();
        for c in &self.comps {
            let w = c.bw; // round_up(width_in_blocks, h)
            st.first_row.push(true);
            st.undiff.push(vec![vec![0; w]; c.v]);
            st.diff.push(vec![vec![0; w]; c.v]);
            st.planes.push(vec![0u8; c.wib * c.bh]);
        }
        self.ll = st;
        Ok(())
    }

    /// `start_pass_lossless` (the `idct->start_pass` of lossless mode).
    fn lossless_reset_predictors(&mut self) -> R<()> {
        if self.ss < 1 || self.ss > 7 || self.se != 0 || self.ah != 0 || self.al >= self.data_precision {
            return Err(Fail::Broken);
        }
        for f in self.ll.first_row.iter_mut() {
            *f = true;
        }
        Ok(())
    }

    /// `start_pass_lhuff_decoder` followed by the difference controller's `start_input_pass`.
    pub(super) fn start_pass_lossless(&mut self) -> R<()> {
        for i in 0..self.comps_in_scan {
            let ci = self.cur_comp[i];
            let t = self.comps[ci].dc_tbl;
            if t >= 4 || self.dc_huff[t].is_none() {
                return Err(Fail::Broken);
            }
            let d = make_derived(self.dc_huff[t].as_ref(), true, true)?;
            self.entropy.dc_derived[t] = Some(std::rc::Rc::new(DerivedBox(d)));
        }
        self.entropy.bits_left = 0;
        self.entropy.get_buffer = 0;
        self.entropy.insufficient = false;
        self.kind = super::ScanKind::Lossless;
        // jddiffct.c start_input_pass
        self.lossless_reset_predictors()?;
        if self.restart_interval % self.mcus_per_row as u32 != 0 {
            return Err(Fail::Broken); // JERR_BAD_RESTART
        }
        self.ll.restart_rows_to_go = self.restart_interval / self.mcus_per_row as u32;
        Ok(())
    }

    fn lossless_process_restart(&mut self) -> R<()> {
        self.discarded_bytes += (self.entropy.bits_left / 8) as u32;
        self.entropy.bits_left = 0;
        self.read_restart_marker()?;
        if self.unread_marker == 0 {
            self.entropy.insufficient = false;
        }
        self.lossless_reset_predictors()?;
        self.ll.restart_rows_to_go = self.restart_interval / self.mcus_per_row as u32;
        Ok(())
    }

    /// `decode_mcus` for all MCUs of one MCU row.
    fn decode_mcus(&mut self, mcu_row: usize) -> R<()> {
        let n_mcu = self.mcus_per_row;
        // (component index, yoffset, MCU_width) per output pointer, and the pointer of each sample
        let mut ptr_info: Vec<(usize, usize, usize)> = Vec::new();
        let mut sample_ptr: Vec<usize> = Vec::new();
        let mut sample_tbl: Vec<usize> = Vec::new();
        let mut sampn = 0;
        while sampn < self.blocks_in_mcu {
            let ci = self.cur_comp[self.mcu_membership[sampn]];
            let c = &self.comps[ci];
            for yoffset in 0..c.mcu_h {
                let ptrn = ptr_info.len();
                ptr_info.push((ci, yoffset, c.mcu_w));
                for _ in 0..c.mcu_w {
                    sample_ptr.push(ptrn);
                    sample_tbl.push(c.dc_tbl);
                    sampn += 1;
                }
            }
        }
        let mut pos: Vec<usize> = vec![0; ptr_info.len()];
        if self.entropy.insufficient {
            for &(ci, yoffset, w) in &ptr_info {
                for v in self.ll.diff[ci][mcu_row + yoffset][..n_mcu * w].iter_mut() {
                    *v = 0;
                }
            }
            for f in self.ll.first_row.iter_mut() {
                *f = true;
            }
            return Ok(());
        }
        let mut br = self.load_br();
        for _ in 0..n_mcu {
            for s_i in 0..self.blocks_in_mcu {
                let tbl = self.entropy.dc_derived[sample_tbl[s_i]].clone().unwrap();
                let mut s = self.huff_decode(&mut br, &tbl.0)?;
                if s != 0 {
                    if s == 16 {
                        s = 32768;
                    } else {
                        self.check_bit_buffer(&mut br, s)?;
                        let r = Self::get_bits(&mut br, s);
                        s = super::huff_extend(r, s);
                    }
                }
                let p = sample_ptr[s_i];
                let (ci, yoffset, _) = ptr_info[p];
                self.ll.diff[ci][mcu_row + yoffset][pos[p]] = s;
                pos[p] += 1;
            }
            self.save_br(&br);
        }
        Ok(())
    }

    fn undifference(&mut self, ci: usize, row: usize, prev_row: usize, width: usize) -> R<()> {
        let first = self.ll.first_row[ci];
        let diff = self.ll.diff[ci][row][..width].to_vec();
        let prev = self.ll.undiff[ci][prev_row][..width].to_vec();
        let mut out = vec![0i32; width];
        if first {
            let mut ra = (diff[0] + (1 << (self.data_precision - self.al - 1))) & 0xffff;
            out[0] = ra;
            for x in 1..width {
                ra = (diff[x] + ra) & 0xffff;
                out[x] = ra;
            }
            if !(1..=7).contains(&self.ss) {
                return Err(Fail::Broken);
            }
            self.ll.first_row[ci] = false;
        } else {
            let mut rb = prev[0];
            let mut ra = (diff[0] + rb) & 0xffff;
            out[0] = ra;
            for x in 1..width {
                let rc = rb;
                rb = prev[x];
                let pred = match self.ss {
                    1 => ra,
                    2 => rb,
                    3 => rc,
                    4 => ra + rb - rc,
                    5 => ra + ((rb - rc) >> 1),
                    6 => rb + ((ra - rc) >> 1),
                    _ => (ra + rb) >> 1,
                };
                ra = (diff[x].wrapping_add(pred)) & 0xffff;
                out[x] = ra;
            }
        }
        self.ll.undiff[ci][row][..width].copy_from_slice(&out);
        Ok(())
    }

    /// `consume_data`/`decompress_data` of `jddiffct.c` for a whole scan.
    pub(super) fn consume_scan_lossless(&mut self) -> R<()> {
        for imcu_row in 0..self.total_imcu_rows {
            let last = imcu_row == self.total_imcu_rows - 1;
            let mcu_rows = if self.comps_in_scan > 1 {
                1
            } else {
                let c = &self.comps[self.cur_comp[0]];
                if !last {
                    c.v
                } else {
                    c.last_row_h
                }
            };
            for yoffset in 0..mcu_rows {
                if self.restart_interval != 0 && self.ll.restart_rows_to_go == 0 {
                    self.lossless_process_restart()?;
                }
                self.decode_mcus(yoffset)?;
                if self.restart_interval != 0 {
                    self.ll.restart_rows_to_go = self.ll.restart_rows_to_go.wrapping_sub(1);
                }
            }
            for i in 0..self.comps_in_scan {
                let ci = self.cur_comp[i];
                let (v, wib, last_row_h) = (self.comps[ci].v, self.comps[ci].wib, self.comps[ci].last_row_h);
                let rows = if last { last_row_h } else { v };
                let mut prev_row = v - 1;
                for row in 0..rows {
                    self.undifference(ci, row, prev_row, wib)?;
                    let al = self.al;
                    let y = imcu_row * v + row;
                    for x in 0..wib {
                        self.ll.planes[ci][y * wib + x] = (self.ll.undiff[ci][row][x] << al) as u8;
                    }
                    prev_row = row;
                }
            }
        }
        Ok(())
    }

    pub(super) fn lossless_planes(&self) -> Vec<Vec<u8>> {
        self.ll.planes.clone()
    }
}
