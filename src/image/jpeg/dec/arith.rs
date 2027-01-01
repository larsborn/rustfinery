//! Arithmetic entropy decoding (`jdarith.c`, `jaricom.c`).

use super::{Decoder, Fail, NATURAL_ORDER, R};

/// `jpeg_aritab` (`jaricom.c`): `(Qe << 16) | (Next_Index_MPS << 8) | (Switch_MPS << 7) |
/// Next_Index_LPS`.
const ARITAB: [u32; 114] = [
    0x5a1d0181, 0x2586020e, 0x11140310, 0x080b0412, 0x03d80514, 0x01da0617,
    0x00e50719, 0x006f081c, 0x0036091e, 0x001a0a21, 0x000d0b23, 0x00060c09,
    0x00030d0a, 0x00010d0c, 0x5a7f0f8f, 0x3f251024, 0x2cf21126, 0x207c1227,
    0x17b91328, 0x1182142a, 0x0cef152b, 0x09a1162d, 0x072f172e, 0x055c1830,
    0x04061931, 0x03031a33, 0x02401b34, 0x01b11c36, 0x01441d38, 0x00f51e39,
    0x00b71f3b, 0x008a203c, 0x0068213e, 0x004e223f, 0x003b2320, 0x002c0921,
    0x5ae125a5, 0x484c2640, 0x3a0d2741, 0x2ef12843, 0x261f2944, 0x1f332a45,
    0x19a82b46, 0x15182c48, 0x11772d49, 0x0e742e4a, 0x0bfb2f4b, 0x09f8304d,
    0x0861314e, 0x0706324f, 0x05cd3330, 0x04de3432, 0x040f3532, 0x03633633,
    0x02d43734, 0x025c3835, 0x01f83936, 0x01a43a37, 0x01603b38, 0x01253c39,
    0x00f63d3a, 0x00cb3e3b, 0x00ab3f3d, 0x008f203d, 0x5b1241c1, 0x4d044250,
    0x412c4351, 0x37d84452, 0x2fe84553, 0x293c4654, 0x23794756, 0x1edf4857,
    0x1aa94957, 0x174e4a48, 0x14244b48, 0x119c4c4a, 0x0f6b4d4a, 0x0d514e4b,
    0x0bb64f4d, 0x0a40304d, 0x583251d0, 0x4d1c5258, 0x438e5359, 0x3bdd545a,
    0x34ee555b, 0x2eae565c, 0x299a575d, 0x25164756, 0x557059d8, 0x4ca95a5f,
    0x44d95b60, 0x3e225c61, 0x38245d63, 0x32b45e63, 0x2e17565d, 0x56a860df,
    0x4f466165, 0x47e56266, 0x41cf6367, 0x3c3d6468, 0x375e5d63, 0x52316669,
    0x4c0f676a, 0x4639686b, 0x415e6367, 0x56276ae9, 0x50e76b6c, 0x4b85676d,
    0x55976d6e, 0x504f6b6f, 0x5a106fee, 0x55226d70, 0x59eb6ff0, 0x5a1d7171,
];

/// Which statistics area a bin lives in.
#[derive(Clone, Copy)]
enum St {
    Dc(usize, usize),
    Ac(usize, usize),
    Fixed,
}

impl<'a> Decoder<'a> {
    fn get_byte(&mut self) -> R<u8> {
        if self.src.pos >= self.src.avail {
            // fill_input_buffer always suspends under Pillow: JERR_CANT_SUSPEND
            return Err(Fail::Broken);
        }
        let b = self.src.data[self.src.pos];
        self.src.pos += 1;
        Ok(b)
    }

    fn st_get(&self, st: St) -> u8 {
        match st {
            St::Dc(t, i) => self.arith_dc_stats[t][i],
            St::Ac(t, i) => self.arith_ac_stats[t][i],
            St::Fixed => self.entropy.fixed_bin[0],
        }
    }

    fn st_set(&mut self, st: St, v: u8) {
        match st {
            St::Dc(t, i) => self.arith_dc_stats[t][i] = v,
            St::Ac(t, i) => self.arith_ac_stats[t][i] = v,
            St::Fixed => self.entropy.fixed_bin[0] = v,
        }
    }

    fn arith_decode(&mut self, st: St) -> R<i32> {
        while self.entropy.a < 0x8000 {
            self.entropy.ct -= 1;
            if self.entropy.ct < 0 {
                let data: i64 = if self.unread_marker != 0 {
                    0
                } else {
                    let mut d = self.get_byte()? as i64;
                    if d == 0xff {
                        loop {
                            d = self.get_byte()? as i64;
                            if d != 0xff {
                                break;
                            }
                        }
                        if d == 0 {
                            d = 0xff;
                        } else {
                            self.unread_marker = d as u8;
                            d = 0;
                        }
                    }
                    d
                };
                self.entropy.c = ((self.entropy.c << 8) | data) & 0xffff_ffff;
                self.entropy.c = self.entropy.c as u32 as i32 as i64;
                self.entropy.ct += 8;
                if self.entropy.ct < 0 {
                    self.entropy.ct += 1;
                    if self.entropy.ct == 0 {
                        self.entropy.a = 0x8000;
                    }
                }
            }
            self.entropy.a = (self.entropy.a << 1) as i32 as i64;
        }
        let sv = self.st_get(st) as i32;
        let mut qe = ARITAB[(sv & 0x7f) as usize] as i64;
        let nl = (qe & 0xff) as i32;
        qe >>= 8;
        let nm = (qe & 0xff) as i32;
        qe >>= 8;
        let mut sv = sv;
        let mut temp = self.entropy.a - qe;
        self.entropy.a = temp;
        temp = ((temp as i32) << self.entropy.ct) as i64;
        if self.entropy.c >= temp {
            self.entropy.c -= temp;
            if self.entropy.a < qe {
                self.entropy.a = qe;
                self.st_set(st, ((sv & 0x80) ^ nm) as u8);
            } else {
                self.entropy.a = qe;
                self.st_set(st, ((sv & 0x80) ^ nl) as u8);
                sv ^= 0x80;
            }
        } else if self.entropy.a < 0x8000 {
            if self.entropy.a < qe {
                self.st_set(st, ((sv & 0x80) ^ nl) as u8);
                sv ^= 0x80;
            } else {
                self.st_set(st, ((sv & 0x80) ^ nm) as u8);
            }
        }
        Ok(sv >> 7)
    }

    fn process_restart_arith(&mut self) -> R<()> {
        let saved = self.src.no_suspend;
        self.src.no_suspend = true;
        let r = self.read_restart_marker();
        self.src.no_suspend = saved;
        r?;
        for i in 0..self.comps_in_scan {
            let ci = self.cur_comp[i];
            if !self.progressive || (self.ss == 0 && self.ah == 0) {
                let t = self.comps[ci].dc_tbl;
                self.arith_dc_stats[t].fill(0);
                self.entropy.last_dc[i] = 0;
                self.entropy.dc_context[i] = 0;
            }
            if !self.progressive || self.ss != 0 {
                let t = self.comps[ci].ac_tbl;
                self.arith_ac_stats[t].fill(0);
            }
        }
        self.entropy.c = 0;
        self.entropy.a = 0;
        self.entropy.ct = -16;
        self.entropy.restarts_to_go = self.restart_interval;
        Ok(())
    }

    fn arith_restart_check(&mut self) -> R<()> {
        if self.restart_interval != 0 {
            if self.entropy.restarts_to_go == 0 {
                self.process_restart_arith()?;
            }
            self.entropy.restarts_to_go = self.entropy.restarts_to_go.wrapping_sub(1);
        }
        Ok(())
    }

    /// Decodes a DC difference (Figures F.19 to F.24); returns `None` on magnitude overflow.
    fn arith_dc_diff(&mut self, tbl: usize, sci: usize) -> R<Option<i32>> {
        let ctx = self.entropy.dc_context[sci] as usize;
        if self.arith_decode(St::Dc(tbl, ctx))? == 0 {
            self.entropy.dc_context[sci] = 0;
            return Ok(Some(0));
        }
        let sign = self.arith_decode(St::Dc(tbl, ctx + 1))?;
        let mut st = ctx + 2 + sign as usize;
        let mut m = self.arith_decode(St::Dc(tbl, st))?;
        if m != 0 {
            st = 20;
            while self.arith_decode(St::Dc(tbl, st))? != 0 {
                m <<= 1;
                if m == 0x8000 {
                    self.entropy.ct = -1;
                    return Ok(None);
                }
                st += 1;
            }
        }
        if m < ((1i64 << self.arith_dc_l[tbl]) >> 1) as i32 {
            self.entropy.dc_context[sci] = 0;
        } else if m > ((1i64 << self.arith_dc_u[tbl]) >> 1) as i32 {
            self.entropy.dc_context[sci] = 12 + sign * 4;
        } else {
            self.entropy.dc_context[sci] = 4 + sign * 4;
        }
        let mut v = m;
        st += 14;
        loop {
            m >>= 1;
            if m == 0 {
                break;
            }
            if self.arith_decode(St::Dc(tbl, st))? != 0 {
                v |= m;
            }
        }
        v += 1;
        if sign != 0 {
            v = -v;
        }
        Ok(Some(v))
    }

    /// Decodes one AC coefficient value after its position (Figures F.21 to F.24); returns
    /// `None` on magnitude overflow.
    fn arith_ac_value(&mut self, tbl: usize, k: i32, st0: usize) -> R<Option<i32>> {
        let sign = self.arith_decode(St::Fixed)?;
        let mut st = st0 + 2;
        let mut m = self.arith_decode(St::Ac(tbl, st))?;
        if m != 0 && self.arith_decode(St::Ac(tbl, st))? != 0 {
            m <<= 1;
            st = if k <= self.arith_ac_k[tbl] as i32 { 189 } else { 217 };
            while self.arith_decode(St::Ac(tbl, st))? != 0 {
                m <<= 1;
                if m == 0x8000 {
                    self.entropy.ct = -1;
                    return Ok(None);
                }
                st += 1;
            }
        }
        let mut v = m;
        st += 14;
        loop {
            m >>= 1;
            if m == 0 {
                break;
            }
            if self.arith_decode(St::Ac(tbl, st))? != 0 {
                v |= m;
            }
        }
        v += 1;
        if sign != 0 {
            v = -v;
        }
        Ok(Some(v))
    }

    pub(super) fn arith_decode_mcu(&mut self, coefs: &mut [Vec<[i16; 64]>], blocks: &[(usize, usize)]) -> R<()> {
        self.arith_restart_check()?;
        if self.entropy.ct == -1 {
            return Ok(());
        }
        for (blkn, &(ci, bi)) in blocks.iter().enumerate() {
            let sci = self.mcu_membership[blkn];
            let tbl = self.comps[ci].dc_tbl;
            match self.arith_dc_diff(tbl, sci)? {
                None => return Ok(()),
                Some(0) => {}
                Some(v) => self.entropy.last_dc[sci] = (self.entropy.last_dc[sci] + v) & 0xffff,
            }
            coefs[ci][bi][0] = self.entropy.last_dc[sci] as i16;
            let tbl = self.comps[ci].ac_tbl;
            let mut k: i32 = 1;
            while k <= 63 {
                let mut st = 3 * (k - 1) as usize;
                if self.arith_decode(St::Ac(tbl, st))? != 0 {
                    break;
                }
                while self.arith_decode(St::Ac(tbl, st + 1))? == 0 {
                    st += 3;
                    k += 1;
                    if k > 63 {
                        self.entropy.ct = -1;
                        return Ok(());
                    }
                }
                match self.arith_ac_value(tbl, k, st)? {
                    None => return Ok(()),
                    Some(v) => coefs[ci][bi][NATURAL_ORDER[k as usize]] = v as i16,
                }
                k += 1;
            }
        }
        Ok(())
    }

    pub(super) fn arith_dc_first(&mut self, coefs: &mut [Vec<[i16; 64]>], blocks: &[(usize, usize)]) -> R<()> {
        self.arith_restart_check()?;
        if self.entropy.ct == -1 {
            return Ok(());
        }
        for (blkn, &(ci, bi)) in blocks.iter().enumerate() {
            let sci = self.mcu_membership[blkn];
            let tbl = self.comps[ci].dc_tbl;
            match self.arith_dc_diff(tbl, sci)? {
                None => return Ok(()),
                Some(0) => {}
                Some(v) => self.entropy.last_dc[sci] = (self.entropy.last_dc[sci] + v) & 0xffff,
            }
            coefs[ci][bi][0] = ((self.entropy.last_dc[sci] as u32) << self.al) as i32 as i16;
        }
        Ok(())
    }

    pub(super) fn arith_ac_first(&mut self, coefs: &mut [Vec<[i16; 64]>], blocks: &[(usize, usize)]) -> R<()> {
        self.arith_restart_check()?;
        if self.entropy.ct == -1 {
            return Ok(());
        }
        let (ci, bi) = blocks[0];
        let tbl = self.comps[ci].ac_tbl;
        let mut k = self.ss;
        while k <= self.se {
            let mut st = (3 * (k - 1)) as usize;
            if self.arith_decode(St::Ac(tbl, st))? != 0 {
                break;
            }
            while self.arith_decode(St::Ac(tbl, st + 1))? == 0 {
                st += 3;
                k += 1;
                if k > self.se {
                    self.entropy.ct = -1;
                    return Ok(());
                }
            }
            match self.arith_ac_value(tbl, k, st)? {
                None => return Ok(()),
                Some(v) => coefs[ci][bi][NATURAL_ORDER[k as usize]] = ((v as u32) << self.al) as i32 as i16,
            }
            k += 1;
        }
        Ok(())
    }

    pub(super) fn arith_dc_refine(&mut self, coefs: &mut [Vec<[i16; 64]>], blocks: &[(usize, usize)]) -> R<()> {
        self.arith_restart_check()?;
        let p1 = 1i32 << self.al;
        for &(ci, bi) in blocks {
            if self.arith_decode(St::Fixed)? != 0 {
                let b = &mut coefs[ci][bi][0];
                *b = ((*b as i32) | p1) as i16;
            }
        }
        Ok(())
    }

    pub(super) fn arith_ac_refine(&mut self, coefs: &mut [Vec<[i16; 64]>], blocks: &[(usize, usize)]) -> R<()> {
        self.arith_restart_check()?;
        if self.entropy.ct == -1 {
            return Ok(());
        }
        let (ci, bi) = blocks[0];
        let tbl = self.comps[ci].ac_tbl;
        let p1 = 1i32 << self.al;
        let m1 = ((-1i32 as u32) << self.al) as i32;
        let mut kex = self.se;
        while kex > 0 {
            if coefs[ci][bi][NATURAL_ORDER[kex as usize]] != 0 {
                break;
            }
            kex -= 1;
        }
        let mut k = self.ss;
        while k <= self.se {
            let mut st = (3 * (k - 1)) as usize;
            if k > kex && self.arith_decode(St::Ac(tbl, st))? != 0 {
                break;
            }
            loop {
                let pos = NATURAL_ORDER[k as usize];
                let cur = coefs[ci][bi][pos];
                if cur != 0 {
                    if self.arith_decode(St::Ac(tbl, st + 2))? != 0 {
                        let nv = if cur < 0 {
                            (cur as i32).wrapping_add(m1 as i16 as i32)
                        } else {
                            (cur as i32).wrapping_add(p1 as i16 as i32)
                        };
                        coefs[ci][bi][pos] = nv as i16;
                    }
                    break;
                }
                if self.arith_decode(St::Ac(tbl, st + 1))? != 0 {
                    coefs[ci][bi][pos] = if self.arith_decode(St::Fixed)? != 0 { m1 as i16 } else { p1 as i16 };
                    break;
                }
                st += 3;
                k += 1;
                if k > self.se {
                    self.entropy.ct = -1;
                    return Ok(());
                }
            }
            k += 1;
        }
        Ok(())
    }
}
