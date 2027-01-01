//! LZW: a port of libtiff's `tif_lzw.c` (decoder, old-style "compat" decoder and encoder).

const BITS_MIN: u32 = 9;
const BITS_MAX: u32 = 12;
const CODE_CLEAR: i32 = 256;
const CODE_EOI: i32 = 257;
const CODE_FIRST: i32 = 258;
const CODE_MAX: i32 = (1 << BITS_MAX) - 1;
const CSIZE: usize = ((1 << BITS_MAX) - 1 + 1024) as usize;
const HSIZE: usize = 9001;
const HSHIFT: u32 = 13 - 8;
const CHECK_GAP: i64 = 10000;

fn maxcode(n: u32) -> i32 {
    (1 << n) - 1
}

/// The decoding table, kept across strips like libtiff's `dec_codetab`.
pub struct Decoder {
    next: Vec<i32>,
    length: Vec<u16>,
    value: Vec<u8>,
    firstchar: Vec<u8>,
    repeated: Vec<bool>,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Decoder {
    pub fn new() -> Decoder {
        let mut d = Decoder {
            next: vec![-1; CSIZE],
            length: vec![0; CSIZE],
            value: vec![0; CSIZE],
            firstchar: vec![0; CSIZE],
            repeated: vec![false; CSIZE],
        };
        for c in 0..256 {
            d.firstchar[c] = c as u8;
            d.value[c] = c as u8;
            d.repeated[c] = true;
            d.length[c] = 1;
            d.next[c] = -1;
        }
        d
    }

    /// `LZWPreDecode` + one `LZWDecode` (or `LZWDecodeCompat`) call for a whole strip.
    pub fn decode(&mut self, data: &[u8], out: &mut [u8]) -> Result<(), String> {
        if data.len() >= 2 && data[0] == 0 && data[1] & 1 != 0 {
            return self.decode_compat(data, out);
        }
        let mut bitsleft: u64 = data.len() as u64 * 8;
        let mut bp = 0usize;
        let mut nbits: u32 = BITS_MIN;
        let mut nbitsmask: i32 = maxcode(BITS_MIN);
        let mut nextdata: u64 = 0;
        let mut nextbits: i64 = 0;
        let mut oldcode: i32 = 0;
        let mut free_ent: i32 = -1;
        let mut maxcodep: i32 = nbitsmask - 1;
        let mut op = 0usize;
        let mut occ = out.len();
        macro_rules! fail {
            ($m:expr) => {{
                out[op..].fill(0);
                return Err($m.into());
            }};
        }
        // GetNextCodeLZW: None when the data ends before a whole code
        let get = |bp: &mut usize, nbits: u32, nbitsmask: i32, nextdata: &mut u64, nextbits: &mut i64, bitsleft: &mut u64| -> Option<i32> {
            *nextbits -= nbits as i64;
            while *nextbits < 0 {
                if *bitsleft < 8 {
                    return None;
                }
                *nextdata = (*nextdata << 8) | data[*bp] as u64;
                *bp += 1;
                *nextbits += 8;
                *bitsleft -= 8;
            }
            Some(((*nextdata >> *nextbits) as i32) & nbitsmask)
        };
        if occ == 0 {
            return Ok(());
        }
        loop {
            let Some(code) = get(&mut bp, nbits, nbitsmask, &mut nextdata, &mut nextbits, &mut bitsleft) else {
                fail!("LZWDecode: Strip not terminated with EOI code")
            };
            if code == CODE_EOI {
                break;
            }
            if code == CODE_CLEAR {
                free_ent = CODE_FIRST;
                nbits = BITS_MIN;
                nbitsmask = maxcode(BITS_MIN);
                maxcodep = nbitsmask - 1;
                let mut code;
                loop {
                    let Some(c) = get(&mut bp, nbits, nbitsmask, &mut nextdata, &mut nextbits, &mut bitsleft) else {
                        fail!("LZWDecode: Strip not terminated with EOI code")
                    };
                    code = c;
                    if code != CODE_CLEAR {
                        break;
                    }
                }
                if code == CODE_EOI {
                    break;
                }
                if code > CODE_EOI {
                    fail!("Using code not yet in table");
                }
                out[op] = code as u8;
                op += 1;
                occ -= 1;
                oldcode = code;
                if occ == 0 {
                    break;
                }
                continue;
            }
            let codep = code;
            if code < 256 {
                if codep > free_ent {
                    fail!("Using code not yet in table");
                }
                let f = free_ent as usize;
                let o = oldcode as usize;
                self.next[f] = oldcode;
                self.firstchar[f] = self.firstchar[o];
                self.length[f] = self.length[o].wrapping_add(1);
                self.value[f] = code as u8;
                self.repeated[f] = self.repeated[o] && self.value[o] == code as u8;
                free_ent += 1;
                if free_ent > maxcodep {
                    nbits = (nbits + 1).min(BITS_MAX);
                    nbitsmask = maxcode(nbits);
                    maxcodep = nbitsmask - 1;
                    if free_ent as usize >= CSIZE {
                        free_ent = -1;
                    }
                }
                oldcode = codep;
                out[op] = code as u8;
                op += 1;
                occ -= 1;
                if occ == 0 {
                    break;
                }
                continue;
            }
            // code >= CODE_FIRST
            if free_ent < 0 || codep >= free_ent {
                if codep != free_ent {
                    fail!("Using code not yet in table");
                }
                let f = free_ent as usize;
                self.value[f] = self.firstchar[oldcode as usize];
            } else {
                let f = free_ent as usize;
                self.value[f] = self.firstchar[codep as usize];
            }
            let f = free_ent as usize;
            let o = oldcode as usize;
            self.repeated[f] = self.repeated[o] && self.value[o] == self.value[f];
            self.next[f] = oldcode;
            self.firstchar[f] = self.firstchar[o];
            self.length[f] = self.length[o].wrapping_add(1);
            free_ent += 1;
            if free_ent > maxcodep {
                nbits = (nbits + 1).min(BITS_MAX);
                nbitsmask = maxcode(nbits);
                maxcodep = nbitsmask - 1;
                if free_ent as usize >= CSIZE {
                    free_ent = -1;
                }
            }
            oldcode = codep;
            let c = codep as usize;
            let len = self.length[c] as usize;
            if len > occ {
                // too_short_buffer: the part of the string that fits
                let mut k = c;
                while self.length[k] as usize > occ {
                    k = self.next[k] as usize;
                }
                let mut tp = op + occ;
                let mut n = occ;
                while n > 0 {
                    tp -= 1;
                    out[tp] = self.value[k];
                    k = self.next[k].max(0) as usize;
                    n -= 1;
                }
                op += occ;
                occ = 0;
                let _ = op;
                break;
            }
            if self.repeated[c] {
                out[op..op + len].fill(self.value[c]);
            } else {
                let mut k = c as i32;
                let mut tp = op + len;
                while tp > op && k >= 0 {
                    tp -= 1;
                    out[tp] = self.value[k as usize];
                    k = self.next[k as usize];
                }
            }
            op += len;
            occ -= len;
            if occ == 0 {
                break;
            }
        }
        if occ > 0 {
            out[op..].fill(0);
            return Err(format!("Not enough data at scanline (short {} bytes)", occ));
        }
        Ok(())
    }

    fn decode_compat(&mut self, data: &[u8], out: &mut [u8]) -> Result<(), String> {
        let mut bitsleft: u64 = data.len() as u64 * 8;
        let mut bp = 0usize;
        let mut nbits: u32 = BITS_MIN;
        let mut nbitsmask: i32 = maxcode(BITS_MIN);
        let mut nextdata: u64 = 0;
        let mut nextbits: i64 = 0;
        let mut oldcode: i32 = 0;
        let mut free_ent: i32 = -1;
        let mut maxcodep: i32 = nbitsmask - 1;
        let mut op = 0usize;
        let mut occ = out.len();
        let byte = |i: usize| -> u64 { data.get(i).copied().unwrap_or(0) as u64 };
        let next_code = |bp: &mut usize, nbits: u32, nbitsmask: i32, nextdata: &mut u64, nextbits: &mut i64, bitsleft: &mut u64| -> i32 {
            if *bitsleft < nbits as u64 {
                return CODE_EOI;
            }
            *nextdata |= byte(*bp) << *nextbits;
            *bp += 1;
            *nextbits += 8;
            if *nextbits < nbits as i64 {
                *nextdata |= byte(*bp) << *nextbits;
                *bp += 1;
                *nextbits += 8;
            }
            let code = (*nextdata & nbitsmask as u64) as i32;
            *nextdata >>= nbits;
            *nextbits -= nbits as i64;
            *bitsleft -= nbits as u64;
            code
        };
        while occ > 0 {
            let mut code = next_code(&mut bp, nbits, nbitsmask, &mut nextdata, &mut nextbits, &mut bitsleft);
            if code == CODE_EOI {
                break;
            }
            if code == CODE_CLEAR {
                loop {
                    free_ent = CODE_FIRST;
                    for i in CODE_FIRST as usize..CSIZE {
                        self.next[i] = -1;
                        self.length[i] = 0;
                        self.value[i] = 0;
                        self.firstchar[i] = 0;
                        self.repeated[i] = false;
                    }
                    nbits = BITS_MIN;
                    nbitsmask = maxcode(BITS_MIN);
                    maxcodep = nbitsmask;
                    code = next_code(&mut bp, nbits, nbitsmask, &mut nextdata, &mut nextbits, &mut bitsleft);
                    if code != CODE_CLEAR {
                        break;
                    }
                }
                if code == CODE_EOI {
                    break;
                }
                if code > CODE_CLEAR {
                    return Err("LZWDecode: Corrupted LZW table".into());
                }
                out[op] = code as u8;
                op += 1;
                occ -= 1;
                oldcode = code;
                continue;
            }
            let codep = code;
            if free_ent < 0 || free_ent as usize >= CSIZE {
                return Err("Corrupted LZW table".into());
            }
            let f = free_ent as usize;
            self.next[f] = oldcode;
            self.firstchar[f] = self.firstchar[oldcode as usize];
            self.length[f] = self.length[oldcode as usize].wrapping_add(1);
            self.value[f] = if codep < free_ent { self.firstchar[codep as usize] } else { self.firstchar[f] };
            free_ent += 1;
            if free_ent > maxcodep {
                nbits = (nbits + 1).min(BITS_MAX);
                nbitsmask = maxcode(nbits);
                maxcodep = nbitsmask;
            }
            oldcode = codep;
            if code >= 256 {
                let c = codep as usize;
                if self.length[c] == 0 {
                    return Err("Wrong length of decoded string".into());
                }
                if self.length[c] as usize > occ {
                    let mut k = c;
                    while self.length[k] as usize > occ {
                        k = self.next[k] as usize;
                    }
                    let mut tp = op + occ;
                    while occ > 0 {
                        tp -= 1;
                        out[tp] = self.value[k];
                        k = self.next[k].max(0) as usize;
                        occ -= 1;
                    }
                    break;
                }
                let len = self.length[c] as usize;
                let mut tp = op + len;
                let mut k = c as i32;
                loop {
                    tp -= 1;
                    out[tp] = self.value[k as usize];
                    k = self.next[k as usize];
                    if !(k >= 0 && tp > op) {
                        break;
                    }
                }
                op += len;
                occ -= len;
            } else {
                out[op] = code as u8;
                op += 1;
                occ -= 1;
            }
        }
        if occ > 0 {
            return Err(format!("Not enough data at scanline (short {} bytes)", occ));
        }
        Ok(())
    }
}

/// `LZWPreEncode` + `LZWEncode` of all rows of a strip + `LZWPostEncode`.
pub fn encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() / 2 + 16);
    let mut hash: Vec<i64> = vec![-1; HSIZE];
    let mut hcode: Vec<u16> = vec![0; HSIZE];
    let mut nbits: u32 = BITS_MIN;
    let mut maxc: i32 = maxcode(BITS_MIN);
    let mut free_ent: i32 = CODE_FIRST;
    let mut nextdata: u64 = 0;
    let mut nextbits: i64 = 0;
    let mut checkpoint: i64 = CHECK_GAP;
    let mut ratio: i64 = 0;
    let mut incount: i64 = 0;
    let mut outcount: i64 = 0;
    let put = |c: i32, nbits: u32, nextdata: &mut u64, nextbits: &mut i64, outcount: &mut i64, out: &mut Vec<u8>| {
        *nextdata = (*nextdata << nbits) | c as u64;
        *nextbits += nbits as i64;
        out.push((*nextdata >> (*nextbits - 8)) as u8);
        *nextbits -= 8;
        if *nextbits >= 8 {
            out.push((*nextdata >> (*nextbits - 8)) as u8);
            *nextbits -= 8;
        }
        *outcount += nbits as i64;
    };
    let mut ent: i32 = -1;
    let mut bp = 0usize;
    if !data.is_empty() {
        put(CODE_CLEAR, nbits, &mut nextdata, &mut nextbits, &mut outcount, &mut out);
        ent = data[0] as i32;
        bp = 1;
        incount += 1;
    }
    while bp < data.len() {
        let c = data[bp] as i32;
        bp += 1;
        incount += 1;
        let fcode: i64 = ((c as i64) << BITS_MAX) + ent as i64;
        let mut h = ((c << HSHIFT) ^ ent) as usize;
        if h >= HSIZE {
            h -= HSIZE;
        }
        if hash[h] == fcode {
            ent = hcode[h] as i32;
            continue;
        }
        let mut hit = false;
        if hash[h] >= 0 {
            let disp = if h == 0 { 1 } else { HSIZE - h };
            loop {
                if h < disp {
                    h += HSIZE;
                }
                h -= disp;
                if hash[h] == fcode {
                    ent = hcode[h] as i32;
                    hit = true;
                    break;
                }
                if hash[h] < 0 {
                    break;
                }
            }
        }
        if hit {
            continue;
        }
        put(ent, nbits, &mut nextdata, &mut nextbits, &mut outcount, &mut out);
        ent = c;
        hcode[h] = free_ent as u16;
        free_ent += 1;
        hash[h] = fcode;
        if free_ent == CODE_MAX - 1 {
            hash.iter_mut().for_each(|x| *x = -1);
            ratio = 0;
            incount = 0;
            outcount = 0;
            free_ent = CODE_FIRST;
            put(CODE_CLEAR, nbits, &mut nextdata, &mut nextbits, &mut outcount, &mut out);
            nbits = BITS_MIN;
            maxc = maxcode(BITS_MIN);
        } else if free_ent > maxc {
            nbits += 1;
            maxc = maxcode(nbits);
        } else if incount >= checkpoint {
            checkpoint = incount + CHECK_GAP;
            let rat = if incount > 0x007fffff {
                let r = outcount >> 8;
                if r == 0 {
                    0x7fffffff
                } else {
                    incount / r
                }
            } else {
                (incount << 8) / outcount
            };
            if rat <= ratio {
                hash.iter_mut().for_each(|x| *x = -1);
                ratio = 0;
                incount = 0;
                outcount = 0;
                free_ent = CODE_FIRST;
                put(CODE_CLEAR, nbits, &mut nextdata, &mut nextbits, &mut outcount, &mut out);
                nbits = BITS_MIN;
                maxc = maxcode(BITS_MIN);
            } else {
                ratio = rat;
            }
        }
    }
    // LZWPostEncode
    if ent != -1 {
        put(ent, nbits, &mut nextdata, &mut nextbits, &mut outcount, &mut out);
        let fe = free_ent + 1;
        if fe == CODE_MAX - 1 {
            put(CODE_CLEAR, nbits, &mut nextdata, &mut nextbits, &mut outcount, &mut out);
            nbits = BITS_MIN;
        } else if fe > maxc {
            nbits += 1;
        }
    }
    put(CODE_EOI, nbits, &mut nextdata, &mut nextbits, &mut outcount, &mut out);
    if nextbits > 0 {
        out.push((nextdata << (8 - nextbits)) as u8);
    }
    out
}
