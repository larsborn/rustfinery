//! Predictors: a port of libtiff's `tif_predict.c` (horizontal differencing and the
//! floating point predictor), applied row by row to a decoded strip or tile.

/// `PredictorSetup`: `Err` for the combinations libtiff rejects.
pub fn check(predictor: u16, bps: u16, sampleformat: u16) -> Result<(), String> {
    match predictor {
        1 => Ok(()),
        2 => {
            if [8, 16, 32, 64].contains(&bps) {
                Ok(())
            } else {
                Err(format!("Horizontal differencing \"Predictor\" not supported with {}-bit samples", bps))
            }
        }
        3 => {
            if sampleformat != 3 {
                Err(format!("Floating point \"Predictor\" not supported with {} data format", sampleformat))
            } else if ![16, 24, 32, 64].contains(&bps) {
                Err(format!("Floating point \"Predictor\" not supported with {}-bit samples", bps))
            } else {
                Ok(())
            }
        }
        p => Err(format!("\"Predictor\" value {} not supported", p)),
    }
}

fn swab(buf: &mut [u8], width: usize) {
    for c in buf.chunks_exact_mut(width) {
        c.reverse();
    }
}

/// The accumulation routine for one row (`horAcc*`, `swabHorAcc*`, `fpAcc`).
fn acc_row(predictor: u16, bps: usize, stride: usize, swap: bool, cp: &mut [u8]) -> Result<(), String> {
    let cc = cp.len();
    if predictor == 3 {
        let b = bps / 8;
        if cc % (b * stride) != 0 {
            return Err("cc%(bps*stride))!=0".into());
        }
        let wc = cc / b;
        if stride == 1 {
            for i in 1..cc {
                cp[i] = cp[i].wrapping_add(cp[i - 1]);
            }
        } else {
            let mut count = cc;
            let mut i = 0;
            while count > stride {
                for _ in 0..stride {
                    cp[i + stride] = cp[i + stride].wrapping_add(cp[i]);
                    i += 1;
                }
                count -= stride;
            }
        }
        let tmp = cp.to_vec();
        for count in 0..wc {
            for byte in 0..b {
                cp[b * count + byte] = tmp[(b - byte - 1) * wc + count];
            }
        }
        return Ok(());
    }
    match bps {
        8 => {
            if cc % stride != 0 {
                return Err("(cc%stride)!=0".into());
            }
            if cc > stride {
                for i in stride..cc {
                    cp[i] = cp[i].wrapping_add(cp[i - stride]);
                }
            }
        }
        16 | 32 | 64 => {
            let w = bps / 8;
            if cc % (w * stride) != 0 {
                return Err(format!("cc%({}*stride))!=0", w));
            }
            if swap {
                swab(cp, w);
            }
            let wc = cc / w;
            if wc > stride {
                for i in stride..wc {
                    match w {
                        2 => {
                            let a = u16::from_le_bytes([cp[2 * i], cp[2 * i + 1]]);
                            let b = u16::from_le_bytes([cp[2 * (i - stride)], cp[2 * (i - stride) + 1]]);
                            cp[2 * i..2 * i + 2].copy_from_slice(&a.wrapping_add(b).to_le_bytes());
                        }
                        4 => {
                            let a = u32::from_le_bytes(cp[4 * i..4 * i + 4].try_into().unwrap());
                            let b = u32::from_le_bytes(cp[4 * (i - stride)..4 * (i - stride) + 4].try_into().unwrap());
                            cp[4 * i..4 * i + 4].copy_from_slice(&a.wrapping_add(b).to_le_bytes());
                        }
                        _ => {
                            let a = u64::from_le_bytes(cp[8 * i..8 * i + 8].try_into().unwrap());
                            let b = u64::from_le_bytes(cp[8 * (i - stride)..8 * (i - stride) + 8].try_into().unwrap());
                            cp[8 * i..8 * i + 8].copy_from_slice(&a.wrapping_add(b).to_le_bytes());
                        }
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// `PredictorDecodeTile`: undo the predictor on every row of a decoded strip or tile.
/// `swap` is set for files whose byte order differs from the host (then the data is left in
/// host order, and the caller must not swap it again).
pub fn decode(predictor: u16, bps: usize, stride: usize, swap: bool, rowsize: usize, buf: &mut [u8]) -> Result<(), String> {
    if rowsize == 0 || buf.len() % rowsize != 0 {
        return Err("occ0%rowsize != 0".into());
    }
    for row in buf.chunks_exact_mut(rowsize) {
        acc_row(predictor, bps, stride, swap, row)?;
    }
    Ok(())
}

/// The differencing routine for one row (`horDiff*`, `swabHorDiff*`, `fpDiff`) on a copy.
pub fn encode_row(predictor: u16, bps: usize, stride: usize, swap: bool, row: &[u8]) -> Result<Vec<u8>, String> {
    let mut cp = row.to_vec();
    let cc = cp.len();
    if predictor == 3 {
        let b = bps / 8;
        if cc % (b * stride) != 0 {
            return Err("(cc%(bps*stride))!=0".into());
        }
        let wc = cc / b;
        let tmp = cp.clone();
        for count in 0..wc {
            for byte in 0..b {
                cp[(b - byte - 1) * wc + count] = tmp[b * count + byte];
            }
        }
        let mut i = cc;
        while i > stride {
            i -= 1;
            cp[i] = cp[i].wrapping_sub(cp[i - stride]);
        }
        return Ok(cp);
    }
    match bps {
        8 => {
            if cc % stride != 0 {
                return Err("(cc%stride)!=0".into());
            }
            if cc > stride {
                for i in (stride..cc).rev() {
                    cp[i] = cp[i].wrapping_sub(cp[i - stride]);
                }
            }
        }
        16 | 32 | 64 => {
            let w = bps / 8;
            if cc % (w * stride) != 0 {
                return Err("(cc%(w*stride))!=0".into());
            }
            let wc = cc / w;
            if wc > stride {
                for i in (stride..wc).rev() {
                    match w {
                        2 => {
                            let a = u16::from_le_bytes([cp[2 * i], cp[2 * i + 1]]);
                            let b = u16::from_le_bytes([cp[2 * (i - stride)], cp[2 * (i - stride) + 1]]);
                            cp[2 * i..2 * i + 2].copy_from_slice(&a.wrapping_sub(b).to_le_bytes());
                        }
                        4 => {
                            let a = u32::from_le_bytes(cp[4 * i..4 * i + 4].try_into().unwrap());
                            let b = u32::from_le_bytes(cp[4 * (i - stride)..4 * (i - stride) + 4].try_into().unwrap());
                            cp[4 * i..4 * i + 4].copy_from_slice(&a.wrapping_sub(b).to_le_bytes());
                        }
                        _ => {
                            let a = u64::from_le_bytes(cp[8 * i..8 * i + 8].try_into().unwrap());
                            let b = u64::from_le_bytes(cp[8 * (i - stride)..8 * (i - stride) + 8].try_into().unwrap());
                            cp[8 * i..8 * i + 8].copy_from_slice(&a.wrapping_sub(b).to_le_bytes());
                        }
                    }
                }
            }
            if swap {
                swab(&mut cp, w);
            }
        }
        _ => {}
    }
    Ok(cp)
}
