//! PackBits: a port of libtiff's `tif_packbits.c`.

/// `PackBitsDecode` of one strip into `out`; `Err` where libtiff returns 0 ("Not enough data for
/// scanline"; the rest of `out` is zeroed as libtiff does).
pub fn decode(data: &[u8], out: &mut [u8]) -> Result<(), String> {
    let mut bp = 0usize;
    let mut cc = data.len();
    let mut op = 0usize;
    let mut occ = out.len();
    while cc > 0 && occ > 0 {
        let n = data[bp] as i8 as i64;
        bp += 1;
        cc -= 1;
        if n < 0 {
            if n == -128 {
                continue;
            }
            let mut n = (-n + 1) as usize;
            if occ < n {
                n = occ;
            }
            if cc == 0 {
                break;
            }
            occ -= n;
            let b = data[bp];
            bp += 1;
            cc -= 1;
            out[op..op + n].fill(b);
            op += n;
        } else {
            let mut n = n as usize;
            if occ < n + 1 {
                n = occ - 1;
            }
            if cc < n + 1 {
                break;
            }
            n += 1;
            out[op..op + n].copy_from_slice(&data[bp..bp + n]);
            op += n;
            occ -= n;
            bp += n;
            cc -= n;
        }
    }
    if occ > 0 {
        out[op..].fill(0);
        return Err("Not enough data for scanline".into());
    }
    Ok(())
}

/// `PackBitsEncode` of one row (libtiff encodes every scanline on its own).
pub fn encode_row(row: &[u8], out: &mut Vec<u8>) {
    #[derive(PartialEq, Clone, Copy)]
    enum State {
        Base,
        Literal,
        Run,
        LiteralRun,
    }
    let mut state = State::Base;
    let mut lastliteral = 0usize;
    let mut bp = 0usize;
    let mut cc = row.len();
    while cc > 0 {
        let b = row[bp];
        bp += 1;
        cc -= 1;
        let mut n: usize = 1;
        while cc > 0 && b == row[bp] {
            cc -= 1;
            bp += 1;
            n += 1;
        }
        loop {
            match state {
                State::Base | State::Run => {
                    if n > 1 {
                        state = State::Run;
                        if n > 128 {
                            out.push((-127i8) as u8);
                            out.push(b);
                            n -= 128;
                            continue;
                        }
                        out.push((-((n - 1) as i32)) as i8 as u8);
                        out.push(b);
                    } else {
                        lastliteral = out.len();
                        out.push(0);
                        out.push(b);
                        state = State::Literal;
                    }
                }
                State::Literal => {
                    if n > 1 {
                        state = State::LiteralRun;
                        if n > 128 {
                            out.push((-127i8) as u8);
                            out.push(b);
                            n -= 128;
                            continue;
                        }
                        out.push((-((n - 1) as i32)) as i8 as u8);
                        out.push(b);
                    } else {
                        out[lastliteral] = out[lastliteral].wrapping_add(1);
                        if out[lastliteral] == 127 {
                            state = State::Base;
                        }
                        out.push(b);
                    }
                }
                State::LiteralRun => {
                    let l = out.len();
                    if n == 1 && out[l - 2] == (-1i8) as u8 && out[lastliteral] < 126 {
                        out[lastliteral] = out[lastliteral].wrapping_add(2);
                        state = if out[lastliteral] == 127 { State::Base } else { State::Literal };
                        out[l - 2] = out[l - 1];
                    } else {
                        state = State::Run;
                    }
                    continue;
                }
            }
            break;
        }
    }
}
