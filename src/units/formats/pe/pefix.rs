//! `pefix`: repairs the headers of a stripped PE file.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::executable::align;
use crate::executable::pefile::{slice_assign, Pe};
use crate::unit::{Out, Unit};

/// Repair stripped PE files by reconstructing missing header data.
#[derive(Default)]
pub struct PeFix;

const MACHINE_TYPES: [i128; 35] = [
    0x0000, 0x014C, 0x0162, 0x0166, 0x0168, 0x0169, 0x0184, 0x01A2, 0x01A3, 0x01A4, 0x01A6, 0x01A8, 0x01C0,
    0x01C2, 0x01C4, 0x01D3, 0x01F0, 0x01F1, 0x0200, 0x0266, 0x0284, 0x0366, 0x0466, 0x0520, 0x0CEF, 0x0EBC,
    0x5032, 0x5064, 0x5128, 0x6232, 0x6264, 0x8664, 0x9041, 0xAA64, 0xC0EE,
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum ImgState {
    X32,
    X64,
    Rom,
}

impl ImgState {
    fn value(self) -> [u8; 2] {
        match self {
            ImgState::X32 => [0x0B, 0x01],
            ImgState::X64 => [0x0B, 0x02],
            ImgState::Rom => [0x07, 0x01],
        }
    }
}

/// The part of `StructReader` that the reference uses on the buffer.
struct Writer<'a> {
    data: &'a mut Vec<u8>,
    cursor: usize,
}

impl Writer<'_> {
    fn seek(&mut self, offset: i128) {
        self.cursor = offset.clamp(0, self.data.len() as i128) as usize;
    }

    fn write(&mut self, value: &[u8]) {
        let start = self.cursor as i128;
        slice_assign(self.data, start, start + value.len() as i128, value);
        self.cursor += value.len();
    }

    fn u16(&mut self) -> Result<u16> {
        let end = (self.cursor + 2).min(self.data.len());
        let chunk = &self.data[self.cursor..end];
        if chunk.len() < 2 {
            return Err(Error::Value(format!("EOF: expected 2 bytes, got {}", chunk.len())));
        }
        let value = u16::from_le_bytes([chunk[0], chunk[1]]);
        self.cursor = end;
        Ok(value)
    }

    fn peek(&self, n: usize) -> Vec<u8> {
        let end = (self.cursor + n).min(self.data.len());
        self.data[self.cursor..end].to_vec()
    }
}

impl Unit for PeFix {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let mut buffer = data.data.to_vec();
        let mut sr = Writer { data: &mut buffer, cursor: 0 };
        sr.write(b"MZ");
        sr.seek(0x3C);
        let nt = sr.u16()? as i128;
        let oh = nt + 0x18;
        sr.seek(nt);
        sr.write(b"PE\0\0");
        let raw_machine = sr.u16()? as i128;
        let mt = MACHINE_TYPES.contains(&raw_machine).then_some(raw_machine);
        sr.seek(oh);
        let ms_bytes = sr.peek(2);
        let ms = match ms_bytes.as_slice() {
            [0x0B, 0x01] => Some(ImgState::X32),
            [0x0B, 0x02] => Some(ImgState::X64),
            [0x07, 0x01] => Some(ImgState::Rom),
            _ => match mt {
                Some(0x014C) => Some(ImgState::X32),
                Some(0x0200) | Some(0x8664) => Some(ImgState::X64),
                _ => None,
            },
        };
        let x64 = match ms {
            None => {
                args.log_warn("could not determine image state; nulling field");
                sr.write(b"\0\0");
                true
            }
            Some(state) => {
                sr.write(&state.value());
                state == ImgState::X64
            }
        };
        // `MachineType.UNKNOWN` is zero and therefore false, like a missing machine type.
        if mt.unwrap_or(0) == 0 {
            let fixed = match ms {
                Some(ImgState::X32) => Some(0x014Cu16),
                Some(ImgState::X64) => Some(0x8664u16),
                _ => None,
            };
            if let Some(machine) = fixed {
                sr.seek(nt + 4);
                sr.write(&machine.to_le_bytes());
            }
        }
        let reasonable = |a: i128| (4..18).any(|k| a == 1 << k);
        let mut pe = Pe::parse(buffer.clone())?;
        let mut alignment = pe.opt("FileAlignment");
        if !reasonable(alignment) {
            let mut found = false;
            for k in 4..16 {
                alignment = 1 << k;
                let soh_raw = 0x28 * pe.sections.len() as i128 + oh + 0xE0 + if x64 { 0x10 } else { 0 };
                let soh = align(alignment, soh_raw, false);
                let any = |a: i128, b: i128| crate::executable::py_slice(&buffer, a, b).iter().any(|x| *x != 0);
                if any(soh_raw, soh) {
                    return Err(Error::Value("nonzero bytes in what must be header padding".into()));
                }
                if any(soh, soh + 8) {
                    pe.set_opt("SizeOfHeaders", soh);
                    found = true;
                    break;
                }
            }
            if !found {
                return Err(Error::Value("unable to find a valid file alignment".into()));
            }
        }
        pe.set_opt("FileAlignment", alignment);
        let mut sa = pe.opt("SectionAlignment");
        if !reasonable(sa) {
            sa = 0;
        }
        pe.set_opt("SectionAlignment", sa.max(alignment));
        let mut last = pe.opt("SizeOfImage");
        let unmap = args.flag("unmap");
        for k in 0..pe.sections.len() {
            let index = pe.sections[k].index;
            let s = pe.s_mut(index);
            if unmap {
                let va = s.get("VirtualAddress");
                s.set("PointerToRawData", va);
                let vs = s.get("Misc_VirtualSize");
                s.set("SizeOfRawData", align(alignment, vs, false));
            }
            last = s.get("VirtualAddress") + s.get("Misc_VirtualSize");
        }
        pe.set_opt("SizeOfImage", last);
        out.emit(pe.write()?);
        Ok(())
    }
}
