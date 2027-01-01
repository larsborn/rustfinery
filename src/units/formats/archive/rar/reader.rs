//! Bit-level input for RAR decompression: a port of `refinery.lib.unrar.reader`.

/// A bit reader that reads the most significant bit first. Reads past the end yield zeros.
pub struct BitInput {
    pub buf: Vec<u8>,
    pub in_addr: usize,
    pub in_bit: u32,
}

const OVERREAD_SLACK: usize = 4;

impl BitInput {
    pub fn new(data: Vec<u8>) -> BitInput {
        BitInput { buf: data, in_addr: 0, in_bit: 0 }
    }

    /// Continue with the given data from its start.
    pub fn load(&mut self, data: Vec<u8>) {
        self.buf = data;
        self.in_addr = 0;
        self.in_bit = 0;
    }

    #[inline]
    fn byte(&self, k: usize) -> u64 {
        match self.in_addr.checked_add(k) {
            Some(index) => self.buf.get(index).copied().unwrap_or(0) as u64,
            None => 0,
        }
    }

    /// The byte at the current byte position, which is then passed; zero at the end.
    pub fn get_char(&mut self) -> u8 {
        match self.buf.get(self.in_addr) {
            Some(byte) => {
                self.in_addr += 1;
                *byte
            }
            None => 0,
        }
    }

    /// The next 16 bits, without advancing.
    #[inline]
    pub fn getbits(&self) -> u32 {
        let value = (self.byte(0) << 16) | (self.byte(1) << 8) | self.byte(2);
        ((value >> (8 - self.in_bit)) & 0xFFFF) as u32
    }

    /// The next 32 bits, without advancing.
    pub fn getbits32(&self) -> u32 {
        let value = (self.byte(0) << 32) | (self.byte(1) << 24) | (self.byte(2) << 16) | (self.byte(3) << 8) | self.byte(4);
        ((value >> (8 - self.in_bit)) & 0xFFFF_FFFF) as u32
    }

    /// The next 64 bits, without advancing.
    pub fn getbits64(&self) -> u64 {
        let mut value: u128 = 0;
        for k in 0..9 {
            value = (value << 8) | self.byte(k) as u128;
        }
        ((value >> (8 - self.in_bit)) & 0xFFFF_FFFF_FFFF_FFFF) as u64
    }

    #[inline]
    pub fn addbits(&mut self, bits: u32) {
        let total = ((self.in_addr as u64) << 3) + self.in_bit as u64 + bits as u64;
        self.in_addr = (total >> 3) as usize;
        self.in_bit = (total & 7) as u32;
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.in_addr)
    }

    /// Whether the reader is more than a small slack of bytes past the end of the input.
    pub fn overread(&self) -> bool {
        self.in_addr > self.buf.len() + OVERREAD_SLACK
    }
}
