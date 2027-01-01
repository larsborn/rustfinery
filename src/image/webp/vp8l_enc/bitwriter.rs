//! `VP8LBitWriter` (libwebp 1.6.0 `src/utils/bit_writer_utils.c`): bits are written LSB first.
//! The C writer flushes 32-bit words; only the byte count (`VP8LBitWriterNumBytes`) and the final
//! bytes are observable, and both are equal to those of this byte-wise writer.

#[derive(Clone, Default)]
pub struct BitWriter {
    buf: Vec<u8>,
    bits: u64,
    used: u32,
}

impl BitWriter {
    pub fn new() -> BitWriter {
        BitWriter::default()
    }

    #[inline]
    pub fn put_bits(&mut self, bits: u32, n_bits: u32) {
        if n_bits == 0 {
            return;
        }
        // Like the C code, `bits` is not masked (callers never set bits above `n_bits`).
        self.bits |= (bits as u64) << self.used;
        self.used += n_bits;
        while self.used >= 8 {
            self.buf.push(self.bits as u8);
            self.bits >>= 8;
            self.used -= 8;
        }
    }

    /// `VP8LBitWriterNumBytes`.
    pub fn num_bytes(&self) -> usize {
        self.buf.len() + ((self.used + 7) >> 3) as usize
    }

    /// `VP8LBitWriterReset(init, self)`: rewinds to the position of `init`, whose bytes are a
    /// prefix of this writer's bytes.
    pub fn reset_to(&mut self, init: &BitWriter) {
        self.buf.truncate(init.buf.len());
        self.buf.extend_from_slice(&init.buf[self.buf.len()..]);
        self.bits = init.bits;
        self.used = init.used;
    }

    /// `VP8LBitWriterFinish`.
    pub fn finish(mut self) -> Vec<u8> {
        while self.used > 0 {
            self.buf.push(self.bits as u8);
            self.bits >>= 8;
            self.used = self.used.saturating_sub(8);
        }
        self.buf
    }
}
