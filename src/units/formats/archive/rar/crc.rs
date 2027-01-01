//! Checksums of RAR archives: a port of `refinery.lib.unrar.crc`.

use std::sync::OnceLock;

use super::crypt::HmacSha256;

/// The standard CRC-32 table that the legacy encryption uses.
pub fn crc_table() -> &'static [u32; 256] {
    static TABLE: OnceLock<[u32; 256]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = [0u32; 256];
        for (i, entry) in table.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { (c >> 1) ^ 0xEDB88320 } else { c >> 1 };
            }
            *entry = c;
        }
        table
    })
}

/// `checksum14`: the 16-bit checksum of RAR 1.4.
pub fn checksum14(data: &[u8]) -> u32 {
    let mut crc: u16 = 0;
    for b in data {
        crc = crc.wrapping_add(*b as u16);
        crc = crc.rotate_left(1);
    }
    crc as u32
}

const BLAKE2S_BLOCKBYTES: usize = 64;
const PARALLELISM_DEGREE: usize = 8;

const BLAKE2S_IV: [u32; 8] =
    [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19];

const BLAKE2S_SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

#[derive(Clone)]
struct Blake2s {
    h: [u32; 8],
    t: [u32; 2],
    f: [u32; 2],
    buf: [u8; 2 * BLAKE2S_BLOCKBYTES],
    buflen: usize,
    last_node: bool,
}

impl Blake2s {
    fn new(node_offset: u32, node_depth: u32) -> Blake2s {
        let mut h = BLAKE2S_IV;
        h[0] ^= 0x02080020;
        h[2] ^= node_offset;
        h[3] ^= (node_depth << 16) | 0x20000000;
        Blake2s { h, t: [0, 0], f: [0, 0], buf: [0; 2 * BLAKE2S_BLOCKBYTES], buflen: 0, last_node: false }
    }

    fn compress(&mut self, block: &[u8]) {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            *word = u32::from_le_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let mut v = [0u32; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..].copy_from_slice(&BLAKE2S_IV);
        v[12] ^= self.t[0];
        v[13] ^= self.t[1];
        v[14] ^= self.f[0];
        v[15] ^= self.f[1];
        fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(12);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(8);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(7);
        }
        for s in BLAKE2S_SIGMA.iter() {
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }

    fn increment_counter(&mut self, inc: u32) {
        self.t[0] = self.t[0].wrapping_add(inc);
        if self.t[0] < inc {
            self.t[1] = self.t[1].wrapping_add(1);
        }
    }

    fn update(&mut self, data: &[u8]) {
        let mut offset = 0;
        let mut inlen = data.len();
        while inlen > 0 {
            let left = self.buflen;
            let fill = 2 * BLAKE2S_BLOCKBYTES - left;
            if inlen > fill {
                self.buf[left..left + fill].copy_from_slice(&data[offset..offset + fill]);
                self.buflen += fill;
                self.increment_counter(BLAKE2S_BLOCKBYTES as u32);
                let block = self.buf;
                self.compress(&block[..BLAKE2S_BLOCKBYTES]);
                self.buf.copy_within(BLAKE2S_BLOCKBYTES.., 0);
                self.buflen -= BLAKE2S_BLOCKBYTES;
                offset += fill;
                inlen -= fill;
            } else {
                self.buf[left..left + inlen].copy_from_slice(&data[offset..offset + inlen]);
                self.buflen += inlen;
                break;
            }
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        if self.buflen > BLAKE2S_BLOCKBYTES {
            self.increment_counter(BLAKE2S_BLOCKBYTES as u32);
            let block = self.buf;
            self.compress(&block[..BLAKE2S_BLOCKBYTES]);
            self.buflen -= BLAKE2S_BLOCKBYTES;
            self.buf.copy_within(BLAKE2S_BLOCKBYTES..BLAKE2S_BLOCKBYTES + self.buflen, 0);
        }
        self.increment_counter(self.buflen as u32);
        if self.last_node {
            self.f[1] = 0xFFFFFFFF;
        }
        self.f[0] = 0xFFFFFFFF;
        for b in &mut self.buf[self.buflen..] {
            *b = 0;
        }
        let block = self.buf;
        self.compress(&block[..BLAKE2S_BLOCKBYTES]);
        let mut out = [0u8; 32];
        for (i, word) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

/// `blake2sp_hash`.
pub fn blake2sp_hash(data: &[u8]) -> [u8; 32] {
    let mut leaves: Vec<Blake2s> = (0..PARALLELISM_DEGREE).map(|i| Blake2s::new(i as u32, 0)).collect();
    leaves[PARALLELISM_DEGREE - 1].last_node = true;
    let block_set = PARALLELISM_DEGREE * BLAKE2S_BLOCKBYTES;
    let mut offset = 0;
    let mut inlen = data.len();
    while inlen >= block_set {
        for (i, leaf) in leaves.iter_mut().enumerate() {
            let start = offset + i * BLAKE2S_BLOCKBYTES;
            leaf.update(&data[start..start + BLAKE2S_BLOCKBYTES]);
        }
        offset += block_set;
        inlen -= block_set;
    }
    let rest = &data[offset..];
    let mut root = Blake2s::new(0, 1);
    root.last_node = true;
    for (i, leaf) in leaves.into_iter().enumerate() {
        let mut leaf = leaf;
        if rest.len() > i * BLAKE2S_BLOCKBYTES {
            let start = i * BLAKE2S_BLOCKBYTES;
            let end = (start + BLAKE2S_BLOCKBYTES).min(rest.len());
            leaf.update(&rest[start..end]);
        }
        root.update(&leaf.finalize());
    }
    root.finalize()
}

/// `convert_hash_to_mac` for a CRC-32.
pub fn crc_mac(hash_key: &[u8], crc: u32) -> u32 {
    let mac = HmacSha256::new(hash_key).mac(&crc.to_le_bytes());
    let mut result: u32 = 0;
    for (i, b) in mac.iter().enumerate() {
        result ^= (*b as u32) << ((i & 3) * 8);
    }
    result
}

/// `convert_hash_to_mac` for a BLAKE2sp digest.
pub fn blake2_mac(hash_key: &[u8], digest: &[u8]) -> [u8; 32] {
    HmacSha256::new(hash_key).mac(digest)
}
