//! Port of libwebp 1.6.0 `src/utils/huffman_encode_utils.c`.



const MAX_ALLOWED_CODE_LENGTH: usize = 15;

#[derive(Clone, Default)]
pub struct HuffmanTreeCode {
    pub num_symbols: usize,
    pub code_lengths: Vec<u8>,
    pub codes: Vec<u16>,
}

impl HuffmanTreeCode {
    pub fn new(num_symbols: usize) -> HuffmanTreeCode {
        HuffmanTreeCode { num_symbols, code_lengths: vec![0; num_symbols], codes: vec![0; num_symbols] }
    }
}

#[derive(Clone, Copy, Default)]
pub struct HuffmanTreeToken {
    pub code: u8,
    pub extra_bits: u8,
}

#[derive(Clone, Copy, Default)]
struct HuffmanTree {
    total_count: u32,
    value: i32,
    pool_index_left: i32,
    pool_index_right: i32,
}

fn values_should_be_collapsed_to_stride_average(a: i32, b: i32) -> bool {
    (a - b).abs() < 4
}

fn optimize_huffman_for_rle(mut length: usize, good_for_rle: &mut [u8], counts: &mut [u32]) {
    loop {
        if length == 0 {
            return;
        }
        if counts[length - 1] != 0 {
            break;
        }
        length -= 1;
    }
    {
        let mut symbol = counts[0];
        let mut stride = 0usize;
        for i in 0..=length {
            if i == length || counts[i] != symbol {
                if (symbol == 0 && stride >= 5) || (symbol != 0 && stride >= 7) {
                    for k in 0..stride {
                        good_for_rle[i - k - 1] = 1;
                    }
                }
                stride = 1;
                if i != length {
                    symbol = counts[i];
                }
            } else {
                stride += 1;
            }
        }
    }
    {
        let mut stride: u32 = 0;
        let mut limit: u32 = counts[0];
        let mut sum: u32 = 0;
        for i in 0..=length {
            if i == length
                || good_for_rle[i] != 0
                || (i != 0 && good_for_rle[i - 1] != 0)
                || !values_should_be_collapsed_to_stride_average(counts[i] as i32, limit as i32)
            {
                if stride >= 4 || (stride >= 3 && sum == 0) {
                    let mut count = (sum + stride / 2) / stride;
                    if count < 1 {
                        count = 1;
                    }
                    if sum == 0 {
                        count = 0;
                    }
                    for k in 0..stride as usize {
                        counts[i - k - 1] = count;
                    }
                }
                stride = 0;
                sum = 0;
                if (i as isize) < length as isize - 3 {
                    limit = (counts[i] + counts[i + 1] + counts[i + 2] + counts[i + 3] + 2) / 4;
                } else if i < length {
                    limit = counts[i];
                } else {
                    limit = 0;
                }
            }
            stride += 1;
            if i != length {
                sum += counts[i];
                if stride >= 4 {
                    limit = (sum + stride / 2) / stride;
                }
            }
        }
    }
}

fn set_bit_depths(tree: &HuffmanTree, pool: &[HuffmanTree], bit_depths: &mut [u8], level: u8) {
    if tree.pool_index_left >= 0 {
        set_bit_depths(&pool[tree.pool_index_left as usize], pool, bit_depths, level + 1);
        set_bit_depths(&pool[tree.pool_index_right as usize], pool, bit_depths, level + 1);
    } else {
        bit_depths[tree.value as usize] = level;
    }
}

fn generate_optimal_tree(histogram: &[u32], tree_depth_limit: u8, bit_depths: &mut [u8]) {
    let histogram_size = histogram.len();
    let tree_size_orig = histogram.iter().filter(|&&h| h != 0).count();
    if tree_size_orig == 0 {
        return;
    }
    let mut tree = vec![HuffmanTree::default(); tree_size_orig];
    let mut pool: Vec<HuffmanTree> = Vec::with_capacity(2 * tree_size_orig);
    let mut count_min: u32 = 1;
    loop {
        let mut tree_size = tree_size_orig;
        tree.clear();
        for (j, &h) in histogram.iter().enumerate() {
            if h != 0 {
                let count = if h < count_min { count_min } else { h };
                tree.push(HuffmanTree { total_count: count, value: j as i32, pool_index_left: -1, pool_index_right: -1 });
            }
        }
        tree.sort_by(|t1, t2| {
            if t1.total_count != t2.total_count {
                t2.total_count.cmp(&t1.total_count)
            } else {
                t1.value.cmp(&t2.value)
            }
        });
        if tree_size > 1 {
            pool.clear();
            while tree_size > 1 {
                pool.push(tree[tree_size - 1]);
                pool.push(tree[tree_size - 2]);
                let count = pool[pool.len() - 1].total_count.wrapping_add(pool[pool.len() - 2].total_count);
                tree_size -= 2;
                let mut k = 0;
                while k < tree_size {
                    if tree[k].total_count <= count {
                        break;
                    }
                    k += 1;
                }
                let node = HuffmanTree {
                    total_count: count,
                    value: -1,
                    pool_index_left: pool.len() as i32 - 1,
                    pool_index_right: pool.len() as i32 - 2,
                };
                tree.truncate(tree_size);
                tree.insert(k, node);
                tree_size += 1;
            }
            let root = tree[0];
            set_bit_depths(&root, &pool, bit_depths, 0);
        } else if tree_size == 1 {
            bit_depths[tree[0].value as usize] = 1;
        }
        let mut max_depth = bit_depths[0];
        for j in 1..histogram_size {
            if max_depth < bit_depths[j] {
                max_depth = bit_depths[j];
            }
        }
        if max_depth <= tree_depth_limit {
            break;
        }
        count_min = count_min.wrapping_mul(2);
    }
}

fn code_repeated_values(mut repetitions: usize, tokens: &mut Vec<HuffmanTreeToken>, value: u8, prev_value: u8) {
    if value != prev_value {
        tokens.push(HuffmanTreeToken { code: value, extra_bits: 0 });
        repetitions -= 1;
    }
    while repetitions >= 1 {
        if repetitions < 3 {
            for _ in 0..repetitions {
                tokens.push(HuffmanTreeToken { code: value, extra_bits: 0 });
            }
            break;
        } else if repetitions < 7 {
            tokens.push(HuffmanTreeToken { code: 16, extra_bits: (repetitions - 3) as u8 });
            break;
        } else {
            tokens.push(HuffmanTreeToken { code: 16, extra_bits: 3 });
            repetitions -= 6;
        }
    }
}

fn code_repeated_zeros(mut repetitions: usize, tokens: &mut Vec<HuffmanTreeToken>) {
    while repetitions >= 1 {
        if repetitions < 3 {
            for _ in 0..repetitions {
                tokens.push(HuffmanTreeToken { code: 0, extra_bits: 0 });
            }
            break;
        } else if repetitions < 11 {
            tokens.push(HuffmanTreeToken { code: 17, extra_bits: (repetitions - 3) as u8 });
            break;
        } else if repetitions < 139 {
            tokens.push(HuffmanTreeToken { code: 18, extra_bits: (repetitions - 11) as u8 });
            break;
        } else {
            tokens.push(HuffmanTreeToken { code: 18, extra_bits: 0x7f });
            repetitions -= 138;
        }
    }
}

/// `VP8LCreateCompressedHuffmanTree`.
pub fn create_compressed_huffman_tree(tree: &HuffmanTreeCode) -> Vec<HuffmanTreeToken> {
    let mut tokens = Vec::new();
    let depth_size = tree.num_symbols;
    let mut prev_value: u8 = 8;
    let mut i = 0;
    while i < depth_size {
        let value = tree.code_lengths[i];
        let mut k = i + 1;
        while k < depth_size && tree.code_lengths[k] == value {
            k += 1;
        }
        let runs = k - i;
        if value == 0 {
            code_repeated_zeros(runs, &mut tokens);
        } else {
            code_repeated_values(runs, &mut tokens, value, prev_value);
            prev_value = value;
        }
        i += runs;
    }
    tokens
}

const REVERSED_BITS: [u8; 16] = [0x0, 0x8, 0x4, 0xc, 0x2, 0xa, 0x6, 0xe, 0x1, 0x9, 0x5, 0xd, 0x3, 0xb, 0x7, 0xf];

fn reverse_bits(num_bits: usize, mut bits: u32) -> u32 {
    let mut retval: u32 = 0;
    let mut i = 0;
    while i < num_bits {
        i += 4;
        retval |= (REVERSED_BITS[(bits & 0xf) as usize] as u32) << (MAX_ALLOWED_CODE_LENGTH + 1 - i);
        bits >>= 4;
    }
    retval >> (MAX_ALLOWED_CODE_LENGTH + 1 - num_bits)
}

fn convert_bit_depths_to_symbols(tree: &mut HuffmanTreeCode) {
    let mut next_code = [0u32; MAX_ALLOWED_CODE_LENGTH + 1];
    let mut depth_count = [0u32; MAX_ALLOWED_CODE_LENGTH + 1];
    for i in 0..tree.num_symbols {
        depth_count[tree.code_lengths[i] as usize] += 1;
    }
    depth_count[0] = 0;
    next_code[0] = 0;
    let mut code: u32 = 0;
    for i in 1..=MAX_ALLOWED_CODE_LENGTH {
        code = (code + depth_count[i - 1]) << 1;
        next_code[i] = code;
    }
    for i in 0..tree.num_symbols {
        let cl = tree.code_lengths[i] as usize;
        tree.codes[i] = reverse_bits(cl, next_code[cl]) as u16;
        next_code[cl] = next_code[cl].wrapping_add(1);
    }
}

/// `VP8LCreateHuffmanTree`: modifies `histogram` (RLE optimization) like the C code.
pub fn create_huffman_tree(histogram: &mut [u32], tree_depth_limit: u8, huff_code: &mut HuffmanTreeCode) {
    let num_symbols = huff_code.num_symbols;
    let mut buf_rle = vec![0u8; num_symbols];
    optimize_huffman_for_rle(num_symbols, &mut buf_rle, &mut histogram[..num_symbols]);
    generate_optimal_tree(&histogram[..num_symbols], tree_depth_limit, &mut huff_code.code_lengths);
    convert_bit_depths_to_symbols(huff_code);
}

