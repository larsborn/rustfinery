//! Colour quantization of Pillow 13.0.0: `Image.quantize` and `Image.convert("P",
//! palette=Palette.ADAPTIVE)`, ported from `libImaging/Quant.c` (median cut, maximum coverage,
//! k-means), `QuantHash.c` (the chained hash table whose iteration order decides ties),
//! `QuantHeap.c` and `QuantOctree.c` (fast octree, the only method for `RGBA`).
//!
//! libimagequant (method 3) is not compiled into the oracle's Pillow, so that method fails with
//! the same error as there.
//!
//! The octree sorts colour buckets with the C runtime's `qsort`, which is not stable; the order of
//! buckets with equal counts therefore follows the MSVC implementation, which [`msvc_qsort`]
//! reproduces.

use super::palette::{Palette, PaletteMode};
use super::save::{PY_NO_PALETTE, PY_PALETTE};
use super::{Image, InfoValue, Mode, Transparency};
use crate::error::{Error, Result};

/// `Pixel` of `QuantTypes.h`: the bytes r, g, b, a; `v` is their little endian `uint32_t`.
type Px = [u8; 4];

#[inline]
fn dist_sqr(a: Px, b: Px) -> u32 {
    let d = |i: usize| {
        let x = a[i] as i32 - b[i] as i32;
        x * x
    };
    (d(0) + d(1) + d(2)) as u32
}

#[inline]
fn pixel_hash(r: u32, g: u32, b: u32) -> u32 {
    r.wrapping_mul(463) ^ (g << 8).wrapping_mul(10069) ^ (b << 16).wrapping_mul(64997)
}

/// `(int)(.5 + (double)sum / (double)count)` stored into an `unsigned char`.
#[inline]
fn average(sum: u32, count: u32) -> u8 {
    crate::image::ops::c_int(0.5 + sum as f64 / count as f64) as u8
}

// ---------------------------------------------------------------------------------------------
// QuantHash.c

const NIL: u32 = u32::MAX;

#[derive(Clone, Copy)]
enum HashKind {
    /// `pixel_hash` / `pixel_cmp` of `Quant.c`: colours are compared by the hash of the colour
    /// shifted right by `scale`, so colliding colours are the same key.
    Scaled,
    /// `unshifted_pixel_hash` / `unshifted_pixel_cmp`.
    Unshifted,
}

#[derive(Clone, Copy)]
struct HashNode {
    next: u32,
    key: Px,
    value: u32,
}

struct HashTable {
    table: Vec<u32>,
    nodes: Vec<HashNode>,
    count: u32,
    kind: HashKind,
    scale: u32,
}

const MIN_LENGTH: u32 = 11;
const RESIZE_FACTOR: u32 = 3;

/// `_findPrime`. The primality test of the C code never rejects a number (`!start % t` is always
/// zero), so the result is the first number in direction `dir` whose low nibble is 1, 3, 7, 9, 11
/// or 13.
fn find_prime(mut start: u32, dir: i32) -> u32 {
    const UNIT: [u8; 16] = [0, 1, 0, 1, 0, 0, 0, 1, 0, 1, 0, 1, 0, 1, 0, 0];
    while start > 1 {
        if UNIT[(start & 0x0f) as usize] == 0 {
            start = start.wrapping_add(dir as u32);
            continue;
        }
        break;
    }
    start
}

impl HashTable {
    fn new(kind: HashKind) -> HashTable {
        HashTable { table: vec![NIL; MIN_LENGTH as usize], nodes: Vec::new(), count: 0, kind, scale: 0 }
    }

    #[inline]
    fn len(&self) -> u32 {
        self.table.len() as u32
    }

    #[inline]
    fn hash(&self, p: Px) -> u32 {
        match self.kind {
            HashKind::Scaled => {
                let s = self.scale;
                pixel_hash((p[0] as u32) >> s, (p[1] as u32) >> s, (p[2] as u32) >> s)
            }
            HashKind::Unshifted => pixel_hash(p[0] as u32, p[1] as u32, p[2] as u32),
        }
    }

    #[inline]
    fn cmp(&self, a: Px, b: Px) -> i32 {
        match self.kind {
            HashKind::Scaled => {
                let (x, y) = (self.hash(a), self.hash(b));
                if x == y {
                    0
                } else if x < y {
                    -1
                } else {
                    1
                }
            }
            HashKind::Unshifted => {
                if a[0] == b[0] {
                    if a[1] == b[1] {
                        a[2] as i32 - b[2] as i32
                    } else {
                        a[1] as i32 - b[1] as i32
                    }
                } else {
                    a[0] as i32 - b[0] as i32
                }
            }
        }
    }

    /// Finds `key` in its chain: `Ok(node)` if present, otherwise `Err((bucket, predecessor))`
    /// where the new node is to be linked.
    fn find(&self, key: Px) -> std::result::Result<u32, (usize, u32)> {
        let bucket = (self.hash(key) % self.len()) as usize;
        let mut prev = NIL;
        let mut cur = self.table[bucket];
        while cur != NIL {
            let i = self.cmp(self.nodes[cur as usize].key, key);
            if i == 0 {
                return Ok(cur);
            } else if i > 0 {
                break;
            }
            prev = cur;
            cur = self.nodes[cur as usize].next;
        }
        Err((bucket, prev))
    }

    fn link(&mut self, node: u32, bucket: usize, prev: u32) {
        if prev == NIL {
            self.nodes[node as usize].next = self.table[bucket];
            self.table[bucket] = node;
        } else {
            self.nodes[node as usize].next = self.nodes[prev as usize].next;
            self.nodes[prev as usize].next = node;
        }
    }

    /// `_hashtable_insert_node` with `update == 0`; `collide` selects `rehash_collide`.
    fn insert_node(&mut self, node: u32, resize: bool, collide: bool) {
        let key = self.nodes[node as usize].key;
        match self.find(key) {
            Ok(existing) => {
                let value = self.nodes[node as usize].value;
                let e = &mut self.nodes[existing as usize];
                e.key = key;
                if collide {
                    e.value = e.value.wrapping_add(value);
                } else {
                    e.value = value;
                }
            }
            Err((bucket, prev)) => {
                self.link(node, bucket, prev);
                self.count += 1;
                if resize {
                    self.resize();
                }
            }
        }
    }

    fn rehash(&mut self, collide: bool, new_size: u32) {
        let old = std::mem::replace(&mut self.table, vec![NIL; new_size as usize]);
        self.count = 0;
        for head in old {
            let mut n = head;
            while n != NIL {
                let nn = self.nodes[n as usize].next;
                self.insert_node(n, false, collide);
                n = nn;
            }
        }
    }

    fn resize(&mut self) {
        let old = self.len();
        let mut new = old;
        if self.count.wrapping_mul(RESIZE_FACTOR) < old {
            new = find_prime((old / 2).wrapping_sub(1), -1);
        } else if old.wrapping_mul(RESIZE_FACTOR) < self.count {
            new = find_prime(old.wrapping_mul(2).wrapping_add(1), 1);
        }
        if new < MIN_LENGTH {
            new = old;
        }
        if new != old {
            self.rehash(false, new);
        }
    }

    fn alloc(&mut self, key: Px, value: u32) -> u32 {
        self.nodes.push(HashNode { next: NIL, key, value });
        (self.nodes.len() - 1) as u32
    }

    /// `hashtable_insert`: replaces the value of an existing key (the key stays).
    fn insert(&mut self, key: Px, value: u32) {
        match self.find(key) {
            Ok(n) => self.nodes[n as usize].value = value,
            Err((bucket, prev)) => {
                let n = self.alloc(key, value);
                self.link(n, bucket, prev);
                self.count += 1;
                self.resize();
            }
        }
    }

    /// `hashtable_insert_or_update_computed` with `new_count_func` and `exists_count_func`.
    fn count_pixel(&mut self, key: Px) {
        match self.find(key) {
            Ok(n) => {
                let v = &mut self.nodes[n as usize].value;
                *v = v.wrapping_add(1);
            }
            Err((bucket, prev)) => {
                let n = self.alloc(key, 1);
                self.link(n, bucket, prev);
                self.count += 1;
                self.resize();
            }
        }
    }

    fn lookup(&self, key: Px) -> Option<u32> {
        self.find(key).ok().map(|n| self.nodes[n as usize].value)
    }

    /// The nodes in the order of `hashtable_foreach`.
    fn order(&self) -> Vec<u32> {
        let mut out = Vec::with_capacity(self.count as usize);
        for &head in &self.table {
            let mut n = head;
            while n != NIL {
                out.push(n);
                n = self.nodes[n as usize].next;
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------------------------
// QuantHeap.c: a max-heap of box indices by pixel count (`box_heap_cmp`).

struct Heap {
    heap: Vec<usize>,
    count: usize,
}

impl Heap {
    fn new() -> Heap {
        Heap { heap: vec![0; 256], count: 0 }
    }

    fn add(&mut self, val: usize, cf: &impl Fn(usize, usize) -> i32) {
        if self.count == self.heap.len() - 1 {
            let n = self.heap.len() * 2;
            self.heap.resize(n, 0);
        }
        self.count += 1;
        let mut k = self.count;
        while k != 1 {
            if cf(val, self.heap[k / 2]) <= 0 {
                break;
            }
            self.heap[k] = self.heap[k / 2];
            k >>= 1;
        }
        self.heap[k] = val;
    }

    fn remove(&mut self, cf: &impl Fn(usize, usize) -> i32) -> Option<usize> {
        if self.count == 0 {
            return None;
        }
        let r = self.heap[1];
        let v = self.heap[self.count];
        self.count -= 1;
        let mut k = 1;
        while k * 2 <= self.count {
            let mut l = k * 2;
            if l < self.count && cf(self.heap[l], self.heap[l + 1]) < 0 {
                l += 1;
            }
            if cf(v, self.heap[l]) > 0 {
                break;
            }
            self.heap[k] = self.heap[l];
            k = l;
        }
        self.heap[k] = v;
        Some(r)
    }
}

// ---------------------------------------------------------------------------------------------
// Median cut (Quant.c `quantize`)

const NONE: usize = usize::MAX;

#[derive(Clone)]
struct PixelList {
    next: [usize; 3],
    prev: [usize; 3],
    p: Px,
    flag: bool,
    count: i32,
}

#[derive(Clone)]
struct BoxNode {
    l: usize,
    r: usize,
    head: [usize; 3],
    tail: [usize; 3],
    volume: i32,
    pixel_count: u32,
}

struct MedianCut {
    pl: Vec<PixelList>,
    boxes: Vec<BoxNode>,
}

impl MedianCut {
    fn mergesort(&mut self, head: usize, i: usize) -> usize {
        if head == NONE || self.pl[head].next[i] == NONE {
            if head != NONE {
                self.pl[head].next[i] = NONE;
                self.pl[head].prev[i] = NONE;
            }
            return head;
        }
        let (mut c, mut t) = (head, head);
        while c != NONE && t != NONE {
            c = self.pl[c].next[i];
            let tn = self.pl[t].next[i];
            t = if tn != NONE { self.pl[tn].next[i] } else { NONE };
        }
        if c != NONE {
            let cp = self.pl[c].prev[i];
            if cp != NONE {
                self.pl[cp].next[i] = NONE;
            }
            self.pl[c].prev[i] = NONE;
        }
        let mut a = self.mergesort(head, i);
        let mut b = self.mergesort(c, i);
        let mut head = NONE;
        let mut p = NONE;
        while a != NONE && b != NONE {
            if self.pl[a].p[i] > self.pl[b].p[i] {
                c = a;
                a = self.pl[a].next[i];
            } else {
                c = b;
                b = self.pl[b].next[i];
            }
            self.pl[c].prev[i] = p;
            self.pl[c].next[i] = NONE;
            if p != NONE {
                self.pl[p].next[i] = c;
            }
            p = c;
            if head == NONE {
                head = c;
            }
        }
        if a != NONE {
            self.pl[c].next[i] = a;
            self.pl[a].prev[i] = c;
        } else if b != NONE {
            self.pl[c].next[i] = b;
            self.pl[b].prev[i] = c;
        }
        head
    }

    fn volume(&mut self, b: usize) -> i32 {
        if self.boxes[b].volume >= 0 {
            return self.boxes[b].volume;
        }
        let bx = &self.boxes[b];
        let v = if bx.head[0] == NONE {
            0
        } else {
            let rh = self.pl[bx.head[0]].p[0] as i32;
            let rl = self.pl[bx.tail[0]].p[0] as i32;
            let gh = self.pl[bx.head[1]].p[1] as i32;
            let gl = self.pl[bx.tail[1]].p[1] as i32;
            let bh = self.pl[bx.head[2]].p[2] as i32;
            let bl = self.pl[bx.tail[2]].p[2] as i32;
            (rh - rl + 1) * (gh - gl + 1) * (bh - bl + 1)
        };
        self.boxes[b].volume = v;
        v
    }

    /// `splitlists` followed by the creation of the two child boxes (`split`).
    fn split(&mut self, node: usize) {
        let bx = self.boxes[node].clone();
        let rh = self.pl[bx.head[0]].p[0] as i32;
        let rl = self.pl[bx.tail[0]].p[0] as i32;
        let gh = self.pl[bx.head[1]].p[1] as i32;
        let gl = self.pl[bx.tail[1]].p[1] as i32;
        let bh = self.pl[bx.head[2]].p[2] as i32;
        let bl = self.pl[bx.tail[2]].p[2] as i32;
        let f = [(rh - rl) * 77, (gh - gl) * 150, (bh - bl) * 29];
        let mut best = f[0];
        let mut axis = 0;
        for (i, &fi) in f.iter().enumerate().skip(1) {
            if best < fi {
                best = fi;
                axis = i;
            }
        }
        // splitlists
        let pixel_count = bx.pixel_count;
        let mut n_count = [0u32; 2];
        let mut n_right = 0;
        let mut left = 0u32;
        let mut c = bx.head[axis];
        while c != NONE {
            left = left.wrapping_add(self.pl[c].count as u32);
            n_count[0] = n_count[0].wrapping_add(self.pl[c].count as u32);
            self.pl[c].flag = false;
            c = self.pl[c].next[axis];
            if left.wrapping_mul(2) > pixel_count {
                break;
            }
        }
        if c != NONE {
            let split_value = self.pl[self.pl[c].prev[axis]].p[axis];
            while c != NONE {
                if split_value != self.pl[c].p[axis] {
                    break;
                }
                self.pl[c].flag = false;
                n_count[0] = n_count[0].wrapping_add(self.pl[c].count as u32);
                c = self.pl[c].next[axis];
            }
        }
        while c != NONE {
            self.pl[c].flag = true;
            n_right += 1;
            n_count[1] = n_count[1].wrapping_add(self.pl[c].count as u32);
            c = self.pl[c].next[axis];
        }
        if n_right == 0 {
            let split_value = self.pl[bx.tail[axis]].p[axis];
            let mut c = bx.tail[axis];
            while c != NONE {
                if split_value != self.pl[c].p[axis] {
                    break;
                }
                self.pl[c].flag = true;
                n_count[0] = n_count[0].wrapping_sub(self.pl[c].count as u32);
                n_count[1] = n_count[1].wrapping_add(self.pl[c].count as u32);
                c = self.pl[c].prev[axis];
            }
        }
        let mut nh = [[NONE; 3]; 2];
        let mut nt = [[NONE; 3]; 2];
        for i in 0..3 {
            let (mut l, mut r) = (NONE, NONE);
            let mut c = bx.head[i];
            while c != NONE {
                let n = self.pl[c].next[i];
                if self.pl[c].flag {
                    if r != NONE {
                        self.pl[r].next[i] = c;
                    } else {
                        nh[1][i] = c;
                    }
                    self.pl[c].prev[i] = r;
                    r = c;
                } else {
                    if l != NONE {
                        self.pl[l].next[i] = c;
                    } else {
                        nh[0][i] = c;
                    }
                    self.pl[c].prev[i] = l;
                    l = c;
                }
                c = n;
            }
            if l != NONE {
                self.pl[l].next[i] = NONE;
            }
            if r != NONE {
                self.pl[r].next[i] = NONE;
            }
            nt[0][i] = l;
            nt[1][i] = r;
        }
        let li = self.boxes.len();
        self.boxes.push(BoxNode { l: NONE, r: NONE, head: nh[0], tail: nt[0], volume: -1, pixel_count: n_count[0] });
        self.boxes.push(BoxNode { l: NONE, r: NONE, head: nh[1], tail: nt[1], volume: -1, pixel_count: n_count[1] });
        let b = &mut self.boxes[node];
        b.l = li;
        b.r = li + 1;
        b.head = [NONE; 3];
        b.tail = [NONE; 3];
    }

    fn median_cut(&mut self, hl: [usize; 3], im_pixel_count: u32, n_pixels: i32) -> usize {
        let mut tl = [NONE; 3];
        for i in 0..3 {
            let mut t = hl[i];
            while t != NONE && self.pl[t].next[i] != NONE {
                t = self.pl[t].next[i];
            }
            tl[i] = t;
        }
        self.boxes.push(BoxNode { l: NONE, r: NONE, head: hl, tail: tl, volume: -1, pixel_count: im_pixel_count });
        let root = self.boxes.len() - 1;
        let mut heap = Heap::new();
        // `box_heap_cmp` reads the pixel counts, which never change once a box exists
        let mut pc: Vec<u32> = vec![im_pixel_count];
        heap.add(root, &|a: usize, b: usize| (pc[a] as i32).wrapping_sub(pc[b] as i32));
        let mut n = n_pixels;
        loop {
            n -= 1;
            if n == 0 {
                break;
            }
            let this;
            loop {
                let cf = |a: usize, b: usize| (pc[a] as i32).wrapping_sub(pc[b] as i32);
                match heap.remove(&cf) {
                    None => return root,
                    Some(t) => {
                        if self.volume(t) != 1 {
                            this = t;
                            break;
                        }
                    }
                }
            }
            self.split(this);
            let (l, r) = (self.boxes[this].l, self.boxes[this].r);
            pc.resize(self.boxes.len(), 0);
            pc[l] = self.boxes[l].pixel_count;
            pc[r] = self.boxes[r].pixel_count;
            let cf = |a: usize, b: usize| (pc[a] as i32).wrapping_sub(pc[b] as i32);
            heap.add(l, &cf);
            heap.add(r, &cf);
        }
        root
    }

    fn annotate(&self, n: usize, h: &mut HashTable, bx: &mut u32) -> bool {
        let node = &self.boxes[n];
        if node.l != NONE && node.r != NONE {
            return self.annotate(node.l, h, bx) && self.annotate(node.r, h, bx);
        }
        if node.l != NONE || node.r != NONE {
            return false;
        }
        let s = h.scale;
        let mut p = node.head[0];
        while p != NONE {
            let q = self.pl[p].p;
            // PIXEL_UNSCALE; the alpha byte of q is uninitialised in C and never compared
            let q = [((q[0] as u32) << s) as u8, ((q[1] as u32) << s) as u8, ((q[2] as u32) << s) as u8, 0];
            h.insert(q, *bx);
            p = self.pl[p].next[0];
        }
        if node.head[0] != NONE {
            *bx += 1;
        }
        true
    }
}

/// `avgDist` and `avgDistSortKey` of `Quant.c`; the sort keys are column indices into a row.
struct Distances {
    n: usize,
    dist: Vec<u32>,
    key: Vec<u32>,
}

impl Distances {
    /// `build_distance_tables`.
    fn build(p: &[Px]) -> Distances {
        let n = p.len();
        let mut dist = vec![0u32; n * n];
        for i in 0..n {
            for j in 0..i {
                let d = dist_sqr(p[i], p[j]);
                dist[j * n + i] = d;
                dist[i * n + j] = d;
            }
        }
        let mut key = vec![0u32; n * n];
        for i in 0..n {
            let row = &dist[i * n..(i + 1) * n];
            let mut cols: Vec<u32> = (0..n as u32).collect();
            cols.sort_by(|&a, &b| row[a as usize].cmp(&row[b as usize]).then(a.cmp(&b)));
            key[i * n..(i + 1) * n].copy_from_slice(&cols);
        }
        Distances { n, dist, key }
    }

    /// `resort_distance_tables`, including its insertion sort that compares neighbours instead
    /// of the element being inserted.
    fn resort(&mut self, p: &[Px]) {
        let n = self.n;
        for i in 0..n {
            self.dist[i * n + i] = 0;
            for j in 0..i {
                let d = dist_sqr(p[i], p[j]);
                self.dist[j * n + i] = d;
                self.dist[i * n + j] = d;
            }
        }
        for i in 0..n {
            let row = &self.dist[i * n..(i + 1) * n];
            let sk = &mut self.key[i * n..(i + 1) * n];
            for j in 1..n {
                let elt = sk[j];
                let mut k = j;
                while k > 0 && row[sk[k - 1] as usize] > row[sk[k] as usize] {
                    sk[k] = sk[k - 1];
                    k -= 1;
                }
                if k != j {
                    sk[k] = elt;
                }
            }
        }
    }

    /// The nearest palette entry searched from `start` as in the `map_image_pixels*` functions.
    #[inline]
    fn nearest(&self, palette: &[Px], pixel: Px, start: u32) -> u32 {
        let n = self.n;
        let mut bestmatch = start;
        let mut bestdist = dist_sqr(palette[start as usize], pixel);
        let initial = bestdist << 2;
        let row = start as usize * n;
        for j in 0..n {
            let idx = self.key[row + j];
            if self.dist[row + idx as usize] <= initial {
                let d = dist_sqr(palette[idx as usize], pixel);
                if d < bestdist {
                    bestdist = d;
                    bestmatch = idx;
                }
            } else {
                break;
            }
        }
        bestmatch
    }
}

#[inline]
fn rgb_key(p: Px) -> u32 {
    (p[0] as u32) << 16 | (p[1] as u32) << 8 | p[2] as u32
}

/// `k_means`.
fn k_means(pixels: &[Px], palette: &mut [Px], qp: &mut [u32], threshold: i32) {
    let n = palette.len();
    let mut avg = [vec![0u32; n], vec![0u32; n], vec![0u32; n]];
    let mut count = vec![0u32; n];
    let mut built: Option<Distances> = None;
    loop {
        match built.as_mut() {
            None => {
                // compute_palette_from_quantized_pixels (an index out of range returns early,
                // which cannot happen with the indices that the quantizers produce)
                let mut complete = true;
                for (i, &q) in qp.iter().enumerate() {
                    let q = q as usize;
                    if q >= n {
                        complete = false;
                        break;
                    }
                    for c in 0..3 {
                        avg[c][q] = avg[c][q].wrapping_add(pixels[i][c] as u32);
                    }
                    count[q] += 1;
                }
                if complete {
                    for i in 0..n {
                        for c in 0..3 {
                            palette[i][c] = average(avg[c][i], count[i]);
                        }
                    }
                }
                built = Some(Distances::build(palette));
            }
            Some(d) => {
                for i in 0..n {
                    for c in 0..3 {
                        palette[i][c] = average(avg[c][i], count[i]);
                    }
                }
                d.resort(palette);
            }
        }
        let d = built.as_ref().unwrap();
        // map_image_pixels_from_quantized_pixels
        let mut cache: std::collections::HashMap<u32, u32> = std::collections::HashMap::new();
        let mut changes = 0i32;
        for (i, &px) in pixels.iter().enumerate() {
            let best = match cache.get(&rgb_key(px)) {
                Some(&b) => b,
                None => {
                    let b = d.nearest(palette, px, qp[i]);
                    cache.insert(rgb_key(px), b);
                    b
                }
            };
            if qp[i] != best {
                changes += 1;
                let old = qp[i] as usize;
                let b = best as usize;
                for c in 0..3 {
                    avg[c][b] = avg[c][b].wrapping_add(px[c] as u32);
                    avg[c][old] = avg[c][old].wrapping_sub(px[c] as u32);
                }
                count[b] = count[b].wrapping_add(1);
                count[old] = count[old].wrapping_sub(1);
                qp[i] = best;
            }
        }
        if changes <= threshold {
            break;
        }
    }
}

/// `quantize`: median cut. `None` is the "quantization error" of the C code.
fn quantize_median_cut(pixels: &[Px], n_quant: i32, kmeans: i32) -> Option<(Vec<Px>, Vec<u32>)> {
    // create_pixel_hash
    let mut h = HashTable::new(HashKind::Scaled);
    for &p in pixels {
        h.count_pixel(p);
        while h.count > 65536 {
            h.scale += 1;
            h.rehash(true, h.len());
        }
    }
    // hash_to_list: every entry is prepended, so the lists run against the iteration order
    let mut mc = MedianCut { pl: Vec::with_capacity(h.count as usize), boxes: Vec::new() };
    let mut hl = [NONE; 3];
    let s = h.scale;
    for node in h.order() {
        let HashNode { key, value, .. } = h.nodes[node as usize];
        let q = [key[0] >> s, key[1] >> s, key[2] >> s, 0];
        let idx = mc.pl.len();
        mc.pl.push(PixelList { next: hl, prev: [NONE; 3], p: q, flag: false, count: value as i32 });
        for i in 0..3 {
            if hl[i] != NONE {
                mc.pl[hl[i]].prev[i] = idx;
            }
            hl[i] = idx;
        }
    }
    if hl[0] == NONE {
        return None;
    }
    for i in 0..3 {
        hl[i] = mc.mergesort(hl[i], i);
    }
    let root = mc.median_cut(hl, pixels.len() as u32, n_quant);
    let mut n_entries = 0u32;
    if !mc.annotate(root, &mut h, &mut n_entries) {
        return None;
    }
    // compute_palette_from_median_cut
    let n = n_entries as usize;
    let mut avg = [vec![0u32; n], vec![0u32; n], vec![0u32; n]];
    let mut count = vec![0u32; n];
    for &px in pixels {
        let e = h.lookup(px)? as usize;
        if e >= n {
            return None;
        }
        for c in 0..3 {
            avg[c][e] = avg[c][e].wrapping_add(px[c] as u32);
        }
        count[e] += 1;
    }
    let mut palette: Vec<Px> = (0..n).map(|i| [average(avg[0][i], count[i]), average(avg[1][i], count[i]), average(avg[2][i], count[i]), 0]).collect();
    let d = Distances::build(&palette);
    // map_image_pixels_from_median_box
    let mut qp = vec![0u32; pixels.len()];
    let mut cache: std::collections::HashMap<u32, u32> = std::collections::HashMap::new();
    for (i, &px) in pixels.iter().enumerate() {
        if let Some(&v) = cache.get(&rgb_key(px)) {
            qp[i] = v;
            continue;
        }
        let start = h.lookup(px)?;
        let best = d.nearest(&palette, px, start);
        qp[i] = best;
        cache.insert(rgb_key(px), best);
    }
    if kmeans > 0 {
        k_means(pixels, &mut palette, &mut qp, kmeans - 1);
    }
    Some((palette, qp))
}

/// `quantize2`: maximum coverage.
fn quantize_max_coverage(pixels: &[Px], n_quant: u32, kmeans: i32) -> Option<(Vec<Px>, Vec<u32>)> {
    let mut palette = vec![[0u8; 4]; n_quant as usize];
    let mut mean = [0u32; 3];
    let mut h = HashTable::new(HashKind::Unshifted);
    for &p in pixels {
        h.insert(p, 0xffff_ffff);
        for c in 0..3 {
            mean[c] = mean[c].wrapping_add(p[c] as u32);
        }
    }
    let np = pixels.len() as f64;
    let mut new: Px = [0; 4];
    for c in 0..3 {
        new[c] = crate::image::ops::c_int(0.5 + mean[c] as f64 / np) as u8;
    }
    let order = h.order();
    for i in 0..n_quant as usize {
        let mut furthest_distance = 0u32;
        let mut furthest_v = pixels.first().copied().unwrap_or([0; 4]);
        let second = i == 1;
        for &node in &order {
            let HashNode { key, value, .. } = h.nodes[node as usize];
            let mut old = value;
            let nd = dist_sqr(new, key);
            if second || nd < old {
                h.nodes[node as usize].value = nd;
                old = nd;
            }
            if old > furthest_distance {
                furthest_distance = old;
                furthest_v = key;
            }
        }
        palette[i] = furthest_v;
        new = furthest_v;
    }
    let d = Distances::build(&palette);
    let mut qp = vec![0u32; pixels.len()];
    let mut cache: std::collections::HashMap<u32, u32> = std::collections::HashMap::new();
    for (i, &px) in pixels.iter().enumerate() {
        let best = match cache.get(&rgb_key(px)) {
            Some(&b) => b,
            None => {
                let b = d.nearest(&palette, px, 0);
                cache.insert(rgb_key(px), b);
                b
            }
        };
        qp[i] = best;
    }
    if kmeans > 0 {
        k_means(pixels, &mut palette, &mut qp, kmeans - 1);
    }
    Some((palette, qp))
}

// ---------------------------------------------------------------------------------------------
// QuantOctree.c

/// `qsort` of the Microsoft C runtime (quicksort with median of three and a selection sort for
/// partitions of up to 8 elements), which Pillow's Windows build links.
pub fn msvc_qsort<T: Copy>(v: &mut [T], cmp: &impl Fn(&T, &T) -> i32) {
    const CUTOFF: usize = 8;
    let num = v.len();
    if num < 2 {
        return;
    }
    let shortsort = |v: &mut [T], lo: usize, mut hi: usize| {
        while hi > lo {
            let mut max = lo;
            for p in lo + 1..=hi {
                if cmp(&v[p], &v[max]) > 0 {
                    max = p;
                }
            }
            v.swap(max, hi);
            hi -= 1;
        }
    };
    let mut stack: Vec<(usize, usize)> = Vec::new();
    let (mut lo, mut hi) = (0usize, num - 1);
    loop {
        let size = hi - lo + 1;
        if size <= CUTOFF {
            shortsort(v, lo, hi);
        } else {
            let mut mid = lo + size / 2;
            if cmp(&v[lo], &v[mid]) > 0 {
                v.swap(lo, mid);
            }
            if cmp(&v[lo], &v[hi]) > 0 {
                v.swap(lo, hi);
            }
            if cmp(&v[mid], &v[hi]) > 0 {
                v.swap(mid, hi);
            }
            // loguy and higuy are signed so that higuy may step below lo
            let mut loguy = lo as isize;
            let mut higuy = hi as isize;
            let (lo_i, hi_i) = (lo as isize, hi as isize);
            loop {
                if (mid as isize) > loguy {
                    loop {
                        loguy += 1;
                        if !(loguy < mid as isize && cmp(&v[loguy as usize], &v[mid]) <= 0) {
                            break;
                        }
                    }
                }
                if (mid as isize) <= loguy {
                    loop {
                        loguy += 1;
                        if !(loguy <= hi_i && cmp(&v[loguy as usize], &v[mid]) <= 0) {
                            break;
                        }
                    }
                }
                loop {
                    higuy -= 1;
                    if !(higuy > mid as isize && cmp(&v[higuy as usize], &v[mid]) > 0) {
                        break;
                    }
                }
                if higuy < loguy {
                    break;
                }
                v.swap(loguy as usize, higuy as usize);
                if mid as isize == higuy {
                    mid = loguy as usize;
                }
            }
            higuy += 1;
            if (mid as isize) < higuy {
                loop {
                    higuy -= 1;
                    if !(higuy > mid as isize && cmp(&v[higuy as usize], &v[mid]) == 0) {
                        break;
                    }
                }
            }
            if (mid as isize) >= higuy {
                loop {
                    higuy -= 1;
                    if !(higuy > lo_i && cmp(&v[higuy as usize], &v[mid]) == 0) {
                        break;
                    }
                }
            }
            if higuy - lo_i >= hi_i - loguy {
                if lo_i < higuy {
                    stack.push((lo, higuy as usize));
                }
                if loguy < hi_i {
                    lo = loguy as usize;
                    continue;
                }
            } else {
                if loguy < hi_i {
                    stack.push((loguy as usize, hi));
                }
                if lo_i < higuy {
                    hi = higuy as usize;
                    continue;
                }
            }
        }
        match stack.pop() {
            Some((l, h)) => {
                lo = l;
                hi = h;
            }
            None => return,
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Bucket {
    count: u32,
    r: u64,
    g: u64,
    b: u64,
    a: u64,
}

struct Cube {
    bits: [u32; 4],
    width: [u32; 4],
    offset: [u32; 4],
    buckets: Vec<Bucket>,
}

impl Cube {
    fn new(r: u32, g: u32, b: u32, a: u32) -> Cube {
        let bits = [r, g, b, a];
        let width = [1 << r, 1 << g, 1 << b, 1 << a];
        let offset = [g + b + a, b + a, a, 0];
        let size = (width[0] * width[1] * width[2] * width[3]) as usize;
        Cube { bits, width, offset, buckets: vec![Bucket::default(); size] }
    }

    #[inline]
    fn pos(&self, c: [u32; 4]) -> usize {
        (c[0] << self.offset[0] | c[1] << self.offset[1] | c[2] << self.offset[2] | c[3] << self.offset[3]) as usize
    }

    #[inline]
    fn offset_of(&self, p: Px) -> usize {
        let sh = |i: usize| (p[i] as u32).checked_shr(8 - self.bits[i]).unwrap_or(0);
        self.pos([sh(0), sh(1), sh(2), sh(3)])
    }

    fn used(&self) -> usize {
        self.buckets.iter().filter(|b| b.count > 0).count()
    }

    /// `copy_color_cube`.
    fn copy(&self, r: u32, g: u32, b: u32, a: u32) -> Cube {
        let mut result = Cube::new(r, g, b, a);
        let mut src_reduce = [0u32; 4];
        let mut dst_reduce = [0u32; 4];
        let mut width = [0u32; 4];
        for i in 0..4 {
            if self.bits[i] > result.bits[i] {
                dst_reduce[i] = self.bits[i] - result.bits[i];
                width[i] = self.width[i];
            } else {
                src_reduce[i] = result.bits[i] - self.bits[i];
                width[i] = result.width[i];
            }
        }
        for r in 0..width[0] {
            for g in 0..width[1] {
                for b in 0..width[2] {
                    for a in 0..width[3] {
                        let c = [r, g, b, a];
                        let s = self.pos([c[0] >> src_reduce[0], c[1] >> src_reduce[1], c[2] >> src_reduce[2], c[3] >> src_reduce[3]]);
                        let d = result.pos([c[0] >> dst_reduce[0], c[1] >> dst_reduce[1], c[2] >> dst_reduce[2], c[3] >> dst_reduce[3]]);
                        let src = self.buckets[s];
                        let dst = &mut result.buckets[d];
                        dst.count = dst.count.wrapping_add(src.count);
                        dst.r = dst.r.wrapping_add(src.r);
                        dst.g = dst.g.wrapping_add(src.g);
                        dst.b = dst.b.wrapping_add(src.b);
                        dst.a = dst.a.wrapping_add(src.a);
                    }
                }
            }
        }
        result
    }
}

#[inline]
fn clip8(v: i32) -> u8 {
    v.clamp(0, 255) as u8
}

/// `avg_color_from_color_bucket` (single precision, as in C).
fn bucket_color(b: &Bucket) -> Px {
    let count = b.count as f32;
    if count != 0.0 {
        let f = |v: u64| clip8(crate::image::ops::c_int((v as f32 / count) as f64));
        [f(b.r), f(b.g), f(b.b), f(b.a)]
    } else {
        [0; 4]
    }
}

fn sorted_palette(cube: &Cube) -> Vec<Bucket> {
    let mut buckets = cube.buckets.clone();
    msvc_qsort(&mut buckets, &|a: &Bucket, b: &Bucket| b.count.wrapping_sub(a.count) as i32);
    buckets
}

fn subtract_buckets(cube: &mut Cube, buckets: &[Bucket]) {
    for s in buckets {
        if s.count == 0 {
            continue;
        }
        let p = bucket_color(s);
        let o = cube.offset_of(p);
        let m = &mut cube.buckets[o];
        m.count = m.count.wrapping_sub(s.count);
        m.r = m.r.wrapping_sub(s.r);
        m.g = m.g.wrapping_sub(s.g);
        m.b = m.b.wrapping_sub(s.b);
        m.a = m.a.wrapping_sub(s.a);
    }
}

fn add_lookup_buckets(cube: &mut Cube, palette: &[Bucket], n: usize, offset: usize) {
    for i in (offset..offset + n).rev() {
        let p = bucket_color(&palette[i]);
        let o = cube.offset_of(p);
        cube.buckets[o].count = i as u32;
    }
}

/// `quantize_octree`.
fn quantize_octree(pixels: &[Px], n_quant: usize, with_alpha: bool) -> (Vec<Px>, Vec<u32>) {
    let bits: [u32; 8] = if with_alpha { [3, 4, 3, 3, 2, 2, 2, 2] } else { [4, 4, 4, 0, 2, 2, 2, 0] };
    let mut fine = Cube::new(bits[0], bits[1], bits[2], bits[3]);
    for &p in pixels {
        let o = fine.offset_of(p);
        let b = &mut fine.buckets[o];
        b.count = b.count.wrapping_add(1);
        b.r += p[0] as u64;
        b.g += p[1] as u64;
        b.b += p[2] as u64;
        b.a += p[3] as u64;
    }
    let mut coarse = fine.copy(bits[4], bits[5], bits[6], bits[7]);
    let mut n_coarse = coarse.used().min(n_quant);
    let mut n_fine = n_quant - n_coarse;
    let fine_palette = sorted_palette(&fine);
    subtract_buckets(&mut coarse, &fine_palette[..n_fine]);
    while n_coarse > coarse.used() {
        let already = n_fine;
        n_coarse = coarse.used();
        n_fine = n_quant - n_coarse;
        subtract_buckets(&mut coarse, &fine_palette[already..n_fine]);
    }
    let coarse_palette = sorted_palette(&coarse);
    let mut palette_buckets: Vec<Bucket> = coarse_palette[..n_coarse].to_vec();
    palette_buckets.extend_from_slice(&fine_palette[..n_fine]);
    let mut coarse_lookup = Cube::new(bits[4], bits[5], bits[6], bits[7]);
    add_lookup_buckets(&mut coarse_lookup, &palette_buckets, n_coarse, 0);
    let mut lookup = coarse_lookup.copy(bits[0], bits[1], bits[2], bits[3]);
    add_lookup_buckets(&mut lookup, &palette_buckets, n_fine, n_coarse);
    let qp: Vec<u32> = pixels.iter().map(|&p| lookup.buckets[lookup.offset_of(p)].count).collect();
    let palette: Vec<Px> = palette_buckets.iter().take(n_quant).map(bucket_color).collect();
    (palette, qp)
}

// ---------------------------------------------------------------------------------------------
// ImagingQuantize and the Python layer

/// The quantization methods of `Image.Quantize`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    MedianCut = 0,
    MaxCoverage = 1,
    FastOctree = 2,
    LibImageQuant = 3,
}

impl Method {
    pub fn from_int(v: i64) -> Option<Method> {
        Some(match v {
            0 => Method::MedianCut,
            1 => Method::MaxCoverage,
            2 => Method::FastOctree,
            3 => Method::LibImageQuant,
            _ => return None,
        })
    }
}

fn mode_error() -> Error {
    Error::Value("image has wrong mode".into())
}

/// `ImagingQuantize(im, colors, mode, kmeans)`: a new `P` image (pixels and core palette).
/// `method` is the raw integer of the C interface.
pub fn quantize_core(im: &Image, colors: i32, method: i64, kmeans: i32) -> Result<Image> {
    if im.width == 0 || im.height == 0 {
        // `_quantize` of `_imaging.c` returns an empty image before any check
        return Ok(Image::new(Mode::P, im.width, im.height));
    }
    if !(1..=256).contains(&colors) {
        return Err(Error::Value("bad number of colors".into()));
    }
    if !matches!(im.mode, Mode::L | Mode::P | Mode::RGB | Mode::RGBA) {
        return Err(mode_error());
    }
    if im.mode == Mode::RGBA && method != 2 && method != 3 {
        return Err(mode_error());
    }
    let (w, h) = (im.width, im.height);
    if w > i32::MAX as usize / h {
        return Err(Error::Value("MemoryError".into()));
    }
    let n = w * h;
    let mut pixels: Vec<Px> = Vec::with_capacity(n);
    let mut with_alpha = false;
    match im.mode {
        Mode::L => pixels.extend(im.data.iter().map(|&v| [v, v, v, 255])),
        Mode::P => {
            let pal = im.palette.clone().unwrap_or_else(|| Palette::new(PaletteMode::Rgb));
            pixels.extend(im.data.iter().map(|&v| pal.entry(v as usize)));
        }
        _ => {
            with_alpha = im.mode == Mode::RGBA;
            let mut transparency = false;
            let (mut r, mut g, mut b) = (0u8, 0u8, 0u8);
            for c in im.data.chunks_exact(4) {
                let mut p: Px = [c[0], c[1], c[2], c[3]];
                if with_alpha {
                    if p[3] == 0 {
                        if !transparency {
                            transparency = true;
                            r = p[0];
                            g = p[1];
                            b = p[2];
                        } else {
                            p[0] = r;
                            p[1] = g;
                            p[2] = b;
                        }
                    }
                } else {
                    p[3] = 255;
                }
                pixels.push(p);
            }
        }
    }
    let result = match method {
        0 => quantize_median_cut(&pixels, colors, kmeans),
        1 => quantize_max_coverage(&pixels, colors as u32, kmeans),
        2 => Some(quantize_octree(&pixels, colors as usize, with_alpha)),
        3 => {
            return Err(Error::Value("dependency required by this method was not enabled at compile time".into()));
        }
        _ => None,
    };
    let (palette, qp) = result.ok_or_else(|| Error::Value("quantization error".into()))?;
    let mut out = Image::new(Mode::P, w, h);
    for (o, &q) in out.data.iter_mut().zip(&qp) {
        *o = q as u8;
    }
    let mut pal = Palette::new(if with_alpha { PaletteMode::Rgba } else { PaletteMode::Rgb });
    // the C palette has 256 entries; a longer one would overrun it
    let len = palette.len().min(256);
    for (i, p) in palette.iter().take(len).enumerate() {
        pal.colors[4 * i] = p[0];
        pal.colors[4 * i + 1] = p[1];
        pal.colors[4 * i + 2] = p[2];
        if with_alpha {
            pal.colors[4 * i + 3] = p[3];
        }
    }
    pal.size = len;
    out.palette = Some(pal);
    Ok(out)
}

/// `_new`: the result keeps `info` (and transparency) of the source image.
fn keep_info(out: &mut Image, src: &Image) {
    out.info = src.info.clone();
    out.info.retain(|(k, _)| k != PY_PALETTE && k != PY_NO_PALETTE);
    out.transparency = src.transparency.clone();
    out.format = None;
}

/// `image.quantize(colors, method, kmeans)` without a reference palette and without dithering
/// (which only matters with a palette). `method` is `None` for the default.
pub fn quantize(im: &Image, colors: i32, method: Option<i64>, kmeans: i32) -> Result<Image> {
    let method = method.unwrap_or(if im.mode == Mode::RGBA { 2 } else { 0 });
    if im.mode == Mode::RGBA && method != 2 && method != 3 {
        return Err(Error::Value(
            "Fast Octree (method == 2) and libimagequant (method == 3) are the only valid methods for quantizing RGBA images".into(),
        ));
    }
    if kmeans < 0 {
        return Err(Error::Value("kmeans must not be negative".into()));
    }
    let mut out = quantize_core(im, colors, method, kmeans)?;
    keep_info(&mut out, im);
    Ok(out)
}

/// `ImagePalette.getcolor(color, image)` for an RGB palette given as bytes: the index of the
/// colour, allocating an entry if needed; `None` where Python raises `ValueError`.
fn palette_getcolor(palette: &mut Vec<u8>, color: [u8; 3], image: &Image) -> Option<usize> {
    for (i, e) in palette.chunks_exact(3).enumerate() {
        if e == color {
            return Some(i);
        }
    }
    // _new_color_index
    let mut index = palette.len() / 3;
    let special = |i: usize| -> bool {
        let is = |v: Option<&InfoValue>| matches!(v, Some(InfoValue::Int(x)) if *x == i as i64);
        is(image.info_get("background")) || matches!(image.transparency, Some(Transparency::Index(t)) if t as usize == i)
    };
    while special(index) {
        palette.extend_from_slice(&[0, 0, 0]);
        index += 1;
    }
    if index >= 256 {
        let mut hist = [0u64; 256];
        for &v in &image.data {
            hist[v as usize] += 1;
        }
        for i in (0..256).rev() {
            if hist[i] == 0 && !special(i) {
                index = i;
                break;
            }
        }
        if index >= 256 {
            return None;
        }
    }
    if index * 3 < palette.len() {
        palette[index * 3..index * 3 + 3].copy_from_slice(&color);
    } else {
        palette.extend_from_slice(&color);
    }
    Some(index)
}

/// `image.convert("P", palette=Image.Palette.ADAPTIVE, colors=colors)`.
pub fn convert_adaptive(im: &Image, colors: i32) -> Result<Image> {
    if im.mode == Mode::P {
        return Ok(super::ops::copy(im));
    }
    if im.mode == Mode::RGBA {
        return quantize(im, colors, None, 0);
    }
    let mut trns: Option<[u8; 3]> = None;
    let mut delete_trns = false;
    if let Some(t) = &im.transparency {
        if matches!(im.mode, Mode::L | Mode::RGB) {
            match t {
                Transparency::Bytes(_) => delete_trns = true,
                Transparency::Index(v) => {
                    trns = Some(match im.mode {
                        Mode::L => {
                            let v = (*v).min(255) as u8;
                            [v, v, v]
                        }
                        // an integer colour of an RGB image is packed as 0xAABBGGRR
                        _ => [*v as u8, (*v >> 8) as u8, (*v >> 16) as u8],
                    });
                }
                Transparency::Rgb(r, g, b) => {
                    let c = |v: u32| v.min(255) as u8;
                    trns = Some(match im.mode {
                        Mode::L => {
                            // putpixel of a tuple into an L image takes its first item
                            let v = c(*r);
                            [v, v, v]
                        }
                        _ => [c(*r), c(*g), c(*b)],
                    });
                }
            }
        }
    }
    let mut out = quantize_core(im, colors, 0, 0)?;
    keep_info(&mut out, im);
    if delete_trns {
        out.transparency = None;
    }
    if let Some(color) = trns {
        let mut bytes = out.palette.as_ref().unwrap().rgb_bytes();
        match palette_getcolor(&mut bytes, color, &out) {
            Some(index) => {
                out.transparency = Some(Transparency::Index(index as u32));
                if bytes != out.palette.as_ref().unwrap().rgb_bytes() {
                    // the dirty Python palette is written to the core when the image is loaded
                    out.palette = Some(Palette::from_raw(PaletteMode::Rgb, &bytes, 3));
                }
            }
            None => out.transparency = None,
        }
    }
    Ok(out)
}

/// `GifImagePlugin._normalize_mode` for images whose mode base is `RGB`.
pub fn gif_normalize_rgb(im: &Image) -> Result<Image> {
    let mut out = convert_adaptive(im, 256)?;
    let pal = out.palette.as_ref().unwrap();
    if pal.mode == PaletteMode::Rgba {
        // the first colour of `palette.colors` with alpha 0 is the first such entry
        if let Some(i) = (0..pal.size).find(|&i| pal.colors[4 * i + 3] == 0) {
            out.transparency = Some(Transparency::Index(i as u32));
        }
    }
    Ok(out)
}
