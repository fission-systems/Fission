//! zlib-format deflate that reproduces zlib's level-6 output byte for byte.
//!
//! A `.sla` image is the `sla\x04` header followed by the packed element
//! stream compressed with zlib at the default level. Every checked-in image
//! is exactly what zlib 1.2.12 to 1.3.1 produce at level 6, and other deflate
//! implementations choose different matches and block boundaries, so this is
//! a transcription of zlib's own algorithm restricted to that configuration:
//! window bits 15, memory level 8, the default strategy, `deflate_slow` with
//! level 6's lazy-match parameters, and the whole input available at once
//! (`deflate` with `Z_FINISH`). zlib's output does not depend on how the input
//! is split across calls, so this matches a streaming writer too.
//!
//! Transcribed from zlib 1.3.1 `deflate.c` and `trees.c`:
//!
//! > Copyright (C) 1995-2024 Jean-loup Gailly and Mark Adler
//! >
//! > This software is provided 'as-is', without any express or implied
//! > warranty. In no event will the authors be held liable for any damages
//! > arising from the use of this software.
//! >
//! > Permission is granted to anyone to use this software for any purpose,
//! > including commercial applications, and to alter it and redistribute it
//! > freely, subject to the following restrictions:
//! >
//! > 1. The origin of this software must not be misrepresented; you must not
//! >    claim that you wrote the original software. If you use this software
//! >    in a product, an acknowledgment in the product documentation would be
//! >    appreciated but is not required.
//! > 2. Altered source versions must be plainly marked as such, and must not be
//! >    misrepresented as being the original software.
//! > 3. This notice may not be removed or altered from any source distribution.
//!
//! This is an altered version: a Rust transcription of the parts above, not
//! zlib itself. `ct_data`'s unions are kept as two shared fields (`fc` holds a
//! frequency, then a code; `dl` a parent, then a length) because the Huffman
//! construction relies on one overwriting the other.

const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;
const W_BITS: usize = 15;
const W_SIZE: usize = 1 << W_BITS;
const W_MASK: usize = W_SIZE - 1;
const WINDOW_SIZE: usize = 2 * W_SIZE;
const MEM_LEVEL: usize = 8;
const HASH_BITS: usize = MEM_LEVEL + 7;
const HASH_SIZE: usize = 1 << HASH_BITS;
const HASH_MASK: usize = HASH_SIZE - 1;
const HASH_SHIFT: usize = (HASH_BITS + MIN_MATCH - 1) / MIN_MATCH;
const MIN_LOOKAHEAD: usize = MAX_MATCH + MIN_MATCH + 1;
const MAX_DIST: usize = W_SIZE - MIN_LOOKAHEAD;
const LIT_BUFSIZE: usize = 1 << (MEM_LEVEL + 6);
/// The symbol buffer is full at `lit_bufsize - 1` symbols (`sym_end`).
const SYM_END: usize = LIT_BUFSIZE - 1;
const TOO_FAR: usize = 4096;

// Level 6 in zlib's configuration table.
const GOOD_MATCH: usize = 8;
const MAX_LAZY_MATCH: usize = 16;
const NICE_MATCH: usize = 128;
const MAX_CHAIN: usize = 128;
const LEVEL_FLAGS: u16 = 2;

const LENGTH_CODES: usize = 29;
const LITERALS: usize = 256;
const L_CODES: usize = LITERALS + 1 + LENGTH_CODES;
const D_CODES: usize = 30;
const BL_CODES: usize = 19;
const HEAP_SIZE: usize = 2 * L_CODES + 1;
const MAX_BITS: usize = 15;
const MAX_BL_BITS: usize = 7;
const END_BLOCK: usize = 256;
const REP_3_6: usize = 16;
const REPZ_3_10: usize = 17;
const REPZ_11_138: usize = 18;
const BUF_SIZE: i32 = 16;
const STORED_BLOCK: u32 = 0;
const STATIC_TREES: u32 = 1;
const DYN_TREES: u32 = 2;

const EXTRA_LBITS: [usize; LENGTH_CODES] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const EXTRA_DBITS: [usize; D_CODES] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const EXTRA_BLBITS: [usize; BL_CODES] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 7];
const BL_ORDER: [usize; BL_CODES] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// `ct_data`: `fc` is `Freq` and later `Code`, `dl` is `Dad` and later `Len`.
#[derive(Clone, Copy, Default)]
struct Ct {
    fc: u16,
    dl: u16,
}

/// The tables zlib's `tr_static_init` builds (`trees.h`).
struct StaticTables {
    ltree: [Ct; L_CODES + 2],
    dtree: [Ct; D_CODES],
    dist_code: [u8; 512],
    length_code: [u8; MAX_MATCH - MIN_MATCH + 1],
    base_length: [usize; LENGTH_CODES],
    base_dist: [usize; D_CODES],
}

impl StaticTables {
    fn new() -> Self {
        let mut t = StaticTables {
            ltree: [Ct::default(); L_CODES + 2],
            dtree: [Ct::default(); D_CODES],
            dist_code: [0; 512],
            length_code: [0; MAX_MATCH - MIN_MATCH + 1],
            base_length: [0; LENGTH_CODES],
            base_dist: [0; D_CODES],
        };
        let mut length = 0;
        let mut code = 0;
        while code < LENGTH_CODES - 1 {
            t.base_length[code] = length;
            for _ in 0..(1 << EXTRA_LBITS[code]) {
                t.length_code[length] = code as u8;
                length += 1;
            }
            code += 1;
        }
        // Length 258 is code 285, not 284 + extra bits.
        t.length_code[length - 1] = code as u8;
        let mut dist = 0;
        code = 0;
        while code < 16 {
            t.base_dist[code] = dist;
            for _ in 0..(1 << EXTRA_DBITS[code]) {
                t.dist_code[dist] = code as u8;
                dist += 1;
            }
            code += 1;
        }
        dist >>= 7;
        while code < D_CODES {
            t.base_dist[code] = dist << 7;
            for _ in 0..(1 << (EXTRA_DBITS[code] - 7)) {
                t.dist_code[256 + dist] = code as u8;
                dist += 1;
            }
            code += 1;
        }
        let mut bl_count = [0u16; MAX_BITS + 1];
        for n in 0..L_CODES + 2 {
            let len = match n {
                0..=143 => 8,
                144..=255 => 9,
                256..=279 => 7,
                _ => 8,
            };
            t.ltree[n].dl = len;
            bl_count[len as usize] += 1;
        }
        gen_codes(&mut t.ltree, L_CODES + 1, &bl_count);
        for (n, ct) in t.dtree.iter_mut().enumerate() {
            ct.dl = 5;
            ct.fc = bi_reverse(n as u32, 5) as u16;
        }
        t
    }

    fn d_code(&self, dist: usize) -> usize {
        if dist < 256 {
            self.dist_code[dist] as usize
        } else {
            self.dist_code[256 + (dist >> 7)] as usize
        }
    }
}

fn bi_reverse(mut code: u32, mut len: i32) -> u32 {
    let mut res = 0u32;
    loop {
        res |= code & 1;
        code >>= 1;
        res <<= 1;
        len -= 1;
        if len <= 0 {
            break;
        }
    }
    res >> 1
}

fn gen_codes(tree: &mut [Ct], max_code: usize, bl_count: &[u16; MAX_BITS + 1]) {
    let mut next_code = [0u16; MAX_BITS + 1];
    let mut code: u32 = 0;
    for bits in 1..=MAX_BITS {
        code = (code + u32::from(bl_count[bits - 1])) << 1;
        next_code[bits] = code as u16;
    }
    for ct in tree.iter_mut().take(max_code + 1) {
        let len = ct.dl as usize;
        if len == 0 {
            continue;
        }
        ct.fc = bi_reverse(u32::from(next_code[len]), len as i32) as u16;
        next_code[len] = next_code[len].wrapping_add(1);
    }
}

/// `static_tree_desc`.
struct StaticDesc<'a> {
    static_tree: Option<&'a [Ct]>,
    extra_bits: &'a [usize],
    extra_base: usize,
    elems: usize,
    max_length: usize,
}

/// The Huffman scratch state of `deflate_state`.
struct Huffman {
    heap: [usize; HEAP_SIZE],
    heap_len: usize,
    heap_max: usize,
    depth: [u8; HEAP_SIZE],
    bl_count: [u16; MAX_BITS + 1],
    opt_len: u64,
    static_len: u64,
}

impl Huffman {
    fn smaller(&self, tree: &[Ct], n: usize, m: usize) -> bool {
        tree[n].fc < tree[m].fc || (tree[n].fc == tree[m].fc && self.depth[n] <= self.depth[m])
    }

    fn pqdownheap(&mut self, tree: &[Ct], mut k: usize) {
        let v = self.heap[k];
        let mut j = k << 1;
        while j <= self.heap_len {
            if j < self.heap_len && self.smaller(tree, self.heap[j + 1], self.heap[j]) {
                j += 1;
            }
            if self.smaller(tree, v, self.heap[j]) {
                break;
            }
            self.heap[k] = self.heap[j];
            k = j;
            j <<= 1;
        }
        self.heap[k] = v;
    }

    fn gen_bitlen(&mut self, tree: &mut [Ct], max_code: usize, desc: &StaticDesc<'_>) {
        let max_length = desc.max_length;
        let mut overflow = 0i32;
        self.bl_count = [0; MAX_BITS + 1];
        // The root of the heap has length 0.
        tree[self.heap[self.heap_max]].dl = 0;
        let mut h = self.heap_max + 1;
        while h < HEAP_SIZE {
            let n = self.heap[h];
            let mut bits = tree[tree[n].dl as usize].dl as usize + 1;
            if bits > max_length {
                bits = max_length;
                overflow += 1;
            }
            tree[n].dl = bits as u16;
            h += 1;
            if n > max_code {
                continue; // not a leaf
            }
            self.bl_count[bits] += 1;
            let xbits = if n >= desc.extra_base {
                desc.extra_bits[n - desc.extra_base]
            } else {
                0
            };
            let f = u64::from(tree[n].fc);
            self.opt_len = self.opt_len.wrapping_add(f * (bits + xbits) as u64);
            if let Some(stree) = desc.static_tree {
                self.static_len = self
                    .static_len
                    .wrapping_add(f * (stree[n].dl as usize + xbits) as u64);
            }
        }
        if overflow == 0 {
            return;
        }
        loop {
            let mut bits = max_length - 1;
            while self.bl_count[bits] == 0 {
                bits -= 1;
            }
            self.bl_count[bits] -= 1;
            self.bl_count[bits + 1] += 2;
            self.bl_count[max_length] -= 1;
            overflow -= 2;
            if overflow <= 0 {
                break;
            }
        }
        let mut bits = max_length;
        while bits != 0 {
            let mut n = self.bl_count[bits];
            while n != 0 {
                h -= 1;
                let m = self.heap[h];
                if m > max_code {
                    continue;
                }
                if tree[m].dl as usize != bits {
                    let delta = (bits as u64).wrapping_sub(u64::from(tree[m].dl));
                    self.opt_len = self
                        .opt_len
                        .wrapping_add(delta.wrapping_mul(u64::from(tree[m].fc)));
                    tree[m].dl = bits as u16;
                }
                n -= 1;
            }
            bits -= 1;
        }
    }

    /// `build_tree`; returns the descriptor's `max_code`.
    fn build_tree(&mut self, tree: &mut [Ct], desc: &StaticDesc<'_>) -> usize {
        let elems = desc.elems;
        let mut max_code: isize = -1;
        self.heap_len = 0;
        self.heap_max = HEAP_SIZE;
        for n in 0..elems {
            if tree[n].fc != 0 {
                self.heap_len += 1;
                self.heap[self.heap_len] = n;
                max_code = n as isize;
                self.depth[n] = 0;
            } else {
                tree[n].dl = 0;
            }
        }
        // Force at least two codes of non-zero frequency.
        while self.heap_len < 2 {
            let node = if max_code < 2 {
                max_code += 1;
                max_code as usize
            } else {
                0
            };
            self.heap_len += 1;
            self.heap[self.heap_len] = node;
            tree[node].fc = 1;
            self.depth[node] = 0;
            self.opt_len = self.opt_len.wrapping_sub(1);
            if let Some(stree) = desc.static_tree {
                self.static_len = self.static_len.wrapping_sub(u64::from(stree[node].dl));
            }
        }
        let max_code = max_code as usize;
        let mut n = self.heap_len / 2;
        while n >= 1 {
            self.pqdownheap(tree, n);
            n -= 1;
        }
        let mut node = elems;
        loop {
            // pqremove
            let n = self.heap[1];
            self.heap[1] = self.heap[self.heap_len];
            self.heap_len -= 1;
            self.pqdownheap(tree, 1);
            let m = self.heap[1];
            self.heap_max -= 1;
            self.heap[self.heap_max] = n;
            self.heap_max -= 1;
            self.heap[self.heap_max] = m;
            tree[node].fc = tree[n].fc.wrapping_add(tree[m].fc);
            self.depth[node] = self.depth[n].max(self.depth[m]) + 1;
            tree[n].dl = node as u16;
            tree[m].dl = node as u16;
            self.heap[1] = node;
            node += 1;
            self.pqdownheap(tree, 1);
            if self.heap_len < 2 {
                break;
            }
        }
        self.heap_max -= 1;
        self.heap[self.heap_max] = self.heap[1];
        self.gen_bitlen(tree, max_code, desc);
        gen_codes(tree, max_code, &self.bl_count);
        max_code
    }
}

/// The bit buffer and pending output.
struct BitWriter {
    out: Vec<u8>,
    bi_buf: u16,
    bi_valid: i32,
}

impl BitWriter {
    fn put_short(&mut self, w: u16) {
        self.out.push(w as u8);
        self.out.push((w >> 8) as u8);
    }

    fn put_short_msb(&mut self, b: u16) {
        self.out.push((b >> 8) as u8);
        self.out.push(b as u8);
    }

    fn send_bits(&mut self, value: u32, length: i32) {
        if self.bi_valid > BUF_SIZE - length {
            let val = value as u16;
            self.bi_buf |= ((u32::from(val) << self.bi_valid) & 0xffff) as u16;
            self.put_short(self.bi_buf);
            self.bi_buf = val >> (BUF_SIZE - self.bi_valid);
            self.bi_valid += length - BUF_SIZE;
        } else {
            self.bi_buf |= ((u32::from(value as u16) << self.bi_valid) & 0xffff) as u16;
            self.bi_valid += length;
        }
    }

    fn send_code(&mut self, c: usize, tree: &[Ct]) {
        self.send_bits(u32::from(tree[c].fc), i32::from(tree[c].dl));
    }

    fn bi_windup(&mut self) {
        if self.bi_valid > 8 {
            self.put_short(self.bi_buf);
        } else if self.bi_valid > 0 {
            self.out.push(self.bi_buf as u8);
        }
        self.bi_buf = 0;
        self.bi_valid = 0;
    }
}

struct Deflate<'a> {
    input: &'a [u8],
    next_in: usize,
    window: Vec<u8>,
    prev: Vec<u16>,
    head: Vec<u16>,
    ins_h: usize,
    block_start: i64,
    match_length: usize,
    prev_match: usize,
    match_available: bool,
    strstart: usize,
    match_start: usize,
    lookahead: usize,
    prev_length: usize,
    insert: usize,
    syms: Vec<(u16, u8)>,
    dyn_ltree: [Ct; HEAP_SIZE],
    dyn_dtree: [Ct; 2 * D_CODES + 1],
    bl_tree: [Ct; 2 * BL_CODES + 1],
    huff: Huffman,
    bits: BitWriter,
    tables: &'static StaticTables,
}

impl<'a> Deflate<'a> {
    fn static_tables() -> &'static StaticTables {
        static TABLES: std::sync::OnceLock<StaticTables> = std::sync::OnceLock::new();
        TABLES.get_or_init(StaticTables::new)
    }

    fn new(input: &'a [u8]) -> Self {
        let mut s = Deflate {
            input,
            next_in: 0,
            window: vec![0; WINDOW_SIZE],
            prev: vec![0; W_SIZE],
            head: vec![0; HASH_SIZE],
            ins_h: 0,
            block_start: 0,
            match_length: MIN_MATCH - 1,
            prev_match: 0,
            match_available: false,
            strstart: 0,
            match_start: 0,
            lookahead: 0,
            prev_length: MIN_MATCH - 1,
            insert: 0,
            syms: Vec::with_capacity(SYM_END),
            dyn_ltree: [Ct::default(); HEAP_SIZE],
            dyn_dtree: [Ct::default(); 2 * D_CODES + 1],
            bl_tree: [Ct::default(); 2 * BL_CODES + 1],
            huff: Huffman {
                heap: [0; HEAP_SIZE],
                heap_len: 0,
                heap_max: 0,
                depth: [0; HEAP_SIZE],
                bl_count: [0; MAX_BITS + 1],
                opt_len: 0,
                static_len: 0,
            },
            bits: BitWriter {
                out: Vec::with_capacity(input.len() / 4 + 64),
                bi_buf: 0,
                bi_valid: 0,
            },
            tables: Self::static_tables(),
        };
        s.init_block();
        s
    }

    fn init_block(&mut self) {
        for ct in &mut self.dyn_ltree[..L_CODES] {
            ct.fc = 0;
        }
        for ct in &mut self.dyn_dtree[..D_CODES] {
            ct.fc = 0;
        }
        for ct in &mut self.bl_tree[..BL_CODES] {
            ct.fc = 0;
        }
        self.dyn_ltree[END_BLOCK].fc = 1;
        self.huff.opt_len = 0;
        self.huff.static_len = 0;
        self.syms.clear();
    }

    fn update_hash(h: usize, c: u8) -> usize {
        ((h << HASH_SHIFT) ^ usize::from(c)) & HASH_MASK
    }

    /// `INSERT_STRING`: insert `window[s..s+3]` and return the old chain head.
    fn insert_string(&mut self, s: usize) -> usize {
        self.ins_h = Self::update_hash(self.ins_h, self.window[s + MIN_MATCH - 1]);
        let head = self.head[self.ins_h];
        self.prev[s & W_MASK] = head;
        self.head[self.ins_h] = s as u16;
        usize::from(head)
    }

    fn slide_hash(&mut self) {
        let slide = |m: &mut u16| {
            *m = if usize::from(*m) >= W_SIZE {
                (usize::from(*m) - W_SIZE) as u16
            } else {
                0
            };
        };
        self.head.iter_mut().for_each(slide);
        self.prev.iter_mut().for_each(slide);
    }

    fn fill_window(&mut self) {
        loop {
            let mut more = WINDOW_SIZE - self.lookahead - self.strstart;
            // If the window is almost full and there is insufficient
            // lookahead, move the upper half to the lower one.
            if self.strstart >= W_SIZE + MAX_DIST {
                self.window.copy_within(W_SIZE..W_SIZE + (W_SIZE - more), 0);
                self.match_start = self.match_start.wrapping_sub(W_SIZE);
                self.strstart -= W_SIZE;
                self.block_start -= W_SIZE as i64;
                if self.insert > self.strstart {
                    self.insert = self.strstart;
                }
                self.slide_hash();
                more += W_SIZE;
            }
            let avail_in = self.input.len() - self.next_in;
            if avail_in == 0 {
                break;
            }
            // read_buf
            let n = avail_in.min(more);
            let at = self.strstart + self.lookahead;
            self.window[at..at + n].copy_from_slice(&self.input[self.next_in..self.next_in + n]);
            self.next_in += n;
            self.lookahead += n;

            // Initialize the hash value now that we have some input.
            if self.lookahead + self.insert >= MIN_MATCH {
                let mut s = self.strstart - self.insert;
                self.ins_h = usize::from(self.window[s]);
                self.ins_h = Self::update_hash(self.ins_h, self.window[s + 1]);
                while self.insert != 0 {
                    self.ins_h = Self::update_hash(self.ins_h, self.window[s + MIN_MATCH - 1]);
                    self.prev[s & W_MASK] = self.head[self.ins_h];
                    self.head[self.ins_h] = s as u16;
                    s += 1;
                    self.insert -= 1;
                    if self.lookahead + self.insert < MIN_MATCH {
                        break;
                    }
                }
            }
            if !(self.lookahead < MIN_LOOKAHEAD && self.next_in < self.input.len()) {
                break;
            }
        }
        // zlib zeroes never-written bytes past the data (`high_water`); the
        // window here starts zeroed, so those bytes already read as zero.
    }

    fn longest_match(&mut self, mut cur_match: usize) -> usize {
        let mut chain_length = MAX_CHAIN;
        let scan = self.strstart;
        let mut best_len = self.prev_length;
        let mut nice_match = NICE_MATCH;
        let limit = if self.strstart > MAX_DIST {
            self.strstart - MAX_DIST
        } else {
            0
        };
        let strend = self.strstart + MAX_MATCH;
        let w = &self.window;
        let mut scan_end1 = w[scan + best_len - 1];
        let mut scan_end = w[scan + best_len];
        if self.prev_length >= GOOD_MATCH {
            chain_length >>= 2;
        }
        if nice_match > self.lookahead {
            nice_match = self.lookahead;
        }
        loop {
            let m = cur_match;
            if w[m + best_len] == scan_end
                && w[m + best_len - 1] == scan_end1
                && w[m] == w[scan]
                && w[m + 1] == w[scan + 1]
            {
                // scan[2] and match[2] are equal: same hash, HASH_BITS >= 8.
                let mut s = scan + 2;
                let mut mm = m + 2;
                loop {
                    let mut equal = true;
                    for _ in 0..8 {
                        s += 1;
                        mm += 1;
                        if w[s] != w[mm] {
                            equal = false;
                            break;
                        }
                    }
                    if !equal || s >= strend {
                        break;
                    }
                }
                let len = MAX_MATCH - (strend - s);
                if len > best_len {
                    self.match_start = cur_match;
                    best_len = len;
                    if len >= nice_match {
                        break;
                    }
                    scan_end1 = w[scan + best_len - 1];
                    scan_end = w[scan + best_len];
                }
            }
            cur_match = usize::from(self.prev[cur_match & W_MASK]);
            if cur_match <= limit {
                break;
            }
            chain_length -= 1;
            if chain_length == 0 {
                break;
            }
        }
        best_len.min(self.lookahead)
    }

    fn tally_lit(&mut self, c: u8) -> bool {
        self.syms.push((0, c));
        self.dyn_ltree[usize::from(c)].fc += 1;
        self.syms.len() == SYM_END
    }

    fn tally_dist(&mut self, dist: usize, len: usize) -> bool {
        self.syms.push((dist as u16, len as u8));
        let lcode = self.tables.length_code[len] as usize;
        self.dyn_ltree[lcode + LITERALS + 1].fc += 1;
        let dcode = self.tables.d_code(dist - 1);
        self.dyn_dtree[dcode].fc += 1;
        self.syms.len() == SYM_END
    }

    fn deflate_slow(&mut self) {
        loop {
            // Always keep enough lookahead, except at the end of the input.
            if self.lookahead < MIN_LOOKAHEAD {
                self.fill_window();
                if self.lookahead == 0 {
                    break;
                }
            }
            let mut hash_head = 0;
            if self.lookahead >= MIN_MATCH {
                hash_head = self.insert_string(self.strstart);
            }
            self.prev_length = self.match_length;
            self.prev_match = self.match_start;
            self.match_length = MIN_MATCH - 1;
            if hash_head != 0
                && self.prev_length < MAX_LAZY_MATCH
                && self.strstart - hash_head <= MAX_DIST
            {
                self.match_length = self.longest_match(hash_head);
                if self.match_length <= 5
                    && self.match_length == MIN_MATCH
                    && self.strstart.wrapping_sub(self.match_start) > TOO_FAR
                {
                    self.match_length = MIN_MATCH - 1;
                }
            }
            if self.prev_length >= MIN_MATCH && self.match_length <= self.prev_length {
                // The previous match is not beaten: emit it.
                let max_insert = self.strstart + self.lookahead - MIN_MATCH;
                let bflush = self.tally_dist(
                    self.strstart - 1 - self.prev_match,
                    self.prev_length - MIN_MATCH,
                );
                self.lookahead -= self.prev_length - 1;
                self.prev_length -= 2;
                loop {
                    self.strstart += 1;
                    if self.strstart <= max_insert {
                        self.insert_string(self.strstart);
                    }
                    self.prev_length -= 1;
                    if self.prev_length == 0 {
                        break;
                    }
                }
                self.match_available = false;
                self.match_length = MIN_MATCH - 1;
                self.strstart += 1;
                if bflush {
                    self.flush_block(false);
                }
            } else if self.match_available {
                let bflush = self.tally_lit(self.window[self.strstart - 1]);
                if bflush {
                    self.flush_block(false);
                }
                self.strstart += 1;
                self.lookahead -= 1;
            } else {
                self.match_available = true;
                self.strstart += 1;
                self.lookahead -= 1;
            }
        }
        if self.match_available {
            self.tally_lit(self.window[self.strstart - 1]);
            self.match_available = false;
        }
        self.insert = self.strstart.min(MIN_MATCH - 1);
        self.flush_block(true);
    }

    /// `FLUSH_BLOCK_ONLY`.
    fn flush_block(&mut self, last: bool) {
        let buf = (self.block_start >= 0).then_some(self.block_start as usize);
        let stored_len = (self.strstart as i64 - self.block_start) as u64;
        self.tr_flush_block(buf, stored_len, last);
        self.block_start = self.strstart as i64;
    }

    fn scan_tree(bl_tree: &mut [Ct], tree: &mut [Ct], max_code: usize) {
        let mut prevlen: i32 = -1;
        let mut nextlen = i32::from(tree[0].dl);
        let mut count = 0;
        let (mut max_count, mut min_count) = if nextlen == 0 { (138, 3) } else { (7, 4) };
        tree[max_code + 1].dl = 0xffff; // guard
        for n in 0..=max_code {
            let curlen = nextlen;
            nextlen = i32::from(tree[n + 1].dl);
            count += 1;
            if count < max_count && curlen == nextlen {
                continue;
            } else if count < min_count {
                bl_tree[curlen as usize].fc += count as u16;
            } else if curlen != 0 {
                if curlen != prevlen {
                    bl_tree[curlen as usize].fc += 1;
                }
                bl_tree[REP_3_6].fc += 1;
            } else if count <= 10 {
                bl_tree[REPZ_3_10].fc += 1;
            } else {
                bl_tree[REPZ_11_138].fc += 1;
            }
            count = 0;
            prevlen = curlen;
            (max_count, min_count) = if nextlen == 0 {
                (138, 3)
            } else if curlen == nextlen {
                (6, 3)
            } else {
                (7, 4)
            };
        }
    }

    fn send_tree(bits: &mut BitWriter, bl_tree: &[Ct], tree: &[Ct], max_code: usize) {
        let mut prevlen: i32 = -1;
        let mut nextlen = i32::from(tree[0].dl);
        let mut count: i32 = 0;
        let (mut max_count, mut min_count) = if nextlen == 0 { (138, 3) } else { (7, 4) };
        for n in 0..=max_code {
            let curlen = nextlen;
            nextlen = i32::from(tree[n + 1].dl);
            count += 1;
            if count < max_count && curlen == nextlen {
                continue;
            } else if count < min_count {
                loop {
                    bits.send_code(curlen as usize, bl_tree);
                    count -= 1;
                    if count == 0 {
                        break;
                    }
                }
            } else if curlen != 0 {
                if curlen != prevlen {
                    bits.send_code(curlen as usize, bl_tree);
                    count -= 1;
                }
                bits.send_code(REP_3_6, bl_tree);
                bits.send_bits((count - 3) as u32, 2);
            } else if count <= 10 {
                bits.send_code(REPZ_3_10, bl_tree);
                bits.send_bits((count - 3) as u32, 3);
            } else {
                bits.send_code(REPZ_11_138, bl_tree);
                bits.send_bits((count - 11) as u32, 7);
            }
            count = 0;
            prevlen = curlen;
            (max_count, min_count) = if nextlen == 0 {
                (138, 3)
            } else if curlen == nextlen {
                (6, 3)
            } else {
                (7, 4)
            };
        }
    }

    fn compress_block(&mut self, dynamic: bool) {
        let t = &self.tables;
        let (ltree, dtree): (&[Ct], &[Ct]) = if dynamic {
            (&self.dyn_ltree, &self.dyn_dtree)
        } else {
            (&t.ltree, &t.dtree)
        };
        for &(dist, lc) in &self.syms {
            let mut dist = usize::from(dist);
            let lc = usize::from(lc);
            if dist == 0 {
                self.bits.send_code(lc, ltree);
            } else {
                let code = t.length_code[lc] as usize;
                self.bits.send_code(code + LITERALS + 1, ltree);
                let extra = EXTRA_LBITS[code];
                if extra != 0 {
                    self.bits
                        .send_bits((lc - t.base_length[code]) as u32, extra as i32);
                }
                dist -= 1;
                let code = t.d_code(dist);
                self.bits.send_code(code, dtree);
                let extra = EXTRA_DBITS[code];
                if extra != 0 {
                    self.bits
                        .send_bits((dist - t.base_dist[code]) as u32, extra as i32);
                }
            }
        }
        self.bits.send_code(END_BLOCK, ltree);
    }

    fn tr_flush_block(&mut self, buf: Option<usize>, stored_len: u64, last: bool) {
        let l_desc = StaticDesc {
            static_tree: Some(&self.tables.ltree),
            extra_bits: &EXTRA_LBITS,
            extra_base: LITERALS + 1,
            elems: L_CODES,
            max_length: MAX_BITS,
        };
        let l_max = self.huff.build_tree(&mut self.dyn_ltree, &l_desc);
        let d_desc = StaticDesc {
            static_tree: Some(&self.tables.dtree),
            extra_bits: &EXTRA_DBITS,
            extra_base: 0,
            elems: D_CODES,
            max_length: MAX_BITS,
        };
        let d_max = self.huff.build_tree(&mut self.dyn_dtree, &d_desc);

        // build_bl_tree
        Self::scan_tree(&mut self.bl_tree, &mut self.dyn_ltree, l_max);
        Self::scan_tree(&mut self.bl_tree, &mut self.dyn_dtree, d_max);
        let bl_desc = StaticDesc {
            static_tree: None,
            extra_bits: &EXTRA_BLBITS,
            extra_base: 0,
            elems: BL_CODES,
            max_length: MAX_BL_BITS,
        };
        self.huff.build_tree(&mut self.bl_tree, &bl_desc);
        let mut max_blindex = BL_CODES - 1;
        while max_blindex >= 3 {
            if self.bl_tree[BL_ORDER[max_blindex]].dl != 0 {
                break;
            }
            max_blindex -= 1;
        }
        self.huff.opt_len = self
            .huff
            .opt_len
            .wrapping_add(3 * (max_blindex as u64 + 1) + 5 + 5 + 4);

        let mut opt_lenb = self.huff.opt_len.wrapping_add(3 + 7) >> 3;
        let static_lenb = self.huff.static_len.wrapping_add(3 + 7) >> 3;
        if static_lenb <= opt_lenb {
            opt_lenb = static_lenb;
        }
        let last_bit = u32::from(last);
        match buf {
            Some(start) if stored_len + 4 <= opt_lenb => {
                // _tr_stored_block
                self.bits.send_bits((STORED_BLOCK << 1) + last_bit, 3);
                self.bits.bi_windup();
                self.bits.put_short(stored_len as u16);
                self.bits.put_short(!(stored_len as u16));
                let end = start + stored_len as usize;
                self.bits.out.extend_from_slice(&self.window[start..end]);
            }
            _ if static_lenb == opt_lenb => {
                self.bits.send_bits((STATIC_TREES << 1) + last_bit, 3);
                self.compress_block(false);
            }
            _ => {
                self.bits.send_bits((DYN_TREES << 1) + last_bit, 3);
                // send_all_trees
                let (lcodes, dcodes, blcodes) = (l_max + 1, d_max + 1, max_blindex + 1);
                self.bits.send_bits((lcodes - 257) as u32, 5);
                self.bits.send_bits((dcodes - 1) as u32, 5);
                self.bits.send_bits((blcodes - 4) as u32, 4);
                for &order in &BL_ORDER[..blcodes] {
                    self.bits.send_bits(u32::from(self.bl_tree[order].dl), 3);
                }
                Self::send_tree(&mut self.bits, &self.bl_tree, &self.dyn_ltree, lcodes - 1);
                Self::send_tree(&mut self.bits, &self.bl_tree, &self.dyn_dtree, dcodes - 1);
                self.compress_block(true);
            }
        }
        self.init_block();
        if last {
            self.bits.bi_windup();
        }
    }
}

fn adler32(data: &[u8]) -> u32 {
    const BASE: u32 = 65521;
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &byte in chunk {
            a += u32::from(byte);
            b += a;
        }
        a %= BASE;
        b %= BASE;
    }
    (b << 16) | a
}

/// Compress `input` into a zlib stream exactly as zlib's
/// `compress2(dest, &len, input, len, Z_DEFAULT_COMPRESSION)` does.
pub(crate) fn zlib_compress(input: &[u8]) -> Vec<u8> {
    let mut s = Deflate::new(input);
    // Header: CM 8, CINFO 7 (32K window), level flags, check bits.
    let mut header: u16 = (8 + ((W_BITS as u16 - 8) << 4)) << 8;
    header |= LEVEL_FLAGS << 6;
    header += 31 - (header % 31);
    s.bits.put_short_msb(header);
    s.deflate_slow();
    let adler = adler32(input);
    s.bits.put_short_msb((adler >> 16) as u16);
    s.bits.put_short_msb(adler as u16);
    s.bits.out
}

#[cfg(test)]
mod tests {
    use super::zlib_compress;
    use std::io::Read;

    fn roundtrip(input: &[u8]) -> Vec<u8> {
        let compressed = zlib_compress(input);
        let mut out = Vec::new();
        flate2::read::ZlibDecoder::new(&compressed[..])
            .read_to_end(&mut out)
            .expect("inflate");
        out
    }

    /// zlib 1.2.12 (`python3 -c "import zlib; zlib.compress(b'...')"`).
    #[test]
    fn matches_zlib_on_small_inputs() {
        assert_eq!(
            zlib_compress(b""),
            [0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01]
        );
        assert_eq!(
            zlib_compress(b"abcabcabcabcabcabc"),
            [0x78, 0x9c, 0x4b, 0x4c, 0x4a, 0x4e, 0x44, 0x45, 0x00, 0x41, 0x7c, 0x06, 0xe5,]
        );
    }

    #[test]
    fn roundtrips_varied_inputs() {
        let mut state = 0x1199u32;
        let mut noise = Vec::new();
        for _ in 0..200_000 {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            noise.push((state >> 16) as u8);
        }
        let mut text = Vec::new();
        for i in 0..50_000u32 {
            text.extend_from_slice(format!("line {} {}\n", i % 977, i % 13).as_bytes());
        }
        for input in [&noise[..], &text[..], &vec![7u8; 300_000][..]] {
            assert_eq!(roundtrip(input), input);
        }
    }
}
