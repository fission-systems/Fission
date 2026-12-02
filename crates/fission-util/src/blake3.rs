//! BLAKE3 (unkeyed hash mode, 32-byte output), written from the BLAKE3
//! specification (O'Connor, Aumasson, Neves, Wilcox-O'Hearn, 2020).
//!
//! The input is split into 1024-byte chunks of sixteen 64-byte blocks. Each
//! chunk is compressed into a chaining value; chaining values are merged
//! pairwise into a binary tree whose root compression yields the hash.
//! Portable scalar code: one compression at a time.

/// Same constants as SHA-256's initial hash value (BLAKE3 spec §2.2).
const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Message word permutation applied between rounds (spec §2.2).
const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;

const BLOCK_LEN: usize = 64;
const CHUNK_LEN: usize = 1024;

pub const OUT_LEN: usize = 32;

#[inline(always)]
fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

/// Which message word each round reads in each slot: round `r` uses the
/// message permuted `r` times, precomputed so no round copies the block.
const MSG_SCHEDULE: [[usize; 16]; 7] = {
    let mut sched = [[0usize; 16]; 7];
    let mut i = 0;
    while i < 16 {
        sched[0][i] = i;
        i += 1;
    }
    let mut r = 1;
    while r < 7 {
        let mut i = 0;
        while i < 16 {
            sched[r][i] = sched[r - 1][MSG_PERMUTATION[i]];
            i += 1;
        }
        r += 1;
    }
    sched
};

#[inline(always)]
fn round(state: &mut [u32; 16], m: &[u32; 16], s: &[usize; 16]) {
    // Columns.
    g(state, 0, 4, 8, 12, m[s[0]], m[s[1]]);
    g(state, 1, 5, 9, 13, m[s[2]], m[s[3]]);
    g(state, 2, 6, 10, 14, m[s[4]], m[s[5]]);
    g(state, 3, 7, 11, 15, m[s[6]], m[s[7]]);
    // Diagonals.
    g(state, 0, 5, 10, 15, m[s[8]], m[s[9]]);
    g(state, 1, 6, 11, 12, m[s[10]], m[s[11]]);
    g(state, 2, 7, 8, 13, m[s[12]], m[s[13]]);
    g(state, 3, 4, 9, 14, m[s[14]], m[s[15]]);
}

/// The compression function (spec §2.2): 16 output words.
fn compress(
    cv: &[u32; 8],
    block: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    for schedule in &MSG_SCHEDULE {
        round(&mut state, block, schedule);
    }
    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
    }
    state
}

fn first_8(words: [u32; 16]) -> [u32; 8] {
    let mut out = [0u32; 8];
    out.copy_from_slice(&words[..8]);
    out
}

fn words_from_block(bytes: &[u8; BLOCK_LEN]) -> [u32; 16] {
    let mut w = [0u32; 16];
    for (i, word) in bytes.chunks_exact(4).enumerate() {
        w[i] = u32::from_le_bytes(word.try_into().expect("4-byte word"));
    }
    w
}

/// Everything needed to produce root output bytes from a final node.
struct Output {
    input_cv: [u32; 8],
    block: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl Output {
    fn chaining_value(&self) -> [u32; 8] {
        first_8(compress(
            &self.input_cv,
            &self.block,
            self.counter,
            self.block_len,
            self.flags,
        ))
    }

    fn root_hash(&self) -> [u8; OUT_LEN] {
        // Output block counter 0 gives the first 64 bytes; a hash keeps 32.
        let words = compress(
            &self.input_cv,
            &self.block,
            0,
            self.block_len,
            self.flags | ROOT,
        );
        let mut out = [0u8; OUT_LEN];
        for (dst, w) in out.chunks_exact_mut(4).zip(words) {
            dst.copy_from_slice(&w.to_le_bytes());
        }
        out
    }
}

struct ChunkState {
    cv: [u32; 8],
    chunk_counter: u64,
    block: [u8; BLOCK_LEN],
    block_len: usize,
    blocks_compressed: u8,
}

impl ChunkState {
    fn new(key: [u32; 8], chunk_counter: u64) -> Self {
        Self {
            cv: key,
            chunk_counter,
            block: [0; BLOCK_LEN],
            block_len: 0,
            blocks_compressed: 0,
        }
    }

    fn len(&self) -> usize {
        BLOCK_LEN * usize::from(self.blocks_compressed) + self.block_len
    }

    fn start_flag(&self) -> u32 {
        if self.blocks_compressed == 0 {
            CHUNK_START
        } else {
            0
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            // A full buffered block is compressed only once more input
            // arrives: the chunk's last block must keep CHUNK_END.
            if self.block_len == BLOCK_LEN {
                let words = words_from_block(&self.block);
                self.cv = first_8(compress(
                    &self.cv,
                    &words,
                    self.chunk_counter,
                    BLOCK_LEN as u32,
                    self.start_flag(),
                ));
                self.blocks_compressed += 1;
                self.block = [0; BLOCK_LEN];
                self.block_len = 0;
            }
            let take = (BLOCK_LEN - self.block_len).min(input.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&input[..take]);
            self.block_len += take;
            input = &input[take..];
        }
    }

    fn output(&self) -> Output {
        Output {
            input_cv: self.cv,
            block: words_from_block(&self.block),
            counter: self.chunk_counter,
            block_len: self.block_len as u32,
            flags: self.start_flag() | CHUNK_END,
        }
    }
}

fn parent_output(left: &[u32; 8], right: &[u32; 8], key: [u32; 8]) -> Output {
    let mut block = [0u32; 16];
    block[..8].copy_from_slice(left);
    block[8..].copy_from_slice(right);
    Output {
        input_cv: key,
        block,
        counter: 0,
        block_len: BLOCK_LEN as u32,
        flags: PARENT,
    }
}

/// Incremental BLAKE3 hasher (default, unkeyed mode).
pub struct Hasher {
    chunk: ChunkState,
    key: [u32; 8],
    /// Chaining values of completed subtrees, at most one per tree level.
    cv_stack: Vec<[u32; 8]>,
}

impl Default for Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Hasher {
    pub fn new() -> Self {
        Self {
            chunk: ChunkState::new(IV, 0),
            key: IV,
            cv_stack: Vec::with_capacity(54),
        }
    }

    /// Merge completed subtrees: after `total_chunks` chunks, each trailing
    /// zero bit of the count is a pair of equal-size subtrees to join.
    fn add_chunk_cv(&mut self, mut cv: [u32; 8], mut total_chunks: u64) {
        while total_chunks & 1 == 0 {
            let left = self.cv_stack.pop().expect("a left sibling exists");
            cv = parent_output(&left, &cv, self.key).chaining_value();
            total_chunks >>= 1;
        }
        self.cv_stack.push(cv);
    }

    pub fn update(&mut self, mut input: &[u8]) -> &mut Self {
        while !input.is_empty() {
            // A full chunk is finalized only when more input follows, so the
            // last chunk can become the root.
            if self.chunk.len() == CHUNK_LEN {
                let cv = self.chunk.output().chaining_value();
                let total = self.chunk.chunk_counter + 1;
                self.add_chunk_cv(cv, total);
                self.chunk = ChunkState::new(self.key, total);
            }
            let take = (CHUNK_LEN - self.chunk.len()).min(input.len());
            self.chunk.update(&input[..take]);
            input = &input[take..];
        }
        self
    }

    pub fn finalize(&self) -> Hash {
        let mut output = self.chunk.output();
        for left in self.cv_stack.iter().rev() {
            output = parent_output(left, &output.chaining_value(), self.key);
        }
        Hash(output.root_hash())
    }
}

impl std::io::Write for Hasher {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A 32-byte BLAKE3 digest.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Hash([u8; OUT_LEN]);

impl Hash {
    pub fn as_bytes(&self) -> &[u8; OUT_LEN] {
        &self.0
    }

    /// Lowercase hex, 64 characters.
    pub fn to_hex(&self) -> String {
        crate::hex::to_hex(&self.0)
    }
}

impl From<Hash> for [u8; OUT_LEN] {
    fn from(h: Hash) -> Self {
        h.0
    }
}

/// BLAKE3 of one byte slice.
pub fn hash(input: &[u8]) -> Hash {
    let mut h = Hasher::new();
    h.update(input);
    h.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The official test-vector input: byte i is i mod 251.
    fn input(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn empty_input_known_answer() {
        assert_eq!(
            hash(b"").to_hex(),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
    }

    /// Frozen from this implementation after it matched the `blake3` crate
    /// on every length 0..2100 and the chunk/tree boundaries in CI (the
    /// replacing PR's differential); length 1 is also the official test
    /// vector. Input byte i is i mod 251.
    #[test]
    fn known_answers_across_block_chunk_and_tree_boundaries() {
        let cases = [
            (
                1usize,
                "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
            ),
            (
                64,
                "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
            ),
            (
                1023,
                "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11",
            ),
            (
                1024,
                "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
            ),
            (
                1025,
                "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
            ),
            (
                2048,
                "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
            ),
            (
                3072,
                "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2",
            ),
            (
                8193,
                "bab6c09cb8ce8cf459261398d2e7aef35700bf488116ceb94a36d0f5f1b7bc3b",
            ),
            (
                102_400,
                "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085",
            ),
        ];
        for (len, want) in cases {
            assert_eq!(hash(&input(len)).to_hex(), want, "len {len}");
        }
    }

    #[test]
    fn streaming_matches_one_shot_across_chunk_and_tree_boundaries() {
        let data = input(9 * CHUNK_LEN + 17);
        for len in [
            0, 1, 63, 64, 65, 1023, 1024, 1025, 2048, 2049, 3072, 4096, 5121, 9233,
        ] {
            let want = hash(&data[..len]);
            for step in [1usize, 7, 64, 1000, 1024, 4096] {
                let mut h = Hasher::new();
                for piece in data[..len].chunks(step) {
                    h.update(piece);
                }
                assert_eq!(h.finalize(), want, "len {len} step {step}");
            }
        }
    }

    #[test]
    fn finalize_does_not_consume() {
        let mut h = Hasher::new();
        h.update(b"abc");
        let first = h.finalize();
        assert_eq!(h.finalize(), first);
        h.update(b"def");
        assert_eq!(h.finalize(), hash(b"abcdef"));
    }
}
